"""Signed user intents for the Phase 2 emulated rollup engine.

Until now engine accounts were bare string ids and the caller was a
trusted sequencer: anyone who could call ``transfer_satd`` could move
anyone's SATD. This module is the authentication layer for the
user-initiated actions. An account that wants to act must be named
``"pk:" + compressed secp256k1 pubkey hex`` -- exactly the naming the
Phase 1 bridge already derives from party pubkeys -- and every action
arrives as an *intent* signed by the corresponding secret key:

    intent = {
        "version": 1,
        "domain": "satd-engine-emulation-v1",
        "account": "pk:02<64 hex>",
        "nonce": <int, per-account, starting at 0>,
        "action": "transfer_satd" | "transfer_bull2" | "redeem"
                  | "close_vault" | "claim_fee_sink"
                  | "request_force_exit" | "cancel_force_exit"
                  | "execute_force_exit",
        "params": {...exact keys per action...},
    }
    signature = ECDSA/secp256k1 over sha256(canonical_json(intent)),
                64 bytes r||s, low-s, hex.

Rules enforced before anything moves:

- Strict shape: exact keys, exact param keys per action, integer
  amounts (bool is not an int), no floats, no extra fields. The
  canonical encoding is JSON with sorted keys and no whitespace, so
  the signed bytes are unambiguous.
- The signer is the actor: ``from_account`` / ``holder`` /
  ``presenter`` / ``claimant`` / ``requester`` in params must equal
  ``account``. A
  valid signature from Alice can never move Bob's balance, even if
  the params say so. For forced exit this signature is also the
  emulated proof of DLC ownership: only the vault user's key can
  request, cancel, or execute. The timestamps inside forced-exit
  intents (``requested_at`` / ``cancelled_at`` / ``executed_at``)
  are still attested values chosen by the signer, not L1 block
  time; signing them proves who claimed the time, not that the time
  is true. L1 anchoring is what makes the 7-day window real.
- ``claim_fee_sink`` pays a vault's claimable stability-fee sink
  share to its hedge provider of record; the claimant is pinned to
  the signer and the ledger additionally requires the signer to be
  that vault's ``hp_of_record``, so a BULL2 holder's valid signature
  still cannot collect the HP's pay.
- Replay protection: the nonce must equal the account's next expected
  nonce. It increments only when the action succeeds; a rejected
  action (bad signature, insufficient balance, ...) consumes nothing
  and leaves engine and nonce state byte-identical, so the same
  signed intent may be retried after the cause is fixed. A replayed
  intent after success fails the nonce check.
- Domain separation: the domain string is inside the signed bytes,
  so a signature made for another system (or a future version) does
  not verify here.

What is deliberately NOT user-signed: activation, roll, stability-fee
accrual, haircut/insurance draw, and the circuit breaker. Those are
sequencer/bridge/oracle-attested inputs (funded-lock attestation,
Phase 1 records, oracle attestation ids), not user actions; signing
them with a user key would prove nothing about the L1 lock or the
oracle. They remain trusted-sequencer calls in this emulation, stated
rather than hidden.

Persistence: ``to_dict``/``restore_nonces`` serialize the nonce map
bound to a fingerprint (sha256 of the canonical ledger state).
Restoring nonce state against a different ledger state is rejected,
so an old nonce map cannot be paired with a newer ledger to
resurrect spent intents. ``engine_store.py`` stores this state in
the same envelope, under the same checksum, by the same atomic
rename as the bridge/ledger state, and ``EngineStore.submit_intent``
persists a successful intent's ledger change and nonce increment
in one generation -- so replay protection survives a restart and
ledger and nonces can never be persisted separately. A caller who
bypasses the store and persists only the ledger, resetting nonces,
still re-opens replay; the store path exists so nobody has to.
Nonce entries are canonical: an account appears only after its
first successful intent, so every stored value is an integer in
[1, 2**63 - 1] (absent means zero); ``restore_nonces`` rejects
zero, negative, bool, or larger values as non-canonical.

Crypto: pure-Python secp256k1 ECDSA, standard library only, same
curve constants as ``prototype/satd-oracle/bip340.py``. ECDSA over
the compressed key (not BIP340 x-only) so the signature binds the
full account name including the parity prefix: two accounts differing
only in 02/03 prefix are different signers here. Signing uses a
fresh random nonce from ``secrets`` and normalizes to low-s;
verification rejects high-s (malleability). This is prototype
cryptography for an emulation: no side-channel hardening, no
hardware keys, no real funds, nothing deployed. Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import secrets

try:
    from token_ledger import TokenLedger, TokenLedgerError
except ImportError:  # imported as part of a package
    from .token_ledger import TokenLedger, TokenLedgerError  # type: ignore

INTENT_VERSION = 1
INTENT_DOMAIN = "satd-engine-emulation-v1"
# Largest canonical stored next-nonce. An account enters the nonce
# map only after a successful intent, so stored values start at 1;
# the cap keeps persisted state in signed-64-bit range.
MAX_NONCE = 2 ** 63 - 1
# Declared ceiling on a serialized nonce map, judged by length before
# any account is validated: restoring an entry costs a curve-point
# parse (~0.2 ms measured), so an unbounded map is unbounded restore
# CPU (~193 s at 1M entries), not a slow one.  The value matches the
# ledger's own serialized-entry limit (token_ledger
# MAX_SERIALIZED_ENTRIES): a nonce map paired with a ledger that
# itself restores under that limit never legitimately exceeds it.
MAX_NONCE_ENTRIES = 100_000

# Exact param keys per user-signed action. The actor field in each is
# pinned to the signing account.
ACTION_PARAMS = {
    "transfer_satd": frozenset({"from_account", "to_account",
                                "amount_cents"}),
    "transfer_bull2": frozenset({"series", "from_account", "to_account",
                                 "amount_units"}),
    "redeem": frozenset({"vault_id", "holder", "amount_cents"}),
    "close_vault": frozenset({"vault_id", "presenter", "reason"}),
    "claim_fee_sink": frozenset({"vault_id", "claimant"}),
    "request_force_exit": frozenset({"vault_id", "requester",
                                     "requested_at"}),
    "cancel_force_exit": frozenset({"vault_id", "requester",
                                    "cancelled_at"}),
    "execute_force_exit": frozenset({"vault_id", "requester",
                                     "executed_at"}),
    "redeem_escrow": frozenset({"holder", "amount_cents"}),
    "request_forced_redeem": frozenset({"holder", "amount_cents",
                                        "block_height"}),
}
_ACTOR_FIELD = {
    "transfer_satd": "from_account",
    "transfer_bull2": "from_account",
    "redeem": "holder",
    "close_vault": "presenter",
    "claim_fee_sink": "claimant",
    "request_force_exit": "requester",
    "cancel_force_exit": "requester",
    "execute_force_exit": "requester",
    "redeem_escrow": "holder",
    "request_forced_redeem": "holder",
}
_INTENT_KEYS = frozenset({"version", "domain", "account", "nonce",
                          "action", "params"})

# secp256k1 (same constants as prototype/satd-oracle/bip340.py).
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_HEX = frozenset("0123456789abcdef")


class IntentError(ValueError):
    """Any rejected intent. Rejection is atomic: nothing changes."""


# -- secp256k1 primitives ---------------------------------------------------

def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return (x3, (lam * (x1 - x3) - y1) % _P)


def _point_mul(k, point=_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _secret_int(secret):
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
        raise IntentError("secret key must be 32 bytes")
    d = int.from_bytes(secret, "big")
    if not 1 <= d <= _N - 1:
        raise IntentError("secret key out of range")
    return d


def account_for_secret(secret):
    """Engine account id (``pk:`` + compressed pubkey hex) for a secret."""
    point = _point_mul(_secret_int(secret))
    prefix = "03" if point[1] % 2 else "02"
    return "pk:" + prefix + point[0].to_bytes(32, "big").hex()


def _parse_account(account):
    """Validate a pk: account; return its curve point."""
    if not isinstance(account, str) or not account.startswith("pk:"):
        raise IntentError(
            f"signing account must be 'pk:' + compressed pubkey hex, "
            f"not {account!r}")
    pub = account[3:]
    if len(pub) != 66 or pub[:2] not in ("02", "03") \
            or any(ch not in _HEX for ch in pub):
        raise IntentError(f"malformed compressed pubkey in {account!r}")
    x = int(pub[2:], 16)
    if x >= _P:
        raise IntentError("pubkey x-coordinate out of field range")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        raise IntentError("pubkey is not a secp256k1 point")
    if (y % 2 == 1) != (pub[:2] == "03"):
        y = _P - y
    return (x, y)


def _ecdsa_sign(secret, digest):
    d = _secret_int(secret)
    z = int.from_bytes(digest, "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = _point_mul(k)[0] % _N
        if r == 0:
            continue
        s = pow(k, _N - 2, _N) * (z + r * d) % _N
        if s == 0:
            continue
        if s > _N // 2:
            s = _N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _ecdsa_verify(point, digest, sig):
    if len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r <= _N - 1 and 1 <= s <= _N // 2):
        return False  # out of range or high-s (malleable)
    z = int.from_bytes(digest, "big")
    w = pow(s, _N - 2, _N)
    point_r = _point_add(_point_mul(z * w % _N),
                         _point_mul(r * w % _N, point))
    return point_r is not None and point_r[0] % _N == r


# -- intent encoding ----------------------------------------------------------

def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("ascii")


def intent_digest(intent):
    """sha256 of the canonical intent encoding -- what gets signed."""
    return hashlib.sha256(_canonical(intent)).digest()


def build_intent(account, nonce, action, params):
    """Assemble an intent dict (validated when submitted / signed)."""
    return {"version": INTENT_VERSION, "domain": INTENT_DOMAIN,
            "account": account, "nonce": nonce, "action": action,
            "params": dict(params)}


def sign_intent(secret, intent):
    """Sign an intent with its account's secret; return signature hex.

    Refuses to sign for an account the secret does not control, so a
    client bug cannot produce a signature that will only fail later.
    """
    _validate_intent(intent)
    if account_for_secret(secret) != intent["account"]:
        raise IntentError("secret key does not control the intent account")
    return _ecdsa_sign(secret, intent_digest(intent)).hex()


def _validate_intent(intent):
    if not isinstance(intent, dict) or set(intent) != _INTENT_KEYS:
        raise IntentError(
            f"intent must have exactly the keys {sorted(_INTENT_KEYS)}")
    if intent["version"] != INTENT_VERSION \
            or isinstance(intent["version"], bool):
        raise IntentError(f"unsupported intent version "
                          f"{intent['version']!r}")
    if intent["domain"] != INTENT_DOMAIN:
        raise IntentError(f"wrong intent domain {intent['domain']!r}")
    _parse_account(intent["account"])
    nonce = intent["nonce"]
    if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0:
        raise IntentError(f"nonce must be a non-negative integer, "
                          f"not {nonce!r}")
    action = intent["action"]
    if action not in ACTION_PARAMS:
        raise IntentError(f"action {action!r} is not a user-signed "
                          f"action; signed actions are "
                          f"{sorted(ACTION_PARAMS)}")
    params = intent["params"]
    if not isinstance(params, dict) \
            or set(params) != ACTION_PARAMS[action]:
        raise IntentError(
            f"params for {action} must have exactly the keys "
            f"{sorted(ACTION_PARAMS[action])}")
    for key, value in params.items():
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise IntentError(f"param {key!r} must be a string or "
                              f"integer, not {value!r}")
    actor = params[_ACTOR_FIELD[action]]
    if actor != intent["account"]:
        raise IntentError(
            f"signer {intent['account']!r} cannot act for "
            f"{actor!r}: the actor field must equal the signing account")


# -- the authenticated engine -------------------------------------------------

class AuthenticatedEngine:
    """User-signed actions over a TokenLedger, with replay protection.

    Sequencer-side operations (activation, roll, stability fee,
    haircut, breaker) are reached through ``self.ledger`` directly and
    remain trusted-sequencer calls in this emulation; see the module
    docstring. Only the user actions require signatures.
    """

    def __init__(self, ledger=None):
        self.ledger = ledger if ledger is not None else TokenLedger()
        self._nonces = {}  # account -> next expected nonce

    def next_nonce(self, account):
        _parse_account(account)
        return self._nonces.get(account, 0)

    def submit(self, intent, signature_hex):
        """Verify and execute one signed intent; return the result.

        Atomic: any rejection (shape, nonce, signature, or the ledger
        operation itself) leaves ledger and nonce state unchanged.
        """
        _validate_intent(intent)
        account = intent["account"]
        expected = self._nonces.get(account, 0)
        if intent["nonce"] != expected:
            raise IntentError(
                f"nonce {intent['nonce']} does not match the next "
                f"expected nonce {expected} for {account!r} "
                "(replay or out-of-order intent)")
        if not isinstance(signature_hex, str) or len(signature_hex) != 128 \
                or any(ch not in _HEX for ch in signature_hex):
            raise IntentError("signature must be 128 lowercase hex "
                              "characters (64 bytes r||s)")
        point = _parse_account(account)
        if not _ecdsa_verify(point, intent_digest(intent),
                             bytes.fromhex(signature_hex)):
            raise IntentError("signature does not verify for the "
                              "intent account")
        method = getattr(self.ledger, intent["action"])
        try:
            result = method(**intent["params"])
        except TokenLedgerError as exc:
            raise IntentError(f"{intent['action']} rejected: {exc}") \
                from exc
        self._nonces[account] = expected + 1
        result = dict(result)
        result["account"] = account
        result["nonce"] = expected
        return result

    # -- persistence (bound to the ledger state) ---------------------------

    def _ledger_fingerprint(self):
        return hashlib.sha256(
            _canonical(self.ledger.to_dict())).hexdigest()

    def to_dict(self):
        return {
            "format": "satd-signed-intents-v1",
            "ledger_fingerprint": self._ledger_fingerprint(),
            "nonces": dict(sorted(self._nonces.items())),
        }

    def restore_nonces(self, data):
        """Restore nonce state saved by ``to_dict`` for this ledger.

        Rejects state bound to a different ledger fingerprint, so an
        old nonce map cannot resurrect spent intents against a newer
        ledger. Nonce values must be canonical -- integers in
        [1, MAX_NONCE]; a zero entry is rejected because
        ``to_dict`` never produces one (absent means zero). A map
        above ``MAX_NONCE_ENTRIES`` entries is refused by length,
        before any account is validated. Atomic: a rejected restore
        changes nothing.
        """
        if not isinstance(data, dict) or set(data) != {
                "format", "ledger_fingerprint", "nonces"}:
            raise IntentError("serialized nonce state has wrong shape")
        if data["format"] != "satd-signed-intents-v1":
            raise IntentError(f"unknown nonce state format "
                              f"{data['format']!r}")
        if data["ledger_fingerprint"] != self._ledger_fingerprint():
            raise IntentError(
                "nonce state was saved against a different ledger "
                "state; refusing to pair them (replay risk)")
        nonces = data["nonces"]
        if not isinstance(nonces, dict):
            raise IntentError("nonces must be a dict")
        if len(nonces) > MAX_NONCE_ENTRIES:
            raise IntentError(
                f"serialized nonce state has {len(nonces)} entries, "
                f"above the {MAX_NONCE_ENTRIES} entry limit; its "
                "length is judged before any account is validated")
        restored = {}
        for account, nonce in nonces.items():
            _parse_account(account)
            if not isinstance(nonce, int) or isinstance(nonce, bool) \
                    or not 1 <= nonce <= MAX_NONCE:
                raise IntentError(
                    f"bad nonce for {account!r}: {nonce!r} (canonical "
                    f"stored nonces are integers in [1, {MAX_NONCE}]; "
                    "absent means zero)")
            restored[account] = nonce
        self._nonces = restored
        return copy.deepcopy(restored)

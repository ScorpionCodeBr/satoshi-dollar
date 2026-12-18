"""The birth-proof regime: the raw engine door stops taking strings.

Measured 2026-12-18, before this module: ``TokenLedger.activate_vault``
called directly with the invented string ``"trust-me-bro"`` minted
1,000,000 cents ``ACTIVE``; the identical string minted a second vault
to 2,000,000 on no lock at all; ``roll_vault`` birthed a successor on
``"also-invented"``.  The honest paths already existed -- the bridge
verifies a lock on its emulated chain (inclusion, depth, unspent, live
at birth) and the funding minter re-derives a frozen plan against real
transaction bytes -- but both then handed the engine a bare outpoint
string, and a string is a claim anyone who can call the method can
type.  The funding module named the residue and the shape of the fix:
"closing that door is an engine regime decision (the stake-coverage
shape: declared at genesis or not at all), and the bridge records
would have to carry the live certificate."

This is that regime, and the certificate is structured from what the
real callers already produce, so neither invents a second vocabulary:
kind, vault and predecessor, the two accounts, notional, the verified
outpoint in the bridge's ``txid:vout`` spelling, collateral satoshis,
terms hash, the resolved stability rate/cycle/buffer, confirmation
depth and the verification instant.  The engine re-derives everything
it can itself, fail-closed:

* strict shape -- exact keys, integers that are not bools, a real
  outpoint (64 lower-hex, decimal vout), no extra field riding in;
* the canonical digest, and the secp256k1 signature over it, against
  a verifier key pinned at genesis -- an unpinned key, a tampered
  field or a typed blob verifies as nothing;
* exact binding to the birth actually being booked, defaults already
  resolved by the ledger: a certificate for another vault, user,
  hedge provider, notional, buffer or outpoint, or a mint certificate
  presented as a roll, is refused whole;
* a confirmation floor the declaration cannot lower (six, what both
  real callers already require), so whoever builds the gate does not
  get to weaken it in the same breath.

Declared at genesis or not at all, irreversibly, like stake coverage:
a ledger that already has vaults cannot switch the gate on and call
the result verified, an undeclared ledger says so in its state and
refuses a certificate as decoration, and there is no off switch.
One rule is unconditional in both regimes, in the ledger itself: one
lock proof, one birth, forever -- the measured second mint on the
identical string dies even where nobody declared anything.

What this proves, precisely.  A booked birth under the regime carries
a certificate a genesis-pinned verifier signed over exactly these
terms, and the event log replays that verification, so no direct
caller without a pinned key can birth supply, rename a lock, or book
terms other than the verified ones.  It does not make the engine see
Bitcoin: that the outpoint exists, is unspent, deep and live at the
mint instant remains the verifier's own check (the bridge's chain,
the funding tracker's node evidence), and a pinned key that signs a
fiction is a compromised verifier, not a door left open -- the same
trust the bridge path already placed in its caller, now named, pinned
and auditable instead of implicit in a string.  Freshness likewise
stays the verifier's (both callers re-derive live at birth); the
engine has no chain clock and fakes none.  Collateral satoshis are
recorded, not cross-priced here: the bridge already refuses anything
but exact exposure and the funding plan freezes its satoshis, while
the engine's cents buffer is ceiling arithmetic that would make an
equality check here refuse honest dust.

Crypto: pure-Python secp256k1 ECDSA, standard library only, low-s,
the same constants and ``pk:`` naming as ``signed_intents.py``.  The
primitives are restated rather than imported because that module
imports the ledger and the ledger imports this one; one of the two
should adopt a shared module in a later round, stated rather than
hidden.  Prototype cryptography for a labelled emulation: no
side-channel hardening, test keys only, no mainnet, no real funds,
nothing deployed.
"""

from __future__ import annotations

import hashlib
import json
import secrets

PROOF_VERSION = 1
PROOF_DOMAIN = "satd-engine-birth-proof-v1"
MIN_CONFIRMATIONS_FLOOR = 6   # what the bridge and the funding minter require
MAX_COLLATERAL_SATS = 21_000_000 * 100_000_000

_FIELDS = frozenset({
    "version", "domain", "kind", "vault_id", "old_vault_id", "user",
    "hp_of_record", "mint_cents", "outpoint", "collateral_sats",
    "terms_hash", "stability_bps_annual", "stability_cycle_days",
    "stability_buffer_cents", "confirmations", "verified_at",
    "verifier", "signature"})
# The fields the ledger resolves and the certificate must match exactly.
BOUND_FIELDS = ("kind", "vault_id", "old_vault_id", "user",
                "hp_of_record", "mint_cents", "outpoint",
                "stability_bps_annual", "stability_cycle_days",
                "stability_buffer_cents")

# secp256k1 (same constants as signed_intents.py; see module docstring).
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_HEX = frozenset("0123456789abcdef")


class BirthProofRefused(ValueError):
    """Any rejected regime or certificate. Nothing is booked."""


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
        raise BirthProofRefused("secret key must be 32 bytes")
    d = int.from_bytes(secret, "big")
    if not 1 <= d <= _N - 1:
        raise BirthProofRefused("secret key out of range")
    return d


def verifier_for_secret(secret):
    """Verifier id (``pk:`` + compressed pubkey hex) for a secret."""
    point = _point_mul(_secret_int(secret))
    prefix = "03" if point[1] % 2 else "02"
    return "pk:" + prefix + point[0].to_bytes(32, "big").hex()


def _parse_verifier(verifier):
    if not isinstance(verifier, str) or not verifier.startswith("pk:"):
        raise BirthProofRefused(
            f"verifier must be 'pk:' + compressed pubkey hex, "
            f"not {verifier!r}")
    pub = verifier[3:]
    if len(pub) != 66 or pub[:2] not in ("02", "03") \
            or any(ch not in _HEX for ch in pub):
        raise BirthProofRefused(f"malformed compressed pubkey {verifier!r}")
    x = int(pub[2:], 16)
    if x >= _P:
        raise BirthProofRefused("pubkey x-coordinate out of field range")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        raise BirthProofRefused("pubkey is not a secp256k1 point")
    if (y % 2 == 1) != (pub[:2] == "03"):
        y = _P - y
    return (x, y)


def _int(value, what, low, high):
    if not isinstance(value, int) or isinstance(value, bool) \
            or not low <= value <= high:
        raise BirthProofRefused(
            f"{what} must be an integer between {low} and {high}, "
            f"not {value!r}")
    return value


def _check_outpoint(value):
    if not isinstance(value, str) or len(value) < 66 or value[64] != ":" \
            or any(ch not in _HEX for ch in value[:64]):
        raise BirthProofRefused(
            f"outpoint must be '<64 lower-hex txid>:<vout>', not {value!r}")
    vout = value[65:]
    if not vout.isdigit() or (len(vout) > 1 and vout[0] == "0") \
            or int(vout) > 2 ** 32 - 1:
        raise BirthProofRefused(f"outpoint vout is not canonical: {value!r}")
    return value


def _validate_fields(proof, signed):
    keys = _FIELDS if signed else _FIELDS - {"verifier", "signature"}
    if not isinstance(proof, dict) or set(proof) != keys:
        raise BirthProofRefused(
            "birth proof must carry exactly "
            f"{sorted(keys)}, not {sorted(proof) if isinstance(proof, dict) else proof!r}")
    if proof["version"] != PROOF_VERSION or proof["domain"] != PROOF_DOMAIN:
        raise BirthProofRefused("birth proof version/domain is not this "
                                "engine's; a signature for another system "
                                "verifies as nothing here")
    if proof["kind"] not in ("mint", "roll"):
        raise BirthProofRefused(f"kind must be mint or roll, "
                                f"not {proof['kind']!r}")
    if (proof["kind"] == "mint") != (proof["old_vault_id"] is None):
        raise BirthProofRefused("a mint has no predecessor and a roll "
                                "names exactly one")
    for field in ("vault_id", "user", "hp_of_record"):
        if not isinstance(proof[field], str) or not proof[field]:
            raise BirthProofRefused(f"{field} must be a non-empty string")
    if proof["old_vault_id"] is not None and \
            not isinstance(proof["old_vault_id"], str):
        raise BirthProofRefused("old_vault_id must be a string or None")
    _check_outpoint(proof["outpoint"])
    _int(proof["mint_cents"], "mint_cents", 1, 10 ** 18)
    _int(proof["collateral_sats"], "collateral_sats", 1,
         MAX_COLLATERAL_SATS)
    _int(proof["stability_bps_annual"], "stability_bps_annual", 0, 10_000)
    _int(proof["stability_cycle_days"], "stability_cycle_days", 1, 36_500)
    _int(proof["stability_buffer_cents"], "stability_buffer_cents", 0,
         10 ** 18)
    _int(proof["confirmations"], "confirmations", 0, 10 ** 9)
    _int(proof["verified_at"], "verified_at", 0, 2 ** 63 - 1)
    terms = proof["terms_hash"]
    if terms is not None and (not isinstance(terms, str)
                              or len(terms) != 64
                              or any(ch not in _HEX for ch in terms)):
        raise BirthProofRefused("terms_hash must be 64 lower-hex or None")
    return proof


def _digest(proof):
    body = {k: v for k, v in proof.items() if k != "signature"}
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True).encode("ascii")).digest()


def build_birth_proof(**fields):
    """Assemble an unsigned certificate from a verifier's own check.

    The adapter the real callers use after their chain work: the bridge
    has every field in its verified record, the funding minter in its
    frozen plan and live verdict.  Nothing here verifies a chain; it
    refuses a malformed certificate before anyone signs it.
    """
    proof = {"version": PROOF_VERSION, "domain": PROOF_DOMAIN, **fields}
    return _validate_fields(proof, signed=False)


def sign_birth_proof(secret, proof):
    """Sign a built certificate with a pinned verifier's secret."""
    _validate_fields(proof, signed=False)
    signed = {**proof, "verifier": verifier_for_secret(secret)}
    d = _secret_int(secret)
    z = int.from_bytes(_digest(signed), "big")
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
        signed["signature"] = (r.to_bytes(32, "big")
                               + s.to_bytes(32, "big")).hex()
        return signed


class BirthProofRegime:
    """Genesis-pinned verifier keys and a floored depth.  Refusals only."""

    def __init__(self):
        self.required = False
        self.verifiers = []
        self.min_confirmations = MIN_CONFIRMATIONS_FLOOR

    def declare(self, verifier_pubkeys, min_confirmations):
        if self.required:
            raise BirthProofRefused("the birth-proof regime is already "
                                    "declared; pinned keys do not rotate "
                                    "by a second declaration")
        if not isinstance(verifier_pubkeys, (list, tuple)) \
                or not verifier_pubkeys:
            raise BirthProofRefused("declare at least one verifier key; "
                                    "a regime nobody can satisfy is a "
                                    "brick, not a gate")
        for verifier in verifier_pubkeys:
            _parse_verifier(verifier)
        if len(set(verifier_pubkeys)) != len(verifier_pubkeys):
            raise BirthProofRefused("verifier keys must be distinct")
        _int(min_confirmations, "min_confirmations",
             MIN_CONFIRMATIONS_FLOOR, 10 ** 9)
        self.required = True
        self.verifiers = sorted(verifier_pubkeys)
        self.min_confirmations = min_confirmations

    def verify(self, proof, expected):
        """Re-derive and check one certificate against the resolved birth."""
        _validate_fields(proof, signed=True)
        if proof["verifier"] not in self.verifiers:
            raise BirthProofRefused(
                f"verifier {proof['verifier']!r} is not pinned at genesis; "
                "a key the presenter brought proves the presenter")
        for field in BOUND_FIELDS:
            if proof[field] != expected[field]:
                raise BirthProofRefused(
                    f"certificate {field} is {proof[field]!r}, the birth "
                    f"being booked is {expected[field]!r}; refused whole")
        if proof["confirmations"] < self.min_confirmations:
            raise BirthProofRefused(
                f"certificate depth {proof['confirmations']} is under "
                f"the declared {self.min_confirmations}; a shallow lock "
                "is a reorg away from unbacked supply")
        signature = proof["signature"]
        if not isinstance(signature, str) or len(signature) != 128 \
                or any(ch not in _HEX for ch in signature):
            raise BirthProofRefused("signature must be 64 bytes of lower-hex")
        sig = bytes.fromhex(signature)
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r <= _N - 1 and 1 <= s <= _N // 2):
            raise BirthProofRefused("signature out of range or high-s "
                                    "(malleable)")
        z = int.from_bytes(_digest(proof), "big")
        w = pow(s, _N - 2, _N)
        point = _point_add(_point_mul(z * w % _N),
                           _point_mul(r * w % _N,
                                      _parse_verifier(proof["verifier"])))
        if point is None or point[0] % _N != r:
            raise BirthProofRefused(
                "certificate signature does not verify over these exact "
                "terms; an opaque or tampered proof births nothing")
        return {k: proof[k] for k in
                ("kind", "outpoint", "collateral_sats", "terms_hash",
                 "confirmations", "verified_at", "verifier")}

    def to_dict(self):
        return {"required": self.required,
                "verifiers": list(self.verifiers),
                "min_confirmations": self.min_confirmations,
                "label": ("births require a genesis-pinned verifier's "
                          "certificate, re-derived by the engine"
                          if self.required else
                          "undeclared: a lock_proof_id is an opaque "
                          "attestation string, stated, never verified")}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or set(data) != {
                "required", "verifiers", "min_confirmations", "label"}:
            raise BirthProofRefused("serialized birth-proof regime has "
                                    "wrong shape")
        regime = cls()
        if data["required"] is True:
            regime.declare(data["verifiers"], data["min_confirmations"])
        elif data["required"] is not False or data["verifiers"] != [] \
                or data["min_confirmations"] != MIN_CONFIRMATIONS_FLOOR:
            raise BirthProofRefused("undeclared regime carries keys or a "
                                    "moved floor; refused")
        if regime.to_dict() != data:
            raise BirthProofRefused("birth-proof label does not re-derive")
        return regime

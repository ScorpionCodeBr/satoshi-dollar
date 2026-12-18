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

Ledger identity (v2, 2026-12-18).  Measured before it: one signed
certificate minted 1,000,000 cents on the ledger it was signed for and
the identical dict minted another 1,000,000 on a second ledger that
pinned the same key, at a 500 bps mint fee nobody had signed -- the
nullifier cannot speak for another ledger, and the fee was not in the
format at all.  The declaration now pins a genesis: the deployment
block, the verifier keys, the floored depth and a 32-byte nonce the
engine itself generates at declaration (never a label the presenter
types; an explicit nonce exists only so the event log can replay and
a serialized ledger can restore, and whoever copies a whole genesis
has cloned that ledger's identity by construction -- no code can tell
identical state apart, stated rather than hidden).  ``ledger_id`` is
the hash of exactly that pinned genesis, re-derived by the engine on
every verify, and a certificate naming any other identity is refused
whole.  ``mint_fee_bps`` is bound the same way (zero on a roll, which
charges none).  A v1 certificate -- no identity, old domain -- is
refused, never accepted in silence; there is no production state to
migrate.  Stake coverage and the oracle set stayed unbound then;
v3 below binds them.  Still unbound, named: rolls on the funding
side, and key custody.

Coverage and oracle set (v3, 2026-12-18).  Measured before it, one
signed v2 certificate over a 22,228,615-sat lock: at the honest
9,000,000 cents/BTC the coverage gate refused the birth (exposure
22,228,623 sats, charge 33,342,935 against a 4,000,000-sat bond),
and the identical certificate presented with a ten-times price
typed by the presenter minted 1,000,000 cents on a 3,334,295-sat
charge -- the signature covered the lock and nothing standing
behind it.  The same shape on the oracle side: a certificate signed
while set A issued was accepted after rotation to set B, booking
1,000,000 cents under a set nobody had signed for.  V3 therefore
signs, and the engine re-derives at booking, fail-closed:

* ``coverage``: the exact charge record the ledger's own gate
  derives from its standing state (shard, judges, threshold,
  exposure/coverage/charge satoshis, price and its instant, the
  attested now, liability end, attestation id), or ``None`` where
  the regime was never declared -- decoration and absence both
  refuse.  No satoshi in it is a loose caller number: exposure is
  the gate's ceiling arithmetic over the signed notional and
  buffer, coverage its 1.5 margin, the charge the tribunal's
  threshold share, and the bonds behind it are checked sufficient
  by the gate itself in the same atomic booking.
* the cross-check v2 lacked: signed exposure must reach the signed
  ``collateral_sats``.  The lock's satoshis are what a coalition
  can actually take, so a price inflated even by a careless signer
  can shrink exposure only to the lock itself, never under it.
* ``oracle_set_id`` and ``oracle_epoch``: the set issuing at
  booking, genesis-declared and rotation-pinned by
  ``issuance_state.py`` (retired ids never return, the epoch only
  advances), or ``None``/0 undeclared.  A certificate signed under
  one set births nothing under its successor.

What this still does not prove, exactly.  The engine holds no
oracle keys -- the set is a pinned id and epoch, and no oracle
signature is checked here (issuance_state.py says the same); the
price inside the coverage record is the signer's attestation,
bounded below by the signed lock but not verified against a venue;
shard bonds are attested numbers in this gate, the verified-bond
door (``verified_bonds.py``) is not the door this certificate
books through, and a bond topped up or withdrawn between signing
and booking changes nothing in the record unless sufficiency
fails, which refuses.  A wholly cloned genesis is still that
ledger by construction, custody is still custody, and funding-side
rolls still have no minter.  A v2 certificate is refused whole,
never upgraded in silence; there is no production state to migrate.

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

import copy
import hashlib
import json
import secrets

PROOF_VERSION = 4
PROOF_DOMAIN = "satd-engine-birth-proof-v4"
BOND_SET_DOMAIN = "satd-verified-bond-set-v1"
GENESIS_DOMAIN = "satd-ledger-genesis-v1"
MIN_CONFIRMATIONS_FLOOR = 6   # what the bridge and the funding minter require
MAX_COLLATERAL_SATS = 21_000_000 * 100_000_000

_FIELDS = frozenset({
    "version", "domain", "ledger_id", "kind", "vault_id", "old_vault_id",
    "user", "hp_of_record", "mint_cents", "mint_fee_bps", "outpoint",
    "collateral_sats",
    "terms_hash", "stability_bps_annual", "stability_cycle_days",
    "stability_buffer_cents", "confirmations", "verified_at",
    "oracle_set_id", "oracle_epoch", "coverage", "verified_bonds",
    "verifier", "signature"})
# The coverage commitment: the gate's derived charge record plus the
# attested now it was derived at, exactly, nothing riding in.
COVERAGE_FIELDS = frozenset({
    "shard_id", "judges", "threshold", "exposure_sats",
    "coverage_sats", "charge_sats", "price_cents_per_btc",
    "price_attested_at", "attested_now", "liability_end",
    "attestation_id"})
# The fields the ledger resolves and the certificate must match exactly.
BOUND_FIELDS = ("kind", "vault_id", "old_vault_id", "user",
                "hp_of_record", "mint_cents", "mint_fee_bps", "outpoint",
                "stability_bps_annual", "stability_cycle_days",
                "stability_buffer_cents", "oracle_set_id",
                "oracle_epoch", "coverage", "verified_bonds")
# The verified bond set a v4 certificate signs: what the engine
# re-derived from tribunal evidence, plus its commitment hash.
VERIFIED_BOND_FIELDS = frozenset({
    "contract_id", "units", "outpoints", "bonds_sats",
    "bond_price_cents", "bond_price_attested_at", "tip_height",
    "tip_hash", "commitment"})


def verified_bond_set_commitment(record):
    """Hash of one derived bond set, commitment field excluded."""
    body = {k: v for k, v in record.items() if k != "commitment"}
    return hashlib.sha256(json.dumps(
        {"domain": BOND_SET_DOMAIN, **body}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest()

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
    lid = proof["ledger_id"]
    if not isinstance(lid, str) or len(lid) != 64 \
            or any(ch not in _HEX for ch in lid):
        raise BirthProofRefused("ledger_id must be 64 lower-hex, the "
                                "identity derived from the pinned genesis")
    _int(proof["mint_fee_bps"], "mint_fee_bps", 0, 9_999)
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
    if proof["oracle_set_id"] is not None and \
            (not isinstance(proof["oracle_set_id"], str)
             or not proof["oracle_set_id"]):
        raise BirthProofRefused("oracle_set_id must be a non-empty "
                                "string or None")
    _int(proof["oracle_epoch"], "oracle_epoch", 0, 10 ** 9)
    if proof["oracle_set_id"] is None and proof["oracle_epoch"] != 0:
        raise BirthProofRefused("an undeclared oracle set has epoch 0; "
                                "an epoch without a set is decoration")
    cov = proof["coverage"]
    if cov is not None:
        if not isinstance(cov, dict) or set(cov) != COVERAGE_FIELDS:
            raise BirthProofRefused(
                "coverage must be None or carry exactly "
                f"{sorted(COVERAGE_FIELDS)}")
        for field in ("shard_id", "attestation_id"):
            if not isinstance(cov[field], str) or not cov[field]:
                raise BirthProofRefused(f"coverage {field} must be a "
                                        "non-empty string")
        judges = cov["judges"]
        if not isinstance(judges, list) or not judges \
                or any(not isinstance(j, str) or not j for j in judges) \
                or judges != sorted(set(judges)):
            raise BirthProofRefused("coverage judges must be a sorted "
                                    "list of distinct non-empty names")
        _int(cov["threshold"], "coverage threshold", 1, len(judges))
        for field in ("exposure_sats", "coverage_sats", "charge_sats",
                      "price_cents_per_btc"):
            _int(cov[field], f"coverage {field}", 1, 10 ** 18)
        for field in ("price_attested_at", "attested_now",
                      "liability_end"):
            _int(cov[field], f"coverage {field}", 0, 2 ** 63 - 1)
    bonds = proof["verified_bonds"]
    if bonds is not None:
        if cov is None:
            raise BirthProofRefused("a verified bond set without the "
                                    "coverage it stands behind is "
                                    "decoration")
        if not isinstance(bonds, dict) \
                or set(bonds) != VERIFIED_BOND_FIELDS:
            raise BirthProofRefused(
                "verified_bonds must be None or carry exactly "
                f"{sorted(VERIFIED_BOND_FIELDS)}")
        if not isinstance(bonds["contract_id"], str) \
                or not bonds["contract_id"]:
            raise BirthProofRefused("verified_bonds contract_id must "
                                    "be a non-empty string")
        for field in ("units", "outpoints", "bonds_sats"):
            if not isinstance(bonds[field], dict) \
                    or sorted(bonds[field]) != cov["judges"]:
                raise BirthProofRefused(
                    f"verified_bonds {field} must name exactly the "
                    "coverage judges")
        _int(bonds["bond_price_cents"], "bond_price_cents", 1, 10 ** 18)
        _int(bonds["bond_price_attested_at"], "bond_price_attested_at",
             0, 2 ** 63 - 1)
        _int(bonds["tip_height"], "tip_height", 0, 10 ** 9)
        for field in ("tip_hash", "commitment"):
            value = bonds[field]
            if not isinstance(value, str) or len(value) != 64 \
                    or any(ch not in _HEX for ch in value):
                raise BirthProofRefused(f"verified_bonds {field} must "
                                        "be 64 lower-hex")
        seen = set()
        for judge in cov["judges"]:
            _int(bonds["units"][judge], f"units of {judge!r}", 1, 10 ** 18)
            _int(bonds["bonds_sats"][judge], f"bond of {judge!r}", 1,
                 10 ** 18)
            derived = (bonds["units"][judge] * bonds["bond_price_cents"]
                       // cov["price_cents_per_btc"])
            if bonds["bonds_sats"][judge] != derived:
                raise BirthProofRefused(
                    f"bond of {judge!r} is {bonds['bonds_sats'][judge]} "
                    f"sats, its verified units at the signed prices "
                    f"derive {derived}; denomination is arithmetic, "
                    "not an opinion the signer gets to hold")
            if derived < cov["charge_sats"]:
                raise BirthProofRefused(
                    f"bond of {judge!r} ({derived} sats) is under the "
                    f"{cov['charge_sats']}-sat charge it answers for")
            points = bonds["outpoints"][judge]
            if not isinstance(points, list) or not points:
                raise BirthProofRefused(f"{judge!r} has no bond "
                                        "outpoint; an empty seat "
                                        "signs nothing")
            for point in points:
                if not isinstance(point, list) or len(point) != 2 \
                        or not isinstance(point[0], str) \
                        or len(point[0]) != 64 \
                        or any(ch not in _HEX for ch in point[0]):
                    raise BirthProofRefused("bond outpoint must be "
                                            "[64 lower-hex txid, vout]")
                _int(point[1], "bond outpoint vout", 0, 2 ** 32 - 1)
                if tuple(point) in seen:
                    raise BirthProofRefused(
                        "one bond outpoint answers for two seats; "
                        "one lock, one promise")
                seen.add(tuple(point))
        if bonds["commitment"] != verified_bond_set_commitment(bonds):
            raise BirthProofRefused("verified bond set commitment "
                                    "does not re-derive from the set "
                                    "it claims to commit to")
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
        self.genesis_block = None
        self.genesis_nonce = None

    @property
    def ledger_id(self):
        """Hash of the pinned genesis, or ``None`` undeclared.

        Re-derived, never stored as a claim: a serialized identity
        that does not re-derive from block, keys, depth and nonce
        fails the round trip below."""
        if not self.required:
            return None
        return hashlib.sha256(json.dumps(
            {"domain": GENESIS_DOMAIN,
             "genesis_block": self.genesis_block,
             "verifiers": list(self.verifiers),
             "min_confirmations": self.min_confirmations,
             "genesis_nonce": self.genesis_nonce},
            sort_keys=True, separators=(",", ":"),
            ensure_ascii=True).encode("ascii")).hexdigest()

    def declare(self, verifier_pubkeys, min_confirmations,
                genesis_block=0, genesis_nonce=None):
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
        _int(genesis_block, "genesis_block", 0, 2 ** 63 - 1)
        if genesis_nonce is None:
            genesis_nonce = secrets.token_hex(32)
        if not isinstance(genesis_nonce, str) or len(genesis_nonce) != 64 \
                or any(ch not in _HEX for ch in genesis_nonce):
            raise BirthProofRefused("genesis_nonce must be 64 lower-hex")
        self.required = True
        self.verifiers = sorted(verifier_pubkeys)
        self.min_confirmations = min_confirmations
        self.genesis_block = genesis_block
        self.genesis_nonce = genesis_nonce

    def verify(self, proof, expected):
        """Re-derive and check one certificate against the resolved birth."""
        _validate_fields(proof, signed=True)
        if proof["ledger_id"] != self.ledger_id:
            raise BirthProofRefused(
                f"certificate was signed for ledger "
                f"{proof['ledger_id']}, this ledger's pinned genesis "
                f"is {self.ledger_id}; a lock verified for one ledger "
                "births no supply on another, however many keys they "
                "share")
        if proof["verifier"] not in self.verifiers:
            raise BirthProofRefused(
                f"verifier {proof['verifier']!r} is not pinned at genesis; "
                "a key the presenter brought proves the presenter")
        for field in BOUND_FIELDS:
            if proof[field] != expected[field]:
                raise BirthProofRefused(
                    f"certificate {field} is {proof[field]!r}, the birth "
                    f"being booked is {expected[field]!r}; refused whole")
        cov = proof["coverage"]
        if cov is not None and \
                cov["exposure_sats"] < proof["collateral_sats"]:
            raise BirthProofRefused(
                f"signed coverage exposure {cov['exposure_sats']} sats "
                f"does not reach the signed lock's "
                f"{proof['collateral_sats']} sats; the lock is what a "
                "coalition can take, and a price that prices it "
                "smaller births nothing, whoever signed it")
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
        summary = {k: proof[k] for k in
                   ("kind", "ledger_id", "mint_fee_bps", "outpoint",
                    "collateral_sats", "terms_hash",
                    "confirmations", "verified_at", "verifier",
                    "oracle_set_id", "oracle_epoch")}
        summary["coverage"] = None if cov is None else {
            **cov, "judges": list(cov["judges"])}
        summary["verified_bonds"] = copy.deepcopy(proof["verified_bonds"])
        return summary

    def to_dict(self):
        return {"required": self.required,
                "verifiers": list(self.verifiers),
                "min_confirmations": self.min_confirmations,
                "genesis_block": self.genesis_block,
                "genesis_nonce": self.genesis_nonce,
                "ledger_id": self.ledger_id,
                "label": ("births require a genesis-pinned verifier's "
                          "certificate, re-derived by the engine"
                          if self.required else
                          "undeclared: a lock_proof_id is an opaque "
                          "attestation string, stated, never verified")}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or set(data) != {
                "required", "verifiers", "min_confirmations",
                "genesis_block", "genesis_nonce", "ledger_id", "label"}:
            raise BirthProofRefused("serialized birth-proof regime has "
                                    "wrong shape")
        regime = cls()
        if data["required"] is True:
            regime.declare(data["verifiers"], data["min_confirmations"],
                           genesis_block=data["genesis_block"],
                           genesis_nonce=data["genesis_nonce"])
        elif data["required"] is not False or data["verifiers"] != [] \
                or data["genesis_block"] is not None \
                or data["genesis_nonce"] is not None \
                or data["ledger_id"] is not None \
                or data["min_confirmations"] != MIN_CONFIRMATIONS_FLOOR:
            raise BirthProofRefused("undeclared regime carries keys or a "
                                    "moved floor; refused")
        if regime.to_dict() != data:
            raise BirthProofRefused("birth-proof label does not re-derive")
        return regime

"""Real cryptographic verification of every guard signature in a bundle.

Closes the signature half of gap item 2 in
``AUDIT_REMEDIATION_2026-12-17.md``.  Until this module, the Python
bundle verifiers checked completeness and shape -- 21 subsets x 603
outcomes, 65-byte blobs, unique points, buffered CET bytes -- and the
funding session failed closed without an *injected* cryptographic
verifier nobody had written.  A bundle of hash-shaped garbage passed
every Python check that existed.  This is the missing verifier, for
the construction the repository already chose, not a new scheme:

* a guard signature is an individual-key Schnorr **adaptor**
  signature (musig2 ``AdaptorSignature``, 65 bytes: compressed nonce
  point ``R`` and scalar ``s``) over the **BIP-342 tapscript
  sighash** of the CET under the guarded leaf, encrypted under the
  outcome adaptor point -- Rust ``guarded::sign_guard_adaptor`` /
  ``verify_guard_adaptor``.  It is not a signature over a policy
  statement (that is the guard node's live-act emulation, a different
  object), so what is verified here is exactly what Bitcoin would
  need once the attestation scalar adapts it;
* the leaf is re-derived from the seven pinned guard keys and the two
  party keys (``prototype/guard/taproot_scripts.py``), never taken
  from the bundle, and the prevout script must be the P2TR output
  that leaf tweaks to;
* the sighash is recomputed from the CET bytes themselves
  (BIP-341 ``TapSighash``, script path, ``SIGHASH_DEFAULT``, no
  annex, code-separator position ``0xffffffff``), so a signature
  over another transaction, another outcome, the other form
  (buffered versus unbuffered), another outpoint, amount, leaf or
  locktime does not verify here;
* the adaptor equation is musig2 ``verify_single_adaptor``:
  with ``A = R + T``, ``e = BIP0340/challenge(x(A) || x(P) ||
  sighash)``, check ``s*G == (+-R) + e*P`` where the nonce sign
  follows the parity of ``A``.  Degenerates musig2 tolerates in its
  types are refused outright here -- ``s`` zero or out of range, a
  nonce or adaptor point that is not a compressed curve point,
  ``R + T`` at infinity, a zero challenge -- because a funding gate
  should fail closed on objects an honest signer never produces.

The adaptor point needs its own pin, and this module says so in its
API instead of pretending the equation covers it.  Cryptography
alone proves "this guard signed this CET locked to *this* point";
swapping a whole entry (point plus its five honest signatures)
between two signer subsets, or locking a CET to a point whose scalar
an attacker knows, is invisible to the equation.  So a bundle
verifier here **requires** the announced points -- one per
(subset, outcome), exactly the committed set -- and refuses any
entry whose point is not the announced one.  Producing those
announcements is the FROST v3 wiring that remains (21 subsets, the
v3 outcome message); whoever pins them must pin them from the oracle
announcements, and this module does not claim to have done that.

Oracle discipline: the tests pin bytes printed by the Rust itself
(``satd-vault/examples/guard_crypto_vector.rs`` -- leaf, vault and
escrow scripts, unbuffered and buffered CETs, sighashes, adaptor
points, guard signatures, attestation scalars) and must verify
every Rust signature, adapt it, and pass the repo's BIP-340 verifier.
The Python arithmetic reuses the repo's own: BIP-340 constants and
tagged hashes from ``satd-oracle/bip340.py``, Jacobian public-point
arithmetic from ``frost/outcome_v2.py``.  Fixed-base window tables
for ``G`` and the guard keys are the one addition, because 63,315
signatures at plain double-and-add in pure Python is tens of
minutes; a test locks the tables to the plain multiplication, and
the honest label stays: this is a stdlib reference verifier, not
constant-time, and the Rust gate is the production shape.

Honest limits, named: the unbuffered funding form is refused by
council decision (``funding/UNBUFFERED_DECISION.md``, 2026-12-18 --
it funded on txids nobody could check, and no other subsystem
accepts that vault), so there is no envelope left whose guard
signatures nobody can verify; the generic verifier below still works
for either form *given the CET bytes*, and the buffered form, the
only fundable one, is wired whole (``verify_buffered_bundle_crypto``
and a funding-hook factory).  The parties' plain CET signatures
were not in the bundle format at all (``BundleEntry`` carries
guards only); ``party_signatures.py`` beside this file closed that
half 2026-12-18, leaving its Rust producer and funding hook.
The initial refund is re-derived and signature-checked in funding;
refund updates are live guard acts, and announced-point provenance
is the FROST wiring above.  None of those is papered over here.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent / "satd-oracle", _HERE.parent / "frost",
           _HERE.parent / "guard"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import combined_coverage as cc  # noqa: E402
import outcome_v2 as _ec  # noqa: E402  (Jacobian public arithmetic)
import taproot_scripts  # noqa: E402

__all__ = [
    "GuardCryptoError", "tapscript_sighash", "verify_guard_adaptor",
    "adapt_guard_signature", "BundleCryptoVerifier",
    "sighashes_for_cets", "verify_buffered_bundle_crypto",
    "buffered_funding_verifier",
]

_P, _N, _G = bip340._P, bip340._N, bip340._G

# TX_FORMAT.md D10, declared: the pre-broadcast CLI gate refuses a
# raw transaction past 100,000 bytes, and witness serialization is
# never shorter than the frozen form, so the same cap here refuses
# nothing that could ever broadcast.  The largest fixed-shape honest
# transaction in the design is 236 bytes (five-output CET/refund);
# funding scales at 41 bytes per input, so 100,000 still admits
# about 2,400 inputs -- a 423x margin on the fixed shapes, not a
# guess.  Uncapped was not fast, it was unbounded.
MAX_RAW_TX_BYTES = 100_000
MAX_MONEY_SATS = 21_000_000 * 100_000_000


class GuardCryptoError(ValueError):
    """A guard signature, point or sighash input does not verify."""


# --------------------------------------------------------------- points

def _decode_compressed(raw, what):
    raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise GuardCryptoError(f"{what} is not a compressed curve point")
    point = bip340._lift_x(int.from_bytes(raw[1:], "big"))
    if point is None:
        raise GuardCryptoError(f"{what} is not on the curve")
    if (point[1] & 1) != (raw[0] & 1):
        point = (point[0], _P - point[1])
    return point


def _xonly_point(raw, what):
    raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    if len(raw) != 32:
        raise GuardCryptoError(f"{what} must be a 32-byte x-only key")
    point = bip340._lift_x(int.from_bytes(raw, "big"))
    if point is None:
        raise GuardCryptoError(f"{what} is not a curve point")
    return point


def _negate(point):
    return None if point is None else (point[0], (-point[1]) % _P)


class _FixedBase:
    """8-bit window table for one public base point.

    Public points only (``G``, guard keys); the scalars multiplied
    are published signature scalars and challenges.  Not constant
    time, and never used with a secret.
    """

    def __init__(self, base):
        self._windows = []
        current = _ec._jac_from_affine(base)
        for _ in range(32):
            step = _ec._jac_to_affine(current)
            points, acc = [], _ec._INFINITY
            for _ in range(255):
                acc = _ec._jac_add_affine(acc, step)
                points.append(acc)
            # Batch inversion: one field inverse per window.
            prefix, running = [], 1
            for _, _, z in points:
                running = running * z % _P
                prefix.append(running)
            inverse = pow(running, _P - 2, _P)
            z_inverses = [0] * len(points)
            for i in range(len(points) - 1, -1, -1):
                z_inverses[i] = inverse * (prefix[i - 1] if i else 1) % _P
                inverse = inverse * points[i][2] % _P
            window = [None]
            for (x, y, _), zi in zip(points, z_inverses, strict=True):
                zi_sq = zi * zi % _P
                window.append((x * zi_sq % _P, y * zi_sq % _P * zi % _P))
            self._windows.append(window)
            for _ in range(8):
                current = _ec._jac_double(current)

    def mul(self, scalar):
        scalar %= _N
        result = _ec._INFINITY
        for i, window in enumerate(self._windows):
            digit = (scalar >> (8 * i)) & 0xFF
            if digit:
                result = _ec._jac_add_affine(result, window[digit])
        return result


# ------------------------------------------------------------- sighash

def _parse_tx(raw):
    raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    if len(raw) > MAX_RAW_TX_BYTES:
        raise GuardCryptoError(
            f"raw transaction is {len(raw)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte Phase 1 cap; refused unparsed, "
            "so no sighash is ever computed over a blob the "
            "broadcast gate would refuse")
    at = 0

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(raw):
            raise GuardCryptoError("transaction truncated")
        out, at = raw[at:at + n], at + n
        return out

    def varint():
        first = take(1)[0]
        if first < 0xFD:
            return first
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = int.from_bytes(take(n), "little")
        if value < {2: 0xFD, 4: 0x1_0000, 8: 0x1_0000_0000}[n]:
            raise GuardCryptoError("non-canonical varint; the sighash "
                                   "must commit to one serialization")
        return value

    version = take(4)
    count = varint()
    if count == 0:
        raise GuardCryptoError("no inputs (or a witness marker): CET "
                               "bytes here are non-witness")
    # TX_FORMAT.md D5/D8 residue at this owner: duplicate outpoints,
    # no outputs and over-supply values refuse here, so a guard is
    # never asked to sighash a transaction no block can contain.
    # Coinbase shape and version stay caller policy.
    inputs, seen = [], set()
    for _ in range(count):
        outpoint = take(36)
        if outpoint in seen:
            raise GuardCryptoError("duplicate input outpoint; the "
                                   "same coin cannot be spent twice "
                                   "in one transaction")
        seen.add(outpoint)
        script_sig = take(varint())
        inputs.append((outpoint, script_sig, take(4)))
    outputs, total = [], 0
    for _ in range(varint()):
        value = take(8)
        sats = int.from_bytes(value, "little")
        if sats > MAX_MONEY_SATS:
            raise GuardCryptoError(f"output value {sats} sats is "
                                   "outside the money supply")
        total += sats
        if total > MAX_MONEY_SATS:
            raise GuardCryptoError("outputs exceed the money supply")
        script = take(varint())
        outputs.append((value, script))
    if not outputs:
        raise GuardCryptoError("transaction with no outputs")
    locktime = take(4)
    if at != len(raw):
        raise GuardCryptoError("trailing bytes after the transaction")
    return version, inputs, outputs, locktime


def _compact(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")   # D10: the 8-byte form


def tapscript_sighash(raw, prevouts, input_index, leaf):
    """BIP-341/342 script-path sighash, ``SIGHASH_DEFAULT``, no annex.

    ``prevouts`` is one ``(value_sats, script_pubkey)`` per input, in
    order -- all of them, because the default sighash commits to all
    of them.  Mirrors Rust ``guarded::sighash_v2``; the tests pin it
    to Rust-printed sighashes for both CET forms.
    """
    version, inputs, outputs, locktime = _parse_tx(raw)
    prevouts = list(prevouts)
    if len(prevouts) != len(inputs):
        raise GuardCryptoError("one prevout per input, exactly")
    if not isinstance(input_index, int) or isinstance(input_index, bool) \
            or not 0 <= input_index < len(inputs):
        raise GuardCryptoError("input index out of range")
    for value, script in prevouts:
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 0 <= value <= 21_000_000 * 100_000_000 \
                or not isinstance(script, (bytes, bytearray)):
            raise GuardCryptoError("prevout value or script invalid")
    sha = lambda b: hashlib.sha256(b).digest()  # noqa: E731
    msg = bytearray(b"\x00\x00")               # epoch, SIGHASH_DEFAULT
    msg += version + locktime
    msg += sha(b"".join(i[0] for i in inputs))
    msg += sha(b"".join(v.to_bytes(8, "little") for v, _ in prevouts))
    msg += sha(b"".join(_compact(len(s)) + bytes(s) for _, s in prevouts))
    msg += sha(b"".join(i[2] for i in inputs))
    msg += sha(b"".join(v + _compact(len(s)) + s for v, s in outputs))
    msg += b"\x02"                             # script path, no annex
    msg += input_index.to_bytes(4, "little")
    msg += bip340._tagged_hash(
        "TapLeaf", b"\xc0" + _compact(len(leaf)) + bytes(leaf))
    msg += b"\x00" + b"\xff\xff\xff\xff"       # key version, no OP_CODESEPARATOR
    return bip340._tagged_hash("TapSighash", bytes(msg))


# ---------------------------------------------------- adaptor equation

def _check_adaptor(pubkey_xonly, signature, sighash,
                   adaptor_point, mul_g, mul_pubkey):
    signature = bytes(signature) if isinstance(
        signature, (bytes, bytearray)) else b""
    if len(signature) != 65:
        raise GuardCryptoError("guard signature must be the 65-byte "
                               "musig2 adaptor encoding")
    if not isinstance(sighash, (bytes, bytearray)) or len(sighash) != 32:
        raise GuardCryptoError("sighash must be 32 bytes")
    nonce = _decode_compressed(signature[:33], "signature nonce point")
    s = int.from_bytes(signature[33:], "big")
    if not 1 <= s < _N:
        raise GuardCryptoError("signature scalar out of range")
    adapted = _ec._jac_to_affine(_ec._jac_add_affine(
        _ec._jac_from_affine(nonce), adaptor_point))
    if adapted is None:
        raise GuardCryptoError("nonce plus adaptor point is infinity")
    e = int.from_bytes(bip340._tagged_hash(
        "BIP0340/challenge",
        adapted[0].to_bytes(32, "big") + bytes(pubkey_xonly)
        + bytes(sighash)), "big") % _N
    if e == 0:
        raise GuardCryptoError("zero challenge")
    effective = nonce if adapted[1] % 2 == 0 else _negate(nonce)
    right = _ec._jac_add_affine(mul_pubkey(e), effective)
    if not _jac_equal(mul_g(s), right):
        raise GuardCryptoError("guard adaptor signature does not verify")


def _jac_equal(left, right):
    """Jacobian equality by cross-multiplication, no field inverse."""
    x1, y1, z1 = left
    x2, y2, z2 = right
    if z1 == 0 or z2 == 0:
        return z1 == 0 and z2 == 0
    z1_sq, z2_sq = z1 * z1 % _P, z2 * z2 % _P
    return (x1 * z2_sq % _P == x2 * z1_sq % _P
            and y1 * z2_sq % _P * z2 % _P == y2 * z1_sq % _P * z1 % _P)


def verify_guard_adaptor(guard_xonly, signature, sighash, adaptor_point):
    """One signature, Rust ``verify_guard_adaptor`` semantics.

    Raises :class:`GuardCryptoError` on anything that does not
    verify; returns ``True`` only on a real signature by that guard
    key over that sighash locked to that point.
    """
    pubkey = _xonly_point(guard_xonly, "guard key")
    point = _decode_compressed(adaptor_point, "adaptor point")
    _check_adaptor(
        bytes(guard_xonly), signature, sighash, point,
        lambda k: _ec._jac_from_affine(_ec._jac_mul(k, _G)),
        lambda k: _ec._jac_from_affine(_ec._jac_mul(k, pubkey)))
    return True


def adapt_guard_signature(signature, attestation_scalar):
    """Adapt a verified guard signature into the plain BIP-340 bytes.

    For tests and keepers, mirroring Rust ``adapt_guard``: the
    adapted nonce is ``R + t*G`` and the scalar picks up ``t`` with
    the adapted nonce's parity.  Verification is the caller's job
    first; this only refuses malformed inputs.
    """
    signature = bytes(signature)
    if len(signature) != 65:
        raise GuardCryptoError("guard signature must be 65 bytes")
    nonce = _decode_compressed(signature[:33], "signature nonce point")
    s = int.from_bytes(signature[33:], "big")
    t = int.from_bytes(bytes(attestation_scalar), "big") \
        if isinstance(attestation_scalar, (bytes, bytearray)) \
        and len(attestation_scalar) == 32 else 0
    if not 1 <= s < _N or not 1 <= t < _N:
        raise GuardCryptoError("signature or attestation scalar out of range")
    adapted = _ec._jac_to_affine(_ec._jac_add_affine(
        _ec._jac_from_affine(_ec._jac_mul(t, _G)), nonce))
    if adapted is None:
        raise GuardCryptoError("adapted nonce is infinity")
    scalar = (s + t) % _N if adapted[1] % 2 == 0 else (s - t) % _N
    return adapted[0].to_bytes(32, "big") + scalar.to_bytes(32, "big")


# -------------------------------------------------------- whole bundle

def sighashes_for_cets(cet_txs, prevout_sats, prevout_script, leaf):
    """One sighash per outcome index 0..602, from the CET bytes.

    The CET set must be exactly the 603 outcomes; whether the bytes
    are the *right* CETs is the form verifier's job
    (``buffered_coverage`` for the buffered form) and must run first.
    """
    by_index = {}
    for item in cet_txs:
        try:
            index, raw = item
        except (TypeError, ValueError):
            raise GuardCryptoError("CETs must be (outcome_index, raw) pairs")
        if index in by_index:
            raise GuardCryptoError(f"duplicate CET for outcome {index}")
        by_index[index] = raw
    wanted = {o.index for o in cc.outcomes()}
    if set(by_index) != wanted:
        raise GuardCryptoError(
            f"CET indices are not exactly the 603 outcomes "
            f"({len(wanted - set(by_index))} missing, "
            f"{len(set(by_index) - wanted)} extra)")
    return {i: tapscript_sighash(raw, [(prevout_sats, prevout_script)],
                                  0, leaf)
            for i, raw in by_index.items()}


class BundleCryptoVerifier:
    """Every guard signature of one vault's bundle, fail closed.

    Pinned at construction: the seven guard x-only keys (in leaf
    order), one sighash per outcome, and the announced adaptor point
    per (subset, outcome) -- exactly the committed 21 x 603 set, all
    distinct.  Nothing the bundle carries can widen any of the three.
    """

    def __init__(self, guard_xonly, sighash_by_outcome, announced_points):
        keys = [bytes(k) if isinstance(k, (bytes, bytearray)) else b""
                for k in guard_xonly]
        if len(keys) != cc.GUARD_COUNT or len(set(keys)) != len(keys):
            raise GuardCryptoError("seven distinct guard keys, in leaf order")
        self._keys = {i + 1: k for i, k in enumerate(keys)}
        self._points = {i: _xonly_point(k, f"guard key {i}")
                        for i, k in self._keys.items()}
        self._sighashes = dict(sighash_by_outcome)
        if set(self._sighashes) != {o.index for o in cc.outcomes()} or any(
                not isinstance(v, (bytes, bytearray)) or len(v) != 32
                for v in self._sighashes.values()):
            raise GuardCryptoError("one 32-byte sighash per outcome, exactly")
        announced = {}
        for (subset, index), point in dict(announced_points).items():
            announced[(tuple(subset), index)] = bytes(point) if isinstance(
                point, (bytes, bytearray)) else b""
        if set(announced) != set(cc.expected_entries()):
            raise GuardCryptoError(
                "announced points are not exactly the committed "
                "21 x 603 set; a partial announcement pins nothing")
        if len(set(announced.values())) != len(announced) or any(
                len(p) != 33 or p[0] not in (2, 3)
                for p in announced.values()):
            raise GuardCryptoError("announced points must be distinct "
                                   "compressed points")
        self._announced = announced
        self._tables = {}

    def _table(self, name, point):
        if name not in self._tables:
            self._tables[name] = _FixedBase(point)
        return self._tables[name]

    def verify_entry(self, entry):
        """The five signatures of one entry, or :class:`GuardCryptoError`."""
        key = (tuple(entry.subset), entry.outcome_index)
        announced = self._announced.get(key)
        if announced is None:
            raise GuardCryptoError(f"{key}: not a committed entry")
        if not isinstance(entry.adaptor_point, (bytes, bytearray)) \
                or bytes(entry.adaptor_point) != announced:
            raise GuardCryptoError(
                f"{key}: adaptor point is not the announced one; a "
                "signature locked to an unannounced point settles "
                "whenever that point's scalar appears, whoever holds it")
        guards = tuple(entry.guard_ids)
        if len(guards) != cc.GUARDS_PER_POINT \
                or len(set(guards)) != len(guards) \
                or any(not isinstance(g, int) or isinstance(g, bool)
                       or g not in self._keys for g in guards) \
                or len(entry.guard_signatures) != len(guards):
            raise GuardCryptoError(f"{key}: five distinct pinned guards, "
                                   "one signature each")
        point = _decode_compressed(announced, "announced adaptor point")
        sighash = self._sighashes[entry.outcome_index]
        mul_g = self._table("G", _G).mul
        for guard, signature in zip(guards, entry.guard_signatures, strict=True):
            try:
                _check_adaptor(self._keys[guard],
                               signature, sighash, point, mul_g,
                               self._table(guard, self._points[guard]).mul)
            except GuardCryptoError as exc:
                raise GuardCryptoError(f"{key} guard {guard}: {exc}") from exc
        return True

    def verify_entries(self, entries):
        """Completeness first (imported), then every signature.  No sampling."""
        entries = list(entries)
        summary = cc.verify_bundle(entries)
        for entry in entries:
            self.verify_entry(entry)
        summary["guard_signatures_verified"] = (
            len(entries) * cc.GUARDS_PER_POINT)
        summary["announced_points_pinned"] = len(self._announced)
        return summary


def _guarded_leaf_and_script(guard_xonly, user_pubkey, hp_pubkey):
    try:
        leaf = taproot_scripts.guarded_leaf(
            tuple(guard_xonly), bytes(user_pubkey), bytes(hp_pubkey))
        script = taproot_scripts.vault_script(
            tuple(guard_xonly), bytes(user_pubkey), bytes(hp_pubkey))
    except Exception as exc:
        raise GuardCryptoError(f"guarded leaf cannot be re-derived: {exc}")
    return leaf, script


def verify_buffered_bundle_crypto(
        entries, terms, scripts, cet_fee_sats, funding_txid_hex,
        funding_vout, cet_txs, *, guard_xonly, user_pubkey, hp_pubkey,
        announced_points, vault_script=None):
    """The buffered bundle whole: form, leaf, and every signature.

    ``buffered_coverage.verify_buffered_bundle`` runs first and
    unchanged (21 x 603 completeness, CET bytes re-derived from the
    terms); then the leaf and vault script are re-derived from the
    pinned keys -- a supplied ``vault_script`` that is not that output
    is refused, which is also the funding builder's "supplied, not
    proved" script gap closed for callers who pass it -- and every
    guard signature is verified over its CET's real sighash.
    """
    cet_txs = list(cet_txs)
    summary = bc.verify_buffered_bundle(
        list(entries), terms, scripts, cet_fee_sats, funding_txid_hex,
        funding_vout, cet_txs)
    leaf, script = _guarded_leaf_and_script(guard_xonly, user_pubkey,
                                            hp_pubkey)
    if vault_script is not None and bytes(vault_script) != script:
        raise GuardCryptoError(
            "the funded vault script is not the guarded leaf output "
            "of the pinned keys; signatures under another leaf spend "
            "another vault")
    verifier = BundleCryptoVerifier(
        guard_xonly,
        sighashes_for_cets(cet_txs, terms.total_sats, script, leaf),
        announced_points)
    summary.update(verifier.verify_entries(entries))
    summary["vault_script"] = script.hex()
    return summary


def buffered_funding_verifier(
        terms, scripts, cet_fee_sats, funding_txid_hex, funding_vout,
        *, guard_xonly, user_pubkey, hp_pubkey, announced_points,
        vault_script=None):
    """The real ``guard_signature_verifier`` for ``FundingSession``.

    The hook the funding builder failed closed without.  It pins the
    expected CET bytes at construction and refuses an envelope whose
    CETs or outpoint are not exactly those, so it cannot be borrowed
    to bless a different vault's bundle; per entry it runs the same
    equation as :class:`BundleCryptoVerifier`.  Returns ``False``
    rather than raising, which is the hook's contract -- the session
    names the entry that failed.
    """
    expected = {c.outcome_index: c.raw for c in bc.expected_cets(
        terms, scripts, cet_fee_sats, funding_txid_hex, funding_vout)}
    leaf, script = _guarded_leaf_and_script(guard_xonly, user_pubkey,
                                            hp_pubkey)
    if vault_script is not None and bytes(vault_script) != script:
        raise GuardCryptoError("the funded vault script is not the "
                               "guarded leaf output of the pinned keys")
    verifier = BundleCryptoVerifier(
        guard_xonly,
        sighashes_for_cets(sorted(expected.items()), terms.total_sats,
                           script, leaf),
        announced_points)
    checked = {}

    def hook(entry, envelope):
        try:
            if checked.get("envelope") is not envelope:
                submitted = {}
                for index, raw in envelope.cet_txs:
                    if index in submitted:
                        return False
                    submitted[index] = bytes(raw)
                if submitted != expected \
                        or envelope.funding_txid_hex.lower() \
                        != funding_txid_hex.lower() \
                        or envelope.funding_vout != funding_vout:
                    return False
                checked["envelope"] = envelope  # identity, held
            return verifier.verify_entry(entry)
        except Exception:
            return False

    return hook

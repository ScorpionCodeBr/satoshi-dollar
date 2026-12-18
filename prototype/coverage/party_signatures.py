"""The parties' plain CET signatures: format and real verification.

Closes the party half of gap items 2/4 in
``AUDIT_REMEDIATION_2026-12-17.md`` ("party (U+HP) signatures absent
from the bundle format").  Until this module a bundle could pass
every Python check that existed -- completeness, buffered CET bytes,
every guard adaptor signature -- while carrying no user or hedge
provider signature at all.  That bundle settles nothing: the single
vault leaf is ``>=5 guards VERIFY <U> CHECKSIGVERIFY <HP> CHECKSIG``
(Rust ``guarded::guarded_leaf``), so funding it would lock the vault
behind signatures nobody had collected, and the refund was the only
exit left.  Shape-checking the guards was never the whole bundle.

The construction is the repository's, not a new scheme, and the
distinction from the guards is the design's own: at setup the user
and the HP **plain-sign** every CET and each guard adaptor-signs it
under that outcome's oracle point (``guarded.rs`` module doc,
``GUARDED_VAULT.md`` step 3; Rust ``sign_plain`` is musig2
``sign_solo``, a plain BIP-340 signature).  A party signature here is
therefore 64 bytes, ``SIGHASH_DEFAULT``, over the **BIP-342
tapscript sighash** of the CET under the guarded leaf -- the same
sighash ``guard_crypto.py`` recomputes from the CET bytes, imported,
not reimplemented.  Plain is safe here for the reason the design
states: publication hands the colluding pair its own signatures
back, and no CET moves until an attestation scalar completes five
guard adaptor signatures.  Encrypting the parties too would add an
adaptor point per party per subset and remove no attack.

One pair of signatures per **distinct transaction**, keyed by txid,
never per bundle entry and never per outcome:

* a plain signature over a sighash names no oracle subset, so the
  12,663 adaptor entries share the parties' signatures exactly as
  they share the transactions.  Carrying 2 x 12,663 copies would
  invite the copies to disagree;
* outcomes are not transactions.  The **buffered** form has 603
  outcomes over **602** distinct CETs (tail-high pays the 8.0x
  step, outcomes 601/602; tail-low subordinates the buffer and
  equals nothing else), and the **unbuffered** form 603 over **601**
  (both tails pay the grid ends, 0/1 and 601/602) -- both counts
  true, per form, enforced here with the exact shared-outcome
  groups, so a collapsed or mis-mapped CET set is refused rather
  than signed smaller.  Two outcomes that are one transaction have
  one sighash and correctly one signature pair; that is not an
  ambiguity a format can or should pretend away, and a per-outcome
  format would only let the two copies diverge.

Binding, stated exactly.  The cryptography is the security: the
tapscript sighash commits to the funding outpoint, the prevout
amount and script, the leaf (seven guard keys and both party keys),
every output and the locktime, so a signature from another vault,
other terms, the other form, another outpoint, fee, amount or leaf
does not verify against this vault's CETs.  The bundle additionally
carries a context digest over the form, leaf, vault script, prevout
amount and the 603 (outcome, CET bytes) pairs, checked against the
re-derived set before any equation runs.  That digest authenticates
nothing by itself -- anyone can recompute it -- it makes a spliced
or stale party set fail by name instead of as 1,204 opaque equation
failures, and it gives the funding envelope one digest to commit.

What is refused, beyond a signature that does not verify: a missing,
extra or duplicated transaction; a signature swapped between
transactions or between the parties; the wrong key; an empty or
truncated signature; a 65-byte sighash-type signature (the leaf's
``CHECKSIG`` would accept ``SIGHASH_NONE`` or ``SINGLE`` from a
party, and a ``NONE`` pre-signature is reusable over outputs nobody
committed to -- ``SIGHASH_DEFAULT`` is 64 bytes and only 64 bytes
pass); a reused signature nonce ``r`` by one party across distinct
CETs, which is a producer bug that leaks that party's secret from
two published signatures and must be caught before funding, not
after; party keys that share an x-coordinate (the Rust terms rule:
one secret would control both halves of the 2-of-2); keys that are
not the two keys at the end of the leaf; and, in the buffered
wrapper, a party key that is also a guard key.

Oracle discipline: the tests pin Rust-printed bytes -- the leaf,
both forms' CETs and sighashes from ``guard_crypto_vector.rs``, the
adapted plain signatures the Rust produced over those sighashes,
the official BIP-340 test vector 0, and Rust ``sign_plain`` user/HP
signatures over the same fixture -- so the equation verified here is
BIP-340 over the Rust sighash, not a Python signer grading itself.
The test-only signer builds the honest 602-transaction set and the
attacks; it is never the evidence for the equation.  Arithmetic
reuses the repo's: BIP-340 constants and tagged hashes, Jacobian
public-point arithmetic, and ``guard_crypto``'s fixed-base tables
(public points only, locked to plain multiplication by its tests).
Stdlib reference verifier, not constant-time; it handles no secret.

Honest limits, named: this is the format and the verifier, not the
producer (the Rust bundle builder signing 2 x 602, and its
transport, remain), and not the funding hook -- the funding
envelope has no party-signature field and its digest does not commit
one, which is ``prototype/funding`` work; what that front needs is
here (``verify_buffered_bundle_with_parties``,
``party_signatures_digest``).  The unbuffered envelope still carries
txids only, so nobody can verify party (or guard) signatures from
that envelope; the generic verifier below covers either form *given
the CET bytes*.  CETs only: the refund's plain party and guard
signatures and the cooperative roll are not in this format.  The
parties' signatures over the funding terms hash are a different
object again and prove nothing about any CET.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent / "satd-oracle", _HERE.parent / "frost",
           _HERE.parent / "guard"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import combined_coverage as cc  # noqa: E402
import guard_crypto as gc  # noqa: E402
import outcome_v2 as _ec  # noqa: E402  (Jacobian public arithmetic)
import taproot_scripts  # noqa: E402

__all__ = [
    "PartySignatureError", "PartyCetSignatures", "PartySignatureBundle",
    "DISTINCT_CETS_BY_FORM", "SHARED_OUTCOMES_BY_FORM",
    "party_context_digest", "verify_plain_signature",
    "verify_party_signatures", "verify_buffered_party_signatures",
    "verify_buffered_bundle_with_parties", "encode_party_signatures",
    "decode_party_signatures", "party_signatures_digest",
]

_P, _N, _G = bip340._P, bip340._N, bip340._G

# Per form, never one number for both: buffered tail-low subordinates
# the buffer (buffered.rs), unbuffered tails pay the grid ends
# (guarded.rs).  The shared groups are outcomes that are literally
# one transaction; any other collision pattern is a collapsed vault
# or a mis-mapped set, not a form this verifier blesses.
DISTINCT_CETS_BY_FORM = {"buffered": bc.DISTINCT_BUFFERED_CETS,
                         "unbuffered": len(cc.grid_bps())}
SHARED_OUTCOMES_BY_FORM = {"buffered": ((601, 602),),
                           "unbuffered": ((0, 1), (601, 602))}
_FORM_BYTE = {"buffered": 1, "unbuffered": 2}
_MAGIC = b"SATD-PARTY-CET-SIGS-v1\x00"
_PARTIES = ("user", "hp")


class PartySignatureError(ValueError):
    """A party signature set is not the whole committed set; do not fund."""


@dataclass(frozen=True)
class PartyCetSignatures:
    """Both parties' plain signatures over one distinct CET."""
    txid_hex: str            # lowercase display txid of the CET
    user_signature: bytes    # 64-byte BIP-340, SIGHASH_DEFAULT
    hp_signature: bytes


@dataclass(frozen=True)
class PartySignatureBundle:
    """One vault's party signatures, bound to its exact CET set."""
    form: str                # "buffered" | "unbuffered"
    context_digest: bytes    # party_context_digest of the signed set
    signatures: tuple        # PartyCetSignatures, one per distinct CET


# ------------------------------------------------------------- helpers

def _txid(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def _cets_by_index(cet_txs):
    by_index = {}
    for item in cet_txs:
        try:
            index, raw = item
        except (TypeError, ValueError):
            raise PartySignatureError(
                "CETs must be (outcome_index, raw_bytes) pairs")
        if not isinstance(index, int) or isinstance(index, bool) \
                or not isinstance(raw, (bytes, bytearray)):
            raise PartySignatureError("CET index or bytes malformed")
        if index in by_index:
            raise PartySignatureError(f"duplicate CET for outcome {index}")
        by_index[index] = bytes(raw)
    wanted = {o.index for o in cc.outcomes()}
    if set(by_index) != wanted:
        raise PartySignatureError(
            f"CET indices are not exactly the 603 outcomes "
            f"({len(wanted - set(by_index))} missing, "
            f"{len(set(by_index) - wanted)} extra)")
    return by_index


def _form(form):
    if form not in DISTINCT_CETS_BY_FORM:
        raise PartySignatureError(
            f"form must be one of {sorted(DISTINCT_CETS_BY_FORM)}, "
            f"not {form!r}; the counts differ per form and neither "
            "is a default")
    return form


def party_context_digest(form, cet_txs, prevout_sats, vault_script, leaf):
    """Digest of exactly what the parties signed, outcome mapping included.

    Form, leaf, vault script, prevout amount and every
    (outcome index, CET bytes) pair.  The CET bytes already carry the
    funding outpoint, the terms' splits and the declared fee, so a
    set signed for another vault, terms, fee or outpoint has another
    digest.  A label checked against the re-derived set, never a
    substitute for the equations -- see the module docstring.
    """
    _form(form)
    if not isinstance(prevout_sats, int) or isinstance(prevout_sats, bool) \
            or not 0 < prevout_sats <= 21_000_000 * 100_000_000:
        raise PartySignatureError("prevout amount invalid")
    h = hashlib.sha256(b"SATD-PARTY-CET-CONTEXT-v1\x00")
    h.update(bytes([_FORM_BYTE[form]]))
    for blob in (bytes(leaf), bytes(vault_script)):
        h.update(len(blob).to_bytes(4, "big")); h.update(blob)
    h.update(prevout_sats.to_bytes(8, "big"))
    for index, raw in sorted(_cets_by_index(cet_txs).items()):
        h.update(index.to_bytes(4, "big"))
        h.update(len(raw).to_bytes(4, "big")); h.update(raw)
    return h.digest()


def _party_xonly(pubkey, name):
    raw = bytes(pubkey) if isinstance(pubkey, (bytes, bytearray)) else b""
    if len(raw) != 33 or raw[0] not in (2, 3) \
            or bip340._lift_x(int.from_bytes(raw[1:], "big")) is None:
        raise PartySignatureError(
            f"{name} pubkey is not a compressed secp256k1 point")
    return raw[1:]


# ------------------------------------------------------- BIP-340 plain

@lru_cache(maxsize=16)
def _table(xonly):
    """Fixed-base table for one public key (``None`` is the generator)."""
    if xonly is None:
        return gc._FixedBase(_G)
    return gc._FixedBase(bip340._lift_x(int.from_bytes(xonly, "big")))


def verify_plain_signature(xonly, sighash, signature):
    """BIP-340 verification, exactly, or :class:`PartySignatureError`.

    64 bytes only: a 65th byte is a sighash type, and the only types
    it could name are ones a pre-signed bundle must never carry
    (module docstring).  Bounds are BIP-340's own (``r < p``,
    ``s < n``, ``R = s*G - e*P`` neither infinity nor odd-y, and
    ``x(R) == r``), not tightened inventions.
    """
    key = bytes(xonly) if isinstance(xonly, (bytes, bytearray)) else b""
    if len(key) != 32 or bip340._lift_x(int.from_bytes(key, "big")) is None:
        raise PartySignatureError("key is not a 32-byte x-only curve point")
    if not isinstance(sighash, (bytes, bytearray)) or len(sighash) != 32:
        raise PartySignatureError("sighash must be 32 bytes")
    sig = bytes(signature) if isinstance(
        signature, (bytes, bytearray)) else b""
    if len(sig) != 64:
        raise PartySignatureError(
            "party signature must be 64-byte BIP-340 SIGHASH_DEFAULT; "
            "empty, truncated and 65-byte sighash-type signatures "
            "(NONE/SINGLE are reusable over uncommitted outputs) "
            "are refused, not interpreted")
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _P or s >= _N:
        raise PartySignatureError("signature r or s out of range")
    e = int.from_bytes(bip340._tagged_hash(
        "BIP0340/challenge", sig[:32] + key + bytes(sighash)), "big") % _N
    x, y, z = _table(key).mul(e)
    point = _ec._jac_to_affine(_ec._jac_add(
        _table(None).mul(s), (x, (-y) % _P, z)))
    if point is None or point[1] % 2 or point[0] != r:
        raise PartySignatureError("plain signature does not verify")
    return True


# --------------------------------------------------------- whole set

def _checked_entries(bundle):
    """Shape of a party set, before any equation: form, txids, nonces."""
    if bundle is None:
        raise PartySignatureError(
            "no party signatures at all; the leaf needs the user and "
            "the HP on every CET, and a bundle without them settles "
            "nothing")
    _form(bundle.form)
    if not isinstance(bundle.context_digest, (bytes, bytearray)) \
            or len(bundle.context_digest) != 32:
        raise PartySignatureError("context digest must be 32 bytes")
    entries = {}
    for entry in bundle.signatures:
        txid = entry.txid_hex
        if not isinstance(txid, str) or len(txid) != 64 \
                or txid != txid.lower() \
                or any(c not in "0123456789abcdef" for c in txid):
            raise PartySignatureError(
                "CET txid must be 64 lowercase hex characters; case "
                "variants are how a duplicate hides")
        if txid in entries:
            raise PartySignatureError(f"duplicate party signatures for {txid}")
        for name in _PARTIES:
            sig = getattr(entry, f"{name}_signature")
            if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
                raise PartySignatureError(
                    f"{txid}: {name} signature must be 64-byte "
                    "SIGHASH_DEFAULT, present and whole")
        entries[txid] = entry
    # A repeated r by one party over distinct CETs leaks that secret
    # from the published pair, however valid both equations are.
    for name in _PARTIES:
        seen = {}
        for txid, entry in entries.items():
            r = bytes(getattr(entry, f"{name}_signature"))[:32]
            if r in seen:
                raise PartySignatureError(
                    f"{name} signature nonce reused over CETs "
                    f"{seen[r]} and {txid}; two such signatures "
                    "publish the party's secret")
            seen[r] = txid
    return entries


def verify_party_signatures(bundle, cet_txs, *, prevout_sats, vault_script,
                            leaf, user_pubkey, hp_pubkey):
    """Every party signature of one vault, fail closed.  Returns a summary.

    Either form, *given the 603 CET bytes*: whether those bytes are
    the right CETs is the form verifier's job
    (``buffered_coverage`` for the buffered form, run first by the
    wrapper below; the unbuffered form has no Python byte verifier
    yet, which is named, not hidden), and whether the leaf tweaks to
    ``vault_script`` is the caller's pin outside that wrapper.  What
    this function itself proves is that the two keys at the end of
    this leaf plain-signed every distinct one of these transactions,
    over its real tapscript sighash, and nothing is missing, extra,
    swapped or nonce-reused.  Verification order is sorted txid, so
    a failure names the same transaction on every run.
    """
    entries = _checked_entries(bundle)
    cet_txs = list(cet_txs)
    by_index = _cets_by_index(cet_txs)
    if bytes(bundle.context_digest) != party_context_digest(
            bundle.form, cet_txs, prevout_sats, vault_script, leaf):
        raise PartySignatureError(
            "party signatures were collected for another CET set "
            "(form, leaf, vault, amount, outpoint, terms or fee); "
            "a spliced or stale set is refused by name")
    keys = {name: _party_xonly(pk, name) for name, pk in
            (("user", user_pubkey), ("hp", hp_pubkey))}
    if keys["user"] == keys["hp"]:
        raise PartySignatureError(
            "user and HP keys share an x-coordinate (identical or a "
            "negation pair); one secret controls both halves of the "
            "2-of-2, the Rust terms rule")
    if bytes(leaf)[-68:] != (b"\x20" + keys["user"] + b"\xad\x20"
                             + keys["hp"] + b"\xac"):
        raise PartySignatureError(
            "the leaf does not end <U> CHECKSIGVERIFY <HP> CHECKSIG "
            "with these keys; signatures by other keys spend "
            "another leaf")
    outcomes_by_txid = {}
    for index, raw in sorted(by_index.items()):
        outcomes_by_txid.setdefault(_txid(raw), []).append(index)
    shared = tuple(sorted(tuple(v) for v in outcomes_by_txid.values()
                          if len(v) > 1))
    if len(outcomes_by_txid) != DISTINCT_CETS_BY_FORM[bundle.form] \
            or shared != SHARED_OUTCOMES_BY_FORM[bundle.form]:
        raise PartySignatureError(
            f"{bundle.form} CETs are {len(outcomes_by_txid)} distinct "
            f"transactions sharing outcomes {shared}, not "
            f"{DISTINCT_CETS_BY_FORM[bundle.form]} sharing "
            f"{SHARED_OUTCOMES_BY_FORM[bundle.form]}; a collapsed or "
            "mis-mapped set is refused, not signed smaller")
    missing = sorted(set(outcomes_by_txid) - set(entries))
    extra = sorted(set(entries) - set(outcomes_by_txid))
    if missing or extra:
        raise PartySignatureError(
            f"party signatures are not exactly the distinct CETs: "
            f"{len(missing)} missing"
            + (f" (first {missing[0]}, outcomes "
               f"{outcomes_by_txid[missing[0]]})" if missing else "")
            + f", {len(extra)} extra"
            + (f" (first {extra[0]})" if extra else "")
            + "; a vault funded without both parties on every CET "
            "strands the prices the missing transaction covered")
    sighashes = gc.sighashes_for_cets(cet_txs, prevout_sats,
                                      vault_script, leaf)
    for txid in sorted(entries):
        # Shared outcomes are one transaction, so one sighash; the
        # assertion is checked, not assumed.
        hashes = {sighashes[i] for i in outcomes_by_txid[txid]}
        if len(hashes) != 1:
            raise PartySignatureError(
                f"{txid}: outcomes {outcomes_by_txid[txid]} share a "
                "txid but not a sighash, which no serialization does")
        sighash = hashes.pop()
        for name in _PARTIES:
            try:
                verify_plain_signature(
                    keys[name], sighash,
                    getattr(entries[txid], f"{name}_signature"))
            except PartySignatureError as exc:
                raise PartySignatureError(
                    f"{txid} (outcomes {outcomes_by_txid[txid]}) "
                    f"{name}: {exc}") from exc
    return {
        "party_form": bundle.form,
        "party_distinct_cet_transactions": len(entries),
        "party_signatures_verified": 2 * len(entries),
        "party_shared_outcomes": shared,
        "party_txid_by_outcome": {i: _txid(raw)
                                  for i, raw in by_index.items()},
        "party_context_digest": bytes(bundle.context_digest).hex(),
    }


def verify_buffered_party_signatures(
        bundle, terms, scripts, cet_fee_sats, funding_txid_hex,
        funding_vout, cet_txs, *, guard_xonly, user_pubkey, hp_pubkey,
        vault_script=None):
    """The buffered party set whole: form first, then every signature.

    ``buffered_coverage.verify_buffered_cets`` re-derives the 603
    CETs from the terms (602 distinct as an admissibility gate), the
    leaf and vault script are re-derived from the pinned keys -- a
    supplied ``vault_script`` that is not that output is refused --
    and only then do the equations run, so the signatures are proved
    over this vault's transactions and not over bytes a submitter
    chose.
    """
    _checked_entries(bundle)     # None and shape, before the form work
    if bundle.form != "buffered":
        raise PartySignatureError(
            f"a {bundle.form!r} party set under the buffered "
            "verifier; the forms have different transactions, "
            "amounts and counts")
    cet_txs = list(cet_txs)
    summary = bc.verify_buffered_cets(
        terms, scripts, cet_fee_sats, funding_txid_hex, funding_vout,
        cet_txs)
    guards = tuple(bytes(k) if isinstance(k, (bytes, bytearray)) else b""
                   for k in guard_xonly)
    for name, pk in (("user", user_pubkey), ("hp", hp_pubkey)):
        if _party_xonly(pk, name) in guards:
            raise PartySignatureError(
                f"the {name} key is also a guard key; one secret "
                "holding a party half and a guard share collapses "
                "the independence the leaf declares")
    try:
        leaf = taproot_scripts.guarded_leaf(
            guards, bytes(user_pubkey), bytes(hp_pubkey))
        script = taproot_scripts.vault_script(
            guards, bytes(user_pubkey), bytes(hp_pubkey))
    except Exception as exc:
        raise PartySignatureError(
            f"guarded leaf cannot be re-derived: {exc}") from exc
    if vault_script is not None and bytes(vault_script) != script:
        raise PartySignatureError(
            "the funded vault script is not the guarded leaf output "
            "of the pinned keys; signatures under another leaf spend "
            "another vault")
    summary.update(verify_party_signatures(
        bundle, cet_txs, prevout_sats=terms.total_sats,
        vault_script=script, leaf=leaf, user_pubkey=user_pubkey,
        hp_pubkey=hp_pubkey))
    return summary


def verify_buffered_bundle_with_parties(
        entries, party_bundle, terms, scripts, cet_fee_sats,
        funding_txid_hex, funding_vout, cet_txs, *, guard_xonly,
        user_pubkey, hp_pubkey, announced_points, vault_script=None):
    """The whole buffered bundle: parties, then every guard signature.

    The composition a funding gate should call, in this order so a
    bundle with no party signatures -- the defect that existed --
    is refused before 63,315 guard equations run.  Guard
    verification is ``guard_crypto.verify_buffered_bundle_crypto``
    unchanged, announced points pinned; nothing here weakens it.
    """
    cet_txs = list(cet_txs)
    summary = verify_buffered_party_signatures(
        party_bundle, terms, scripts, cet_fee_sats, funding_txid_hex,
        funding_vout, cet_txs, guard_xonly=guard_xonly,
        user_pubkey=user_pubkey, hp_pubkey=hp_pubkey,
        vault_script=vault_script)
    summary.update(gc.verify_buffered_bundle_crypto(
        entries, terms, scripts, cet_fee_sats, funding_txid_hex,
        funding_vout, cet_txs, guard_xonly=guard_xonly,
        user_pubkey=user_pubkey, hp_pubkey=hp_pubkey,
        announced_points=announced_points, vault_script=vault_script))
    summary["party_signatures_digest"] = \
        party_signatures_digest(party_bundle).hex()
    return summary


# ------------------------------------------------------------ wire form

def encode_party_signatures(bundle):
    """Canonical bytes: magic, form, context, count, sorted entries.

    One encoding per set -- entries sorted by txid, the form's exact
    count required -- so a digest over these bytes commits the set
    and two encodings of one bundle cannot disagree.  Shape only;
    encoding an unverified set proves nothing, and a caller digests
    what it verified.
    """
    entries = _checked_entries(bundle)
    if len(entries) != DISTINCT_CETS_BY_FORM[bundle.form]:
        raise PartySignatureError(
            f"{bundle.form} party set has {len(entries)} transactions, "
            f"not {DISTINCT_CETS_BY_FORM[bundle.form]}; a partial set "
            "has no wire form")
    out = bytearray(_MAGIC)
    out += bytes([_FORM_BYTE[bundle.form]])
    out += bytes(bundle.context_digest)
    out += len(entries).to_bytes(4, "big")
    for txid in sorted(entries):
        out += bytes.fromhex(txid)
        out += bytes(entries[txid].user_signature)
        out += bytes(entries[txid].hp_signature)
    return bytes(out)


def decode_party_signatures(raw):
    """The exact inverse, strict: no trailing, unsorted or short sets."""
    raw = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    head = len(_MAGIC) + 1 + 32 + 4
    if len(raw) < head or not raw.startswith(_MAGIC):
        raise PartySignatureError("not a party-signature bundle")
    form = {v: k for k, v in _FORM_BYTE.items()}.get(raw[len(_MAGIC)])
    if form is None:
        raise PartySignatureError("unknown form byte; no form is a default")
    context = raw[len(_MAGIC) + 1:len(_MAGIC) + 33]
    count = int.from_bytes(raw[head - 4:head], "big")
    if count != DISTINCT_CETS_BY_FORM[form] \
            or len(raw) != head + count * (32 + 64 + 64):
        raise PartySignatureError(
            f"{form} bundle must be exactly "
            f"{DISTINCT_CETS_BY_FORM[form]} transactions with no "
            "trailing bytes")
    entries, previous = [], None
    for i in range(count):
        at = head + i * 160
        txid = raw[at:at + 32]
        if previous is not None and txid <= previous:
            raise PartySignatureError(
                "entries are not strictly sorted by txid; one set, "
                "one encoding")
        previous = txid
        entries.append(PartyCetSignatures(
            txid.hex(), raw[at + 32:at + 96], raw[at + 96:at + 160]))
    bundle = PartySignatureBundle(form, context, tuple(entries))
    _checked_entries(bundle)     # nonce reuse has no wire form either
    return bundle


def party_signatures_digest(bundle):
    """What a funding envelope should commit beside its bundle digest."""
    return hashlib.sha256(b"SATD-PARTY-CET-SIGS-DIGEST-v1\x00"
                          + encode_party_signatures(bundle)).digest()

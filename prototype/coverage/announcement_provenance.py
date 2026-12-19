"""Verifiable provenance for every announced adaptor point (item 2).

``guard_crypto.py`` pins the announced point per (subset, outcome)
because the adaptor equation alone cannot see a whole entry swapped
between subsets or a CET locked to a point whose scalar an attacker
knows -- and says, in its own docstring, that *whoever pins them
must pin them from the oracle announcements*, which nobody had
written.  The announcement that existed
(``frost/outcome_v2.py``) covers one designated subset over the
301-step core grid, carries no identity signature at all (its
commitments reach a coordinator over authenticated channels, which
is provenance for that coordinator in that session, not a
transferable attestation a funding gate or a third party can check
later), and the v3 outcome message
(``combined_coverage.outcome_message_v3``) binds vault, set, tier,
subset and outcome but neither roster epoch, ``P0`` nor any time.
A caller could therefore hand the funding hook any 12,663 distinct
points -- including points whose scalars it knows, which settle
every CET at will -- and every check in the repository passed.
This module is the missing gate, and it produces the pin instead
of accepting it.

What an announcement is here, exactly.  Each of the seven operators
signs **one** statement with its pinned long-term identity key
(real BIP-340, verified by ``party_signatures.verify_plain_signature``)
committing to the digest of its whole canonical commitment list:
every (subset, outcome) it belongs to -- 15 subsets x 603 outcomes
= 9,045 FROST hiding/binding nonce pairs, in the one canonical
order -- plus vault id, the v3 oracle set id, roster epoch, ``P0``,
operator id, pair count and announcement time.  One signature over
a digest of the canonical list binds each pair exactly as 9,045
signatures would for a whole-set gate, which is the only gate this
design has (funding verifies the bundle whole); it deliberately
does not provide partial inclusion proofs nobody here consumes.

The verifier trusts nothing the announcement carries beyond those
seven signatures:

* the set id is **derived** from the pinned tier keys
  (``attestation_v3.tier_oracle_set_id_v3``, which refuses a
  fallback key), the group public must be the normal 5-of-7 key of
  that set, and identity keys are pinned per operator id -- an
  announcement by an unpinned set, a rotated key or the stress
  key verifies under nothing here;
* each operator's list must be exactly the canonical sequence (a
  missing, extra, duplicated or reordered pair is refused before
  any digest is trusted), its digest recomputed, its signature
  checked under the pinned key, and its claimed time inside the
  pinned window: not before the vault terms existed, not after
  the announcement deadline, not in the verifier's future, not
  stale at funding;
* no nonce **x-coordinate** may repeat anywhere in the 126,630
  commitment points.  The v2 builder once compared whole encoded
  points, so a negated point (same x, flipped parity -- the same
  nonce scalar with a known sign) passed its reuse check; fixed at
  the origin 2026-12-18 (builder, parser, transport and scalar
  siblings all key on x / the canonical scalar), and this gate
  still keys on x independently, because known-relation nonce
  reuse across sessions is exactly the material share-leak
  equations are built from;
* every adaptor point is then **re-derived**, never read from the
  announcement: the FROST binding factors and group nonce
  ``R = sum(D_i + rho_i*E_i)`` by the frost module's own
  ``outcome_v2._group_nonce_x`` over the v3 outcome message, and
  ``T = R_even + e*P_normal`` by its ``adaptor_point_v2`` (which
  also refuses ``R_x == P_x``, the group-secret leak).  Duplicate
  group nonces or adaptor points across the 12,663 entries are
  refused.  The output is the ``announced_points`` mapping
  ``guard_crypto`` requires, and
  ``provenance_buffered_funding_verifier`` wires it into the
  existing funding hook so a caller cannot inject points at all.

Why this is safe, and what it does not prove.  Safety does not rest
on the identity signatures: ``T`` re-derived from any commitments
whatsoever still needs the group secret to unlock
(``s = r + e*x``; knowing every nonce scalar is not knowing
``x``, and choosing ``R`` to make ``T`` a known scalar is a fixed
point of the challenge hash).  The signatures buy the other half:
the commitments are the pinned operators' own, for this vault,
epoch, ``P0`` and window, so a coordinator cannot substitute
commitments nobody holds the nonce secrets for (a vault that can
never settle, only refund), replay another vault's or epoch's
announcement, or move a point between subsets.  Not proved, named:
an operator can sign commitments whose scalars it does not know
(no proof of possession) -- that is liveness only, no worse than
that operator being offline, and two such operators still leave
one clean subset; claimed announcement time is signer-asserted,
so backdating *inside* the pinned window is undetectable without
an external anchor (the window bounds it, the roster anchor /
chain timestamp is the real fix, not built here); ``vault_id`` is
pinned bytes here -- that it was derived from the terms including
``P0`` is the caller's derivation to enforce, which is why ``P0``
is also signed; freshness of nonce material *across* vaults is
the operators' burn-store duty, invisible to any one vault's gate;
and the distributed producer (each operator generating 9,045
pairs in its own process, transport, the Rust bundle builder and
its signing time) remains open -- ``sign_operator_announcement``
below is the statement half an operator process would call, not a
network.  Tests use a trusted-dealer FROST group, labelled: the
derivation is checked against real ``frost`` signing sessions
(the aggregate scalar must land exactly on the re-derived point),
but no distributed DKG is claimed.  Pure-Python reference, not
constant-time; identity secrets never enter the verifier.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent / "satd-oracle", _HERE.parent / "frost",
           _HERE.parent / "guard"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import attestation_v3  # noqa: E402
import bip340  # noqa: E402
import combined_coverage as cc  # noqa: E402
import frost  # noqa: E402
import guard_crypto as gc  # noqa: E402
import outcome_v2  # noqa: E402
import party_signatures  # noqa: E402

__all__ = [
    "AnnouncementProvenanceError", "NoncePairAnnouncement",
    "OperatorAnnouncement", "AnnouncementPins",
    "VerifiedAnnouncements", "canonical_entries_for",
    "commitments_digest", "announcement_statement",
    "sign_operator_announcement", "derive_adaptor_point",
    "verify_announcements", "provenance_buffered_funding_verifier",
]

_DIGEST_DOMAIN = b"SATD-ANNOUNCE-COMMITMENTS-v1\x00"
_STATEMENT_DOMAIN = b"SATD-ANNOUNCE-STATEMENT-v1\x00"


class AnnouncementProvenanceError(ValueError):
    """An announcement is not the pinned operators'; do not fund."""


@dataclass(frozen=True)
class NoncePairAnnouncement:
    """One operator's FROST nonce pair for one (subset, outcome)."""

    subset: tuple
    outcome_index: int
    hiding: bytes    # compressed D_i
    binding: bytes   # compressed E_i


@dataclass(frozen=True)
class OperatorAnnouncement:
    """One operator's whole signed announcement for one vault."""

    operator_id: int
    announced_at: int            # unix seconds, signer-asserted
    commitments: tuple           # NoncePairAnnouncement, canonical order
    signature: bytes             # BIP-340 identity signature, 64 bytes


@dataclass(frozen=True)
class AnnouncementPins:
    """Everything the verifier pins; the announcement supplies none of it."""

    vault_id: bytes
    p0_cents: int
    epoch: int                   # roster epoch of the pinned set
    tier_pubkeys: dict           # v3: exactly normal + stress, x-only
    group_public: object         # frost.GroupPublic of the normal tier
    identity_xonly: dict         # operator id -> 32-byte identity key
    earliest_announcement: int   # vault terms fixed; nothing before
    announcement_deadline: int   # announcements due by; nothing after
    max_age_seconds: int         # staleness bound at funding


@dataclass(frozen=True)
class VerifiedAnnouncements:
    announced_points: dict       # (subset, outcome_index) -> 33 bytes
    summary: dict


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def canonical_entries_for(operator_id):
    """The one sequence an operator announces: its subsets x 603."""
    if operator_id not in cc.OPERATORS:
        raise AnnouncementProvenanceError(
            f"operator id {operator_id!r} is not 1..7")
    return tuple((subset, outcome.index)
                 for subset in cc.signer_subsets()
                 if operator_id in subset
                 for outcome in cc.outcomes())


def _checked_commitments(operator_id, commitments):
    """Exact canonical sequence and object shape, or refusal."""
    commitments = tuple(commitments or ())
    wanted = canonical_entries_for(operator_id)
    if len(commitments) != len(wanted):
        raise AnnouncementProvenanceError(
            f"operator {operator_id}: {len(commitments)} nonce pairs, "
            f"exactly {len(wanted)} required (15 subsets x 603); a "
            "partial announcement pins a partial vault")
    for pair, (subset, index) in zip(commitments, wanted, strict=True):
        if not isinstance(pair, NoncePairAnnouncement) \
                or tuple(pair.subset) != subset \
                or pair.outcome_index != index:
            raise AnnouncementProvenanceError(
                f"operator {operator_id}: commitments are not the "
                f"canonical sequence at {(subset, index)}; missing, "
                "extra, duplicated and reordered pairs are all refused")
        for label, raw in (("hiding", pair.hiding),
                           ("binding", pair.binding)):
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 33 \
                    or raw[0] not in (2, 3):
                raise AnnouncementProvenanceError(
                    f"operator {operator_id} {(subset, index)}: {label} "
                    "commitment is not a compressed point")
    return commitments


def commitments_digest(operator_id, commitments):
    """Digest of one operator's canonical list, subset mask bound."""
    commitments = _checked_commitments(operator_id, commitments)
    h = hashlib.sha256(_DIGEST_DOMAIN + bytes([operator_id]))
    for pair in commitments:
        mask = sum(1 << (op - 1) for op in pair.subset)
        h.update(bytes([mask]) + pair.outcome_index.to_bytes(4, "big")
                 + bytes(pair.hiding) + bytes(pair.binding))
    return h.digest()


def announcement_statement(*, vault_id, set_id, epoch, p0_cents,
                           operator_id, announced_at, pair_count, digest):
    """The 32 bytes the identity key signs.  Every field is bound."""
    for name, value in (("vault_id", vault_id), ("set_id", set_id),
                        ("digest", digest)):
        if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
            raise AnnouncementProvenanceError(f"{name} must be 32 bytes")
    for name, value, bits in (("epoch", epoch, 64), ("p0_cents", p0_cents, 64),
                              ("announced_at", announced_at, 64),
                              ("pair_count", pair_count, 32)):
        if not _is_int(value) or not 0 <= value < 2 ** bits:
            raise AnnouncementProvenanceError(f"{name} must be a u{bits}")
    if operator_id not in cc.OPERATORS or p0_cents <= 0:
        raise AnnouncementProvenanceError(
            "operator must be 1..7 and P0 positive")
    h = hashlib.sha256(_STATEMENT_DOMAIN)
    h.update(bytes(vault_id) + bytes(set_id))
    h.update(epoch.to_bytes(8, "big") + p0_cents.to_bytes(8, "big"))
    h.update(bytes([operator_id]) + announced_at.to_bytes(8, "big"))
    h.update(pair_count.to_bytes(4, "big") + bytes(digest))
    return h.digest()


def sign_operator_announcement(identity_secret, *, operator_id, commitments,
                               announced_at, vault_id, set_id, epoch,
                               p0_cents):
    """The operator-process half: sign its own canonical list.

    Nonce generation and custody stay with the operator (``frost``
    signers, burn stores); this only refuses to sign a list that is
    not the canonical whole, so an honest operator cannot be made
    to attest a partial or reordered announcement.
    """
    commitments = _checked_commitments(operator_id, commitments)
    statement = announcement_statement(
        vault_id=vault_id, set_id=set_id, epoch=epoch, p0_cents=p0_cents,
        operator_id=operator_id, announced_at=announced_at,
        pair_count=len(commitments),
        digest=commitments_digest(operator_id, commitments))
    return OperatorAnnouncement(
        operator_id, announced_at, commitments,
        bip340.schnorr_sign(bytes(identity_secret), statement))


def derive_adaptor_point(group_public, *, vault_id, set_id, subset,
                         outcome, pairs_by_operator):
    """One point, re-derived the frost module's own way.

    ``pairs_by_operator`` maps each subset member to its announced
    pair for this entry.  Returns ``(group_nonce_x, adaptor_point)``;
    off-curve commitments, a degenerate session and ``R_x == P_x``
    are refusals, named with the entry.
    """
    subset = tuple(subset)
    if set(pairs_by_operator) != set(subset):
        raise AnnouncementProvenanceError(
            f"{(subset, outcome.index)}: nonce pairs must cover exactly "
            "the subset")
    commitments = tuple(frost.NonceCommitment(
        signer_id=op, hiding=bytes(pairs_by_operator[op].hiding),
        binding=bytes(pairs_by_operator[op].binding)) for op in subset)
    message = cc.outcome_message_v3(vault_id=vault_id, set_id=set_id,
                                    subset=subset, outcome=outcome)
    try:
        nonce_x = outcome_v2._group_nonce_x(group_public, message,
                                            commitments)
        point = outcome_v2.adaptor_point_v2(group_public.group_pubkey,
                                            nonce_x, message)
    except (outcome_v2.OutcomeV2Error, frost.FrostError) as exc:
        raise AnnouncementProvenanceError(
            f"{(subset, outcome.index)}: {exc}") from exc
    return nonce_x, point


def _checked_pins(pins, now):
    if not isinstance(pins, AnnouncementPins):
        raise AnnouncementProvenanceError("pins must be AnnouncementPins")
    if not isinstance(pins.vault_id, (bytes, bytearray)) \
            or len(pins.vault_id) != 32:
        raise AnnouncementProvenanceError("vault_id must be 32 bytes")
    try:
        set_id = attestation_v3.tier_oracle_set_id_v3(pins.tier_pubkeys)
    except attestation_v3.AttestationV3Error as exc:
        raise AnnouncementProvenanceError(f"pinned tier keys: {exc}")
    public = pins.group_public
    if not isinstance(public, frost.GroupPublic) \
            or public.threshold != cc.NORMAL_THRESHOLD \
            or tuple(public.participant_ids) != cc.OPERATORS \
            or public.group_pubkey != pins.tier_pubkeys["normal"]:
        raise AnnouncementProvenanceError(
            "group public is not the normal 5-of-7 key of the pinned "
            "v3 set; a stress, fallback or foreign key announces "
            "nothing here")
    keys = dict(pins.identity_xonly or {})
    if set(keys) != set(cc.OPERATORS) or len(
            {bytes(k) for k in keys.values()
             if isinstance(k, (bytes, bytearray))}) != len(cc.OPERATORS) \
            or any(not isinstance(k, (bytes, bytearray)) or len(k) != 32
                   or bip340._lift_x(int.from_bytes(k, "big")) is None
                   for k in keys.values()):
        raise AnnouncementProvenanceError(
            "seven distinct pinned identity keys, one per operator")
    for name, value in (("epoch", pins.epoch), ("p0_cents", pins.p0_cents),
                        ("earliest_announcement", pins.earliest_announcement),
                        ("announcement_deadline", pins.announcement_deadline),
                        ("max_age_seconds", pins.max_age_seconds),
                        ("now", now)):
        if not _is_int(value) or value < 0:
            raise AnnouncementProvenanceError(f"{name} must be a "
                                              "non-negative integer")
    if pins.p0_cents <= 0 or pins.max_age_seconds <= 0 \
            or pins.earliest_announcement > pins.announcement_deadline:
        raise AnnouncementProvenanceError(
            "P0 and max age positive, window not inverted")
    return set_id, {op: bytes(k) for op, k in keys.items()}


def verify_announcements(announcements, pins, *, now):
    """The whole gate: seven signed lists in, the derived pin out.

    Cheap refusals first (shape, digests, signatures, window, nonce
    reuse), then every point re-derived; no sampling at any stage.
    """
    set_id, identity = _checked_pins(pins, now)
    announcements = list(announcements or ())
    by_operator = {}
    for item in announcements:
        if not isinstance(item, OperatorAnnouncement) \
                or item.operator_id in by_operator:
            raise AnnouncementProvenanceError(
                "one OperatorAnnouncement per operator, no duplicates")
        by_operator[item.operator_id] = item
    if set(by_operator) != set(cc.OPERATORS):
        raise AnnouncementProvenanceError(
            f"announcements cover {sorted(by_operator)}, exactly the "
            "seven pinned operators required; six honest operators "
            "still leave subsets nobody announced")
    pairs = {}
    for op in cc.OPERATORS:
        item = by_operator[op]
        commitments = _checked_commitments(op, item.commitments)
        if not _is_int(item.announced_at):
            raise AnnouncementProvenanceError(
                f"operator {op}: announced_at must be an integer")
        statement = announcement_statement(
            vault_id=pins.vault_id, set_id=set_id, epoch=pins.epoch,
            p0_cents=pins.p0_cents, operator_id=op,
            announced_at=item.announced_at, pair_count=len(commitments),
            digest=commitments_digest(op, commitments))
        try:
            party_signatures.verify_plain_signature(
                identity[op], statement, item.signature)
        except party_signatures.PartySignatureError as exc:
            raise AnnouncementProvenanceError(
                f"operator {op}: identity signature does not verify "
                f"over this vault/set/epoch/P0/window/list ({exc}); a "
                "substituted commitment, an unpinned key and a replay "
                "from another vault or epoch all land here") from exc
        if item.announced_at < pins.earliest_announcement:
            raise AnnouncementProvenanceError(
                f"operator {op}: announced before the vault terms "
                "existed (backdated or replayed)")
        if item.announced_at > pins.announcement_deadline:
            raise AnnouncementProvenanceError(
                f"operator {op}: announced after the deadline; a late "
                "announcement was chosen with later information")
        if item.announced_at > now:
            raise AnnouncementProvenanceError(
                f"operator {op}: announced in the verifier's future")
        if now - item.announced_at > pins.max_age_seconds:
            raise AnnouncementProvenanceError(
                f"operator {op}: announcement is stale at funding")
        for pair in commitments:
            pairs[(pair.subset, pair.outcome_index, op)] = pair
    seen_x = {}
    for (subset, index, op), pair in pairs.items():
        for label, raw in (("hiding", pair.hiding),
                           ("binding", pair.binding)):
            x = bytes(raw)[1:]
            if x in seen_x:
                raise AnnouncementProvenanceError(
                    f"nonce x-coordinate reused by {seen_x[x]} and "
                    f"{(subset, index, op, label)}; the negated point "
                    "is the same nonce scalar with a known sign, and "
                    "known-relation reuse is share-leak material")
            seen_x[x] = (subset, index, op, label)
    points, nonces, seen_points = {}, {}, set()
    for subset in cc.signer_subsets():
        for outcome in cc.outcomes():
            nonce_x, point = derive_adaptor_point(
                pins.group_public, vault_id=bytes(pins.vault_id),
                set_id=set_id, subset=subset, outcome=outcome,
                pairs_by_operator={op: pairs[(subset, outcome.index, op)]
                                   for op in subset})
            key = (subset, outcome.index)
            if nonce_x in nonces:
                raise AnnouncementProvenanceError(
                    f"group nonce reused by {nonces[nonce_x]} and {key}")
            nonces[nonce_x] = key
            if point in seen_points:
                raise AnnouncementProvenanceError(
                    f"{key}: adaptor point duplicates another entry")
            seen_points.add(point)
            points[key] = point
    return VerifiedAnnouncements(points, {
        "operators": len(by_operator),
        "nonce_pairs": len(pairs),
        "commitment_points": len(seen_x),
        "announced_points": len(points),
        "set_id": set_id.hex(),
        "epoch": pins.epoch,
    })


def provenance_buffered_funding_verifier(
        announcements, pins, terms, scripts, cet_fee_sats,
        funding_txid_hex, funding_vout, *, now, guard_xonly,
        user_pubkey, hp_pubkey, vault_script=None):
    """The funding hook with no point injection left in it.

    Same contract as ``guard_crypto.buffered_funding_verifier``,
    minus its ``announced_points`` parameter: the points are derived
    here from the seven signed announcements or the hook is never
    built.  Provenance refusals raise (they are setup defects, not
    one bad entry); per-entry signature failures keep the hook's
    ``False`` contract.
    """
    verified = verify_announcements(announcements, pins, now=now)
    return gc.buffered_funding_verifier(
        terms, scripts, cet_fee_sats, funding_txid_hex, funding_vout,
        guard_xonly=guard_xonly, user_pubkey=user_pubkey,
        hp_pubkey=hp_pubkey, announced_points=verified.announced_points,
        vault_script=vault_script)

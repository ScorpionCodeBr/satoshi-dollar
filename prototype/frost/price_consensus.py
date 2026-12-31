"""Round 0 price consensus for SATD (audit remediation, B-07 / AUD-02).

FROST signs exact bytes.  Seven oracles that each compute a TWAP
"independently" (the v2 wording) will in general disagree in cents --
different sample instants, clock skew, a missing venue, a revised
candle -- so v2 either never signs in real operation or every signer
copies the coordinator's number, which is a single trusted price
wearing a threshold costume.  This module is the missing agreement
step that runs *before* any FROST session, and it is deliberately
more than the "collect proposals, take the median" sketch:

1. **Deterministic candle grid.**  The window ends at the start of
   the current UTC minute (so the last 1-minute candle is closed),
   starts exactly ``window_seconds`` earlier, and consists of the
   candle open times ``start, start+60, ..., end-60``.  A candle
   set with a missing, extra, duplicated or misaligned minute is
   refused, never interpolated: interpolation is how two honest
   oracles end up signing different cents.  The oracle's price is
   the arithmetic mean of the per-minute closes in integer cents,
   round-half-up.  (Per-minute closes are themselves the
   fail-closed cross-venue median of
   ``satd-oracle/oracle.py::attested_median``; a minute whose venues
   disagree produces no close, hence no proposal -- see AUD-15.)

2. **Signed proposals.**  Each oracle signs, with its own pinned
   *identity* key (never its FROST share: composing a second Schnorr
   use of a threshold share is unaudited and a nonce failure there
   would leak the share), a proposal binding the session id, its
   price in cents, the hash of its exact candle closes and sources,
   and the window.  The session id is derived from the oracle set,
   vault, attestation type, tier and window, so a proposal cannot be
   replayed across vaults, tiers or windows.

3. **Deterministic selection.**  From the valid proposals the module
   picks the largest price-contiguous subset of at least ``t``
   oracles whose spread is inside the coherence band
   (``(max-min) * 10000 <= band_bps * lower_median``), breaking ties
   by smaller spread, then by the lexicographically smallest tuple
   of oracle ids.  The agreed price is the **lower median** of that
   subset: for ``n`` sorted prices, element ``(n-1)//2`` -- always a
   price some oracle actually proposed, never an average of two
   middle values nobody attested.  No coherent quorum means refusal
   (fail closed), never a widened band.  One outlier therefore
   cannot veto a coherent quorum, and cannot move the price either:
   it is simply not in the subset.

4. **Equivocation is exportable proof, not a shrug.**  Two different
   validly signed proposals from one oracle in one session exclude
   that oracle and yield an ``EquivocationProof`` carrying both
   signed proposals, verifiable by anyone holding the pinned roster.
   That is the objective evidence a future staking/slashing rule
   needs (the economics are not invented here).

5. **A quorum certificate, because a median is not consensus.**
   This is the step the external audit's sketch omits, and without
   it the protocol does not close: two honest oracles that saw
   *different* proposal sets can deterministically compute
   *different* medians and roots.  Determinism per view is not
   agreement across views.  So a signer first signs an *acceptance*
   of exactly one ``(session_id, evidence_root, price)`` -- durably
   burned before release, see ``evidence_burn_store.py`` -- and the
   FROST session may start only with a quorum certificate of at
   least ``t`` distinct acceptances of the same root.  With
   ``t = 5`` of 7, any two quorums intersect in at least 3 oracles;
   if at most 2 are Byzantine and every honest oracle accepts at
   most one root per session, two conflicting certificates cannot
   both exist.  Safety therefore rests on the durable single-
   acceptance burn, which is why that store is not optional in v3.
   Liveness is weaker and is stated as such: if honest views split
   so that no root collects ``t`` acceptances, the session produces
   nothing and the next window is the retry.  A coordinator may
   *propose* a root to converge views, but signers verify it against
   the proposals themselves; the coordinator is never trusted for
   the number.

``evidence_root`` commits to the exact signed proposals of the
selected subset (length-prefixed, sorted by oracle id), so the v3
attestation that carries it (``attestation_v3.py``) can be audited:
publish the proposals and anyone recomputes the root, the band and
the median.  Publishing the underlying candles is a data-availability
job this prototype does not do; the samples hash makes a later
substitution detectable, it does not make the candles available.

Honest limits: identity-key provisioning/rotation is deployment
work (the roster machinery in ``auth_transport.py`` is the intended
home); transport lives in ``round0_transport.py`` (labelled local
emulation over the authenticated channels), not here -- proposals
and acceptances are dicts it carries; the 10 bps default band
is a policy parameter, not a measured venue-disagreement statistic,
and in a crash honest TWAPs computed from different venue sets may
exceed it, which fails closed (no attestation) rather than signing a
contested price; pure-Python BIP340 is not constant-time.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
from signature_memo import VerifiedSignatures  # noqa: E402,F401

__all__ = [
    "ConsensusError",
    "ConsensusRefusal",
    "MAX_PROPOSAL_BYTES",
    "MAX_RECORDS_PER_ROSTER",
    "EquivocationProof",
    "ConsensusResult",
    "COHERENCE_BAND_BPS",
    "aligned_window",
    "candle_open_times",
    "twap_cents_from_closes",
    "samples_hash",
    "session_id_for",
    "make_proposal",
    "verify_proposal",
    "verify_equivocation_proof",
    "select_consensus",
    "evidence_root_for",
    "make_acceptance",
    "verify_acceptance",
    "verify_quorum_certificate",
    "lower_median",
    "VerifiedSignatures",
]

#: Default coherence band: selected proposals must span at most this
#: many basis points of their lower median.  Policy, not measurement.
COHERENCE_BAND_BPS = 10

#: Canonical bytes one proposal may occupy, anywhere.  ``sources``
#: was the one unbounded field: a signed record could be as large
#: as the wire that carried it and then sit in a durable evidence
#: store forever.  An honest proposal measured 472 canonical bytes
#: (2026-12-18), so this is generous headroom, stated as policy --
#: and it is checked here, in the one verifier, so gossip ingest,
#: judging and disk restore can never disagree about which records
#: exist.
MAX_PROPOSAL_BYTES = 4096

#: Records one judgment may be handed, as a multiple of the pinned
#: roster (28 for seven oracles -- the same cap, for the same reason,
#: as ``window_agreement.MAX_RECORDS``).  Every wire caller already
#: bounds its store (two records per oracle; a signing offer unioned
#: with a peer store reaches exactly this number), but the judgment
#: itself walked and BIP340-verified a list of any length, so its
#: cost was the caller's to choose (measured 2026-12-18: each
#: well-formed forged record costs one pure-Python verification,
#: about 0.14 CPU seconds, with no ceiling).  Refused by length,
#: never walked.  Exact retransmissions inside the cap are not
#: re-verified either.
MAX_RECORDS_PER_ROSTER = 4
#: Cents a record may name, refused by comparison before anything
#: serializes it: a 100,000-digit price used to reach the canonical
#: JSON dump and raise ``ValueError`` out of a verifier whose
#: contract is True or False (measured 2026-12-18).  The same bound
#: the job builder and the window agreement already apply.
_MAX_CENTS = (1 << 63) - 1
#: Source names one proposal may carry, and their length, checked
#: before the canonical dump the byte cap needs: 200,000 names cost
#: about 416 ms of sorting and serializing to refuse, a 5 MB name
#: about 87 ms (measured 2026-12-18).  An honest proposal names at
#: most the four published venues.
_MAX_SOURCES = 16
_MAX_SOURCE_CHARS = 64

_PROPOSAL_FIELDS = frozenset({
    "version", "kind", "session_id", "oracle_id", "price_usd_cents",
    "samples_hash", "sources", "twap_start", "twap_end", "signature",
})
_ACCEPTANCE_FIELDS = frozenset({
    "version", "kind", "session_id", "oracle_id", "evidence_root",
    "price_usd_cents", "signature",
})
_HEX = frozenset("0123456789abcdef")


class ConsensusError(ValueError):
    """Malformed caller input (a bug), as opposed to a refusal."""


class ConsensusRefusal(ValueError):
    """No safe price exists for this session; nothing may be signed.

    Carries any equivocation proofs found on the way, so a refusal
    caused by Byzantine behaviour still exports the evidence.
    """

    def __init__(self, reason, detail="", equivocations=()):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.equivocations = tuple(equivocations)


@dataclass(frozen=True)
class EquivocationProof:
    """Two different signed proposals by one oracle in one session."""

    oracle_id: int
    session_id: str
    first: dict
    second: dict


@dataclass(frozen=True)
class ConsensusResult:
    session_id: str
    price_usd_cents: int
    evidence_root: str
    proposals: tuple          # selected, sorted by oracle id
    oracle_ids: tuple
    twap_start: int
    twap_end: int
    sources: tuple            # intersection of selected sources
    equivocations: tuple = ()
    excluded_oracle_ids: tuple = ()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _bounded_records(records, identity_pubkeys, what):
    """The records, or a refusal by length before any is verified."""
    cap = MAX_RECORDS_PER_ROSTER * len(identity_pubkeys)
    if not isinstance(records, (list, tuple)) or len(records) > cap:
        raise ConsensusRefusal(
            "too_many_records",
            f"at most {cap} {what} for this roster; refused by "
            f"length, not walked or verified")
    return records


def _distinct(records):
    """Records minus exact retransmissions, order kept.

    Identity is (oracle_id, signature) only when the signature is a
    128-char string, exactly as in ``window_agreement``: anything
    else is judged (and refused) by the verifier itself, never
    deduplicated on a shape nobody checked.  Two records sharing a
    signature but not content cannot both verify, so keeping the
    first loses no evidence a verifier would have accepted -- the
    first is verified, and a forged first copy carrying a copied
    signature is the one case worth stating: it would shadow the
    genuine record inside one presented set.  That set is assembled
    by bounded verified stores on every wire path, so a forged copy
    never enters it; a caller handing raw records gets refusal or a
    quorum without that oracle, never a wrong price.
    """
    seen, out = set(), []
    for record in records:
        if isinstance(record, dict) \
                and isinstance(record.get("signature"), str) \
                and len(record["signature"]) == 128:
            key = (repr(record.get("oracle_id")), record["signature"])
            if key in seen:
                continue
            seen.add(key)
        out.append(record)
    return out


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in _HEX for c in value))


def lower_median(sorted_values):
    """Element ``(n-1)//2`` of an already-sorted non-empty sequence."""
    if not sorted_values:
        raise ConsensusError("lower_median of nothing")
    return sorted_values[(len(sorted_values) - 1) // 2]


# --- Deterministic candle grid -------------------------------------------


def aligned_window(now, window_seconds):
    """``(start, end)`` of the last fully closed aligned window.

    ``end`` is the start of the minute containing ``now`` -- the
    candle that opened at ``end-60`` has closed, the one opening at
    ``end`` has not -- and ``start = end - window_seconds``.  Every
    oracle whose clock is inside the same minute derives the same
    window; oracles a minute apart derive different sessions and
    cannot silently mix proposals (the session id binds the window).
    """
    if not _is_int(now) or now < 0:
        raise ConsensusError("now must be a non-negative integer")
    if not _is_int(window_seconds) or window_seconds <= 0 \
            or window_seconds % 60:
        raise ConsensusError("window_seconds must be a positive multiple of 60")
    end = (now // 60) * 60
    return end - window_seconds, end


def candle_open_times(start, end):
    if not (_is_int(start) and _is_int(end)) or end <= start \
            or start % 60 or end % 60:
        raise ConsensusError("window bounds must be minute-aligned, start < end")
    return tuple(range(start, end, 60))


def _bounded(values, shown=8):
    """Diagnostic rendering of a possibly hostile list: the first
    ``shown`` values and the exact total, never the whole list."""
    if len(values) <= shown:
        return repr(values)
    return f"{values[:shown]} ... ({len(values)} total)"


def _checked_closes(closes_cents, start, end):
    """Exact candle set or refusal: no gaps, no extras, no coercion."""
    expected = candle_open_times(start, end)
    if not isinstance(closes_cents, dict):
        raise ConsensusRefusal("malformed_candles", "closes must map open time to cents")
    if set(closes_cents) != set(expected):
        missing = sorted(set(expected) - set(closes_cents))
        extra = sorted(set(closes_cents) - set(expected), key=repr)
        # The detail names at most the first few offenders of each kind
        # plus the exact counts (round 74, 2026-12-31): the extra set is
        # peer-supplied, and formatting all of it made the refusal itself
        # unbounded -- 1,000,000 extra keys produced a 10 MB message and
        # ~0.76 s of string building on the refusal path.  The refusal
        # code and the rejection are unchanged; only the diagnostic is
        # bounded.
        raise ConsensusRefusal(
            "candle_grid_mismatch",
            f"missing minutes {_bounded(missing)}, "
            f"extra/misaligned {_bounded(extra)}; "
            "a gap is refused, never interpolated")
    for ts in expected:
        value = closes_cents[ts]
        if not _is_int(value) or value <= 0:
            raise ConsensusRefusal(
                "malformed_candle_close", f"close at {ts} is {value!r}")
    return expected


def twap_cents_from_closes(closes_cents, start, end):
    """Mean of the 1-minute closes, integer cents, round-half-up.

    Round-half-up on the exact rational: ``(2*sum + n) // (2*n)``.
    Stated because two oracles using different tie rules would
    disagree by a cent on exactly the windows where the mean lands
    on a half cent.
    """
    times = _checked_closes(closes_cents, start, end)
    total = sum(closes_cents[ts] for ts in times)
    n = len(times)
    return (2 * total + n) // (2 * n)


def samples_hash(closes_cents, start, end, sources):
    """Commitment to the exact closes and venue set behind a price."""
    times = _checked_closes(closes_cents, start, end)
    h = hashlib.sha256()
    h.update(b"SATD-SAMPLES-v3\x00")
    h.update(start.to_bytes(8, "big"))
    h.update(end.to_bytes(8, "big"))
    for source in sorted(sources):
        h.update(source.encode("ascii") + b"\x00")
    h.update(b"\x00")
    for ts in times:
        h.update(ts.to_bytes(8, "big"))
        h.update(closes_cents[ts].to_bytes(8, "big"))
    return h.hexdigest()


# --- Sessions, proposals, acceptances -------------------------------------


def session_id_for(*, oracle_set_id, vault_id, attestation_type, tier,
                   twap_start, twap_end):
    """Session identity: set, vault, type, tier and window, nothing else.

    Two windows are two sessions, so a retry is a fresh session and
    the single-acceptance burn never has to be reset.
    """
    if not _is_hex(oracle_set_id, 64) or not _is_hex(vault_id, 64):
        raise ConsensusError("oracle_set_id and vault_id must be 64 lowercase hex")
    candle_open_times(twap_start, twap_end)
    h = hashlib.sha256()
    h.update(b"SATD-ROUND0-SESSION-v3\x00")
    h.update(bytes.fromhex(oracle_set_id))
    h.update(bytes.fromhex(vault_id))
    h.update(attestation_type.encode("ascii") + b"\x00")
    h.update(tier.encode("ascii") + b"\x00")
    h.update(twap_start.to_bytes(8, "big"))
    h.update(twap_end.to_bytes(8, "big"))
    return h.hexdigest()


def _canonical(unsigned):
    return json.dumps(unsigned, sort_keys=True,
                      separators=(",", ":")).encode()


def _sign(unsigned, identity_secret):
    digest = hashlib.sha256(
        b"SATD-ROUND0-v3\x00" + _canonical(unsigned)).digest()
    return {**unsigned,
            "signature": bip340.schnorr_sign(identity_secret, digest).hex()}


def _signature_ok(record, pubkey, verified=None):
    # ``verified`` is the actor's own bounded memo of the pure
    # BIP340 answer for exactly (pubkey, digest, signature)
    # (``signature_memo.py``); the digest commits to the whole
    # unsigned record, so a tampered field, another key or another
    # signature is another key and is verified in full, and every
    # structural bound in the callers still runs on every record.
    # None -- the default -- is no memo at all: an independent
    # re-verification never inherits an answer by accident.
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    digest = hashlib.sha256(
        b"SATD-ROUND0-v3\x00" + _canonical(unsigned)).digest()
    try:
        sig = bytes.fromhex(record["signature"])
    except (ValueError, TypeError):
        return False
    if verified is None:
        return bip340.schnorr_verify(pubkey, digest, sig)
    return verified.verify(pubkey, digest, sig)


def make_proposal(*, identity_secret, oracle_id, session_id, closes_cents,
                  sources, twap_start, twap_end):
    """One oracle's signed Round 0 proposal, price derived here.

    The price is computed from the closes inside this function, not
    accepted from the caller, so a proposal can never claim a price
    its own samples hash does not support.
    """
    if not _is_int(oracle_id) or oracle_id <= 0:
        raise ConsensusError("oracle_id must be a positive integer")
    if not _is_hex(session_id, 64):
        raise ConsensusError("session_id must be 64 lowercase hex")
    if not sources or len(set(sources)) != len(list(sources)) \
            or not all(isinstance(s, str) and s for s in sources):
        raise ConsensusError("sources must be distinct non-empty names")
    unsigned = {
        "version": 3, "kind": "price_proposal",
        "session_id": session_id, "oracle_id": oracle_id,
        "price_usd_cents": twap_cents_from_closes(
            closes_cents, twap_start, twap_end),
        "samples_hash": samples_hash(
            closes_cents, twap_start, twap_end, sources),
        "sources": sorted(sources),
        "twap_start": twap_start, "twap_end": twap_end,
    }
    return _sign(unsigned, identity_secret)


def verify_proposal(proposal, *, session_id, twap_start, twap_end,
                    identity_pubkeys, verified=None):
    """True iff well-formed, for this session/window, pinned-signed."""
    if not isinstance(proposal, dict) or set(proposal) != _PROPOSAL_FIELDS:
        return False
    oracle_id = proposal["oracle_id"]
    if proposal["version"] != 3 or proposal["kind"] != "price_proposal":
        return False
    if proposal["session_id"] != session_id \
            or proposal["twap_start"] != twap_start \
            or proposal["twap_end"] != twap_end:
        return False
    if not _is_int(oracle_id) or oracle_id not in identity_pubkeys:
        return False
    if not _is_int(proposal["price_usd_cents"]) \
            or not 0 < proposal["price_usd_cents"] <= _MAX_CENTS:
        return False
    if not _is_hex(proposal["samples_hash"], 64) \
            or not _is_hex(proposal["signature"], 128):
        return False
    sources = proposal["sources"]
    if not isinstance(sources, list) or not sources \
            or len(sources) > _MAX_SOURCES \
            or not all(isinstance(s, str)
                       and 0 < len(s) <= _MAX_SOURCE_CHARS
                       for s in sources) \
            or sources != sorted(set(sources)):
        return False
    if len(_canonical(proposal)) > MAX_PROPOSAL_BYTES:
        return False          # storage wearing a signature
    return _signature_ok(proposal, identity_pubkeys[oracle_id], verified)


def verify_equivocation_proof(proof, *, twap_start, twap_end,
                              identity_pubkeys, verified=None):
    """Anyone with the pinned roster can check the proof offline."""
    a, b = proof.first, proof.second
    if a == b or a.get("oracle_id") != proof.oracle_id \
            or b.get("oracle_id") != proof.oracle_id:
        return False
    # Same oracle, same session, different signed content.  A mere
    # re-signature of identical fields is not equivocation.
    if {k: v for k, v in a.items() if k != "signature"} == \
            {k: v for k, v in b.items() if k != "signature"}:
        return False
    return all(verify_proposal(
        p, session_id=proof.session_id, twap_start=twap_start,
        twap_end=twap_end, identity_pubkeys=identity_pubkeys,
        verified=verified)
        for p in (a, b))


def evidence_root_for(session_id, proposals):
    """SHA-256 over the selected signed proposals, order-independent."""
    ordered = sorted(proposals, key=lambda p: p["oracle_id"])
    h = hashlib.sha256()
    h.update(b"SATD-EVIDENCE-v3\x00")
    h.update(bytes.fromhex(session_id))
    h.update(len(ordered).to_bytes(4, "big"))
    for proposal in ordered:
        blob = _canonical(proposal)
        h.update(len(blob).to_bytes(4, "big"))
        h.update(blob)
    return h.hexdigest()


def select_consensus(proposals, *, session_id, twap_start, twap_end,
                     identity_pubkeys, threshold,
                     band_bps=COHERENCE_BAND_BPS, verified=None):
    """The deterministic coherent quorum, or ``ConsensusRefusal``.

    Invalid/unpinned proposals are dropped (they are not evidence of
    anything); equivocators are excluded and reported; identical
    retransmissions are idempotent.
    """
    if not _is_int(threshold) or threshold <= 0 \
            or threshold > len(identity_pubkeys):
        raise ConsensusError("threshold must be within the pinned roster")
    if not _is_int(band_bps) or band_bps < 0:
        raise ConsensusError("band_bps must be a non-negative integer")
    by_oracle, equivocations = {}, []
    for proposal in _distinct(
            _bounded_records(proposals, identity_pubkeys, "proposals")):
        if not verify_proposal(proposal, session_id=session_id,
                               twap_start=twap_start, twap_end=twap_end,
                               identity_pubkeys=identity_pubkeys,
                               verified=verified):
            continue
        oracle_id = proposal["oracle_id"]
        seen = by_oracle.get(oracle_id)
        if seen is None:
            by_oracle[oracle_id] = proposal
        elif {k: v for k, v in seen.items() if k != "signature"} != \
                {k: v for k, v in proposal.items() if k != "signature"}:
            if oracle_id not in {e.oracle_id for e in equivocations}:
                equivocations.append(EquivocationProof(
                    oracle_id, session_id, seen, proposal))
            by_oracle[oracle_id] = None      # excluded, proof kept
    honest = [p for p in by_oracle.values() if p is not None]
    if len(honest) < threshold:
        raise ConsensusRefusal(
            "no_quorum",
            f"{len(honest)} usable proposals, threshold {threshold}",
            equivocations)
    by_price = sorted(honest, key=lambda p: (p["price_usd_cents"],
                                             p["oracle_id"]))
    best = None
    # n <= roster size (7): every price-contiguous subset is cheap,
    # and contiguity is without loss -- dropping a middle proposal
    # never shrinks the spread.
    for i in range(len(by_price)):
        for j in range(i + threshold, len(by_price) + 1):
            subset = by_price[i:j]
            prices = [p["price_usd_cents"] for p in subset]
            spread = prices[-1] - prices[0]
            if spread * 10000 > band_bps * lower_median(prices):
                continue
            ids = tuple(sorted(p["oracle_id"] for p in subset))
            key = (-len(subset), spread, ids)
            if best is None or key < best[0]:
                best = (key, subset)
    if best is None:
        raise ConsensusRefusal(
            "no_coherent_quorum",
            f"no {threshold} proposals within {band_bps} bps; the band "
            "is not widened to reach a price", equivocations)
    subset = sorted(best[1], key=lambda p: p["oracle_id"])
    prices = sorted(p["price_usd_cents"] for p in subset)
    common = set(subset[0]["sources"])
    for proposal in subset[1:]:
        common &= set(proposal["sources"])
    return ConsensusResult(
        session_id=session_id,
        price_usd_cents=lower_median(prices),
        evidence_root=evidence_root_for(session_id, subset),
        proposals=tuple(subset),
        oracle_ids=tuple(p["oracle_id"] for p in subset),
        twap_start=twap_start, twap_end=twap_end,
        sources=tuple(sorted(common)),
        equivocations=tuple(equivocations),
        excluded_oracle_ids=tuple(sorted(
            {p["oracle_id"] for p in honest}
            - {p["oracle_id"] for p in subset}
            | {e.oracle_id for e in equivocations})),
    )


def make_acceptance(*, identity_secret, oracle_id, result, burn_store=None):
    """Sign acceptance of one root; durably burn the session first.

    With a ``burn_store`` (required by the v3 signing path) a second,
    different acceptance in the same session is refused even across
    restarts -- the property quorum intersection relies on.  The
    identical acceptance is idempotent.
    """
    if burn_store is not None:
        burn_store.burn_acceptance(
            result.session_id, result.evidence_root,
            result.price_usd_cents)
    return _sign({
        "version": 3, "kind": "price_acceptance",
        "session_id": result.session_id, "oracle_id": oracle_id,
        "evidence_root": result.evidence_root,
        "price_usd_cents": result.price_usd_cents,
    }, identity_secret)


def verify_acceptance(record, *, session_id, identity_pubkeys,
                      verified=None):
    """True iff well-formed, for this session, pinned-signed.

    Says nothing about which root was accepted; that judgment is
    :func:`verify_quorum_certificate`'s.  Split out so a transport
    can refuse a forged acceptance at the door with the same check
    the certificate verifier uses, never a copy of it.
    """
    if not isinstance(record, dict) \
            or set(record) != _ACCEPTANCE_FIELDS \
            or record["version"] != 3 \
            or record["kind"] != "price_acceptance" \
            or record["session_id"] != session_id \
            or not _is_int(record["oracle_id"]) \
            or record["oracle_id"] not in identity_pubkeys \
            or not _is_hex(record["evidence_root"], 64) \
            or not _is_hex(record["signature"], 128) \
            or not _is_int(record["price_usd_cents"]) \
            or not 0 < record["price_usd_cents"] <= _MAX_CENTS:
        return False
    return _signature_ok(record, identity_pubkeys[record["oracle_id"]],
                         verified)


def verify_quorum_certificate(acceptances, *, result, identity_pubkeys,
                              threshold, verified=None):
    """Distinct pinned acceptances of exactly this root and price.

    Returns the tuple of accepting oracle ids, or raises
    ``ConsensusRefusal``.  Acceptances of another root are not
    counted and not an error here -- they are how a split view shows
    up -- but two acceptances by one oracle for different roots in
    the presented set refuse the certificate outright, because the
    single-acceptance assumption is visibly broken.
    """
    accepted, roots_by_oracle = {}, {}
    for record in _distinct(
            _bounded_records(acceptances, identity_pubkeys,
                             "acceptances")):
        if not verify_acceptance(record, session_id=result.session_id,
                                 identity_pubkeys=identity_pubkeys,
                                 verified=verified):
            continue
        oracle_id = record["oracle_id"]
        roots_by_oracle.setdefault(oracle_id, set()).add(
            (record["evidence_root"], record["price_usd_cents"]))
        if record["evidence_root"] == result.evidence_root \
                and record["price_usd_cents"] == result.price_usd_cents:
            accepted[oracle_id] = record
    double = sorted(i for i, roots in roots_by_oracle.items()
                    if len(roots) > 1)
    if double:
        raise ConsensusRefusal(
            "double_acceptance",
            f"oracle(s) {double} accepted two roots in one session; "
            "quorum intersection no longer proves uniqueness")
    if len(accepted) < threshold:
        raise ConsensusRefusal(
            "no_quorum_certificate",
            f"{len(accepted)} acceptances of this root, need {threshold}")
    return tuple(sorted(accepted))

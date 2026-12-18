"""Breaker-at-time evidence: the state re-derived, never attested.

The 2026-12-18 stress round named the structural reason the 6-of-7
stress tier stayed unwired: a record carried no tier and no evidence
of the breaker state *at funding or settlement time*, so a verifier
could not tell a crash roll that owed 6-of-7 from a calm one that
owed 5-of-7 without trusting the presenter's clock.  Reproduced
before this module: a settlement at half the entry price booked
under the normal 5-of-7 tier, and nothing in the record could even
express the question.

The fix is not a signed boolean.  The circuit breaker is already a
function of signed prices -- ``delta_hoh``, the hour-over-hour move
of the plain 1-hour TWAP, strict ``> 20%`` (DECISIONS.md section 3,
``stress_twap.circuit_breaker_fires``) -- and the record's own
verified Round 0 price *is* the current hour's 1-hour TWAP.  What
was missing is exactly one hour: the reference.  So every priced
record (mint, roll, escrow booking, compelled settlement) now
carries ``breaker_reference``: the signed Round 0 proposals and
quorum certificate for the 3,600-second window immediately before
the record's window, and this module re-derives the state from the
two prices.  Nobody states the breaker; the verifier computes it.

What the evidence is bound to, all of it, fail-closed
------------------------------------------------------
- **No presenter choice of window.** The reference window is derived
  from the record's ``twap_end`` alone -- ``[end - 7200, end -
  3600]``, the hour touching the record's hour, no gap, no overlap.
  A reference from a calmer day, a gap hour, or the record's own
  window is a different session and verifies as nothing.
- **No replay across vaults, sets or times.** The session binds the
  pinned oracle set, this vault, the ``breaker_reference`` type and
  the derived window, exactly as the price session binds its own.
  Evidence signed for another vault, another roster (a rotated
  vault prices under its birth roster, and so does its reference),
  or another end does not verify here.  Re-presenting the same
  evidence for the same vault and end is the same fact, and the
  sequence and nullifiers already refuse booking it twice.
- **The same quorum rules as the price.** Five of seven pinned
  identity keys, the existing 10 bps coherence band never widened,
  a quorum certificate of acceptances of the re-derived root, at
  least three known venues common to the quorum.  Five, not six,
  on purpose: five colluding oracles can already sign any price in
  this design (the real L1 threshold is 5-of-7 in every regime), so
  a sixth signature on the reference would buy no safety and would
  strand every calm record whenever two oracles are offline.  What
  five colluders cannot do is unlock the stress tier, whose price
  itself needs six.
- **Anchored where the design has an anchor.** A birth's terms hash
  -- inside the L1 lock commitment and signed by every judge of the
  shard -- commits to :func:`evidence_digest`, so the reference
  evidence existed, byte for byte, when the lock was funded:
  evidence assembled after funding, backdated or swapped, does not
  match the lock.  A settlement transaction commits to no price
  evidence in this emulation (the settlement proposals themselves
  are equally unanchored), so there the binding is the session and
  the freshness bound against the L1 settlement timestamp, and
  signing time is unprovable -- stated, not papered over.

Registered choices, because the documents do not pin them here
----------------------------------------------------------------
- **The check instant is the record's ``twap_end``, rolling.** The
  keeper evaluates an hour and applies the breaker to that hour's
  attestation; this is the same rule at the record's own end, which
  the freshness bound ties to within 600 seconds of funding or
  settlement.  It is not the clock hour: bridge windows are
  minute-aligned, not clock-aligned, and the 2026-12-18 measurement
  showed the clock missing the one real 20% hour in the locked
  series.  The edge, named: a presenter who chooses *when* to fund
  within the freshness bound can shop a few minutes of boundary,
  and omitting proposals can move a re-derived price inside the
  10 bps band.  Near exactly 20% that can flip the state; far from
  it, it cannot.
- **No one-hour latch.** Section 5.4 pauses minting "for 1 hour";
  this evidence re-derives the instantaneous ``delta_hoh`` per
  record, and a later record whose own two hours no longer cross
  the line books normal again.  A latch in system state would be
  wrong here -- escrow bookings arrive out of chronological order
  on purpose, so "active until" in presentation order would judge
  an old settlement by a newer crash.  The attested breaker boolean
  in the issuance machine remains the mint latch, defence in depth:
  a mint is refused if either says stop, and neither can block a
  roll or an exit.
- **The tier must match the state exactly.** Active: mint refused,
  roll and settlement book only at 6-of-7.  Inactive: 5-of-7, and a
  stress record is refused rather than accepted as "stronger".
  ``threshold_policy`` accepts stress outside a breaker so a signed
  attestation never strands a vault; in this path the record is
  assembled with its evidence in hand, and letting the presenter
  pick between a 5-of-7 and a 6-of-7 re-derived price inside the
  coherence band is optionality for no liveness gain -- a refused
  record consumes no sequence and can be re-presented at the tier
  the evidence dictates.

What this deliberately does not wire: the 900-second window
----------------------------------------------------------------
``delta_intra`` (the within-hour *spot* move) selects the shortened
window; ``delta_hoh`` is the breaker.  They share the number 20 and
nothing else, and DECISIONS.md section 3 is explicit that the
breaker does not change which price is attested.  Gating the
900-second window on breaker evidence would therefore be a silent
policy change -- in a slow-drift breaker hour the presenter could
pick the 15-minute price the design says stays the 1-hour TWAP.
And the honest trigger cannot be re-derived from what oracles sign
today: a Round 0 proposal carries the TWAP and a hash of its closes,
no spot endpoints, and no aggregation rule for endpoints across a
quorum exists (which close is "spot at the boundary", whose venues,
what band).  Inventing that rule in a bridge slice is how this
project got its earlier wrong readings.  So the 6-of-7 booking tier
is wired, the 900-second window stays unwired, and the exact
remainder is: signed endpoint evidence plus a council aggregation
rule for ``delta_intra``, then the 180-second stress freshness bound
beside it.  A crash roll today prices at the 1-hour TWAP under
6-of-7 -- the lag loss the shortened window would cut is still
there, named in ``stress_twap.py``, not hidden by this module.

This module is the verifier only.  It builds no evidence and holds
no keys; honest oracles produce the reference with the consensus
module, as they produce the price.  Emulation, test keys, no real
money, no mainnet, no deploy, no token.
"""

from __future__ import annotations

import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "frost"),
              os.path.join(_HERE, "..", "keeper")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import price_consensus  # noqa: E402
import stress_twap  # noqa: E402
import threshold_policy  # noqa: E402
from chains import canonical  # noqa: E402

REFERENCE_TYPE = "breaker_reference"
#: The session's tier label.  Not "normal" and not "stress": a
#: reference session can then never collide with, or be replayed as,
#: a price attestation of either tier for the same vault and window.
REFERENCE_TIER = "breaker"
REFERENCE_THRESHOLD = threshold_policy.V3_TIER_THRESHOLDS["normal"]  # 5
WINDOW_SECONDS = threshold_policy.NORMAL_WINDOW_SECONDS              # 3600
_FIELDS = frozenset({"proposals", "acceptances"})


class BreakerEvidenceRefused(ValueError):
    """Reference evidence that does not re-derive, by name."""


def reference_window(twap_end):
    """The hour touching the record's hour.  Derived, never presented."""
    return twap_end - 2 * WINDOW_SECONDS, twap_end - WINDOW_SECONDS


def reference_session_id(oracle_set_id, vault_id, twap_end):
    start, end = reference_window(twap_end)
    return price_consensus.session_id_for(
        oracle_set_id=oracle_set_id, vault_id=vault_id,
        attestation_type=REFERENCE_TYPE, tier=REFERENCE_TIER,
        twap_start=start, twap_end=end)


def evidence_digest(evidence):
    """What a birth's terms hash commits to: the evidence, byte for byte."""
    if not isinstance(evidence, dict) or set(evidence) != _FIELDS:
        raise BreakerEvidenceRefused(
            "breaker reference evidence is exactly proposals and "
            "acceptances; a stated state, a typed reference price or "
            "a missing half is no evidence")
    try:
        blob = canonical(evidence)
    except (TypeError, ValueError) as exc:
        raise BreakerEvidenceRefused(
            f"breaker reference evidence is not canonical data: {exc}") \
            from exc
    return hashlib.sha256(
        b"satd-breaker-reference-v1\x00" + blob).hexdigest()


def verify_breaker_evidence(evidence, *, oracle_set_id, vault_id,
                            twap_end, current_price_cents,
                            identity_pubkeys, min_common_sources=3):
    """Re-derive the breaker state at ``twap_end``, or refuse.

    ``current_price_cents`` is the record's own price, already
    re-derived from its Round 0 quorum by the caller -- this function
    never accepts a typed current price from a record, and callers
    must not pass one.  Returns the state and both prices; the caller
    enforces what the state dictates for its record kind.
    """
    digest = evidence_digest(evidence)   # shape first, fail-closed
    proposals, acceptances = evidence["proposals"], evidence["acceptances"]
    if not isinstance(proposals, list) \
            or not isinstance(acceptances, list) \
            or len(proposals) > 28 or len(acceptances) > 14:
        raise BreakerEvidenceRefused(
            "reference evidence past an honest roster's size is a "
            "denial-of-service shape")
    if not isinstance(current_price_cents, int) \
            or isinstance(current_price_cents, bool) \
            or current_price_cents <= 0:
        raise BreakerEvidenceRefused("current price is positive cents")
    start, end = reference_window(twap_end)
    if start < 0:
        raise BreakerEvidenceRefused(
            "reference hour starts before time; a record priced in "
            "the first two hours of the world has no breaker state "
            "and does not get to assume a calm one")
    session = reference_session_id(oracle_set_id, vault_id, twap_end)
    try:
        result = price_consensus.select_consensus(
            proposals, session_id=session, twap_start=start,
            twap_end=end, identity_pubkeys=identity_pubkeys,
            threshold=REFERENCE_THRESHOLD)
        price_consensus.verify_quorum_certificate(
            acceptances, result=result,
            identity_pubkeys=identity_pubkeys,
            threshold=REFERENCE_THRESHOLD)
    except ValueError as exc:
        raise BreakerEvidenceRefused(
            f"no Round 0 reference hour: {exc}.  Evidence for "
            "another vault, roster or window, a forged or "
            "sub-quorum reference, and no reference at all are the "
            "same refusal: the state at the time is unproven") from exc
    if len(result.sources) < min_common_sources or \
            set(result.sources) - threshold_policy.KNOWN_SOURCES:
        raise BreakerEvidenceRefused(
            f"reference quorum shares {list(result.sources)}: at "
            f"least {min_common_sources} known venues common to it, "
            "or there is no reference price")
    return {"active": stress_twap.circuit_breaker_fires(
                result.price_usd_cents, current_price_cents),
            "reference_price_cents_per_btc": result.price_usd_cents,
            "current_price_cents_per_btc": current_price_cents,
            "reference_start": start, "reference_end": end,
            "reference_evidence_root": result.evidence_root,
            "reference_oracle_ids": list(result.oracle_ids),
            "digest": digest}


def enforce_tier(state, *, kind, tier):
    """The booking rule, one chokepoint for births and settlements.

    ``kind`` is ``mint``, ``roll`` or ``settlement``.  Raises
    :class:`BreakerEvidenceRefused` unless the tier is exactly the
    one the re-derived state dictates.
    """
    if not isinstance(tier, str) or tier not in \
            threshold_policy.V3_TIER_THRESHOLDS:
        raise BreakerEvidenceRefused(
            f"tier {tier!r} does not exist; v3 has normal and stress, "
            "and no fallback to name")
    if state["active"]:
        if kind == "mint":
            raise BreakerEvidenceRefused(
                "the re-derived hour-over-hour TWAP move crosses the "
                "breaker line at this record's own end: minting is "
                "paused by the prices themselves, whatever the "
                "attested boolean says")
        if tier != "stress":
            raise BreakerEvidenceRefused(
                "circuit breaker active at the time, re-derived from "
                "the signed reference hour: this books only at the "
                "stress 6-of-7 tier.  Booking rule only, stated "
                "plainly -- the normal grid remains spendable on L1 "
                "without covenants, and refusing to book it is the "
                "hard effect this path actually has")
    elif tier != "normal":
        raise BreakerEvidenceRefused(
            "the reference hour proves no breaker at the time, so "
            "the stress tier is not on offer: the presenter does "
            "not pick between two re-derived prices inside the "
            "coherence band.  Re-present at the normal tier; a "
            "refusal consumes no sequence")
    return state

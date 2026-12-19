"""Signed ``delta_intra`` endpoint evidence -- built, deliberately unwired.

The breaker slice (``breaker_evidence.py``) left an exact remainder:
the 900-second window is selected by ``delta_intra``, the within-hour
*spot* move (DECISIONS.md section 3), not by the hour-over-hour TWAP
breaker, and "a Round 0 proposal carries the TWAP and a hash of its
closes, no spot endpoints, and no aggregation rule for endpoints
across a quorum exists".  This module closes the evidence half of
that sentence and records, with numbers, why the window still does
not wire.  The full council record is ``ENDPOINT_900S_DECISION.md``
beside this file; the short version follows.

The endpoints were signed all along -- as a commitment
--------------------------------------------------------
A proposal's ``samples_hash`` commits, under the oracle's pinned
identity signature, to its exact sixty 1-minute closes and venue
set.  The spot price at the end of the hour is the close of the
candle that opened at ``end - 60``; the spot at the start is the
close of the candle that opened at ``start - 60``, which is the last
close of the breaker reference hour every priced record already
carries.  So endpoint evidence needs no new signing surface: it is
the *opening* of two signed commitments.  Reveal the closes, the
verifier re-hashes them against the signed ``samples_hash``,
re-derives the TWAP against the signed price, and reads the two
boundary closes itself.  Nobody states an endpoint, and a close
moved by one cent after signing opens nothing.

The aggregation rule (council, registered here)
------------------------------------------------
- **Paired, never pooled.** Each oracle contributes one ratio,
  ``end_close / start_close``, from its own two hours.  A median
  start over one set of oracles and a median end over another would
  invent a move no oracle attested.
- **Exactly the quorum-certificate intersection.** Both hours are
  re-selected from their signed proposals and their quorum
  certificates re-verified; the closes must be present for every
  oracle in the intersection of the two selected subsets, and for
  nobody else.  Omitting a close to shop the median after the
  certificates exist is therefore a refusal, not a smaller quorum.
- **At least five paired oracles, lower median ratio.** Under the
  consensus module's own assumption (at most two Byzantine of
  seven), any five contain at least three honest, and the lower
  median of five, six or seven ratios always lies inside the honest
  range: two ratios placed anywhere cannot pull index
  ``(n - 1) // 2`` past an honest value.  The indicated state is
  strict ``|ratio - 1| > 1/5`` on that exact rational -- exactly
  +/-20% does not fire, one cent past it does, the same boundary
  ``stress_twap.stress_window_fires`` pins for a single pair.
- **No endpoint coherence constant is invented.** The verifier
  reports the exact ratio spread and enforces a bound only when a
  caller passes one.  There is no default, because no measured
  1-minute cross-venue dispersion exists in this repository to
  derive one from (below), and a typed default would be a published
  constant wearing a parameter's name.

Why the window stays unwired -- three numbers, all run
------------------------------------------------------
1. **The TWAP band bounds no endpoint.** The 10 bps coherence band
   is on sixty closes averaged.  One close may deviate 6% inside
   it, and with compensating closes the boundary close is unbounded
   at *zero* TWAP deviation: the tests open a signed hour whose
   TWAP is exactly the quorum price and whose last close is one
   cent.  The median rule above contains two such oracles; nothing
   in the signed data contains honest disagreement.
2. **Honest endpoint dispersion is unmeasured, and the boundary is
   worth shopping.** On the candle grid, a linear -20% hour prices
   the 1-hour TWAP at 89.833% of the start and the 900-second TWAP
   at 82.333% -- the window choice at the exact trigger is worth
   8.349% of the attested price, not a rounding edge.  Seven honest
   ratios spanning 641 bps around the line (0.78 to 0.83) indicate
   different windows depending on which five a coordinator gathered
   *before* the certificates burned, which this verifier cannot see.
   That scale is real: the locked crash months measured worst
   three-venue 1-minute spreads of 7.69% and 5.73%.  Until paired
   per-oracle endpoint dispersion is measured on that data, no
   spread bound can be chosen honestly, and without one the
   trigger is an 8% option for whoever assembles the session.
3. **The intersection is not always live.** A 5-of-7 current hour
   and a 5-of-7 reference hour can intersect in three oracles;
   6-of-7 and 5-of-7 in four.  Five paired oracles -- the minimum
   the median argument needs -- is therefore not guaranteed by the
   quorums the design already has, and lowering it to four hands
   the lower median to two Byzantine oracles.  Add data
   availability: a hash makes a later substitution detectable, it
   does not make the closes available, and no transport here
   publishes them.

What adoption still needs, named: measured endpoint dispersion and
a spread bound chosen from it; a paired session (or closes
availability plus a liveness rule) so five paired oracles are
guaranteed, not hoped for; a record format carrying both the
3,600-second price the breaker reads and the 900-second price it
would attest, with the 180-second stress freshness beside it.
Until then ``STRESS_WINDOW_WIRED`` is ``False``, the wired price
stays the 1-hour TWAP at either booking tier, and this module is
evidence and arithmetic only.  No published constant moved.

Verifier only: it holds no keys and builds no evidence.  Emulation,
test keys, no real money, no mainnet, no deploy, no token.
"""

from __future__ import annotations

import hashlib
import os
import sys
from fractions import Fraction

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "frost"),
              os.path.join(_HERE, "..", "keeper")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import breaker_evidence  # noqa: E402
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402
from chains import canonical  # noqa: E402

#: The decision this slice records.  Flipping it is not wiring: the
#: engine refuses a shortened window in its own check, and adoption
#: needs the three named pieces in ENDPOINT_900S_DECISION.md.
STRESS_WINDOW_WIRED = False
#: Five paired oracles: at most two Byzantine of seven leaves at
#: least three honest, and the lower median stays in their range.
MIN_PAIRED_ORACLES = 5
#: DECISIONS.md section 3: the shortened window exists only for
#: these types.  An entry price never gets one, whatever spot did.
ENDPOINT_TYPES = frozenset({"settlement", "roll_check", "maturity"})
WINDOW_SECONDS = threshold_policy.NORMAL_WINDOW_SECONDS          # 3600
STRESS_WINDOW_SECONDS = threshold_policy.STRESS_WINDOW_SECONDS   # 900
_FIELDS = frozenset({"current_closes", "reference_closes"})
_CLOSES_PER_HOUR = WINDOW_SECONDS // 60


class EndpointEvidenceRefused(ValueError):
    """Endpoint evidence that does not re-derive, by name."""


def evidence_digest(evidence):
    """The revealed closes, byte for byte -- what a future record
    format would commit to, as a birth commits to its reference."""
    if not isinstance(evidence, dict) or set(evidence) != _FIELDS:
        raise EndpointEvidenceRefused(
            "endpoint evidence is exactly the current and reference "
            "closes; a stated endpoint, a stated ratio or a missing "
            "hour is no evidence")
    try:
        blob = canonical(evidence)
    except (TypeError, ValueError) as exc:
        raise EndpointEvidenceRefused(
            f"endpoint evidence is not canonical data: {exc}") from exc
    return hashlib.sha256(
        b"satd-endpoint-closes-v1\x00" + blob).hexdigest()


def _selected(evidence, *, session, start, end, identity_pubkeys,
              threshold, min_common_sources, what):
    """One hour re-selected and certificate-checked, or refusal."""
    if not isinstance(evidence, dict) \
            or set(evidence) != {"proposals", "acceptances"} \
            or not isinstance(evidence["proposals"], list) \
            or not isinstance(evidence["acceptances"], list) \
            or len(evidence["proposals"]) > 28 \
            or len(evidence["acceptances"]) > 14:
        raise EndpointEvidenceRefused(
            f"{what} evidence is proposals and acceptances inside an "
            "honest roster's size; anything else is a shape, not a "
            "quorum")
    try:
        result = price_consensus.select_consensus(
            evidence["proposals"], session_id=session,
            twap_start=start, twap_end=end,
            identity_pubkeys=identity_pubkeys, threshold=threshold)
        price_consensus.verify_quorum_certificate(
            evidence["acceptances"], result=result,
            identity_pubkeys=identity_pubkeys, threshold=threshold)
    except ValueError as exc:
        raise EndpointEvidenceRefused(
            f"no certificate-checked {what} hour: {exc}.  Evidence "
            "for another vault, roster, type, tier or window, a "
            "forged or sub-quorum hour, and no hour at all are the "
            "same refusal") from exc
    if len(result.sources) < min_common_sources or \
            set(result.sources) - threshold_policy.KNOWN_SOURCES:
        raise EndpointEvidenceRefused(
            f"{what} quorum shares {list(result.sources)}: at least "
            f"{min_common_sources} known venues common to it, or "
            "there are no endpoints")
    return result


def _opened_closes(closes, proposal, start, end, what):
    """Sixty closes in grid order that open the signed commitment."""
    if not isinstance(closes, list) or len(closes) != _CLOSES_PER_HOUR \
            or not all(isinstance(c, int) and not isinstance(c, bool)
                       and c > 0 for c in closes):
        raise EndpointEvidenceRefused(
            f"{what} closes are {_CLOSES_PER_HOUR} positive integer "
            "cents in candle-grid order; a gap, an extra minute or "
            "a typed endpoint opens no commitment")
    by_time = dict(zip(range(start, end, 60), closes, strict=True))
    if price_consensus.samples_hash(
            by_time, start, end, proposal["sources"]) \
            != proposal["samples_hash"]:
        raise EndpointEvidenceRefused(
            f"{what} closes do not hash to the signed samples_hash: "
            "a close moved, swapped or invented after signing is a "
            "forgery the commitment was made to catch")
    if price_consensus.twap_cents_from_closes(by_time, start, end) \
            != proposal["price_usd_cents"]:
        raise EndpointEvidenceRefused(
            f"{what} closes open the hash but not the signed price; "
            "an oracle that signed two different hours in one "
            "proposal attests no endpoint")
    return closes


def verify_endpoint_evidence(evidence, *, current, reference,
                             oracle_set_id, vault_id, twap_end,
                             attestation_type, tier, identity_pubkeys,
                             min_common_sources=3, max_spread_bps=None):
    """Re-derive the paired ``delta_intra`` state, or refuse.

    ``current`` and ``reference`` are the signed hours a priced
    record already carries (proposals and acceptances each); the
    sessions are derived from the set, vault, type, tier and
    ``twap_end`` alone, so evidence replayed across any of them
    verifies as nothing.  ``max_spread_bps`` has no default on
    purpose (module docstring): pass an integer to enforce an
    endpoint coherence bound, or read the exact spread back.

    Returns the indicated state and its arithmetic.  ``wired`` is
    always ``False`` here: an indicated 900-second window is
    evidence for a council decision, never a price a record may
    book today.
    """
    digest = evidence_digest(evidence)   # shape first, fail-closed
    if attestation_type not in ENDPOINT_TYPES:
        raise EndpointEvidenceRefused(
            f"the shortened window does not exist for "
            f"{attestation_type!r}: settlement, roll_check and "
            "maturity only, and an entry price is not one of them")
    if not isinstance(tier, str) or tier not in \
            threshold_policy.V3_TIER_THRESHOLDS:
        raise EndpointEvidenceRefused(
            f"tier {tier!r} does not exist; v3 has normal and "
            "stress, and no fallback to name")
    if not isinstance(twap_end, int) or isinstance(twap_end, bool) \
            or twap_end % 60 or twap_end < 2 * WINDOW_SECONDS:
        raise EndpointEvidenceRefused(
            "the hour is minute-aligned with a whole reference hour "
            "before it; a window with no start close does not get "
            "to assume a calm one")
    if max_spread_bps is not None and (
            not isinstance(max_spread_bps, int)
            or isinstance(max_spread_bps, bool) or max_spread_bps < 0):
        raise EndpointEvidenceRefused(
            "a spread bound is a non-negative integer of basis "
            "points, chosen from measurement -- or absent")
    start, end = twap_end - WINDOW_SECONDS, twap_end
    ref_start, ref_end = breaker_evidence.reference_window(twap_end)
    current_result = _selected(
        current, session=price_consensus.session_id_for(
            oracle_set_id=oracle_set_id, vault_id=vault_id,
            attestation_type=attestation_type, tier=tier,
            twap_start=start, twap_end=end),
        start=start, end=end, identity_pubkeys=identity_pubkeys,
        threshold=threshold_policy.V3_TIER_THRESHOLDS[tier],
        min_common_sources=min_common_sources, what="current")
    reference_result = _selected(
        reference, session=breaker_evidence.reference_session_id(
            oracle_set_id, vault_id, twap_end),
        start=ref_start, end=ref_end, identity_pubkeys=identity_pubkeys,
        threshold=breaker_evidence.REFERENCE_THRESHOLD,
        min_common_sources=min_common_sources, what="reference")

    paired = sorted(set(current_result.oracle_ids)
                    & set(reference_result.oracle_ids))
    if len(paired) < MIN_PAIRED_ORACLES:
        raise EndpointEvidenceRefused(
            f"the two selected quorums intersect in {len(paired)} "
            f"oracle(s) {paired}, under the {MIN_PAIRED_ORACLES} the "
            "median argument needs: 5-of-7 and 5-of-7 can share "
            "three, 6-of-7 and 5-of-7 four, and a lower median of "
            "four is two Byzantine oracles' to place.  Unproven, "
            "not calm")
    for name in ("current_closes", "reference_closes"):
        closes = evidence[name]
        if not isinstance(closes, dict) \
                or set(closes) != {str(i) for i in paired}:
            raise EndpointEvidenceRefused(
                f"{name} must open exactly the certificate "
                f"intersection {paired}: an omitted close shops the "
                "median, an extra one was selected by no quorum, "
                "and both are refusals")

    current_by_id = {p["oracle_id"]: p for p in current_result.proposals}
    reference_by_id = {p["oracle_id"]: p
                       for p in reference_result.proposals}
    endpoints = []
    for oracle_id in paired:
        ref_closes = _opened_closes(
            evidence["reference_closes"][str(oracle_id)],
            reference_by_id[oracle_id], ref_start, ref_end,
            f"oracle {oracle_id} reference")
        cur_closes = _opened_closes(
            evidence["current_closes"][str(oracle_id)],
            current_by_id[oracle_id], start, end,
            f"oracle {oracle_id} current")
        # The boundary closes, read here: last close of the
        # reference hour is spot at the start, last close of the
        # current hour is spot at the end.  Nothing was stated.
        endpoints.append({
            "oracle_id": oracle_id,
            "start_close_cents": ref_closes[-1],
            "end_close_cents": cur_closes[-1],
            "ratio": Fraction(cur_closes[-1], ref_closes[-1])})

    ordered = sorted(endpoints,
                     key=lambda e: (e["ratio"], e["oracle_id"]))
    median = ordered[(len(ordered) - 1) // 2]
    spread_bps = (ordered[-1]["ratio"] / ordered[0]["ratio"]
                  - 1) * 10_000
    if max_spread_bps is not None and spread_bps > max_spread_bps:
        raise EndpointEvidenceRefused(
            f"paired ratios span {spread_bps} bps, past the "
            f"{max_spread_bps} bps bound the caller supplied: the "
            "quorum does not agree where spot was, so no window is "
            "indicated")
    fires = abs(median["ratio"] - 1) > Fraction(1, 5)
    return {"fires": fires,
            "wired": STRESS_WINDOW_WIRED,
            "indicated_window_seconds":
                STRESS_WINDOW_SECONDS if fires else WINDOW_SECONDS,
            "median_ratio": median["ratio"],
            "median_oracle_id": median["oracle_id"],
            "spread_bps": spread_bps,
            "paired_oracle_ids": paired,
            "endpoints": endpoints,
            "current_price_cents_per_btc":
                current_result.price_usd_cents,
            "reference_price_cents_per_btc":
                reference_result.price_usd_cents,
            "twap_start": start, "twap_end": end,
            "digest": digest}

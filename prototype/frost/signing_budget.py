"""FROST signing CPU, measured and charged to the stress reserve.

``SLOT_BUDGET.md`` left one term a hope with a number on it: the
11-second reserve CPU allowance (``slot_deadlines.py``) was policy
over Round 0's measured 3.18-3.32 CPU seconds a node, with FROST
signing and fsyncs unmeasured inside it.  This module measures the
signing half with the real code and does the accounting in code, so
the allowance is a sum of named terms plus a stated remainder, not
a hope.  Nothing here opens a socket or touches funds; the dealer
setup in the harness is the test prototype's, never a key ceremony.

What one stress epoch actually runs, read from the code:

- **A selected oracle** constructs its single-use ``frost.Signer``
  (Feldman share check, ``round0_node.py``, before the coordinator
  path), publishes the nonce commitment (two scalar
  multiplications), answers the round-2 request (decode every
  commitment point, derive the session -- one public multiplication
  per selected signer -- and sign), and verifies the result's
  BIP340 signature (``attestation_v3.verify_attestation_v3``; the
  field comparisons beside it are not crypto).  Its handshakes are
  not in the allowance: each is one total phase deadline, local
  crypto inside it (``slot_deadlines.py``).
- **The coordinator** (never an oracle; ``CoordinatorSuccession``
  refuses oracle ids) decodes commitment points, verifies every
  partial on receipt under its collect lock, and on the last one
  aggregates -- which verifies every partial *again* (identifiable
  abort in ``frost.aggregate``, the session and public
  multiplications memoised within the session, each partial's own
  ``z_i*G`` not) plus the final BIP340 check.  Coordinator CPU is
  not in the oracle's allowance; it sits inside phase deadlines,
  which is where it is priced below.
- **A term nobody had charged**: the signing offer verifies the
  quorum certificate twice -- directly in
  ``receive_signing_offer_frame`` and again inside
  ``unsigned_attestation_v3``.  Round 0's measurement counted the
  certificate once (1.01-1.12 CPU seconds), so the second
  verification is charged here at that cited maximum.  Removing it
  is a protocol-code change with its own review (the unsigned
  fields' constructor verifying its own inputs is defence in
  depth); this module prices it, it does not smuggle it away.

Measured 2026-12-18 on the shared contended machine (4 cores, load
average 8.5-10.1 during the sample, ``nice -n 5``), CPU time by
``time.process_time`` -- contention stretches wall, not the CPU a
node spends, though cache and frequency noise remain, which is why
the budget charges the sample maximum, not the median.  Five fresh
sessions per selected-set size, real wire bytes through
``coordinator.SigningParticipant``/``SigningCoordinator``, each
role's public-data caches cleared before its stages (a node is its
own process; the in-process harness must not let the coordinator
inherit the signers' session), within-role caching kept because a
real session keeps it:

    selected 6 (the stress threshold): oracle median 0.839, max
      0.912 CPU s (signer 0.077, commitment 0.148, round 2 0.460,
      result verify 0.158); coordinator median 2.149, max 2.242
      (commitments 0.003, first partial 0.678, middle four 0.698
      together, last with aggregation 0.842)
    selected 7 (every acceptor selected, the worst the offer may
      name): oracle median 0.949, max 1.049 (0.078 / 0.152 /
      0.554 / 0.159); coordinator median 2.409, max 2.569
      (commitments 0.003, partials 2.406 median / 2.564 max, last
      with aggregation 0.958 median / 1.000 max)

Sample maxima are not bounds: a one-session harness smoke later
the same evening, under heavier neighbours, read 1.006 CPU seconds
for a six-signer oracle against the sample's 0.912 maximum.  The
accounting therefore carries the slowdown that would spend the
allowance (about twofold) instead of pretending the maxima are
ceilings, and uncontended re-measurement is owed before any
deployment number is derived from these.

The verdicts, in :func:`reserve_cpu_accounting` and
:func:`coordinator_phase_accounting`:

1. **The oracle's signing fits the allowance with room.**  Worst
   measured terms: Round 0 3.32 + second certificate 1.12 +
   signing 1.049 = 5.489 of the 11 seconds.  The remaining 5.511
   is the honest remainder for what is still unmeasured -- durable
   burn and state fsyncs on operator disks, authenticated-frame
   cryptography outside the handshakes, config and job loading --
   stated as a remainder, never as proof those fit.  A slower
   operator machine scales every term; at roughly twice this
   machine's CPU cost the measured terms alone would spend the
   allowance, which is the deployment measurement still owed
   (uncontended hardware, a real BIP340 library would shrink every
   term here by orders of magnitude).
2. **The coordinator fits its phases, but not by construction at
   the deadline.**  All partials together (2.564 CPU s worst) sit
   well inside the 7-second phase, and the last partial with
   aggregation (1.000) inside the collect's one-I/O-timeout join
   grace (1.75 s) *alone*.  But handlers serialise under the
   collect lock: seven partials all landing just before the phase
   deadline need 2.564 s of handler CPU against that 1.75 s grace,
   so the tail is dropped as silent -- a liveness refusal, never a
   wrong signature.  The bound is stated exactly: a common arrival
   must land at least 0.814 s before the deadline at these numbers.
   Honest oracles sign in about 0.6 s after the round-2 request, so
   the failure needs wide-area delay or a peer timing its frame;
   the named fixes, not done here, are deriving the collect grace
   from the handler's priced CPU instead of one I/O timeout, or
   verifying partials outside the lock as the agreement's hostile
   frames now do.  The same shape applies to any collect phase
   whose handler verifies signatures; only signing is priced here.

Closed since (2026-12-18, later): both named fixes were priced.
Verification outside the lock buys nothing in this code -- pure
Python under one GIL, seven partial verifications in seven threads
the same CPU as serial (0.62 against 0.61) -- so the duplicate and
misplaced CPU was cut (the session derivation paid at the
commitments, z_i*G memoised as the public point it is; partials
2.564 -> 1.415 CPU seconds at seven, no verification dropped) and
the collect grace derived from each handler's priced CPU with half
again as headroom, for proposals and acceptances too
(``slot_deadlines.collect_grace_seconds``).  A common arrival at
the deadline now fits at the measured numbers; the residues are
named there (grace outside the reserve sum, oracle waits not
synchronised to a coordinator driver that does not exist yet, the
handshake accept phase's own tail).

Hostile signing traffic is bounded by construction and counted in
``tests/test_signing_cpu_budget.py``: one frame per peer per phase
under the junk budget, an invalid partial verified once and then
the session aborted (later frames refused with zero verifications),
exact duplicates answered from state with no verification, a
participant that signs at most once and refuses a different
round-2 list by byte comparison, and -- fixed with this module --
wire lists capped at the seven-signer oracle set and an
over-digit-limit integer refused as ``WireError`` instead of
escaping as a plain ``ValueError``.  Repeated epochs re-spend the
offer's certificate verifications but never the signing: the same
participant returns the identical commitment and partial, and the
stress reserve is one epoch by construction anyway
(``slot_deadlines.phase_for_epochs``).

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import os
import statistics
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper",
              _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
import coordinator as co  # noqa: E402
import frost  # noqa: E402
import slot_deadlines as sd  # noqa: E402

__all__ = [
    "ROUND0_CPU_MAX_SECONDS", "CERTIFICATE_CPU_MAX_SECONDS",
    "ORACLE_SIGNING_CPU", "COORDINATOR_SIGNING_CPU",
    "COORDINATOR_PILEUP_CPU",
    "reserve_cpu_accounting", "coordinator_phase_accounting",
    "measure_signing",
]

#: Cited maxima from ``SLOT_BUDGET.md`` (2026-12-18, seven
#: processes, CPU time): Round 0 whole, and the quorum-certificate
#: verification inside it -- charged again for the offer's second
#: verification (header).
ROUND0_CPU_MAX_SECONDS = 3.32
CERTIFICATE_CPU_MAX_SECONDS = 1.12

#: This module's sample (header): median/max CPU seconds by
#: selected-set size, five fresh stress sessions each.  The budget
#: charges maxima; medians are published so the spread is visible.
ORACLE_SIGNING_CPU = {
    6: {"median": 0.839, "max": 0.912, "round2_max": 0.487},
    7: {"median": 0.949, "max": 1.049, "round2_max": 0.610},
}
COORDINATOR_SIGNING_CPU = {
    6: {"median": 2.149, "max": 2.242, "partials_max": 2.240,
        "last_partial_max": 0.850},
    7: {"median": 2.409, "max": 2.569, "partials_max": 2.564,
        "last_partial_max": 1.000},
}

#: The same pile-up after the deadline-tail fix (2026-12-18, later;
#: five fresh sessions a size, shared contended machine, load up to
#: 14.2, CPU time).  The session derivation (0.51-0.58 CPU seconds)
#: is paid when the commitments complete, and aggregation's
#: re-verification no longer re-pays z_i*G (about 0.6): commitments
#: 0.003 -> 0.603 at seven, partials 2.564 -> 1.415, the last with
#: aggregation 1.000 -> 0.355.  No verification was dropped -- every
#: partial is still checked on receipt and again in aggregation,
#: the comparison made in full; only a deterministic public point
#: is memoised.  Verifying outside the collect lock was priced and
#: refused: pure Python under one GIL, seven verifications in seven
#: threads measured the same CPU as serial.  The collect grace is
#: therefore derived from this CPU (``slot_deadlines.
#: collect_grace_seconds``), for every collect handler, not signing
#: alone.
COORDINATOR_PILEUP_CPU = {
    6: {"commitments_max": 0.559, "partials_max": 1.250,
        "last_partial_max": 0.416},
    7: {"commitments_max": 0.603, "partials_max": 1.415,
        "last_partial_max": 0.355},
}


def _measured_selected(selected):
    if isinstance(selected, bool) or selected not in ORACLE_SIGNING_CPU:
        raise ValueError(
            f"selected set of {selected!r} was not measured; the "
            f"stress offer names {sorted(ORACLE_SIGNING_CPU)} signers "
            f"and this budget invents no number for another size")
    return selected


def reserve_cpu_accounting(selected=7):
    """The oracle's 11-second allowance as named terms plus remainder.

    Measured terms at their sample maxima; the remainder is what
    fsyncs, frame cryptography and loading -- still unmeasured --
    must fit, never a claim that they do.
    """
    selected = _measured_selected(selected)
    terms = {
        "round0_cpu_s": ROUND0_CPU_MAX_SECONDS,
        "offer_second_certificate_cpu_s": CERTIFICATE_CPU_MAX_SECONDS,
        "frost_signing_cpu_s": ORACLE_SIGNING_CPU[selected]["max"],
    }
    measured = sum(terms.values())
    allowance = sd.RESERVE_CPU_ALLOWANCE_SECONDS
    return {
        "selected_signers": selected,
        **terms,
        "measured_total_cpu_s": measured,
        "reserve_cpu_allowance_s": allowance,
        "measured_terms_fit": measured <= allowance,
        "unmeasured_remainder_s": allowance - measured,
        # How much slower than the sampled machine an operator may
        # be before the measured terms alone spend the allowance.
        "cpu_slowdown_that_spends_allowance": allowance / measured,
    }


def coordinator_phase_accounting(selected=7):
    """Coordinator signing CPU against the phases it sits inside.

    The collect join grace is derived from the handler's priced
    CPU past the phase deadline (``slot_deadlines.
    collect_grace_seconds``); handlers serialise under the collect
    lock, so the honest bounds are the three below, not one
    comfortable average.  CPU is the post-fix pile-up
    (``COORDINATOR_PILEUP_CPU``); the pre-fix sample stays above.
    """
    selected = _measured_selected(selected)
    cpu = COORDINATOR_PILEUP_CPU[selected]
    phase = sd.DERIVED_PHASE_DEADLINE_SECONDS
    grace = sd.collect_grace_seconds("partials",
                                     sd.DERIVED_IO_TIMEOUT_SECONDS)
    return {
        "selected_signers": selected,
        "phase_deadline_s": phase,
        "collect_join_grace_s": grace,
        "partials_all_cpu_max_s": cpu["partials_max"],
        "commitments_all_cpu_max_s": cpu["commitments_max"],
        "commitments_collect_grace_s": sd.collect_grace_seconds(
            "commitments", sd.DERIVED_IO_TIMEOUT_SECONDS),
        "last_partial_with_aggregate_cpu_max_s":
            cpu["last_partial_max"],
        "oracle_round2_cpu_max_s":
            ORACLE_SIGNING_CPU[selected]["round2_max"],
        "partials_fit_phase_from_its_start": cpu["partials_max"] <= phase,
        "last_partial_alone_fits_grace":
            cpu["last_partial_max"] <= grace,
        "all_partials_at_deadline_fit_grace":
            cpu["partials_max"] <= grace,
        # Seconds before the deadline a common arrival of every
        # partial must land by, at the sampled maxima; zero would
        # mean the grace alone covers it.
        "common_arrival_must_precede_deadline_s":
            max(0.0, cpu["partials_max"] - grace),
    }


# --- the harness that produced the numbers ------------------------------


def _timed(fn):
    started = time.process_time()
    result = fn()
    return result, time.process_time() - started


def _cold():
    # A node is its own process; the harness must not let one role
    # inherit another's memoised session (header).
    frost._session_context.cache_clear()
    frost._public_mul.cache_clear()


def _one_session(setup, rep, selected):
    public = setup.public
    sid = hashlib.sha256(f"signing-budget sid {rep} {selected}"
                         .encode()).digest()
    msg = hashlib.sha256(f"signing-budget msg {rep} {selected}"
                         .encode()).digest()
    out = {}
    peers = {}
    for i in selected:
        if i != 1:
            peers[i] = co.SigningParticipant(
                "stress", public, sid, msg, selected,
                frost.Signer(public, setup.share(i)))
    wires = {i: p.commitment_wire() for i, p in peers.items()}
    _cold()
    signer, out["oracle_signer_construct"] = _timed(
        lambda: frost.Signer(public, setup.share(1)))
    mine = co.SigningParticipant("stress", public, sid, msg,
                                 selected, signer)
    wires[1], out["oracle_commitment"] = _timed(mine.commitment_wire)
    coord = co.SigningCoordinator(
        "stress", public, sid, msg, selected,
        deadline=time.monotonic() + 1e6)
    round2 = None
    for i in selected:
        round2 = coord.receive_commitment(i, wires[i]) or round2
    partials = {}
    # The coordinator now derives the session when the commitments
    # complete; a real oracle is its own process and inherits none
    # of that memo, so cold again before timing its round 2.
    _cold()
    partials[1], out["oracle_round2_sign"] = _timed(
        lambda: mine.receive_round2(round2))
    for i, p in peers.items():
        partials[i] = p.receive_round2(round2)
    _cold()
    fresh = co.SigningCoordinator(
        "stress", public, sid, msg, selected,
        deadline=time.monotonic() + 1e6)
    _, out["coord_commitments_all"] = _timed(lambda: [
        fresh.receive_commitment(i, wires[i]) for i in selected])
    times = []
    for i in selected:
        _, dt = _timed(lambda i=i: fresh.receive_partial(i, partials[i]))
        times.append(dt)
    out["coord_partial_first"] = times[0]
    out["coord_partials_middle_total"] = sum(times[1:-1])
    out["coord_partial_last_incl_aggregate"] = times[-1]
    out["coord_partials_all"] = sum(times)
    _cold()
    ok, out["oracle_result_schnorr_verify"] = _timed(
        lambda: bip340.schnorr_verify(public.group_pubkey, msg,
                                      fresh.signature))
    if not ok:
        raise RuntimeError("the measured session did not verify; "
                           "no number from it is published")
    out["oracle_total"] = (out["oracle_signer_construct"]
                           + out["oracle_commitment"]
                           + out["oracle_round2_sign"]
                           + out["oracle_result_schnorr_verify"])
    out["coord_total"] = (out["coord_commitments_all"]
                          + out["coord_partials_all"])
    return out


def measure_signing(reps=5, selected_sizes=(6, 7)):
    """Fresh stress sessions per size; rows, medians, maxima, load.

    CPU time, not wall: on a contended machine the wall is the
    neighbours, and re-measurement on uncontended operator hardware
    is the deployment check this sample does not replace.
    """
    if isinstance(reps, bool) or not isinstance(reps, int) \
            or not 1 <= reps <= 50:
        raise ValueError(f"reps {reps!r} is not a sample size in 1..50")
    setup = frost.dealer_setup(frost.TIER_THRESHOLDS["stress"],
                               frost.ORACLE_COUNT)
    report = {"cpu_count": os.cpu_count(), "reps": reps, "sizes": {}}
    for size in selected_sizes:
        selected = tuple(range(1, size + 1))
        rows = [_one_session(setup, rep, selected)
                for rep in range(reps)]
        report["sizes"][size] = {
            "load_average": os.getloadavg(),
            "rows": rows,
            "summary": {k: {"median": statistics.median(r[k] for r in rows),
                            "min": min(r[k] for r in rows),
                            "max": max(r[k] for r in rows)}
                        for k in rows[0]},
        }
    return report


def main():
    print(json.dumps({
        "reserve_cpu": {n: reserve_cpu_accounting(n) for n in (6, 7)},
        "coordinator_phases":
            {n: coordinator_phase_accounting(n) for n in (6, 7)},
        "measured": measure_signing(),
    }, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

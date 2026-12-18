"""Slot deadlines derived from the slot, not defaulted beside it.

``SLOT_BUDGET.md`` (2026-12-18) measured the stress slot's two
60-second halves and named three fixes it did not smuggle in:
fetch the venues in parallel, a stress-aware per-venue timeout
with its liveness price, and phase deadlines derived from the
reserve instead of a 60-second default that lets one silent peer
spend the whole reserve in a single phase.  The parallel fetch is
the fetcher's (``satd-oracle/oracle.py::fetch_minute_medians``);
this module owns the arithmetic the other two are derived from,
in one place, so the agreement's defaults, the scheduled node's
fetch timeout and the socket policy's defaults cannot drift apart
into three private opinions about the same 60 seconds.

Before the start (60 s: a stress slot opens at ``twap_end+60``,
its latest start is ``twap_end+120``).  The half must hold, in
order, a fetch, the window agreement at its full deadlines, a
second fetch with the window fixed, and the job build::

    60 = 2 x (fetch network timeout + parse allowance)
         + agreement (20 observation + 15 acceptance)
         + judgment allowance + job-build allowance

The agreement's 20 + 15 are its existing policy numbers, moved
here unchanged.  The parse allowance is the fetcher's measured
one (1 s; an honest venue's code is about 3 ms, a payload at the
byte cap about 220 ms a venue under one GIL).  The job-build
allowance is 1 s of policy against a measured build under a
millisecond -- room for a slow disk and a contended interpreter,
stated as policy, not dressed as a measurement.  What remains
for the network is therefore (60 - 35 - 2 - 2 - 1) / 2 = **10
seconds a venue**, all venues in parallel under one deadline.
The judgment allowance is the term the first version of this sum
named and did not charge: the driver checked the clock after
deciding and certifying, so a judgment begun at the slot end --
about 4.4 CPU seconds at the store cap, every record verified at
ingest and again in the judgment, on every store change -- ran
past the half it was supposed to fit.  The records' signature
answers are now memoised by the node that verified them at ingest
(``window_agreement.VerifiedSignatures``; structure and arithmetic
still re-checked), which measured the judgment itself under a
millisecond of CPU, leaving one acceptance signature and its
verification (about 0.24 CPU seconds together) plus the durable
burn inside it; 2 s is policy headroom over that (the result
file is published after the check, its fsync the job build's
clock gate still judges), the driver
starts no network work at or after the slot end, and an outcome
established after the allowance is refused by name rather than
spent.  Before:
three venues sequentially at 15 s, twice, permitted 90 s of
timeouts against this half.  After: 2 x 11 + 35 + 2 + 1 = 60, the
half exactly, at the code's own worst cases for the terms the
code bounds.  The liveness price, named: a venue answering in
10-15 s, which the old timeout admitted, is now a missing source
while a stress start is still reachable -- silence for that slot,
where the old arithmetic admitted the answer and then missed the
stress start anyway whenever more than one term ran long.  Once
the stress start has passed, only the normal window remains, its
join window is 480 s, and the fetcher's unhurried 15 s returns:
the tight timeout is never charged to a slot that no longer needs
it.  Terms the code does not bound stay named, not absorbed: one
in-flight hostile frame can hold the driver lock for its own
verifications (a frame at the wire cap is 28 records; distinct
forged signatures measured about 4.2 CPU seconds, exact repeats
now one verification), so the driver's *return* can be delayed
past the allowance even though the late outcome is refused; a
memo evicted by a flood of distinct valid signatures makes the
judgment pay BIP340 again and likely miss the allowance, again a
named refusal, never a wrong window; and a node that wakes after
the slot opens has less than the half.  The job build's
post-fetch clock check remains the gate -- late is a declared failure, never a long window.

The reserve (60 s if the start was at the deadline).  One oracle
in one coordinator epoch waits in four named phases -- the
proposal set, the signing offer, round 2, the result -- and
makes two handshakes and four sends (proposal, acceptance,
commitment, partial).  A handshake is a phase, not an I/O
operation -- the first version of this arithmetic priced it as
one and the real-TCP suite refused it at once: a coordinator
serialises seven handshakes' crypto behind its adapter lock, so
the last oracle's handshake legitimately waits for six others'
pure-Python verification, and a two-second total deadline
established three oracles of seven.  Each handshake is still one
total deadline rather than five flights of one timeout each.
With an I/O timeout of a quarter phase and 11 s of the reserve
left unallocated for local crypto and disk (policy: Round 0
measured 3.18-3.32 CPU seconds a node, FROST signing and fsyncs
are unmeasured, so 11 is a stated allowance, never a claim they
fit it)::

    60 = 6 phases + 4 x (phase / 4) + 11   ->   phase = 7 s,
    I/O = 1.75 s, retry wait = 1.75 s (a quarter phase, so the three
    exact-frame retransmissions can all happen inside one phase)

Before: phase 60 s, I/O 15 s -- one silent coordinator spent the
whole reserve in the first phase, a handshake alone could spend
75 s of flight timeouts, and a frame that became readable at the
deadline bought a further full I/O timeout past it.  After: a
phase deadline bounds the frame read itself, a handshake is one
deadline, and the six phases plus their sends sum to 49 of the 60.
What this does **not** close, stated plainly: gossip's pinned
window runs before the coordinator path and is not in the 60;
a second coordinator epoch is not in the 60 (priced below); a
coordinator's
accept phase at 8 s presumes oracles that start together, which
unsynchronised clocks and wakes do not promise; and FROST signing
CPU sits inside the unallocated 11 s only as a hope with a number
on it.  An explicit pinned policy can still choose other numbers
-- deployment owns that choice -- but ``policy_fits_reserve``
says, with the same arithmetic, whether the choice fits, instead
of the config copying a default nobody summed.

A second coordinator epoch, priced instead of hoped for
(``policy_fits_reserve(..., epochs=2)``, ``phase_for_epochs``).
One epoch's bounded waits are 49 s and the CPU allowance 11, so
the reserve has exactly zero slack: a failed epoch that spent any
time at all, followed by an epoch that waits out its phases, is
over 60 by that time, and two worst-case epochs are 109 s -- a
reserve a stress slot only has if it started about 49 s before
its latest start.  Fitting two worst-case epochs into 60 by
construction means halving the phase to 3.5 s (I/O 0.875 s), and
the one measurement that bears on that is against it: a
two-second handshake deadline established three oracles of seven
in the real-TCP suite, because the coordinator serialises seven
handshakes' pure-Python crypto behind its lock, and nothing
measured since says 3.5 s holds on an operator's machine.  So the
stress slot stays one epoch by construction and the second epoch
is what an early start or the normal window buys, never a promise
the deadlines make: coordinator failure late in a stress slot is
silence and the next slot, which is the failure direction every
other term here already chose.  Gossip's pinned window is still
outside the 60 on top of this, unnamed by no one.

Venue absence: decided, unchanged, with numbers.  Three candle
venues, ``MIN_SOURCES`` three, so one absent venue is silence.
Lowering the rule to two was priced and refused.  With three
venues one forged venue cannot move the price outside the honest
venues' own spread: inside the 1% discard tolerance the median
is an honest close or between two, outside it the discard leaves
two and the minute refuses (run, not asserted: two venues at
100,000 and one at 100,900 attest 100,000; one at 102,020 is a
``SourceDisagreementError``).  With two venues the median is the
mean and there is no third reading to disagree with: one forged
venue at 102,020.20 -- the most the same 1% tolerance keeps --
attests 101,010.10, **+1.01% wrong, silently**, and no rule over
two numbers can say which one lied.  The availability bought is
real but it is bought with the price: under a labelled
independent-missing hypothesis (venues fail correlatedly, so
these are bounds on a story, not a forecast), a 5% per-venue
missing rate silences 14.3% of slots at 3-of-3, 0.7% at 2-of-3,
and 1.4% at 3-of-4.  A fourth venue therefore buys nearly all of
the availability and none of the wrong price, which is why the
venue set's own gate (five reachable, two kinds,
``oracle.source_set_gate``) stays the fix and this module invents
no feed to satisfy it.  Silence delays a vault; a wrong price
settles it.

Nothing here opens a socket, fetches a venue or touches funds.
Signet/test design only.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import oracle  # noqa: E402
import session_scheduler as sch  # noqa: E402
import threshold_policy as tp  # noqa: E402

__all__ = [
    "AGREEMENT_OBSERVATION_SECONDS", "AGREEMENT_ACCEPTANCE_SECONDS",
    "JOB_BUILD_ALLOWANCE_SECONDS", "FETCHES_PER_SLOT",
    "AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS", "phase_for_epochs",
    "STRESS_FETCH_TIMEOUT_SECONDS", "before_start_seconds",
    "fetch_timeout_for", "ORACLE_PHASES_PER_EPOCH",
    "ORACLE_IO_OPERATIONS_PER_EPOCH", "RESERVE_CPU_ALLOWANCE_SECONDS",
    "DERIVED_PHASE_DEADLINE_SECONDS", "DERIVED_IO_TIMEOUT_SECONDS",
    "DERIVED_RETRY_WAIT_SECONDS", "policy_fits_reserve",
    "deadline_arithmetic",
]

#: The window agreement's existing policy deadlines, unchanged,
#: owned here so the fetch timeout is derived against the numbers
#: the driver actually runs.
AGREEMENT_OBSERVATION_SECONDS = 20.0
AGREEMENT_ACCEPTANCE_SECONDS = 15.0
#: Policy, against a measured job build under a millisecond.
JOB_BUILD_ALLOWANCE_SECONDS = 1.0
#: Policy headroom over the measured final judgment (memoised
#: decide and certificate under a millisecond of CPU, one
#: acceptance signature plus its verification about 0.24 CPU
#: seconds, the durable burn's fsync unmeasured on operator
#: disks).  The driver refuses an outcome established after it.
AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS = 2.0
#: Observe, agree, fetch again with the window fixed.
FETCHES_PER_SLOT = 2


def before_start_seconds():
    """The stress half before the latest start, read off a slot."""
    slot = sch.next_session("ab" * 32, 1_796_000_000)
    return (slot.latest_start(tp.STRESS_WINDOW_SECONDS)
            - slot.opens_at)


def _stress_fetch_timeout():
    remaining = (before_start_seconds()
                 - AGREEMENT_OBSERVATION_SECONDS
                 - AGREEMENT_ACCEPTANCE_SECONDS
                 - AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS
                 - JOB_BUILD_ALLOWANCE_SECONDS)
    per_fetch = remaining / FETCHES_PER_SLOT
    timeout = per_fetch - oracle.FETCH_PARSE_ALLOWANCE_SECONDS
    if timeout <= 0:
        raise RuntimeError(
            "the published slot numbers leave no fetch timeout; "
            "re-derive the budget instead of running a negative one")
    return timeout


#: 10 s at the published numbers; see the header for the sum.
STRESS_FETCH_TIMEOUT_SECONDS = _stress_fetch_timeout()


def fetch_timeout_for(slot, now):
    """The per-venue network timeout for fetching ``slot`` at ``now``.

    The derived stress timeout while a stress start is still
    reachable; the fetcher's unhurried default once only the
    normal window remains, whose join window needs no tightness.
    A clock reading that is not a number refuses here rather than
    silently picking a side.
    """
    if isinstance(now, bool) or not isinstance(now, (int, float)) \
            or not math.isfinite(now):
        raise ValueError(f"clock reading {now!r} is not a finite instant")
    if now <= slot.latest_start(tp.STRESS_WINDOW_SECONDS):
        return STRESS_FETCH_TIMEOUT_SECONDS
    return float(oracle.DEFAULT_FETCH_TIMEOUT_SECONDS)


# --- the reserve ---------------------------------------------------------

#: Two handshakes (a coordinator serialises seven behind its
#: adapter lock; see the header) plus proposal set, signing offer,
#: round 2 and result: the waits one oracle makes in one
#: coordinator epoch (``round0_socket.py``,
#: ``ReplacingRound0Oracle._attempt`` plus ``_sign``).
ORACLE_PHASES_PER_EPOCH = 6
#: Four sends: proposal, acceptance, commitment, partial.
#: Retransmissions happen inside their phase's deadline, not
#: after it.
ORACLE_IO_OPERATIONS_PER_EPOCH = 4
#: Unallocated reserve for local crypto and disk.  Policy; Round 0
#: measured 3.18-3.32 CPU seconds a node, FROST signing and
#: fsyncs unmeasured.  Gossip and a second epoch are not in here.
RESERVE_CPU_ALLOWANCE_SECONDS = 11.0
_IO_PER_PHASE = 0.25     # one I/O operation, as a fraction of a phase


def _derived_phase():
    budget = sch.SESSION_RESERVE_SECONDS - RESERVE_CPU_ALLOWANCE_SECONDS
    phases = (ORACLE_PHASES_PER_EPOCH
              + ORACLE_IO_OPERATIONS_PER_EPOCH * _IO_PER_PHASE)
    phase = budget / phases
    if phase <= 0:
        raise RuntimeError(
            "the reserve leaves no phase deadline; re-derive the "
            "budget instead of running a negative one")
    return phase


#: 7 s, 1.75 s and 1.75 s at the published numbers; see the header.
DERIVED_PHASE_DEADLINE_SECONDS = _derived_phase()
DERIVED_IO_TIMEOUT_SECONDS = DERIVED_PHASE_DEADLINE_SECONDS * _IO_PER_PHASE
DERIVED_RETRY_WAIT_SECONDS = DERIVED_PHASE_DEADLINE_SECONDS * _IO_PER_PHASE


def _checked_epochs(epochs):
    if isinstance(epochs, bool) or not isinstance(epochs, int) \
            or not 1 <= epochs <= 16:
        raise ValueError(
            f"epochs {epochs!r} is not a count of coordinator "
            "epochs (1..16); a budget for a fractional or negative "
            "epoch is refused, not rounded")
    return epochs


def phase_for_epochs(epochs, *, reserve=None):
    """The phase deadline ``epochs`` worst-case epochs would need.

    Arithmetic, not a recommendation: two epochs in the 60-second
    reserve is a 3.5-second phase, and the header states the
    measurement that is against running one.
    """
    epochs = _checked_epochs(epochs)
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    budget = reserve - RESERVE_CPU_ALLOWANCE_SECONDS
    units = epochs * (ORACLE_PHASES_PER_EPOCH
                      + ORACLE_IO_OPERATIONS_PER_EPOCH * _IO_PER_PHASE)
    if budget <= 0:
        raise ValueError("the reserve leaves no phase deadline at all")
    return budget / units


def policy_fits_reserve(policy, *, reserve=None, epochs=1):
    """(fits, seconds the policy's own worst case spends).

    One oracle, ``epochs`` epochs, the header's count: every phase
    waited out, every I/O operation at its timeout, plus the
    unallocated CPU allowance once (local crypto is mostly the
    epoch that succeeds; a failed epoch's crypto is inside the
    same stated allowance, not measured apart).  Gossip and a
    coordinator's accept window are outside the sum, so fitting is
    necessary, never sufficient -- which the caller is told by the
    name of the second number, not left to guess.
    """
    epochs = _checked_epochs(epochs)
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    handshake = max(policy.phase_deadline, policy.io_timeout)
    per_epoch = (2 * handshake
                 + (ORACLE_PHASES_PER_EPOCH - 2) * policy.phase_deadline
                 + ORACLE_IO_OPERATIONS_PER_EPOCH * policy.io_timeout)
    spent = epochs * per_epoch + RESERVE_CPU_ALLOWANCE_SECONDS
    return spent <= reserve, spent


def deadline_arithmetic():
    """Both halves, read from the code that owns the numbers."""
    fetch = (STRESS_FETCH_TIMEOUT_SECONDS
             + oracle.FETCH_PARSE_ALLOWANCE_SECONDS)
    return {
        "before_start_stress_s": before_start_seconds(),
        "stress_fetch_network_timeout_s": STRESS_FETCH_TIMEOUT_SECONDS,
        "fetch_parse_allowance_s": oracle.FETCH_PARSE_ALLOWANCE_SECONDS,
        "fetches_per_slot": FETCHES_PER_SLOT,
        "agreement_observation_s": AGREEMENT_OBSERVATION_SECONDS,
        "agreement_acceptance_s": AGREEMENT_ACCEPTANCE_SECONDS,
        "job_build_allowance_s": JOB_BUILD_ALLOWANCE_SECONDS,
        "agreement_judgment_allowance_s":
            AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS,
        "before_start_worst_case_s": (
            FETCHES_PER_SLOT * fetch
            + AGREEMENT_OBSERVATION_SECONDS
            + AGREEMENT_ACCEPTANCE_SECONDS
            + AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS
            + JOB_BUILD_ALLOWANCE_SECONDS),
        "session_reserve_s": sch.SESSION_RESERVE_SECONDS,
        "oracle_phases_per_epoch": ORACLE_PHASES_PER_EPOCH,
        "oracle_io_operations_per_epoch":
            ORACLE_IO_OPERATIONS_PER_EPOCH,
        "reserve_cpu_allowance_s": RESERVE_CPU_ALLOWANCE_SECONDS,
        "derived_phase_deadline_s": DERIVED_PHASE_DEADLINE_SECONDS,
        "derived_io_timeout_s": DERIVED_IO_TIMEOUT_SECONDS,
        "derived_retry_wait_s": DERIVED_RETRY_WAIT_SECONDS,
        "reserve_worst_case_s": (
            ORACLE_PHASES_PER_EPOCH * DERIVED_PHASE_DEADLINE_SECONDS
            + ORACLE_IO_OPERATIONS_PER_EPOCH
            * DERIVED_IO_TIMEOUT_SECONDS
            + RESERVE_CPU_ALLOWANCE_SECONDS),
        # The second epoch, in the same arithmetic (header): not
        # in the 60, and what fitting it would cost the phase.
        "two_epochs_worst_case_s": (
            2 * (ORACLE_PHASES_PER_EPOCH
                 * DERIVED_PHASE_DEADLINE_SECONDS
                 + ORACLE_IO_OPERATIONS_PER_EPOCH
                 * DERIVED_IO_TIMEOUT_SECONDS)
            + RESERVE_CPU_ALLOWANCE_SECONDS),
        "phase_for_two_epochs_s": phase_for_epochs(2),
    }

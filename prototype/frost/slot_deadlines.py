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
it.  Terms since bounded (``SLOT_BUDGET.md``): a hostile frame's
verifications run outside the driver lock in chunks (a lock hold
contains none; 28 a frame at most, unproductive ones budgeted a
peer a slot), and the signature memo is partitioned so a flood
cannot evict an honest positive -- though the CPU still shares one
GIL with the judgment.  A node that wakes after the slot opens has
less than the half.  The job build's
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
measured 3.18-3.32 CPU seconds a node; FROST signing and the
offer's second certificate verification have since been measured
into it (``signing_budget.py``: 5.489 worst of the 11), fsyncs
still unmeasured in the remainder)::

    60 = 2 skew + 6 phases + 4 x (phase / 4) + 4 collect graces
         + 2 handshake graces + 11
         ->   phase about 4.555 s, I/O and retry wait about 1.139 s
    (a quarter phase, so the three exact-frame retransmissions can
    all happen inside one phase)

The graces were the term this sum first left out, old one-I/O-timeout
grace and derived grace alike: a collect returns at its wire deadline
plus its grace and the next phase cannot start before it returns, so
at the old 7-second phase a worst epoch was 67.456 s against the 60
it claimed.  Counting them (``collect_grace_total_seconds``; each
grace the larger of the I/O timeout and its handler's priced CPU with
half again as headroom) makes the phase piecewise linear, solved on
its piece in ``_phase_for_budget``.  The price, named: the phase
shrank from 7 s to about 5.978, and counting the handshake tails
and start skew below shrank it again to about 4.555; the one
handshake measurement (2 s established three oracles of seven)
does not say 4.555 holds on
an operator's machine -- uncontended operator hardware remains the
deployment measurement owed, and a phase that does not hold is
silence, never a wrong record.  An oracle's waits span the timeline
they wait through (``oracle_wait_seconds``), and the coordinator's
phases run back to back in ``coordinator_driver.py``.  The last
three uncounted terms are now counted too (2026-12-18, later;
``SLOT_BUDGET.md``): both handshake accept tails (2.772 CPU
seconds of serialised coordinator crypto for seven, a 4.158-second
grace each -- before, the accept joined only to its wire deadline
and a late handshake could mutate the connection table after the
phase returned, and seven stalled strangers could spend every
slot), a 2-second start-skew allowance (policy; a refused connect
is retried inside it instead of losing the epoch at once), and the
coordinator's between-phases CPU inside the 11 (the offer build
3.392 CPU seconds, which the oracle's offer wait used to charge
one I/O timeout for, plus the broadcast -- a liveness defect at
any contention).  Broadcasts are one deadline for every peer, not
serial sends, so the four I/O terms above are the broadcast worst
case, not a quarter of it.  The 11 is now tight in the conservative
sum (oracle 5.489 + offer and result with headroom about 5.307 =
10.796, though much oracle CPU sits inside phases this sum also
waits out in full).  Since measured: the consensus memo frees the
oracle's second certificate and a fresh burn store's fsyncs fit the
remainder, while the unpruned store's growth disproves the general
claim (``SLOT_BUDGET.md``, last section).

Before: phase 60 s, I/O 15 s -- one silent coordinator spent the
whole reserve in the first phase, a handshake alone could spend
75 s of flight timeouts, and a frame that became readable at the
deadline bought a further full I/O timeout past it.  After: a
phase deadline bounds the frame read itself, a handshake is one
deadline, and the six phases, their sends and the graces sum to 49
of the 60.
What this does **not** close, stated plainly: gossip's pinned
window runs before the coordinator path, fits no slack in the 60,
and is priced below (``phase_for_gossip``);
a second coordinator epoch is not in the 60 (priced below); a
coordinator's
accept phase at 8 s presumes oracles that start together, which
unsynchronised clocks and wakes do not promise; and the
coordinator's signing handlers, priced in ``signing_budget.py``,
once did not fit the collect grace if every partial landed at the
deadline; the grace is now derived from each handler's priced CPU
(``collect_grace_seconds``) and counted in this sum.  An explicit pinned policy can still choose other numbers
-- deployment owns that choice -- but ``policy_fits_reserve``
says, with the same arithmetic, whether the choice fits, instead
of the config copying a default nobody summed.

A second coordinator epoch, priced instead of hoped for
(``policy_fits_reserve(..., epochs=2)``, ``phase_for_epochs``).
One epoch's bounded waits are 47 s, skew 2 and the CPU allowance
11, so
the reserve has exactly zero slack: a failed epoch that spent any
time at all, followed by an epoch that waits out its phases, is
over 60 by that time, and two worst-case epochs are 107 s -- a
reserve a stress slot only has if it started about 47 s before
its latest start.  Fitting two worst-case epochs into 60 by
construction means a phase of about 1.231 s (the graces do not
halve with the phase), and
the one measurement that bears on that is against it: a
two-second handshake deadline established three oracles of seven
in the real-TCP suite, because the coordinator serialises seven
handshakes' pure-Python crypto behind its lock, and nothing
measured since says 1.231 s holds on an operator's machine.  So the
stress slot stays one epoch by construction and the second epoch
is what an early start or the normal window buys, never a promise
the deadlines make: coordinator failure late in a stress slot is
silence and the next slot, which is the failure direction every
other term here already chose.  Gossip's pinned window is priced in
``phase_for_gossip``: zero slack at the defaults, any window
bought from the phase.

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
    "deadline_arithmetic", "phase_for_gossip",
    "COLLECT_HANDLER_CPU_MAX_SECONDS", "COLLECT_GRACE_HEADROOM",
    "collect_grace_seconds", "collect_grace_total_seconds",
    "oracle_wait_seconds", "ORACLE_WAITS",
    "gossip_seconds_that_fit", "HANDSHAKE_SERIAL_CPU_SECONDS",
    "HANDSHAKE_ACCEPTS_PER_EPOCH", "handshake_grace_seconds",
    "START_SKEW_ALLOWANCE_SECONDS", "OFFER_BUILD_CPU_SECONDS",
    "RESULT_VERIFY_CPU_SECONDS", "interphase_cpu_allowance_seconds",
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
#: Unallocated reserve for local crypto and disk.  Policy; the
#: measured terms inside it are Round 0 (3.32 CPU seconds worst),
#: the offer's second certificate verification (1.12) and FROST
#: signing (1.049 at seven selected) -- 5.489, in
#: ``signing_budget.py``.  The second certificate is memo hits
#: since 2026-12-18 and a fresh burn store's seven epoch writes
#: (0.821 s wall) fit the remainder on the measured disk -- but
#: the unpruned whole-file store does not stay fresh (8,760
#: sessions: 14.018 CPU seconds of rewrites), so fsync room is
#: not a general claim (``SLOT_BUDGET.md``).  Gossip and a second
#: epoch are not here.
RESERVE_CPU_ALLOWANCE_SECONDS = 11.0
_IO_PER_PHASE = 0.25     # one I/O operation, as a fraction of a phase


#: Every collect handler's priced CPU for a whole phase's pile-up --
#: all seven frames landing at the wire deadline, handlers serial
#: under the collect lock (``round0_socket._Server.collect``).
#: Measured 2026-12-18, shared contended machine, CPU time, real
#: code: seven proposal verifications 1.064-1.222, seven
#: acceptances 1.058-1.138, seven commitments including the session
#: derivation they now pay (``frost.derive_session``) at most 0.603
#: over five fresh sessions, seven partials with aggregation at
#: most 1.415 -- down from 2.564, because the derivation moved to
#: the commitments phase and aggregation's re-verification no longer
#: re-pays z_i*G (``signing_budget.py``).  Authenticated-frame
#: decryption and the junk budget's rejected frames ride in the
#: headroom below; an invalid partial aborts the session, so the
#: hostile pile-up is cheaper than the honest one, never dearer.
COLLECT_HANDLER_CPU_MAX_SECONDS = {
    "proposals": 1.222,
    "acceptances": 1.138,
    "commitments": 0.603,
    "partials": 1.415,
}
#: Policy.  A sample maximum is not a bound (a later smoke read
#: about 10% over one signing maximum), and the grace is wall time
#: against CPU measured: half again the priced CPU is the stated
#: allowance, so a machine half again as slow still lands its tail.
#: Beyond that the tail is dropped as silent, as before -- liveness,
#: never a wrong record.
COLLECT_GRACE_HEADROOM = 1.5

#: The handshake accept tail, measured 2026-12-18 (shared contended
#: machine, load about 3.9-6.8 on four cores, CPU time, real code,
#: one seven-oracle sample): the coordinator's serialised handshake
#: crypto is 1.198 CPU seconds of ``begin_handshake`` plus 1.573 of
#: ``finish_handshake`` for seven -- 2.772 in all, 0.468 the dearest
#: single handshake; the signing coordinator read 0.411 a handshake
#: at most, so the Round 0 number prices both accepts.  An oracle's
#: own side is 0.414 CPU seconds at most, in parallel on its own
#: machine.  Before this term existed the accept phase joined only
#: to its wire deadline while each handshake thread held a fresh
#: whole phase from whenever its connection landed, so a handshake
#: begun near the deadline was cut from the answer and could still
#: mutate the connection table after the phase returned.  Now
#: admission ends at the wire deadline, a priced grace (this CPU
#: with the same half-again headroom, the headroom also the only
#: room the flights after a deadline arrival have) joins the tail,
#: and both accepts' graces are counted in the reserve.
HANDSHAKE_SERIAL_CPU_SECONDS = 2.772
#: Accept oracles, accept signers.
HANDSHAKE_ACCEPTS_PER_EPOCH = 2
#: Policy, not a measurement: how far apart an oracle and the
#: coordinator may start the epoch (clocks, a late wake, a process
#: still starting) and still meet.  Before it existed a coordinator
#: one second late was a refused connection and a lost epoch at
#: once; the initiator now retries a refused connect inside this
#: allowance, and the allowance is counted once in the reserve, so
#: a coordinator that starts inside it still ends inside the 60.
#: Skew past it is silence and the next slot, never a longer slot:
#: freshness is the gate, and no allowance creates time.  Whether
#: real operators start inside 2 s is a deployment measurement
#: owed, stated, not assumed away.
START_SKEW_ALLOWANCE_SECONDS = 2.0
#: Coordinator CPU between phases, same sample as the handshake.
#: Building the signing offer after the acceptances collect returns
#: -- consensus over seven proposals, the quorum certificate, and
#: the certificate again inside the unsigned fields -- is 3.392 CPU
#: seconds, against the one I/O timeout (about 1.494 s then) the
#: oracle's offer wait used to charge for it plus the broadcast: a
#: liveness defect at any contention, since wall is never under
#: CPU.  The result's attestation verification is 0.146 CPU seconds
#: once (it was paid per peer, 1.000 for seven, before the exact-
#: input memo in ``round0_transport``); proposal-set, offer and
#: round-2 frames are milliseconds for all seven.  These terms ride
#: inside the 11-second CPU allowance below, now named there, and
#: the waits they sit in charge them with the usual headroom.  The
#: named cut has since been taken (2026-12-18, ``SLOT_BUDGET.md``):
#: the consensus half is 0.001 CPU seconds after ingest, counted at
#: zero BIP340 calls.  This constant deliberately does not move --
#: it is the cold-or-evicted ceiling the oracle's wait must survive,
#: and shrinking a wait buys no reserve while the 11 is fixed.
OFFER_BUILD_CPU_SECONDS = 3.392
RESULT_VERIFY_CPU_SECONDS = 0.146


def handshake_grace_seconds(io_timeout):
    """The join grace past an accept phase's wire deadline.

    The collect grace's shape for the one phase that had none: a
    connection admitted by the deadline is judged by the priced
    serial handshake CPU with half again as headroom (4.158 s at
    the measured number), floored at the I/O timeout.  Admission
    does not move, and a connection whose hello does not land
    inside one I/O timeout is closed, so a stalled stranger holds
    a slot for an I/O timeout, not a phase.
    """
    if isinstance(io_timeout, bool) \
            or not isinstance(io_timeout, (int, float)) \
            or not math.isfinite(io_timeout) or io_timeout <= 0:
        raise ValueError(f"I/O timeout {io_timeout!r} is not positive seconds")
    return max(float(io_timeout),
               HANDSHAKE_SERIAL_CPU_SECONDS * COLLECT_GRACE_HEADROOM)


def interphase_cpu_allowance_seconds(term):
    """A priced between-phases CPU term, with the usual headroom."""
    terms = {"offer_build": OFFER_BUILD_CPU_SECONDS,
             "result_verify": RESULT_VERIFY_CPU_SECONDS}
    if term not in terms:
        raise ValueError(
            f"interphase term {term!r} is not one of {sorted(terms)}; "
            "this budget invents no CPU for another step")
    return terms[term] * COLLECT_GRACE_HEADROOM



def _grace_floors():
    return (tuple(cpu * COLLECT_GRACE_HEADROOM
                  for cpu in COLLECT_HANDLER_CPU_MAX_SECONDS.values())
            + (HANDSHAKE_SERIAL_CPU_SECONDS * COLLECT_GRACE_HEADROOM,)
            * HANDSHAKE_ACCEPTS_PER_EPOCH)


def _phase_for_budget(budget, epochs=1):
    """The phase whose epoch(s) spend exactly ``budget`` seconds.

    One epoch at phase ``p`` (I/O a quarter phase) spends the six
    phases, four I/O operations and the four collect graces,
    ``max(p/4, priced CPU x headroom)`` each: piecewise linear in
    ``p``, with a breakpoint wherever the I/O timeout crosses a
    grace floor.  Solved on the piece the budget lands in, never
    iterated toward, so the derived defaults sum to the reserve
    by arithmetic rather than by approximation.  A budget the
    graces alone exhaust leaves no phase and is refused.
    """
    floors = _grace_floors()
    # Start skew once, not an epoch: only the epoch's opening
    # connect faces clocks; every later start is the driver's.
    per_epoch = (budget - START_SKEW_ALLOWANCE_SECONDS) / epochs
    if per_epoch <= sum(floors):
        raise ValueError(
            "the budget leaves no phase deadline at all once the "
            "collect graces are counted; refused by arithmetic, "
            "not run as a negative phase")
    units = (ORACLE_PHASES_PER_EPOCH
             + ORACLE_IO_OPERATIONS_PER_EPOCH * _IO_PER_PHASE)
    # Pieces in increasing p: between breakpoints the set of
    # graces still at their floor is fixed.
    points = [0.0] + sorted(f / _IO_PER_PHASE for f in floors)
    for low, high in zip(points, points[1:] + [math.inf], strict=False):
        floored = [f for f in floors if f / _IO_PER_PHASE > low]
        slope = units + (len(floors) - len(floored)) * _IO_PER_PHASE
        phase = (per_epoch - sum(floored)) / slope
        if low <= phase <= high:
            return phase
    raise RuntimeError("no piece of the phase budget matched; "
                       "the arithmetic, not the caller, is wrong")


def _derived_phase():
    budget = sch.SESSION_RESERVE_SECONDS - RESERVE_CPU_ALLOWANCE_SECONDS
    try:
        return _phase_for_budget(budget)
    except ValueError as exc:
        raise RuntimeError(
            "the reserve leaves no phase deadline; re-derive the "
            "budget instead of running a negative one") from exc

#: About 4.555 s and 1.139 s at the published numbers -- the
#: phase the graces and skew left, down from 7 s when none was counted;
#: see the header.
DERIVED_PHASE_DEADLINE_SECONDS = _derived_phase()
DERIVED_IO_TIMEOUT_SECONDS = DERIVED_PHASE_DEADLINE_SECONDS * _IO_PER_PHASE
DERIVED_RETRY_WAIT_SECONDS = DERIVED_PHASE_DEADLINE_SECONDS * _IO_PER_PHASE


def collect_grace_seconds(phase, io_timeout):
    """The join grace past a collect phase's wire deadline.

    One I/O timeout was the old grace for every phase, which the
    partials' priced CPU did not fit: seven partials at the deadline
    needed 2.564 CPU seconds against 1.75, so a common arrival had
    to precede the deadline by 0.814 s or lose its tail.  Verifying
    outside the lock was priced and refused for this code: the
    crypto is pure Python under one GIL, and seven partial
    verifications in seven threads measured the same CPU as serial
    (0.62 against 0.61, 0.66 against 0.63) -- the lock was never the
    cost, the CPU was, and only a process pool (a new trust and
    deployment surface) could parallelise it.  So the duplicate and
    misplaced CPU was cut first, and the grace is now derived from
    what remains: proposals 1.833 s, acceptances 1.707 s,
    partials 2.123 s, commitments the I/O timeout (about 1.139 s
    at the derived defaults), which already covers them with
    headroom.  Admission is
    unchanged -- a frame must still land by the wire deadline -- and
    a silent peer still ends its thread at that deadline, so the
    longer grace delays nothing but a handler actually running.
    The graces are counted in ``policy_fits_reserve`` and in the
    derived phase itself, and an oracle's wait spans the phases
    it actually waits through (``oracle_wait_seconds``); a grace
    the waiting side gave up before would judge a tail nobody
    stayed to hear.
    """
    if not isinstance(phase, str) \
            or phase not in COLLECT_HANDLER_CPU_MAX_SECONDS:
        raise ValueError(
            f"collect phase {phase!r} has no priced handler; the "
            f"priced phases are {sorted(COLLECT_HANDLER_CPU_MAX_SECONDS)}"
            " and this budget invents no grace for another")
    if isinstance(io_timeout, bool) \
            or not isinstance(io_timeout, (int, float)) \
            or not math.isfinite(io_timeout) or io_timeout <= 0:
        raise ValueError(f"I/O timeout {io_timeout!r} is not positive seconds")
    return max(float(io_timeout),
               COLLECT_HANDLER_CPU_MAX_SECONDS[phase]
               * COLLECT_GRACE_HEADROOM)


def collect_grace_total_seconds(io_timeout):
    """All four collect graces of one epoch, at one I/O timeout."""
    return sum(collect_grace_seconds(phase, io_timeout)
               for phase in COLLECT_HANDLER_CPU_MAX_SECONDS)


#: The waits one oracle makes, named by the frame waited for.
ORACLE_WAITS = ("proposal_set", "offer", "round2",
                "result_selected", "result_unselected")


def oracle_wait_seconds(wait, phase_deadline, io_timeout):
    """How long an oracle may wait for one coordinator frame.

    One phase deadline for every wait was the misalignment the
    grace exposed: a collect returns at its wire deadline plus
    its grace, so an oracle that gave up at the wire deadline
    abandoned exactly the pile-up the grace was derived to judge;
    an oracle that connected first also waits out the rest of the
    accept phase before the collect it is waiting on even starts;
    and an unselected oracle waits through the whole signing --
    accept, commitments, round 2, partials -- which one phase
    never held at any numbers (at the old defaults, 7 s allowed
    against a signing the coordinator may spend 28.4 s on).
    Each wait here is the coordinator timeline it spans, phases,
    graces and the broadcast that ends it, every term already
    counted once in ``policy_fits_reserve`` (the between-phases
    CPU inside the 11-second allowance): a longer wait overlaps
    counted phases, it does not add uncounted ones.  Start skew
    is charged before the first wait, not in these: the initiator
    retries a refused connect inside the skew allowance and its
    handshake deadline spans skew, the accept phase and the
    handshake grace, so by the time a wait here begins the
    coordinator's timeline is already running.  Skew past the
    allowance, and whether real operators start inside it, stay
    named deployment limits.
    """
    if wait not in ORACLE_WAITS:
        raise ValueError(
            f"oracle wait {wait!r} is not one of {ORACLE_WAITS}; "
            "this budget invents no wait for another frame")
    for name, value in (("phase deadline", phase_deadline),
                        ("I/O timeout", io_timeout)):
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value <= 0:
            raise ValueError(f"{name} {value!r} is not positive seconds")
    p, io = float(phase_deadline), float(io_timeout)
    g = {phase: collect_grace_seconds(phase, io)
         for phase in COLLECT_HANDLER_CPU_MAX_SECONDS}
    h = handshake_grace_seconds(io)
    offer_cpu = interphase_cpu_allowance_seconds("offer_build")
    result_cpu = interphase_cpu_allowance_seconds("result_verify")
    signing = (p + h + p + g["commitments"] + io
               + p + g["partials"] + result_cpu + io)
    return {
        # Rest of the accept and its handshake tail, the proposals
        # collect, the set broadcast (one deadline, every peer).
        "proposal_set": p + h + p + g["proposals"] + io,
        # The acceptances collect began before this wait did; then
        # the coordinator builds the offer (3.392 CPU seconds
        # measured, charged with headroom) and broadcasts it.
        "offer": p + g["acceptances"] + offer_cpu + io,
        # Rest of the signing accept and its tail, commitments,
        # round 2.
        "round2": p + h + p + g["commitments"] + io,
        "result_selected": p + g["partials"] + result_cpu + io,
        "result_unselected": signing,
    }[wait]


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
    reserve, graces and skew counted, is about a 1.231-second phase, and
    the header states the measurement that is against running one.
    """
    epochs = _checked_epochs(epochs)
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    return _phase_for_budget(
        reserve - RESERVE_CPU_ALLOWANCE_SECONDS, epochs)


def _checked_gossip(gossip_seconds):
    if isinstance(gossip_seconds, bool) \
            or not isinstance(gossip_seconds, (int, float)) \
            or not math.isfinite(gossip_seconds) or gossip_seconds < 0:
        raise ValueError(
            f"gossip window {gossip_seconds!r} is not a finite, "
            "non-negative number of seconds; a window the budget "
            "cannot read is refused, not treated as zero")
    return float(gossip_seconds)


def policy_fits_reserve(policy, *, reserve=None, epochs=1,
                        gossip_seconds=0.0):
    """(fits, seconds the policy's own worst case spends).

    One oracle, ``epochs`` epochs, the header's count: every phase
    waited out, every I/O operation at its timeout, plus the
    unallocated CPU allowance once (local crypto is mostly the
    epoch that succeeds; a failed epoch's crypto is inside the
    same stated allowance, not measured apart), plus gossip's
    pinned window when the caller names it.  Gossip runs before the
    coordinator path and shortens no worst case in it -- a silent
    coordinator still waits out every phase -- so it is additive.
    The four collect graces are counted per epoch: a collect
    returns at its wire deadline plus its grace, and the next
    phase cannot start before it returns, so a sum without them
    (the first version of this function) understated a worst
    epoch at the old 7-second defaults by 7.456 s.  At the
    derived defaults the slack is exactly zero: any
    positive gossip window is over the stress reserve, priced in
    :func:`phase_for_gossip` rather than absorbed.  Both handshake
    graces and the policy's start-skew allowance are counted too;
    fitting is still necessary, never sufficient -- wide area,
    fsyncs and operator hardware are not terms this sum can produce.
    """
    epochs = _checked_epochs(epochs)
    gossip_seconds = _checked_gossip(gossip_seconds)
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    handshake = max(policy.phase_deadline, policy.io_timeout)
    per_epoch = (2 * handshake
                 + (ORACLE_PHASES_PER_EPOCH - 2) * policy.phase_deadline
                 + ORACLE_IO_OPERATIONS_PER_EPOCH * policy.io_timeout
                 + collect_grace_total_seconds(policy.io_timeout)
                 + HANDSHAKE_ACCEPTS_PER_EPOCH
                 * handshake_grace_seconds(policy.io_timeout))
    skew = getattr(policy, "start_skew_allowance",
                   START_SKEW_ALLOWANCE_SECONDS)
    spent = (epochs * per_epoch + skew
             + RESERVE_CPU_ALLOWANCE_SECONDS + gossip_seconds)
    return spent <= reserve, spent


def gossip_seconds_that_fit(policy, *, reserve=None, epochs=1):
    """Slack a gossip window may spend; zero at the derived defaults."""
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    _, spent = policy_fits_reserve(policy, reserve=reserve,
                                   epochs=epochs)
    return max(0.0, reserve - spent)


def phase_for_gossip(gossip_seconds, *, reserve=None, epochs=1):
    """The phase deadline charging gossip inside the reserve needs.

    Arithmetic, not a recommendation, like :func:`phase_for_epochs`.
    The derived phase (about 4.555 s, graces and skew counted)
    leaves zero slack, so a gossip window inside the 60 is bought
    from the phases: 7 s of gossip means about a 3.588-second
    phase, 14 s about 2.588, 28 s about 0.588 --
    and the one measurement that bears on short phases is against
    them (a 2-second handshake deadline established three oracles
    of seven, the coordinator serialising seven handshakes' crypto
    behind its lock).  Gossip's window and quiet are pinned per
    deployment with no default, so this module invents no window to
    price; it says what any named window costs, and refuses one
    that leaves no phase at all.  In deployment the honest choices
    are the ones the second epoch already had: an early start, the
    normal window, or a shorter phase chosen with its measurement
    against it -- never gossip silently outside the sum.  FROST
    signing CPU is priced inside the allowance in
    ``signing_budget.py``; gossip buys no room from it here.
    """
    epochs = _checked_epochs(epochs)
    gossip_seconds = _checked_gossip(gossip_seconds)
    reserve = sch.SESSION_RESERVE_SECONDS if reserve is None else reserve
    budget = reserve - RESERVE_CPU_ALLOWANCE_SECONDS - gossip_seconds
    try:
        return _phase_for_budget(budget, epochs)
    except ValueError as exc:
        raise ValueError(
            f"a {gossip_seconds:g}-second gossip window leaves no "
            "phase deadline in this reserve at all; refused by "
            "arithmetic, not run as a negative phase") from exc


def deadline_arithmetic():
    """Both halves, read from the code that owns the numbers."""
    fetch = (STRESS_FETCH_TIMEOUT_SECONDS
             + oracle.FETCH_PARSE_ALLOWANCE_SECONDS)
    per_epoch = (ORACLE_PHASES_PER_EPOCH * DERIVED_PHASE_DEADLINE_SECONDS
                 + ORACLE_IO_OPERATIONS_PER_EPOCH
                 * DERIVED_IO_TIMEOUT_SECONDS
                 + collect_grace_total_seconds(DERIVED_IO_TIMEOUT_SECONDS)
                 + HANDSHAKE_ACCEPTS_PER_EPOCH
                 * handshake_grace_seconds(DERIVED_IO_TIMEOUT_SECONDS))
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
            START_SKEW_ALLOWANCE_SECONDS + per_epoch
            + RESERVE_CPU_ALLOWANCE_SECONDS),
        # The second epoch, in the same arithmetic (header): not
        # in the 60, and what fitting it would cost the phase.
        "two_epochs_worst_case_s": (
            START_SKEW_ALLOWANCE_SECONDS + 2 * per_epoch
            + RESERVE_CPU_ALLOWANCE_SECONDS),
        "phase_for_two_epochs_s": phase_for_epochs(2),
        # Gossip, in the same arithmetic: the derived defaults
        # leave it exactly nothing, and a named window is bought
        # from the phase (phase_for_gossip), never absorbed.
        "gossip_slack_at_derived_defaults_s": (
            sch.SESSION_RESERVE_SECONDS
            - (START_SKEW_ALLOWANCE_SECONDS + per_epoch
               + RESERVE_CPU_ALLOWANCE_SECONDS)),
        "phase_with_14s_gossip_s": phase_for_gossip(14.0),
        # The collect graces, derived from each handler's priced
        # CPU (collect_grace_seconds) and counted in the reserve
        # sum above; and the oracle waits that span them.
        "collect_grace_s": {
            phase: collect_grace_seconds(phase, DERIVED_IO_TIMEOUT_SECONDS)
            for phase in COLLECT_HANDLER_CPU_MAX_SECONDS},
        "collect_grace_total_s": collect_grace_total_seconds(
            DERIVED_IO_TIMEOUT_SECONDS),
        "start_skew_allowance_s": START_SKEW_ALLOWANCE_SECONDS,
        "handshake_grace_s": handshake_grace_seconds(
            DERIVED_IO_TIMEOUT_SECONDS),
        "handshake_serial_cpu_s": HANDSHAKE_SERIAL_CPU_SECONDS,
        "offer_build_cpu_s": OFFER_BUILD_CPU_SECONDS,
        "result_verify_cpu_s": RESULT_VERIFY_CPU_SECONDS,
        "oracle_wait_s": {
            wait: oracle_wait_seconds(
                wait, DERIVED_PHASE_DEADLINE_SECONDS,
                DERIVED_IO_TIMEOUT_SECONDS) for wait in ORACLE_WAITS},
    }

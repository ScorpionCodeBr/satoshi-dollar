"""Next-session scheduler for a Round 0 node: the roll-check grid.

The named residue this closes, measured before it was built:
supervision (``round0_node.py``) restarts a crashed or stuck job,
but nothing scheduled the next session -- one job per process, and
the operator was the cadence.  Worse, the only window derivation a
caller had was ``price_consensus.aligned_window(now, ...)``, which
anchors the window to the minute the caller woke up: two oracles
waking at ``T+59`` and ``T+61`` derived windows ending 60 seconds
apart, which are two different sessions by construction (the
session id binds the window), so an honest set that merely woke
across a minute boundary could not meet at all.  A cadence cannot
be anchored to the waker.

The grid already existed and is reused, not reinvented:
``stress_twap`` (DECISIONS.md section 5) publishes roll checks
every 600 seconds, offset per vault by a whole minute derived
from the vault id, so every oracle computes the same schedule
with no coordination and vaults do not stampede one candle close.
This module wires that grid to the node.  A slot is identified by
its ``twap_end`` on the vault's grid; the window length is not the
scheduler's to choose -- the within-hour move selects 3600 or 900
seconds from price data (``stress_twap``), and both windows end at
the slot, so identity never depends on data two nodes might read
differently.

The numbers, all derived from published ones:

- a slot opens 60 seconds after ``twap_end`` -- one candle period.
  The final 1-minute candle closes at ``twap_end``; opening on the
  boundary would ask every venue for a candle that has just
  closed, and the minute absorbs a clock running up to 60 seconds
  fast (it then starts exactly at the true close, not before it);
- the latest start is the freshness bound minus a 60-second
  reserve, one default socket phase deadline
  (``round0_socket.SocketPolicy.phase_deadline``): ``twap_end+540``
  for the 3600-second window (600-second freshness) and
  ``twap_end+120`` for the 900-second stress window (180-second
  freshness).  The reserve is a policy floor, not a completion
  guarantee -- a session with gossip and several coordinator
  epochs can outrun it, and the verifier's freshness check, not
  this scheduler, is what refuses a late attestation.  What the
  cutoff does guarantee is that no session is *started* already
  unable to spend one phase deadline inside its freshness, and
  that a normal slot is abandoned before the next slot's window
  ends (540 < 600), so slots never queue behind each other.

Consequences, stated plainly.  Nodes whose clocks disagree still
meet: anyone starting inside ``[opens, latest_start]`` on their
own clock derives the identical ``twap_end``, a 480-second join
window for a normal check and 60 seconds for a stress one -- a
stress session is effectively on-time-only, which is arithmetic
(180 - 60 - 60), not a choice this module can soften without
moving a published bound.  A node waking late joins the current
slot if it is still joinable and otherwise waits for the next;
missed slots are counted and skipped, never backfilled, because
a backfilled window is a stale attestation by definition.  A
clock wrong by more than the join window does not fork anything:
the node derives a different slot, the session id differs, the
transport cannot mix the proposals, and a verifier with a correct
clock refuses the stale or future window.  There is no trusted
time here and none is claimed.

``validate_job_window`` is the forged-schedule check: a job
builder (or a stale job file) that names a roll check off the
vault's grid, with an unpublished span, before the slot opens or
after its latest start is refused before any socket, so the
schedule cannot be talked into an extra session between slots --
which matters because every extra session is an extra proposal
an oracle can be made to sign.  Only ``roll_check`` is scheduled:
it is the one recurring cadence the design publishes.
Settlement and maturity are vault-event times (creation plus
604800 seconds), entry and default are events, and scheduling
those from here would invent a cadence nobody decided; they are
refused by name, not silently gridded.

The driver (``run_scheduler``) owns cadence only.  It takes an
injected clock, sleep and ``run_slot`` callback -- in deployment
the callback builds the one job for the slot (closes, sources,
breaker state: data this module deliberately does not fetch) and
hands it to ``NodeSupervisor.run_supervised``, so the watchdog
and restart policy apply inside every slot unchanged.  Waiting
is sliced at 60 seconds and the clock re-read, so a suspend, a
clock step or a long previous session is noticed: a slot that
went stale while waiting is skipped, never run late.  A slot is
recorded resolved only after ``run_slot`` returns, in an atomic
state file, so a scheduler that dies mid-session retries the same
slot if it is still joinable -- safe because the durable burn
store makes the identical proposal travel, proved in
``round0_transport.py`` -- and a declared failure is not retried
within the slot, because supervision already exhausted its own
retries.  Corrupted, foreign-vault or future state refuses
startup instead of resetting: a reset scheduler would re-run a
resolved slot on a guess.  The checksum is unkeyed, the same
recorded limit as the burn store and the supervisor high-water
file: it catches corruption and stale files, not a same-user
local process that rewrites state and checksum together.

Honest limits.  One vault's stream per scheduler: the node runs
one job per process and has no configured vault list, so
multiplexing many vaults (whose offsets spread them, but whose
slots can still collide inside one minute) is a named residue,
not solved here.  No price data is fetched, so the job builder
and its venues remain the caller's; a builder that cannot get
the final candle fails the slot as a declared outcome.  The
scheduler does not survive its own death beyond the state file --
restarting it is the operating system's job, exactly as for the
supervisor.  Loopback emulation inherits the node's limits;
nothing here measures wide-area session duration, so the
60-second reserve is policy.  Signet/test design only: no
mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import stress_twap  # noqa: E402
import threshold_policy  # noqa: E402

__all__ = [
    "ScheduleError", "Slot", "SchedulerOutcome", "slot_ending_at",
    "next_session", "validate_job_window", "run_scheduler",
    "OPEN_OFFSET_SECONDS", "SESSION_RESERVE_SECONDS",
]

STATE_FORMAT = "satd-round0-scheduler-state"
_INTERVAL = stress_twap.ROLL_CHECK_INTERVAL_SECONDS          # 600
_WINDOWS = (threshold_policy.NORMAL_WINDOW_SECONDS,          # 3600
            threshold_policy.STRESS_WINDOW_SECONDS)          # 900
_FRESHNESS = {
    threshold_policy.NORMAL_WINDOW_SECONDS:
        threshold_policy.FRESHNESS_BOUND_SECONDS,            # 600
    threshold_policy.STRESS_WINDOW_SECONDS:
        threshold_policy.STRESS_FRESHNESS_BOUND_SECONDS,     # 180
}
#: One candle period after the window ends (see header).
OPEN_OFFSET_SECONDS = 60
#: One default socket phase deadline inside freshness (see header).
SESSION_RESERVE_SECONDS = 60
_WAIT_SLICE_SECONDS = 60
_MAX_STATE = 4096
_MAX_TIME = (1 << 63) - 1


class ScheduleError(ValueError):
    """Off-grid, stale, future or corrupted schedule; no session."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _checked_time(value, what):
    if not _is_int(value) or not 0 <= value <= _MAX_TIME:
        raise ScheduleError(f"{what} must be an integer Unix time")
    return value


def _offset(vault_id):
    try:
        return stress_twap.roll_check_offset_seconds(vault_id)
    except (ValueError, TypeError) as exc:
        raise ScheduleError(f"vault_id must be 64 hex chars: {exc}") from exc


@dataclass(frozen=True)
class Slot:
    """One scheduled roll check, identified by its window end."""

    vault_id: str
    twap_end: int

    @property
    def opens_at(self):
        return self.twap_end + OPEN_OFFSET_SECONDS

    def latest_start(self, window_seconds):
        if window_seconds not in _FRESHNESS:
            raise ScheduleError(
                f"window must be one of {_WINDOWS} seconds; "
                f"{window_seconds!r} is not a published window")
        return (self.twap_end + _FRESHNESS[window_seconds]
                - SESSION_RESERVE_SECONDS)

    def window(self, window_seconds):
        """``(twap_start, twap_end)`` for a published window length."""
        self.latest_start(window_seconds)   # validates the length
        return self.twap_end - window_seconds, self.twap_end

    def joinable_at(self, now, window_seconds=_WINDOWS[0]):
        return self.opens_at <= now <= self.latest_start(window_seconds)


def slot_ending_at(vault_id, twap_end):
    """The slot for ``twap_end``, or refusal if it is not on the grid."""
    _checked_time(twap_end, "twap_end")
    if twap_end % _INTERVAL != _offset(vault_id):
        raise ScheduleError(
            f"twap_end {twap_end} is off this vault's {_INTERVAL}-second "
            "roll-check grid; an off-grid session is an extra proposal "
            "nobody scheduled")
    if twap_end < _WINDOWS[0]:
        raise ScheduleError("twap_end leaves no room for the normal window")
    return Slot(vault_id=vault_id, twap_end=twap_end)


def _candidate_end(vault_id, now):
    """End of the current joinable-or-opening slot, else the next.  O(1)."""
    offset = _offset(vault_id)
    end = ((now - offset) // _INTERVAL) * _INTERVAL + offset
    if now > end + _FRESHNESS[_WINDOWS[0]] - SESSION_RESERVE_SECONDS:
        end += _INTERVAL
    while end < _WINDOWS[0]:
        end += _INTERVAL
    return end


def next_session(vault_id, now, last_resolved_end=None):
    """The one slot this vault runs next, given the clock and history.

    Deterministic in ``(vault_id, now, last_resolved_end)`` and
    O(1) however long the node slept: missed slots are arithmetic,
    never a loop over the gap.
    """
    _checked_time(now, "now")
    end = _candidate_end(vault_id, now)
    if last_resolved_end is not None:
        slot_ending_at(vault_id, last_resolved_end)   # grid-checked
        if last_resolved_end > now + _INTERVAL:
            raise ScheduleError(
                "resolved state is more than one interval ahead of the "
                "clock; the clock or the state file is wrong, and "
                "sleeping until it agrees would hide which")
        if end <= last_resolved_end:
            end = last_resolved_end + _INTERVAL
    return slot_ending_at(vault_id, end)


def validate_job_window(vault_id, attestation_type, twap_start, twap_end,
                        now):
    """Refuse a job whose window is not this slot, now.  Returns the slot."""
    _checked_time(now, "now")
    if attestation_type != "roll_check":
        raise ScheduleError(
            f"{attestation_type!r} is not scheduled here: roll_check is "
            "the one published recurring cadence; settlement, maturity, "
            "entry and default are event times, not grid slots")
    _checked_time(twap_start, "twap_start")
    slot = slot_ending_at(vault_id, twap_end)
    span = twap_end - twap_start
    if span not in _WINDOWS:
        raise ScheduleError(
            f"window span {span} is not a published window {_WINDOWS}")
    if now < slot.opens_at:
        raise ScheduleError(
            f"slot ending {twap_end} opens at {slot.opens_at}; a session "
            "before the final candle has settled is refused")
    if now > slot.latest_start(span):
        raise ScheduleError(
            f"slot ending {twap_end} with a {span}-second window had to "
            f"start by {slot.latest_start(span)}; starting it at {now} "
            "cannot spend the reserve inside its freshness")
    return slot


# --- durable resolved-slot state -------------------------------------------


def _canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _state_checksum(record):
    return hashlib.sha256(
        b"SATD-ROUND0-SCHEDULER-v1\x00" + _canonical(record)).hexdigest()


def _load_state(path, vault_id):
    path = Path(path)
    if not path.exists():
        return None
    if path.stat().st_size > _MAX_STATE:   # before reading a byte
        raise ScheduleError(
            f"scheduler state is larger than {_MAX_STATE} bytes; one "
            "resolved slot is a small record, anything else is refused")
    blob = path.read_bytes()
    try:
        value = json.loads(blob)
    except (ValueError, RecursionError) as exc:
        # RecursionError (2026-12-31, round 66): the 4,096-byte cap
        # bounds nesting to 2,047 levels, below this platform's
        # scanner limit (~9,998, measured), but that margin belongs
        # to the scanner build, not to this contract -- a scanner
        # whose limit sits inside the cap must still meet the named
        # refusal every sibling loader gives, never a raw crash.
        raise ScheduleError(f"malformed scheduler state: {exc}") from exc
    if not isinstance(value, dict) or set(value) != {
            "format", "version", "vault_id", "last_resolved_end",
            "checksum"}:
        raise ScheduleError("scheduler state must carry exactly its fields")
    record = {k: v for k, v in value.items() if k != "checksum"}
    if value["checksum"] != _state_checksum(record) \
            or record["format"] != STATE_FORMAT or record["version"] != 1:
        raise ScheduleError(
            "scheduler state checksum or format refused; a reset "
            "scheduler would re-run a resolved slot on a guess")
    if record["vault_id"] != vault_id:
        raise ScheduleError("scheduler state belongs to another vault")
    slot_ending_at(vault_id, record["last_resolved_end"])
    return record["last_resolved_end"]


def _save_state(path, vault_id, last_resolved_end):
    record = {"format": STATE_FORMAT, "version": 1, "vault_id": vault_id,
              "last_resolved_end": last_resolved_end}
    value = {**record, "checksum": _state_checksum(record)}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, _canonical(value))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


@dataclass(frozen=True)
class SchedulerOutcome:
    ran: tuple          # twap_end of every slot handed to run_slot
    skipped: int        # slots that went stale unrun, counted not listed
    results: tuple      # run_slot's return per ran slot, uninterpreted


def run_scheduler(vault_id, run_slot, *, clock, sleep, max_sessions,
                  state_path=None):
    """Run ``max_sessions`` slots on the grid; cadence only, see header.

    ``clock()`` returns integer Unix seconds, ``sleep(seconds)``
    waits, ``run_slot(slot)`` runs one session and returns its
    declared outcome.  An exception from ``run_slot`` propagates
    with the slot unresolved, so a restarted scheduler may retry
    it while it is still joinable.
    """
    _offset(vault_id)
    if not _is_int(max_sessions) or max_sessions < 0:
        raise ScheduleError("max_sessions must be a non-negative integer")
    resolved = _load_state(state_path, vault_id) if state_path else None
    ran, results, skipped = [], [], 0
    while len(ran) < max_sessions:
        now = _checked_time(clock(), "clock")
        slot = next_session(vault_id, now, resolved)
        if resolved is not None and slot.twap_end > resolved + _INTERVAL:
            skipped += (slot.twap_end - resolved) // _INTERVAL - 1
            resolved = slot.twap_end - _INTERVAL
        while clock() < slot.opens_at:
            sleep(min(_WAIT_SLICE_SECONDS, slot.opens_at - clock()))
        now = _checked_time(clock(), "clock")
        if now > slot.latest_start(_WINDOWS[0]):
            # Suspend, clock step or a long wait: never run it late.
            skipped += 1
            resolved = slot.twap_end
            if state_path:
                _save_state(state_path, vault_id, resolved)
            continue
        result = run_slot(slot)
        ran.append(slot.twap_end)
        results.append(result)
        resolved = slot.twap_end
        if state_path:
            _save_state(state_path, vault_id, resolved)
    return SchedulerOutcome(tuple(ran), skipped, tuple(results))

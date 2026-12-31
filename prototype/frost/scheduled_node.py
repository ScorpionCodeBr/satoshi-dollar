"""Scheduler, job builder and supervisor, wired: one slot, one job.

The named residue this closes: ``session_scheduler.py`` owned the
cadence and ``round0_node.NodeSupervisor`` owned one process, but
nothing built the job between them -- the operator hand-wrote
closes, sources, breaker state, window and tier, which is exactly
the set of fields a tired operator (or a stale file) can get
incoherent.  Here a slot becomes a job by derivation only:

- two exact hours of closed 1-minute median closes ending at the
  slot, from the existing venue fetcher
  (``satd-oracle/oracle.py::fetch_minute_medians``, injectable for
  labelled emulation).  Its stamps are close instants; the job's
  closes are keyed by candle *open* time, so the conversion is
  ``open = close - 60``, stated because getting it backwards
  backdates every price by a minute (the premise check recorded
  in that fetcher).  A missing, contested, duplicated, misaligned
  or thinly sourced minute refuses the slot; nothing is
  interpolated, and the reference hour is held to the same exact
  grid as the attested one, because a breaker computed from a
  holed hour is a guess wearing a boolean;
- window and breaker from ``stress_twap.select_attested_price``
  alone: within-hour move from the close at the hour boundary to
  the final close, breaker from consecutive 1-hour TWAPs even
  when the attested window shortens.  Tier follows the breaker
  (stress tier under it, normal otherwise, the booking rule in
  ``threshold_policy``); a shortened window is *not* the stress
  tier, and neither is the caller's to pick;
- sources are the venues kept in *every* attested minute, at
  least three, so the job never claims a venue that was discarded
  or absent for part of the window;
- the clock is re-read after the fetch and
  ``validate_job_window`` judges the *selected* window at that
  instant.  A slot woken at +300 seconds whose data selects the
  900-second window (latest start +120) is a declared failure,
  never a silent fall back to the 3600-second window -- that
  fallback would restore exactly the lag loss the stress rule
  exists to remove.

One slot, one job, durably.  The job file is named by
``twap_end``, published without overwriting (hard link, so a
second scheduler racing the same slot loses cleanly), and a
retry after a death reuses it verbatim after re-validating its
shape, grid, timing and tier/breaker coherence.  Rebuilding
would be the dangerous move: venues revise candles and the
clock moved, so a rebuilt job near a 20% boundary could select
a different window or tier -- a second session for one slot,
an extra proposal nobody scheduled, possibly against a
proposal already burned.  A malformed or incoherent existing
job therefore refuses the slot instead of being repaired by
rebuild.  Supervision (watchdog, restart cap, pinned
configuration re-validated per spawn) then runs that one job
unchanged; a builder refusal is a declared slot outcome, not
an exception that kills the cadence, and it is not retried
inside the slot.

Bounds, declared: the fetcher is asked for at most
``MAX_FETCH_MINUTES`` minutes and its answer is refused by
length before it is walked (``MAX_FETCH_ROWS``); a job file
over ``MAX_JOB_BYTES`` is refused by size before a byte is
read.  Fetch duration itself is the venues' -- unbounded here
beyond the fetcher's own HTTP timeouts, which is why the
post-fetch clock check, not optimism, decides whether the
slot may still start.

Honest limits.  Nodes fetch independently, so near a 20%
boundary, or after a venue revises a candle, honest nodes can
select different windows or tiers and land in different
sessions with no quorum in either; agreeing the window before
proposing is ``window_agreement_socket.py``, wired here as the
optional ``agreement`` callable (a refusal is the slot's silence,
never the solo window), and without it that split remains exactly
as stated.  The failure direction is silence, not a wrong price.  The
boundary close stands in for the hour-start spot (a close is
the last trade of its minute).  One vault per scheduler,
unkeyed local files, and the scheduler not surviving its own
death beyond its state are inherited limits.  No live venue
fetch is exercised by the tests (injected series, labelled);
the default fetcher is the real one.  Signet/test design only:
no mainnet, no real funds, no token.
"""

from __future__ import annotations

import json
import math
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import oracle  # noqa: E402
import price_consensus as pc  # noqa: E402
import round0_node as node  # noqa: E402
import session_scheduler as sch  # noqa: E402
import slot_deadlines  # noqa: E402
import stress_twap  # noqa: E402
import threshold_policy as tp  # noqa: E402

__all__ = [
    "JobRefusal", "SlotOutcome", "ScheduledNode",
    "build_roll_check_job", "fetch_slot_closes", "run_scheduled_node",
    "MAX_FETCH_MINUTES", "MAX_FETCH_ROWS", "MAX_JOB_BYTES",
]

_HOUR = tp.NORMAL_WINDOW_SECONDS              # 3600
_MINUTES = 2 * _HOUR // 60                    # two exact hours
#: Two hours plus the latest normal start (+540s) plus slack.
MAX_FETCH_MINUTES = _MINUTES + 16
#: Refused by length before walking: a fetcher answer, not storage.
MAX_FETCH_ROWS = 512
#: One job is a few kilobytes; anything larger is refused unread.
MAX_JOB_BYTES = 65536
_DEFAULT = object()   # supervisor default; None watchdog = unwatched
_JOB_FIELDS = {"format", "version", "tier", "vault_id",
               "attestation_type", "twap_start", "twap_end",
               "closes_cents", "sources", "breaker_active", "now"}


class JobRefusal(ValueError):
    """This slot gets no job: data, timing or an existing file said no."""


def _default_fetch(slot, clock):
    """The real fetcher, at the slot's derived per-venue timeout.

    Parallel venues under one deadline, 11 s while a stress start
    is reachable and the unhurried default after it
    (``slot_deadlines.py``).  The clock is read when the fetch
    starts, so the second fetch of a slot is judged at its own
    instant, not the first one's.
    """
    def fetch(minutes):
        return oracle.fetch_minute_medians(
            minutes, timeout=slot_deadlines.fetch_timeout_for(
                slot, clock()))
    return fetch


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _checked_series(slot, fetch, now):
    """Exact two-hour closes by open time, and kept venues per minute."""
    minutes = min(MAX_FETCH_MINUTES,
                  _MINUTES + max(0, (now - slot.twap_end + 59) // 60) + 1)
    try:
        samples, evidence = fetch(minutes)
    except Exception as exc:  # noqa: BLE001 - a declared slot failure
        raise JobRefusal(f"price fetch failed: {type(exc).__name__}: {exc}") \
            from exc
    if not isinstance(samples, (list, tuple)) \
            or not isinstance(evidence, (list, tuple)) \
            or len(samples) > MAX_FETCH_ROWS \
            or len(evidence) > MAX_FETCH_ROWS:
        raise JobRefusal(
            f"fetcher answer is not two bounded lists of at most "
            f"{MAX_FETCH_ROWS} rows; refused by length, not walked")
    end = slot.twap_end
    wanted = set(range(end - 2 * _HOUR, end, 60))   # candle open times
    closes = {}
    for row in samples:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise JobRefusal("sample row is not (close_instant, price)")
        stamp, price = row
        if not _is_int(stamp) or stamp % 60:
            raise JobRefusal(f"sample stamp {stamp!r} is not a minute")
        opened = stamp - 60          # close instant -> candle open
        if opened not in wanted:
            continue                 # after the slot, or older: not ours
        if opened in closes:
            raise JobRefusal(f"minute {opened} arrived twice")
        if isinstance(price, bool) or not isinstance(price, (int, float)) \
                or not math.isfinite(price) or price <= 0:
            raise JobRefusal(f"close at {opened} is {price!r}")
        cents = oracle.round_to_cents(price)
        if not 0 < cents < (1 << 63):
            raise JobRefusal(f"close at {opened} is {cents} cents")
        closes[opened] = cents
    kept = {}
    for entry in evidence:
        if not isinstance(entry, dict) or not _is_int(entry.get("ts")):
            raise JobRefusal("evidence entry carries no integer stamp")
        opened = entry["ts"] - 60
        if opened not in wanted:
            continue
        if opened in kept:
            raise JobRefusal(f"evidence for minute {opened} arrived twice")
        venues = entry.get("kept")
        if entry.get("skipped") or not isinstance(venues, (list, tuple)) \
                or len(set(venues)) != len(venues) \
                or not set(venues) <= tp.KNOWN_SOURCES \
                or len(venues) < 3:
            raise JobRefusal(
                f"minute {opened} was skipped, contested or kept "
                f"fewer than three known venues: {venues!r}")
        kept[opened] = set(venues)
    if set(closes) != wanted or set(kept) != wanted:
        missing = sorted(wanted - set(closes) | wanted - set(kept))
        raise JobRefusal(
            f"two exact hours are required and minutes {missing} are "
            "absent; a gap is refused, never interpolated, in the "
            "reference hour as much as the attested one")
    return closes, kept


def fetch_slot_closes(slot, *, clock, fetch=None):
    """This node's exact two-hour closes for ``slot``, or ``JobRefusal``.

    The one checked series, exposed so the window-agreement driver
    (``window_agreement_socket.py``) observes exactly the grid a job
    would be built from -- same bounds, same refusals, no second
    fetcher path.  The job build fetches again afterwards (the
    window is fixed by the agreement; revised closes are Round 0's
    to judge), which is stated there, not hidden here.
    """
    try:
        sch.validate_job_window(slot.vault_id, "roll_check",
                                slot.twap_end - _HOUR, slot.twap_end,
                                clock())
    except (sch.ScheduleError, ValueError) as exc:
        raise JobRefusal(str(exc)) from exc
    closes, _kept = _checked_series(
        slot, fetch or _default_fetch(slot, clock), clock())
    return closes


def build_roll_check_job(slot, *, clock, fetch=None, agreed=None):
    """The one job for ``slot``, derived; or ``JobRefusal``.  See header.

    ``agreed`` is a ``window_agreement.WindowDecision`` whose quorum
    certificate the caller verified: window and breaker then come
    from the agreement instead of this node's series alone, which is
    the whole point near a 20% boundary.  It must name this slot and
    a published, tier-coherent decision, and timing is judged exactly
    as without it -- a late agreement is a declared failure, never a
    fall back to the long window.  Closes and sources remain this
    node's fetched series; Round 0 judges those.
    """
    if agreed is not None and (
            getattr(agreed, "vault_id", None) != slot.vault_id
            or getattr(agreed, "twap_end", None) != slot.twap_end
            or getattr(agreed, "window_seconds", None) not in (
                tp.NORMAL_WINDOW_SECONDS, tp.STRESS_WINDOW_SECONDS)
            or not isinstance(getattr(agreed, "breaker_active", None), bool)
            or getattr(agreed, "tier", None) != (
                "stress" if agreed.breaker_active else "normal")):
        raise JobRefusal(
            "the agreed decision does not name this slot with a "
            "published, tier-coherent window; refused, not reinterpreted")
    fetch = fetch or _default_fetch(slot, clock)
    end = slot.twap_end
    try:
        # Before any network: the slot must be open and still able
        # to start its longest window.
        sch.validate_job_window(slot.vault_id, "roll_check",
                                end - _HOUR, end, clock())
        closes, kept = _checked_series(slot, fetch, clock())
        hour = {t: closes[t] for t in range(end - _HOUR, end, 60)}
        previous = {t: closes[t]
                    for t in range(end - 2 * _HOUR, end - _HOUR, 60)}
        quarter_start = end - tp.STRESS_WINDOW_SECONDS
        selection = stress_twap.select_attested_price(
            hour_start_cents=closes[end - _HOUR - 60],
            hour_end_cents=closes[end - 60],
            hour_twap_cents=pc.twap_cents_from_closes(
                hour, end - _HOUR, end),
            quarter_hour_twap_cents=pc.twap_cents_from_closes(
                {t: hour[t] for t in range(quarter_start, end, 60)},
                quarter_start, end),
            previous_hour_twap_cents=pc.twap_cents_from_closes(
                previous, end - 2 * _HOUR, end - _HOUR))
        window = agreed.window_seconds if agreed else selection.window_seconds
        breaker = agreed.breaker_active if agreed else selection.breaker_active
        start = end - window
        now = clock()                # the fetch took real time
        sch.validate_job_window(slot.vault_id, "roll_check",
                                start, end, now)
    except JobRefusal:
        raise
    except (sch.ScheduleError, pc.ConsensusError, pc.ConsensusRefusal,
            ValueError) as exc:
        raise JobRefusal(str(exc)) from exc
    sources = set.intersection(
        *(kept[t] for t in range(start, end, 60)))
    if len(sources) < 3:
        raise JobRefusal(
            f"only {sorted(sources)} were kept in every attested "
            "minute; the job does not claim a venue that was absent "
            "or discarded for part of the window")
    return {
        "format": node.JOB_FORMAT, "version": 1,
        "tier": "stress" if breaker else "normal",
        "vault_id": slot.vault_id, "attestation_type": "roll_check",
        "twap_start": start, "twap_end": end,
        "closes_cents": {str(t): closes[t]
                         for t in range(start, end, 60)},
        "sources": sorted(sources),
        "breaker_active": breaker, "now": now}


def _validate_existing(record, slot, now):
    """A job already on disk, judged whole or refused; never rebuilt."""
    if not isinstance(record, dict) or set(record) != _JOB_FIELDS \
            or record["format"] != node.JOB_FORMAT \
            or record["version"] != 1 \
            or record["vault_id"] != slot.vault_id \
            or record["twap_end"] != slot.twap_end \
            or not isinstance(record["breaker_active"], bool) \
            or record["tier"] != ("stress" if record["breaker_active"]
                                  else "normal") \
            or not _is_int(record["now"]) \
            or not isinstance(record["closes_cents"], dict) \
            or not isinstance(record["sources"], list) \
            or not all(isinstance(v, str) for v in record["sources"]) \
            or record["sources"] != sorted(set(record["sources"])) \
            or len(record["sources"]) < 3 \
            or not set(record["sources"]) <= tp.KNOWN_SOURCES:
        raise JobRefusal(
            "the job already on disk for this slot is malformed or "
            "incoherent; it is refused, not repaired by a rebuild "
            "that could select a second session")
    try:
        sch.validate_job_window(slot.vault_id, record["attestation_type"],
                                record["twap_start"], slot.twap_end, now)
        sch.validate_job_window(slot.vault_id, "roll_check",
                                record["twap_start"], slot.twap_end,
                                record["now"])
        closes = {}
        for key, value in record["closes_cents"].items():
            if not isinstance(key, str) or not key.isdigit() \
                    or not _is_int(value):
                raise JobRefusal("existing closes are not timestamp: cents")
            closes[int(key)] = value
        pc.twap_cents_from_closes(closes, record["twap_start"],
                                  slot.twap_end)   # exact grid or refusal
    except JobRefusal:
        raise
    except (sch.ScheduleError, pc.ConsensusError, pc.ConsensusRefusal,
            ValueError) as exc:
        raise JobRefusal(f"existing job refused: {exc}") from exc
    return record


@dataclass(frozen=True)
class SlotOutcome:
    status: str          # supervision status, or "job_refused"
    twap_end: int
    reused_job: bool = False
    supervision: object = None
    error: object = None


class ScheduledNode:
    """``run_slot`` for the scheduler: build or reuse, then supervise."""

    def __init__(self, supervisor, vault_id, work_dir, *, clock,
                 fetch=None, policy=_DEFAULT, watchdog=_DEFAULT,
                 agreement=None):
        # ``agreement`` is a callable(slot) -> WindowDecision whose
        # quorum certificate it verified (window_agreement_socket
        # builds one from the pinned config), or None for the solo
        # derivation.  When present it is not advisory: a refusal is
        # this slot's silence, never a fall back to the window this
        # node would have picked alone -- that fallback is exactly
        # the boundary split the agreement exists to remove.
        if agreement is not None and not callable(agreement):
            raise JobRefusal("agreement must be callable or None")
        self._agreement = agreement
        self._supervisor = supervisor
        self._vault_id = vault_id
        self._dir = Path(work_dir)
        self._clock = clock
        self._fetch = fetch
        self._policy = policy
        self._watchdog = watchdog

    def _job_for(self, slot):
        """``(path, reused)``; one slot, one durable job (see header)."""
        self._dir.mkdir(parents=True, exist_ok=True)
        path = self._dir / f"job-{slot.twap_end}.json"
        for _ in range(2):           # build, or lose the race and reuse
            if path.exists():
                if path.stat().st_size > MAX_JOB_BYTES:
                    raise JobRefusal(
                        f"existing job is larger than {MAX_JOB_BYTES} "
                        "bytes; refused by size before a byte is read")
                try:
                    record = json.loads(path.read_bytes())
                except (ValueError, RecursionError) as exc:
                    # RecursionError included, measured 2026-12-31:
                    # a job nested 16,000 deep is inside the 64 KiB
                    # ceiling and escaped as a raw RecursionError.
                    raise JobRefusal(f"existing job is malformed: {exc}") \
                        from exc
                _validate_existing(record, slot, self._clock())
                return path, True
            agreed = None
            if self._agreement is not None:
                try:
                    agreed = self._agreement(slot)
                except JobRefusal:
                    raise
                except Exception as exc:  # noqa: BLE001 - named silence
                    raise JobRefusal(
                        f"window agreement refused this slot "
                        f"({type(exc).__name__}: {exc}); no job is "
                        "built on this node's window alone") from exc
                if agreed is None:
                    raise JobRefusal(
                        "window agreement returned no decision; no "
                        "job is built on this node's window alone")
            record = build_roll_check_job(slot, clock=self._clock,
                                          fetch=self._fetch,
                                          agreed=agreed)
            tmp = self._dir / f".job-{slot.twap_end}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, json.dumps(record, sort_keys=True,
                                        separators=(",", ":")).encode())
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, path)   # never overwrites a racing job
            except FileExistsError:
                continue
            finally:
                tmp.unlink(missing_ok=True)
            return path, False
        raise JobRefusal("the job file kept appearing and vanishing")

    def run_slot(self, slot):
        if slot.vault_id != self._vault_id:
            return SlotOutcome("job_refused", slot.twap_end,
                               error="slot belongs to another vault")
        try:
            job_path, reused = self._job_for(slot)
        except JobRefusal as exc:
            return SlotOutcome("job_refused", slot.twap_end, error=str(exc))
        extra = {}
        if self._policy is not _DEFAULT:
            extra["policy"] = self._policy
        if self._watchdog is not _DEFAULT:
            extra["watchdog"] = self._watchdog
        try:
            outcome = self._supervisor.run_supervised(
                job_path, self._dir / f"result-{slot.twap_end}.json",
                log_path=self._dir / f"node-{slot.twap_end}.log", **extra)
        except node.NodeConfigError as exc:
            return SlotOutcome("job_refused", slot.twap_end,
                               reused_job=reused, error=str(exc))
        return SlotOutcome(outcome.status, slot.twap_end,
                           reused_job=reused, supervision=outcome,
                           error=outcome.error)


def run_scheduled_node(supervisor, vault_id, work_dir, *, clock, sleep,
                       max_sessions, fetch=None, policy=_DEFAULT,
                       watchdog=_DEFAULT, agreement=None):
    """Cadence plus builder plus supervision, state beside the jobs."""
    scheduled = ScheduledNode(supervisor, vault_id, work_dir, clock=clock,
                              fetch=fetch, policy=policy,
                              watchdog=watchdog, agreement=agreement)
    return sch.run_scheduler(
        vault_id, scheduled.run_slot, clock=clock, sleep=sleep,
        max_sessions=max_sessions,
        state_path=Path(work_dir) / "scheduler-state.json")


def main(argv):
    try:
        args = dict(zip(argv[::2], argv[1::2], strict=True))
    except ValueError:
        args = {}   # odd-length argv: usage error below, not a crash
    if set(args) != {"--config", "--pin", "--vault", "--dir",
                     "--sessions"} or not args["--sessions"].isdigit():
        print("usage: scheduled_node.py --config P --pin HEX "
              "--vault HEX64 --dir P --sessions N", file=sys.stderr)
        return 64
    outcome = run_scheduled_node(
        node.NodeSupervisor(args["--config"], args["--pin"]),
        args["--vault"], args["--dir"],
        clock=lambda: int(time.time()), sleep=time.sleep,
        max_sessions=int(args["--sessions"]))
    for end, result in zip(outcome.ran, outcome.results, strict=True):
        print(f"slot {end}: {result.status}"
              + (f" ({result.error})" if result.error else ""))
    print(f"skipped {outcome.skipped} stale slot(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

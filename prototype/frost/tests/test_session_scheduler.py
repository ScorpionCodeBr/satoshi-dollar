"""Next-session scheduler: one grid, every waker, no stale session.

Judged against the published numbers imported from their homes
(600-second cadence and per-vault offset from ``stress_twap``,
3600/900 windows and 600/180 freshness from ``threshold_policy``),
never against copies typed here.  The driver is exercised with an
injected clock so suspends, clock steps and late wakes are exact
seconds, not waited-out hopes.
"""

import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import price_consensus  # noqa: E402
import session_scheduler as sch  # noqa: E402
import stress_twap  # noqa: E402
import threshold_policy as tp  # noqa: E402

VAULT = "ab" * 32
OTHER = "cd" * 32
NOW = 1_796_000_000
INTERVAL = stress_twap.ROLL_CHECK_INTERVAL_SECONDS


def slot_at(now=NOW):
    return sch.next_session(VAULT, now)


class FakeTime:
    def __init__(self, now):
        self.now = now
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class TestGrid(unittest.TestCase):
    def test_published_numbers_are_the_ones_used(self):
        self.assertEqual(INTERVAL, 600)
        slot = slot_at()
        self.assertEqual(slot.twap_end % INTERVAL,
                         stress_twap.roll_check_offset_seconds(VAULT))
        self.assertEqual(slot.opens_at, slot.twap_end + 60)
        self.assertEqual(slot.latest_start(tp.NORMAL_WINDOW_SECONDS),
                         slot.twap_end + tp.FRESHNESS_BOUND_SECONDS - 60)
        self.assertEqual(slot.latest_start(tp.STRESS_WINDOW_SECONDS),
                         slot.twap_end
                         + tp.STRESS_FRESHNESS_BOUND_SECONDS - 60)
        # Arithmetic worth pinning: 480s normal join window, 60s stress,
        # and a normal slot is abandoned before the next window ends.
        self.assertEqual(slot.latest_start(3600) - slot.opens_at, 480)
        self.assertEqual(slot.latest_start(900) - slot.opens_at, 60)
        self.assertLess(slot.latest_start(3600), slot.twap_end + INTERVAL)

    def test_wakers_across_a_minute_meet_where_aligned_window_split(self):
        # The measured defect: the old derivation anchors to the waker.
        minute = NOW // 60 * 60
        self.assertNotEqual(price_consensus.aligned_window(minute + 59, 3600),
                            price_consensus.aligned_window(minute + 61, 3600))
        # The grid: every start inside the join window, one slot.
        slot = slot_at()
        for now in range(slot.opens_at, slot.latest_start(3600) + 1, 37):
            self.assertEqual(sch.next_session(VAULT, now), slot, now)
        # And the session identity that follows is byte-identical.
        ids = {price_consensus.session_id_for(
                   oracle_set_id="11" * 32, vault_id=VAULT,
                   attestation_type="roll_check", tier="normal",
                   twap_start=s.window(3600)[0], twap_end=s.twap_end)
               for s in (sch.next_session(VAULT, t) for t in
                         (slot.opens_at, slot.opens_at + 59,
                          slot.opens_at + 61, slot.latest_start(3600)))}
        self.assertEqual(len(ids), 1)

    def test_clock_skew_inside_the_join_window_is_the_same_slot(self):
        slot = slot_at()
        for skew in (-59, -1, 0, 1, 59, 240, 479):
            self.assertEqual(
                sch.next_session(VAULT, slot.opens_at + skew + 59)
                if skew < 0 else sch.next_session(VAULT, slot.opens_at + skew),
                slot, skew)

    def test_boundaries_exact(self):
        slot = slot_at()
        self.assertTrue(slot.joinable_at(slot.opens_at))
        self.assertFalse(slot.joinable_at(slot.opens_at - 1))
        self.assertTrue(slot.joinable_at(slot.latest_start(3600)))
        self.assertFalse(slot.joinable_at(slot.latest_start(3600) + 1))
        # One second past the cutoff the next session is the next slot.
        nxt = sch.next_session(VAULT, slot.latest_start(3600) + 1)
        self.assertEqual(nxt.twap_end, slot.twap_end + INTERVAL)
        # In the settle minute the opening slot is already the answer.
        self.assertEqual(sch.next_session(VAULT, slot.twap_end), slot)
        self.assertEqual(sch.next_session(VAULT, slot.opens_at - 1), slot)

    def test_resolved_slot_never_comes_back_and_gap_is_arithmetic(self):
        slot = slot_at()
        self.assertEqual(
            sch.next_session(VAULT, slot.opens_at, slot.twap_end).twap_end,
            slot.twap_end + INTERVAL)
        far = NOW + 10 * 365 * 24 * 3600     # a decade asleep, still O(1)
        woken = sch.next_session(VAULT, far, slot.twap_end)
        self.assertEqual(woken, sch.next_session(VAULT, far))
        self.assertGreater(woken.twap_end, slot.twap_end)

    def test_vaults_spread_and_a_foreign_grid_is_refused(self):
        ends = {sch.next_session(f"{i:064x}", NOW).twap_end % INTERVAL
                for i in range(64)}
        self.assertGreater(len(ends), 1)    # not one stampede minute
        slot = slot_at()
        if stress_twap.roll_check_offset_seconds(OTHER) != \
                stress_twap.roll_check_offset_seconds(VAULT):
            with self.assertRaises(sch.ScheduleError):
                sch.slot_ending_at(OTHER, slot.twap_end)

    def test_hostile_times_refused(self):
        for bad in (-1, True, 1.5, "now", 1 << 63, None):
            with self.assertRaises(sch.ScheduleError):
                sch.next_session(VAULT, bad)
        with self.assertRaises(sch.ScheduleError):
            sch.next_session("zz" * 32, NOW)
        slot = slot_at()
        with self.assertRaises(sch.ScheduleError):   # state from the future
            sch.next_session(VAULT, NOW, slot.twap_end + 100 * INTERVAL)


class TestForgedJobs(unittest.TestCase):
    def test_honest_windows_pass_both_lengths(self):
        slot = slot_at()
        for span in (3600, 900):
            start, end = slot.window(span)
            self.assertEqual(
                sch.validate_job_window(VAULT, "roll_check", start, end,
                                        slot.opens_at), slot)

    def test_off_grid_extra_session_refused(self):
        slot = slot_at()
        for end in (slot.twap_end + 60, slot.twap_end - 60,
                    slot.twap_end + 300, slot.twap_end + 1):
            with self.assertRaises(sch.ScheduleError):
                sch.validate_job_window(VAULT, "roll_check", end - 3600,
                                        end, slot.opens_at)

    def test_unpublished_span_and_unscheduled_types_refused(self):
        slot = slot_at()
        for span in (300, 1800, 7200, 0, -3600):
            with self.assertRaises(sch.ScheduleError):
                sch.validate_job_window(VAULT, "roll_check",
                                        slot.twap_end - span, slot.twap_end,
                                        slot.opens_at)
        for kind in ("settlement", "maturity", "entry", "default", "x"):
            with self.assertRaises(sch.ScheduleError):
                sch.validate_job_window(VAULT, kind, slot.twap_end - 3600,
                                        slot.twap_end, slot.opens_at)

    def test_early_and_late_refused_stress_tighter(self):
        slot = slot_at()
        with self.assertRaises(sch.ScheduleError):
            sch.validate_job_window(VAULT, "roll_check", slot.twap_end - 3600,
                                    slot.twap_end, slot.opens_at - 1)
        late = slot.latest_start(900) + 1
        with self.assertRaises(sch.ScheduleError):   # stress already gone
            sch.validate_job_window(VAULT, "roll_check", slot.twap_end - 900,
                                    slot.twap_end, late)
        self.assertEqual(                            # normal still joinable
            sch.validate_job_window(VAULT, "roll_check", slot.twap_end - 3600,
                                    slot.twap_end, late), slot)
        with self.assertRaises(sch.ScheduleError):
            sch.validate_job_window(VAULT, "roll_check", slot.twap_end - 3600,
                                    slot.twap_end,
                                    slot.latest_start(3600) + 1)


class TestDriver(unittest.TestCase):
    def run_it(self, fake, run_slot, n=3, state=None):
        return sch.run_scheduler(VAULT, run_slot, clock=fake.clock,
                                 sleep=fake.sleep, max_sessions=n,
                                 state_path=state)

    def test_consecutive_slots_on_time_sliced_waits(self):
        slot = slot_at()
        fake = FakeTime(slot.twap_end - 30)  # past the previous cutoff
        starts = []
        out = self.run_it(fake, lambda s: starts.append(fake.now) or "ok")
        self.assertEqual(out.ran, tuple(slot.twap_end + i * INTERVAL
                                        for i in range(3)))
        self.assertEqual(out.skipped, 0)
        self.assertEqual(out.results, ("ok",) * 3)
        self.assertEqual(starts, [e + 60 for e in out.ran])  # at opens_at
        self.assertTrue(all(s <= 60 for s in fake.sleeps))

    def test_late_wake_joins_current_then_suspend_skips_never_late(self):
        slot = slot_at()
        fake = FakeTime(slot.latest_start(3600))       # last joinable second
        ran_at = []

        def run_slot(s):
            ran_at.append((s.twap_end, fake.now))
            if len(ran_at) == 1:
                fake.now += 5 * INTERVAL + 123         # suspend mid-wait
            return "declared_failure"                  # not retried in-slot

        out = self.run_it(fake, run_slot, n=2)
        self.assertEqual(out.ran[0], slot.twap_end)
        self.assertGreaterEqual(out.skipped, 4)
        for end, at in ran_at:                         # nothing ran stale
            s = sch.slot_ending_at(VAULT, end)
            self.assertTrue(s.joinable_at(at), (end, at))
        self.assertEqual(len(set(out.ran)), 2)         # no slot twice

    def test_clock_step_during_wait_is_noticed(self):
        slot = slot_at()
        fake = FakeTime(slot.twap_end - 120)
        real_sleep = fake.sleep

        stepped = []

        def stepping_sleep(seconds):
            real_sleep(seconds)
            if not stepped:                            # one NTP step forward
                stepped.append(True)
                fake.now += 3600

        out = sch.run_scheduler(VAULT, lambda s: fake.now, clock=fake.clock,
                                sleep=stepping_sleep, max_sessions=1)
        self.assertNotIn(slot.twap_end, out.ran)
        s = sch.slot_ending_at(VAULT, out.ran[0])
        self.assertTrue(s.joinable_at(out.results[0]))

    def test_state_survives_restart_and_crash_retries_same_slot(self):
        slot = slot_at()
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "scheduler.json"
            fake = FakeTime(slot.opens_at)
            self.run_it(fake, lambda s: "ok", n=1, state=state)
            # Restarted inside the same join window: resolved stays resolved.
            fake2 = FakeTime(slot.opens_at + 10)
            out = self.run_it(fake2, lambda s: "ok", n=1, state=state)
            self.assertEqual(out.ran, (slot.twap_end + INTERVAL,))
            # A crash inside run_slot leaves the slot unresolved: the
            # restarted scheduler retries the identical slot (the burn
            # store, proved elsewhere, makes the same proposal travel).
            state2 = Path(d) / "crash.json"
            fake3 = FakeTime(slot.opens_at)
            with self.assertRaises(RuntimeError):
                self.run_it(fake3, lambda s: (_ for _ in ()).throw(
                    RuntimeError("died")), n=1, state=state2)
            self.assertFalse(state2.exists())
            out = self.run_it(FakeTime(slot.opens_at + 30), lambda s: "ok",
                              n=1, state=state2)
            self.assertEqual(out.ran, (slot.twap_end,))

    def test_corrupted_foreign_and_oversized_state_refuse(self):
        slot = slot_at()
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "s.json"
            self.run_it(FakeTime(slot.opens_at), lambda s: "ok", n=1,
                        state=state)
            good = state.read_bytes()
            value = json.loads(good)
            value["last_resolved_end"] -= INTERVAL     # checksum now wrong
            state.write_text(json.dumps(value))
            with self.assertRaises(sch.ScheduleError):
                self.run_it(FakeTime(slot.opens_at), lambda s: "ok", n=1,
                            state=state)
            state.write_bytes(good)
            with self.assertRaises(sch.ScheduleError):  # another vault
                sch.run_scheduler(OTHER, lambda s: "ok",
                                  clock=lambda: slot.opens_at,
                                  sleep=lambda s: None, max_sessions=1,
                                  state_path=state)
            state.write_bytes(b"x" * 5000)
            with self.assertRaises(sch.ScheduleError):
                self.run_it(FakeTime(slot.opens_at), lambda s: "ok", n=1,
                            state=state)
            state.write_bytes(b"{not json")
            with self.assertRaises(sch.ScheduleError):
                self.run_it(FakeTime(slot.opens_at), lambda s: "ok", n=1,
                            state=state)

    def test_deeply_nested_state_refuses_by_name_not_recursion(self):
        # The 4,096-byte cap bounds nesting to 2,047 levels and this
        # platform's json scanner only raises RecursionError near
        # 9,998 (measured 2026-12-31, round 66), so the cap is the
        # defence today -- but that margin is a property of one
        # scanner build, not of this file's contract.  Simulate a
        # scanner whose limit sits inside the cap: the load must
        # still refuse by name (ScheduleError), never crash raw.
        slot = slot_at()
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "s.json"
            self.run_it(FakeTime(slot.opens_at), lambda s: "ok", n=1,
                        state=state)
            real_loads = json.loads

            def hostile_loads(blob, *a, **kw):
                if isinstance(blob, (bytes, bytearray)) \
                        and blob.lstrip()[:1] == b"{":
                    raise RecursionError("maximum recursion depth")
                return real_loads(blob, *a, **kw)

            with unittest.mock.patch.object(json, "loads", hostile_loads):
                with self.assertRaises(sch.ScheduleError):
                    sch._load_state(state, VAULT)

    def test_zero_sessions_and_bad_counts(self):
        fake = FakeTime(NOW)
        self.assertEqual(self.run_it(fake, lambda s: 1 / 0, n=0).ran, ())
        for bad in (-1, True, 1.5):
            with self.assertRaises(sch.ScheduleError):
                self.run_it(fake, lambda s: None, n=bad)


if __name__ == "__main__":
    unittest.main()

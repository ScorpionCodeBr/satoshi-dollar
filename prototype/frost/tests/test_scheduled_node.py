"""Scheduler to supervisor, with a derived job (labelled emulation).

The venue series is injected -- no live fetch is claimed -- but it
arrives in the real fetcher's shape (close-instant stamps, per-minute
kept venues), the job is judged here by recomputing TWAPs, triggers
and grids from the raw series, and one test runs the real
``NodeSupervisor`` over a scripted child, killed once, so the
restart policy is the supervisor's own, not a stand-in's.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import round0_node as node  # noqa: E402
import scheduled_node as sn  # noqa: E402
import session_scheduler as sch  # noqa: E402
import threshold_policy as tp  # noqa: E402

VAULT = "ab" * 32
VENUES = sorted(tp.KNOWN_SOURCES)
NOW = 1_796_000_000


def slot():
    return sch.next_session(VAULT, NOW)


def series(end, price=lambda opened: 100_000.0, kept=None, drop=()):
    """Two exact hours in the fetcher's shape, plus minutes after."""
    samples, evidence = [], []
    for opened in range(end - 7200, end + 600, 60):
        if opened in drop:
            continue
        samples.append((opened + 60, price(opened)))
        evidence.append({"ts": opened + 60,
                         "kept": list(kept(opened) if kept
                                      else VENUES[:3])})
    return samples, evidence


def fetch_of(data, calls=None):
    def fetch(minutes):
        if calls is not None:
            calls.append(minutes)
        return data
    return fetch


class TestMainUsage(unittest.TestCase):
    def test_odd_length_argv_is_usage_error_not_a_crash(self):
        self.assertEqual(sn.main(["--nope"]), 64)
        self.assertEqual(node.main(["--nope"]), 64)


class FakeSupervisor:
    def __init__(self, status="completed"):
        self.jobs, self.status = [], status

    def run_supervised(self, job_path, result_path, *, log_path=None,
                       **extra):
        self.jobs.append(Path(job_path))
        return node.SupervisionOutcome(
            self.status, 1, 0, (0,), (), (4242,))


class BuilderCase(unittest.TestCase):
    def setUp(self):
        self.slot = slot()
        self.end = self.slot.twap_end
        self.now = self.end + 60
        self.dir = Path(tempfile.mkdtemp())

    def build(self, data, now=None):
        return sn.build_roll_check_job(
            self.slot, clock=lambda: self.now if now is None else now,
            fetch=fetch_of(data))

    def judge(self, job, raw):
        """Independent recomputation from the raw injected series."""
        closes = {ts - 60: int(round(p * 100)) for ts, p in raw[0]}
        def twap(start, end):
            values = [closes[t] for t in range(start, end, 60)]
            return (2 * sum(values) + len(values)) // (2 * len(values))
        end = self.end
        stress = abs(closes[end - 60] - closes[end - 3660]) * 5 \
            > closes[end - 3660]
        breaker = abs(twap(end - 3600, end)
                      - twap(end - 7200, end - 3600)) * 5 \
            > twap(end - 7200, end - 3600)
        self.assertEqual(job["twap_end"] - job["twap_start"],
                         900 if stress else 3600)
        self.assertEqual(job["breaker_active"], breaker)
        self.assertEqual(job["tier"], "stress" if breaker else "normal")
        self.assertEqual(
            {int(t): c for t, c in job["closes_cents"].items()},
            {t: closes[t]
             for t in range(job["twap_start"], end, 60)})
        self.assertEqual(job["attestation_type"], "roll_check")
        self.assertEqual(job["vault_id"], VAULT)


class TestBuilder(BuilderCase):
    def test_flat_hour_normal_window_and_tier(self):
        raw = series(self.end)
        job = self.build(raw)
        self.judge(job, raw)
        self.assertEqual((job["twap_start"], job["tier"], job["now"]),
                         (self.end - 3600, "normal", self.now))
        self.assertEqual(job["sources"], VENUES[:3])

    def test_stress_window_is_not_the_stress_tier(self):
        raw = series(self.end, lambda t: 125_000.0
                     if t == self.end - 60 else 100_000.0)
        job = self.build(raw)
        self.judge(job, raw)
        self.assertEqual(job["twap_end"] - job["twap_start"], 900)
        self.assertEqual((job["tier"], job["breaker_active"]),
                         ("normal", False))

    def test_breaker_takes_the_stress_tier(self):
        raw = series(self.end, lambda t: 70_000.0
                     if t >= self.end - 3600 else 100_000.0)
        job = self.build(raw)
        self.judge(job, raw)
        self.assertEqual((job["tier"], job["breaker_active"]),
                         ("stress", True))

    def test_late_stress_slot_is_refused_never_widened(self):
        raw = series(self.end, lambda t: 125_000.0
                     if t == self.end - 60 else 100_000.0)
        with self.assertRaises(sn.JobRefusal):
            self.build(raw, now=self.end + 300)   # normal would fit

    def test_clock_step_during_the_fetch_refuses(self):
        clock = [self.now]
        def fetch(minutes):
            clock[0] = self.end + 541            # suspend mid-fetch
            return series(self.end)
        with self.assertRaises(sn.JobRefusal):
            sn.build_roll_check_job(self.slot, clock=lambda: clock[0],
                                    fetch=fetch)

    def test_early_slot_never_fetches(self):
        calls = []
        with self.assertRaises(sn.JobRefusal):
            sn.build_roll_check_job(
                self.slot, clock=lambda: self.end,
                fetch=fetch_of(series(self.end), calls))
        self.assertEqual(calls, [])

    def test_gaps_contests_duplicates_and_thin_minutes_refuse(self):
        cases = [
            series(self.end, drop=(self.end - 60,)),
            series(self.end, drop=(self.end - 7200,)),   # reference hour
            series(self.end, kept=lambda t: VENUES[:2]),
            series(self.end, kept=lambda t: VENUES[:3]
                   if t < self.end - 1800 else [VENUES[0], VENUES[1],
                                                VENUES[3]]),
        ]
        samples, evidence = series(self.end)
        inside = [r for r in samples if r[0] == self.end][0]
        cases.append((samples + [inside], evidence))
        evidence2 = [dict(e) for e in evidence]
        i = [e["ts"] for e in evidence2].index(self.end)
        evidence2[i] = {**evidence2[i], "skipped": True, "kept": []}
        cases.append((samples, evidence2))
        for raw in cases:
            with self.assertRaises(sn.JobRefusal):
                self.build(raw)

    def test_hostile_fetcher_answers_refuse_by_length_and_shape(self):
        samples, evidence = series(self.end)
        for raw in [(samples * 20, evidence), ("x", evidence),
                    ([(self.end, float("nan"))], evidence),
                    ([(self.end + 1, 1.0)], evidence),
                    ([(self.end, True)], evidence)]:
            with self.assertRaises(sn.JobRefusal):
                self.build(raw)
        def boom(minutes):
            raise OSError("venues unreachable")
        with self.assertRaises(sn.JobRefusal):
            sn.build_roll_check_job(self.slot, clock=lambda: self.now,
                                    fetch=boom)


class TestWiring(BuilderCase):
    def scheduled(self, supervisor, fetch, clock=None):
        return sn.ScheduledNode(
            supervisor, VAULT, self.dir,
            clock=clock or (lambda: self.now), fetch=fetch)

    def test_retry_reuses_the_one_job_and_never_refetches(self):
        calls = []
        supervisor = FakeSupervisor()
        first = self.scheduled(
            supervisor, fetch_of(series(self.end), calls))
        outcome = first.run_slot(self.slot)
        self.assertEqual((outcome.status, outcome.reused_job),
                         ("completed", False))
        before = (self.dir / f"job-{self.end}.json").read_bytes()
        def revised(minutes):     # a rebuild would select stress
            raise AssertionError("refetched on retry")
        again = self.scheduled(supervisor, revised).run_slot(self.slot)
        self.assertEqual((again.status, again.reused_job),
                         ("completed", True))
        self.assertEqual((self.dir / f"job-{self.end}.json").read_bytes(),
                         before)
        self.assertEqual(len(supervisor.jobs), 2)
        self.assertEqual(supervisor.jobs[0], supervisor.jobs[1])

    def test_forged_or_oversized_existing_job_refuses_unrepaired(self):
        good = self.build(series(self.end))
        path = self.dir / f"job-{self.end}.json"
        forgeries = [
            {**good, "tier": "stress"},                  # breaker says no
            {**good, "twap_start": self.end - 3540},     # unpublished span
            {**good, "vault_id": "cd" * 32},
            {**good, "attestation_type": "settlement"},
            {**good, "closes_cents": {str(self.end - 60): 1}},
            {**good, "sources": VENUES[:2]},
            {**good, "now": self.end - 60},
        ]
        for forged in forgeries:
            path.write_text(json.dumps(forged))
            supervisor = FakeSupervisor()
            outcome = self.scheduled(
                supervisor, fetch_of(series(self.end))).run_slot(self.slot)
            self.assertEqual(outcome.status, "job_refused", forged)
            self.assertEqual(supervisor.jobs, [])
            self.assertEqual(json.loads(path.read_text()), forged)
        path.write_bytes(b"x" * (sn.MAX_JOB_BYTES + 1))
        outcome = self.scheduled(
            FakeSupervisor(), fetch_of(series(self.end))
        ).run_slot(self.slot)
        self.assertIn("before a byte is read", outcome.error)

    def test_deeply_nested_existing_job_refuses_by_name(self):
        # Measured 2026-12-31 (round 62): a job nested 16,000 deep
        # is inside MAX_JOB_BYTES and escaped as a raw
        # RecursionError instead of the named JobRefusal path.
        path = self.dir / f"job-{self.end}.json"
        path.write_bytes(b"[" * 16000 + b"]" * 16000)
        outcome = self.scheduled(
            FakeSupervisor(), fetch_of(series(self.end))
        ).run_slot(self.slot)
        self.assertEqual(outcome.status, "job_refused")
        self.assertIn("malformed", outcome.error)

    def test_builder_refusal_is_declared_and_cadence_continues(self):
        time_box = [self.end + 60]
        supervisor = FakeSupervisor()
        def fetch(minutes):
            current = sch.next_session(VAULT, time_box[0])
            if current.twap_end == self.end:
                raise OSError("down")
            return series(current.twap_end)
        def sleep(seconds):
            time_box[0] += seconds
        outcome = sn.run_scheduled_node(
            supervisor, VAULT, self.dir, clock=lambda: time_box[0],
            sleep=sleep, max_sessions=3, fetch=fetch)
        self.assertEqual(outcome.ran,
                         tuple(self.end + 600 * i for i in range(3)))
        self.assertEqual([r.status for r in outcome.results],
                         ["job_refused", "completed", "completed"])
        self.assertEqual(len(supervisor.jobs), 2)   # no retry in-slot
        self.assertTrue((self.dir / "scheduler-state.json").exists())

    def test_other_vault_slot_refuses(self):
        other = sch.next_session("cd" * 32, NOW)
        outcome = self.scheduled(
            FakeSupervisor(), fetch_of(series(self.end))).run_slot(other)
        self.assertEqual(outcome.status, "job_refused")


class TestRealSupervisor(unittest.TestCase):
    def test_killed_child_restarted_on_the_derived_job(self):
        from test_round0_supervision import SupervisionFixture
        case = SupervisionFixture("setUp")
        case.setUpClass()
        case.setUp()
        try:
            supervisor = case.scripted(["kill", "ok"])
            end = slot().twap_end
            work = case.home   # scripted child reads its plan beside the result
            outcome = sn.ScheduledNode(
                supervisor, VAULT, work, clock=lambda: end + 60,
                fetch=fetch_of(series(end)),
                policy=node.RestartPolicy(initial_backoff=0.0,
                                          max_backoff=0.0),
                watchdog=None).run_slot(slot())
            self.assertEqual(outcome.status, "completed")
            self.assertEqual(outcome.supervision.attempts, 2)
            self.assertEqual(case.spawns(), 2)      # read from disk
            # The node's own loader accepts the derived job whole.
            config_path = case.home / "config.json"
            record = json.loads(config_path.read_text())
            config = node.load_config(config_path,
                                      node.config_digest(record))
            session, closes, job = node._load_job(
                work / f"job-{end}.json", config)
            self.assertEqual((session.twap_end, session.tier,
                              len(closes)), (end, "normal", 60))
            self.assertEqual(job["attestation_type"], "roll_check")
        finally:
            case.doCleanups()


if __name__ == "__main__":
    unittest.main()

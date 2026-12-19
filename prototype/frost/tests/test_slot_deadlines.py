"""Parallel fetch and derived deadlines, against fake venues.

Labelled emulation: the network is replaced at the fetcher's own
seam (``oracle._http_get_json``) with controlled delays and the
venues' real payload shapes; everything after the bytes is the
real code.  No socket leaves the machine -- the transport tests
use fakes at the same seams.  Timing assertions carry headroom
for a contended machine and assert the shape (one deadline, not
three; a join that ends), never a stopwatch record.  The exact
arithmetic is asserted exactly, because it is arithmetic.
"""

import sys
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import oracle  # noqa: E402
import round0_socket as rs  # noqa: E402
import session_scheduler as sch  # noqa: E402
import slot_budget as sb  # noqa: E402
import slot_deadlines as sd  # noqa: E402
import threshold_policy as tp  # noqa: E402

SOURCES = list(oracle._CANDLE_URLS)      # fixed fetch order
MINUTES = 30


class FakeVenues:
    """Per-venue delay, price or payload, at the fetcher's seam.

    A delay past the timeout the fetcher passed behaves as the
    real total deadline does: the venue is late at the deadline,
    not whenever it felt like answering.  ``hang`` instead ignores
    the deadline entirely, as a stuck name lookup would.
    """

    def __init__(self, test, *, delays=None, prices=None,
                 payloads=None, hang=()):
        self.end = int(time.time()) // 60 * 60
        self.delays = delays or {}
        self.hang = set(hang)
        self.starts = {}
        self.timeouts = {}
        prices = prices or {}
        self.payloads = {}
        for source in SOURCES:
            shaped = sb._venue_payloads(
                self.end, MINUTES, price=prices.get(source, 100_000.0))
            self.payloads[source] = shaped[source]
        self.payloads.update(payloads or {})
        real = oracle._http_get_json
        test.addCleanup(setattr, oracle, "_http_get_json", real)
        oracle._http_get_json = self.get

    def get(self, url, timeout=15):
        source = next(s for s in SOURCES
                      if url.startswith(oracle._CANDLE_URLS[s].split("{")[0]))
        self.starts[source] = time.monotonic()
        self.timeouts[source] = timeout
        delay = self.delays.get(source, 0.0)
        if source in self.hang:
            time.sleep(delay)
        elif delay > timeout:
            time.sleep(timeout)
            raise ValueError("exchange payload did not finish in time")
        else:
            time.sleep(delay)
        payload = self.payloads[source]
        if isinstance(payload, Exception):
            raise payload
        return payload


class Arithmetic(unittest.TestCase):
    def test_both_halves_exactly(self):
        a = sd.deadline_arithmetic()
        self.assertEqual(
            (a["before_start_stress_s"],
             a["stress_fetch_network_timeout_s"],
             a["before_start_worst_case_s"]), (60, 10.0, 60.0))
        # Graces, handshake tails and skew counted: the phase
        # they left, by hand -- commitments' grace being the I/O
        # timeout at this phase, every other grace at its floor.
        phase = (47.0 - 1.833 - 1.138 * 1.5 - 2.1225 - 2 * 2.772 * 1.5) / 7.25
        self.assertEqual(a["session_reserve_s"], 60)
        self.assertAlmostEqual(a["derived_phase_deadline_s"], phase)
        self.assertAlmostEqual(a["derived_io_timeout_s"], phase / 4)
        self.assertAlmostEqual(a["derived_retry_wait_s"], phase / 4)
        self.assertAlmostEqual(a["reserve_worst_case_s"], 60.0)
        self.assertAlmostEqual(
            a["collect_grace_total_s"],
            1.833 + 1.138 * 1.5 + phase / 4 + 2.1225)
        # The old permitted worst cases, for the record: 90 s of
        # sequential fetch timeouts, and a policy whose own sum,
        # graces counted, is 523 s against a 60 s reserve.  The
        # old derived defaults themselves were 77.772 s in the
        # full sum, not 60: no grace, tail or skew was in the sum
        # that claimed them.
        fits, spent = sd.policy_fits_reserve(rs.SocketPolicy(
            io_timeout=1.75, phase_deadline=7.0, retry_wait=1.75))
        self.assertFalse(fits)
        self.assertAlmostEqual(spent, 77.7715)
        self.assertEqual(2 * 3 * 15, 90)
        fits, spent = sd.policy_fits_reserve(rs.SocketPolicy(
            io_timeout=15.0, phase_deadline=60.0, retry_wait=5.0))
        self.assertEqual((fits, spent), (False, 523.0))
        self.assertEqual(sd.policy_fits_reserve(rs.SocketPolicy()),
                         (True, 60.0))

    def test_timeout_is_stress_aware_and_the_clock_is_checked(self):
        slot = sch.next_session("ab" * 32, 1_796_000_000)
        latest = slot.latest_start(tp.STRESS_WINDOW_SECONDS)
        self.assertEqual(sd.fetch_timeout_for(slot, slot.opens_at), 10.0)
        self.assertEqual(sd.fetch_timeout_for(slot, latest), 10.0)
        # Stress gone, normal remains: no tightness charged.
        self.assertEqual(sd.fetch_timeout_for(slot, latest + 1), 15.0)
        for bad in (float("nan"), float("inf"), True, "now"):
            with self.assertRaises(ValueError):
                sd.fetch_timeout_for(slot, bad)


class ParallelFetch(unittest.TestCase):
    def test_three_slow_venues_cost_one_deadline_not_three(self):
        fake = FakeVenues(self, delays={s: 0.6 for s in SOURCES})
        started = time.monotonic()
        samples, evidence = oracle.fetch_minute_medians(
            MINUTES, timeout=5.0)
        wall = time.monotonic() - started
        self.assertEqual(len(samples), MINUTES)
        self.assertTrue(all(price == 100_000.0 for _, price in samples))
        # Sequentially this is 1.8 s of delays alone; the venues
        # also demonstrably started together, which no contended
        # stopwatch can fake in the other direction.
        self.assertLess(wall, 1.4)
        self.assertLess(max(fake.starts.values())
                        - min(fake.starts.values()), 0.3)
        self.assertEqual(set(fake.timeouts.values()), {5.0})

    def test_thread_timing_cannot_change_the_answer(self):
        results = []
        for delays in ({SOURCES[0]: 0.3, SOURCES[2]: 0.0},
                       {SOURCES[0]: 0.0, SOURCES[2]: 0.3}):
            FakeVenues(self, delays=delays,
                       prices={SOURCES[1]: 100_100.0})
            results.append(oracle.fetch_minute_medians(
                MINUTES, timeout=5.0))
        self.assertEqual(results[0], results[1])

    def test_a_venue_at_the_limit_and_one_past_it(self):
        FakeVenues(self, delays={SOURCES[0]: 0.25})
        samples, _ = oracle.fetch_minute_medians(MINUTES, timeout=0.4)
        self.assertEqual(len(samples), MINUTES)   # inside: present
        FakeVenues(self, delays={SOURCES[0]: 0.6})
        samples, evidence = oracle.fetch_minute_medians(
            MINUTES, timeout=0.4)
        # Past it: a missing source and silence, named per minute,
        # never a two-venue price.
        self.assertEqual(samples, [])
        self.assertTrue(all(row["skipped"] for row in evidence))

    def test_a_hung_venue_ends_at_the_join_deadline(self):
        FakeVenues(self, delays={SOURCES[0]: 30.0}, hang=(SOURCES[0],))
        started = time.monotonic()
        samples, _ = oracle.fetch_minute_medians(MINUTES, timeout=0.3)
        wall = time.monotonic() - started
        self.assertEqual(samples, [])
        # 0.3 of network plus the 1 s parse allowance, with room;
        # the daemon thread is still asleep and nobody waits for it.
        self.assertLess(wall, 2.5)

    def test_forged_malformed_and_giant_venues_are_silence(self):
        # Forged outside the tolerance: contested, refused.
        FakeVenues(self, prices={SOURCES[0]: 110_000.0})
        self.assertEqual(
            oracle.fetch_minute_medians(MINUTES, timeout=5.0)[0], [])
        # Forged inside it: the median stays the honest close.
        FakeVenues(self, prices={SOURCES[0]: 100_900.0})
        samples, _ = oracle.fetch_minute_medians(MINUTES, timeout=5.0)
        self.assertTrue(all(p == 100_000.0 for _, p in samples))
        # Malformed and deeply nested: a missing source each time.
        for payload in ({"nope": 1}, RecursionError("deep"),
                        ValueError("payload exceeds the byte cap")):
            FakeVenues(self, payloads={SOURCES[1]: payload})
            self.assertEqual(
                oracle.fetch_minute_medians(MINUTES, timeout=5.0)[0], [])

    def test_giant_row_count_refused_by_length_not_walked(self):
        rows = [[1_796_000_000, 1, 1, 1, 100_000.0, 1]] * 166_667
        FakeVenues(self, payloads={SOURCES[1]: rows})
        cpu = time.process_time()
        with self.assertRaisesRegex(ValueError, "refused by length"):
            oracle.fetch_candles(SOURCES[1], MINUTES, timeout=5.0)
        self.assertLess(time.process_time() - cpu, 0.5)
        # The cap itself is still a fetchable shape, not a wall:
        # exactly the cap is walked (and here refuses on its rows).
        FakeVenues(self, payloads={
            SOURCES[1]: rows[:oracle.MAX_CANDLE_ROWS]})
        with self.assertRaisesRegex(ValueError, "repeats timestamp"):
            oracle.fetch_candles(SOURCES[1], MINUTES, timeout=5.0)

    def test_invalid_timeout_refuses_before_any_thread(self):
        for bad in (0, -1, float("nan"), True, "11"):
            with self.assertRaises(ValueError):
                oracle.fetch_minute_medians(MINUTES, timeout=bad)


class AbsenceDecision(unittest.TestCase):
    def test_two_venues_would_attest_a_silently_wrong_price(self):
        # The header's numbers, run: three venues, one forged at
        # the most a two-venue mean would keep, refuse; the same
        # reading over two venues is +1.01% with nobody to disagree.
        import statistics
        forged = 102_020.202020202
        with self.assertRaises(oracle.SourceDisagreementError):
            oracle.attested_median(
                {"a": 100_000.0, "b": 100_000.0, "c": forged})
        two = statistics.median([100_000.0, forged])
        self.assertAlmostEqual(two, 101_010.101, places=3)
        self.assertEqual(oracle.MIN_SOURCES, 3)
        self.assertEqual(len(oracle._CANDLE_URLS), 3)


class PhaseDeadlines(unittest.TestCase):
    def test_a_phase_bounds_the_frame_and_the_retransmission(self):
        seen = {}

        class Conn:
            def receive_frame_before(self, deadline):
                seen["frame_deadline"] = deadline
                return b"frame"

            def resend_last_frame_before(self, deadline):
                seen.setdefault("resends", []).append(deadline)

        class Wrapped:
            conn = Conn()
            calls = 0

            def readable(self, seconds):
                Wrapped.calls += 1
                return Wrapped.calls > 1     # silent once, then a frame

        policy = rs.SocketPolicy(io_timeout=2.0, phase_deadline=8.0,
                                 retry_wait=0.01)
        client = rs._Client(object(), policy)
        client._conn = Wrapped()
        started = time.monotonic()
        self.assertEqual(client.receive(), b"frame")
        # One deadline, the phase's, for the wait, the exact-frame
        # retransmission and the frame read itself.
        self.assertEqual(seen["resends"], [seen["frame_deadline"]])
        self.assertAlmostEqual(seen["frame_deadline"] - started, 8.0,
                               delta=0.5)

    def test_a_handshake_is_one_deadline_not_five_timeouts(self):
        flights = []

        class Sock:
            def close(self):
                flights.append("closed")

        class Adapter:
            def begin_handshake(self, **kw):
                return b"hello"

            def accept_response(self, frame):
                return b"confirm"

            def accept_finished(self, frame):
                return object()

        def slow(*args, timeout=None, **kw):
            flights.append(timeout)
            time.sleep(0.2)
            return b"flight"

        saved = (rs.st.connect_socket, rs.st.write_framed,
                 rs.st.read_framed)
        self.addCleanup(lambda: setattr(rs.st, "connect_socket", saved[0]))
        self.addCleanup(lambda: setattr(rs.st, "write_framed", saved[1]))
        self.addCleanup(lambda: setattr(rs.st, "read_framed", saved[2]))
        rs.st.connect_socket = lambda a, timeout=None: (
            flights.append(timeout), Sock())[1]
        rs.st.write_framed = slow
        rs.st.read_framed = slow
        saved_wrap = rs._wrap
        self.addCleanup(lambda: setattr(rs, "_wrap", saved_wrap))
        rs._wrap = lambda sock, channel, pol: "conn"
        policy = rs.SocketPolicy(io_timeout=0.5, phase_deadline=0.5,
                                 retry_wait=0.1, start_skew_allowance=0.0)
        rs._connect_adapter(Adapter(), ("127.0.0.1", 1), policy)
        # One total deadline -- the phase plus the priced handshake
        # grace (2.772 CPU seconds x 1.5), no skew in this policy --
        # and every flight's timeout is what the flights before it
        # left, never a fresh number.
        timeouts = [f for f in flights if isinstance(f, float)]
        self.assertAlmostEqual(timeouts[0], 0.5 + 2.772 * 1.5, delta=0.5)
        self.assertEqual(len(timeouts), 5)
        self.assertEqual(timeouts, sorted(timeouts, reverse=True))
        # Four 0.2 s flights after the instant connect: the last
        # timeout is the first minus the time already spent.
        self.assertLess(timeouts[-1], timeouts[0] - 0.55)

    def test_defaults_are_the_derived_numbers(self):
        policy = rs.SocketPolicy()
        phase = (47.0 - 1.833 - 1.138 * 1.5 - 2.1225 - 2 * 2.772 * 1.5) / 7.25
        self.assertAlmostEqual(policy.phase_deadline, phase)
        self.assertAlmostEqual(policy.io_timeout, phase / 4)
        self.assertAlmostEqual(policy.retry_wait, phase / 4)
        # An infinite deadline is no deadline, and is refused.
        for field in ("io_timeout", "phase_deadline", "retry_wait"):
            with self.assertRaises(rs.Round0SocketError):
                rs.SocketPolicy(**{field: float("inf")})
        # The retransmissions can all happen inside one phase.
        self.assertLessEqual(
            (policy.max_retransmissions + 1) * policy.retry_wait,
            policy.phase_deadline)


if __name__ == "__main__":
    unittest.main()

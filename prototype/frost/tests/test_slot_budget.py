"""Slot budget: the arithmetic locked, the caps regressed.

Timing assertions are ceilings with orders of magnitude of headroom,
never the measured numbers (``SLOT_BUDGET.md`` holds those, with the
machine they were measured on): a test that fails on a contended
machine teaches nobody anything.  What is asserted exactly is the
published arithmetic and that pathological input is refused by the
cap that names it, in the type the caller was promised.
"""

import multiprocessing
import sys
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import price_consensus as pc  # noqa: E402
import round0_transport as rt  # noqa: E402
import slot_budget as sb  # noqa: E402


class Arithmetic(unittest.TestCase):
    def test_two_sixty_second_halves_and_the_fetch_ceiling(self):
        a = sb.budget_arithmetic()
        self.assertEqual(
            (a["opens_after_end_s"], a["stress_latest_start_after_end_s"],
             a["stress_freshness_s"], a["before_start_stress_s"],
             a["session_reserve_s"]), (60, 120, 180, 60, 60))
        # The verdict's load-bearing numbers, read from the code.
        # They once read 90 seconds of sequential timeouts against
        # a 60-second half and a phase deadline equal to the whole
        # reserve; the fix this test now states is parallel venues
        # at a derived timeout and phase deadlines derived from
        # the reserve (slot_deadlines.py, test_slot_deadlines.py).
        self.assertEqual(
            (a["fetch_venues_parallel"], a["fetch_min_sources"],
             a["fetch_default_timeout_per_venue_s"],
             a["stress_fetch_timeout_per_venue_s"],
             a["fetch_worst_successful_s"]), (3, 3, 15, 10.0, 11.0))
        self.assertEqual(
            a["deadline_arithmetic"]["before_start_worst_case_s"],
            a["before_start_stress_s"])
        self.assertEqual(
            a["deadline_arithmetic"]["reserve_worst_case_s"],
            a["session_reserve_s"])
        self.assertLess(a["socket_phase_deadline_default_s"],
                        a["session_reserve_s"])
        # The normal slot is not the problem: worst fetches plus the
        # agreement's full deadlines fit its join window.
        self.assertLess(
            2 * a["fetch_worst_successful_s"]
            + a["agreement_observation_default_s"]
            + a["agreement_acceptance_default_s"],
            a["normal_latest_start_after_end_s"] - a["opens_after_end_s"])


class FetchMinusNetwork(unittest.TestCase):
    def test_real_code_after_the_bytes_and_hostile_caps(self):
        f = sb.measure_fetch()
        self.assertEqual(set(f["candle_rows_per_venue"].values()),
                         {f["minutes_asked"]})
        # Milliseconds of code against a 60-second half: the network,
        # not the parse, is the budget.
        self.assertLess(f["all_venues_rows_cpu_ms"], 1000)
        self.assertLess(f["job_build_cpu_ms"], 1000)
        self.assertEqual(f["hostile_row_walk"]["refused"], "ValueError")
        self.assertLess(f["hostile_parse_cpu_ms"], 10_000)
        self.assertEqual(f["oversized_answer"]["refused"], "JobRefusal")
        # Deep nesting escapes the strict loader as RecursionError;
        # the fetcher catches Exception per venue, so it is a missing
        # source, stated in the doc rather than hidden here.
        self.assertEqual(f["deep_nesting"]["refused"], "RecursionError")


class Round0CapsAndNode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = sb._round0_records()

    def judge(self, records):
        s = self.shared
        return pc.select_consensus(
            records, session_id=s["session"], twap_start=s["start"],
            twap_end=s["end"], identity_pubkeys=s["pubkeys"],
            threshold=s["threshold"])

    def test_unbounded_judgment_refused_by_length(self):
        honest = list(self.shared["proposals"].values())
        started = time.process_time()
        with self.assertRaises(pc.ConsensusRefusal) as caught:
            self.judge(honest * 1000)
        self.assertEqual(caught.exception.reason, "too_many_records")
        self.assertLess(time.process_time() - started, 1.0)
        s = self.shared
        result = self.judge(honest)
        with self.assertRaises(pc.ConsensusRefusal):
            pc.verify_quorum_certificate(
                s["acceptances"] * 100, result=result,
                identity_pubkeys=s["pubkeys"], threshold=s["threshold"])
        # The cap itself still judges: retransmissions included.
        self.assertEqual(self.judge(honest * 4).evidence_root,
                         result.evidence_root)

    def test_pathological_fields_are_false_not_tracebacks(self):
        s = self.shared
        honest = s["proposals"][1]
        for record in (
                dict(honest, price_usd_cents=10 ** 100_000),
                dict(honest, sources=[f"s{i:06d}"
                                      for i in range(200_000)]),
                dict(honest, sources=["a" * 5_000_000]),
                dict(honest, price_usd_cents=(1 << 63))):
            started = time.process_time()
            self.assertFalse(pc.verify_proposal(
                record, session_id=s["session"], twap_start=s["start"],
                twap_end=s["end"], identity_pubkeys=s["pubkeys"]))
            self.assertLess(time.process_time() - started, 0.5)
        self.assertFalse(pc.verify_acceptance(
            dict(s["acceptances"][0], price_usd_cents=10 ** 100_000),
            session_id=s["session"], identity_pubkeys=s["pubkeys"]))
        # And the honest record still verifies: caps, not a wall.
        self.assertTrue(pc.verify_proposal(
            honest, session_id=s["session"], twap_start=s["start"],
            twap_end=s["end"], identity_pubkeys=s["pubkeys"]))

    def test_deep_wire_frame_is_the_promised_refusal(self):
        with self.assertRaises(rt.Round0TransportError):
            rt.decode_round0_message(b"[" * 30_000 + b"]" * 30_000)

    def test_one_node_real_round0_inside_the_reserve(self):
        queue = multiprocessing.get_context("fork").Queue()
        sb._one_node(self.shared, 1, queue)
        node = queue.get()
        self.assertEqual(node["peers_verified"], 6)
        self.assertEqual(node["certificate"], list(range(1, 8)))
        # CPU, not wall; the reserve is 60 s and the measured node
        # is single-digit (SLOT_BUDGET.md).  Headroom, not a race.
        self.assertLess(node["total_cpu_s"], 30)


if __name__ == "__main__":
    unittest.main()

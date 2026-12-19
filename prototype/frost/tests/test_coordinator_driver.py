"""The driven epoch, and waits that span the timeline they wait through.

Hand arithmetic is the accounting oracle; the epoch itself runs over
real loopback TCP with the replacement fixture, the driver the only
coordinator code, and the attestation checked independently by the
fixture (signed bytes, tier signature, median, evidence root).
Labelled emulation: one process, generous crypto deadlines, no
wide area, no independent clocks -- start skew is the named residue,
not a thing this suite can measure.  No funds.
"""

import sys
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import coordinator_driver as driver   # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
import slot_deadlines as sd          # noqa: E402
from test_coordinator_replacement import (  # noqa: E402
    ALL, SUCCESSION, ReplacementFixture)
from test_round0_transport import NOW  # noqa: E402


class WaitsSpanTheTimeline(unittest.TestCase):
    def test_every_wait_by_hand_at_the_old_defaults(self):
        # p=7, io=1.75; collect graces 1.833 / 1.75 / 1.75 / 2.1225,
        # handshake grace 2.772 x 1.5, offer build 3.392 x 1.5,
        # result verify 0.146 x 1.5.
        h, offer, result = 2.772 * 1.5, 3.392 * 1.5, 0.146 * 1.5
        want = {
            "proposal_set": 7 + h + 7 + 1.833 + 1.75,
            "offer": 7 + 1.75 + offer + 1.75,
            "round2": 7 + h + 7 + 1.75 + 1.75,
            "result_selected": 7 + 2.1225 + result + 1.75,
            "result_unselected": (7 + h + 7 + 1.75 + 1.75 + 7
                                  + 2.1225 + result + 1.75),
        }
        for wait, seconds in want.items():
            self.assertAlmostEqual(
                sd.oracle_wait_seconds(wait, 7.0, 1.75), seconds, msg=wait)
            # The defect, stated as a number: every wait exceeds the
            # one phase an oracle used to allow it.
            self.assertGreater(seconds, 7.0, wait)

    def test_waits_overlap_counted_terms_never_add_uncounted_ones(self):
        p, io = sd.DERIVED_PHASE_DEADLINE_SECONDS, \
            sd.DERIVED_IO_TIMEOUT_SECONDS
        # The longest single wait fits inside the epoch the budget
        # sums, and the defaults still spend exactly the reserve.
        self.assertLess(sd.oracle_wait_seconds("result_unselected", p, io),
                        60.0 - sd.RESERVE_CPU_ALLOWANCE_SECONDS)
        fits, spent = sd.policy_fits_reserve(rs.SocketPolicy())
        self.assertTrue(fits)
        self.assertAlmostEqual(spent, 60.0)
        for bad in ("handshake", "", None, 7):
            with self.assertRaises(ValueError):
                sd.oracle_wait_seconds(bad, p, io)
        for bad in (0, -1, True, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                sd.oracle_wait_seconds("offer", bad, io)
            with self.assertRaises(ValueError):
                sd.oracle_wait_seconds("offer", p, bad)

    def test_the_client_actually_waits_the_named_span(self):
        # Deterministic: the fake connection records the absolute
        # deadline it was handed, so no timing is raced.
        class Conn:
            def __init__(self):
                self.deadline = None
                self.conn = self

            def readable(self, seconds):
                return True

            def receive_frame_before(self, deadline):
                self.deadline = deadline
                return b"frame"

        client = rs._Client.__new__(rs._Client)
        client._policy = rs.SocketPolicy(
            io_timeout=1.75, phase_deadline=7.0, retry_wait=1.75)
        client._progress = None
        client.retransmissions = 0
        client._conn = Conn()
        started = time.monotonic()
        self.assertEqual(client.receive("proposal_set"), b"frame")
        self.assertAlmostEqual(client._conn.deadline - started,
                               7 + 2.772 * 1.5 + 7 + 1.833 + 1.75,
                               delta=0.5)
        # Unnamed stays one phase, for a frame no timeline prices.
        started = time.monotonic()
        client.receive()
        self.assertAlmostEqual(client._conn.deadline - started, 7.0,
                               delta=0.5)


class DrivenEpoch(ReplacementFixture):
    def test_one_epoch_driven_end_to_end(self):
        ctx = self.epoch(0)
        got = {}
        _, threads = self.spawn_clients(ALL, [ctx["addresses"]], got)
        outcome = driver.serve_coordinator_epoch(
            ctx["server"], ctx["signing_listener"],
            identity=self.identities[SUCCESSION.id_at(0)],
            roster=self.roster, public=self.setups["normal"].public,
            expected_oracles=len(ALL), breaker_active=False, now=NOW)
        self.join_all(threads, timeout=600)
        self.assertEqual(self.errors, {})
        # Selected and unselected alike hold the same attestation:
        # the unselected wait spanned the whole signing.
        self.assertEqual(got, {i: outcome.attestation for i in ALL})
        self.assertEqual(outcome.acceptor_ids, tuple(ALL))
        self.assertEqual(
            outcome.selected_signer_ids,
            tuple(ALL[:self.session.threshold]))
        self.assertEqual(outcome.dropped, {
            "proposals": {}, "acceptances": {},
            "send_proposal_sets": {}, "send_offer": {},
            "send_round2": {}, "send_result": {}})
        self.assertEqual(
            sorted(outcome.phase_seconds),
            ["accept_oracles", "accept_signers", "acceptances",
             "commitments", "partials", "proposals", "send_offer",
             "send_proposal_sets", "send_result", "send_round2"])
        self.assertTrue(all(s >= 0
                            for s in outcome.phase_seconds.values()))
        self.check_attestation(
            outcome.attestation, ctx["server"].coordinator.proposals)

    def test_a_silent_epoch_ends_by_name_not_by_invention(self):
        short = rs.SocketPolicy(io_timeout=0.05, phase_deadline=0.2,
                                retry_wait=0.05)
        server = rs.SocketRound0Coordinator(
            rt.Round0Coordinator(
                self.session, self.identities[SUCCESSION.id_at(0)],
                self.roster, succession=SUCCESSION),
            self.listener(), short)
        self._closers.append(server.close)
        started = time.monotonic()
        with self.assertRaises(rs.Round0SocketError) as caught:
            driver.serve_coordinator_epoch(
                server, self.listener(),
                identity=self.identities[SUCCESSION.id_at(0)],
                roster=self.roster, public=self.setups["normal"].public,
                expected_oracles=7, breaker_active=False, now=NOW)
        self.assertIn("no set is invented", str(caught.exception))
        # Bounded by its phases, not by a hang: accept plus collect.
        self.assertLess(time.monotonic() - started, 5.0)
        with self.assertRaises(rs.Round0SocketError):
            driver.serve_coordinator_epoch(
                server, self.listener(),
                identity=self.identities[SUCCESSION.id_at(0)],
                roster=self.roster, public=self.setups["normal"].public,
                expected_oracles=0, breaker_active=False, now=NOW)


if __name__ == "__main__":
    unittest.main()

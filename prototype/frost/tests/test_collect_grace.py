"""The collect deadline tail: pile-up judged, admission unmoved.

The pile-up is reproduced deterministically, not by hoping crypto
is slow on the day: seven frames are in hand at once, the handler
blocks on an event the test releases well past the old
one-I/O-timeout grace and well inside a derived one, with margins
of seconds either way.  The same setup under the old grace loses
the whole tail; under a grace sized for the handler it delivers
every peer.  The accounting oracle is hand arithmetic from the
published priced CPU.  The crypto half runs one real session and
checks placement and equivalence by cache counts and verdicts,
never timings: the derivation paid at the commitments, a tampered
partial still refused with the honest point memoised, duplicates
and conflicts exactly as before.  No socket, no funds.
"""

import hashlib
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import coordinator as co  # noqa: E402
import frost  # noqa: E402
import round0_socket as rs  # noqa: E402
import signing_budget as sb  # noqa: E402
import slot_deadlines as sd  # noqa: E402


class DerivedGrace(unittest.TestCase):
    def test_every_handler_by_hand(self):
        # Priced CPU x 1.5 headroom, floored at the I/O timeout.
        self.assertEqual(sd.COLLECT_HANDLER_CPU_MAX_SECONDS, {
            "proposals": 1.222, "acceptances": 1.138,
            "commitments": 0.603, "partials": 1.415})
        io = sd.DERIVED_IO_TIMEOUT_SECONDS
        self.assertAlmostEqual(
            io, (47.0 - 1.833 - 1.138 * 1.5 - 2.1225 - 2 * 2.772 * 1.5) / 7.25 / 4)
        self.assertAlmostEqual(
            sd.collect_grace_seconds("partials", io), 2.1225)
        self.assertAlmostEqual(
            sd.collect_grace_seconds("proposals", io), 1.833)
        # Acceptances now stand on their own floor -- the phase
        # the graces left has an I/O timeout below it -- and
        # commitments are still covered by the I/O timeout.
        self.assertGreater(1.138 * 1.5, io)
        self.assertAlmostEqual(
            sd.collect_grace_seconds("acceptances", io), 1.138 * 1.5)
        self.assertEqual(sd.collect_grace_seconds("commitments", io), io)
        # A pile-up at the deadline fits every phase, by the numbers.
        for phase, cpu in sd.COLLECT_HANDLER_CPU_MAX_SECONDS.items():
            self.assertLessEqual(cpu, sd.collect_grace_seconds(phase, io))
        # The signing sample and the priced handler cannot drift.
        self.assertEqual(sb.COORDINATOR_PILEUP_CPU[7]["partials_max"],
                         sd.COLLECT_HANDLER_CPU_MAX_SECONDS["partials"])
        self.assertEqual(sb.COORDINATOR_PILEUP_CPU[7]["commitments_max"],
                         sd.COLLECT_HANDLER_CPU_MAX_SECONDS["commitments"])
        # At the old defaults the uncounted graces were 7.456 s a
        # worst epoch, 0.456 of it excess over the old grace; now
        # the total is in the sum (test_slot_deadlines.py).
        excess = sum(sd.collect_grace_seconds(p, 1.75) - 1.75
                     for p in sd.COLLECT_HANDLER_CPU_MAX_SECONDS)
        self.assertAlmostEqual(excess, 0.4555)
        self.assertAlmostEqual(sd.collect_grace_total_seconds(1.75),
                               7.4555)

    def test_an_unpriced_phase_or_bad_timeout_is_refused(self):
        for phase in ("handshakes", "", None, 7, ["partials"]):
            with self.assertRaises(ValueError):
                sd.collect_grace_seconds(phase, 1.75)
        for io in (0, -1, True, float("inf"), "1.75"):
            with self.assertRaises(ValueError):
                sd.collect_grace_seconds("partials", io)

    def test_a_pinned_larger_io_timeout_keeps_its_grace(self):
        self.assertEqual(sd.collect_grace_seconds("partials", 9.0), 9.0)


class _Frame:
    def receive_frame_before(self, deadline):
        return b"frame"

    def record_frame_accepted(self):
        pass

    def record_frame_rejected(self):
        pass


class _Conn:
    def __init__(self, peer_id, silent=False):
        self.peer_id = peer_id
        self.channel = peer_id
        self.conn = _Frame()
        self._silent = silent
        self.closed = False

    def readable(self, seconds):
        if self._silent:
            time.sleep(max(0.0, seconds))
            return False
        return True

    def close(self):
        self.closed = True


def _server(peer_ids, silent=()):
    server = rs._Server.__new__(rs._Server)
    server._policy = rs.SocketPolicy(io_timeout=0.1, phase_deadline=0.3,
                                     retry_wait=0.1)
    server._lock = threading.Lock()
    server.connections = {i: _Conn(i, silent=i in silent)
                          for i in peer_ids}
    return server


class PileUp(unittest.TestCase):
    def _pile_up(self, grace):
        release = threading.Event()
        threading.Timer(0.8, release.set).start()

        def handler(conn, frame):
            # Serial under the collect lock, as the real handlers
            # are: the first blocks, the rest queue behind it.
            release.wait(10)
            return conn.peer_id

        return _server(range(1, 8)).collect(
            tuple(range(1, 8)), handler, deadline=0.3, grace=grace)

    def test_the_old_grace_loses_the_tail_the_derived_one_judges_it(self):
        old = self._pile_up(grace=0.1)       # one I/O timeout
        self.assertEqual(old.delivered, {})
        self.assertEqual(sorted(old.dropped), list(range(1, 8)))
        new = self._pile_up(grace=5.0)       # sized for the handler
        self.assertEqual(new.delivered, {i: i for i in range(1, 8)})
        self.assertEqual(new.dropped, {})

    def test_a_silent_peer_is_not_delayed_by_the_grace(self):
        started = time.monotonic()
        outcome = _server((1,), silent=(1,)).collect(
            (1,), lambda c, f: 1, deadline=0.2, grace=30.0)
        # The thread ends at the wire deadline; the grace is for a
        # handler actually running, never a longer silence.
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual(outcome.dropped, {1: "silent: phase deadline"})

    def test_admission_does_not_move_and_a_bad_grace_is_refused(self):
        # A frame that is not there by the wire deadline is dropped
        # however long the grace: admission is the deadline's.
        outcome = _server((1, 2), silent=(2,)).collect(
            (1, 2), lambda c, f: c.peer_id, deadline=0.2, grace=30.0)
        self.assertEqual(outcome.delivered, {1: 1})
        self.assertIn(2, outcome.dropped)
        for grace in (0, -1, True, float("nan"), "2"):
            with self.assertRaises(rs.Round0SocketError):
                _server((1,)).collect((1,), lambda c, f: 1, grace=grace)


class CryptoPlacementAndEquivalence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setup = frost.dealer_setup(
            6, coefficients=[1_000_003, 2_000_003, 3_000_017,
                             4_000_009, 5_000_011, 6_000_013])
        cls.selected = (1, 2, 3, 4, 5, 6)
        cls.sid = hashlib.sha256(b"collect grace").digest()
        cls.msg = hashlib.sha256(b"collect grace message").digest()
        public, sel = cls.setup.public, cls.selected
        parts = {i: co.SigningParticipant(
            "stress", public, cls.sid, cls.msg, sel,
            frost.Signer(public, cls.setup.share(i))) for i in sel}
        cls.wires = {i: parts[i].commitment_wire() for i in sel}
        coord = cls._coordinator()
        round2 = None
        for i in sel:
            round2 = coord.receive_commitment(i, cls.wires[i]) or round2
        cls.partials = {i: parts[i].receive_round2(round2) for i in sel}
        cls.commitments = [coord._commitments[i] for i in sel]

    @classmethod
    def _coordinator(cls):
        return co.SigningCoordinator(
            "stress", cls.setup.public, cls.sid, cls.msg, cls.selected,
            deadline=time.monotonic() + 1e6)

    def _committed(self):
        coord = self._coordinator()
        for i in self.selected:
            coord.receive_commitment(i, self.wires[i])
        return coord

    def test_the_derivation_is_paid_at_the_commitments(self):
        frost._session_context.cache_clear()
        frost._public_mul.cache_clear()
        coord = self._committed()
        self.assertEqual(frost._session_context.cache_info().currsize, 1)
        misses = frost._session_context.cache_info().misses
        for i in self.selected:
            coord.receive_partial(i, self.partials[i])
        # No partial handler re-derives the session.
        self.assertEqual(frost._session_context.cache_info().misses, misses)
        self.assertIsNotNone(coord.signature)

    def test_a_degenerate_list_refuses_before_round_2_naming_nobody(self):
        coord = self._coordinator()
        for i in self.selected[:-1]:
            coord.receive_commitment(i, self.wires[i])
        with mock.patch.object(frost, "derive_session",
                               side_effect=frost.FrostError("infinity")):
            with self.assertRaises(co.CoordinatorError) as caught:
                coord.receive_commitment(self.selected[-1],
                                         self.wires[self.selected[-1]])
        self.assertNotIsInstance(caught.exception, co.SessionAborted)
        self.assertEqual(coord.state, "aborted")
        with self.assertRaises(co.MessageRejected):
            coord.receive_partial(1, self.partials[1])

    def test_the_memoised_point_refuses_every_other_value(self):
        coord = self._committed()
        for i in self.selected:
            coord.receive_partial(i, self.partials[i])
        public = self.setup.public
        honest = coord._partials[1]
        self.assertTrue(frost.verify_partial(
            public, self.msg, self.commitments, honest))
        for delta in (1, -1, 42):
            tampered = frost.PartialSignature(
                signer_id=1, value=(honest.value + delta) % frost._N)
            self.assertFalse(frost.verify_partial(
                public, self.msg, self.commitments, tampered))
            partials = [tampered] + [coord._partials[i]
                                     for i in self.selected[1:]]
            with self.assertRaises(frost.InvalidPartialError):
                frost.aggregate(public, self.msg, self.commitments,
                                partials)
        # Another signer's honest value is not this signer's partial.
        swapped = frost.PartialSignature(
            signer_id=1, value=coord._partials[2].value)
        self.assertFalse(frost.verify_partial(
            public, self.msg, self.commitments, swapped))

    def test_duplicate_conflict_and_invalid_are_exactly_as_before(self):
        coord = self._committed()
        coord.receive_partial(1, self.partials[1])
        self.assertIsNone(coord.receive_partial(1, self.partials[1]))
        forged = co.encode_partial(
            self.sid, "stress", self.setup.public.group_pubkey, self.msg,
            frost.PartialSignature(signer_id=2, value=42))
        with self.assertRaises(co.SessionAborted):
            coord.receive_partial(2, forged)
        other = self._committed()
        other.receive_partial(1, self.partials[1])
        conflict = co.encode_partial(
            self.sid, "stress", self.setup.public.group_pubkey, self.msg,
            frost.PartialSignature(signer_id=1, value=43))
        with self.assertRaises(co.SessionAborted):
            other.receive_partial(1, conflict)


if __name__ == "__main__":
    unittest.main()

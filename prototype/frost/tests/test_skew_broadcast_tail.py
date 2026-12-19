"""Start skew, serial broadcasts and the handshake tail, priced.

The three residues ``SLOT_BUDGET.md`` named after the collect grace
was counted, plus the between-phases CPU measuring them exposed
(the offer build).  Hand arithmetic is the accounting oracle; the
mechanisms run against fakes at the transport's own seams with
margins no contended stopwatch can fake in the wrong direction --
a junk connection before an honest one, a handshake finishing in
its grace and one surfacing after it, a refused connect inside the
skew allowance, broadcasts whose peers block, raise and deliver.
The crypto numbers themselves are the measured sample recorded in
``slot_deadlines.py``, pinned here, not re-timed.  No funds.
"""

import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
import slot_deadlines as sd          # noqa: E402


def policy(**over):
    fields = dict(io_timeout=0.6, phase_deadline=0.4, retry_wait=0.1,
                  max_retransmissions=0, max_rejected_frames=2,
                  start_skew_allowance=0.5)
    fields.update(over)
    return rs.SocketPolicy(**fields)


class Arithmetic(unittest.TestCase):
    def test_every_term_by_hand(self):
        self.assertEqual(
            (sd.HANDSHAKE_SERIAL_CPU_SECONDS, sd.OFFER_BUILD_CPU_SECONDS,
             sd.RESULT_VERIFY_CPU_SECONDS,
             sd.START_SKEW_ALLOWANCE_SECONDS),
            (2.772, 3.392, 0.146, 2.0))
        phase = (47.0 - 1.833 - 1.138 * 1.5 - 2.1225
                 - 2 * 2.772 * 1.5) / 7.25
        self.assertAlmostEqual(sd.DERIVED_PHASE_DEADLINE_SECONDS, phase)
        self.assertAlmostEqual(sd.handshake_grace_seconds(phase / 4),
                               2.772 * 1.5)
        self.assertEqual(sd.policy_fits_reserve(rs.SocketPolicy()),
                         (True, 60.0))
        # The defect as a number: the offer build alone is more CPU
        # than the one I/O timeout its wait used to charge for the
        # build plus the broadcast, at the old defaults and the new.
        self.assertGreater(sd.OFFER_BUILD_CPU_SECONDS, 1.494)
        wait = sd.oracle_wait_seconds("offer", phase, phase / 4)
        self.assertAlmostEqual(
            wait, phase + 1.138 * 1.5 + 3.392 * 1.5 + phase / 4)
        # The serial handshake crypto fits the grace that judges a
        # deadline arrival, and the accept phase plus grace is what
        # an oracle's handshake deadline spans, skew first.
        self.assertLessEqual(sd.HANDSHAKE_SERIAL_CPU_SECONDS,
                             sd.handshake_grace_seconds(phase / 4))
        for bad in (0, -1, True, float("inf")):
            with self.assertRaises(ValueError):
                sd.handshake_grace_seconds(bad)
        with self.assertRaises(ValueError):
            sd.interphase_cpu_allowance_seconds("gossip")
        with self.assertRaises(rs.Round0SocketError):
            policy(start_skew_allowance=float("inf"))
        with self.assertRaises(rs.Round0SocketError):
            policy(start_skew_allowance=-1)


class _FakeConn:
    def __init__(self, peer_id, behaviour, delivered):
        self.peer_id = peer_id
        self._behaviour = behaviour
        self._delivered = delivered
        self.conn = self
        self.closed = False

    def send_frame_before(self, frame, deadline):
        if self._behaviour == "raise":
            raise rs.st.SocketTransportError("peer went away")
        if isinstance(self._behaviour, float):
            time.sleep(self._behaviour)
        self._delivered[self.peer_id] = frame

    def close(self):
        self.closed = True


def _server(connections, pol=None):
    server = rs._Server.__new__(rs._Server)
    server._policy = pol or policy()
    server._lock = threading.Lock()
    server.connections = connections
    server.handshake_errors = ()
    return server


class Broadcast(unittest.TestCase):
    def test_one_dead_peer_costs_nobody_else_the_frame(self):
        # Before: serial sends, so the raise at peer 2 meant peers
        # 3..7 were never sent anything at all.
        delivered = {}
        conns = {i: _FakeConn(i, "raise" if i == 2 else None, delivered)
                 for i in range(1, 8)}
        dropped = _server(conns).broadcast(range(1, 8),
                                            lambda i: f"f{i}".encode())
        self.assertEqual(sorted(delivered), [1, 3, 4, 5, 6, 7])
        self.assertIn("peer went away", dropped[2])
        self.assertEqual(list(dropped), [2])

    def test_slow_peers_cost_one_deadline_not_seven(self):
        delivered = {}
        conns = {i: _FakeConn(i, 0.4, delivered) for i in range(1, 8)}
        started = time.monotonic()
        dropped = _server(conns, policy(io_timeout=2.0)).broadcast(
            range(1, 8), lambda i: b"f")
        wall = time.monotonic() - started
        self.assertEqual((len(delivered), dropped), (7, {}))
        self.assertLess(wall, 1.4)      # serially 2.8 s of sleeps alone

    def test_a_peer_that_never_reads_is_dropped_at_the_deadline(self):
        delivered = {}
        conns = {1: _FakeConn(1, 5.0, delivered),
                 2: _FakeConn(2, None, delivered)}
        started = time.monotonic()
        dropped = _server(conns, policy(io_timeout=0.3)).broadcast(
            (1, 2), lambda i: b"f")
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(dropped, {1: "silent: broadcast deadline"})
        self.assertEqual(sorted(delivered), [2])
        self.assertTrue(conns[1].closed)


class _Sock:
    def __init__(self, kind):
        self.kind = kind
        self.closed = False

    def close(self):
        self.closed = True


class _Listener:
    def __init__(self, socks):
        self._socks = list(socks)

    def accept_socket(self, timeout=None):
        if self._socks:
            return self._socks.pop(0)
        time.sleep(timeout or 0.01)
        raise rs.st.SocketTransportError("accept timed out") \
            from TimeoutError()


class AcceptTail(unittest.TestCase):
    def _accept(self, socks, expected=1, pol=None, delays=None):
        server = _server({}, pol)
        server._adapter = object()
        server._listener = _Listener(socks)
        attempts = []

        def fake(adapter, sock, pol_, lock, deadline):
            attempts.append(sock.kind)
            time.sleep((delays or {}).get(sock.kind, 0.0))
            if sock.kind == "junk":
                raise rs.Round0SocketError("junk hello")
            return _FakeConn(sock.kind, None, {})

        with mock.patch.object(rs, "_accept_adapter", fake):
            return server, server.accept_peers(expected), attempts

    def test_junk_frees_its_slot_for_an_honest_oracle(self):
        # Before: the first `expected` connections were the phase,
        # so this established nobody.
        _, got, attempts = self._accept([_Sock("junk"), _Sock(3)])
        self.assertEqual(got, (3,))
        self.assertEqual(attempts, ["junk", 3])

    def test_a_handshake_finishing_in_its_grace_counts(self):
        # Wire deadline 0.4 s, handshake done at about 0.8: inside
        # the priced grace, so established, not cut from the answer.
        _, got, _ = self._accept([_Sock(5)], delays={5: 0.8})
        self.assertEqual(got, (5,))

    def test_nothing_mutates_the_table_after_the_phase_returns(self):
        with mock.patch.object(sd, "handshake_grace_seconds",
                               return_value=0.2):
            server, got, _ = self._accept([_Sock(6)], delays={6: 1.0})
        self.assertEqual(got, ())
        time.sleep(0.8)                 # the late handshake surfaces
        self.assertEqual(server.connections, {})

    def test_a_flood_buys_bounded_admissions(self):
        socks = [_Sock("junk") for _ in range(50)]
        _, got, attempts = self._accept(socks)
        self.assertEqual(got, ())
        # expected 1 + junk budget 2, however many strangers dial.
        self.assertEqual(len(attempts), 3)


class Skew(unittest.TestCase):
    def _connect(self, failures, pol):
        calls = []

        class Sock:
            def close(self):
                pass

        class Adapter:
            def begin_handshake(self, **kw):
                return b"hello"

            def accept_response(self, frame):
                return b"confirm"

            def accept_finished(self, frame):
                return object()

        def connect(address, timeout=None):
            calls.append(timeout)
            if len(calls) <= len(failures):
                raise rs.st.SocketTransportError("connect failed") \
                    from failures[len(calls) - 1]
            return Sock()

        with mock.patch.object(rs.st, "connect_socket", connect), \
                mock.patch.object(rs.st, "write_framed",
                                  lambda *a, **k: None), \
                mock.patch.object(rs.st, "read_framed",
                                  lambda *a, **k: b"flight"), \
                mock.patch.object(rs, "_wrap", lambda s, c, p: "conn"):
            return rs._connect_adapter(Adapter(), ("127.0.0.1", 1),
                                       pol), calls

    def test_a_late_coordinator_is_retried_inside_the_allowance(self):
        got, calls = self._connect(
            [ConnectionRefusedError(), ConnectionRefusedError()],
            policy())
        self.assertEqual(got, "conn")
        self.assertEqual(len(calls), 3)

    def test_skew_past_the_allowance_and_other_failures_end_it(self):
        with self.assertRaises(rs.st.SocketTransportError):
            self._connect([ConnectionRefusedError()],
                          policy(start_skew_allowance=0.0))
        # Not a refusal: never retried, however much skew is left.
        calls = []
        try:
            self._connect([OSError("no route")], policy())
        except rs.st.SocketTransportError:
            calls.append(1)
        self.assertEqual(calls, [1])


class ResultVerifiedOnce(unittest.TestCase):
    def test_seven_peers_one_verification_tamper_reverified(self):
        coord = rt.Round0Coordinator.__new__(rt.Round0Coordinator)
        coord._unsigned = {"price_usd_cents": 100}
        coord._result_verdict = None
        coord._session = SimpleNamespace(
            tier_pubkeys={}, vault_id="v", session_id="s")
        coord._frame = lambda i, message: f"frame-{i}".encode()
        calls = []

        def verify(attestation, **kw):
            calls.append((dict(attestation), kw["now"]))
            return SimpleNamespace(
                accepted=attestation["signature"] == "good",
                reason="bad", detail="")

        attestation = {"price_usd_cents": 100, "signature": "good"}
        with mock.patch.object(rt.attestation_v3,
                               "verify_attestation_v3", verify):
            frames = [coord.attestation_result_frame(
                i, attestation, breaker_active=False, now=10)
                for i in range(1, 8)]
            self.assertEqual(len(calls), 1)     # was seven, 1.000 CPU s
            self.assertEqual(len(set(frames)), 7)
            # Another instant, and a tampered signature: full checks.
            coord.attestation_result_frame(
                1, attestation, breaker_active=False, now=11)
            self.assertEqual(len(calls), 2)
            with self.assertRaises(rt.Round0TransportError):
                coord.attestation_result_frame(
                    1, {**attestation, "signature": "forged"},
                    breaker_active=False, now=11)
            self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()

"""Window agreement over real TCP loopback, one slot (emulation).

Real sockets, real handshakes, injected grids: loopback on one
machine is not a live network, and the timing printed here covers
the agreement slot only -- no venue fetch, no wide area, no Round 0.
Five oracles is the smallest honest quorum; per-node CPU is stated
so seven can be extrapolated, labelled, not claimed.  The oracle is
independent arithmetic on the raw closes.
"""

import json
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import auth_transport as auth  # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import round0_node as rnode  # noqa: E402
import scheduled_node as sn  # noqa: E402
import session_scheduler as sch  # noqa: E402
import socket_transport as st  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement as wa  # noqa: E402
import window_agreement_socket as was  # noqa: E402
import window_agreement_transport as wat  # noqa: E402

VAULT = "ab" * 32
SET_ID = "cd" * 32
SLOT = sch.next_session(VAULT, 1_796_000_000)
END = SLOT.twap_end
IDENTITIES = {i: auth.generate_identity(
    i, secret=(20_000 + i * 977).to_bytes(32, "big")) for i in range(8)}
ROSTER = auth.Roster.from_identities(IDENTITIES.values())
PUBKEYS = {i: IDENTITIES[i].pubkey for i in range(1, 8)}


def closes(end_cents=10_000_000):
    grid = {t: 10_000_000 for t in range(END - 7200, END - 3600, 60)}
    grid.update({t: 9_500_000 for t in range(END - 3600, END, 60)})
    grid[END - 60] = end_cents
    return grid


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def node(self, oracle_id, grid=None):
        node = wat.WindowAgreementNode(
            IDENTITIES[oracle_id], ROSTER, oracle_set_id=SET_ID,
            vault_id=VAULT, twap_end=END, identity_pubkeys=PUBKEYS,
            burn_store=burns.EvidenceBurnStore(
                self.dir / f"burn-{oracle_id}.json", oracle_id,
                anchor_path=self.dir / f"anchor-{oracle_id}.json"))
        node.observe(grid or closes())
        return node

    def driver(self, oracle_id, grid=None, **kw):
        kw.setdefault("io_timeout", 30.0)
        kw.setdefault("interval", 0.05)
        kw.setdefault("quiet", 0.5)
        return was.WindowAgreementSocketDriver(
            self.node(oracle_id, grid), ("127.0.0.1", 0),
            result_path=self.dir / f"agreement-{oracle_id}.json", **kw)


class HonestSlot(Fixture):
    def test_five_oracles_ring_one_certificate_durable(self):
        # Independent oracle: finals 8.01, 8.01, 7.99, 7.99, 7.99
        # (millions); lower median of five is 7_990_000, a >20% fall
        # from 10_000_000, so 900s; hourly TWAPs move ~5%, no breaker.
        grids = {i: closes(8_010_000 if i <= 2 else 7_990_000)
                 for i in range(1, 6)}
        self.assertEqual(sorted(g[END - 60] for g in grids.values())[2],
                         7_990_000)
        drivers = {i: self.driver(i, grids[i]) for i in grids}
        ring = {i: {j: drivers[j].address
                    for j in (i - 1 if i > 1 else 5,
                              i + 1 if i < 5 else 1)}
                for i in drivers}
        outcomes, errors = {}, []

        def run(i):
            try:
                outcomes[i] = drivers[i].run(
                    ring[i], observation_seconds=5.0,
                    acceptance_seconds=180.0)
            except Exception as exc:  # noqa: BLE001 - asserted below
                errors.append((i, exc))

        started = time.perf_counter()
        threads = [threading.Thread(target=run, args=(i,))
                   for i in drivers]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=240)
        wall = time.perf_counter() - started
        self.assertEqual(errors, [])
        self.assertEqual(sorted(outcomes), [1, 2, 3, 4, 5])
        def shown(field):
            return {i: round(getattr(o, field), 1)
                    for i, o in sorted(outcomes.items())}
        print(f"\n[agreement-socket] 5-node ring loopback, one "
              f"process (GIL-serialised crypto): wall {wall:.1f}s; "
              f"per-node wall {shown('wall_seconds')}; per-node CPU "
              f"{shown('cpu_seconds')}; frames "
              f"{ {i: o.frames_sent for i, o in sorted(outcomes.items())} }")
        roots = set()
        for i, outcome in outcomes.items():
            self.assertEqual((outcome.status, outcome.reason),
                             ("agreed", None), (i, outcome.errors))
            self.assertEqual(outcome.certificate, (1, 2, 3, 4, 5))
            self.assertEqual(
                (outcome.decision.window_seconds,
                 outcome.decision.tier,
                 outcome.decision.breaker_active), (900, "normal", False))
            roots.add(outcome.decision.decision_root)
            record = json.loads(outcome.result_path.read_bytes())
            self.assertEqual(record["status"], "agreed")
            self.assertEqual(record["certificate"], [1, 2, 3, 4, 5])
            self.assertEqual(len(record["observations"]), 5)
            # The file is not trusted: its records re-verify alone.
            decision = wa.decide_window(
                record["observations"], oracle_set_id=SET_ID,
                vault_id=VAULT, twap_end=END, identity_pubkeys=PUBKEYS)
            self.assertEqual(decision.decision_root,
                             record["decision"]["decision_root"])
            self.assertEqual(wa.verify_window_certificate(
                record["acceptances"], decision=decision,
                identity_pubkeys=PUBKEYS), (1, 2, 3, 4, 5))
        self.assertEqual(len(roots), 1)
        # One slot, one outcome: the same result path refuses a rerun.
        with self.assertRaises(was.AgreementSocketError):
            was.WindowAgreementSocketDriver(
                drivers[1].node, ("127.0.0.1", 0),
                result_path=outcomes[1].result_path)


class HostileAndAbsent(Fixture):
    def test_hostile_flood_unpinned_and_absent_do_not_take_the_slot(self):
        driver = self.driver(1, io_timeout=15.0)
        hostile = self.node(2)
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        self.addCleanup(server.close)
        absent = socket.socket()
        absent.bind(("127.0.0.1", 0))
        absent_address = absent.getsockname()
        absent.close()                       # nobody home, all slot

        def serve_hostile():
            conn, _ = server.accept()
            with conn:
                pending, response = hostile.accept_hello(st.read_framed(
                    conn, timeout=30, max_frame_bytes=was.MAX_HANDSHAKE_BYTES))
                st.write_framed(conn, response, timeout=30)
                _ch, finished = hostile.finish_handshake(
                    pending, st.read_framed(conn, timeout=30))
                st.write_framed(conn, finished, timeout=30)
                st.write_framed(conn, b"junk" * 16, timeout=30)
                frame = hostile.records_frame(1)
                st.write_framed(conn, frame, timeout=30)
                st.write_framed(conn, frame, timeout=30)   # replay
                # A frame no honest peer can mint: prefix alone, over
                # the agreement cap, body never sent.
                conn.sendall((was.MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
                time.sleep(20)

        def flood():
            stranger = auth.generate_identity(
                2, secret=(999_999).to_bytes(32, "big"))
            roster = auth.Roster.from_identities(
                [IDENTITIES[1], stranger])
            _p = auth.AuthEndpoint(stranger, roster).initiate(1)
            payloads = [_p.hello] + [b"x" * 50] * 79
            for payload in payloads:
                try:
                    with socket.create_connection(driver.address,
                                                  timeout=5) as conn:
                        st.write_framed(conn, payload, timeout=5)
                except OSError:
                    pass

        threading.Thread(target=serve_hostile, daemon=True).start()
        flood_started = time.perf_counter()
        flood_thread = threading.Thread(target=flood, daemon=True)
        flood_thread.start()
        outcome = driver.run(
            {2: server.getsockname(), 3: absent_address},
            observation_seconds=8.0, acceptance_seconds=4.0)
        flood_thread.join(timeout=30)
        print(f"\n[agreement-socket] hostile slot: wall "
              f"{outcome.wall_seconds:.1f}s (deadlines 8+4), CPU "
              f"{outcome.cpu_seconds:.1f}s, inbound attempts "
              f"{outcome.handshake_attempts}, 80-connection flood "
              f"sent in {time.perf_counter() - flood_started:.1f}s, "
              f"banned {outcome.banned}, errors {len(outcome.errors)}")
        # The deadlines ended the slot, not the peers: named silence.
        self.assertEqual((outcome.status, outcome.reason),
                         ("refused", "no_observation_quorum"))
        self.assertLess(outcome.wall_seconds, 20)
        self.assertEqual(outcome.banned, (2,))     # oversized prefix
        self.assertGreaterEqual(outcome.handshake_attempts, 8)
        record = json.loads(outcome.result_path.read_bytes())
        self.assertEqual(record["status"], "refused")
        # Only the verified records are in hand: ours and oracle 2's
        # one valid frame; junk and the replay stored nothing.
        self.assertEqual(
            sorted(r["oracle_id"] for r in record["observations"]),
            [1, 2])


class CapsBeforeWork(unittest.TestCase):
    def test_prefix_caps_and_slow_peer_measured(self):
        cases = {}
        a, b = socket.socketpair()
        with a, b:
            a.sendall((5_000_000).to_bytes(4, "big"))   # no body at all
            started = time.perf_counter()
            with self.assertRaises(st.SocketTransportError) as caught:
                st.read_framed(b, timeout=10,
                               max_frame_bytes=was.MAX_FRAME_BYTES)
            cases["5MB prefix"] = time.perf_counter() - started
            self.assertIn("body not read", str(caught.exception))
        a, b = socket.socketpair()
        with a, b:
            # At the cap is read; one over is refused from the prefix.
            a.sendall(st.encode_frame(b"y" * was.MAX_FRAME_BYTES))
            started = time.perf_counter()
            self.assertEqual(len(st.read_framed(
                b, timeout=10, max_frame_bytes=was.MAX_FRAME_BYTES)),
                was.MAX_FRAME_BYTES)
            cases["frame at cap"] = time.perf_counter() - started
            a.sendall((was.MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
            with self.assertRaises(st.SocketTransportError):
                st.read_framed(b, timeout=10,
                               max_frame_bytes=was.MAX_FRAME_BYTES)
        a, b = socket.socketpair()
        with a, b:
            a.sendall((100).to_bytes(4, "big") + b"z" * 10)  # then stalls
            started = time.perf_counter()
            with self.assertRaises(st.SocketTransportError):
                st.read_framed(b, timeout=0.3,
                               max_frame_bytes=was.MAX_FRAME_BYTES)
            cases["slow peer timeout"] = time.perf_counter() - started
        self.assertLess(cases["5MB prefix"], 0.5)
        self.assertGreaterEqual(cases["slow peer timeout"], 0.3)
        self.assertLess(cases["slow peer timeout"], 2.0)
        for bad in (0, -1, True, st.MAX_WIRE_FRAME_BYTES + 1, "big"):
            a, b = socket.socketpair()
            with a, b, self.assertRaises(st.SocketTransportError):
                st.read_framed(b, max_frame_bytes=bad)
        print(f"\n[agreement-socket] caps: "
              f"{ {k: round(v * 1000, 2) for k, v in cases.items()} } ms")


class ScheduledWiring(Fixture):
    def _scheduled(self, agreement):
        venues = sorted(tp.KNOWN_SOURCES)[:3]
        samples = [(t + 60, 100_000.0) for t in range(END - 7200, END, 60)]
        evidence = [{"ts": t + 60, "kept": venues}
                    for t in range(END - 7200, END, 60)]

        class Supervisor:
            def __init__(self):
                self.jobs = []

            def run_supervised(self, job_path, result_path, **kw):
                self.jobs.append(Path(job_path))
                return rnode.SupervisionOutcome(
                    "completed", 1, 0, (0,), (), (4242,))

        supervisor = Supervisor()
        node = sn.ScheduledNode(
            supervisor, VAULT, self.dir / "work",
            clock=lambda: END + 60,
            fetch=lambda minutes: (samples, evidence),
            agreement=agreement)
        return node, supervisor

    def test_agreed_window_builds_the_job_refusal_is_silence(self):
        decision = wa.WindowDecision(
            agreement_id="ef" * 32, vault_id=VAULT, twap_end=END,
            window_seconds=900, breaker_active=False, tier="normal",
            median_inputs=(), observations=(), decision_root="12" * 32)
        node, supervisor = self._scheduled(lambda slot: decision)
        outcome = node.run_slot(SLOT)
        self.assertEqual(outcome.status, "completed", outcome.error)
        job = json.loads(supervisor.jobs[0].read_bytes())
        # Flat solo series would be 3600; the agreement fixed 900.
        self.assertEqual(job["twap_end"] - job["twap_start"], 900)

        def refuse(slot):
            raise wa.AgreementRefusal("no_window_certificate", "silence")

        node, supervisor = self._scheduled(refuse)
        node._dir = self.dir / "work2"
        outcome = node.run_slot(SLOT)
        self.assertEqual(outcome.status, "job_refused")
        self.assertIn("no_window_certificate", outcome.error)
        self.assertEqual(supervisor.jobs, [])   # never the solo window
        self.assertFalse((self.dir / "work2" / f"job-{END}.json").exists())

    def test_runner_without_gossip_peers_refuses_at_construction(self):
        with self.assertRaises(was.AgreementSocketError):
            was.agreement_runner_from_config(
                types.SimpleNamespace(gossip=None), self.dir,
                clock=lambda: END + 60)
        self.assertEqual(was.main(["--nope"]), 64)


if __name__ == "__main__":
    unittest.main()

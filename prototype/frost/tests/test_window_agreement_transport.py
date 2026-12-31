"""Window agreement over authenticated channels (labelled emulation).

Real handshakes and frames, in-memory delivery plus one real TCP
loopback exchange; series are injected grids, no live fetch.  The
oracle is independent arithmetic in the test -- medians and triggers
recomputed from the raw closes -- never the module judging itself.
Pure-Python BIP340 makes this slow; the timing test states the
numbers instead of hiding them.
"""

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import auth_transport as auth  # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc  # noqa: E402
import session_scheduler as sch  # noqa: E402
import socket_transport as sockt  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement as wa  # noqa: E402
import window_agreement_transport as wat  # noqa: E402

VAULT = "ab" * 32
SET_ID = "cd" * 32
SLOT = sch.next_session(VAULT, 1_796_000_000)
END = SLOT.twap_end
FLAT = 10_000_000
IDENTITIES = {i: auth.generate_identity(
    i, secret=(20_000 + i * 977).to_bytes(32, "big")) for i in range(8)}
ROSTER = auth.Roster.from_identities(IDENTITIES.values())
PUBKEYS = {i: IDENTITIES[i].pubkey for i in range(1, 8)}


def closes(end_cents=FLAT, hour_cents=9_500_000, previous=FLAT, end=END):
    grid = {t: previous for t in range(end - 7200, end - 3600, 60)}
    grid.update({t: hour_cents for t in range(end - 3600, end, 60)})
    grid[end - 60] = end_cents
    return grid


def boundary_grids():
    return {i: closes(8_010_000 if i <= 3 else 7_990_000)
            for i in range(1, 8)}


def connect(a, b):
    pending, hello = a.begin_handshake(b.oracle_id)
    theirs, response = b.accept_hello(hello)
    _channel, finished = b.finish_handshake(
        theirs, a.accept_response(pending, response))
    a.accept_finished(pending, finished)


class Fixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def node(self, oracle_id, end=END, burn=True):
        store = burns.EvidenceBurnStore(
            Path(self._tmp.name) / f"burn-{oracle_id}-{end}.json",
            oracle_id,
            anchor_path=Path(self._tmp.name)
            / f"anchor-{oracle_id}-{end}.json") if burn else None
        return wat.WindowAgreementNode(
            IDENTITIES[oracle_id], ROSTER, oracle_set_id=SET_ID,
            vault_id=VAULT, twap_end=end, identity_pubkeys=PUBKEYS,
            burn_store=store)

    def ring(self, ids):
        nodes = {i: self.node(i) for i in ids}
        links = [(ids[k], ids[(k + 1) % len(ids)])
                 for k in range(len(ids))] if len(ids) > 2 \
            else [(ids[0], ids[1])]
        for a, b in links:
            connect(nodes[a], nodes[b])
        return nodes, links


class BoundaryOverTransport(Fixture):
    def test_seven_oracles_one_window_certificate_and_gate(self):
        grids = boundary_grids()
        # Independent oracle: own windows split 3/4; lower median of
        # the final closes is the 4th of 7 sorted = 7_990_000, a
        # >20% fall from 10_000_000, so the agreed window is 900.
        finals = sorted(g[END - 60] for g in grids.values())
        self.assertEqual(finals[3], 7_990_000)
        self.assertGreater(abs(finals[3] - FLAT) * 5, FLAT)
        started = time.perf_counter()
        nodes, links = self.ring(list(range(1, 8)))
        handshake_wall = time.perf_counter() - started
        for i, node in nodes.items():
            node.observe(grids[i])
        run = wat.run_agreement_emulation(nodes, links)
        print(f"\n[window-transport] ring handshakes (7, serialised) "
              f"{handshake_wall:.1f}s; agreement wall serialised "
              f"{run.wall_seconds:.1f}s; per-node CPU "
              f"{ {i: round(s, 1) for i, s in sorted(run.per_node_seconds.items())} }"
              f"; rounds {run.rounds}; stress budget "
              f"{wat.STRESS_BUDGET_SECONDS}s (fetch+Round 0 excluded)")
        self.assertEqual(run.refusals, {})
        roots = {d.decision_root for d in run.decisions.values()}
        self.assertEqual(len(roots), 1)          # ONE window, all 7
        for decision in run.decisions.values():
            self.assertEqual(
                (decision.window_seconds, decision.tier,
                 decision.breaker_active), (900, "normal", False))
        self.assertEqual(set(run.certificates.values()),
                         {tuple(range(1, 8))})
        # Per-node agreement CPU fits the 60s budget locally; fetch,
        # wide-area rounds and Round 0 are not in this number.
        self.assertLess(max(run.per_node_seconds.values()),
                        wat.STRESS_BUDGET_SECONDS)
        # The named gate: agreed proposal passes, every other refuses.
        decision = run.decisions[1]
        sources = sorted(tp.KNOWN_SOURCES)[:3]
        good = pc.make_proposal(
            identity_secret=IDENTITIES[1].secret, oracle_id=1,
            session_id="ef" * 32,
            closes_cents={t: grids[1][t]
                          for t in range(END - 900, END, 60)},
            sources=sources, twap_start=END - 900, twap_end=END)
        self.assertTrue(wat.check_proposal_against_agreement(
            decision, good, tier="normal"))
        long_window = dict(good, twap_start=END - 3600)
        for proposal, tier in ((long_window, "normal"),
                               (good, "stress"),
                               (dict(good, twap_end=END + 3600,
                                     twap_start=END + 2700), "normal")):
            with self.assertRaises(wa.AgreementRefusal) as caught:
                wat.check_proposal_against_agreement(
                    decision, proposal, tier=tier)
            self.assertEqual(caught.exception.reason,
                             "proposal_outside_agreed_window")


class SilenceAndEquivocation(Fixture):
    def test_silent_and_equivocating_oracles_still_one_certificate(self):
        # Oracle 7 silent, oracle 6 signs two observations: excluded
        # with evidence, five usable, certificate of exactly five.
        nodes, links = self.ring([1, 2, 3, 4, 5, 6])
        for i in range(1, 6):
            nodes[i].observe(closes())
        nodes[6].observe(closes())
        nodes[6].observe(closes(7_000_000))     # the equivocation
        run = wat.run_agreement_emulation(nodes, links)
        self.assertEqual(run.refusals.get(6), "not_an_observer")
        self.assertEqual(len({d.decision_root
                              for d in run.decisions.values()}), 1)
        decision = run.decisions[1]
        self.assertEqual([e[0] for e in decision.equivocations], [6])
        self.assertEqual(decision.window_seconds, 3600)
        self.assertEqual(set(run.certificates.values()),
                         {(1, 2, 3, 4, 5)})

    def test_below_quorum_is_named_silence(self):
        nodes, links = self.ring([1, 2, 3, 4])
        for node in nodes.values():
            node.observe(closes())
        run = wat.run_agreement_emulation(nodes, links)
        self.assertEqual(run.decisions, {})
        self.assertEqual(set(run.refusals.values()),
                         {"no_observation_quorum"})


class Adversary(Fixture):
    def setUp(self):
        super().setUp()
        self.nodes, self.links = self.ring([1, 2])
        self.own = self.nodes[1].observe(closes())
        self.nodes[2].observe(closes())

    def attacker_frame(self, observations=(), acceptances=(),
                       agreement_id=None):
        # Oracle 2's channel, hostile content: the channel proves
        # who sent it, never that the records are true.
        channel = self.nodes[2]._channels[1]
        return channel.send(wat.encode_records_message({
            "wire": wat.WIRE_TAG, "version": 1, "type": "records",
            "agreement_id": agreement_id
            or self.nodes[1].agreement_id,
            "observations": list(observations),
            "acceptances": list(acceptances)}))

    def test_forged_and_other_slot_records_never_stored(self):
        forged = dict(self.own, hour_end_cents=1)   # signature dies
        other_slot = wa.make_observation(
            identity_secret=IDENTITIES[3].secret, oracle_id=3,
            agreement_id=wa.agreement_id_for(
                oracle_set_id=SET_ID, vault_id=VAULT,
                twap_end=END + 3600),
            closes_cents=closes(end=END + 3600), twap_end=END + 3600)
        frame = self.attacker_frame([forged, other_slot])
        self.assertFalse(self.nodes[1].handle_frame(2, frame))
        self.assertEqual(
            [r["oracle_id"]
             for r in self.nodes[1].records("observations")], [1])
        self.assertEqual(self.nodes[1].peer_counters(2)
                         ["invalid_records"], 2)

    def test_replayed_frame_and_duplicate_record(self):
        frame = self.nodes[2].records_frame(1)
        self.assertTrue(self.nodes[1].handle_frame(2, frame))
        with self.assertRaises(wat.WindowTransportError) as caught:
            self.nodes[1].handle_frame(2, frame)    # same bytes again
        self.assertEqual(caught.exception.reason,
                         "replayed_or_tampered_frame")
        # Same record inside a fresh frame: duplicate, no change,
        # no re-verification (measured below in hostile cost).
        self.assertFalse(self.nodes[1].handle_frame(
            2, self.nodes[2].records_frame(1)))

    def test_wrong_agreement_envelope_refused_by_name(self):
        frame = self.attacker_frame(agreement_id="00" * 32)
        with self.assertRaises(wat.WindowTransportError) as caught:
            self.nodes[1].handle_frame(2, frame)
        self.assertEqual(caught.exception.reason, "wrong_agreement")

    def test_coordinator_gets_no_channel(self):
        with self.assertRaises(wat.WindowTransportError):
            wat.WindowAgreementNode(
                IDENTITIES[0], ROSTER, oracle_set_id=SET_ID,
                vault_id=VAULT, twap_end=END, identity_pubkeys=PUBKEYS)
        with self.assertRaises(wat.WindowTransportError):
            self.nodes[1].begin_handshake(0)


class HostileCost(unittest.TestCase):
    def test_caps_before_work_measured(self):
        cases = {}
        started = time.perf_counter()
        with self.assertRaises(wat.WindowTransportError) as c:
            wat.decode_records_message(b"x" * 5_000_000)
        cases["5MB wire"] = (c.exception.reason,
                             time.perf_counter() - started)
        giant = json.dumps({
            "wire": wat.WIRE_TAG, "version": 1, "type": "records",
            "agreement_id": "00" * 32, "observations": [],
            "acceptances": []}, sort_keys=True,
            separators=(",", ":")).replace('"version":1',
                                           '"version":' + "9" * 30_000)
        started = time.perf_counter()
        with self.assertRaises(wat.WindowTransportError) as c:
            wat.decode_records_message(giant.encode())
        cases["30000-digit int"] = (c.exception.reason,
                                    time.perf_counter() - started)
        flood = {"wire": wat.WIRE_TAG, "version": 1, "type": "records",
                 "agreement_id": "00" * 32,
                 "observations": [{}] * 5_000, "acceptances": []}
        started = time.perf_counter()
        with self.assertRaises(wat.WindowTransportError) as c:
            wat.decode_records_message(json.dumps(
                flood, sort_keys=True, separators=(",", ":")).encode())
        cases["5000 records"] = (c.exception.reason,
                                 time.perf_counter() - started)
        print("\n[window-transport] hostile: " + "; ".join(
            f"{k} -> {r} in {s * 1000:.2f}ms"
            for k, (r, s) in cases.items()))
        for _reason, seconds in cases.values():
            self.assertLess(seconds, 0.5)

    def test_deeply_nested_wire_refused_by_name(self):
        # Regression 2026-12-31: nested arrays inside the wire cap
        # escaped decode as a raw RecursionError, not the named
        # malformed_wire refusal every caller is told to expect.
        depth = wat.MAX_WIRE_BYTES // 2 - 10
        payload = b"[" * depth + b"]" * depth
        with self.assertRaises(wat.WindowTransportError) as c:
            wat.decode_records_message(payload)
        self.assertEqual(c.exception.reason, "malformed_wire")


class TcpLoopback(Fixture):
    def test_handshake_and_records_over_real_tcp(self):
        a, b = self.node(1), self.node(2)
        a.observe(closes(8_010_000))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        errors = []

        def serve():
            try:
                conn, _ = listener.accept()
                with conn:
                    pending, response = b.accept_hello(
                        sockt.read_framed(conn, timeout=30))
                    sockt.write_framed(conn, response, timeout=30)
                    _ch, finished = b.finish_handshake(
                        pending, sockt.read_framed(conn, timeout=30))
                    sockt.write_framed(conn, finished, timeout=30)
                    b.handle_frame(1, sockt.read_framed(conn, timeout=30))
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        with socket.create_connection(listener.getsockname(),
                                      timeout=30) as conn:
            pending, hello = a.begin_handshake(2)
            sockt.write_framed(conn, hello, timeout=30)
            confirm = a.accept_response(
                pending, sockt.read_framed(conn, timeout=30))
            sockt.write_framed(conn, confirm, timeout=30)
            a.accept_finished(pending,
                              sockt.read_framed(conn, timeout=30))
            sockt.write_framed(conn, a.records_frame(2), timeout=30)
        thread.join(timeout=60)
        self.assertEqual(errors, [])
        held = b.records("observations")
        self.assertEqual([r["oracle_id"] for r in held], [1])
        self.assertTrue(wa.verify_observation(
            held[0], agreement_id=b.agreement_id, twap_end=END,
            identity_pubkeys=PUBKEYS))


if __name__ == "__main__":
    unittest.main()

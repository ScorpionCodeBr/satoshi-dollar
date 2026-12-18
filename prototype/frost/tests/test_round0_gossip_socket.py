"""Gossip over real loopback TCP and in the pinned node (emulation).

Real sockets on 127.0.0.1, roles in threads for the driver checks
and seven real node processes for the wiring checks -- not a live
network, no NAT, DNS or independent machines.  Convergence is not
taken on gossip's word: the price is the test's own median, the
evidence root is recomputed from the signed records with
hashlib/json here, equivocation proofs pass the offline verifier,
and the finished attestation's signature is checked with bip340.
"""

import hashlib
import json
import os
import socket
import sys
import threading
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import auth_transport as auth        # noqa: E402
import bip340                        # noqa: E402
import coordinator as signing        # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_gossip as gossip       # noqa: E402
import round0_gossip_socket as rgs   # noqa: E402
import round0_node as node           # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
import socket_transport as st        # noqa: E402
from test_round0_gossip import independent_root   # noqa: E402
from test_round0_socket import SocketFixture      # noqa: E402
from test_round0_transport import (               # noqa: E402
    END, NOW, PRICES, SOURCES, START, VAULT, closes, envelope)

POLICY = rs.SocketPolicy(io_timeout=15.0, phase_deadline=120.0,
                         retry_wait=2.0, max_retransmissions=3,
                         max_rejected_frames=8)


class GossipSocketFixture(SocketFixture):
    def setUp(self):
        super().setUp()
        self.nodes = {i: gossip.GossipNode(self.session,
                                           self.identities[i],
                                           self.roster)
                      for i in range(1, 8)}
        self._oracles = {}

    def oracle(self, oracle_id, session=None, burn=True):
        # One durable oracle per node, as in the wired node: the
        # driver persists through it, so a test's oracle and its
        # driver's oracle must be the same object, not two
        # instances over one burn store.  A restart is built
        # explicitly where a check means one.
        if session is None and burn:
            if oracle_id not in self._oracles:
                self._oracles[oracle_id] = super().oracle(oracle_id)
            return self._oracles[oracle_id]
        return super().oracle(oracle_id, session=session, burn=burn)

    def driver(self, oracle_id, **over):
        # Pure-Python signatures pace this: one handshake is about
        # two CPU seconds and one record verification about half,
        # all on one GIL in the thread checks.
        fields = dict(interval=0.3, quiet=4.0,
                      oracle=self.oracle(oracle_id))
        fields.update(over)
        driver = rgs.SocketGossipNode(self.nodes[oracle_id],
                                      ("127.0.0.1", 0), POLICY, **fields)
        self._closers.append(driver.close)
        return driver

    def run_drivers(self, drivers, links, window=75.0):
        peers = {i: {} for i in drivers}
        for x, y in links:
            peers[x][y] = drivers[y].address
            peers[y][x] = drivers[x].address
        outcomes = {}
        threads = [self.spawn(i, lambda i=i: outcomes.__setitem__(
            i, drivers[i].run(peers[i], window))) for i in drivers]
        self.join_all(threads, timeout=window + 60)
        self.assertEqual(self.errors, {})
        return outcomes

    def signed(self, oracle_id, price=None):
        return self.signed_proposal(oracle_id,
                                    price or PRICES[oracle_id])


class TestSocketConvergence(GossipSocketFixture):
    def test_path_of_real_sockets_converges_and_judging_agrees(self):
        oracles = {i: self.oracle(i) for i in range(1, 8)}
        for i, oracle in oracles.items():
            self.nodes[i].add_proposal(
                oracle.sign_proposal(closes(PRICES[i]), SOURCES))
        drivers = {i: self.driver(i) for i in range(1, 8)}
        outcomes = self.run_drivers(
            drivers, [(i, i + 1) for i in range(1, 7)])
        for i, outcome in outcomes.items():
            self.assertTrue(outcome.complete, (i, outcome))
            self.assertEqual(outcome.missing, ())
            self.assertEqual(outcome.banned, ())
            self.assertLess(outcome.elapsed_seconds, 75.0)
        self.assertEqual(outcomes[1].connected, (2,))
        self.assertEqual(outcomes[4].connected, (3, 5))
        self.assertEqual(
            len({tuple(n.inventory()) for n in self.nodes.values()}), 1)
        roots = set()
        for i, oracle in oracles.items():
            oracle.judge_proposal_set(list(self.nodes[i].proposals))
            roots.add(oracle.consensus.evidence_root)
            self.assertEqual(oracle.consensus.price_usd_cents,
                             sorted(PRICES.values())[3])
            self.assertEqual(oracle.consensus.oracle_ids,
                             tuple(range(1, 8)))
        self.assertEqual(roots, {independent_root(
            self.session.session_id, self.nodes[1].proposals)})

    def test_omitted_proposal_arrives_by_gossip_socket(self):
        # The measured hole, over TCP: 1 holds a relayed 1..6 that
        # judges 250 cents low and says nothing about 7.
        records = {i: self.signed(i) for i in range(1, 8)}
        for i in range(1, 7):
            self.nodes[1].add_proposal(records[i])
        self.nodes[7].add_proposal(records[7])
        partial = self.session.consensus_from(
            list(self.nodes[1].proposals))
        self.assertEqual(partial.price_usd_cents, 9_000_000)
        drivers = {i: self.driver(i) for i in (1, 7)}
        outcomes = self.run_drivers(drivers, [(1, 7)])
        self.assertTrue(all(o.complete for o in outcomes.values()))
        full = self.session.consensus_from(list(self.nodes[1].proposals))
        self.assertEqual(full.price_usd_cents, 9_000_250)
        self.assertEqual(full.evidence_root, independent_root(
            self.session.session_id, records.values()))
        self.assertEqual(self.nodes[1].inventory(),
                         self.nodes[7].inventory())

    def test_equivocation_is_detected_between_socket_nodes(self):
        first, second = self.signed(7), self.signed(7, PRICES[7] - 500)
        for i in range(1, 7):
            self.nodes[1].add_proposal(self.signed(i))
        self.nodes[1].add_proposal(first)       # 1 saw one version
        self.nodes[2].add_proposal(second)      # 2 saw the other
        self.assertEqual(self.nodes[1].equivocation_proofs(), ())
        drivers = {i: self.driver(i) for i in (1, 2)}
        self.run_drivers(drivers, [(1, 2)])
        for i in (1, 2):
            proofs = self.nodes[i].equivocation_proofs()
            self.assertEqual([p.oracle_id for p in proofs], [7])
            self.assertTrue(pc.verify_equivocation_proof(
                proofs[0], twap_start=START, twap_end=END,
                identity_pubkeys=self.identity_pubkeys))
            judged = self.session.consensus_from(
                list(self.nodes[i].proposals))
            self.assertNotIn(7, judged.oracle_ids)

    def test_silent_peer_costs_the_window_not_a_hang(self):
        self.nodes[1].add_proposal(self.signed(1))
        dead = socket.create_server(("127.0.0.1", 0))
        address = dead.getsockname()[:2]
        dead.close()
        outcome = self.driver(1).run({2: address}, 1.5)
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.missing, tuple(range(2, 8)))
        self.assertEqual(outcome.connected, ())
        self.assertGreaterEqual(outcome.elapsed_seconds, 1.5)
        self.assertLess(outcome.elapsed_seconds, 8.0)


class TestSocketRefusals(GossipSocketFixture):
    def raw_hello(self, address, hello):
        sock = st.connect_socket(address, timeout=10)
        try:
            st.write_framed(sock, hello, timeout=10)
            with self.assertRaises((st.SocketTransportError, OSError)):
                st.read_framed(sock, timeout=10)   # closed, no flight
        finally:
            sock.close()

    def test_unconfigured_pinned_and_coordinator_get_no_channel(self):
        self.nodes[1].add_proposal(self.signed(1))
        driver = self.driver(1)
        dead = socket.create_server(("127.0.0.1", 0))
        address = dead.getsockname()[:2]
        dead.close()
        outcomes = {}
        thread = self.spawn(1, lambda: outcomes.__setitem__(
            1, driver.run({2: address}, 30.0)))
        # Oracle 3 is pinned but not configured here; 0 coordinates.
        _pending, hello = self.nodes[3].begin_handshake(1)
        self.raw_hello(driver.address, hello)
        endpoint = auth.AuthEndpoint(self.identities[0], self.roster)
        self.raw_hello(driver.address, endpoint.initiate(1).hello)
        # A stranger wearing oracle 2's id: the hello is answered,
        # but its confirm cannot sign as the pinned key, so no
        # channel ever establishes.
        stranger = auth.generate_identity(
            2, secret=(99_999).to_bytes(32, "big"))
        forged = auth.AuthEndpoint(stranger, self.roster)
        pending = forged.initiate(1)
        sock = st.connect_socket(driver.address, timeout=15)
        try:
            st.write_framed(sock, pending.hello, timeout=15)
            confirm = pending.accept_response(
                st.read_framed(sock, timeout=15))
            st.write_framed(sock, confirm, timeout=15)
            with self.assertRaises((st.SocketTransportError, OSError)):
                st.read_framed(sock, timeout=15)
        finally:
            sock.close()
        self.join_all([thread], timeout=30)
        outcome = outcomes[1]
        self.assertEqual(outcome.connected, ())
        self.assertEqual(len(self.nodes[1].proposals), 1)
        self.assertTrue(any("not a configured" in e
                            for e in outcome.errors), outcome.errors)

    def test_budget_exhaustion_bans_for_the_session(self):
        self.nodes[1].add_proposal(self.signed(1))
        listener = self.listener()          # oracle 2, speaking junk
        driver = self.driver(1)
        outcomes = {}
        thread = self.spawn(1, lambda: outcomes.__setitem__(
            1, driver.run({2: listener.address}, 15.0)))
        sock = listener.accept_socket(timeout=30)
        pending, response = self.nodes[2].accept_hello(
            st.read_framed(sock, timeout=30))
        st.write_framed(sock, response, timeout=30)
        channel, finished = self.nodes[2].finish_handshake(
            pending, st.read_framed(sock, timeout=30))
        st.write_framed(sock, finished, timeout=30)
        for _ in range(gossip.MAX_MALFORMED_PER_PEER + 4):
            try:
                st.write_framed(sock, channel.send(b"not a gossip frame"),
                                timeout=10)
            except (st.SocketTransportError, OSError):
                break
        sock.close()
        # Banned means the redial never happens and an inbound retry
        # is refused before the response flight, counters intact.
        threading.Event().wait(1.0)
        self.nodes[2].drop_peer(1)
        _pending, hello = self.nodes[2].begin_handshake(1)
        self.raw_hello(driver.address, hello)
        self.join_all([thread], timeout=30)
        outcome = outcomes[1]
        self.assertEqual(outcome.banned, (2,))
        self.assertGreater(self.nodes[1].peer_counters(2)["malformed"],
                           gossip.MAX_MALFORMED_PER_PEER)
        self.assertEqual(len(self.nodes[1].proposals), 1)

    def test_counters_survive_reconnect(self):
        # Measured before the fix: 6 spent frames came back as 0.
        a, b = self.nodes[1], self.nodes[2]
        b.add_proposal(self.signed(2))

        def connect():
            pending, hello = a.begin_handshake(2)
            theirs, response = b.accept_hello(hello)
            _c, finished = b.finish_handshake(
                theirs, a.accept_response(pending, response))
            a.accept_finished(pending, finished)

        connect()
        for _ in range(5):
            queue = [(b, a, b.inventory_frame(1))]
            while queue:
                src, dst, frame = queue.pop(0)
                for reply in dst.receive_frame(
                        dst.channel_for(src.oracle_id), frame):
                    queue.append((dst, src, reply))
        spent = a.peer_counters(2)["frames"]
        self.assertGreaterEqual(spent, 5)
        a.drop_peer(2)
        b.drop_peer(1)
        connect()
        self.assertEqual(a.peer_counters(2)["frames"], spent)

    def test_misconfiguration_is_refused_before_a_window(self):
        with self.assertRaises(rgs.GossipSocketError):
            self.driver(1, interval=0.5, quiet=0.8)   # quiet too short
        driver = self.driver(1)
        with self.assertRaises(rgs.GossipSocketError):
            driver.run({0: ("127.0.0.1", 1)}, 5.0)     # a coordinator
        driver = self.driver(2)
        with self.assertRaises(rgs.GossipSocketError):
            driver.run({3: ("127.0.0.1", 1)}, 100.0)   # rounds budget
        driver = self.driver(3)
        driver.run({}, 0.2)
        with self.assertRaises(rgs.GossipSocketError):
            driver.run({}, 0.2)                        # no second run


class NodeProcessFixture(SocketFixture):
    """Seven version 2 nodes, a gossip path, one coordinator here."""

    def setUp(self):
        super().setUp()
        self.dir = Path(self._tmp.name)
        self.round0_listener = self.listener()
        self.signing_listener = self.listener()
        held = [socket.create_server(("127.0.0.1", 0))
                for _ in range(7)]
        self.gossip_ports = {i: s.getsockname()[1]
                             for i, s in zip(range(1, 8), held)}
        for s in held:
            s.close()

    def config_record(self, oracle_id, *, version=2, generation=1):
        tiers = {}
        for tier, setup in self.setups.items():
            p = setup.public
            tiers[tier] = {
                "threshold": p.threshold,
                "participant_ids": list(p.participant_ids),
                "group_pubkey": p.group_pubkey.hex(),
                "commitments": [c.hex() for c in p.commitments],
                "verification_shares": [[i, y.hex()] for i, y
                                        in p.verification_shares]}
        home = self.dir / f"node-{oracle_id}"
        home.mkdir(exist_ok=True)
        keys = home / "keys.json"
        if not keys.exists():
            keys.write_text(json.dumps({
                "format": node.KEYS_FORMAT, "version": 1,
                "oracle_id": oracle_id,
                "identity_secret": self.identities[oracle_id].secret.hex(),
                "frost_shares": {
                    t: self.setups[t].share(oracle_id).value
                    .to_bytes(32, "big").hex() for t in self.setups}}))
            os.chmod(keys, 0o600)
        record = {
            "format": node.CONFIG_FORMAT, "version": version,
            "generation": generation, "oracle_id": oracle_id,
            "roster": {str(i): self.identities[i].pubkey.hex()
                       for i in range(8)},
            "succession": [0], "tiers": tiers,
            "endpoints": [{"round0": list(self.round0_listener.address),
                           "signing":
                           list(self.signing_listener.address)}],
            "paths": {"burn_store": str(home / "burn.json"),
                      "burn_anchor": str(home / "anchor.json"),
                      "key_file": str(keys),
                      "supervisor_state": str(home / "state.json")},
            "policy": {"io_timeout_ms": 60000,
                       "phase_deadline_ms": 600000,
                       "retry_wait_ms": 3000,
                       "max_retransmissions": 3,
                       "max_rejected_frames": 8}}
        if version == 2:
            record["gossip"] = {
                "listen": ["127.0.0.1", self.gossip_ports[oracle_id]],
                "peers": {str(j): ["127.0.0.1", self.gossip_ports[j]]
                          for j in (oracle_id - 1, oracle_id + 1)
                          if 1 <= j <= 7},
                # Generous: acceptance convergence shares the
                # window, and shared-CPU load measured a node
                # missing a 240s coordinator deadline.
                "window_ms": 180000, "quiet_ms": 5000,
                "interval_ms": 1000}
        return record

    def write(self, oracle_id, record):
        path = self.dir / f"node-{oracle_id}" / "config.json"
        path.write_text(json.dumps(record))
        return path, node.config_digest(record)

    def start_all(self):
        supervisors = {}
        for i in range(1, 8):
            path, digest = self.write(i, self.config_record(i))
            job = self.dir / f"node-{i}" / "job.json"
            job.write_text(json.dumps({
                "format": node.JOB_FORMAT, "version": 1,
                "tier": "normal", "vault_id": VAULT,
                "attestation_type": "maturity",
                "twap_start": START, "twap_end": END,
                "closes_cents": {str(t): c for t, c
                                 in closes(PRICES[i]).items()},
                "sources": SOURCES, "breaker_active": False,
                "now": NOW}))
            sup = node.NodeSupervisor(path, digest)
            sup.start(job, self.dir / f"node-{i}" / "result.json",
                      log_path=self.dir / f"node-{i}" / "node.log")
            supervisors[i] = sup
            self._closers.append(sup.stop)
        return supervisors

    def logs(self):
        return {i: (self.dir / f"node-{i}" / "node.log").read_text()
                for i in range(1, 8)}


class TestNodeWiring(NodeProcessFixture):
    def test_version2_refusals_and_version1_unchanged(self):
        good = self.config_record(1)
        path, digest = self.write(1, good)
        config = node.load_config(path, digest)
        self.assertEqual(sorted(config.gossip.peers), [2])
        path, digest = self.write(1, self.config_record(1, version=1))
        self.assertIsNone(node.load_config(path, digest).gossip)

        def refused(mutate):
            record = self.config_record(1)
            mutate(record)
            path, digest = self.write(1, record)
            with self.assertRaises(node.NodeConfigError):
                node.load_config(path, digest)

        refused(lambda r: r.pop("gossip"))                  # v2 bare
        refused(lambda r: r.update(version=1))              # v1 + gossip
        refused(lambda r: r["gossip"]["peers"].update(
            {"0": ["127.0.0.1", 9]}))                        # coordinator
        refused(lambda r: r["gossip"]["peers"].update(
            {"1": ["127.0.0.1", 9]}))                        # itself
        refused(lambda r: r["gossip"].update(peers={}))      # nobody
        refused(lambda r: r["gossip"].update(
            listen=["192.0.2.1", 9]))                       # not loopback
        refused(lambda r: r["gossip"].update(
            listen=r["endpoints"][0]["round0"]))             # two roles
        refused(lambda r: r["gossip"].update(quiet_ms=100))  # quiet
        refused(lambda r: r["gossip"].update(
            window_ms=10_000_000))                           # frame budget

    def test_incomplete_window_burns_nothing(self):
        # A silent peer costs completeness, not the session: the
        # proposal is durable, no acceptance exists, and the
        # coordinator path remains exactly the version 1 one.
        import evidence_burn_store as burns
        record = self.config_record(1)
        dead = socket.create_server(("127.0.0.1", 0))
        record["gossip"]["peers"] = {"2": list(dead.getsockname()[:2])}
        dead.close()
        record["gossip"].update(window_ms=2000, quiet_ms=800,
                                interval_ms=200)
        path, digest = self.write(1, record)
        config = node.load_config(path, digest)
        oracle = rt.Round0Oracle(
            self.session, config.identity, config.roster,
            burns.EvidenceBurnStore(
                config.paths["burn_store"], 1,
                anchor_path=config.paths["burn_anchor"]),
            succession=config.succession)
        outcome = node._run_gossip(config, self.session, oracle,
                                   closes(PRICES[1]), SOURCES)
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.missing, tuple(range(2, 8)))
        self.assertIsNotNone(oracle.proposal)
        self.assertIsNone(oracle.acceptance)
        self.assertIsNone(oracle.consensus)

    def test_seven_processes_gossip_then_attest(self):
        supervisors = self.start_all()
        server = rs.SocketRound0Coordinator(
            self.coordinator(), self.round0_listener, POLICY)
        self._closers.append(server.close)
        self.assertEqual(server.accept_oracles(7, deadline=900),
                         tuple(range(1, 8)))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), list(range(1, 8)),
                         outcome.dropped)
        server.send_proposal_sets(range(1, 8))
        acc = server.collect_acceptances(range(1, 8))
        self.assertEqual(sorted(acc.delivered), list(range(1, 8)),
                         acc.dropped)
        selected = [1, 2, 3, 4, 5]
        offer = server.coordinator.signing_offer(
            selected, breaker_active=False, now=NOW)
        server.send_offer(offer, range(1, 8))
        public = self.setups["normal"].public
        sign_server = rs.SocketSigningCoordinator(
            auth.AuthenticatedCoordinator(
                rt.signing_coordinator(self.session, offer, public,
                                       deadline=2_000.0,
                                       clock=lambda: 1_000.0),
                self.identities[0], self.roster),
            self.signing_listener, POLICY)
        self._closers.append(sign_server.close)
        self.assertEqual(sign_server.accept_signers(5), tuple(selected))
        round2 = sign_server.collect_commitments(selected)
        sign_server.send_round2(round2, selected)
        wire = sign_server.collect_partials(selected)
        signature = signing.decode_message(wire)["payload"]["signature"]
        attestation = {**offer["unsigned"], "signature": signature}
        server.send_result(attestation, range(1, 8),
                           breaker_active=False, now=NOW)
        for i, sup in supervisors.items():
            self.assertEqual(sup.wait(timeout=900), 0, self.logs()[i])
        # Every process completed gossip on the path before the
        # coordinator, and the attestation is the full set's.
        for i, log in self.logs().items():
            self.assertIn("gossip: complete=True", log, (i, log))
            reported = json.loads(
                (self.dir / f"node-{i}" / "result.json").read_text())
            self.assertEqual(reported["attestation"], attestation)
        self.assertEqual(attestation["price_usd_cents"],
                         sorted(PRICES.values())[3])
        self.assertEqual(attestation["evidence_root"], independent_root(
            self.session.session_id, server.coordinator.proposals))
        unsigned = {k: v for k, v in attestation.items()
                    if k != "signature"}
        digest = hashlib.sha256(json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")).encode()
        ).digest()
        self.assertTrue(bip340.schnorr_verify(
            self.tier_pubkeys["normal"], digest,
            bytes.fromhex(signature)))

    def test_coordinator_omission_is_refused_against_burned_root(self):
        # All seven hold every proposal by gossip and burned the full
        # root; a coordinator relaying 1..6 gets no acceptance at
        # all -- the shopped price is not merely visible, it is
        # unsignable by these nodes, and the epoch is lost instead.
        supervisors = self.start_all()
        server = rs.SocketRound0Coordinator(
            self.coordinator(), self.round0_listener, POLICY)
        self._closers.append(server.close)
        self.assertEqual(server.accept_oracles(7, deadline=900),
                         tuple(range(1, 8)))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), list(range(1, 8)),
                         outcome.dropped)
        omitted = [p for p in server.coordinator.proposals
                   if p["oracle_id"] != 7]
        self.assertEqual(self.session.consensus_from(omitted)
                         .price_usd_cents, 9_000_000)
        for i in range(1, 8):
            server._server.send(i, server.coordinator.channel_for(i).send(
                rt.encode_round0_message(envelope(
                    self.session, "proposal_set", proposals=omitted))))
        for i, sup in supervisors.items():
            self.assertEqual(sup.wait(timeout=900), 2, self.logs()[i])
            reported = json.loads(
                (self.dir / f"node-{i}" / "result.json").read_text())
            self.assertFalse(reported["ok"])
            self.assertIn("gossip: complete=True", self.logs()[i])
        errors = {i: json.loads((self.dir / f"node-{i}" / "result.json")
                                .read_text())["error"]
                  for i in range(1, 8)}
        for i in range(1, 7):
            self.assertIn("different", errors[i], errors[i])
        self.assertIn("own exact proposal", errors[7])


if __name__ == "__main__":
    unittest.main()

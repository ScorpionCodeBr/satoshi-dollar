"""Deployment configuration and node supervisor (local emulation).

The node is a real child process on loopback, killed with SIGKILL
mid-epoch and restarted; the coordinator and the other oracles are
threads on one machine.  That proves configuration refusal, process
ownership and restart safety across real process death -- not a live
network, discovery, gossip or independent machines.  Final checks
are independent of the producer: the tier signature is verified with
bip340 over bytes recomputed here, the evidence root is recomputed
from the signed proposals, and nonce burns are read from the durable
store file, not from a flag the node reports.
"""

import hashlib
import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import auth_transport as auth        # noqa: E402
import bip340                        # noqa: E402
import coordinator as signing        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_node as node           # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
import socket_transport as st        # noqa: E402
from test_round0_socket import SocketFixture          # noqa: E402
from test_round0_transport import (                    # noqa: E402
    END, NOW, PRICES, SOURCES, START, VAULT, closes)

POLICY = rs.SocketPolicy(io_timeout=15.0, phase_deadline=60.0,
                         retry_wait=2.0, max_retransmissions=3,
                         max_rejected_frames=8)
SELECTED = [1, 2, 3, 4, 5]


class NodeFixture(SocketFixture):
    def setUp(self):
        super().setUp()
        self.dir = Path(self._tmp.name)
        self.round0_listener = self.listener()
        self.signing_listener = self.listener()
        self.ports = (self.round0_listener.address[1],
                      self.signing_listener.address[1])
        self.write_keys()

    def write_keys(self, *, secret=None, share_delta=0, mode=0o600):
        record = {
            "format": node.KEYS_FORMAT, "version": 1, "oracle_id": 1,
            "identity_secret": (secret or self.identities[1].secret).hex(),
            "frost_shares": {
                t: (self.setups[t].share(1).value + share_delta)
                .to_bytes(32, "big").hex() for t in self.setups}}
        path = self.dir / "keys.json"
        path.write_text(json.dumps(record))
        os.chmod(path, mode)
        return path

    def config_record(self, *, generation=1, ports=None):
        round0_port, signing_port = ports or self.ports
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
        return {
            "format": node.CONFIG_FORMAT, "version": 1,
            "generation": generation, "oracle_id": 1,
            "roster": {str(i): self.identities[i].pubkey.hex()
                       for i in range(8)},
            "succession": [0], "tiers": tiers,
            "endpoints": [{"round0": ["127.0.0.1", round0_port],
                           "signing": ["127.0.0.1", signing_port]}],
            "paths": {"burn_store": str(self.dir / "node-burn.json"),
                      "burn_anchor": str(self.dir / "node-anchor.json"),
                      "key_file": str(self.dir / "keys.json"),
                      "supervisor_state": str(self.dir / "state.json")},
            "policy": {"io_timeout_ms": 15000,
                       "phase_deadline_ms": 60000,
                       "retry_wait_ms": 5000,
                       "max_retransmissions": 3,
                       "max_rejected_frames": 8}}

    def write_config(self, record, name="config.json"):
        path = self.dir / name
        path.write_text(json.dumps(record))
        return path, node.config_digest(record)

    def supervisor(self, record=None, pin=None):
        path, digest = self.write_config(record or self.config_record())
        return node.NodeSupervisor(path, pin or digest)

    def job(self, price=PRICES[1], name="job.json", **over):
        record = {"format": node.JOB_FORMAT, "version": 1,
                  "tier": "normal", "vault_id": VAULT,
                  "attestation_type": "maturity",
                  "twap_start": START, "twap_end": END,
                  "closes_cents": {str(t): c for t, c
                                   in closes(price).items()},
                  "sources": SOURCES, "breaker_active": False,
                  "now": NOW}
        record.update(over)
        path = self.dir / name
        path.write_text(json.dumps(record))
        return path

    def store_payload(self):
        return burns.EvidenceBurnStore(
            self.dir / "node-burn.json", 1,
            anchor_path=self.dir / "node-anchor.json").snapshot()["payload"]

    def rebind(self, port):
        listener = st.listen(("127.0.0.1", port), timeout=30)
        self._closers.append(listener.close)
        return listener

    def server(self, listener=None):
        server = rs.SocketRound0Coordinator(
            self.coordinator(), listener or self.round0_listener, POLICY)
        self._closers.append(server.close)
        return server

    def other_oracles(self, server, got):
        """Oracles 2..6 in threads, honest, resending if restarted."""
        clients = {}
        threads = []
        for i in range(2, 7):
            client = rs.SocketRound0Oracle(self.oracle(i), POLICY)
            self._closers.append(client.close)
            clients[i] = client

            def run(i=i, client=client):
                client.connect(server.address)
                client.propose_or_resend(closes(PRICES[i]), SOURCES)
                client.judge_set_and_accept()
                if i in SELECTED:
                    got[i] = client.receive_offer(
                        breaker_active=False, now=NOW)
                    got[("result", i)] = client.receive_result(
                        breaker_active=False, now=NOW)
            threads.append(self.spawn(i, run))
        return clients, threads

    def drive_round0(self, server, got):
        clients, threads = self.other_oracles(server, got)
        self.assertEqual(server.accept_oracles(6), tuple(range(1, 7)))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), list(range(1, 7)),
                         outcome.dropped)
        server.send_proposal_sets(range(1, 7))
        acc = server.collect_acceptances(range(1, 7))
        self.assertEqual(sorted(acc.delivered), list(range(1, 7)),
                         acc.dropped)
        offer = server.coordinator.signing_offer(
            SELECTED, breaker_active=False, now=NOW)
        server.send_offer(offer, SELECTED)
        return clients, threads, offer

    def wait_until(self, predicate, what, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            threading.Event().wait(0.02)
        self.fail(f"timed out waiting for {what}")


class TestConfigurationRefusals(NodeFixture):
    def refused(self, supervisor):
        with self.assertRaises(node.NodeConfigError):
            supervisor.start(self.job(), self.dir / "result.json")
        self.assertIsNone(supervisor.pid)   # no node ever existed

    def test_divergent_forged_and_malformed_never_start(self):
        honest = self.config_record()
        _, pin = self.write_config(honest)
        attacker = auth.generate_identity(
            0, secret=999_001 .to_bytes(32, "big"))
        cases = []
        divergent = json.loads(json.dumps(honest))
        divergent["roster"]["0"] = attacker.pubkey.hex()
        cases.append(divergent)              # the measured gap (1)
        moved = json.loads(json.dumps(honest))
        moved["paths"]["burn_store"] = str(self.dir / "fresh.json")
        cases.append(moved)                  # the measured gap (2)
        rerouted = json.loads(json.dumps(honest))
        rerouted["endpoints"][0]["round0"][1] += 1
        cases.append(rerouted)
        for record in cases:                 # old pin, edited file
            path, _ = self.write_config(record)
            self.refused(node.NodeSupervisor(path, pin))

        # Even re-pinned, shapes the node cannot honestly run refuse.
        for mutate in (
                lambda r: r["endpoints"][0].update(
                    round0=["203.0.113.7", 9000]),       # live network
                lambda r: r["paths"].update(burn_store="relative.json"),
                lambda r: r["roster"].update(
                    {"99": attacker.pubkey.hex()}),      # unmandated key
                lambda r: r["tiers"]["normal"].update(threshold=4),
                lambda r: r.update(endpoints=r["endpoints"] * 2),
                lambda r: r["policy"].update(max_rejected_frames=3)):
            record = json.loads(json.dumps(honest))
            mutate(record)
            self.refused(self.supervisor(record))

        # Duplicate keys and floats are not configuration.
        path = self.dir / "config.json"
        blob = json.dumps(honest)
        path.write_text('{"generation": 1,' + blob[1:])
        self.refused(node.NodeSupervisor(path, pin))
        record = json.loads(json.dumps(honest))
        record["generation"] = 1.0
        path.write_text(json.dumps(record))
        self.refused(node.NodeSupervisor(path, pin))

    def test_wrong_keys_never_start(self):
        self.write_keys(secret=(777_001).to_bytes(32, "big"))
        self.refused(self.supervisor())      # not the pinned identity
        self.write_keys(share_delta=1)
        self.refused(self.supervisor())      # share fails Feldman
        self.write_keys(mode=0o644)
        self.refused(self.supervisor())      # keys the machine shared
        self.write_keys()
        os.symlink(self.dir / "keys.json", self.dir / "keys-link.json")
        record = self.config_record()
        record["paths"]["key_file"] = str(self.dir / "keys-link.json")
        self.refused(self.supervisor(record))

    def test_generations_high_water_and_immutable_identity(self):
        # Dead endpoints: a started node exits 2 on its own, which is
        # enough to record the high-water mark honestly.
        dead = (self.ports[0], self.ports[1])
        self.round0_listener.close()
        self.signing_listener.close()
        gen1 = self.config_record(generation=1, ports=dead)
        sup = self.supervisor(gen1)
        sup.start(self.job(), self.dir / "result.json",
                  log_path=self.dir / "node.log")
        self.assertEqual(sup.wait(timeout=60), 2)

        # A job cannot carry pins: extra fields refuse in the child.
        sup.start(self.job(roster={}), self.dir / "result.json")
        self.assertEqual(sup.wait(timeout=60), 2)

        gen2 = self.config_record(generation=2, ports=dead)
        gen2["policy"]["retry_wait_ms"] = 4000
        sup2 = self.supervisor(gen2)         # deadlines may move
        sup2.start(self.job(), self.dir / "result.json")
        self.assertEqual(sup2.wait(timeout=60), 2)

        self.refused(self.supervisor(gen1))  # old, even re-pinned
        fork = json.loads(json.dumps(gen2))
        fork["policy"]["retry_wait_ms"] = 3000
        self.refused(self.supervisor(fork))  # same generation, other file
        attacker = auth.generate_identity(
            0, secret=999_001 .to_bytes(32, "big"))
        repinned = self.config_record(generation=3, ports=dead)
        repinned["roster"]["0"] = attacker.pubkey.hex()
        self.refused(self.supervisor(repinned))   # identity is immutable
        moved = self.config_record(generation=3, ports=dead)
        moved["paths"]["burn_store"] = str(self.dir / "fresh.json")
        self.refused(self.supervisor(moved))      # the store never moves

        (self.dir / "node-burn.json").unlink()    # lost after starting
        self.refused(self.supervisor(gen2))


class TestKillAndRestart(NodeFixture):
    def test_killed_mid_epoch_restart_never_equivocates(self):
        sup = self.supervisor()
        result = self.dir / "result.json"
        server = self.server()
        sup.start(self.job(), result, log_path=self.dir / "node.log")
        self.assertEqual(server.accept_oracles(1), (1,))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), [1], outcome.dropped)
        signed = server.coordinator.proposals[0]

        # One oracle, one process: this supervisor and a second one.
        with self.assertRaises(node.NodeConfigError):
            sup.start(self.job(), result)
        other = self.supervisor()
        other.start(self.job(), self.dir / "other.json")
        self.assertEqual(other.wait(timeout=60), 2)
        self.assertIn("another live copy",
                      json.loads((self.dir / "other.json")
                                 .read_text())["error"])

        self.assertEqual(sup.kill(), -9)     # crash, mid-epoch
        server.close()
        server = self.server(self.rebind(self.ports[0]))
        # Restarted with a revised candle: the identical signed
        # proposal must travel, not a second one.
        sup.start(self.job(PRICES[1] + 5_000, name="revised.json"),
                  result, log_path=self.dir / "node.log")
        got = {}
        clients, threads, offer = self.drive_round0(server, got)
        proposals = {p["oracle_id"]: p
                     for p in server.coordinator.proposals}
        self.assertEqual(proposals[1], signed)
        self.assertEqual(proposals[1]["price_usd_cents"], PRICES[1])

        public = self.setups["normal"].public
        sign_server = rs.SocketSigningCoordinator(
            auth.AuthenticatedCoordinator(
                rt.signing_coordinator(self.session, offer, public,
                                       deadline=2_000.0,
                                       clock=lambda: 1_000.0),
                self.identities[0], self.roster),
            self.signing_listener, POLICY)
        self._closers.append(sign_server.close)

        def signer(i):
            def run():
                self.wait_until(lambda: i in got or i in self.errors,
                                f"offer for {i}")
                participant = rs.SocketSigningParticipant(
                    auth.AuthenticatedParticipant(
                        clients[i].oracle.signing_participant(
                            public, self.setups["normal"].signer(i)),
                        self.identities[i], self.roster), POLICY)
                self._closers.append(participant.close)
                participant.connect(sign_server.address)
                participant.commit()
                participant.answer_round2()
            return run

        sign_threads = [self.spawn(("sign", i), signer(i))
                        for i in SELECTED[1:]]
        self.assertEqual(sign_server.accept_signers(5), tuple(SELECTED))
        round2 = sign_server.collect_commitments(SELECTED)
        sign_server.send_round2(round2, SELECTED)
        wire = sign_server.collect_partials(SELECTED)
        signature = signing.decode_message(wire)["payload"]["signature"]
        attestation = {**offer["unsigned"], "signature": signature}
        server.send_result(attestation, SELECTED,
                           breaker_active=False, now=NOW)
        self.assertEqual(sup.wait(timeout=60), 0)
        self.join_all(threads + sign_threads, timeout=60)
        self.assertEqual(self.errors, {})

        reported = json.loads(result.read_text())
        self.assertTrue(reported["ok"])
        self.assertEqual(reported["attestation"], attestation)
        # Independent oracle: bytes, signature, root, burns, and no
        # equivocation manufactured by the kill.
        unsigned = {k: v for k, v in attestation.items()
                    if k != "signature"}
        digest = hashlib.sha256(json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")).encode()
        ).digest()
        self.assertTrue(bip340.schnorr_verify(
            self.tier_pubkeys["normal"], digest,
            bytes.fromhex(signature)))
        self.assertEqual(attestation["evidence_root"],
                         pc.evidence_root_for(
                             self.session.session_id,
                             list(server.coordinator.proposals)))
        self.assertEqual(self.session.consensus_from(
            list(server.coordinator.proposals)).equivocations, ())
        self.assertEqual(
            len(self.store_payload()["nonce_commitments"]), 1)

    def test_killed_after_mint_restart_never_remints_a_nonce(self):
        sup = self.supervisor()
        result = self.dir / "result.json"
        server = self.server()
        sup.start(self.job(), result, log_path=self.dir / "node.log")
        got = {}
        _, threads, _ = self.drive_round0(server, got)
        # The offer is out; wait for the durable mint, then crash.
        self.wait_until(
            lambda: self.store_payload()["round0_sessions"].get(
                self.session.session_id, {}).get("participant_minted"),
            "the durable participant mint")
        burned = dict(self.store_payload()["nonce_commitments"])
        self.assertEqual(len(burned), 1)
        self.assertEqual(sup.kill(), -9)
        server.close()
        self.signing_listener.close()
        self.join_all(threads, timeout=60)
        self.errors.clear()                  # peers of a killed session

        server = self.server(self.rebind(self.ports[0]))
        signing_listener = self.rebind(self.ports[1])
        sup.start(self.job(), result, log_path=self.dir / "node.log")
        got = {}
        _, threads, _ = self.drive_round0(server, got)
        # Same offer, minted participant: the node must die refusing,
        # not sign under a fresh or an identical nonce pair.
        self.assertEqual(sup.wait(timeout=60), 2)
        reported = json.loads(result.read_text())
        self.assertFalse(reported["ok"])
        self.assertIn("not re-minted", reported["error"])
        self.assertEqual(self.store_payload()["nonce_commitments"],
                         burned)
        with self.assertRaises(st.SocketTransportError):
            signing_listener.accept_socket(timeout=0.2)
        server.close()
        self.join_all(threads, timeout=60)


class TestSupervisorFileCeiling(unittest.TestCase):
    """Round 47: progress/result reads carry the declared ceiling."""

    def _sparse(self, path, size):
        with open(path, "wb") as f:
            f.seek(size - 1)
            f.write(b"x")

    def test_declared_result_above_real_ceiling_refused_by_size(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "result.json"
            self._sparse(p, node._MAX_FILE + 1)
            self.assertIsNone(node._declared_result(p))
            self.assertEqual(p.stat().st_size, node._MAX_FILE + 1)

    def test_declared_result_valid_still_read(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "result.json"
            p.write_text(json.dumps({"ok": True}))
            self.assertEqual(node._declared_result(p), {"ok": True})

    def test_deeply_nested_files_refuse_by_name_not_recursion(self):
        # Measured 2026-12-31 (round 62): a file nested 16,000 deep
        # is inside the 1 MiB ceiling and every reader below escaped
        # with a raw RecursionError instead of its named refusal.
        import tempfile
        deep = b"[" * 16000 + b"]" * 16000
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "deep.json"
            p.write_bytes(deep)
            with self.assertRaises(node.NodeConfigError):
                node._strict_json(p, "deep config")
            self.assertIsNone(node._declared_result(p))
            sup = object.__new__(node.NodeSupervisor)
            sup._progress_path = p
            sup._progress_token = "tok"
            sup._process = type("P", (), {"pid": 1})()
            self.assertIsNone(sup._progress_seen(0))

    def test_progress_oversize_is_no_progress(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "progress.json"
            self._sparse(p, node._MAX_FILE + 1)
            sup = object.__new__(node.NodeSupervisor)
            sup._progress_path = p
            sup._progress_token = "t"
            sup._process = type("P", (), {"pid": 1})()
            self.assertIsNone(sup._progress_seen(0))


if __name__ == "__main__":
    unittest.main()

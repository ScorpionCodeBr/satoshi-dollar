"""Automatic restart of a crashed Round 0 node (local emulation).

The named residue, measured before this slice (2026-12-18 probe): a
version 2 node SIGKILLed with its proposal durable was still dead
three seconds later -- running=False, the same pid, no result file,
no ``run_supervised`` at all.  The durable store made a restart
safe; nobody performed one.

Two layers, labelled.  The policy loop is checked against a scripted
child process (real spawns, real signals, the real pinned
configuration re-validated by ``start`` on every attempt, an injected
sleep so backoff is asserted, not waited out) -- that is what makes
crash loops, caps and stops deterministic.  The recovery itself is a
real node process on loopback, killed mid-gossip-window and restarted
by nobody but the supervisor, judged from the burn-store file parsed
here and the peer's store, never from the supervisor's word.  One
machine, loopback: not a live network, not an operating system's
init, and a hung-but-alive node is a named residue, not covered.
"""

import fcntl
import hashlib
import json
import os
import signal
import sys
import threading
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340                        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import round0_gossip as gossip       # noqa: E402
import round0_gossip_socket as rgs   # noqa: E402
import round0_node as node           # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
from test_round0_gossip_socket import NodeProcessFixture  # noqa: E402
from test_round0_transport import (   # noqa: E402
    END, NOW, PRICES, SOURCES, START, VAULT, closes)

POLICY = rs.SocketPolicy(io_timeout=15.0, phase_deadline=120.0,
                         retry_wait=2.0, max_retransmissions=3,
                         max_rejected_frames=8)

# A child that dies exactly as scripted: the supervisor's own spawn
# shape (module path, then flag pairs), a plan and a spawn counter
# beside the result, so "how many processes really ran" is read from
# disk, not from the outcome under test.
FAKE_CHILD = '''#!{python}
import json, os, signal, sys, time
from pathlib import Path
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
home = Path(args["--result"]).parent
plan = json.loads((home / "plan.json").read_text())
counter = home / "spawns.txt"
n = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(n))
action = plan["actions"][min(n, len(plan["actions"])) - 1]
if action == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
elif action == "corrupt_and_kill":
    Path(plan["store"]).write_bytes(b"corrupted, not a store")
    os.kill(os.getpid(), signal.SIGKILL)
elif action == "hang":
    time.sleep(120)
elif action == "refuse":
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": False, "error": "Round0SocketError: every pinned "
                                "coordinator epoch failed"}}))
    sys.exit(2)
elif action in ("ok", "ok_then_kill"):
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": True, "attestation": {{"scripted": n}}}}))
    if action == "ok_then_kill":
        os.kill(os.getpid(), signal.SIGKILL)
sys.exit(0)
'''


def canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


class SupervisionFixture(NodeProcessFixture):
    def setUp(self):
        super().setUp()
        self.home = self.dir / "node-1"

    def job(self, price=PRICES[1]):
        path = self.home / "job.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({
            "format": node.JOB_FORMAT, "version": 1,
            "tier": "normal", "vault_id": VAULT,
            "attestation_type": "maturity",
            "twap_start": START, "twap_end": END,
            "closes_cents": {str(t): c for t, c
                             in closes(price).items()},
            "sources": SOURCES, "breaker_active": False, "now": NOW}))
        return path

    def scripted(self, actions, **plan):
        path, digest = self.write(1, self.config_record(1))
        (self.home / "plan.json").write_text(
            json.dumps({"actions": actions, **plan}))
        child = self.dir / "fake-node"
        child.write_text(FAKE_CHILD.format(python=sys.executable))
        os.chmod(child, 0o755)
        return node.NodeSupervisor(path, digest, python=str(child))

    def spawns(self):
        return int((self.home / "spawns.txt").read_text())

    def disk_proposals(self):
        """The burn-store file itself, signatures checked here."""
        payload = json.loads(
            (self.home / "burn.json").read_bytes())["payload"]
        held = payload["round0_sessions"].get(
            self.session.session_id, {}).get("peer_proposals", [])
        for record in held:
            unsigned = {k: v for k, v in record.items()
                        if k != "signature"}
            self.assertTrue(bip340.schnorr_verify(
                self.identity_pubkeys[record["oracle_id"]],
                hashlib.sha256(b"SATD-ROUND0-v3\x00"
                               + canonical(unsigned)).digest(),
                bytes.fromhex(record["signature"])), record)
        return held

    def wait_until(self, predicate, what, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            threading.Event().wait(0.05)
        self.fail(f"timed out waiting for {what}")

    def lock_held(self):
        fd = os.open(self.home / "burn.json.node.lock",
                     os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return True
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        finally:
            os.close(fd)


class TestRestartPolicy(SupervisionFixture):
    def test_a_crash_restarts_with_capped_backoff_then_completes(self):
        sup = self.scripted(["kill", "kill", "ok"])
        waited = []
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            policy=node.RestartPolicy(max_restarts=3,
                                      initial_backoff=1.0,
                                      max_backoff=30.0, multiplier=2.0),
            sleep=waited.append)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.exit_codes, (-9, -9, 0))
        self.assertEqual((outcome.attempts, outcome.restarts), (3, 2))
        self.assertEqual(outcome.delays, (1.0, 2.0))
        self.assertEqual(waited, [1.0, 2.0])     # waited, not claimed
        self.assertEqual(len(set(outcome.pids)), 3)
        self.assertEqual(self.spawns(), 3)
        self.assertTrue(json.loads(
            (self.home / "result.json").read_text())["ok"])

    def test_a_crash_loop_stops_and_declares_at_the_cap(self):
        sup = self.scripted(["kill"])
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            policy=node.RestartPolicy(max_restarts=2,
                                      initial_backoff=1.0,
                                      max_backoff=3.0, multiplier=4.0),
            sleep=lambda seconds: None)
        self.assertEqual(outcome.status, "crash_loop")
        self.assertEqual(outcome.exit_codes, (-9, -9, -9))
        self.assertEqual(outcome.delays, (1.0, 3.0))   # capped, not 4
        self.assertIn("restart cap of 2 is spent", outcome.error)
        self.assertEqual(self.spawns(), 3)        # and not one more
        self.assertFalse(sup.running)

        # Zero restarts is a policy too: one death, declared.
        (self.home / "spawns.txt").unlink()
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            policy=node.RestartPolicy(max_restarts=0),
            sleep=lambda seconds: self.fail("no backoff to wait"))
        self.assertEqual((outcome.status, outcome.attempts),
                         ("crash_loop", 1))

    def test_declared_endings_are_never_restarted(self):
        # The child exhausted its own retries and said so: running
        # the identical job again could only re-read the refusal.
        sup = self.scripted(["refuse", "ok"])
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            sleep=lambda seconds: self.fail("a refusal is not a crash"))
        self.assertEqual(outcome.status, "declared_failure")
        self.assertIn("every pinned coordinator", outcome.error)
        self.assertEqual(self.spawns(), 1)

        # A signal landing after the atomic ok result changes
        # nothing: the finished session is not re-run into its burns.
        (self.home / "spawns.txt").unlink()
        sup = self.scripted(["ok_then_kill", "refuse"])
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            sleep=lambda seconds: self.fail("a result is not a crash"))
        self.assertEqual((outcome.status, outcome.exit_codes),
                         ("completed", (-9,)))
        self.assertEqual(self.spawns(), 1)

    def test_a_store_corrupted_between_crash_and_restart_refuses(self):
        store = self.home / "burn.json"
        sup = self.scripted(["corrupt_and_kill", "ok"],
                            store=str(store))
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            sleep=lambda seconds: None)
        self.assertEqual(outcome.status, "start_refused")
        self.assertIn("burn store refused", outcome.error)
        self.assertEqual((outcome.attempts, outcome.exit_codes),
                         (1, (-9,)))
        self.assertEqual(self.spawns(), 1)
        # Never a clean slate: the corrupted bytes stand untouched,
        # no fresh store was minted over the evidence of the fault.
        self.assertEqual(store.read_bytes(), b"corrupted, not a store")

    def test_operator_stop_is_intent_not_a_crash(self):
        # Mid-backoff: the restart never spawns.
        sup = self.scripted(["kill", "ok"])
        outcome = sup.run_supervised(
            self.job(), self.home / "result.json",
            sleep=lambda seconds: sup.stop())
        self.assertEqual((outcome.status, outcome.attempts),
                         ("stopped", 1))
        self.assertEqual(self.spawns(), 1)

        # While the child runs: terminate is not healed either.
        (self.home / "spawns.txt").unlink()
        sup = self.scripted(["hang", "ok"])
        got = {}
        thread = self.spawn("supervised", lambda: got.__setitem__(
            "outcome", sup.run_supervised(
                self.job(), self.home / "result.json",
                sleep=lambda seconds: None)))
        self.wait_until(lambda: sup.running
                        and (self.home / "spawns.txt").exists(),
                        "the scripted child")
        sup.stop()
        self.join_all([thread], timeout=30)
        self.assertEqual(got["outcome"].status, "stopped")
        self.assertEqual(self.spawns(), 1)

    def test_unbounded_or_spinning_policies_do_not_exist(self):
        for fields in (dict(max_restarts=-1), dict(max_restarts=True),
                       dict(max_restarts=1.5),
                       dict(initial_backoff=-1.0),
                       dict(initial_backoff=5.0, max_backoff=1.0),
                       dict(multiplier=0.5),
                       dict(max_backoff=float("inf")),
                       dict(initial_backoff=float("nan"))):
            with self.assertRaises(node.NodeConfigError, msg=fields):
                node.RestartPolicy(**fields)
        sup = self.scripted(["ok"])
        with self.assertRaises(node.NodeConfigError):
            sup.run_supervised(self.job(), self.home / "result.json",
                               policy="three, probably")
        self.assertFalse((self.home / "spawns.txt").exists())


class TestRealNodeRecovery(SupervisionFixture):
    def test_killed_mid_gossip_the_node_restarts_and_re_gossips(self):
        # Peer 2 in a thread, holding its own record and oracle 3's;
        # oracle 4's arrives only while node 1 is down, so learning
        # it can only be the restarted window's re-gossip.
        two = self.oracle(2)
        peer_node = gossip.GossipNode(self.session, self.identities[2],
                                      self.roster)
        peer_node.add_proposal(
            two.sign_proposal(closes(PRICES[2]), SOURCES))
        peer_node.add_proposal(self.signed_proposal(3, PRICES[3]))
        peer = rgs.SocketGossipNode(peer_node, ("127.0.0.1", 0), POLICY,
                                    interval=0.5, quiet=3.0, oracle=two)
        self._closers.append(peer.close)

        # Node 1's durable past, before any process: its own signed
        # proposal and oracle 7's equivocation proof, whole.
        record = self.config_record(1)
        record["gossip"].update(
            peers={"2": list(peer.address)}, window_ms=20000,
            quiet_ms=3000, interval_ms=500)
        one = rt.Round0Oracle(
            self.session, self.identities[1], self.roster,
            burns.EvidenceBurnStore(self.home / "burn.json", 1,
                                    anchor_path=self.home
                                    / "anchor.json"))
        own = one.sign_proposal(closes(PRICES[1]), SOURCES)
        seeded = gossip.node_for_oracle(self.session,
                                        self.identities[1],
                                        self.roster, one)
        rival = self.signed_proposal(7, PRICES[7] + 5000)
        seeded.add_proposal(self.signed_proposal(7, PRICES[7]))
        seeded.add_proposal(rival)
        gossip.persist_node_store(one, seeded)
        path, digest = self.write(1, record)
        # No coordinator will ever answer: the session's declared
        # ending, after gossip, is exhaustion -- not a crash, and
        # not restarted a second time.
        self.round0_listener.close()
        self.signing_listener.close()

        peer_thread = self.spawn("peer", lambda: peer.run(
            {1: ("127.0.0.1", self.gossip_ports[1])}, 55.0))
        sup = node.NodeSupervisor(path, digest)
        self._closers.append(sup.stop)
        downtime = []

        def backoff(seconds):
            downtime.append(sup.running)
            with peer._lock:
                peer_node.add_proposal(
                    self.signed_proposal(4, PRICES[4]))
            threading.Event().wait(0.5)   # the old channel drops

        got = {}
        # A revised candle in the job: the durable proposal must
        # travel in both lives, never a second signed one.
        thread = self.spawn("supervised", lambda: got.__setitem__(
            "outcome", sup.run_supervised(
                self.job(PRICES[1] + 5000), self.home / "result.json",
                log_path=self.home / "node.log",
                policy=node.RestartPolicy(max_restarts=3,
                                          initial_backoff=1.0),
                sleep=backoff)))
        self.wait_until(
            lambda: 3 in {r["oracle_id"]
                          for r in self.disk_proposals()},
            "oracle 3's record durable in the first life", timeout=18)
        first_pid = sup.pid
        os.kill(first_pid, signal.SIGKILL)     # the crash, mid-window
        self.join_all([thread], timeout=90)
        self.join_all([peer_thread], timeout=90)
        self.assertEqual(self.errors, {})

        outcome = got["outcome"]
        self.assertEqual(outcome.status, "declared_failure",
                         (outcome, (self.home / "node.log").read_text()))
        self.assertIn("every pinned coordinator", outcome.error)
        self.assertEqual(outcome.exit_codes, (-9, 2))
        self.assertEqual((outcome.attempts, outcome.restarts), (2, 1))
        self.assertEqual(outcome.pids[0], first_pid)
        self.assertNotEqual(outcome.pids[1], first_pid)
        self.assertEqual(downtime, [False])    # reaped before restart

        # Independent oracle: the store file, every signature
        # checked above.  Exactly the seeded evidence, what the
        # first life learned, and what only re-gossip could bring.
        held = self.disk_proposals()
        self.assertEqual(sorted(r["oracle_id"] for r in held),
                         [1, 2, 3, 4, 7, 7])
        mine = [r for r in held if r["oracle_id"] == 1]
        self.assertEqual(mine, [own])          # one proposal, identical
        proof = [r for r in held if r["oracle_id"] == 7]
        self.assertEqual({r["price_usd_cents"] for r in proof},
                         {PRICES[7], PRICES[7] + 5000})
        self.assertIn(rival, proof)
        # And the peer's side: the restarted node re-served the
        # proof and its one proposal, byte for byte.
        self.assertEqual(sorted(r["oracle_id"]
                                for r in peer_node.proposals),
                         [1, 2, 3, 4, 7, 7])
        self.assertEqual([r for r in peer_node.proposals
                          if r["oracle_id"] == 1], [own])
        self.assertEqual([p.oracle_id
                          for p in peer_node.equivocation_proofs()], [7])

    def test_a_second_live_copy_during_backoff_is_not_raced(self):
        # Two live copies of one oracle is the equivocation shape:
        # if another copy takes the lock while this supervisor backs
        # off, the restart meets the lock, declares it, and the loop
        # ends instead of fighting for the identity.
        record = self.config_record(1)
        record["gossip"].update(window_ms=30000, quiet_ms=3000,
                                interval_ms=500)
        path, digest = self.write(1, record)
        sup = node.NodeSupervisor(path, digest)
        self._closers.append(sup.stop)
        rival = node.NodeSupervisor(path, digest)
        self._closers.append(rival.stop)
        job = self.job()

        def backoff(seconds):
            rival.start(job, self.home / "rival.json",
                        log_path=self.home / "rival.log")
            self.wait_until(self.lock_held, "the rival's lock")

        got = {}
        thread = self.spawn("supervised", lambda: got.__setitem__(
            "outcome", sup.run_supervised(
                job, self.home / "result.json",
                log_path=self.home / "node.log", sleep=backoff)))
        self.wait_until(lambda: sup.running and self.lock_held(),
                        "the first life's lock")
        os.kill(sup.pid, signal.SIGKILL)
        self.join_all([thread], timeout=60)
        outcome = got["outcome"]
        self.assertEqual(outcome.status, "declared_failure", outcome)
        self.assertIn("another live copy", outcome.error)
        self.assertEqual(outcome.exit_codes, (-9, 2))
        self.assertTrue(rival.running)         # one copy, still
        rival.stop()
        mine = [r for r in self.disk_proposals()
                if r["oracle_id"] == 1]
        self.assertLessEqual(len(mine), 1)     # never a second signer


if __name__ == "__main__":
    unittest.main()

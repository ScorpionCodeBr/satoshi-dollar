"""Watchdog for a live but stuck Round 0 node (local emulation).

The named residue, measured before this slice (2026-12-18 probe): a
supervised child that simply hung was still running four seconds
later -- running=True, one spawn, no result, supervision not
returned -- and only a manual SIGKILL let the restart policy act.
Crashes were healed; a hang held the identity forever.

Two layers, labelled as in the supervision tests.  A scripted child
(real spawns, real signals, the real pinned configuration
re-validated on every attempt) makes hangs, forgeries and loops
deterministic.  The recovery itself is a real node process frozen
with SIGSTOP mid-gossip -- live, holding the lock, unable even to
run a signal handler -- killed by nobody but the watchdog and
restarted into its durable state, judged from the burn-store file
and the progress file, never from the supervisor's word alone.
One machine, loopback: not a live network, and the supervisor does
not survive its own death.
"""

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

import round0_node as node  # noqa: E402
from test_round0_supervision import SupervisionFixture  # noqa: E402
from test_round0_transport import PRICES  # noqa: E402

FAST = node.WatchdogPolicy(stall_timeout=0.8, poll_interval=0.05,
                           kill_grace=0.5)

# A child that hangs exactly as scripted.  It reads its own progress
# token from the environment, as the real child does, so the forged
# and replayed checkpoints below differ from honest ones in exactly
# the field under test.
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
token = os.environ.get("SATD_NODE_PROGRESS_TOKEN", "")
progress = Path(args["--progress"])
def beat(seq, tok=token, pid=None):
    progress.write_text(json.dumps(
        {{"token": tok, "pid": pid or os.getpid(),
          "sequence": seq, "stage": "scripted"}}))
if action == "hang":
    time.sleep(120)
elif action == "hang_ignoring_term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    beat(1); time.sleep(120)
elif action == "forged":
    for seq in range(1, 200):
        beat(seq, tok="0" * 32); time.sleep(0.1)
elif action == "replayed":
    for _ in range(200):
        beat(1); time.sleep(0.1)
elif action == "torn":
    for _ in range(200):
        progress.write_text('{{"token": "'); time.sleep(0.1)
elif action == "slow_but_moving":
    for seq in range(1, 14):
        beat(seq); time.sleep(0.2)
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": True, "attestation": {{"scripted": n}}}}))
elif action == "ok_then_hang":
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": True, "attestation": {{"scripted": n}}}}))
    time.sleep(120)
elif action == "corrupt_and_hang":
    Path(plan["store"]).write_bytes(b"corrupted, not a store")
    time.sleep(120)
elif action == "refuse":
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": False, "error": "declared, not stuck"}}))
    sys.exit(2)
elif action == "ok":
    Path(args["--result"]).write_text(json.dumps(
        {{"ok": True, "attestation": {{"scripted": n}}}}))
sys.exit(0)
'''


class WatchdogFixture(SupervisionFixture):
    def scripted(self, actions, **plan):
        path, digest = self.write(1, self.config_record(1))
        (self.home / "plan.json").write_text(
            json.dumps({"actions": actions, **plan}))
        child = self.dir / "fake-node"
        child.write_text(FAKE_CHILD.format(python=sys.executable))
        os.chmod(child, 0o755)
        return node.NodeSupervisor(path, digest, python=str(child))

    def run_fast(self, sup, **kw):
        kw.setdefault("watchdog", FAST)
        kw.setdefault("sleep", lambda seconds: None)
        return sup.run_supervised(self.job(),
                                  self.home / "result.json", **kw)


class TestWatchdogPolicy(WatchdogFixture):
    def test_stuck_is_killed_and_restarted_by_the_existing_policy(self):
        sup = self.scripted(["hang", "ok"])
        started = time.monotonic()
        outcome = self.run_fast(sup)
        elapsed = time.monotonic() - started
        self.assertEqual(outcome.status, "completed")
        self.assertEqual((outcome.attempts, outcome.restarts), (2, 1))
        self.assertEqual(self.spawns(), 2)     # from disk, not claimed
        self.assertEqual(len(outcome.watchdog_kills), 1)
        self.assertIn("live but stuck", outcome.watchdog_kills[0])
        # Bounded by the policy, not by the child's 120 seconds.
        self.assertLess(elapsed, 20)

    def test_a_hang_loop_is_finite_and_declared(self):
        sup = self.scripted(["hang"])
        outcome = self.run_fast(
            sup, policy=node.RestartPolicy(max_restarts=2))
        self.assertEqual(outcome.status, "crash_loop")
        self.assertEqual(self.spawns(), 3)     # and not one more
        self.assertEqual(len(outcome.watchdog_kills), 3)
        self.assertIn("restart cap of 2 is spent", outcome.error)
        self.assertIn("live but stuck", outcome.error)
        self.assertFalse(sup.running)

    def test_slow_but_moving_is_never_killed(self):
        # ~2.6 seconds of work against a 0.8 second stall deadline:
        # checkpoints, not elapsed time, are the signal.
        sup = self.scripted(["slow_but_moving", "hang"])
        outcome = self.run_fast(sup)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.watchdog_kills, ())
        self.assertEqual(self.spawns(), 1)

    def test_forged_replayed_and_torn_checkpoints_buy_nothing(self):
        for action in ("forged", "replayed", "torn"):
            with self.subTest(action=action):
                (self.home / "spawns.txt").unlink(missing_ok=True)
                sup = self.scripted([action, "ok"])
                outcome = self.run_fast(sup)
                self.assertEqual(outcome.status, "completed")
                self.assertEqual(len(outcome.watchdog_kills), 1)
                self.assertEqual(self.spawns(), 2)

    def test_a_child_ignoring_sigterm_is_killed_after_the_grace(self):
        sup = self.scripted(["hang_ignoring_term", "ok"])
        outcome = self.run_fast(sup)
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(outcome.exit_codes, (-9, 0))

    def test_declared_then_hung_keeps_the_declaration(self):
        sup = self.scripted(["ok_then_hang", "hang"])
        outcome = self.run_fast(
            sup, watchdog=node.WatchdogPolicy(
                stall_timeout=60.0, poll_interval=0.05,
                kill_grace=0.5))
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(self.spawns(), 1)     # never re-run
        self.assertIn("declared a result", outcome.watchdog_kills[0])
        self.assertTrue(json.loads(
            (self.home / "result.json").read_text())["ok"])

    def test_declared_failure_and_operator_stop_never_restart(self):
        sup = self.scripted(["refuse", "ok"])
        outcome = self.run_fast(sup)
        self.assertEqual(outcome.status, "declared_failure")
        self.assertEqual(self.spawns(), 1)

        (self.home / "spawns.txt").unlink()
        sup = self.scripted(["hang", "ok"])
        got = {}
        thread = self.spawn("supervised", lambda: got.__setitem__(
            "outcome", self.run_fast(
                sup, watchdog=node.WatchdogPolicy(
                    stall_timeout=60.0, poll_interval=0.05))))
        self.wait_until(lambda: sup.running
                        and (self.home / "spawns.txt").exists(),
                        "the hung child")
        sup.stop()                  # intent, well before any stall
        self.join_all([thread], timeout=30)
        self.assertEqual(got["outcome"].status, "stopped")
        self.assertEqual(got["outcome"].watchdog_kills, ())
        self.assertEqual(self.spawns(), 1)

    def test_restart_after_a_stuck_kill_revalidates_the_store(self):
        store = self.home / "burn.json"
        sup = self.scripted(["corrupt_and_hang", "ok"],
                            store=str(store))
        outcome = self.run_fast(sup)
        self.assertEqual(outcome.status, "start_refused")
        self.assertIn("burn store refused", outcome.error)
        self.assertEqual(self.spawns(), 1)
        # Never a clean slate over the evidence of the fault.
        self.assertEqual(store.read_bytes(), b"corrupted, not a store")

    def test_unwatched_is_an_explicit_choice_and_bad_numbers_refuse(self):
        for fields in (dict(stall_timeout=0), dict(stall_timeout=-1),
                       dict(stall_timeout=float("inf")),
                       dict(poll_interval=0), dict(kill_grace=0),
                       dict(stall_timeout=1.0, poll_interval=2.0),
                       dict(stall_timeout=True)):
            with self.assertRaises(node.NodeConfigError, msg=fields):
                node.WatchdogPolicy(**fields)
        sup = self.scripted(["ok"])
        with self.assertRaises(node.NodeConfigError):
            sup.run_supervised(self.job(), self.home / "result.json",
                               watchdog="probably fine")
        self.assertEqual(self.run_fast(sup, watchdog=None).status,
                         "completed")

    def test_the_derived_deadline_comes_from_the_pinned_policy(self):
        path, digest = self.write(1, self.config_record(1))
        config = node.load_config(path, digest)
        policy = config.policy
        expected = max(5 * policy.io_timeout,
                       policy.retry_wait + 2 * policy.io_timeout,
                       config.gossip.interval
                       + policy.io_timeout) + 60.0
        self.assertEqual(node.WatchdogPolicy().deadline_for(config),
                         expected)
        # And it covers every named legitimate gap with slack, so
        # the derived numbers alone never kill slow honest work.
        self.assertGreater(expected, 5 * policy.io_timeout)
        self.assertEqual(
            node.WatchdogPolicy(stall_timeout=7).deadline_for(config),
            7.0)


class TestRealNodeWatchdog(WatchdogFixture):
    def test_frozen_mid_gossip_the_real_node_is_killed_and_restarted(self):
        record = self.config_record(1)
        record["gossip"].update(window_ms=8000, quiet_ms=3000,
                                interval_ms=500)
        path, digest = self.write(1, record)
        self.round0_listener.close()    # no coordinator: declared end
        self.signing_listener.close()
        sup = node.NodeSupervisor(path, digest)
        self._closers.append(sup.stop)
        got = {}
        thread = self.spawn("supervised", lambda: got.__setitem__(
            "outcome", sup.run_supervised(
                self.job(PRICES[1]), self.home / "result.json",
                log_path=self.home / "node.log",
                policy=node.RestartPolicy(max_restarts=3),
                sleep=lambda seconds: None,
                watchdog=node.WatchdogPolicy(
                    stall_timeout=10.0, poll_interval=0.1,
                    kill_grace=1.0))))
        progress = Path(str(self.home / "result.json") + ".progress")

        def gossiping():
            try:
                value = json.loads(progress.read_bytes())
            except (OSError, ValueError):
                return False
            return value.get("stage") == "gossip-window" \
                and value.get("sequence", 0) >= 3

        self.wait_until(gossiping, "real gossip checkpoints",
                        timeout=60)
        first_pid = sup.pid
        # Live but stuck in the strongest local form: SIGSTOP runs
        # no handler, answers no socket and beats no checkpoint,
        # while holding the single-copy lock.
        os.kill(first_pid, signal.SIGSTOP)
        self.assertTrue(self.lock_held())
        self.join_all([thread], timeout=180)
        outcome = got["outcome"]
        self.assertEqual(outcome.status, "declared_failure",
                         (outcome, (self.home / "node.log").read_text()))
        self.assertIn("every pinned coordinator", outcome.error)
        self.assertEqual((outcome.attempts, outcome.restarts), (2, 1))
        self.assertEqual(outcome.exit_codes[0], -9)   # TERM could not run
        self.assertEqual(len(outcome.watchdog_kills), 1)
        self.assertIn("gossip-window", outcome.watchdog_kills[0])
        self.assertEqual(outcome.pids[0], first_pid)
        self.assertNotEqual(outcome.pids[1], first_pid)
        # Independent oracle: the store file holds exactly this
        # oracle's one proposal across both lives (signatures
        # checked in disk_proposals), and the second life's own
        # checkpoints advanced well past its start.
        mine = [r for r in self.disk_proposals()
                if r["oracle_id"] == 1]
        self.assertEqual(len(mine), 1)
        last = json.loads(progress.read_bytes())
        self.assertEqual(last["pid"], outcome.pids[1])
        self.assertGreaterEqual(last["sequence"], 5)


if __name__ == "__main__":
    unittest.main()

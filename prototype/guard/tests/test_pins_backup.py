"""Per-file pins, the watermark, and the backup tool, adversarially.

Before pins (reproduced 2026-12-18): the per-file checksum is
unkeyed, so a vault record edited and re-checksummed by whoever
held the disk was believed on the next open, a same-count rollback
of one file was invisible between audits, manifest and store
rolled back together were invisible at all, and no backup tool
existed -- copying state meant manifest and store together, by
hand, with nothing to judge the copy or the replay an old copy
would resurrect.  The oracle here recomputes every pin from the
bytes on disk, not from the store's own account.  No wall-clock
assertions; SPEED.md carries the measurements.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402

A, B = "aa" * 32, "bb" * 32


def record(vault_id, **extra):
    base = {"form": "buffered", "terms": {"vault_id": vault_id},
            "bundle_content_digest": None, "funding": None,
            "escrow": None, "counter": 0}
    base.update(extra)
    return base


def checksummed(body):
    return gp._canonical({**body, "sha256": hashlib.sha256(
        gp._canonical(body)).hexdigest()})


class _Store(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.store = self.root / "guard-1.json.store"
        self.state = gp._State(self.path, 1)

    def tearDown(self):
        self._tmp.cleanup()

    def seed(self, counter=0):
        def work(p):
            p["vaults"][A] = record(
                A, bundle_content_digest="c1", counter=counter,
                escrow={"legs": {"holder": {"nullifiers": ["n1"]}}})
            p["vaults"][B] = record(B)
            p["decisions"]["1" * 64] = {"act": "bundle", "at": 1}
            p["refusals"].append({"act": "x", "at": 1, "reason": "no",
                                  "detail": ""})
            return None, True
        self.state.transact(work)

    def advance(self):
        def work(p):
            p["vaults"][A]["counter"] += 1
            p["decisions"]["2" * 64] = {"act": "roll", "at": 2}
            return None, True
        self.state.transact(work)

    def vault_file(self, vault_id=A, store=None):
        return (store or self.store) / "vaults" / gp._store_name(
            "vault", vault_id)

    def refused_open(self, fragment=None):
        with self.assertRaises(gp.GuardError) as caught:
            gp._State(self.path, 1)
        if fragment:
            self.assertIn(fragment, str(caught.exception))


class Pins(_Store):
    def test_every_state_file_pinned_against_the_bytes(self):
        self.seed()
        manifest = json.loads(self.path.read_bytes())
        self.assertEqual(manifest["version"], 4)
        pinned = {}
        for shard, digest in manifest["pins"].items():
            raw = (self.store / "pins" / f"{shard}.json").read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            pinned.update(json.loads(raw)["files"])
        on_disk = {str(f.relative_to(self.store))
                   for sub in ("vaults", "decisions", "index", "refusals")
                   for f in (self.store / sub).iterdir()}
        self.assertEqual(set(pinned), on_disk)
        for relative, digest in pinned.items():
            self.assertEqual(
                hashlib.sha256((self.store / relative).read_bytes())
                .hexdigest(), digest, relative)
        # Vaults, the decision, both markers and the ledger: all of it.
        self.assertEqual(len(pinned), 6)

    def test_one_byte_rechecksummed_truncated_swapped_rolled_back(self):
        self.seed()
        honest = self.vault_file().read_bytes()
        attacks = {}
        flipped = bytearray(honest)
        flipped[len(flipped) // 2] ^= 1
        attacks["one byte"] = bytes(flipped)
        body = json.loads(honest)
        body.pop("sha256")
        body["record"]["counter"] = 999    # believed before pins
        attacks["re-checksummed"] = checksummed(body)
        attacks["truncated"] = honest[:40]
        attacks["swapped"] = self.vault_file(B).read_bytes()
        attacks["deep json"] = b"[" * 100_000 + b"]" * 100_000
        for name, bytes_ in attacks.items():
            with self.subTest(attack=name):
                self.vault_file().write_bytes(bytes_)
                self.refused_open("does not meet its pin")
                self.vault_file().write_bytes(honest)
        # Same-count rollback: the file the burned act replaced.
        self.advance()
        self.vault_file().write_bytes(honest)
        self.refused_open("does not meet its pin")

    def test_decision_marker_ledger_and_shard_are_pinned_too(self):
        self.seed()
        files = [next((self.store / "decisions").iterdir()),
                 next((self.store / "index").iterdir()),
                 self.store / "refusals" / "ledger.json",
                 next((self.store / "pins").iterdir())]
        for path in files:
            with self.subTest(file=path.name):
                honest = path.read_bytes()
                body = json.loads(honest)
                body.pop("sha256")
                path.write_bytes(checksummed(
                    {**body, "generation": 99} if "generation" in body
                    else {**body, "guard_id": 1, "extra": True}))
                self.refused_open()
                path.write_bytes(honest)
        gp._State(self.path, 1)    # whole again, opens

    def test_deletion_plant_and_containment_in_a_live_process(self):
        self.seed()
        honest = self.vault_file(B).read_bytes()
        self.vault_file(B).write_bytes(b"corrupt")
        # A signs on mid-session; B refuses by its pin.  Reopening
        # is the whole-store audit and refuses everything.
        self.assertEqual(self.state.transact(
            lambda p: (p["vaults"][A]["counter"], False)), 0)
        with self.assertRaises(gp.GuardError) as caught:
            self.state.transact(lambda p: (p["vaults"].get(B), False))
        self.assertIn("pin", str(caught.exception))
        self.refused_open("pin")
        self.vault_file(B).unlink()
        self.refused_open("deleted or planted")
        self.vault_file(B).write_bytes(honest)
        # A plant where no pin stands, even perfectly checksummed,
        # and a plant where a new vault would write.
        plant = self.vault_file("cc" * 32)
        plant.write_bytes(self.state._vault_blob("cc" * 32,
                                                 record("cc" * 32)))
        with self.assertRaises(gp.GuardError) as caught:
            self.state.transact(lambda p: (p["vaults"].get("cc" * 32),
                                           False))
        self.assertIn("unpinned", str(caught.exception))
        with self.assertRaises(gp.GuardError):
            self.state.transact(lambda p: (
                p["vaults"].__setitem__("cc" * 32, record("cc" * 32)),
                (None, True))[1])
        self.refused_open("unpinned")

    def test_whole_store_rollback_meets_the_watermark(self):
        self.seed()
        kept = self.root / "kept"
        shutil.copytree(self.store, kept)
        manifest = self.path.read_bytes()
        head_then = self.state.snapshot()["head"]
        self.advance()
        shutil.rmtree(self.store)
        shutil.copytree(kept, self.store)
        self.path.write_bytes(manifest)    # manifest and store together
        self.refused_open("watermark")
        # The watermark deleted is refused, never re-witnessed.
        (self.root / "guard-1.json.watermark.json").unlink()
        self.refused_open("watermark is gone")
        # The honest limit, named: pins are unkeyed, so files, pins,
        # manifest and watermark rewritten consistently open -- and
        # the head pinned outside the disk is what names it.
        self.state._write_watermark(1, head_then)
        self.assertEqual(gp._State(self.path, 1).snapshot()["head"],
                         head_then)

    def test_pre_pin_state_upgrades_once_named_never_pinning_corruption(self):
        self.seed()
        manifest = json.loads(self.path.read_bytes())
        manifest.pop("sha256")
        v3 = {k: manifest[k] for k in ("format", "guard_id", "generation",
                                       "head", "counts")}
        def downgrade():
            shutil.rmtree(self.store / "pins")
            (self.root / "guard-1.json.watermark.json").unlink()
            self.path.write_bytes(checksummed({**v3, "version": 3}))
        honest = self.vault_file().read_bytes()
        downgrade()
        self.vault_file().write_bytes(b"corrupt")
        self.refused_open()    # corruption is refused, not pinned
        self.vault_file().write_bytes(honest)
        decision = next((self.store / "decisions").iterdir())
        kept, decision_bytes = decision, decision.read_bytes()
        decision.unlink()
        self.refused_open("disagrees with itself")
        kept.write_bytes(decision_bytes)
        state = gp._State(self.path, 1)    # the one trust-on-first-use
        self.assertEqual(state.snapshot()["generation"],
                         manifest["generation"])
        self.assertEqual(json.loads(self.path.read_bytes())["version"], 4)
        self.vault_file().write_bytes(honest[:40])
        self.refused_open("pin")    # pinned from the upgrade on


class Backup(_Store):
    def backup(self, name="backup"):
        return self.state.backup(self.root / name)

    def test_roundtrip_fresh_still_binds_every_claim(self):
        self.seed()
        report = self.backup()
        self.assertEqual((report["generation"], report["files"]), (1, 6))
        with self.assertRaises(gp.GuardError):
            self.backup()    # destination exists
        other = self.root / "moved.json"
        restored = gp.restore_guard_state(self.root / "backup", other, 1)
        self.assertEqual(restored["witness"], "none_fresh_disk")
        state = gp._State(other, 1)
        self.assertEqual(state.snapshot(), self.state.snapshot())
        def probe(p):
            return (p.index_owner("bundle", "c1"),
                    p.index_owner("nullifier", "n1"),
                    "1" * 64 in p["decisions"]), False
        self.assertEqual(state.transact(probe), (A, A, True))

    def test_backup_replays_a_crash_journal_and_is_never_torn(self):
        self.seed()
        real = self.state._apply
        self.state._apply = lambda *a: (_ for _ in ()).throw(
            OSError("crash after journal"))
        with self.assertRaises(OSError):
            self.advance()
        self.state._apply = real
        report = self.backup()    # the journaled act, whole, inside
        self.assertEqual(report["generation"], 2)
        with mock.patch.object(gp._State, "_copy_store",
                               side_effect=OSError("crash mid-copy")):
            with self.assertRaises(OSError):
                self.state.backup(self.root / "torn")
        self.assertFalse((self.root / "torn").exists())
        self.vault_file().write_bytes(b"corrupt")
        with self.assertRaises(gp.GuardError):
            self.state.backup(self.root / "corrupt")

    def test_tampered_truncated_swapped_planted_and_foreign_backups(self):
        self.seed()
        self.backup()
        source = self.root / "backup"
        target = self.root / "moved.json"
        def refused(guard_id=1):
            with self.assertRaises(gp.GuardError):
                gp.restore_guard_state(source, target, guard_id)
            self.assertFalse(target.exists())    # target untouched
        refused(guard_id=2)    # another guard's memory
        vault = self.vault_file(store=source / "store")
        honest = vault.read_bytes()
        for attack in (honest[:40],
                       self.vault_file(B, source / "store").read_bytes(),
                       b"[" * 100_000 + b"]" * 100_000):
            vault.write_bytes(attack)
            refused()
            vault.write_bytes(honest)
        with open(vault, "r+b") as handle:
            handle.truncate(gp.MAX_STATE_BYTES + 1)
        with self.assertRaises(gp.GuardError) as caught:
            gp.restore_guard_state(source, target, 1)
        self.assertIn("exceeds", str(caught.exception))
        vault.write_bytes(honest)
        plant = source / "store" / "vaults" / ("f" * 64 + ".json")
        plant.write_bytes(honest)
        refused()
        plant.unlink()
        (source / "store" / "journal.json").write_bytes(b"{}")
        refused()
        (source / "store" / "journal.json").unlink()
        descriptor = json.loads((source / "backup.json").read_bytes())
        descriptor.pop("sha256")
        (source / "backup.json").write_bytes(checksummed(
            {**descriptor, "generation": 99}))
        refused()

    def test_old_newer_and_divergent_backups_never_resurrect(self):
        self.seed()
        old = self.backup("old")
        self.advance()
        self.backup("current")
        # Older than the watermark: burned decision 2 and the roll
        # would be forgotten.  Refused, state untouched.
        with self.assertRaises(gp.GuardError) as caught:
            gp.restore_guard_state(self.root / "old", self.path, 1)
        self.assertIn("forget burned", str(caught.exception))
        self.assertEqual(gp._State(self.path, 1).snapshot()["generation"],
                         2)
        # Newer than a disk that witnessed less: ancestry is not
        # provable locally, so it is refused too.
        behind = self.root / "behind.json"
        gp.restore_guard_state(self.root / "old", behind, 1)
        with self.assertRaises(gp.GuardError) as caught:
            gp.restore_guard_state(self.root / "current", behind, 1)
        self.assertIn("ancestry", str(caught.exception))
        # Divergent at the same generation.
        fork = gp._State(behind, 1)
        fork.transact(lambda p: (p["vaults"][B].__setitem__("counter", 7),
                                 (None, True))[1])
        with self.assertRaises(gp.GuardError):
            gp.restore_guard_state(self.root / "current", behind, 1)
        # Fresh disk, the operator's witness: wrong head and a
        # generation floor refuse, the pinned head restores.
        fresh = self.root / "fresh.json"
        with self.assertRaises(gp.GuardError):
            gp.restore_guard_state(self.root / "old", fresh, 1,
                                   expect_head="0" * 64)
        with self.assertRaises(gp.GuardError):
            gp.restore_guard_state(self.root / "old", fresh, 1,
                                   min_generation=2)
        report = gp.restore_guard_state(self.root / "old", fresh, 1,
                                        expect_head=old["head"])
        self.assertEqual(report["witness"], "expected_head")

    def test_exact_backup_repairs_corruption_and_deletion(self):
        self.seed()
        self.backup()
        self.vault_file().write_bytes(b"corrupt")
        self.refused_open("pin")
        report = gp.restore_guard_state(self.root / "backup",
                                        self.path, 1)
        self.assertEqual(report["witness"], "watermark")
        self.assertEqual(gp._State(self.path, 1).snapshot()["vaults"][A]
                         ["counter"], 0)
        shutil.rmtree(self.store)    # files gone, watermark stands
        gp.restore_guard_state(self.root / "backup", self.path, 1)
        self.assertIn("1" * 64, gp._State(self.path, 1).snapshot()
                      ["decisions"])

    def test_interrupted_restore_is_old_or_new_never_a_mixture(self):
        self.seed()
        self.backup()
        self.vault_file().write_bytes(b"corrupt")
        real = gp._State._finish_restore
        calls = []
        def crash_after_marker(state):
            calls.append(1)
            if len(calls) == 2:    # the marker stands, the swap has not
                raise OSError("crash after restore marker")
            return real(state)
        with mock.patch.object(gp._State, "_finish_restore",
                               crash_after_marker):
            with self.assertRaises(OSError):
                gp.restore_guard_state(self.root / "backup", self.path, 1)
        # Mid-swap, worse: the old store already moved aside.
        os.replace(self.store, self.root / "guard-1.json.store.replaced")
        state = gp._State(self.path, 1)    # the open finishes it whole
        self.assertEqual(state.snapshot()["vaults"][A]["counter"], 0)
        self.assertFalse((self.root / "guard-1.json.restore.json").exists())
        self.assertFalse((self.root / "guard-1.json.store.replaced")
                         .exists())

    def test_the_tool_itself(self):
        self.seed()
        tool = _HERE.parent / "guard_backup.py"
        def run(*args):
            return subprocess.run(
                [sys.executable, str(tool), *args],
                capture_output=True, text=True, timeout=120)
        made = run("backup", "--state", str(self.path), "--guard-id", "1",
                   "--to", str(self.root / "backup"))
        self.assertEqual(made.returncode, 0, made.stderr)
        head = json.loads(made.stdout)["head"]
        moved = run("restore", "--from", str(self.root / "backup"),
                    "--state", str(self.root / "moved.json"),
                    "--guard-id", "1", "--expect-head", head)
        self.assertEqual(moved.returncode, 0, moved.stderr)
        self.assertEqual(json.loads(moved.stdout)["witness"],
                         "expected_head")
        refused = run("restore", "--from", str(self.root / "backup"),
                      "--state", str(self.root / "other.json"),
                      "--guard-id", "1", "--expect-head", "0" * 64)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("refused:", refused.stderr)


if __name__ == "__main__":
    unittest.main()

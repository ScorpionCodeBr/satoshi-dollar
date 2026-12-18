"""The signed external head and the file-count ceiling, adversarially.

Before this slice (reproduced 2026-12-18): the pins are unkeyed, so
whoever held the disk edited a vault record (counter 1 to 999),
re-checksummed it, updated its pin shard and the manifest's shard
hash, and the store reopened and believed 999 -- with generation,
act-chain head and watermark byte-identical, because nothing at
open recomputes the chain from the manifest.  A bare head witnessed
outside the disk would have believed it too.  There was also no
declared ceiling on the number of store files.  Test keys only
(``emulation.TestWorld``); no wall-clock assertions, SPEED.md
carries the measurements.
"""

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402  (puts satd-oracle on the path)
import bip340  # noqa: E402
import emulation  # noqa: E402

WORLD = emulation.TestWorld()
A = "aa" * 32


def _blob(body):
    return gp._canonical({**body, "sha256": hashlib.sha256(
        gp._canonical(body)).hexdigest()})


class _Guard(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.store = self.root / "guard-1.json.store"
        self.head_path = self.root / "off-disk" / "guard-1.head.json"

    def tearDown(self):
        self._tmp.cleanup()

    def node(self, guard_id=1, path=None, external_head=None):
        return gp.GuardNode(
            guard_id, WORLD.guard_secrets[guard_id], path or self.path,
            guard_xonly=WORLD.guard_xonly,
            tier_pubkeys=WORLD.tier_pubkeys,
            chain_observer_xonly=WORLD.chain_observer,
            burn_observer_xonly=WORLD.burn_observer,
            external_head=external_head)

    def seed(self, node, counter=1):
        def work(p):
            p["vaults"][A] = {
                "form": "buffered", "terms": {"vault_id": A},
                "bundle_content_digest": None, "funding": None,
                "escrow": None, "counter": counter}
            p["decisions"]["1" * 64] = {"act": "bundle", "at": 1}
            return None, True
        node._state.transact(work)

    def advance(self, node):
        def work(p):
            p["vaults"][A]["counter"] += 1
            p["decisions"]["2" * 64] = {"act": "roll", "at": 2}
            return None, True
        node._state.transact(work)

    def rewrite_consistently(self, counter=999):
        """The reproduced attack: files, pins, manifest, same head."""
        vault = self.store / "vaults" / gp._store_name("vault", A)
        relative = f"vaults/{vault.name}"
        body = json.loads(vault.read_bytes())
        body.pop("sha256")
        body["record"]["counter"] = counter
        vault.write_bytes(_blob(body))
        shard = gp._pin_shard(relative)
        shard_path = self.store / "pins" / f"{shard}.json"
        pins = json.loads(shard_path.read_bytes())
        pins.pop("sha256")
        pins["files"][relative] = hashlib.sha256(
            vault.read_bytes()).hexdigest()
        shard_path.write_bytes(_blob(pins))
        manifest = json.loads(self.path.read_bytes())
        manifest.pop("sha256")
        manifest["pins"][shard] = hashlib.sha256(
            shard_path.read_bytes()).hexdigest()
        self.path.write_bytes(_blob(manifest))
        return manifest

    def copy_state(self, where):
        where.mkdir()
        shutil.copy2(self.path, where / self.path.name)
        shutil.copy2(str(self.path) + ".watermark.json",
                     where / (self.path.name + ".watermark.json"))
        shutil.copytree(self.store, where / self.store.name)

    def restore_state(self, where):
        shutil.rmtree(self.store)
        shutil.copytree(where / self.store.name, self.store)
        shutil.copy2(where / self.path.name, self.path)
        shutil.copy2(where / (self.path.name + ".watermark.json"),
                     str(self.path) + ".watermark.json")

    def refused(self, fragment, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            self.node(**kwargs)
        self.assertIn(fragment, str(caught.exception))


class ExternalHead(_Guard):
    def test_export_verify_standalone_and_pinned_open(self):
        node = self.node()
        self.seed(node)
        statement = node.export_external_head(self.head_path)
        self.assertEqual(statement["generation"], 1)
        self.assertEqual(statement["files"], 2)
        self.assertLessEqual(len(self.head_path.read_bytes()),
                             gp.MAX_EXTERNAL_HEAD_BYTES)
        # Independent oracle: BIP 340 over the domain-separated body,
        # and the manifest digest recomputed from the bytes on disk.
        body = {k: v for k, v in statement.items() if k != "signature"}
        self.assertTrue(bip340.schnorr_verify(
            WORLD.guard_xonly[0],
            gp._digest("SATD-GUARD-EXTERNAL-HEAD-v1", body),
            bytes.fromhex(statement["signature"])))
        manifest = json.loads(self.path.read_bytes())
        self.assertEqual(statement["manifest_digest"],
                         gp._manifest_digest(
                             1, manifest["generation"], manifest["head"],
                             manifest["counts"], manifest["pins"]))
        self.assertEqual(gp.load_external_head(
            self.head_path, WORLD.guard_xonly[0], 1), statement)
        reopened = self.node(external_head=self.head_path)
        self.assertEqual(reopened.snapshot()["vaults"][A]["counter"], 1)
        self.assertEqual(reopened.external_head, statement)
        # A head inside the store it witnesses is refused at export.
        with self.assertRaises(gp.GuardError):
            node.export_external_head(self.store / "head.json")
        with self.assertRaises(gp.GuardError):
            node.export_external_head(self.path)

    def test_consistent_rewrite_same_head_refused_only_when_pinned(self):
        node = self.node()
        self.seed(node)
        honest = node.snapshot()
        node.export_external_head(self.head_path)
        manifest = self.rewrite_consistently()
        self.assertEqual((manifest["generation"], manifest["head"]),
                         (honest["generation"], honest["head"]))
        # Declared, not hidden: unpinned is the unkeyed behaviour.
        self.assertEqual(
            self.node().snapshot()["vaults"][A]["counter"], 999)
        self.refused("consistently rewritten under the same generation "
                     "and act-chain head",
                     external_head=self.head_path)

    def test_rollback_replay_and_stale_head(self):
        node = self.node()
        self.seed(node)
        old = node.export_external_head()
        self.copy_state(self.root / "gen1")
        self.advance(node)
        node.export_external_head(self.head_path)
        # Replay of the old signed head against the newer store.
        self.refused("past the externally pinned head",
                     external_head=old)
        # Manifest, store and watermark rolled back together, new head.
        self.restore_state(self.root / "gen1")
        self.assertEqual(self.node().snapshot()["generation"], 1)
        self.refused("behind the externally pinned head",
                     external_head=self.head_path)

    def test_forged_edited_other_guard_truncated_giant_missing(self):
        node = self.node()
        self.seed(node)
        statement = node.export_external_head(self.head_path)
        edited = {**statement, "generation": 99}
        self.refused("signature does not verify", external_head=edited)
        # Re-signed by a key that is not the guard's (labelled test key).
        body = {k: v for k, v in edited.items() if k != "signature"}
        forged = {**body, "signature": bip340.schnorr_sign(
            (99).to_bytes(32, "big"),
            gp._digest("SATD-GUARD-EXTERNAL-HEAD-v1", body)).hex()}
        self.refused("signature does not verify", external_head=forged)
        other = self.node(guard_id=2, path=self.root / "guard-2.json")
        self.refused("another guard's memory",
                     external_head=other.export_external_head())
        raw = self.head_path.read_bytes()
        for name, bytes_ in (("truncated", raw[:40]),
                             ("deep", b"[" * 2000 + b"]" * 2000)):
            with self.subTest(head=name):
                self.head_path.write_bytes(bytes_)
                self.refused("external head", external_head=self.head_path)
        self.head_path.write_bytes(raw + b" " * gp.MAX_EXTERNAL_HEAD_BYTES)
        self.refused("refusing to read it", external_head=self.head_path)
        self.head_path.unlink()
        self.refused("refusing to open unpinned in silence",
                     external_head=self.head_path)

    def test_pin_with_no_state_and_export_never_blesses_corruption(self):
        node = self.node()
        self.seed(node)
        statement = node.export_external_head()
        self.refused("never a fresh amnesia",
                     path=self.root / "gone" / "guard-1.json",
                     external_head=statement)
        vault = self.store / "vaults" / gp._store_name("vault", A)
        vault.write_bytes(vault.read_bytes()[:-2] + b"xx")
        with self.assertRaises(gp.GuardError) as caught:
            node.export_external_head()
        self.assertIn("does not meet its pin", str(caught.exception))


class FileCeiling(_Guard):
    def test_constants_derived_and_locked(self):
        self.assertEqual(gp.MAX_STORE_FILES, gp.PIN_SHARDS * 1_024)
        self.assertEqual(gp.MAX_STORE_FILES, 262_144)
        self.assertEqual(gp.MAX_EXTERNAL_HEAD_BYTES, 4_096)

    def test_planted_files_refused_by_count_and_pins_by_ceiling(self):
        node = self.node()
        self.seed(node)
        with mock.patch.object(gp, "MAX_STORE_FILES", 4):
            for i in range(300):
                (self.store / "vaults" / f"{i:064x}.json").write_bytes(b"{}")
            self.refused("refusing it by count")
        for planted in (self.store / "vaults").iterdir():
            if planted.name != gp._store_name("vault", A):
                planted.unlink()
        with mock.patch.object(gp, "MAX_STORE_FILES", 1):
            self.refused("declared ceiling")

    def test_commit_refuses_past_the_ceiling_whole(self):
        node = self.node()
        self.seed(node)
        before = self.path.read_bytes()
        with mock.patch.object(gp, "MAX_STORE_FILES", 3):
            with self.assertRaises(gp.GuardError) as caught:
                self.advance(node)
        self.assertIn("its own open would refuse", str(caught.exception))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.node().snapshot()["generation"], 1)


if __name__ == "__main__":
    unittest.main()

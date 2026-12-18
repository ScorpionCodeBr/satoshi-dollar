"""Head custody and cadence: witness before release, adversarially.

Before this slice (reproduced 2026-12-18): a guard opened against
its pinned signed head released five signatures past it, the whole
disk was rolled back to the pinned state, the guard reopened
believed, and the same statement was signed again -- export cadence
and head custody were external, so every signature since the last
export was forgettable.  Now a custodied guard releases no act
until the off-store witness accepted exactly that act's head, the
witness is monotonic in generations, and its key rotates inside
the mechanism.  Labelled test keys only; no wall-clock assertions,
SPEED.md carries the measurements.
"""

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
import head_custody as hc  # noqa: E402

WORLD = emulation.TestWorld()
WITNESS = (777).to_bytes(32, "big")     # labelled test keys only
SUCCESSOR = (778).to_bytes(32, "big")
A = "aa" * 32


class _Custodied(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.custody = self.root / "off-disk" / "custody.json"

    def tearDown(self):
        self._tmp.cleanup()

    def custodian(self, secret=WITNESS, guard_id=1, path=None):
        return hc.HeadCustodian(path or self.custody, guard_id,
                                WORLD.guard_xonly[guard_id - 1], secret)

    def node(self, custodian=None, path=None, **kwargs):
        return gp.GuardNode(
            1, WORLD.guard_secrets[1], path or self.path,
            guard_xonly=WORLD.guard_xonly,
            tier_pubkeys=WORLD.tier_pubkeys,
            chain_observer_xonly=WORLD.chain_observer,
            burn_observer_xonly=WORLD.burn_observer,
            head_custodian=custodian, **kwargs)

    def act(self, node, name, now, vault=False):
        """One real signing act through the one chokepoint."""
        def work(p):
            def apply(p):
                if vault:
                    p["vaults"][A] = {
                        "form": "buffered", "terms": {"vault_id": A},
                        "bundle_content_digest": None, "funding": None,
                        "escrow": None, "counter": 1}
            return {"probe": name}, apply
        return node._run(name, now, work)

    def enrolled(self):
        custodian = self.custodian()
        node = self.node(custodian)
        node.enroll_head_custody(now=100)
        return node, custodian

    def copy_state(self, where):
        where.mkdir()
        shutil.copy2(self.path, where / self.path.name)
        shutil.copy2(str(self.path) + ".watermark.json",
                     where / (self.path.name + ".watermark.json"))
        shutil.copytree(str(self.path) + ".store",
                        where / (self.path.name + ".store"))

    def restore_state(self, where):
        shutil.rmtree(str(self.path) + ".store")
        shutil.copytree(where / (self.path.name + ".store"),
                        str(self.path) + ".store")
        shutil.copy2(where / self.path.name, self.path)
        shutil.copy2(where / (self.path.name + ".watermark.json"),
                     str(self.path) + ".watermark.json")

    def refused(self, fragment, call, *args, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            call(*args, **kwargs)
        self.assertIn(fragment, str(caught.exception))


class Cadence(_Custodied):
    def test_every_signature_witnessed_and_rollback_forgets_nothing(self):
        node, custodian = self.enrolled()
        self.copy_state(self.root / "gen0")
        signed = self.act(node, "probe_a", 101, vault=True)
        self.assertTrue(signed["signed"])
        # Released only witnessed: custodian, node and disk agree,
        # and the cheap per-act count meets a whole audit exactly.
        self.assertEqual(custodian.latest_statement(),
                         node.external_head)
        self.assertEqual(node.external_head["generation"], 1)
        self.assertEqual(node.external_head["files"],
                         node._state.audited_manifest()[4])
        # Independent oracle: manifest digest from the bytes on
        # disk, receipt signature under the witness key directly.
        manifest = json.loads(self.path.read_bytes())
        self.assertEqual(node.external_head["manifest_digest"],
                         gp._manifest_digest(
                             1, manifest["generation"], manifest["head"],
                             manifest["counts"], manifest["pins"]))
        receipt = node.head_receipt
        self.assertTrue(bip340.schnorr_verify(
            bip340.pubkey_from_secret(WITNESS),
            gp._digest("SATD-GUARD-HEAD-RECEIPT-v1",
                       {k: v for k, v in receipt.items()
                        if k != "signature"}),
            bytes.fromhex(receipt["signature"])))
        self.assertNotEqual(receipt["prev_receipt_digest"], "00" * 32)
        # A refusal is an act too: burned, witnessed, one generation.
        refusal = node.setup_terms({}, now=102)
        self.assertFalse(refusal["signed"])
        self.assertEqual(custodian.latest_statement()["generation"], 2)
        # The reproduced attack: whole disk rolled back to the
        # enrolled state.  Uncustodied it reopens (declared); with
        # the witness it is refused before anything signs.
        self.restore_state(self.root / "gen0")
        self.assertEqual(self.node().snapshot()["generation"], 0)
        self.refused("behind the externally pinned head",
                     self.node, self.custodian())

    def test_unenrolled_reenroll_compact_and_wrong_custody(self):
        custodian = self.custodian()
        node = self.node(custodian)
        self.refused("never enrolled", self.act, node, "probe", 1)
        node.enroll_head_custody(now=100)
        self.refused("already enrolled", node.enroll_head_custody, now=101)
        self.refused("shape of a forked head", node.compact)
        self.refused("witnesses itself", self.custodian,
                     secret=WORLD.guard_secrets[1],
                     path=self.root / "x.json")
        other = self.custodian(guard_id=2, path=self.root / "y.json")
        self.refused("another guard", self.node, other)
        inside = self.custodian(
            path=Path(str(self.path) + ".store") / "custody.json")
        self.refused("inside the guard store", self.node, inside)
        # A pin that disagrees with the witness is a conflict.
        stale = node.external_head
        self.act(node, "probe_a", 101)
        self.refused("refusing to pick one", self.node,
                     self.custodian(), external_head=stale)

    def test_witness_failure_withholds_and_pending_retries_first(self):
        node, custodian = self.enrolled()
        with mock.patch.object(custodian, "witness",
                               side_effect=gp.GuardError("witness down")):
            self.refused("signature is withheld",
                         self.act, node, "probe_a", 101)
        self.assertEqual(custodian.latest_statement()["generation"], 0)
        # The next act witnesses the pending head before its own;
        # no generation is skipped and the withheld act, replayed,
        # is a burned decision, never a second signature.
        self.assertTrue(self.act(node, "probe_b", 102)["signed"])
        self.assertEqual(custodian.latest_statement()["generation"], 2)
        self.assertEqual(custodian.latest_receipt()["sequence"], 3)
        replay = self.act(node, "probe_a", 101)
        self.assertEqual(replay["reason"], "replay_refused")

    def test_crash_window_and_gap_halt_fail_closed(self):
        node, custodian = self.enrolled()
        # Committed behind the chokepoint (the crash window, or a
        # second writer): reopening custodied halts, no signature
        # for that generation was ever released by this node.
        node._state.transact(lambda p: (None, True))
        self.refused("past the externally pinned head",
                     self.node, self.custodian())
        # And the witness itself will not bless the gap over it.
        node._state.transact(lambda p: (None, True))
        self.refused("over a gap", custodian.witness,
                     node.export_external_head(), now=103)


class MonotonicWitness(_Custodied):
    def test_rollback_fork_idempotent_and_forged(self):
        node, custodian = self.enrolled()
        genesis = custodian.latest_statement()
        self.act(node, "probe_a", 101)
        self.refused("a rollback is refused", custodian.witness,
                     genesis, now=102)
        # Identical head re-signed (fresh BIP 340 randomness) is the
        # one idempotent replay: same receipt, no new sequence.
        again = custodian.witness(node.export_external_head(), now=103)
        self.assertEqual(again, custodian.latest_receipt())
        self.assertEqual(again["sequence"], 2)
        # A fork: same guard, another store, same generation.
        twin = self.node(path=self.root / "twin.json")
        self.act(twin, "other", 101, vault=True)
        self.refused("forked guard memory", custodian.witness,
                     twin.export_external_head(), now=104)
        forged = dict(node.external_head, generation=2)
        self.refused("signature does not verify", custodian.witness,
                     forged, now=105)

    def test_custody_file_hostile_and_moved_mid_session(self):
        node, custodian = self.enrolled()
        before = self.custody.read_bytes()
        self.act(node, "probe_a", 101)
        self.custody.write_bytes(before)   # in-session rollback
        self.refused("moved under this custodian",
                     self.act, node, "probe_b", 102)
        self.custody.write_bytes(b" " * (hc.MAX_CUSTODY_BYTES + 1))
        self.refused("refusing to read it", self.custodian)
        self.custody.write_bytes(b"[" * 2000 + b"]" * 2000)
        self.refused("head custody", self.custodian)
        state = json.loads(before)
        state["latest"]["generation"] = 99   # edited guard head
        self.custody.write_bytes(gp._canonical(state))
        self.refused("signature does not verify", self.custodian)


class Rotation(_Custodied):
    def test_rotate_continue_retired_refused_chain_standalone(self):
        node, custodian = self.enrolled()
        self.act(node, "probe_a", 101)
        self.refused("closes nothing", custodian.rotate_witness_key,
                     WORLD.guard_secrets[1], now=102)
        rotation = custodian.rotate_witness_key(SUCCESSOR, now=102)
        self.assertEqual((rotation["epoch"], rotation["generation"]),
                         (1, 1))
        self.refused("closes nothing", custodian.rotate_witness_key,
                     WITNESS, now=103)
        self.assertTrue(self.act(node, "probe_b", 104)["signed"])
        self.assertEqual(node.head_receipt["witness_epoch"], 1)
        # Standalone: genesis key plus rotations judge the receipt.
        state = json.loads(self.custody.read_bytes())
        self.assertEqual(hc.verify_head_receipt(
            state["receipt"], state["latest"],
            state["genesis_witness_xonly"], state["rotations"]),
            state["receipt"])
        # The retired secret no longer opens the custody; the
        # successor does, and the guard reopens against its head.
        self.refused("retired key witnesses nothing", self.custodian)
        reopened = self.node(self.custodian(secret=SUCCESSOR))
        self.assertEqual(reopened.snapshot()["generation"], 2)
        # An unsigned successor in the file is refused whole.
        state["rotations"][0]["new_xonly"] = bip340.pubkey_from_secret(
            (779).to_bytes(32, "big")).hex()
        self.custody.write_bytes(gp._canonical(state))
        self.refused("nobody handed the witness to", self.custodian,
                     secret=SUCCESSOR)

    def test_constants_locked(self):
        self.assertEqual(hc.MAX_WITNESS_EPOCHS, 64)
        self.assertEqual(hc.MAX_CUSTODY_BYTES, 131_072)


if __name__ == "__main__":
    unittest.main()

"""Per-vault guard store: equivalence, migration, adversarial.

The corpus runs the same acts against an independent reference that
keeps the retired single-file semantics -- whole state in one dict,
global questions answered by scanning every vault -- and against
the store, comparing every decision, refusal and the final memory.
Real guard acts over the store are the rest of this directory's
suite.  Numbers: ../SPEED.md.  No wall-clock assertions.
"""

import copy
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402

A, B, C = "aa" * 32, "bb" * 32, "cc" * 32


def logical(test, snap):
    """Snapshot minus the v3 pins, after asserting them: a 64-hex
    act-chain head, and a refusal summary whose exact total is the
    verbatim list while every reason is under the ledger ceilings
    (the ceilings themselves are test_refusal_ledger.py)."""
    test.assertRegex(snap.pop("head"), r"^[0-9a-f]{64}$")
    summary = snap.pop("refusal_summary")
    test.assertEqual(summary["total"], len(snap["refusals"]))
    test.assertEqual(sum(b["count"] for b in summary["buckets"]),
                     summary["total"])
    return snap


def record(vault_id, **extra):
    base = {"form": "buffered", "terms": {"vault_id": vault_id},
            "bundle_content_digest": None, "funding": None,
            "escrow": None, "rolled_to": None, "counter": 0}
    base.update(extra)
    return base


class _ReferencePayload(dict):
    """The retired scans, written from the invariants, not the store."""

    def index_owner(self, kind, key):
        for vault_id, kept in self["vaults"].items():
            if kind == "bundle" \
                    and kept.get("bundle_content_digest") == key:
                return vault_id
            if kind == "funding" and kept.get("funding") and key == \
                    f"{kept['funding']['txid']}:{kept['funding']['vout']}":
                return vault_id
            if kind == "nullifier" and any(
                    key in (leg or {}).get("nullifiers", [])
                    for leg in ((kept.get("escrow") or {})
                                .get("legs", {})).values()):
                return vault_id
        return None


class _Reference:
    def __init__(self):
        self.state = {"vaults": {}, "decisions": {}, "refusals": []}
        self.generation = 0

    def transact(self, work):
        payload = _ReferencePayload(copy.deepcopy(self.state))
        result, dirty = work(payload)
        if dirty:
            self.state = dict(payload)
            self.generation += 1
        return result

    def snapshot(self):
        return {"generation": self.generation, **copy.deepcopy(self.state)}


def _refuse(payload, reason):
    payload["refusals"].append({"act": "corpus", "at": 1,
                                "reason": reason, "detail": ""})
    return reason, True


def corpus():
    """Acts in the guard's shapes: setup, bundle, replay, burns, roll."""
    def setup(vault_id):
        def work(p):
            if vault_id in p["vaults"]:
                return _refuse(p, "vault_already_approved")
            p["vaults"][vault_id] = record(vault_id)
            return "setup", True
        return work

    def bundle(vault_id, content, txid, decision):
        def work(p):
            kept = p["vaults"].get(vault_id)
            if kept is None:
                return _refuse(p, "unknown_vault")
            if p.index_owner("bundle", content) not in (None, vault_id):
                return _refuse(p, "bundle_refused:content")
            if p.index_owner("funding", f"{txid}:0") not in (None, vault_id):
                return _refuse(p, "bundle_refused:funding")
            if decision in p["decisions"]:
                return _refuse(p, "replay_refused")
            kept["bundle_content_digest"] = content
            kept["funding"] = {"txid": txid, "vout": 0}
            p["decisions"][decision] = {"act": "bundle", "at": 1}
            return "bundled", True
        return work

    def burn(vault_id, nullifiers, decision):
        def work(p):
            kept = p["vaults"].get(vault_id)
            if kept is None:
                return _refuse(p, "unknown_vault")
            if any(p.index_owner("nullifier", n) is not None
                   for n in nullifiers):
                return _refuse(p, "burn_evidence_reused")
            kept["escrow"] = {"legs": {"holder": {
                "nullifiers": sorted(
                    ((kept.get("escrow") or {}).get("legs", {})
                     .get("holder") or {}).get("nullifiers", [])
                    + nullifiers)}}}
            p["decisions"][decision] = {"act": "burn", "at": 1}
            return "burned", True
        return work

    def roll(p):
        old = p["vaults"].get(A)
        if C in p["vaults"] or p.index_owner("bundle", "c3") is not None:
            return _refuse(p, "roll_refused")
        old["rolled_to"] = C
        p["vaults"][C] = record(C, bundle_content_digest="c3",
                                funding={"txid": "t3", "vout": 0})
        p["decisions"]["d" * 64] = {"act": "roll", "at": 1}
        return "rolled", True

    def unknown(vault_id):
        def work(p):
            return (("found" if p["vaults"].get(vault_id) else "unknown"),
                    False)
        return work

    def counter(p):
        p["vaults"][B]["counter"] += 1
        return p["vaults"][B]["counter"], True

    return [setup(A), setup(B), setup(A),
            bundle(A, "c1", "t1", "1" * 64),
            bundle(B, "c1", "t2", "2" * 64),      # content held by A
            bundle(B, "c2", "t1", "2" * 64),      # outpoint held by A
            bundle(B, "c2", "t2", "2" * 64),
            bundle(B, "c2", "t2", "2" * 64),      # own claims, replay
            burn(A, ["n1", "n2"], "3" * 64),
            burn(B, ["n1"], "4" * 64),            # nonce spent at A
            burn(B, ["n3"], "4" * 64),
            unknown("../../etc/passwd"), unknown("x" * 100_000),
            unknown("zz" * 32), roll, roll, counter, counter,
            lambda p: _refuse(p, "refusal_only"),
            lambda p: (sorted(p["vaults"].get(B)["escrow"]["legs"]
                              ["holder"]["nullifiers"]), False)]


class Store(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.state = gp._State(self.path, 1)

    def tearDown(self):
        self._tmp.cleanup()

    def seed(self, *vault_ids):
        def work(p):
            for vault_id in vault_ids:
                p["vaults"][vault_id] = record(vault_id)
            return None, True
        self.state.transact(work)

    def vault_file(self, vault_id):
        return (self.root / "guard-1.json.store" / "vaults"
                / gp._store_name("vault", vault_id))

    def test_corpus_equivalence_with_single_file_scans(self):
        reference = _Reference()
        for index, work in enumerate(corpus()):
            self.assertEqual(self.state.transact(work),
                             reference.transact(work), f"act {index}")
        self.assertEqual(logical(self, self.state.snapshot()),
                         reference.snapshot())
        # And after a restart, from disk alone.
        self.assertEqual(logical(self, gp._State(self.path, 1).snapshot()),
                         reference.snapshot())

    def test_act_touches_only_its_vault(self):
        self.seed(A, B, C)
        before = {v: (self.vault_file(v).read_bytes(),
                      self.vault_file(v).stat().st_mtime_ns)
                  for v in (B, C)}
        def act(p):
            p["vaults"][A]["counter"] = 9
            return None, True
        self.state.transact(act)
        for vault_id, kept in before.items():
            self.assertEqual((self.vault_file(vault_id).read_bytes(),
                              self.vault_file(vault_id).stat().st_mtime_ns),
                             kept)

    def test_corruption_is_contained_and_named(self):
        self.seed(A, B, C)
        self.vault_file(B).write_bytes(self.vault_file(B).read_bytes()[:40])
        edited = self.vault_file(C).read_bytes().replace(b'"counter":0',
                                                         b'"counter":7')
        self.vault_file(C).write_bytes(edited)
        # A signs on; B truncated and C edited refuse by name.
        self.assertEqual(self.state.transact(
            lambda p: (p["vaults"][A]["counter"], False)), 0)
        for vault_id in (B, C):
            with self.assertRaises(gp.GuardError):
                self.state.transact(
                    lambda p, v=vault_id: (p["vaults"].get(v), False))
        with self.assertRaises(gp.GuardError):
            self.state.snapshot()

    def test_hostile_files_and_ids(self):
        self.seed(A, B)
        # Oversized and deep vault files: ceiling and named refusal
        # before the work, the other vault untouched.
        with open(self.vault_file(B), "r+b") as handle:
            handle.truncate(gp.MAX_STATE_BYTES + 1)
        with self.assertRaises(gp.GuardError) as caught:
            self.state.transact(lambda p: (p["vaults"].get(B), False))
        self.assertIn("exceeds", str(caught.exception))
        self.vault_file(B).write_bytes(b"[" * 100_000 + b"]" * 100_000)
        with self.assertRaises(gp.GuardError):
            self.state.transact(lambda p: (p["vaults"].get(B), False))
        # Duplicate JSON keys never last-win in silence.
        self.vault_file(B).write_bytes(b'{"a":1,"a":2}')
        with self.assertRaises(gp.GuardError):
            self.state.transact(lambda p: (p["vaults"].get(B), False))
        # A symlink where a vault stood.
        self.vault_file(B).unlink()
        self.vault_file(B).symlink_to(self.vault_file(A))
        with self.assertRaises(gp.GuardError):
            self.state.transact(lambda p: (p["vaults"].get(B), False))
        # Caller ids are never paths and never crashes: traversal is
        # hashed inside the store, unhashable and huge are unknown
        # (the single file crashed with TypeError on a list id).
        self.assertIsNone(self.state.transact(
            lambda p: (p["vaults"].get(["x"]), False)))
        self.assertIsNone(self.state.transact(
            lambda p: (p["vaults"].get("x" * 100_000), False)))
        def plant(p):
            p["vaults"]["../../escape"] = record("e")
            return None, True
        self.state.transact(plant)
        self.assertFalse((self.root.parent / "escape").exists())
        self.assertEqual(self.state.transact(
            lambda p: (p["vaults"][A]["counter"], False)), 0)

    def test_duplicate_vault_file_refused(self):
        self.seed(A)
        plant = self.vault_file(A).with_name("f" * 64 + ".json")
        plant.write_bytes(self.vault_file(A).read_bytes())
        with self.assertRaises(gp.GuardError):
            self.state.snapshot()

    def test_crash_mid_act_is_whole_or_not_at_all(self):
        self.seed(A)
        real_apply = self.state._apply
        self.state._apply = lambda *a: (_ for _ in ()).throw(
            OSError("crash after journal"))
        with self.assertRaises(OSError):
            self.state.transact(corpus()[3])    # bundle A + decision
        self.state._apply = real_apply
        restarted = gp._State(self.path, 1)      # journal re-applied
        snap = restarted.snapshot()
        self.assertEqual(snap["vaults"][A]["bundle_content_digest"], "c1")
        self.assertIn("1" * 64, snap["decisions"])
        self.assertEqual(snap["generation"], 2)
        # Crash after applying, before the manifest: same whole act.
        real_manifest = restarted._write_manifest
        calls = []
        def flaky(generation, head, counts):
            calls.append(generation)
            if len(calls) == 1:
                raise OSError("crash before manifest")
            real_manifest(generation, head, counts)
        restarted._write_manifest = flaky
        with self.assertRaises(OSError):
            restarted.transact(lambda p: _refuse(p, "boom"))
        again = gp._State(self.path, 1)
        self.assertEqual(again.snapshot()["generation"], 3)
        self.assertEqual(again.snapshot()["refusals"][-1]["reason"], "boom")

    def test_conflicting_commit_never_poisons_the_journal(self):
        self.seed(A, B)
        self.state.transact(corpus()[3])
        def steal(p):    # an act that skipped its own check
            p["vaults"][B]["bundle_content_digest"] = "c1"
            return None, True
        with self.assertRaises(gp.GuardError):
            self.state.transact(steal)
        self.assertIsNone(gp._State(self.path, 1).snapshot()
                          ["vaults"][B]["bundle_content_digest"])

    def test_refusal_volume_never_prices_signing(self):
        self.seed(A)
        for _ in range(30):
            self.state.transact(lambda p: _refuse(p, "noise"))
        ledger = (self.root / "guard-1.json.store" / "refusals"
                  / "ledger.json")
        self.assertTrue(ledger.exists())   # 30 refusals, one file
        ledger.write_bytes(b"corrupt")   # signing never reads it
        self.assertEqual(self.state.transact(
            lambda p: (p["vaults"][A]["counter"], False)), 0)
        with self.assertRaises(gp.GuardError):
            self.state.snapshot()         # the reader of all names it


def v1_bytes(payload, generation=7):
    body = {"format": "satd-guard-state", "version": 1, "guard_id": 1,
            "generation": generation, "payload": payload}
    return gp._canonical({**body, "sha256": hashlib.sha256(
        gp._canonical(body)).hexdigest()})


class Migration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.payload = {
            "vaults": {A: record(A, bundle_content_digest="c1",
                                 funding={"txid": "t1", "vout": 0},
                                 escrow={"legs": {"holder":
                                                  {"nullifiers": ["n1"]}}}),
                       B: record(B)},
            "decisions": {"1" * 64: {"act": "bundle", "at": 1}},
            "refusals": [{"act": "x", "at": 1, "reason": "old",
                          "detail": ""}]}

    def tearDown(self):
        self._tmp.cleanup()

    def test_migration_without_loss_and_generation_continues(self):
        self.path.write_bytes(v1_bytes(self.payload))
        state = gp._State(self.path, 1)
        self.assertEqual(logical(self, state.snapshot()),
                         {"generation": 7, **self.payload})
        # The migrated claims still bind: content, outpoint, nonce,
        # and the burned decision.
        def probe(p):
            return (p.index_owner("bundle", "c1"),
                    p.index_owner("funding", "t1:0"),
                    p.index_owner("nullifier", "n1"),
                    "1" * 64 in p["decisions"]), False
        self.assertEqual(state.transact(probe), (A, A, A, True))
        state.transact(lambda p: _refuse(p, "new"))
        snap = gp._State(self.path, 1).snapshot()
        self.assertEqual(snap["generation"], 8)
        self.assertEqual([r["reason"] for r in snap["refusals"]],
                         ["old", "new"])

    def test_interrupted_migration_finished_or_named(self):
        original = v1_bytes(self.payload)
        self.path.write_bytes(original)
        gp._State(self.path, 1)
        self.path.write_bytes(original)   # crash before the manifest
        self.assertEqual(gp._State(self.path, 1).snapshot()["generation"], 7)
        # A store beside a v1 it did not migrate: named, v1 intact.
        other = v1_bytes({**self.payload, "refusals": []})
        self.path.write_bytes(other)
        with self.assertRaises(gp.GuardError) as caught:
            gp._State(self.path, 1)
        self.assertIn("intact", str(caught.exception))
        self.assertEqual(self.path.read_bytes(), other)

    def test_conflicting_v1_not_migrated(self):
        payload = copy.deepcopy(self.payload)
        payload["vaults"][B]["bundle_content_digest"] = "c1"
        original = v1_bytes(payload)
        self.path.write_bytes(original)
        with self.assertRaises(gp.GuardError):
            gp._State(self.path, 1)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse((self.root / "guard-1.json.store").exists())


if __name__ == "__main__":
    unittest.main()

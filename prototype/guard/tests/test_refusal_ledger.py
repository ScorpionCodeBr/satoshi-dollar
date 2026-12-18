"""Bounded refusal ledger, compaction, and the manifest's pins.

Before: one segment file per refusing act, 340 bytes and one inode
per refusal forever (SPEED.md), so a flood's endgame was a full
disk; deletion or rollback of a whole file was invisible; and two
vaults claiming one bundle in a single act reached the journal and
refused in apply, leaving a journal every later open re-refused.
The oracle below recomputes the ledger's account from the original
refusal list and the declared ceilings, not from the store.
No wall-clock assertions.
"""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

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


def refusal(i, reason="unknown_vault", act="buffered_setup_terms",
            detail="never approved that vault"):
    return {"act": act, "at": 1_700_000_000 + i, "reason": reason,
            "detail": detail}


def oracle(refusals):
    """The declared policy, recomputed: 256 keys, first 4 + last 4."""
    buckets, overflow = {}, []
    for seq, entry in enumerate(refusals):
        key = (entry["act"], entry["reason"])
        if key not in buckets and len(buckets) < 256:
            buckets[key] = []
        (buckets.get(key) if key in buckets else overflow).append(
            (seq, entry))
    def kept(entries):
        return entries if len(entries) <= 8 else entries[:4] + entries[-4:]
    exact = [e for _, e in sorted(
        [x for entries in list(buckets.values()) + [overflow]
         for x in kept(entries)])]
    return {"total": len(refusals), "exact": exact,
            "counts": {k: len(v) for k, v in buckets.items()},
            "overflow": len(overflow)}


class _Store(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.store = self.root / "guard-1.json.store"
        self.state = gp._State(self.path, 1)

    def tearDown(self):
        self._tmp.cleanup()

    def seed(self):
        def work(p):
            p["vaults"][A] = record(A, bundle_content_digest="c1")
            p["decisions"]["1" * 64] = {"act": "bundle", "at": 1}
            return None, True
        self.state.transact(work)

    def refuse(self, *entries):
        def work(p):
            for entry in entries:
                p["refusals"].append(entry)
            return None, True
        self.state.transact(work)


class Ledger(_Store):
    def test_flood_changes_counters_never_the_store(self):
        self.seed()
        entries = [refusal(i) for i in range(400)]
        for entry in entries:            # one act each, as a flood is
            self.refuse(entry)
        files = sorted(os.listdir(self.store / "refusals"))
        self.assertEqual(files, ["ledger.json"])
        self.assertLess((self.store / "refusals" / "ledger.json")
                        .stat().st_size, 8_000)
        snap = self.state.snapshot()
        want = oracle(entries)
        self.assertEqual(snap["refusals"], want["exact"])
        self.assertEqual([r["at"] for r in snap["refusals"]],
                         [1_700_000_000 + i
                          for i in (0, 1, 2, 3, 396, 397, 398, 399)])
        summary = snap["refusal_summary"]
        self.assertEqual((summary["total"], summary["buckets"][0]["count"],
                          summary["buckets"][0]["exact_retained"]),
                         (400, 400, 8))
        # The decision, the claim and signing survive the flood.
        self.assertIn("1" * 64, snap["decisions"])
        self.assertEqual(self.state.transact(lambda p: (
            (p.index_owner("bundle", "c1"),
             "1" * 64 in p["decisions"]), False)), (A, True))
        def act(p):
            p["vaults"][A]["counter"] = 5
            return None, True
        self.state.transact(act)

    def test_one_reason_cannot_evict_another_and_keys_are_capped(self):
        self.refuse(refusal(0, reason="replay_refused", detail="d" * 64))
        for i in range(60):
            self.refuse(refusal(i))
        snap = self.state.snapshot()
        self.assertIn("replay_refused",
                      [r["reason"] for r in snap["refusals"]])
        entries = [refusal(i, reason=f"reason_{i}") for i in range(300)]
        for entry in entries:
            self.refuse(entry)
        summary = self.state.snapshot()["refusal_summary"]
        self.assertEqual(len(summary["buckets"]), gp.MAX_REFUSAL_KEYS)
        self.assertIsNotNone(summary["overflow"])
        self.assertEqual(summary["total"], 361)
        self.assertEqual(sum(b["count"] for b in summary["buckets"])
                         + summary["overflow"]["count"], 361)
        self.assertLessEqual(
            len(self.state.snapshot()["refusals"]),
            (gp.MAX_REFUSAL_KEYS + 1) * gp.REFUSAL_EXACT_PER_KEY)

    def test_hostile_refusal_shapes_are_bounded_not_crashes(self):
        self.refuse({"act": "x" * 10_000, "at": 10 ** 5000,
                     "reason": ["not", "text"], "detail": "y" * 1_000_000},
                    {"act": "a", "at": True, "reason": "r",
                     "detail": {"nested": 1}}, "not even a dict")
        snap = self.state.snapshot()
        self.assertEqual(snap["refusal_summary"]["total"], 3)
        for entry in snap["refusals"]:
            self.assertLessEqual(len(entry["detail"]),
                                 gp.MAX_REFUSAL_DETAIL_CHARS + 90)
            self.assertLessEqual(len(entry["act"]), 64)
        self.assertIn("sha256=", snap["refusals"][0]["detail"])
        self.assertLess((self.store / "refusals" / "ledger.json")
                        .stat().st_size, 4_000)

    def test_corrupt_ledger_stops_bookkeeping_never_signing(self):
        self.seed()
        self.refuse(refusal(0))
        (self.store / "refusals" / "ledger.json").write_bytes(b"corrupt")
        def sign(p):
            p["vaults"][A]["counter"] = 9
            p["decisions"]["2" * 64] = {"act": "x", "at": 1}
            return None, True
        self.state.transact(sign)        # no refusal, ledger unread
        with self.assertRaises(gp.GuardError):
            self.refuse(refusal(1))
        with self.assertRaises(gp.GuardError):
            self.state.snapshot()

    def test_two_vaults_one_claim_one_act_never_poisons_the_journal(self):
        # Reproduced before the fix: commit refused in apply, the
        # journal stayed, and every later open refused the same act.
        def steal(p):
            for v in (A, B):
                p["vaults"][v] = record(v, bundle_content_digest="c1")
            return None, True
        with self.assertRaises(gp.GuardError):
            self.state.transact(steal)
        self.assertFalse((self.store / "journal.json").exists())
        self.assertEqual(gp._State(self.path, 1).snapshot()["vaults"], {})

    def test_head_chains_every_act_and_is_deterministic(self):
        heads = []
        for state in (self.state, None):
            if state is None:
                state = gp._State(self.root / "other.json", 1)
            state.transact(lambda p: (p["vaults"].__setitem__(
                A, record(A)), (None, True))[1])
            state.transact(lambda p: (p["refusals"].append(refusal(0)),
                                      (None, True))[1])
            heads.append(state.snapshot()["head"])
        self.assertEqual(heads[0], heads[1])
        self.refuse(refusal(1))
        self.assertNotEqual(self.state.snapshot()["head"], heads[0])


class LegacyAndCompaction(_Store):
    def make_legacy(self, entries, generation=80):
        """A pre-ledger store: v2 manifest, one segment per act."""
        self.seed()
        for i, entry in enumerate(entries):
            gen = 10 + i
            body = {"format": "satd-guard-refusals", "version": 2,
                    "guard_id": 1, "generation": gen, "refusals": [entry]}
            (self.store / "refusals" / f"{gen:020d}.json").write_bytes(
                gp._canonical({**body, "sha256": hashlib.sha256(
                    gp._canonical(body)).hexdigest()}))
        body = {"format": "satd-guard-state", "version": 2,
                "guard_id": 1, "generation": generation}
        self.path.write_bytes(gp._canonical({**body, "sha256":
            hashlib.sha256(gp._canonical(body)).hexdigest()}))
        return gp._State(self.path, 1)

    def security_files(self):
        return {str(f.relative_to(self.store)): f.read_bytes()
                for sub in ("vaults", "decisions", "index")
                for f in (self.store / sub).iterdir()}

    def test_compaction_equivalence_against_the_oracle(self):
        entries = ([refusal(i) for i in range(50)]
                   + [refusal(100 + i, reason="replay_refused")
                      for i in range(3)]
                   + [refusal(200, reason="fee_out_of_policy")])
        state = self.make_legacy(entries)
        (self.store / "vaults" / ".x.json.tmp.123").write_bytes(b"crash")
        before_files = {k: v for k, v in self.security_files().items()
                        if ".tmp." not in k}
        before = state.snapshot()
        report = state.compact()
        after = gp._State(self.path, 1).snapshot()
        want = oracle(entries)
        self.assertEqual(after["refusals"], want["exact"])
        self.assertEqual(after["refusal_summary"]["total"], want["total"])
        self.assertEqual({(b["act"], b["reason"]): b["count"]
                          for b in after["refusal_summary"]["buckets"]},
                         want["counts"])
        self.assertEqual(before, after)   # logical state identical
        self.assertEqual(self.security_files(), before_files)
        self.assertEqual((report["segments_absorbed"],
                          report["temporaries_removed"],
                          report["generation"]), (54, 1, 80))
        self.assertLess(report["bytes_after"], report["bytes_before"])
        self.assertEqual(sorted(os.listdir(self.store / "refusals")),
                         ["ledger.json"])
        again = state.compact()           # idempotent
        self.assertEqual((again["segments_absorbed"],
                          again["temporaries_removed"]), (0, 0))
        self.assertEqual(state.snapshot(), after)

    def test_crash_mid_compaction_is_old_or_new_never_twice(self):
        # Compaction moves through the journal since per-file pins:
        # a crash after the ledger or inside the deletions is
        # finished whole by the next open, never met as a mixture
        # and never counted twice.
        entries = [refusal(i) for i in range(30)]
        for crash in ("after_ledger", "mid_deletion"):
            with self.subTest(crash=crash):
                self.tearDown()
                self.setUp()
                state = self.make_legacy(entries)
                real = state._remove_absorbed_segments
                def broken(root, through, crash=crash):
                    if crash == "mid_deletion":
                        names = state._segments(root)
                        for _, name in names[:len(names) // 2]:
                            os.unlink(root / "refusals" / name)
                    raise OSError(f"crash {crash}")
                state._remove_absorbed_segments = broken
                with self.assertRaises(OSError):
                    state.compact()
                state._remove_absorbed_segments = real
                snap = gp._State(self.path, 1).snapshot()
                self.assertEqual(snap["refusal_summary"]["total"], 30)
                self.assertEqual(snap["refusals"], oracle(entries)["exact"])
                self.assertEqual(sorted(os.listdir(self.store / "refusals")),
                                 ["ledger.json"])

    def test_first_refusal_absorbs_legacy_and_past_segment_is_named(self):
        state = self.make_legacy([refusal(i) for i in range(5)])
        self.state = state
        self.refuse(refusal(99, reason="new_reason"))
        self.assertEqual(sorted(os.listdir(self.store / "refusals")),
                         ["ledger.json"])
        self.assertEqual(state.snapshot()["refusal_summary"]["total"], 6)
        body = {"format": "satd-guard-refusals", "version": 2,
                "guard_id": 1, "generation": 500,
                "refusals": [refusal(1)]}
        (self.store / "refusals" / f"{500:020d}.json").write_bytes(
            gp._canonical({**body, "sha256": hashlib.sha256(
                gp._canonical(body)).hexdigest()}))
        with self.assertRaises(gp.GuardError) as caught:
            state.snapshot()
        # Unpinned now, before it is even a segment: the pins name
        # the plant first.
        self.assertIn("unpinned", str(caught.exception))

    def test_v2_journal_replayed_then_upgraded(self):
        state = self.make_legacy([refusal(0)], generation=20)
        journal = {"format": "satd-guard-journal", "version": 2,
                   "guard_id": 1, "generation": 21, "vaults": {},
                   "decisions": {"9" * 64: {"act": "x", "at": 1}},
                   "refusals": [refusal(1)], "index": []}
        # The manifest _open upgraded is v3 now; put the v2 pair back
        # as the crash left it.
        body = {"format": "satd-guard-state", "version": 2,
                "guard_id": 1, "generation": 20}
        self.path.write_bytes(gp._canonical({**body, "sha256":
            hashlib.sha256(gp._canonical(body)).hexdigest()}))
        (self.store / "journal.json").write_bytes(gp._canonical(
            {**journal, "sha256": hashlib.sha256(
                gp._canonical(journal)).hexdigest()}))
        snap = gp._State(self.path, 1).snapshot()
        self.assertEqual(snap["generation"], 21)
        self.assertIn("9" * 64, snap["decisions"])
        self.assertEqual(snap["refusal_summary"]["total"], 2)


class Audit(_Store):
    def test_deletion_planting_and_manifest_rollback_are_named(self):
        self.seed()
        decision = next((self.store / "decisions").iterdir())
        kept = decision.read_bytes()
        decision.unlink()
        for read in (self.state.snapshot, self.state.compact):
            with self.assertRaises(gp.GuardError) as caught:
                read()
            self.assertIn("deleted or planted", str(caught.exception))
        decision.write_bytes(kept)
        old_manifest = self.path.read_bytes()
        self.state.transact(lambda p: (p["vaults"].__setitem__(
            B, record(B)), (None, True))[1])
        self.path.write_bytes(old_manifest)   # manifest rolled back
        with self.assertRaises(gp.GuardError):
            self.state.snapshot()

    def test_same_count_record_rollback_meets_its_markers(self):
        # Vault file rolled back to before its bundle claim: counts
        # still match, the marker no record claims does not.
        self.state.transact(lambda p: (p["vaults"].__setitem__(
            A, record(A)), (None, True))[1])
        vault = self.store / "vaults" / gp._store_name("vault", A)
        early = vault.read_bytes()
        def bundle(p):
            p["vaults"][A]["bundle_content_digest"] = "c1"
            return None, True
        self.state.transact(bundle)
        vault.write_bytes(early)
        with self.assertRaises(gp.GuardError) as caught:
            self.state.compact()
        # The pin names it before the markers can: same-count
        # rollback is a file that does not meet its pin.
        self.assertIn("does not meet its pin", str(caught.exception))
        # And compaction repaired nothing in silence.
        self.assertEqual(vault.read_bytes(), early)

    def test_compact_empty_and_fresh(self):
        report = self.state.compact()
        self.assertEqual((report["vaults"], report["refusals_total"],
                          report["segments_absorbed"]), (0, 0, 0))
        self.seed()
        self.refuse(refusal(0))
        report = self.state.compact()
        self.assertEqual((report["vaults"], report["decisions"],
                          report["index"], report["refusals_total"]),
                         (1, 1, 1, 1))


if __name__ == "__main__":
    unittest.main()

"""Combined coverage tests, with oracles independent of the producer.

Independence, concretely: counts are checked against ``math.comb``
and against the constants parsed out of the Rust sources; tolerance
is checked by enumerating every failure set and asking whether a
live grid exists (not by re-running the producer's combinations and
comparing it to itself); price mapping is checked against the Rust
test vectors quoted in ``guarded.rs`` plus a brute-force nearest
search written differently here; the bundle verifier is attacked
with each defect class the gap list cares about.
"""

from __future__ import annotations

import hashlib
import re
import sys
import unittest
from itertools import combinations
from math import comb
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))
sys.path.insert(0, str(_HERE.parent.parent / "frost"))

import combined_coverage as cc  # noqa: E402
import subset_coverage  # noqa: E402  (the earlier, separate proof)


def rust_const(name, *files):
    root = _HERE.parent.parent / "satd-vault" / "src"
    for filename in files:
        match = re.search(rf"pub const {name}: \w+ = ([\d_]+)",
                          (root / filename).read_text())
        if match:
            return int(match.group(1).replace("_", ""))
    raise AssertionError(f"{name} not found in {files}")


def synthetic_bundle():
    entries = []
    for subset, index in cc.expected_entries():
        seed = f"{subset}:{index}".encode()
        entries.append(cc.BundleEntry(
            subset, index,
            b"\x02" + hashlib.sha256(b"p" + seed).digest(),
            (1, 2, 3, 4, 5),
            tuple(hashlib.sha512(b"s" + seed + bytes([g])).digest() + b"\x00"
                  for g in range(1, 6))))
    return entries


class GridParity(unittest.TestCase):
    def test_constants_match_rust(self):
        self.assertEqual(cc.RANGE_MIN_BPS, rust_const("RANGE_MIN_BPS", "terms.rs"))
        self.assertEqual(cc.CET_STEP_BPS, rust_const("CET_STEP_BPS", "cet.rs"))
        self.assertEqual(cc.CET_COUNT, rust_const("CET_COUNT", "cet.rs"))
        self.assertEqual(cc.RANGE_V2_MAX_BPS, rust_const("RANGE_V2_MAX_BPS", "guarded.rs"))
        self.assertEqual(cc.UPPER_STEP_BPS, rust_const("UPPER_STEP_BPS", "guarded.rs"))
        self.assertEqual(cc.OUTCOME_V2_COUNT, rust_const("OUTCOME_V2_COUNT", "guarded.rs"))
        self.assertEqual(cc.GUARD_COUNT, rust_const("GUARD_COUNT", "guarded.rs"))

    def test_grid_shape(self):
        grid = cc.grid_bps()
        self.assertEqual(len(grid), 601)
        self.assertEqual((grid[0], grid[300], grid[-1]), (5000, 20000, 80000))
        self.assertTrue(all(b > a for a, b in zip(grid, grid[1:])))
        self.assertEqual(len(cc.outcomes()), cc.OUTCOME_V2_COUNT)
        self.assertEqual(cc.outcomes()[0].kind, "tail_low")
        self.assertEqual(cc.outcomes()[-1].kind, "tail_high")
        # The tails pay the grid ends: 603 outcomes, 601 transactions.
        self.assertEqual(cc.outcomes()[0].price_bps, grid[0])
        self.assertEqual(cc.outcomes()[-1].price_bps, grid[-1])

    def test_price_mapping_rust_vectors(self):
        # guarded.rs tests, P0 = $90,000: 0.40x tail-low, 1 cent
        # tail-low, 2.5x grid 25000 bps, 10x tail-high.
        p0 = 9_000_000
        self.assertEqual(cc.outcome_for_price(p0, 3_600_000).kind, "tail_low")
        self.assertEqual(cc.outcome_for_price(p0, 1).kind, "tail_low")
        mid = cc.outcome_for_price(p0, 22_500_000)
        self.assertEqual((mid.kind, mid.price_bps), ("grid", 25_000))
        high = cc.outcome_for_price(p0, 90_000_000)
        self.assertEqual((high.kind, high.price_bps), ("tail_high", 80_000))
        with self.assertRaises(cc.CoverageBundleError):
            cc.outcome_for_price(p0, 0)

    def test_price_mapping_brute_force(self):
        # Independent oracle: for sampled prices, no grid step is
        # strictly nearer than the chosen one, and tails are exact.
        p0 = 9_000_000
        for p1 in range(1, 100_000_001, 999_983):
            outcome = cc.outcome_for_price(p0, p1)
            if p1 * 10_000 < p0 * 5_000:
                self.assertEqual(outcome.kind, "tail_low")
            elif p1 * 10_000 > p0 * 80_000:
                self.assertEqual(outcome.kind, "tail_high")
            else:
                chosen = abs(p1 * 10_000 - p0 * outcome.price_bps)
                self.assertEqual(
                    chosen,
                    min(abs(p1 * 10_000 - p0 * b) for b in cc.grid_bps()))

    def test_midpoint_tie_to_even(self):
        # P0 chosen so a midpoint is an exact integer cent: steps
        # 5000/5050 bps of 10,000,000 are 5,000,000/5,050,000.
        outcome = cc.outcome_for_price(10_000_000, 5_025_000)
        self.assertEqual(outcome.price_bps, 5000)  # grid index 0, even


class CoverageProof(unittest.TestCase):
    def test_counts_against_comb(self):
        self.assertEqual(len(cc.signer_subsets()), comb(7, 5))
        self.assertEqual(len(cc.expected_entries()), comb(7, 5) * 603)
        self.assertEqual(len(set(cc.expected_entries())), comb(7, 5) * 603)

    def test_every_failure_set_up_to_two_has_a_live_grid(self):
        subsets = [set(s) for s in cc.signer_subsets()]
        for size in (0, 1, 2):
            for failed in combinations(range(1, 8), size):
                self.assertTrue(
                    any(s.isdisjoint(failed) for s in subsets),
                    f"failure set {failed} strands the vault")
        # Three failures: four live operators cannot make 5-of-7.
        for failed in combinations(range(1, 8), 3):
            self.assertFalse(any(s.isdisjoint(failed) for s in subsets))

    def test_agrees_with_earlier_subset_proof(self):
        self.assertEqual(set(cc.signer_subsets()),
                         set(subset_coverage.full_coverage(7, 5)))
        self.assertTrue(subset_coverage.tolerates(
            cc.signer_subsets(), 7, 5, 2))
        # Dropping any single subset breaks two-failure tolerance:
        # full coverage is necessary, not generous.
        for dropped in cc.signer_subsets():
            rest = [s for s in cc.signer_subsets() if s != dropped]
            self.assertIsNotNone(
                subset_coverage.counterexample(rest, 7, 5, 2))

    def test_every_price_and_failure_pair_is_covered(self):
        # The combined claim in one loop: for each maximal failure
        # set and each of the 603 outcomes, the bundle set contains
        # a live grid's entry for that outcome.
        entries = set(cc.expected_entries())
        for failed in combinations(range(1, 8), 2):
            live = tuple(op for op in range(1, 8) if op not in failed)
            for outcome in cc.outcomes():
                self.assertIn((live, outcome.index), entries)


class OutcomeMessage(unittest.TestCase):
    def setUp(self):
        self.vault = hashlib.sha256(b"vault").digest()
        self.set_id = hashlib.sha256(b"set").digest()

    def message(self, subset=(1, 2, 3, 4, 5), index=0, **kw):
        return cc.outcome_message_v3(
            vault_id=kw.get("vault_id", self.vault),
            set_id=kw.get("set_id", self.set_id),
            subset=subset, outcome=cc.outcomes()[index])

    def test_subset_is_bound(self):
        # The Rust v2 message does not separate these; v3 must.
        self.assertNotEqual(self.message((1, 2, 3, 4, 5)),
                            self.message((1, 2, 3, 4, 6)))

    def test_everything_else_is_bound(self):
        base = self.message()
        self.assertNotEqual(base, self.message(index=1))
        self.assertNotEqual(base, self.message(
            vault_id=hashlib.sha256(b"other").digest()))
        self.assertNotEqual(base, self.message(
            set_id=hashlib.sha256(b"other").digest()))
        # Tail-low vs the grid step paying the same split: same bps,
        # different message, so one attestation cannot be both.
        self.assertNotEqual(self.message(index=0), self.message(index=1))
        self.assertNotEqual(self.message(index=601), self.message(index=602))

    def test_all_messages_distinct(self):
        messages = {cc.outcome_message_v3(
                        vault_id=self.vault, set_id=self.set_id,
                        subset=subset, outcome=cc.outcomes()[index])
                    for subset, index in cc.expected_entries()}
        self.assertEqual(len(messages), comb(7, 5) * 603)

    def test_refusals(self):
        for bad in ((1, 2, 3, 4), (1, 2, 3, 4, 4), (1, 2, 3, 4, 8),
                    (1, 2, 3, 4, 5, 6)):
            with self.assertRaises(cc.CoverageBundleError):
                self.message(bad)
        with self.assertRaises(cc.CoverageBundleError):
            cc.outcome_message_v3(vault_id=self.vault, set_id=self.set_id,
                                  subset=(1, 2, 3, 4, 5),
                                  outcome=cc.Outcome(603, "grid", 80200))


class BundleAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = synthetic_bundle()

    def test_whole_bundle_accepted(self):
        summary = cc.verify_bundle(self.bundle)
        self.assertEqual(summary["entries"], comb(7, 5) * 603)
        self.assertEqual(summary["subsets"], 21)
        self.assertEqual(summary["outcomes"], 603)
        self.assertEqual(summary["guard_signatures"], comb(7, 5) * 603 * 5)
        self.assertEqual(summary["raw_bytes"],
                         comb(7, 5) * 603 * (33 + 5 * 65))

    def refused(self, entries, fragment):
        with self.assertRaises(cc.CoverageBundleError) as caught:
            cc.verify_bundle(entries)
        self.assertIn(fragment, str(caught.exception))

    def test_missing_subset(self):
        dropped = cc.signer_subsets()[-1]
        self.refused([e for e in self.bundle if e.subset != dropped],
                     "missing")

    def test_missing_tail(self):
        for tail in (0, 602):
            self.refused([e for e in self.bundle
                          if not (e.outcome_index == tail
                                  and e.subset == cc.signer_subsets()[0])],
                         "missing")

    def test_duplicate(self):
        self.refused(self.bundle + [self.bundle[0]], "duplicate")

    def test_outcome_off_grid(self):
        entry = self.bundle[0]
        bad = cc.BundleEntry(entry.subset, 603,
                             b"\x03" + hashlib.sha256(b"x").digest(),
                             entry.guard_ids, entry.guard_signatures)
        self.refused(self.bundle[1:] + [bad], "off the committed set")

    def test_stress_subset_is_not_a_cet_grid(self):
        entry = self.bundle[0]
        bad = cc.BundleEntry((1, 2, 3, 4, 5, 6), entry.outcome_index,
                             b"\x03" + hashlib.sha256(b"y").digest(),
                             entry.guard_ids, entry.guard_signatures)
        self.refused(self.bundle[1:] + [bad], "off the committed set")

    def test_reused_adaptor_point(self):
        first, second = self.bundle[0], self.bundle[1]
        bad = cc.BundleEntry(second.subset, second.outcome_index,
                             first.adaptor_point, second.guard_ids,
                             second.guard_signatures)
        self.refused([first, bad] + self.bundle[2:], "reused")

    def test_guard_defects(self):
        entry = self.bundle[0]
        for guards, sigs in (((1, 2, 3, 4), entry.guard_signatures[:4]),
                             ((1, 2, 3, 4, 4), entry.guard_signatures),
                             ((1, 2, 3, 4, 5), entry.guard_signatures[:4]),
                             ((1, 2, 3, 4, 5),
                              entry.guard_signatures[:4] + (b"short",))):
            bad = cc.BundleEntry(entry.subset, entry.outcome_index,
                                 entry.adaptor_point, guards, sigs)
            with self.assertRaises(cc.CoverageBundleError):
                cc.verify_bundle([bad] + self.bundle[1:])
        # A different (valid) guard set mid-bundle is refused too.
        other = self.bundle[1]
        bad = cc.BundleEntry(other.subset, other.outcome_index,
                             other.adaptor_point, (3, 4, 5, 6, 7),
                             other.guard_signatures)
        self.refused([self.bundle[0], bad] + self.bundle[2:], "fixed")


class CouncilNumbers(unittest.TestCase):
    def test_table(self):
        plans = {p.name.split(":")[0]: p for p in cc.alternatives()}
        chosen = cc.alternatives()[0]
        naive = cc.alternatives()[1]
        self.assertEqual(chosen.adaptor_points, comb(7, 5) * 603)
        self.assertEqual(chosen.guard_signatures, comb(7, 5) * 603 * 5)
        self.assertEqual(chosen.distinct_cet_transactions, 601)
        self.assertEqual(naive.grids, comb(7, 5) + comb(7, 6))
        self.assertLess(chosen.raw_bytes, naive.raw_bytes)
        # Every plan settles the same 601 transactions: subsets
        # multiply off-chain objects, never L1 shapes or weights.
        self.assertTrue(all(p.distinct_cet_transactions == 601
                            for p in cc.alternatives()))
        # Digit decomposition cannot touch the signature term.
        digit = [p for p in cc.alternatives()
                 if p.name.startswith("digit")][0]
        self.assertEqual(digit.guard_signatures, chosen.guard_signatures)
        self.assertLess(digit.nonce_commitment_pairs,
                        chosen.nonce_commitment_pairs)
        self.assertEqual(plans["one-failure normal cover, 5 guards/point"].grids, 4)


if __name__ == "__main__":
    unittest.main()

"""Book liquidity and the fourth present source, independently checked.

Pinned numbers are the committed snapshots measured on collection;
if a snapshot changes they must be re-measured, never nudged. The
independent checks walk the raw JSON in Fractions (not the module's
Decimals) and re-derive the median/discard sample rule from the spec
text instead of importing the oracle, so a circular error in either
route has somewhere to show.
"""
import json
import shutil
import statistics
import sys
import tempfile
import unittest
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2]))
import liquidity_book_backtest as lb  # noqa: E402
import simulate  # noqa: E402
import twap_backtest as tb  # noqa: E402

RUN = lb.run_all()


def _book(bids, asks, cap=None):
    return lb.validate_book("X", {"bids": bids, "asks": asks,
                                  "request_cap_levels": cap,
                                  "quote": "USD"})


class DeclaredSizesAndBooks(unittest.TestCase):
    def test_sizes_anchor_to_the_engines_mint(self):
        self.assertEqual(lb.MINT, simulate.MINT)
        self.assertEqual(lb.NOTIONALS,
                         (10_000, 20_000, 100_000, 1_000_000, 10_000_000))

    def test_pinned_costs_at_the_collection_instant(self):
        # (sell bps, buy bps) against each book's own mid, fees out.
        pinned = {
            "A": {10_000: (1.22, 0.0), 1_000_000: (4.47, 1.93),
                  10_000_000: (22.42, 23.73)},
            "B": {10_000: (0.26, 1.88), 1_000_000: (5.02, 5.90),
                  10_000_000: (99.84, 111.65)},
            "C": {10_000: (3.08, 1.62), 1_000_000: (6.62, 7.61),
                  10_000_000: (73.99, 58.72)},
            "D": {10_000: (0.89, 0.47), 1_000_000: (4.35, 6.63),
                  10_000_000: (1498.45, 7661.22)},
        }
        for label, sizes in pinned.items():
            for notional, (sell, buy) in sizes.items():
                row = RUN["measured"][label]["sizes"][notional]
                self.assertEqual(
                    (round(float(row["sell"]["cost_bps"]), 2),
                     round(float(row["buy"]["cost_bps"]), 2)),
                    (sell, buy), (label, notional))

    def test_capped_depth_is_a_lower_bound_not_a_total(self):
        a = RUN["measured"]["A"]["depth"]
        self.assertFalse(a[50]["bids_lower_bound"])
        self.assertTrue(a[100]["bids_lower_bound"])
        self.assertTrue(a[100]["asks_lower_bound"])
        self.assertEqual(a[100]["bids_usd"], a[200]["bids_usd"])
        self.assertFalse(any(d["bids_lower_bound"]
                             for d in RUN["measured"]["B"]["depth"]
                             .values()))

    def test_fraction_walk_of_the_raw_json_agrees(self):
        raw = json.loads((lb.DATA / "order_books_snapshot.json")
                         .read_text())
        for label, book in raw.items():
            mid = (Fraction(book["bids"][0][0])
                   + Fraction(book["asks"][0][0])) / 2
            for notional in lb.NOTIONALS:
                quantity = Fraction(notional) / mid
                for direction, side in (("sell", "bids"),
                                        ("buy", "asks")):
                    left, paid = quantity, Fraction(0)
                    for price, qty in book[side]:
                        take = min(left, Fraction(qty))
                        paid += take * Fraction(price)
                        left -= take
                        if left == 0:
                            break
                    row = RUN["measured"][label]["sizes"][notional]
                    self.assertEqual(row[direction]["filled"], left == 0)
                    if left == 0:
                        self.assertAlmostEqual(
                            float(row[direction]["vwap"]),
                            float(paid / quantity), places=6)

    def test_cost_never_falls_as_size_grows(self):
        for m in RUN["measured"].values():
            for direction in ("sell", "buy"):
                costs = [m["sizes"][n][direction]["cost_bps"]
                         for n in lb.NOTIONALS
                         if m["sizes"][n][direction]["filled"]]
                self.assertEqual(costs, sorted(costs))


class HostileBooks(unittest.TestCase):
    def test_crossed_duplicate_unordered_and_dirty_text_refused(self):
        good_asks = [["101", "1"], ["102", "1"]]
        for bids in ([["101", "1"]],                    # locked
                     [["102", "1"]],                    # crossed
                     [["100", "1"], ["100", "2"]],      # duplicate
                     [["99", "1"], ["100", "1"]],       # unordered
                     [["NaN", "1"]], [["1_00", "1"]],
                     [["-100", "1"]], [["100", "0"]],
                     [["100", "Infinity"]], [[100, "1"]]):
            with self.assertRaises(ValueError, msg=bids):
                _book(bids, good_asks)

    def test_level_ceiling_refuses_before_any_walk(self):
        rows = [[str(200_000 - i), "1"]
                for i in range(lb.MAX_LEVELS_PER_SIDE + 1)]
        with self.assertRaisesRegex(ValueError, "ceiling"):
            _book(rows, [["200001", "1"]])

    def test_unfilled_capped_is_inconclusive_uncapped_is_exhausted(self):
        capped = lb.measure_book(
            _book([["100", "1"]], [["101", "1"]], cap=1),
            notionals=(1_000_000,))
        uncapped = lb.measure_book(
            _book([["100", "1"]], [["101", "1"]]),
            notionals=(1_000_000,))
        self.assertTrue(capped["sizes"][1_000_000]["sell"]
                        ["inconclusive_past_cap"])
        self.assertFalse(uncapped["sizes"][1_000_000]["sell"]
                         ["inconclusive_past_cap"])
        self.assertNotIn("vwap", uncapped["sizes"][1_000_000]["sell"])

    def test_exact_boundary_fill_and_one_satoshi_past_it(self):
        levels = [(Decimal(100), Decimal(1)), (Decimal(99), Decimal(1))]
        self.assertEqual(lb.walk(levels, Decimal(2))["vwap"],
                         Decimal("99.5"))
        self.assertIsNone(lb.walk(levels, Decimal(2)
                                  + Decimal("0.00000001")))


class FourthPresentSource(unittest.TestCase):
    def test_pinned_effect_both_directions(self):
        e = RUN["effect"]
        self.assertEqual((e["grid_minutes"], e["three_samples"],
                          e["four_samples"]), (44_701, 43_838, 44_544))
        self.assertEqual((len(e["minutes_rescued"]),
                          len(e["minutes_lost"])), (713, 7))
        self.assertEqual((e["clock_hours"], e["three_attested"],
                          e["four_attested"]), (744, 715, 733))
        self.assertEqual((len(e["hours_rescued"]),
                          len(e["hours_lost"])), (18, 0))
        self.assertEqual(round(e["price_moved_bps_median"], 2), 2.14)
        self.assertEqual(round(e["price_moved_bps_max"], 2), 21.79)
        self.assertEqual(
            (len(e["three_evidence"]["contested_close_s"]),
             len(e["four_evidence"]["contested_close_s"])), (735, 155))

    def test_sample_counts_rederived_from_the_spec_rule(self):
        # Spec 5.2 by hand: at least three present, discard over 1%
        # from the median of all present, at least three must remain.
        _, rows = tb.load_minutes()
        _, bars = lb.load_source_e()

        def samples(with_e):
            count = 0
            for t, present in rows:
                prices = dict(present)
                if with_e and t in bars:
                    prices["E"] = bars[t][0]
                if len(prices) < 3:
                    continue
                median = statistics.median(prices.values())
                kept = [v for v in prices.values()
                        if abs(v - median) / median <= 0.01]
                count += len(kept) >= 3
            return count
        self.assertEqual(samples(False), RUN["effect"]["three_samples"])
        self.assertEqual(samples(True), RUN["effect"]["four_samples"])

    def test_e_is_labelled_not_c_and_not_adopted(self):
        self.assertIn("NOT source C", RUN["e_manifest"]["notes"])
        self.assertIn("not adopted", RUN["e_manifest"]["notes"])

    def test_pinned_traded_volume_scale(self):
        v = RUN["volume"]
        self.assertEqual(v["traded_minutes"], 44_411)
        self.assertEqual(round(v["month"]["median_usd"]), 14_063)
        self.assertEqual(v["refused_hours"]["minutes"], 1_738)
        self.assertEqual(round(v["refused_hours"]["median_usd"]),
                         186_799)
        self.assertEqual(v["over_tenth_of_minute"][10_000], 37_262)
        self.assertEqual(v["over_tenth_of_minute"][10_000_000], 44_411)


class OversizeManifestRefusedBySize(unittest.TestCase):
    def _copy(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for f in lb.DATA.iterdir():
            shutil.copy(f, tmp / f.name)
        return tmp

    def test_books_manifest_over_ceiling_refused_by_size(self):
        tmp = self._copy()
        big = tmp / lb.BOOKS_MANIFEST
        with open(big, "wb") as f:
            f.seek(lb.hb.MAX_MANIFEST_BYTES + 1)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "refused by size"):
            lb.load_books(tmp)

    def test_deeply_nested_manifest_refused_by_name(self):
        # Regression 2026-12-31: 16,000-deep nesting is inside the
        # size ceiling and escaped as a raw RecursionError.
        tmp = self._copy()
        (tmp / lb.BOOKS_MANIFEST).write_text("[" * 16000 + "]" * 16000)
        with self.assertRaisesRegex(ValueError, "nesting too deep"):
            lb.load_books(tmp)

    def test_source_e_manifest_over_ceiling_refused_by_size(self):
        tmp = self._copy()
        big = tmp / lb.E_MANIFEST
        with open(big, "wb") as f:
            f.seek(lb.hb.MAX_MANIFEST_BYTES + 1)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "refused by size"):
            lb.load_source_e(tmp)

    def _e_manifest(self, tmp, **overrides):
        path = tmp / lb.E_MANIFEST
        man = json.loads(path.read_text())
        man.update(overrides)
        path.write_text(json.dumps(man))

    def test_source_e_hostile_grid_refused_by_count(self):
        # Regression 2026-12-31: the grid list was materialised from
        # the manifest span/step before any length comparison, so a
        # small file with a 16M-slot span took ~1.2 s building the
        # list it then refused. The count refusal fires first.
        tmp = self._copy()
        man = json.loads((tmp / lb.E_MANIFEST).read_text())
        self._e_manifest(
            tmp, last_open_s=man["first_open_s"] + (16_000_000 - 1) * 60)
        with self.assertRaisesRegex(ValueError, "refused by count"):
            lb.load_source_e(tmp)

    def test_source_e_zero_step_is_a_named_refusal(self):
        # Regression 2026-12-31: step_s 0 escaped as range()'s own
        # raw "arg 3 must not be zero", not this loader's refusal.
        tmp = self._copy()
        self._e_manifest(tmp, step_s=0)
        with self.assertRaisesRegex(ValueError, "positive step"):
            lb.load_source_e(tmp)


if __name__ == "__main__":
    unittest.main()

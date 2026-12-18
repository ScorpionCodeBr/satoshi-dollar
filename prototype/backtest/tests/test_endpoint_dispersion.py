#!/usr/bin/env python3
"""The endpoint-dispersion tables, locked to the code and re-derived.

Not circular where it counts: March 2020 clock hours are recomputed
here straight from the CSV with the discard rule restated, the caps
are exact fractions from the oracle's own tolerance, the shopping
ranks are brute force, and the published tables must appear in
ENDPOINT_DISPERSION.md exactly as the code prints them. No network,
no real funds.
"""
import csv
import statistics
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import endpoint_dispersion_backtest as ed  # noqa: E402


class Dispersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = ed.run_all()
        cls.doc = (HERE.parent / "ENDPOINT_DISPERSION.md").read_text()

    def test_published_tables_are_the_codes_tables(self):
        self.assertIn(ed.published_tables(self.result), self.doc)

    def test_march_clock_hours_rederived_from_the_csv(self):
        rows = {}
        with open(HERE.parent / "data" / "btc_1m_closes_2020_03.csv") as fh:
            for row in csv.DictReader(fh):
                rows[int(row["open_time_s"])] = {
                    k: float(v) for k, v in row.items()
                    if k != "open_time_s" and v != ""}

        def attests(closes):   # 3 venues, all within 1% of the median
            if len(closes) < 3:
                return False
            med = statistics.median(closes.values())
            return all(abs(v - med) / med <= 0.01
                       for v in closes.values())

        march_start, april_start = 1583020800, 1585699200
        hours = ok = stress = 0
        worst_ok_envelope = 0.0
        for end in range(march_start + 3600, april_start + 1, 3600):
            a, b = rows[end - 3660], rows[end - 60]
            common = set(a) & set(b)
            if len(common) < 2:
                continue
            hours += 1
            med = statistics.median(b[k] / a[k] for k in common)
            stress += abs(med - 1) > 0.20
            if attests(a) and attests(b):
                ok += 1
                lo = min(b.values()) / max(a.values())
                hi = max(b.values()) / min(a.values())
                worst_ok_envelope = max(worst_ok_envelope,
                                        (hi / lo - 1) * 10_000)
        mine = [r for r in self.result["clock"] if r["month"] == "2020-03"]
        self.assertEqual(hours, len(mine))
        self.assertEqual(ok, sum(r["ok"] for r in mine))
        self.assertEqual(stress, sum(
            ed.bucket_of(r) == "stress >20%" for r in mine))
        self.assertAlmostEqual(
            worst_ok_envelope,
            max(r["envelope_bps"] for r in mine if r["ok"]), places=9)

    def test_attesting_envelopes_respect_the_discard_cap(self):
        cap = float(ed.honest_spread_cap_bps())
        for key in ("clock", "rolling", "short"):
            for r in self.result[key]:
                if r["ok"]:
                    self.assertLessEqual(r["envelope_bps"], cap + 1e-6)
                    self.assertLessEqual(r["paired_spread_bps"],
                                         r["envelope_bps"] + 1e-9)

    def test_caps_are_exact_and_the_641_example_is_inside_the_safe_one(self):
        t = Fraction(1, 100)
        self.assertEqual(ed.honest_spread_cap_bps(),
                         (((1 + t) / (1 - t)) ** 2 - 1) * 10_000)
        self.assertEqual(ed.subset_median_spread_cap_bps(),
                         (((1 + t) / (1 - t)) ** 4 - 1) * 10_000)
        self.assertLess(641, ed.subset_median_spread_cap_bps())
        self.assertIn("408.12", self.doc)
        self.assertIn("832.90", self.doc)

    def test_shopping_ranks_by_quorum(self):
        self.assertEqual(ed.shopping_range(7, 5), [3, 4, 5])
        self.assertEqual(ed.shopping_range(7, 6), [3, 4])
        self.assertEqual(ed.shopping_range(7, 7), [4])

    def test_any_finite_band_is_a_byzantine_veto(self):
        # A signed boundary close of one cent against an honest ratio
        # of 0.8 spans more than every candidate band, and more than
        # any band a council could name under 100%.
        honest, byzantine = Fraction(4, 5), Fraction(1, 5_000_000)
        spread_bps = (honest / byzantine - 1) * 10_000
        for band in ed.CANDIDATE_BANDS_BPS + (10_000, 100_000):
            self.assertGreater(spread_bps, band)

    def test_stress_headline_counts(self):
        rolling = self.result["rolling_summary"]["stress >20%"]
        self.assertEqual((rolling["n"], rolling["ok"]), (35, 1))
        self.assertEqual(rolling["straddles_ok"], 0)
        clock = self.result["clock_summary"]["stress >20%"]
        self.assertEqual((clock["n"], clock["ok"]), (1, 0))
        self.assertEqual(sum(r["straddles"] and r["ok"]
                             for r in self.result["rolling"]), 0)

    def test_bucket_and_percentile_edges(self):
        self.assertEqual(ed.bucket_of({"median_ratio": 0.80}), "10-20%")
        self.assertEqual(ed.bucket_of({"median_ratio": 0.7999}),
                         "stress >20%")
        # The exact 2% edge is decided by float noise (1.02-1 and
        # 1-0.98 are both 0.020000000000000018), so the edges are
        # exercised just inside and just outside instead; no measured
        # window sits on a bucket edge to that precision.
        self.assertEqual(ed.bucket_of({"median_ratio": 1.0199}), "calm <=2%")
        self.assertEqual(ed.bucket_of({"median_ratio": 1.0201}), "2-5%")
        self.assertEqual(ed.percentile(list(range(1, 101)), .95), 95)
        self.assertEqual(ed.percentile([7], .99), 7)
        self.assertIsNone(ed.percentile([], .50))


if __name__ == "__main__":
    unittest.main()

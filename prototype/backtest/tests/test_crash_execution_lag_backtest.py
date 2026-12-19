"""Crash execution bounds and endogenous lag, independently checked.

Pinned numbers are the committed March 2020 snapshots measured; if a
snapshot changes they must be re-measured, never nudged. The
independent check re-reads the raw source E CSV as Fractions and
walks minute by minute -- no prefix sums, no binary search, none of
the module's floats -- so a circular error in either route has
somewhere to show.
"""
import csv
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import crash_execution_lag_backtest as ce  # noqa: E402

RUN = ce.run_all()


def _raw_bars():
    path = HERE.parent / "data" / RUN["e_manifest"]["file"]
    bars = {}
    with path.open() as handle:
        for row in csv.DictReader(handle):
            if row["source_e_close_usd"]:
                bars[int(row["open_time_s"])] = (
                    Fraction(row["source_e_close_usd"]),
                    Fraction(row["source_e_volume_btc"]))
    return bars


def _naive(bars, start_s, coins, participation):
    """Minute-by-minute greedy schedule in Fractions, holes and all."""
    remaining, proceeds, minute = coins, Fraction(0), start_s
    last = RUN["e_manifest"]["last_open_s"]
    while minute <= last and remaining > 0:
        close, volume = bars.get(minute, (None, Fraction(0)))
        take = min(remaining, participation * volume)
        if take:
            proceeds += take * close
            remaining -= take
        if remaining == 0:
            return {"completion_min": (minute - start_s) // 60 + 1,
                    "avg_price": proceeds / coins}
        minute += 60
    return None


class ScheduleMechanics(unittest.TestCase):
    def setUp(self):
        self.grid = ce.build_grid({0: (100.0, 10.0), 120: (90.0, 10.0)},
                                  0, 120)

    def test_holes_cost_clock_and_arrival_volume_is_never_claimed(self):
        row = ce.schedule(self.grid, 0, 2.0, 0.10)
        self.assertEqual(row["completion_min"], 3)   # missing minute runs
        self.assertAlmostEqual(row["avg_price"], 95.0)
        self.assertAlmostEqual(row["mean_lag_min"], 2.0)
        later = ce.schedule(self.grid, 60, 1.0, 0.10)
        self.assertEqual(later["completion_min"], 2)  # minute 0 is over
        self.assertAlmostEqual(later["avg_price"], 90.0)

    def test_censoring_is_named_never_filled_at_the_last_price(self):
        row = ce.schedule(self.grid, 0, 5.0, 0.10)
        self.assertFalse(row["filled"])
        self.assertAlmostEqual(row["filled_frac"], 0.4)
        self.assertIsNone(row["avg_price"])
        self.assertIsNone(row["completion_min"])

    def test_hostile_and_nonsense_inputs_are_refused_by_name(self):
        for coins, p in ((0, 0.1), (-1, 0.1), (float("inf"), 0.1),
                         (float("nan"), 0.1), (True, 0.1), (1, 0),
                         (1, 1.01), (1, float("nan"))):
            with self.assertRaises(ValueError):
                ce.schedule(self.grid, 0, coins, p)
        with self.assertRaises(ValueError):
            ce.schedule(self.grid, 30, 1.0, 0.1)       # off the boundary
        with self.assertRaises(ValueError):
            ce.build_grid({}, 0, 60 * ce.MAX_MINUTES)  # over the ceiling
        with self.assertRaises(ValueError):
            ce.build_grid({30: (100.0, 1.0)}, 0, 120)  # bar off the grid
        with self.assertRaises(ValueError):
            ce.build_grid({0: (100.0, -1.0)}, 0, 120)

    def test_ten_times_the_size_at_ten_times_the_cap_is_one_schedule(self):
        # coins/p is the whole clock, and the per-minute weights scale
        # together: $100k at 10% and $1M at 100% are the same schedule
        # minute for minute, in every start of both windows.
        for window in RUN["generic"].values():
            cells = window["cells"]
            for small in (100_000, 1_000_000):
                a, b = cells[(small, 0.10)], cells[(small * 10, 1.0)]
                for key in ("completion_median_min", "completion_p99_min",
                            "completion_max_min", "worst_start_s",
                            "slowest_start_s"):
                    self.assertEqual(a[key], b[key], (small, key))
                self.assertAlmostEqual(a["adverse_drift_bps_max"],
                                       b["adverse_drift_bps_max"],
                                       places=6)

    def test_naive_fraction_walk_of_the_raw_csv_agrees(self):
        bars = _raw_bars()
        for start, notional, p in (
                (ce.CRASH_START_S + 22 * 3600 + 41 * 60, 10_000_000, 0.10),
                (ce.CRASH_START_S + 26 * 3600 + 45 * 60, 10_000, 0.10),
                (ce.CRASH_START_S - 5 * 86_400, 1_000_000, 0.25),
                (ce.CRASH_END_S + 3 * 86_400 + 123 * 60, 100_000, 0.10)):
            arrival = bars[start - 60][0]
            want = _naive(bars, start, Fraction(notional) / arrival,
                          Fraction(str(p)))
            got = ce.schedule(RUN["grid"], start,
                              notional / float(arrival), p)
            self.assertTrue(got["filled"], (start, notional, p))
            self.assertEqual(got["completion_min"],
                             want["completion_min"], (start, notional, p))
            self.assertAlmostEqual(got["avg_price"],
                                   float(want["avg_price"]), places=6)


class CrashBound(unittest.TestCase):
    def test_pinned_crash_completion_and_drift(self):
        cells = RUN["generic"]["crash"]["cells"]
        self.assertEqual(RUN["generic"]["crash"]["skipped_no_arrival"], 2)
        # (median, p99, max minutes; median, p95, worst adverse bps)
        pinned = {
            (10_000, 0.10): (1, 14, 23, 2.2, 97.1, 479.1),
            (100_000, 0.10): (6, 50, 64, 9.3, 143.4, 479.1),
            (1_000_000, 0.10): (45, 205, 224, 64.0, 300.2, 588.4),
            (1_000_000, 1.0): (6, 50, 64, 9.3, 143.4, 479.1),
            (10_000_000, 0.10): (385, 1509, 1525, 367.6, 1015.1, 1382.7),
            (10_000_000, 0.25): (169, 666, 700, 155.2, 674.3, 1103.1),
        }
        for key, want in pinned.items():
            c = cells[key]
            self.assertEqual((c["starts"], c["censored"]), (2878, 0), key)
            self.assertEqual(
                (c["completion_median_min"], c["completion_p99_min"],
                 c["completion_max_min"],
                 round(c["adverse_drift_bps_median"], 1),
                 round(c["adverse_drift_bps_p95"], 1),
                 round(c["adverse_drift_bps_max"], 1)), want, key)

    def test_the_crash_traded_faster_than_the_rest_of_march(self):
        crash = RUN["generic"]["crash"]["cells"]
        rest = RUN["generic"]["rest_of_march"]["cells"]
        self.assertEqual(rest[(10_000, 0.10)]["starts"], 31_487)
        for notional in ce.NOTIONALS:
            # Volume arrived with the violence: the same order filled
            # sooner in the crash window, at a far worse drift tail.
            self.assertLess(crash[(notional, 0.10)]
                            ["completion_median_min"],
                            rest[(notional, 0.10)]
                            ["completion_median_min"], notional)
        self.assertGreater(crash[(1_000_000, 0.10)]
                           ["adverse_drift_bps_p95"],
                           rest[(1_000_000, 0.10)]
                           ["adverse_drift_bps_p95"])

    def test_more_participation_never_takes_longer(self):
        for window in RUN["generic"].values():
            for notional in ce.NOTIONALS:
                times = [window["cells"][(notional, p)]
                         ["completion_max_min"] for p in ce.PARTICIPATIONS]
                self.assertEqual(times, sorted(times, reverse=True),
                                 (notional, times))

    def test_the_book_is_not_identifiable_from_close_and_volume(self):
        n = RUN["non_identification"]
        self.assertEqual(n["deep"]["cost_bps_vs_close"], 0)
        self.assertAlmostEqual(float(n["hollow"]["cost_bps_vs_close"]),
                               4999.5, places=1)


class LegsAtSize(unittest.TestCase):
    def test_dependence_is_counted_not_hidden(self):
        legs = RUN["legs"]
        self.assertEqual((legs["legs"], legs["distinct_exits"],
                          legs["trigger_legs"],
                          legs["distinct_trigger_exits"]),
                         (547, 348, 207, 10))
        self.assertEqual(legs["legs_tail_unpriced"], 0)

    def test_waiting_an_hour_hurt_more_than_a_hundred_vaults(self):
        exits = RUN["legs"]["exits"]
        now_100 = exits[(0, 100, 0.10)]
        later_1 = exits[(3600, 1, 0.10)]
        self.assertEqual(now_100["completion_median_min"], 101)
        self.assertAlmostEqual(now_100["holder_frac_worst"], 0.9548,
                               places=4)
        # One vault, started an hour after the attestation: the worst
        # leg (2020-03-12 10:00 UTC) rode the plunge the immediate
        # hundred-vault schedule had mostly traded ahead of.
        self.assertAlmostEqual(later_1["holder_frac_worst"], 0.8061,
                               places=4)
        self.assertAlmostEqual(later_1["adverse_drift_bps_max"], 1922.6,
                               places=1)
        self.assertLess(later_1["holder_frac_worst"],
                        now_100["holder_frac_worst"])

    def test_a_thousand_correlated_vaults_is_where_size_bites(self):
        c = RUN["legs"]["exits"][(0, 1_000, 0.10)]
        self.assertEqual((c["filled"], c["censored"],
                          c["completion_median_min"],
                          c["completion_max_min"], c["below_095"]),
                         (502, 45, 918, 3068, 54))
        self.assertAlmostEqual(c["holder_frac_worst"], 0.9013, places=4)
        self.assertAlmostEqual(c["holder_frac_worst_instant"], 0.9980,
                               places=4)
        one = RUN["legs"]["exits"][(0, 1, 0.10)]
        self.assertEqual(one["below_095"], 0)
        self.assertEqual(one["completion_max_min"], 24)

    def test_hedge_delta_and_the_fixed_lag_reference(self):
        d = RUN["legs"]["hedge_delta"][(100, 0.10)]
        self.assertEqual((d["completion_median_min"],
                          d["completion_max_min"]), (33, 288))
        self.assertAlmostEqual(d["adverse_drift_bps_max"], 191.2, places=1)
        fixed = RUN["fixed_lags"]
        self.assertAlmostEqual(fixed[0]["worst_frac"], 0.9706, places=4)
        self.assertAlmostEqual(fixed[3600]["worst_frac"], 0.8287, places=4)
        self.assertAlmostEqual(fixed[86_400]["worst_frac"], 0.5272, places=4)
        basis = RUN["legs"]["e_basis_at_exit_bps"]
        self.assertEqual(basis["missing_arrival_minute"], 1)
        self.assertAlmostEqual(basis["median_abs"], 25.8, places=1)


if __name__ == "__main__":
    unittest.main()

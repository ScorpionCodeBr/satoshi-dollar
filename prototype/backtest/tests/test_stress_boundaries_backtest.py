"""Stress-line boundaries: hand-checked arithmetic, pinned history.

The synthetic cases are worked out by hand below, not by re-running
the module's own formulas: a V-shaped hour whose endpoints cancel,
a crash only a shifted grid sees, holes that must stay holes, and
lines that must not fire exactly on the boundary. The pinned numbers
are what the committed three-source snapshots measured; a changed
snapshot, oracle rule or line must fail loudly and be re-measured.
No pin here moves a design constant -- the published 20% line and
the 3600/900 windows are locked as they stand.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import stress_boundaries_backtest as sb  # noqa: E402
import twap_backtest as tb  # noqa: E402

RUN = sb.run_all()  # one measurement for the whole suite
BY_MONTH = {m["month"]: m for m in RUN["months"]}


class HandCheckedArithmetic(unittest.TestCase):
    def test_a_v_hour_cancels_at_the_endpoints_and_nowhere_else(self):
        # 100 -> 70 at the half hour -> 100. By hand: the hour's
        # endpoint move is 0; the first 30 minutes are -30%, the
        # second 100/70 - 1 = +42.8571...%.
        samples = [(0, 100.0), (1800, 70.0), (3600, 100.0)]
        self.assertEqual(sb.rolling_moves(samples, 0, 3600, 3600),
                         [(0, 0.0)])
        halves = sb.rolling_moves(samples, 0, 3600, 1800)
        self.assertEqual([t for t, _m in halves], [0, 1800])
        self.assertAlmostEqual(halves[0][1], -0.30)
        self.assertAlmostEqual(halves[1][1], 3 / 7)

    def test_a_hole_produces_no_window_not_an_interpolation(self):
        # The 3600 endpoint is missing: no hour window exists, even
        # though a line through 0 and 7200 could invent one.
        samples = [(0, 100.0), (7200, 50.0)]
        self.assertEqual(sb.rolling_moves(samples, 0, 7200, 3600), [])
        self.assertEqual(sb.rolling_moves(samples, 0, 7200, 7200),
                         [(0, -0.5)])

    def test_only_a_shifted_grid_sees_a_crash_between_clock_hours(self):
        # 100 on every clock print, but 100 at 00:10 and 70 at
        # 01:10. By hand: the clock grid sees 0% twice; only the
        # offset-10 grid holds both prints and sees -30%.
        samples = [(0, 100.0), (600, 100.0), (3600, 100.0),
                   (4200, 70.0), (7200, 100.0)]
        result = sb.offset_sampler(samples, 0, 7200)
        self.assertEqual(result["clock"]["max_abs"], 0.0)
        self.assertEqual(result["best_offset_min"], 10)
        self.assertAlmostEqual(result["best_max_abs"], 0.30)
        self.assertEqual(result["offsets_with_over_20pct"], [10])

    def test_nearest_rank_never_interpolates(self):
        values = list(range(1, 101))          # 1..100
        self.assertEqual(sb.nearest_rank(values, 0.99), 99)
        self.assertEqual(sb.nearest_rank(values, 0.999), 100)
        self.assertEqual(sb.nearest_rank([5], 0.99), 5)
        self.assertIsNone(sb.nearest_rank([], 0.99))

    def test_exactly_on_a_line_never_fires_one_cent_past_does(self):
        # 5% of 10,000 cents is 500: 10,500 is on the line, 10,501
        # past it, and the same downward.
        self.assertFalse(sb._exceeds(10_500, 10_000, 5, 100))
        self.assertTrue(sb._exceeds(10_501, 10_000, 5, 100))
        self.assertFalse(sb._exceeds(9_500, 10_000, 5, 100))
        self.assertTrue(sb._exceeds(9_499, 10_000, 5, 100))

    def test_a_newly_refused_hour_is_not_averaged_as_a_lag(self):
        records = [
            {"lag": 0.04, "quarter_lag": 0.01},
            {"lag": 0.03, "quarter_lag": None},     # gate refuses
            {"lag": 0.005, "quarter_lag": 0.008},   # useless, small
            {"lag": 0.09, "quarter_lag": 0.02},     # not fired
        ]
        priced = sb.price_line(records[:3], lambda r: True)
        self.assertEqual(priced["fired"], 3)
        self.assertEqual(priced["newly_refused"], 1)
        self.assertEqual(priced["useless"], 1)
        self.assertEqual(priced["small_lag"], 1)
        # Mean over the two kept hours only: (0.04 + 0.005) / 2.
        self.assertAlmostEqual(priced["mean_lag"], 0.0225)
        self.assertAlmostEqual(priced["worst_lag"], 0.04)

    def test_the_published_design_constants_are_unchanged(self):
        self.assertEqual(tb.stress_twap.NORMAL_WINDOW_SECONDS, 3600)
        self.assertEqual(tb.stress_twap.STRESS_WINDOW_SECONDS, 900)
        # Strictly over 20%, in cents, both directions.
        self.assertFalse(tb.stress_twap.stress_window_fires(10_000, 12_000))
        self.assertTrue(tb.stress_twap.stress_window_fires(10_000, 12_001))
        self.assertFalse(tb.stress_twap.stress_window_fires(10_000, 8_000))
        self.assertTrue(tb.stress_twap.stress_window_fires(10_000, 7_999))
        # And this module's 20% entry is that same line.
        self.assertIn(("20%", 20, 100), sb.ENDPOINT_LINES)


class PinnedHistory(unittest.TestCase):
    def test_denominators(self):
        self.assertEqual(RUN["attested_hours"], 3622)
        self.assertEqual(
            {m: (d["hours"], d["attested"],
                 d["clock_refused_measured"].get("windows", 0),
                 d["clock_refused_unmeasured"],
                 d["clock_attested_endpoint_missing"])
             for m, d in BY_MONTH.items()},
            {"2020-03": (744, 715, 9, 20, 0),
             "2021-05": (744, 737, 3, 4, 0),
             "2022-05": (744, 734, 1, 9, 0),
             "2022-06": (720, 720, 0, 0, 0),
             "2022-11": (720, 716, 2, 2, 1)})

    def test_the_design_line_never_fired_and_candidates_are_priced(self):
        self.assertEqual(RUN["totals"], {
            "endpoint>3%": {"fired": 82, "newly_refused": 0,
                            "useless": 4, "small_lag": 13},
            "endpoint>5%": {"fired": 14, "newly_refused": 0,
                            "useless": 1, "small_lag": 1},
            "endpoint>7.5%": {"fired": 5, "newly_refused": 0,
                              "useless": 0, "small_lag": 0},
            "endpoint>10%": {"fired": 1, "newly_refused": 0,
                             "useless": 0, "small_lag": 0},
            "endpoint>20%": {"fired": 0, "newly_refused": 0,
                             "useless": 0, "small_lag": 0},
            "lag>1%": {"fired": 276, "newly_refused": 0,
                       "useless": 4, "small_lag": 0},
            "lag>2%": {"fired": 53, "newly_refused": 0,
                       "useless": 1, "small_lag": 0},
            # The endpoint arm adds exactly one hour, and it is
            # useless: lag already contains what endpoint sees.
            "lag>2% or endpoint>5%": {"fired": 54, "newly_refused": 0,
                                      "useless": 2, "small_lag": 1}})

    def test_one_rolling_hour_in_five_months_crossed_20pct_and_refused(self):
        rolling = [m["rolling"][3600] for m in RUN["months"]]
        self.assertEqual(sum(s["windows"] for s in rolling), 217_978)
        self.assertEqual(sum(s["over_20pct"] for s in rolling), 1)
        may = BY_MONTH["2021-05"]
        self.assertAlmostEqual(may["rolling"][3600]["worst_down"],
                               -0.21853974537626775)
        self.assertEqual(may["offsets"]["offsets_with_over_20pct"], [10])
        self.assertAlmostEqual(may["offsets"]["clock"]["max_abs"],
                               0.07741609232942048)
        extreme = may["extreme_rolling_hour"]
        self.assertFalse(extreme["attested"])
        self.assertIn("54 distinct samples", extreme["reason"])
        # March's extreme rolling hour was blinder still.
        march = BY_MONTH["2020-03"]["extreme_rolling_hour"]
        self.assertAlmostEqual(march["move"], -0.19043504410858203)
        self.assertFalse(march["attested"])
        self.assertIn("45 distinct samples", march["reason"])

    def test_refused_clock_hours_measured_where_endpoints_exist(self):
        march = BY_MONTH["2020-03"]["clock_refused_measured"]
        self.assertAlmostEqual(march["worst_down"], -0.16555158007941762)
        self.assertEqual(march["over_20pct"], 0)
        for month in RUN["months"]:
            self.assertEqual(
                month["clock_refused_measured"].get("over_20pct", 0), 0)

    def test_lag_is_not_endpoint_move(self):
        # 40 of the 53 hours with lag over 2% escape a 5% endpoint
        # line; 15 escape even 3%.
        self.assertEqual(sum(
            m["lag_over_2pct_missed_by_endpoint_5pct"]
            for m in RUN["months"]), 40)
        self.assertEqual(sum(
            m["lag_over_2pct_missed_by_endpoint_3pct"]
            for m in RUN["months"]), 15)
        march = BY_MONTH["2020-03"]
        self.assertAlmostEqual(march["worst_signed_lag_low"],
                               -0.0711430343395667)
        self.assertAlmostEqual(march["worst_signed_lag_high"],
                               0.0303, places=3)
        self.assertAlmostEqual(BY_MONTH["2022-06"]["max_range"],
                               0.09298194159299444)
        # That widest June hour moved only +2.13% endpoint to endpoint.
        self.assertAlmostEqual(BY_MONTH["2022-06"]["max_range_move"],
                               0.0213, places=3)

    def test_snapshot_density_artifact_is_visible_not_hidden(self):
        # At most 61 minute samples against a gate of 60: no attested
        # hour can be far from complete, so zero newly-refused above
        # is a snapshot fact, not a live-sampler promise.
        for month in RUN["months"]:
            self.assertGreaterEqual(
                month["min_samples_in_attested_hour"], 60)


if __name__ == "__main__":
    unittest.main()

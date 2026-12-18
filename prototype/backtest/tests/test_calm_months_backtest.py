"""Calm-month minutes: selection recomputed, lines recounted from
direct inequalities, history pinned to the committed snapshot.

The recount does not reuse the interval machinery the module
imports: every line is re-derived as a strict inequality in cents.
The pins are what the locked December 2022 (floor) and
January 2026 (quartile edge) snapshots measured; a
changed snapshot, oracle rule, selection rule or definition must
fail loudly. No pin moves a design constant, and one test says so.
"""
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import calm_months_backtest as calm  # noqa: E402
import stress_false_positives_backtest as fp  # noqa: E402
import twap_backtest as tb  # noqa: E402

RUN = calm.run_all()
MONTH, EDGE = RUN["months"]


def direct_fires(rec, line):
    h = rec["hour"]
    e, s, twap = (Fraction(h["end_spot_cents"]),
                  h["start_spot_cents"], h["hour_twap_cents"])
    endpoint = lambda x: abs(e - s) > x * s                  # noqa: E731
    lag = lambda x: abs(twap - e) > x * e                    # noqa: E731
    return {
        "endpoint>20% (published)": endpoint(Fraction(1, 5)),
        "endpoint>10%": endpoint(Fraction(1, 10)),
        "endpoint>7.5%": endpoint(Fraction(3, 40)),
        "endpoint>5%": endpoint(Fraction(1, 20)),
        "endpoint>3%": endpoint(Fraction(3, 100)),
        "lag>2%": lag(Fraction(1, 50)),
        "lag>1%": lag(Fraction(1, 100)),
        "lag>2% or endpoint>5%": lag(Fraction(1, 50))
        or endpoint(Fraction(1, 20)),
    }[line]


class SelectionAndSnapshot(unittest.TestCase):
    def test_rule_picks_the_committed_month_and_names_the_edge(self):
        chosen = RUN["selection"]
        self.assertEqual(len(chosen["months"]), 83)
        self.assertEqual(chosen["partial"], ["2026-12"])
        self.assertEqual(len(chosen["calm"]), 20)
        self.assertEqual(chosen["picked"], ("2022-12", "2026-01"))
        self.assertEqual((chosen["floor"], chosen["edge"]),
                         ("2022-12", "2026-01"))
        # The interior is owed, not measured: 18 named months.
        self.assertEqual(len(chosen["interior_owed"]), 18)
        self.assertEqual(chosen["interior_owed"][0], "2025-09")
        self.assertEqual(chosen["interior_owed"][-1], "2024-06")
        self.assertNotIn("2026-01", chosen["interior_owed"])
        self.assertEqual((MONTH["rank"], EDGE["rank"]), (0, 19))
        self.assertAlmostEqual(MONTH["rms_4h"], 0.00533, places=5)
        self.assertAlmostEqual(EDGE["rms_4h"], 0.00802, places=5)

    def test_snapshot_is_three_sources_complete_and_cross_checked(self):
        man, ev, cc = MONTH["manifest"], MONTH["evidence"], \
            MONTH["cross_check"]
        self.assertEqual(man["source_labels"], ["A", "B", "D"])
        self.assertEqual([p["rows_in_month"]
                          for p in man["source_c_probe"]], [0, 0])
        self.assertEqual(man["sha256"],
                         "7df9a055e04ccf6f4d1b0df2420abe4744707787"
                         "70a086a29a8e1844bfeb0e38")
        self.assertEqual({k: len(v) for k, v in
                          man["declared_missing_open_s"].items()},
                         {"A": 0, "B": 0, "D": 0})
        self.assertEqual((ev["grid_minutes"], ev["samples"],
                          len(ev["insufficient_close_s"]),
                          len(ev["contested_close_s"])),
                         (44701, 44701, 0, 0))
        # Two collections, different intervals, same venue history.
        self.assertEqual((cc["matched"], cc["bars"],
                          cc["missing_minute_open_s"], cc["disagreed"]),
                         (186, 186, [], []))

    def test_no_design_constant_moved(self):
        self.assertFalse(tb.stress_twap.stress_window_fires(10_000, 12_000))
        self.assertTrue(tb.stress_twap.stress_window_fires(10_000, 12_001))
        self.assertEqual((tb.stress_twap.NORMAL_WINDOW_SECONDS,
                          tb.stress_twap.STRESS_WINDOW_SECONDS), (3600, 900))
        self.assertEqual(tb.oracle.DISCARD_TOL, 0.01)


class MeasuredMonth(unittest.TestCase):
    def test_every_line_recounted_from_direct_inequalities(self):
        for line in fp.LINES:
            fired = [r for r in RUN["records"] if direct_fires(r, line)]
            lags = [Fraction(abs(r["hour"]["hour_twap_cents"]
                                 - r["hour"]["end_spot_cents"]),
                             r["hour"]["end_spot_cents"]) for r in fired]
            table = RUN["combined_lines"][line]
            self.assertEqual(table["fired"], len(fired), line)
            self.assertEqual(table["false_positives"],
                             sum(l <= Fraction(1, 100) for l in lags), line)
            self.assertEqual(table["grey"],
                             sum(Fraction(1, 100) < l <= Fraction(1, 50)
                                 for l in lags), line)

    def test_pinned_hours_lags_and_lines(self):
        self.assertEqual((MONTH["hours"], MONTH["attested"]), (744, 744))
        self.assertEqual(MONTH["min_samples_in_attested_hour"], 61)
        self.assertEqual((MONTH["lag_over_1pct"],
                          MONTH["lag_over_2pct"]), (3, 0))
        self.assertAlmostEqual(MONTH["lag_median"], 0.00057, places=5)
        self.assertAlmostEqual(MONTH["lag_p99"], 0.00598, places=5)
        self.assertAlmostEqual(MONTH["max_lag"], 0.01324, places=5)
        self.assertAlmostEqual(MONTH["max_abs_move"], 0.0272, places=4)
        self.assertAlmostEqual(MONTH["max_range"], 0.0302, places=4)
        for line, table in MONTH["line_classes"].items():
            self.assertEqual((table["hours"], table["no_material_hours"],
                              table["material_hours"],
                              table["false_positives"],
                              table["refused_quarter"]),
                             (744, 741, 0, 0, 0), line)
            self.assertEqual(table["fired"],
                             3 if line == "lag>1%" else 0, line)
        lag1 = MONTH["line_classes"]["lag>1%"]
        self.assertEqual((lag1["grey"], lag1["useless"], lag1["weak"]),
                         (3, 0, 1))
        self.assertEqual(lag1["firing_rate"], Fraction(3, 744))

    def test_minutes_inside_the_4h_bounds_and_how_loose_they_were(self):
        possible = MONTH["bounds_4h"]["possible"]
        self.assertEqual(possible, {
            "endpoint>20% (published)": 0, "endpoint>5%": 0,
            "endpoint>3%": 9, "lag>2%": 37, "lag>1%": 152})
        for line, bound in possible.items():
            # Measured on the three-source median, bounded on source
            # A's path: inside here, and pinned so a future month
            # where the median prints outside that bar is noticed,
            # not assumed impossible.
            self.assertLessEqual(MONTH["line_classes"][line]["fired"],
                                 bound, line)

    def test_choosability_is_the_lag_1pct_cost_not_false_positives(self):
        attacks = MONTH["attacks"]
        self.assertEqual(
            (attacks["endpoint>20% (published)"]["feasible_induce"],
             attacks["endpoint>5%"]["feasible_induce"],
             attacks["endpoint>3%"]["feasible_induce"],
             attacks["lag>2%"]["feasible_induce"],
             attacks["lag>1%"]["feasible_induce"],
             attacks["lag>1%"]["feasible_suppress"]),
            (0, 0, 2, 3, 740, 3))
        best = attacks["lag>2%"]["best_feasible"]
        self.assertEqual((best["state"], best["direction"]),
                         ("induce", "up"))
        self.assertAlmostEqual(float(best["prize"]), 0.01219, places=5)



class MeasuredEdge(unittest.TestCase):
    """January 2026: the hardest calm month by the 4h rank, exact."""

    def test_edge_snapshot_complete_and_cross_checked(self):
        man, ev, cc = EDGE["manifest"], EDGE["evidence"], \
            EDGE["cross_check"]
        self.assertEqual(man["source_labels"], ["A", "B", "D"])
        self.assertEqual([p["rows_in_month"]
                          for p in man["source_c_probe"]], [0, 0])
        self.assertEqual(man["sha256"],
                         "dabca9c35970cfa67492de1dc1f309647f27bbb6"
                         "d91f396653f7473c46c620e8")
        self.assertEqual({k: len(v) for k, v in
                          man["declared_missing_open_s"].items()},
                         {"A": 0, "B": 0, "D": 0})
        self.assertEqual((ev["grid_minutes"], ev["samples"],
                          len(ev["insufficient_close_s"]),
                          len(ev["contested_close_s"])),
                         (44701, 44701, 0, 0))
        self.assertEqual((cc["matched"], cc["bars"],
                          cc["missing_minute_open_s"], cc["disagreed"]),
                         (186, 186, [], []))

    def test_edge_hours_lags_and_lines(self):
        self.assertEqual((EDGE["hours"], EDGE["attested"]), (744, 744))
        self.assertEqual(EDGE["min_samples_in_attested_hour"], 61)
        self.assertEqual((EDGE["lag_over_1pct"],
                          EDGE["lag_over_2pct"]), (5, 0))
        self.assertAlmostEqual(EDGE["lag_median"], 0.00087, places=5)
        self.assertAlmostEqual(EDGE["lag_p95"], 0.00460, places=5)
        self.assertAlmostEqual(EDGE["lag_p99"], 0.00893, places=5)
        self.assertAlmostEqual(EDGE["max_lag"], 0.01795, places=5)
        self.assertAlmostEqual(EDGE["max_abs_move"], 0.0296, places=4)
        self.assertAlmostEqual(EDGE["max_range"], 0.0428, places=4)
        for line, table in EDGE["line_classes"].items():
            self.assertEqual((table["hours"],
                              table["no_material_hours"],
                              table["material_hours"],
                              table["false_positives"],
                              table["refused_quarter"]),
                             (744, 739, 0, 0, 0), line)
            self.assertEqual(table["fired"],
                             5 if line == "lag>1%" else 0, line)
        lag1 = EDGE["line_classes"]["lag>1%"]
        self.assertEqual((lag1["grey"], lag1["useless"], lag1["weak"]),
                         (5, 0, 0))
        self.assertEqual(lag1["firing_rate"], Fraction(5, 744))
        self.assertEqual(EDGE["bounds_4h"]["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 4,
            "endpoint>3%": 17, "lag>2%": 70, "lag>1%": 319})
        for line, bound in EDGE["bounds_4h"]["possible"].items():
            self.assertLessEqual(EDGE["line_classes"][line]["fired"],
                                 bound, line)

    def test_edge_lines_recounted_from_direct_inequalities(self):
        # The recount above runs on the combined records; this one
        # keeps the edge alone, so a floor/edge swap cannot hide.
        for line in fp.LINES:
            fired = [r for r in EDGE["records"]
                     if direct_fires(r, line)]
            self.assertEqual(EDGE["line_classes"][line]["fired"],
                             len(fired), line)

    def test_no_firing_discrimination_but_a_measured_margin_gap(self):
        # The honest headline: even the quartile edge fires neither
        # candidate, so firings do not discriminate them in calm
        # months at all. What the edge does measure is the margin
        # and the choosability, and they point opposite ways.
        for month in (MONTH, EDGE):
            d = month["discrimination"]
            self.assertEqual((d["both"], d["endpoint_only"],
                              d["lag_only"], d["neither"],
                              d["material_hours"],
                              d["endpoint_missed_material"]),
                             (0, 0, 0, 744, 0, 0))
            self.assertEqual(d["disagreements"], [])
            self.assertTrue(d["material_is_lag_line"])
        d = EDGE["discrimination"]
        self.assertAlmostEqual(d["closest"]["endpoint>5%"], 0.592,
                               places=3)
        self.assertAlmostEqual(d["closest"]["lag>2%"], 0.897, places=3)
        combined = RUN["discrimination"]
        self.assertEqual((combined["hours"], combined["neither"]),
                         (1488, 1488))
        attacks = EDGE["attacks"]
        self.assertEqual(
            (attacks["endpoint>5%"]["feasible_induce"],
             attacks["endpoint>3%"]["feasible_induce"],
             attacks["lag>2%"]["feasible_induce"],
             attacks["lag>2% or endpoint>5%"]["feasible_induce"],
             attacks["lag>1%"]["feasible_induce"],
             attacks["lag>1%"]["feasible_suppress"]),
            (0, 4, 5, 5, 739, 5))
        self.assertIsNone(attacks["endpoint>5%"]["best_feasible"])
        best = attacks["lag>2%"]["best_feasible"]
        self.assertEqual((best["state"], best["direction"]),
                         ("induce", "down"))
        self.assertAlmostEqual(float(best["prize"]), 0.01362, places=5)
        self.assertAlmostEqual(float(best["push"]), 0.00933, places=5)
        # Combined calm record: only lag over 1% ever spoke.
        lag1 = RUN["combined_lines"]["lag>1%"]
        # The interior stays a bound, and the bound is not small.
        b = RUN["interior_bounds_4h"]
        self.assertEqual((len(b["months"]), b["clock_hours"],
                          b["unmeasured_hours"]), (18, 13272, 0))
        self.assertEqual(b["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 24,
            "endpoint>3%": 215, "lag>2%": 982, "lag>1%": 4621})
        self.assertEqual((lag1["fired"], lag1["hours"],
                          lag1["no_material_hours"],
                          lag1["false_positives"], lag1["grey"]),
                         (8, 1488, 1480, 0, 8))


if __name__ == "__main__":
    unittest.main()

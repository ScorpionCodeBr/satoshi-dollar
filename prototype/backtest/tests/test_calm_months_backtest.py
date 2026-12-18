"""Calm-month minutes: selection recomputed, lines recounted from
direct inequalities, history pinned to the committed snapshot.

The recount does not reuse the interval machinery the module
imports: every line is re-derived as a strict inequality in cents.
The pins are what the locked snapshots measured -- floor, edge,
the interior batch, the rest of the interior whole, and the
complete calm quartile they union into; a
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
MONTH, EDGE = RUN["months"][0], RUN["months"][-1]
BATCH = RUN["months"][1:-1]
BY_MONTH = {m["month"]: m for m in RUN["months"]}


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
        self.assertEqual(chosen["picked"],
                         ("2022-12", "2025-08", "2020-07", "2023-05",
                          "2026-09", "2023-08", "2026-08", "2026-01"))
        # The batch rule, recomputed: every interior month whose
        # pinned-4h bound allows an endpoint>5% hour, and no other.
        self.assertEqual(
            {m: chosen["interior_bounds_by_month"][m]["possible"]
             ["endpoint>5%"] for m in chosen["interior_batch"]},
            {"2025-08": 2, "2020-07": 6, "2023-05": 2, "2026-09": 2,
             "2023-08": 8, "2026-08": 4})
        self.assertTrue(all(
            chosen["interior_bounds_by_month"][m]["possible"]
            ["endpoint>5%"] == 0 for m in chosen["interior_rest"]))
        self.assertEqual((chosen["floor"], chosen["edge"]),
                         ("2022-12", "2026-01"))
        # The rest of the interior, since collected whole (the
        # class below): 12 months, in 4h rank order.
        self.assertEqual(len(chosen["interior_rest"]), 12)
        self.assertEqual(chosen["interior_rest"][0], "2025-09")
        self.assertEqual(chosen["interior_rest"][-1], "2024-06")
        self.assertNotIn("2026-01", chosen["interior_rest"])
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
        # Floor and edge still agree everywhere; the batch (below)
        # is where the candidates finally disagree.
        self.assertEqual((combined["hours"], combined["neither"],
                          combined["both"], combined["lag_only"],
                          combined["endpoint_only"]),
                         (5927, 5924, 1, 2, 0))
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
        # Combined calm record, batch included.
        lag1 = RUN["combined_lines"]["lag>1%"]
        # The rest's 4h bound, kept beside its minutes below:
        # endpoint 5% bounded to zero on source A's path by the
        # batch rule itself, the lag lines to nothing small.
        b = RUN["interior_bounds_4h"]
        self.assertEqual((len(b["months"]), b["clock_hours"],
                          b["unmeasured_hours"]), (12, 8832, 0))
        self.assertEqual(b["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 0,
            "endpoint>3%": 113, "lag>2%": 636, "lag>1%": 3105})
        self.assertEqual((lag1["fired"], lag1["hours"],
                          lag1["no_material_hours"],
                          lag1["false_positives"], lag1["grey"]),
                         (35, 5927, 5892, 0, 32))


class MeasuredInteriorBatch(unittest.TestCase):
    """The six interior months that could fire endpoint 5%, exact.

    Declared from the pinned 4h bound before any minute was fetched.
    The headline the floor and edge could not produce: calm firings
    do discriminate the candidates -- three material hours, endpoint
    5% missed two, zero false positives anywhere -- and the one
    refused hour of the batch was its most violent hour.
    """

    # month: (rank, grid, contested, clock, attested, sha256)
    SNAPSHOTS = {
        "2025-08": (9, 44701, 0, 744, 744,
                    "a31469ee4968d78dfc20338d3c451a60415e159a3"
                    "c59337c021aa5da01241b49"),
        "2020-07": (11, 44701, 0, 744, 744,
                    "88e6c55b933dfe8372b2901fe3f124f7496e9c570"
                    "3d98e09ed08ac5be6d8a073"),
        "2023-05": (12, 44701, 0, 744, 744,
                    "1569c6a753ddee21a622e8287f454a1beae05b872"
                    "86b251b773ce85fa7693c1d"),
        "2026-09": (13, 43261, 0, 720, 720,
                    "f0b2e03734cce3d3a03dd395cb04a9be5784d8e163"
                    "f6d9e30fe86211dec81203"),
        "2023-08": (15, 44701, 6, 744, 743,
                    "1fb550d1bb78541d70f30f1718108178a2dd20b61f"
                    "33d89e9c640fe54b240148"),
        "2026-08": (17, 44701, 0, 744, 744,
                    "dbfc67c118baabd39e192de31029abd78583e28120"
                    "39759ffcf739c3b47133dc"),
    }
    # month: fired per line, in fp.LINES order
    FIRED = {
        "2025-08": (0, 0, 0, 0, 0, 0, 1, 0),
        "2020-07": (0, 0, 0, 0, 1, 1, 5, 1),
        "2023-05": (0, 0, 0, 0, 0, 0, 7, 0),
        "2026-09": (0, 0, 0, 0, 0, 0, 7, 0),
        "2023-08": (0, 0, 0, 1, 1, 1, 4, 1),
        "2026-08": (0, 0, 0, 0, 2, 1, 3, 1),
    }

    def test_batch_snapshots_complete_and_cross_checked(self):
        self.assertEqual([m["month"] for m in BATCH],
                         list(self.SNAPSHOTS))
        for m in BATCH:
            rank, grid, contested, clock, attested, sha = \
                self.SNAPSHOTS[m["month"]]
            man, ev, cc = m["manifest"], m["evidence"], \
                m["cross_check"]
            self.assertEqual((m["rank"], m["hours"], m["attested"]),
                             (rank, clock, attested), m["month"])
            self.assertEqual(man["sha256"], sha, m["month"])
            self.assertEqual(man["source_labels"], ["A", "B", "D"])
            self.assertEqual([p["rows_in_month"]
                              for p in man["source_c_probe"]], [0, 0])
            self.assertEqual({k: len(v) for k, v in
                              man["declared_missing_open_s"].items()},
                             {"A": 0, "B": 0, "D": 0}, m["month"])
            self.assertEqual((ev["grid_minutes"], ev["samples"],
                              len(ev["insufficient_close_s"]),
                              len(ev["contested_close_s"])),
                             (grid, grid - contested, 0, contested),
                             m["month"])
            self.assertEqual((cc["matched"], cc["disagreed"],
                              cc["missing_minute_open_s"]),
                             (cc["bars"], [], []), m["month"])
            self.assertEqual(m["min_samples_in_attested_hour"], 61)

    def test_batch_lines_exact_zero_false_positives_recounted(self):
        for m in BATCH:
            self.assertEqual(
                tuple(m["line_classes"][line]["fired"]
                      for line in fp.LINES),
                self.FIRED[m["month"]], m["month"])
            for line, table in m["line_classes"].items():
                self.assertEqual(table["false_positives"], 0,
                                 (m["month"], line))
                self.assertEqual(table["refused_quarter"], 0)
                self.assertEqual(table["useless"], 0)
                # Independent recount, direct inequalities in cents.
                self.assertEqual(
                    table["fired"],
                    sum(direct_fires(r, line) for r in m["records"]),
                    (m["month"], line))
            for line, bound in m["bounds_4h"]["possible"].items():
                self.assertLessEqual(m["line_classes"][line]["fired"],
                                     bound, (m["month"], line))
        # The bound the batch was fetched to settle, against what
        # the minutes measured: 24 endpoint-5% hours allowed on
        # source A's path, 1 attested firing (plus one refused
        # violent hour no line could score, below).
        bb = RUN["batch_bounds_4h"]
        self.assertEqual((len(bb["months"]), bb["clock_hours"]),
                         (6, 4440))
        self.assertEqual(bb["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 24,
            "endpoint>3%": 102, "lag>2%": 346, "lag>1%": 1516})
        combined = RUN["combined_lines"]
        self.assertEqual(
            {line: (t["fired"], t["false_positives"],
                    t["missed_material"])
             for line, t in combined.items()},
            {"endpoint>20% (published)": (0, 0, 3),
             "endpoint>10%": (0, 0, 3), "endpoint>7.5%": (0, 0, 3),
             "endpoint>5%": (1, 0, 2), "endpoint>3%": (4, 0, 0),
             "lag>2%": (3, 0, 0), "lag>1%": (35, 0, 0),
             "lag>2% or endpoint>5%": (3, 0, 0)})

    def test_calm_firings_do_discriminate_after_all(self):
        # Corrects the floor/edge record's expectation, with the
        # hours named: lag only twice (endpoint 5% missed both
        # material hours), both once, endpoint only never.
        d = RUN["discrimination"]
        self.assertEqual((d["material_hours"],
                          d["endpoint_missed_material"],
                          d["lag_missed_material"]), (3, 2, 0))
        self.assertEqual(
            [(h["end_s"], round(h["move"], 4), round(h["lag"], 5))
             for h in d["disagreements"]],
            [(1595869200, 0.0413, 0.02639),   # 2020-07-27 17:00 UTC
             (1787302800, 0.0387, 0.02328)])  # 2026-08-21 09:00 UTC
        both = BY_MONTH["2023-08"]["discrimination"]
        self.assertEqual((both["both"], both["material_hours"]), (1, 1))
        self.assertAlmostEqual(both["max_abs_move"], 0.0573, places=4)
        self.assertAlmostEqual(both["max_lag"], 0.02325, places=5)
        # Endpoint 3% covered all three material hours calm, at one
        # grey firing -- its price is choosability, measured next.
        self.assertEqual(RUN["combined_lines"]["endpoint>3%"]["grey"], 1)

    def test_the_one_refused_hour_was_the_violent_one(self):
        # August 2023, hour ending 2023-08-17 22:00 UTC: six
        # contested minutes (source D lagging the fall by over the
        # 1% discard tolerance, three present sources leaving fewer
        # than three agreeing), so the design had no price for the
        # batch's most violent hour. Source paths only, never the
        # median; no line is scored on it anywhere above.
        refused = [h for m in RUN["months"] for h in m["refused_detail"]]
        self.assertEqual(len(refused), 1)
        h = refused[0]
        self.assertEqual(h["end_s"], 1692309600)
        self.assertEqual((len(h["insufficient_close_s"]),
                          len(h["contested_close_s"])), (0, 6))
        a, b, d = (h["sources"][k] for k in "ABD")
        self.assertEqual((a["closes"], b["closes"], d["closes"]),
                         (61, 61, 61))
        self.assertAlmostEqual(a["move"], -0.0515, places=4)
        self.assertAlmostEqual(a["range"], 0.1003, places=4)
        self.assertAlmostEqual(b["move"], -0.0406, places=4)
        self.assertAlmostEqual(d["range"], 0.0544, places=4)
        # Wider than every attested hour of the eight calm months.
        self.assertGreater(a["range"],
                           max(m["max_range"] for m in RUN["months"]))

    def test_choosability_prices_with_material_hours_present(self):
        attacks = RUN["attacks"]
        self.assertEqual(
            {k: (v["feasible_induce"], v["feasible_suppress"])
             for k, v in attacks.items()},
            {"endpoint>20% (published)": (0, 0),
             "endpoint>5%": (2, 1), "endpoint>3%": (18, 2),
             "lag>2%": (33, 3), "lag>1%": (5890, 31),
             "lag>2% or endpoint>5%": (33, 3)})
        # The combined line is no longer exactly the lag line: same
        # firings and flip counts, but suppressing the hour both
        # candidates caught takes a 0.687% push against lag's
        # 0.332%, for the same 2.107% prize.
        lag = attacks["lag>2%"]["best_feasible"]
        both = attacks["lag>2% or endpoint>5%"]["best_feasible"]
        self.assertEqual((lag["state"], both["state"], lag["end_s"],
                          both["end_s"]),
                         ("suppress", "suppress", 1693321200,
                          1693321200))
        self.assertAlmostEqual(float(lag["push"]), 0.00332, places=5)
        self.assertAlmostEqual(float(both["push"]), 0.00687, places=5)
        self.assertEqual(lag["prize"], both["prize"])
        self.assertAlmostEqual(float(lag["prize"]), 0.02107, places=5)
        # Lag over 1% stays disqualified: inducible in 5,890 of its
        # 5,892 silent attested hours.
        lag1 = RUN["combined_lines"]["lag>1%"]
        self.assertEqual(lag1["hours"] - lag1["fired"], 5892)



class MeasuredInteriorRestAndQuartile(unittest.TestCase):
    """The rest whole, and the complete calm quartile, exact.

    Collected under the rule declared before any of its minutes
    were fetched (every interior month outside the batch, 4h rank
    order, a 429 a hard stop that would have closed only the
    completed prefix; none occurred). The headline: the material
    hour the batch bound could not exclude was real -- one, lag
    only, missed even by endpoint 3% -- and the complete quartile
    is a descriptive count of dependent hours in one pinned
    series' in-sample quartile, never a probability.
    """

    # month: (rank, grid, clock, sha256); contested and missing are
    # zero for every month of the rest, attested equals clock.
    SNAPSHOTS = {
        "2025-09": (1, 43261, 720,
                    "bedfcaafb360c3144749a02d9ce09210f92c5df8029"
                    "bc78f67fb200cf266719f"),
        "2023-09": (2, 43261, 720,
                    "60fb836551b6908e5b43f247512e2093d41dd4996b7"
                    "be6ad80f0978a6e6b1da6"),
        "2023-07": (3, 44701, 744,
                    "7c5f101fefb8beaaaef90e9ddc537043ef3d19aad3c"
                    "d5f3b0e9ef1f8559de2f2"),
        "2025-07": (4, 44701, 744,
                    "bba70e9a21b774b2372660f8857505d195ed0c8a76d"
                    "74623a4c1fa01a5ed5862"),
        "2026-05": (5, 44701, 744,
                    "7d7f06dc35d3cd888c5dd3166235a962f75ec07c187"
                    "f99eb3c7679a2053e90b6"),
        "2022-10": (6, 44701, 744,
                    "0539c13d243bca47cd86b36f9c4fe5cb404b408ea21"
                    "9afbd7760c6726f57561e"),
        "2026-10": (7, 44701, 744,
                    "690ebcd4751f4278aa6c49b533a7587898595ac6a7c"
                    "be73707f5098321083c6e"),
        "2026-07": (8, 44701, 744,
                    "b47fb9d47adfa635b9169a6ad179e4e266b6b50422a"
                    "ec4657354e67c8d8acf7d"),
        "2025-06": (10, 43261, 720,
                    "4c7f9a2553c891f63af9c922c7b0a3d6dcdb103dd09"
                    "c4656c412d510a0750c4f"),
        "2024-10": (14, 44701, 744,
                    "8a9446e177412882ceb38471d7ae2590a3e36f335265"
                    "1610aee14449ae29a1a8"),
        "2025-05": (16, 44701, 744,
                    "c6db8d1080f2dc0b16d8c74a828239bf894228af835"
                    "81cb13a875b32e0d94707"),
        "2024-06": (18, 43261, 720,
                    "621568fede38fbcfdb4eccf1f2b685af1388401ba7b"
                    "64bf169a4788579c0cc46"),
    }
    # month: fired per line, in fp.LINES order
    FIRED = {
        "2025-09": (0, 0, 0, 0, 0, 0, 1, 0),
        "2023-09": (0, 0, 0, 0, 0, 0, 0, 0),
        "2023-07": (0, 0, 0, 0, 0, 0, 4, 0),
        "2025-07": (0, 0, 0, 0, 0, 0, 2, 0),
        "2026-05": (0, 0, 0, 0, 0, 0, 4, 0),
        "2022-10": (0, 0, 0, 0, 0, 0, 6, 0),
        "2026-10": (0, 0, 0, 0, 0, 0, 2, 0),
        "2026-07": (0, 0, 0, 0, 0, 0, 4, 0),
        "2025-06": (0, 0, 0, 0, 0, 0, 1, 0),
        "2024-10": (0, 0, 0, 0, 1, 1, 5, 1),
        "2025-05": (0, 0, 0, 0, 0, 0, 4, 0),
        "2024-06": (0, 0, 0, 0, 0, 0, 5, 0),
    }

    def test_rest_snapshots_complete_and_cross_checked(self):
        rest = RUN["rest"]["months"]
        self.assertEqual([m["month"] for m in rest],
                         list(self.SNAPSHOTS))
        self.assertEqual(tuple(m["month"] for m in rest),
                         RUN["selection"]["interior_rest"])
        for m in rest:
            rank, grid, clock, sha = self.SNAPSHOTS[m["month"]]
            man, ev, cc = m["manifest"], m["evidence"], \
                m["cross_check"]
            self.assertEqual((m["rank"], m["hours"], m["attested"]),
                             (rank, clock, clock), m["month"])
            self.assertEqual(m["refused_detail"], [], m["month"])
            self.assertEqual(man["sha256"], sha, m["month"])
            self.assertEqual(man["source_labels"], ["A", "B", "D"])
            self.assertEqual([p["rows_in_month"]
                              for p in man["source_c_probe"]], [0, 0])
            self.assertEqual({k: len(v) for k, v in
                              man["declared_missing_open_s"].items()},
                             {"A": 0, "B": 0, "D": 0}, m["month"])
            self.assertEqual((ev["grid_minutes"], ev["samples"],
                              len(ev["insufficient_close_s"]),
                              len(ev["contested_close_s"])),
                             (grid, grid, 0, 0), m["month"])
            # Two collections, different intervals, same history.
            self.assertEqual((cc["matched"], cc["disagreed"],
                              cc["missing_minute_open_s"]),
                             (cc["bars"], [], []), m["month"])
            self.assertEqual(m["min_samples_in_attested_hour"], 61)

    def test_rest_lines_exact_and_recounted_directly(self):
        for m in RUN["rest"]["months"]:
            self.assertEqual(
                tuple(m["line_classes"][line]["fired"]
                      for line in fp.LINES),
                self.FIRED[m["month"]], m["month"])
            for line, table in m["line_classes"].items():
                self.assertEqual(table["false_positives"], 0,
                                 (m["month"], line))
                self.assertEqual((table["refused_quarter"],
                                  table["useless"]), (0, 0))
                self.assertEqual(
                    table["fired"],
                    sum(direct_fires(r, line) for r in m["records"]),
                    (m["month"], line))
            for line, bound in m["bounds_4h"]["possible"].items():
                # Inside the source-A bound here too, pinned, not
                # assumed: the median can print outside that bar.
                self.assertLessEqual(m["line_classes"][line]["fired"],
                                     bound, (m["month"], line))
        rest = RUN["rest"]
        self.assertEqual((rest["clock_hours"],
                          rest["attested_hours"]), (8832, 8832))
        self.assertEqual(
            {line: (t["fired"], t["false_positives"], t["grey"],
                    t["missed_material"], t["no_material_hours"],
                    t["material_hours"])
             for line, t in rest["combined_lines"].items()},
            {"endpoint>20% (published)": (0, 0, 0, 1, 8794, 1),
             "endpoint>10%": (0, 0, 0, 1, 8794, 1),
             "endpoint>7.5%": (0, 0, 0, 1, 8794, 1),
             "endpoint>5%": (0, 0, 0, 1, 8794, 1),
             "endpoint>3%": (1, 0, 1, 1, 8794, 1),
             "lag>2%": (1, 0, 0, 0, 8794, 1),
             "lag>1%": (38, 0, 37, 0, 8794, 1),
             "lag>2% or endpoint>5%": (1, 0, 0, 0, 8794, 1)})
        self.assertEqual(rest["combined_lines"]["lag>1%"]["weak"], 5)
        # What the bars allowed against what the minutes measured:
        # lag over 2% at most 636 hours, exactly 1; endpoint 3%
        # at most 113, exactly 1, and not the material one.
        self.assertEqual(RUN["interior_bounds_4h"]["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 0,
            "endpoint>3%": 113, "lag>2%": 636, "lag>1%": 3105})

    def test_the_material_hour_the_bound_could_not_exclude(self):
        # 2024-10-15 14:00 UTC: endpoint move +2.82%, lag 2.095%.
        # No endpoint line at 3% or above saw it; endpoint 3% fired
        # an hour later, grey, on the move's continuation. That
        # ends endpoint 3%'s clean calm record from the batch.
        d = RUN["rest"]["discrimination"]
        self.assertEqual((d["hours"], d["both"], d["endpoint_only"],
                          d["lag_only"], d["neither"],
                          d["material_hours"],
                          d["endpoint_missed_material"],
                          d["lag_missed_material"]),
                         (8832, 0, 0, 1, 8831, 1, 1, 0))
        self.assertEqual(len(d["disagreements"]), 1)
        h = d["disagreements"][0]
        self.assertEqual(h["end_s"], 1729000800)
        self.assertAlmostEqual(h["move"], 0.0282, delta=0.0001)
        self.assertAlmostEqual(h["lag"], 0.02095, delta=0.0001)
        records = RUN["rest"]["records"]
        self.assertEqual(
            [r["hour"]["end_s"] for r in records
             if direct_fires(r, "endpoint>3%")], [1729004400])
        self.assertEqual(
            [r["hour"]["end_s"] for r in records
             if direct_fires(r, "lag>2%")], [1729000800])
        self.assertAlmostEqual(d["max_abs_move"], 0.0336, delta=0.0001)
        self.assertAlmostEqual(d["max_lag"], 0.02095, delta=0.0001)

    def test_complete_quartile_is_the_union_and_nothing_more(self):
        q, chosen = RUN["quartile"], RUN["selection"]
        # Exactly the quartile, once each, in rank order: the
        # selected months and the rest are disjoint and exhaustive,
        # which is the only reason a quartile count exists at all.
        self.assertEqual([m["month"] for m in q["months"]],
                         [m["month"] for m in chosen["calm"]])
        self.assertEqual([m["rank"] for m in q["months"]],
                         list(range(20)))
        self.assertEqual((q["clock_hours"], q["attested_hours"]),
                         (14760, 14759))
        refused = [h for m in q["months"] for h in m["refused_detail"]]
        self.assertEqual([h["end_s"] for h in refused], [1692309600])
        self.assertEqual(
            {line: (t["fired"], t["false_positives"], t["grey"],
                    t["missed_material"], t["no_material_hours"],
                    t["material_hours"], t["useless"],
                    t["refused_quarter"])
             for line, t in q["combined_lines"].items()},
            {"endpoint>20% (published)":
                 (0, 0, 0, 4, 14686, 4, 0, 0),
             "endpoint>10%": (0, 0, 0, 4, 14686, 4, 0, 0),
             "endpoint>7.5%": (0, 0, 0, 4, 14686, 4, 0, 0),
             "endpoint>5%": (1, 0, 0, 3, 14686, 4, 0, 0),
             "endpoint>3%": (5, 0, 2, 1, 14686, 4, 0, 0),
             "lag>2%": (4, 0, 0, 0, 14686, 4, 0, 0),
             "lag>1%": (73, 0, 69, 0, 14686, 4, 0, 0),
             "lag>2% or endpoint>5%": (4, 0, 0, 0, 14686, 4, 0, 0)})
        self.assertEqual(q["combined_lines"]["lag>1%"]["weak"], 10)
        # Every line recounted from direct inequalities in cents,
        # false positives and grey from the exact lag of each
        # firing, material from the lag line's own inequality.
        for line in fp.LINES:
            fired = [r for r in q["records"] if direct_fires(r, line)]
            lags = [Fraction(abs(r["hour"]["hour_twap_cents"]
                                 - r["hour"]["end_spot_cents"]),
                             r["hour"]["end_spot_cents"])
                    for r in fired]
            table = q["combined_lines"][line]
            self.assertEqual(table["fired"], len(fired), line)
            self.assertEqual(table["false_positives"],
                             sum(l <= Fraction(1, 100) for l in lags),
                             line)
            self.assertEqual(table["grey"],
                             sum(Fraction(1, 100) < l
                                 <= Fraction(1, 50) for l in lags),
                             line)
            self.assertEqual(
                table["missed_material"],
                sum(direct_fires(r, "lag>2%")
                    and not direct_fires(r, line)
                    for r in q["records"]), line)

    def test_quartile_discrimination_and_choosability(self):
        q = RUN["quartile"]
        d = q["discrimination"]
        self.assertEqual((d["hours"], d["both"], d["endpoint_only"],
                          d["lag_only"], d["neither"],
                          d["material_hours"],
                          d["endpoint_missed_material"],
                          d["lag_missed_material"]),
                         (14759, 1, 0, 3, 14755, 4, 3, 0))
        # Lag-only hours in rank order of their months, and the
        # cells recounted directly, not through the interval code.
        self.assertEqual([h["end_s"] for h in d["disagreements"]],
                         [1595869200, 1729000800, 1787302800])
        cells = {(e, l): 0 for e in (False, True)
                 for l in (False, True)}
        for r in q["records"]:
            cells[(direct_fires(r, "endpoint>5%"),
                   direct_fires(r, "lag>2%"))] += 1
        self.assertEqual((cells[(True, True)], cells[(True, False)],
                          cells[(False, True)],
                          cells[(False, False)]),
                         (1, 0, 3, 14755))
        attacks = q["attacks"]
        self.assertEqual(
            {k: (v["feasible_induce"], v["feasible_suppress"],
                 v["feasible_prize_over_1pct"])
             for k, v in attacks.items()},
            {"endpoint>20% (published)": (0, 0, 0),
             "endpoint>5%": (2, 1, 3), "endpoint>3%": (34, 3, 22),
             "lag>2%": (67, 4, 28), "lag>1%": (14684, 68, 26),
             "lag>2% or endpoint>5%": (67, 4, 28)})
        # Lag over 1% stays disqualified quartile-wide: inducible
        # in all but two of its silent attested hours. In the rest
        # alone it was inducible in every silent hour.
        lag1 = q["combined_lines"]["lag>1%"]
        self.assertEqual(lag1["hours"] - lag1["fired"], 14686)
        rest_attacks = RUN["rest"]["attacks"]
        self.assertEqual(
            {k: (v["feasible_induce"], v["feasible_suppress"])
             for k, v in rest_attacks.items()},
            {"endpoint>20% (published)": (0, 0),
             "endpoint>5%": (0, 0), "endpoint>3%": (16, 1),
             "lag>2%": (34, 1), "lag>1%": (8794, 37),
             "lag>2% or endpoint>5%": (34, 1)})
        # The endpoint clause still buys only the harder suppress
        # of the one hour both caught; no constant moved for it.
        lag = attacks["lag>2%"]["best_feasible"]
        both = attacks["lag>2% or endpoint>5%"]["best_feasible"]
        self.assertEqual((lag["state"], both["state"], lag["end_s"],
                          both["end_s"]),
                         ("suppress", "suppress", 1693321200,
                          1693321200))
        self.assertAlmostEqual(float(lag["push"]), 0.00332,
                               delta=0.00001)
        self.assertAlmostEqual(float(both["push"]), 0.00687,
                               delta=0.00001)
        self.assertAlmostEqual(float(lag["prize"]), 0.02107,
                               delta=0.00001)
        e3 = attacks["endpoint>3%"]["best_feasible"]
        self.assertEqual((e3["state"], e3["end_s"]),
                         ("induce", 1789740000))

if __name__ == "__main__":
    unittest.main()

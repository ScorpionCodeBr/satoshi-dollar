"""Calm false positives and manipulation pricing: hand arithmetic,
an independent brute recount, and pinned history.

The recount below deliberately does not reuse the module's interval
machinery: lines are re-derived as direct strict inequalities in
cents, the 4h bounds as a separate float loop over the bars, and
every flip push is checked by actually moving the end print just
past it (and half of it) and watching the direct predicate. The
pins are what the locked snapshots measured; a changed snapshot,
oracle rule or definition must fail loudly. No pin moves a design
constant, and one test says so outright.
"""
import math
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import intrabar_backtest as ib  # noqa: E402
import stress_false_positives_backtest as fp  # noqa: E402
import twap_backtest as tb  # noqa: E402

RUN = fp.run_all()


def record(start=10_000, end=10_000, hour=10_000, quarter=10_000):
    return {"hour": {"start_spot_cents": start, "end_spot_cents": end,
                     "hour_twap_cents": hour, "start_s": 0, "end_s": 3600},
            "quarter_cents": quarter}


def direct_fires(rec, line, end=None):
    """The lines again, from their definitions, no intervals."""
    h = rec["hour"]
    e = Fraction(h["end_spot_cents"] if end is None else end)
    s, twap = h["start_spot_cents"], h["hour_twap_cents"]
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


class HandCheckedArithmetic(unittest.TestCase):
    def test_lag_interval_is_asymmetric_and_boundaries_are_silent(self):
        # H = 10,200, lag 2%: silent E in [10200/1.02, 10200/0.98]
        # = [10,000, 10,408.163...]. Exactly 10,000 is silent (the
        # lag is exactly 2%); one cent lower fires.
        self.assertEqual(fp.nonfire_intervals(10_000, 10_200, "lag>2%"),
                         [(Fraction(10_000), Fraction(510_000, 49))])
        self.assertFalse(fp.fires(record(end=10_000, hour=10_200), "lag>2%"))
        self.assertTrue(fp.fires(record(end=9_999, hour=10_200), "lag>2%"))
        self.assertFalse(fp.fires(record(end=12_000), "endpoint>20% (published)"))
        self.assertTrue(fp.fires(record(end=12_001), "endpoint>20% (published)"))

    def test_classification_zones_and_costs_by_hand(self):
        records = [
            record(end=10_600, hour=10_600, quarter=10_700),  # FP, useless
            record(end=10_000, hour=10_300, quarter=10_050),  # material
            record(end=10_000, hour=10_150, quarter=10_140),  # grey, weak
            record(),                                          # silent
            record(end=10_000, hour=10_300, quarter=None),     # refused q
        ]
        # Endpoint 5% fires only the first (lag 0): one false
        # positive of two no-material hours, useless because the
        # quarter is farther from the end print than the hour is.
        r = fp.classify(records, "endpoint>5%")
        self.assertEqual((r["fired"], r["false_positives"], r["useless"],
                          r["no_material_hours"], r["missed_material"]),
                         (1, 1, 1, 2, 2))
        self.assertEqual(r["false_positive_rate"], Fraction(1, 2))
        # Lag 1% fires the material, grey and refused hours; the
        # grey one buys 0.1pp (weak), the refused one is never
        # averaged in as a benefit.
        r = fp.classify(records, "lag>1%")
        self.assertEqual((r["fired"], r["false_positives"], r["grey"],
                          r["material_fired"], r["weak"],
                          r["refused_quarter"]), (3, 0, 1, 2, 1, 1))

    def test_flip_pushes_by_hand(self):
        # Flat hour, lag 2%: down is cheaper, 1 - 1/1.02 = 1.9608%,
        # because the end print is the lag's denominator.
        flip = fp.flip_push(record(), "lag>2%")
        self.assertEqual((flip["state"], flip["direction"]), ("induce", "down"))
        self.assertEqual(flip["push"], Fraction(1, 51))
        # Fired endpoint hour, E = 11,000 against a 10,500 boundary:
        # suppressing costs 1 - 10500/11000 = 4.5454...% down.
        flip = fp.flip_push(record(end=11_000), "endpoint>5%")
        self.assertEqual((flip["state"], flip["direction"], flip["push"]),
                         ("suppress", "down", Fraction(1, 22)))
        # An "or" line whose silent intervals do not overlap (start
        # 10,000, hour TWAP 12,000) fires at every end print.
        flip = fp.flip_push(record(hour=12_000), "lag>2% or endpoint>5%")
        self.assertEqual(flip["state"], "always_fires")
        for end in (5_000, 10_000, 11_000, 12_000, 20_000):
            self.assertTrue(direct_fires(record(hour=12_000),
                                         "lag>2% or endpoint>5%", end))

    def test_selection_prize_is_settlement_value_not_price_gap(self):
        # E = Q = 10,000, H = 11,000: settling at the hour pays
        # 10/11 of notional in spot value, at the quarter 1; the
        # prize is 1/11, not the 10% price gap.
        self.assertEqual(fp.selection_prize(record(hour=11_000)),
                         Fraction(1, 11))
        self.assertIsNone(fp.selection_prize(record(quarter=None)))

    def test_bar_bounds_are_necessary_conditions_per_hour(self):
        flat = (0, 100.0, 100.0, 100.0, 100.0)
        for line in fp.BOUND_LINES:
            self.assertEqual(fp.bar_possible_hours(flat, line), 0)
        # A 4% bar closing at its high: no endpoint-5% hour can hide
        # in it, yet every hour could in principle carry 2% lag --
        # OHLC knows no duration, which is why the lag bound is loose.
        bar = (0, 100.0, 104.0, 100.0, 104.0)
        self.assertEqual(fp.bar_possible_hours(bar, "endpoint>5%"), 0)
        self.assertEqual(fp.bar_possible_hours(bar, "lag>2%"), 4)
        # Exactly 20% of range never crosses a strict 20% line.
        self.assertEqual(fp.bar_possible_hours(
            (0, 100.0, 120.0, 100.0, 120.0), "endpoint>20% (published)"), 0)

    def test_drag_caps_against_the_oracle_itself(self):
        up, down = fp.drag_caps()
        self.assertEqual((up, down), (Fraction(1, 99), Fraction(1, 101)))
        median = tb.oracle.attested_median
        # Two of four pushed to just inside the cap (venues move
        # twice the drag): the median follows; past it, no price.
        inside = 100 * (1 + 2 / 99) - 0.001
        price, kept, _d, _f = median({"A": 100.0, "B": 100.0,
                                      "C": inside, "D": inside})
        self.assertAlmostEqual(price, 100 * (1 + 1 / 99), places=2)
        self.assertEqual(len(kept), 4)
        with self.assertRaises(tb.oracle.SourceDisagreementError):
            median({"A": 100.0, "B": 100.0, "C": 102.03, "D": 102.03})
        # Two of three: the push is the drag, same cap.
        with self.assertRaises(tb.oracle.SourceDisagreementError):
            median({"A": 100.0, "C": 101.02, "D": 101.02})
        price, *_ = median({"A": 100.0, "C": 100 * (1 - 1 / 101),
                            "D": 100 * (1 - 1 / 101)})
        self.assertAlmostEqual(price, 100 * (1 - 1 / 101), places=9)

    def test_sustained_and_refusal_surfaces(self):
        # 0.5% of TWAP at a 1/99 drag: 29.7 minutes of an hour,
        # 7.425 of a quarter -- the shortened window is four times
        # cheaper in duration, exactly.
        s = fp.sustained_painting()
        self.assertAlmostEqual(s["0.005"]["60m"], 29.7)
        self.assertAlmostEqual(s["0.005"]["15m"], 7.425)
        self.assertEqual(fp.refusal_surface(), {
            "one_bad_of_four_plus_50pct": 100.0,
            "two_bad_of_four_plus_3pct": None,
            "three_bad_of_four_plus_5pct": 105.0,
            "hour_missing_one_minute_attests": True,
            "hour_missing_two_consecutive_attests": False})

    def test_no_design_constant_moved(self):
        self.assertFalse(tb.stress_twap.stress_window_fires(10_000, 12_000))
        self.assertTrue(tb.stress_twap.stress_window_fires(10_000, 12_001))
        self.assertEqual((tb.stress_twap.NORMAL_WINDOW_SECONDS,
                          tb.stress_twap.STRESS_WINDOW_SECONDS), (3600, 900))
        self.assertEqual(tb.oracle.DISCARD_TOL, 0.01)


class IndependentRecount(unittest.TestCase):
    def test_every_line_recounted_from_direct_inequalities(self):
        subsets = [RUN["records"]] + RUN["quartile_records"]
        tables = [RUN["all_lines"]] + RUN["quartile_lines"]
        for records, table in zip(subsets, tables):
            for line in fp.LINES:
                fired = [r for r in records if direct_fires(r, line)]
                lags = [Fraction(abs(r["hour"]["hour_twap_cents"]
                                     - r["hour"]["end_spot_cents"]),
                                 r["hour"]["end_spot_cents"])
                        for r in fired]
                self.assertEqual(table[line]["fired"], len(fired), line)
                self.assertEqual(table[line]["false_positives"],
                                 sum(l <= Fraction(1, 100) for l in lags),
                                 line)
                self.assertEqual(table[line]["material_fired"],
                                 sum(l > Fraction(1, 50) for l in lags), line)

    def test_every_flip_push_actually_flips_and_half_does_not(self):
        for line in ("endpoint>5%", "lag>2%", "lag>2% or endpoint>5%"):
            for rec in RUN["records"]:
                flip = fp.flip_push(rec, line)
                if flip["push"] is None:
                    self.assertTrue(direct_fires(rec, line))
                    continue
                end = Fraction(rec["hour"]["end_spot_cents"])
                sign = 1 if flip["direction"] == "up" else -1
                past = end * (1 + sign * (flip["push"] + Fraction(1, 10**6)))
                half = end * (1 + sign * flip["push"] / 2)
                was = direct_fires(rec, line)
                self.assertEqual(direct_fires(rec, line, past), not was,
                                 (line, rec["hour"]["end_s"]))
                if flip["push"]:
                    self.assertEqual(direct_fires(rec, line, half), was,
                                     (line, rec["hour"]["end_s"]))

    def test_4h_bounds_recounted_in_floats(self):
        _man, bars = ib.load_ohlc()
        calm = set(RUN["calm_month_bounds"]["months"])
        from datetime import datetime, timezone
        rows = [b for b in bars
                if datetime.fromtimestamp(b[0] / 1000, timezone.utc)
                .strftime("%Y-%m") in calm]
        self.assertEqual(len(rows), RUN["calm_month_bounds"]["bars"])
        for line, x, kind in (("endpoint>20% (published)", .20, "e"),
                              ("endpoint>5%", .05, "e"),
                              ("lag>2%", .02, "l")):
            total = 0
            for _t, o, h, l, c in rows:
                self.assertEqual(_t % (4 * 3600 * 1000), 0)  # hours nest
                wide = h / l > 1 + x
                if kind == "e":
                    total += (h / o > 1 + x or l / o < 1 - x) + 2 * wide \
                        + (c / l > 1 + x or c / h < 1 - x)
                else:
                    total += 3 * wide + (h / c > 1 + x or l / c < 1 - x)
            self.assertEqual(total, RUN["calm_month_bounds"]["possible"][line],
                             line)

    def test_one_day_volatility_recounted_from_the_snapshot(self):
        man, rows = tb.load_minutes()
        samples = dict(tb.minute_samples(rows)[0])
        day = next(d for d in RUN["ranked"]["days"]
                   if d["month"] == "2020-03")
        returns = [math.log(samples[t + 60] / samples[t])
                   for t in range(day["day_s"], day["day_s"] + 86_400, 60)
                   if t in samples and t + 60 in samples]
        self.assertEqual(len(returns), day["returns"])
        self.assertAlmostEqual(
            math.sqrt(sum(r * r for r in returns) / len(returns)),
            day["rms"], places=12)


class PinnedHistory(unittest.TestCase):
    def test_day_ranking_and_its_bias(self):
        ranked = RUN["ranked"]
        self.assertEqual([len(q) for q in ranked["quartiles"]],
                         [37, 38, 38, 38])
        self.assertEqual([len(q) for q in RUN["quartile_records"]],
                         [885, 912, 912, 893])
        # The two excluded days are crash days, by coverage.
        self.assertEqual([(d["month"], d["returns"])
                          for d in ranked["excluded"]],
                         [("2020-03", 677), ("2022-05", 1075)])
        self.assertEqual(RUN["excluded_day_hours"], 20)
        # The calm quartile is mostly one month: concentration is a
        # qualifier, so it is pinned where a reader can see it.
        calm = ranked["quartiles"][0]
        self.assertEqual(sum(d["month"] == "2022-11" for d in calm), 22)

    def test_calm_days_exact(self):
        calm = RUN["quartile_lines"][0]
        for line in ("endpoint>20% (published)", "endpoint>5%",
                     "endpoint>3%", "lag>2%", "lag>2% or endpoint>5%"):
            self.assertEqual(calm[line]["fired"], 0, line)
            self.assertEqual(calm[line]["false_positive_rate"], 0, line)
        self.assertEqual(calm["lag>2%"]["no_material_hours"], 876)
        self.assertEqual(calm["lag>2%"]["material_hours"], 0)
        # Only the 1% lag line speaks in calm, and only in grey.
        self.assertEqual((calm["lag>1%"]["fired"], calm["lag>1%"]["grey"],
                          calm["lag>1%"]["weak"]), (9, 9, 1))
        # The gradient: material lag lives in the top half.
        self.assertEqual([q["lag>2%"]["material_hours"]
                          for q in RUN["quartile_lines"]], [0, 0, 7, 44])

    def test_all_crash_hours_agree_with_the_boundaries_round(self):
        a = RUN["all_lines"]
        self.assertEqual([a[l]["fired"] for l in
                          ("endpoint>3%", "endpoint>5%", "endpoint>7.5%",
                           "endpoint>10%", "endpoint>20% (published)",
                           "lag>1%", "lag>2%")],
                         [82, 14, 5, 1, 0, 276, 53])
        self.assertEqual((a["endpoint>5%"]["false_positives"],
                          a["endpoint>5%"]["missed_material"],
                          a["endpoint>3%"]["false_positives"]), (1, 40, 13))
        self.assertEqual((a["lag>2%"]["useless"], a["lag>2%"]["weak"],
                          a["lag>1%"]["weak"]), (1, 2, 36))

    def test_calm_month_bounds(self):
        self.assertEqual(len(RUN["months_ranked"]), 83)
        self.assertEqual(RUN["partial_months"], ["2026-12"])
        b = RUN["calm_month_bounds"]
        self.assertEqual((len(b["months"]), b["bars"], b["clock_hours"],
                          b["unmeasured_hours"]), (20, 3690, 14760, 0))
        self.assertEqual(b["possible"], {
            "endpoint>20% (published)": 0, "endpoint>5%": 28,
            "endpoint>3%": 241, "lag>2%": 1089, "lag>1%": 5092})
        self.assertEqual(RUN["all_month_bounds"]["possible"]
                         ["endpoint>20% (published)"], 21)
        self.assertEqual(RUN["all_month_bounds"]["unmeasured_hours"], 4)

    def test_selection_attack_prices(self):
        a = RUN["attacks"]
        # The published line cannot be flipped within the cap on any
        # measured hour; the candidates can, in named numbers.
        self.assertEqual((a["endpoint>20% (published)"]["feasible_induce"],
                          a["endpoint>20% (published)"]["feasible_suppress"],
                          a["endpoint>20% (published)"]["best_feasible"]),
                         (0, 0, None))
        self.assertEqual((a["endpoint>5%"]["feasible_induce"],
                          a["endpoint>5%"]["feasible_suppress"]), (22, 6))
        self.assertEqual((a["lag>2%"]["feasible_induce"],
                          a["lag>2%"]["feasible_suppress"],
                          a["lag>2%"]["feasible_prize_over_1pct"]),
                         (226, 39, 114))
        # A 1% lag line is attacker-choosable almost everywhere:
        # 3,345 of the 3,346 silent hours can be induced within cap.
        self.assertEqual(a["lag>1%"]["feasible_induce"], 3345)
        self.assertEqual(a["lag>2% or endpoint>5%"]["always_fires"], 1)
        best = a["lag>2%"]["best_feasible"]
        self.assertEqual((best["state"], best["direction"]),
                         ("suppress", "up"))
        self.assertAlmostEqual(float(best["push"]), 0.00509, places=5)
        self.assertAlmostEqual(float(best["prize"]), 0.03319, places=5)
        calm = RUN["calm_day_attacks"]
        self.assertEqual((calm["endpoint>5%"]["feasible_induce"],
                          calm["lag>2%"]["feasible_induce"],
                          calm["lag>1%"]["feasible_induce"]), (0, 9, 875))


if __name__ == "__main__":
    unittest.main()

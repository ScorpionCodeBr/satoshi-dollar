"""Pinned TWAP-time + execution stack, and independent checks.

The TWAP seconds are declared hypotheses derived from published
constants, never a TWAP price or a measured market cost; the pinned
market numbers are what the committed 4h series measured on
2026-12-18. If the series, engine, constants, or module changes,
they must be re-measured, never nudged. The independent check
re-enumerates the breaking lag from the raw CSV by a different route,
and the crossing checks re-derive the half/full window arithmetic in
exact fractions instead of trusting the module's prose.
"""
import csv
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2]))
import twap_execution_stack_backtest as ts  # noqa: E402

RUN = ts.run_all()  # one stack for the whole suite
CLOSE = RUN["modes"]["close"]
INTRA = RUN["modes"]["intrabar"]


class PublishedConstants(unittest.TestCase):
    def test_constants_are_the_published_ones(self):
        # Imported from the keeper, pinned here so a silent constant
        # move re-opens this measurement instead of riding it.
        self.assertEqual((ts.NORMAL_WINDOW, ts.STRESS_WINDOW,
                          ts.V3_CADENCE, ts.FRESHNESS,
                          ts.STRESS_FRESHNESS, ts.BAR_SECONDS),
                         (3600, 900, 600, 600, 180, 14400))

    def test_hypothesis_arithmetic(self):
        by = {h["name"]: h for h in ts.hypotheses()}
        self.assertEqual(
            {n: (h["trigger_s"], h["maturity_s"]) for n, h in by.items()},
            {"v3_normal_half": (3000, 600),
             "v3_normal_full": (4800, 600),
             "v3_stress_half": (1230, 180),
             "v3_stress_full": (1680, 180),
             "phase1_hourly_half": (6000, 600),
             "phase1_hourly_full": (7800, 600),
             "v3_normal_full_refused_8h": (33600, 29400),
             "v3_normal_full_refused_24h": (91200, 87000)})
        for h in by.values():
            self.assertEqual(h["trigger_s"], h["crossing_s"] + h["cadence_s"]
                             + h["freshness_s"] + h["refusal_s"])
            # Maturity is never charged a crossing delay.
            self.assertEqual(h["maturity_s"],
                             h["freshness_s"] + h["refusal_s"])

    def test_half_and_full_window_crossing_in_exact_fractions(self):
        # Independent of the module: rolling TWAP, window W, trigger
        # at 7/10 of entry. Linear spot 1 - t/(2W) crosses the trigger
        # at t = 3W/5; its TWAP is spot half a window ago, so the TWAP
        # crosses exactly W/2 later, at any rate.
        w = Fraction(3600)
        spot_cross = Fraction(3, 5) * w
        twap = lambda t: 1 - (t - w / 2) / (2 * w)  # noqa: E731
        self.assertEqual(twap(spot_cross + w / 2), Fraction(7, 10))
        self.assertGreater(twap(spot_cross + w / 2 - 1), Fraction(7, 10))
        # Step to exactly the trigger, then flat: the rolling TWAP
        # reaches the trigger only at the full window, and a spot
        # that stays beyond it is wholly inside the window by then.
        step = lambda t: ((w - t) * 1 + t * Fraction(7, 10)) / w  # noqa: E731
        self.assertGreater(step(w - 1), Fraction(7, 10))
        self.assertEqual(step(w), Fraction(7, 10))

    def test_negative_delay_refused(self):
        with self.assertRaises(ValueError):
            ts._extra_bars(-1)
        self.assertEqual([ts._extra_bars(s) for s in (0, 1, 14400, 14401)],
                         [0, 1, 1, 2])


class CloseDecision(unittest.TestCase):
    def test_execution_only_base_is_the_previous_measurement(self):
        base = CLOSE["base_first_loss"]
        self.assertEqual((len(CLOSE["decisions"]), CLOSE["trigger_legs"]),
                         (15213, 152))
        self.assertEqual(base["execution_lag_bars"], 24)
        self.assertAlmostEqual(base["worst_ratio"], 0.49892251035417284,
                               places=12)
        self.assertEqual((base["worst_entry"], base["worst_decision"],
                          base["worst_reason"], base["holder_loss_legs"],
                          base["below_floor"]), (387, 427, "trigger", 1, 2))
        self.assertAlmostEqual(base["max_holder_loss_usd"], 18.68, places=2)
        self.assertTrue(all(r["holder_loss_legs"] == 0
                            for r in CLOSE["base_scan"][:24]))

    def test_sub_bar_stacks_are_one_quantized_scan(self):
        # The resolution limit, proved: half, full, stress, and Phase 1
        # differ by up to 6570 s and are indistinguishable at closes.
        names = [n for n in CLOSE["hypotheses"] if "refused" not in n]
        scans = [CLOSE["hypotheses"][n]["scan"] for n in names]
        self.assertTrue(all(s == scans[0] for s in scans))
        self.assertEqual(CLOSE["distinct_quantized_scans"], 3)
        for n in names:
            h = CLOSE["hypotheses"][n]
            self.assertEqual(h["extra_bars"],
                             {"trigger": 1, "maturity": 1})
            self.assertEqual(h["first_loss"]["execution_lag_bars"], 23)

    def test_continuous_budget_and_refusals(self):
        want = {"v3_normal_half": (91.167, 95.167, 23),
                "v3_normal_full": (90.667, 94.667, 23),
                "v3_stress_full": (91.533, 95.533, 23),
                "phase1_hourly_full": (89.833, 93.833, 23),
                "v3_normal_full_refused_8h": (82.667, 86.667, 21),
                "v3_normal_full_refused_24h": (66.667, 70.667, 17)}
        for name, (clean, loss, bars) in want.items():
            h = CLOSE["hypotheses"][name]
            self.assertAlmostEqual(h["budget"]["execution_h_to_last_clean"],
                                   clean, places=3)
            self.assertAlmostEqual(h["budget"]["execution_h_to_first_loss"],
                                   loss, places=3)
            self.assertEqual(h["first_loss"]["execution_lag_bars"], bars)
            # Same leg breaks in every row: the stack moves the clock,
            # it does not invent a new worst entry on this path.
            self.assertEqual(h["first_loss"]["worst_entry"], 387)

    def test_stack_alone_already_rides_below_floor_lows(self):
        x = CLOSE["hypotheses"]["v3_normal_full"]["exposure"]
        self.assertEqual((x["legs"], x["low_below_floor"]), (15212, 22))
        self.assertAlmostEqual(x["worst_low_ratio"], 0.4502, places=4)
        y = CLOSE["hypotheses"]["v3_normal_full_refused_24h"]["exposure"]
        self.assertEqual(y["low_below_floor"], 44)
        self.assertAlmostEqual(y["worst_low_ratio"], 0.4133, places=4)


class IntrabarDecision(unittest.TestCase):
    def test_earlier_decision_same_breaking_leg(self):
        self.assertEqual((RUN["intrabar_earlier_entries"],
                          RUN["intrabar_max_shift_bars"],
                          RUN["intrabar_same_entries"],
                          INTRA["trigger_legs"]), (176, 40, 15037, 267))
        self.assertAlmostEqual(INTRA["base_scan"][0]["worst_ratio"],
                               0.6057, places=4)
        self.assertAlmostEqual(CLOSE["base_scan"][0]["worst_ratio"],
                               0.5714, places=4)
        # The March 2020 leg that breaks decided in the same bar either
        # way, so the close margin does not move; the intra-bar
        # exposure does.
        self.assertEqual(INTRA["base_first_loss"]["execution_lag_bars"], 24)
        self.assertEqual(INTRA["base_first_loss"]["worst_entry"], 387)
        x = INTRA["hypotheses"]["v3_normal_full"]["exposure"]
        self.assertEqual(x["low_below_floor"], 14)
        self.assertAlmostEqual(x["worst_low_ratio"], 0.4773, places=4)


class IndependentEnumeration(unittest.TestCase):
    def test_breaking_lag_from_the_raw_csv(self):
        # Different route: raw closes, the engine's stated rule
        # restated here (30% or 42 bars of 4h, the one missing bar
        # making time, not count, the maturity test), no module code.
        path = HERE.parent / "data" / RUN["manifest"]["file"]
        with path.open() as fh:
            rows = [(int(r["open_time_ms"]), float(r["close_usdt"]))
                    for r in csv.DictReader(fh)]
        self.assertEqual(len(rows), 15255)
        week = 7 * 86_400_000
        decisions = {}
        for i, (t0, p0) in enumerate(rows):
            for j in range(i + 1, min(len(rows), i + 60)):
                if abs(rows[j][1] / p0 - 1) >= 0.30 \
                        or rows[j][0] - t0 >= week:
                    decisions[i] = j
                    break
        self.assertEqual(len(decisions), 15213)
        self.assertEqual(decisions[387], 427)
        worst = {}
        for lag in range(0, 30):
            ratios = [(rows[j + lag][1] / rows[i][1], i)
                      for i, j in decisions.items() if j + lag < len(rows)]
            worst[lag] = min(ratios)
        self.assertTrue(all(worst[lag][0] >= 0.5 for lag in range(24)))
        self.assertEqual(worst[24][1], 387)
        self.assertAlmostEqual(worst[24][0],
                               CLOSE["base_first_loss"]["worst_ratio"],
                               places=12)
        # One quantized TWAP bar is exactly this scan shifted by one.
        self.assertAlmostEqual(
            CLOSE["hypotheses"]["v3_normal_full"]["scan"][23]["worst_ratio"],
            worst[24][0], places=12)


if __name__ == "__main__":
    unittest.main()

"""Pinned TWAP price channel + execution delay, independently checked.

The delays are declared hypotheses; the market numbers are what the
locked minute snapshots measured on 2026-12-18. If a snapshot, the
oracle, the engine, or a constant changes, they must be re-measured,
never nudged. The independent checks re-derive the holder's coins
from the spec formula instead of the engine, read execution spots
back out of the raw CSV by a different route, and verify the
staleness-times-post-move identity leg by leg.
"""
import csv
import statistics
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2]))
import twap_price_channel_backtest as pc  # noqa: E402

RUN = pc.run_all()  # one replay of the 25 locked months for the suite
CRASH = RUN["groups"]["crash"]["summary"]
CALM = RUN["groups"]["calm"]["summary"]


class DenominatorsAndConstants(unittest.TestCase):
    def test_published_freshness_bounds_are_the_delays_used(self):
        self.assertEqual(pc.DELAYS_S,
                         (0, 180, 600, 3600, 14400, 28800, 86400))
        self.assertEqual((pc.STRESS_FRESHNESS, pc.FRESHNESS), (180, 600))

    def test_groups_are_selected_and_separate(self):
        self.assertEqual(CRASH["months"], ["2020-03", "2021-05", "2022-05",
                                           "2022-06", "2022-11"])
        self.assertEqual(len(CALM["months"]), 20)
        self.assertFalse(set(CRASH["months"]) & set(CALM["months"]))
        self.assertEqual((CRASH["clock_hours"], CRASH["attested_hours"],
                          CRASH["refused_hours"]), (3672, 3622, 50))
        self.assertEqual((CALM["clock_hours"], CALM["attested_hours"],
                          CALM["refused_hours"]), (14760, 14759, 1))
        self.assertEqual((CRASH["legs"], CRASH["common_legs"],
                          CRASH["trigger_legs"]), (2782, 2662, 363))
        self.assertEqual((CALM["legs"], CALM["common_legs"],
                          CALM["trigger_legs"]), (11399, 10919, 0))

    def test_stress_window_never_attested_on_a_clock_hour(self):
        # The measured price is the plain one-hour TWAP in every
        # attested hour of both groups; the stress window's benefit
        # is not in these numbers and may not be claimed from them.
        self.assertEqual((CRASH["stress_hours"], CALM["stress_hours"],
                          CRASH["stress_exits"], CALM["stress_exits"]),
                         (0, 0, 0, 0))

    def test_snapshots_are_close_only(self):
        # Liquidity is open because the data cannot close it; a
        # volume column must fail loudly, not upgrade the claim.
        for group in RUN["groups"].values():
            for month in group["month_results"]:
                self.assertEqual(month["manifest"]["columns"],
                                 pc.CLOSE_ONLY_COLUMNS)


class MeasuredChannel(unittest.TestCase):
    def test_attested_staleness_is_conditional_and_bounded_here(self):
        self.assertAlmostEqual(CRASH["hour_staleness_min"], 0.9497, 4)
        self.assertAlmostEqual(CRASH["hour_staleness_max"], 1.0766, 4)
        self.assertEqual(CRASH["hours_abs_staleness_over_1pct"], 277)
        self.assertEqual(CRASH["hours_abs_staleness_over_5pct"], 2)
        # Refused hours, market diagnostic: worse on both sides.
        self.assertAlmostEqual(CRASH["refused_staleness_min"], 0.8800, 4)
        self.assertAlmostEqual(CRASH["refused_staleness_max"], 1.1039, 4)
        self.assertLess(CRASH["refused_staleness_min"],
                        CRASH["hour_staleness_min"])
        self.assertAlmostEqual(CALM["hour_staleness_min"], 0.9811, 4)
        self.assertEqual(CALM["hours_abs_staleness_over_5pct"], 0)

    def test_crash_delay_scan_common_denominator(self):
        worst = {d: round(CRASH["common"][d]["worst_frac"], 4)
                 for d in pc.DELAYS_S}
        self.assertEqual(worst, {0: 0.9497, 180: 0.9054, 600: 0.9454,
                                 3600: 0.8287, 14400: 0.7296,
                                 28800: 0.7834, 86400: 0.5272})
        # Exact-delay execution is non-monotonic: the 180s worst leg
        # rebounded by 600s. The worst minute inside the delay is
        # the adverse-timing reading, and it does not rebound.
        self.assertLess(CRASH["common"][180]["worst_frac"],
                        CRASH["common"][600]["worst_frac"])
        self.assertAlmostEqual(CRASH["common"][600]["worst_frac_in_delay"],
                               0.8974, 4)
        self.assertEqual(
            [CRASH["common"][d]["below_095"] for d in pc.DELAYS_S],
            [1, 1, 1, 13, 76, 179, 545])
        self.assertEqual(CRASH["engine_shortfall_legs"], 0)
        self.assertAlmostEqual(CRASH["worst_attested_exit_ratio"],
                               0.6248, 4)

    def test_delay_is_unhedged_exposure_not_staleness(self):
        # The worst 4h leg was AHEAD at the window end; the crash
        # after it did the damage. The worst 1h leg was flat.
        four = CRASH["common"][14400]
        self.assertAlmostEqual(four["worst_staleness_frac"], 1.0254, 4)
        self.assertAlmostEqual(four["worst_post_move"], 0.7115, 4)
        self.assertAlmostEqual(CRASH["common"][3600]
                               ["worst_staleness_frac"], 0.9980, 4)
        self.assertAlmostEqual(CRASH["common"][86400]["worst_post_move"],
                               0.5355, 4)

    def test_calm_delay_scan(self):
        self.assertEqual(
            {d: round(CALM["common"][d]["worst_frac"], 4)
             for d in pc.DELAYS_S},
            {0: 0.9811, 180: 0.9745, 600: 0.9743, 3600: 0.9509,
             14400: 0.9441, 28800: 0.9285, 86400: 0.9138})
        self.assertEqual(CALM["common"][86400]["below_090"], 0)
        self.assertAlmostEqual(CALM["common"][86400]
                               ["worst_frac_in_delay"], 0.8756, 4)

    def test_censoring_and_market_through_refusals(self):
        # Longer delays drop the snapshot's last day, counted; the
        # common denominator is the 24h set, and no available worst
        # is worse than the common one here.
        self.assertEqual([CRASH["available"][d]["censored"]
                          for d in pc.DELAYS_S],
                         [0, 5, 5, 5, 20, 40, 120])
        self.assertEqual([CALM["available"][d]["censored"]
                          for d in pc.DELAYS_S],
                         [0, 20, 20, 20, 80, 160, 480])
        for summary in (CRASH, CALM):
            for d in pc.DELAYS_S:
                self.assertEqual(summary["available"][d]["worst_frac"],
                                 summary["common"][d]["worst_frac"])
                self.assertEqual(summary["common"][d]["max_overshoot_s"], 0)
        # The market printed through minutes the oracle refused.
        self.assertEqual(CRASH["common"][86400]
                         ["executions_without_oracle_sample"], 29)
        self.assertGreater(CRASH["common"][86400]["dispersion_max"], 0.05)


class IndependentChecks(unittest.TestCase):
    def test_coins_match_the_spec_formula_and_never_move(self):
        # Every leg settled inside the range (worst attested ratio
        # 0.6248x crash, 0.8681x calm, none at a tail), so the spec
        # formula is M / attested, derived here without the engine.
        for summary in (CRASH, CALM):
            for leg in summary["all_legs"]:
                self.assertGreater(leg["exit_ratio"], 0.5)
                self.assertLess(leg["exit_ratio"], 2.0)
                self.assertAlmostEqual(leg["holder_btc"],
                                       pc.MINT / (leg["exit"] / 100),
                                       places=12)
                zero = leg["executions"][0]
                self.assertAlmostEqual(
                    zero["holder_frac"],
                    leg["end_spot_cents"] / leg["exit"], places=12)
                for got in leg["executions"].values():
                    # Staleness x real post-move, exactly.
                    self.assertAlmostEqual(
                        got["holder_frac"],
                        zero["holder_frac"] * got["spot"] / zero["spot"],
                        places=12)

    def test_execution_spots_read_back_from_the_raw_csv(self):
        # May 2021's 180s worst leg and March 2020's 4h worst leg,
        # re-read from the committed CSVs by open time, median of
        # the venues present -- no module loader in the route.
        cases = (("btc_1m_closes_2021_05.csv", CRASH["common"][180]),
                 ("btc_1m_closes_2020_03.csv", CRASH["common"][14400]))
        for name, summary in cases:
            with open(HERE.parent / "data" / name) as handle:
                rows = {int(r["open_time_s"]): r
                        for r in csv.DictReader(handle)}
            row = rows[summary["worst_actual_s"] - 60]
            prices = [float(v) for k, v in row.items()
                      if k != "open_time_s" and v != ""]
            self.assertEqual(statistics.median(prices),
                             summary["worst_spot"])


if __name__ == "__main__":
    unittest.main()

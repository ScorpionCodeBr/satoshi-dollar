"""Pinned lag/slippage sensitivity, equivalence, and independent checks.

The pinned numbers are what the committed series measured on
2026-12-18 under declared delays and declared basis-point hypotheses;
the bps are inputs, never measured liquidity. If the series, engine,
or module changes, they must be re-measured, never nudged. The
independent check recomputes the breaking lag from the raw CSV by a
different route, and the equivalence test proves the wrapper IS the
published replay at lag 0 / 0 bps before any new number is believed.
"""
import csv
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2]))
import historical_backtest as hb  # noqa: E402
import roll_execution_backtest as rx  # noqa: E402
from simulate import simulate_price_path  # noqa: E402

RUN = rx.run_all()  # one sensitivity for the whole suite


class Equivalence(unittest.TestCase):
    def test_lag0_zero_bps_is_the_published_chain_leg_for_leg(self):
        published = simulate_price_path(RUN["obs"])
        mine = RUN["chains"][(0, 0)]
        self.assertEqual(len(mine["legs"]), 365)
        self.assertEqual(len(mine["legs"]), len(published["legs"]))
        for leg, ref in zip(mine["legs"], published["legs"]):
            self.assertEqual(leg["reason"], ref["reason"])
            self.assertEqual(leg["p0"], ref["p0"])
            self.assertEqual(leg["p_execution"], ref["p1"])
            self.assertAlmostEqual(leg["settled"]["hp_leg_pnl_usd"],
                                   ref["hp_leg_pnl_usd"], places=9)
            self.assertAlmostEqual(leg["settled"]["holder_shortfall_usd"],
                                   ref["holder_shortfall_usd"], places=9)
        self.assertAlmostEqual(mine["hp_pnl_usd"], 64820.57, places=2)
        self.assertAlmostEqual(mine["hp_pnl_usd"],
                               published["hp_net_pnl_usd"], places=9)
        self.assertEqual(mine["holder_loss_usd"], 0.0)
        self.assertIsNone(mine["stopped"])

    def test_haircut_moves_money_not_the_path(self):
        # Until a leg dies, the next anchor is the market close, so a
        # deviation cannot buy a cheaper entry or change the legs.
        base = RUN["chains"][(6, 0)]["legs"]
        haircut = RUN["chains"][(6, 1000)]["legs"]
        self.assertEqual([(l["entry"], l["execution"]) for l in base],
                         [(l["entry"], l["execution"]) for l in haircut])

    def test_inputs_are_refused_not_repaired(self):
        for lag, bps in ((-1, 0), (1.5, 0), (True, 0), (0, -1),
                         (0, 10_000), (0, "50")):
            with self.assertRaises(ValueError):
                rx._check(lag, bps)


class PinnedLags(unittest.TestCase):
    # lag: legs, worst exact, window worst, delay-low worst,
    # lows under floor, breaking bps exact, breaking bps window
    FACTS = {
        0: (15213, 0.571372, 0.571372, None, 0, 1251.65, 1251.65),
        1: (15212, 0.615089, 0.571372, 0.450209, 22, 1873.44, 1251.65),
        2: (15211, 0.641112, 0.571372, 0.450209, 22, 2203.29, 1251.65),
        6: (15207, 0.582567, 0.524539, 0.413307, 44, 1419.76, 470.55),
        12: (15201, 0.587845, 0.524539, 0.413307, 50, 1496.80, 470.55),
        24: (15189, 0.498923, 0.498923, 0.413307, 62, 0.0, 0.0),
        42: (15171, 0.554835, 0.498923, 0.413307, 80, 990.91, 0.0),
    }

    def test_lag_facts(self):
        for lag, (legs, worst, window, low, lows, b_exact, b_win) \
                in self.FACTS.items():
            f = RUN["lag_facts"][lag]
            self.assertEqual(f["legs"], legs, lag)
            self.assertEqual(f["excluded_past_end"], lag, lag)
            self.assertEqual(f["trigger_legs"], 152, lag)
            self.assertAlmostEqual(f["worst_ratio"], worst, places=6)
            self.assertAlmostEqual(f["window_worst_ratio"], window, places=6)
            if low is None:
                self.assertIsNone(f["delay_low_worst_ratio"])
            else:
                self.assertAlmostEqual(f["delay_low_worst_ratio"], low,
                                       places=6)
            self.assertEqual(f["delay_low_below_floor"], lows, lag)
            self.assertAlmostEqual(f["breaking_bps_exact"], b_exact, places=2)
            self.assertAlmostEqual(f["breaking_bps_window"], b_win, places=2)
            self.assertEqual(f["above_cap"], 0, lag)

    def test_one_bar_of_delay_marks_the_hinge_under_the_floor(self):
        # The intra-bar round's hinge, from the other side: with the
        # trigger executed at its close no entry touched 0.5x; the
        # very next bar traded 0.4502x of the worst entry. One bar of
        # execution delay puts 22 entries under the floor inside a
        # bar, while every close still settles the holder whole.
        self.assertEqual(RUN["grid"][(1, 0)]["holder_loss_legs"], 0)
        self.assertEqual(RUN["lag_facts"][1]["delay_low_below_floor"], 22)
        w = RUN["lag_facts"][0]["worst_leg"]
        self.assertEqual((w["p0"], w["p_decision"]), (8400.83, 4800.0))

    def test_deviation_grid(self):
        # (holder-short legs, max loss $, dead legs) per lag, in
        # DEVIATION_BPS order. All zeros are the finding, not a typo:
        # at closes the holder's margin is percent, the HP's is not.
        grid = {
            24: [(1, 18.68, 2), (3, 28.66, 3), (8, 68.59, 8),
                 (12, 118.49, 12), (14, 268.21, 14), (19, 517.75, 19),
                 (20, 1016.81, 20)],
            42: [(0, 0.0, 0)] * 6 + [(1, 10.09, 1)],
        }
        for lag in (0, 1, 2, 6, 12):
            grid[lag] = [(0, 0.0, 0)] * 7
        for lag, cells in grid.items():
            for bps, (short, loss, dead) in zip(rx.DEVIATION_BPS, cells):
                g = RUN["grid"][(lag, bps)]
                self.assertEqual(g["holder_loss_legs"], short, (lag, bps))
                self.assertAlmostEqual(g["max_holder_loss_usd"], loss,
                                       places=2)
                self.assertEqual(g["dead_legs"], dead, (lag, bps))

    def test_hp_loses_half_far_oftener_than_the_holder_loses_anything(self):
        self.assertEqual([RUN["grid"][(l, 0)]["hp_lost_half_legs"]
                          for l in rx.LAG_BARS],
                         [119, 120, 127, 131, 149, 174, 233])
        self.assertEqual(RUN["grid"][(42, 1000)]["hp_lost_half_legs"], 813)


class ThresholdScan(unittest.TestCase):
    def test_first_break_and_the_luck_after_it(self):
        scan = RUN["scan"]
        self.assertEqual(len(scan), 85)
        self.assertEqual([x["lag_bars"] for x in scan
                          if x["holder_loss_legs"]],
                         [24, 57, 60] + list(range(62, 85)))
        first = scan[24]
        self.assertAlmostEqual(first["worst_ratio"], 0.498923, places=6)
        self.assertEqual((first["below_floor"], first["holder_loss_legs"]),
                         (2, 1))
        self.assertAlmostEqual(first["max_holder_loss_usd"], 18.68, places=2)
        self.assertEqual(first["worst_reason"], "trigger")
        # The lag before it, and a full cycle of delay, are clean at
        # closes: exact-lag tolerance is non-monotonic and the window
        # column is the one that may be quoted as tolerance.
        self.assertEqual(scan[23]["below_floor"], 0)
        self.assertAlmostEqual(scan[23]["window_worst_ratio"], 0.522973,
                               places=6)
        self.assertEqual(scan[42]["holder_loss_legs"], 0)
        self.assertEqual(scan[42]["window_below_floor"], 2)
        windows = [x["window_worst_ratio"] for x in scan]
        self.assertEqual(windows, sorted(windows, reverse=True))

    def test_below_the_floor_is_not_yet_a_holder_loss(self):
        # The cycle buffer covers the first sliver under 0.5x: at lag
        # 61 a leg settles 0.499943x, the HP leg is dead, and the
        # holder is still whole. Counts that merge the two overstate.
        x = RUN["scan"][61]
        self.assertAlmostEqual(x["worst_ratio"], 0.499943, places=6)
        self.assertEqual((x["below_floor"], x["holder_loss_legs"]), (1, 0))

    def test_two_cycles_of_delay_and_the_cap(self):
        x = RUN["scan"][84]
        self.assertAlmostEqual(x["worst_ratio"], 0.465336, places=6)
        self.assertEqual((x["holder_loss_legs"], x["window_below_floor"]),
                         (2, 34))
        self.assertAlmostEqual(x["max_holder_loss_usd"], 690.60, places=2)
        self.assertEqual(max(y["above_cap"] for y in RUN["scan"]), 0)

    def test_breaking_lag_recomputed_from_the_raw_csv(self):
        # Independent route: raw closes, decisions re-found inline,
        # no module code between the file and the count.
        with open(hb.DATA / "btcusdt_spot_4h_close.csv") as fh:
            rows = [(int(r["open_time_ms"]), float(r["close_usdt"]))
                    for r in csv.DictReader(fh)]
        closes = [p for _, p in rows]
        times = [t for t, _ in rows]
        for lag, expected_below, expected_worst in (
                (23, 0, 0.522973), (24, 2, 0.498923), (84, 2, 0.465336)):
            ratios = []
            for i, p0 in enumerate(closes):
                for j in range(i + 1, len(closes)):
                    if abs(closes[j] / p0 - 1) >= 0.30 or \
                            times[j] - times[i] >= 7 * 86_400_000:
                        if j + lag < len(closes):
                            ratios.append(closes[j + lag] / p0)
                        break
            self.assertEqual(sum(r < 0.5 for r in ratios), expected_below, lag)
            self.assertAlmostEqual(min(ratios), expected_worst, places=6)


class ChainsAndCosts(unittest.TestCase):
    def test_chain_by_lag(self):
        expected = {0: (365, 64820.57, 0.605695, 438004.53),
                    1: (355, 64373.29, 0.670112, 428377.73),
                    2: (348, 65270.41, 0.664190, 437271.62),
                    6: (318, 64053.43, 0.582567, 401811.86),
                    12: (283, 65118.69, 0.587845, 387967.72),
                    24: (232, 65319.57, 0.502268, 356511.63),
                    42: (183, 64343.44, 0.667541, 321777.36)}
        for lag, (legs, hp, worst, traded) in expected.items():
            c = RUN["chains"][(lag, 0)]
            self.assertEqual(len(c["legs"]), legs, lag)
            self.assertAlmostEqual(c["hp_pnl_usd"], hp, places=2)
            self.assertAlmostEqual(min(l["ratio"] for l in c["legs"]), worst,
                                   places=6)
            self.assertAlmostEqual(c["hedge_traded_usd"], traded, places=2)
            self.assertEqual(c["holder_loss_usd"], 0.0, lag)
            self.assertEqual(c["hedge_rolls_unpriced"], 0, lag)

    def test_deviation_is_a_leveraged_hp_cost_not_a_holder_one(self):
        # 10 adverse bps on the roll price, every roll, is $7,344.10
        # over the path on a $10,000 vault -- about $1,055/yr against
        # an HP fee share near $240/yr -- while 1000 bps still never
        # shorts this chain's holder. Systematic quote deviation is
        # an HP-compensation problem long before it is a peg one.
        base = RUN["chains"][(0, 0)]["hp_pnl_usd"]
        self.assertAlmostEqual(base - RUN["chains"][(0, 10)]["hp_pnl_usd"],
                               7344.10, places=2)
        self.assertAlmostEqual(base - RUN["chains"][(0, 100)]["hp_pnl_usd"],
                               73441.03, places=2)
        self.assertEqual(RUN["chains"][(0, 1000)]["holder_loss_usd"], 0.0)

    def test_the_chain_a_four_day_delay_almost_kills(self):
        # Lag 24 leaves the published chain a 0.502268x roll: 10 bps
        # of adverse deviation survives, 50 kills the dollar at leg 7
        # in March 2020 and the rest of the path never happens.
        self.assertIsNone(RUN["chains"][(24, 10)]["stopped"])
        dead = RUN["chains"][(24, 50)]
        self.assertEqual(dead["stopped"], "low_tail_settlement")
        self.assertEqual(len(dead["legs"]), 7)
        self.assertAlmostEqual(dead["holder_loss_usd"], 1.99, places=2)
        self.assertAlmostEqual(RUN["chains"][(24, 1000)]["holder_loss_usd"],
                               956.58, places=2)

    def test_hedge_slippage_is_charged_on_delta_not_collateral(self):
        # $438,004.53 of delta over 364 rolls: 50 bps is $2,190.02
        # over the path, a different animal from the $36,720.52 the
        # same 50 bps costs as roll-price deviation. Keeping the
        # channels apart is the whole point of the module.
        c = RUN["chains"][(0, 0)]
        self.assertEqual(c["hedge_rolls_priced"], 364)
        self.assertAlmostEqual(c["hedge_traded_usd"] * 50 / 10_000,
                               2190.02, places=2)
        self.assertAlmostEqual(
            c["hp_pnl_usd"] - RUN["chains"][(0, 50)]["hp_pnl_usd"],
            36720.52, places=2)


if __name__ == "__main__":
    unittest.main()

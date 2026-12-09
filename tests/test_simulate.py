#!/usr/bin/env python3
"""Tests for the SATD DLC vault math in simulate.py.

Verifies every number in WHITEPAPER.md sections 4.3, 5.3, 6.2, 6.3, 7.4
and 8, plus the boundary behaviour of the roll trigger, the insurance
fund, oracle TWAP lag / attestation staleness, and roll-trigger lag
(the TWAP-based early roll vs the DLC floor).
Standard library only; run with:

    python3 -m unittest discover -s tests -v

No network calls, no real funds.
"""
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from simulate import (  # noqa: E402
    MINT,
    P0,
    apply_insurance_fund,
    cap_crossing_hours,
    floor_before_twap_roll,
    floor_crossing_hours,
    fund_annual_income_frac,
    fund_break_even_price,
    hold_mean_return_closed_form,
    hp_breakeven_fee_closed_form,
    hp_mean_return_closed_form,
    hp_walkaway_threshold,
    hp_weekly_pnl,
    hp_year_paths,
    needs_roll,
    price_at_twap_roll_crossing,
    reattest_user_frac,
    roll_chain,
    roll_lag_path,
    roll_twap_crossing_hours,
    settle,
    settle_at_attested,
    shortfall,
    short_twap_applies,
    short_twap_user_frac,
    spot_distortion_user_frac,
    spot_trigger_move,
    stability_fee,
    twap_lag_user_frac,
    twap_of_linear_move,
    twap_window,
    years_to_fund_target,
)


class TestSettlement(unittest.TestCase):
    def test_user_always_whole_inside_range(self):
        """User ends with exactly M USD for any P1 in [0.5x, 2.0x] P0."""
        for p1 in range(45_000, 180_001, 5_000):
            r = settle(MINT, P0, p1)
            self.assertAlmostEqual(r["user_usd"], MINT, places=2)

    def test_hp_return_is_2x_move(self):
        """HP return = 2 * (P1/P0 - 1)."""
        for p1 in range(45_000, 180_001, 5_000):
            r = settle(MINT, P0, p1)
            self.assertAlmostEqual(r["hp_return"], 2 * (p1 / P0 - 1), places=9)

    def test_whitepaper_table_4_3(self):
        """Exact rows from WHITEPAPER.md section 4.3."""
        cases = [
            # p1, user_btc, hp_btc, hp_return
            (81_000, 0.123457, 0.098765, -0.20),
            (99_000, 0.101010, 0.121212, +0.20),
            (45_000, 0.222222, 0.000000, -1.00),
            (180_000, 0.055556, 0.166667, +2.00),
            (117_000, 0.085470, 0.136752, +0.60),
        ]
        for p1, user_btc, hp_btc, hp_return in cases:
            r = settle(MINT, P0, p1)
            self.assertAlmostEqual(r["user_btc"], user_btc, places=6)
            self.assertAlmostEqual(r["hp_btc"], hp_btc, places=6)
            self.assertAlmostEqual(r["hp_return"], hp_return, places=2)

    def test_hp_zero_at_floor_user_whole(self):
        """At -50% the HP gets zero and the user keeps the whole vault."""
        r = settle(MINT, P0, 45_000)
        self.assertAlmostEqual(r["hp_btc"], 0.0, places=9)
        self.assertAlmostEqual(r["user_btc"], r["total_btc"], places=9)
        self.assertAlmostEqual(r["user_usd"], MINT, places=2)


class TestRollover(unittest.TestCase):
    def test_two_leg_rollover_whitepaper_6_2(self):
        """$90k -> $117k (+30%) -> $81k (-30.8%): user stays at $10,000."""
        r1 = settle(MINT, P0, 117_000)
        self.assertAlmostEqual(r1["user_usd"], MINT, places=2)
        self.assertAlmostEqual(r1["hp_usd"], 16_000.0, places=2)
        new_lock = MINT / 117_000
        self.assertAlmostEqual(new_lock, 0.085470, places=6)
        # HP withdraws its profit on the new leg.
        self.assertAlmostEqual(r1["hp_btc"] - new_lock, 0.051282, places=6)
        self.assertAlmostEqual((r1["hp_btc"] - new_lock) * 117_000, 6_000.0, places=2)
        r2 = settle(MINT, 117_000, 81_000)
        self.assertAlmostEqual(r2["user_usd"], MINT, places=2)
        self.assertAlmostEqual(r2["hp_btc"], 0.047483, places=6)
        self.assertAlmostEqual(r2["hp_usd"], 3_846.0, places=0)
        self.assertAlmostEqual(r2["hp_return"], -0.615, places=3)

    def test_sideways_no_decay_whitepaper_6_3(self):
        """BTC $90k -> $99k -> $81k -> $90k: user $10,000, HP ends flat."""
        hp_end = None
        for p in [90_000, 99_000, 81_000, 90_000]:
            r = settle(MINT, P0, p)
            self.assertAlmostEqual(r["user_usd"], MINT, places=2)
            hp_end = r["hp_usd"]
        self.assertAlmostEqual(hp_end, MINT, places=2)

    def test_roll_trigger_boundary(self):
        """Roll fires at exactly +-30%, not at +-29% or flat."""
        self.assertTrue(needs_roll(P0, 117_000))   # +30%
        self.assertTrue(needs_roll(P0, 63_000))    # -30%
        self.assertTrue(needs_roll(P0, 180_000))   # beyond range
        self.assertFalse(needs_roll(P0, 116_100))  # +29%
        self.assertFalse(needs_roll(P0, 63_900))   # -29%
        self.assertFalse(needs_roll(P0, 90_000))   # flat


class TestFees(unittest.TestCase):
    def test_fees_whitepaper_7_4(self):
        """$10,000 / 30 days: mint $10 + stability $24.66 + redeem $10."""
        self.assertAlmostEqual(MINT * 0.001, 10.00, places=2)
        self.assertAlmostEqual(stability_fee(MINT, 0.03, 30), 24.66, places=2)
        self.assertAlmostEqual(
            MINT * 0.001 + stability_fee(MINT, 0.03, 30) + MINT * 0.001,
            44.66, places=2)

    def test_stability_fee_bounds(self):
        """Algorithmic range 1-8% APY over 30 days on $10,000."""
        self.assertAlmostEqual(stability_fee(MINT, 0.01, 30), 8.22, places=2)
        self.assertAlmostEqual(stability_fee(MINT, 0.08, 30), 65.75, places=2)


class TestGapCrashAndInsuranceFund(unittest.TestCase):
    def test_shortfall_zero_at_or_above_floor(self):
        for p1 in [45_000, 90_000, 180_000]:
            self.assertAlmostEqual(shortfall(MINT, P0, p1), 0.0, places=9)

    def test_shortfall_grows_twice_as_fast_below_floor(self):
        """Shortfall = M * (1 - 2 * P1/P0) below the floor."""
        for p1, expected in [(42_750, 500.0), (40_000, 1_111.11),
                             (30_000, 3_333.33)]:
            self.assertAlmostEqual(shortfall(MINT, P0, p1), expected, places=2)
            self.assertAlmostEqual(
                shortfall(MINT, P0, p1) / MINT, 1 - 2 * (p1 / P0), places=9)

    def test_fund_break_even_price(self):
        """A 5% fund exactly covers a gap crash down to $42,750 (-52.5%)."""
        price = fund_break_even_price(P0, 0.05)
        self.assertAlmostEqual(price, 42_750.0, places=2)
        self.assertAlmostEqual(shortfall(MINT, P0, price), 500.0, places=2)
        self.assertAlmostEqual(shortfall(MINT, P0, price) / MINT, 0.05, places=9)

    def test_insurance_fund_whitepaper_examples(self):
        """WHITEPAPER.md section 8: $200k covered, $700k -> 2% haircut."""
        supply, fund = 10_000_000.0, 500_000.0
        paid, remaining, haircut = apply_insurance_fund(supply, fund, 200_000.0)
        self.assertAlmostEqual(paid, 200_000.0, places=2)
        self.assertAlmostEqual(remaining, 0.0, places=2)
        self.assertAlmostEqual(haircut, 0.0, places=9)
        paid, remaining, haircut = apply_insurance_fund(supply, fund, 700_000.0)
        self.assertAlmostEqual(paid, 500_000.0, places=2)
        self.assertAlmostEqual(remaining, 200_000.0, places=2)
        self.assertAlmostEqual(haircut, 0.02, places=9)

    def test_insurance_fund_gap_crashes(self):
        """Gap to $40k -> 6.11% haircut; gap to $30k -> 28.33% haircut."""
        supply, fund = 10_000_000.0, 500_000.0
        for p1, expected_haircut in [(40_000, 0.0611), (30_000, 0.2833)]:
            sf_total = shortfall(MINT, P0, p1) / MINT * supply
            paid, remaining, haircut = apply_insurance_fund(supply, fund, sf_total)
            self.assertAlmostEqual(paid, 500_000.0, places=2)
            self.assertAlmostEqual(haircut, expected_haircut, places=4)


class TestRollChain(unittest.TestCase):
    def test_three_downtrend_legs(self):
        """$90k -> $63k -> $44.1k -> $30.87k: HP tops up $6,000 per leg.

        BTC falls 65.7% total. The user stays at $10,000 every leg. The HP
        pays out $4,000 per leg (2x the -30% move on the $10,000 notional)
        and must inject $6,000 per leg to reopen the vault: $28,000 total
        injected, net P&L -$18,000 (-180% of its initial $10,000 capital).
        """
        legs, summary = roll_chain(MINT, P0, [63_000, 44_100, 30_870])
        self.assertEqual(len(legs), 3)
        for leg in legs:
            self.assertAlmostEqual(leg["user_usd"], MINT, places=2)
            self.assertAlmostEqual(leg["hp_payout_usd"], 4_000.0, places=2)
            self.assertAlmostEqual(leg["hp_leg_pnl_usd"], -6_000.0, places=2)
            self.assertAlmostEqual(leg["topup_usd"], 6_000.0, places=2)
        self.assertAlmostEqual(summary["injected_usd"], 28_000.0, places=2)
        self.assertAlmostEqual(summary["withdrawn_usd"], 0.0, places=2)
        self.assertAlmostEqual(summary["hp_balance_usd"], MINT, places=2)
        self.assertAlmostEqual(summary["hp_net_pnl_usd"], -18_000.0, places=2)

    def test_down_then_up_ends_flat(self):
        """$90k -> $63k -> $81.9k: HP tops up $6,000, then withdraws $6,000.

        Chain P&L is the sum of per-leg 2x returns (-$6,000 + $6,000 = $0),
        not 2x the total -9% BTC move (-$1,800). The roll resets the base.
        """
        legs, summary = roll_chain(MINT, P0, [63_000, 81_900])
        self.assertAlmostEqual(legs[0]["topup_usd"], 6_000.0, places=2)
        self.assertAlmostEqual(legs[1]["topup_usd"], -6_000.0, places=2)
        self.assertAlmostEqual(summary["injected_usd"], 16_000.0, places=2)
        self.assertAlmostEqual(summary["withdrawn_usd"], 6_000.0, places=2)
        self.assertAlmostEqual(summary["hp_net_pnl_usd"], 0.0, places=2)

    def test_two_uptrend_legs(self):
        """$90k -> $117k -> $152.1k: HP withdraws $6,000 per leg, +$12,000."""
        legs, summary = roll_chain(MINT, P0, [117_000, 152_100])
        for leg in legs:
            self.assertAlmostEqual(leg["user_usd"], MINT, places=2)
            self.assertAlmostEqual(leg["hp_payout_usd"], 16_000.0, places=2)
            self.assertAlmostEqual(leg["hp_leg_pnl_usd"], 6_000.0, places=2)
            self.assertAlmostEqual(leg["topup_usd"], -6_000.0, places=2)
        self.assertAlmostEqual(summary["injected_usd"], MINT, places=2)
        self.assertAlmostEqual(summary["withdrawn_usd"], 12_000.0, places=2)
        self.assertAlmostEqual(summary["hp_net_pnl_usd"], 12_000.0, places=2)


class TestFundBuildup(unittest.TestCase):
    def test_annual_income_rate(self):
        """Fund income = 20% of the 3% stability fee + 0.10% per churn turn.

        Zero churn: 0.60% of supply/yr. 1x churn: 0.70%. 5x: 1.10%.
        12x (monthly full turnover): 1.80%.
        """
        for churn, expected in [(0, 0.006), (1, 0.007), (5, 0.011), (12, 0.018)]:
            self.assertAlmostEqual(
                fund_annual_income_frac(0.03, churn), expected, places=9)

    def test_years_to_5pct_target_from_zero(self):
        """$10M supply: 8.33 yrs at zero churn, 2.78 yrs at 12x churn."""
        for churn, expected in [(0, 8.33), (1, 7.14), (5, 4.55), (12, 2.78)]:
            years = years_to_fund_target(
                0.0, 0.05, fund_annual_income_frac(0.03, churn))
            self.assertAlmostEqual(years, expected, places=2)

    def test_refill_after_200k_draw(self):
        """Refilling $200k (fund 3% -> 5% of a $10M supply) takes years."""
        for churn, expected in [(0, 3.33), (1, 2.86), (5, 1.82), (12, 1.11)]:
            years = years_to_fund_target(
                0.03, 0.05, fund_annual_income_frac(0.03, churn))
            self.assertAlmostEqual(years, expected, places=2)

    def test_no_income_never_reaches_target(self):
        """With no fee income the fund never reaches its target."""
        self.assertEqual(
            years_to_fund_target(0.0, 0.05, 0.0), float("inf"))


class TestOracleStaleness(unittest.TestCase):
    def test_twap_of_linear_move_is_midpoint(self):
        """A linear move's TWAP is its midpoint (spec section 5.2)."""
        self.assertAlmostEqual(twap_of_linear_move(90_000, 63_000), 76_500.0)
        self.assertAlmostEqual(twap_of_linear_move(90_000, 117_000), 103_500.0)
        self.assertAlmostEqual(twap_of_linear_move(90_000, 90_000), 90_000.0)

    def test_twap_lag_loss_formula(self):
        """A drop of fraction m costs m / (2 - m); a rise gains the mirror.

        Checked against the formula itself, not against settle(): the
        user is paid at the TWAP (midpoint) but the BTC is worth the true
        end price, so the user keeps P_end / TWAP of the peg.
        """
        for move in [-0.05, -0.10, -0.20, -0.30]:
            p_end = P0 * (1 + move)
            m = -move
            expected_frac = (1 - m) / (1 - m / 2)
            self.assertAlmostEqual(
                twap_lag_user_frac(P0, p_end), expected_frac, places=9)
            self.assertAlmostEqual(1 - expected_frac, m / (2 - m), places=9)
        for move in [0.10, 0.30]:
            p_end = P0 * (1 + move)
            expected_frac = (1 + move) / (1 + move / 2)
            self.assertAlmostEqual(
                twap_lag_user_frac(P0, p_end), expected_frac, places=9)

    def test_twap_lag_crash_hour(self):
        """-30% in one hour: TWAP $76,500, user $8,235.29, loss 17.65%.

        Even with instant settlement after the window, the user loses
        17.65% of the peg: the 1-hour TWAP lags a genuine fast move.
        """
        twap = twap_of_linear_move(P0, 63_000)
        r = settle_at_attested(MINT, P0, twap, 63_000)
        self.assertAlmostEqual(r["user_btc"], MINT / 76_500, places=9)
        self.assertAlmostEqual(r["user_usd"], 8_235.29, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.1765, places=4)
        self.assertAlmostEqual(r["hp_usd"], 5_764.71, places=2)
        # User + HP = vault total marked at the true price.
        self.assertAlmostEqual(r["user_usd"] + r["hp_usd"], 14_000.0, places=2)

    def test_twap_lag_pump_hour_mirror(self):
        """+30% in one hour: user $11,304.35, gain 13.04%; the HP pays it."""
        twap = twap_of_linear_move(P0, 117_000)
        r = settle_at_attested(MINT, P0, twap, 117_000)
        self.assertAlmostEqual(r["user_usd"], 11_304.35, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], -0.1304, places=4)
        self.assertAlmostEqual(r["hp_usd"], 14_695.65, places=2)
        self.assertAlmostEqual(r["hp_vs_lock_usd"], 4_695.65, places=2)

    def test_payout_fixed_by_attestation(self):
        """The CET pays M / P_attest BTC whatever the true price does."""
        for p_true in [63_000, 44_100, 31_500, 117_000]:
            r = settle_at_attested(MINT, P0, 76_500, p_true)
            self.assertAlmostEqual(r["user_btc"], MINT / 76_500, places=9)
            self.assertAlmostEqual(r["user_usd"], MINT * p_true / 76_500, places=2)

    def test_attestation_delay_deepens_loss(self):
        """Attested $76,500 fixed; each further leg down costs the user."""
        cases = [
            # true price, user USD, loss fraction
            (63_000, 8_235.29, 0.1765),
            (59_850, 7_823.53, 0.2176),  # 10-min freshness bound, spec 5.3
            (56_700, 7_411.76, 0.2588),
            (44_100, 5_764.71, 0.4235),
            (31_500, 4_117.65, 0.5882),
        ]
        for p_true, user_usd, loss_frac in cases:
            r = settle_at_attested(MINT, P0, 76_500, p_true)
            self.assertAlmostEqual(r["user_usd"], user_usd, places=2)
            self.assertAlmostEqual(r["user_loss_frac"], loss_frac, places=4)

    def test_ten_minute_freshness_bound_cost(self):
        """Even the spec's max 10-minute staleness adds 4.12 points of
        user loss in a -30%/h crash (17.65% -> 21.76%)."""
        r0 = settle_at_attested(MINT, P0, 76_500, 63_000)
        # Price keeps falling at the same -30%/h rate for 10 minutes.
        r10 = settle_at_attested(MINT, P0, 76_500, 63_000 * 0.95)
        self.assertAlmostEqual(r10["user_usd"], 7_823.53, places=2)
        self.assertAlmostEqual(
            r10["user_loss_frac"] - r0["user_loss_frac"], 0.0412, places=4)

    def test_fallback_72h_stuck(self):
        """Oracle failure: 24 h + 48 h timelock, price -30% more to
        $44,100. The user loses 42.35% of the peg while the vault cannot
        settle (spec sections 5.4-5.5)."""
        r = settle_at_attested(MINT, P0, 76_500, 44_100)
        self.assertAlmostEqual(r["user_usd"], 5_764.71, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.4235, places=4)
        self.assertAlmostEqual(r["user_loss_usd"], 4_235.29, places=2)

    def test_staleness_loss_not_covered_by_fund(self):
        """At the attested price the vault total is $17,000 > $10,000, so
        shortfall() is $0 and the fund's trigger never fires. The user's
        $4,235.29 loss at a true $44,100 is staleness, not a gap crash
        (whitepaper section 8 covers only the latter)."""
        self.assertAlmostEqual(shortfall(MINT, P0, 76_500), 0.0, places=9)
        r = settle_at_attested(MINT, P0, 76_500, 44_100)
        self.assertAlmostEqual(r["user_loss_usd"], 4_235.29, places=2)


class TestStalenessMitigations(unittest.TestCase):
    """Spec section 11.6 candidates, quantified — none decided in v0.1.

    All cases use the -30% crash hour ($90,000 -> $63,000, linear) with
    baseline 1-hour TWAP $76,500 and user loss 17.65%.
    """

    def test_twap_window_fractions(self):
        """Last fraction f of a linear move: TWAP at t = 1 - f/2."""
        # Full window is the midpoint (twap_of_linear_move).
        self.assertAlmostEqual(twap_window(P0, 63_000, 1.0), 76_500.0)
        # Last 15 minutes: midpoint of $69,750 and $63,000.
        self.assertAlmostEqual(twap_window(P0, 63_000, 0.25), 66_375.0)
        # Last 30 minutes: midpoint of $76,500 and $63,000.
        self.assertAlmostEqual(twap_window(P0, 63_000, 0.5), 69_750.0)
        # Flat price: every window is the price itself.
        self.assertAlmostEqual(twap_window(P0, P0, 0.25), P0)

    def test_twap_window_rejects_bad_fraction(self):
        with self.assertRaises(ValueError):
            twap_window(P0, 63_000, 0.0)
        with self.assertRaises(ValueError):
            twap_window(P0, 63_000, 1.5)

    def test_short_twap_30pct_crash(self):
        """(a) -30% hour: 15-min TWAP $66,375, user $9,491.53, loss 5.08%.

        3.5x better than the 1-hour TWAP baseline (17.65%): the short
        window tracks the last quarter of the move, where the price
        already is, instead of the whole hour's midpoint.
        """
        self.assertAlmostEqual(
            short_twap_user_frac(P0, 63_000, 0.25), 0.9492, places=4)
        r = settle_at_attested(MINT, P0, 66_375, 63_000)
        self.assertAlmostEqual(r["user_usd"], 9_491.53, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.0508, places=4)

    def test_short_twap_across_moves(self):
        """(a) cuts the loss at every move that fires it."""
        cases = [
            # move, 15-min TWAP, user USD, loss fraction
            (-0.25, 70_312.50, 9_600.00, 0.0400),
            (-0.40, 58_500.00, 9_230.77, 0.0769),
        ]
        for move, twap15, user_usd, loss_frac in cases:
            p_end = P0 * (1 + move)
            self.assertAlmostEqual(twap_window(P0, p_end, 0.25), twap15, places=2)
            r = settle_at_attested(MINT, P0, twap15, p_end)
            self.assertAlmostEqual(r["user_usd"], user_usd, places=2)
            self.assertAlmostEqual(r["user_loss_frac"], loss_frac, places=4)

    def test_short_twap_trigger_threshold(self):
        """(a) fires only when the 1-hour move EXCEEDS 20%.

        At exactly -20% the rule does not fire, so the user keeps the
        baseline 11.11% loss; at -25% it fires and the loss is 4.00%.
        """
        self.assertFalse(short_twap_applies(-0.20))
        self.assertFalse(short_twap_applies(-0.10))
        self.assertFalse(short_twap_applies(0.0))
        self.assertTrue(short_twap_applies(-0.25))
        self.assertTrue(short_twap_applies(-0.30))
        self.assertTrue(short_twap_applies(0.30))
        r = settle_at_attested(MINT, P0, twap_of_linear_move(P0, 72_000), 72_000)
        self.assertAlmostEqual(r["user_loss_frac"], 0.1111, places=4)

    def test_spot_trigger_threshold(self):
        """(b) fires when |spot - TWAP| / TWAP > 10%: move beyond 18.18%.

        The gap for a linear move of fraction m is m / (2 - m), so the
        trigger is m = 2 * 0.10 / 1.10. A -10% hour never fires (gap
        5.26%); a -30% hour fires (gap 17.65%).
        """
        self.assertAlmostEqual(spot_trigger_move(), 0.1818, places=4)
        self.assertAlmostEqual(spot_trigger_move(0.10), 2 * 0.10 / 1.10, places=9)
        m_small = 0.10
        gap_small = m_small / (2 - m_small)
        self.assertLess(gap_small, 0.10)
        m_big = 0.30
        gap_big = m_big / (2 - m_big)
        self.assertGreater(gap_big, 0.10)

    def test_spot_settle_zero_lag(self):
        """(b) genuine move, instant settlement: the user keeps the peg.

        Settling at the window-end spot ($63,000) pays M / $63,000 BTC,
        worth exactly $10,000 at the true $63,000. The lag is gone —
        but only while the spot is honest (see the distortion tests).
        """
        r = settle_at_attested(MINT, P0, 63_000, 63_000)
        self.assertAlmostEqual(r["user_usd"], MINT, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.0, places=9)

    def test_spot_distortion_transfers_value(self):
        """(b) manipulation price: a spot off by delta moves ~delta of
        value between user and HP. +5% spot -> user loses 4.76%;
        -5% spot -> user gains 5.26% and the HP pays it."""
        self.assertAlmostEqual(spot_distortion_user_frac(0.05), 0.9524, places=4)
        self.assertAlmostEqual(spot_distortion_user_frac(0.10), 0.9091, places=4)
        self.assertAlmostEqual(spot_distortion_user_frac(-0.05), 1.0526, places=4)
        r = settle_at_attested(MINT, P0, 63_000 * 1.05, 63_000)
        self.assertAlmostEqual(r["user_usd"], 9_523.81, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.0476, places=4)

    def test_spot_distortion_breakeven_vs_baseline(self):
        """(b) beats the 1h TWAP baseline unless the spot is distorted
        by more than +21.43% at the window end (user $8,235.29)."""
        self.assertAlmostEqual(
            spot_distortion_user_frac(0.2143), 0.8235, places=4)
        self.assertAlmostEqual(
            MINT * spot_distortion_user_frac(3 / 14), 8_235.29, places=2)

    def test_reattest_continuing_crash_same_loss(self):
        """(c) crash continues at -30%/h: fresh TWAP $53,550, user
        $8,235.29, loss 17.65% — the same lag, one hour later."""
        self.assertAlmostEqual(
            reattest_user_frac(P0, 63_000, 44_100), 0.8235, places=4)
        r = settle_at_attested(MINT, P0, 53_550, 44_100)
        self.assertAlmostEqual(r["user_usd"], 8_235.29, places=2)
        self.assertAlmostEqual(r["user_loss_frac"], 0.1765, places=4)

    def test_reattest_flat_and_recovery(self):
        """(c) only helps if the move stops or reverses: flat at
        $63,000 makes the user whole; a full V-shape recovery to
        $90,000 pays the user a 17.65% gain — the mirror of the lag."""
        self.assertAlmostEqual(reattest_user_frac(P0, 63_000, 63_000), 1.0, places=9)
        self.assertAlmostEqual(
            reattest_user_frac(P0, 63_000, 90_000), 1.1765, places=4)
        r = settle_at_attested(MINT, P0, 76_500, 90_000)
        self.assertAlmostEqual(r["user_usd"], 11_764.71, places=2)

    def test_mitigations_with_10min_delay(self):
        """With the spec's maximum 10-minute freshness delay (true
        $59,850 after a -30%/h crash hour): baseline 21.76%, (a)
        9.83%, (b) 5.00%, (c) continuing crash 21.76%."""
        r_base = settle_at_attested(MINT, P0, 76_500, 59_850)
        self.assertAlmostEqual(r_base["user_loss_frac"], 0.2176, places=4)
        r_a = settle_at_attested(MINT, P0, 66_375, 59_850)
        self.assertAlmostEqual(r_a["user_usd"], 9_016.95, places=2)
        self.assertAlmostEqual(r_a["user_loss_frac"], 0.0983, places=4)
        r_b = settle_at_attested(MINT, P0, 63_000, 59_850)
        self.assertAlmostEqual(r_b["user_usd"], 9_500.00, places=2)
        self.assertAlmostEqual(r_b["user_loss_frac"], 0.0500, places=4)
        r_c = settle_at_attested(MINT, P0, 53_550, 44_100 * 0.95)
        self.assertAlmostEqual(r_c["user_usd"], 7_823.53, places=2)
        self.assertAlmostEqual(r_c["user_loss_frac"], 0.2176, places=4)

    def test_mitigation_ranking(self):
        """Instant settlement, -30% crash hour: (b) 0% < (a) 5.08% <
        baseline 17.65%; (c) equals the baseline if the crash
        continues. The ranking is the Phase 2 decision's input, not
        the decision itself."""
        baseline = 1 - twap_lag_user_frac(P0, 63_000)
        loss_a = 1 - short_twap_user_frac(P0, 63_000, 0.25)
        loss_b = 1 - spot_distortion_user_frac(0.0)
        loss_c = 1 - reattest_user_frac(P0, 63_000, 44_100)
        self.assertAlmostEqual(baseline, 0.1765, places=4)
        self.assertAlmostEqual(loss_a, 0.0508, places=4)
        self.assertAlmostEqual(loss_b, 0.0, places=9)
        self.assertAlmostEqual(loss_c, 0.1765, places=4)
        self.assertLess(loss_b, loss_a)
        self.assertLess(loss_a, baseline)


class TestRollTriggerLag(unittest.TestCase):
    """WHITEPAPER.md section 6.2, spec section 5.7: the TWAP-based
    early roll fires late in a sustained move — and on the downside
    it can never fire before the DLC floor.

    The TWAP over the window starting at the move is the midpoint of
    the move so far, so it crosses the +-30% trigger only when the
    spot has moved +-60%. The floor (0.50x) is hit at 0.50 / |m|
    hours, the trigger at 0.60 / |m| hours: the floor always comes
    first in a crash, at any rate. The upside is asymmetric: the cap
    (2.00x) is hit at 1.00 / m hours, after the trigger at 0.60 / m.
    """

    def test_twap_crossing_hours_formula(self):
        """t = 2 * 0.30 / |m| hours of sustained linear move."""
        cases = [(-0.30, 2.0), (-0.50, 1.2), (-0.60, 1.0),
                 (-0.80, 0.75), (0.30, 2.0), (0.10, 6.0)]
        for move, expected in cases:
            self.assertAlmostEqual(
                roll_twap_crossing_hours(move), expected, places=9)

    def test_zero_move_never_crosses(self):
        self.assertEqual(roll_twap_crossing_hours(0.0), math.inf)
        self.assertIsNone(price_at_twap_roll_crossing(0.0))
        self.assertEqual(floor_crossing_hours(0.0), math.inf)
        self.assertEqual(cap_crossing_hours(0.0), math.inf)

    def test_price_at_crossing_is_rate_independent(self):
        """Any sustained linear crash fires the roll at 0.40x P0,
        any sustained linear pump at 1.60x P0 — the rate only sets
        how fast it gets there."""
        for move in [-0.05, -0.10, -0.30, -0.60, -0.80, -0.95]:
            self.assertAlmostEqual(
                price_at_twap_roll_crossing(move), 0.40, places=9)
        for move in [0.05, 0.10, 0.30, 0.60, 0.80]:
            self.assertAlmostEqual(
                price_at_twap_roll_crossing(move), 1.60, places=9)

    def test_floor_always_before_roll_in_crash(self):
        """Floor at 0.50 / |m| h, trigger at 0.60 / |m| h: the floor
        is always first, for any crash rate."""
        for move in [-0.05, -0.10, -0.20, -0.30, -0.50, -0.80, -0.95]:
            self.assertLess(floor_crossing_hours(move),
                            roll_twap_crossing_hours(move))
            self.assertTrue(floor_before_twap_roll(move))
        self.assertAlmostEqual(floor_crossing_hours(-0.30), 5 / 3, places=9)
        self.assertAlmostEqual(floor_crossing_hours(-0.50), 1.0, places=9)
        self.assertAlmostEqual(floor_crossing_hours(-0.80), 0.625, places=9)

    def test_pump_rolls_before_cap(self):
        """Cap at 1.00 / m h, trigger at 0.60 / m h: a pump always
        rolls before the cap — the lag is a downside-only failure."""
        for move in [0.05, 0.10, 0.30, 0.60, 0.80]:
            self.assertLess(roll_twap_crossing_hours(move),
                            cap_crossing_hours(move))
            self.assertFalse(floor_before_twap_roll(move))
        self.assertAlmostEqual(cap_crossing_hours(0.30), 10 / 3, places=9)

    def test_fast_crash_path_rolls_after_floor(self):
        """-30%/h for 2 hours: no roll at hour 1 (TWAP -15%), roll at
        hour 2 (TWAP -40.5%) with spot at $44,100 — 0.49x P0, already
        below the floor. User $8,235.29, HP $1,564.71 (-84.35%)."""
        hours = roll_lag_path(MINT, P0, [-0.30, -0.30])
        self.assertEqual(len(hours), 2)
        self.assertFalse(hours[0]["roll_fired"])
        self.assertAlmostEqual(hours[0]["twap"], 76_500.0)
        self.assertTrue(hours[1]["roll_fired"])
        self.assertAlmostEqual(hours[1]["twap"], 53_550.0)
        self.assertAlmostEqual(hours[1]["twap_move_frac"], -0.405, places=9)
        self.assertAlmostEqual(hours[1]["p_end"], 44_100.0)
        self.assertLess(hours[1]["p_end"], 0.50 * P0)
        self.assertAlmostEqual(hours[1]["user_usd"], 8_235.29, places=2)
        self.assertAlmostEqual(hours[1]["hp_usd"], 1_564.71, places=2)
        self.assertAlmostEqual(hours[1]["hp_return"], -0.8435, places=4)

    def test_medium_crash_path(self):
        """-15%/h: roll at hour 3 (TWAP -33.2%), spot $55,271.25
        (0.61x P0, above the floor). User keeps 91.89% of the peg,
        HP $3,093.31 (-69.07%)."""
        hours = roll_lag_path(MINT, P0, [-0.15] * 4)
        self.assertEqual(len(hours), 3)
        self.assertTrue(hours[2]["roll_fired"])
        self.assertAlmostEqual(hours[2]["twap"], 60_148.125, places=3)
        self.assertAlmostEqual(hours[2]["p_end"], 55_271.25, places=2)
        self.assertGreater(hours[2]["p_end"], 0.50 * P0)
        self.assertAlmostEqual(hours[2]["user_usd"], 9_189.19, places=2)
        self.assertAlmostEqual(hours[2]["hp_usd"], 3_093.31, places=2)

    def test_slow_crash_path_rolls_in_time(self):
        """-10%/h: roll at hour 4 (TWAP -30.7%), spot $59,049
        (0.66x P0, well above the floor). Slow crashes roll in time;
        fast ones do not — the failure mode is speed, not size."""
        hours = roll_lag_path(MINT, P0, [-0.10] * 6)
        self.assertEqual(len(hours), 4)
        self.assertTrue(hours[3]["roll_fired"])
        self.assertAlmostEqual(hours[3]["twap"], 62_329.50, places=2)
        self.assertAlmostEqual(hours[3]["p_end"], 59_049.0)
        self.assertAlmostEqual(hours[3]["user_usd"], 9_473.68, places=2)
        self.assertAlmostEqual(hours[3]["hp_usd"], 3_648.32, places=2)

    def test_pump_path_rolls_before_cap(self):
        """+30%/h: roll at hour 2 (TWAP +49.5%), spot $152,100
        (1.69x P0, below the 2.00x cap). The user gains 13.04%,
        the HP keeps $22,495.65."""
        hours = roll_lag_path(MINT, P0, [0.30, 0.30])
        self.assertEqual(len(hours), 2)
        self.assertTrue(hours[1]["roll_fired"])
        self.assertAlmostEqual(hours[1]["twap"], 134_550.0)
        self.assertAlmostEqual(hours[1]["p_end"], 152_100.0)
        self.assertLess(hours[1]["p_end"], 2.00 * P0)
        self.assertAlmostEqual(hours[1]["user_usd"], 11_304.35, places=2)
        self.assertAlmostEqual(hours[1]["hp_usd"], 22_495.65, places=2)

    def test_flat_path_never_rolls(self):
        """Small moves around the entry never reach the trigger."""
        hours = roll_lag_path(MINT, P0, [-0.05, 0.05, -0.05, 0.05])
        self.assertEqual(len(hours), 4)
        self.assertTrue(all(not h["roll_fired"] for h in hours))

    def test_spot_trigger_would_fire_before_floor(self):
        """Candidate (b) fires when the spot move reaches 18.18%
        (spot_trigger_move at a 10% threshold) — at 0.1818 / |m|
        hours, always before the floor at 0.50 / |m| hours. This is
        quantified evidence for the Phase 2 decision, not the
        decision itself."""
        self.assertAlmostEqual(spot_trigger_move(0.10), 2 / 11, places=9)
        for move in [-0.10, -0.30, -0.60, -0.80]:
            t_spot = spot_trigger_move(0.10) / abs(move)
            self.assertLess(t_spot, floor_crossing_hours(move))
            self.assertLess(t_spot, roll_twap_crossing_hours(move))


class TestHedgeProviderEconomics(unittest.TestCase):
    """WHITEPAPER.md section 7.5: one year of weekly rolls, 80% vol.

    Monte Carlo, 20,000 paths, seed 20261209 — deterministic, so the
    table values are asserted exactly (places=1). The HP's outside
    option is holding $10,000 of BTC 1x for the year.
    """

    def test_weekly_pnl_matches_settle(self):
        """hp_weekly_pnl is the same math as settle(): a leg move of
        P1/P0 - 1 pays the HP 2x that on the $10,000 notional."""
        for p1, expected in [(63_000, -6_000.0), (117_000, 6_000.0),
                             (90_000, 0.0), (81_000, -2_000.0),
                             (99_000, 2_000.0)]:
            r = settle(MINT, P0, p1)
            self.assertAlmostEqual(
                hp_weekly_pnl(math.log(p1 / P0)), r["hp_usd"] - MINT, places=2)
            self.assertAlmostEqual(
                hp_weekly_pnl(math.log(p1 / P0)), expected, places=2)

    def test_scenario_table(self):
        """The section 7.5 table: HP mean/median, hold mean/median,
        ruin, beats-hold, gross injected, peak extra capital, fee*."""
        cases = [
            # mu, hp_mean, hp_med, hp_p10, hp_p90, hold_mean, hold_med,
            # ruin, beats, gross_inj, peak_mean, peak_med, fee*
            (-0.50, -0.326, -0.336, -2.346, 1.728, -0.167, -0.393,
             0.557, 0.514, 4.78, 1.33, 1.15, 0.189),
            (-0.20, 0.274, 0.263, -1.758, 2.339, 0.124, -0.181,
             0.431, 0.647, 4.49, 1.03, 0.83, -0.120),
            (0.00, 0.676, 0.665, -1.364, 2.749, 0.373, 0.000,
             0.349, 0.727, 4.30, 0.86, 0.66, -0.273),
            (0.20, 1.079, 1.068, -0.969, 3.160, 0.677, 0.222,
             0.277, 0.781, 4.12, 0.72, 0.52, -0.372),
            (0.50, 1.687, 1.676, -0.373, 3.780, 1.264, 0.649,
             0.188, 0.816, 3.86, 0.55, 0.36, -0.393),
        ]
        for (mu, hp_mean, hp_med, hp_p10, hp_p90, hold_mean, hold_med,
             ruin, beats, gross_inj, peak_mean, peak_med, fee_star) in cases:
            s = hp_year_paths(mu, 0.80)
            self.assertAlmostEqual(s["hp_mean"], hp_mean, places=1)
            self.assertAlmostEqual(s["hp_median"], hp_med, places=1)
            self.assertAlmostEqual(s["hp_p10"], hp_p10, places=1)
            self.assertAlmostEqual(s["hp_p90"], hp_p90, places=1)
            self.assertAlmostEqual(s["hold_mean"], hold_mean, places=1)
            self.assertAlmostEqual(s["hold_median"], hold_med, places=1)
            self.assertAlmostEqual(s["p_ruin"], ruin, places=1)
            self.assertAlmostEqual(s["p_beats_hold"], beats, places=1)
            self.assertAlmostEqual(
                s["gross_injected_mean"], gross_inj, places=1)
            self.assertAlmostEqual(
                s["peak_capital_mean"], peak_mean, places=1)
            self.assertAlmostEqual(
                s["peak_capital_median"], peak_med, places=1)
            self.assertAlmostEqual(
                s["breakeven_fee_apy"], fee_star, places=1)

    def test_mc_means_match_closed_forms(self):
        """Monte Carlo means agree with the closed forms within 3pp.

        E[HP ex-fee] = 2 * 52 * (exp(mu_w + sig_w^2/2) - 1);
        E[hold] = exp(mu + sigma^2/2) - 1. Agreement within 3pp
        validates the simulation against the analytic expectation.
        """
        for mu in [-0.50, 0.00, 0.50]:
            s = hp_year_paths(mu, 0.80)
            cf_hp = hp_mean_return_closed_form(mu, 0.80, 0.03) - 0.03
            cf_hold = hold_mean_return_closed_form(mu, 0.80)
            self.assertAlmostEqual(s["hp_mean"] - 0.03, cf_hp, delta=0.03)
            self.assertAlmostEqual(s["hold_mean"], cf_hold, delta=0.03)
            self.assertAlmostEqual(
                s["breakeven_fee_apy"],
                hp_breakeven_fee_closed_form(mu, 0.80), delta=0.03)

    def test_flat_year_hp_beats_hold_at_zero_fee(self):
        """In a flat year the break-even fee is negative (-27.3%): the
        HP beats holding BTC 1x even if the stability fee were zero.
        The fee is not what makes the HP role pay — the weekly
        rebalancing (volatility harvesting) is."""
        s = hp_year_paths(0.00, 0.80)
        self.assertLess(s["breakeven_fee_apy"], 0.0)
        self.assertGreater(s["hp_mean"], s["hold_mean"])
        self.assertGreater(s["hp_median"], s["hold_median"])

    def test_deep_bear_fee_above_cap(self):
        """In a -50% drift year the break-even fee is +18.9% APY,
        above the design's 8% cap: no fee in the 1-8% band can
        attract an HP. Mint pauses; redeem stays open."""
        s = hp_year_paths(-0.50, 0.80)
        self.assertGreater(s["breakeven_fee_apy"], 0.08)
        self.assertLess(s["hp_mean"], s["hold_mean"])

    def test_path_risk_even_when_mean_is_positive(self):
        """Even in a flat year the HP's year is a lottery: 34.9% of
        paths dip below -100% at some point, the p10 is -136.4%,
        and gross top-ups average 430% of initial capital. The HP
        needs deep pockets, not just a positive expectation."""
        s = hp_year_paths(0.00, 0.80)
        self.assertGreater(s["p_ruin"], 0.30)
        self.assertLess(s["hp_p10"], -1.0)
        self.assertGreater(s["gross_injected_mean"], 4.0)
        self.assertGreater(s["peak_capital_mean"], 0.5)
        self.assertGreater(s["peak_capital_median"], 0.5)

    def test_walkaway_threshold_closed_form(self):
        """HPs walk away below a BTC log drift of -33.5%/yr at the 3%
        fee and -36.0%/yr at the 8% cap: the fee band buys only
        ~2.5 points of drift tolerance. mu* = 52 * (ln(1 - fee/104)
        - sigma^2/104)."""
        self.assertAlmostEqual(
            hp_walkaway_threshold(0.80, 0.03), -0.335, places=3)
        self.assertAlmostEqual(
            hp_walkaway_threshold(0.80, 0.08), -0.360, places=3)
        self.assertAlmostEqual(
            hp_walkaway_threshold(0.80, 0.00), -0.320, places=3)

    def test_walkaway_threshold_bracketed_by_mc(self):
        """The Monte Carlo brackets the closed-form threshold: at a
        -35% drift the HP's mean year is negative (walk), at -30%
        it is positive (continue)."""
        self.assertLess(hp_year_paths(-0.35, 0.80, n_paths=5000)["hp_mean"], 0.0)
        self.assertGreater(
            hp_year_paths(-0.30, 0.80, n_paths=5000)["hp_mean"], 0.0)


if __name__ == "__main__":
    unittest.main()

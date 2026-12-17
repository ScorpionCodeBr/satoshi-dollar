#!/usr/bin/env python3
"""Tests for the SATD DLC vault math in simulate.py.

Verifies every number in WHITEPAPER.md sections 4.3, 5.2, 5.3, 5.4, 5.5,
5.6, 5.7, 6.2, 6.3, 6.5, 7.4 and 8, plus the boundary behaviour of the roll
trigger, the insurance fund, oracle TWAP lag / attestation staleness,
roll-trigger lag (the TWAP-based early roll vs the DLC floor), CET
quantization error (spec section 4.2), circuit-breaker lag (spec
section 5.4), and median-of-sources robustness (spec section 5.2).
Standard library only; run with:

    python3 -m unittest discover -s tests -v

No network calls, no real funds.
"""
import math
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from simulate import (  # noqa: E402
    MINT,
    P0,
    apply_insurance_fund,
    apply_insurance_fund_btc,
    SourceDisagreementError,
    attested_median,
    breaker_fires_hour_over_hour,
    breaker_fires_within_window,
    breaker_spot_move_needed,
    breaker_twap_move_within_window,
    cap_crossing_hours,
    cet_count,
    cet_max_error_frac,
    cet_mean_abs_error_frac,
    cet_range_mean_abs_error_frac,
    cet_user_frac,
    floor_before_twap_roll,
    floor_crossing_hours,
    fund_annual_income_frac,
    fund_btc_value,
    fund_break_even_price,
    fund_break_even_price_btc,
    fund_frac_needed_for_gap,
    fund_target_btc,
    fund_income_with_roll_fees,
    hold_mean_return_closed_form,
    holding_cost_apy,
    hour_over_hour_twap_move,
    hp_breakeven_fee_closed_form,
    hp_mean_return_closed_form,
    hp_walkaway_threshold,
    hp_walkaway_threshold_with_roll_fees,
    hp_weekly_pnl,
    hp_year_paths,
    maturity_rolls_per_year,
    median_price,
    needs_roll,
    price_at_twap_roll_crossing,
    quantized_price,
    reattest_user_frac,
    roll_chain,
    roll_fee_frac,
    roll_lag_path,
    roll_onchain_cost_sats,
    roll_onchain_cost_usd,
    cet_payout_sats,
    hp_path_mc,
    load_price_series_csv,
    minimum_economic_vault_usd,
    simulate_price_path,
    stability_buffer_sats,
    twap_stale_loss_frac,
    roll_twap_crossing_hours,
    rolls_per_year_mc,
    satoshi_floor_loss_frac,
    settle,
    settle_at_attested,
    shortfall,
    short_twap_applies,
    short_twap_user_frac,
    source_drag_frac,
    spot_distortion_user_frac,
    spot_trigger_move,
    stability_fee,
    thirty_day_cost,
    twap_lag_user_frac,
    twap_of_linear_move,
    twap_window,
    user_value_after_rolls,
    annual_roll_cost_frac,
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

    def test_settle_refuses_prices_no_cet_can_pay(self):
        """Spec I3: never settle outside [0.5x, 2.0x] P0.

        Regression: settle() extrapolated the formula -- at $30,000
        it paid the HP -0.111111 BTC and reported the user whole out
        of a $6,667 vault; at $270,000 it paid a CET never signed.
        Boundaries stay inclusive (floor and cap CETs exist).
        """
        for p1 in (30_000, 44_999.99, 180_000.01, 270_000):
            with self.assertRaises(ValueError):
                settle(MINT, P0, p1)
        for p1 in (45_000, 180_000):
            r = settle(MINT, P0, p1)
            self.assertGreaterEqual(r["hp_btc"], 0.0)
            self.assertAlmostEqual(r["user_usd"], MINT, places=2)

    def test_roll_chain_leg_outside_range_refuses(self):
        # A leg that gaps past the floor is a default, not a roll.
        with self.assertRaises(ValueError):
            roll_chain(MINT, P0, [40_000])

    def test_attested_price_in_range_true_price_may_leave_it(self):
        # Staleness case: TWAP settles inside, spot already below the
        # floor -- allowed and measured. An attestation outside the
        # range has no CET and is refused.
        r = settle_at_attested(MINT, P0, 53_550, 44_100)
        self.assertLess(r["user_usd"], MINT)
        with self.assertRaises(ValueError):
            settle_at_attested(MINT, P0, 44_100, 44_100)
        with self.assertRaises(ValueError):
            settle_at_attested(MINT, P0, 200_000, 200_000)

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
        """USD-denominated helper: a 5% USD fund covers a gap to $42,750.

        This is the hypothetical constant-dollar case only. The real fund
        is held in BTC — see TestInsuranceFundInBTC: a 5% BTC fund breaks
        even at $43,902, not $42,750 (adversarial review C2)."""
        price = fund_break_even_price(P0, 0.05)
        self.assertAlmostEqual(price, 42_750.0, places=2)
        self.assertAlmostEqual(shortfall(MINT, P0, price), 500.0, places=2)
        self.assertAlmostEqual(shortfall(MINT, P0, price) / MINT, 0.05, places=9)

    def test_insurance_fund_whitepaper_examples(self):
        """WHITEPAPER.md section 8: 10.5% BTC fund on a $10M supply.

        Gap to $42,750: shortfall $500,000, fund pays $498,750 (11.67 BTC
        at $42,750), haircut $1,250 = 0.01%. Gap to $40,000: shortfall
        $1,111,111.11, fund pays $466,666.67, haircut $644,444.44 = 6.44%."""
        supply = 10_000_000.0
        fund_btc = fund_target_btc(supply, 0.105, P0)
        self.assertAlmostEqual(fund_btc, 11.6666667, places=4)
        sf_total = shortfall(MINT, P0, 42_750) / MINT * supply
        paid, remaining, haircut = apply_insurance_fund_btc(
            supply, fund_btc, 42_750, sf_total)
        self.assertAlmostEqual(paid, 498_750.0, places=2)
        self.assertAlmostEqual(remaining, 1_250.0, places=2)
        self.assertAlmostEqual(haircut, 0.000125, places=9)
        sf_total = shortfall(MINT, P0, 40_000) / MINT * supply
        paid, remaining, haircut = apply_insurance_fund_btc(
            supply, fund_btc, 40_000, sf_total)
        self.assertAlmostEqual(paid, 466_666.67, places=2)
        self.assertAlmostEqual(remaining, 644_444.44, places=2)
        self.assertAlmostEqual(haircut, 0.064444, places=4)

    def test_insurance_fund_gap_crashes(self):
        """Gap to $40k -> 6.44% haircut; gap to $30k -> 29.83% haircut
        with the 10.5% BTC fund (was 6.11% / 28.33% under the v0.1
        constant-USD fund model)."""
        supply = 10_000_000.0
        fund_btc = fund_target_btc(supply, 0.105, P0)
        for p1, expected_haircut in [(40_000, 0.0644), (30_000, 0.2983)]:
            sf_total = shortfall(MINT, P0, p1) / MINT * supply
            paid, remaining, haircut = apply_insurance_fund_btc(
                supply, fund_btc, p1, sf_total)
            self.assertAlmostEqual(haircut, expected_haircut, places=4)


class TestInsuranceFundInBTC(unittest.TestCase):
    """Adversarial review C2: the fund is held in BTC, not dollars.

    v0.1 treated the fund as a constant USD amount. A fund of F BTC bought
    at P0 is worth F * P1 at the crash price, so its coverage shrinks
    exactly when it is needed. Every number here is the corrected one."""

    def test_fund_btc_value_falls_with_price(self):
        """11.67 BTC bought at $90,000 ($1,050,000) is worth $498,750 at
        $42,750 — the fund loses 52.5% of its USD value in the crash it
        insures."""
        fund_btc = fund_target_btc(10_000_000.0, 0.105, P0)
        self.assertAlmostEqual(fund_btc_value(fund_btc, P0), 1_050_000.0,
                               places=2)
        self.assertAlmostEqual(fund_btc_value(fund_btc, 42_750), 498_750.0,
                               places=2)
        self.assertAlmostEqual(fund_btc_value(fund_btc, 40_000), 466_666.67,
                               places=2)

    def test_fund_target_btc_quantity(self):
        """10.5% of a $10M supply at $90,000 is 11.67 BTC; 5% is 5.56 BTC."""
        self.assertAlmostEqual(fund_target_btc(10_000_000.0, 0.105, P0),
                               11.6666667, places=4)
        self.assertAlmostEqual(fund_target_btc(10_000_000.0, 0.05, P0),
                               5.5555556, places=4)

    def test_btc_fund_break_even_price(self):
        """A 5% BTC fund breaks even at $43,902.44, not $42,750; a 10.5%
        BTC fund at $42,755.34. At the break-even price the shortfall
        equals exactly what the fund's BTC is worth there."""
        price_5 = fund_break_even_price_btc(P0, 0.05)
        self.assertAlmostEqual(price_5, 43_902.44, places=2)
        self.assertAlmostEqual(
            shortfall(MINT, P0, price_5) / MINT,
            0.05 * (price_5 / P0), places=9)
        price_105 = fund_break_even_price_btc(P0, 0.105)
        self.assertAlmostEqual(price_105, 42_755.34, places=2)
        self.assertAlmostEqual(
            shortfall(MINT, P0, price_105) / MINT,
            0.105 * (price_105 / P0), places=9)

    def test_fund_frac_needed_for_gap(self):
        """Covering a gap to $42,750 needs 10.53% of supply in BTC at
        entry prices (not 5%). A gap to $30,000 needs 100% — no fund
        covers that; a gap to the floor needs nothing."""
        self.assertAlmostEqual(fund_frac_needed_for_gap(P0, 42_750),
                               0.105263, places=6)
        self.assertAlmostEqual(fund_frac_needed_for_gap(P0, 40_000),
                               0.25, places=9)
        self.assertAlmostEqual(fund_frac_needed_for_gap(P0, 30_000),
                               1.0, places=9)
        self.assertAlmostEqual(fund_frac_needed_for_gap(P0, 45_000),
                               0.0, places=9)

    def test_corrected_haircuts_5pct_btc_fund(self):
        """The v0.1 5% fund, correctly modelled in BTC: gap to $42,750
        leaves a 2.63% haircut (paper claimed 0%), $40,000 leaves 8.89%
        (claimed 6.11%), $30,000 leaves 31.67% (claimed 28.33%)."""
        supply = 10_000_000.0
        fund_btc = fund_target_btc(supply, 0.05, P0)
        for p1, expected in [(42_750, 0.02625), (40_000, 0.088889),
                             (30_000, 0.316667)]:
            sf_total = shortfall(MINT, P0, p1) / MINT * supply
            paid, remaining, haircut = apply_insurance_fund_btc(
                supply, fund_btc, p1, sf_total)
            self.assertAlmostEqual(haircut, expected, places=4)
            self.assertAlmostEqual(paid, fund_btc * p1, places=2)

    def test_no_shortfall_no_fund_payout_at_floor(self):
        """At $45,000 (the floor) there is no shortfall, so the fund pays
        nothing even though it holds 11.67 BTC."""
        supply = 10_000_000.0
        fund_btc = fund_target_btc(supply, 0.105, P0)
        paid, remaining, haircut = apply_insurance_fund_btc(
            supply, fund_btc, 45_000, shortfall(MINT, P0, 45_000))
        self.assertAlmostEqual(paid, 0.0, places=9)
        self.assertAlmostEqual(remaining, 0.0, places=9)
        self.assertAlmostEqual(haircut, 0.0, places=9)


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

    def test_years_to_10_5pct_target_from_zero(self):
        """$10M supply: 17.50 yrs at zero churn, 5.83 yrs at 12x churn to
        reach the 10.5% BTC-fund target (was 8.33 / 2.78 yrs to the old
        5% target)."""
        for churn, expected in [(0, 17.50), (1, 15.00), (5, 9.55),
                                (12, 5.83)]:
            years = years_to_fund_target(
                0.0, 0.105, fund_annual_income_frac(0.03, churn))
            self.assertAlmostEqual(years, expected, places=2)

    def test_refill_after_200k_draw(self):
        """Refilling $200k (fund 8.5% -> 10.5% of a $10M supply) takes
        the same years as before — the draw size is unchanged, only the
        target moved."""
        for churn, expected in [(0, 3.33), (1, 2.86), (5, 1.82), (12, 1.11)]:
            years = years_to_fund_target(
                0.085, 0.105, fund_annual_income_frac(0.03, churn))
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


class TestCETQuantization(unittest.TestCase):
    def test_cet_counts(self):
        """0.5% steps give 301 CETs; 0.1% give 1,501; 1% give 151."""
        self.assertEqual(cet_count(0.005), 301)
        self.assertEqual(cet_count(0.001), 1501)
        self.assertEqual(cet_count(0.0025), 601)
        self.assertEqual(cet_count(0.01), 151)
        self.assertEqual(cet_count(0.02), 76)

    def test_max_error_bound_is_price_dependent(self):
        """The spec's flat 'at most 0.25%' is wrong below the peg: the
        bound is (step/2) / (P_q / P0) — 0.50% at the floor step,
        0.25% at the peg, 0.125% at the cap, for 0.5% steps."""
        self.assertAlmostEqual(cet_max_error_frac(0.005, 0.50), 0.005)
        self.assertAlmostEqual(cet_max_error_frac(0.005, 1.00), 0.0025)
        self.assertAlmostEqual(cet_max_error_frac(0.005, 2.00), 0.00125)
        self.assertAlmostEqual(cet_max_error_frac(0.001, 0.50), 0.001)

    def test_spec_claim_fails_at_floor(self):
        """A true price at the half-step boundary of the floor step
        loses ~0.495% — double the spec's claimed 0.25% maximum.
        $45,225 sits exactly between the $45,000 and $45,450 CETs."""
        frac = cet_user_frac(45_225, P0, 0.005)
        self.assertAlmostEqual(1 - frac, 0.00495, places=4)
        self.assertGreater(1 - frac, 0.0025)

    def test_peg_step_bound_is_tight(self):
        """At the peg step the 0.25% bound is attained: $90,225 is
        exactly halfway between the $90,000 and $90,450 CETs."""
        frac = cet_user_frac(90_225, P0, 0.005)
        self.assertAlmostEqual(1 - frac, 0.002487, places=5)

    def test_sampled_errors_never_exceed_bound(self):
        """On a fine grid over the whole range, no settlement loses
        more than the floor-step bound of 0.50% under nearest rounding."""
        worst = 0.0
        for i in range(20001):
            p = 45_000 + i * (180_000 - 45_000) / 20000
            worst = max(worst, abs(cet_user_frac(p, P0, 0.005) - 1))
        self.assertLessEqual(worst, 0.005)
        self.assertGreater(worst, 0.0049)

    def test_nearest_rounding_is_symmetric(self):
        """Nearest rounding is zero-mean inside a step: true prices
        either side of a step centre, at the same distance, give
        equal and opposite errors, and the mean absolute error
        matches (step/4) / price_frac."""
        lo = cet_user_frac(90_000 - 100, P0, 0.005)
        hi = cet_user_frac(90_000 + 100, P0, 0.005)
        self.assertAlmostEqual((lo - 1) + (hi - 1), 0.0, places=9)
        self.assertAlmostEqual(cet_mean_abs_error_frac(0.005, 1.0), 0.00125)
        self.assertAlmostEqual(cet_mean_abs_error_frac(0.005, 0.5), 0.0025)
        errs = [abs(cet_user_frac(90_000 + d, P0, 0.005) - 1)
                for d in range(-220, 221, 5)]
        self.assertAlmostEqual(sum(errs) / len(errs), 0.00125, places=3)

    def test_range_mean_matches_numeric_integration(self):
        """The closed form for the range-mean error (0.116% at 0.5%
        steps) matches a numeric average over the range."""
        closed = cet_range_mean_abs_error_frac(0.005)
        self.assertAlmostEqual(closed, 0.0011552, places=6)
        total = 0.0
        n = 20000
        for i in range(n):
            p = 45_000 + (i + 0.5) * (180_000 - 45_000) / n
            total += abs(cet_user_frac(p, P0, 0.005) - 1)
        self.assertAlmostEqual(total / n, closed, places=4)

    def test_floor_rounding_is_one_sided_for_user(self):
        """Floor rounding (price rounded down) always pays the user
        MORE, never less: the quantized price is <= the true price,
        so M / P_q >= M / P_true. The HP bears the mirror amount,
        up to a full step — 1.00% at the floor."""
        for i in range(2001):
            p = 45_000 + i * (180_000 - 45_000) / 2000
            self.assertGreaterEqual(cet_user_frac(p, P0, 0.005, "floor"), 1.0)
        frac = cet_user_frac(45_449, P0, 0.005, "floor")
        self.assertAlmostEqual(frac - 1, 0.00998, places=4)
        self.assertLess(frac - 1, 0.01)

    def test_quantized_price_clamps_to_range(self):
        """Prices outside [0.5x, 2.0x] settle at the edge CET — the
        floor CET pays the whole vault, which is the floor behaviour."""
        self.assertEqual(quantized_price(40_000, P0, 0.005), 45_000)
        self.assertEqual(quantized_price(200_000, P0, 0.005), 180_000)
        self.assertEqual(quantized_price(90_000, P0, 0.005), 90_000)

    def test_satoshi_floor_is_negligible(self):
        """floor() to whole satoshis loses <1 sat: under 0.000005% on
        a $10,000 mint at the floor, under 0.002% even on a $100 mint
        at the cap."""
        self.assertLess(satoshi_floor_loss_frac(MINT, 45_000), 0.00000005)
        self.assertLess(satoshi_floor_loss_frac(100, 180_000), 0.00002)

    def test_finer_steps_buy_depeg_headroom(self):
        """0.25% steps (601 CETs) cap the worst error at 0.25% even at
        the floor — half the 0.5% of v0.1, and a quarter of Phase 4's
        1% depeg budget instead of half."""
        self.assertAlmostEqual(cet_max_error_frac(0.0025, 0.50), 0.0025)
        self.assertEqual(cet_count(0.0025), 601)


class TestCircuitBreakerLag(unittest.TestCase):
    """WHITEPAPER.md section 5.6, spec section 5.4: the 20% circuit
    breaker reads a TWAP, not the spot price — and the spec does not
    pin which comparison it reads. The two readings differ by 2x.

    Within-window: the hour's TWAP against the window-start price —
    the TWAP moves half the spot move, so the breaker needs a spot
    move beyond +-40% in the hour. Hour-over-hour: this hour's TWAP
    against the last hour's — consecutive TWAPs differ by the full
    hourly move, so the breaker fires at |m| > 20%.
    """

    def test_within_window_twap_move_is_half_spot_move(self):
        """The TWAP is the midpoint, so it moves m / 2."""
        for move, expected in [(-0.30, -0.15), (-0.40, -0.20),
                               (0.30, 0.15), (0.10, 0.05), (0.0, 0.0)]:
            self.assertAlmostEqual(
                breaker_twap_move_within_window(move), expected, places=9)

    def test_spot_move_needed_is_twice_threshold(self):
        """A 20% breaker needs a 40% spot move in the hour (within-
        window reading); a 10% threshold needs 20%."""
        self.assertAlmostEqual(breaker_spot_move_needed(0.20), 0.40)
        self.assertAlmostEqual(breaker_spot_move_needed(0.10), 0.20)
        self.assertAlmostEqual(breaker_spot_move_needed(0.05), 0.10)

    def test_30pct_crash_never_fires_within_window(self):
        """A -30%/h crash moves the within-window TWAP only -15%:
        the breaker stays silent, minting does not pause, settlement
        stays 5-of-7 — while the user is losing 17.65%."""
        self.assertFalse(breaker_fires_within_window(-0.30))
        self.assertFalse(breaker_fires_within_window(0.30))
        # ... but the hour-over-hour reading fires on the same move.
        self.assertTrue(breaker_fires_hour_over_hour(-0.30))
        self.assertTrue(breaker_fires_hour_over_hour(0.30))

    def test_boundary_40pct_does_not_fire_strict(self):
        """The trigger is strict: a spot move of exactly +-40% leaves
        the within-window TWAP exactly at +-20% and does not fire;
        +-41% does."""
        self.assertFalse(breaker_fires_within_window(-0.40))
        self.assertFalse(breaker_fires_within_window(0.40))
        self.assertTrue(breaker_fires_within_window(-0.41))
        self.assertTrue(breaker_fires_within_window(0.41))

    def test_hour_over_hour_twap_ratio_is_full_move(self):
        """Consecutive hourly TWAPs under a sustained -30%/h crash:
        $76,500 -> $53,550, a -30.00% move — the full hourly move,
        not half of it."""
        twap1 = twap_of_linear_move(90_000, 63_000)
        twap2 = twap_of_linear_move(63_000, 44_100)
        self.assertAlmostEqual(twap1, 76_500.0)
        self.assertAlmostEqual(twap2, 53_550.0)
        self.assertAlmostEqual(twap2 / twap1 - 1, -0.30, places=9)
        self.assertAlmostEqual(
            hour_over_hour_twap_move(-0.30), twap2 / twap1 - 1, places=9)

    def test_breaker_fires_at_second_hourly_check(self):
        """Sustained -30%/h crash. Hour 1: within-window TWAP move
        -15% (silent) and hour-over-hour vs a flat pre-crash TWAP
        ($90,000 -> $76,500) also -15% (silent). Hour 2: the
        hour-over-hour move is -30% (fires); the within-window
        reading is -15% again and never fires at this rate."""
        self.assertFalse(breaker_fires_within_window(-0.30))
        self.assertFalse(breaker_fires_hour_over_hour(-0.15))
        self.assertTrue(breaker_fires_hour_over_hour(-0.30))

    def test_pump_mirror(self):
        """A +30%/h pump is silent within-window and fires
        hour-over-hour; a +50%/h pump fires under both readings."""
        self.assertFalse(breaker_fires_within_window(0.30))
        self.assertTrue(breaker_fires_hour_over_hour(0.30))
        self.assertTrue(breaker_fires_within_window(0.50))
        self.assertTrue(breaker_fires_hour_over_hour(0.50))

    def test_threshold_parameter(self):
        """With a 10% threshold the within-window reading needs a
        20% spot move: -25% fires, -15% does not."""
        self.assertTrue(breaker_fires_within_window(-0.25, 0.10))
        self.assertFalse(breaker_fires_within_window(-0.15, 0.10))
        self.assertTrue(breaker_fires_hour_over_hour(-0.15, 0.10))


class TestMedianRobustness(unittest.TestCase):
    """WHITEPAPER.md section 5.7, spec section 5.2: the median of the
    four spot sources, with any source more than 1% from the median
    discarded for the round. Honest price $90,000 throughout.

    One bad source cannot move the median at all; two can drag it
    1.00% without tripping the discard; three own it outright. The
    discard can empty the set on a 2-2 split — since AUD-15
    (2026-12-17) that is NO price, identically in the oracle and
    here, never the old unfiltered-median fallback.
    """

    def test_median_price_basics(self):
        """Odd count takes the middle value; even count the mean of
        the middle two."""
        self.assertEqual(median_price([90_000]), 90_000)
        self.assertEqual(median_price([89_000, 90_000, 91_000]), 90_000)
        self.assertEqual(median_price([90_000, 90_000, 90_000, 90_000]),
                         90_000)
        self.assertEqual(median_price([63_000, 63_000, 90_000, 90_000]),
                         76_500)

    def test_attested_median_clean_round(self):
        """No outlier: all four sources survive and the attested
        price is the median."""
        price, survivors, emptied = attested_median(
            [90_000, 90_000, 90_000, 90_000])
        self.assertEqual(price, 90_000)
        self.assertEqual(len(survivors), 4)
        self.assertFalse(emptied)

    def test_attested_median_requires_a_source(self):
        with self.assertRaises(ValueError):
            attested_median([])

    def test_attested_median_drops_one_outlier(self):
        """One source at $99,000 (+10%) is discarded; the other three
        set the price."""
        price, survivors, emptied = attested_median(
            [90_000, 90_000, 90_000, 99_000])
        self.assertEqual(price, 90_000)
        self.assertEqual(survivors, [90_000, 90_000, 90_000])
        self.assertFalse(emptied)

    def test_one_bad_source_zero_drag(self):
        """A single pushed source of four is an extreme, never one
        of the middle two — the median does not move, for any push.
        With only three venues present a large push leaves two
        survivors and the fail-closed rule refuses (liveness cost,
        stated); a push inside the 1% band still moves nothing."""
        for delta in [0.01, 0.02, 0.05, 0.50, -0.05]:
            self.assertAlmostEqual(
                source_drag_frac([90_000] * 4, 0, delta), 0.0, places=9)
        self.assertAlmostEqual(
            source_drag_frac([90_000] * 3, 0, 0.01), 0.0, places=9)
        with self.assertRaises(SourceDisagreementError):
            source_drag_frac([90_000] * 3, 0, 0.05)

    def test_two_bad_sources_drag_1pct_at_boundary(self):
        """Two sources pushed +2%: the median moves to $90,900
        (+1.00%) and all four survive — each pushed source sits
        0.99% from the moved median, inside the 1% discard band."""
        price, survivors, emptied = attested_median(
            [90_000, 90_000, 91_800, 91_800])
        self.assertAlmostEqual(price, 90_900.0)
        self.assertEqual(len(survivors), 4)
        self.assertFalse(emptied)
        self.assertAlmostEqual(price / 90_000 - 1, 0.01, places=9)

    def test_two_bad_sources_downside_empties_set(self):
        """The boundary is not symmetric: two sources pushed -2%
        put the median at $89,100, 1.01% from every venue — no
        price now (the old fallback attested $89,100)."""
        with self.assertRaises(SourceDisagreementError):
            attested_median([88_200, 88_200, 90_000, 90_000])

    def test_two_bad_sources_beyond_boundary(self):
        """Two pushed +2.1% or +5%: contested, no price (the old
        fallback attested $90,945 / $92,250)."""
        for pushed in (91_890, 94_500):
            with self.assertRaises(SourceDisagreementError):
                attested_median([90_000, 90_000, pushed, pushed])

    def test_three_bad_sources_own_the_median(self):
        """Three pushed sources set the median outright: +2% in,
        +2% attested; +5% in, +5% attested. The discard never fires
        on them — the bad sources agree with the median they set —
        and it fires on the one honest source instead (1.96% from
        the moved median at +2%), discarding it."""
        for delta, expected in [(0.02, 91_800.0), (0.05, 94_500.0)]:
            price, survivors, emptied = attested_median(
                [90_000, 90_000 * (1 + delta), 90_000 * (1 + delta),
                 90_000 * (1 + delta)])
            self.assertAlmostEqual(price, expected)
            self.assertEqual(len(survivors), 3)
            self.assertFalse(emptied)
            self.assertAlmostEqual(price / 90_000 - 1, delta, places=9)

    def test_one_frozen_source_no_drag(self):
        """Crash to $63,000, one of four frozen at $90,000: median
        $63,000. With three present the frozen venue leaves two
        survivors and the round refuses."""
        price, _, emptied = attested_median([63_000, 63_000, 63_000, 90_000])
        self.assertEqual(price, 63_000)
        self.assertFalse(emptied)
        with self.assertRaises(SourceDisagreementError):
            attested_median([63_000, 63_000, 90_000])

    def test_two_frozen_sources_split(self):
        """2-2 split ($63,000 x2, $90,000 x2): NO price. The old
        fallback attested $76,500, 21.43% above the market."""
        with self.assertRaises(SourceDisagreementError):
            attested_median([63_000, 63_000, 90_000, 90_000])

    def test_spread_honest_discard_can_amplify(self):
        """$89,000/$90,000/$91,000, middle pushed +0.56%: the old
        rule attested +0.84% from two survivors; two survivors is
        now no price, matching prototype/satd-oracle exactly."""
        with self.assertRaises(SourceDisagreementError):
            attested_median([89_000, 90_504, 91_000])
class TestRollCost(unittest.TestCase):
    def test_roll_fee_frac_readings(self):
        """The three readings of whether a roll charges fees: free 0,
        mint 0.10%, both 0.20% of the notional per roll."""
        self.assertEqual(roll_fee_frac("free"), 0.0)
        self.assertAlmostEqual(roll_fee_frac("mint"), 0.001)
        self.assertAlmostEqual(roll_fee_frac("both"), 0.002)
        with self.assertRaises(ValueError):
            roll_fee_frac("sometimes")

    def test_maturity_rolls_per_year(self):
        """7-day clock: 365 / 7 = 52.14 maturity rolls a year."""
        self.assertAlmostEqual(maturity_rolls_per_year(), 365 / 7, places=6)
        self.assertAlmostEqual(maturity_rolls_per_year(30), 365 / 30,
                              places=6)

    def test_rolls_mc_zero_vol_is_exactly_maturity_only(self):
        """At zero volatility no early roll ever fires: exactly 52
        rolls (52 weeks of 7 days inside 365 days, the last window
        unclosed), mean = median = min = max = 52."""
        r = rolls_per_year_mc(0.0)
        self.assertEqual(r["mean"], 52)
        self.assertEqual(r["median"], 52)
        self.assertEqual(r["min"], 52)
        self.assertEqual(r["max"], 52)

    def test_rolls_mc_is_deterministic(self):
        """Same seed twice gives the same roll-count distribution."""
        self.assertEqual(rolls_per_year_mc(0.8),
                         rolls_per_year_mc(0.8))

    def test_rolls_mc_early_rolls_are_rare_at_btc_vol(self):
        """At 80% annual vol (BTC-like) the maturity clock dominates:
        mean 52.00, median 52, at most one extra roll in 2,000 paths.
        Daily closes understate intraday crossings, so this is a
        lower bound on the early-roll rate — and it is still ~0."""
        r = rolls_per_year_mc(0.8)
        self.assertAlmostEqual(r["mean"], 52.00, places=2)
        self.assertEqual(r["median"], 52)
        self.assertLessEqual(r["max"], 53)

    def test_rolls_mc_rises_with_volatility(self):
        """Higher volatility means more early rolls: the mean at 120%
        vol is above the mean at 80% vol, and the max reaches 56."""
        r80 = rolls_per_year_mc(0.8)
        r120 = rolls_per_year_mc(1.2)
        self.assertGreater(r120["mean"], r80["mean"])
        self.assertAlmostEqual(r120["mean"], 52.84, places=2)
        self.assertEqual(r120["median"], 53)
        self.assertEqual(r120["max"], 56)

    def test_annual_roll_cost_frac(self):
        """52.14 rolls/yr: free 0%, mint 5.21%/yr, both 10.43%/yr."""
        rolls = maturity_rolls_per_year()
        self.assertEqual(annual_roll_cost_frac(rolls, "free"), 0.0)
        self.assertAlmostEqual(annual_roll_cost_frac(rolls, "mint"),
                              0.0521, places=4)
        self.assertAlmostEqual(annual_roll_cost_frac(rolls, "both"),
                              0.1043, places=4)

    def test_thirty_day_cost_free_reproduces_section_7_4(self):
        """Reading 'free' reproduces the whitepaper section 7.4 table
        exactly: $10 mint + $10 redeem + $24.66 stability = $44.66."""
        c = thirty_day_cost(MINT, "free")
        self.assertAlmostEqual(c["rolls"], 30 / 7, places=6)
        self.assertAlmostEqual(c["roll_fees_usd"], 0.0)
        self.assertAlmostEqual(c["total_usd"], 44.66, places=2)

    def test_thirty_day_cost_charged_readings(self):
        """4.29 rolls in 30 days: 'mint' adds $42.86 of roll fees
        (total $87.51), 'both' adds $85.71 (total $130.37) — 2.9x
        the table's $44.66."""
        c_mint = thirty_day_cost(MINT, "mint")
        self.assertAlmostEqual(c_mint["roll_fees_usd"], 42.86, places=2)
        self.assertAlmostEqual(c_mint["total_usd"], 87.51, places=2)
        c_both = thirty_day_cost(MINT, "both")
        self.assertAlmostEqual(c_both["roll_fees_usd"], 85.71, places=2)
        self.assertAlmostEqual(c_both["total_usd"], 130.37, places=2)
        for c in (c_mint, c_both):
            parts = (c["mint_fee_usd"] + c["redeem_fee_usd"]
                     + c["roll_fees_usd"] + c["stability_fee_usd"])
            self.assertAlmostEqual(parts, c["total_usd"], places=6)

    def test_user_value_after_rolls_compounds_down(self):
        """If the user pays, the fee compounds geometrically: after
        52 rolls $9,493.04 under 'mint' (-5.07%) and $9,011.31 under
        'both' (-9.89%); fee-free rolls leave the peg untouched."""
        self.assertAlmostEqual(user_value_after_rolls(MINT, 52, "free"),
                              10_000.0)
        self.assertAlmostEqual(user_value_after_rolls(MINT, 52, "mint"),
                              9_493.04, places=2)
        self.assertAlmostEqual(user_value_after_rolls(MINT, 52, "both"),
                              9_011.31, places=2)

    def test_holding_cost_apy(self):
        """Total annual holder cost: 3.00% APY free, 8.21% 'mint',
        13.43% 'both' — the roll fee, not the stability fee, is the
        dominant cost of holding SATD under the charged readings."""
        rolls = maturity_rolls_per_year()
        self.assertAlmostEqual(holding_cost_apy(rolls, "free"), 0.03)
        self.assertAlmostEqual(holding_cost_apy(rolls, "mint"), 0.0821,
                              places=4)
        self.assertAlmostEqual(holding_cost_apy(rolls, "both"), 0.1343,
                              places=4)

    def test_fund_income_with_roll_fees(self):
        """Roll fees are the fund's main income under the charged
        readings: at zero churn the fund grows 0.60%/yr (free, 10.5%
        target in 17.50 yr), 3.21%/yr ('mint', 3.27 yr) and 5.81%/yr
        ('both', 1.81 yr)."""
        rolls = maturity_rolls_per_year()
        for reading, rate, years in [("free", 0.006, 17.50),
                                     ("mint", 0.0321, 3.27),
                                     ("both", 0.0581, 1.81)]:
            income = fund_income_with_roll_fees(rolls, reading)
            self.assertAlmostEqual(income, rate, places=4)
            self.assertAlmostEqual(
                years_to_fund_target(0.0, 0.105, income), years, places=2)

    def test_roll_onchain_cost(self):
        """Measured WP5 sizes (AUD-09): 632 vB sequential default
        (212 CET + 2x210 funding), 518 base; 370 was a budget error."""
        self.assertEqual(roll_onchain_cost_sats(20), 12_640)
        self.assertEqual(roll_onchain_cost_sats(20, "measured_base"), 10_360)
        self.assertEqual(roll_onchain_cost_sats(20, "legacy_budget_370"), 7_400)
        self.assertAlmostEqual(roll_onchain_cost_usd(20, P0), 11.376, places=3)
        self.assertAlmostEqual(
            roll_onchain_cost_usd(20, P0) * maturity_rolls_per_year(),
            593.18, places=2)
        self.assertAlmostEqual(minimum_economic_vault_usd(20, P0),
                               118_635.43, places=2)
        self.assertAlmostEqual(
            minimum_economic_vault_usd(20, P0, topology="measured_base"),
            97_236.0, places=2)
        # Guarded v2 roll as measured in regtest (339 vB; buffer
        # outputs not yet wired, so a floor) and with one calculated
        # top-up input (397 vB). 275 vB remains conjecture.
        self.assertAlmostEqual(
            minimum_economic_vault_usd(20, P0, topology="guarded_measured"),
            63_635.14, places=2)
        self.assertAlmostEqual(
            minimum_economic_vault_usd(
                20, P0, topology="guarded_topup_calculated"),
            74_522.57, places=2)

    def test_walkaway_threshold_with_zero_roll_cost_matches_analytic(self):
        """With no roll cost the bisection reproduces the closed-form
        walk-away threshold (-33.5%/yr at 80% vol, 3% fee)."""
        self.assertAlmostEqual(
            hp_walkaway_threshold_with_roll_fees(0.80, annual_roll_cost=0.0),
            hp_walkaway_threshold(0.80), places=3)

    def test_walkaway_threshold_rises_when_hp_pays_roll_fees(self):
        """If the HP pays, its bear tolerance shrinks by roughly the
        annual roll cost: -33.5% (free) -> -30.9% ('mint', 5.21%/yr)
        -> -28.3% ('both', 10.43%/yr) at 80% vol."""
        rolls = maturity_rolls_per_year()
        t_free = hp_walkaway_threshold_with_roll_fees(0.80)
        t_mint = hp_walkaway_threshold_with_roll_fees(
            0.80, annual_roll_cost=annual_roll_cost_frac(rolls, "mint"))
        t_both = hp_walkaway_threshold_with_roll_fees(
            0.80, annual_roll_cost=annual_roll_cost_frac(rolls, "both"))
        self.assertAlmostEqual(t_free, -0.335, places=2)
        self.assertAlmostEqual(t_mint, -0.309, places=2)
        self.assertAlmostEqual(t_both, -0.283, places=2)
        self.assertLess(t_free, t_mint)
        self.assertLess(t_mint, t_both)


class TestMalformedInputsFailLoudly(unittest.TestCase):
    """Mystery-shopper adversarial pass: malformed inputs must raise a
    clear ValueError, never silently return nonsense payouts (negative
    balances, a NaN attested median, a raw ZeroDivisionError)."""

    def test_settle_rejects_nonpositive_or_nonfinite(self):
        for args in [(-10_000, P0, 81_000), (0, P0, 81_000),
                     (MINT, 0, 81_000), (MINT, P0, -1),
                     (MINT, P0, float("nan")), (MINT, P0, float("inf")),
                     (True, P0, 81_000), ("10000", P0, 81_000)]:
            with self.assertRaises(ValueError, msg=str(args)):
                settle(*args)

    def test_roll_trigger_and_shortfall_reject_bad_prices(self):
        with self.assertRaises(ValueError):
            needs_roll(P0, -5)
        with self.assertRaises(ValueError):
            needs_roll(0, P0)
        with self.assertRaises(ValueError):
            shortfall(-MINT, P0, 1_000)
        with self.assertRaises(ValueError):
            roll_chain(MINT, P0, [0])

    def test_stability_fee_rejects_negative_days(self):
        with self.assertRaises(ValueError):
            stability_fee(MINT, 0.03, -30)
        self.assertEqual(stability_fee(MINT, 0.03, 0), 0.0)

    def test_oracle_median_rejects_bad_source_prices(self):
        for values in [[], [float("nan")] * 4, [-5, -6, -7, -8],
                       [0, 0, 0, 0], [90_000, "90000"]]:
            with self.assertRaises(ValueError, msg=str(values)):
                attested_median(values)
            with self.assertRaises(ValueError, msg=str(values)):
                median_price(values)
        with self.assertRaises(ValueError):
            attested_median([90_000], tol=-0.01)

    def test_monte_carlo_rejects_negative_volatility(self):
        with self.assertRaises(ValueError):
            hp_year_paths(0.0, -1.0, n_paths=2)
        with self.assertRaises(ValueError):
            hp_year_paths(0.0, 0.8, n_paths=0)


class TestCommandLine(unittest.TestCase):
    """`--help` and a mistyped flag must not silently run the full
    simulation (the pre-fix behaviour ignored every argument)."""

    def _run(self, *argv):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        return subprocess.run(
            [sys.executable, os.path.join(root, "simulate.py"), *argv],
            capture_output=True, text=True, timeout=30)

    def test_help_exits_without_running_simulation(self):
        proc = self._run("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--quick", proc.stdout)
        self.assertNotIn("Single settlement", proc.stdout)

    def test_unknown_argument_is_rejected(self):
        proc = self._run("--bogus")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unrecognized arguments", proc.stderr)


class TestAuditRemediation20261217(unittest.TestCase):
    def test_cet_waterfall_conserves_at_every_price(self):
        buf = stability_buffer_sats(11_111_111)
        self.assertEqual(buf, 6_393)
        for p1 in (900_000, 4_275_000, 4_500_000, 9_000_000,
                   18_000_000, 36_000_000, 90_000_000):
            r = cet_payout_sats(1_000_000, 9_000_000, p1, 212, buf)
            self.assertEqual(r["holder_escrow_sats"] + r["hp_leg_sats"]
                             + r["hp_fee_sats"] + r["fund_fee_sats"] + 212,
                             r["total_sats"])
    def test_holder_gets_exact_dollar_in_range_and_above_2x(self):
        buf = stability_buffer_sats(11_111_111)
        r = cet_payout_sats(1_000_000, 9_000_000, 36_000_000, 212, buf)
        self.assertEqual(r["tail"], "high"); self.assertEqual(r["shortfall_sats"], 0)
        self.assertEqual(r["holder_escrow_sats"], 2_777_777)
        self.assertGreater(r["hp_leg_sats"], 0)  # HP never negative upside
    def test_low_tail_buffer_subordinated_and_fee_in_shortfall(self):
        # AUD-14: 1,169,802 incl. 212-sat network fee, matching ledger.
        self.assertEqual(cet_payout_sats(1_000_000, 9_000_000, 4_275_000,
                                         212, 0)["shortfall_sats"], 1_169_802)
        r = cet_payout_sats(1_000_000, 9_000_000, 1_800_000, 212, 6_393)
        self.assertEqual((r["hp_leg_sats"], r["hp_fee_sats"], r["fund_fee_sats"]), (0,0,0))
        self.assertEqual(r["holder_escrow_sats"], r["total_sats"] - 212)
    def test_usd_fixed_buffer_would_be_half_funded_at_floor(self):
        # External Option A as written: gamma*C vs gamma*M/(0.5 P0)=2 gamma*C.
        self.assertEqual(2 * stability_buffer_sats(11_111_111), 12_786)
    def test_intraweek_trigger_counterexample_aud11(self):
        out = simulate_price_path([(0,90_000),(3,63_000),(7,90_000)], stability_apy=0)
        self.assertAlmostEqual(out["hp_net_pnl_usd"], 2_571.43, places=2)
        self.assertEqual([l["reason"] for l in out["legs"]], ["trigger","trigger"])
    def test_path_low_tail_stops_and_walkaway(self):
        out = simulate_price_path([(0,100),(1,40),(2,100)])
        self.assertEqual(out["stopped"], "low_tail_settlement")
        self.assertGreater(out["holder_loss_usd"], 1_900)
        out = simulate_price_path([(0,100),(1,70),(8,70)], stability_apy=0,
                                  hp_walkaway_leg_loss_frac=0.5)
        self.assertEqual(out["stopped"], "hp_walkaway")
    def test_twap_staleness_numbers(self):
        self.assertAlmostEqual(twap_stale_loss_frac(-0.30), 0.1111, places=4)
        self.assertAlmostEqual(twap_stale_loss_frac(-0.30,300,180), 0.0378, places=4)
        # Adopted v3 (900 s + 180 s) in THIS model (total -30% at
        # settlement, original absolute rate): 6.98%. The keeper
        # reference model (delay at 30% of hour-end spot/h) gives
        # 6.508% for the same window -- different anchor, both
        # labelled in simulate.py and prototype/keeper/stress_twap.py.
        self.assertAlmostEqual(twap_stale_loss_frac(-0.30,900,180), 0.0698, places=4)
        self.assertAlmostEqual(1 - 62_055/66_375, 0.06508, places=5)
    def test_series_loader_synthetic_labelled(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write("day,price\n0,100\n1,70\n2,100\n"); name=f.name
        self.assertEqual(len(load_price_series_csv(name)), 3)  # SYNTHETIC fixture
    def test_jump_mc_deterministic_and_jumps_hurt(self):
        a = hp_path_mc(0, .8, n_paths=30); b = hp_path_mc(0, .8, n_paths=30)
        self.assertEqual(a, b)
        j = hp_path_mc(0, .8, n_paths=30, jump_prob_per_step=.02,
                       jump_mu=-.5, jump_sigma=.1)
        self.assertGreaterEqual(j["holder_loss_mean_usd"], a["holder_loss_mean_usd"])


if __name__ == "__main__":
    unittest.main()

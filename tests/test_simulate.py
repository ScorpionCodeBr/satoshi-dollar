#!/usr/bin/env python3
"""Tests for the SATD DLC vault math in simulate.py.

Verifies every number in WHITEPAPER.md sections 4.3, 6.2, 6.3, 7.4 and 8,
plus the boundary behaviour of the roll trigger and the insurance fund.
Standard library only; run with:

    python3 -m unittest discover -s tests -v

No network calls, no real funds.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from simulate import (  # noqa: E402
    MINT,
    P0,
    apply_insurance_fund,
    fund_annual_income_frac,
    fund_break_even_price,
    needs_roll,
    roll_chain,
    settle,
    shortfall,
    stability_fee,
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


if __name__ == "__main__":
    unittest.main()

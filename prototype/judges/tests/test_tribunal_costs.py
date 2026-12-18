"""Tribunal economics: arithmetic pinned, measurements not invented."""

import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tribunal_costs as tc


class BondTests(unittest.TestCase):
    def test_base_matches_security_profile(self):
        self.assertEqual(tc.stake_per_dollar(), Fraction(45, 13))
        self.assertAlmostEqual(float(tc.stake_fee_per_year() * 100),
                               17.308, places=3)

    def test_foreign_asset_margin_costs_real_points(self):
        self.assertAlmostEqual(
            float(tc.stake_fee_per_year(adverse_move=Fraction(3, 10)) * 100),
            24.725, places=3)
        self.assertAlmostEqual(
            float(tc.stake_fee_per_year(adverse_move=Fraction(1, 2)) * 100),
            34.615, places=3)

    def test_two_full_bonds_double_before_margin(self):
        self.assertEqual(tc.stake_fee_per_year(bonds=2),
                         2 * tc.stake_fee_per_year())

    def test_margin_exhaustion_is_exact(self):
        self.assertEqual(tc.coverage_after_move(Fraction(1, 3)), 1)
        self.assertLess(tc.coverage_after_move(Fraction(2, 5)), 1)

    def test_validation(self):
        for bad in (lambda: tc.stake_fee_per_year(adverse_move=Fraction(1)),
                    lambda: tc.stake_per_dollar(n=5, t=7),
                    lambda: tc.gas_cost_usd(-1, "l1_spot_2026_12_17")):
            with self.assertRaises(ValueError):
                bad()


class CostTests(unittest.TestCase):
    def test_spot_proof_is_cents_stress_is_not(self):
        gas = tc.MEASURED_GAS["prove_theft"]  # measured in the rehearsal
        self.assertLess(tc.gas_cost_usd(gas, "l1_spot_2026_12_17"),
                        Fraction(1))
        self.assertGreater(tc.gas_cost_usd(gas, "l1_2021_05_12_actual"),
                           Fraction(500))

    def test_relay_is_the_standing_cost(self):
        per = tc.MEASURED_GAS["submit_headers_per_header"]
        year = tc.relay_cost_usd(per, "l1_observed_2026_12_16")
        week = tc.relay_cost_usd(per, "l1_observed_2026_12_16",
                                 tc.BTC_HEADERS_PER_WEEK)
        self.assertGreater(year, 50 * week / 2)  # ~52 weeks, sanity
        self.assertGreater(tc.relay_cost_usd(per, "l1_2021_gas_at_2026_eth"),
                           50 * year)

    def test_measured_units_pass_through(self):
        out = tc.operation_costs({"x": 21_000}, "l1_spot_2026_12_17")
        self.assertEqual(out["x"],
                         tc.gas_cost_usd(21_000, "l1_spot_2026_12_17"))

    def test_bounty_must_survive_stress_not_spot(self):
        args = (tc.MEASURED_GAS["prove_theft"], tc.BTC_HEADERS_PER_WEEK,
                tc.MEASURED_GAS["submit_headers_per_header"])
        self.assertTrue(tc.bounty_covers_proof(
            Fraction(100), *args, "l1_spot_2026_12_17"))
        self.assertFalse(tc.bounty_covers_proof(
            Fraction(100), *args, "l1_2021_05_12_actual"))


class DeadlineTests(unittest.TestCase):
    def test_inequalities_hold_with_slack(self):
        self.assertEqual(tc.proof_pipeline_days(), Fraction(19))
        self.assertEqual(tc.CHALLENGE_DAYS_BUILT, 18)  # built, 2026-12-17
        self.assertEqual(tc.challenge_response_days(), Fraction(16))
        # A window that cannot hold the response, equality at either
        # end, and a window the walk cannot reach are all refused.
        for bad in (Fraction(0), Fraction(7), Fraction(16),
                    Fraction(21), Fraction(30)):
            self.assertFalse(tc.deadlines_coherent(challenge_days=bad), bad)
        self.assertLess(tc.proof_pipeline_days(),
                        tc.PROOF_WINDOW_DAYS_FLOOR)
        self.assertTrue(tc.deadlines_coherent())
        # Equality fails, and so does the 30-day delay an earlier draft
        # recommended: 4,032 slow blocks can outlast it.
        self.assertFalse(tc.deadlines_coherent(Fraction(42)))
        self.assertFalse(tc.deadlines_coherent(Fraction(30)))
        self.assertFalse(tc.deadlines_coherent(Fraction(14)))


if __name__ == "__main__":
    unittest.main()

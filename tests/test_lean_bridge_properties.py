"""Deterministic property-based bridge tests mirroring `formal/SatoshiDollarInvariants.lean`."""

from __future__ import annotations

import random
import unittest


class TestSatoshiDollarLeanBridge(unittest.TestCase):
    def test_dlc_oracle_quorum_overlap_5000_cases(self) -> None:
        rng = random.Random(20261230_1)
        for _ in range(5_000):
            n = rng.randint(1, 50)
            t = (2 * n) // 3 + 1
            q1 = rng.randint(t, n)
            q2 = rng.randint(t, n)
            overlap = q1 + q2 - n
            self.assertGreater(3 * overlap, n)
            self.assertGreaterEqual(overlap, 1)

    def test_dlc_cet_payout_conservation_5000_cases(self) -> None:
        rng = random.Random(20261230_2)
        for _ in range(5_000):
            collateral = rng.randint(1, 10_000_000_000)
            senior_claim = rng.randint(0, collateral)
            junior_residual = collateral - senior_claim
            self.assertEqual(senior_claim + junior_residual, collateral)

    def test_senior_claim_intact_at_200pct_half_drop_5000_cases(self) -> None:
        rng = random.Random(20261230_3)
        for _ in range(5_000):
            debt = rng.randint(1, 10_000_000_000)
            collateral_initial = 2 * debt + rng.randint(0, debt)
            collateral_after_half_drop = collateral_initial // 2
            self.assertGreaterEqual(collateral_after_half_drop, debt)

    def test_liquidation_buffer_conservation_5000_cases(self) -> None:
        rng = random.Random(20261230_4)
        for _ in range(5_000):
            vault = rng.randint(1, 10_000_000_000)
            debt = rng.randint(0, vault)
            penalty = rng.randint(0, vault - debt)
            refund = vault - debt - penalty
            self.assertEqual(debt + penalty + refund, vault)


if __name__ == "__main__":
    unittest.main()

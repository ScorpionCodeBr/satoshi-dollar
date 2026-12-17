"""Adversarial tests for the full-coverage issuance gate.

The question every test asks is not "does the happy path work" but
"can a patient, splitting, fast-rolling or post-slashing coalition
get one uncovered satoshi admitted, or leave one victim short".
Example parameters are labelled in the module; prices here are round
conversion examples, never market observations.
"""

import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import security_profile as sp
from security_profile import Refused, SecurityGate

STAKE = 1_500_000          # sats per judge in the test shards
CAP = 13_000_000           # 13 x 1.5M / 1.5: exact exposure cap, sats
PRICE = sp.EXAMPLE_PRICE_CENTS_PER_BTC  # round EXAMPLE, $100,000


def judges(prefix, n=15, stake=STAKE):
    return {f"{prefix}{i}": stake for i in range(n)}


def gate_with_shard(guarantee_through=20):
    g = SecurityGate()
    g.register_shard("a", judges("a"), t=13,
                     guarantee_through_epoch=guarantee_through)
    return g


class LeverArithmeticTests(unittest.TestCase):
    def test_holder_leg_is_a_snapshot_not_a_cap(self):
        c = 800
        self.assertEqual(sp.holder_leg_sats(c, Fraction(1)), c)       # entry
        self.assertEqual(sp.holder_leg_sats(c, Fraction(1, 2)), 2 * c)
        self.assertEqual(sp.holder_leg_sats(c, Fraction(1, 4)), 2 * c)
        self.assertEqual(sp.holder_leg_sats(c, Fraction(8)), Fraction(c, 8))
        self.assertEqual(sp.holder_leg_sats(c, Fraction(64)),
                         Fraction(c, 8))  # grid clamp

    def test_separating_duties_creates_two_near_full_pots(self):
        c = 800
        self.assertEqual(sp.worst_state_reachable_sats(c, "combined"), 2 * c)
        self.assertEqual(sp.worst_state_reachable_sats(c, "guards_only"),
                         2 * c)  # crash: escrow is the whole vault
        self.assertEqual(
            sp.worst_state_reachable_sats(c, "oracle_and_holders"),
            Fraction(15 * c, 8))  # false floor at the 8.0x clamp
        # Entry price is the flattering snapshot that sells the idea.
        self.assertEqual(sp.reachable_sats(c, "guards_only"), c)
        self.assertEqual(sp.reachable_sats(c, "oracle_and_holders"), c)

    def test_patient_coalition_epoch_caps_do_not_reduce_reachable(self):
        cohorts = [100] * 7
        self.assertEqual(sp.patient_coalition_reachable_sats(cohorts), 700)
        # Locktimes alone only schedule the thefts.
        self.assertEqual(sp.patient_coalition_reachable_sats(
            cohorts, cet_locktimes=True), 700)
        # Detection without an exit the guards do not control: the
        # remaining vaults are undeterred, not safe.
        self.assertEqual(sp.patient_coalition_reachable_sats(
            cohorts, cet_locktimes=True,
            detection_before_next_unlock=True), 700)
        # The conditional that would make a cohort cap real -- and
        # that v2 does not have, so the gate never counts it.
        self.assertEqual(sp.patient_coalition_reachable_sats(
            cohorts, cet_locktimes=True,
            independent_exit_enforceable=True,
            detection_before_next_unlock=True), 100)
        self.assertEqual(sp.patient_coalition_reachable_sats(
            cohorts, disjoint_judge_sets=True), 100)  # one shard only

    def test_shards_buy_blast_radius_not_capital(self):
        whole = sp.partition_stake_sats([700], n=15, t=13)
        for partition in ([100] * 7, [699, 1], [350, 350], [1] * 700):
            self.assertEqual(
                sp.partition_stake_sats(partition, n=15, t=13), whole)

    def test_design_comparison_exact(self):
        rows = {p.name: p for p in sp.design_comparison()}
        self.assertTrue(all(p.safety == Fraction(3, 2)
                            for p in rows.values()))  # no row cheats margin

        naive = rows["naive_combined_5_of_7"]
        self.assertEqual(naive.stake_per_dollar, Fraction(21, 5))     # 4.20
        self.assertEqual(naive.total_locked_per_dollar, Fraction(31, 5))
        self.assertEqual(naive.annual_fee(), Fraction(21, 100))       # 21.0%
        self.assertEqual(naive.annual_fee(
            yield_on_stake=sp.EXAMPLE_YIELD_ON_STAKE),
            Fraction(21, 250))                                        # 8.4%

        chosen = sp.chosen_profile()
        self.assertEqual((chosen.n, chosen.t, chosen.tolerates_dead),
                         (15, 13, 2))  # same dead-guard liveness as 5-of-7
        self.assertEqual(chosen.stake_per_dollar, Fraction(45, 13))
        self.assertEqual(chosen.total_locked_per_dollar, Fraction(71, 13))
        self.assertEqual(chosen.annual_fee(), Fraction(9, 52))   # 17.308%
        self.assertEqual(chosen.annual_fee(
            yield_on_stake=sp.EXAMPLE_YIELD_ON_STAKE),
            Fraction(9, 130))                                     # 6.923%

        nine = rows["profile_9_of_10_disjoint"]
        self.assertEqual(nine.stake_per_dollar, Fraction(10, 3))
        self.assertEqual(nine.annual_fee(), Fraction(1, 6))
        self.assertEqual(nine.tolerates_dead, 1)  # the price, stated
        self.assertEqual(rows["profile_18_of_20_disjoint"].stake_per_dollar,
                         Fraction(10, 3))

        claimed = rows["epoch_cap_same_judges_claimed_1_of_7"]
        self.assertFalse(claimed.accepted)
        self.assertEqual(claimed.annual_fee(), Fraction(3, 100))  # the mirage

        separated = rows["separated_oracle_and_guards_5_of_7_each"]
        self.assertEqual(separated.reachable_per_dollar, Fraction(31, 8))
        self.assertEqual(separated.stake_per_dollar, Fraction(651, 80))
        self.assertGreater(separated.stake_per_dollar,
                           naive.stake_per_dollar)
        self.assertEqual(
            rows["single_bonded_custodian_per_shard"].stake_per_dollar, 3)
        self.assertEqual(rows["disjoint_shards_5_of_7"].stake_per_dollar,
                         naive.stake_per_dollar)

    def test_no_threshold_crosses_the_floor(self):
        self.assertEqual(sp.stake_floor_per_dollar(), 3)
        for n, t in [(7, 5), (15, 13), (20, 18), (50, 48), (500, 498)]:
            stake = Fraction(n, t) * sp.stake_floor_per_dollar()
            self.assertGreater(stake, 3)  # approached, never reached
        # At the floor itself: 15.0%/yr, or 6.0% with the example yield.
        self.assertEqual(sp.stake_floor_per_dollar() * Fraction(5, 100),
                         Fraction(15, 100))
        self.assertEqual(sp.stake_floor_per_dollar() * Fraction(2, 100),
                         Fraction(6, 100))

    def test_yield_lowers_fee_never_capital(self):
        p = sp.chosen_profile()
        self.assertLess(p.annual_fee(yield_on_stake=Fraction(3, 100)),
                        p.annual_fee())
        self.assertEqual(p.stake_per_dollar, Fraction(45, 13))  # unmoved
        with self.assertRaises(ValueError):
            p.annual_fee(yield_on_stake=Fraction(6, 100))

    def test_one_million_example(self):
        # EXAMPLE $1,000,000 supply, safety 1.5, 5% cost, 3% yield.
        supply = Fraction(1_000_000)
        naive = next(p for p in sp.design_comparison()
                     if p.name == "naive_combined_5_of_7")
        chosen = sp.chosen_profile()
        self.assertEqual(naive.stake_per_dollar * supply, 4_200_000)
        self.assertEqual(naive.annual_fee() * supply, 210_000)
        self.assertEqual(chosen.stake_per_dollar * supply,
                         Fraction(45_000_000, 13))       # $3,461,538.46
        self.assertEqual(chosen.annual_fee() * supply,
                         Fraction(9_000_000, 52))        # $173,076.92/yr
        self.assertEqual(chosen.annual_fee(
            yield_on_stake=Fraction(3, 100)) * supply,
            Fraction(9_000_000, 130))                    # $69,230.77/yr
        # More judges, smaller seat: $230,769.23 against $600,000.
        self.assertEqual(chosen.stake_per_dollar * supply / chosen.n,
                         Fraction(3_000_000, 13))
        self.assertEqual(naive.stake_per_dollar * supply / naive.n, 600_000)


class GateTests(unittest.TestCase):
    def test_exact_cap_admitted_one_satoshi_above_refused(self):
        g = gate_with_shard()
        self.assertEqual(g.coalition_stake_sats("a"), 19_500_000)
        self.assertEqual(g.exposure_cap_sats("a"), CAP)
        with self.assertRaises(Refused):
            g.mint_sats("a", "too-big", CAP + 1)
        g.mint_sats("a", "exact", CAP)
        with self.assertRaises(Refused):  # and nothing after it
            g.mint_sats("a", "one-more-sat", 1)

    def test_one_cent_above_the_derived_cap_refused(self):
        g = gate_with_shard()
        self.assertEqual(g.supply_cap_cents("a", PRICE), 650_000)
        with self.assertRaises(Refused):
            g.mint_cents("a", "cent-too-far", 650_001, PRICE)
        v = g.mint_cents("a", "exact", 650_000, PRICE)
        self.assertEqual(v.exposure_sats, CAP)

    def test_cheapest_coalition_sizes_the_cap(self):
        g = SecurityGate()
        stakes = judges("a")
        stakes["a0"] = 0 + 300_000  # one cheap seat
        g.register_shard("a", stakes, t=13, guarantee_through_epoch=20)
        # Cheapest 13 = 0.3M + 12 x 1.5M; the two rich judges are not
        # the coalition that matters.
        self.assertEqual(g.coalition_stake_sats("a"), 18_300_000)
        self.assertEqual(g.exposure_cap_sats("a"), 12_200_000)

    def test_epoch_labels_and_splitting_do_not_partition_coverage(self):
        g = gate_with_shard()
        # Seven cohorts, each plausibly "under its epoch cap": the
        # gate sums live exposure because the coalition does.
        for epoch in range(6):
            g.mint_sats("a", f"cohort-{epoch}", 2_000_000, epoch=epoch)
        with self.assertRaises(Refused):
            g.mint_sats("a", "cohort-6", 2_000_000, epoch=6)
        g.mint_sats("a", "cohort-6", 1_000_000, epoch=6)  # to the cap
        # Splitting into dust changes nothing either.
        g2 = gate_with_shard()
        for i in range(13):
            g2.mint_sats("a", f"v{i}", 1_000_000, epoch=i)
        with self.assertRaises(Refused):
            g2.mint_sats("a", "v13", 1, epoch=13)

    def test_escrow_still_counts_until_distributed(self):
        g = gate_with_shard()
        g.mint_sats("a", "v", CAP)
        g.settle_vault("a", "v", CAP)  # crash: escrow is the whole pot
        with self.assertRaises(Refused):  # epoch ended, stake not free
            g.mint_sats("a", "next", 1)
        g.distribute_escrow("a", "v")
        g.mint_sats("a", "next", CAP)  # non-overlapping reuse is honest
        self.assertEqual(g.shards["a"].live_exposure_sats, CAP)

    def test_epoch_does_not_turn_without_renewed_guarantee(self):
        g = gate_with_shard(guarantee_through=2)
        g.mint_sats("a", "v", 1_000_000, epoch=0)
        with self.assertRaises(Refused):  # epoch 2 + challenge needs 3
            g.advance_epoch(2)
        with self.assertRaises(Refused):  # vault outliving guarantee
            g.mint_sats("a", "late", 1, epoch=2)
        g.renew_guarantee("a", through_epoch=3)
        g.advance_epoch(2)
        self.assertEqual(g.current_epoch, 2)

    def test_fast_and_repeated_rolling_cannot_creep_past_the_cap(self):
        g = gate_with_shard()
        g.mint_sats("a", "x", 6_000_000)
        g.mint_sats("a", "y", 6_000_000)
        g.roll_vault("a", "x", 7_000_000)          # to the cap
        with self.assertRaises(Refused):           # the race's loser
            g.roll_vault("a", "y", 6_000_001)
        self.assertEqual(g.shards["a"].vaults["y"].exposure_sats,
                         6_000_000)                # old vault stands
        for _ in range(50):                        # speed is not a lever
            with self.assertRaises(Refused):
                g.roll_vault("a", "x", 7_000_001)
        self.assertEqual(g.shards["a"].live_exposure_sats, CAP)

    def test_stake_cannot_walk_away_from_live_supply(self):
        g = gate_with_shard()
        g.mint_sats("a", "v", CAP)
        with self.assertRaises(Refused):
            g.withdraw_stake("a", "a0", 1)
        self.assertEqual(g.shards["a"].stakes_sats["a0"], STAKE)

    def test_disjoint_means_disjoint(self):
        g = gate_with_shard()
        shared = judges("b")
        shared["a0"] = shared.pop("b0")  # one judge in both shards
        with self.assertRaises(Refused):
            g.register_shard("b", shared, t=13, guarantee_through_epoch=20)
        g.register_shard("b", judges("b"), t=13, guarantee_through_epoch=20)

    def test_bitcoin_fall_shrinks_the_dollar_cap_not_the_coverage(self):
        g = gate_with_shard()
        self.assertEqual(g.supply_cap_cents("a", PRICE), 650_000)
        self.assertEqual(g.supply_cap_cents("a", PRICE // 2), 325_000)
        self.assertEqual(g.supply_cap_cents("a", PRICE // 4), 162_500)
        # Existing satoshi coverage is price-invariant...
        g.mint_cents("a", "before", 650_000, PRICE)
        self.assertEqual(g.shards["a"].live_exposure_sats,
                         g.exposure_cap_sats("a"))
        # ...but the same dollars after a 50% fall need twice the
        # satoshis, and no heroism is demanded: issuance shrinks.
        g2 = gate_with_shard()
        with self.assertRaises(Refused):
            g2.mint_cents("a", "after", 650_000, PRICE // 2)
        g2.mint_cents("a", "after", 325_000, PRICE // 2)
        # A roll that tries to keep the old dollars is refused whole.
        with self.assertRaises(Refused):
            g.roll_vault("a", "before", 2 * CAP)


class TheftRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.g = gate_with_shard()
        self.g.register_shard("b", judges("b"), t=13,
                              guarantee_through_epoch=20)
        self.g.mint_sats("a", "v1", 8_000_000, epoch=0)
        self.g.mint_sats("a", "v2", 5_000_000, epoch=3)  # later cohort
        self.g.mint_sats("b", "safe", 10_000_000)
        self.thieves = [f"a{i}" for i in range(13)]

    def test_theft_slash_full_compensation_halt_and_reserve(self):
        g = self.g
        incident = g.report_adjudicated_theft(
            "a", self.thieves, ["v1"],
            {"alice": 5_000_000, "bob": 3_000_000})
        # Deterrence was 1.5x everything reachable; compensation is
        # the loss itself, in full, in satoshis -- different claims.
        self.assertEqual(incident.stolen_sats, 8_000_000)
        self.assertEqual(g.compensated_sats,
                         {"alice": 5_000_000, "bob": 3_000_000})
        self.assertTrue(all(g.shards["a"].stakes_sats[j] == 0
                            for j in self.thieves))
        # The remainder is reserved, not burned: the same keys still
        # reach v2, now with no deterrence at all.
        self.assertEqual(incident.reserve_sats, 11_500_000)
        self.assertGreaterEqual(incident.reserve_sats, 5_000_000)

        # All issuance halts, including the untouched shard; the
        # affected shard is frozen in every direction.
        self.assertTrue(g.issuance_halted)
        with self.assertRaises(Refused):
            g.mint_sats("b", "new", 1)
        with self.assertRaises(Refused):
            g.mint_sats("a", "new", 1)
        with self.assertRaises(Refused):
            g.roll_vault("a", "v2", 1)
        with self.assertRaises(Refused):
            g.renew_guarantee("a", through_epoch=99)

        # Blast radius: shard b's vault and stake are exactly as before.
        self.assertEqual(g.shards["b"].live_exposure_sats, 10_000_000)
        self.assertEqual(g.coalition_stake_sats("b"), 19_500_000)
        self.assertFalse(g.shards["b"].frozen)

        # The patient, already-slashed coalition steals the later
        # cohort too -- and its victims are still paid in full.
        second = g.report_adjudicated_theft(
            "a", self.thieves, ["v2"], {"carol": 5_000_000})
        self.assertEqual(g.compensated_sats["carol"], 5_000_000)
        self.assertEqual(sum(g.compensated_sats.values()), CAP)
        self.assertEqual(second.reserve_sats, 6_500_000)  # the 0.5x margin

    def test_whole_shard_theft_at_the_cap_is_covered(self):
        g = gate_with_shard()
        g.mint_sats("a", "all", CAP)
        incident = g.report_adjudicated_theft(
            "a", [f"a{i}" for i in range(13)], ["all"], {"holders": CAP})
        self.assertEqual(g.compensated_sats["holders"], CAP)
        self.assertEqual(incident.reserve_sats, CAP // 2)

    def test_theft_report_must_account_for_itself(self):
        with self.assertRaises(Refused):  # fewer than t judges
            self.g.report_adjudicated_theft(
                "a", self.thieves[:12], ["v1"], {"alice": 8_000_000})
        with self.assertRaises(Refused):  # losses invent a satoshi
            self.g.report_adjudicated_theft(
                "a", self.thieves, ["v1"], {"alice": 8_000_001})
        with self.assertRaises(Refused):  # another shard's vault
            self.g.report_adjudicated_theft(
                "a", self.thieves, ["safe"], {"alice": 10_000_000})
        self.assertFalse(self.g.issuance_halted)  # no incident, no halt


if __name__ == "__main__":
    unittest.main()

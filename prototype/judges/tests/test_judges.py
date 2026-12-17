"""Tests for bonded-judge economics, the wrapped/tribunal simulation,
and chain-cost arithmetic. Example parameters are labelled in the modules;
these tests pin the arithmetic, not a market."""

import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_costs as cc
import economics as ec
from wrapped import (BondedWrapped, CustodialWrapped, HybridTribunal,
                     Refused, Wallet, attestation_digest, spend_digest)

S = ec.EXAMPLE_SUPPLY_CENTS  # $1,000,000 example


class GainTests(unittest.TestCase):
    def test_sizing_scenario_is_whole_vault_not_escrow(self):
        self.assertEqual(ec.coalition_gain_cents(S, "escrow_only"), S)
        self.assertEqual(ec.coalition_gain_cents(S, "false_floor_then_escrow"), 2 * S)
        self.assertEqual(ec.coalition_gain_cents(S, "pair_collusion_external"), S)
        self.assertEqual(
            ec.coalition_gain_cents(S, "false_attestation_redirection"), S)

    def test_price_factor_moves_vault_not_par(self):
        up = Fraction(13, 10)  # +30% since entry, roll trigger ignored
        self.assertEqual(ec.coalition_gain_cents(S, "escrow_only", up), S)
        self.assertEqual(
            ec.coalition_gain_cents(S, "false_floor_then_escrow", up),
            260_000_000)
        self.assertEqual(
            ec.coalition_gain_cents(S, "false_attestation_redirection", up),
            160_000_000)
        down = Fraction(2, 5)  # 0.40x: vault worth less than par
        self.assertEqual(ec.coalition_gain_cents(S, "escrow_only", down),
                         80_000_000)
        self.assertEqual(
            ec.coalition_gain_cents(S, "false_attestation_redirection", down), 0)

    def test_reachable_fraction_and_validation(self):
        self.assertEqual(
            ec.coalition_gain_cents(S, reachable_fraction=Fraction(1, 7)),
            -(-2 * S // 7))
        with self.assertRaises(ValueError):
            ec.coalition_gain_cents(S, reachable_fraction=Fraction(2))
        with self.assertRaises(ValueError):
            ec.coalition_gain_cents(S, "wishful")


class StakeTests(unittest.TestCase):
    def test_example_numbers_exact(self):
        # $1M supply, gain $2M, safety 1.5, five thieves: $600k each.
        self.assertEqual(ec.required_stake_per_judge_cents(S), 60_000_000)
        self.assertEqual(ec.total_stake_cents(S), 420_000_000)
        self.assertEqual(
            ec.required_stake_per_judge_cents(S, safety_factor=Fraction(1)),
            40_000_000)

    def test_stake_does_not_amortize(self):
        small = ec.total_stake_cents(ec.CANONICAL_VAULT_CENTS)
        large = ec.total_stake_cents(100 * S)
        self.assertEqual(Fraction(small, ec.CANONICAL_VAULT_CENTS),
                         Fraction(large, 100 * S))
        self.assertEqual(Fraction(large, 100 * S), Fraction(42, 10))

    def test_supply_cap_is_the_inverse(self):
        per = ec.required_stake_per_judge_cents(S)
        self.assertEqual(ec.supply_cap_cents(per), S)
        self.assertEqual(ec.supply_cap_cents(per // 2), S // 2)

    def test_redundancy_tax_and_escrow_only(self):
        # 7 judges pay for a 5-judge requirement; escrow-only halves it,
        # which is exactly the claim v2 cannot make while guards attest.
        self.assertEqual(ec.total_stake_cents(S, scenario="escrow_only"),
                         210_000_000)
        self.assertEqual(ec.total_stake_cents(S, n=5, t=5), 300_000_000)

    def test_equivocation_alone_buys_little(self):
        a = ec.equivocation_assessment(S)
        self.assertEqual(a["isolated_single_judge_gain_cents"], 0)
        self.assertEqual(a["pivotal_judge_bribe_bound_cents"], 2 * S)
        self.assertFalse(a["catches_single_false_statement"])

    def test_minimum_vault_stake(self):
        per = ec.required_stake_per_judge_cents(ec.GUARDED_MINIMUM_VAULT_CENTS)
        self.assertEqual(per, 3_818_100)  # $38,181 per judge, one min vault


class CapitalAndFeeTests(unittest.TestCase):
    def test_capital_per_dollar(self):
        expected = {
            "guarded_unbonded": Fraction(2),
            "native_bonded_judges": Fraction(62, 10),
            "custodial_wrapped": Fraction(2),
            "bonded_custodian_wrapped": Fraction(5),       # 150% of 2C
            "hybrid_tribunal": Fraction(62, 10),
        }
        for name, total in expected.items():
            self.assertEqual(ec.capital_per_dollar(name).total, total, name)
        self.assertEqual(
            ec.capital_per_dollar("bonded_custodian_wrapped",
                                  bond_ratio=Fraction(2)).total, 6)
        # 1x custodial is a different product, available only when asked.
        self.assertEqual(ec.capital_per_dollar(
            "custodial_wrapped", collateral_multiple=Fraction(1)).total, 1)

    def test_who_pays(self):
        stake = ec.capital_per_dollar("hybrid_tribunal").stake_or_bond
        self.assertEqual(ec.annual_stake_fee_fraction(stake), Fraction(21, 100))
        # Yield-bearing stake at an example 3% against 5% cost: 8.4%/yr.
        self.assertEqual(
            ec.annual_stake_fee_fraction(stake, yield_on_stake=Fraction(3, 100)),
            Fraction(84, 1000))
        self.assertEqual(ec.max_net_cost_of_capital(Fraction(1, 100), stake),
                         Fraction(1, 420))  # under 0.24%/yr for a 1% budget
        with self.assertRaises(ValueError):
            ec.annual_stake_fee_fraction(stake, yield_on_stake=Fraction(1, 10))

    def test_sensitivity_table_is_monotone(self):
        rows = ec.sensitivity_table()
        stakes = [r["stake_per_dollar"] for r in rows]
        self.assertEqual(stakes, sorted(stakes))
        self.assertEqual(rows[0]["stake_per_dollar"], Fraction(28, 10))
        self.assertEqual(rows[0]["fee_at_5pct"], Fraction(14, 100))


class PriceFallTests(unittest.TestCase):
    def test_bitcoin_stake_invariant_within_cycle_decays_after_reroll(self):
        cov = Fraction(3, 2)
        self.assertEqual(ec.coverage_within_cycle(cov, Fraction(1, 2)), cov)
        self.assertEqual(ec.coverage_after_reroll(cov, Fraction(1, 2)),
                         Fraction(3, 4))  # under 1: theft now pays
        self.assertEqual(ec.coverage_after_reroll(cov, Fraction(1, 3)),
                         Fraction(1, 2))

    def test_other_asset_stake_can_fall_harder(self):
        cov = Fraction(3, 2)
        # Bitcoin halves, stake asset falls to a third: worse, not better.
        self.assertEqual(
            ec.coverage_within_cycle(cov, Fraction(1, 2), Fraction(1, 3)),
            Fraction(1))
        self.assertEqual(
            ec.coverage_within_cycle(cov, Fraction(1, 2), Fraction(1)), 3)

    def test_satoshi_cap(self):
        self.assertEqual(ec.btc_denominated_vault_cap_sats(300_000_000),
                         1_000_000_000)


def wallet(name):
    return Wallet.new(name, f"test-key-{name}".encode())


class BondedWrappedTests(unittest.TestCase):
    def setUp(self):
        self.b = BondedWrapped()
        self.c = wallet("custodian")
        self.b.lock_bond(self.c, 150_000)  # $1,500 bond, 150% ratio

    def test_mint_refused_without_bond_and_beyond_coverage(self):
        with self.assertRaises(Refused):
            self.b.mint("nobody", "d0", "alice", 1, 100)
        with self.assertRaises(Refused):
            self.b.mint("custodian", "d1", "alice", 101, 100_001)
        self.b.mint("custodian", "d1", "alice", 60, 60_000)
        with self.assertRaises(Refused):  # double-mint
            self.b.mint("custodian", "d1", "bob", 1, 1)

    def _mint_60_40(self):
        self.b.mint("custodian", "d1", "alice", 60, 60_000)
        self.b.mint("custodian", "d2", "bob", 40, 40_000)

    def test_theft_slash_compensates_first_exact(self):
        self._mint_60_40()
        sig = self.c.sign(spend_digest("theft"))
        incident = self.b.slash_unauthorized_spend(
            "custodian", "theft", sig, self.b.losses_pro_rata(100_000))
        self.assertEqual(self.b.claim(incident, "alice"), 60_000)
        self.assertEqual(self.b.claim(incident, "bob"), 40_000)
        self.assertEqual(self.b.insurance_cents, 50_000)  # excess, not windfall
        with self.assertRaises(Refused):
            self.b.claim(incident, "alice")

    def test_shortfall_is_pro_rata_no_race(self):
        self._mint_60_40()
        # Bond asset fell / custody grew: loss $3,000 against $1,500 bond.
        sig = self.c.sign(spend_digest("theft"))
        incident = self.b.slash_unauthorized_spend(
            "custodian", "theft", sig, {"alice": 180_000, "bob": 120_000})
        self.assertEqual(self.b.claim(incident, "bob"), 60_000)   # bob first
        self.assertEqual(self.b.claim(incident, "alice"), 90_000)  # same anyway
        self.assertEqual(self.b.insurance_cents, 0)

    def test_false_accusation_and_authorized_spend_fail(self):
        self._mint_60_40()
        forged = wallet("attacker").sign(spend_digest("invented"))
        with self.assertRaises(Refused):
            self.b.slash_unauthorized_spend("custodian", "invented", forged, {})
        self.b.authorize_spend("custodian", "committed-cet")
        honest = self.c.sign(spend_digest("committed-cet"))
        with self.assertRaises(Refused):
            self.b.slash_unauthorized_spend(
                "custodian", "committed-cet", honest, {})

    def test_equivocation_slashes_single_statement_does_not(self):
        a = self.c.sign(attestation_digest(7, "price-90000"))
        b = self.c.sign(attestation_digest(7, "price-45000"))
        with self.assertRaises(Refused):
            self.b.slash_equivocation("custodian", 7, "price-90000", a,
                                      "price-90000", a, {})
        incident = self.b.slash_equivocation(
            "custodian", 7, "price-90000", a, "price-45000", b,
            {"alice": 10_000})
        self.assertEqual(self.b.claim(incident, "alice"), 10_000)

    def test_honest_exit_and_redeem(self):
        self._mint_60_40()
        with self.assertRaises(Refused):
            self.b.request_exit("custodian")
        self.b.redeem("alice", "custodian", 60, 60_000)
        self.b.redeem("bob", "custodian", 40, 40_000)
        self.b.request_exit("custodian")
        with self.assertRaises(Refused):
            self.b.withdraw_bond("custodian")
        self.b.advance(13)
        with self.assertRaises(Refused):
            self.b.withdraw_bond("custodian")
        self.b.advance(1)
        self.assertEqual(self.b.withdraw_bond("custodian"), 150_000)

    def test_silence_penalty_small_and_revaluation(self):
        self.assertEqual(self.b.penalize_silence("custodian", 3), 450)
        self.assertEqual(self.b.parties["custodian"].bond_cents, 149_550)
        self.b.lock_bond(self.c, 450)  # top back up before minting
        self._mint_60_40()
        self.assertFalse(self.b.revalue("custodian", 200_000))  # uncovered
        with self.assertRaises(Refused):
            self.b.mint("custodian", "d3", "alice", 1, 1)


class CustodialContrastTests(unittest.TestCase):
    def test_theft_means_holders_lose(self):
        c = CustodialWrapped()
        c.mint("d1", "alice", 60, 60_000)
        c.mint("d2", "bob", 40, 40_000)
        self.assertEqual(c.steal_everything(), 100_000)
        self.assertEqual(c.compensation_available_cents(), 0)
        with self.assertRaises(Refused):
            c.redeem("alice", 60, 60_000)
        self.assertEqual(c.balances["alice"], 60)  # tokens remain; backing does not


class TribunalTests(unittest.TestCase):
    def test_exposure_cap_enforced_by_cheapest_coalition(self):
        t = HybridTribunal()
        for i in range(7):
            t.lock_bond(wallet(f"judge-{i}"), 60_000_000)  # $600k each
        self.assertEqual(t.coalition_stake_cents(), 300_000_000)
        self.assertEqual(t.exposure_cap_cents(), 200_000_000)  # $2M of vaults
        t.register_vault("v1", 200_000_000, committed_spends=("cet-v1",))
        with self.assertRaises(Refused):  # growth needs stake first
            t.register_vault("v2", 1)
        t.close_vault("v1")
        t.register_vault("v2", 1)
        # One cheap judge lowers the whole cap: the coalition that matters
        # is the one with least to lose.
        t.parties["judge-0"].bond_cents = 0
        self.assertEqual(t.coalition_stake_cents(), 240_000_000)

    def test_committed_spend_is_not_evidence_in_tribunal(self):
        t = HybridTribunal()
        w = wallet("judge-0")
        t.lock_bond(w, 60_000_000)
        for i in range(1, 7):
            t.lock_bond(wallet(f"judge-{i}"), 60_000_000)
        t.register_vault("v1", 1000, committed_spends=("cet-v1",))
        with self.assertRaises(Refused):
            t.slash_unauthorized_spend(
                "judge-0", "cet-v1", w.sign(spend_digest("cet-v1")), {})
        incident = t.slash_unauthorized_spend(
            "judge-0", "drain", w.sign(spend_digest("drain")),
            {"holders": 60_000_000})
        self.assertEqual(t.claim(incident, "holders"), 60_000_000)


class ChainCostTests(unittest.TestCase):
    def test_measured_gas_times_observed_prices(self):
        mint = cc.evm_op_cost_usd("mint", "l1_observed_2026_12_16")
        self.assertEqual(mint, Fraction(120_216 + 21_000) *
                         Fraction("1.216") * 1441 / 10**9)
        self.assertLess(float(mint), 0.25)          # Dec 2026 L1 is cheap
        self.assertGreater(
            float(cc.evm_op_cost_usd("mint", "l1_2021_05_12_actual")), 150)
        self.assertGreater(
            float(cc.evm_op_cost_usd("transfer", "l1_2021_gas_at_2026_eth")), 7)

    def test_bitcoin_roll_matches_repository_stress_example(self):
        # GUARDED_VAULT.md: 339 vB at 20 sat/vB and $90,000 is $6.10.
        stress = cc.bitcoin_roll_cost_usd(Fraction(20), Fraction(90_000))
        self.assertEqual(stress, Fraction("6.102"))
        self.assertLess(float(cc.bitcoin_roll_cost_usd()), 0.31)  # 2026-12-17

    def test_tribunal_holder_has_no_contract_year(self):
        ops = cc.annual_operations("hybrid_tribunal")
        self.assertEqual(ops["holder_contract_ops"], {})
        self.assertEqual(sum(ops["judge_contract_ops"].values()), 53)
        wrapped = cc.annual_operations("wrapped_full")
        self.assertEqual(wrapped["holder_contract_ops"]["transfer"], 100)
        incident = cc.annual_operations("hybrid_tribunal", incidents_per_year=1)
        self.assertEqual(incident["holder_contract_ops"],
                         {"claim_compensation": 1})

    def test_gas_decides_payments_not_the_tribunal(self):
        # Wrapped-full on L1 at 2021 gas: a holder's example year is real
        # money. The tribunal's whole bench, same gas: rounding error
        # next to paying for the stake.
        holder = cc.annual_contract_cost_usd(
            "wrapped_full", "l1_2021_gas_at_2026_eth")["holder_contract_usd"]
        self.assertGreater(float(holder), 700)
        holder_now = cc.annual_contract_cost_usd(
            "wrapped_full", "l1_observed_2026_12_16")["holder_contract_usd"]
        self.assertLess(float(holder_now), 10)
        cmp = cc.gas_versus_capital()
        self.assertLess(cmp["tribunal_gas_all_judges_usd"] * 50,
                        cmp["stake_capital_cost_usd"])

    def test_l2_and_solana_flat_fees(self):
        low, high = cc.L2_SWAP_USD_RANGE
        year = cc.annual_flat_fee_usd("wrapped_full", high)
        self.assertEqual(year["holder_contract_usd"], Fraction("3.03"))
        sol = cc.annual_flat_fee_usd("wrapped_full", cc.SOLANA_MEDIAN_TX_USD)
        self.assertLess(float(sol["holder_contract_usd"]), 0.03)
        self.assertGreater(float(cc.SOLANA_P99_TX_USD),
                           float(cc.SOLANA_MEDIAN_TX_USD) * 10)


if __name__ == "__main__":
    unittest.main()

"""Item 6, second gate: stake coverage inside mint and roll.

Adversarial first: the sliced mint, the stale high price, the bond
that leaves, the overlapping shard, the backwards clock, the roll
after a crash, the liability trapdoor.  Parity tests pin the charge
rule to the tribunal contract and the sizing to the security profile,
so the three statements of one rule cannot drift apart in silence.
Prices below are labelled EXAMPLE attestations, never market claims.
"""
import importlib.util
import os
import sys
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stake_coverage import (  # noqa: E402
    LIABILITY_TAIL_SECONDS, MAX_PRICE_AGE_SECONDS, SAFETY_MARGIN_BPS,
    VAULT_COLLATERAL_MULTIPLE, coverage_charge_sats, coverage_sats,
    exposure_sats)
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

M = 1_000_000                     # $10,000 mint
PRICE = 10_000_000                # EXAMPLE $100,000/BTC attestation
NOW = 1_800_000_000
BUFFER = 576                      # 300 bps, 7 days, ceiling (engine's)
CHARGE = coverage_charge_sats(coverage_sats(exposure_sats(M, BUFFER, PRICE)), 5)
JUDGES = [f"judge-{i}" for i in range(7)]


def cov(now=NOW, price=PRICE, priced_at=None, shard="shard-a",
        liability_end=None, cycle_days=7):
    return {"shard_id": shard, "price_cents_per_btc": price,
            "price_attested_at": now if priced_at is None else priced_at,
            "attested_now": now,
            "liability_end": (now + cycle_days * 86_400
                              + LIABILITY_TAIL_SECONDS
                              if liability_end is None else liability_end),
            "attestation_id": "price-attestation-1"}


def covered_ledger(bond=CHARGE, judges=JUDGES, threshold=5):
    ledger = TokenLedger()
    ledger.require_stake_coverage("genesis-attestation")
    ledger.register_coverage_shard(
        "shard-a", {j: bond for j in judges}, threshold, "bonds-1")
    return ledger


def mint(ledger, vid="v1", amount=M, coverage=None, **kw):
    kw.setdefault("mint_fee_bps", 0)
    return ledger.activate_vault(vid, "alice", "henry", amount,
                                 f"lock-{vid}",
                                 coverage=cov() if coverage is None
                                 else coverage, **kw)


class SizingTest(unittest.TestCase):
    def test_exact_numbers_buffer_counted_margin_declared(self):
        self.assertEqual(exposure_sats(M, BUFFER, PRICE), 20_005_760)
        self.assertEqual(coverage_sats(20_005_760), 30_008_640)
        self.assertEqual(CHARGE, 6_001_728)
        # The buffer is in the lock, so it is in the exposure.
        self.assertGreater(exposure_sats(M, BUFFER, PRICE),
                           exposure_sats(M, 0, PRICE))
        # Bitcoin halves: the same dollars put twice the satoshis in reach.
        self.assertEqual(exposure_sats(M, 0, PRICE // 2),
                         2 * exposure_sats(M, 0, PRICE))
        # Ceilings never flatter the issuer.
        self.assertEqual(exposure_sats(1, 0, 10 ** 12), 1)
        self.assertEqual(coverage_charge_sats(101, 5), 21)

    def test_parity_with_the_tribunal_contract(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "..",
                               "judges", "contracts", "src",
                               "TheftTribunal.sol")) as handle:
            sol = handle.read()
        # The two source lines this engine restates.  If the contract
        # rule changes, this fails instead of drifting.
        self.assertIn("(v.coverage + v.minJudgeSigners - 1) "
                      "/ v.minJudgeSigners", sol)
        self.assertIn("committedCoverage[msg.sender] + charge <= j.bond",
                      sol)
        for coverage in (1, 80, 101, 30_008_640, 10 ** 18 + 7):
            for t in (1, 5, 13, 15):
                self.assertEqual(coverage_charge_sats(coverage, t),
                                 (coverage + t - 1) // t)
                # The thieves' charges always sum to at least coverage.
                self.assertGreaterEqual(
                    t * coverage_charge_sats(coverage, t), coverage)

    def test_parity_with_the_security_profile(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..",
                            "judges", "security_profile.py")
        spec = importlib.util.spec_from_file_location("sp", path)
        sp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sp)
        self.assertEqual(Fraction(SAFETY_MARGIN_BPS, 10_000),
                         sp.EXAMPLE_SAFETY_FACTOR)
        self.assertEqual(VAULT_COLLATERAL_MULTIPLE, sp.COLLATERAL_MULTIPLE)
        gate = sp.SecurityGate()
        # Without a buffer the conversions are the same number; with
        # one, the engine counts more, never less.
        self.assertEqual(exposure_sats(M, 0, PRICE),
                         gate.vault_sats_for_supply_cents(M, PRICE))
        self.assertGreater(exposure_sats(M, BUFFER, PRICE),
                           gate.vault_sats_for_supply_cents(M, PRICE))


class GateTest(unittest.TestCase):
    def test_exact_bond_passes_one_sat_more_refused(self):
        ledger = covered_ledger()
        record = mint(ledger)
        self.assertEqual(record["stake_coverage"]["charge_sats"], CHARGE)
        with self.assertRaisesRegex(TokenLedgerError, "uncovered mint"):
            mint(ledger, "v2", amount=1)  # even one cent, fully committed
        short = covered_ledger(bond=CHARGE - 1)
        with self.assertRaisesRegex(TokenLedgerError, "promised once"):
            mint(short)
        self.assertEqual(short.satd_supply(), 0)  # atomic refusal

    def test_sliced_mint_cannot_creep_past_the_bond(self):
        # Ten slices of a tenth charge at least what one mint charges:
        # ceilings make slicing dearer, never cheaper.
        ledger = covered_ledger()
        minted = 0
        for i in range(20):
            try:
                mint(ledger, f"v{i}", amount=M // 10)
                minted += M // 10
            except TokenLedgerError:
                break
        self.assertLessEqual(minted, M)
        state = ledger.stake_coverage_state()["shards"]["shard-a"]
        for judge, bond in state["bonds_sats"].items():
            self.assertLessEqual(state["committed_sats"][judge], bond)

    def test_no_coverage_no_birth_and_no_decoration_either(self):
        ledger = covered_ledger()
        with self.assertRaisesRegex(TokenLedgerError, "required"):
            ledger.activate_vault("v1", "alice", "henry", M, "lock")
        legacy = TokenLedger()
        self.assertFalse(legacy.stake_coverage_state()["required"])
        with self.assertRaisesRegex(TokenLedgerError, "never dressed up"):
            mint(legacy)
        legacy.activate_vault("v1", "alice", "henry", M, "lock",
                              mint_fee_bps=0)
        with self.assertRaisesRegex(TokenLedgerError, "genesis or not"):
            legacy.require_stake_coverage("too-late")

    def test_stale_future_and_backwards_prices_refused(self):
        ledger = covered_ledger(bond=10 * CHARGE)
        with self.assertRaisesRegex(TokenLedgerError, "stale high price"):
            mint(ledger, coverage=cov(priced_at=NOW
                                      - MAX_PRICE_AGE_SECONDS - 1))
        with self.assertRaisesRegex(TokenLedgerError, "future"):
            mint(ledger, coverage=cov(priced_at=NOW + 1))
        mint(ledger)  # exactly fresh passes; clock now stands at NOW
        with self.assertRaisesRegex(TokenLedgerError, "backwards"):
            mint(ledger, "v2", coverage=cov(now=NOW - 1))
        # A refused mint never moved the clock or the charges.
        self.assertEqual(ledger.stake_coverage_state()["clock"], NOW)
        self.assertEqual(len(ledger.stake_coverage_state()["charges"]), 1)

    def test_liability_trapdoor_refused(self):
        ledger = covered_ledger()
        with self.assertRaisesRegex(TokenLedgerError, "trapdoor"):
            mint(ledger, coverage=cov(liability_end=NOW + 86_400))

    def test_overlapping_shards_and_empty_seats_refused(self):
        ledger = covered_ledger()
        with self.assertRaisesRegex(TokenLedgerError, "disjoint"):
            ledger.register_coverage_shard(
                "shard-b", {"judge-0": CHARGE, "other": CHARGE}, 2, "b2")
        with self.assertRaisesRegex(TokenLedgerError, ">= 1"):
            ledger.register_coverage_shard("shard-b", {"free": 0}, 1, "b2")
        with self.assertRaisesRegex(TokenLedgerError, "threshold"):
            ledger.register_coverage_shard("shard-b", {"a": 5}, 2, "b2")

    def test_bond_does_not_leave_from_under_coverage(self):
        ledger = covered_ledger(bond=CHARGE + 100)
        mint(ledger)
        with self.assertRaisesRegex(TokenLedgerError, "live coverage"):
            ledger.withdraw_bond("shard-a", "judge-0", 101, "w1")
        ledger.withdraw_bond("shard-a", "judge-0", 100, "w1")  # excess only
        # Topping up is how capacity grows, for every judge or none.
        ledger.top_up_bond("shard-a", "judge-0", CHARGE, "t1")
        with self.assertRaisesRegex(TokenLedgerError, "uncovered"):
            mint(ledger, "v2")  # the other six still bind
        for judge in JUDGES[1:]:
            ledger.top_up_bond("shard-a", judge, CHARGE, "t1")
        mint(ledger, "v2")

    def test_roll_after_a_crash_is_charged_beside_its_predecessor(self):
        ledger = covered_ledger()  # exactly one vault of capacity
        mint(ledger)
        with self.assertRaisesRegex(TokenLedgerError, "uncovered"):
            ledger.roll_vault("v1", "v2", "lock-2",
                              coverage=cov(price=PRICE // 2))
        self.assertEqual(ledger.vault_record("v1")["state"], "ACTIVE")  # atomic
        for judge in JUDGES:
            ledger.top_up_bond("shard-a", judge, 2 * CHARGE, "t1")
        rolled = ledger.roll_vault("v1", "v2", "lock-2",
                                   coverage=cov(price=PRICE // 2))
        # Same dollars, half the price: twice the satoshis charged,
        # and the predecessor's charge still stands.
        self.assertEqual(rolled["stake_coverage"]["charge_sats"],
                         2 * CHARGE)
        self.assertEqual(set(ledger.stake_coverage_state()["charges"]),
                         {"v1", "v2"})

    def test_release_needs_time_and_a_finished_vault(self):
        ledger = covered_ledger()
        mint(ledger)
        end = cov()["liability_end"]
        with self.assertRaisesRegex(TokenLedgerError, "while it lives"):
            ledger.release_coverage("v1", end + 1, "r1")
        ledger.redeem("v1", "alice", M)
        with self.assertRaisesRegex(TokenLedgerError, "still live"):
            ledger.release_coverage("v1", end, "r1")  # not yet passed
        ledger.release_coverage("v1", end + 1, "r1")
        mint(ledger, "v2", coverage=cov(now=end + 1))  # capacity back
        self.assertTrue(ledger.audit())

    def test_negative_roll_cycle_refused(self):
        # Reproduced before the fix: -30 days rolled with a -2,465
        # cent buffer on an uncovered ledger.
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", M, "lock",
                              mint_fee_bps=0)
        with self.assertRaisesRegex(TokenLedgerError, "positive integer"):
            ledger.roll_vault("v1", "v2", "lock-2",
                              stability_cycle_days=-30)

    def test_serialization_replays_and_tampering_fails(self):
        ledger = covered_ledger(bond=3 * CHARGE)
        mint(ledger)
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        tampered = ledger.to_dict()
        tampered["stake_coverage"]["charges"]["v1"]["charge_sats"] = 1
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(tampered)
        dressed = ledger.to_dict()
        dressed["stake_coverage"]["required"] = False
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(dressed)

    def test_both_gates_bind(self):
        # Covered to the hilt, still stopped by the tier.
        ledger = covered_ledger(bond=10 ** 15)
        with self.assertRaisesRegex(TokenLedgerError, "supply cap"):
            mint(ledger, amount=100_000_01)


if __name__ == "__main__":
    unittest.main()

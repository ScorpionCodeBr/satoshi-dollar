"""Tests for the Phase 2 emulated token ledger (token_ledger.py).

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from token_ledger import (  # noqa: E402
    FEE_SINK_ACCOUNT,
    INSURANCE_FUND_ACCOUNT,
    MAX_SERIALIZED_ENTRIES,
    AuditError,
    TokenLedger,
    TokenLedgerError,
)

M = 1_000_000  # $10,000 vault notional, in cents


def make_vault(ledger, vault_id="vault-1", user="alice", hp="henry",
               mint_cents=M, **kwargs):
    return ledger.activate_vault(
        vault_id, user, hp, mint_cents,
        lock_proof_id=f"lock-{vault_id}",
        **{"stability_cycle_days": 365, **kwargs})


class MintTest(unittest.TestCase):
    def test_mint_math_10k_vault(self):
        ledger = TokenLedger()
        record = make_vault(ledger)
        # Fee 10 bps of 1,000,000 = 1,000; split 50/50 fund/sink.
        self.assertEqual(record["mint_fee_cents"], 1_000)
        self.assertEqual(ledger.satd_balance("alice"), 999_000)
        self.assertEqual(ledger.fund_balance(), 500)
        self.assertEqual(ledger.fee_sink_balance(), 500)
        self.assertEqual(ledger.satd_supply(), M)
        self.assertEqual(record["state"], "ACTIVE")
        self.assertTrue(ledger.audit())

    def test_bull2_issued_one_to_one_to_hp(self):
        ledger = TokenLedger()
        make_vault(ledger)
        self.assertEqual(ledger.bull2_balance("vault-1", "henry"), M)
        self.assertEqual(ledger.bull2_supply("vault-1"), M)
        self.assertEqual(ledger.bull2_balance("vault-1", "alice"), 0)

    def test_no_lock_proof_no_mint(self):
        ledger = TokenLedger()
        for bad in ("", "   ", None, 123, True):
            with self.assertRaises(TokenLedgerError):
                ledger.activate_vault("v", "alice", "henry", M, bad)
        self.assertEqual(ledger.satd_supply(), 0)
        self.assertEqual(ledger.vault_ids(), [])

    def test_double_activation_and_id_reuse_rejected(self):
        ledger = TokenLedger()
        make_vault(ledger, mint_fee_bps=0)
        with self.assertRaises(TokenLedgerError):
            make_vault(ledger)
        ledger.redeem("vault-1", "alice", M)  # closes the vault
        self.assertEqual(ledger.vault_record("vault-1")["state"], "CLOSED")
        with self.assertRaises(TokenLedgerError):
            make_vault(ledger)  # ids are single-use even after close

    def test_odd_fee_split_sums_exactly(self):
        ledger = TokenLedger()
        # M=1,500 -> fee floor(1.5)=1; fund floor(0.5)=0; sink gets 1.
        make_vault(ledger, mint_cents=1_500)
        self.assertEqual(ledger.satd_balance("alice"), 1_499)
        self.assertEqual(ledger.fund_balance(), 0)
        self.assertEqual(ledger.fee_sink_balance(), 1)
        self.assertEqual(ledger.satd_supply(), 1_500)


class TransferTest(unittest.TestCase):
    def setUp(self):
        self.ledger = TokenLedger()
        make_vault(self.ledger)

    def test_satd_transfer_conserves(self):
        self.ledger.transfer_satd("alice", "bob", 123_456)
        self.assertEqual(self.ledger.satd_balance("alice"), 999_000 - 123_456)
        self.assertEqual(self.ledger.satd_balance("bob"), 123_456)
        self.assertEqual(self.ledger.satd_supply(), M)
        self.assertTrue(self.ledger.audit())

    def test_bull2_transfer_conserves_and_keeps_hp_of_record(self):
        result = self.ledger.transfer_bull2("vault-1", "henry", "bob", 400_000)
        self.assertEqual(result["hp_of_record"], "henry")
        self.assertEqual(self.ledger.bull2_balance("vault-1", "henry"), 600_000)
        self.assertEqual(self.ledger.bull2_balance("vault-1", "bob"), 400_000)
        self.assertEqual(self.ledger.bull2_supply("vault-1"), M)
        record = self.ledger.vault_record("vault-1")
        # The token moved; the DLC counterparty obligations did not.
        self.assertEqual(record["hp_of_record"], "henry")
        self.assertEqual(record["user"], "alice")

    def test_transfer_rejections(self):
        ledger = self.ledger
        with self.assertRaises(TokenLedgerError):  # self-transfer
            ledger.transfer_satd("alice", "alice", 1)
        with self.assertRaises(TokenLedgerError):  # self-transfer BULL2
            ledger.transfer_bull2("vault-1", "henry", "henry", 1)
        with self.assertRaises(TokenLedgerError):  # insufficient SATD
            ledger.transfer_satd("alice", "bob", 999_001)
        with self.assertRaises(TokenLedgerError):  # insufficient BULL2
            ledger.transfer_bull2("vault-1", "henry", "bob", M + 1)
        with self.assertRaises(TokenLedgerError):  # unknown series
            ledger.transfer_bull2("nope", "henry", "bob", 1)
        with self.assertRaises(TokenLedgerError):  # zero amount
            ledger.transfer_satd("alice", "bob", 0)


class RedeemTest(unittest.TestCase):
    def test_partial_redeem_fee_split_and_net_claim(self):
        ledger = TokenLedger()
        make_vault(ledger)
        result = ledger.redeem("vault-1", "alice", 100_000)
        # Fee 10 bps of 100,000 = 100, split 50/50; net claim 99,900.
        self.assertEqual(result["fee_cents"], 100)
        self.assertEqual(result["fee_to_insurance_fund_cents"], 50)
        self.assertEqual(result["fee_to_fee_sink_cents"], 50)
        self.assertEqual(result["net_claim_cents"], 99_900)
        self.assertEqual(result["vault_state"], "ACTIVE")
        self.assertEqual(ledger.satd_balance("alice"), 899_000)
        self.assertEqual(ledger.fund_balance(), 550)
        self.assertEqual(ledger.satd_supply(), M - 99_900)
        self.assertTrue(ledger.audit())

    def test_partial_then_full_redeem_closes_and_burns_bull2(self):
        ledger = TokenLedger()
        make_vault(ledger, mint_cents=500_000, mint_fee_bps=0)
        ledger.transfer_bull2("vault-1", "henry", "bob", 200_000)
        ledger.redeem("vault-1", "alice", 400_000)
        result = ledger.redeem("vault-1", "alice", 100_000)
        self.assertEqual(result["vault_state"], "CLOSED")
        # BULL2 burned from current holders; claims recorded per holder.
        self.assertEqual(result["bull2_settlement_claims"],
                         {"bob": 200_000, "henry": 300_000})
        self.assertEqual(ledger.bull2_supply("vault-1"), 0)
        self.assertEqual(ledger.bull2_balance("vault-1", "bob"), 0)
        record = ledger.vault_record("vault-1")
        self.assertEqual(record["bull2_settlement_claims"],
                         {"bob": 200_000, "henry": 300_000})
        # Only fee SATD remains: first redeem fee split 200/200; the
        # second fee is redirected to the sink because the fund is
        # already above 10.5% of the shrunken supply.
        self.assertEqual(ledger.fund_balance(), 200)
        self.assertEqual(ledger.fee_sink_balance(), 300)
        self.assertEqual(ledger.satd_supply(), 500)
        self.assertTrue(ledger.audit())

    def test_redeem_rejections(self):
        ledger = TokenLedger()
        make_vault(ledger)
        with self.assertRaises(TokenLedgerError):  # above remaining M
            ledger.redeem("vault-1", "alice", M + 1)
        with self.assertRaises(TokenLedgerError):  # above balance
            ledger.redeem("vault-1", "alice", 999_001)
        with self.assertRaises(TokenLedgerError):  # unknown vault
            ledger.redeem("nope", "alice", 1)
        ledger.redeem("vault-1", "alice", 999_000)
        with self.assertRaises(TokenLedgerError):  # balance exhausted
            ledger.redeem("vault-1", "alice", 1)

    def test_close_vault_presenter_burns_remainder_no_fee(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.transfer_bull2("vault-1", "henry", "bob", 250_000)
        ledger.redeem("vault-1", "alice", 999_000)
        # Remaining gross is the 1,000-cent mint fee issued to
        # fund/sink; a presenter holding other SATD burns it.
        make_vault(ledger, vault_id="vault-2", user="carol", mint_cents=2_000)
        result = ledger.close_vault("vault-1", "carol", "maturity")
        self.assertEqual(result["burned_cents"], 1_000)
        self.assertEqual(result["fee_cents"], 0)
        self.assertEqual(result["net_claim_cents"], 1_000)
        self.assertEqual(result["bull2_settlement_claims"],
                         {"bob": 250_000, "henry": 750_000})
        self.assertEqual(ledger.bull2_supply("vault-1"), 0)
        with self.assertRaises(TokenLedgerError):  # already closed
            ledger.close_vault("vault-1", "carol", "manual")
        with self.assertRaises(TokenLedgerError):  # bad reason
            ledger.close_vault("vault-2", "carol", "because")
        self.assertTrue(ledger.audit())


class RollTest(unittest.TestCase):
    def test_roll_conserves_satd_and_swaps_series(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.transfer_satd("alice", "bob", 10_000)
        ledger.transfer_bull2("vault-1", "henry", "bob", 300_000)
        supply_before = ledger.satd_supply()
        balances_before = ledger.to_dict()["satd_balances"]
        result = ledger.roll_vault("vault-1", "vault-2", "lock-vault-2")
        self.assertEqual(ledger.satd_supply(), supply_before)
        self.assertEqual(ledger.to_dict()["satd_balances"], balances_before)
        self.assertEqual(result["fee_charged_cents"], 0)
        self.assertIn("fee-free", result["fee_note"])
        self.assertEqual(result["bull2_settlement_claims"],
                         {"bob": 300_000, "henry": 700_000})
        self.assertEqual(ledger.bull2_supply("vault-1"), 0)
        self.assertEqual(ledger.bull2_balance("vault-2", "henry"), M)
        old = ledger.vault_record("vault-1")
        new = ledger.vault_record("vault-2")
        self.assertEqual(old["state"], "ROLLED")
        self.assertEqual(old["rolled_to"], "vault-2")
        self.assertEqual(new["state"], "ACTIVE")
        self.assertEqual(new["mint_cents"], M)
        self.assertEqual(new["rolled_from"], "vault-1")
        self.assertTrue(ledger.audit())

    def test_roll_with_new_hp_and_rejections(self):
        ledger = TokenLedger()
        make_vault(ledger)
        result = ledger.roll_vault("vault-1", "vault-2", "lock-2",
                                   new_hp_of_record="irene")
        self.assertEqual(ledger.bull2_balance("vault-2", "irene"), M)
        self.assertEqual(result["hp_of_record"], "irene")
        with self.assertRaises(TokenLedgerError):  # old vault not ACTIVE
            ledger.roll_vault("vault-1", "vault-3", "lock-3")
        with self.assertRaises(TokenLedgerError):  # id reuse
            ledger.roll_vault("vault-2", "vault-1", "lock-x")
        with self.assertRaises(TokenLedgerError):  # no lock proof
            ledger.roll_vault("vault-2", "vault-3", "")


class InsuranceTest(unittest.TestCase):
    def test_fund_target_math(self):
        ledger = TokenLedger()
        self.assertEqual(ledger.fund_target_cents(), 0)
        make_vault(ledger)
        self.assertEqual(ledger.fund_target_cents(), 105_000)
        self.assertFalse(ledger.fund_at_target())

    def test_fee_redirected_to_sink_at_target_boundary(self):
        ledger = TokenLedger()
        make_vault(ledger)
        # Redeeming almost everything shrinks supply to the fee
        # residue; the fund ends above 10.5% of what remains.
        ledger.redeem("vault-1", "alice", 999_000)
        self.assertEqual(ledger.fund_balance(), 500)
        self.assertEqual(ledger.satd_supply(), 1_999)
        self.assertTrue(ledger.fund_at_target())
        # Next mint sized so the fund is exactly at target against
        # post-mint supply: ceil(4,760 * 10.5%) = 500 = fund balance.
        record = make_vault(ledger, vault_id="vault-2", mint_cents=2_761)
        self.assertEqual(record["mint_fee_cents"], 2)
        self.assertEqual(record["mint_fee_to_insurance_fund_cents"], 0)
        self.assertEqual(record["mint_fee_to_fee_sink_cents"], 2)
        self.assertEqual(ledger.fund_balance(), 500)
        self.assertTrue(ledger.audit())

    def test_haircut_ceil_and_redeem_at_haircut(self):
        ledger = TokenLedger()
        make_vault(ledger)
        result = ledger.apply_haircut("vault-1", 333, fund_draw_cents=200)
        self.assertEqual(result["vault_state"], "DEFAULTED")
        self.assertEqual(ledger.fund_balance(), 300)
        redeem = ledger.redeem("vault-1", "alice", 100_001)
        # Fee ceil(100.001) = 101 (rounded up, so slicing can never
        # reduce it; floor charged 100); gross claim 99,900; haircut
        # ceil(99,900*333/10,000) = ceil(3,326.67) = 3,327 -- never
        # understated.
        self.assertEqual(redeem["fee_cents"], 101)
        self.assertEqual(redeem["haircut_cents"], 3_327)
        self.assertEqual(redeem["net_claim_cents"], 99_900 - 3_327)
        self.assertTrue(ledger.audit())

    def test_close_defaulted_vault_applies_haircut(self):
        ledger = TokenLedger()
        make_vault(ledger, mint_fee_bps=0)
        ledger.apply_haircut("vault-1", 1_000)  # 10% haircut
        result = ledger.close_vault("vault-1", "alice", "maturity")
        self.assertEqual(result["burned_cents"], M)
        self.assertEqual(result["haircut_cents"], 100_000)
        self.assertEqual(result["net_claim_cents"], 900_000)
        self.assertEqual(result["bull2_settlement_claims"], {"henry": M})

    def test_draw_insurance_limits(self):
        ledger = TokenLedger()
        make_vault(ledger)
        with self.assertRaises(TokenLedgerError):  # not defaulted yet
            ledger.draw_insurance("vault-1", 1)
        ledger.apply_haircut("vault-1", 500)
        with self.assertRaises(TokenLedgerError):  # above fund balance
            ledger.draw_insurance("vault-1", 501)
        result = ledger.draw_insurance("vault-1", 500)
        self.assertEqual(result["fund_balance_cents"], 0)
        self.assertEqual(ledger.vault_record("vault-1")
                         ["insurance_drawn_cents"], 500)
        with self.assertRaises(TokenLedgerError):  # fund exhausted
            ledger.draw_insurance("vault-1", 1)
        with self.assertRaises(TokenLedgerError):  # defaults only once
            ledger.apply_haircut("vault-1", 100)

    def test_haircut_draw_above_fund_rejected_atomically(self):
        ledger = TokenLedger()
        make_vault(ledger)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.apply_haircut("vault-1", 500, fund_draw_cents=501)
        self.assertEqual(ledger.to_dict(), before)
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ACTIVE")


class StabilityFeeTest(unittest.TestCase):
    def test_stability_fee_30_days_mirrors_phase1(self):
        ledger = TokenLedger()
        make_vault(ledger)
        result = ledger.accrue_stability_fee("vault-1", 30)
        # floor(1,000,000 * 300 * 30 / (10,000 * 365)) = 2,465.
        self.assertEqual(result["fee_cents"], 2_465)
        self.assertEqual(result["payer"], "prefunded_buffer")
        # 20% to fund (floor 493), 80% remainder to sink.
        self.assertEqual(result["fee_to_insurance_fund_cents"], 493)
        self.assertEqual(result["fee_to_fee_sink_cents"], 1_972)
        self.assertEqual(ledger.satd_balance("alice"), 999_000)
        self.assertEqual(ledger.fund_balance(), 500)  # BTC claim separate
        self.assertEqual(ledger.satd_supply(), M)  # transfer, conserved
        self.assertTrue(ledger.audit())

    def test_stability_fee_cumulative_no_drift(self):
        ledger = TokenLedger()
        make_vault(ledger)
        first = ledger.accrue_stability_fee("vault-1", 15)
        second = ledger.accrue_stability_fee("vault-1", 15)
        self.assertEqual(first["fee_cents"], 1_232)
        self.assertEqual(second["fee_cents"], 1_233)
        self.assertEqual(first["fee_cents"] + second["fee_cents"], 2_465)
        record = ledger.vault_record("vault-1")
        self.assertEqual(record["stability_days_accrued"], 30)

    def test_stability_fee_insufficient_balance_atomic(self):
        ledger = TokenLedger()
        make_vault(ledger)
        # AUD-01 regression: an empty user balance no longer blocks
        # or bills the fee; the buffer was pre-funded with the lock.
        ledger.transfer_satd("alice", "bob", 998_000)
        ledger.accrue_stability_fee("vault-1", 30)
        self.assertEqual(ledger.vault_record("vault-1")
                         ["stability_days_accrued"], 30)

    def test_stability_fee_rejections(self):
        ledger = TokenLedger()
        make_vault(ledger)
        for bad_days in (0, -1, True, 1.5, "30"):
            with self.assertRaises(TokenLedgerError):
                ledger.accrue_stability_fee("vault-1", bad_days)
        ledger.apply_haircut("vault-1", 100)
        with self.assertRaises(TokenLedgerError):  # not ACTIVE
            ledger.accrue_stability_fee("vault-1", 30)


class BreakerTest(unittest.TestCase):
    def test_breaker_pauses_mint_not_redeem_or_transfer(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.record_breaker(True, "attestation-1")
        self.assertTrue(ledger.breaker_active)
        with self.assertRaises(TokenLedgerError):
            make_vault(ledger, vault_id="vault-2")
        ledger.transfer_satd("alice", "bob", 1_000)
        ledger.redeem("vault-1", "alice", 1_000)
        ledger.roll_vault("vault-1", "vault-2", "lock-vault-2")
        ledger.record_breaker(False, "attestation-2")
        make_vault(ledger, vault_id="vault-3")
        self.assertTrue(ledger.audit())

    def test_breaker_needs_attestation_and_bool(self):
        ledger = TokenLedger()
        with self.assertRaises(TokenLedgerError):
            ledger.record_breaker(True, "")
        with self.assertRaises(TokenLedgerError):
            ledger.record_breaker(1, "attestation-1")
        self.assertFalse(ledger.breaker_active)


class ValidationTest(unittest.TestCase):
    def test_reserved_accounts_protected(self):
        ledger = TokenLedger()
        make_vault(ledger)
        for reserved in (INSURANCE_FUND_ACCOUNT, FEE_SINK_ACCOUNT):
            with self.assertRaises(TokenLedgerError):
                ledger.transfer_satd("alice", reserved, 1)
            with self.assertRaises(TokenLedgerError):
                ledger.transfer_satd(reserved, "alice", 1)
            with self.assertRaises(TokenLedgerError):
                ledger.activate_vault("v2", reserved, "henry", M, "lock")
            with self.assertRaises(TokenLedgerError):
                ledger.activate_vault("v2", "alice", reserved, M, "lock")
            with self.assertRaises(TokenLedgerError):
                ledger.redeem("vault-1", reserved, 1)
            with self.assertRaises(TokenLedgerError):
                ledger.transfer_bull2("vault-1", "henry", reserved, 1)

    def test_bad_amount_types_rejected(self):
        ledger = TokenLedger()
        make_vault(ledger)
        for bad in (True, False, 1.5, 100.0, "100", None, -5, 0):
            with self.assertRaises(TokenLedgerError):
                ledger.transfer_satd("alice", "bob", bad)
            with self.assertRaises(TokenLedgerError):
                ledger.redeem("vault-1", "alice", bad)
        for bad in (True, 1.5, "1000000", None, -1, 0):
            with self.assertRaises(TokenLedgerError):
                ledger.activate_vault("v2", "alice", "henry", bad, "lock")

    def test_bad_account_ids_rejected(self):
        ledger = TokenLedger()
        make_vault(ledger)
        for bad in ("", "   ", " alice", "alice ", "x" * 129, 42, None, True):
            with self.assertRaises(TokenLedgerError):
                ledger.transfer_satd("alice", bad, 1)
            with self.assertRaises(TokenLedgerError):
                ledger.activate_vault("v2", bad, "henry", M, "lock")

    def test_atomicity_on_rejects(self):
        ledger = TokenLedger()
        make_vault(ledger)
        before = ledger.to_dict()
        rejects = [
            lambda: ledger.transfer_satd("alice", "bob", 10 ** 9),
            lambda: ledger.redeem("vault-1", "alice", M + 1),
            lambda: ledger.roll_vault("vault-1", "vault-1", "lock"),
            lambda: ledger.draw_insurance("vault-1", 1),
            lambda: ledger.accrue_stability_fee("vault-1", -3),
            lambda: make_vault(ledger),  # duplicate id
        ]
        for reject in rejects:
            with self.assertRaises(TokenLedgerError):
                reject()
            self.assertEqual(ledger.to_dict(), before)


class AuditTest(unittest.TestCase):
    def build(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.transfer_bull2("vault-1", "henry", "bob", 100_000)
        ledger.accrue_stability_fee("vault-1", 7)
        ledger.redeem("vault-1", "alice", 50_000)
        ledger.roll_vault("vault-1", "vault-2", "lock-vault-2")
        ledger.record_breaker(True, "att-1")
        ledger.record_breaker(False, "att-2")
        return ledger

    def test_audit_and_roundtrip(self):
        ledger = self.build()
        self.assertTrue(ledger.audit())
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        self.assertTrue(restored.audit())

    def test_audit_catches_tampered_balance(self):
        ledger = self.build()
        ledger._satd["alice"] = ledger._satd.get("alice", 0) + 1
        with self.assertRaises(AuditError):
            ledger.audit()

    def test_audit_catches_tampered_vault_record(self):
        ledger = self.build()
        ledger._vaults["vault-2"]["hp_of_record"] = "mallory"
        with self.assertRaises(AuditError):
            ledger.audit()

    def test_from_dict_rejects_tampering(self):
        ledger = self.build()
        data = ledger.to_dict()
        data["satd_balances"]["alice"] += 1
        with self.assertRaises(AuditError):
            TokenLedger.from_dict(data)
        data = ledger.to_dict()
        data["events"] = data["events"][:-1]  # dropped event
        with self.assertRaises(AuditError):
            TokenLedger.from_dict(data)
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict({"satd_balances": {}})

    def test_from_dict_refuses_oversized_store_by_length(self):
        # Round-39 declared limit: a serialized store above
        # MAX_SERIALIZED_ENTRIES total entries is refused by its
        # length, before any entry is deep-copied or replayed -- the
        # refusal is a plain TokenLedgerError naming the limit, not
        # an AuditError raised after a full replay of bogus entries.
        ledger = self.build()
        data = ledger.to_dict()
        data["events"] = data["events"] + (
            [{"type": "bogus"}] * (MAX_SERIALIZED_ENTRIES + 1))
        with self.assertRaises(TokenLedgerError) as ctx:
            TokenLedger.from_dict(data)
        self.assertNotIsInstance(ctx.exception, AuditError)
        self.assertIn("entry limit", str(ctx.exception))
        data = ledger.to_dict()
        data["vaults"] = {
            f"phantom-{i}": {} for i in range(MAX_SERIALIZED_ENTRIES + 1)}
        with self.assertRaises(TokenLedgerError) as ctx:
            TokenLedger.from_dict(data)
        self.assertNotIsInstance(ctx.exception, AuditError)
        self.assertIn("entry limit", str(ctx.exception))
        # A store at ordinary scale still round-trips exactly.
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())

    def test_from_dict_refuses_oversized_substores_by_length(self):
        # Round-41: the round-39 count covered only the top-level
        # fields, so the issuance, stake-coverage and remediation
        # sub-stores could each carry an unbounded number of nested
        # entries under a small top-level count and pay the full
        # deep-copy + audit replay before refusal (measured: 1M
        # remediation entries took 26 s to refuse).  Each sub-store
        # is now judged against the same limit, before any deep copy:
        # the refusal is a plain TokenLedgerError naming the limit.
        ledger = self.build()
        for field, inflate in (
                ("remediation",
                 lambda d: d.update(
                     {f"r{i}": {} for i in range(
                         MAX_SERIALIZED_ENTRIES + 1)})),
                ("stake_coverage",
                 lambda d: d["charges"].update(
                     {f"c{i}": {} for i in range(
                         MAX_SERIALIZED_ENTRIES + 1)})),
                ("issuance",
                 lambda d: d.update(
                     {"applied_events":
                      [f"e{i}" for i in range(
                          MAX_SERIALIZED_ENTRIES + 1)]}))):
            data = ledger.to_dict()
            inflate(data[field])
            with self.assertRaises(TokenLedgerError) as ctx:
                TokenLedger.from_dict(data)
            self.assertNotIsInstance(ctx.exception, AuditError)
            self.assertIn("entry limit", str(ctx.exception))
        # A store at ordinary scale still round-trips exactly.
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())

    def test_load_audit_scales_to_many_vaults(self):
        # Regression for the round-36/37 speed defect: load + audit
        # replay deep-copied the whole state per operation and was
        # quadratic.  Behavioural only (no wall-clock assertion): a
        # 200-vault store must round-trip exactly and audit True.
        ledger = TokenLedger()
        for i in range(200):
            make_vault(ledger, vault_id=f"vault-{i}",
                       user=f"user-{i}", hp=f"hp-{i}",
                       mint_cents=1000)
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        self.assertTrue(restored.audit())

    def test_lock_nullifier_survives_roll_and_restore(self):
        # Regression for the round-40 speed defect: _check_birth
        # scanned every vault record on each activation, so load /
        # audit replay and the public build were quadratic in the
        # vault count.  The nullifier is now a derived index; this
        # pins its exact semantics -- a lock births once, the refusal
        # names the FIRST vault born on it, rolled locks stay spent,
        # a refused reuse changes nothing, and the index rebuilt by
        # from_dict refuses the same locks with the same names.
        ledger = TokenLedger()
        make_vault(ledger, vault_id="vault-1", mint_cents=1000)
        make_vault(ledger, vault_id="vault-2", mint_cents=1000)
        before = ledger.to_dict()
        with self.assertRaisesRegex(TokenLedgerError,
                                    "already birthed vault 'vault-1'"):
            ledger.activate_vault("vault-3", "alice", "henry", 1000,
                                  lock_proof_id="lock-vault-1")
        self.assertEqual(ledger.to_dict(), before)
        ledger.roll_vault("vault-1", "vault-9", "lock-vault-9")
        # The rolled successor's lock is spent, and so is the
        # predecessor's: a roll reusing either is refused, naming
        # the vault that was born on that lock.
        with self.assertRaisesRegex(TokenLedgerError,
                                    "already birthed vault 'vault-9'"):
            ledger.roll_vault("vault-2", "vault-8", "lock-vault-9")
        with self.assertRaisesRegex(TokenLedgerError,
                                    "already birthed vault 'vault-1'"):
            ledger.roll_vault("vault-2", "vault-8", "lock-vault-1")
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        with self.assertRaisesRegex(TokenLedgerError,
                                    "already birthed vault 'vault-9'"):
            restored.activate_vault("vault-7", "alice", "henry", 1000,
                                    lock_proof_id="lock-vault-9")
        with self.assertRaisesRegex(TokenLedgerError,
                                    "already birthed vault 'vault-1'"):
            restored.activate_vault("vault-7", "alice", "henry", 1000,
                                    lock_proof_id="lock-vault-1")
        restored.activate_vault("vault-7", "alice", "henry", 1000,
                                lock_proof_id="lock-vault-7")
        self.assertTrue(restored.audit())

    def test_restore_refuses_vault_record_missing_lock_fields(self):
        # The round-40 index rebuild skips records that are not dicts
        # or lack lock_proof_id / vault_id; that skip must never turn
        # into acceptance -- the audit inside from_dict re-derives the
        # live state from the event log and refuses such a store.
        ledger = TokenLedger()
        make_vault(ledger, vault_id="vault-1", mint_cents=1000)
        data = ledger.to_dict()
        broken = copy.deepcopy(data)
        del broken["vaults"]["vault-1"]["lock_proof_id"]
        with self.assertRaises(AuditError):
            TokenLedger.from_dict(broken)
        broken = copy.deepcopy(data)
        broken["vaults"]["vault-1"] = "garbage"
        with self.assertRaises(AuditError):
            TokenLedger.from_dict(broken)

    def test_public_build_scales_and_rollback_is_exact(self):
        # Regression for the round-38 speed defect: _atomic deep-copied
        # every container per operation, so building through the
        # public door was quadratic (~15 s at 1,000 vaults).  The
        # journal rollback must restore the exact prior state after a
        # refused operation at scale, not an approximation of it.
        # Behavioural only (no wall-clock assertion).
        ledger = TokenLedger()
        for i in range(200):
            make_vault(ledger, vault_id=f"vault-{i}",
                       user=f"user-{i}", hp=f"hp-{i}",
                       mint_cents=1000)
        ledger.transfer_satd("user-0", "user-1", 100)
        ledger.redeem("vault-2", "user-2", 100)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.transfer_satd("user-0", "user-1", 10 ** 12)
        with self.assertRaises(TokenLedgerError):
            ledger.redeem("vault-3", "user-3", 10 ** 12)
        with self.assertRaises(TokenLedgerError):
            ledger.activate_vault("vault-0", "x", "y", 1000,
                                  lock_proof_id="lock-dup")
        self.assertEqual(ledger.to_dict(), before)
        self.assertTrue(ledger.audit())
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.to_dict(), ledger.to_dict())

    def test_event_log_is_append_only_record(self):
        ledger = self.build()
        events = ledger.events()
        self.assertEqual([e["seq"] for e in events],
                         list(range(len(events))))
        self.assertEqual(events[0]["type"], "activate_vault")
        events[0]["mint_cents"] = 1  # mutating the copy is harmless
        self.assertTrue(ledger.audit())


if __name__ == "__main__":
    unittest.main()

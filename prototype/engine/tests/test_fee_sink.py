"""Tests for fee-sink distribution to the hedge provider.

The stability fee is the hedge provider's pay (whitepaper section
7.4): its sink share is claimable by the vault's ``hp_of_record``
only. The mint/redeem sink share has no recipient specified in the
spec and stays undistributed protocol balance.

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from signed_intents import (  # noqa: E402
    AuthenticatedEngine,
    IntentError,
    account_for_secret,
    build_intent,
    sign_intent,
)
from token_ledger import (  # noqa: E402
    FEE_SINK_ACCOUNT,
    INSURANCE_FUND_ACCOUNT,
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


def assert_sink_conserved(test, ledger):
    # SATD sink = keeper/oracle pools only; HP stability claims are
    # pre-funded BTC and never SATD (AUD-01/14).
    attributed = sum(ledger.fee_sink_protocol_cents(vault_id)
                     for vault_id in ledger.vault_ids())
    test.assertEqual(ledger.fee_sink_balance(), attributed)


class AccrualAttributionTest(unittest.TestCase):
    def test_stability_sink_share_is_hp_claimable_exact_cents(self):
        ledger = TokenLedger()
        make_vault(ledger)
        # Mint fee 1,000 split 500 fund / 500 sink: protocol, because
        # the spec names no recipient for the mint sink share.
        self.assertEqual(ledger.fee_sink_protocol_cents("vault-1"), 500)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 0)
        result = ledger.accrue_stability_fee("vault-1", 30)
        # Fee 2,465; 20% fund (floor 493), 80% remainder 1,972 is
        # the HP's pay and becomes claimable in full.
        self.assertEqual(result["fee_sink_hp_claimable_increment_cents"],
                         1_972)
        self.assertEqual(result["fee_sink_hp_claimable_cents"], 1_972)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 1_972)
        self.assertEqual(ledger.fee_sink_claimable_for_account("henry"),
                         1_972)
        self.assertEqual(ledger.fee_sink_claimable_for_account("alice"), 0)
        self.assertEqual(ledger.fee_sink_balance(), 500)
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())

    def test_split_accruals_floor_per_accrual(self):
        ledger = TokenLedger()
        make_vault(ledger)
        first = ledger.accrue_stability_fee("vault-1", 15)
        second = ledger.accrue_stability_fee("vault-1", 15)
        # Fees 1,232 and 1,233; fund floors to 246 each time, so the
        # sink (and HP claimable) gets 986 + 987 = 1,973, one cent
        # more than a single 30-day accrual's 1,972.
        self.assertEqual(first["fee_sink_hp_claimable_increment_cents"], 986)
        self.assertEqual(second["fee_sink_hp_claimable_increment_cents"],
                         987)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 1_973)
        assert_sink_conserved(self, ledger)

    def test_fund_at_target_redirect_makes_whole_fee_claimable(self):
        ledger = TokenLedger()
        make_vault(ledger)
        make_vault(ledger, vault_id="vault-2", user="carol", hp="dave",
                   mint_cents=2_000)
        # Redeeming almost all of vault-1 shrinks supply to 3,999
        # while the fund holds 501 (500 + 1 mint shares; the redeem
        # fee itself already redirects to the sink, because the
        # fund is above the 420 target on post-redeem supply).
        ledger.redeem("vault-1", "alice", 999_000)
        self.assertEqual(ledger.satd_supply(), 3_999)
        self.assertEqual(ledger.fund_balance(), 501)
        self.assertTrue(ledger.fund_at_target())
        result = ledger.accrue_stability_fee("vault-2", 365)
        # Fee floor(2,000 * 300 / 10,000) = 60; the fund share
        # redirects to the sink, so all 60 is HP-payable.
        self.assertEqual(result["fee_cents"], 60)
        # Buffer fee always splits 20/80 BTC; SATD fund target is a
        # different unit and does not redirect it.
        self.assertEqual(result["fee_to_insurance_fund_cents"], 12)
        self.assertEqual(result["fee_sink_hp_claimable_increment_cents"], 48)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-2"), 48)
        self.assertEqual(ledger.fund_balance(), 501)
        claim = ledger.claim_fee_sink("vault-2", "dave")
        self.assertEqual(claim["amount_cents"], 48)
        self.assertEqual(ledger.satd_balance("dave"), 0)  # BTC claim
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())


class ClaimTest(unittest.TestCase):
    def test_claim_moves_sink_to_hp_and_conserves_supply(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.accrue_stability_fee("vault-1", 30)
        supply_before = ledger.satd_supply()
        result = ledger.claim_fee_sink("vault-1", "henry")
        self.assertEqual(result["amount_cents"], 1_972)
        self.assertEqual(result["fee_sink_balance_cents"], 500)
        self.assertEqual(result["fee_sink_distributed_to_hp_cents"], 1_972)
        self.assertEqual(ledger.satd_balance("henry"), 0)  # BTC claim, no SATD
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 0)
        self.assertEqual(ledger.fee_sink_claimable_for_account("henry"), 0)
        record = ledger.vault_record("vault-1")
        self.assertEqual(record["fee_sink_distributed_to_hp_cents"], 1_972)
        self.assertEqual(record["fee_sink_protocol_cents"], 500)
        self.assertEqual(ledger.satd_supply(), supply_before)
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())
        # A second claim has nothing left to pay.
        with self.assertRaises(TokenLedgerError):
            ledger.claim_fee_sink("vault-1", "henry")

    def test_wrong_claimant_and_bull2_holder_rejected_atomically(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.accrue_stability_fee("vault-1", 30)
        # Henry sells every BULL2 unit to mallory; the entitlement
        # does not follow the token.
        ledger.transfer_bull2("vault-1", "henry", "mallory", M)
        before = ledger.to_dict()
        for claimant in ("mallory", "alice", "nobody"):
            with self.assertRaises(TokenLedgerError):
                ledger.claim_fee_sink("vault-1", claimant)
        self.assertEqual(ledger.to_dict(), before)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 1_972)
        # The HP of record still collects in full.
        self.assertEqual(
            ledger.claim_fee_sink("vault-1", "henry")["amount_cents"],
            1_972)

    def test_zero_unknown_and_reserved_claims_rejected_atomically(self):
        ledger = TokenLedger()
        make_vault(ledger)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):  # zero claimable
            ledger.claim_fee_sink("vault-1", "henry")
        with self.assertRaises(TokenLedgerError):  # unknown vault
            ledger.claim_fee_sink("vault-404", "henry")
        for reserved in (FEE_SINK_ACCOUNT, INSURANCE_FUND_ACCOUNT):
            with self.assertRaises(TokenLedgerError):
                ledger.claim_fee_sink("vault-1", reserved)
        self.assertEqual(ledger.to_dict(), before)

    def test_mint_and_redeem_sink_stays_protocol_unclaimable(self):
        ledger = TokenLedger()
        make_vault(ledger)
        # Partial redeem of 100,000: fee 100, split 50 fund / 50 sink.
        redeem = ledger.redeem("vault-1", "alice", 100_000)
        self.assertEqual(redeem["fee_to_fee_sink_cents"], 50)
        self.assertEqual(ledger.fee_sink_protocol_cents("vault-1"), 550)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 0)
        self.assertEqual(ledger.fee_sink_balance(), 550)
        with self.assertRaises(TokenLedgerError):
            ledger.claim_fee_sink("vault-1", "henry")
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())


class ClaimAcrossLifecycleTest(unittest.TestCase):
    def test_claim_after_close(self):
        ledger = TokenLedger()
        make_vault(ledger)
        make_vault(ledger, vault_id="vault-2", user="bob", hp="ivan",
                   mint_cents=100_000)
        ledger.accrue_stability_fee("vault-1", 30)
        # Alice tops up from bob so she can burn the full remaining
        # gross notional at close.
        ledger.transfer_satd("bob", "alice", 10_000)
        ledger.close_vault("vault-1", "alice", "maturity")
        self.assertEqual(ledger.vault_record("vault-1")["state"], "CLOSED")
        result = ledger.claim_fee_sink("vault-1", "henry")
        self.assertEqual(result["amount_cents"], 1_972)
        self.assertEqual(ledger.satd_balance("henry"), 0)  # BTC claim, no SATD
        # The 500 mint sink share stays protocol even after close.
        self.assertEqual(ledger.fee_sink_protocol_cents("vault-1"), 500)
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())

    def test_claim_after_roll_old_hp_vs_new_hp(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.accrue_stability_fee("vault-1", 30)
        ledger.roll_vault("vault-1", "vault-2", "lock-vault-2",
                          new_hp_of_record="ivan")
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ROLLED")
        # The successor accrues its own entitlement for its own HP.
        ledger.accrue_stability_fee("vault-2", 30)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-1"), 1_972)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-2"), 1_972)
        self.assertEqual(ledger.fee_sink_claimable_for_account("henry"),
                         1_972)
        self.assertEqual(ledger.fee_sink_claimable_for_account("ivan"),
                         1_972)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):  # new HP, old vault
            ledger.claim_fee_sink("vault-1", "ivan")
        with self.assertRaises(TokenLedgerError):  # old HP, successor
            ledger.claim_fee_sink("vault-2", "henry")
        self.assertEqual(ledger.to_dict(), before)
        self.assertEqual(
            ledger.claim_fee_sink("vault-1", "henry")["amount_cents"],
            1_972)
        self.assertEqual(
            ledger.claim_fee_sink("vault-2", "ivan")["amount_cents"],
            1_972)
        assert_sink_conserved(self, ledger)
        self.assertTrue(ledger.audit())

    def test_claim_defaulted_and_breaker_does_not_block(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.accrue_stability_fee("vault-1", 30)
        ledger.apply_haircut("vault-1", 500)
        self.assertEqual(ledger.vault_record("vault-1")["state"],
                         "DEFAULTED")
        ledger.record_breaker(True, "attestation-breaker-1")
        result = ledger.claim_fee_sink("vault-1", "henry")
        self.assertEqual(result["amount_cents"], 1_972)
        self.assertEqual(ledger.satd_balance("henry"), 0)  # BTC claim, no SATD
        self.assertTrue(ledger.audit())


class PersistenceTest(unittest.TestCase):
    def test_round_trip_and_tamper_rejection(self):
        ledger = TokenLedger()
        make_vault(ledger)
        ledger.accrue_stability_fee("vault-1", 30)
        ledger.claim_fee_sink("vault-1", "henry")
        ledger.accrue_stability_fee("vault-1", 30)
        state = ledger.to_dict()
        restored = TokenLedger.from_dict(copy.deepcopy(state))
        self.assertEqual(restored.to_dict(), state)
        self.assertTrue(restored.audit())
        # Second accrual: cumulative fee 4,931, second charge 2,466,
        # fund floor 493, sink 1,973 claimable again.
        self.assertEqual(restored.fee_sink_claimable_cents("vault-1"),
                         1_973)
        for mutate in (
                lambda d: d["vaults"]["vault-1"].update(
                    fee_sink_hp_claimable_cents=9_999),
                lambda d: d["vaults"]["vault-1"].update(
                    fee_sink_distributed_to_hp_cents=0),
                lambda d: d["vaults"]["vault-1"].update(
                    fee_sink_protocol_cents=0),
                lambda d: d["satd_balances"].update(
                    {"system:keeper-pool": 0}),
                lambda d: d["events"].pop()):
            tampered = copy.deepcopy(state)
            mutate(tampered)
            with self.assertRaises(TokenLedgerError):
                TokenLedger.from_dict(tampered)


ALICE_SECRET = (11).to_bytes(32, "big")
HENRY_SECRET = (22).to_bytes(32, "big")
MALLORY_SECRET = (33).to_bytes(32, "big")
ALICE = account_for_secret(ALICE_SECRET)
HENRY = account_for_secret(HENRY_SECRET)
MALLORY = account_for_secret(MALLORY_SECRET)


def signed(engine, secret, action, params, nonce=None):
    account = account_for_secret(secret)
    if nonce is None:
        nonce = engine.next_nonce(account)
    intent = build_intent(account, nonce, action, params)
    return intent, sign_intent(secret, intent)


class SignedClaimTest(unittest.TestCase):
    def make_engine(self):
        ledger = TokenLedger()
        ledger.activate_vault("vault-1", ALICE, HENRY, M,
                              lock_proof_id="lock-vault-1", stability_cycle_days=365)
        ledger.accrue_stability_fee("vault-1", 30)
        return AuthenticatedEngine(ledger)

    def test_signed_claim_by_hp_and_replay_rejected(self):
        engine = self.make_engine()
        intent, sig = signed(engine, HENRY_SECRET, "claim_fee_sink", {
            "vault_id": "vault-1", "claimant": HENRY})
        result = engine.submit(intent, sig)
        self.assertEqual(result["amount_cents"], 1_972)
        self.assertEqual(result["account"], HENRY)
        self.assertEqual(engine.ledger.satd_balance(HENRY), 0)
        self.assertEqual(engine.next_nonce(HENRY), 1)
        with self.assertRaises(IntentError):  # replay
            engine.submit(intent, sig)
        self.assertEqual(engine.ledger.satd_balance(HENRY), 0)
        self.assertTrue(engine.ledger.audit())

    def test_bull2_holder_signed_claim_rejected_nonce_kept(self):
        engine = self.make_engine()
        intent, sig = signed(engine, HENRY_SECRET, "transfer_bull2", {
            "series": "vault-1", "from_account": HENRY,
            "to_account": MALLORY, "amount_units": M})
        engine.submit(intent, sig)
        intent, sig = signed(engine, MALLORY_SECRET, "claim_fee_sink", {
            "vault_id": "vault-1", "claimant": MALLORY})
        before = engine.ledger.to_dict()
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertEqual(engine.ledger.to_dict(), before)
        self.assertEqual(engine.next_nonce(MALLORY), 0)
        self.assertEqual(
            engine.ledger.fee_sink_claimable_cents("vault-1"), 1_972)

    def test_claimant_pinned_to_signer(self):
        engine = self.make_engine()
        # Mallory cannot even sign an intent naming Henry as claimant:
        # the actor field must equal the signing account.
        intent = build_intent(MALLORY, 0, "claim_fee_sink", {
            "vault_id": "vault-1", "claimant": HENRY})
        with self.assertRaises(IntentError):
            sign_intent(MALLORY_SECRET, intent)
        # Nor can mallory's signature authorize Henry's intent.
        henry_intent, _ = signed(engine, HENRY_SECRET, "claim_fee_sink", {
            "vault_id": "vault-1", "claimant": HENRY})
        _, mallory_sig = signed(engine, MALLORY_SECRET, "claim_fee_sink", {
            "vault_id": "vault-1", "claimant": MALLORY})
        with self.assertRaises(IntentError):
            engine.submit(henry_intent, mallory_sig)
        self.assertEqual(engine.next_nonce(HENRY), 0)
        self.assertEqual(
            engine.ledger.fee_sink_claimable_cents("vault-1"), 1_972)


if __name__ == "__main__":
    unittest.main()

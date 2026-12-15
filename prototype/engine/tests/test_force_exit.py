"""Tests for the emulated forced exit (spec section 9).

Forced exit is the L1 escape if the sequencer censors: the vault
user records a request, waits out a 7-day window, then executes with
exactly the economics of a full redeem of the remaining gross
notional. Timestamps are attested values in this emulation, not L1
block time. Standard library only. Run from the repo root:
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
    FORCE_EXIT_WINDOW_SECONDS,
    MAX_TIMESTAMP,
    TokenLedger,
    TokenLedgerError,
)

M = 1_000_000  # $10,000 vault notional, in cents
T = 1_700_000_000
W = FORCE_EXIT_WINDOW_SECONDS

ALICE_SECRET = (1).to_bytes(32, "big")
HENRY_SECRET = (2).to_bytes(32, "big")
MALLORY_SECRET = (3).to_bytes(32, "big")
ALICE = account_for_secret(ALICE_SECRET)
HENRY = account_for_secret(HENRY_SECRET)
MALLORY = account_for_secret(MALLORY_SECRET)


def make_vault(ledger, vault_id="vault-1", user="alice", hp="henry",
               mint_cents=M, **kwargs):
    return ledger.activate_vault(
        vault_id, user, hp, mint_cents,
        lock_proof_id=f"lock-{vault_id}", **kwargs)


def make_fee_free_vault(ledger, *args, **kwargs):
    # No mint fee, so the user holds the full gross notional and can
    # burn the remainder at execute time without a top-up.
    return make_vault(ledger, *args, mint_fee_bps=0, **kwargs)


class RequestExecuteTest(unittest.TestCase):
    def test_happy_path_at_exactly_deadline(self):
        ledger = TokenLedger()
        make_vault(ledger)                       # alice 999,000
        make_vault(ledger, "vault-2", user="bob")
        ledger.transfer_satd("bob", "alice", 1_000)  # alice 1,000,000
        result = ledger.request_force_exit("vault-1", "alice", T)
        self.assertEqual(result["window_seconds"], W)
        self.assertEqual(result["deadline"], T + W)
        self.assertEqual(
            ledger.force_exit_request("vault-1"),
            {"vault_id": "vault-1", "requester": "alice",
             "requested_at": T, "deadline": T + W})
        # The request does not freeze the vault.
        self.assertEqual(ledger.vault_record("vault-1")["state"],
                         "ACTIVE")
        out = ledger.execute_force_exit("vault-1", "alice", T + W)
        # Full-redeem economics on M: fee 1,000 split 500/500.
        self.assertEqual(out["burned_cents"], M)
        self.assertEqual(out["fee_cents"], 1_000)
        self.assertEqual(out["fee_to_insurance_fund_cents"], 500)
        self.assertEqual(out["fee_to_fee_sink_cents"], 500)
        self.assertEqual(out["haircut_cents"], 0)
        self.assertEqual(out["net_claim_cents"], 999_000)
        self.assertEqual(out["requested_at"], T)
        self.assertEqual(out["deadline"], T + W)
        self.assertEqual(out["executed_at"], T + W)
        self.assertIn("oracle attestation", out["note"])
        self.assertEqual(ledger.satd_balance("alice"), 0)
        self.assertEqual(ledger.fund_balance(), 1_500)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 1_500)
        self.assertEqual(ledger.satd_supply(), 1_001_000)
        record = ledger.vault_record("vault-1")
        self.assertEqual(record["state"], "CLOSED")
        self.assertEqual(record["close_reason"], "force_exit")
        self.assertEqual(record["redeemed_cents"], M)
        self.assertEqual(record["redeem_fees_cents"], 1_000)
        self.assertEqual(out["bull2_settlement_claims"], {"henry": M})
        self.assertEqual(ledger.bull2_supply("vault-1"), 0)
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        self.assertTrue(ledger.audit())

    def test_execute_before_deadline_rejected_atomically(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        before = ledger.to_dict()
        for early in (T, T + W - 1):
            with self.assertRaises(TokenLedgerError):
                ledger.execute_force_exit("vault-1", "alice", early)
            self.assertEqual(ledger.to_dict(), before)
        # At the deadline it goes through.
        ledger.execute_force_exit("vault-1", "alice", T + W)
        self.assertTrue(ledger.audit())

    def test_non_user_requester_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        before = ledger.to_dict()
        # Bob holds no SATD here; even a SATD holder who is not the
        # vault user cannot force-exit someone else's vault leg.
        ledger.transfer_satd("alice", "bob", 500_000)
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit("vault-1", "bob", T)
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit("vault-1", "henry", T)
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        ledger.transfer_satd("bob", "alice", 500_000)
        self.assertEqual(ledger.to_dict()["force_exits"],
                         before["force_exits"])

    def test_duplicate_pending_request_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit("vault-1", "alice", T + 10)
        self.assertEqual(ledger.to_dict(), before)

    def test_request_on_closed_rolled_unknown_vault_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        make_fee_free_vault(ledger, "vault-2", user="bob")
        ledger.close_vault("vault-1", "alice", "manual")
        ledger.roll_vault("vault-2", "vault-3", "lock-vault-3")
        for vault_id, user in (("vault-1", "alice"),
                               ("vault-2", "bob"),
                               ("nope", "alice")):
            with self.assertRaises(TokenLedgerError):
                ledger.request_force_exit(vault_id, user, T)
        with self.assertRaises(TokenLedgerError):
            ledger.force_exit_request("nope")
        self.assertTrue(ledger.audit())

    def test_cancel_then_re_request_opens_new_window(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        out = ledger.cancel_force_exit("vault-1", "alice", T + 100)
        self.assertEqual(out["requested_at"], T)
        self.assertEqual(out["cancelled_at"], T + 100)
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        result = ledger.request_force_exit("vault-1", "alice", T + 200)
        self.assertEqual(result["deadline"], T + 200 + W)
        # The old deadline no longer suffices.
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        ledger.execute_force_exit("vault-1", "alice", T + 200 + W)
        self.assertEqual(ledger.vault_record("vault-1")["close_reason"],
                         "force_exit")
        self.assertTrue(ledger.audit())

    def test_cancel_by_non_requester_and_without_pending_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        with self.assertRaises(TokenLedgerError):
            ledger.cancel_force_exit("vault-1", "alice", T)
        ledger.request_force_exit("vault-1", "alice", T)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.cancel_force_exit("vault-1", "bob", T + 1)
        self.assertEqual(ledger.to_dict(), before)
        self.assertIsNotNone(ledger.force_exit_request("vault-1"))

    def test_execute_without_pending_or_wrong_requester_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        ledger.request_force_exit("vault-1", "alice", T)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "bob", T + W)
        self.assertEqual(ledger.to_dict(), before)
        self.assertIsNotNone(ledger.force_exit_request("vault-1"))

    def test_insufficient_satd_rejected_pending_survives(self):
        ledger = TokenLedger()
        make_vault(ledger)  # alice holds 999,000 < M gross remainder
        ledger.request_force_exit("vault-1", "alice", T)
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        self.assertEqual(ledger.to_dict(), before)
        self.assertIsNotNone(ledger.force_exit_request("vault-1"))
        # Acquire the missing SATD and execute later.
        make_vault(ledger, "vault-2", user="bob")
        ledger.transfer_satd("bob", "alice", 1_000)
        out = ledger.execute_force_exit("vault-1", "alice", T + W + 10)
        self.assertEqual(out["net_claim_cents"], 999_000)
        self.assertTrue(ledger.audit())


class InteractionTest(unittest.TestCase):
    def test_partial_redeem_keeps_pending_execute_burns_remainder(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        ledger.redeem("vault-1", "alice", 400_000)
        self.assertIsNotNone(ledger.force_exit_request("vault-1"))
        out = ledger.execute_force_exit("vault-1", "alice", T + W)
        # Remainder 600,000; fee 600, all redirected to the sink
        # because the fund (200) is at its target for the shrunken
        # supply -- same rule as a redeem.
        self.assertEqual(out["burned_cents"], 600_000)
        self.assertEqual(out["fee_cents"], 600)
        self.assertEqual(out["fee_to_insurance_fund_cents"], 0)
        self.assertEqual(out["fee_to_fee_sink_cents"], 600)
        self.assertEqual(out["net_claim_cents"], 599_400)
        self.assertEqual(ledger.satd_balance("alice"), 0)
        self.assertEqual(ledger.satd_supply(), 1_000)
        self.assertTrue(ledger.audit())

    def test_full_redeem_during_window_clears_pending(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        ledger.redeem("vault-1", "alice", M)
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        self.assertTrue(ledger.audit())

    def test_close_vault_clears_pending(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        ledger.close_vault("vault-1", "alice", "manual")
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        self.assertTrue(ledger.audit())

    def test_roll_transfers_pending_with_same_deadline(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        result = ledger.roll_vault("vault-1", "vault-2", "lock-vault-2")
        self.assertTrue(result["force_exit_transferred"])
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        self.assertEqual(
            ledger.force_exit_request("vault-2"),
            {"vault_id": "vault-2", "requester": "alice",
             "requested_at": T, "deadline": T + W})
        with self.assertRaises(TokenLedgerError):
            ledger.execute_force_exit("vault-1", "alice", T + W)
        out = ledger.execute_force_exit("vault-2", "alice", T + W)
        self.assertEqual(out["net_claim_cents"], 999_000)
        self.assertEqual(ledger.vault_record("vault-2")["close_reason"],
                         "force_exit")
        self.assertTrue(ledger.audit())

    def test_roll_without_pending_reports_no_transfer(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        result = ledger.roll_vault("vault-1", "vault-2", "lock-vault-2")
        self.assertFalse(result["force_exit_transferred"])
        self.assertIsNone(ledger.force_exit_request("vault-2"))
        self.assertTrue(ledger.audit())

    def test_haircut_defaulted_vault_net_claim_reduced_ceil(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.apply_haircut("vault-1", 333)
        # Requesting on a DEFAULTED vault is allowed.
        ledger.request_force_exit("vault-1", "alice", T)
        out = ledger.execute_force_exit("vault-1", "alice", T + W)
        # Gross claim 999,000; haircut ceil(999,000 * 333 / 10,000).
        self.assertEqual(out["fee_cents"], 1_000)
        self.assertEqual(out["haircut_cents"], 33_267)
        self.assertEqual(out["net_claim_cents"], 965_733)
        self.assertEqual(ledger.vault_record("vault-1")["state"],
                         "CLOSED")
        self.assertTrue(ledger.audit())

    def test_breaker_never_blocks_forced_exit(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.record_breaker(True, "attestation-1")
        ledger.request_force_exit("vault-1", "alice", T)
        ledger.cancel_force_exit("vault-1", "alice", T + 1)
        ledger.request_force_exit("vault-1", "alice", T + 2)
        out = ledger.execute_force_exit("vault-1", "alice", T + 2 + W)
        self.assertEqual(out["net_claim_cents"], 999_000)
        self.assertTrue(ledger.audit())

    def test_forced_exit_is_not_a_fee_dodge(self):
        redeemed = TokenLedger()
        make_fee_free_vault(redeemed)
        redeem_out = redeemed.redeem("vault-1", "alice", M)
        forced = TokenLedger()
        make_fee_free_vault(forced)
        forced.request_force_exit("vault-1", "alice", T)
        forced_out = forced.execute_force_exit("vault-1", "alice", T + W)
        self.assertEqual(forced_out["fee_cents"],
                         redeem_out["fee_cents"])
        self.assertEqual(forced_out["net_claim_cents"],
                         redeem_out["net_claim_cents"])
        self.assertEqual(forced.fund_balance(), redeemed.fund_balance())
        self.assertEqual(forced.satd_balance(FEE_SINK_ACCOUNT),
                         redeemed.satd_balance(FEE_SINK_ACCOUNT))
        self.assertEqual(forced.satd_supply(), redeemed.satd_supply())


class ClockTest(unittest.TestCase):
    def test_clock_regression_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        make_fee_free_vault(ledger, "vault-2", user="bob")
        ledger.request_force_exit("vault-1", "alice", T)
        with self.assertRaises(TokenLedgerError):
            ledger.cancel_force_exit("vault-1", "alice", T - 1)
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit("vault-2", "bob", T - 1)
        ledger.cancel_force_exit("vault-1", "alice", T + 100)
        # Even with no pending request, the clock never goes back.
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit("vault-1", "alice", T + 50)
        ledger.request_force_exit("vault-1", "alice", T + 100)
        self.assertTrue(ledger.audit())

    def test_bad_timestamps_rejected(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        before = ledger.to_dict()
        for bad in (True, False, 1.5, -1, "1700000000", None,
                    MAX_TIMESTAMP + 1):
            with self.assertRaises(TokenLedgerError):
                ledger.request_force_exit("vault-1", "alice", bad)
        self.assertEqual(ledger.to_dict(), before)
        ledger.request_force_exit("vault-1", "alice", T)
        for bad in (True, 2.5, -5):
            with self.assertRaises(TokenLedgerError):
                ledger.execute_force_exit("vault-1", "alice", bad)
            with self.assertRaises(TokenLedgerError):
                ledger.cancel_force_exit("vault-1", "alice", bad)
        self.assertIsNotNone(ledger.force_exit_request("vault-1"))

    def test_request_too_close_to_timestamp_bound_rejected(self):
        # A deadline past MAX_TIMESTAMP could never be executed at,
        # so the request itself is refused instead of stranding it.
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        with self.assertRaises(TokenLedgerError):
            ledger.request_force_exit(
                "vault-1", "alice", MAX_TIMESTAMP - W + 1)
        self.assertIsNone(ledger.force_exit_request("vault-1"))
        out = ledger.request_force_exit(
            "vault-1", "alice", MAX_TIMESTAMP - W)
        self.assertEqual(out["deadline"], MAX_TIMESTAMP)


class SerializationTest(unittest.TestCase):
    def test_roundtrip_with_pending_request(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        restored = TokenLedger.from_dict(copy.deepcopy(ledger.to_dict()))
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        self.assertEqual(restored.force_exit_request("vault-1"),
                         ledger.force_exit_request("vault-1"))
        out = restored.execute_force_exit("vault-1", "alice", T + W)
        self.assertEqual(out["net_claim_cents"], 999_000)
        self.assertTrue(restored.audit())

    def test_tampered_pending_or_clock_rejected_by_from_dict(self):
        ledger = TokenLedger()
        make_fee_free_vault(ledger)
        ledger.request_force_exit("vault-1", "alice", T)
        data = ledger.to_dict()
        data["force_exits"]["vault-1"]["deadline"] += 1
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(data)
        data = ledger.to_dict()
        data["force_exits"]["vault-1"]["requested_at"] -= 1
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(data)
        data = ledger.to_dict()
        data["clock"] += 1
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(data)
        data = ledger.to_dict()
        del data["force_exits"]  # pre-forced-exit shape: rejected
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(data)


class SignedForceExitTest(unittest.TestCase):
    def make_engine(self):
        ledger = TokenLedger()
        ledger.activate_vault("vault-1", ALICE, HENRY, M,
                              lock_proof_id="lock-vault-1",
                              mint_fee_bps=0)
        return AuthenticatedEngine(ledger)

    def signed(self, engine, secret, action, params, nonce=None):
        account = account_for_secret(secret)
        if nonce is None:
            nonce = engine.next_nonce(account)
        intent = build_intent(account, nonce, action, params)
        return intent, sign_intent(secret, intent)

    def test_signed_request_and_execute_with_nonce_increments(self):
        engine = self.make_engine()
        intent, sig = self.signed(engine, ALICE_SECRET,
                                  "request_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": ALICE,
                                   "requested_at": T})
        result = engine.submit(intent, sig)
        self.assertEqual(result["nonce"], 0)
        self.assertEqual(result["deadline"], T + W)
        intent, sig = self.signed(engine, ALICE_SECRET,
                                  "execute_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": ALICE,
                                   "executed_at": T + W})
        result = engine.submit(intent, sig)
        self.assertEqual(result["nonce"], 1)
        self.assertEqual(result["net_claim_cents"], 999_000)
        self.assertEqual(engine.next_nonce(ALICE), 2)
        self.assertEqual(
            engine.ledger.vault_record("vault-1")["close_reason"],
            "force_exit")
        self.assertTrue(engine.ledger.audit())
        # Replay of the executed intent fails the nonce check.
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)

    def test_signed_cancel(self):
        engine = self.make_engine()
        intent, sig = self.signed(engine, ALICE_SECRET,
                                  "request_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": ALICE,
                                   "requested_at": T})
        engine.submit(intent, sig)
        intent, sig = self.signed(engine, ALICE_SECRET,
                                  "cancel_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": ALICE,
                                   "cancelled_at": T + 5})
        engine.submit(intent, sig)
        self.assertIsNone(engine.ledger.force_exit_request("vault-1"))
        self.assertEqual(engine.next_nonce(ALICE), 2)

    def test_signer_must_be_requester(self):
        engine = self.make_engine()
        # Mallory signs an intent naming Alice as the requester.
        intent = build_intent(MALLORY, 0, "request_force_exit",
                              {"vault_id": "vault-1", "requester": ALICE,
                               "requested_at": T})
        with self.assertRaises(IntentError):
            engine.submit(intent, sign_intent(MALLORY_SECRET, intent))
        # Mallory naming herself passes the actor pin but is not the
        # vault user, so the ledger rejects it.
        intent, sig = self.signed(engine, MALLORY_SECRET,
                                  "request_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": MALLORY,
                                   "requested_at": T})
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertIsNone(engine.ledger.force_exit_request("vault-1"))
        self.assertEqual(engine.next_nonce(MALLORY), 0)

    def test_wrong_key_and_unsigned_rejected(self):
        engine = self.make_engine()
        intent, sig = self.signed(engine, ALICE_SECRET,
                                  "request_force_exit",
                                  {"vault_id": "vault-1",
                                   "requester": ALICE,
                                   "requested_at": T})
        tampered = build_intent(ALICE, 0, "request_force_exit",
                                {"vault_id": "vault-1",
                                 "requester": ALICE,
                                 "requested_at": T + W})
        with self.assertRaises(IntentError):
            engine.submit(tampered, sig)
        with self.assertRaises(IntentError):
            engine.submit(intent, "00" * 64)
        with self.assertRaises(IntentError):
            engine.submit(intent, "")
        self.assertIsNone(engine.ledger.force_exit_request("vault-1"))
        self.assertEqual(engine.next_nonce(ALICE), 0)
        # The genuine intent still works afterwards.
        engine.submit(intent, sig)
        self.assertIsNotNone(engine.ledger.force_exit_request("vault-1"))


if __name__ == "__main__":
    unittest.main()

"""Tests for signed user intents (signed_intents.py).

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v
"""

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
from token_ledger import TokenLedger  # noqa: E402

M = 1_000_000
ALICE_SECRET = (1).to_bytes(32, "big")
HENRY_SECRET = (2).to_bytes(32, "big")
MALLORY_SECRET = (3).to_bytes(32, "big")
ALICE = account_for_secret(ALICE_SECRET)
HENRY = account_for_secret(HENRY_SECRET)
MALLORY = account_for_secret(MALLORY_SECRET)


def make_engine():
    ledger = TokenLedger()
    ledger.activate_vault("vault-1", ALICE, HENRY, M,
                          lock_proof_id="lock-vault-1")
    return AuthenticatedEngine(ledger)


def signed(engine, secret, action, params, nonce=None):
    account = account_for_secret(secret)
    if nonce is None:
        nonce = engine.next_nonce(account)
    intent = build_intent(account, nonce, action, params)
    return intent, sign_intent(secret, intent)


class AccountTest(unittest.TestCase):
    def test_secret_one_is_generator_point(self):
        # Known secp256k1 vector: secret 1 -> G, even y -> 02 prefix.
        self.assertEqual(
            ALICE,
            "pk:0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f"
            "2815b16f81798")

    def test_bad_secrets_rejected(self):
        for bad in (b"", b"\x00" * 32, b"\xff" * 32, "x" * 32, None):
            with self.assertRaises(IntentError):
                account_for_secret(bad)


class TransferTest(unittest.TestCase):
    def test_signed_transfer_moves_satd_and_bumps_nonce(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        result = engine.submit(intent, sig)
        self.assertEqual(result["nonce"], 0)
        self.assertEqual(engine.next_nonce(ALICE), 1)
        self.assertEqual(engine.ledger.satd_balance(MALLORY), 5_000)
        self.assertEqual(engine.ledger.satd_balance(ALICE), 999_000 - 5_000)
        self.assertTrue(engine.ledger.audit())

    def test_replay_rejected(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        engine.submit(intent, sig)
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertEqual(engine.ledger.satd_balance(MALLORY), 5_000)

    def test_future_nonce_rejected_without_consuming(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000}, nonce=1)
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertEqual(engine.next_nonce(ALICE), 0)
        self.assertEqual(engine.ledger.satd_balance(MALLORY), 0)

    def test_cannot_sign_for_another_account(self):
        # Mallory signs an intent naming Alice as the actor.
        engine = make_engine()
        intent = build_intent(MALLORY, 0, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        with self.assertRaises(IntentError):
            engine.submit(intent, sign_intent(MALLORY_SECRET, intent))
        self.assertEqual(engine.ledger.satd_balance(ALICE), 999_000)

    def test_wrong_key_signature_rejected(self):
        # Intent claims Alice; signature made by Mallory's key over the
        # same bytes (sign_intent refuses, so sign the digest raw via a
        # Mallory intent with identical params is impossible -- instead
        # tamper: take Alice's valid sig and flip the amount).
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        tampered = build_intent(ALICE, 0, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 999_000})
        with self.assertRaises(IntentError):
            engine.submit(tampered, sig)
        self.assertEqual(engine.ledger.satd_balance(MALLORY), 0)
        self.assertEqual(engine.next_nonce(ALICE), 0)
        # The untampered intent still works afterwards.
        engine.submit(intent, sig)
        self.assertEqual(engine.ledger.satd_balance(MALLORY), 5_000)

    def test_sign_intent_refuses_foreign_account(self):
        intent = build_intent(ALICE, 0, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 1})
        with self.assertRaises(IntentError):
            sign_intent(MALLORY_SECRET, intent)

    def test_insufficient_balance_rejection_keeps_nonce(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 999_001})
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertEqual(engine.next_nonce(ALICE), 0)
        # Same nonce reusable for a corrected intent.
        intent2, sig2 = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 1})
        engine.submit(intent2, sig2)
        self.assertEqual(engine.next_nonce(ALICE), 1)

    def test_high_s_signature_rejected(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        r, s = sig[:64], int(sig[64:], 16)
        malleated = r + (n - s).to_bytes(32, "big").hex()
        with self.assertRaises(IntentError):
            engine.submit(intent, malleated)


class ShapeTest(unittest.TestCase):
    def test_non_user_actions_not_signable(self):
        engine = make_engine()
        for action in ("activate_vault", "roll_vault", "record_breaker",
                       "apply_haircut", "accrue_stability_fee"):
            intent = build_intent(ALICE, 0, action, {})
            with self.assertRaises(IntentError):
                engine.submit(intent, "00" * 64)

    def test_extra_and_missing_fields_rejected(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        for mutate in (
                lambda i: i.update(extra=1),
                lambda i: i.pop("nonce"),
                lambda i: i["params"].update(memo="hi"),
                lambda i: i["params"].pop("amount_cents"),
                lambda i: i.update(domain="other-system"),
                lambda i: i.update(version=2),
                lambda i: i["params"].update(amount_cents=5_000.0),
                lambda i: i["params"].update(amount_cents=True),
                lambda i: i.update(nonce=True),
        ):
            bad = {**intent, "params": dict(intent["params"])}
            mutate(bad)
            with self.assertRaises(IntentError):
                engine.submit(bad, sig)
        self.assertEqual(engine.next_nonce(ALICE), 0)

    def test_bare_name_account_cannot_sign(self):
        engine = make_engine()
        intent = build_intent("alice", 0, "transfer_satd", {
            "from_account": "alice", "to_account": MALLORY,
            "amount_cents": 1})
        with self.assertRaises(IntentError):
            engine.submit(intent, "00" * 64)

    def test_malformed_signatures_rejected(self):
        engine = make_engine()
        intent, _ = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        for bad in ("", "zz" * 64, "00" * 63, "AB" * 64, None, 123):
            with self.assertRaises(IntentError):
                engine.submit(intent, bad)


class VaultActionTest(unittest.TestCase):
    def test_signed_bull2_transfer_keeps_hp_of_record(self):
        engine = make_engine()
        intent, sig = signed(engine, HENRY_SECRET, "transfer_bull2", {
            "series": "vault-1", "from_account": HENRY,
            "to_account": MALLORY, "amount_units": 100_000})
        result = engine.submit(intent, sig)
        self.assertEqual(result["hp_of_record"], HENRY)
        self.assertEqual(
            engine.ledger.bull2_balance("vault-1", MALLORY), 100_000)

    def test_signed_redeem(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "redeem", {
            "vault_id": "vault-1", "holder": ALICE,
            "amount_cents": 100_000})
        result = engine.submit(intent, sig)
        self.assertEqual(result["fee_cents"], 100)
        self.assertEqual(result["net_claim_cents"], 99_900)
        self.assertTrue(engine.ledger.audit())

    def test_signed_close_needs_full_remaining(self):
        engine = make_engine()
        # Alice holds M - mint_fee; closing needs the full M.
        intent, sig = signed(engine, ALICE_SECRET, "close_vault", {
            "vault_id": "vault-1", "presenter": ALICE,
            "reason": "manual"})
        with self.assertRaises(IntentError):
            engine.submit(intent, sig)
        self.assertEqual(engine.next_nonce(ALICE), 0)


class PersistenceTest(unittest.TestCase):
    def test_nonce_round_trip_and_replay_after_restore(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        engine.submit(intent, sig)
        saved = engine.to_dict()
        restored = AuthenticatedEngine(
            TokenLedger.from_dict(engine.ledger.to_dict()))
        restored.restore_nonces(saved)
        self.assertEqual(restored.next_nonce(ALICE), 1)
        with self.assertRaises(IntentError):
            restored.submit(intent, sig)

    def test_nonce_state_bound_to_ledger(self):
        engine = make_engine()
        intent, sig = signed(engine, ALICE_SECRET, "transfer_satd", {
            "from_account": ALICE, "to_account": MALLORY,
            "amount_cents": 5_000})
        engine.submit(intent, sig)
        saved = engine.to_dict()
        # A different (earlier) ledger state must refuse this nonce map.
        other = make_engine()
        with self.assertRaises(IntentError):
            other.restore_nonces(saved)
        self.assertEqual(other.next_nonce(ALICE), 0)

    def test_nonce_map_above_entry_limit_refused_by_length(self):
        # Regression (round 42): restore validated every account with
        # a curve-point parse and had no entry limit, so a hostile
        # nonce map cost ~0.2 ms per entry with no ceiling (~193 s
        # CPU at 1M entries).  The limit is judged by length before
        # any account is read: the entries below are not valid
        # accounts at all, and the refusal must name the limit, not
        # an account.  A rejected restore changes nothing.
        from signed_intents import MAX_NONCE_ENTRIES
        engine = make_engine()
        saved = engine.to_dict()
        hostile = {**saved, "nonces": {
            f"bogus-{i}": 1 for i in range(MAX_NONCE_ENTRIES + 1)}}
        with self.assertRaises(IntentError) as ctx:
            engine.restore_nonces(hostile)
        self.assertIn("entry limit", str(ctx.exception))
        self.assertEqual(engine.next_nonce(ALICE), 0)

    def test_tampered_nonce_state_rejected(self):
        engine = make_engine()
        saved = engine.to_dict()
        for bad in ({**saved, "format": "nope"},
                    {**saved, "nonces": {ALICE: -1}},
                    {**saved, "nonces": {ALICE: True}},
                    {**saved, "nonces": {"alice": 1}},
                    {**saved, "extra": 1}):
            with self.assertRaises(IntentError):
                engine.restore_nonces(bad)


if __name__ == "__main__":
    unittest.main()

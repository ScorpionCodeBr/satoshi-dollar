"""The raw engine door: no birth on an opaque proof under the regime.

Measured 2026-12-18 before this gate existed: a direct
``activate_vault`` with the invented string ``"trust-me-bro"``
minted 1,000,000 cents ACTIVE, the identical string minted a second
vault to 2,000,000, and ``roll_vault`` birthed a successor on
``"also-invented"``.  These tests pin the closed door: a genesis
regime of pinned verifier keys, a certificate the engine re-derives
and verifies itself, bound to the exact resolved birth, one outpoint
one birth in every regime.
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import birth_proof as bp  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

VERIFIER = bytes(range(1, 33))          # test key only
STRANGER = bytes(range(101, 133))
OUT = "ab" * 32 + ":0"
OUT2 = "cd" * 32 + ":0"
BUFFER = 576  # ceil(1_000_000 * 300 * 7 / (10_000 * 365))
NONCE = "11" * 32


def oracle_ledger_id(nonce=NONCE, block=0, depth=6):
    # Independent oracle: the identity restated from the pinned
    # genesis fields here, never read back from the regime it checks.
    return hashlib.sha256(json.dumps(
        {"domain": "satd-ledger-genesis-v1", "genesis_block": block,
         "verifiers": [bp.verifier_for_secret(VERIFIER)],
         "min_confirmations": depth, "genesis_nonce": nonce},
        sort_keys=True, separators=(",", ":"),
        ensure_ascii=True).encode("ascii")).hexdigest()


def cert(secret=VERIFIER, **over):
    fields = {
        "ledger_id": oracle_ledger_id(), "mint_fee_bps": 10,
        "kind": "mint", "vault_id": "v1", "old_vault_id": None,
        "user": "alice", "hp_of_record": "hp", "mint_cents": 1_000_000,
        "outpoint": OUT, "collateral_sats": 22_228_615,
        "terms_hash": "ef" * 32, "stability_bps_annual": 300,
        "stability_cycle_days": 7, "stability_buffer_cents": BUFFER,
        "confirmations": 6, "verified_at": 1_800_000_000,
        "oracle_set_id": None, "oracle_epoch": 0, "coverage": None,
        "verified_bonds": None,
    }
    fields.update(over)
    return bp.sign_birth_proof(secret, bp.build_birth_proof(**fields))


def declared(nonce=NONCE, block=0):
    ledger = TokenLedger(genesis_block=block)
    ledger.declare_birth_proof_regime(
        [bp.verifier_for_secret(VERIFIER)], attestation_id="genesis",
        genesis_nonce=nonce)
    return ledger


class OpaqueDoorTest(unittest.TestCase):
    def test_opaque_string_mints_nothing_under_the_regime(self):
        ledger = declared()
        with self.assertRaisesRegex(TokenLedgerError, "opaque"):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000,
                                  "trust-me-bro")
        with self.assertRaisesRegex(TokenLedgerError, "opaque"):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT)
        self.assertEqual(ledger.satd_supply(), 0)
        self.assertEqual(ledger.vault_ids(), [])

    def test_valid_certificate_births_and_replays(self):
        ledger = declared()
        record = ledger.activate_vault("v1", "alice", "hp", 1_000_000,
                                       OUT, lock_proof=cert())
        self.assertEqual(record["state"], "ACTIVE")
        self.assertEqual(record["lock_proof_id"], OUT)
        self.assertEqual(record["birth_proof"]["verifier"],
                         bp.verifier_for_secret(VERIFIER))
        self.assertTrue(ledger.audit())  # replay re-verifies the signature
        restored = TokenLedger.from_dict(ledger.to_dict())
        self.assertEqual(restored.satd_supply(), 1_000_000)
        self.assertTrue(restored.birth_proof_state()["required"])

    def test_forgeries_and_mismatches_refused_whole(self):
        cases = {
            "unpinned key": cert(secret=STRANGER),
            "other vault": cert(vault_id="v9"),
            "other user": cert(user="mallory"),
            "other hp": cert(hp_of_record="mallory"),
            "inflated notional": cert(mint_cents=2_000_000),
            "thinner buffer": cert(stability_buffer_cents=1),
            "roll costume": cert(kind="roll", old_vault_id="v0"),
            "five confirmations": cert(confirmations=5),
        }
        tampered = cert()
        tampered["mint_cents"] = 9_999_999
        cases["tampered after signing"] = tampered
        empty = cert()
        empty["collateral_sats"] = 0
        cases["no collateral"] = empty
        extra = cert()
        extra["admin"] = True
        cases["extra field"] = extra
        for name, proof in cases.items():
            with self.subTest(name=name):
                ledger = declared()
                with self.assertRaises(TokenLedgerError):
                    ledger.activate_vault("v1", "alice", "hp", 1_000_000,
                                          OUT, lock_proof=proof)
                self.assertEqual(ledger.satd_supply(), 0)

    def test_certificate_outpoint_must_be_the_booked_proof(self):
        ledger = declared()
        with self.assertRaises(TokenLedgerError):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT2,
                                  lock_proof=cert())
        with self.assertRaises(bp.BirthProofRefused):  # typed string
            cert(outpoint="trust-me-bro")

    def test_one_outpoint_one_birth_under_the_regime(self):
        ledger = declared()
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                              lock_proof=cert())
        with self.assertRaisesRegex(TokenLedgerError, "already birthed"):
            ledger.activate_vault("v2", "alice", "hp", 1_000_000, OUT,
                                  lock_proof=cert(vault_id="v2"))
        self.assertEqual(ledger.satd_supply(), 1_000_000)

    def test_nullifier_is_unconditional_even_undeclared(self):
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT)
        with self.assertRaisesRegex(TokenLedgerError, "already birthed"):
            ledger.activate_vault("v2", "alice", "hp", 1_000_000, OUT)
        with self.assertRaisesRegex(TokenLedgerError, "already birthed"):
            ledger.roll_vault("v1", "v3", OUT)
        self.assertEqual(ledger.satd_supply(), 1_000_000)

    def test_roll_needs_its_own_bound_certificate(self):
        ledger = declared()
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                              lock_proof=cert())
        with self.assertRaisesRegex(TokenLedgerError, "opaque"):
            ledger.roll_vault("v1", "v2", "also-invented")
        with self.assertRaises(TokenLedgerError):  # the mint cert, replayed
            ledger.roll_vault("v1", "v2", OUT2,
                              lock_proof=cert(vault_id="v2", outpoint=OUT2))
        rolled = ledger.roll_vault(
            "v1", "v2", OUT2,
            lock_proof=cert(kind="roll", vault_id="v2", mint_fee_bps=0,
                            old_vault_id="v1", outpoint=OUT2))
        self.assertEqual(rolled["new_vault"]["state"], "ACTIVE")
        self.assertEqual(ledger.satd_supply(), 1_000_000)
        self.assertTrue(ledger.audit())

    def test_regime_is_genesis_only_irreversible_and_floored(self):
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT)
        with self.assertRaisesRegex(TokenLedgerError, "genesis"):
            ledger.declare_birth_proof_regime(
                [bp.verifier_for_secret(VERIFIER)], attestation_id="late")
        ledger = declared()
        with self.assertRaises(TokenLedgerError):
            ledger.declare_birth_proof_regime(
                [bp.verifier_for_secret(STRANGER)], attestation_id="again")
        with self.assertRaises(TokenLedgerError):  # floor is six
            TokenLedger().declare_birth_proof_regime(
                [bp.verifier_for_secret(VERIFIER)], min_confirmations=1,
                attestation_id="weak")
        with self.assertRaises(TokenLedgerError):
            TokenLedger().declare_birth_proof_regime(
                ["pk:not-a-key"], attestation_id="bad")
        with self.assertRaises(TokenLedgerError):
            TokenLedger().declare_birth_proof_regime(
                [], attestation_id="empty")

    def test_undeclared_is_stated_and_takes_no_decoration(self):
        ledger = TokenLedger()
        state = ledger.birth_proof_state()
        self.assertFalse(state["required"])
        self.assertIn("opaque", state["label"])
        with self.assertRaisesRegex(TokenLedgerError, "never declared"):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                  lock_proof=cert())


class LedgerIdentityTest(unittest.TestCase):
    def test_identity_rederives_and_cross_ledger_replay_refused(self):
        # Before v2 the identical dict minted 1,000,000 on each of two
        # ledgers pinning the same key, the second at an unsigned
        # 500 bps fee.  Now: identity matches the independent oracle,
        # an independently declared ledger (engine-generated nonce)
        # and a same-nonce different-block ledger both refuse whole.
        ledger = declared()
        self.assertEqual(ledger.birth_proof_state()["ledger_id"],
                         oracle_ledger_id())
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                              lock_proof=cert())
        for other in (declared(nonce=None), declared(block=900_000)):
            self.assertNotEqual(other.birth_proof_state()["ledger_id"],
                                oracle_ledger_id())
            with self.assertRaisesRegex(TokenLedgerError, "another"):
                other.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                     lock_proof=cert())
            self.assertEqual(other.satd_supply(), 0)

    def test_unsigned_fee_and_v1_certificate_refused(self):
        ledger = declared()
        with self.assertRaisesRegex(TokenLedgerError, "mint_fee_bps"):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                  mint_fee_bps=500, lock_proof=cert())
        old = cert()
        del old["ledger_id"], old["mint_fee_bps"]
        old["version"], old["domain"] = 1, "satd-engine-birth-proof-v1"
        with self.assertRaises(TokenLedgerError):
            ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                  lock_proof=old)
        self.assertEqual(ledger.satd_supply(), 0)
        # A signed non-default fee books exactly that fee.
        record = ledger.activate_vault(
            "v1", "alice", "hp", 1_000_000, OUT, mint_fee_bps=500,
            lock_proof=cert(mint_fee_bps=500))
        self.assertEqual(record["mint_fee_bps"], 500)
        self.assertTrue(ledger.audit())

    def test_tampered_identity_in_state_fails_restore(self):
        ledger = declared()
        ledger.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                              lock_proof=cert())
        data = ledger.to_dict()
        data["birth_proof"]["ledger_id"] = "22" * 32
        with self.assertRaises(TokenLedgerError):
            TokenLedger.from_dict(data)


if __name__ == "__main__":
    unittest.main()

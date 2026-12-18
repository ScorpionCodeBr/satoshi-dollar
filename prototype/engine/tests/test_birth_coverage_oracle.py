"""Birth certificate v3: coverage and the oracle set are signed too.

Measured 2026-12-18 before v3 (birth_proof.py docstring): one signed
v2 certificate over a 22,228,615-sat lock was refused at the honest
9,000,000 cents/BTC (charge 33,342,935 sats against a 4,000,000 bond)
and the identical dict minted 1,000,000 cents when the presenter typed
a ten-times price (charge 3,334,295); a certificate signed while
oracle set A issued booked 1,000,000 cents under set B after rotation.
These tests replay both attacks against the current format (v4
since verified bonds; the attested regime here signs
``verified_bonds: None``) and pin the refusals
around them.  Every satoshi below is hand arithmetic, the independent
oracle: exposure ceil((2*1,000,000+576)*10^8/9,000,000) = 22,228,623,
coverage ceil(1.5x) = 33,342,935, threshold-2 charge 16,671,468.
Labelled emulation, test keys only.
"""
import sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import birth_proof as bp  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

V = bytes(range(1, 33))                 # test key only
OUT, OUT2 = "ab" * 32 + ":0", "cd" * 32 + ":0"
NOW = 1_800_000_000
EXPOSURE, COVERED, CHARGE2 = 22_228_623, 33_342_935, 16_671_468
RECORD = {"shard_id": "s1", "judges": ["j1", "j2"], "threshold": 2,
          "exposure_sats": EXPOSURE, "coverage_sats": COVERED,
          "charge_sats": CHARGE2, "price_cents_per_btc": 9_000_000,
          "price_attested_at": NOW, "attested_now": NOW,
          "liability_end": NOW + 14 * 86_400, "attestation_id": "a1"}


def cov(**over):
    base = {"shard_id": "s1", "price_cents_per_btc": 9_000_000,
            "price_attested_at": NOW, "attested_now": NOW,
            "liability_end": NOW + 14 * 86_400, "attestation_id": "a1"}
    return {**base, **over}


def ledger(oracle=True, coverage=True, bond=40_000_000, nonce="11" * 32):
    led = TokenLedger()
    led.declare_birth_proof_regime([bp.verifier_for_secret(V)],
                                   attestation_id="g", genesis_nonce=nonce)
    if oracle:
        led.declare_oracle_set("set-a", "g", 1)
    if coverage:
        led.require_stake_coverage("g")
        led.register_coverage_shard("s1", {"j1": bond, "j2": bond}, 2, "g")
        led.register_coverage_shard("s2", {"j3": 100_000_000}, 1, "g")
    return led


def cert(led, **over):
    fields = {"ledger_id": led.birth_proof_state()["ledger_id"],
              "mint_fee_bps": 10, "kind": "mint", "vault_id": "v1",
              "old_vault_id": None, "user": "alice", "hp_of_record": "hp",
              "mint_cents": 1_000_000, "outpoint": OUT,
              "collateral_sats": 22_228_615, "terms_hash": "ef" * 32,
              "stability_bps_annual": 300, "stability_cycle_days": 7,
              "stability_buffer_cents": 576, "confirmations": 6,
              "verified_at": NOW, "oracle_set_id": "set-a",
              "oracle_epoch": 0, "coverage": dict(RECORD),
              "verified_bonds": None}
    fields.update(over)
    return bp.sign_birth_proof(V, bp.build_birth_proof(**fields))


def book(led, proof, coverage=None, oracle="set-a"):
    return led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                              coverage=cov() if coverage is None else coverage,
                              oracle_set_id=oracle, lock_proof=proof)


class Constants(unittest.TestCase):
    def test_format_locked(self):
        self.assertEqual((bp.PROOF_VERSION, bp.PROOF_DOMAIN),
                         (4, "satd-engine-birth-proof-v4"))
        self.assertEqual(bp.COVERAGE_FIELDS, frozenset(RECORD))
        for f in ("oracle_set_id", "oracle_epoch", "coverage"):
            self.assertIn(f, bp.BOUND_FIELDS)


class Honest(unittest.TestCase):
    def test_covered_oracle_birth_books_and_replays(self):
        led = ledger()
        # The preview an honest signer uses is the hand record, and
        # deriving it moves no state.
        before = led.stake_coverage_state()
        self.assertEqual(led.birth_coverage_commitment(
            "v1", 1_000_000, 576, 7, cov()), RECORD)
        self.assertEqual(led.stake_coverage_state(), before)
        rec = book(led, cert(led))
        self.assertEqual(rec["birth_proof"]["coverage"], RECORD)
        self.assertEqual(rec["birth_proof"]["oracle_set_id"], "set-a")
        self.assertEqual(rec["stake_coverage"]["charge_sats"], CHARGE2)
        self.assertEqual(led.satd_supply(), 1_000_000)
        self.assertTrue(led.audit())
        self.assertEqual(TokenLedger.from_dict(led.to_dict()).satd_supply(),
                         1_000_000)

    def test_undeclared_both_books_none(self):
        led = ledger(oracle=False, coverage=False)
        rec = led.activate_vault(
            "v1", "alice", "hp", 1_000_000, OUT,
            lock_proof=cert(led, oracle_set_id=None, coverage=None))
        self.assertIsNone(rec["birth_proof"]["coverage"])


class CoverageAttacks(unittest.TestCase):
    def test_presenter_swaps_refused_whole(self):
        swaps = {
            "ten-times price": cov(price_cents_per_btc=90_000_000),
            "other shard": cov(shard_id="s2"),
            "shorter liability": cov(liability_end=NOW + 15 * 86_400),
            "other attestation": cov(attestation_id="a2"),
            "shifted now": cov(attested_now=NOW + 60,
                               price_attested_at=NOW + 60),
        }
        for name, offered in swaps.items():
            with self.subTest(name=name):
                led = ledger()
                with self.assertRaisesRegex(TokenLedgerError, "coverage"):
                    book(led, cert(led), coverage=offered)
                self.assertEqual(led.satd_supply(), 0)
                self.assertEqual(led.stake_coverage_state()["charges"], {})

    def test_careless_signer_cannot_price_the_lock_smaller(self):
        # The measured v2 numbers: weak bond, ten-times price signed
        # this time.  Exposure 2,222,863 < the 22,228,615-sat lock.
        led = ledger(bond=4_000_000)
        record = led.birth_coverage_commitment(
            "v1", 1_000_000, 576, 7, cov(price_cents_per_btc=90_000_000))
        self.assertEqual(record["exposure_sats"], 2_222_863)
        self.assertEqual(record["charge_sats"], 1_667_148)  # ceil/2
        with self.assertRaisesRegex(TokenLedgerError, "does not reach"):
            book(led, cert(led, coverage=record),
                 coverage=cov(price_cents_per_btc=90_000_000))
        self.assertEqual(led.satd_supply(), 0)

    def test_signed_lies_and_absence_and_decoration(self):
        led = ledger()
        for proof in (cert(led, coverage={**RECORD,
                                          "coverage_sats": 10 ** 12}),
                      cert(led, coverage={**RECORD, "judges": ["j1", "j9"]}),
                      cert(led, coverage=None)):
            with self.assertRaisesRegex(TokenLedgerError, "coverage"):
                book(led, proof)
        bare = ledger(coverage=False)
        with self.assertRaisesRegex(TokenLedgerError, "coverage"):
            bare.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                oracle_set_id="set-a", lock_proof=cert(bare))
        self.assertEqual((led.satd_supply(), bare.satd_supply()), (0, 0))

    def test_stale_record_after_bond_leaves(self):
        led = ledger(bond=20_000_000)
        proof = cert(led)
        led.withdraw_bond("s1", "j1", 4_000_000, "w")   # 16M < charge
        with self.assertRaisesRegex(TokenLedgerError, "uncovered"):
            book(led, proof)
        self.assertEqual(led.satd_supply(), 0)

    def test_malformed_coverage_never_builds(self):
        led = ledger()
        for bad in ({**RECORD, "extra": 1}, {**RECORD, "threshold": True},
                    {**RECORD, "judges": ["j2", "j1"]},
                    {**RECORD, "threshold": 3},
                    {**RECORD, "exposure_sats": 0}, "covered"):
            with self.assertRaises(bp.BirthProofRefused):
                cert(led, coverage=bad)
        with self.assertRaises(bp.BirthProofRefused):
            cert(led, oracle_set_id=None, oracle_epoch=1)


class OracleAttacks(unittest.TestCase):
    def test_rotation_kills_the_old_certificate(self):
        led = ledger(coverage=False)
        proof = cert(led, coverage=None)
        led.announce_oracle_rotation("set-b", "audit", 100, 1108, "a", 2)
        led.activate_oracle_rotation("set-b", 1108, "a", 3)
        with self.assertRaisesRegex(TokenLedgerError, "oracle_set_id"):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               oracle_set_id="set-b", lock_proof=proof)
        self.assertEqual(led.satd_supply(), 0)
        # Epoch alone also binds: right set, signed epoch 0.
        with self.assertRaisesRegex(TokenLedgerError, "oracle_epoch"):
            led.activate_vault(
                "v1", "alice", "hp", 1_000_000, OUT, oracle_set_id="set-b",
                lock_proof=cert(led, coverage=None, oracle_set_id="set-b"))
        rec = led.activate_vault(
            "v1", "alice", "hp", 1_000_000, OUT, oracle_set_id="set-b",
            lock_proof=cert(led, coverage=None, oracle_set_id="set-b",
                            oracle_epoch=1))
        self.assertEqual(rec["oracle_set_id"], "set-b")
        self.assertTrue(led.audit())

    def test_oracle_decoration_on_undeclared(self):
        led = ledger(oracle=False, coverage=False)
        with self.assertRaisesRegex(TokenLedgerError, "oracle_set_id"):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               lock_proof=cert(led, coverage=None))


class RollsAndOldFormats(unittest.TestCase):
    def test_roll_is_bound_the_same_way(self):
        led = ledger()
        book(led, cert(led))
        later = NOW + 86_400
        offered = cov(price_attested_at=later, attested_now=later,
                      liability_end=later + 14 * 86_400,
                      attestation_id="a2")
        record = led.birth_coverage_commitment("v2", 1_000_000, 576, 7,
                                               offered)
        proof = cert(led, kind="roll", vault_id="v2", old_vault_id="v1",
                     mint_fee_bps=0, outpoint=OUT2, coverage=record,
                     verified_at=later)
        with self.assertRaisesRegex(TokenLedgerError, "coverage"):
            led.roll_vault("v1", "v2", OUT2, coverage=cov(
                shard_id="s2", price_attested_at=later, attested_now=later,
                liability_end=later + 14 * 86_400, attestation_id="a2"),
                oracle_set_id="set-a", lock_proof=proof)
        self.assertEqual(led.vault_record("v1")["state"], "ACTIVE")
        out = led.roll_vault("v1", "v2", OUT2, coverage=offered,
                             oracle_set_id="set-a", lock_proof=proof)
        self.assertEqual(out["stake_coverage"]["charge_sats"], CHARGE2)
        self.assertTrue(led.audit())

    def test_v2_and_cross_ledger_refused(self):
        led = ledger()
        old = cert(led)
        for f in ("oracle_set_id", "oracle_epoch", "coverage"):
            del old[f]
        old["version"], old["domain"] = 2, "satd-engine-birth-proof-v2"
        with self.assertRaises(TokenLedgerError):
            book(led, old)
        other = ledger(nonce="22" * 32)
        with self.assertRaisesRegex(TokenLedgerError, "another"):
            book(other, cert(led))
        self.assertEqual((led.satd_supply(), other.satd_supply()), (0, 0))


if __name__ == "__main__":
    unittest.main()

"""Birth certificate v4: the verified-bond door is this door.

Measured 2026-12-18 before v4: typed shard bonds of 1,000,000,000
sats per judge -- no tribunal chain, judge key or lock anywhere --
and a signed v3 certificate minted 1,000,000 cents against a
16,671,468-sat charge, the certificate carrying no bond set at all.
These tests replay that against the verified ledger regime and pin
the honest path.  Hand arithmetic, the independent oracle: exposure
ceil((2*1,000,000+576)*10^8/9,000,000) = 22,228,623, coverage
33,342,935, threshold-2 charge 16,671,468; at the EXAMPLE bond price
1,800,000 cents (a fifth of the EXAMPLE bitcoin price) 166,714,680
verified units are exactly 33,342,936 sats, two charges.  Prices are
labelled example attestations, never market claims.  Emulation, test
keys only.
"""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import birth_proof as bp  # noqa: E402
import signed_intents  # noqa: E402
import verified_bonds as vb  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

chains = vb._chains
V = bytes(range(1, 33))
NOW, BTC, BOND = 1_800_000_000, 9_000_000, 1_800_000
CHARGE, UNITS, BOND_SATS = 16_671_468, 166_714_680, 33_342_936
OUT, OUT2 = "ab" * 32 + ":0", "cd" * 32 + ":0"
JUDGES = ["j1", "j2"]
SECRETS = {j: bytes([21 + i]) * 32 for i, j in enumerate(JUDGES)}
KEYS = {j: signed_intents.account_for_secret(SECRETS[j]) for j in JUDGES}


class Builder:
    def __init__(self):
        self.chain, self.ts, self.locks = vb.TribunalChain(), NOW - 3_000, {}

    def add(self, items=(), ts=None):
        self.ts = self.ts + 300 if ts is None else ts
        return self.chain.add_block(list(items), timestamp=self.ts)

    def lock_all(self, units=UNITS):
        tx = chains.encode_tx(
            "coinbase", [],
            [{"sats": units, "script": "miner", "commitment": None}
             for _ in JUDGES], {"height": self.chain.tip_height + 1})
        self.add([tx])
        txs = []
        for v, judge in enumerate(JUDGES):
            lock = self.chain.lock_bond(
                SECRETS[judge], [(chains.item_id(tx), v)], units,
                {"contract_id": "tribunal-1", "shard_id": "s1",
                 "judge": judge, "judge_key": KEYS[judge],
                 "liability_until": NOW + 60 * 86_400})
            self.locks[judge] = (chains.item_id(lock), 0)
            txs.append(lock)
        self.add(txs)
        for _ in range(vb.MIN_CONFIRMATIONS - 1):
            self.add()
        return self

    @property
    def blocks(self):
        return copy.deepcopy(self.chain.blocks)


def cov(now=NOW, **over):
    base = {"shard_id": "s1", "price_cents_per_btc": BTC,
            "price_attested_at": now, "attested_now": now,
            "liability_end": now + 14 * 86_400, "attestation_id": "a1"}
    return {**base, **over}


def evidence(builder, price=BOND, at=NOW):
    return {"tribunal_blocks": builder.blocks,
            "bond_price_cents": price, "bond_price_attested_at": at}


def ledger(builder=None):
    led = TokenLedger()
    led.declare_birth_proof_regime([bp.verifier_for_secret(V)],
                                   attestation_id="g",
                                   genesis_nonce="11" * 32)
    led.require_verified_stake_coverage("tribunal-1", "g")
    if builder is not None:
        led.register_verified_coverage_shard(
            "s1", 2, KEYS, builder.blocks, NOW, BTC, BOND, NOW, "g")
    return led


def cert(led, commitments, **over):
    fields = {"ledger_id": led.birth_proof_state()["ledger_id"],
              "mint_fee_bps": 10, "kind": "mint", "vault_id": "v1",
              "old_vault_id": None, "user": "alice", "hp_of_record": "hp",
              "mint_cents": 1_000_000, "outpoint": OUT,
              "collateral_sats": 22_228_615, "terms_hash": "ef" * 32,
              "stability_bps_annual": 300, "stability_cycle_days": 7,
              "stability_buffer_cents": 576, "confirmations": 6,
              "verified_at": NOW, "oracle_set_id": None,
              "oracle_epoch": 0, **commitments}
    fields.update(over)
    return bp.sign_birth_proof(V, bp.build_birth_proof(**fields))


def signed(led, builder, coverage=None, ev=None, vid="v1", **over):
    coverage = cov() if coverage is None else coverage
    ev = evidence(builder) if ev is None else ev
    got = led.birth_commitments(vid, 1_000_000, 576, 7, coverage, ev)
    return cert(led, got, **over), got


class TypedBondDies(unittest.TestCase):
    def test_inflated_attested_number_has_no_door(self):
        led, b = ledger(), Builder().lock_all()
        # The measured v3 attack, whole: 1e9 typed sats per judge.
        with self.assertRaisesRegex(TokenLedgerError, "pinned bond"):
            led.register_coverage_shard(
                "s1", {"j1": 10 ** 9, "j2": 10 ** 9}, 2, "g")
        led.register_verified_coverage_shard(
            "s1", 2, KEYS, b.blocks, NOW, BTC, BOND, NOW, "g")
        for door in (lambda: led.top_up_bond("s1", "j1", 10 ** 9, "x"),
                     lambda: led.withdraw_bond("s1", "j1", 1, "x")):
            with self.assertRaises(TokenLedgerError):
                door()
        proof, _ = signed(led, b)
        # Remembered bonds authorize nothing: no evidence, no birth,
        # and the preview refuses the same way.
        with self.assertRaisesRegex(TokenLedgerError, "fresh tribunal"):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               coverage=cov(), lock_proof=proof)
        with self.assertRaisesRegex(TokenLedgerError, "fresh tribunal"):
            led.birth_commitments("v1", 1_000_000, 576, 7, cov())
        # A bond number riding beside the evidence is refused shape.
        with self.assertRaisesRegex(TokenLedgerError, "exactly"):
            led.activate_vault(
                "v1", "alice", "hp", 1_000_000, OUT, coverage=cov(),
                lock_proof=proof,
                bond_evidence={**evidence(b), "bonds_sats": {"j1": 10 ** 9}})
        self.assertEqual(led.satd_supply(), 0)

    def test_v3_refused_whole_and_regime_guards(self):
        b = Builder().lock_all()
        led = ledger(b)
        proof, _ = signed(led, b)
        old = {k: v for k, v in proof.items() if k != "verified_bonds"}
        old["version"] = 3
        old["domain"] = "satd-engine-birth-proof-v3"
        with self.assertRaises(TokenLedgerError):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               coverage=cov(), lock_proof=old,
                               bond_evidence=evidence(b))
        attested = TokenLedger()
        attested.require_stake_coverage("g")
        with self.assertRaisesRegex(TokenLedgerError, "genesis"):
            attested.require_verified_stake_coverage("tribunal-1", "g")
        with self.assertRaisesRegex(TokenLedgerError, "verified"):
            attested.register_verified_coverage_shard(
                "s1", 2, KEYS, b.blocks, NOW, BTC, BOND, NOW, "g")
        # Evidence never dresses the named attested regime.
        attested.register_coverage_shard("s1", {"j1": 10 ** 9}, 1, "g")
        with self.assertRaisesRegex(TokenLedgerError, "attested"):
            attested.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                    coverage=cov(),
                                    bond_evidence=evidence(b))
        with self.assertRaisesRegex(TokenLedgerError, "under 6"):
            TokenLedger().require_verified_stake_coverage(
                "tribunal-1", "g", min_confirmations=1)
        self.assertEqual(led.satd_supply(), 0)


class HonestVerifiedBirth(unittest.TestCase):
    def test_mint_derives_signs_books_and_replays(self):
        b = Builder().lock_all()
        led = ledger(b)
        before = led.stake_coverage_state()
        proof, got = signed(led, b)
        self.assertEqual(led.stake_coverage_state(), before)  # preview
        bonds = got["verified_bonds"]
        self.assertEqual(got["coverage"]["charge_sats"], CHARGE)
        self.assertEqual(bonds["units"], {j: UNITS for j in JUDGES})
        self.assertEqual(bonds["bonds_sats"],
                         {j: BOND_SATS for j in JUDGES})
        self.assertEqual(bonds["outpoints"]["j1"], [list(b.locks["j1"])])
        self.assertEqual(bonds["contract_id"], "tribunal-1")
        # Independent commitment oracle, restated, not read back.
        body = {k: v for k, v in bonds.items() if k != "commitment"}
        self.assertEqual(bonds["commitment"], hashlib.sha256(json.dumps(
            {"domain": "satd-verified-bond-set-v1", **body},
            sort_keys=True, separators=(",", ":"),
            ensure_ascii=True).encode("ascii")).hexdigest())
        rec = led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                                 coverage=cov(), lock_proof=proof,
                                 bond_evidence=evidence(b))
        self.assertEqual(rec["birth_proof"]["verified_bonds"], bonds)
        self.assertEqual(rec["stake_coverage"]["charge_sats"], CHARGE)
        self.assertEqual(led.satd_supply(), 1_000_000)
        self.assertTrue(led.audit())       # replay re-validates chains
        restored = TokenLedger.from_dict(led.to_dict())
        self.assertEqual(restored.satd_supply(), 1_000_000)
        with self.assertRaisesRegex(TokenLedgerError, "pinned bond"):
            restored.register_coverage_shard("s2", {"j9": 10 ** 9}, 1, "g")

    def test_roll_is_a_verified_birth_too(self):
        b = Builder().lock_all()
        led = ledger(b)
        proof, _ = signed(led, b)
        led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                           coverage=cov(), lock_proof=proof,
                           bond_evidence=evidence(b))
        later = NOW + 86_400
        b.add(ts=later)                    # fresh tip at the roll
        offered, ev = cov(later, attestation_id="a2"), evidence(
            b, at=later)
        roll, got = signed(led, b, coverage=offered, ev=ev, vid="v2",
                           kind="roll", vault_id="v2", old_vault_id="v1",
                           mint_fee_bps=0, outpoint=OUT2, verified_at=later)
        with self.assertRaisesRegex(TokenLedgerError, "fresh tribunal"):
            led.roll_vault("v1", "v2", OUT2, coverage=offered,
                           lock_proof=roll)
        self.assertEqual(led.vault_record("v1")["state"], "ACTIVE")
        out = led.roll_vault("v1", "v2", OUT2, coverage=offered,
                             lock_proof=roll, bond_evidence=ev)
        self.assertEqual(out["stake_coverage"]["charge_sats"], CHARGE)
        self.assertEqual(got["verified_bonds"]["bonds_sats"]["j1"],
                         BOND_SATS)        # exactly two charges, no more
        self.assertTrue(led.audit())


class Divergence(unittest.TestCase):
    def test_repriced_or_seized_between_signing_and_booking(self):
        b = Builder().lock_all()
        led = ledger(b)
        proof, _ = signed(led, b)
        # Half the bond price still covers one charge exactly
        # (16,671,468), so sufficiency cannot be what refuses this:
        # the signed set is not the set the evidence derives now.
        with self.assertRaisesRegex(TokenLedgerError, "verified_bonds"):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               coverage=cov(), lock_proof=proof,
                               bond_evidence=evidence(b, price=BOND // 2))
        seized = copy.deepcopy(b)
        seized.add([chains.encode_tx(
            "spend", [b.locks["j1"]],
            [{"sats": UNITS, "script": vb.RESERVE_SCRIPT,
              "commitment": None}], {})])
        with self.assertRaises(TokenLedgerError):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               coverage=cov(), lock_proof=proof,
                               bond_evidence=evidence(seized))
        # A certificate signing no bond set births nothing here.
        bare, _ = signed(led, b, verified_bonds=None)
        with self.assertRaisesRegex(TokenLedgerError, "verified_bonds"):
            led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                               coverage=cov(), lock_proof=bare,
                               bond_evidence=evidence(b))
        self.assertEqual(led.satd_supply(), 0)
        self.assertEqual(led.stake_coverage_state()["charges"], {})

    def test_flattered_set_does_not_even_build(self):
        b = Builder().lock_all()
        led = ledger(b)
        _, got = signed(led, b)
        bonds = got["verified_bonds"]
        inflated = copy.deepcopy(bonds)
        inflated["bonds_sats"] = {j: 10 ** 9 for j in JUDGES}
        inflated["commitment"] = bp.verified_bond_set_commitment(inflated)
        forged_hash = {**bonds, "commitment": "00" * 32}
        shared = copy.deepcopy(bonds)
        shared["outpoints"]["j2"] = shared["outpoints"]["j1"]
        shared["commitment"] = bp.verified_bond_set_commitment(shared)
        for bad in (inflated, forged_hash, shared,
                    {**bonds, "extra": 1}, "verified"):
            with self.assertRaises(bp.BirthProofRefused):
                cert(led, {**got, "verified_bonds": bad})
        with self.assertRaises(bp.BirthProofRefused):   # bonds, no cover
            cert(led, {"coverage": None, "verified_bonds": bonds})

    def test_weak_verified_bond_refuses_the_birth_itself(self):
        # Half the units: 16,671,468 sats stands, a second charge
        # does not -- verified size, not a typed promise, decides.
        b = Builder().lock_all(units=UNITS // 2)
        led = ledger(b)
        proof, got = signed(led, b)
        self.assertEqual(got["verified_bonds"]["bonds_sats"]["j1"], CHARGE)
        led.activate_vault("v1", "alice", "hp", 1_000_000, OUT,
                           coverage=cov(), lock_proof=proof,
                           bond_evidence=evidence(b))
        with self.assertRaisesRegex(TokenLedgerError, "uncovered"):
            led.birth_commitments("v2", 1_000_000, 576, 7, cov(),
                                  evidence(b))


if __name__ == "__main__":
    unittest.main()

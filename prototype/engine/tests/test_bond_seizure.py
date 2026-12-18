"""Seizure on a theft proof: the proof, the sentence, the reserve.

Measured 2026-12-18 before this existed: no seizure door at all, the
same judges covered a second 1,000,000-cent mint whole (33,342,936
sats committed per judge), and the attested theft halt left every
bond and charge untouched, with no reserve anywhere.

Hand arithmetic, the independent oracle (restated with Fraction
below, no module helper): the v4 vault -- exposure 22,228,623 sats,
coverage 33,342,935, threshold-2 charge 16,671,468 -- three judges
at 166,714,680 verified units each (33,342,936 sats at the EXAMPLE
prices, bond a fifth of bitcoin), two vaults, every bond exactly
committed.  Two signers steal vault one: 333,429,360 units seized,
1% bounty floored 3,334,293, coverage 166,714,675 units paid to the
vault's pool, 163,380,392 kept in reserve; the patient second theft
seizes nothing new, pays the whole reserve and states a 3,334,283
unit shortfall.  Prices are labelled example attestations, chains
are labelled emulation, test keys only.
"""
import copy
import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import birth_proof as bp  # noqa: E402
import signed_intents  # noqa: E402
import verified_bonds as vb  # noqa: E402
from stake_coverage import CoverageRefused  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

chains = vb._chains
V = bytes(range(1, 33))
NOW, BTC, BOND = 1_800_000_000, 9_000_000, 1_800_000
SEIZE_AT = NOW + 600
CHARGE, COVERAGE = 16_671_468, 33_342_935
UNITS, BOND_SATS, COLLATERAL = 166_714_680, 33_342_936, 22_228_615
JUDGES = ["j1", "j2", "j3"]
SECRETS = {j: bytes([31 + i]) * 32 for i, j in enumerate(JUDGES)}
KEYS = {j: signed_intents.account_for_secret(SECRETS[j]) for j in JUDGES}
# Claims (2026-12-18): the presenter is a key, not a name, and the
# beneficiaries ride inside the terms every judge signs.  Shares
# chosen so floor division leaves dust, not a tidy accident.
PRESENTER_SECRET = bytes([71]) * 32
PRESENTER = signed_intents.account_for_secret(PRESENTER_SECRET)
BEN_NAMES = ["b1", "b2", "b3"]
BEN_SECRETS = {b: bytes([81 + i]) * 32 for i, b in enumerate(BEN_NAMES)}
BEN_KEYS = {b: signed_intents.account_for_secret(BEN_SECRETS[b])
            for b in BEN_NAMES}
SHARES = {"b1": 6_000, "b2": 2_500, "b3": 1_500}
BENEFICIARIES = {BEN_KEYS[b]: SHARES[b] for b in BEN_NAMES}

# The sentence, re-derived here: floor bounty, ceiling coverage.
SEIZED = 2 * UNITS
BOUNTY = int(Fraction(SEIZED * 100, 10_000))
COVERAGE_UNITS = -(-Fraction(COVERAGE * BTC, BOND).numerator
                   // Fraction(COVERAGE * BTC, BOND).denominator)
RESERVE = SEIZED - BOUNTY - COVERAGE_UNITS


def cov(now=NOW, **over):
    return {"shard_id": "s1", "price_cents_per_btc": BTC,
            "price_attested_at": now, "attested_now": now,
            "liability_end": now + 14 * 86_400, "attestation_id": "a1",
            **over}


class World:
    """Two verified vaults, real emulated-L1 UTXOs, one tribunal."""

    def __init__(self):
        self.tribunal = vb.TribunalChain()
        self.ts = NOW - 3_000
        outs = []               # three bonds pass one coinbase cap
        for height in (1, 2, 3):
            coin = chains.encode_tx(
                "coinbase", [],
                [{"sats": UNITS, "script": "miner",
                  "commitment": None}], {"height": height})
            self.tribunal_add([coin])
            outs.append((chains.item_id(coin), 0))
        self.tribunal_add([self.tribunal.lock_bond(
            SECRETS[j], [outs[v]], UNITS,
            {"contract_id": "tribunal-1", "shard_id": "s1", "judge": j,
             "judge_key": KEYS[j],
             "liability_until": NOW + 60 * 86_400})
            for v, j in enumerate(JUDGES)])
        for _ in range(vb.MIN_CONFIRMATIONS - 1):
            self.tribunal_add()
        # Emulated L1: one funding transaction, two guarded UTXOs.
        self.l1, self.l1_ts = chains.L1Chain(), NOW - 20_000
        coin = chains.encode_tx(
            "coinbase", [],
            [{"sats": 100_000_000, "script": "miner",
              "commitment": None}], {"height": 1})
        self.l1_add([coin])
        lock = chains.encode_tx(
            "lock", [(chains.item_id(coin), 0)],
            [{"sats": COLLATERAL, "script": "guarded-vault",
              "commitment": None},
             {"sats": COLLATERAL, "script": "guarded-vault",
              "commitment": None},
             {"sats": 100_000_000 - 2 * COLLATERAL, "script": "change",
              "commitment": None}], {})
        self.l1_add([lock])
        for _ in range(vb.MIN_CONFIRMATIONS - 1):
            self.l1_add()
        self.outpoints = {v: f"{chains.item_id(lock)}:{i}"
                          for i, v in enumerate(("v1", "v2"))}
        self.change = (chains.item_id(lock), 2)
        self.led = TokenLedger()
        self.led.declare_birth_proof_regime(
            [bp.verifier_for_secret(V)], attestation_id="g",
            genesis_nonce="22" * 32)
        self.led.require_verified_stake_coverage("tribunal-1", "g")
        self.led.register_verified_coverage_shard(
            "s1", 2, KEYS, self.tribunal_blocks, NOW, BTC, BOND, NOW, "g")
        for vid in ("v1", "v2"):
            got = self.led.birth_commitments(
                vid, 1_000_000, 576, 7, cov(), self.evidence())
            fields = {"ledger_id": self.led.birth_proof_state()["ledger_id"],
                      "mint_fee_bps": 10, "kind": "mint", "vault_id": vid,
                      "old_vault_id": None, "user": "alice",
                      "hp_of_record": "hp", "mint_cents": 1_000_000,
                      "outpoint": self.outpoints[vid],
                      "collateral_sats": COLLATERAL,
                      "terms_hash": "ef" * 32,
                      "stability_bps_annual": 300,
                      "stability_cycle_days": 7,
                      "stability_buffer_cents": 576, "confirmations": 6,
                      "verified_at": NOW, "oracle_set_id": None,
                      "oracle_epoch": 0, **got}
            proof = bp.sign_birth_proof(V, bp.build_birth_proof(**fields))
            self.led.activate_vault(
                vid, "alice", "hp", 1_000_000, self.outpoints[vid],
                coverage=cov(), lock_proof=proof,
                bond_evidence=self.evidence())

    def tribunal_add(self, items=(), ts=None):
        self.ts = self.ts + 300 if ts is None else ts
        self.tribunal.add_block(list(items), timestamp=self.ts)

    def l1_add(self, items=()):
        self.l1_ts += 600
        self.l1.add_block(list(items), timestamp=self.l1_ts)

    @property
    def tribunal_blocks(self):
        return copy.deepcopy(self.tribunal.blocks)

    @property
    def l1_blocks(self):
        return copy.deepcopy(self.l1.blocks)

    def evidence(self, at=NOW):
        return {"tribunal_blocks": self.tribunal_blocks,
                "bond_price_cents": BOND, "bond_price_attested_at": at}

    def spend(self, vault_id, script, data=None):
        txid, _, vout = self.outpoints[vault_id].partition(":")
        return chains.encode_tx(
            "spend", [(txid, int(vout))],
            [{"sats": COLLATERAL, "script": script,
              "commitment": None}], data or {})

    def authorized(self, vault_id):
        return self.spend(vault_id, "user-settlement", {"cet": 1})

    def register(self, vault_id, beneficiaries=None):
        terms = self.led.theft_registration_terms(
            vault_id, [chains.item_id(self.authorized(vault_id))],
            BENEFICIARIES if beneficiaries is None else beneficiaries,
            self.l1_blocks)
        return self.led.register_theft_tribunal_vault(
            terms,
            {j: vb.sign_theft_registration(SECRETS[j], terms)
             for j in JUDGES},
            self.l1_blocks)

    def mine(self, raw, bury=vb.MIN_CONFIRMATIONS - 1):
        self.l1_add([raw])
        for _ in range(bury):
            self.l1_add()
        return chains.item_id(raw)

    def seize(self, vault_id, raw, txid, judges=("j1", "j2"), seq=1,
              signatures=None, l1=None, at=SEIZE_AT, presenter=None):
        if self.ts < at:
            self.tribunal_add(ts=at)     # fresh tribunal tip
        sigs = signatures if signatures is not None else {
            j: vb.sign_theft_spend(SECRETS[j], raw.hex()) for j in judges}
        return self.led.seize_bonds_on_theft_proof(
            vault_id, txid, sigs, l1 or self.l1_blocks,
            self.tribunal_blocks, PRESENTER if presenter is None
            else presenter, at, BTC, BOND, at, seq)


class Registration(unittest.TestCase):
    def test_only_what_every_judge_signed_books(self):
        w = World()
        with self.assertRaisesRegex(TokenLedgerError, "empty"):
            w.led.theft_registration_terms("v1", [], BENEFICIARIES,
                                           w.l1_blocks)
        terms = w.led.theft_registration_terms(
            "v1", [chains.item_id(w.authorized("v1"))], BENEFICIARIES,
            w.l1_blocks)
        self.assertEqual(terms["coverage_sats"], COVERAGE)
        self.assertEqual(terms["outpoint"], w.outpoints["v1"])
        sigs = {j: vb.sign_theft_registration(SECRETS[j], terms)
                for j in JUDGES}
        for bad_terms, bad_sigs in (
                (terms, {j: sigs[j] for j in JUDGES[:2]}),   # missing
                (terms, {**sigs, "j3": sigs["j1"]}),          # forged seat
                ({**terms, "coverage_sats": 1}, sigs),        # flattered
                ({**terms, "authorized_txids": ["00" * 32]}, sigs),
                ({**terms, "outpoint": w.outpoints["v2"]}, sigs)):
            with self.assertRaises(TokenLedgerError):
                w.led.register_theft_tribunal_vault(
                    bad_terms, bad_sigs, w.l1_blocks)
        self.assertEqual(w.led.register_theft_tribunal_vault(
            terms, sigs, w.l1_blocks), terms)
        with self.assertRaisesRegex(TokenLedgerError, "already registered"):
            w.register("v1")
        # The attested regime has no money a proof could seize.
        attested = TokenLedger()
        attested.require_stake_coverage("g")
        with self.assertRaisesRegex(TokenLedgerError, "verified"):
            attested._theft_gate()


class Sentence(unittest.TestCase):
    def test_seizure_numbers_halt_freeze_and_reserve(self):
        w = World()
        w.register("v1")
        w.register("v2")
        theft = w.spend("v1", "thieves")
        txid = w.mine(theft)
        rec = w.seize("v1", theft, txid)
        # Every unit, hand arithmetic above.
        self.assertEqual(
            (rec["seized_units"], rec["bounty_units"],
             rec["coverage_units"], rec["compensation_units"],
             rec["reserve_units_after"], rec["shortfall_units"]),
            (333_429_360, 3_334_293, 166_714_675, 166_714_675,
             163_380_392, 0))
        self.assertEqual((SEIZED, BOUNTY, COVERAGE_UNITS, RESERVE),
                         (333_429_360, 3_334_293, 166_714_675,
                          163_380_392))
        self.assertEqual(rec["seized_sats"], 2 * BOND_SATS)
        self.assertEqual(rec["seized_units_by_judge"],
                         {"j1": UNITS, "j2": UNITS})
        self.assertEqual(rec["released_charge_sats"], CHARGE)
        # The honest judge keeps the bond; vault two stands on the
        # reserve, its charge still recorded against seized zeros.
        self.assertEqual(rec["bonds_sats_after"],
                         {"j1": 0, "j2": 0, "j3": BOND_SATS})
        self.assertEqual(rec["live_committed_sats"],
                         {j: CHARGE for j in JUDGES})
        state = w.led.stake_coverage_state()
        self.assertEqual(sorted(state["charges"]), ["v2"])
        self.assertEqual(state["verified"]["reserve_units"], RESERVE)
        self.assertEqual(state["verified"]["bounty_owed_units"],
                         {PRESENTER: BOUNTY})
        self.assertEqual(state["verified"]["compensation_pools_units"],
                         {"v1": COVERAGE_UNITS})
        self.assertEqual(sorted(state["verified"]["slashed_keys"]),
                         sorted([KEYS["j1"], KEYS["j2"]]))
        # One atomic step: terminal halt, frozen shard, exits open,
        # no SATD minted from a verdict.
        self.assertEqual(w.led.issuance_state()["state"],
                         "HALTED_ADJUDICATED_THEFT")
        with self.assertRaisesRegex(TokenLedgerError, "halted"):
            w.led.activate_vault("v3", "alice", "hp", 1_000, "aa" * 32)
        with self.assertRaisesRegex(TokenLedgerError, "halted"):
            w.led.roll_vault("v2", "v3", "aa" * 32)
        with self.assertRaisesRegex(TokenLedgerError, "frozen"):
            w.led.birth_commitments("v3", 1_000_000, 576, 7,
                                    cov(SEIZE_AT), w.evidence(SEIZE_AT))
        self.assertEqual(w.led.satd_supply(), 2_000_000)
        w.led.redeem("v2", "alice", 1_000)
        # The same proof again moves nothing and eats no sequence.
        again = w.seize("v1", theft, txid, seq=99)
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(w.led.stake_coverage_state()["verified"]
                         ["reserve_units"], RESERVE)
        # The patient coalition: nothing new to seize, the reserve
        # pays what it can and the shortfall is stated.
        theft2 = w.spend("v2", "thieves")
        rec2 = w.seize("v2", theft2, w.mine(theft2), seq=2)
        self.assertEqual(
            (rec2["seized_units"], rec2["bounty_units"],
             rec2["compensation_units"], rec2["shortfall_units"],
             rec2["reserve_units_after"]),
            (0, 0, 163_380_392, 3_334_283, 0))
        self.assertEqual(rec2["live_committed_sats"],
                         {j: 0 for j in JUDGES})
        self.assertTrue(w.led.audit())     # replay re-verifies proofs
        restored = TokenLedger.from_dict(w.led.to_dict())
        self.assertEqual(restored.stake_coverage_state(),
                         w.led.stake_coverage_state())
        with self.assertRaisesRegex(TokenLedgerError, "frozen"):
            restored.birth_commitments("v3", 1_000_000, 576, 7,
                                       cov(SEIZE_AT),
                                       w.evidence(SEIZE_AT))

    def test_slashed_key_never_judges_again(self):
        w = World()
        w.register("v1")
        theft = w.spend("v1", "thieves")
        w.seize("v1", theft, w.mine(theft))
        gate = w.led._coverage
        with self.assertRaisesRegex(CoverageRefused, "never judges"):
            gate.register_verified_shard(
                "s2", 1, {"renamed": KEYS["j1"]}, w.tribunal_blocks,
                SEIZE_AT, BTC, BOND, SEIZE_AT)

    def test_late_proof_heard_after_charge_released(self):
        # The contract hears a proof after the liability end against
        # whatever stands; refusing it because the charge was
        # lawfully released would let the calendar acquit a theft.
        w = World()
        w.register("v1")
        w.led.close_vault("v1", "alice", "maturity")
        late = NOW + 14 * 86_400
        w.led.release_coverage("v1", late + 1, "g")
        self.assertNotIn("v1", w.led.stake_coverage_state()["charges"])
        theft = w.spend("v1", "thieves")
        rec = w.seize("v1", theft, w.mine(theft), at=late + 600)
        self.assertEqual(rec["seized_units"], SEIZED)
        self.assertEqual(rec["released_charge_sats"], 0)
        self.assertFalse(rec["charge_standing"])
        self.assertEqual(rec["compensation_units"], COVERAGE_UNITS)
        self.assertEqual(w.led.issuance_state()["state"],
                         "HALTED_ADJUDICATED_THEFT")
        self.assertTrue(w.led.audit())

    def test_attested_halt_first_then_the_money_or_nothing(self):
        # Same vault, same transaction: the attested door stopped
        # births, the verified door still seizes.  A different
        # transaction judged first refuses the seizure whole.
        w = World()
        w.register("v1")
        theft = w.spend("v1", "thieves")
        txid = w.mine(theft)
        other = copy.deepcopy(w)
        other.led.record_adjudicated_theft("v1", "verdict-1",
                                           "cd" * 32, 1)
        before = other.led.to_dict()
        with self.assertRaisesRegex(TokenLedgerError, "one incident"):
            other.seize("v1", theft, txid, seq=2)
        self.assertEqual(other.led.to_dict(), before)
        w.led.record_adjudicated_theft("v1", "verdict-1", txid, 1)
        rec = w.seize("v1", theft, txid, seq=2)
        self.assertEqual(rec["seized_units"], SEIZED)
        self.assertTrue(rec["charge_standing"])
        self.assertTrue(w.led.audit())


class Refusals(unittest.TestCase):
    def test_forged_foreign_and_unattributed_refuse_whole(self):
        base = World()
        base.register("v1")
        cases = {}

        w = copy.deepcopy(base)            # forged witness seat
        theft = w.spend("v1", "thieves")
        sigs = {j: vb.sign_theft_spend(SECRETS[j], theft.hex())
                for j in ("j1", "j2")}
        cases["forged"] = (w, theft, w.mine(theft),
                           {"signatures": {**sigs, "j2": sigs["j1"]}})

        w = copy.deepcopy(base)            # a stranger's key, named
        theft = w.spend("v1", "thieves")
        sigs = {j: vb.sign_theft_spend(SECRETS[j], theft.hex())
                for j in ("j1", "j2")}
        cases["foreign"] = (w, theft, w.mine(theft),
                            {"signatures": {**sigs, "j9": sigs["j1"]}})

        w = copy.deepcopy(base)            # one signer: no collective
        theft = w.spend("v1", "thieves")
        cases["unattributed"] = (w, theft, w.mine(theft),
                                 {"judges": ("j1",)})

        w = copy.deepcopy(base)            # honest settlement, presented
        honest = w.authorized("v1")
        cases["authorized"] = (w, honest, w.mine(honest), {})

        w = copy.deepcopy(base)            # somebody else's UTXO
        other = chains.encode_tx(
            "spend", [w.change],
            [{"sats": 1, "script": "thieves", "commitment": None}], {})
        cases["other-utxo"] = (w, other, w.mine(other), {})

        w = copy.deepcopy(base)            # buried too shallow
        theft = w.spend("v1", "thieves")
        cases["unburied"] = (w, theft, w.mine(theft, bury=0), {})

        w = copy.deepcopy(base)            # fork below the signed tip
        theft = w.spend("v1", "thieves")
        w.l1 = w.l1.fork_at(w.l1.tip_height)
        w.l1_ts = w.l1.blocks[-1]["header"]["timestamp"]
        cases["fork"] = (w, theft, w.mine(theft), {})

        w = copy.deepcopy(base)            # signed, never confirmed
        theft = w.spend("v1", "thieves")
        cases["unconfirmed"] = (w, theft, chains.item_id(theft), {})

        for name, (w, raw, txid, kw) in cases.items():
            with self.subTest(name=name):
                before = w.led.to_dict()
                with self.assertRaises(TokenLedgerError):
                    w.seize("v1", raw, txid, **kw)
                self.assertEqual(w.led.to_dict(), before)

        w = copy.deepcopy(base)            # no registration, no seizure
        theft = w.spend("v2", "thieves")
        with self.assertRaisesRegex(TokenLedgerError, "no judge-signed"):
            w.seize("v2", theft, w.mine(theft))

    def test_wrong_sequence_rolls_the_sentence_back(self):
        w = World()
        w.register("v1")
        theft = w.spend("v1", "thieves")
        txid = w.mine(theft)
        before = w.led.to_dict()
        with self.assertRaises(TokenLedgerError):   # gap in the machine
            w.seize("v1", theft, txid, seq=7)
        self.assertEqual(w.led.to_dict(), before)  # nothing half-booked
        self.assertEqual(w.seize("v1", theft, txid)["seized_units"],
                         SEIZED)


if __name__ == "__main__":
    unittest.main()

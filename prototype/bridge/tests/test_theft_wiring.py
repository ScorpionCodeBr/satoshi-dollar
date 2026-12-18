"""Theft wiring: the bridge registers, proves and carries claims.

Measured before this slice (2026-12-18, the world below): a vault
born in the wired path, its 2,000,580-sat lock spent on the canonical
chain and buried six deep, and no door anywhere on the wired system
could register it, present the spend or seize a bond -- the ledger
still declared the attested coverage regime, so its own theft gate
refused by name, every judge's 400,000,000-sat bond stood untouched
and issuance stayed NORMAL.  The engine had seizure and claims; the
bridge caller never reached them.

Expected numbers are stated from the design's arithmetic here --
exposure, coverage, the 100 bps bounty, the signed shares -- never
read back from the gate that booked them.  Labelled emulation
throughout: unsigned L1 inputs, witness signatures beside the
transaction, caller-attested seizure prices, accounting over
tribunal units nobody here custodies, no L2 chosen.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import engine_wiring  # noqa: E402,F401  (sets the engine path)
import signed_intents  # noqa: E402
import verified_bonds  # noqa: E402
from chains import encode_tx, item_id  # noqa: E402
from engine_exits import WiredExitsEngine  # noqa: E402
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
from test_engine_wiring import (  # noqa: E402
    BOND_UNITS, CONTRACT, JUDGE_SECRETS, MINT, PRICE, World, buffer_for,
    ceil_div, config, exposure_for, secret)

EXPOSURE = exposure_for(MINT, buffer_for(), PRICE)      # 2,000,580
COVERAGE = ceil_div(EXPOSURE * 3, 2)                    # 1.5 margin
BENEFICIARIES = {51: 6_000, 52: 4_000}
PRESENTER = 53


def key(n):
    return signed_intents.account_for_secret(secret(n))


def register(w, record, authorized=("aa" * 32,)):
    terms = w.system.theft_registration_terms(
        record["vault_id"], sorted(authorized),
        {key(n): bps for n, bps in BENEFICIARIES.items()}, w.l1.blocks)
    signatures = {j: verified_bonds.sign_theft_registration(
        JUDGE_SECRETS[j], terms) for j in ("j1", "j2", "j3")}
    return terms, signatures


def spend_lock(w, record, sats=EXPOSURE):
    txid, vout = record["outpoint"].rsplit(":", 1)
    tx = encode_tx("spend", [(txid, int(vout))],
                   [{"sats": sats, "script": "elsewhere",
                     "commitment": None}])
    w.l1.add_block([tx], timestamp=w._next_ts())
    for _ in range(5):
        w.l1.add_block(timestamp=w._next_ts())
    return tx


def witness(tx, judges=("j1", "j2")):
    return {j: verified_bonds.sign_theft_spend(JUDGE_SECRETS[j], tx.hex())
            for j in judges}


def present(w, vault, tx, signatures, blocks=None):
    now = w.l1.blocks[-1]["header"]["timestamp"]
    return w.system.present_theft_proof(
        vault, item_id(tx), signatures, blocks or w.l1.blocks,
        w.tribunal_blocks(), key(PRESENTER), PRICE, PRICE, now)


class TheftWiringTests(unittest.TestCase):

    def test_late_theft_seizes_halts_and_claims_pay_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)
            out, record, _ = w.mint()
            vault = record["vault_id"]
            # The ledger itself is in the verified regime now: the
            # charge carries the bond set the engine re-derived, and
            # no attested number was synced into it.
            derived = out["engine"]["stake_coverage"]["verified_bonds"]
            self.assertEqual(derived["units"],
                             {j: BOND_UNITS for j in ("j1", "j2", "j3")})
            self.assertIn("verified",
                          w.system.state()["stake_coverage"])
            terms, signatures = register(w, record)
            self.assertEqual(terms["outpoint"], record["outpoint"])
            self.assertEqual(terms["coverage_sats"], COVERAGE)
            forged = dict(signatures, j3=verified_bonds.
                          sign_theft_registration(secret(99), terms))
            with self.assertRaises(WiringRefused):
                w.system.register_theft_vault(terms, forged, w.l1.blocks)
            w.system.register_theft_vault(terms, signatures, w.l1.blocks)
            stale = copy.deepcopy(w.l1.blocks)
            theft = spend_lock(w, record)
            # Adversarial, every one refused whole before the honest
            # proof: the chain this node no longer follows, a vault
            # that does not exist, one signer under the threshold,
            # and a threshold with one forged witness.
            with self.assertRaises(WiringRefused):
                present(w, vault, theft, witness(theft), blocks=stale)
            with self.assertRaises(WiringRefused):
                present(w, "ff" * 32, theft, witness(theft))
            with self.assertRaises(WiringRefused):
                present(w, vault, theft, witness(theft, ("j1",)))
            bad = dict(witness(theft), j2=verified_bonds.sign_theft_spend(
                secret(99), theft.hex()))
            with self.assertRaises(WiringRefused):
                present(w, vault, theft, bad)
            state = w.system.state()
            self.assertEqual(state["issuance"]["state"], "NORMAL")
            self.assertEqual(
                state["stake_coverage"]["shards"]["s1"]["bonds_sats"],
                {j: BOND_UNITS for j in ("j1", "j2", "j3")})
            # Late: presented past the liability end, on tips live at
            # the operator's clock then.  The hearing does not expire
            # with the promise, exactly as the contract hears it.
            w.l1.add_block(timestamp=record["liability_end"] + 86_400)
            sentence = present(w, vault, theft, witness(theft))
            seized = 2 * BOND_UNITS
            bounty = seized * 100 // 10_000
            self.assertEqual(sentence["seized_units"], seized)
            self.assertEqual(sentence["bounty_units"], bounty)
            # Bond price equals bitcoin here, so coverage units are
            # the signed satoshis; the pool is capped there, not at
            # what was seized.
            self.assertEqual(sentence["compensation_units"], COVERAGE)
            self.assertEqual(sentence["shortfall_units"], 0)
            self.assertEqual(sentence["reserve_units_after"],
                             seized - bounty - COVERAGE)
            self.assertEqual(sentence["bonds_sats_after"],
                             {"j1": 0, "j2": 0, "j3": BOND_UNITS})
            self.assertEqual(w.system.state()["issuance"]["state"],
                             "HALTED_ADJUDICATED_THEFT")
            self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
            # The same proof again moves nothing.
            self.assertTrue(present(w, vault, theft, witness(theft))
                            ["idempotent_replay"])
            # Claims under the halt, shares of the sentence total, a
            # stranger refused, nobody paid twice.
            with self.assertRaises(WiringRefused):
                w.system.claim_tribunal_compensation(
                    vault, key(99), verified_bonds.sign_pool_claim(
                        secret(99), CONTRACT, "compensation", vault,
                        item_id(theft)))
            paid = 0
            for n, bps in BENEFICIARIES.items():
                signature = verified_bonds.sign_pool_claim(
                    secret(n), CONTRACT, "compensation", vault,
                    item_id(theft))
                claim = w.system.claim_tribunal_compensation(
                    vault, key(n), signature)
                self.assertEqual(claim["paid_units"],
                                 COVERAGE * bps // 10_000)
                paid += claim["paid_units"]
                again = w.system.claim_tribunal_compensation(
                    vault, key(n), signature)
                self.assertTrue(again["idempotent_replay"])
            self.assertEqual(paid, COVERAGE)
            claim = w.system.claim_tribunal_bounty(
                vault, key(PRESENTER), verified_bonds.sign_pool_claim(
                    secret(PRESENTER), CONTRACT, "bounty", vault,
                    item_id(theft)))
            self.assertEqual(claim["paid_units"], bounty)
            # One store: a restart re-derives registration, sentence,
            # halt and claims through the ledger's audit replay, and
            # resurrects no entitlement.
            w.system = WiredBridgeEngine(path=path,
                                         clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.state()["issuance"]["state"],
                             "HALTED_ADJUDICATED_THEFT")
            self.assertTrue(present(w, vault, theft, witness(theft))
                            ["idempotent_replay"])
            balances = (w.system.state()["stake_coverage"]["verified"]
                        ["tribunal_balances_units"])
            self.assertEqual(balances[key(PRESENTER)], bounty)
            self.assertEqual(sum(balances.values()), COVERAGE + bounty)

    def test_a_booked_roll_is_never_seized_as_a_theft(self):
        w = World()
        _, record, _ = w.mint()
        terms, signatures = register(w, record)
        w.system.register_theft_vault(terms, signatures, w.l1.blocks)
        successor, tx = w.prepare(kind="roll", vault=2, old=1, seq=2,
                                  spend=record["outpoint"])
        w.system.roll(successor, w.l1.blocks, w.proof(tx))
        # The successor lock is the one canonical spend of the old
        # lock, the authorized set never listed it, and a threshold
        # of judges can be shown signing its body -- the books still
        # refuse to call their own verified roll a theft.
        with self.assertRaises(WiringRefused) as caught:
            present(w, record["vault_id"], tx, witness(tx))
        self.assertIn("booked roll", str(caught.exception))
        self.assertEqual(w.system.state()["issuance"]["state"], "NORMAL")

    def test_a_booked_settlement_is_never_seized_as_a_theft(self):
        system = WiredExitsEngine(**config())
        system._exits["settled_vaults"] = ["11" * 32]
        with self.assertRaises(WiringRefused) as caught:
            system.present_theft_proof(
                "11" * 32, "22" * 32, {}, [], [], key(PRESENTER),
                PRICE, PRICE, 0)
        self.assertIn("booked settlement", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

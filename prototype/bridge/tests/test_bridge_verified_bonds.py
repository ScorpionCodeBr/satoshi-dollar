"""Verified bonds at the wired bridge birth, adversarial first.

The defect, measured before this slice (2026-12-18): genesis pinned
10,000,000,000 sats per judge, the issuance record carried no bond
or tribunal field at all, and the path minted 100,000 cents against
a 1,500,435-sat charge per judge -- a number somebody typed, with
no lock anywhere seizable, and a bond drained after genesis was
not even expressible.  Every refusal below is that birth or a
neighbour: the bond seized, absent, stale, forked away, or fallen
in price, offered to mint and to roll.

The oracle is independent where numbers matter: units, the floored
conversion and the charge are stated here from the test world's
declared parameters, never read back from the gate as the answer.
Labelled emulation throughout; no contract state proof, no L2, the
bond price the operator's attestation.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from chains import encode_tx  # noqa: E402
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
import verified_bonds  # noqa: E402  (engine path set by engine_wiring)
from test_engine_wiring import (BOND_UNITS, MINT, PRICE, World,  # noqa: E402
                                config, vault_id)

CHARGE = 1_500_435    # ceil(1.5 * 2,000,580 / 2), the honest vault's


def seize(w, judge):
    """Spend one bond lock into the tribunal reserve: the only early
    exit the chain rules allow, and the money stops being the
    judge's.  Who may trigger this on a theft proof is the real
    contract's; here it can only destroy a bond."""
    tx = encode_tx("spend", [w.bond_locks[judge]], [{
        "sats": w.bond_units, "script": verified_bonds.RESERVE_SCRIPT,
        "commitment": None}])
    w.tribunal.add_block(
        [tx], timestamp=w.tribunal.blocks[-1]["header"]["timestamp"] + 1)


class VerifiedBondBirthTests(unittest.TestCase):
    def test_honest_birth_registers_derived_bonds_and_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)
            self.assertEqual(
                w.system.state()["stake_coverage"]["shards"], {},
                "no shard, and no bond number, before a birth proves one")
            out, record, _ = w.mint()
            cert = out["verified_bonds"]
            self.assertEqual(cert["units"],
                             {j: BOND_UNITS for j in ("j1", "j2", "j3")})
            # Bond price equals bitcoin price in this world, floored:
            self.assertEqual(cert["bonds_sats"],
                             {j: BOND_UNITS * PRICE // PRICE
                              for j in ("j1", "j2", "j3")})
            self.assertEqual(cert["outpoints"]["j1"],
                             [list(w.bond_locks["j1"])])
            state = w.system.state()
            self.assertEqual(state["registry"][record["vault_id"]]
                             ["verified_bonds"], cert)
            shard = state["stake_coverage"]["shards"]["s1"]
            self.assertEqual(shard["committed_sats"],
                             {j: CHARGE for j in ("j1", "j2", "j3")})
            w.system = WiredBridgeEngine(path=path,
                                         clock=w.operator_clock, **w.cfg)
            w.mint(vault=2, seq=2)   # descends from the stored tip
            self.assertEqual(w.system.state()["satd_supply_cents"],
                             2 * MINT)

    def test_genesis_holds_no_bond_number_and_one_key_per_judge(self):
        typed = copy.deepcopy(config())
        typed["shards"]["s1"]["bonds_sats"] = {"j1": 10 ** 10}
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**typed)
        swapped = copy.deepcopy(config())
        swapped["shards"]["s1"]["judge_bond_keys"]["j1"] = \
            swapped["shards"]["s1"]["judge_bond_keys"]["j2"]
        with self.assertRaises(WiringRefused) as caught:
            WiredBridgeEngine(**swapped)
        self.assertIn("not one key", str(caught.exception))
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**{**config(), "bond_price_source": PRICE})

    def test_seized_bond_stops_the_next_mint_and_the_roll(self):
        w = World()
        w.mint(vault=1, seq=1)
        seize(w, "j1")
        record, tx = w.prepare(vault=2, seq=2)
        with self.assertRaises(WiringRefused) as caught:
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertIn("empty seat", str(caught.exception))
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
        self.assertEqual(w.system.next_seq, 2)
        old = w.system.state()["registry"][vault_id(1)]
        roll, rtx = w.prepare(kind="roll", vault=3, old=1, seq=2,
                              spend=old["outpoint"])
        with self.assertRaises(WiringRefused):
            w.system.roll(roll, w.l1.blocks, w.proof(rtx))
        self.assertEqual(w.system.next_seq, 2)
        # The other shard's standing bonds still birth: disjoint.
        w.mint(vault=4, seq=2, shard="s2")
        self.assertEqual(w.system.state()["satd_supply_cents"], 2 * MINT)

    def test_absent_stale_and_version_2_records_birth_nothing(self):
        w = World()
        stale = copy.deepcopy(w.tribunal.blocks)
        record, tx = w.prepare()
        for bad in (dict(record, tribunal_blocks=stale),
                    dict(record, tribunal_blocks=[stale[0]]),
                    dict(record, tribunal_blocks="400000000"),
                    dict(record, version=2)):
            with self.assertRaises(WiringRefused):
                w.system.mint(bad, w.l1.blocks, w.proof(tx))
            self.assertEqual(w.system.state()["satd_supply_cents"], 0)
        w.system.mint(record, w.l1.blocks, w.proof(tx))  # nothing burned
        self.assertEqual(w.system.next_seq, 2)

    def test_price_fall_and_stale_operator_price_refused(self):
        w = World()
        w.mint(vault=1, seq=1)
        record, tx = w.prepare(vault=2, seq=2)
        self.assertNotIn("bond_price_cents", record,
                         "the presenter has no price field to inflate")
        w.bond_price_cents = PRICE // 1000   # 400,000 sats < 1,500,435
        with self.assertRaises(WiringRefused) as caught:
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertIn("below the", str(caught.exception))
        w.bond_price_cents = PRICE
        w.bond_price_age = 3_601
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w.bond_price_age = 0
        w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], 2 * MINT)

    def test_fork_away_from_the_accepted_tip_refused(self):
        w = World()
        out, _, _ = w.mint(vault=1, seq=1)
        height = out["verified_bonds"]["tip_height"]
        record, tx = w.prepare(vault=2, seq=2)
        fork = w.tribunal.fork_at(height)
        fork.add_block(timestamp=w.l1.blocks[-1]["header"]["timestamp"])
        with self.assertRaises(WiringRefused) as caught:
            w.system.mint(dict(record, tribunal_blocks=fork.blocks),
                          w.l1.blocks, w.proof(tx))
        self.assertIn("does not descend", str(caught.exception))
        self.assertEqual(w.system.next_seq, 2)
        w.system.mint(record, w.l1.blocks, w.proof(tx))


if __name__ == "__main__":
    unittest.main()

"""The production caller: Bridge booking doors checked against wire.

Round 2026-12-18aa.  Round z proved the correspondence with tests
and said so; this suite proves the doors that actually book --
``Bridge.mint``/``claim_lock_for_engine`` through ``verify_lock``,
and ``Bridge.fund_escrow`` -- go through it whenever wire is
present, refuse by name before any mutation, and book exactly as
before when no wire exists.  Honest bytes come from the real
funding producer; expectations come from producer terms, never
from parsing the bytes under check.  No upstream path supplies
wire yet (the wired birth record carries no funding plan), and
nothing here claims one does.
"""
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import bridge_wire as bw  # noqa: E402
import chains  # noqa: E402
import oracle as o  # noqa: E402
sys.path.insert(0, str(HERE.parent.parent / "bridge"))
import bridge as bridge_mod  # noqa: E402
from bridge import (Bridge, BridgeError, L1_CONFIRMATIONS,  # noqa: E402
                    VAULT_SCRIPT, escrow_commitment, lock_commitment)

TERMS, PLAN = o.make_plan()
VECTORS = o.vectors()
ANCHOR = o.fv.ANCHOR_SCRIPT
FINAL = o.fv.FINAL_SEQUENCE
SPEND = o.fv.REFUND_SEQUENCE
SCRIPTS = (TERMS.vault_script, PLAN.user_change_script,
           PLAN.hp_change_script, ANCHOR)
POLICY = bw.WirePolicy(2, (FINAL, FINAL), 0)
RECIPIENT, TERMS_HASH, VAULT = "aa" * 32, "ab" * 32, "vault-1"
CENTS = TERMS.mint_cents


class World:
    """An emulated L1 whose lock book is the funding plan's book."""

    def __init__(self, change_delta=0):
        self.bridge = Bridge()
        self.l1 = chains.L1Chain()
        self.coins = []
        for inp in PLAN.inputs:
            outputs = [{"sats": 1, "script": "miner",
                        "commitment": None}] * inp.vout
            outputs.append({"sats": inp.value_sats, "script": "miner",
                            "commitment": None})
            coin = chains.encode_tx(
                "coinbase", [], outputs,
                {"height": self.l1.tip_height + 1})
            self.l1.add_block([coin])
            self.coins.append(chains.bridge_item_id(coin))
        values = [v for v, _s in PLAN.outputs]
        values[1] += change_delta
        self.lock = chains.encode_tx(
            "lock",
            [(c.hex, i.vout) for c, i in zip(self.coins, PLAN.inputs)],
            [{"sats": values[0], "script": VAULT_SCRIPT,
              "commitment": lock_commitment(
                  VAULT, CENTS, RECIPIENT, TERMS_HASH, values[0])},
             {"sats": values[1], "script": "change", "commitment": None},
             {"sats": values[2], "script": "change", "commitment": None},
             {"sats": values[3], "script": "satd-anchor",
              "commitment": None}])
        self.l1.add_block([self.lock])
        self.l1.mine(L1_CONFIRMATIONS - 1)

    def seed(self, count=2):
        for coin, inp in list(zip(self.coins, PLAN.inputs))[:count]:
            self.bridge.seed_wire_coin(coin, bw.WireTxId(inp.txid_hex))

    def mint(self, wire="honest"):
        if wire == "honest":
            wire = bw.WireEvidence(PLAN.raw, SCRIPTS, POLICY)
        return self.bridge.mint(
            self.l1.blocks,
            self.l1.proof_for(chains.item_id(self.lock)), 0, VAULT,
            CENTS, RECIPIENT, TERMS_HASH, wire=wire)

    def land(self, tx):
        self.l1.add_block([tx])
        self.l1.mine(L1_CONFIRMATIONS - 1)
        return self.l1.proof_for(chains.item_id(tx))


class ProductionCaller(unittest.TestCase):
    def test_wire_checked_mint_books_and_names_the_wire_txid(self):
        w = World()
        w.seed()
        result = w.mint()
        # The producer's own txid, read from the bytes by the seam.
        self.assertEqual(result["wire_txid"], PLAN.txid_hex)
        self.assertEqual(w.bridge.mints[VAULT]["cents"], CENTS)
        self.assertEqual(len(w.bridge._wire), 3)   # 2 seeds + the lock

    def test_no_wire_books_exactly_as_before(self):
        w = World()
        result = w.mint(wire=None)
        self.assertNotIn("wire_txid", result)
        self.assertEqual(len(w.bridge._wire), 0)

    def test_one_satoshi_moved_books_and_registers_nothing(self):
        w = World(change_delta=1)   # the chain accepts it; wire does not
        w.seed()
        with self.assertRaisesRegex(BridgeError, "output 1 carries"):
            w.mint()
        self.assertEqual(w.bridge.mints, {})
        self.assertEqual(w.bridge.lock_outpoints, set())
        self.assertEqual(len(w.bridge._wire), 2)   # seeds only

    def test_unseeded_parent_and_bare_bytes_refuse_by_name(self):
        w = World()
        w.seed(count=1)
        with self.assertRaisesRegex(BridgeError, "parent is not registered"):
            w.mint()
        self.assertEqual(w.bridge.mints, {})
        with self.assertRaisesRegex(BridgeError, "bare bytes"):
            w.mint(wire=PLAN.raw)
        with self.assertRaisesRegex(BridgeError, "bare strings"):
            w.bridge.seed_wire_coin(w.coins[1].hex, PLAN.inputs[1].txid_hex)

    def test_escrow_wire_success_and_the_divergent_shape_refusal(self):
        # Success on a book that truly matches its wire (the oracle's
        # producer vector spending this funding; a shape proof, not
        # an economic settlement claim).
        w = World()
        w.seed()
        w.mint()
        book = chains.encode_tx(
            "escrow", [(chains.item_id(w.lock), 0)],
            [{"sats": 1_000_000, "script": bridge_mod.ESCROW_SCRIPT,
              "commitment": escrow_commitment(VAULT, CENTS)},
             {"sats": 500_000, "script": "satd-hp-leg-v2",
              "commitment": None},
             {"sats": 240, "script": "satd-anchor", "commitment": None}])
        proof = w.land(book)
        got = w.bridge.fund_escrow(
            w.l1.blocks, proof, 0, VAULT, CENTS,
            wire=bw.WireEvidence(VECTORS["cet"][0],
                                 (o._p2tr("a"), o._p2tr("b"), ANCHOR),
                                 bw.WirePolicy(2, (SPEND,), 0)))
        self.assertEqual(got["sats"], 1_000_000)
        self.assertIn("wire_txid", got)

        # Today's real shapes still refuse in the booking door itself:
        # the bridge CET (3) against the wire settlement form (5).
        import cet_terms
        w2 = World()
        w2.seed()
        w2.mint()
        cet = cet_terms.cet_tx(VAULT, CENTS, TERMS.p0_cents,
                               PLAN.outputs[0][0], TERMS.p0_cents,
                               f"{chains.item_id(w2.lock)}:0")
        proof = w2.land(cet)
        with self.assertRaisesRegex(
                BridgeError, "book has 3 outputs, wire 5"):
            w2.bridge.fund_escrow(
                w2.l1.blocks, proof, 0, VAULT, CENTS,
                wire=bw.WireEvidence(
                    VECTORS["initial_refund"][0], (ANCHOR,) * 3,
                    bw.WirePolicy(2, (SPEND,),
                                  o.fv.initial_refund_locktime(TERMS))))
        self.assertEqual(
            (w2.bridge.escrow_sats, w2.bridge.settled_vaults), (0, set()))
        # Nothing was booked, so the emulation path still can.
        self.assertGreater(w2.bridge.fund_escrow(
            w2.l1.blocks, proof, 0, VAULT, CENTS)["sats"], 0)

    def test_hostile_wire_is_bounded_and_refused_by_name(self):
        w = World()
        w.seed()
        cases = {
            "oversize": bw.WireEvidence(b"\x02" * 150_064, SCRIPTS, POLICY),
            "garbage": bw.WireEvidence(b"\xff" * 64, SCRIPTS, POLICY),
            "trailing": bw.WireEvidence(PLAN.raw + b"\x00" * 9,
                                        SCRIPTS, POLICY),
        }
        for name, evidence in cases.items():
            with self.subTest(name=name):
                start = time.perf_counter()
                with self.assertRaises(BridgeError):
                    w.mint(wire=evidence)
                # Generous under shared CPU; measured numbers live in
                # BRIDGE_SHAPE_ALIGNMENT.md.  The cap speaks before
                # any parse, so this is a bound, not a benchmark.
                self.assertLess(time.perf_counter() - start, 5)
        self.assertEqual(w.bridge.mints, {})
        for bad in (float("nan"), float("inf"), True, "2"):
            with self.assertRaises(bw.BridgeWireError):
                bw.WirePolicy(bad, (FINAL,), 0)
        with self.assertRaises(bw.BridgeWireError):
            bw.WireEvidence(PLAN.raw, SCRIPTS, None)
        with self.assertRaises(bw.BridgeWireError):
            bw.WireEvidence(b"", SCRIPTS, POLICY)


if __name__ == "__main__":
    unittest.main()

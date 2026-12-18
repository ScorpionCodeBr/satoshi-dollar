"""Escrow change re-booking: custody becomes a path, not a limit.

Before this slice (measured 2026-12-18, CHANGE_REBOOKING_DECISION.md)
any confirmed escrow spend ended pool records, the guards' honest
payout included: a 99,900-satoshi instruction executed with a
500-satoshi fee left 899,600 satoshis of change on L1 against 90,010
claim cents, and every later burn and exit lock refused -- "no longer
unspent" -- with no method in the system that could ever book the
change back.  The first payout was also the last.

The design closed here is the well-defined case, not a pretend
general one: one confirmed transaction, one pooled coin alone, outputs
exactly the outstanding instructions it executes (nullifier,
destination and satoshis from the books) plus at most one committed
change output, fee capped.  These tests pin the honest path twice
(change of change), refuse theft and every neighbour of it whole, and
keep the mempool and confirmation gates in front.  Expected satoshis
are stated from the design's arithmetic or re-derived from the raw
transaction and exact ``Fraction`` shares, never read back from the
producer's formula.  One verified world is deep-copied per case: the
canonical chain adopts more work even when a record refuses, so a
hostile confirmed spend needs its own chain, not a shared one.
"""

import copy
import os
import sys
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bridge import ESCROW_SCRIPT  # noqa: E402
from chains import decode_tx, encode_tx, item_id  # noqa: E402
from engine_exits import (PAYOUT_SCRIPT, WiringRefused,  # noqa: E402
                          escrow_change_commitment, payout_commitment,
                          replay_exit_log)
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import STEP  # noqa: E402


def _inputs(*outpoints):
    return [(o.rsplit(":", 1)[0], int(o.rsplit(":", 1)[1]))
            for o in outpoints]


class ChangeWorld(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = ExitWorld()
        _, record, tx = cls.base.minted_and_settled()
        cls.escrow = record["outpoint"]
        cls.hp_leg = f"{item_id(tx)}:1"
        paid = cls.base.burn([{"cents": 10_000}])
        cls.instruction = paid["payouts"][0]
        assert cls.instruction["sats"] == 99_900
        assert cls.base.system.exit_state()["pool_sats"] == 900_100

    def world(self):
        w = copy.deepcopy(self.base)
        w.system._clock = w.operator_clock
        return w

    def confirm(self, w, tx, blocks=6):
        for i in range(blocks):
            w.l1.add_block([tx] if i == 0 else [],
                           timestamp=w.l1.blocks[-1]["header"]
                           ["timestamp"] + STEP)
        return w.l1.proof_for(item_id(tx))

    def payout_out(self, q=None, sats=None, dest=None):
        q = q or self.instruction
        return {"sats": q["sats"] if sats is None else sats,
                "script": PAYOUT_SCRIPT,
                "commitment": payout_commitment(
                    q["nullifier"], dest or q["destination"])}

    def change_out(self, parent, sats, commitment=None):
        return {"sats": sats, "script": ESCROW_SCRIPT,
                "commitment": commitment
                or escrow_change_commitment(parent)}

    def rebook(self, w, tx, proof=None, parent=None, mempool=()):
        seq = w.system.next_seq
        return w.system.rebook_escrow_change(
            {"version": 1, "kind": "escrow_change", "seq": seq,
             "parent_outpoint": parent or self.escrow},
            w.l1.blocks, proof or w.l1.proof_for(item_id(tx)),
            mempool=mempool)

    def honest_tx(self, fee=500, parent=None, q=None, coin=1_000_000):
        parent = parent or self.escrow
        q = q or self.instruction
        return encode_tx(
            "spend", _inputs(parent),
            [self.payout_out(q),
             self.change_out(parent, coin - q["sats"] - fee)])


class HonestPathTests(ChangeWorld):
    def test_change_rebooks_exactly_and_the_pool_lives_twice(self):
        w = self.world()
        # The measured defect first: confirmed honest spend, no
        # record yet, the pool is dead exactly as before this slice.
        tx = self.honest_tx()
        self.confirm(w, tx)
        with self.assertRaises(WiringRefused):
            w.burn([{"cents": 10_000}])
        out = self.rebook(w, tx)
        # Independent oracle: the raw transaction alone.
        raw = decode_tx(tx)
        self.assertEqual([f"{t}:{v}" for t, v in raw["inputs"]],
                         [self.escrow])
        self.assertEqual(sum(o["sats"] for o in raw["outputs"])
                         + out["fee_sats"], 1_000_000)
        self.assertEqual((out["change_sats"], out["fee_sats"]),
                         (899_600, 500))
        self.assertEqual(out["change_outpoint"], f"{item_id(tx)}:1")
        state = w.system.exit_state()
        # Payout left the books when instructed; only the fee is new.
        self.assertEqual(state["pool_sats"], 900_100 - 500)
        self.assertEqual(state["pool_claim_cents"], 90_010)
        self.assertEqual(state["escrow_outpoints"],
                         [f"{item_id(tx)}:1"])
        self.assertEqual(replay_exit_log(state["log"], state["locks"]),
                         {k: state[k] for k in
                          replay_exit_log(state["log"], state["locks"])})
        # The pool lives: a second burn pays the exact floored share
        # of the smaller coin, and its execution is change of change.
        paid = w.burn([{"cents": 10_000}])
        expected = int(Fraction(899_600 * 9_990, 90_010))
        self.assertEqual(paid["payouts"][0]["sats"], expected)
        parent = f"{item_id(tx)}:1"
        tx2 = self.honest_tx(fee=212, parent=parent,
                             q=paid["payouts"][0], coin=899_600)
        self.confirm(w, tx2)
        out2 = self.rebook(w, tx2, parent=parent)
        self.assertEqual(out2["change_sats"],
                         899_600 - expected - 212)
        self.assertEqual(w.system.exit_state()["pool_sats"],
                         out2["change_sats"])
        # Replay of the first execution: the parent is gone for good.
        with self.assertRaises(WiringRefused):
            self.rebook(w, tx)

    def test_confirmations_and_mempool_still_gate(self):
        w = self.world()
        tx = self.honest_tx()
        self.confirm(w, tx, blocks=1)          # one confirmation
        with self.assertRaises(WiringRefused):
            self.rebook(w, tx)
        for _ in range(5):
            w.l1.add_block(timestamp=w.l1.blocks[-1]["header"]
                           ["timestamp"] + STEP)
        # The change itself leaving in the operator's mempool refuses
        # whole and consumes nothing; a clear snapshot applies.
        leaving = encode_tx("spend", _inputs(f"{item_id(tx)}:1"),
                            [{"sats": 899_600, "script": "elsewhere",
                              "commitment": None}])
        seq = w.system.next_seq
        with self.assertRaises(WiringRefused):
            self.rebook(w, tx, mempool=[leaving])
        self.assertEqual(w.system.next_seq, seq)
        self.assertEqual(w.system.exit_state()["pool_sats"], 900_100)
        self.assertEqual(self.rebook(w, tx)["change_sats"], 899_600)


class HostileTests(ChangeWorld):
    def test_theft_and_every_neighbour_book_nothing(self):
        q, e = self.instruction, self.escrow
        foreign = {"sats": 899_600, "script": "elsewhere",
                   "commitment": None}
        cases = {
            # Theft beside an honest payout, and theft alone.
            "foreign output": [self.payout_out(), foreign],
            "whole coin stolen": [{"sats": 999_500,
                                   "script": "elsewhere",
                                   "commitment": None}],
            # Change to a stranger's commitment / another parent.
            "foreign change": [self.payout_out(), self.change_out(
                e, 899_600, commitment=escrow_change_commitment(
                    "ab" * 32 + ":0"))],
            "two changes": [self.payout_out(),
                            self.change_out(e, 400_000),
                            self.change_out(e, 499_600)],
            "change not last": [self.change_out(e, 899_600),
                                self.payout_out()],
            # One satoshi moved, redirected, invented, duplicated.
            "satoshi short": [self.payout_out(sats=q["sats"] - 1),
                              self.change_out(e, 899_601)],
            "redirected": [self.payout_out(dest="thief"),
                           self.change_out(e, 899_600)],
            "invented": [{"sats": 99_900, "script": PAYOUT_SCRIPT,
                          "commitment": payout_commitment(
                              "cd" * 32 + ":0", "l1-a")},
                         self.change_out(e, 899_600)],
            "duplicated": [self.payout_out(), self.payout_out(),
                           self.change_out(e, 799_700)],
            # Pays nobody; fee one satoshi over the pinned cap.
            "consolidation": [self.change_out(e, 999_500)],
            "fee over cap": [self.payout_out(),
                             self.change_out(e, 899_099)],
        }
        for name, outputs in cases.items():
            w = self.world()
            tx = encode_tx("spend", _inputs(e), outputs)
            self.confirm(w, tx)
            seq = w.system.next_seq
            with self.assertRaises(WiringRefused, msg=name):
                self.rebook(w, tx)
            state = w.system.exit_state()
            self.assertEqual(state["pool_sats"], 900_100, name)
            self.assertEqual(state["escrow_outpoints"], [e], name)
            self.assertEqual(w.system.next_seq, seq, name)
        # An extra input inflating the change: the hedge provider's
        # own leg beside the escrow is not an execution.
        w = self.world()
        tx = encode_tx("spend", _inputs(e, self.hp_leg),
                       [self.payout_out(), self.change_out(e, 899_600)])
        self.confirm(w, tx)
        with self.assertRaises(WiringRefused):
            self.rebook(w, tx)
        self.assertEqual(w.system.exit_state()["pool_sats"], 900_100)


class ReplayTests(unittest.TestCase):
    def log(self, fee=0, change=0, executed_sats=1_000):
        return [
            {"seq": 1, "kind": "escrow", "vault_id": "v",
             "outpoint": "a:0", "sats": 1_000, "obligation_cents": 1_000},
            {"seq": 2, "kind": "burn", "payouts": [
                {"nullifier": "n:0", "account": "n", "nonce": 0,
                 "cents": 1_000, "fee_cents": 0, "net_cents": 1_000,
                 "sats": 1_000, "destination": "d"}]},
            {"seq": 3, "kind": "escrow_change", "parent_outpoint": "a:0",
             "parent_sats": 1_000,
             "executed": [{"nullifier": "n:0", "destination": "d",
                           "sats": executed_sats}],
             "change_outpoint": "b:1" if change else None,
             "change_sats": change, "fee_sats": fee}]

    def test_exact_drain_and_tampered_logs(self):
        # No change output is the exact drain, not an ambiguity.
        books = replay_exit_log(self.log(), {})
        self.assertEqual((books["pool_sats"], books["escrow_outpoints"]),
                         (0, []))
        for bad in (self.log(fee=1),                 # does not conserve
                    self.log(change=1),              # change from air
                    self.log(executed_sats=999),     # not the instruction
                    self.log() + [self.log()[2]]):   # executed twice
            with self.assertRaises(WiringRefused):
                replay_exit_log(bad, {})


if __name__ == "__main__":
    unittest.main()

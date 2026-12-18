"""Multi-coin escrow payout: the pool's aggregate promise, payable.

Before this slice (measured 2026-12-18, MULTICOIN_PAYOUT_DECISION.md)
change re-booking was one confirmed coin alone, while the pool's
aggregate pro-rata could instruct more than any coin held: two
1,000,000-satoshi coins, a 1,498,500-satoshi instruction beside a
99,900 one, the guards' honest two-coin payout confirmed six deep --
and no record could book it, the one-coin shape refused the second
input and every later burn died on a spent outpoint, 401,600
un-instructed satoshis stranded behind coins that were visibly
there.  Measuring that also measured a neighbour: a fee inside the
pinned cap but paid out of another holder's outstanding instruction
booked whole (1,000 satoshis against 400 un-claimed, the pool driven
to -600, 99,700 owed against 99,100 coins) and the store then
refused its own replay on load.

The case closed here is the well-defined one, not a pretend general
one: version 2 names the exact set of two or more pooled coins, the
transaction spends exactly those, whole, in outpoint order, outputs
are exactly the outstanding instructions it executes (nullifier,
holder-signed destination and satoshis from the books, in nullifier
order) plus at most one change output committed to the exact set,
and the fee keeps the one-coin cap and may only come from satoshis
no instruction has claimed.  Expected satoshis are stated from the
design's arithmetic or re-derived from the raw transaction and exact
``Fraction`` shares, never read back from the producer's formula.
Verified worlds are deep-copied per case, as in the one-coin tests:
a hostile confirmed spend needs its own chain.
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
                          escrow_change_commitment,
                          escrow_multicoin_change_commitment,
                          payout_commitment, replay_exit_log)
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import STEP  # noqa: E402


def _inputs(*outpoints):
    return [(o.rsplit(":", 1)[0], int(o.rsplit(":", 1)[1]))
            for o in outpoints]


class PayoutWorld(unittest.TestCase):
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

    def payout_out(self, q, sats=None, dest=None):
        return {"sats": q["sats"] if sats is None else sats,
                "script": PAYOUT_SCRIPT,
                "commitment": payout_commitment(
                    q["nullifier"], dest or q["destination"])}

    def change_out(self, parents, sats, commitment=None):
        return {"sats": sats, "script": ESCROW_SCRIPT,
                "commitment": commitment or (
                    escrow_change_commitment(parents[0])
                    if len(parents) == 1 else
                    escrow_multicoin_change_commitment(parents))}

    def rebook(self, w, tx, parents=None, record=None, mempool=()):
        parents = self.coins if parents is None else parents
        if record is None:
            record = {"version": 1, "kind": "escrow_change",
                      "seq": w.system.next_seq,
                      "parent_outpoint": parents[0]} \
                if len(parents) == 1 else \
                {"version": 2, "kind": "escrow_change",
                 "seq": w.system.next_seq,
                 "parent_outpoints": list(parents)}
        return w.system.rebook_escrow_change(
            record, w.l1.blocks,
            w.l1.proof_for(item_id(tx)) if tx else None,
            mempool=mempool)

    def tx(self, parents, instructions, fee, total, change=True):
        qs = sorted(instructions, key=lambda q: q["nullifier"])
        outputs = [self.payout_out(q) for q in qs]
        if change:
            outputs.append(self.change_out(
                parents, total - sum(q["sats"] for q in qs) - fee))
        return encode_tx("spend", _inputs(*parents), outputs)

    def refused_whole(self, w, tx, pool, name="", **kw):
        seq = w.system.next_seq
        with self.assertRaises(WiringRefused, msg=name):
            self.rebook(w, tx, **kw)
        state = w.system.exit_state()
        self.assertEqual(state["pool_sats"], pool, name)
        self.assertEqual(w.system.next_seq, seq, name)
        return state


class MultiWorld(PayoutWorld):
    @classmethod
    def setUpClass(cls):
        cls.base = ExitWorld()
        cls.base.mint(vault=1, seq=1)
        cls.base.mint(vault=2, seq=2)
        _, r1, tx1 = cls.base.settle(vault=1)
        _, r2, _ = cls.base.settle(vault=2)
        cls.coins = sorted([r1["outpoint"], r2["outpoint"]])
        cls.hp_leg = f"{item_id(tx1)}:1"
        cls.big = cls.base.burn([{"cents": 150_000}])["payouts"][0]
        cls.small = cls.base.burn([{"cents": 10_000}])["payouts"][0]
        assert (cls.big["sats"], cls.small["sats"]) == (1_498_500, 99_900)
        assert cls.base.system.exit_state()["pool_sats"] == 401_600

    def honest_tx(self, fee=500):
        return self.tx(self.coins, [self.big, self.small], fee, 2_000_000)


class HonestPathTests(MultiWorld):
    def test_payout_larger_than_any_coin_rebooks_and_pool_lives(self):
        w = self.world()
        # The measured defect first: the instruction exceeds every
        # single coin, the honest two-coin spend is confirmed, no
        # one-coin record can book it and the pool is dead.
        self.assertGreater(self.big["sats"], 1_000_000)
        tx = self.honest_tx()
        self.confirm(w, tx)
        self.refused_whole(w, tx, 401_600, "one-coin shape",
                           parents=[self.coins[0]])
        with self.assertRaises(WiringRefused):
            w.burn([{"cents": 10_000}])
        out = self.rebook(w, tx)
        # Independent oracle: the raw transaction alone.
        raw = decode_tx(tx)
        self.assertEqual([f"{t}:{v}" for t, v in raw["inputs"]],
                         self.coins)
        self.assertEqual(sum(o["sats"] for o in raw["outputs"])
                         + out["fee_sats"], 2_000_000)
        self.assertEqual(out["parents"],
                         [{"outpoint": o, "sats": 1_000_000}
                          for o in self.coins])
        self.assertEqual([q["sats"] for q in out["executed"]],
                         [q["sats"] for q in sorted(
                             [self.big, self.small],
                             key=lambda q: q["nullifier"])])
        self.assertEqual((out["change_sats"], out["fee_sats"]),
                         (401_100, 500))
        state = w.system.exit_state()
        # Payouts left the books when instructed; only the fee is new.
        self.assertEqual(state["pool_sats"], 401_600 - 500)
        self.assertEqual(state["pool_claim_cents"], 40_160)
        self.assertEqual(state["escrow_outpoints"],
                         [f"{item_id(tx)}:2"])
        derived = replay_exit_log(state["log"], state["locks"])
        self.assertEqual(derived, {k: state[k] for k in derived})
        # The consolidated change is an ordinary pooled coin: a later
        # burn pays its exact floored share and re-books one-coin.
        paid = w.burn([{"cents": 10_000}])
        expected = int(Fraction(401_100 * 9_990, 40_160))
        self.assertEqual(paid["payouts"][0]["sats"], expected)
        parent = [f"{item_id(tx)}:2"]
        tx2 = self.tx(parent, paid["payouts"], 212, 401_100)
        self.confirm(w, tx2)
        out2 = self.rebook(w, tx2, parents=parent)
        self.assertEqual(out2["change_sats"], 401_100 - expected - 212)
        self.assertEqual(w.system.exit_state()["pool_sats"],
                         out2["change_sats"])
        # Replay of the two-coin execution: the parents are nullifiers.
        with self.assertRaises(WiringRefused):
            self.rebook(w, tx)

    def test_live_tip_confirmations_and_mempool_still_gate(self):
        w = self.world()
        tx = self.honest_tx()
        self.confirm(w, tx, blocks=1)          # one confirmation
        self.refused_whole(w, tx, 401_600, "shallow")
        for _ in range(5):
            w.l1.add_block(timestamp=w.l1.blocks[-1]["header"]
                           ["timestamp"] + STEP)
        # A tip thirty days behind the operator's clock books nothing,
        # however exact the transaction riding it is.
        w.now = w.l1.blocks[-1]["header"]["timestamp"] + 30 * 86_400
        self.refused_whole(w, tx, 401_600, "stale tip")
        w.now = None
        # The change itself leaving in the operator's mempool refuses
        # whole and consumes nothing; a clear snapshot applies.
        leaving = encode_tx("spend", _inputs(f"{item_id(tx)}:2"),
                            [{"sats": 401_100, "script": "elsewhere",
                              "commitment": None}])
        self.refused_whole(w, tx, 401_600, "change leaving",
                           mempool=[leaving])
        self.assertEqual(self.rebook(w, tx)["change_sats"], 401_100)


class HostileTests(MultiWorld):
    def test_theft_and_every_output_neighbour_book_nothing(self):
        big, small, coins = self.big, self.small, self.coins
        qs = sorted([big, small], key=lambda q: q["nullifier"])
        paid = [self.payout_out(q) for q in qs]
        foreign = {"sats": 401_100, "script": "elsewhere",
                   "commitment": None}
        cases = {
            "foreign output": paid + [foreign],
            "whole coins stolen": [{"sats": 1_999_500,
                                    "script": "elsewhere",
                                    "commitment": None}],
            # Change of one coin, or of a set with a stranger inside,
            # is not this set's change.
            "subset change": paid + [self.change_out(
                coins, 401_100,
                commitment=escrow_change_commitment(coins[0]))],
            "foreign set change": paid + [self.change_out(
                coins, 401_100,
                commitment=escrow_multicoin_change_commitment(
                    coins + ["ab" * 32 + ":0"]))],
            "two changes": paid + [self.change_out(coins, 200_000),
                                   self.change_out(coins, 201_100)],
            "change not last": [self.change_out(coins, 401_100)] + paid,
            # One satoshi moved, redirected, invented, duplicated,
            # out of nullifier order.
            "satoshi short": [self.payout_out(
                big, sats=big["sats"] - 1), self.payout_out(small),
                self.change_out(coins, 401_101)]
                if qs[0] is big else
                [self.payout_out(small), self.payout_out(
                    big, sats=big["sats"] - 1),
                 self.change_out(coins, 401_101)],
            "redirected": [self.payout_out(qs[0], dest="thief"),
                           self.payout_out(qs[1]),
                           self.change_out(coins, 401_100)],
            "invented": [{"sats": 99_900, "script": PAYOUT_SCRIPT,
                          "commitment": payout_commitment(
                              "cd" * 32 + ":0", "l1-a")},
                         self.change_out(coins, 1_899_600)],
            "duplicated": [self.payout_out(small)] * 2
                + [self.change_out(coins, 1_799_700)],
            "out of order": [self.payout_out(q) for q in qs[::-1]]
                + [self.change_out(coins, 401_100)],
            # Pays nobody; a fee one satoshi over the cap, which two
            # inputs do not raise by one satoshi.
            "consolidation": [self.change_out(coins, 1_999_500)],
            "fee over cap": paid + [self.change_out(coins, 400_599)],
        }
        for name, outputs in cases.items():
            w = self.world()
            tx = encode_tx("spend", _inputs(*coins), outputs)
            self.confirm(w, tx)
            state = self.refused_whole(w, tx, 401_600, name)
            self.assertEqual(state["escrow_outpoints"], coins, name)

    def test_foreign_absent_and_unordered_inputs_book_nothing(self):
        coins = self.coins
        outputs = decode_tx(self.honest_tx())["outputs"]
        txs = {
            # The hedge provider's own leg beside the escrow coins.
            "foreign input": encode_tx(
                "spend", _inputs(*(coins + [self.hp_leg])), outputs),
            # One named coin absent from the transaction.
            "named and absent": self.tx(
                [coins[0]], [self.small], 500, 1_000_000),
            # The right coins, spent out of outpoint order.
            "inputs unordered": encode_tx(
                "spend", _inputs(*coins[::-1]), outputs),
        }
        for name, tx in txs.items():
            w = self.world()
            self.confirm(w, tx)
            state = self.refused_whole(w, tx, 401_600, name)
            self.assertEqual(state["escrow_outpoints"], coins, name)
        # Record shapes refuse before any chain is read: one coin in
        # the set shape, a repeat, an unordered or unbounded set, a
        # version nobody defined, and a set with a stranger inside.
        w = self.world()
        shapes = [[coins[0]], [coins[0], coins[0]], coins[::-1],
                  [f"{i:064x}:0" for i in range(65)],
                  sorted(coins + ["ab" * 32 + ":0"])]
        for parents in shapes:
            self.refused_whole(w, None, 401_600, str(parents)[:40],
                               parents=parents if len(parents) > 1
                               else None,
                               record={"version": 2,
                                       "kind": "escrow_change",
                                       "seq": w.system.next_seq,
                                       "parent_outpoints": parents})
        self.refused_whole(
            w, None, 401_600, "version 3",
            record={"version": 3, "kind": "escrow_change",
                    "seq": w.system.next_seq,
                    "parent_outpoints": coins})


class FeeWorld(PayoutWorld):
    """190,000 + 10,000 coins; 99,900 and 99,700 instructed, 400 free."""

    @classmethod
    def setUpClass(cls):
        cls.base = ExitWorld()
        cls.base.mint(vault=1, seq=1)
        cls.base.mint(vault=2, seq=2)
        _, r1, _ = cls.base.settle(vault=1, sats=190_000)
        _, r2, _ = cls.base.settle(vault=2, sats=10_000)
        cls.big_coin = r1["outpoint"]
        cls.coins = sorted([r1["outpoint"], r2["outpoint"]])
        cls.first = cls.base.burn([{"cents": 100_000}])["payouts"][0]
        cls.second = cls.base.burn([{"cents": 99_800}])["payouts"][0]
        assert (cls.first["sats"], cls.second["sats"]) == (99_900, 99_700)
        assert cls.base.system.exit_state()["pool_sats"] == 400

    def test_fee_never_shorts_another_instruction(self):
        # The measured defect, one coin and the set alike: a fee of
        # 1,000 is inside the cap and 600 of it is the second
        # holder's money.  Before this slice the one-coin shape
        # booked it, drove the pool to -600 and bricked the store.
        for parents, total in (([self.big_coin], 190_000),
                               (self.coins, 200_000)):
            w = self.world()
            tx = self.tx(parents, [self.first], 1_000, total)
            self.confirm(w, tx)
            self.refused_whole(w, tx, 400, "fee from another holder",
                               parents=parents)
        # A fee of exactly the un-claimed 400 is honest: the change
        # is the second instruction to the satoshi, the pool ends at
        # zero un-instructed, and that instruction still executes
        # whole at a zero fee -- delay or an external fee, never a
        # shorting.
        w = self.world()
        tx = self.tx(self.coins, [self.first], 400, 200_000)
        self.confirm(w, tx)
        out = self.rebook(w, tx)
        self.assertEqual(out["change_sats"], self.second["sats"])
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        parent = [out["change_outpoint"]]
        tx2 = self.tx(parent, [self.second], 0, 99_700, change=False)
        self.confirm(w, tx2)
        self.assertIsNone(self.rebook(w, tx2, parents=parent)
                          ["change_outpoint"])
        self.assertEqual(w.system.exit_state()["escrow_outpoints"], [])

    def test_exact_drain_of_two_coins_is_not_an_ambiguity(self):
        w = self.world()
        tx = self.tx(self.coins, [self.first, self.second], 400,
                     200_000, change=False)
        self.confirm(w, tx)
        out = self.rebook(w, tx)
        self.assertEqual((out["change_sats"], out["change_outpoint"],
                          out["fee_sats"]), (0, None, 400))
        state = w.system.exit_state()
        self.assertEqual((state["pool_sats"],
                          state["escrow_outpoints"]), (0, []))
        derived = replay_exit_log(state["log"], state["locks"])
        self.assertEqual(derived, {k: state[k] for k in derived})


class ReplayTests(unittest.TestCase):
    def log(self, parents=None, fee=100, change=700, executed=None,
            extra=None, change_outpoint="c:1"):
        entry = {"seq": 4, "kind": "escrow_change",
                 "parents": parents if parents is not None else
                 [{"outpoint": "a:0", "sats": 1_000},
                  {"outpoint": "b:0", "sats": 500}],
                 "executed": executed or
                 [{"nullifier": "n1:0", "destination": "d",
                   "sats": 700}],
                 "change_outpoint": change_outpoint if change else None,
                 "change_sats": change, "fee_sats": fee}
        entry.update(extra or {})
        def payout(n, a):
            return {"nullifier": n, "account": a, "nonce": 0,
                    "cents": 700, "fee_cents": 0, "net_cents": 700,
                    "sats": 700, "destination": "d"}
        return [
            {"seq": 1, "kind": "escrow", "vault_id": "v1",
             "outpoint": "a:0", "sats": 1_000, "obligation_cents": 1_000},
            {"seq": 2, "kind": "escrow", "vault_id": "v2",
             "outpoint": "b:0", "sats": 500, "obligation_cents": 500},
            {"seq": 3, "kind": "burn",
             "payouts": [payout("n1:0", "n1"), payout("n2:0", "n2")]},
            entry]

    def test_set_reproves_on_every_load_and_tampering_refuses(self):
        books = replay_exit_log(self.log(), {})
        self.assertEqual((books["pool_sats"], books["escrow_outpoints"]),
                         (0, ["c:1"]))
        a = {"outpoint": "a:0", "sats": 1_000}
        b = {"outpoint": "b:0", "sats": 500}
        bad = [
            self.log(parents=[{**a, "sats": 1_001}, b]),  # typed coin
            self.log(parents=[b, a]),                     # unordered
            self.log(parents=[a, a]),                     # one coin twice
            self.log(parents=[a]),                        # set of one
            self.log(parents=[a, {"outpoint": "x:0", "sats": 500}]),
            self.log(extra={"parent_outpoint": "a:0",
                            "parent_sats": 1_000}),       # both shapes
            self.log(fee=101, change=699),  # conserves, shorts n2 by 1
            self.log(change=701),                         # change from air
            self.log(change_outpoint="a:0"),              # a spent coin
            self.log(executed=[{"nullifier": "n1:0",
                                "destination": "d", "sats": 699}]),
            self.log() + [self.log()[3]],                 # executed twice
        ]
        for log in bad:
            with self.assertRaises(WiringRefused):
                replay_exit_log(log, {})


if __name__ == "__main__":
    unittest.main()

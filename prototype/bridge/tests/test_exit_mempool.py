"""The exit mempool gate: a fresh tip is not an unspent escrow.

Before this slice (measured 2026-12-18, EXIT_MEMPOOL_DECISION.md)
the exits read confirmed absence only and could not even be handed
a snapshot -- no exit method took one.  With the tip age zero and a
raw spend of the escrow sitting unconfirmed in the operator's
mempool, a burn destroyed 10,000 cents for a 99,900-satoshi
instruction the next block unbacked, escrow booking pooled
1,000,000 phantom satoshis against 100,000 claim cents, a no-cancel
exit lock locked 10,000 cents behind coins already leaving, a
forced exit paid 99,900 satoshis and marked the lock paid, and a
compelled redeem destroyed 50,000 cents, paid 499,500 satoshis and
pooled 500,500 phantom ones.

The gate is the birth gate's raw evidence pattern at the exits' one
``_canonical`` choke point: the operator's snapshot, raw
transactions parsed by the producer, any spend of a pooled escrow
-- or of the escrow a record is about to book -- refusing whole.
These tests pin both halves: a leaving escrow refuses and consumes
nothing, and nothing else is trapped -- the same record applies the
moment the snapshot clears, an unrelated transaction or a spend of
the hedge-provider leg blocks nobody, and roster rotation, which
rests on no coin, is never held hostage by a guard spend.  Expected
satoshis are stated from the design's arithmetic (1,000,000 sats
per 100,000 claim cents, the 10 bps fee), never read back.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chains import L1Chain, encode_tx, item_id  # noqa: E402
import engine_wiring  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_live_redeem import LiveWorld  # noqa: E402
from test_engine_rotation import RotationWorld  # noqa: E402
from test_engine_wiring import MINT, STEP, USER  # noqa: E402


def raw_spend(*outpoints, sats=1_000_000):
    """One raw unconfirmed transaction, as a node's mempool holds it."""
    inputs = [(o.rsplit(":", 1)[0], int(o.rsplit(":", 1)[1]))
              for o in outpoints]
    return encode_tx("spend", inputs,
                     [{"sats": sats, "script": "elsewhere",
                       "commitment": None}])


def balance(w):
    return w.system.satd_balance(w.system.account_for(USER))


class BurnMempoolTests(unittest.TestCase):
    def test_leaving_escrow_refuses_then_the_same_record_pays(self):
        w = ExitWorld()
        out, record, _ = w.minted_and_settled()
        escrow = record["outpoint"]
        before, seq = balance(w), w.system.next_seq
        burn = {"version": 1, "kind": "burn", "seq": seq,
                "claims": [w.claim("burn", seq, cents=10_000)]}
        unrelated = "ab" * 32 + ":0"
        hostile = (
            [raw_spend(escrow)],                       # the plain spend
            [raw_spend(unrelated, escrow)],            # hidden in inputs
            [raw_spend(escrow, sats=999_000),
             raw_spend(escrow, sats=998_000)],         # two replacements
            ["clear"], [escrow],                       # opaque claims
            [b"not a transaction"],                    # unparseable bytes
            "clear", {"spent": []},                    # not a sequence
            [b"x"] * (engine_wiring.MAX_MEMPOOL_TXS + 1),   # unbounded
        )
        for snapshot in hostile:
            with self.assertRaises(WiringRefused, msg=repr(snapshot)[:60]):
                w.system.burn(burn, w.l1.blocks, mempool=snapshot)
            # Nothing consumed, every time: the SATD the unguarded
            # burn destroyed is still the holder's.
            self.assertEqual(balance(w), before)
            self.assertEqual(w.system.next_seq, seq)
            self.assertEqual(w.system.exit_state()["nonces"], {})
            self.assertEqual(w.system.exit_state()["pool_sats"], 1_000_000)
        # The spend dropped; an unrelated transaction is still in
        # the snapshot and blocks nobody.  Same record, exact payout:
        # 10,000 cents less the 10-cent fee at 1,000,000 sats per
        # 100,000 claim cents is 99,900 satoshis.
        paid = w.system.burn(burn, w.l1.blocks,
                             mempool=[raw_spend(unrelated, sats=5_000)])
        self.assertEqual(paid["payouts"][0]["sats"], 99_900)
        self.assertEqual(paid["live_tip"]["mempool_txs_checked"], 1)
        self.assertEqual(paid["live_tip"]["tip_age_seconds"], 0)
        # Persisted in the exit log, not just returned.
        self.assertEqual(w.system.exit_state()["log"][-1]["live_tip"],
                         paid["live_tip"])


class SettlementMempoolTests(unittest.TestCase):
    def test_booking_a_leaving_escrow_refused_the_hp_leg_is_not_ours(self):
        w = ExitWorld()
        w.mint()
        record, tx = w.prepare_escrow()
        proof = w.l1.proof_for(item_id(tx))
        with self.assertRaises(WiringRefused) as caught:
            w.system.fund_escrow(record, w.l1.blocks, proof,
                                 mempool=[raw_spend(record["outpoint"])])
        self.assertIn("settlement escrow", str(caught.exception))
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        self.assertEqual(w.system.exit_state()["settled_vaults"], [])
        self.assertEqual(w.system.next_seq, record["seq"])
        # The hedge provider moving its own leg (output 1) is not the
        # holders' coins leaving: the same booking goes whole.
        hp_leg = f"{item_id(tx)}:1"
        out = w.system.fund_escrow(record, w.l1.blocks, proof,
                                   mempool=[raw_spend(hp_leg, sats=7_000)])
        self.assertEqual(out["sats"], 1_000_000)
        self.assertEqual(out["obligation_cents"], MINT)
        self.assertEqual(out["live_tip"]["mempool_txs_checked"], 1)

    def test_compelled_redeem_against_a_leaving_escrow_refused(self):
        w = LiveWorld()
        w.mint(vault=1, seq=1)
        x, tx = w.prepare_settlement(vault=1)
        seq, before = w.system.next_seq, balance(w)
        record = {"version": 2, "kind": "live_redeem", "seq": seq,
                  "claim": w.claim("live_redeem", seq, cents=50_000),
                  "settlements": [x]}
        proof = w.l1.proof_for(item_id(tx))
        with self.assertRaises(WiringRefused) as caught:
            w.system.redeem_live(record, w.l1.blocks, [proof],
                                 mempool=[raw_spend(x["outpoint"])])
        self.assertIn("compelled escrow", str(caught.exception))
        # No vault settled in the books, no phantom pool, no burn.
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        self.assertEqual(w.system.exit_state()["settled_vaults"], [])
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.next_seq, seq)
        out = w.system.redeem_live(record, w.l1.blocks, [proof])
        self.assertEqual(out["payouts"][0]["sats"], 499_500)
        self.assertEqual(out["pool_sats_remaining"], 500_500)
        self.assertEqual(out["live_tip"]["mempool_txs_checked"], 0)


class ForcedExitMempoolTests(unittest.TestCase):
    def test_lock_never_locks_behind_leaving_coins_then_the_truth(self):
        # The worst measured case again: a lock has no cancel.  The
        # mempool refusal keeps the SATD the holder's, and when the
        # spend confirms instead of dropping, the confirmed check
        # refuses on the truth -- still without locking a cent.
        w = ExitWorld()
        out, record, _ = w.minted_and_settled()
        spend = raw_spend(record["outpoint"])
        before, seq = balance(w), w.system.next_seq
        tip = w.l1.blocks[-1]["header"]
        body = w.claim("exit_lock", seq, cents=10_000,
                       l1_tip_height=tip["height"],
                       l1_tip_hash=L1Chain.header_hash(tip))
        lock = {"version": 1, "kind": "exit_lock", "seq": seq, **body}
        with self.assertRaises(WiringRefused) as caught:
            w.system.lock_exit(lock, w.l1.blocks, mempool=[spend])
        self.assertIn("pooled escrow", str(caught.exception))
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.exit_state()["locks"], {})
        self.assertEqual(w.system.exit_state()["reserved_cents"], 0)
        self.assertEqual(w.system.next_seq, seq)
        w.l1.add_block([spend],
                       timestamp=tip["timestamp"] + STEP)
        with self.assertRaises(WiringRefused) as caught:
            w.system.lock_exit(lock, w.l1.blocks)
        self.assertIn("no longer unspent", str(caught.exception))
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.next_seq, seq)

    def test_forced_exit_delayed_by_the_mempool_never_forfeited(self):
        w = ExitWorld()
        out, record, _ = w.minted_and_settled()
        lock, _ = w.lock_exit(cents=10_000)
        anchor, request = w.anchor_and_request(lock["lock_id"])
        w.l1.mine(1_008)
        seq = w.system.next_seq
        execute = {"version": 1, "kind": "forced_exit", "seq": seq,
                   "lock_id": lock["lock_id"]}
        proofs = (w.l1.proof_for(item_id(anchor)),
                  w.l1.proof_for(item_id(request)))
        with self.assertRaises(WiringRefused):
            w.system.execute_forced_exit(
                execute, w.l1.blocks, *proofs,
                mempool=[raw_spend(record["outpoint"])])
        state = w.system.exit_state()
        self.assertEqual(state["locks"][lock["lock_id"]]["state"],
                         "locked")
        self.assertEqual(state["reserved_cents"], 10_000)
        self.assertEqual(w.system.next_seq, seq)
        # The window is a minimum with no maximum and the snapshot
        # cleared: the same record pays exactly the burn payout.
        paid = w.system.execute_forced_exit(execute, w.l1.blocks,
                                            *proofs)
        self.assertEqual(paid["payout"]["sats"], 99_900)
        self.assertGreaterEqual(paid["waited_blocks"], 1_008)


class RotationMempoolTests(unittest.TestCase):
    def test_a_guard_spend_cannot_hold_rotation_hostage(self):
        # Rotation rests on no coin, only on the live tip height, so
        # it takes no snapshot on purpose: gating it on the escrow's
        # mempool would let whoever spends the escrow also run out a
        # cancellation timelock.  The burn against the leaving
        # escrow refuses; the announcement beside it goes whole.
        w = RotationWorld()
        out, record, _ = w.minted_and_settled()
        seq = w.system.next_seq
        burn = {"version": 1, "kind": "burn", "seq": seq,
                "claims": [w.claim("burn", seq, cents=10_000)]}
        with self.assertRaises(WiringRefused):
            w.system.burn(burn, w.l1.blocks,
                          mempool=[raw_spend(record["outpoint"])])
        certificate = w.certificate()
        announced = w.system.announce_rotation(certificate, w.l1.blocks)
        self.assertEqual(announced["effective_block"],
                         certificate["effective_block"])
        # And the pool it did not touch is still exactly the pool.
        self.assertEqual(w.system.exit_state()["pool_sats"], 1_000_000)


if __name__ == "__main__":
    unittest.main()

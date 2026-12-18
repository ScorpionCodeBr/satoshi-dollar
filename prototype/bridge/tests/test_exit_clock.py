"""The exit wall-clock gate: absences must be current, rights never expire.

Before this slice (measured 2026-12-18, EXIT_CLOCK_DECISION.md) the
operator's clock was never read on the exit side.  With the clock 30
days past the tip and the escrow already spent in blocks the operator
had not seen, every exit acted on the stale absence anyway: a burn
destroyed 10,000 cents for a 99,900-satoshi instruction against
coins that were not there, escrow booking pooled 1,000,000 phantom
satoshis against 100,000 claim cents, an exit lock locked 10,000
cents with no cancel behind the spent escrow, a forced exit paid
99,900 satoshis and marked the lock paid, and a compelled redeem
paid 499,500 satoshis and pooled 500,500 phantom ones.  A clock 30
days BEHIND the tip paid too, and so did a clock returning the
string "live".

The gate is the birth policy at the one ``_canonical`` choke point:
tip at most 7,200 seconds old or future against the pinned operator
clock.  These tests pin both halves of the decision -- stale refuses
whole and consumes nothing, and nothing crystallised expires: an old
settlement still books under a fresh tip, a forced exit long past its
window still executes, and the honest record after every refusal is
the proof no sequence, nonce, nullifier or balance burned.  Expected
times and satoshis are stated from the chain the test built and the
design's arithmetic, never read back from the gate.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chains import encode_tx, item_id  # noqa: E402
from engine_exits import WiredExitsEngine  # noqa: E402
import engine_wiring  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_live_redeem import LiveWorld  # noqa: E402
from test_engine_rotation import RotationWorld  # noqa: E402
from test_engine_wiring import MINT, STEP, USER  # noqa: E402

WINDOW = 7_200          # the published tip policy, births and exits
STALE = 30 * 86_400     # the measured defect's clock skew


def tip_ts(blocks):
    return blocks[-1]["header"]["timestamp"]


def spend(chain, outpoint, sats):
    """The real chain moves on without the operator: escrow leaves."""
    txid, vout = outpoint.rsplit(":", 1)
    tx = encode_tx("spend", [(txid, int(vout))],
                   [{"sats": sats, "script": "elsewhere",
                     "commitment": None}])
    chain.add_block([tx], timestamp=tip_ts(chain.blocks) + STEP)
    return tx


def balance(w):
    return w.system.satd_balance(w.system.account_for(USER))


class PolicyTests(unittest.TestCase):
    def test_one_policy_for_births_and_exits(self):
        # The constants are the birth gate's own, not a second pair a
        # later edit could drift apart.
        self.assertEqual(engine_wiring.MAX_TIP_AGE_SECONDS, WINDOW)
        self.assertEqual(engine_wiring.MAX_TIP_FUTURE_SECONDS, WINDOW)


class BurnClockTests(unittest.TestCase):
    def test_stale_burn_refused_then_the_truth_refuses_without_burning(self):
        w = ExitWorld()
        out, record, _ = w.minted_and_settled()
        snapshot = copy.deepcopy(w.l1.blocks)
        spend(w.l1, record["outpoint"], out["sats"])   # withheld spend
        before, seq = balance(w), w.system.next_seq
        claim = w.claim("burn", seq, cents=10_000)
        burn = {"version": 1, "kind": "burn", "seq": seq,
                "claims": [claim]}
        w.now = tip_ts(snapshot) + STALE
        with self.assertRaises(WiringRefused) as caught:
            w.system.burn(burn, snapshot)
        self.assertIn(f"{STALE} seconds old", str(caught.exception))
        # Nothing consumed: the SATD the stale burn would have
        # destroyed is still the holder's, nonce and sequence intact.
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.next_seq, seq)
        self.assertEqual(w.system.exit_state()["nonces"], {})
        # The node syncs and the absence is gone: refused on the
        # truth now, still without burning a cent.
        w.now = None
        with self.assertRaises(WiringRefused) as caught:
            w.system.burn(burn, w.l1.blocks)
        self.assertIn("no longer unspent", str(caught.exception))
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.next_seq, seq)

    def test_boundary_future_and_a_clock_that_says_live(self):
        w = ExitWorld()
        w.minted_and_settled()
        tip, seq = tip_ts(w.l1.blocks), w.system.next_seq
        burn = {"version": 1, "kind": "burn", "seq": seq,
                "claims": [w.claim("burn", seq, cents=10_000)]}
        for broken in (tip + WINDOW + 1, tip - WINDOW - 1, "live", True):
            w.now = broken
            with self.assertRaises(WiringRefused, msg=repr(broken)):
                w.system.burn(burn, w.l1.blocks)
            self.assertEqual(w.system.next_seq, seq)
        w.now = tip + WINDOW                 # the boundary itself
        out = w.system.burn(burn, w.l1.blocks)
        # 10,000 cents less the 10-cent fee, at 1,000,000 sats per
        # 100,000 claim cents: 99,900 satoshis, stated, not read back.
        self.assertEqual(out["payouts"][0]["sats"], 99_900)
        self.assertEqual(out["live_tip"]["observed_at"], tip + WINDOW)
        self.assertEqual(out["live_tip"]["tip_timestamp"], tip)
        self.assertEqual(out["live_tip"]["tip_age_seconds"], WINDOW)
        # Persisted in the exit log, not just returned.
        self.assertEqual(w.system.exit_state()["log"][-1]["live_tip"],
                         out["live_tip"])

    def test_unconfigured_clock_is_the_wall_clock_not_no_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "store.json")
            w = ExitWorld(path=path)
            w.minted_and_settled()
            bare = WiredExitsEngine(path=path, **w.cfg)   # no clock
            seq = bare.next_seq
            burn = {"version": 1, "kind": "burn", "seq": seq,
                    "claims": [w.claim("burn", seq, cents=10_000)]}
            with self.assertRaises(WiringRefused) as caught:
                bare.burn(burn, w.l1.blocks)
            self.assertIn("seconds old", str(caught.exception))
            self.assertEqual(bare.next_seq, seq)


class SettlementClockTests(unittest.TestCase):
    def test_stale_tip_refuses_but_an_old_settlement_still_books(self):
        # The liveness half: freshness binds the TIP, never the
        # settlement.  Two hundred blocks after it happened, the
        # booking is refused only while the operator is behind, and
        # books whole the moment the tip is current -- a crystallised
        # settlement does not expire.
        w = ExitWorld()
        w.mint()
        record, tx = w.prepare_escrow()
        w.l1.mine(200)
        w.now = tip_ts(w.l1.blocks) + WINDOW + 1
        with self.assertRaises(WiringRefused):
            w.system.fund_escrow(record, w.l1.blocks,
                                 w.l1.proof_for(item_id(tx)))
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        self.assertEqual(w.system.next_seq, record["seq"])
        w.now = None
        out = w.system.fund_escrow(record, w.l1.blocks,
                                   w.l1.proof_for(item_id(tx)))
        self.assertEqual(out["obligation_cents"], MINT)
        self.assertEqual(out["sats"], 1_000_000)
        self.assertEqual(out["live_tip"]["tip_age_seconds"], 0)

    def test_compelled_redeem_stale_refused_then_pays_exactly(self):
        w = LiveWorld()
        w.mint(vault=1, seq=1)
        x, tx = w.prepare_settlement(vault=1)
        seq, before = w.system.next_seq, balance(w)
        record = {"version": 2, "kind": "live_redeem", "seq": seq,
                  "claim": w.claim("live_redeem", seq, cents=50_000),
                  "settlements": [x]}
        proof = w.l1.proof_for(item_id(tx))
        w.now = tip_ts(w.l1.blocks) + STALE
        with self.assertRaises(WiringRefused):
            w.system.redeem_live(record, w.l1.blocks, [proof])
        # No vault settled in the books, no phantom pool, no burn.
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        self.assertEqual(w.system.exit_state()["settled_vaults"], [])
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.next_seq, seq)
        w.now = None
        out = w.system.redeem_live(record, w.l1.blocks, [proof])
        self.assertEqual(out["payouts"][0]["sats"], 499_500)
        self.assertEqual(out["pool_sats_remaining"], 500_500)
        self.assertEqual(out["live_tip"]["tip_age_seconds"], 0)


class ForcedExitClockTests(unittest.TestCase):
    def test_lock_never_locks_behind_a_stale_tip(self):
        # The worst measured case: a lock has no cancel, so locking
        # against an absence nobody checked is the one trap the exit
        # side could build itself.  Refused whole; fresh, it locks.
        w = ExitWorld()
        w.minted_and_settled()
        before, seq = balance(w), w.system.next_seq
        w.now = tip_ts(w.l1.blocks) + STALE
        with self.assertRaises(WiringRefused):
            w.lock_exit(cents=10_000)
        self.assertEqual(balance(w), before)
        self.assertEqual(w.system.exit_state()["locks"], {})
        self.assertEqual(w.system.exit_state()["reserved_cents"], 0)
        self.assertEqual(w.system.next_seq, seq)
        w.now = None
        lock, _ = w.lock_exit(cents=10_000)
        self.assertEqual(lock["cents"], 10_000)
        self.assertEqual(lock["live_tip"]["tip_age_seconds"], 0)

    def test_forced_exit_delayed_by_staleness_never_forfeited(self):
        w = ExitWorld()
        w.minted_and_settled()
        lock, _ = w.lock_exit(cents=10_000)
        anchor, request = w.anchor_and_request(lock["lock_id"])
        # The whole window and fifty blocks more: a minimum, no
        # maximum, so a stale operator can only ever delay this.
        w.l1.mine(1_008 + 50)
        seq = w.system.next_seq
        w.now = tip_ts(w.l1.blocks) + STALE
        with self.assertRaises(WiringRefused):
            w.execute(lock["lock_id"], anchor, request)
        state = w.system.exit_state()
        self.assertEqual(state["locks"][lock["lock_id"]]["state"],
                         "locked")
        self.assertEqual(state["reserved_cents"], 10_000)
        self.assertEqual(w.system.next_seq, seq)
        w.now = None
        out = w.execute(lock["lock_id"], anchor, request)
        self.assertEqual(out["payout"]["sats"], 99_900)
        self.assertGreaterEqual(out["waited_blocks"], 1_008)
        self.assertEqual(out["live_tip"]["tip_age_seconds"], 0)


class RotationClockTests(unittest.TestCase):
    def test_announcement_timed_from_a_stale_tip_refused(self):
        # Same choke point: an effective block counted from a tip
        # thirty days behind could already be past on the real
        # chain, the cancellation window evaporated before it opened.
        w = RotationWorld()
        record = w.certificate()
        w.now = tip_ts(w.l1.blocks) + STALE
        with self.assertRaises(WiringRefused) as caught:
            w.system.announce_rotation(record, w.l1.blocks)
        self.assertIn("seconds old", str(caught.exception))
        self.assertEqual(w.system.next_seq, record["seq"])
        w.now = None
        out = w.system.announce_rotation(record, w.l1.blocks)
        self.assertEqual(out["effective_block"], record["effective_block"])


if __name__ == "__main__":
    unittest.main()

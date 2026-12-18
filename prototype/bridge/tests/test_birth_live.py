"""Live at birth: the bridge half of the funding ``require_live()`` gate.

Before this slice (measured 2026-12-18): the test world's chain,
whose tip sat 1,129 days behind the wall clock, minted 100,000
cents whole -- every freshness rule compared chain times with each
other, nothing compared them with now, ``mint``/``roll`` took no
mempool evidence at all, and a lock output already being spent in
the operator's mempool was invisible by construction.  The funding
side had closed exactly this hole for its own transaction format
(``prototype/funding/mint_wiring.py``); BIRTH_LIVE_DECISION.md states
with numbers why the bridge re-derives live on its own chain instead
of calling that tracker or accepting its certificate.

Expected times and bounds are stated here from the chain the test
built and the published 7,200-second policy, never read back from
the gate.  Every refusal must leave supply, sequence and nullifiers
exactly as they were: the honest presentation afterwards is the
proof nothing burned.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from chains import encode_tx, item_id  # noqa: E402
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
from test_engine_wiring import MINT, World, vault_id  # noqa: E402

WINDOW = 7_200      # the funding minter's published tip policy


def spend_of(outpoint, sats=1):
    txid, vout = outpoint.rsplit(":", 1)
    return encode_tx("spend", [(txid, int(vout))],
                     [{"sats": sats, "script": "elsewhere",
                       "commitment": None}])


class LiveAtBirthTests(unittest.TestCase):
    def tip(self, w):
        return w.l1.blocks[-1]["header"]["timestamp"]

    def test_stale_tip_refused_then_the_boundary_mints(self):
        w = World()
        record, tx = w.prepare()
        w.now = self.tip(w) + WINDOW + 1
        with self.assertRaises(WiringRefused) as caught:
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertIn("seconds old", str(caught.exception))
        self.assertEqual(w.system.state()["satd_supply_cents"], 0)
        self.assertEqual(w.system.next_seq, 1)
        w.now = self.tip(w) + WINDOW          # the boundary itself
        # The L1 boundary is 7,200 s; bond evidence is fresher
        # (3,600 s), so an honest presenter refreshes the tribunal
        # chain to the birth instant rather than the gate bending.
        record["tribunal_blocks"] = w.tribunal_blocks(until=w.now)
        out = w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
        live = out["live_at_birth"]
        self.assertEqual(live["observed_at"], self.tip(w) + WINDOW)
        self.assertEqual(live["tip_age_seconds"], WINDOW)
        self.assertEqual(live["confirmations"], 6)
        self.assertEqual(live["outpoint"], f"{item_id(tx)}:0")
        # Persisted in the registry, not just returned.
        self.assertEqual(
            w.system.state()["registry"][record["vault_id"]]
            ["live_at_birth"], live)

    def test_future_tip_and_a_clock_that_says_live_refused(self):
        w = World()
        record, tx = w.prepare()
        w.now = self.tip(w) - WINDOW - 1
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w.now = "live"                        # a claim, not a time
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w.now = None
        w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 2)

    def test_unconfigured_clock_is_the_wall_clock_not_no_check(self):
        w = World()
        record, tx = w.prepare()
        bare = WiredBridgeEngine(**w.cfg)     # no clock injected
        with self.assertRaises(WiringRefused) as caught:
            bare.mint(record, w.l1.blocks, w.proof(tx))
        self.assertIn("seconds old", str(caught.exception))
        self.assertEqual(bare.state()["satd_supply_cents"], 0)

    def test_mempool_spend_opaque_and_malformed_refused(self):
        w = World()
        record, tx = w.prepare()
        leaving = spend_of(record["outpoint"])
        for pool in ([leaving],               # lock output leaving
                     ["live"],                # opaque verdict
                     [{"state": "live"}],     # cached claim
                     [b"not a transaction"],  # unparseable evidence
                     "live"):                 # no sequence at all
            with self.assertRaises(WiringRefused, msg=repr(pool)[:40]):
                w.system.mint(record, w.l1.blocks, w.proof(tx),
                              mempool=pool)
            self.assertEqual(w.system.state()["satd_supply_cents"], 0)
        unrelated = spend_of("ab" * 32 + ":3")
        out = w.system.mint(record, w.l1.blocks, w.proof(tx),
                            mempool=[unrelated])
        self.assertEqual(out["live_at_birth"]["mempool_txs_checked"], 1)

    def test_reused_outpoint_refused_under_a_fresh_sequence(self):
        w = World()
        _, record, tx = w.mint()
        again = dict(record, seq=2)
        w.resign(again)
        with self.assertRaises(WiringRefused):
            w.system.mint(again, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
        self.assertEqual(w.system.next_seq, 2)

    def test_roll_gets_the_same_gate(self):
        w = World()
        w.mint(vault=1, seq=1)
        old = w.system.state()["registry"][vault_id(1)]
        roll, rtx = w.prepare(kind="roll", vault=2, old=1, seq=2,
                              spend=old["outpoint"])
        w.now = self.tip(w) + WINDOW + 1
        with self.assertRaises(WiringRefused):
            w.system.roll(roll, w.l1.blocks, w.proof(rtx))
        w.now = None
        with self.assertRaises(WiringRefused):
            w.system.roll(roll, w.l1.blocks, w.proof(rtx),
                          mempool=[spend_of(roll["outpoint"])])
        self.assertEqual(w.system.next_seq, 2)
        out = w.system.roll(roll, w.l1.blocks, w.proof(rtx))
        self.assertEqual(out["live_at_birth"]["outpoint"],
                         roll["outpoint"])
        self.assertEqual(w.system.next_seq, 3)


if __name__ == "__main__":
    unittest.main()

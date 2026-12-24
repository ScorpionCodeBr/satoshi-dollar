"""Verified tribunal bonds: the pinned number dies, the lock counts.

Adversarial first: the typed bond, the forged signature, the lock for
another shard or contract, the unburied lock, the stale tip, the bond
that walks away early, the seized bond still remembered, the fork
that un-seizes it, the price that fell, the liability trapdoor.
Prices are labelled EXAMPLE attestations, never market claims.  The
conversion and charge are re-derived with Fraction arithmetic here,
not by calling the module's own helpers.
"""
import copy
import os
import sys
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import signed_intents  # noqa: E402
import verified_bonds as vb  # noqa: E402
from stake_coverage import (  # noqa: E402
    LIABILITY_TAIL_SECONDS, CoverageRefused, StakeCoverage)

chains = vb._chains
NOW = 1_800_000_000
BTC = 10_000_000            # EXAMPLE $100,000/BTC
BOND = 200_000              # EXAMPLE $2,000 per bond asset
MINT, BUFFER, CYCLE, THRESHOLD = 100_000, 58, 7, 2
LIABILITY = NOW + CYCLE * 86_400 + LIABILITY_TAIL_SECONDS
JUDGES = ["judge-a", "judge-b", "judge-c"]
SECRETS = {j: bytes([11 + i]) * 32 for i, j in enumerate(JUDGES)}
KEYS = {j: signed_intents.account_for_secret(SECRETS[j]) for j in JUDGES}

# Independent sizing: ceil everywhere, 2C plus buffer, 1.5 margin,
# threshold share -- Fraction, no module helper.
def _ceil(fr):
    return -(-fr.numerator // fr.denominator)

EXPOSURE = _ceil(Fraction((2 * MINT + BUFFER) * 100_000_000, BTC))
CHARGE = _ceil(Fraction(_ceil(Fraction(EXPOSURE * 3, 2)), THRESHOLD))
UNITS = CHARGE * BTC // BOND          # exact: the prices divide evenly


def terms(judge, shard="shard-a", contract="tribunal-1",
          liability=NOW + 30 * 86_400, key=None):
    return {"contract_id": contract, "shard_id": shard, "judge": judge,
            "judge_key": key or KEYS[judge], "liability_until": liability}


class Builder:
    """One emulated tribunal chain, timestamps ending fresh at NOW."""

    def __init__(self):
        self.chain = vb.TribunalChain()
        self.ts = NOW - 3_000
        self.locks = {}

    def add(self, items=(), ts=None):
        self.ts = self.ts + 300 if ts is None else ts
        return self.chain.add_block(list(items), timestamp=self.ts)

    def fund(self, amounts):
        tx = chains.encode_tx(
            "coinbase", [],
            [{"sats": a, "script": "miner", "commitment": None}
             for a in amounts],
            {"height": self.chain.tip_height + 1})
        self.add([tx])
        return [(chains.item_id(tx), v) for v in range(len(amounts))]

    def lock_all(self, units=UNITS, **term_kw):
        outs = self.fund([units] * len(JUDGES))
        txs = []
        for judge, out in zip(JUDGES, outs):
            tx = self.chain.lock_bond(SECRETS[judge], [out], units,
                                      terms(judge, **term_kw))
            self.locks[judge] = (chains.item_id(tx), 0)
            txs.append(tx)
        self.add(txs)
        return self

    def bury(self, n=vb.MIN_CONFIRMATIONS):
        for _ in range(n - 1):
            self.add()
        return self

    @property
    def blocks(self):
        return copy.deepcopy(self.chain.blocks)


def gate(builder=None, **kw):
    g = vb.VerifiedStakeCoverage("tribunal-1")
    g.require()
    if builder is not None:
        g.register_verified_shard("shard-a", THRESHOLD, KEYS,
                                  builder.blocks, NOW, BTC, BOND, NOW, **kw)
    return g


def cov(now=NOW, shard="shard-a"):
    return {"shard_id": shard, "price_cents_per_btc": BTC,
            "price_attested_at": now, "attested_now": now,
            "liability_end": LIABILITY, "attestation_id": "price-1"}


def commit(g, blocks, vid="v1", bond_price=BOND, priced_at=NOW, **kw):
    return g.commit_verified(vid, MINT, BUFFER, CYCLE, cov(**kw), blocks,
                             bond_price, priced_at)


class VerifiedBondTest(unittest.TestCase):
    def test_typed_bond_dies_verified_lock_counts_exactly(self):
        # The reproduced defect, kept as the contrast: the attested
        # gate charges a vault against a number nobody locked.
        raw = StakeCoverage()
        raw.require()
        raw.register_shard("shard-a", {j: 10 ** 9 for j in JUDGES}, 2)
        self.assertEqual(raw.commit("v1", MINT, BUFFER, CYCLE,
                                    cov())["charge_sats"], CHARGE)
        g = gate()
        for door in (lambda: g.register_shard("s", {"j": 1}, 1),
                     lambda: g.top_up_bond("s", "j", 1),
                     lambda: g.withdraw_bond("s", "j", 1),
                     lambda: g.commit("v", 1, 0, 7, cov())):
            with self.assertRaises(CoverageRefused):
                door()
        b = Builder().lock_all().bury()
        g = gate(b)
        record = commit(g, b.blocks)     # equal to the bond: passes
        self.assertEqual(record["charge_sats"], CHARGE)
        seen = record["verified_bonds"]
        self.assertEqual(seen["units"], {j: UNITS for j in JUDGES})
        self.assertEqual(seen["bonds_sats"],
                         {j: int(Fraction(UNITS * BOND, BTC))
                          for j in JUDGES})
        self.assertEqual(seen["outpoints"]["judge-a"],
                         [list(b.locks["judge-a"])])
        with self.assertRaises(CoverageRefused):   # promised once
            commit(g, b.blocks, vid="v2")

    def test_empty_seat_wrong_shard_contract_and_key_count_nothing(self):
        for kw in ({"shard": "shard-b"}, {"contract": "tribunal-2"}):
            b = Builder().lock_all(**kw).bury()
            with self.assertRaisesRegex(CoverageRefused, "no verified bond"):
                gate(b)
        b = Builder()
        outs = b.fund([UNITS] * 2)
        b.add([b.chain.lock_bond(SECRETS[j], [o], UNITS, terms(j))
               for j, o in zip(JUDGES[:2], outs)])
        b.bury()
        with self.assertRaisesRegex(CoverageRefused, "judge-c"):
            gate(b)
        # Same key wearing two names is one person counted twice.
        g = gate()
        with self.assertRaisesRegex(CoverageRefused, "one key"):
            g.register_verified_shard(
                "shard-a", 2, {"x": KEYS["judge-a"], "y": KEYS["judge-a"]},
                Builder().blocks, NOW, BTC, BOND, NOW)

    def test_forged_signature_and_invented_value_invalidate_the_chain(self):
        b = Builder().lock_all().bury()
        blocks = b.blocks
        raw = bytes.fromhex(blocks[2]["items"][0])
        tx = chains.decode_tx(raw)
        tx["data"]["signature"] = "11" * 64
        forged = chains.canonical(tx)
        blocks[2]["items"][0] = forged.hex()
        # Re-mine honestly over the forgery: work cannot launder it.
        c = vb.TribunalChain()
        c.blocks = blocks[:2]
        b2 = Builder()
        b2.chain, b2.ts = c, blocks[1]["header"]["timestamp"]
        items = [bytes.fromhex(i) for i in blocks[2]["items"]]
        b2.add(items, ts=blocks[2]["header"]["timestamp"])
        b2.bury()
        with self.assertRaisesRegex(CoverageRefused, "not signed"):
            gate(b2)
        b = Builder()
        out = b.fund([UNITS])[0]
        b.add([b.chain.lock_bond(SECRETS["judge-a"], [out], UNITS + 1,
                                 terms("judge-a"))])
        b.bury()
        with self.assertRaisesRegex(CoverageRefused, "exceed inputs"):
            gate(b)

    def test_unburied_stale_future_and_stale_bond_price(self):
        b = Builder().lock_all()                 # one confirmation
        with self.assertRaisesRegex(CoverageRefused, "no verified bond"):
            gate(b)
        b.bury()
        g = gate(b)
        with self.assertRaisesRegex(CoverageRefused, "tip is"):
            commit(g, b.blocks, priced_at=NOW + 7_200,
                   now=NOW + 7_200)
        with self.assertRaisesRegex(CoverageRefused, "bond-asset price"):
            commit(g, b.blocks, priced_at=NOW - 3_601)

    def test_bond_cannot_walk_away_early_seizure_stops_births(self):
        b = Builder().lock_all().bury()
        g = gate(b)
        commit(g, b.blocks)
        spend = lambda script: chains.encode_tx(  # noqa: E731
            "spend", [b.locks["judge-a"]],
            [{"sats": UNITS, "script": script, "commitment": None}], {})
        walked = copy.deepcopy(b)
        walked.add([spend("judge-a-wallet")])
        with self.assertRaisesRegex(CoverageRefused, "theatre"):
            commit(g, walked.blocks, vid="v2")
        b.add([spend(vb.RESERVE_SCRIPT)])        # seizure is lawful
        with self.assertRaisesRegex(CoverageRefused, "below the"):
            commit(g, b.blocks, vid="v2")
        self.assertEqual(g.shards["shard-a"]["bonds"]["judge-a"], 0)

    def test_fork_cannot_unseize_and_price_fall_stops_births(self):
        b = Builder().lock_all().bury()
        g = gate(b)
        commit(g, b.blocks)
        fork = Builder()
        fork.chain = b.chain.fork_at(b.chain.tip_height)  # drops the tip
        fork.ts = fork.chain.blocks[-1]["header"]["timestamp"]
        fork.add(ts=fork.ts + 301)
        fork.add()
        with self.assertRaisesRegex(CoverageRefused, "does not descend"):
            commit(g, fork.blocks, vid="v2")
        with self.assertRaisesRegex(CoverageRefused, "below the"):
            commit(g, b.blocks, vid="v2", bond_price=BOND // 2)

    def test_short_liability_lock_does_not_cover_the_vault(self):
        b = Builder().lock_all(liability=LIABILITY - 1).bury()
        g = gate(b)                    # standing today, gone too soon
        with self.assertRaises(CoverageRefused):
            commit(g, b.blocks)

    def test_same_lock_never_answers_for_another_shard(self):
        b = Builder().lock_all().bury()
        g = gate(b)
        renamed = {j + "-2": KEYS[j] for j in JUDGES}
        with self.assertRaisesRegex(CoverageRefused, "no verified bond"):
            g.register_verified_shard("shard-b", 2, renamed, b.blocks,
                                      NOW, BTC, BOND, NOW)

    def test_mature_withdrawal_is_lawful_and_then_nothing_stands(self):
        maturity = NOW + 30 * 86_400
        b = Builder().lock_all().bury()
        g = gate(b)
        b.add([chains.encode_tx(
            "spend", [b.locks["judge-a"]],
            [{"sats": UNITS, "script": "judge-a-wallet",
              "commitment": None}], {})], ts=maturity)
        state = vb.verify_bond_state(b.blocks, "tribunal-1", "shard-a",
                                     KEYS, maturity, maturity)
        self.assertEqual(state["units"]["judge-a"], 0)
        self.assertEqual(state["units"]["judge-b"], UNITS)

    def test_state_round_trip_and_attested_gate_never_upgrades(self):
        b = Builder().lock_all().bury()
        g = gate(b)
        commit(g, b.blocks)
        again = vb.VerifiedStakeCoverage.from_dict(g.to_dict())
        self.assertEqual(again.to_dict(), g.to_dict())
        with self.assertRaises(CoverageRefused):   # fork memory survives
            commit(again, b.blocks, vid="v2")
        raw = StakeCoverage()
        raw.require()
        with self.assertRaisesRegex(CoverageRefused, "cannot be restored"):
            vb.VerifiedStakeCoverage.from_dict(raw.to_dict())

    def test_from_dict_refuses_oversized_store_by_length(self):
        # Round-41: restore started with a deep copy of the whole
        # store, so an oversized store paid the copy before any
        # refusal.  The entry count is now judged first, against the
        # same declared limit the ledger uses.
        b = Builder().lock_all().bury()
        g = gate(b)
        commit(g, b.blocks)
        data = g.to_dict()
        data["charges"] = {
            f"c{i}": {} for i in range(vb.MAX_SERIALIZED_ENTRIES + 1)}
        with self.assertRaisesRegex(CoverageRefused, "entry limit"):
            vb.VerifiedStakeCoverage.from_dict(data)
        again = vb.VerifiedStakeCoverage.from_dict(g.to_dict())
        self.assertEqual(again.to_dict(), g.to_dict())


if __name__ == "__main__":
    unittest.main()

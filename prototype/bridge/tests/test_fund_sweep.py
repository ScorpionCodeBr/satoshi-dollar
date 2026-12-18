"""The fund sweep: presigned fund coins into the reserve, exact.

Before this slice (FUND_SWEEP_DECISION.md) a compelled CET paid the
fund's fifth of the paid buffer as its own L1 output and the engine
booked a sats-paid claim -- canonical vault, 116 satoshis and 11
cents -- beside a BTC reserve of zero, a pending SATD balance of
zero and no operation anywhere that could move either: the only
sweep burned pending SATD fees, which this coin never was.

The oracle is the canonical vault stated by hand (mint 100,000
cents, entry 10,000,000, lock 2,000,580 satoshis, fund leg 116) and
the raw consolidation transaction itself -- never the producer's
derivation copied back.  A recovery's frozen unresolved accrual is
pinned NOT released: it is cents with no named coins, and a sweep
is not a tribunal.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cet_terms  # noqa: E402
from chains import decode_tx, encode_tx, item_id  # noqa: E402
from engine_exits import (FUND_RESERVE_SCRIPT, fund_reserve_commitment,  # noqa: E402
                          replay_exit_log)
from engine_wiring import WiringRefused  # noqa: E402
from test_bridge_buffer_sats import settled  # noqa: E402
from test_bridge_recovery_buffer import ledger as recovery_ledger  # noqa: E402
from test_bridge_recovery_buffer import recover  # noqa: E402
from test_engine_live_redeem import TOTAL, LiveWorld  # noqa: E402
from test_engine_wiring import MINT, PRICE, STEP, vault_id  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

COIN = {"vault_id": "v1", "outpoint": "cd" * 32 + ":2", "sats": 116}


class EngineBooksTests(unittest.TestCase):
    def test_the_coin_sweeps_exact_and_once(self):
        out, *_ = settled(10_010_000)
        self.assertEqual(out.remediation_state()["reserve_btc_sats"], 0)
        result = out.record_fund_coin_sweep(
            [dict(COIN)], 100, 16, "ef" * 32 + ":0")
        self.assertEqual((result["sats_swept"], result["fee_sats"],
                          result["reserve_btc_sats_added"],
                          result["claim_cents_closed"]),
                         (116, 16, 100, 11))
        v = out.vault_record("v1")
        self.assertEqual(v["stability_fund_claim_cents"], 0)
        self.assertEqual(v["stability_fund_sweep"]["sats"], 116)
        self.assertEqual(out.remediation_state()["reserve_btc_sats"], 100)
        with self.assertRaises(TokenLedgerError):      # double sweep
            out.record_fund_coin_sweep([dict(COIN)], 100, 16, "again")
        self.assertEqual(out.remediation_state()["reserve_btc_sats"], 100)
        self.assertTrue(out.audit())

    def test_no_claim_invented_and_nothing_frozen_released(self):
        # One satoshi invented, a reserve larger than the coins, a
        # fee eating them whole, a coin named twice, hostile bounds.
        cases = [([dict(COIN, sats=117)], 101, 16),
                 ([dict(COIN)], 117, 0),
                 ([dict(COIN)], 0, 116),
                 ([dict(COIN), dict(COIN)], 200, 32),
                 ([dict(COIN, sats=10 ** 200_000)], 1, 0),
                 ([dict(COIN, sats=True)], 1, 0),
                 ([], 1, 0),
                 ([dict(COIN, vault_id=["v1"])], 100, 16),
                 ([dict(COIN) for _ in range(65)], 100, 16),
                 ([dict(COIN)], 100, 15)]          # does not conserve
        for coins, reserve, fee in cases:
            out, *_ = settled(10_010_000)
            with self.assertRaises(TokenLedgerError):
                out.record_fund_coin_sweep(coins, reserve, fee, "x")
            self.assertEqual(out.remediation_state()["reserve_btc_sats"], 0)
            self.assertEqual(
                out.vault_record("v1")["stability_fund_claim_cents"], 11)
        # A tail paid the fund nothing; a legacy inference is cents.
        tail, *_ = settled(1_000_000)
        with self.assertRaises(TokenLedgerError):
            tail.record_fund_coin_sweep([dict(COIN, sats=1)], 1, 0, "x")
        legacy = TokenLedger()
        legacy.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        legacy.record_l1_settlement_without_roll("v1", 100_000, 0, "cet")
        self.assertGreater(
            legacy.vault_record("v1")["stability_fund_claim_cents"], 0)
        with self.assertRaises(TokenLedgerError):
            legacy.record_fund_coin_sweep([dict(COIN)], 100, 16, "x")
        # Frozen unresolved accrual: exact before, exact after the
        # refusal, and no reserve appears from cents.
        frozen = recovery_ledger()
        frozen.accrue_stability_fee("v1", 3)       # 20 HP, 4 fund
        recover(frozen)
        with self.assertRaises(TokenLedgerError):
            frozen.record_fund_coin_sweep([dict(COIN)], 100, 16, "x")
        record = frozen.vault_record("v1")["stability_buffer_recovery"]
        self.assertEqual(record["unresolved_accrued_claims_cents"],
                         {"hp_claimable_cents": 20, "fund_claim_cents": 4})
        self.assertEqual(frozen.remediation_state()["reserve_btc_sats"], 0)
        self.assertTrue(frozen.audit())

    def test_the_floor_coin_sweeps_its_real_satoshis(self):
        # The floor step: 368 buffer satoshis paid, 73 to the fund,
        # worth 3 cents there.  Satoshis are the authority.
        out, _, split, _ = settled(5_000_000)
        self.assertEqual(split["fund_fee_sats"], 73)
        self.assertEqual(out.vault_record("v1")
                         ["stability_fund_claim_cents"], 3)
        result = out.record_fund_coin_sweep(
            [dict(COIN, sats=73)], 73, 0, "ef" * 32 + ":0")
        self.assertEqual((result["reserve_btc_sats_added"],
                          result["claim_cents_closed"]), (73, 3))


def _inputs(*outpoints):
    return [(o.rsplit(":", 1)[0], int(o.rsplit(":", 1)[1]))
            for o in outpoints]


class SweepWorld(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = LiveWorld()
        cls.base.mint(vault=1, seq=1)
        cls.base.mint(vault=2, seq=2)
        settlements = [cls.base.prepare_settlement(1),
                       cls.base.prepare_settlement(2)]
        out, _ = cls.base.redeem_live(settlements, cents=150_000)
        # Oracle: the raw CETs.  Holder, hedge provider, fund 116.
        cls.coins = []
        for _, tx in settlements:
            outputs = decode_tx(tx)["outputs"]
            assert [o["sats"] for o in outputs][2] == 116, outputs
            cls.coins.append(f"{item_id(tx)}:2")
        cls.coins.sort()
        cls.escrow = out["settlements"][0]["outpoint"]
        cls.hp_leg = cls.escrow.rsplit(":", 1)[0] + ":1"
        cls.pool = cls.base.system.exit_state()["pool_sats"]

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

    def sweep_tx(self, coins=None, fee=32, outputs=None, inputs=None):
        coins = self.coins if coins is None else coins
        if outputs is None:
            outputs = [{"sats": 116 * len(coins) - fee,
                        "script": FUND_RESERVE_SCRIPT,
                        "commitment": fund_reserve_commitment(coins)}]
        return encode_tx("spend", _inputs(*(inputs or coins)), outputs)

    def sweep(self, w, tx, coins=None, mempool=(), proof=None):
        return w.system.sweep_fund_coins(
            {"version": 1, "kind": "fund_sweep",
             "seq": w.system.next_seq,
             "coin_outpoints": self.coins if coins is None else coins},
            w.l1.blocks, proof or w.l1.proof_for(item_id(tx)),
            mempool=mempool)


class WiredTests(SweepWorld):
    def test_two_coins_into_the_reserve_pool_untouched(self):
        w = self.world()
        self.assertEqual(
            [(c["outpoint"], c["sats"])
             for c in w.system.unswept_fund_coins()],
            [(o, 116) for o in self.coins])
        tx = self.sweep_tx()
        self.confirm(w, tx)
        out = self.sweep(w, tx)
        raw = decode_tx(tx)                    # the transaction alone
        self.assertEqual(sum(o["sats"] for o in raw["outputs"])
                         + out["fee_sats"], 232)
        self.assertEqual((out["reserve_sats"], out["fee_sats"]), (200, 32))
        self.assertEqual(out["engine"]["claim_cents_closed"], 22)
        state = w.system.exit_state()
        self.assertEqual(state["pool_sats"], self.pool)   # holders' coins
        self.assertEqual(w.system.unswept_fund_coins(), [])
        for n in (1, 2):
            v = w.system.vault_record(vault_id(n))
            self.assertEqual(v["stability_fund_claim_cents"], 0)
            self.assertEqual(v["stability_fund_sweep"]["sats"], 116)
        self.assertEqual(
            w.system._ledger.remediation_state()["reserve_btc_sats"], 200)
        derived = replay_exit_log(state["log"], state["locks"])
        self.assertEqual({k: state[k] for k in derived}, derived)
        # Replay of the same consolidation: the coins are gone.
        with self.assertRaises(WiringRefused):
            self.sweep(w, tx)
        # The pool still lives after the fund swept.
        paid = w.burn([{"cents": 10_000}])
        self.assertGreater(paid["payouts"][0]["sats"], 0)

    def test_confirmations_and_mempool_still_gate(self):
        w = self.world()
        tx = self.sweep_tx()
        self.confirm(w, tx, blocks=1)
        with self.assertRaises(WiringRefused):
            self.sweep(w, tx)
        for _ in range(5):
            w.l1.add_block(timestamp=w.l1.blocks[-1]["header"]
                           ["timestamp"] + STEP)
        leaving = encode_tx("spend", _inputs(f"{item_id(tx)}:0"),
                            [{"sats": 200, "script": "elsewhere",
                              "commitment": None}])
        seq = w.system.next_seq
        with self.assertRaises(WiringRefused):
            self.sweep(w, tx, mempool=[leaving])
        self.assertEqual(w.system.next_seq, seq)
        self.assertEqual(self.sweep(w, tx)["reserve_sats"], 200)

    def test_theft_and_every_neighbour_book_nothing(self):
        c = self.coins
        reserve = lambda sats, coins=c, script=FUND_RESERVE_SCRIPT: {  # noqa: E731
            "sats": sats, "script": script,
            "commitment": fund_reserve_commitment(coins)}
        cases = {
            "foreign output": self.sweep_tx(outputs=[
                {"sats": 200, "script": "elsewhere", "commitment": None}]),
            "second output": self.sweep_tx(outputs=[
                reserve(150), {"sats": 50, "script": "elsewhere",
                               "commitment": None}]),
            "subset commitment": self.sweep_tx(outputs=[
                reserve(200, coins=c[:1])]),
            "escrow script": self.sweep_tx(outputs=[
                reserve(200, script="satd-escrow-v1")]),
            "one coin unnamed": self.sweep_tx(inputs=c[:1]),
            "hp leg beside": self.sweep_tx(
                inputs=sorted(c + [self.hp_leg])),
        }
        for name, tx in cases.items():
            w = self.world()
            self.confirm(w, tx)
            seq = w.system.next_seq
            with self.assertRaises(WiringRefused, msg=name):
                self.sweep(w, tx)
            self.assertEqual(w.system.next_seq, seq, name)
            self.assertEqual(len(w.system.unswept_fund_coins()), 2, name)
            self.assertEqual(
                w.system._ledger.remediation_state()["reserve_btc_sats"],
                0, name)
        # Naming coins that are not fund legs at all: the holders'
        # escrow, the hedge provider's leg, a stranger, a repeat, an
        # unordered and an unbounded set.
        w = self.world()
        tx = self.sweep_tx()
        self.confirm(w, tx)
        for coins in ([self.escrow], [self.hp_leg], ["ab" * 32 + ":2"],
                      [c[0], c[0]], list(reversed(c)) if c !=
                      list(reversed(c)) else [c[0], "00" * 32 + ":2"],
                      [f"{i:064x}:2" for i in range(65)], [],
                      ["x" * 10_000], [c[0] + "²"]):
            with self.assertRaises(WiringRefused, msg=str(coins)[:60]):
                self.sweep(w, tx, coins=coins)
        self.assertEqual(self.sweep(w, tx)["reserve_sats"], 200)


class ReplayTests(unittest.TestCase):
    def _log(self, mint=MINT, total=TOTAL, price=PRICE):
        _, split, _ = cet_terms.presigned_settlement_for_price(
            "cd" * 32, mint, PRICE, total, price, "ab" * 32 + ":0")
        settlement = {"vault_id": vault_id(1),
                      "outpoint": "cd" * 32 + ":0",
                      "sats": split["holder_escrow_sats"],
                      "obligation_cents": mint, "split": split,
                      "price_cents_per_btc": price,
                      "buffer": cet_terms.buffer_sats_disposition(
                          split, price)}
        return split, [{"kind": "live_redeem",
                        "settlements": [settlement], "payouts": []}]

    def test_a_hand_edited_sweep_fails_the_load(self):
        split, log = self._log()
        self.assertEqual(split["fund_fee_sats"], 116)
        coin = {"vault_id": vault_id(1), "outpoint": "cd" * 32 + ":2",
                "sats": 116}
        good = {"kind": "fund_sweep", "coins": [coin],
                "reserve_outpoint": "ef" * 32 + ":0",
                "reserve_sats": 100, "fee_sats": 16}
        replay_exit_log(copy.deepcopy(log) + [copy.deepcopy(good)], {})
        edits = [
            lambda e: e["coins"][0].update(sats=117),
            lambda e: e["coins"][0].update(vault_id=vault_id(2)),
            lambda e: e["coins"][0].update(outpoint="cd" * 32 + ":1"),
            lambda e: e.update(reserve_sats=101),
            lambda e: e.update(reserve_outpoint="cd" * 32 + ":0"),
            lambda e: e.update(fee_sats=10 ** 200_000),
        ]
        for edit in edits:
            bad = copy.deepcopy(good)
            edit(bad)
            with self.assertRaises(WiringRefused):
                replay_exit_log(copy.deepcopy(log) + [bad], {})
        # Twice is a double sweep in the log too.
        with self.assertRaises(WiringRefused):
            replay_exit_log(copy.deepcopy(log)
                            + [copy.deepcopy(good),
                               dict(good,
                                    reserve_outpoint="aa" * 32 + ":0")], {})
        # No buffer record, no fund coin: a legacy entry sweeps nothing.
        legacy = copy.deepcopy(log)
        del legacy[0]["settlements"][0]["buffer"]
        with self.assertRaises(WiringRefused):
            replay_exit_log(legacy + [copy.deepcopy(good)], {})

    def test_the_fee_cap_binds_a_large_coin(self):
        # A vault a hundred times canonical: the fund coin can pay a
        # fee past the pinned cap, and may not.
        mint, total = 100 * MINT, 200_058_000
        split, log = self._log(mint=mint, total=total)
        sats = split["fund_fee_sats"]
        self.assertGreater(sats, 1_000)
        coin = {"vault_id": vault_id(1), "outpoint": "cd" * 32 + ":2",
                "sats": sats}
        for fee, ok in ((1_000, True), (1_001, False)):
            entry = {"kind": "fund_sweep", "coins": [dict(coin)],
                     "reserve_outpoint": "ef" * 32 + ":0",
                     "reserve_sats": sats - fee, "fee_sats": fee}
            if ok:
                replay_exit_log(copy.deepcopy(log) + [entry], {})
            else:
                with self.assertRaises(WiringRefused):
                    replay_exit_log(copy.deepcopy(log) + [entry], {})


if __name__ == "__main__":
    unittest.main()

"""Quantization tests: an attested price selects one presigned outcome.

Before this slice the 603-outcome grid was committed and judge-signed
at birth and nothing selected from it: the compelled settlement
booked the continuous waterfall at the attested price, so a
settlement between grid points -- a transaction nobody presigned --
was the legitimate exit, and the presigned transaction for that
price was refused as a lying split.

The oracle is not the producer's rule copied back.  Selection is
checked against the interval specification stated here (at the
canonical entry price every grid price and every midpoint is an
exact cent, so each bucket's centre, both midpoints and one cent
either side have a hand-stated answer), against the Rust vault's own
published vectors (``guarded.rs`` / AUD-12, entry $90,000), and
against the odd-entry boundaries where half a cent decides.  The
transactions are checked against the live-redeem suite's independent
waterfall, never re-derived by calling the producer for the
expected legs.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cet_terms  # noqa: E402
from cet_terms import CetRefused, outcome_for_price  # noqa: E402
from chains import decode_tx, item_id  # noqa: E402
from engine_exits import replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_live_redeem import (TOTAL, LiveWorld, oracle_outputs,  # noqa: E402
                                     oracle_split)
from test_engine_wiring import MINT, PRICE, vault_id  # noqa: E402

# The grid as the design states it, restated for the interval oracle:
# 301 core steps of 50 bps from 0.5x, then 200 bps to 8.0x.
GRID_BPS = ([5_000 + 50 * k for k in range(301)]
            + list(range(20_200, 80_001, 200)))
LOCK = "ab" * 32 + ":0"


class SelectionOracleTests(unittest.TestCase):
    def test_grid_shape_is_the_stated_one(self):
        self.assertEqual(len(GRID_BPS), 601)
        self.assertEqual((GRID_BPS[0], GRID_BPS[300], GRID_BPS[301],
                          GRID_BPS[-1]), (5_000, 20_000, 20_200, 80_000))

    def test_every_bucket_centre_midpoint_and_cent_either_side(self):
        # PRICE = 10,000,000 cents, so 1 bp is 1,000 cents and every
        # midpoint below is an exact cent.  Outcome k+1 is grid k.
        for k, bps in enumerate(GRID_BPS):
            chosen = outcome_for_price(PRICE, bps * 1_000)
            self.assertEqual((chosen["index"], chosen["kind"],
                              chosen["price_bps"],
                              chosen["price_cents"]),
                             (k + 1, "grid", bps, bps * 1_000))
        for k in range(len(GRID_BPS) - 1):
            midpoint = (GRID_BPS[k] + GRID_BPS[k + 1]) * 500
            even = k if k % 2 == 0 else k + 1   # AUD-12: tie to even
            self.assertEqual(outcome_for_price(PRICE, midpoint)["index"],
                             even + 1, f"midpoint of grid {k}/{k + 1}")
            self.assertEqual(
                outcome_for_price(PRICE, midpoint - 1)["index"], k + 1)
            self.assertEqual(
                outcome_for_price(PRICE, midpoint + 1)["index"], k + 2)

    def test_tails_are_strict_and_the_kink_ties_down(self):
        self.assertEqual(outcome_for_price(PRICE, 1)["index"], 0)
        self.assertEqual(outcome_for_price(PRICE, PRICE // 2 - 1),
                         {"index": 0, "kind": "tail_low",
                          "price_bps": 5_000, "price_cents": 5_000_000})
        self.assertEqual(outcome_for_price(PRICE, PRICE // 2)["index"], 1)
        self.assertEqual(outcome_for_price(PRICE, PRICE * 8)["index"], 601)
        self.assertEqual(outcome_for_price(PRICE, PRICE * 8 + 1),
                         {"index": 602, "kind": "tail_high",
                          "price_bps": 80_000, "price_cents": 80_000_000})
        # The core/upper kink: 20,000 bps is grid 300 (even), 20,200
        # is grid 301, so the 20,100-bps midpoint settles at 2.0x.
        self.assertEqual(outcome_for_price(PRICE, 20_100_000)["price_bps"],
                         20_000)
        self.assertEqual(outcome_for_price(PRICE, 20_100_001)["price_bps"],
                         20_200)

    def test_rust_vectors_at_ninety_thousand(self):
        # guarded.rs every_price_has_exactly_one_outcome, P0 9,000,000.
        p0 = 9_000_000
        self.assertEqual(outcome_for_price(p0, 3_600_000)["kind"],
                         "tail_low")                    # 0.40x, F-01
        self.assertEqual(outcome_for_price(p0, 1)["kind"], "tail_low")
        mid = outcome_for_price(p0, 22_500_000)         # 2.5x
        self.assertEqual((mid["kind"], mid["price_bps"]), ("grid", 25_000))
        high = outcome_for_price(p0, 90_000_000)        # 10x clamps
        self.assertEqual((high["kind"], high["price_bps"]),
                         ("tail_high", 80_000))
        # aud12_boundary_and_tie_are_exact: core steps 100/101, the
        # true midpoint $90,225.00 ties to the even step.  Outcome
        # indices are the steps plus the tail.
        for price, step in ((9_022_050, 100), (9_022_499, 100),
                            (9_022_500, 100), (9_022_501, 101)):
            self.assertEqual(outcome_for_price(p0, price)["index"],
                             step + 1, f"p={price}")

    def test_odd_entry_half_cent_boundaries(self):
        # 0.5x of 9,999,999 is 4,999,999.5 cents: the cent below is
        # the tail, the cent above the floor step -- no rounded grid
        # price decides this, the exact ratio does.  8.0x is exact.
        p0 = 9_999_999
        self.assertEqual(outcome_for_price(p0, 4_999_999)["kind"],
                         "tail_low")
        floor = outcome_for_price(p0, 5_000_000)
        self.assertEqual((floor["index"], floor["price_cents"]),
                         (1, 5_000_000))   # (P0*5000+5000)//10000
        self.assertEqual(outcome_for_price(p0, 79_999_992)["index"], 601)
        self.assertEqual(outcome_for_price(p0, 79_999_993)["kind"],
                         "tail_high")

    def test_selection_is_by_exact_ratio_not_rounded_grid_price(self):
        # A tiny entry price rounds many grid prices onto one cent;
        # selection still separates the outcomes, because distance
        # is measured against P0*bps, never the rounded cents.
        chosen = {outcome_for_price(100, p)["index"] for p in range(1, 900)}
        self.assertGreater(len(chosen), 100)
        self.assertEqual(outcome_for_price(100, 50)["index"], 1)
        self.assertEqual(outcome_for_price(100, 49)["kind"], "tail_low")
        self.assertEqual(outcome_for_price(100, 800)["index"], 601)
        self.assertEqual(outcome_for_price(100, 801)["kind"], "tail_high")

    def test_hostile_prices_fail_closed_by_bound(self):
        for p1 in (0, -1, -10 ** 30, True, 10.0, "10000000", None,
                   2 ** 64, 10 ** 200_000):
            with self.assertRaises(CetRefused, msg=type(p1).__name__):
                outcome_for_price(PRICE, p1)
        for p0 in (0, -1, True, 1.5, None,
                   cet_terms.MAX_OUTCOME_PRICE_CENTS // 8 + 1,
                   10 ** 200_000):
            with self.assertRaises(CetRefused, msg=type(p0).__name__):
                outcome_for_price(p0, PRICE)
        # The Rust u64 ceiling itself is a price, and it is the tail:
        # no bridge ceiling strands a vault the vault would settle.
        self.assertEqual(outcome_for_price(PRICE, 2 ** 64 - 1)["kind"],
                         "tail_high")
        edge = cet_terms.MAX_OUTCOME_PRICE_CENTS // 8
        self.assertEqual(outcome_for_price(edge, edge * 8)["index"], 601)


class PresignedTransactionTests(unittest.TestCase):
    def settle(self, price):
        return cet_terms.presigned_settlement_for_price(
            vault_id(1), MINT, PRICE, TOTAL, price, LOCK)

    def test_selected_transaction_is_the_birth_grid_member(self):
        grid = cet_terms.presigned_grid_txs(vault_id(1), MINT, PRICE,
                                            TOTAL, LOCK)
        for price in (1, PRICE // 2 - 1, PRICE // 2, 10_010_000,
                      10_040_000, 20_100_000, PRICE * 8, PRICE * 9,
                      2 ** 64 - 1):
            outcome, split, raw = self.settle(price)
            self.assertEqual(raw, grid[outcome["index"]][1])
            self.assertEqual(outcome, grid[outcome["index"]][0])
            legs = [o["sats"] for o in decode_tx(raw)["outputs"]]
            self.assertEqual(sum(legs) + 212, TOTAL)   # conserves

    def test_legs_against_the_independent_waterfall(self):
        # Off-grid, grid below: 10,010,000 settles at the 1.0x CET.
        outcome, split, raw = self.settle(10_010_000)
        self.assertEqual((outcome["index"], outcome["price_cents"]),
                         (101, PRICE))
        want = oracle_split(PRICE)
        self.assertEqual(split["holder_escrow_sats"], want["holder"])
        self.assertEqual([o["sats"] for o in decode_tx(raw)["outputs"]],
                         [o["sats"] for o in oracle_outputs(vault_id(1),
                                                            PRICE)])
        # Grid above: 10,040,000 settles at 10,050,000, holder short
        # of par at the attested price by the stated arithmetic.
        outcome, split, _ = self.settle(10_040_000)
        self.assertEqual(outcome["price_cents"], 10_050_000)
        self.assertEqual(split["holder_escrow_sats"],
                         MINT * 100_000_000 // 10_050_000)
        self.assertLess(split["holder_escrow_sats"] * 10_040_000
                        // 100_000_000, MINT)
        # Tail-low is the whole net, not the floor waterfall (which
        # would still pay the buffer out in a deep crash).
        outcome, split, raw = self.settle(PRICE // 2 - 1)
        self.assertEqual(split["holder_escrow_sats"], TOTAL - 212)
        self.assertEqual(len(decode_tx(raw)["outputs"]), 1)
        self.assertGreater(TOTAL - 212, oracle_split(PRICE // 2)["holder"])
        # Tail-high is the 8.0x clamp, one transaction with the end.
        self.assertEqual(item_id(self.settle(PRICE * 40)[2]),
                         item_id(self.settle(PRICE * 8)[2]))

    def test_no_grid_no_settlement(self):
        with self.assertRaises(CetRefused):     # buffer dwarfs the mint
            cet_terms.presigned_settlement_for_price(
                vault_id(1), 1, 100_000_000, 100_000, 800_000_000, LOCK)
        with self.assertRaises(CetRefused):     # outpoint past the chain
            cet_terms.presigned_settlement_for_price(
                vault_id(1), MINT, PRICE, TOTAL, PRICE, "ab" * 32 + ":10001")


class ReplayOutcomeTests(unittest.TestCase):
    def entry(self, outcome):
        split = {"holder_escrow_sats": 1_000_000, "hp_leg_sats": 999_788,
                 "hp_fee_sats": 464, "fund_fee_sats": 116,
                 "network_fee_sats": 212, "total_sats": TOTAL}
        settlement = {"vault_id": vault_id(1), "outpoint": "cd" * 32 + ":0",
                      "sats": 1_000_000, "obligation_cents": MINT,
                      "split": split}
        if outcome is not None:
            settlement["outcome"] = outcome
        return [{"kind": "live_redeem", "settlements": [settlement],
                 "payouts": []}]

    def test_present_outcome_must_be_one_of_the_603(self):
        good = {"index": 101, "kind": "grid", "price_bps": 10_000,
                "price_cents": PRICE}
        self.assertEqual(replay_exit_log(self.entry(good), {})["pool_sats"],
                         1_000_000)
        # Absent is a store written before the decision, replayed as
        # the continuous settlement it was.
        self.assertEqual(replay_exit_log(self.entry(None), {})["pool_sats"],
                         1_000_000)
        for bad in ({**good, "index": 603}, {**good, "index": -1},
                    {**good, "index": True}, {**good, "kind": "tail_low"},
                    {**good, "price_cents": 0}, {**good, "extra": 1},
                    "outcome 101"):
            with self.assertRaises(WiringRefused):
                replay_exit_log(self.entry(bad), {})


class CompelledExitTests(unittest.TestCase):
    """The exit mechanism itself, whole worlds, adversarial first."""

    def world(self, price, outputs_price):
        w = LiveWorld()
        w.mint()
        settlement = w.prepare_settlement(
            1, price=price,
            mutate=lambda _out: oracle_outputs(vault_id(1), outputs_price))
        return w, settlement

    def test_continuous_settlement_between_grid_points_is_refused(self):
        # The transaction version before this slice booked: exact
        # continuous waterfall at 10,010,000, presigned by nobody.
        w, settlement = self.world(10_010_000, 10_010_000)
        with self.assertRaises(WiringRefused) as caught:
            w.redeem_live([settlement], cents=50_000)
        self.assertIn("outcome 101", str(caught.exception))
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)

    def test_presigned_outcome_books_and_names_itself(self):
        w, settlement = self.world(10_010_000, PRICE)
        out, _ = w.redeem_live([settlement], cents=50_000)
        booked = out["settlements"][0]
        self.assertEqual(booked["outcome"],
                         {"index": 101, "kind": "grid",
                          "price_bps": 10_000, "price_cents": PRICE})
        self.assertEqual(booked["price_cents_per_btc"], 10_010_000)
        self.assertEqual(booked["sats"], oracle_split(PRICE)["holder"])
        # Grid below the attested price: the excess satoshis stay in
        # the pool, the cents claim is capped at par, no loss booked.
        self.assertEqual((booked["holder_leg_cents"],
                          booked["global_loss_added_cents"]), (MINT, 0))

    def test_grid_above_books_the_quantization_loss_honestly(self):
        w, settlement = self.world(10_040_000, 10_050_000)
        out, _ = w.redeem_live([settlement], cents=50_000)
        booked = out["settlements"][0]
        sats = MINT * 100_000_000 // 10_050_000
        self.assertEqual(booked["sats"], sats)
        # Assets at the attested price, never the grid price: the
        # shortfall is a real, named loss, not rounded away.
        self.assertEqual(booked["holder_leg_cents"],
                         sats * 10_040_000 // 100_000_000)
        self.assertEqual(booked["global_loss_added_cents"],
                         MINT - sats * 10_040_000 // 100_000_000)
        self.assertGreater(booked["global_loss_added_cents"], 0)


if __name__ == "__main__":
    unittest.main()

"""Buffer satoshis against the engine's cents books, reconciled.

Before this slice any positive booked loss released the whole
stability buffer to the holder in cents while the presigned CET at
a core step had paid the buffer satoshis to the hedge provider and
the fund; no loss credited the hedge provider a claimable buffer
the combined output had already distributed to BULL2 holders; and
the tail one cent below the floor, which books no loss at all,
invented hedge-provider and fund claims on coins the holder held.
Quantization made the first of those routine.

The oracle is the canonical vault stated by hand (mint 100,000
cents, entry 10,000,000, lock 2,000,580 satoshis: 2,000,000 of
collateral, a 580-satoshi buffer sized at 58 entry cents, the
212-satoshi pre-signed fee) and the conservation properties the
design states, checked over every presigned outcome of several
terms -- never the producer's disposition formula copied back.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cet_terms  # noqa: E402
from cet_terms import CetRefused, buffer_sats_disposition  # noqa: E402
from engine_exits import replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_live_redeem import TOTAL, LiveWorld, oracle_outputs  # noqa: E402
from test_engine_wiring import MINT, PRICE, vault_id  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

LOCK = "ab" * 32 + ":0"


def settled(price, mint=MINT, p0=PRICE, total=TOTAL, ledger=None,
            **vault_kw):
    outcome, split, _ = cet_terms.presigned_settlement_for_price(
        "cd" * 32, mint, p0, total, price, LOCK)
    ledger = ledger or TokenLedger()
    if "v1" not in ledger.vault_ids():
        ledger.activate_vault("v1", "alice", "henry", mint, "lock",
                              mint_fee_bps=0, **vault_kw)
    holder_cents = min(mint,
                       split["holder_escrow_sats"] * price // 10 ** 8)
    result = ledger.record_l1_settlement_without_roll(
        "v1", holder_cents, split["hp_leg_sats"] * price // 10 ** 8,
        "cet", buffer_settlement=buffer_sats_disposition(split, price))
    return ledger, outcome, split, result


class CanonicalBooksTests(unittest.TestCase):
    # price -> (loss, buffer sats hp/fund/holder/fee, books
    # to-holder/claimable/distributed/fund, BULL2 cents to henry)
    TABLE = {
        # A core step above the market: a 100-cent quantization
        # loss, and the CET still paid the whole buffer out.  The
        # old books released 58 cents to the holder here.
        10_040_000: (100, (464, 116, 0, 0), (0, 0, 46, 11), 100_878),
        # No loss: the old books credited 47 claimable cents on
        # top of the combined output BULL2 had already been paid.
        10_010_000: (0, (464, 116, 0, 0), (0, 0, 46, 11), 100_078),
        # The floor step: 368 buffer satoshis paid, the 212 fee
        # eating the rest; the old books spent all 58 entry cents.
        5_000_000: (0, (295, 73, 0, 212), (0, 0, 14, 3), 0),
        # One cent below the floor books NO loss (the holder leg
        # caps at par) and the holder holds the buffer past the
        # fee; the old books invented 47 + 11 cents of claims.
        4_999_999: (0, (0, 0, 368, 212), (18, 0, 0, 0), 0),
        # Deep tail: the same coins, worth what they are worth.
        1_000_000: (79_997, (0, 0, 368, 212), (3, 0, 0, 0), 0),
        # Tail-high: the buffer appreciated; entry cents are
        # closed by name, not forced to equal the valuation.
        90_000_000: (0, (464, 116, 0, 0), (0, 0, 417, 104), 1_687_309),
    }

    def test_the_satoshis_decide_whatever_the_loss_says(self):
        for price, (loss, sats, books, bull2) in self.TABLE.items():
            ledger, _, _, result = settled(price)
            v = ledger.vault_record("v1")
            record = v["stability_buffer_settlement"]
            self.assertEqual(result["global_loss_added_cents"], loss,
                             f"price {price}")
            self.assertEqual(
                (record["hp_fee_sats"], record["fund_fee_sats"],
                 record["holder_sats"],
                 record["network_fee_sats_from_buffer"]), sats)
            self.assertEqual(sum(sats), 580)
            self.assertEqual(
                (v["stability_buffer_to_holder_cents"],
                 v["fee_sink_hp_claimable_cents"],
                 v["fee_sink_distributed_to_hp_cents"],
                 v["stability_fund_claim_cents"]), books)
            self.assertEqual(
                result["bull2_leg_distribution_cents"].get("henry", 0),
                bull2)
            self.assertEqual(v["stability_buffer_remaining_cents"], 0)
            self.assertEqual(record["entry_buffer_cents_closed"], 58)
            self.assertIn(record["rounding_residual_cents"], range(4))
            self.assertTrue(ledger.audit())

    def test_paid_on_chain_is_never_claimable_again(self):
        ledger, *_ = settled(10_010_000)
        with self.assertRaises(TokenLedgerError):
            ledger.claim_fee_sink("v1", "henry")

    def test_bull2_buyer_gets_the_leg_the_hp_keeps_the_fee(self):
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        ledger.transfer_bull2("v1", "henry", "bullbuyer", MINT)
        ledger, _, _, result = settled(10_040_000, ledger=ledger)
        self.assertEqual(result["bull2_leg_distribution_cents"],
                         {"bullbuyer": 100_878})
        v = ledger.vault_record("v1")
        self.assertEqual(v["fee_sink_distributed_to_hp_cents"], 46)
        self.assertEqual(v["fee_sink_hp_claimable_cents"], 0)

    def test_legacy_recovery_inference_stands_exactly(self):
        # No presigned split known: the old event shape and the old
        # inference, pinned, so history replays as it was written.
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        ledger.record_l1_settlement_without_roll("v1", 99_900, 0, "cet")
        v = ledger.vault_record("v1")
        self.assertEqual(v["stability_buffer_to_holder_cents"], 58)
        self.assertNotIn("stability_buffer_settlement", v)
        self.assertTrue(ledger.audit())

    def test_round_trip_through_serialization(self):
        ledger, *_ = settled(5_000_000)
        again = TokenLedger.from_dict(copy.deepcopy(ledger.to_dict()))
        self.assertEqual(again.vault_record("v1")
                         ["stability_buffer_settlement"],
                         ledger.vault_record("v1")
                         ["stability_buffer_settlement"])


class EveryOutcomeTests(unittest.TestCase):
    TERMS = ((MINT, PRICE, TOTAL),                 # canonical
             (MINT, PRICE, 2_000_000),             # zero buffer
             (MINT, PRICE, 2_000_100),             # buffer under fee
             (99_999, 9_999_999, 2_000_777),       # odd entry
             (1_000_000, 9_000_000, 22_300_000))   # larger buffer

    def test_conservation_and_subordination_everywhere(self):
        for mint, p0, total in self.TERMS:
            for outcome in cet_terms.grid_outcomes(p0):
                split = cet_terms._split_for_outcome(mint, p0, total,
                                                     outcome)
                d = buffer_sats_disposition(split, outcome["price_cents"])
                legs = (d["hp_fee_sats"], d["fund_fee_sats"],
                        d["holder_sats"],
                        d["network_fee_sats_from_buffer"])
                self.assertEqual(sum(legs), split["buffer_sats"],
                                 f"{mint}/{p0}/{total} {outcome}")
                self.assertTrue(all(x >= 0 for x in legs))
                # The paid part is the split's own, a fifth to the
                # fund; a live hedge-provider leg means the buffer
                # was paid whole; the holder takes buffer only past
                # the whole network fee.
                self.assertEqual(legs[:2], (split["hp_fee_sats"],
                                            split["fund_fee_sats"]))
                self.assertEqual(d["fund_fee_sats"],
                                 (legs[0] + legs[1]) // 5)
                if split["hp_leg_sats"] > 0:
                    self.assertEqual(legs[2:], (0, 0))
                if d["holder_sats"] > 0:
                    self.assertEqual(d["network_fee_sats_from_buffer"],
                                     212)
                    self.assertEqual(split["hp_leg_sats"], 0)

    def test_zero_and_under_fee_buffers_book_honestly(self):
        ledger, _, _, result = settled(
            1_000_000, total=2_000_000, stability_bps_annual=0)
        record = result["buffer_settlement"]
        self.assertEqual((record["buffer_sats"], record["holder_sats"],
                          record["entry_buffer_cents_closed"]), (0, 0, 0))
        # 100 buffer satoshis, tail: the fee eats the buffer whole
        # and 112 collateral satoshis beside it; nobody is credited
        # buffer coins that went to the network.
        ledger, _, split, result = settled(1_000_000, total=2_000_100)
        record = result["buffer_settlement"]
        self.assertEqual(split["holder_escrow_sats"], 1_999_888)
        self.assertEqual((record["holder_sats"],
                          record["network_fee_sats_from_buffer"]),
                         (0, 100))

    def test_extreme_prices(self):
        ledger, _, _, result = settled(1)          # one cent a bitcoin
        self.assertEqual(result["buffer_settlement"]["holder_sats"], 368)
        self.assertEqual(result["buffer_settlement"]["holder_cents"], 0)
        _, split, _ = cet_terms.presigned_settlement_for_price(
            "cd" * 32, MINT, PRICE, TOTAL, 2 ** 64 - 1, LOCK)
        d = buffer_sats_disposition(split, 2 ** 64 - 1)
        self.assertEqual((d["hp_fee_sats"], d["fund_fee_sats"]), (464, 116))


class DivergentTests(unittest.TestCase):
    def split(self, price=10_040_000):
        return cet_terms.presigned_settlement_for_price(
            "cd" * 32, MINT, PRICE, TOTAL, price, LOCK)[1]

    def test_divergent_cet_refused_by_name(self):
        good = self.split()
        floor = self.split(5_000_000)
        bad = [
            {**good, "hp_fee_sats": good["hp_fee_sats"] - 1,
             "holder_escrow_sats": good["holder_escrow_sats"] + 1},
            {**good, "hp_fee_sats": good["hp_fee_sats"] - 1,
             "fund_fee_sats": good["fund_fee_sats"] + 1},  # fund share
            {**good, "network_fee_sats": 213,
             "hp_leg_sats": good["hp_leg_sats"] - 1},
            {**good, "buffer_sats": 581},
            {**good, "total_sats": TOTAL + 1},
            # Buffer partly paid yet a hedge-provider leg beside it:
            # the subordination the waterfall states, contradicted.
            {**floor, "hp_leg_sats": 1,
             "holder_escrow_sats": floor["holder_escrow_sats"] - 1},
            {**good, "hp_fee_sats": True},
            {**good, "buffer_sats": 10 ** 200_000},
            "a split", {k: v for k, v in good.items()
                        if k != "buffer_sats"},
        ]
        for split in bad:
            with self.assertRaises(CetRefused):
                buffer_sats_disposition(split, 10_040_000)
        for price in (0, -1, True, 2 ** 64, 10 ** 200_000, "10040000"):
            with self.assertRaises(CetRefused):
                buffer_sats_disposition(good, price)

    def test_engine_refuses_a_divergent_disposition(self):
        good = buffer_sats_disposition(self.split(), 10_040_000)
        tail = buffer_sats_disposition(self.split(1_000_000), 1_000_000)
        bad = [{**good, "holder_sats": 1},
               {**good, "fund_fee_sats": 117, "hp_fee_sats": 463},
               {**tail, "network_fee_sats_from_buffer": 211,
                "holder_sats": 369},          # holder before the fee
               {**good, "extra": 1},
               {**good, "buffer_sats": 10 ** 200_000},
               {**good, "price_cents_per_btc": 10 ** 200_000},
               {**good, "hp_fee_sats": True}, "a disposition"]
        for disposition in bad:
            ledger = TokenLedger()
            ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                                  mint_fee_bps=0)
            with self.assertRaises(TokenLedgerError):
                ledger.record_l1_settlement_without_roll(
                    "v1", 99_900, 0, "cet",
                    buffer_settlement=disposition)
            # Atomic: nothing booked, the vault still open.
            self.assertEqual(ledger.vault_record("v1")["state"], "ACTIVE")

    def test_accrual_against_a_presigned_set_refuses(self):
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        ledger.accrue_stability_fee("v1", 3)
        with self.assertRaises(TokenLedgerError) as caught:
            settled(10_040_000, ledger=ledger)
        self.assertIn("accrued", str(caught.exception))

    def test_defaulted_vault_prior_inference_reversed(self):
        # The haircut released all 58 entry cents to the holder;
        # the vault is still compellable, and the CET paid the
        # buffer to the hedge provider and the fund.  The guess is
        # reversed by name, the exit is not stranded.
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        ledger.apply_haircut("v1", 500)
        self.assertEqual(ledger.vault_record("v1")
                         ["stability_buffer_to_holder_cents"], 58)
        ledger, *_ = settled(10_040_000, ledger=ledger)
        v = ledger.vault_record("v1")
        self.assertEqual(v["stability_buffer_to_holder_cents"], 0)
        self.assertEqual(v["fee_sink_distributed_to_hp_cents"], 46)
        self.assertEqual(v["stability_buffer_settlement"]
                         ["prior_buffer_cents_reversed"],
                         {"to_holder_cents": 58, "refunded_cents": 0})
        self.assertTrue(ledger.audit())

    def test_valuation_past_the_books_bound_refuses(self):
        ledger = TokenLedger()
        ledger.activate_vault("v1", "alice", "henry", MINT, "lock",
                              mint_fee_bps=0)
        huge = {"buffer_sats": 2_100_000_000_000_000,
                "hp_fee_sats": 1_680_000_000_000_000,
                "fund_fee_sats": 420_000_000_000_000,
                "holder_sats": 0, "network_fee_sats_from_buffer": 0,
                "network_fee_sats": 212,
                "price_cents_per_btc": 2 ** 64 - 1}
        with self.assertRaises(TokenLedgerError):
            ledger.record_l1_settlement_without_roll(
                "v1", 0, 0, "cet", buffer_settlement=huge)


class ReplayAndWorldTests(unittest.TestCase):
    def test_present_buffer_must_re_derive(self):
        _, split, _ = cet_terms.presigned_settlement_for_price(
            "cd" * 32, MINT, PRICE, TOTAL, 10_040_000, LOCK)
        settlement = {"vault_id": vault_id(1),
                      "outpoint": "cd" * 32 + ":0",
                      "sats": split["holder_escrow_sats"],
                      "obligation_cents": MINT, "split": split,
                      "price_cents_per_btc": 10_040_000,
                      "buffer": buffer_sats_disposition(split, 10_040_000)}
        entry = [{"kind": "live_redeem", "settlements": [settlement],
                  "payouts": []}]
        self.assertEqual(replay_exit_log(copy.deepcopy(entry), {})
                         ["pool_sats"], split["holder_escrow_sats"])
        absent = copy.deepcopy(entry)
        del absent[0]["settlements"][0]["buffer"]
        replay_exit_log(absent, {})       # an older store, as written
        for mutate in (
                lambda b: b.update(holder_sats=1, hp_fee_sats=463),
                lambda b: b.update(price_cents_per_btc=10_050_000),
                lambda b: b.update(buffer_sats=581)):
            bad = copy.deepcopy(entry)
            mutate(bad[0]["settlements"][0]["buffer"])
            with self.assertRaises(WiringRefused):
                replay_exit_log(bad, {})

    def test_compelled_exit_books_the_buffer_it_paid(self):
        w = LiveWorld()
        w.mint()
        settlement = w.prepare_settlement(
            1, price=10_040_000,
            mutate=lambda _out: oracle_outputs(vault_id(1), 10_050_000))
        out, _ = w.redeem_live([settlement], cents=50_000)
        booked = out["settlements"][0]
        self.assertGreater(booked["global_loss_added_cents"], 0)
        self.assertEqual(
            (booked["buffer"]["hp_fee_sats"],
             booked["buffer"]["fund_fee_sats"],
             booked["buffer"]["holder_sats"]), (464, 116, 0))
        v = w.system.vault_record(vault_id(1))
        self.assertEqual(v["stability_buffer_to_holder_cents"], 0)
        self.assertEqual(v["fee_sink_hp_claimable_cents"], 0)
        self.assertEqual(v["fee_sink_distributed_to_hp_cents"], 46)
        self.assertEqual(v["stability_fund_claim_cents"], 11)
        self.assertEqual(sum(v["bull2_leg_distribution_cents"].values()),
                         100_878)


if __name__ == "__main__":
    unittest.main()

"""Recovery buffer: observed coins, no invented claims.

Before this slice ``fund_escrow`` inferred the stability buffer
from the sign of the loss.  Measured on the canonical vault (mint
100,000 cents, entry 10,000,000, lock 2,000,580 satoshis, a
580-satoshi buffer sized at 58 entry cents): a no-loss spend with
NO hedge-provider output and no fund output created 47 claimable
hedge-provider cents and an 11-cent fund claim; a loss released
58 cents "to the holder" on top of whatever the holder leg held;
three accrued days (24 cents: 20 hedge provider, 4 fund) plus a
no-loss spend that paid the hedge provider nothing left 48
claimable and 10 fund cents, claimable from no named coins.

The oracle is that vault stated by hand and the conservation the
chain itself enforces -- never the producer's formulas copied
back.  The buffer satoshis are unobservable in an unsegregated
one-coin lock, so the assertions are about what must NOT be
created, what accrued amounts must survive exact and frozen, and
the observed coins conserving to the satoshi.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cet_terms  # noqa: E402
from cet_terms import CetRefused  # noqa: E402
from engine_exits import replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import MINT, PRICE, vault_id  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

TOTAL = 2_000_580
# holder 1,000,000 sats = par 100,000 cents at PRICE; no HP output;
# the fee took the other 1,000,580.  The 580 buffer satoshis fit
# wholly in the holder leg, wholly in the fee, or split: that is
# the unobservability, in numbers.
NO_LOSS = {"buffer_sats": 580, "total_sats": TOTAL,
           "holder_escrow_sats": 1_000_000, "hp_output_sats": 0,
           "network_fee_sats": 1_000_580, "price_cents_per_btc": PRICE}


def ledger(**kw):
    out = TokenLedger()
    out.activate_vault("v1", "alice", "henry", MINT, "lock",
                       mint_fee_bps=0, **kw)
    return out


def recover(out, obs=NO_LOSS, holder=100_000, hp=0):
    return out.record_l1_settlement_without_roll(
        "v1", holder, hp, "escrow", buffer_recovery=copy.deepcopy(obs))


class ObservationTests(unittest.TestCase):
    def test_the_coins_exactly_and_nobody_attributed(self):
        self.assertEqual(cet_terms.recovery_buffer_observation(
            MINT, PRICE, TOTAL, 1_000_000, 0, PRICE), NO_LOSS)
        # Zero fee and a fee of most of the lock are both recovery:
        # no pre-signed fee is demanded of a spend nobody presigned.
        obs = cet_terms.recovery_buffer_observation(
            MINT, PRICE, TOTAL, 900_000, 1_100_580, PRICE)
        self.assertEqual(obs["network_fee_sats"], 0)
        self.assertEqual(obs["buffer_sats"], 580)

    def test_divergent_and_hostile_refused_by_bound(self):
        bad = [(MINT, PRICE, TOTAL, TOTAL + 1, 0, PRICE),   # past lock
               (MINT, PRICE, 1_999_999, 1_000_000, 0, PRICE),  # < 2C
               (MINT, PRICE, TOTAL, 0, 0, PRICE),           # no escrow
               (MINT, PRICE, 10 ** 200_000, 1, 0, PRICE),   # hostile
               (10 ** 200_000, PRICE, TOTAL, 1, 0, PRICE),
               (MINT, PRICE, TOTAL, 1, 0, 2 ** 64),         # past u64
               (MINT, PRICE, TOTAL, True, 0, PRICE),        # bool
               (MINT, PRICE, TOTAL, 1, -1, PRICE)]
        for args in bad:
            with self.assertRaises(CetRefused):
                cet_terms.recovery_buffer_observation(*args)


class EngineBooksTests(unittest.TestCase):
    def assert_no_claims(self, v):
        self.assertEqual(
            (v["fee_sink_hp_claimable_cents"],
             v["stability_fund_claim_cents"],
             v["stability_buffer_to_holder_cents"],
             v["stability_buffer_refunded_cents"],
             v["stability_buffer_remaining_cents"]), (0, 0, 0, 0, 0))

    def test_no_loss_no_hp_output_creates_no_claim(self):
        # The measured defect: 47 + 11 invented cents here, before.
        out = ledger()
        result = recover(out)
        v = out.vault_record("v1")
        self.assert_no_claims(v)
        record = v["stability_buffer_recovery"]
        self.assertEqual(record["unattributed_buffer_cents"], 58)
        self.assertEqual(record["claims_created_cents"], 0)
        self.assertEqual(record["buffer_valuation_cents"], 58)
        self.assertEqual(record["attribution"],
                         "unobservable_unsegregated_lock")
        self.assertEqual(result["buffer_recovery"], record)
        with self.assertRaises(TokenLedgerError):
            out.claim_fee_sink("v1", "henry")
        self.assertTrue(out.audit())

    def test_a_loss_releases_nothing_on_top_of_the_leg(self):
        out = ledger()
        obs = {**NO_LOSS, "holder_escrow_sats": 900_000,
               "hp_output_sats": 1_000_000, "network_fee_sats": 100_580}
        result = recover(out, obs, holder=90_000, hp=100_000)
        self.assertEqual(result["global_loss_added_cents"], 10_000)
        # The observed HP output is booked as itself, whole, to
        # BULL2 -- not split by a guessed buffer share.
        self.assertEqual(result["bull2_leg_distribution_cents"],
                         {"henry": 100_000})
        self.assert_no_claims(out.vault_record("v1"))
        self.assertTrue(out.audit())

    def test_prior_accrual_frozen_exact_never_paid_twice(self):
        out = ledger()
        out.accrue_stability_fee("v1", 3)     # 24c: 20 HP, 4 fund
        recover(out)                          # paid the HP nothing
        v = out.vault_record("v1")
        self.assert_no_claims(v)
        record = v["stability_buffer_recovery"]
        self.assertEqual((record["accrued_days"],
                          record["accrued_fees_cents"],
                          record["unattributed_buffer_cents"]),
                         (3, 24, 34))
        self.assertEqual(record["unresolved_accrued_claims_cents"],
                         {"hp_claimable_cents": 20,
                          "fund_claim_cents": 4})
        with self.assertRaises(TokenLedgerError):
            out.claim_fee_sink("v1", "henry")
        self.assertTrue(out.audit())
        again = TokenLedger.from_dict(copy.deepcopy(out.to_dict()))
        self.assertEqual(
            again.vault_record("v1")["stability_buffer_recovery"],
            record)

    def test_accrual_claimed_before_the_spend_stays_distributed(self):
        out = ledger()
        out.accrue_stability_fee("v1", 3)
        out.claim_fee_sink("v1", "henry")     # 20, while coins existed
        recover(out)
        v = out.vault_record("v1")
        self.assertEqual(v["fee_sink_distributed_to_hp_cents"], 20)
        self.assertEqual(
            v["stability_buffer_recovery"]
            ["unresolved_accrued_claims_cents"],
            {"hp_claimable_cents": 0, "fund_claim_cents": 4})
        self.assertTrue(out.audit())

    def test_haircut_guess_reversed_by_name(self):
        out = ledger()
        out.apply_haircut("v1", 1000)         # released 58 "to holder"
        recover(out, {**NO_LOSS, "holder_escrow_sats": 900_000,
                      "network_fee_sats": 1_100_580}, holder=90_000)
        v = out.vault_record("v1")
        self.assert_no_claims(v)
        record = v["stability_buffer_recovery"]
        self.assertEqual(record["prior_buffer_cents_reversed"],
                         {"to_holder_cents": 58, "refunded_cents": 0})
        self.assertEqual(record["unattributed_buffer_cents"], 58)
        self.assertTrue(out.audit())

    def test_divergent_observations_book_nothing(self):
        cases = [
            ({**NO_LOSS, "network_fee_sats": 1_000_579}, 100_000, 0),
            ({**NO_LOSS, "buffer_sats": TOTAL + 1}, 100_000, 0),
            (NO_LOSS, 99_999, 0),             # legs are not the coins
            (NO_LOSS, 100_000, 1),
            ({**NO_LOSS, "extra": 1}, 100_000, 0),
            ({**NO_LOSS, "total_sats": 10 ** 200_000}, 100_000, 0),
            ({**NO_LOSS, "holder_escrow_sats": True}, 100_000, 0),
        ]
        for obs, holder, hp in cases:
            out = ledger()
            with self.assertRaises(TokenLedgerError):
                recover(out, obs, holder, hp)
            v = out.vault_record("v1")
            self.assertEqual(v["state"], "ACTIVE")
            self.assertEqual(v["stability_buffer_remaining_cents"], 58)

    def test_presigned_and_recovered_at_once_refused(self):
        out = ledger()
        with self.assertRaises(TokenLedgerError):
            out.record_l1_settlement_without_roll(
                "v1", 100_000, 0, "x",
                buffer_settlement={"any": 1},
                buffer_recovery=copy.deepcopy(NO_LOSS))
        self.assertEqual(out.vault_record("v1")["state"], "ACTIVE")


class WiredAndReplayTests(unittest.TestCase):
    def _settled_world(self):
        w = ExitWorld()
        w.mint()
        # Par to escrow, no HP output: the old wired books created
        # the 47 + 11 here.
        out, _record, _tx = w.settle(sats=1_000_000, hp=False)
        self.assertEqual(out["buffer_recovery"], NO_LOSS)
        v = w.system.vault_record(vault_id(1))
        self.assertEqual(
            (v["fee_sink_hp_claimable_cents"],
             v["stability_fund_claim_cents"],
             v["stability_buffer_to_holder_cents"]), (0, 0, 0))
        self.assertEqual(
            v["stability_buffer_recovery"]["unattributed_buffer_cents"],
            58)
        self.assertEqual(w.system.exit_state()["pool_sats"], 1_000_000)
        return w

    def test_fund_escrow_books_the_observation_not_the_loss(self):
        self._settled_world()

    def test_a_hand_edited_recovery_satoshi_fails_the_load(self):
        w = self._settled_world()
        log = copy.deepcopy(w.system.exit_state()["log"])
        replay_exit_log(copy.deepcopy(log), {})      # as written: fine
        for field in ("buffer_sats", "holder_escrow_sats",
                      "network_fee_sats", "price_cents_per_btc"):
            edited = copy.deepcopy(log)
            edited[0]["buffer_recovery"][field] += (
                TOTAL if field == "buffer_sats" else 1)
            with self.assertRaises(WiringRefused, msg=field):
                replay_exit_log(edited, {})
        # Absent is a store written before the record, as written.
        legacy = copy.deepcopy(log)
        del legacy[0]["buffer_recovery"]
        replay_exit_log(legacy, {})


if __name__ == "__main__":
    unittest.main()

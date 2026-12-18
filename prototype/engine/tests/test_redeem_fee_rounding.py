"""Redeem-fee rounding: slicing must never reduce the fee.

Regression for the floor formula ``amount * 10 // 10_000``: at
10 bps a redeem of 999 cents paid a fee of 0, so any amount sliced
into pieces of at most 999 cents redeemed fee-free in every engine
exit path that charges the redeem fee (vault redeem, forced exit,
escrow redeem, and the FIFO forced-redemption queue).

The fee now rounds up: ``ceil(amount * 10 / 10_000)``, which for a
positive amount is at least 1 cent without a separate minimum.
Ceiling is superadditive (``ceil(a) + ceil(b) >= ceil(a + b)``),
so no slicing of a total can pay less than the total in one redeem,
and the overcharge against the exact 10 bps is strictly under
1 cent per redeem. The price is at the dust end, pinned below
rather than hidden: a 1-cent redeem pays its whole cent as fee and
claims 0, and a 100-cent redeem pays 1 cent (100 bps effective).
Holders aggregate dust; no integer-cent formula with a nonzero
minimum fee can do better for a lone cent.

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from token_ledger import (  # noqa: E402
    FORCE_EXIT_WINDOW_BLOCKS,
    FORCE_EXIT_WINDOW_SECONDS,
    KEEPER_POOL_ACCOUNT,
    ORACLE_POOL_ACCOUNT,
    AuditError,
    TokenLedger,
)

T = 1_700_000_000


def ledger_with(mint_cents, vault_id="v1", user="alice"):
    """One fee-free-mint vault, so the user holds the full gross."""
    ledger = TokenLedger()
    ledger.activate_vault(vault_id, user, "henry", mint_cents,
                          f"lock-{vault_id}", mint_fee_bps=0)
    return ledger


class VaultRedeemSlicingTest(unittest.TestCase):
    def test_999_cent_slices_pay_no_less_than_the_whole(self):
        # 99,900 cents: exact fee 99.9. Whole, ceiling pays 100
        # (floor paid 99). As 100 slices of 999, floor paid 0 total;
        # ceiling pays 1 per slice, 100 total -- slicing gains
        # nothing and the net claim is identical.
        whole = ledger_with(99_900).redeem("v1", "alice", 99_900)
        self.assertEqual(whole["fee_cents"], 100)
        sliced = ledger_with(99_900)
        results = [sliced.redeem("v1", "alice", 999) for _ in range(100)]
        self.assertEqual([r["fee_cents"] for r in results], [1] * 100)
        self.assertEqual(sum(r["fee_cents"] for r in results),
                         whole["fee_cents"])
        self.assertEqual(sum(r["net_claim_cents"] for r in results),
                         whole["net_claim_cents"])
        self.assertEqual(sliced.vault_record("v1")["state"], "CLOSED")
        self.assertEqual(sliced.vault_record("v1")["redeem_fees_cents"],
                         100)
        self.assertTrue(sliced.audit())

    def test_no_partition_of_a_total_pays_less(self):
        total = 12_345
        whole_fee = ledger_with(total).redeem(
            "v1", "alice", total)["fee_cents"]
        self.assertEqual(whole_fee, 13)  # ceil(12.345); floor was 12
        partitions = {
            # 12 slices of 999 + 357: floor paid 0; ceiling 12 + 1.
            tuple([999] * 12 + [357]): 13,
            # Exact-thousand slices plus dust: 12 + 1.
            tuple([1_000] * 12 + [345]): 13,
            # Two halves, each rounded up: 7 + 7, one cent MORE
            # than the whole -- slicing can only cost, never save.
            (6_172, 6_173): 14,
            # Nearly all at once plus a lone cent: 13 + 1.
            (12_344, 1): 14,
        }
        for pieces, expected in partitions.items():
            self.assertEqual(sum(pieces), total)
            ledger = ledger_with(total)
            paid = sum(ledger.redeem("v1", "alice", piece)["fee_cents"]
                       for piece in pieces)
            self.assertEqual(paid, expected, pieces)
            self.assertGreaterEqual(paid, whole_fee, pieces)
            self.assertTrue(ledger.audit())

    def test_small_amounts_exact_table_and_dust(self):
        # (gross, fee): ceiling of gross/1,000. Multiples of 1,000
        # are unchanged from the floor formula; everything else
        # pays exactly one cent more than floor did. A 1-cent redeem
        # claims 0 -- the stated dust price of a nonzero minimum,
        # never a free exit and never a stranded vault (rejecting
        # it would strand a 1-cent remainder forever).
        table = [(1, 1), (2, 1), (100, 1), (999, 1), (1_000, 1),
                 (1_001, 2), (1_999, 2), (2_000, 2), (100_001, 101)]
        for gross, fee in table:
            ledger = ledger_with(200_000)
            result = ledger.redeem("v1", "alice", gross)
            self.assertEqual(result["fee_cents"], fee, gross)
            self.assertEqual(result["net_claim_cents"], gross - fee,
                             gross)
            self.assertEqual(
                result["fee_to_insurance_fund_cents"]
                + result["fee_to_fee_sink_cents"], fee, gross)
            self.assertTrue(ledger.audit())

    def test_one_cent_fee_split_sums_exactly_fund_gets_nothing(self):
        # Known split limit, pre-existing and not fixed by ceiling:
        # the fund share still floors (floor(1 * 50%) = 0), so a
        # 1-cent fee goes whole to the sink, and the keeper share
        # floors again (floor(1 * 60%) = 0), so the oracle pool
        # takes it all. Slicing into 1,000-cent pieces therefore
        # still starves the insurance fund at no cost to the slicer
        # (100,000 in one redeem: fee 100, fund 50; as 100 pieces
        # of 1,000: fee 100, fund 0). Closing that needs a global
        # remainder carry across fees, not a different rounding of
        # one fee -- recorded here so the limit is measured.
        ledger = ledger_with(200_000)
        result = ledger.redeem("v1", "alice", 999)
        self.assertEqual(result["fee_cents"], 1)
        self.assertEqual(result["fee_to_insurance_fund_cents"], 0)
        self.assertEqual(result["fee_to_fee_sink_cents"], 1)
        self.assertEqual(ledger.satd_balance(KEEPER_POOL_ACCOUNT), 0)
        self.assertEqual(ledger.satd_balance(ORACLE_POOL_ACCOUNT), 1)
        self.assertEqual(ledger.satd_supply(), 200_000 - 998)
        self.assertTrue(ledger.audit())


class ForcedExitTest(unittest.TestCase):
    def _force_exit(self, ledger):
        ledger.request_force_exit("v1", "alice", T)
        return ledger.execute_force_exit(
            "v1", "alice", T + FORCE_EXIT_WINDOW_SECONDS)

    def test_forced_exit_keeps_full_redeem_economics_off_multiple(self):
        # 100,500 cents: exact fee 100.5, ceiling 101 either way.
        # Keeping floor here would make forced exit the one fee
        # dodge the design says it never is, and the user does
        # choose the remainder, by partial-redeeming first.
        redeemed = ledger_with(100_500).redeem("v1", "alice", 100_500)
        ledger = ledger_with(100_500)
        forced = self._force_exit(ledger)
        self.assertEqual(forced["fee_cents"], 101)
        self.assertEqual(forced["fee_cents"], redeemed["fee_cents"])
        self.assertEqual(forced["net_claim_cents"],
                         redeemed["net_claim_cents"])
        self.assertEqual(forced["fee_to_insurance_fund_cents"],
                         redeemed["fee_to_insurance_fund_cents"])
        self.assertEqual(forced["fee_to_fee_sink_cents"],
                         redeemed["fee_to_fee_sink_cents"])
        self.assertTrue(ledger.audit())

    def test_redeem_down_to_999_then_force_exit_saves_nothing(self):
        # The dodge ceiling closes: redeem 100,000 (fee 100), leave
        # 999, force-exit the remainder. Floor charged 0 on the
        # remainder; ceiling charges 1, and 101 total is exactly
        # the whole 100,999 in one redeem (ceil(100.999)).
        whole = ledger_with(100_999).redeem("v1", "alice", 100_999)
        self.assertEqual(whole["fee_cents"], 101)
        ledger = ledger_with(100_999)
        first = ledger.redeem("v1", "alice", 100_000)
        forced = self._force_exit(ledger)
        self.assertEqual(forced["burned_cents"], 999)
        self.assertEqual(forced["fee_cents"], 1)
        self.assertEqual(first["fee_cents"] + forced["fee_cents"],
                         whole["fee_cents"])
        self.assertTrue(ledger.audit())

    def test_one_cent_remainder_exits_instead_of_stranding(self):
        ledger = ledger_with(1)
        forced = self._force_exit(ledger)
        self.assertEqual(forced["fee_cents"], 1)
        self.assertEqual(forced["net_claim_cents"], 0)
        self.assertEqual(ledger.vault_record("v1")["state"], "CLOSED")
        self.assertTrue(ledger.audit())


class EscrowAndQueueTest(unittest.TestCase):
    def _escrow(self, mint_cents):
        ledger = ledger_with(mint_cents)
        # Holder leg covers the obligation in full: no socialised
        # loss, so the fee is the only deduction measured here.
        ledger.record_l1_settlement_without_roll(
            "v1", mint_cents, 0, "cet")
        return ledger

    def test_escrow_slices_pay_no_less_than_the_whole(self):
        whole = self._escrow(99_900).redeem_escrow("alice", 99_900)
        self.assertEqual(whole["fee_cents"], 100)
        sliced = self._escrow(99_900)
        results = [sliced.redeem_escrow("alice", 999)
                   for _ in range(100)]
        self.assertEqual(sum(r["fee_cents"] for r in results), 100)
        self.assertEqual(sum(r["net_claim_cents"] for r in results),
                         whole["net_claim_cents"])
        self.assertTrue(sliced.audit())

    def test_forced_redeem_queue_slices_pay_no_less(self):
        # 9,990 whole: ceil(9.99) = 10. Ten queued requests of 999
        # paid 0 under floor; each now pays 1 at execution.
        whole_ledger = ledger_with(100_000)
        request = whole_ledger.request_forced_redeem("alice", 9_990, 0)
        whole = whole_ledger.execute_forced_redeem(
            request["request_id"], FORCE_EXIT_WINDOW_BLOCKS)
        self.assertEqual(whole["fee_cents"], 10)
        sliced = ledger_with(100_000)
        requests = [sliced.request_forced_redeem("alice", 999, 0)
                    for _ in range(10)]
        results = [sliced.execute_forced_redeem(
                       r["request_id"], FORCE_EXIT_WINDOW_BLOCKS)
                   for r in requests]
        self.assertEqual([r["fee_cents"] for r in results], [1] * 10)
        self.assertEqual(sum(r["net_claim_cents"] for r in results),
                         whole["net_claim_cents"])
        self.assertTrue(sliced.audit())


class AuditRederivationTest(unittest.TestCase):
    def test_audit_replays_ceiling_and_rejects_a_floor_state(self):
        # audit() has no second copy of the formula: it replays the
        # event log through the same methods, so a serialized state
        # hand-edited back to the floor fee (0 on 999) no longer
        # re-derives and is refused, not quietly accepted.
        ledger = ledger_with(200_000)
        ledger.redeem("v1", "alice", 999)
        self.assertTrue(ledger.audit())
        restored = TokenLedger.from_dict(copy.deepcopy(ledger.to_dict()))
        self.assertEqual(restored.to_dict(), ledger.to_dict())
        floored = ledger.to_dict()
        floored["vaults"]["v1"]["redeem_fees_cents"] = 0
        with self.assertRaises(AuditError):
            TokenLedger.from_dict(floored)


if __name__ == "__main__":
    unittest.main()

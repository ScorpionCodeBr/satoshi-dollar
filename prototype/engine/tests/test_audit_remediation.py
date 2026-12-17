"""Audit remediation 2026-12-17: buffer, escrow loss, BULL2, queue."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from supply_cap import CLEAN_BLOCKS_REQUIRED, SupplyCap  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

M = 1_000_000


def vault(l, vid="v1", user="alice", hp="henry", **kw):
    kw.setdefault("mint_fee_bps", 0)
    return l.activate_vault(vid, user, hp, M, f"lock-{vid}", **kw)


class BufferTest(unittest.TestCase):
    def test_no_satd_balance_is_billed_and_holder_redeems_full(self):
        l = TokenLedger(); vault(l)
        l.transfer_satd("alice", "buyer", M)  # user holds nothing
        r = l.accrue_stability_fee("v1", 7)   # old code: insufficient
        self.assertEqual(r["payer"], "prefunded_buffer")
        self.assertEqual(l.satd_balance("buyer"), M)
        self.assertEqual(l.satd_supply(), M)
        self.assertEqual(l.redeem("v1", "buyer", M)["net_claim_cents"],
                         M - 1_000)  # redeem fee only
        self.assertTrue(l.audit())

    def test_buffer_conservation_and_cycle_bound(self):
        l = TokenLedger(); vault(l)
        with self.assertRaises(TokenLedgerError):
            l.accrue_stability_fee("v1", 8)
        l.accrue_stability_fee("v1", 7)
        v = l.vault_record("v1")
        self.assertEqual(v["stability_buffer_initial_cents"],
                         v["stability_buffer_remaining_cents"]
                         + v["stability_fees_cents"])
        self.assertEqual(v["stability_fees_cents"],
                         v["fee_sink_hp_claimable_cents"]
                         + v["stability_fund_claim_cents"])

    def test_underfunded_buffer_and_negotiated_rate(self):
        l = TokenLedger()
        with self.assertRaises(TokenLedgerError):
            vault(l, stability_buffer_cents=1)
        vault(l, stability_bps_annual=0)  # competitive zero is legal
        self.assertEqual(l.vault_record("v1")
                         ["stability_buffer_initial_cents"], 0)

    def test_fee_sink_allocated_keeper_oracle(self):
        l = TokenLedger()
        l.activate_vault("v1", "alice", "henry", M, "lock")
        self.assertEqual(l.satd_balance("system:keeper-pool"), 300)
        self.assertEqual(l.satd_balance("system:oracle-pool"), 200)
        self.assertEqual(l.fund_balance(), 500)


class EscrowLossTest(unittest.TestCase):
    def _setup(self):
        l = TokenLedger(); vault(l); vault(l, "v2", "carol", "dave")
        l.transfer_satd("alice", "buyer", M)
        l.record_l1_settlement_without_roll("v1", 800_000, 0, "cet")
        return l

    def test_loss_order_independence(self):
        a = self._setup()
        x = a.redeem_escrow("buyer", 500_000)["global_loss_cents"]
        y = a.redeem("v2", "carol", 500_000)["global_loss_cents"]
        b = self._setup()  # healthy vault first: no escape
        y2 = b.redeem("v2", "carol", 500_000)["global_loss_cents"]
        x2 = b.redeem_escrow("buyer", 500_000)["global_loss_cents"]
        self.assertEqual((x, y), (x2, y2)); self.assertEqual(x, 50_000)
        self.assertTrue(a.audit() and b.audit())

    def test_bull2_seller_cannot_keep_leg(self):
        l = TokenLedger(); vault(l)
        l.transfer_bull2("v1", "henry", "bullbuyer", M)
        r = l.record_l1_settlement_without_roll("v1", M, 1_300_000, "cet")
        self.assertEqual(r["bull2_leg_distribution_cents"],
                         {"bullbuyer": 1_300_000})

    def test_bull2_partial_distribution_exact(self):
        l = TokenLedger(); vault(l)
        l.transfer_bull2("v1", "henry", "bea", 333_333)
        r = l.record_l1_settlement_without_roll("v1", M, 100_001, "cet")
        self.assertEqual(sum(r["bull2_leg_distribution_cents"].values()),
                         100_001)


class FundAndQueueTest(unittest.TestCase):
    def test_sweep_separates_units(self):
        l = TokenLedger(); l.activate_vault("v1", "alice", "henry", M, "x")
        r = l.sweep_fund_to_btc(500, 9_000_000, "sweep-tx")
        self.assertEqual(r["reserve_btc_sats_added"], 5_555)
        self.assertEqual(l.fund_status()["pending_satd_fees_cents"], 0)
        self.assertTrue(l.audit())

    def test_secondary_holder_forced_redeem_fifo_blocks(self):
        l = TokenLedger(); vault(l); vault(l, "v2", "carol", "dave")
        l.transfer_satd("alice", "buyer", 600_000)
        q = l.request_forced_redeem("buyer", 600_000, 900_000)
        self.assertEqual(q["executable_at_block"], 901_008)
        with self.assertRaises(TokenLedgerError):
            l.execute_forced_redeem(q["request_id"], 901_007)
        r = l.execute_forced_redeem(q["request_id"], 901_008)
        self.assertEqual(r["allocations"],
                         [{"vault_id": "v1", "cents": 600_000}])
        self.assertTrue(l.audit())

    def test_queue_strict_fifo_and_locked_balance(self):
        l = TokenLedger(); vault(l)
        a = l.request_forced_redeem("alice", 100, 0)
        b = l.request_forced_redeem("alice", 100, 0)
        with self.assertRaises(TokenLedgerError):
            l.execute_forced_redeem(b["request_id"], 2_000)
        l.execute_forced_redeem(a["request_id"], 2_000)


class CapTest(unittest.TestCase):
    def test_autonomous_tiers(self):
        c = SupplyCap(0)
        self.assertFalse(c.try_advance(CLEAN_BLOCKS_REQUIRED - 1))
        c.record_adverse_event(CLEAN_BLOCKS_REQUIRED, "insurance_draw")
        self.assertFalse(c.try_advance(2 * CLEAN_BLOCKS_REQUIRED - 1))
        self.assertTrue(c.try_advance(2 * CLEAN_BLOCKS_REQUIRED))
        self.assertEqual(c.cap_cents, 1_000_000_00)
        self.assertFalse(c.can_mint(c.cap_cents, 1))


if __name__ == "__main__":
    unittest.main()

"""Tests for the Phase 1 -> Phase 2 vault bridge (vault_bridge.py).

Records are built by driving the real Phase 1 ledger
(prototype/cli/ledger.py) exactly as its own tests do -- bip340 keys
from secrets 1/2/3, offline-fixture funding (labelled as such), and
oracle.build_attestation -- then synced through the bridge into the
emulated Phase 2 engine. Every number pinned here is either a spec
section 8 vector or arithmetic on the $10,000 / $90,000 vault.

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v

No network, no node, no funds: fixture funding only, never Signet.
"""

import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_DIR = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(ENGINE_DIR))
sys.path.insert(0, ENGINE_DIR)
sys.path.insert(0, os.path.join(REPO, "prototype", "cli"))
sys.path.insert(0, os.path.join(REPO, "prototype", "satd-oracle"))

import bip340  # noqa: E402
import ledger as phase1  # noqa: E402
import oracle  # noqa: E402
from token_ledger import (  # noqa: E402
    FEE_SINK_ACCOUNT,
    TokenLedger,
)
from vault_bridge import (  # noqa: E402
    BridgeError,
    VaultBridge,
    account_for_pubkey,
)

SECRET_1 = (1).to_bytes(32, "big")
SECRET_2 = (2).to_bytes(32, "big")
SECRET_3 = (3).to_bytes(32, "big")
USER_PK = bip340.compressed_pubkey(SECRET_1)
HP_PK = bip340.compressed_pubkey(SECRET_2)
ORACLE_PK = bip340.pubkey_from_secret(SECRET_3)
USER_ACCOUNT = "pk:" + USER_PK.hex()
HP_ACCOUNT = "pk:" + HP_PK.hex()
CREATED = 1_796_000_000
MINT = 1_000_000        # $10,000 in cents
P0 = 9_000_000          # $90,000 in cents

_fixture_counter = [0]


def attestation(vault_id, price_cents, end=CREATED + 3600,
                attestation_type="settlement"):
    return oracle.build_attestation(
        oracle_secret=SECRET_3,
        oracle_set_id_hex=oracle.oracle_set_id(ORACLE_PK).hex(),
        vault_id_hex=vault_id,
        attestation_type=attestation_type,
        price_cents=price_cents,
        twap_start=end - 3600,
        twap_end=end,
        sources=["binance", "coinbase", "kraken", "bitstamp"],
    )


def active_vault(led, created_at=CREATED, mint_cents=MINT):
    """Propose + fixture-fund + activate one Phase 1 vault."""
    _fixture_counter[0] += 1
    n = _fixture_counter[0]
    vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK, mint_cents=mint_cents,
                        p0_cents=P0, created_at=created_at)
    led.fund(vault["vault_id"], user_txid=f"fixture-user-{n}",
             hp_txid=f"fixture-hp-{n}", user_confirmations=1,
             hp_confirmations=1, mode="offline-fixture",
             now=created_at)
    led.activate(vault["vault_id"], now=created_at)
    return led.status(vault["vault_id"])


class ActivationTest(unittest.TestCase):
    def test_activation_sync_balances_and_fixture_labelling(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        result = bridge.sync_activation(record)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["funding_mode"], "offline-fixture")
        self.assertTrue(result["offline_fixture"])
        self.assertIn("offline-fixture", result["funding_note"])
        self.assertIn("never be presented as Signet",
                      result["funding_note"])
        self.assertTrue(result["lock_proof_id"].startswith("lock:"))
        self.assertEqual(len(result["lock_proof_id"]), 5 + 64)
        self.assertEqual(result["user_account"], USER_ACCOUNT)
        self.assertEqual(result["hp_account"], HP_ACCOUNT)
        engine = bridge.ledger
        # Mint fee 10 bps of 1,000,000 = 1,000, split 500/500.
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 999_000)
        self.assertEqual(engine.fund_balance(), 500)
        self.assertEqual(engine.fee_sink_balance(), 500)
        self.assertEqual(engine.satd_supply(), 1_000_000)
        # BULL2 issued 1:1 to the hp account.
        self.assertEqual(
            engine.bull2_balance(record["vault_id"], HP_ACCOUNT),
            1_000_000)
        self.assertTrue(engine.audit())
        # Idempotent re-sync: no state change at all.
        before = engine.to_dict()
        again = bridge.sync_activation(led.status(record["vault_id"]))
        self.assertEqual(again["status"], "already_synced")
        self.assertEqual(engine.to_dict(), before)

    def test_account_derivation(self):
        self.assertEqual(account_for_pubkey(USER_PK.hex()),
                         USER_ACCOUNT)
        for bad in ("", "02" + "zz" * 32, "04" + "11" * 32,
                    USER_PK.hex()[:-2], None, 123):
            with self.assertRaises(BridgeError):
                account_for_pubkey(bad)

    def test_flagged_audit_record_rejected_nothing_minted(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        flagged = copy.deepcopy(record)
        flagged["audit"] = {"clean": False, "flags": ["terms_mismatch"],
                            "duplicate_txids": [], "ledger_flags": []}
        with self.assertRaises(BridgeError):
            bridge.sync_activation(flagged)
        missing = copy.deepcopy(record)
        del missing["audit"]
        with self.assertRaises(BridgeError):
            bridge.sync_activation(missing)
        self.assertEqual(bridge.ledger.satd_supply(), 0)
        self.assertEqual(bridge.ledger.vault_ids(), [])
        self.assertEqual(bridge.registry, {})

    def test_divergent_fingerprint_resync_rejected(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        before = bridge.ledger.to_dict()
        divergent = copy.deepcopy(record)
        divergent["funding"]["user_txid"] = "fixture-user-other"
        with self.assertRaises(BridgeError):
            bridge.sync_activation(divergent)
        self.assertEqual(bridge.ledger.to_dict(), before)
        # A fixture record relabelled as Signet is rejected too:
        # fixture txids are not 64-hex.
        relabelled = copy.deepcopy(record)
        relabelled["funding"]["mode"] = "signet"
        with self.assertRaises(BridgeError):
            bridge.sync_activation(relabelled)
        self.assertEqual(bridge.ledger.to_dict(), before)

    def test_engine_vault_unknown_to_registry_rejected(self):
        led = phase1.Ledger()
        record = active_vault(led)
        engine = TokenLedger()
        engine.activate_vault(record["vault_id"], "alice", "henry",
                              MINT, lock_proof_id="lock-manual")
        bridge = VaultBridge(engine)
        with self.assertRaises(BridgeError):
            bridge.sync_activation(record)
        self.assertEqual(engine.satd_balance("alice"), 999_000)


class RollTest(unittest.TestCase):
    def _rolled(self, bridge, led, record, new_funding=True):
        kwargs = {}
        if new_funding:
            _fixture_counter[0] += 1
            n = _fixture_counter[0]
            kwargs["new_funding"] = dict(
                user_txid=f"fixture-user-{n}",
                hp_txid=f"fixture-hp-{n}",
                user_confirmations=1, hp_confirmations=1,
                mode="offline-fixture")
        old, new, _detail = led.roll(
            record["vault_id"],
            attestation(record["vault_id"], 11_700_000),  # +30%
            ORACLE_PK, now=CREATED + 3600, **kwargs)
        return led.status(old["vault_id"]), led.status(new["vault_id"])

    def test_roll_sync_supply_unchanged_series_swapped(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        old, new = self._rolled(bridge, led, record)
        # The successor must not mint through sync_activation.
        with self.assertRaises(BridgeError):
            bridge.sync_activation(new)
        self.assertEqual(bridge.ledger.satd_supply(), MINT)
        result = bridge.sync_roll(old, new)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["funding_mode"], "offline-fixture")
        self.assertTrue(result["offline_fixture"])
        # Phase 1 successor booked a 1,000-cent mint fee; the engine
        # roll charged none (spec 11.7 open) and says so.
        self.assertEqual(result["phase1_successor_mint_fee_cents"], 0)
        self.assertEqual(new["satd_minted_cents"], MINT)
        self.assertEqual(result["roll_fee_charged_cents"], 0)
        engine = bridge.ledger
        self.assertEqual(engine.satd_supply(), MINT)
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 999_000)
        self.assertEqual(engine.fund_balance(), 500)
        self.assertEqual(engine.fee_sink_balance(), 500)
        old_engine = engine.vault_record(old["vault_id"])
        self.assertEqual(old_engine["state"], "ROLLED")
        self.assertEqual(old_engine["rolled_to"], new["vault_id"])
        self.assertEqual(old_engine["bull2_settlement_claims"],
                         {HP_ACCOUNT: MINT})
        self.assertEqual(engine.bull2_supply(old["vault_id"]), 0)
        new_engine = engine.vault_record(new["vault_id"])
        self.assertEqual(new_engine["state"], "ACTIVE")
        self.assertEqual(new_engine["rolled_from"], old["vault_id"])
        self.assertEqual(
            engine.bull2_balance(new["vault_id"], HP_ACCOUNT), MINT)
        self.assertTrue(engine.audit())
        # Idempotent re-sync of the same roll.
        before = engine.to_dict()
        again = bridge.sync_roll(old, new)
        self.assertEqual(again["status"], "already_synced")
        self.assertEqual(engine.to_dict(), before)

    def test_roll_pending_successor_then_completes(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        old, new = self._rolled(bridge, led, record, new_funding=False)
        self.assertEqual(new["state"], "PROPOSED")
        before = bridge.ledger.to_dict()
        pending = bridge.sync_roll(old, new)
        self.assertEqual(pending["status"],
                         "pending_successor_funding")
        # Nothing changed: old still ACTIVE in the engine, successor
        # unknown, supply untouched.
        self.assertEqual(bridge.ledger.to_dict(), before)
        self.assertEqual(
            bridge.ledger.vault_record(old["vault_id"])["state"],
            "ACTIVE")
        self.assertNotIn(new["vault_id"], bridge.ledger.vault_ids())
        # Fund + activate the successor in Phase 1 (inside its 24 h
        # proposal window), then the roll completes.
        _fixture_counter[0] += 1
        n = _fixture_counter[0]
        led.fund(new["vault_id"], user_txid=f"fixture-user-{n}",
                 hp_txid=f"fixture-hp-{n}", user_confirmations=1,
                 hp_confirmations=1, mode="offline-fixture",
                 now=CREATED + 3600)
        led.activate(new["vault_id"], now=CREATED + 3600)
        result = bridge.sync_roll(old, led.status(new["vault_id"]))
        self.assertEqual(result["status"], "synced")
        self.assertEqual(bridge.ledger.satd_supply(), MINT)
        self.assertEqual(
            bridge.ledger.vault_record(new["vault_id"])["state"],
            "ACTIVE")
        self.assertTrue(bridge.ledger.audit())


class StabilityTest(unittest.TestCase):
    def test_stability_sync_delta_only(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        # 7 days: 1,000,000 * 300 bps * 7/365 floored = 575 cents.
        fee = led.accrue_stability_fee(
            record["vault_id"], days=7, now=CREATED + 7 * 86_400)
        self.assertEqual(fee, 575)
        result = bridge.sync_stability_fees(
            led.status(record["vault_id"]))
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["days_accrued_delta"], 7)
        self.assertEqual(result["fee_cents_delta"], 575)
        engine = bridge.ledger
        # Split 20% fund (115) / 80% sink (460), paid by the user.
        self.assertEqual(engine.satd_balance(USER_ACCOUNT),
                         999_000)
        self.assertEqual(engine.fund_balance(), 500)
        self.assertEqual(engine.fee_sink_balance(),
                         500)
        self.assertEqual(engine.satd_supply(), MINT)
        # Re-sync is a no-op.
        again = bridge.sync_stability_fees(
            led.status(record["vault_id"]))
        self.assertEqual(again["status"], "already_synced")
        self.assertEqual(engine.satd_balance(USER_ACCOUNT),
                         999_000)
        # Seven more days in Phase 1: cumulative 14 days = 1,150,
        # so only the 575-cent delta moves.
        led.accrue_stability_fee(
            record["vault_id"], days=7, now=CREATED + 14 * 86_400)
        # 14 days exceeds the 7-day pre-funded cycle: the bridge
        # refuses rather than billing a balance (AUD-01). Phase 1
        # records time; it cannot create buffer that was not locked.
        with self.assertRaises(BridgeError):
            bridge.sync_stability_fees(led.status(record["vault_id"]))
        self.assertTrue(engine.audit())
        # The stale 7-day record now goes backwards: rejected.
        stale = led.status(record["vault_id"])
        stale["fees"] = [e for e in stale["fees"]
                         if e["kind"] != "stability"]
        with self.assertRaises(BridgeError):
            bridge.sync_stability_fees(stale)
        # A tampered fee total is rejected before anything moves.
        tampered = led.status(record["vault_id"])
        for entry in tampered["fees"]:
            if entry["kind"] == "stability":
                entry["fee_cents"] += 1
                break
        before = engine.to_dict()
        with self.assertRaises(BridgeError):
            bridge.sync_stability_fees(tampered)
        self.assertEqual(engine.to_dict(), before)


class SettlementTest(unittest.TestCase):
    def test_redeem_needs_full_gross_then_closes(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        led.redeem(record["vault_id"],
                   attestation(record["vault_id"], 9_900_000),
                   ORACLE_PK, now=CREATED + 3600)
        settled = led.status(record["vault_id"])
        self.assertEqual(settled["settlement"]["redeem_fee_cents"],
                         1_000)
        # The user alone holds 999,000 < 1,000,000 gross: rejected,
        # engine vault still ACTIVE, nothing fabricated.
        with self.assertRaises(BridgeError):
            bridge.sync_settlement(settled, USER_ACCOUNT)
        engine = bridge.ledger
        self.assertEqual(
            engine.vault_record(record["vault_id"])["state"],
            "ACTIVE")
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 999_000)
        # A second vault for the same user tops the balance up to
        # 1,998,000; now the redeem burns the full gross.
        second = active_vault(led, created_at=CREATED + 1)
        bridge.sync_activation(second)
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 1_998_000)
        result = bridge.sync_settlement(settled, USER_ACCOUNT)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["burned_cents"], MINT)
        self.assertEqual(result["redeem_fee_cents"], 1_000)
        self.assertEqual(result["net_claim_cents"], 999_000)
        self.assertEqual(
            engine.vault_record(record["vault_id"])["state"],
            "CLOSED")
        # Redeem fee split 500/500 on top of two mint splits.
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 998_000)
        self.assertEqual(engine.fund_balance(), 1_500)
        self.assertEqual(engine.fee_sink_balance(), 1_500)
        self.assertEqual(engine.satd_supply(), 1_001_000)
        self.assertEqual(engine.bull2_supply(record["vault_id"]), 0)
        self.assertEqual(result["bull2_settlement_claims"],
                         {HP_ACCOUNT: MINT})
        self.assertTrue(engine.audit())
        again = bridge.sync_settlement(settled, USER_ACCOUNT)
        self.assertEqual(again["status"], "already_synced")

    def test_off_multiple_mint_phase1_floor_engine_ceiling(self):
        # Mint 1,000,500: Phase 1 floors its one-per-vault redeem
        # fee to 1,000; the engine rounds up to 1,001, because floor
        # let partial redeems be sliced into 999-cent pieces and pay
        # nothing. The bridge must validate the genuine record
        # against the SOURCE formula -- expecting the engine's
        # ceiling would reject it -- and report both fees. If
        # Phase 1 moves to ceiling, this test and the bridge
        # expectation move in the same change.
        led = phase1.Ledger()
        record = active_vault(led, mint_cents=1_000_500)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        bridge.sync_activation(active_vault(led, created_at=CREATED + 1))
        led.redeem(record["vault_id"],
                   attestation(record["vault_id"], 9_900_000),
                   ORACLE_PK, now=CREATED + 3600)
        settled = led.status(record["vault_id"])
        self.assertEqual(settled["settlement"]["redeem_fee_cents"],
                         1_000)
        result = bridge.sync_settlement(settled, USER_ACCOUNT)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["burned_cents"], 1_000_500)
        self.assertEqual(result["phase1_redeem_fee_cents"], 1_000)
        self.assertEqual(result["redeem_fee_cents"], 1_001)
        self.assertEqual(result["net_claim_cents"], 1_000_500 - 1_001)
        self.assertTrue(bridge.ledger.audit())

    def test_maturity_settle_close_path(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        # Second vault so the presenter can burn the full gross.
        bridge.sync_activation(active_vault(led, created_at=CREATED + 1))
        at = CREATED + 604_800
        led.settle(record["vault_id"],
                   attestation(record["vault_id"], 9_900_000, end=at,
                               attestation_type="maturity"),
                   ORACLE_PK, now=at)
        settled = led.status(record["vault_id"])
        self.assertEqual(settled["settlement"]["trigger"], "maturity")
        result = bridge.sync_settlement(settled, USER_ACCOUNT)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["close_reason"], "maturity")
        self.assertEqual(result["fee_cents"], 0)
        self.assertEqual(result["burned_cents"], MINT)
        engine = bridge.ledger
        vault = engine.vault_record(record["vault_id"])
        self.assertEqual(vault["state"], "CLOSED")
        self.assertEqual(vault["close_reason"], "maturity")
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 998_000)
        self.assertEqual(engine.fund_balance(), 1_000)
        self.assertEqual(engine.satd_supply(), MINT)
        self.assertTrue(engine.audit())

    def test_cancelled_before_activation_is_no_op(self):
        led = phase1.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT, p0_cents=P0,
                            created_at=CREATED)
        led.cancel(vault["vault_id"], now=CREATED)
        bridge = VaultBridge()
        result = bridge.sync_settlement(
            led.status(vault["vault_id"]), USER_ACCOUNT)
        self.assertEqual(result["status"], "no_op")
        self.assertEqual(bridge.ledger.satd_supply(), 0)
        # But a cancelled-without-refund record for a vault the
        # engine holds ACTIVE is rejected, never ignored.
        led2 = phase1.Ledger()
        record = active_vault(led2)
        bridge.sync_activation(record)
        forged = copy.deepcopy(record)
        forged["state"] = "CANCELLED"
        forged["refund"] = None
        with self.assertRaises(BridgeError):
            bridge.sync_settlement(forged, USER_ACCOUNT)
        self.assertEqual(
            bridge.ledger.vault_record(record["vault_id"])["state"],
            "ACTIVE")

    def test_joint_refund_cancel_closes_fee_free(self):
        led = phase1.Ledger()
        _fixture_counter[0] += 1
        n = _fixture_counter[0]
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT, p0_cents=P0,
                            created_at=CREATED)
        vid = vault["vault_id"]
        led.fund(vid, user_txid=f"fixture-user-{n}",
                 hp_txid=f"fixture-hp-{n}", user_confirmations=1,
                 hp_confirmations=1, mode="offline-fixture",
                 now=CREATED,
                 user_funding_output={
                     "address": vault["funding_address"],
                     "sats": 11_111_111, "vout": 0, "unspent": True},
                 hp_funding_output={
                     "address": vault["funding_address"],
                     "sats": 11_111_111, "vout": 1, "unspent": True})
        led.activate(vid, now=CREATED)
        bridge = VaultBridge()
        bridge.sync_activation(led.status(vid))
        bridge.sync_activation(active_vault(led, created_at=CREATED + 1))
        evidence = {
            "confirmations": 1,
            "inputs": [{"txid": f"fixture-user-{n}", "vout": 0},
                       {"txid": f"fixture-hp-{n}", "vout": 1}],
            "outputs": [
                {"address": vault["user_payout_address"],
                 "sats": 11_111_111 - 106},
                {"address": vault["hp_payout_address"],
                 "sats": 11_111_111 - 106}],
        }
        led.cancel(vid, now=CREATED + 2 * 604_800,
                   refund_txid="fixture-refund",
                   refund_evidence=evidence)
        cancelled = led.status(vid)
        self.assertEqual(cancelled["state"], "CANCELLED")
        self.assertTrue(cancelled["audit"]["clean"])
        result = bridge.sync_settlement(cancelled, USER_ACCOUNT)
        self.assertEqual(result["status"], "synced")
        self.assertTrue(result["refund"])
        self.assertEqual(result["close_reason"], "manual")
        self.assertEqual(result["fee_cents"], 0)
        self.assertEqual(
            bridge.ledger.vault_record(vid)["state"], "CLOSED")
        self.assertTrue(bridge.ledger.audit())


class GapDefaultTest(unittest.TestCase):
    def test_gap_default_haircut_only_fund_draw_not_mirrored(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        # Seed the Phase 1 BTC fund at its 10.5% target, then gap
        # to $40,000, below the $45,000 floor.
        led.seed_insurance_fund_sats(
            phase1.fund_target_sats(MINT, P0), note="test seed")
        _defaulted, detail = led.gap_default(
            record["vault_id"],
            attestation(record["vault_id"], 4_000_000,
                        attestation_type="default"),
            ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(detail["fund_paid_sats"], 1_166_667)
        self.assertEqual(detail["haircut_bps"], 645)
        result = bridge.sync_gap_default(
            led.status(record["vault_id"]))
        self.assertEqual(result["status"], "synced")
        self.assertEqual(result["haircut_bps"], 645)
        self.assertEqual(result["phase1_fund_paid_sats"], 1_166_667)
        self.assertEqual(result["engine_fund_draw_cents"], 0)
        self.assertIn("NOT mirrored", result["fund_draw_note"])
        engine = bridge.ledger
        vault = engine.vault_record(record["vault_id"])
        self.assertEqual(vault["state"], "DEFAULTED")
        self.assertEqual(vault["haircut_bps"], 645)
        # The engine SATD fund still holds only the mint share.
        self.assertEqual(engine.fund_balance(), 500)
        self.assertEqual(engine.satd_supply(), MINT)
        self.assertTrue(engine.audit())
        again = bridge.sync_gap_default(led.status(record["vault_id"]))
        self.assertEqual(again["status"], "already_synced")


class ReconcileTest(unittest.TestCase):
    def test_reconcile_clean_unsynced_and_tampered(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        unsynced = bridge.reconcile(record)
        self.assertFalse(unsynced["synced"])
        self.assertIsNone(unsynced["engine_state"])
        self.assertTrue(any("unknown vault" in d
                            for d in unsynced["divergences"]))
        bridge.sync_activation(record)
        clean = bridge.reconcile(led.status(record["vault_id"]))
        self.assertTrue(clean["synced"])
        self.assertEqual(clean["source_state"], "ACTIVE")
        self.assertEqual(clean["engine_state"], "ACTIVE")
        self.assertEqual(clean["divergences"], [])
        self.assertTrue(clean["offline_fixture"])
        # Tampered mint: reported, never raised, nothing mutates.
        tampered = copy.deepcopy(record)
        tampered["mint_cents"] = 2 * MINT
        before = bridge.ledger.to_dict()
        report = bridge.reconcile(tampered)
        self.assertFalse(report["synced"])
        self.assertTrue(report["divergences"])
        self.assertTrue(any("mint" in d
                            for d in report["divergences"]))
        self.assertEqual(bridge.ledger.to_dict(), before)


class SerializationTest(unittest.TestCase):
    def test_roundtrip_and_tamper_rejection(self):
        led = phase1.Ledger()
        record = active_vault(led)
        bridge = VaultBridge()
        bridge.sync_activation(record)
        led.accrue_stability_fee(record["vault_id"], days=7,
                                 now=CREATED + 7 * 86_400)
        bridge.sync_stability_fees(led.status(record["vault_id"]))
        data = bridge.to_dict()
        restored = VaultBridge.from_dict(copy.deepcopy(data))
        self.assertEqual(restored.ledger.to_dict(),
                         bridge.ledger.to_dict())
        self.assertEqual(restored.registry, bridge.registry)
        self.assertTrue(restored.ledger.audit())
        # The restored bridge still knows the vault: re-sync no-ops.
        again = restored.sync_activation(
            led.status(record["vault_id"]))
        self.assertEqual(again["status"], "already_synced")
        # Registry entry whose vault is absent from the engine.
        absent = copy.deepcopy(data)
        absent["registry"]["ab" * 32] = copy.deepcopy(
            absent["registry"][record["vault_id"]])
        with self.assertRaises(BridgeError):
            VaultBridge.from_dict(absent)
        # Malformed fingerprint fields.
        for mutate in (
                lambda d: d["registry"][record["vault_id"]].update(
                    mint_cents=-1),
                lambda d: d["registry"][record["vault_id"]].pop(
                    "user_txid"),
                lambda d: d["registry"][record["vault_id"]].update(
                    funding_mode="mainnet"),
                lambda d: d["registry"][record["vault_id"]].update(
                    mint_cents=2 * MINT),
        ):
            tampered = copy.deepcopy(data)
            mutate(tampered)
            with self.assertRaises(BridgeError):
                VaultBridge.from_dict(tampered)
        # Tampered engine balance fails the engine audit.
        tampered = copy.deepcopy(data)
        tampered["engine"]["satd_balances"][USER_ACCOUNT] += 1
        with self.assertRaises(BridgeError):
            VaultBridge.from_dict(tampered)

    def test_restore_computes_engine_ids_once(self):
        # Regression for the round-40 speed defect: from_dict called
        # ledger.vault_ids() (a fresh sorted list) once per registry
        # entry, making bridge restore quadratic in the vault count.
        # The id set is now computed once, before the loop; counting
        # the calls pins that without any wall-clock assertion.
        led = phase1.Ledger()
        bridge = VaultBridge()
        for i in range(3):
            bridge.sync_activation(
                active_vault(led, mint_cents=MINT + i))
        data = bridge.to_dict()
        calls = []
        original = TokenLedger.vault_ids

        def counting(ledger):
            calls.append(1)
            return original(ledger)

        TokenLedger.vault_ids = counting
        try:
            restored = VaultBridge.from_dict(copy.deepcopy(data))
        finally:
            TokenLedger.vault_ids = original
        self.assertEqual(len(calls), 1)
        self.assertEqual(restored.to_dict(), data)


if __name__ == "__main__":
    unittest.main()

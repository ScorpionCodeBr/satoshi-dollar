"""End-to-end EMULATED integration: keeper policy + token ledger engine.

The keeper modules (``prototype/keeper/``) and the engine
(``token_ledger.py``) each have isolated unit tests; this file ties them
together in one deterministic scenario with synthetic prices, the way a
keeper process would drive the emulated rollup accounting:

    select_attested_price (stress TWAP / circuit breaker)
        -> validate_attestation_v2 (threshold tier for that state)
        -> decide (auto-roll keeper decision)
        -> TokenLedger operation (activate / roll / record_breaker /
           accrue_stability_fee / claim_fee_sink / redeem / close)

Everything here is emulation: synthetic integer-cent prices, synthetic
attestation ids and signature-shaped hex, bare string accounts, no
signature verification, no L1, no mainnet, no real funds or keys. The
harness below plays the keeper process; it is test code, not a new
component, because the APIs already compose field-for-field
(``Decision.action == ROLL`` -> ``roll_vault``;
``StressTwapSelection.breaker_active`` -> ``record_breaker``).

Known seams, stated rather than papered over (no semantics invented):

* The engine's vault record carries no ``P0``, ``maturity_at``, or
  auto-roll authorization, and ``roll_vault`` neither accepts nor
  records ``Decision.p0_new_cents``. The harness therefore supplies the
  keeper's ``VaultState`` snapshot from the scenario's emulated vault
  terms and carries ``p0_new_cents`` forward itself after a roll. The
  successor's maturity below (roll time + 7 days) is likewise a
  scenario term supplied by the harness, not engine behavior.
* ``record_breaker`` records only a boolean plus an attestation id.
  The required signer threshold, TWAP window, and tier from the keeper
  selection/verdict are enforced by the harness *before* booking
  (a rejected verdict books nothing); the engine does not store them.
* A ``default`` attestation routes to default handling
  (``ROUTE_TO_DEFAULT``); the keeper decision carries no haircut or
  fund-draw amount, so this file never invents one for
  ``apply_haircut`` (see the last test).

Standard library only. Run from the repo root:
    python3 -m unittest prototype.engine.tests.test_keeper_engine_integration -v
or:
    python3 -m unittest discover -s prototype/engine/tests \\
        -p test_keeper_engine_integration.py -v
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # engine/
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))

from auto_roll import (  # noqa: E402
    Action,
    Attestation,
    BreakerState,
    Trigger,
    VaultState,
    decide,
)
from stress_twap import select_attested_price  # noqa: E402
from threshold_policy import validate_attestation_v2  # noqa: E402
from token_ledger import (  # noqa: E402
    FEE_SINK_ACCOUNT,
    TokenLedger,
    TokenLedgerError,
)

# Canonical synthetic terms (matching the isolated keeper/engine tests):
# M = $10,000 notional, P0 = $90,000/BTC, maturity 7 days after creation.
M = 1_000_000
P0 = 9_000_000
T0 = 1_796_000_000
MATURITY_1 = T0 + 604_800
HOUR = 3_600


def keeper_snapshot(p0_cents, maturity_at, auto_roll_authorized=True):
    """Emulated vault terms the engine does not store (see seam note)."""
    return VaultState(
        state="ACTIVE",
        m_cents=M,
        p0_cents=p0_cents,
        maturity_at=maturity_at,
        auto_roll_authorized=auto_roll_authorized,
    )


def v2_attestation(now, price_cents, window_seconds, tier,
                   attestation_type="roll_check"):
    """Synthetic v2 attestation dict; signature is shape-only hex."""
    return {
        "version": 2,
        "oracle_set_id": "ab" * 32,
        "vault_id": "cd" * 32,
        "attestation_type": attestation_type,
        "threshold_tier": tier,
        "price_usd_cents": price_cents,
        "twap_window_seconds": window_seconds,
        "twap_start": now - window_seconds,
        "twap_end": now,
        "sources": ["binance", "coinbase", "kraken", "bitstamp"],
        "signature": "ef" * 64,
    }


class IntegrationTestCase(unittest.TestCase):
    def assertAuditClean(self, ledger):
        self.assertTrue(ledger.audit())

    def assertRejectedAtomic(self, ledger, operation):
        """A rejected engine op leaves state and event log identical."""
        before = ledger.to_dict()
        with self.assertRaises(TokenLedgerError):
            operation()
        self.assertEqual(ledger.to_dict(), before)
        self.assertAuditClean(ledger)


class FullScenarioTest(IntegrationTestCase):
    """Activation -> crash -> roll under breaker -> mint pause -> resume
    -> stability fee + HP claim -> redeem/close, audit at every stage."""

    def test_emulated_end_to_end_scenario(self):
        ledger = TokenLedger()

        # -- Stage 1: vault activation (the only mint path). -------------
        record = ledger.activate_vault(
            "vault-1", "alice", "henry", M, lock_proof_id="lock-vault-1")
        # Mint fee 10 bps of M = 1,000, split 50/50 fund/sink.
        self.assertEqual(record["state"], "ACTIVE")
        self.assertEqual(ledger.satd_balance("alice"), 999_000)
        self.assertEqual(ledger.fund_balance(), 500)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 500)
        self.assertEqual(ledger.satd_supply(), M)
        self.assertEqual(ledger.bull2_balance("vault-1", "henry"), M)
        self.assertAuditClean(ledger)
        # Re-activation of the same id is rejected atomically.
        self.assertRejectedAtomic(ledger, lambda: ledger.activate_vault(
            "vault-1", "alice", "henry", M, lock_proof_id="lock-again"))

        # -- Stage 2: first crash hour (-30% spot): stress window fires,
        # breaker does not, attested price stays inside the roll band. --
        now1 = T0 + HOUR
        sel1 = select_attested_price(
            hour_start_cents=9_000_000,       # $90,000
            hour_end_cents=6_300_000,         # $63,000 (-30% within hour)
            hour_twap_cents=7_650_000,        # $76,500 (1-hour TWAP)
            quarter_hour_twap_cents=6_637_500,  # $66,375 (15-minute TWAP)
            previous_hour_twap_cents=9_000_000,
        )
        self.assertTrue(sel1.stress)
        self.assertEqual(sel1.window_seconds, 900)
        self.assertEqual(sel1.attested_price_cents, 6_637_500)
        # Hour-over-hour TWAP move is only -15%: no breaker, 5-of-7.
        self.assertFalse(sel1.breaker_active)
        self.assertFalse(sel1.minting_paused)
        self.assertEqual(sel1.required_signers, 5)

        verdict1 = validate_attestation_v2(
            v2_attestation(now1, sel1.attested_price_cents,
                           sel1.window_seconds, tier="normal"),
            breaker_active=sel1.breaker_active, maturity_at=MATURITY_1,
            quorum_reached_within_24h=False, now=now1)
        self.assertTrue(verdict1.accepted, verdict1.reason)
        self.assertEqual(verdict1.cet_grid_tier, "normal")
        self.assertEqual(verdict1.required_threshold, 5)

        decision1 = decide(
            keeper_snapshot(P0, MATURITY_1),
            Attestation("roll_check", sel1.attested_price_cents, now1),
            now1,
            BreakerState(active=sel1.breaker_active))
        # $66,375 vs P0 $90,000 is -26.25%: inside the +/-30% band, so
        # the stress-shortened attestation does not trigger a roll yet.
        self.assertEqual(decision1.action, Action.NOOP)
        self.assertEqual(decision1.reason, "no_trigger_due")
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ACTIVE")
        self.assertAuditClean(ledger)

        # -- Stage 3: second crash hour (-30% again): stress window AND
        # circuit breaker fire; roll trigger fires on the attested
        # price; normal tier no longer books, stress tier does. --------
        now2 = T0 + 2 * HOUR
        sel2 = select_attested_price(
            hour_start_cents=6_300_000,       # $63,000
            hour_end_cents=4_410_000,         # $44,100 (-30% within hour)
            hour_twap_cents=5_355_000,        # $53,550 (1-hour TWAP)
            quarter_hour_twap_cents=4_646_250,  # $46,462.50 (15-min TWAP)
            previous_hour_twap_cents=7_650_000,
        )
        self.assertTrue(sel2.stress)
        self.assertEqual(sel2.attested_price_cents, 4_646_250)
        # 1-hour TWAP $53,550 vs previous $76,500 is -30%: breaker fires.
        self.assertTrue(sel2.breaker_active)
        self.assertTrue(sel2.minting_paused)
        self.assertEqual(sel2.required_signers, 6)

        # Threshold tier selection feeds booking: under the breaker a
        # normal-tier (5-of-7) attestation is rejected and books
        # nothing; the stress tier (6-of-7) is required and accepted.
        before = ledger.to_dict()
        verdict_normal = validate_attestation_v2(
            v2_attestation(now2, sel2.attested_price_cents,
                           sel2.window_seconds, tier="normal"),
            breaker_active=sel2.breaker_active, maturity_at=MATURITY_1,
            quorum_reached_within_24h=False, now=now2)
        self.assertFalse(verdict_normal.accepted)
        self.assertEqual(verdict_normal.reason,
                         "normal_tier_rejected_under_breaker")
        self.assertEqual(verdict_normal.required_threshold, 6)
        self.assertEqual(ledger.to_dict(), before)  # nothing booked

        verdict2 = validate_attestation_v2(
            v2_attestation(now2, sel2.attested_price_cents,
                           sel2.window_seconds, tier="stress"),
            breaker_active=sel2.breaker_active, maturity_at=MATURITY_1,
            quorum_reached_within_24h=False, now=now2)
        self.assertTrue(verdict2.accepted, verdict2.reason)
        self.assertEqual(verdict2.cet_grid_tier, "stress")
        self.assertEqual(verdict2.required_threshold, 6)

        decision2 = decide(
            keeper_snapshot(P0, MATURITY_1),
            Attestation("roll_check", sel2.attested_price_cents, now2),
            now2,
            BreakerState(active=True, paused_until=now2 + HOUR))
        # $46,462.50 vs P0 $90,000 breaches -30% (and stays above the
        # $45,000 DLC floor): auto-roll fires. The breaker pauses
        # minting and raises the threshold; it never blocks the roll.
        self.assertEqual(decision2.action, Action.ROLL)
        self.assertEqual(decision2.trigger, Trigger.ROLL_TRIGGER)
        self.assertEqual(decision2.p0_new_cents, 4_646_250)
        self.assertEqual(decision2.m_cents, M)  # roll never changes M
        self.assertTrue(decision2.minting_paused)
        self.assertEqual(decision2.required_oracle_threshold, 6)

        # Book the breaker from the selection, then execute the roll.
        ledger.record_breaker(sel2.breaker_active,
                              attestation_id="att-breaker-hour-2")
        self.assertTrue(ledger.breaker_active)
        self.assertAuditClean(ledger)

        supply_before_roll = ledger.satd_supply()
        roll = ledger.roll_vault("vault-1", "vault-2",
                                 lock_proof_id="lock-vault-2")
        self.assertEqual(roll["mint_cents"], decision2.m_cents)
        self.assertEqual(roll["fee_charged_cents"], 0)
        self.assertEqual(roll["bull2_settlement_claims"], {"henry": M})
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ROLLED")
        self.assertEqual(ledger.vault_record("vault-2")["state"], "ACTIVE")
        self.assertEqual(ledger.vault_record("vault-2")["rolled_from"],
                         "vault-1")
        # A roll touches no SATD: supply and balances are unchanged,
        # even while the breaker is active.
        self.assertEqual(ledger.satd_supply(), supply_before_roll)
        self.assertEqual(ledger.satd_balance("alice"), 999_000)
        self.assertEqual(ledger.bull2_supply("vault-1"), 0)
        self.assertEqual(ledger.bull2_balance("vault-2", "henry"), M)
        self.assertAuditClean(ledger)
        # Rolling the superseded vault again is rejected atomically.
        self.assertRejectedAtomic(ledger, lambda: ledger.roll_vault(
            "vault-1", "vault-2b", lock_proof_id="lock-vault-2b"))

        # Successor keeper terms: P0 carried from the decision (the
        # engine does not store it); maturity is a harness-supplied
        # scenario term, roll time + 7 days.
        p0_successor = decision2.p0_new_cents
        maturity_2 = now2 + 604_800

        # -- Stage 4: minting is blocked while the breaker is active. ---
        self.assertRejectedAtomic(ledger, lambda: ledger.activate_vault(
            "vault-3", "carol", "irene", 500_000,
            lock_proof_id="lock-vault-3"))
        self.assertNotIn("vault-3", ledger.vault_ids())

        # -- Stage 5: flat hour clears the breaker; operations resume. --
        now3 = T0 + 3 * HOUR
        sel3 = select_attested_price(
            hour_start_cents=4_410_000,
            hour_end_cents=4_410_000,
            hour_twap_cents=4_410_000,
            quarter_hour_twap_cents=4_410_000,
            previous_hour_twap_cents=5_355_000,
        )
        self.assertFalse(sel3.stress)
        self.assertEqual(sel3.window_seconds, 3_600)
        # $44,100 vs previous TWAP $53,550 is about -17.6%: breaker off.
        self.assertFalse(sel3.breaker_active)
        self.assertEqual(sel3.required_signers, 5)

        verdict3 = validate_attestation_v2(
            v2_attestation(now3, sel3.attested_price_cents,
                           sel3.window_seconds, tier="normal"),
            breaker_active=sel3.breaker_active, maturity_at=maturity_2,
            quorum_reached_within_24h=False, now=now3)
        self.assertTrue(verdict3.accepted, verdict3.reason)

        decision3 = decide(
            keeper_snapshot(p0_successor, maturity_2),
            Attestation("roll_check", sel3.attested_price_cents, now3),
            now3,
            BreakerState(active=sel3.breaker_active))
        # $44,100 vs successor P0 $46,462.50 is about -5.1%: no trigger.
        self.assertEqual(decision3.action, Action.NOOP)
        self.assertFalse(decision3.minting_paused)
        self.assertEqual(decision3.required_oracle_threshold, 5)

        ledger.record_breaker(sel3.breaker_active,
                              attestation_id="att-breaker-cleared-hour-3")
        self.assertFalse(ledger.breaker_active)
        self.assertAuditClean(ledger)

        # The mint that was blocked in stage 4 now succeeds.
        ledger.activate_vault("vault-3", "carol", "irene", 500_000,
                              lock_proof_id="lock-vault-3")
        # Fee 10 bps of 500,000 = 500, split 250 fund / 250 sink.
        self.assertEqual(ledger.satd_balance("carol"), 499_500)
        self.assertEqual(ledger.fund_balance(), 750)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 750)
        self.assertEqual(ledger.satd_supply(), M + 500_000)
        self.assertAuditClean(ledger)

        # -- Stage 6: stability fee accrual on the successor + HP claim.
        # BULL2 transfer first: holding the series confers no fee claim.
        ledger.transfer_bull2("vault-2", "henry", "bob", 100_000)
        self.assertAuditClean(ledger)

        accrual = ledger.accrue_stability_fee("vault-2", days=7)
        # 300 bps annual on M for 7 days: floor(1,000,000*300*7 /
        # (10,000*365)) = 575; split 20% fund (115) / 80% sink (460),
        # the sink share claimable by hp_of_record (henry).
        self.assertEqual(accrual["fee_cents"], 575)
        self.assertEqual(accrual["fee_to_insurance_fund_cents"], 115)
        self.assertEqual(accrual["fee_to_fee_sink_cents"], 460)
        self.assertEqual(ledger.satd_balance("alice"), 998_425)
        self.assertEqual(ledger.fund_balance(), 865)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 1_210)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-2"), 460)
        self.assertEqual(ledger.satd_supply(), M + 500_000)  # conserved
        self.assertAuditClean(ledger)

        # A BULL2 holder who is not hp_of_record cannot claim.
        self.assertRejectedAtomic(
            ledger, lambda: ledger.claim_fee_sink("vault-2", "bob"))
        claim = ledger.claim_fee_sink("vault-2", "henry")
        self.assertEqual(claim["amount_cents"], 460)
        self.assertEqual(ledger.satd_balance("henry"), 460)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 750)
        self.assertEqual(ledger.fee_sink_claimable_cents("vault-2"), 0)
        self.assertAuditClean(ledger)
        # A second claim has nothing to pay and is rejected atomically.
        self.assertRejectedAtomic(
            ledger, lambda: ledger.claim_fee_sink("vault-2", "henry"))

        # -- Stage 7: partial redeem, then close of the successor. ------
        redeem = ledger.redeem("vault-2", "alice", 400_000)
        # Redeem fee 10 bps of 400,000 = 400, split 200 fund / 200 sink.
        self.assertEqual(redeem["fee_cents"], 400)
        self.assertEqual(redeem["net_claim_cents"], 399_600)
        self.assertEqual(redeem["vault_state"], "ACTIVE")
        self.assertEqual(ledger.satd_balance("alice"), 598_425)
        self.assertEqual(ledger.fund_balance(), 1_065)
        self.assertEqual(ledger.satd_balance(FEE_SINK_ACCOUNT), 950)
        self.assertAuditClean(ledger)

        # Over-redeeming the remaining 600,000 is rejected atomically,
        # as is closing while the presenter is 1,575 short of the
        # remaining gross (mint/stability fees left alice below M:
        # the fungible-pool reality the engine states openly).
        self.assertRejectedAtomic(
            ledger, lambda: ledger.redeem("vault-2", "alice", 600_001))
        self.assertRejectedAtomic(ledger, lambda: ledger.close_vault(
            "vault-2", "alice", reason="manual"))

        # Gather the shortfall from the HP claim and carol's balance.
        ledger.transfer_satd("henry", "alice", 460)
        ledger.transfer_satd("carol", "alice", 1_115)
        self.assertEqual(ledger.satd_balance("alice"), 600_000)
        self.assertAuditClean(ledger)

        close = ledger.close_vault("vault-2", "alice", reason="manual")
        self.assertEqual(close["burned_cents"], 600_000)
        self.assertEqual(close["fee_cents"], 0)
        self.assertEqual(close["net_claim_cents"], 600_000)
        self.assertEqual(close["vault_state"], "CLOSED")
        # BULL2 series burned with per-holder claims recorded.
        self.assertEqual(close["bull2_settlement_claims"],
                         {"bob": 100_000, "henry": 900_000})
        self.assertEqual(ledger.bull2_supply("vault-2"), 0)
        self.assertEqual(ledger.satd_balance("alice"), 0)
        # Supply: 1,500,000 minted - 399,600 net redeem burn
        # - 600,000 close burn = 500,400 (carol 498,385 + fund 1,065
        # + sink 950; vault-3 is still ACTIVE behind the remainder).
        self.assertEqual(ledger.satd_supply(), 500_400)
        self.assertEqual(ledger.satd_balance("carol"), 498_385)
        self.assertEqual(ledger.vault_record("vault-3")["state"], "ACTIVE")
        self.assertAuditClean(ledger)


class BreakerScopeTest(IntegrationTestCase):
    """The breaker pauses minting only: redeem/transfer keep working."""

    def test_breaker_blocks_mint_not_exits(self):
        ledger = TokenLedger()
        ledger.activate_vault("vault-1", "alice", "henry", M,
                              lock_proof_id="lock-vault-1")
        self.assertAuditClean(ledger)

        # Selection whose hour-over-hour TWAP move trips the breaker.
        sel = select_attested_price(
            hour_start_cents=6_300_000, hour_end_cents=4_410_000,
            hour_twap_cents=5_355_000,
            quarter_hour_twap_cents=4_646_250,
            previous_hour_twap_cents=7_650_000)
        self.assertTrue(sel.breaker_active)
        ledger.record_breaker(sel.breaker_active,
                              attestation_id="att-breaker")
        self.assertAuditClean(ledger)

        self.assertRejectedAtomic(ledger, lambda: ledger.activate_vault(
            "vault-2", "carol", "irene", 200_000,
            lock_proof_id="lock-vault-2"))

        # Exits and transfers are not blocked by the breaker.
        redeem = ledger.redeem("vault-1", "alice", 100_000)
        self.assertEqual(redeem["fee_cents"], 100)
        self.assertEqual(redeem["net_claim_cents"], 99_900)
        ledger.transfer_satd("alice", "bob", 50_000)
        self.assertEqual(ledger.satd_balance("bob"), 50_000)
        self.assertAuditClean(ledger)

        # Clearing the breaker (flat hour) reopens minting.
        cleared = select_attested_price(
            hour_start_cents=4_410_000, hour_end_cents=4_410_000,
            hour_twap_cents=4_410_000,
            quarter_hour_twap_cents=4_410_000,
            previous_hour_twap_cents=5_355_000)
        self.assertFalse(cleared.breaker_active)
        ledger.record_breaker(cleared.breaker_active,
                              attestation_id="att-breaker-cleared")
        ledger.activate_vault("vault-2", "carol", "irene", 200_000,
                              lock_proof_id="lock-vault-2")
        self.assertEqual(ledger.vault_record("vault-2")["state"], "ACTIVE")
        self.assertAuditClean(ledger)


class KeeperDecisionPurityTest(IntegrationTestCase):
    """NOOP/REJECT decisions book nothing; only an executed ROLL does."""

    def test_noop_and_reject_leave_engine_untouched(self):
        ledger = TokenLedger()
        ledger.activate_vault("vault-1", "alice", "henry", M,
                              lock_proof_id="lock-vault-1")
        before = ledger.to_dict()
        now = T0 + 3 * 86_400

        # Stale attestation (TWAP ended over 600s ago): REJECT.
        stale = decide(keeper_snapshot(P0, MATURITY_1),
                       Attestation("roll_check", 6_300_000, now - 601),
                       now)
        self.assertEqual(stale.action, Action.REJECT)
        self.assertEqual(stale.reason, "stale_attestation")

        # Roll trigger without standing authorization: wait, never roll.
        unauthorized = decide(
            keeper_snapshot(P0, MATURITY_1, auto_roll_authorized=False),
            Attestation("roll_check", 6_300_000, now), now)
        self.assertEqual(unauthorized.action, Action.NOOP)
        self.assertEqual(
            unauthorized.reason,
            "roll_trigger_without_auto_roll_authorization")

        # Even an authorized ROLL decision is pure until executed.
        authorized = decide(keeper_snapshot(P0, MATURITY_1),
                            Attestation("roll_check", 6_300_000, now), now)
        self.assertEqual(authorized.action, Action.ROLL)
        self.assertEqual(ledger.to_dict(), before)
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ACTIVE")
        self.assertAuditClean(ledger)


class DefaultRoutingSeamTest(IntegrationTestCase):
    """Gap crash below the DLC floor routes out of the keeper.

    The decision carries no haircut/fund-draw amounts, so the harness
    must not invent inputs for ``apply_haircut``; the engine state is
    left exactly as it was for default handling (another component).
    """

    def test_default_attestation_routes_and_books_nothing(self):
        ledger = TokenLedger()
        ledger.activate_vault("vault-1", "alice", "henry", M,
                              lock_proof_id="lock-vault-1")
        before = ledger.to_dict()
        now = T0 + HOUR

        # $44,100 is below the 0.5 * P0 = $45,000 floor: only a
        # default attestation may attest it, and it never settles.
        decision = decide(
            keeper_snapshot(P0, MATURITY_1),
            Attestation("default", 4_410_000, now), now)
        self.assertEqual(decision.action, Action.ROUTE_TO_DEFAULT)
        self.assertEqual(decision.route, "default_handling")
        self.assertIsNone(decision.p0_new_cents)
        self.assertEqual(ledger.to_dict(), before)
        self.assertEqual(ledger.vault_record("vault-1")["state"], "ACTIVE")
        self.assertAuditClean(ledger)


if __name__ == "__main__":
    unittest.main()

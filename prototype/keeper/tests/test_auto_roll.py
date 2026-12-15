"""Tests for the SATD auto-roll keeper decision engine.

Spec mapping: DLC_ORACLE_SPEC.md section 2 (states), 5.3 (attestation
types/freshness/price domains), 5.4 (circuit breaker), 6.1 (triggers),
6.3 (auto-roll authorization). All prices are integer USD cents.
Canonical vault: M = $10,000, P0 = $90,000, maturity 7 days after creation.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from auto_roll import (  # noqa: E402
    Action,
    Attestation,
    BreakerState,
    Trigger,
    VaultState,
    decide,
    roll_trigger_fires,
)

CREATED = 1_796_000_000
MATURITY = CREATED + 604_800  # 7 days (spec sections 2/3)
M = 1_000_000  # $10,000 in cents
P0 = 9_000_000  # $90,000 in cents
NOW = CREATED + 3 * 86_400  # day 3: before maturity


def vault(**overrides):
    fields = dict(
        state="ACTIVE",
        m_cents=M,
        p0_cents=P0,
        maturity_at=MATURITY,
        auto_roll_authorized=True,
    )
    fields.update(overrides)
    return VaultState(**fields)


def attestation(price=P0, attestation_type="roll_check", twap_end=NOW):
    return Attestation(
        attestation_type=attestation_type,
        price_usd_cents=price,
        twap_end=twap_end,
    )


class TestRollTriggerBoundary(unittest.TestCase):
    def test_exactly_plus_30_percent_fires(self):
        decision = decide(vault(), attestation(price=11_700_000), NOW)  # $117,000
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)
        self.assertEqual(decision.p0_new_cents, 11_700_000)
        self.assertEqual(decision.m_cents, M)  # auto-roll never changes M

    def test_exactly_minus_30_percent_fires(self):
        decision = decide(vault(), attestation(price=6_300_000), NOW)  # $63,000
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)
        self.assertEqual(decision.p0_new_cents, 6_300_000)

    def test_one_cent_inside_plus_30_does_not_fire(self):
        decision = decide(vault(), attestation(price=11_699_999), NOW)
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(decision.reason, "no_trigger_due")
        self.assertIsNone(decision.trigger)

    def test_one_cent_inside_minus_30_does_not_fire(self):
        decision = decide(vault(), attestation(price=6_300_001), NOW)
        self.assertEqual(decision.action, Action.NOOP)

    def test_trigger_integer_math_odd_cent_p0(self):
        # P0 = $90,000.01: +30% boundary is 11,700,001.3 cents, so
        # 11,700,001 is inside and 11,700,002 fires. No float rounding.
        self.assertFalse(roll_trigger_fires(9_000_001, 11_700_001))
        self.assertTrue(roll_trigger_fires(9_000_001, 11_700_002))
        # -30% boundary is 6,300,000.7 cents.
        self.assertFalse(roll_trigger_fires(9_000_001, 6_300_001))
        self.assertTrue(roll_trigger_fires(9_000_001, 6_300_000))

    def test_settlement_attestation_can_carry_roll_trigger(self):
        # Spec section 6.1: roll needs a roll_check or settlement attestation
        # at |P1/P0 - 1| >= 0.30.
        decision = decide(
            vault(), attestation(price=11_700_000, attestation_type="settlement"), NOW
        )
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)

    def test_trigger_without_authorization_waits_for_signature(self):
        decision = decide(
            vault(auto_roll_authorized=False), attestation(price=6_300_000), NOW
        )
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(
            decision.reason, "roll_trigger_without_auto_roll_authorization"
        )
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)
        self.assertIsNone(decision.p0_new_cents)


class TestMaturity(unittest.TestCase):
    def test_maturity_with_authorization_rolls(self):
        decision = decide(
            vault(),
            attestation(price=9_500_000, attestation_type="maturity", twap_end=MATURITY),
            MATURITY,
        )
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.MATURITY)
        self.assertEqual(decision.p0_new_cents, 9_500_000)
        self.assertEqual(decision.m_cents, M)

    def test_maturity_without_authorization_settles(self):
        decision = decide(
            vault(auto_roll_authorized=False),
            attestation(price=9_500_000, attestation_type="maturity", twap_end=MATURITY),
            MATURITY,
        )
        self.assertEqual(decision.action, Action.SETTLE_AT_MATURITY)
        self.assertEqual(decision.trigger, Trigger.MATURITY)

    def test_maturity_one_second_before_is_premature(self):
        decision = decide(
            vault(),
            attestation(attestation_type="maturity", twap_end=MATURITY - 1),
            MATURITY - 1,
        )
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "premature_maturity_attestation")

    def test_roll_check_at_maturity_without_trigger_waits_for_maturity_attestation(self):
        decision = decide(vault(), attestation(twap_end=MATURITY), MATURITY)
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(decision.reason, "maturity_requires_maturity_attestation")
        self.assertEqual(decision.trigger, Trigger.MATURITY)

    def test_roll_trigger_after_maturity_with_authorization_rolls(self):
        decision = decide(
            vault(), attestation(price=11_700_000, twap_end=MATURITY + 3600), MATURITY + 3600
        )
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)

    def test_roll_trigger_after_maturity_without_authorization_needs_maturity_attestation(self):
        # Settles at maturity instead of rolling (6.3), but the maturity exit
        # needs a maturity attestation (6.1); a roll_check cannot book it.
        decision = decide(
            vault(auto_roll_authorized=False),
            attestation(price=11_700_000, twap_end=MATURITY),
            MATURITY,
        )
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(
            decision.reason,
            "maturity_without_authorization_requires_maturity_attestation",
        )


class TestCircuitBreaker(unittest.TestCase):
    def test_breaker_pauses_minting_when_nothing_due(self):
        decision = decide(vault(), attestation(), NOW, BreakerState(active=True))
        self.assertEqual(decision.action, Action.PAUSED_BREAKER)
        self.assertTrue(decision.minting_paused)
        self.assertEqual(decision.required_oracle_threshold, 6)

    def test_breaker_does_not_block_roll(self):
        # Section 5.4: minting pauses, settlement needs 6-of-7. Roll proceeds.
        decision = decide(
            vault(), attestation(price=6_300_000), NOW, BreakerState(active=True)
        )
        self.assertEqual(decision.action, Action.ROLL)
        self.assertTrue(decision.minting_paused)
        self.assertEqual(decision.required_oracle_threshold, 6)

    def test_breaker_does_not_block_maturity_settlement(self):
        decision = decide(
            vault(auto_roll_authorized=False),
            attestation(attestation_type="maturity", twap_end=MATURITY),
            MATURITY,
            BreakerState(active=True),
        )
        self.assertEqual(decision.action, Action.SETTLE_AT_MATURITY)
        self.assertTrue(decision.minting_paused)
        self.assertEqual(decision.required_oracle_threshold, 6)

    def test_no_breaker_threshold_is_five(self):
        decision = decide(vault(), attestation(), NOW)
        self.assertEqual(decision.action, Action.NOOP)
        self.assertFalse(decision.minting_paused)
        self.assertEqual(decision.required_oracle_threshold, 5)

    def test_expired_breaker_pause_no_longer_pauses(self):
        breaker = BreakerState(active=True, paused_until=NOW)  # lapses at NOW
        decision = decide(vault(), attestation(), NOW, breaker)
        self.assertEqual(decision.action, Action.NOOP)
        self.assertFalse(decision.minting_paused)
        self.assertEqual(decision.required_oracle_threshold, 5)

    def test_breaker_does_not_mask_awaiting_authorization(self):
        decision = decide(
            vault(auto_roll_authorized=False),
            attestation(price=6_300_000),
            NOW,
            BreakerState(active=True),
        )
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(
            decision.reason, "roll_trigger_without_auto_roll_authorization"
        )
        self.assertTrue(decision.minting_paused)

    def test_contradictory_breaker_state_rejected(self):
        breaker = BreakerState(active=False, paused_until=NOW + 3600)
        decision = decide(vault(), attestation(), NOW, breaker)
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "malformed_breaker_state")


class TestAttestationValidity(unittest.TestCase):
    def test_stale_attestation_rejected(self):
        decision = decide(vault(), attestation(twap_end=NOW - 601), NOW)
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "stale_attestation")

    def test_exactly_ten_minutes_old_is_fresh(self):
        # Section 5.3 bound: TWAP ends no more than 10 minutes before signing.
        decision = decide(
            vault(), attestation(price=11_700_000, twap_end=NOW - 600), NOW
        )
        self.assertEqual(decision.action, Action.ROLL)

    def test_future_attestation_rejected(self):
        decision = decide(vault(), attestation(twap_end=NOW + 1), NOW)
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "future_attestation")

    def test_unknown_attestation_type_rejected(self):
        decision = decide(vault(), attestation(attestation_type="spot"), NOW)
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "unknown_attestation_type")

    def test_malformed_prices_rejected(self):
        for bad in (0, -1, 9_000_000.0, True, "9000000", None):
            with self.subTest(price=bad):
                decision = decide(vault(), attestation(price=bad), NOW)
                self.assertEqual(decision.action, Action.REJECT)
                self.assertEqual(decision.reason, "malformed_price")

    def test_settlement_attestation_without_trigger_is_noop(self):
        # Redeem is user-initiated; with no redeem input the keeper does not
        # settle a routine settlement attestation inside the band.
        decision = decide(vault(), attestation(attestation_type="settlement"), NOW)
        self.assertEqual(decision.action, Action.NOOP)
        self.assertEqual(decision.reason, "no_trigger_due")


class TestVaultStateAndInputs(unittest.TestCase):
    def test_non_active_states_rejected(self):
        for state in (
            "PROPOSED",
            "FUNDED",
            "SETTLING",
            "ROLLING",
            "SETTLED",
            "CANCELLED",
            "DEFAULTED",
        ):
            with self.subTest(state=state):
                decision = decide(
                    vault(state=state), attestation(price=11_700_000), NOW
                )
                self.assertEqual(decision.action, Action.REJECT)
                self.assertEqual(decision.reason, "vault_not_active")

    def test_unknown_state_rejected(self):
        decision = decide(vault(state="OPEN"), attestation(), NOW)
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "unknown_vault_state")

    def test_malformed_vault_fields_rejected(self):
        cases = [
            (dict(m_cents=0), "malformed_m"),
            (dict(m_cents=1_000_000.0), "malformed_m"),
            (dict(p0_cents=0), "malformed_p0"),
            (dict(p0_cents=True), "malformed_p0"),
            (dict(maturity_at=-1), "malformed_maturity_at"),
            (dict(auto_roll_authorized="yes"), "malformed_auto_roll_authorized"),
        ]
        for overrides, reason in cases:
            with self.subTest(overrides=overrides):
                decision = decide(vault(**overrides), attestation(), NOW)
                self.assertEqual(decision.action, Action.REJECT)
                self.assertEqual(decision.reason, reason)


class TestPriceRangeRouting(unittest.TestCase):
    def test_default_attestation_below_floor_routes_to_default_handling(self):
        decision = decide(
            vault(),
            attestation(price=4_000_000, attestation_type="default"),  # $40,000
            NOW,
        )
        self.assertEqual(decision.action, Action.ROUTE_TO_DEFAULT)
        self.assertEqual(decision.route, "default_handling")
        self.assertIsNone(decision.p0_new_cents)

    def test_default_routing_ignores_breaker_and_authorization(self):
        decision = decide(
            vault(auto_roll_authorized=False),
            attestation(price=4_499_999, attestation_type="default"),
            NOW,
            BreakerState(active=True),
        )
        self.assertEqual(decision.action, Action.ROUTE_TO_DEFAULT)
        self.assertTrue(decision.minting_paused)

    def test_default_attestation_at_or_above_floor_rejected(self):
        for price in (4_500_000, 9_000_000):  # floor itself is not below floor
            with self.subTest(price=price):
                decision = decide(
                    vault(), attestation(price=price, attestation_type="default"), NOW
                )
                self.assertEqual(decision.action, Action.REJECT)
                self.assertEqual(decision.reason, "default_price_not_below_floor")

    def test_non_default_below_floor_rejected_and_routed_to_default(self):
        # Never settle outside the range (I3); the gap path needs a default
        # attestation and section 7 handling, not a keeper settlement.
        for attestation_type in ("roll_check", "settlement", "maturity"):
            with self.subTest(attestation_type=attestation_type):
                decision = decide(
                    vault(),
                    attestation(price=4_499_999, attestation_type=attestation_type),
                    NOW,
                )
                self.assertEqual(decision.action, Action.REJECT)
                self.assertEqual(
                    decision.reason,
                    "price_below_floor_requires_default_attestation",
                )
                self.assertEqual(decision.route, "default_handling")

    def test_exactly_at_floor_is_inside_range_and_rolls(self):
        decision = decide(vault(), attestation(price=4_500_000), NOW)  # 0.5x
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.trigger, Trigger.ROLL_TRIGGER)

    def test_odd_cent_p0_floor_cent_belongs_to_default_domain(self):
        # P0 = $90,000.01: floor is (P0+1)//2 = 4,500,001; 4,500,000 is
        # strictly below 0.5 * P0 and has no CET (spec section 5.3).
        odd = vault(p0_cents=9_000_001)
        routed = decide(
            odd, attestation(price=4_500_000, attestation_type="default"), NOW
        )
        self.assertEqual(routed.action, Action.ROUTE_TO_DEFAULT)
        rejected = decide(odd, attestation(price=4_500_000), NOW)
        self.assertEqual(rejected.action, Action.REJECT)
        at_floor = decide(odd, attestation(price=4_500_001), NOW)
        self.assertEqual(at_floor.action, Action.ROLL)

    def test_above_cap_rejected_never_settled(self):
        decision = decide(vault(), attestation(price=18_000_001), NOW)  # > 2.0x
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "price_above_cap")

    def test_exactly_at_cap_is_inside_range_and_rolls(self):
        decision = decide(vault(), attestation(price=18_000_000), NOW)  # 2.0x
        self.assertEqual(decision.action, Action.ROLL)
        self.assertEqual(decision.p0_new_cents, 18_000_000)

    def test_stale_default_attestation_rejected_not_routed(self):
        decision = decide(
            vault(),
            attestation(price=4_000_000, attestation_type="default", twap_end=NOW - 601),
            NOW,
        )
        self.assertEqual(decision.action, Action.REJECT)
        self.assertEqual(decision.reason, "stale_attestation")


class TestDeterminism(unittest.TestCase):
    def test_same_inputs_same_decision(self):
        args = (vault(), attestation(price=6_300_000), NOW, BreakerState(active=True))
        first = decide(*args)
        for _ in range(50):
            self.assertEqual(decide(*args), first)

    def test_decision_is_immutable(self):
        decision = decide(vault(), attestation(), NOW)
        with self.assertRaises(Exception):
            decision.action = Action.ROLL  # frozen dataclass


if __name__ == "__main__":
    unittest.main()

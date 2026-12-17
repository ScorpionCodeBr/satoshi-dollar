"""Tests for the SATD threshold-tier attestation policy (Phase 2 slice).

Spec mapping: DLC_ORACLE_SPEC.md sections 5.1 (three tier keys/grids),
5.3 (attestation v2), 5.4 (breaker requires the stress tier to book),
5.5 (fallback 4-of-7, 24h quorum wait + 48h timelock), 11.6, and
DECISIONS.md section 3 (900-second stress window for settlement and
roll_check only). Prices are integer USD cents; timestamps Unix seconds.
"""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from threshold_policy import (  # noqa: E402
    fallback_is_open,
    fallback_unlock_time,
    required_threshold,
    validate_attestation_v2,
)

MATURITY = 1_796_000_000
HOUR = 3600
UNLOCK = MATURITY + 72 * HOUR  # fallback opens here (section 5.5)


def attestation(now, window=3600, age=60, **overrides):
    """A well-formed v2 settlement attestation, fresh at ``now``."""
    twap_end = now - age
    fields = dict(
        version=2,
        oracle_set_id="ab" * 32,
        vault_id="cd" * 32,
        attestation_type="settlement",
        threshold_tier="normal",
        price_usd_cents=9_000_000,
        twap_window_seconds=window,
        twap_start=twap_end - window,
        twap_end=twap_end,
        sources=["binance", "coinbase", "kraken", "bitstamp"],
        signature="ef" * 64,
    )
    fields.update(overrides)
    return fields


def validate(att, now, **state):
    fields = dict(
        breaker_active=False,
        maturity_at=MATURITY,
        quorum_reached_within_24h=False,
        now=now,
    )
    fields.update(state)
    return validate_attestation_v2(att, **fields)


class TestHelpers(unittest.TestCase):
    def test_required_threshold(self):
        self.assertEqual(required_threshold(False), 5)
        self.assertEqual(required_threshold(True), 6)

    def test_required_threshold_fails_closed(self):
        for bad in (1, 0, "yes", None):
            with self.assertRaises(ValueError):
                required_threshold(bad)

    def test_fallback_unlock_time_is_maturity_plus_72h(self):
        self.assertEqual(fallback_unlock_time(MATURITY), UNLOCK)

    def test_fallback_unlock_time_fails_closed(self):
        for bad in (True, -1, 1.5, "soon", None):
            with self.assertRaises(ValueError):
                fallback_unlock_time(bad)

    def test_fallback_is_open_boundaries(self):
        self.assertFalse(fallback_is_open(MATURITY, False, UNLOCK - 1))
        self.assertTrue(fallback_is_open(MATURITY, False, UNLOCK))
        self.assertTrue(fallback_is_open(MATURITY, False, UNLOCK + 10 * HOUR))
        # Quorum reached within 24h: never opens, however late.
        self.assertFalse(fallback_is_open(MATURITY, True, UNLOCK))
        self.assertFalse(fallback_is_open(MATURITY, True, UNLOCK + 365 * 24 * HOUR))


class TestNormalAndStressTiers(unittest.TestCase):
    NOW = MATURITY - HOUR  # before maturity, fallback far from open

    def test_normal_accepted_without_breaker(self):
        verdict = validate(attestation(self.NOW), self.NOW)
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.reason, "accepted_normal")
        self.assertEqual(verdict.tier, "normal")
        self.assertEqual(verdict.required_threshold, 5)
        self.assertEqual(verdict.cet_grid_tier, "normal")

    def test_stress_accepted_under_breaker(self):
        verdict = validate(
            attestation(self.NOW, threshold_tier="stress"),
            self.NOW,
            breaker_active=True,
        )
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.reason, "accepted_stress")
        self.assertEqual(verdict.required_threshold, 6)
        self.assertEqual(verdict.cet_grid_tier, "stress")

    def test_stress_accepted_without_breaker_never_strands(self):
        verdict = validate(attestation(self.NOW, threshold_tier="stress"), self.NOW)
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.required_threshold, 5)
        self.assertEqual(verdict.cet_grid_tier, "stress")

    def test_normal_rejected_under_breaker_all_types(self):
        for attestation_type in ("settlement", "roll_check", "maturity", "default"):
            verdict = validate(
                attestation(self.NOW, attestation_type=attestation_type),
                self.NOW,
                breaker_active=True,
            )
            self.assertFalse(verdict.accepted, attestation_type)
            self.assertEqual(
                verdict.reason, "normal_tier_rejected_under_breaker", attestation_type
            )
            self.assertEqual(verdict.required_threshold, 6)
            self.assertIsNone(verdict.cet_grid_tier)

    def test_default_accepted_never_unlocks_cet_grid(self):
        for tier, breaker in (("normal", False), ("stress", True)):
            verdict = validate(
                attestation(
                    self.NOW, attestation_type="default", threshold_tier=tier
                ),
                self.NOW,
                breaker_active=breaker,
            )
            self.assertTrue(verdict.accepted, tier)
            self.assertIsNone(verdict.cet_grid_tier, tier)


class TestFallbackTier(unittest.TestCase):
    def fallback_att(self, now, **overrides):
        return attestation(now, threshold_tier="fallback", **overrides)

    def test_opens_exactly_at_maturity_plus_72h(self):
        verdict = validate(self.fallback_att(UNLOCK), UNLOCK)
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.reason, "accepted_fallback")
        self.assertEqual(verdict.required_threshold, 4)
        self.assertEqual(verdict.cet_grid_tier, "fallback")

    def test_one_second_before_unlock_rejects(self):
        now = UNLOCK - 1
        verdict = validate(self.fallback_att(now), now)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "fallback_not_yet_open")
        self.assertIsNone(verdict.cet_grid_tier)

    def test_quorum_reached_never_opens(self):
        now = UNLOCK + 30 * 24 * HOUR
        verdict = validate(
            self.fallback_att(now), now, quorum_reached_within_24h=True
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "fallback_never_opens_quorum_reached")

    def test_fallback_accepted_under_breaker_when_open(self):
        verdict = validate(self.fallback_att(UNLOCK), UNLOCK, breaker_active=True)
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.cet_grid_tier, "fallback")

    def test_fallback_settlement_only(self):
        for attestation_type in ("roll_check", "maturity"):
            verdict = validate(
                self.fallback_att(UNLOCK, attestation_type=attestation_type),
                UNLOCK,
            )
            self.assertFalse(verdict.accepted, attestation_type)
            self.assertEqual(
                verdict.reason, "fallback_settlement_only", attestation_type
            )

    def test_default_never_fallback_tier(self):
        verdict = validate(
            self.fallback_att(UNLOCK, attestation_type="default"), UNLOCK
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "default_never_fallback_tier")

    def test_fallback_requires_3600_window(self):
        verdict = validate(self.fallback_att(UNLOCK, window=900), UNLOCK)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "fallback_requires_3600_window")


class TestStressWindow(unittest.TestCase):
    NOW = MATURITY - HOUR

    def test_900_accepted_for_settlement_roll_check_and_maturity(self):
        # Maturity joined in the AUD-08 remediation: a maturity inside
        # a crash hour priced on the 1-hour TWAP lost 17.65%.
        for attestation_type in ("settlement", "roll_check", "maturity"):
            verdict = validate(
                attestation(self.NOW, window=900, attestation_type=attestation_type),
                self.NOW,
            )
            self.assertTrue(verdict.accepted, attestation_type)

    def test_900_rejected_for_default(self):
        for attestation_type in ("default",):
            verdict = validate(
                attestation(self.NOW, window=900, attestation_type=attestation_type),
                self.NOW,
            )
            self.assertFalse(verdict.accepted, attestation_type)
            self.assertEqual(
                verdict.reason, "stress_window_not_allowed_for_type", attestation_type
            )

    def test_other_window_lengths_rejected(self):
        for window in (0, 60, 1800, 7200, True, "3600"):
            att = attestation(self.NOW)
            att["twap_window_seconds"] = window
            verdict = validate(att, self.NOW)
            self.assertFalse(verdict.accepted, window)
            self.assertEqual(
                verdict.reason, "malformed_twap_window_seconds", window
            )

    def test_span_must_equal_declared_window(self):
        att = attestation(self.NOW)
        att["twap_start"] -= 1  # span 3601, declared 3600
        verdict = validate(att, self.NOW)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "window_span_mismatch")


class TestFreshness(unittest.TestCase):
    NOW = MATURITY - HOUR

    def test_age_600_accepted_601_rejected(self):
        verdict = validate(attestation(self.NOW, age=600), self.NOW)
        self.assertTrue(verdict.accepted)
        verdict = validate(attestation(self.NOW, age=601), self.NOW)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "stale_attestation")

    def test_future_twap_end_rejected(self):
        verdict = validate(attestation(self.NOW, age=-1), self.NOW)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "future_attestation")


class TestStrictSchema(unittest.TestCase):
    NOW = MATURITY - HOUR

    def reject_reason(self, att, **state):
        verdict = validate(att, self.NOW, **state)
        self.assertFalse(verdict.accepted)
        self.assertIsNone(verdict.cet_grid_tier)
        return verdict.reason

    def test_signer_count_field_rejected(self):
        att = attestation(self.NOW)
        att["signer_count"] = 7
        self.assertEqual(self.reject_reason(att), "signer_count_not_trusted")

    def test_fallback_boolean_rejected(self):
        att = attestation(self.NOW)
        att["fallback"] = False
        self.assertEqual(self.reject_reason(att), "fallback_field_removed_in_v2")

    def test_unknown_field_rejected(self):
        att = attestation(self.NOW)
        att["note"] = "trust me"
        self.assertEqual(self.reject_reason(att), "unknown_field")

    def test_missing_field_rejected(self):
        att = attestation(self.NOW)
        del att["threshold_tier"]
        self.assertEqual(self.reject_reason(att), "missing_field")

    def test_non_dict_rejected(self):
        for bad in (None, [], "attestation", 42):
            self.assertEqual(self.reject_reason(bad), "malformed_attestation")

    def test_mixed_type_unknown_keys_fail_closed(self):
        # Regression: unknown keys of mixed types reached sorted() in
        # the unknown-field check and raised TypeError ('<' between
        # int/str/tuple) instead of failing closed with a verdict.
        for bad in (
            {1: "x", "note": "y"},
            {(1, 2): "x", 3: "y", "note": "z"},
            {**attestation(self.NOW), 1: "x"},
            {**attestation(self.NOW), None: "x", 2.5: "y"},
        ):
            verdict = validate(bad, self.NOW)
            self.assertFalse(verdict.accepted)
            self.assertEqual(verdict.reason, "malformed_attestation")

    def test_version_must_be_integer_2(self):
        for version in (1, 3, True, "2", 2.0):
            att = attestation(self.NOW, version=version)
            self.assertEqual(
                self.reject_reason(att), "unsupported_version", version
            )

    def test_ids_must_be_64_hex(self):
        for field, reason in (
            ("oracle_set_id", "malformed_oracle_set_id"),
            ("vault_id", "malformed_vault_id"),
        ):
            for bad in ("ab" * 31, "ab" * 33, "zz" * 32, 123, None):
                att = attestation(self.NOW, **{field: bad})
                self.assertEqual(self.reject_reason(att), reason, (field, bad))

    def test_unknown_type_and_tier_rejected(self):
        att = attestation(self.NOW, attestation_type="mint")
        self.assertEqual(self.reject_reason(att), "unknown_attestation_type")
        att = attestation(self.NOW, threshold_tier="super")
        self.assertEqual(self.reject_reason(att), "unknown_threshold_tier")

    def test_bool_price_rejected_and_other_bad_prices(self):
        for price in (True, 0, -1, 9_000_000.0, "9000000", None):
            att = attestation(self.NOW, price_usd_cents=price)
            self.assertEqual(self.reject_reason(att), "malformed_price", price)

    def test_sources_rules(self):
        cases = (
            (["binance", "binance", "coinbase"], "duplicate_source"),
            (["binance", "coinbase", "kraken", "kraken"], "duplicate_source"),
            (["binance", "coinbase", "kraken", "ftx"], "unknown_source"),
            (["binance", "coinbase"], "insufficient_sources"),
            ([], "insufficient_sources"),
            ("binance", "malformed_sources"),
            (["binance", "coinbase", 3], "malformed_sources"),
            (("binance", "coinbase", "kraken"), "malformed_sources"),
        )
        for sources, reason in cases:
            att = attestation(self.NOW, sources=sources)
            self.assertEqual(self.reject_reason(att), reason, sources)

    def test_three_distinct_sources_accepted(self):
        att = attestation(self.NOW, sources=["binance", "coinbase", "kraken"])
        self.assertTrue(validate(att, self.NOW).accepted)

    def test_signature_shape_checked_not_verified(self):
        for bad in ("ef" * 63, "ef" * 65, "zz" * 64, None, 123):
            att = attestation(self.NOW, signature=bad)
            self.assertEqual(
                self.reject_reason(att), "malformed_signature", bad
            )


class TestMalformedStateInputs(unittest.TestCase):
    NOW = MATURITY - HOUR

    def test_malformed_state_fails_closed(self):
        att = attestation(self.NOW)
        cases = (
            (dict(now=True), "malformed_now"),
            (dict(now=-1), "malformed_now"),
            (dict(breaker_active=1), "malformed_breaker_active"),
            (dict(maturity_at=True), "malformed_maturity_at"),
            (dict(maturity_at=-1), "malformed_maturity_at"),
            (
                dict(quorum_reached_within_24h="no"),
                "malformed_quorum_reached_within_24h",
            ),
        )
        for state, reason in cases:
            now = state.pop("now", self.NOW)
            verdict = validate(att, now, **state)
            self.assertFalse(verdict.accepted, reason)
            self.assertEqual(verdict.reason, reason)


class TestDeterminism(unittest.TestCase):
    def test_same_inputs_same_verdict_and_input_unmutated(self):
        now = UNLOCK
        att = attestation(now, threshold_tier="fallback")
        snapshot = copy.deepcopy(att)
        first = validate(att, now)
        second = validate(att, now)
        self.assertEqual(first, second)
        self.assertTrue(first.accepted)
        self.assertEqual(att, snapshot)


if __name__ == "__main__":
    unittest.main()

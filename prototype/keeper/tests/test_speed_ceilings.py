"""Hostile-cost ceilings for the keeper: counted before the work.

Each case failed before the ceiling (crash, or a refusal that
scanned, sorted and formatted hundreds of thousands of caller
names) and refuses by name after it; honest inputs and plausible
attacks keep their exact earlier reasons.  Numbers:
../../guard/SPEED.md.  No wall-clock assertions.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import stress_twap as st  # noqa: E402
import threshold_policy as tp  # noqa: E402

NOW = 1_800_000_000
HONEST = dict(
    version=3, oracle_set_id="00" * 32, vault_id="11" * 32,
    session_id="22" * 32, evidence_root="33" * 32,
    attestation_type="settlement", threshold_tier="normal",
    price_usd_cents=9_000_000, twap_window_seconds=3600,
    twap_start=NOW - 3600, twap_end=NOW,
    sources=["binance", "coinbase", "kraken"], signature="00" * 64)


def v3(att, now=NOW):
    return tp.validate_attestation_v3(att, breaker_active=False, now=now)


class Ceilings(unittest.TestCase):
    def test_huge_field_sets_refused_by_count(self):
        huge = {f"k{i}": 1 for i in range(300_000)}
        for verdict in (
                v3(huge),
                tp.validate_attestation_v2(
                    huge, breaker_active=False, maturity_at=NOW,
                    quorum_reached_within_24h=False, now=NOW)):
            self.assertEqual(verdict.reason, "unknown_field")
            self.assertLess(len(verdict.detail), 200)

    def test_fallback_keeps_its_name_at_any_size(self):
        att = {f"k{i}": 1 for i in range(10_000)}
        att["threshold_tier"] = "fallback"
        self.assertEqual(v3(att).reason, "fallback_tier_does_not_exist_in_v3")

    def test_huge_sources_and_unhashable_type(self):
        att = dict(HONEST, sources=[f"s{i}" for i in range(300_000)])
        self.assertEqual(v3(att).reason, "malformed_sources")
        # A list type crashed with TypeError: unhashable.
        self.assertEqual(v3(dict(HONEST, attestation_type=["x"])).reason,
                         "unknown_attestation_type")
        self.assertEqual(v3(dict(HONEST, threshold_tier={"x": 1})).reason,
                         "unknown_threshold_tier")

    def test_integer_magnitude_ceiling(self):
        # now=10**5000 crashed formatting the stale-attestation age.
        self.assertEqual(v3(HONEST, now=10 ** 5000).reason, "malformed_now")
        with self.assertRaises(ValueError):
            st.delta_intra(10 ** 5000, 1)

    def test_honest_and_plausible_attacks_unchanged(self):
        verdict = v3(HONEST)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_normal")
        self.assertEqual(v3(dict(HONEST, sources=[
            "binance", "coinbase", "kraken", "ftx"])).reason,
            "unknown_source")
        self.assertEqual(v3(dict(HONEST, sources=[
            "binance", "binance", "kraken"])).reason, "malformed_sources")
        self.assertEqual(v3(dict(HONEST, extra=1)).reason, "unknown_field")
        selection = st.select_attested_price(
            9_000_000, 6_300_000, 7_650_000, 6_637_500, 9_000_000)
        self.assertEqual(selection.window_seconds, 900)
        self.assertEqual(selection.attested_price_cents, 6_637_500)


if __name__ == "__main__":
    unittest.main()

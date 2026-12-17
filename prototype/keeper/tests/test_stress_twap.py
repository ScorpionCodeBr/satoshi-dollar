"""Tests for the SATD stress-TWAP selection engine (Phase 2 slice).

Spec mapping: DECISIONS.md section 3 (15-minute TWAP in stress hours;
circuit-breaker reading pinned hour-over-hour), whitepaper section 5.4
candidate (a) / section 5.6, DLC_ORACLE_SPEC.md sections 5.4 and 11.6.
All prices are integer USD cents; canonical hour starts flat at $90,000.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from stress_twap import (  # noqa: E402
    circuit_breaker_fires,
    select_attested_price,
    stress_window_fires,
)

FLAT = 9_000_000  # $90,000 in cents


def select(**overrides):
    # A quiet hour: $90,000 -> $92,000, 1h TWAP $91,000, last-15m TWAP
    # $91,500, previous hour flat at $90,000.
    fields = dict(
        hour_start_cents=FLAT,
        hour_end_cents=9_200_000,
        hour_twap_cents=9_100_000,
        quarter_hour_twap_cents=9_150_000,
        previous_hour_twap_cents=FLAT,
    )
    fields.update(overrides)
    return select_attested_price(**fields)


class TestNormalHour(unittest.TestCase):
    def test_normal_hour_attests_one_hour_twap(self):
        selection = select()
        self.assertEqual(selection.attested_price_cents, 9_100_000)
        self.assertEqual(selection.window_seconds, 3600)
        self.assertFalse(selection.stress)
        self.assertFalse(selection.breaker_active)
        self.assertEqual(selection.required_signers, 5)
        self.assertFalse(selection.minting_paused)

    def test_flat_hour_attests_one_hour_twap(self):
        selection = select(
            hour_end_cents=FLAT,
            hour_twap_cents=FLAT,
            quarter_hour_twap_cents=FLAT,
        )
        self.assertEqual(selection.attested_price_cents, FLAT)
        self.assertEqual(selection.window_seconds, 3600)
        self.assertFalse(selection.stress)


class TestStressBoundary(unittest.TestCase):
    def test_exactly_minus_20_percent_does_not_fire(self):
        # $90,000 -> $72,000; strict >20% (DECISIONS.md section 3).
        selection = select(
            hour_end_cents=7_200_000,
            hour_twap_cents=8_100_000,
            quarter_hour_twap_cents=7_425_000,
        )
        self.assertFalse(selection.stress)
        self.assertEqual(selection.attested_price_cents, 8_100_000)
        self.assertEqual(selection.window_seconds, 3600)

    def test_exactly_plus_20_percent_does_not_fire(self):
        # $90,000 -> $108,000.
        selection = select(
            hour_end_cents=10_800_000,
            hour_twap_cents=9_900_000,
            quarter_hour_twap_cents=10_575_000,
        )
        self.assertFalse(selection.stress)
        self.assertEqual(selection.attested_price_cents, 9_900_000)
        self.assertEqual(selection.window_seconds, 3600)

    def test_one_cent_past_minus_20_percent_fires(self):
        selection = select(
            hour_end_cents=7_199_999,
            hour_twap_cents=8_099_999,
            quarter_hour_twap_cents=7_424_999,
        )
        self.assertTrue(selection.stress)
        self.assertEqual(selection.attested_price_cents, 7_424_999)
        self.assertEqual(selection.window_seconds, 900)

    def test_one_cent_past_plus_20_percent_fires(self):
        selection = select(
            hour_end_cents=10_800_001,
            hour_twap_cents=9_900_001,
            quarter_hour_twap_cents=10_575_001,
        )
        self.assertTrue(selection.stress)
        self.assertEqual(selection.attested_price_cents, 10_575_001)
        self.assertEqual(selection.window_seconds, 900)

    def test_trigger_integer_math_odd_cent_start(self):
        # Start $90,000.01: 20% is 1,800,000.2 cents, so a 1,800,000-cent
        # move is inside and 1,800,001 fires. No float rounding.
        self.assertFalse(stress_window_fires(9_000_001, 7_200_001))
        self.assertTrue(stress_window_fires(9_000_001, 7_200_000))
        self.assertFalse(stress_window_fires(9_000_001, 10_800_001))
        self.assertTrue(stress_window_fires(9_000_001, 10_800_002))


class TestCrashExample(unittest.TestCase):
    def test_minus_30_percent_crash_hour(self):
        # Quantified example (whitepaper section 5.4): $90,000 -> $63,000
        # linear; 1h TWAP $76,500, last-15m TWAP $66,375. Shortening
        # fires at once; the breaker does not, because hour-over-hour the
        # 1h TWAP moved only -15% against the previous flat $90,000.
        selection = select(
            hour_end_cents=6_300_000,
            hour_twap_cents=7_650_000,
            quarter_hour_twap_cents=6_637_500,
            previous_hour_twap_cents=FLAT,
        )
        self.assertTrue(selection.stress)
        self.assertEqual(selection.attested_price_cents, 6_637_500)
        self.assertEqual(selection.window_seconds, 900)
        self.assertFalse(selection.breaker_active)
        self.assertEqual(selection.required_signers, 5)
        self.assertFalse(selection.minting_paused)

    def test_second_crash_hour_breaker_fires(self):
        # Crash continues at -30%/h: $63,000 -> $44,100; 1h TWAP $53,550
        # against previous $76,500 is -30% hour-over-hour, so now the
        # breaker pauses minting and requires 6-of-7. Last-15m TWAP is
        # the midpoint of $48,825 (minute 45) and $44,100: $46,462.50.
        selection = select(
            hour_start_cents=6_300_000,
            hour_end_cents=4_410_000,
            hour_twap_cents=5_355_000,
            quarter_hour_twap_cents=4_646_250,
            previous_hour_twap_cents=7_650_000,
        )
        self.assertTrue(selection.stress)
        self.assertEqual(selection.attested_price_cents, 4_646_250)
        self.assertEqual(selection.window_seconds, 900)
        self.assertTrue(selection.breaker_active)
        self.assertEqual(selection.required_signers, 6)
        self.assertTrue(selection.minting_paused)

    def test_plus_30_percent_pump_hour(self):
        # $90,000 -> $117,000 linear; 1h TWAP $103,500 (+15% hour-over-
        # hour, breaker silent), last-15m TWAP $113,625.
        selection = select(
            hour_end_cents=11_700_000,
            hour_twap_cents=10_350_000,
            quarter_hour_twap_cents=11_362_500,
            previous_hour_twap_cents=FLAT,
        )
        self.assertTrue(selection.stress)
        self.assertEqual(selection.attested_price_cents, 11_362_500)
        self.assertEqual(selection.window_seconds, 900)
        self.assertFalse(selection.breaker_active)
        self.assertEqual(selection.required_signers, 5)
        self.assertFalse(selection.minting_paused)


class TestBreakerDisentanglement(unittest.TestCase):
    def test_breaker_without_stress_keeps_one_hour_window(self):
        # Within-hour move is flat, but the 1h TWAP is >20% below the
        # previous hour's: minting pauses, attested price stays 1h TWAP.
        selection = select(
            hour_start_cents=7_199_999,
            hour_end_cents=7_199_999,
            hour_twap_cents=7_199_999,
            quarter_hour_twap_cents=7_199_999,
            previous_hour_twap_cents=FLAT,
        )
        self.assertFalse(selection.stress)
        self.assertEqual(selection.attested_price_cents, 7_199_999)
        self.assertEqual(selection.window_seconds, 3600)
        self.assertTrue(selection.breaker_active)
        self.assertEqual(selection.required_signers, 6)
        self.assertTrue(selection.minting_paused)

    def test_breaker_exactly_20_percent_hour_over_hour_does_not_fire(self):
        # 1h TWAP $72,000 against previous $90,000 is exactly -20%:
        # strict >, so no pause. Same boundary on the upside.
        self.assertFalse(circuit_breaker_fires(FLAT, 7_200_000))
        self.assertTrue(circuit_breaker_fires(FLAT, 7_199_999))
        self.assertFalse(circuit_breaker_fires(FLAT, 10_800_000))
        self.assertTrue(circuit_breaker_fires(FLAT, 10_800_001))

    def test_breaker_reads_one_hour_twap_not_attested_price(self):
        # Stress hour whose 15m TWAP is >20% from the previous TWAP while
        # the 1h TWAP is not: breaker must stay silent (pinned reading).
        selection = select(
            hour_end_cents=6_300_000,
            hour_twap_cents=7_650_000,  # -15% vs previous
            quarter_hour_twap_cents=6_637_500,  # -26.25% vs previous
            previous_hour_twap_cents=FLAT,
        )
        self.assertTrue(selection.stress)
        self.assertFalse(selection.breaker_active)


class TestInvalidInputs(unittest.TestCase):
    def test_every_field_refuses_invalid_values(self):
        fields = (
            "hour_start_cents",
            "hour_end_cents",
            "hour_twap_cents",
            "quarter_hour_twap_cents",
            "previous_hour_twap_cents",
        )
        for field in fields:
            for bad in (0, -1, True, False, 9_000_000.0, "9000000", None):
                with self.subTest(field=field, value=bad):
                    with self.assertRaises(ValueError):
                        select(**{field: bad})

    def test_missing_quarter_hour_twap_refused_even_in_normal_hour(self):
        # Each oracle computes both TWAPs every hour; a missing 15m TWAP
        # fails closed instead of silently falling back to the 1h TWAP.
        with self.assertRaises(ValueError):
            select(quarter_hour_twap_cents=None)

    def test_missing_quarter_hour_twap_refused_in_stress_hour(self):
        with self.assertRaises(ValueError):
            select(
                hour_end_cents=6_300_000,
                hour_twap_cents=7_650_000,
                quarter_hour_twap_cents=None,
            )


class TestDeterminism(unittest.TestCase):
    def test_same_inputs_same_selection(self):
        first = select(
            hour_end_cents=6_300_000,
            hour_twap_cents=7_650_000,
            quarter_hour_twap_cents=6_637_500,
        )
        for _ in range(50):
            self.assertEqual(
                select(
                    hour_end_cents=6_300_000,
                    hour_twap_cents=7_650_000,
                    quarter_hour_twap_cents=6_637_500,
                ),
                first,
            )

    def test_selection_is_immutable(self):
        selection = select()
        with self.assertRaises(Exception):
            selection.stress = True  # frozen dataclass


if __name__ == "__main__":
    unittest.main()


class TestRemediationTriggersAndCadence(unittest.TestCase):
    """AUD-08: named deltas, 10-minute cadence, recomputed losses."""

    def test_delta_symbols_are_the_two_distinct_triggers(self):
        import stress_twap as s
        # -30% crash hour: delta_intra fires, delta_hoh does not.
        self.assertEqual(s.delta_intra(9_000_000, 6_300_000),
                         __import__("fractions").Fraction(3, 10))
        self.assertLess(s.delta_hoh(9_000_000, 7_650_000),
                        __import__("fractions").Fraction(1, 5))
        self.assertTrue(s.stress_window_fires(9_000_000, 6_300_000))
        self.assertFalse(s.circuit_breaker_fires(9_000_000, 7_650_000))

    def test_reference_losses_recomputed(self):
        import stress_twap as s
        cases = [  # (attested, spot, percent) -- see stress_twap.py
            (7_650_000, 6_300_000, 17.647), (7_650_000, 5_985_000, 21.765),
            (6_637_500, 6_300_000, 5.085), (6_637_500, 5_985_000, 9.831),
            (6_637_500, 6_205_500, 6.508), (6_412_500, 6_300_000, 1.754),
        ]
        for attested, spot, percent in cases:
            self.assertAlmostEqual(
                float(s.twap_lag_loss(attested, spot)) * 100, percent,
                places=3, msg=(attested, spot))

    def test_roll_checks_every_ten_minutes_on_the_candle_grid(self):
        import stress_twap as s
        for vault in ("ab" * 32, "cd" * 32, "01" * 32):
            first = s.next_roll_check(vault, 1_796_000_000)
            self.assertEqual(first % 60, 0)
            self.assertLessEqual(first - 1_796_000_000, 600)
            self.assertEqual(s.next_roll_check(vault, first), first + 600)

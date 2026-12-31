"""TWAP provenance gate, hand-computed arithmetic, pinned March 2020.

Synthetic cases are labelled synthetic and their expected values are
computed by hand in the comments. The independent check recomputes
one crash attestation from the raw CSV by a different route (its own
median and trapezoid, no module function). Pinned numbers are what
the committed three-source snapshot measured; a changed snapshot,
oracle rule or leg rule must fail loudly and be re-measured, never
nudged -- and never quoted as the four-source price.
"""
import csv
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import twap_backtest as tb  # noqa: E402

RUN = tb.run_all()  # one measurement for the whole suite


def utc(text):
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M").replace(
        tzinfo=timezone.utc).timestamp())


class HandComputedSynthetic(unittest.TestCase):
    def test_stress_hour_attests_the_last_quarter_by_hand(self):
        # Synthetic: 100 -> 70 linearly over the hour, a sample a
        # minute. The within-hour move is 30%, strictly over 20%, so
        # the attested price is the last 15 minutes: 77.50 -> 70.00
        # linear, midpoint 73.75. The plain 1h TWAP is 85.00.
        samples = [(t, 100 - 30 * t / 3600) for t in range(0, 3601, 60)]
        hour = tb.attest_hour(samples, 0, 3600, 10000)
        self.assertTrue(hour["attested"])
        self.assertTrue(hour["stress"])
        self.assertEqual(hour["window_s"], 900)
        self.assertEqual(hour["price_cents"], 7375)
        self.assertEqual(hour["hour_twap_cents"], 8500)
        # Breaker reads 1h TWAPs: 85.00 against 100.00 is 15%, no fire.
        self.assertFalse(hour["breaker"])

    def test_two_missing_minutes_refuse_the_hour(self):
        # Synthetic: 61 boundary-to-boundary samples, two removed
        # non-adjacently, leaves 59 -- under the spec's 60, refused,
        # no fallback price of any kind.
        samples = [(t, 100.0) for t in range(0, 3601, 60)
                   if t not in (600, 2400)]
        hour = tb.attest_hour(samples, 0, 3600, None)
        self.assertFalse(hour["attested"])
        self.assertIn("59 distinct samples", hour["reason"])
        self.assertNotIn("price_cents", hour)

    def test_contested_and_insufficient_minutes_produce_no_sample(self):
        # Synthetic: minute 1 has A 10% under two agreeing sources
        # (one outlier of three leaves two, under the minimum);
        # minute 2 has two sources at all; minute 3 agrees at 100.
        rows = [(0, {"A": 90.0, "B": 100.0, "D": 100.5}),
                (60, {"B": 100.0, "D": 100.0}),
                (120, {"A": 99.5, "B": 100.0, "D": 100.5})]
        samples, evidence = tb.minute_samples(rows)
        self.assertEqual(samples, [(180, 100.0)])  # close instant
        self.assertEqual(evidence["contested_close_s"], [60])
        self.assertEqual(evidence["insufficient_close_s"], [120])

    def test_leg_trigger_boundary_delay_and_censoring(self):
        # Synthetic, cents: entry 10000, exactly 7000 triggers
        # (>= 30%); a maturity-only leg whose maturity instant has
        # no point exits at the next one, delay recorded; an entry
        # with no point at or after maturity is censored, not settled.
        points = [(0, 10000), (3600, 7000), (604800 + 7200, 8000)]
        legs, censored = tb.scan_legs(points, True, 604800)
        self.assertEqual((len(legs), censored), (1, 0))
        self.assertEqual(legs[0]["reason"], "trigger")
        self.assertAlmostEqual(legs[0]["exit_ratio"], 0.7)
        legs, _ = tb.scan_legs(points, False, 604800)
        self.assertEqual(legs[0]["reason"], "maturity")
        self.assertEqual(legs[0]["maturity_delay_s"], 7200)
        legs, censored = tb.scan_legs(points[:2], False, 604800)
        self.assertEqual((legs, censored), ([], 1))

    def test_loader_refuses_a_tampered_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            raw = (data / RUN["manifest"]["file"]).read_bytes()
            (data / RUN["manifest"]["file"]).write_bytes(
                raw.replace(b"8523", b"9523", 1))
            with self.assertRaisesRegex(ValueError, "not the recorded"):
                tb.load_minutes(data)

    def test_loader_refuses_oversize_series_by_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            big = data / RUN["manifest"]["file"]
            with open(big, "wb") as f:
                f.seek(tb.hb.MAX_SERIES_BYTES + 1)
                f.write(b"x")
            size = big.stat().st_size
            with self.assertRaisesRegex(ValueError, "refused by size"):
                tb.load_minutes(data)
            self.assertEqual(big.stat().st_size, size)

    def test_loader_refuses_oversize_manifest_by_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            big = data / tb.MANIFEST
            with open(big, "wb") as f:
                f.seek(tb.hb.MAX_MANIFEST_BYTES + 1)
                f.write(b"x")
            with self.assertRaisesRegex(ValueError, "refused by size"):
                tb.load_minutes(data)

    def test_loader_refuses_deeply_nested_manifest_by_name(self):
        # Regression 2026-12-31: 16,000-deep nesting is inside the
        # size ceiling and escaped as a raw RecursionError.
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / tb.MANIFEST).write_text("[" * 16000 + "]" * 16000)
            with self.assertRaisesRegex(ValueError, "nesting too deep"):
                tb.load_minutes(data)

    def test_loader_refuses_a_hostile_grid_by_count(self):
        # Regression 2026-12-31: the minute grid list was built
        # from the manifest's endpoints and step before its length
        # was compared to the rows -- step_s 1 over a stretched
        # span materialised the whole grid first. Refused by count.
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            man = json.loads((data / tb.MANIFEST).read_text())
            man["step_s"] = 1
            man["last_open_s"] = man["first_open_s"] + 5_000_000
            (data / tb.MANIFEST).write_text(json.dumps(man))
            with self.assertRaisesRegex(ValueError, "refused by count"):
                tb.load_minutes(data)

    def test_loader_refuses_a_zero_step_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            man = json.loads((data / tb.MANIFEST).read_text())
            man["step_s"] = 0
            (data / tb.MANIFEST).write_text(json.dumps(man))
            with self.assertRaisesRegex(ValueError, "positive integer"):
                tb.load_minutes(data)

    def test_loader_refuses_a_stale_source_c_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            for name in (tb.MANIFEST, RUN["manifest"]["file"]):
                shutil.copy(tb.DATA / name, data / name)
            man = json.loads((data / tb.MANIFEST).read_text())
            man["source_c_probe"][0]["march_2020_rows"] = 1
            (data / tb.MANIFEST).write_text(json.dumps(man))
            with self.assertRaisesRegex(ValueError, "stale"):
                tb.load_minutes(data)


class IndependentRecomputation(unittest.TestCase):
    def test_crash_attestation_from_the_raw_csv(self):
        # The hour ending 2020-03-12 21:00 UTC, recomputed here from
        # the CSV text: per-minute median of three closes (refusing
        # the minute if any source is over 1% from it), trapezoid
        # over the window. No module or oracle function is called.
        end = utc("2020-03-12 21:00")
        samples = []
        with open(tb.DATA / RUN["manifest"]["file"]) as fh:
            for row in csv.DictReader(fh):
                close_s = int(row["open_time_s"]) + 60
                if not end - 3600 <= close_s <= end:
                    continue
                prices = sorted(float(row[c]) for c in
                                tb.SOURCE_COLUMNS.values() if row[c])
                if len(prices) < 3 or any(
                        abs(p - prices[1]) / prices[1] > 0.01
                        for p in prices):
                    continue
                samples.append((close_s, prices[1]))
        self.assertEqual(len(samples), 61)
        area = sum((t1 - t0) * (p0 + p1) / 2
                   for (t0, p0), (t1, p1) in zip(samples, samples[1:]))
        hour = next(h for h in RUN["attested"] if h["end_s"] == end)
        self.assertEqual(int(round(area / 3600 * 100)),
                         hour["price_cents"])
        self.assertEqual(hour["price_cents"], 587558)


class PinnedMarch2020(unittest.TestCase):
    def test_snapshot_and_source_c_unavailability(self):
        man = RUN["manifest"]
        self.assertEqual(
            man["sha256"],
            "d851d0cac6d6f8a2b978e3d60ee1d6846d9c47f17a0c7cdaa056ce6b2903fdc8")
        self.assertEqual(man["source_labels"], ["A", "B", "D"])
        self.assertEqual(
            [(p["interval_minutes"], p["rows_returned"],
              p["march_2020_rows"]) for p in man["source_c_probe"]],
            [(1, 721, 0), (60, 721, 0)])
        self.assertEqual({k: len(v) for k, v in
                          man["declared_missing_open_s"].items()},
                         {"A": 128, "B": 0, "D": 0})
        # Source A's minutes are the pinned 4h series at every close.
        self.assertEqual(RUN["source_a_vs_pinned_4h"],
                         {"compared": 187, "divergences": 0,
                          "missing_minute": 0})

    def test_minutes_and_who_disagreed(self):
        ev, diag = RUN["evidence"], RUN["contested"]
        self.assertEqual((ev["grid_minutes"], ev["samples"]),
                         (44701, 43838))
        self.assertEqual(len(ev["insufficient_close_s"]), 128)
        self.assertEqual(len(ev["contested_close_s"]), 735)
        self.assertEqual(ev["contested_close_s"][0], utc("2020-03-12 10:38"))
        self.assertEqual(diag["outliers"],
                         {"A": 608, "A+B": 82, "A+D": 4, "B": 21, "D": 20})
        self.assertEqual(diag["usd_pair_within_tolerance"], 608)
        self.assertAlmostEqual(diag["worst_spread_frac"], 0.2212, places=4)

    def test_attested_refused_stress_breaker(self):
        self.assertEqual((len(RUN["hours"]), len(RUN["attested"]),
                          len(RUN["refused"])), (744, 715, 29))
        # No attested hour was a stress hour and the breaker never
        # fired: the crash hours were refused, not shortened.
        self.assertEqual(sum(h["stress"] for h in RUN["attested"]), 0)
        self.assertEqual(sum(h["breaker"] is True for h in RUN["attested"]), 0)
        self.assertEqual(sum(h["breaker"] is None for h in RUN["attested"]), 5)
        gaps = [(b["end_s"] - a["end_s"], a["end_s"], b["end_s"])
                for a, b in zip(RUN["attested"], RUN["attested"][1:])]
        self.assertEqual(max(gaps), (36000, utc("2020-03-13 07:00"),
                                     utc("2020-03-13 17:00")))

    def test_trigger_legs_floor_never_attested_but_minutes_went_through(self):
        s = RUN["trigger"]["summary"]
        self.assertEqual(RUN["trigger"]["censored"], 0)
        self.assertEqual((s["legs"], s["trigger_exits"], s["floor_legs"],
                          s["below_floor_legs"]), (547, 207, 0, 0))
        self.assertAlmostEqual(s["worst_exit_ratio"], 0.6248, places=4)
        self.assertEqual(s["worst_exit_entry_s"], utc("2020-03-10 15:00"))
        self.assertEqual(s["worst_exit_s"], utc("2020-03-13 07:00"))
        # Five legs sat through a blind stretch with the minute
        # median at or under the floor before the trigger could fire.
        self.assertEqual(s["minute_floor_legs"], 5)
        self.assertAlmostEqual(s["worst_minute_ratio"], 0.4968, places=4)
        self.assertEqual(s["worst_minute_s"], utc("2020-03-13 02:14"))

    def test_maturity_only_and_4h_closes_same_rule(self):
        s = RUN["maturity_only"]["summary"]
        self.assertEqual((s["legs"], s["floor_legs"],
                          s["minute_floor_legs"]), (547, 0, 81))
        self.assertAlmostEqual(s["worst_ratio"], 0.5514, places=4)
        self.assertAlmostEqual(s["worst_minute_ratio"], 0.4384, places=4)
        delays = [leg["maturity_delay_s"]
                  for leg in RUN["maturity_only"]["legs"]
                  if leg["maturity_delay_s"]]
        self.assertEqual((len(delays), max(delays)), (26, 32400))
        c = RUN["closes_4h_trigger"]["summary"]
        self.assertEqual((c["legs"], c["trigger_exits"], c["floor_legs"]),
                         (145, 48, 0))
        self.assertAlmostEqual(c["worst_exit_ratio"], 0.5714, places=4)
        d = RUN["closes_4h_maturity_only"]["summary"]
        self.assertAlmostEqual(d["worst_ratio"], 0.5256, places=4)

    def test_hinge_entry_twap_fired_three_hours_earlier(self):
        leg, closes = RUN["hinge_twap_leg"], RUN["hinge_4h_leg"]
        self.assertEqual(leg["entry"], 847319)
        self.assertEqual(leg["exit_s"], utc("2020-03-12 21:00"))
        self.assertAlmostEqual(leg["exit_ratio"], 0.6934, places=4)
        self.assertEqual(closes["exit_s"], utc("2020-03-13 00:00"))
        self.assertAlmostEqual(closes["exit_ratio"], 0.5714, places=4)
        # The minute median first printed the trigger level in a
        # refused hour; the next attestation read 0.7014x, just over.
        self.assertEqual(leg["first_minute_at_or_below_trigger_s"],
                         utc("2020-03-12 11:43"))
        self.assertAlmostEqual(leg["holder_frac_at_exit_spot"], 0.9727,
                               places=4)
        self.assertEqual(leg["floor_minutes"], 0)

    def test_twap_lag_against_the_window_end_spot(self):
        ratio, hour = RUN["worst_lag"]
        self.assertAlmostEqual(ratio, 1.0303, places=4)
        self.assertEqual(hour["end_s"], utc("2020-03-28 00:00"))
        worst = min(RUN["trigger"]["legs"],
                    key=lambda x: x["holder_frac_at_exit_spot"])
        self.assertAlmostEqual(worst["holder_frac_at_exit_spot"], 0.9706,
                               places=4)


if __name__ == "__main__":
    unittest.main()

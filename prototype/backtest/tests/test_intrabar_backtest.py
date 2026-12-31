"""OHLC provenance gate, hand-computed arithmetic, pinned measurements.

The synthetic cases are labelled synthetic and every expected value in
them is computed by hand in the comment beside it, not by re-running
the function under test. The brute-force check recomputes the 7-day
denominator from the raw CSV by index scanning, a different route than
the module's bisect slices. Pinned numbers are what the committed
series measured; a changed series, engine, or attribution must fail
loudly and be re-measured, never nudged.
"""
import csv
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import historical_backtest as hb  # noqa: E402
import intrabar_backtest as ib  # noqa: E402

RUN = ib.run_all()  # one measurement for the whole suite
STEP = 14_400_000


class HandComputedSynthetic(unittest.TestCase):
    def test_leg_bars_exclude_the_anchor_and_count_by_hand(self):
        # Synthetic. Entry close 100 at t=0, exit at day 1. The anchor
        # bar (opening -4h) has low 10 and high 999: both happened
        # BEFORE the entry price existed and must not appear anywhere.
        # Leg bars by hand: lows 71, 49, 50, 75 -> worst 0.49x, floor
        # bars 2 (49 and exactly 50), strictly below 1; highs 130, 95,
        # 200, 85 -> best 2.0x, cap bars 1; closes 90, 60, 80, 82 ->
        # worst close 0.60x; +-30% first gone through in the first bar
        # (high exactly 130 = 1.30 x 100).
        bars = [(-STEP, 100.0, 999.0, 10.0, 100.0),
                (0, 100.0, 130.0, 71.0, 90.0),
                (STEP, 90.0, 95.0, 49.0, 60.0),
                (2 * STEP, 60.0, 200.0, 50.0, 80.0),
                (5 * STEP, 80.0, 85.0, 75.0, 82.0)]
        leg = {"p0": 100.0, "p1": 82.0, "day": 1.0, "reason": "maturity"}
        (out,) = ib.leg_extremes([leg], 0.0, 0, bars)
        self.assertEqual(out["bars"], 4)
        self.assertAlmostEqual(out["low_ratio"], 0.49)
        self.assertEqual(out["floor_bars"], 2)
        self.assertEqual(out["below_floor_bars"], 1)
        self.assertAlmostEqual(out["high_ratio"], 2.0)
        self.assertEqual(out["cap_bars"], 1)
        self.assertAlmostEqual(out["worst_close_ratio"], 0.60)
        self.assertEqual(out["first_trigger_touch_ms"], 0)
        self.assertEqual(out["low_bar_ms"], STEP)

    def test_leg_attribution_refuses_a_wrong_exit_close(self):
        bars = [(0, 100.0, 101.0, 99.0, 100.0)]
        leg = {"p0": 100.0, "p1": 55.0, "day": 1.0, "reason": "trigger"}
        with self.assertRaisesRegex(ValueError, "attribution is wrong"):
            ib.leg_extremes([leg], 0.0, 0, bars)

    def test_window_by_hand_floor_inside_but_never_at_a_close(self):
        # Synthetic 1-day window. Anchor close 100; the six following
        # bars have lows 90, 40, 80, 85, 95, 100 and closes 95, 60, 85,
        # 90, 100, 110. By hand: one window (only the first anchor has
        # its closing bar), worst low 0.40x, floor touched, but no
        # close below 0.5x inside or at the end (worst close 0.60x,
        # end 1.10x) -- exactly the case closes cannot see.
        bars = [(0, 100.0, 100.0, 100.0, 100.0),
                (STEP, 100.0, 100.0, 90.0, 95.0),
                (2 * STEP, 95.0, 95.0, 40.0, 60.0),
                (3 * STEP, 60.0, 90.0, 80.0, 85.0),
                (4 * STEP, 85.0, 92.0, 85.0, 90.0),
                (5 * STEP, 90.0, 101.0, 95.0, 100.0),
                (6 * STEP, 100.0, 112.0, 100.0, 110.0)]
        w = ib.window_extremes(bars, 1, STEP)
        self.assertEqual(w["n"], 1)
        self.assertEqual(w["floor_touched"], 1)
        self.assertEqual(w["floor_at_a_close_inside"], 0)
        self.assertEqual(w["floor_at_end_close"], 0)
        self.assertAlmostEqual(w["worst"]["low_ratio"], 0.40)
        self.assertAlmostEqual(w["worst"]["worst_close_ratio"], 0.60)
        self.assertAlmostEqual(w["worst"]["end_close_ratio"], 1.10)

    def test_hypothetical_shortfall_by_hand(self):
        # At 0.40x on $10,000: gross shortfall 10000 - 8000 = 2000;
        # cycle buffer 10000 x 0.03 x 7/365 x 0.40 = 2.3014, paid to
        # the holder first -> 1997.70. Above the floor: exactly 0.
        self.assertAlmostEqual(ib.hypothetical_shortfall_usd(0.40),
                               1997.70, places=2)
        self.assertEqual(ib.hypothetical_shortfall_usd(0.50), 0.0)
        self.assertEqual(ib.hypothetical_shortfall_usd(0.9), 0.0)


class OhlcProvenanceGate(unittest.TestCase):
    def _copy(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("PROVENANCE.json", "btcusdt_spot_4h_close.csv",
                     "PROVENANCE_OHLC.json", "btcusdt_spot_4h_ohlc.csv"):
            shutil.copy(hb.DATA / name, tmp / name)
        return tmp

    def _rewrite(self, tmp, lines=None, **manifest):
        man = json.loads((tmp / "PROVENANCE_OHLC.json").read_text())
        if lines is not None:
            raw = ("\n".join(lines) + "\n").encode()
            (tmp / man["file"]).write_bytes(raw)
            man["sha256"] = hashlib.sha256(raw).hexdigest()
        man.update(manifest)
        (tmp / "PROVENANCE_OHLC.json").write_text(json.dumps(man))

    def _lines(self, tmp):
        return (tmp / "btcusdt_spot_4h_ohlc.csv").read_text().splitlines()

    def test_committed_ohlc_loads_and_is_the_pinned_series(self):
        man, bars = ib.load_ohlc()
        self.assertEqual(
            man["sha256"],
            "94e94e9d53a444a38ca234678db2e7eca78b0f9da95f410967af5f6004273488")
        self.assertEqual(len(bars), 15255)
        self.assertEqual(man["declared_missing_open_ms"], [1582113600000])
        self.assertEqual(man["closes_verified_against"]["divergences"], 0)
        _pinned_man, rows = hb.load_series()
        self.assertEqual([(t, c) for t, _o, _h, _l, c in bars], rows)

    def test_oversize_ohlc_refused_by_size_before_reading(self):
        tmp = self._copy()
        big = tmp / "btcusdt_spot_4h_ohlc.csv"
        with open(big, "wb") as f:
            f.seek(hb.MAX_SERIES_BYTES + 1)
            f.write(b"x")
        size = big.stat().st_size
        with self.assertRaisesRegex(ValueError, "refused by size"):
            ib.load_ohlc(tmp)
        self.assertEqual(big.stat().st_size, size)

    def test_oversize_manifest_refused_by_size(self):
        tmp = self._copy()
        big = tmp / "PROVENANCE_OHLC.json"
        with open(big, "wb") as f:
            f.seek(hb.MAX_MANIFEST_BYTES + 1)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "refused by size"):
            ib.load_ohlc(tmp)

    def test_deeply_nested_manifest_refused_by_name(self):
        # Regression 2026-12-31: 16,000-deep nesting is inside the
        # size ceiling and escaped as a raw RecursionError.
        tmp = self._copy()
        (tmp / "PROVENANCE_OHLC.json").write_text(
            "[" * 16000 + "]" * 16000)
        with self.assertRaisesRegex(ValueError, "nesting too deep"):
            ib.load_ohlc(tmp)

    def test_no_manifest_no_extremes(self):
        tmp = self._copy()
        (tmp / "PROVENANCE_OHLC.json").unlink()
        with self.assertRaisesRegex(ValueError, "not evidence"):
            ib.load_ohlc(tmp)

    def test_tampered_low_breaks_the_hash(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        f = lines[500].split(",")
        f[3] = "1.0"  # a friendlier history, unhashed
        lines[500] = ",".join(f)
        (tmp / "btcusdt_spot_4h_ohlc.csv").write_text(
            "\n".join(lines) + "\n")
        with self.assertRaisesRegex(ValueError, "not the recorded snapshot"):
            ib.load_ohlc(tmp)

    def test_incoherent_ohlc_refused_even_with_a_fresh_hash(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        f = lines[500].split(",")
        f[3] = f[2]  # low = high, above the close
        lines[500] = ",".join(f)
        self._rewrite(tmp, lines)
        with self.assertRaisesRegex(ValueError, "incoherent"):
            ib.load_ohlc(tmp)

    def test_a_revised_close_is_a_different_history(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        t = lines[500].split(",")[0]
        lines[500] = f"{t},12345.0,12345.0,12345.0,12345.0"  # coherent
        self._rewrite(tmp, lines)
        with self.assertRaisesRegex(ValueError, "not the same history"):
            ib.load_ohlc(tmp)

    def test_undeclared_gap_refused_even_with_a_fresh_hash(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        del lines[500]
        self._rewrite(tmp, lines, rows=15254)
        with self.assertRaisesRegex(ValueError, "declared missing"):
            ib.load_ohlc(tmp)

    def test_hostile_grid_refused_by_count_not_materialised(self):
        # Regression 2026-12-31: same grid materialisation as
        # hb.load_series -- two bars spanning 4,000,000 ms at
        # step_ms 1; refused by count before the grid exists.
        tmp = self._copy()
        lines = self._lines(tmp)
        span = 4_000_000
        lines = [lines[0], "0,100.0,100.0,100.0,100.0",
                 f"{span},100.0,100.0,100.0,100.0"]
        self._rewrite(tmp, lines, rows=2, first_open_ms=0,
                      last_open_ms=span, step_ms=1,
                      declared_missing_open_ms=[])
        with self.assertRaisesRegex(ValueError, "refused by count"):
            ib.load_ohlc(tmp)

    def test_zero_step_refused_by_name_not_zero_division(self):
        tmp = self._copy()
        self._rewrite(tmp, step_ms=0)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            ib.load_ohlc(tmp)


class MeasuredResults(unittest.TestCase):
    def test_the_close_replay_is_unchanged(self):
        self.assertEqual(len(RUN["chain"]["legs"]), 365)
        self.assertEqual(RUN["chain"]["holder_loss_usd"], 0.0)

    def test_trigger_at_closes_never_touched_the_floor_on_this_path(self):
        # Full chain, weekly anchors, and every possible 4h entry:
        # zero touches, but the worst entry came within 4.75% of
        # further fall (0.5249x) and the escape was one bar wide --
        # the trigger close of 2020-03-12 20:00's bar, with 0.4773x
        # in the very next bar for the same entry keeper-dead.
        self.assertEqual(RUN["full"]["floor_touched_legs"], 0)
        self.assertAlmostEqual(RUN["full"]["worst"]["low_ratio"], 0.5565,
                               places=4)
        self.assertEqual(RUN["anchors"]["chains_floor_touched"], 0)
        self.assertEqual(RUN["anchors"]["chains"], 312)
        e = RUN["every_entry"]
        self.assertEqual(e["legs"], 15213)
        self.assertEqual(e["floor_touched_legs"], 0)
        self.assertAlmostEqual(e["worst"]["low_ratio"], 0.5249, places=4)
        self.assertEqual(e["worst"]["reason"], "trigger")
        # Cadence blindness, counted: +-30% gone through inside a bar
        # that no close acted on.
        self.assertEqual(e["trigger_touched_before_exit_bar"], 176)
        self.assertEqual(e["trigger_touched_never_triggered"], 115)

    def test_keeper_dead_the_floor_was_gone_through(self):
        d = RUN["keeper_dead"]
        self.assertEqual(d["floor_touched_legs"], 1)
        self.assertAlmostEqual(d["worst"]["low_ratio"], 0.4773, places=4)
        self.assertAlmostEqual(d["worst"]["close_ratio"], 0.6807, places=4)
        e = RUN["every_entry_dead"]
        self.assertEqual(e["floor_touched_legs"], 38)
        self.assertEqual(e["below_floor_bars"], 50)
        self.assertAlmostEqual(e["worst"]["low_ratio"], 0.4142, places=4)
        # One episode, two bars: every touch is 2020-03-12/13.
        self.assertEqual(len(e["touched_low_bars"]), 2)
        self.assertAlmostEqual(
            ib.hypothetical_shortfall_usd(e["worst"]["low_ratio"]),
            1714.26, places=2)

    def test_windows_pinned_and_closes_never_saw_the_7d_touches(self):
        expect = {7: (15212, 38, 0, 0, 0.4142),
                  14: (15170, 80, 2, 0, 0.4133),
                  21: (15128, 122, 34, 2, 0.3806),
                  28: (15086, 163, 77, 3, 0.3656)}
        for days, (n, touched, inside, end, worst) in expect.items():
            w = RUN["windows"][days]
            self.assertEqual(w["n"], n)
            self.assertEqual(w["floor_touched"], touched)
            self.assertEqual(w["floor_at_a_close_inside"], inside)
            self.assertEqual(w["floor_at_end_close"], end)
            self.assertAlmostEqual(w["worst"]["low_ratio"], worst, places=4)
        self.assertEqual(RUN["windows"][28]["cap_touched"], 41)

    def test_no_other_year_came_close_with_the_trigger(self):
        by_year = RUN["every_entry"]["worst_by_entry_year"]
        self.assertAlmostEqual(by_year[2021]["low_ratio"], 0.5511, places=4)
        self.assertAlmostEqual(by_year[2022]["low_ratio"], 0.6636, places=4)
        self.assertTrue(all(by_year[y]["low_ratio"] > 0.66
                            for y in (2023, 2024, 2025, 2026)))


class IndependentChecks(unittest.TestCase):
    def test_7d_windows_by_brute_force_over_the_raw_csv(self):
        with open(hb.DATA / "btcusdt_spot_4h_ohlc.csv") as fh:
            bars = [(int(r["open_time_ms"]), float(r["low_usdt"]),
                     float(r["close_usdt"])) for r in csv.DictReader(fh)]
        times = {t for t, _l, _c in bars}
        width = 7 * 86_400_000
        touched, worst = 0, 1.0
        for i, (t, _low, p0) in enumerate(bars):
            if t + width not in times:
                continue
            seg = [b for b in bars[i + 1:i + 44] if t < b[0] <= t + width]
            ratio = min(b[1] for b in seg) / p0
            touched += ratio <= 0.5
            worst = min(worst, ratio)
        self.assertEqual(touched, RUN["windows"][7]["floor_touched"])
        self.assertAlmostEqual(worst, RUN["windows"][7]["worst"]["low_ratio"],
                               places=12)

    def test_dead_entries_and_7d_windows_agree(self):
        # Different routes -- engine legs vs window slices, denominators
        # differing by the one entry whose closing bar is the declared
        # missing bar -- must find the same touches.
        self.assertEqual(RUN["every_entry_dead"]["legs"],
                         RUN["windows"][7]["n"] + 1)
        self.assertEqual(RUN["every_entry_dead"]["floor_touched_legs"],
                         RUN["windows"][7]["floor_touched"])


if __name__ == "__main__":
    unittest.main()

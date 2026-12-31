"""Provenance gate, pinned measured results, and independent checks.

The pinned numbers are what the committed series measured on
2026-12-17; if the series, the engine, or this module changes, they
must be re-measured and re-recorded, never nudged. The independent
checks recompute key facts by a different route than the module
(brute force over the raw CSV, the engine's own leg P&L) so a bug
shared by module and test cannot pass unnoticed.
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

RUN = hb.run_all()  # one replay for the whole suite


class ProvenanceGate(unittest.TestCase):
    def _copy(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("PROVENANCE.json", "btcusdt_spot_4h_close.csv"):
            shutil.copy(hb.DATA / name, tmp / name)
        return tmp

    def _rewrite(self, tmp, lines=None, **manifest):
        """Apply a mutation and re-hash, so each test isolates the
        check it names instead of tripping the hash first."""
        man = json.loads((tmp / "PROVENANCE.json").read_text())
        if lines is not None:
            raw = ("\n".join(lines) + "\n").encode()
            (tmp / man["file"]).write_bytes(raw)
            man["sha256"] = hashlib.sha256(raw).hexdigest()
        man.update(manifest)
        (tmp / "PROVENANCE.json").write_text(json.dumps(man))
        return man

    def _lines(self, tmp):
        return (tmp / "btcusdt_spot_4h_close.csv").read_text().splitlines()

    def test_committed_series_loads_and_hash_is_pinned(self):
        man, rows = hb.load_series()
        self.assertEqual(
            man["sha256"],
            "185c9295329d9a617dcb6e4048d6fb83e5ac08f42dc03e23cde0881b0b2a5cbe")
        self.assertEqual(len(rows), 15255)
        self.assertEqual(man["declared_missing_open_ms"], [1582113600000])

    def test_no_manifest_no_series(self):
        tmp = self._copy()
        (tmp / "PROVENANCE.json").unlink()
        with self.assertRaisesRegex(ValueError, "not evidence"):
            hb.load_series(tmp)

    def test_oversize_series_refused_by_size_before_reading(self):
        # Sparse file above the real ceiling: refused naming the
        # ceiling, and left byte-for-byte intact (never read whole
        # only to fail the hash, the pre-ceiling behaviour).
        tmp = self._copy()
        big = tmp / "btcusdt_spot_4h_close.csv"
        with open(big, "wb") as f:
            f.seek(hb.MAX_SERIES_BYTES + 1)
            f.write(b"x")
        size = big.stat().st_size
        with self.assertRaisesRegex(ValueError, "refused by size"):
            hb.load_series(tmp)
        self.assertEqual(big.stat().st_size, size)

    def test_oversize_manifest_refused_by_size(self):
        tmp = self._copy()
        big = tmp / "PROVENANCE.json"
        with open(big, "wb") as f:
            f.seek(hb.MAX_MANIFEST_BYTES + 1)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "refused by size"):
            hb.load_series(tmp)

    def test_deeply_nested_manifest_refused_by_name(self):
        # Regression 2026-12-31: 16,000-deep nesting is inside the
        # size ceiling and escaped as a raw RecursionError.
        tmp = self._copy()
        (tmp / "PROVENANCE.json").write_text("[" * 16000 + "]" * 16000)
        with self.assertRaisesRegex(ValueError, "nesting too deep"):
            hb.load_series(tmp)

    def test_valid_series_refused_only_under_a_reduced_ceiling(self):
        tmp = self._copy()
        real = hb.MAX_SERIES_BYTES
        hb.MAX_SERIES_BYTES = 10
        try:
            with self.assertRaisesRegex(ValueError, "refused by size"):
                hb.load_series(tmp)
        finally:
            hb.MAX_SERIES_BYTES = real
        _man, rows = hb.load_series(tmp)
        self.assertEqual(len(rows), 15255)

    def test_hostile_grid_refused_by_count_not_materialised(self):
        # Regression 2026-12-31: two bars spanning 4,000,000 ms at
        # step_ms 1 made the loader build a 4,000,001-entry grid
        # set and a refusal listing every gap (1.8 s measured;
        # a 16,000,000 ms span took 43 s). The gap count is
        # arithmetic, so the refusal is by count, before any grid
        # exists -- and a span of 10**12 refuses the same way.
        tmp = self._copy()
        lines = self._lines(tmp)
        span = 4_000_000
        lines = [lines[0], "0,100.0", f"{span},100.0"]
        self._rewrite(tmp, lines, rows=2, first_open_ms=0,
                      last_open_ms=span, step_ms=1,
                      declared_missing_open_ms=[])
        with self.assertRaisesRegex(ValueError, "refused by count"):
            hb.load_series(tmp)

    def test_zero_step_refused_by_name_not_zero_division(self):
        # Regression 2026-12-31: step_ms 0 escaped as a raw
        # ZeroDivisionError from the off-grid check.
        tmp = self._copy()
        self._rewrite(tmp, step_ms=0)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            hb.load_series(tmp)

    def test_missing_source_or_date_refused(self):
        for key in ("source_label", "collected_utc", "sha256", "copied_from"):
            tmp = self._copy()
            man = json.loads((tmp / "PROVENANCE.json").read_text())
            del man[key]
            (tmp / "PROVENANCE.json").write_text(json.dumps(man))
            with self.assertRaisesRegex(ValueError, "lacks"):
                hb.load_series(tmp)

    def test_tampered_price_breaks_the_hash(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        lines[500] = lines[500].rsplit(",", 1)[0] + ",1.0"
        (tmp / "btcusdt_spot_4h_close.csv").write_text("\n".join(lines) + "\n")
        with self.assertRaisesRegex(ValueError, "not the recorded snapshot"):
            hb.load_series(tmp)

    def test_undeclared_gap_refused_even_with_a_fresh_hash(self):
        tmp = self._copy()
        lines = self._lines(tmp)
        del lines[500]
        self._rewrite(tmp, lines, rows=15254)
        with self.assertRaisesRegex(ValueError, "declared missing"):
            hb.load_series(tmp)

    def test_declared_gap_that_is_not_missing_refused(self):
        tmp = self._copy()
        self._rewrite(tmp, declared_missing_open_ms=[1582113600000,
                                                      1577836800000])
        with self.assertRaisesRegex(ValueError, "declared missing"):
            hb.load_series(tmp)

    def test_duplicate_out_of_order_and_off_grid_refused(self):
        tmp = self._copy(); lines = self._lines(tmp)
        lines[501] = lines[500]
        self._rewrite(tmp, lines)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            hb.load_series(tmp)
        tmp = self._copy(); lines = self._lines(tmp)
        lines[500], lines[501] = lines[501], lines[500]
        self._rewrite(tmp, lines)
        with self.assertRaisesRegex(ValueError, "out of order"):
            hb.load_series(tmp)
        tmp = self._copy(); lines = self._lines(tmp)
        t, p = lines[500].split(",")
        lines[500] = f"{int(t) + 1000},{p}"
        self._rewrite(tmp, lines)
        with self.assertRaisesRegex(ValueError, "off the declared grid"):
            hb.load_series(tmp)

    def test_non_positive_and_non_finite_prices_refused(self):
        for bad in ("0", "-5", "nan", "inf"):
            tmp = self._copy(); lines = self._lines(tmp)
            lines[500] = lines[500].rsplit(",", 1)[0] + "," + bad
            self._rewrite(tmp, lines)
            with self.assertRaisesRegex(ValueError, "non-positive"):
                hb.load_series(tmp)

    def test_row_count_and_endpoints_must_match_the_manifest(self):
        tmp = self._copy()
        self._rewrite(tmp, rows=15254)
        with self.assertRaisesRegex(ValueError, "rows"):
            hb.load_series(tmp)
        tmp = self._copy()
        self._rewrite(tmp, last_open_ms=1797508800000 + 14400000)
        with self.assertRaisesRegex(ValueError, "first/last"):
            hb.load_series(tmp)


class MeasuredResults(unittest.TestCase):
    def test_full_chain_pinned(self):
        c = RUN["chain"]
        self.assertEqual(len(c["legs"]), 365)
        self.assertEqual(c["rolls"], 364)
        self.assertIsNone(c["stopped"])
        self.assertEqual(c["holder_loss_usd"], 0.0)
        self.assertEqual(
            sum(1 for l in c["legs"] if l["reason"] == "trigger"), 4)
        self.assertEqual(
            sum(1 for l in c["legs"]
                if not 0.5 <= l["p1"] / l["p0"] <= 2.0), 0)
        self.assertAlmostEqual(c["hp_net_pnl_usd"], 64820.57, places=2)
        self.assertAlmostEqual(min(l["p1"] / l["p0"] for l in c["legs"]),
                               0.6057, places=4)
        self.assertAlmostEqual(RUN["hp_max_drawdown_usd"], 21969.71, places=2)

    def test_the_trigger_overshoots_at_4h_closes(self):
        # The 30% trigger was first OBSERVED at 0.6057x, not 0.70x:
        # one 4h bar fell 20.50%. Observation cadence is a measured
        # cost, and an hourly TWAP trigger lags differently again.
        self.assertAlmostEqual(RUN["worst_bar"][0], -0.2050, places=4)
        first = next(l for l in RUN["chain"]["legs"]
                     if l["reason"] == "trigger")
        self.assertLess(first["p1"] / first["p0"], 0.61)
        self.assertAlmostEqual(first["hp_leg_pnl_usd"], -7883.31, places=2)

    def test_keeper_dead_denominators_pinned(self):
        expect = {7: (15212, 0, 0, 0.5301), 14: (15170, 0, 0, 0.5213),
                  21: (15128, 2, 0, 0.4653), 28: (15086, 3, 22, 0.4692)}
        for days, (n, below, above, worst) in expect.items():
            win = RUN["windows"][days]
            self.assertEqual(len(win), n)
            self.assertEqual(sum(1 for x in win if x[0] < 0.5), below)
            self.assertEqual(sum(1 for x in win if x[0] > 2.0), above)
            self.assertAlmostEqual(min(win)[0], worst, places=4)
        # Three missed weeks is where history breaks the floor at
        # closes; one missed week came within 5.20% of it intra-window.
        self.assertAlmostEqual(RUN["intra7"]["worst_intra_ratio"], 0.5274,
                               places=4)
        self.assertEqual(RUN["intra7"]["touched_below_floor_at_a_close"], 0)

    def test_bear_years_no_fee_in_any_band_clears(self):
        by_year = {c["year"]: c for c in RUN["calendar"]}
        self.assertAlmostEqual(by_year[2022]["hp_pnl_usd"], -16622.45,
                               places=2)
        self.assertGreater(by_year[2022]["break_even_apy"], 2.0)   # 211%/yr
        self.assertGreater(by_year[2026]["break_even_apy"], 1.3)   # 140%/yr
        self.assertTrue(all(c["holder_loss_usd"] == 0
                            for c in RUN["calendar"]))

    def test_fund_never_reaches_target_and_is_empty_at_the_crash(self):
        rows = RUN["rows"]
        frac = RUN["fund"]["fund_btc"] * rows[-1][1] / hb.MINT
        self.assertAlmostEqual(frac, 0.0661, places=4)
        self.assertLess(frac, hb.FUND_TARGET_FRAC)
        self.assertAlmostEqual(RUN["fund"]["trail"][10]["fund_usd"], 6.90,
                               places=2)

    def test_anchor_sensitivity_pinned(self):
        a = RUN["anchors"]
        self.assertEqual(len(a), 312)
        self.assertTrue(all(x["holder_loss_usd"] == 0 and not x["stopped"]
                            for x in a))
        self.assertEqual(sum(1 for x in a if x["hp_pnl_usd"] < 0), 101)
        self.assertAlmostEqual(min(x["hp_pnl_usd"] for x in a), -21200.13,
                               places=2)

    def test_walkaway_is_the_measured_failure_mode(self):
        w = RUN["walkaway_50pct"]
        self.assertEqual(w["stopped"], "hp_walkaway")
        self.assertEqual(len(w["legs"]), 11)   # 2020-03, holder whole
        self.assertEqual(w["holder_loss_usd"], 0.0)


class IndependentChecks(unittest.TestCase):
    def test_worst_7d_window_by_brute_force_over_the_raw_csv(self):
        with open(hb.DATA / "btcusdt_spot_4h_close.csv") as fh:
            rows = [(int(r["open_time_ms"]), float(r["close_usdt"]))
                    for r in csv.DictReader(fh)]
        worst = min(rows[j][1] / rows[i][1]
                    for i in range(len(rows))
                    for j in (i + 42, i + 41)  # 42 bars, 41 across the gap
                    if j < len(rows)
                    and rows[j][0] - rows[i][0] == 7 * 86_400_000)
        self.assertAlmostEqual(worst, min(RUN["windows"][7])[0], places=12)

    def test_fund_accounting_agrees_with_the_engines_hp_pnl(self):
        # Per leg, engine HP P&L = HP leg value - notional + 80% of the
        # buffer fee. Rebuild the fee from this module's accounting and
        # require the engine's number back, leg by leg.
        for leg in RUN["chain"]["legs"]:
            r = leg["p1"] / leg["p0"]
            one = hb.fund_accounting([leg])
            hp_fee_usd = one["hp_fee_btc"] * leg["p1"]
            hp_leg = max(0.0, 2 * hb.MINT * r - hb.MINT) if r >= 0.5 else 0.0
            self.assertAlmostEqual(hp_leg - hb.MINT + hp_fee_usd,
                                   leg["hp_leg_pnl_usd"], places=6)

    def test_no_price_is_used_before_it_existed(self):
        man, rows, obs = RUN["manifest"], RUN["rows"], RUN["obs"]
        self.assertEqual(obs[0][0], 0.0)
        self.assertEqual(RUN["t0"], rows[0][0] + man["step_ms"])
        self.assertTrue(all(obs[i][0] > obs[i - 1][0]
                            for i in range(1, len(obs))))

    def test_l1_sensitivity_is_arithmetic_not_history(self):
        v = RUN["l1"]["guarded_v2_floor_20sats_vb"]
        manual = sum(339 * 20 / 1e8 * l["p1"]
                     for l in RUN["chain"]["legs"][:-1])
        self.assertAlmostEqual(v["total_usd"], manual, places=9)
        self.assertAlmostEqual(
            RUN["l1"]["guarded_v2_floor_100sats_vb"]["total_usd"],
            5 * v["total_usd"], places=6)


if __name__ == "__main__":
    unittest.main()

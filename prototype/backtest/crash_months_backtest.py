#!/usr/bin/env python3
"""The crash months after March 2020 at the design's hourly TWAP.

March 2020 (twap_backtest.py) answered one month: the floor was
never attested, the oracle went blind in the crash, and five legs
marked under the floor in minute medians inside refused hours. One
month is one path. This replays the later crash months with exactly
that engine -- minute median, fail-closed minimum, density gate,
stress window, breaker, leg rule and summaries are imported from
twap_backtest.py unchanged, so no rule was adjusted to flatter a
later month -- on committed, provenance-gated one-minute snapshots
(collect_twap_crashes.py), sources A, B and D, because source C's
public candle endpoint serves none of these months either (probed
per month, recorded in each manifest). A three-source price under
the spec's three-of-four minimum, never the four-source price.

Month selection is computed, not remembered. `month_ranking` ranks
every entry month of the pinned 4h series by its worst close inside
a 7-day window. March 2020 is first and already measured. Measured
here: June 2022 and May 2021 (the next two), May 2022 (the next
complete month whose worst window stays inside it), and November
2022 (named in the queue, ranked below all three). Not measured,
named: December 2026, a partial month in the pinned series (it
ends 2026-12-17), and the November 2026 / July 2024 entries, whose
worst windows cross the month boundary -- this replay, like March,
takes entries whose 7-day maturity falls inside the month, so a
crash straddling a boundary is truncated by construction and
remains owed, not silently approximated.

Every seam and qualifier of the March record rides on these numbers
too: candle closes, not boundary spot samples; at most 61 samples
against a density gate of 60, where a live sampler may sample
oftener; a refused hour has no fallback price; instant execution
at the window end with a successor present; no slippage, CET
quantization, fees or roll lag; a minute median close has no
intra-minute low, and an attested TWAP is not a candle low.
Overlapping legs are a distribution over entry instants, never
independent trials, and four past months prove no future crash.

Usage:  python3 prototype/backtest/crash_months_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import csv
import hashlib
import io
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import historical_backtest as hb  # noqa: E402
import twap_backtest as tb  # noqa: E402

DATA = HERE / "data"
MONTHS = ("2021-05", "2022-05", "2022-06", "2022-11")
REQUIRED_MANIFEST = {
    "file", "sha256", "source_labels", "endpoint_constants", "pairs",
    "interval", "field", "columns", "step_s", "rows", "first_open_s",
    "last_open_s", "month", "month_start_s", "month_end_s",
    "declared_missing_open_s", "source_c_probe", "collected_utc",
    "collection_rule",
}


def load_month(label, data_dir=DATA):
    """One month snapshot, only if its manifest proves it.

    The March loader's gate, with the month declared in the manifest
    instead of hardcoded: hash, exact grid, missing minutes declared
    by exact open time per source, source C probe still empty for
    the month, no fourth source smuggled in.
    """
    data_dir = Path(data_dir)
    name = f"PROVENANCE_TWAP_{label.replace('-', '_')}.json"
    path = data_dir / name
    if not path.exists():
        raise ValueError(f"no {name}: minutes without source, "
                         f"collection date and hash are not evidence")
    if path.stat().st_size > hb.MAX_MANIFEST_BYTES:
        raise ValueError(f"provenance manifest is larger than "
                         f"{hb.MAX_MANIFEST_BYTES} bytes; refused by "
                         "size before a byte is read")
    try:
        man = json.loads(path.read_text())
    except RecursionError:
        # RecursionError: a manifest nested 16,000 deep is inside
        # the ceiling and escaped as a raw crash, not this loader's
        # named ValueError refusal (measured 2026-12-31).
        raise ValueError("provenance manifest JSON nesting too "
                         "deep") from None
    missing_keys = REQUIRED_MANIFEST - set(man)
    if missing_keys:
        raise ValueError(f"provenance manifest lacks {sorted(missing_keys)}")
    datetime.strptime(man["collected_utc"], "%Y-%m-%d")
    if man["month"] != label:
        raise ValueError(f"manifest is for {man['month']}, not {label}")
    if man["source_labels"] != sorted(tb.SOURCE_COLUMNS):
        raise ValueError(f"source labels {man['source_labels']} are not "
                         f"the three this loader knows; a fourth source "
                         f"is a new snapshot, not a silent upgrade")
    if any(p["rows_in_month"] for p in man["source_c_probe"]):
        raise ValueError("the manifest's source C probe returned rows "
                         "in this month; this three-source snapshot "
                         "is stale")
    if (man["first_open_s"] != man["month_start_s"] - 3660
            or man["last_open_s"] != man["month_end_s"] - 60):
        raise ValueError("grid is not the month plus the preceding "
                         "hour and its boundary bar")
    data_path = data_dir / man["file"]
    if data_path.stat().st_size > hb.MAX_SERIES_BYTES:
        raise ValueError(f"series file is larger than "
                         f"{hb.MAX_SERIES_BYTES} bytes; refused by size "
                         "before a byte is read")
    raw = data_path.read_bytes()
    if len(raw) > hb.MAX_SERIES_BYTES:
        raise ValueError(f"series file is larger than "
                         f"{hb.MAX_SERIES_BYTES} bytes; refused by size")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != man["sha256"]:
        raise ValueError(f"sha256 {digest} != manifest {man['sha256']}: "
                         f"the file is not the recorded snapshot")
    reader = csv.DictReader(io.StringIO(raw.decode()))
    if reader.fieldnames != man["columns"]:
        raise ValueError(f"columns {reader.fieldnames} != {man['columns']}")
    rows = []
    for row in reader:
        present = {}
        for source, column in tb.SOURCE_COLUMNS.items():
            text = row[column]
            if text == "":
                continue
            price = float(text)
            if not math.isfinite(price) or price <= 0:
                raise ValueError(f"non-positive close for source "
                                 f"{source} at {row['open_time_s']}")
            present[source] = price
        rows.append((int(row["open_time_s"]), present))
    step = man["step_s"]
    if isinstance(step, bool) or not isinstance(step, int) or step <= 0:
        # Step guard 2026-12-31: same class as hb.load_series.
        raise ValueError(f"step_s {step!r} is not a positive integer")
    # Grid-count guard 2026-12-31: same arithmetic refusal as
    # twap_backtest.load_minutes, before the grid is materialised.
    grid_count = (man["last_open_s"] - man["first_open_s"]) // step + 1
    if grid_count != len(rows):
        raise ValueError(
            f"grid of {grid_count} slots for {len(rows)} rows: rows "
            "are not exactly the manifest's minute grid, refused by "
            "count before the grid is built")
    grid = list(range(man["first_open_s"], man["last_open_s"] + step, step))
    if [t for t, _ in rows] != grid or len(rows) != man["rows"]:
        raise ValueError("rows are not exactly the manifest's minute grid")
    for source in tb.SOURCE_COLUMNS:
        gaps = [t for t, present in rows if source not in present]
        if gaps != man["declared_missing_open_s"][source]:
            raise ValueError(f"source {source} missing minutes disagree "
                             f"with the manifest declaration")
    return man, rows


def month_ranking():
    """Entry months of the pinned 4h series, worst 7-day close first.

    Entries are 4h close instants with a full 7 days of series after
    them; the number is the worst later close inside the window over
    the entry close. One venue, closes only -- a selection rule
    computed from the pinned snapshot, not a measurement of the
    design's price.
    """
    man, rows = hb.load_series()
    step_s = man["step_ms"] // 1000
    points = [(t // 1000 + step_s, p) for t, p in rows]
    worst = {}
    for i, (instant, price) in enumerate(points):
        if points[-1][0] < instant + tb.CYCLE_S:
            continue
        window = [(t, p) for t, p in points[i + 1:i + 60]
                  if t <= instant + tb.CYCLE_S]
        trough_s, trough = min(window, key=lambda x: x[1])
        label = datetime.fromtimestamp(instant, timezone.utc).strftime(
            "%Y-%m")
        ratio = trough / price
        if label not in worst or ratio < worst[label]["ratio"]:
            worst[label] = {"month": label, "ratio": ratio,
                            "entry_s": instant, "trough_s": trough_s}
    return sorted(worst.values(), key=lambda x: x["ratio"])


def _blind_stretches(hours):
    """Gaps between consecutive attestations, in hours."""
    ends = [h["end_s"] for h in hours if h["attested"]]
    gaps = [(b - a) // 3600 for a, b in zip(ends, ends[1:], strict=False)]
    return max(gaps) if gaps else None


def run_month(label):
    man, rows = load_month(label)
    samples, evidence = tb.minute_samples(rows)
    start, end = man["month_start_s"], man["month_end_s"]
    # tb.attestations marks the preceding hour False under its March
    # key name; the rule is end > month start, unchanged.
    hours = [h for h in tb.attestations(samples, start, end) if h["march"]]
    attested = [h for h in hours if h["attested"]]
    refused = [h for h in hours if not h["attested"]]
    points = [(h["end_s"], h["price_cents"]) for h in attested]
    by_end = {h["end_s"]: h for h in attested}
    times = [t for t, _ in samples]
    result = {"month": label, "manifest": man, "evidence": evidence,
              "samples": samples, "contested": tb.contested_diagnostics(rows),
              "hours": hours, "attested": attested, "refused": refused,
              "longest_gap_h": _blind_stretches(hours),
              "stress_hours": sum(h["stress"] for h in attested),
              "breaker_hours": sum(h["breaker"] is True for h in attested),
              "breaker_unknown": sum(h["breaker"] is None
                                     for h in attested),
              "max_abs_hour_move": max(
                  abs(h["end_spot_cents"] / h["start_spot_cents"] - 1)
                  for h in attested)}
    for name, triggered in (("trigger", True), ("maturity_only", False)):
        legs, censored = tb.scan_legs(points, triggered, end)
        for leg in legs:
            leg.update(tb._minute_extremes(leg, samples, times))
            spot = by_end[leg["exit_s"]]["end_spot_cents"]
            leg["exit_spot_cents"] = spot
            leg["holder_frac_at_exit_spot"] = min(
                spot / leg["exit"], 2 * spot / leg["entry"])
        result[name] = {
            "legs": legs, "censored": censored,
            "summary": tb._summary(legs),
            # scan_legs checks the trigger before maturity at the
            # same attestation, so a "trigger" exit at or after the
            # 7-day instant bought the holder no time at all.
            "trigger_before_maturity": sum(
                leg["reason"] == "trigger"
                and leg["exit_s"] - leg["entry_s"] < tb.CYCLE_S
                for leg in legs)}
    man4, rows4 = hb.load_series()
    step_s = man4["step_ms"] // 1000
    closes = [(t // 1000 + step_s, p) for t, p in rows4
              if start <= t // 1000 + step_s <= end]
    for name, triggered in (("closes_4h_trigger", True),
                            ("closes_4h_maturity_only", False)):
        legs, censored = tb.scan_legs(closes, triggered, end)
        result[name] = {"legs": legs, "censored": censored,
                        "summary": tb._summary(legs)}
    by_open = dict(rows)
    compared = [(t, by_open[t - 60]["A"], p) for t, p in closes
                if "A" in by_open.get(t - 60, {})]
    result["source_a_vs_pinned_4h"] = {
        "compared": len(compared),
        "divergences": sum(a != p for _t, a, p in compared),
        "missing_minute": len(closes) - len(compared)}
    lags = [(h["price_cents"] / h["end_spot_cents"], h) for h in attested]
    result["worst_lag"] = max(lags, key=lambda x: x[0])
    result["best_lag"] = min(lags, key=lambda x: x[0])
    return result


def run_all():
    return {"ranking": month_ranking(),
            "months": {label: run_month(label) for label in MONTHS}}


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def main():
    r = run_all()
    print("entry-month ranking, pinned 4h closes, worst 7-day close:")
    for row in r["ranking"][:10]:
        print(f"  {row['month']} {row['ratio']:.4f}x entry "
              f"{_utc(row['entry_s'])} trough {_utc(row['trough_s'])} UTC")
    for label, m in r["months"].items():
        man, ev = m["manifest"], m["evidence"]
        print(f"\n== {label}: {man['file']} sha256 {man['sha256']} "
              f"collected {man['collected_utc']}; source C probe "
              f"{[(p['interval_minutes'], p['rows_returned'], p['rows_in_month']) for p in man['source_c_probe']]}")
        print(f"minutes: grid {ev['grid_minutes']}, samples "
              f"{ev['samples']}, insufficient "
              f"{len(ev['insufficient_close_s'])}, contested "
              f"{len(ev['contested_close_s'])}")
        print(f"contested diagnostics: {m['contested']} (worst spread "
              f"{_utc(m['contested']['worst_spread_s'])} UTC)")
        print(f"hours {len(m['hours'])}: attested {len(m['attested'])}, "
              f"refused {len(m['refused'])}, stress {m['stress_hours']}, "
              f"breaker {m['breaker_hours']}, breaker unknown "
              f"{m['breaker_unknown']}, longest gap between "
              f"attestations {m['longest_gap_h']}h, largest attested "
              f"within-hour move {m['max_abs_hour_move']:.4f}")
        for h in m["refused"]:
            print(f"  refused hour ending {_utc(h['end_s'])}: {h['reason']}")
        for h in m["attested"]:
            if h["stress"] or h["breaker"]:
                print(f"  stress={h['stress']} breaker={h['breaker']} "
                      f"hour ending {_utc(h['end_s'])}: attested "
                      f"{h['price_cents'] / 100:.2f} (window "
                      f"{h['window_s']}s, 1h TWAP "
                      f"{h['hour_twap_cents'] / 100:.2f}, spot "
                      f"{h['start_spot_cents'] / 100:.2f} -> "
                      f"{h['end_spot_cents'] / 100:.2f})")
        for name in ("trigger", "maturity_only", "closes_4h_trigger",
                     "closes_4h_maturity_only"):
            s = m[name]["summary"]
            print(f"{name}: censored {m[name]['censored']}, "
                  + ", ".join(f"{k}={v:.4f}" if isinstance(v, float)
                              else f"{k}={v}" for k, v in s.items()
                              if not k.endswith("_s")))
            for k, v in s.items():
                if k.endswith("_s"):
                    print(f"    {k} {_utc(v)} UTC")
            legs = m[name]["legs"]
            if legs and "holder_frac_at_exit_spot" in legs[0]:
                worst = min(legs, key=lambda x: x["holder_frac_at_exit_spot"])
                print(f"    worst holder frac at exit spot "
                      f"{worst['holder_frac_at_exit_spot']:.4f} (entry "
                      f"{_utc(worst['entry_s'])}, exit "
                      f"{_utc(worst['exit_s'])} {worst['reason']}, "
                      f"attested ratio {worst['exit_ratio']:.4f})")
                delays = [x["maturity_delay_s"] for x in legs
                          if x["maturity_delay_s"]]
                print(f"    delayed maturities {len(delays)}, worst "
                      f"delay {max(delays) if delays else 0}s")
                down = [x for x in legs if x["reason"] == "trigger"
                        and x["exit_ratio"] < 1]
                up = [x for x in legs if x["reason"] == "trigger"
                      and x["exit_ratio"] >= 1]
                print(f"    trigger exits down {len(down)}, up {len(up)}, "
                      f"before maturity "
                      f"{m[name]['trigger_before_maturity']}")
                for reason in ("trigger", "maturity"):
                    subset = [x for x in legs if x["reason"] == reason]
                    if subset:
                        w = min(subset, key=lambda x: x["exit_ratio"])
                        print(f"    worst {reason} exit "
                              f"{w['exit_ratio']:.4f}x (entry "
                              f"{_utc(w['entry_s'])} {w['entry'] / 100:.2f}, "
                              f"exit {_utc(w['exit_s'])} "
                              f"{w['exit'] / 100:.2f}, worst minute "
                              f"{w['worst_minute_ratio']:.4f}x)")
        print(f"source A vs pinned 4h closes: {m['source_a_vs_pinned_4h']}")
        for name in ("worst_lag", "best_lag"):
            ratio, h = m[name]
            print(f"{name}: attested/spot {ratio:.4f} hour ending "
                  f"{_utc(h['end_s'])} attested {h['price_cents'] / 100:.2f} "
                  f"spot {h['end_spot_cents'] / 100:.2f} window "
                  f"{h['window_s']}s")


if __name__ == "__main__":
    main()

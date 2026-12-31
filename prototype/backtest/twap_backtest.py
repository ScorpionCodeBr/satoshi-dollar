#!/usr/bin/env python3
"""March 2020 under the design's hourly TWAP attestation, measured.

The 4h replay (historical_backtest.py) and the bars opened up
(intrabar_backtest.py) left one question exactly where the design
lives: with the trigger checked at 4h closes the 0.5x floor was
never touched, by one bar, and a 4h low is not a TWAP attestation.
Would the hourly TWAP trigger have fired in time in March 2020?

This replays March 2020 at the design's own price, as far as the
public record still allows. The minute closes are the committed,
provenance-gated snapshot in data/ (collect_twap_2020_03.py):
sources A, B and D, because source C's public candle endpoint
answers a March 2020 request with only its most recent candles --
probed and recorded in the manifest, never filled in from anywhere
else. So this is a three-source price under the spec's
three-of-four minimum, not the four-source price, and the record
(HISTORICAL_BACKTEST.md) keeps that qualifier on every number:
with three present, one source more than 1% from the median leaves
fewer than three agreeing and the minute fails closed.

Nothing here re-implements the price. The median and discard rule,
the trapezoid TWAP, the density gate and the cent rounding are
imported from prototype/satd-oracle/oracle.py; the stress window and
the circuit breaker are imported from prototype/keeper/stress_twap.py.
Declared parameters where the spec leaves a seam:

* A minute sample is the median of the sources' candle closes,
  stamped at the close instant (open + 60 s), never used before it
  existed. A candle close is the last trade of its minute, not a
  spot sample taken at the boundary. (The oracle's live bootstrap
  once stamped a close with its bar's open time; that was fixed on
  2026-12-18 to the same open + 60 s stamping used here. Samples
  recorded before the fix keep their historical stamps.)
* Attestations are the 744 clock hours of March 2020 UTC, window
  ending on the hour. An hour attests only if the one-hour density
  gate passes (at least 60 samples, no gap over 120 s) and, in a
  stress hour (within-hour move strictly over 20%), the last-15-
  minute window passes its own density gate too. There is no
  fallback price for a refused hour: the trigger simply is not
  checked that hour, which is what fail-closed means in a crash.
* The breaker reads consecutive one-hour TWAPs; if the previous
  hour was refused, breaker state is unknown (None), never False.
* A leg enters at an attested price, checks the +-30% trigger at
  every later attestation, and exits at the first attestation that
  triggers or reaches the 7-day maturity -- so a refused hour at
  maturity delays the exit to the next attestation. Execution is
  instant at the window end: no freshness lag, no roll-execution
  lag, no slippage, no CET quantization, no fees, a successor
  always present. Those remain owed; this measures the price and
  the trigger, not the market around them.
* Entries are every attestation whose maturity still falls inside
  March. Overlapping legs are a distribution over entry instants,
  never independent trials.

Usage:  python3 prototype/backtest/twap_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import bisect
import csv
import hashlib
import io
import json
import math
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "satd-oracle"))
sys.path.insert(0, str(HERE.parent / "keeper"))
import historical_backtest as hb  # noqa: E402
import oracle  # noqa: E402
import stress_twap  # noqa: E402

DATA = HERE / "data"
MANIFEST = "PROVENANCE_TWAP_2020_03.json"
CYCLE_S = 7 * 86_400
TRIGGER_NUM, TRIGGER_DEN = 3, 10      # +-30%, compared in integers
REQUIRED_MANIFEST = {
    "file", "sha256", "source_labels", "endpoint_constants", "pairs",
    "interval", "field", "columns", "step_s", "rows", "first_open_s",
    "last_open_s", "march_start_s", "april_start_s",
    "declared_missing_open_s", "source_c_probe", "collected_utc",
    "collection_rule",
}
SOURCE_COLUMNS = {"A": "source_a_close_usdt", "B": "source_b_close_usd",
                  "D": "source_d_close_usd"}


def load_minutes(data_dir=DATA):
    """Load the minute snapshot only if its manifest proves it.

    Same gate as the 4h series, adapted to a grid with declared
    holes: every grid minute is a row, an empty field is a missing
    source-minute, and the missing set of each source must equal the
    manifest's declaration by exact open time. Returns
    (manifest, [(open_s, {label: close}), ...]).
    """
    data_dir = Path(data_dir)
    path = data_dir / MANIFEST
    if not path.exists():
        raise ValueError(f"no {MANIFEST}: minutes without source, "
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
    if man["source_labels"] != sorted(SOURCE_COLUMNS):
        raise ValueError(f"source labels {man['source_labels']} are not "
                         f"the three this loader knows; a fourth source "
                         f"is a new snapshot, not a silent upgrade")
    if any(p["march_2020_rows"] for p in man["source_c_probe"]):
        raise ValueError("the manifest's source C probe returned March "
                         "2020 rows; this three-source snapshot is stale")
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
        for label, column in SOURCE_COLUMNS.items():
            text = row[column]
            if text == "":
                continue
            price = float(text)
            if not math.isfinite(price) or price <= 0:
                raise ValueError(f"non-positive close for source {label} "
                                 f"at {row['open_time_s']}")
            present[label] = price
        rows.append((int(row["open_time_s"]), present))
    step = man["step_s"]
    if isinstance(step, bool) or not isinstance(step, int) or step <= 0:
        # Step guard 2026-12-31: same class as hb.load_series --
        # step 0 made range() raise a raw ValueError of its own
        # wording and a negative step an empty grid.
        raise ValueError(f"step_s {step!r} is not a positive integer")
    # Grid-count guard 2026-12-31: the grid list was built from the
    # manifest's endpoints and step before its length was compared
    # to the rows, and the file's size does not bound that span --
    # refuse by count when the grid cannot equal the rows exactly.
    grid_count = (man["last_open_s"] - man["first_open_s"]) // step + 1
    if grid_count != len(rows):
        raise ValueError(
            f"grid of {grid_count} slots for {len(rows)} rows: rows "
            "are not exactly the manifest's minute grid, refused by "
            "count before the grid is built")
    grid = list(range(man["first_open_s"], man["last_open_s"] + step, step))
    if [t for t, _ in rows] != grid or len(rows) != man["rows"]:
        raise ValueError("rows are not exactly the manifest's minute grid")
    for label in SOURCE_COLUMNS:
        gaps = [t for t, present in rows if label not in present]
        if gaps != man["declared_missing_open_s"][label]:
            raise ValueError(f"source {label} missing minutes disagree "
                             f"with the manifest declaration")
    return man, rows


def minute_samples(rows):
    """The oracle's per-minute median, fail-closed, with the count.

    Returns (samples, evidence): samples are (close_s, median) for
    every minute at least three sources agreed on; evidence counts
    the minutes that produced no sample and why, by close instant.
    A contested minute is skipped, never averaged into obedience.
    """
    samples, insufficient, contested = [], [], []
    for open_s, present in rows:
        close_s = open_s + 60
        if len(present) < oracle.MIN_SOURCES:
            insufficient.append(close_s)
            continue
        try:
            price, _kept, _discarded, _fallback = \
                oracle.attested_median(present)
        except oracle.SourceDisagreementError:
            contested.append(close_s)
            continue
        samples.append((close_s, price))
    return samples, {"grid_minutes": len(rows), "samples": len(samples),
                     "insufficient_close_s": insufficient,
                     "contested_close_s": contested}


def _slice(samples, start, end):
    """Samples in [start, end] plus one neighbour each side, so the
    oracle's interpolation has the same series a live sampler had."""
    lo = max(0, bisect.bisect_left(samples, start, key=lambda x: x[0]) - 1)
    hi = min(len(samples),
             bisect.bisect_right(samples, end, key=lambda x: x[0]) + 1)
    return samples[lo:hi]


def contested_diagnostics(rows):
    """Who disagreed, in the minutes that produced no sample.

    Diagnostic only: no counterfactual price is computed from a
    subset the spec refuses. What it can say is whether the refusal
    was one quote currency walking away from the other two or every
    venue printing its own market -- the difference between a fourth
    source plausibly carrying the round and nobody carrying it.
    """
    outliers, usd_agree, worst = Counter(), 0, (0.0, None)
    contested = 0
    for open_s, present in rows:
        if len(present) < oracle.MIN_SOURCES:
            continue
        median = statistics.median(present.values())
        out = tuple(sorted(
            label for label, price in present.items()
            if abs(price - median) / median > oracle.DISCARD_TOL))
        spread = max(present.values()) / min(present.values()) - 1
        if spread > worst[0]:
            worst = (spread, open_s + 60)
        if not out:
            continue
        contested += 1
        outliers[out] += 1
        if abs(present["B"] - present["D"]) / \
                statistics.median([present["B"], present["D"]]) \
                <= oracle.DISCARD_TOL:
            usd_agree += 1
    return {"contested_minutes": contested,
            "outliers": {"+".join(k): v for k, v in sorted(outliers.items())},
            "usd_pair_within_tolerance": usd_agree,
            "worst_spread_frac": worst[0], "worst_spread_s": worst[1]}


def attest_hour(samples, start, end, previous_twap_cents):
    """One clock hour under the spec, or a named refusal.

    Prices are integer cents from the oracle's own rounding. The
    end spot is the sample series read at the window end (the
    median close of the last minute, interpolated only if that
    minute produced no sample and density still passed).
    """
    window = _slice(samples, start, end)
    try:
        oracle.require_twap_density(window, start, end)
        hour_twap = oracle.twap(window, start, end)
    except ValueError as exc:
        return {"start_s": start, "end_s": end, "attested": False,
                "reason": str(exc)}
    start_cents = oracle.round_to_cents(oracle.price_at(window, start))
    end_spot = oracle.price_at(window, end)
    end_cents = oracle.round_to_cents(end_spot)
    hour_cents = oracle.round_to_cents(hour_twap)
    stress = stress_twap.stress_window_fires(start_cents, end_cents)
    attested_cents, window_s = hour_cents, stress_twap.NORMAL_WINDOW_SECONDS
    if stress:
        quarter_start = end - stress_twap.STRESS_WINDOW_SECONDS
        try:
            oracle.require_twap_density(window, quarter_start, end)
            quarter = oracle.twap(window, quarter_start, end)
        except ValueError as exc:
            return {"start_s": start, "end_s": end, "attested": False,
                    "reason": f"stress window: {exc}",
                    "hour_twap_cents": hour_cents}
        attested_cents = oracle.round_to_cents(quarter)
        window_s = stress_twap.STRESS_WINDOW_SECONDS
    breaker = None if previous_twap_cents is None else \
        stress_twap.circuit_breaker_fires(previous_twap_cents, hour_cents)
    return {"start_s": start, "end_s": end, "attested": True,
            "price_cents": attested_cents, "window_s": window_s,
            "hour_twap_cents": hour_cents, "stress": stress,
            "breaker": breaker, "start_spot_cents": start_cents,
            "end_spot_cents": end_cents}


def attestations(samples, march_start, april_start):
    """The preceding hour (breaker reference) plus March's 744."""
    hours, previous = [], None
    for end in range(march_start, april_start + 3600, 3600):
        hour = attest_hour(samples, end - 3600, end, previous)
        hour["march"] = end > march_start
        hours.append(hour)
        previous = hour.get("hour_twap_cents") if hour["attested"] else None
    return hours


def _triggered(price, entry):
    return abs(price - entry) * TRIGGER_DEN >= TRIGGER_NUM * entry


def scan_legs(points, triggered, end_s, cycle_s=CYCLE_S):
    """Every entry whose maturity falls inside the data, one leg each.

    points are (instant_s, price) in order, price in any one unit
    (cents for attestations, dollars for 4h closes; ratios do not
    care). Exit is the first later point that triggers (when
    `triggered`) or reaches maturity; an entry with no such point
    is censored and counted, never settled at the last price.
    """
    legs, censored = [], 0
    for i, (entry_s, entry) in enumerate(points):
        if entry_s + cycle_s > end_s:
            continue
        leg_points = []
        exit_point = reason = None
        for instant, price in points[i + 1:]:
            leg_points.append((instant, price))
            if triggered and _triggered(price, entry):
                exit_point, reason = (instant, price), "trigger"
                break
            if instant - entry_s >= cycle_s:
                exit_point, reason = (instant, price), "maturity"
                break
        if exit_point is None:
            censored += 1
            continue
        ratios = [(t, p / entry) for t, p in leg_points]
        legs.append({
            "entry_s": entry_s, "entry": entry,
            "exit_s": exit_point[0], "exit": exit_point[1],
            "reason": reason, "checks": len(leg_points),
            "exit_ratio": exit_point[1] / entry,
            "worst_ratio": min(r for _, r in ratios),
            "worst_s": min(ratios, key=lambda x: x[1])[0],
            "best_ratio": max(r for _, r in ratios),
            "floor_checks": sum(r <= 0.5 for _, r in ratios),
            "below_floor_checks": sum(r < 0.5 for _, r in ratios),
            "cap_checks": sum(r >= 2.0 for _, r in ratios),
            "maturity_delay_s": (exit_point[0] - entry_s - cycle_s
                                 if reason == "maturity" else None),
        })
    return legs, censored


def _minute_extremes(leg, samples, times):
    """What the minute median did inside a leg, entry to exit.

    The sample at the entry instant priced the entry and is
    excluded; the exit instant's sample is the spot the attested
    price lagged. A minute median close is still not a tick: no
    intra-minute low exists in this snapshot.
    """
    lo = bisect.bisect_right(times, leg["entry_s"])
    hi = bisect.bisect_right(times, leg["exit_s"])
    inside = samples[lo:hi]
    entry_usd = leg["entry"] / 100
    if not inside:
        return {"minute_samples": 0, "worst_minute_ratio": None}
    worst_t, worst_p = min(inside, key=lambda x: x[1])
    return {
        "minute_samples": len(inside),
        "worst_minute_ratio": worst_p / entry_usd,
        "worst_minute_s": worst_t,
        "floor_minutes": sum(p / entry_usd <= 0.5 for _, p in inside),
        "first_minute_at_or_below_trigger_s": next(
            (t for t, p in inside if p / entry_usd <= 0.7), None),
        "first_minute_at_or_below_floor_s": next(
            (t for t, p in inside if p / entry_usd <= 0.5), None),
    }


def _summary(legs):
    if not legs:
        return {"legs": 0}
    worst_exit = min(legs, key=lambda leg: leg["exit_ratio"])
    worst = min(legs, key=lambda leg: leg["worst_ratio"])
    out = {
        "legs": len(legs),
        "trigger_exits": sum(leg["reason"] == "trigger" for leg in legs),
        "maturity_exits": sum(leg["reason"] == "maturity" for leg in legs),
        "floor_legs": sum(leg["floor_checks"] > 0 for leg in legs),
        "below_floor_legs": sum(leg["below_floor_checks"] > 0
                                for leg in legs),
        "cap_legs": sum(leg["cap_checks"] > 0 for leg in legs),
        "worst_exit_ratio": worst_exit["exit_ratio"],
        "worst_exit_entry_s": worst_exit["entry_s"],
        "worst_exit_s": worst_exit["exit_s"],
        "worst_ratio": worst["worst_ratio"],
        "worst_entry_s": worst["entry_s"],
        "worst_s": worst["worst_s"],
        "best_ratio": max(leg["best_ratio"] for leg in legs),
    }
    if "worst_minute_ratio" in legs[0]:
        measured = [leg for leg in legs
                    if leg["worst_minute_ratio"] is not None]
        worst_minute = min(measured,
                           key=lambda leg: leg["worst_minute_ratio"])
        out.update({
            "minute_floor_legs": sum(leg["floor_minutes"] > 0
                                     for leg in measured),
            "worst_minute_ratio": worst_minute["worst_minute_ratio"],
            "worst_minute_entry_s": worst_minute["entry_s"],
            "worst_minute_s": worst_minute["worst_minute_s"],
        })
    return out


def run_all():
    man, rows = load_minutes()
    samples, evidence = minute_samples(rows)
    march, april = man["march_start_s"], man["april_start_s"]
    hours = attestations(samples, march, april)
    march_hours = [h for h in hours if h["march"]]
    attested = [h for h in march_hours if h["attested"]]
    refused = [h for h in march_hours if not h["attested"]]
    points = [(h["end_s"], h["price_cents"]) for h in attested]
    by_end = {h["end_s"]: h for h in attested}
    times = [t for t, _ in samples]

    result = {"manifest": man, "evidence": evidence, "samples": samples,
              "contested": contested_diagnostics(rows),
              "hours": march_hours, "attested": attested,
              "refused": refused}
    for name, triggered in (("trigger", True), ("maturity_only", False)):
        legs, censored = scan_legs(points, triggered, april)
        for leg in legs:
            leg.update(_minute_extremes(leg, samples, times))
            spot = by_end[leg["exit_s"]]["end_spot_cents"]
            leg["exit_spot_cents"] = spot
            # CET pays M/attested, capped at the whole 2M/entry lock;
            # marked at the window-end spot, before the stability
            # buffer, fees and quantization. Instant execution.
            leg["holder_frac_at_exit_spot"] = min(
                spot / leg["exit"], 2 * spot / leg["entry"])
        result[name] = {"legs": legs, "censored": censored,
                        "summary": _summary(legs)}

    # The same March question at the pinned 4h closes, same leg rule,
    # so the cadence difference is a subtraction, not an adjective.
    _man4, rows4 = hb.load_series()
    step_s = _man4["step_ms"] // 1000
    closes = [(t // 1000 + step_s, p) for t, p in rows4
              if march <= t // 1000 + step_s <= april]
    for name, triggered in (("closes_4h_trigger", True),
                            ("closes_4h_maturity_only", False)):
        legs, censored = scan_legs(closes, triggered, april)
        result[name] = {"legs": legs, "censored": censored,
                        "summary": _summary(legs)}
    result["closes_4h_points"] = closes
    # Independent tie to the pinned snapshot: source A's minute close
    # at each March 4h close instant must be that bar's pinned close.
    by_open = dict(rows)
    compared = [(t, by_open[t - 60]["A"], p) for t, p in closes
                if "A" in by_open.get(t - 60, {})]
    result["source_a_vs_pinned_4h"] = {
        "compared": len(compared),
        "divergences": sum(a != p for _t, a, p in compared),
        "missing_minute": len(closes) - len(compared)}

    # The hinge entry of the intra-bar record: 2020-03-08 16:00 UTC,
    # the 4h entry whose bar low came nearest the floor.
    hinge_s = int(datetime(2020, 3, 8, 16, tzinfo=timezone.utc).timestamp())
    result["hinge_s"] = hinge_s
    result["hinge_twap_leg"] = next(
        (leg for leg in result["trigger"]["legs"]
         if leg["entry_s"] == hinge_s), None)
    result["hinge_4h_leg"] = next(
        (leg for leg in result["closes_4h_trigger"]["legs"]
         if leg["entry_s"] == hinge_s), None)
    lags = [(h["price_cents"] / h["end_spot_cents"], h) for h in attested]
    result["worst_lag"] = max(lags, key=lambda x: x[0])
    result["best_lag"] = min(lags, key=lambda x: x[0])
    return result


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def main():
    r = run_all()
    man, ev = r["manifest"], r["evidence"]
    print(f"snapshot {man['file']} sha256 {man['sha256']} collected "
          f"{man['collected_utc']}; source C probe: "
          f"{[(p['interval_minutes'], p['rows_returned'], p['march_2020_rows']) for p in man['source_c_probe']]}")
    print(f"minutes: grid {ev['grid_minutes']}, samples {ev['samples']}, "
          f"insufficient {len(ev['insufficient_close_s'])}, contested "
          f"{len(ev['contested_close_s'])}")
    if ev["contested_close_s"]:
        print(f"  contested {_utc(ev['contested_close_s'][0])} .. "
              f"{_utc(ev['contested_close_s'][-1])} UTC")
    if ev["insufficient_close_s"]:
        print(f"  insufficient {_utc(ev['insufficient_close_s'][0])} .. "
              f"{_utc(ev['insufficient_close_s'][-1])} UTC")
    print(f"contested diagnostics: {r['contested']} (worst spread "
          f"{_utc(r['contested']['worst_spread_s'])} UTC)")
    print(f"March hours {len(r['hours'])}: attested {len(r['attested'])}, "
          f"refused {len(r['refused'])}, stress "
          f"{sum(h['stress'] for h in r['attested'])}, breaker "
          f"{sum(h['breaker'] is True for h in r['attested'])}, breaker "
          f"unknown {sum(h['breaker'] is None for h in r['attested'])}")
    for h in r["refused"]:
        print(f"  refused hour ending {_utc(h['end_s'])}: {h['reason']}")
    for h in r["attested"]:
        if h["stress"] or h["breaker"]:
            print(f"  stress={h['stress']} breaker={h['breaker']} hour "
                  f"ending {_utc(h['end_s'])}: attested "
                  f"{h['price_cents'] / 100:.2f} (window {h['window_s']}s, "
                  f"1h TWAP {h['hour_twap_cents'] / 100:.2f}, spot "
                  f"{h['start_spot_cents'] / 100:.2f} -> "
                  f"{h['end_spot_cents'] / 100:.2f})")
    for name in ("trigger", "maturity_only", "closes_4h_trigger",
                 "closes_4h_maturity_only"):
        s = r[name]["summary"]
        print(f"{name}: censored {r[name]['censored']}, "
              + ", ".join(f"{k}={v:.4f}" if isinstance(v, float)
                          else f"{k}={v}" for k, v in s.items()
                          if not k.endswith("_s")))
        for k, v in s.items():
            if k.endswith("_s"):
                print(f"    {k} {_utc(v)} UTC")
        legs = r[name]["legs"]
        if legs and "holder_frac_at_exit_spot" in legs[0]:
            worst = min(legs, key=lambda x: x["holder_frac_at_exit_spot"])
            print(f"    worst holder frac at exit spot "
                  f"{worst['holder_frac_at_exit_spot']:.4f} (entry "
                  f"{_utc(worst['entry_s'])}, exit {_utc(worst['exit_s'])} "
                  f"{worst['reason']}, attested ratio "
                  f"{worst['exit_ratio']:.4f})")
            delays = [x["maturity_delay_s"] for x in legs
                      if x["maturity_delay_s"]]
            print(f"    delayed maturities {len(delays)}, worst delay "
                  f"{max(delays) if delays else 0}s")
    print(f"source A vs pinned 4h closes: {r['source_a_vs_pinned_4h']}")
    for name in ("hinge_twap_leg", "hinge_4h_leg"):
        leg = r[name]
        print(f"{name}: {leg}")
        if leg:
            print(f"    entry {_utc(leg['entry_s'])} exit "
                  f"{_utc(leg['exit_s'])} UTC")
    for name in ("worst_lag", "best_lag"):
        ratio, h = r[name]
        print(f"{name}: attested/spot {ratio:.4f} hour ending "
              f"{_utc(h['end_s'])} attested {h['price_cents'] / 100:.2f} "
              f"spot {h['end_spot_cents'] / 100:.2f} window {h['window_s']}s")
    print("crash attestations (hour end, attested, 1h TWAP, end spot, "
          "window):")
    lo = int(datetime(2020, 3, 12, tzinfo=timezone.utc).timestamp())
    hi = int(datetime(2020, 3, 13, 12, tzinfo=timezone.utc).timestamp())
    for h in r["hours"]:
        if lo < h["end_s"] <= hi:
            if h["attested"]:
                print(f"  {_utc(h['end_s'])} {h['price_cents'] / 100:.2f} "
                      f"{h['hour_twap_cents'] / 100:.2f} "
                      f"{h['end_spot_cents'] / 100:.2f} {h['window_s']}")
            else:
                print(f"  {_utc(h['end_s'])} REFUSED {h['reason']}")


if __name__ == "__main__":
    main()

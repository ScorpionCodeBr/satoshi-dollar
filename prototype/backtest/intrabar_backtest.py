#!/usr/bin/env python3
"""Intra-bar extremes: was the 0.5x floor touched inside a 4h bar?

The close-only replay (historical_backtest.py) measured holder loss
$0 at every 4h close and named its own hole: the worst close inside a
7-day window was 0.5274x, 5.20% of further fall from the floor, and a
close cannot certify what happened inside its bar. This module answers
that question with numbers, on the OHLC twin of the same series
(data/PROVENANCE_OHLC.json: same source, pair, interval and bars,
every close verified identical to the pinned close snapshot, the
single declared missing bar still missing, nothing filled).

The path engine is NOT changed and the replay is NOT re-run on lows:
``simulate.simulate_price_path`` still walks 4h closes exactly as
before, and this module only looks inside the bars of the legs and
windows that replay already produced. A leg's bars are the bars that
opened at or after its entry close and before its exit close -- never
the anchor bar itself, whose low happened before the entry price
existed. Windows use the same rule: the anchor is a bar's close, the
window is the bars after it, and the bar closing the window must
exist, as in the close-only denominators.

What a touched low does and does not prove, stated once here and kept
attached to the numbers: the DLC does not settle on a tick. It settles
on an oracle attestation -- a four-source median, TWAP-windowed (1h,
15 minutes in stress hours in the Phase 2 decision), checked hourly.
A 4h low is one venue's worst USDT trade in the bar, with no duration
and no size; it may have lasted seconds and the other three sources
may never have printed it, so a touched floor here is NOT a measured
holder loss, and the hypothetical shortfall printed beside it is what
settlement AT that low would have meant, not what anyone would have
been paid. What it does prove is narrower and real: at that instant,
on that venue, the vault's collateral marked below the dollar it owed,
the hedge leg marked at zero, and every defence that reads closes --
the trigger, the roll, a successor's willingness -- was being asked
to work from a price the market had already gone through. The converse
holds too: an untouched floor in 4h lows on one venue still says
nothing about the four-source median, the TWAP's own lag, or the
future. One past path, mostly rising.

Usage:  python3 prototype/backtest/intrabar_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import bisect
import csv
import hashlib
import io
import json
import math
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))  # repository root, for simulate
import historical_backtest as hb  # noqa: E402
from simulate import simulate_price_path  # noqa: E402

FLOOR = 0.5
CAP = 2.0
REQUIRED_MANIFEST = {
    "file", "sha256", "source_label", "endpoint_constant", "pair",
    "market", "interval", "field", "columns", "step_ms", "rows",
    "first_open_ms", "last_open_ms", "declared_missing_open_ms",
    "collected_utc", "fetch_instant_utc", "collection_rule",
    "closes_verified_against", "collect_code",
}


def load_ohlc(data_dir=hb.DATA):
    """Load the OHLC series only if its manifest proves it AND it is
    the pinned close series with more fields.

    Same gate as hb.load_series (manifest, hash, columns, counts,
    endpoints, grid, declared gaps only, positive finite prices), plus
    OHLC sanity (low <= open, close <= high on every bar) and the
    cross-check that makes the comparison honest: identical open-time
    set to the pinned snapshot and every close numerically identical
    (Decimal, bar by bar), with the manifest naming the pinned hash it
    was verified against. Returns (manifest, [(open_ms, o, h, l, c)]).
    """
    data_dir = Path(data_dir)
    manifest_path = data_dir / "PROVENANCE_OHLC.json"
    if not manifest_path.exists():
        raise ValueError("no PROVENANCE_OHLC.json: extremes without "
                         "source, collection date and hash are not evidence")
    if manifest_path.stat().st_size > hb.MAX_MANIFEST_BYTES:
        raise ValueError(f"provenance manifest is larger than "
                         f"{hb.MAX_MANIFEST_BYTES} bytes; refused by "
                         "size before a byte is read")
    try:
        man = json.loads(manifest_path.read_text())
    except RecursionError:
        # RecursionError: a manifest nested 16,000 deep is inside
        # the ceiling and escaped as a raw crash, not this loader's
        # named ValueError refusal (measured 2026-12-31).
        raise ValueError("OHLC provenance manifest JSON nesting "
                         "too deep") from None
    missing = REQUIRED_MANIFEST - set(man)
    if missing:
        raise ValueError(f"OHLC provenance manifest lacks {sorted(missing)}")
    datetime.strptime(man["collected_utc"], "%Y-%m-%d")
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
                         "the file is not the recorded snapshot")
    reader = csv.DictReader(io.StringIO(raw.decode()))
    if reader.fieldnames != man["columns"]:
        raise ValueError(f"columns {reader.fieldnames} != {man['columns']}")
    bars, close_strings = [], {}
    for row in reader:
        t = int(row["open_time_ms"])
        o, h, l, c = (float(row[k]) for k in
                      ("open_usdt", "high_usdt", "low_usdt", "close_usdt"))
        if not all(math.isfinite(x) and x > 0 for x in (o, h, l, c)):
            raise ValueError(f"non-positive or non-finite OHLC at {t}")
        if not (l <= min(o, c) and max(o, c) <= h):
            raise ValueError(f"incoherent OHLC at {t}: {o} {h} {l} {c}")
        bars.append((t, o, h, l, c))
        close_strings[t] = row["close_usdt"]
    step = man["step_ms"]
    if isinstance(step, bool) or not isinstance(step, int) or step <= 0:
        # Step guard 2026-12-31: same class as hb.load_series --
        # step 0 escaped as a raw ZeroDivisionError.
        raise ValueError(f"step_ms {step!r} is not a positive integer")
    times = [t for t, *_ in bars]
    if len(bars) != man["rows"]:
        raise ValueError(f"{len(bars)} rows != manifest {man['rows']}")
    if times[0] != man["first_open_ms"] or times[-1] != man["last_open_ms"]:
        raise ValueError("first/last open time disagree with the manifest")
    if len(set(times)) != len(times):
        raise ValueError("duplicate open times")
    if times != sorted(times):
        raise ValueError("open times out of order")
    if any(t % step for t in times):
        raise ValueError("open time off the declared grid")
    # Grid-count guard 2026-12-31: same arithmetic refusal as
    # hb.load_series, before the grid is materialised -- the OHLC
    # file's size does not bound the span/step grid either.
    declared = set(man["declared_missing_open_ms"])
    grid_count = (times[-1] - times[0]) // step + 1
    if grid_count != len(times) + len(declared):
        raise ValueError(
            f"grid of {grid_count} slots for {len(times)} rows and "
            f"{len(declared)} declared missing bars: grid gaps != "
            "declared missing, refused by count before the grid "
            "is built")
    gaps = set(range(times[0], times[-1] + step, step)) - set(times)
    if gaps != declared:
        raise ValueError(f"grid gaps {sorted(gaps)} != declared missing "
                         f"{sorted(man['declared_missing_open_ms'])}")
    pinned_man, pinned = hb.load_series(data_dir)
    if man["closes_verified_against"].get("sha256") != pinned_man["sha256"]:
        raise ValueError("manifest was not verified against the pinned "
                         "close snapshot in this directory")
    if times != [t for t, _ in pinned]:
        raise ValueError("OHLC open times are not the pinned series' bars")
    for t, close in pinned:
        if Decimal(close_strings[t]) != Decimal(str(close)):
            raise ValueError(f"close at {t} diverges from the pinned "
                             f"series: not the same history")
    return man, bars


def _ms(t):
    return datetime.fromtimestamp(t / 1000, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _slice(bars, times, lo_ms, hi_ms):
    """Bars opening in [lo_ms, hi_ms)."""
    return bars[bisect.bisect_left(times, lo_ms):
                bisect.bisect_left(times, hi_ms)]


def hypothetical_shortfall_usd(ratio, mint=hb.MINT):
    """What settlement AT this ratio would have left the holder short,
    after the cycle buffer (the engine's waterfall), before any fund.

    Labelled hypothetical wherever printed: the DLC settles on a
    TWAP-windowed attestation, never on a bar's worst trade.
    """
    gross = max(0.0, mint - 2 * mint * ratio)
    buffer_usd = mint * hb.STABILITY_APY * hb.CYCLE_DAYS / 365 * ratio
    return gross - min(buffer_usd, gross)


def leg_extremes(legs, start_day, t0, bars, missing_ms=(), times=None):
    """Inside the bars of each leg the close replay produced.

    Entry is the previous leg's exit close (start_day for the first);
    a leg's bars open in [entry, exit). The exit bar's close must be
    the leg's p1, which pins the attribution to the replay instead of
    trusting day arithmetic.
    """
    times = [t for t, *_ in bars] if times is None else times
    out, entry_day = [], start_day
    for leg in legs:
        entry_ms = t0 + round(entry_day * 86_400_000)
        exit_ms = t0 + round(leg["day"] * 86_400_000)
        seg = _slice(bars, times, entry_ms, exit_ms)
        if not seg or seg[-1][4] != leg["p1"]:
            raise ValueError("leg bars do not end at the replay's exit "
                             "close: attribution is wrong, not adjusted")
        p0 = leg["p0"]
        worst = min(seg, key=lambda b: b[3])
        best = max(seg, key=lambda b: b[2])
        trig = [b for b in seg
                if b[3] <= (1 - hb.TRIGGER) * p0
                or b[2] >= (1 + hb.TRIGGER) * p0]
        out.append({
            "entry_ms": entry_ms, "exit_ms": exit_ms, "p0": p0,
            "p1": leg["p1"], "reason": leg["reason"], "bars": len(seg),
            "close_ratio": leg["p1"] / p0,
            "worst_close_ratio": min(b[4] for b in seg) / p0,
            "low_ratio": worst[3] / p0, "low_bar_ms": worst[0],
            "low_price": worst[3],
            "high_ratio": best[2] / p0, "high_bar_ms": best[0],
            "floor_bars": sum(1 for b in seg if b[3] <= FLOOR * p0),
            "below_floor_bars": sum(1 for b in seg if b[3] < FLOOR * p0),
            "cap_bars": sum(1 for b in seg if b[2] >= CAP * p0),
            "first_trigger_touch_ms": trig[0][0] if trig else None,
            "exit_bar_ms": seg[-1][0],
            "spans_missing_bar": any(entry_ms <= m < exit_ms
                                     for m in missing_ms),
        })
        entry_day = leg["day"]
    return out


def summarize_legs(legs):
    touched = [l for l in legs if l["floor_bars"]]
    return {
        "legs": len(legs),
        "floor_touched_legs": len(touched),
        "floor_bars": sum(l["floor_bars"] for l in legs),
        "below_floor_bars": sum(l["below_floor_bars"] for l in legs),
        "cap_touched_legs": sum(1 for l in legs if l["cap_bars"]),
        "worst": min(legs, key=lambda l: l["low_ratio"]),
        "best": max(legs, key=lambda l: l["high_ratio"]),
        "touched": touched,
        # The trigger was gone through inside a bar that no close
        # acted on: touched strictly before the leg's exit bar, or in
        # a leg that never ended on the trigger at all.
        "trigger_touched_before_exit_bar": sum(
            1 for l in legs if l["first_trigger_touch_ms"] is not None
            and l["first_trigger_touch_ms"] < l["exit_bar_ms"]),
        "trigger_touched_never_triggered": sum(
            1 for l in legs if l["first_trigger_touch_ms"] is not None
            and l["reason"] != "trigger"),
        "spans_missing_bar": sum(1 for l in legs if l["spans_missing_bar"]),
    }


def window_extremes(bars, days, step_ms, missing_ms=()):
    """Every 4h anchor, the bars of the next `days`: the keeper-dead
    denominator with the bars opened up.

    The anchor is a bar's close; the window is the bars opening after
    it up to and including the bar that closes `days` later, which
    must exist (the same existence rule as hb.rolling_windows).
    Overlapping windows are not independent samples. Windows spanning
    the declared missing bar are counted and named: that 4h low is
    unknown, never assumed benign.
    """
    times = [t for t, *_ in bars]
    by = {b[0]: b for b in bars}
    width = int(days * 86_400_000)
    out = []
    for t, _o, _h, _l, p0 in bars:
        if t + width not in by:
            continue
        seg = _slice(bars, times, t + step_ms, t + width + step_ms)
        worst = min(seg, key=lambda b: b[3])
        out.append({
            "anchor_ms": t, "p0": p0, "bars": len(seg),
            "end_close_ratio": by[t + width][4] / p0,
            "worst_close_ratio": min(b[4] for b in seg) / p0,
            "low_ratio": worst[3] / p0, "low_bar_ms": worst[0],
            "low_price": worst[3],
            "high_ratio": max(b[2] for b in seg) / p0,
            "floor_bars": sum(1 for b in seg if b[3] <= FLOOR * p0),
            "spans_missing_bar": any(t < m <= t + width
                                     for m in missing_ms),
        })
    touched = [w for w in out if w["low_ratio"] <= FLOOR]
    return {
        "days": days, "n": len(out), "windows": out,
        "floor_touched": len(touched),
        "floor_at_a_close_inside": sum(
            1 for w in out if w["worst_close_ratio"] < FLOOR),
        "floor_at_end_close": sum(
            1 for w in out if w["end_close_ratio"] < FLOOR),
        "cap_touched": sum(1 for w in out if w["high_ratio"] >= CAP),
        "worst": min(out, key=lambda w: w["low_ratio"]),
        "worst_close": min(out, key=lambda w: w["worst_close_ratio"]),
        "touched_anchor_range": (
            (min(w["anchor_ms"] for w in touched),
             max(w["anchor_ms"] for w in touched)) if touched else None),
        "touched_worst_bars": sorted({w["low_bar_ms"] for w in touched}),
        "spans_missing_bar": sum(1 for w in out if w["spans_missing_bar"]),
    }


def anchor_chain_extremes(obs, t0, bars, missing_ms=(),
                          horizon_days=364.0, step_days=7.0):
    """The 312 weekly-anchored chains of hb.anchor_chains, legs kept:
    same segments, same engine, then the bars opened up. Overlapping
    chains -- a distribution over anchors, never independent trials."""
    days = [d for d, _ in obs]
    chains, anchor = [], 0.0
    while anchor + horizon_days <= days[-1]:
        i = bisect.bisect_left(days, anchor)
        j = bisect.bisect_right(days, anchor + horizon_days)
        seg = obs[i:j]
        chain = simulate_price_path(seg)
        chains.append(leg_extremes(chain["legs"], seg[0][0], t0, bars,
                                   missing_ms))
        anchor += step_days
    flat = [l for c in chains for l in c]
    return {
        "chains": len(chains),
        "chains_floor_touched": sum(
            1 for c in chains if any(l["floor_bars"] for l in c)),
        "legs": len(flat),
        "floor_touched_legs": sum(1 for l in flat if l["floor_bars"]),
        "worst": min(flat, key=lambda l: l["low_ratio"]),
    }


def every_entry_legs(obs, t0, bars, missing_ms=(), trigger=hb.TRIGGER):
    """One leg for EVERY possible 4h entry, engine unchanged.

    The full chain is one weekly phase, and the 312 weekly anchors
    share that phase modulo 7 days until a trigger shifts them, so
    neither can say whether survival was phase luck. This can: a vault
    entered at each close in the series, its first leg taken from
    simulate_price_path itself (trigger at closes, or maturity only
    with trigger=10), then the bars opened up. Entries too close to
    the end of the series to mature are excluded, never truncated.
    Overlapping legs, one crash counted many times -- a denominator
    over entries, never independent trials.
    """
    days = [d for d, _ in obs]
    times = [t for t, *_ in bars]
    legs = []
    for i, (day, _p) in enumerate(obs):
        if days[-1] < day + hb.CYCLE_DAYS:
            break
        seg = obs[i:bisect.bisect_right(days, day + hb.CYCLE_DAYS + 1.0)]
        leg = simulate_price_path(seg, trigger=trigger)["legs"][0]
        if leg["reason"] == "end":
            continue
        legs.append(leg_extremes([leg], day, t0, bars, missing_ms,
                                 times)[0])
    summary = summarize_legs(legs)
    touched = summary["touched"]
    summary["touched_entry_range"] = (
        (min(l["entry_ms"] for l in touched),
         max(l["entry_ms"] for l in touched)) if touched else None)
    summary["touched_low_bars"] = sorted({l["low_bar_ms"]
                                          for l in touched})
    by_year = {}
    for l in legs:
        year = datetime.fromtimestamp(l["entry_ms"] / 1000,
                                      timezone.utc).year
        if year not in by_year or l["low_ratio"] < by_year[year]["low_ratio"]:
            by_year[year] = l
    summary["worst_by_entry_year"] = by_year
    return summary


def run_all(data_dir=hb.DATA):
    man, bars = load_ohlc(data_dir)
    _pinned_man, rows = hb.load_series(data_dir)
    t0, obs = hb.observations(rows, man["step_ms"])
    missing = man["declared_missing_open_ms"]
    chain = simulate_price_path(obs)
    dead = simulate_price_path(obs, trigger=10.0)
    return {
        "manifest": man, "bars": bars, "t0": t0, "obs": obs,
        "chain": chain,
        "full": summarize_legs(leg_extremes(
            chain["legs"], obs[0][0], t0, bars, missing)),
        "keeper_dead": summarize_legs(leg_extremes(
            dead["legs"], obs[0][0], t0, bars, missing)),
        "anchors": anchor_chain_extremes(obs, t0, bars, missing),
        "every_entry": every_entry_legs(obs, t0, bars, missing),
        "every_entry_dead": every_entry_legs(obs, t0, bars, missing,
                                             trigger=10.0),
        "windows": {d: window_extremes(bars, d, man["step_ms"], missing)
                    for d in (7, 14, 21, 28)},
    }


def _leg_line(label, s, list_touched=True):
    w = s["worst"]
    print(f"{label}: {s['legs']} legs; floor touched intra-bar in "
          f"{s['floor_touched_legs']} legs / {s['floor_bars']} bars "
          f"({s['below_floor_bars']} strictly below 0.5x); cap touched "
          f"in {s['cap_touched_legs']} legs")
    print(f"  worst low {w['low_ratio']:.4f}x (bar opening "
          f"{_ms(w['low_bar_ms'])} UTC, low {w['low_price']:,.2f} vs "
          f"entry {w['p0']:,.2f}; that leg closed {w['close_ratio']:.4f}x, "
          f"worst close inside it {w['worst_close_ratio']:.4f}x, ended "
          f"{w['reason']}); hypothetical holder shortfall if settled AT "
          f"that low ${hypothetical_shortfall_usd(w['low_ratio']):,.2f} "
          f"on $10,000 (the DLC settles on a TWAP attestation, not a tick)")
    print(f"  best high {s['best']['high_ratio']:.4f}x (bar opening "
          f"{_ms(s['best']['high_bar_ms'])} UTC); +-30% trigger gone "
          f"through inside a bar before the exit bar in "
          f"{s['trigger_touched_before_exit_bar']} legs, and in "
          f"{s['trigger_touched_never_triggered']} legs that never ended "
          f"on the trigger at a close; legs spanning the declared "
          f"missing bar {s['spans_missing_bar']}")
    for l in s["touched"] if list_touched else []:
        print(f"  TOUCHED leg entered {_ms(l['entry_ms'])} UTC at "
              f"{l['p0']:,.2f}: {l['floor_bars']} bar(s) at/below 0.5x, "
              f"worst low {l['low_ratio']:.4f}x ({l['low_price']:,.2f}, "
              f"bar opening {_ms(l['low_bar_ms'])} UTC), closed "
              f"{l['close_ratio']:.4f}x ({l['reason']})")


def main():
    r = run_all()
    man, bars = r["manifest"], r["bars"]
    print(f"== SATD intra-bar extremes: {man['source_label']} spot "
          f"{man['pair']} {man['interval']} OHLC, {len(bars)} bars, "
          f"sha256 {man['sha256'][:16]}..., collected "
          f"{man['collected_utc']}, closes identical to the pinned "
          f"snapshot on every bar, declared missing bars "
          f"{len(man['declared_missing_open_ms'])} ==")
    print(f"Close replay unchanged: holder loss "
          f"${r['chain']['holder_loss_usd']:,.2f} at 4h closes, "
          f"{len(r['chain']['legs'])} legs. Inside those legs' bars:\n")
    _leg_line("Full chain (30% trigger at closes)", r["full"])
    print()
    _leg_line("Keeper dead (maturity only)", r["keeper_dead"])
    a = r["anchors"]
    print(f"\nWeekly anchors: floor touched intra-bar in "
          f"{a['chains_floor_touched']} of {a['chains']} chains of 364 "
          f"days ({a['floor_touched_legs']} of {a['legs']} legs, "
          f"overlapping); worst leg low {a['worst']['low_ratio']:.4f}x "
          f"(bar opening {_ms(a['worst']['low_bar_ms'])} UTC, entry "
          f"{a['worst']['p0']:,.2f}, leg closed "
          f"{a['worst']['close_ratio']:.4f}x)")
    for label, key in (("Every possible 4h entry, trigger at closes",
                        "every_entry"),
                       ("Every possible 4h entry, keeper dead",
                        "every_entry_dead")):
        print()
        _leg_line(label, r[key], list_touched=False)
        e = r[key]
        if e["touched_entry_range"]:
            lo, hi = e["touched_entry_range"]
            print(f"  touched entries {_ms(lo)} .. {_ms(hi)} UTC; "
                  f"distinct worst bars "
                  f"{[_ms(t) for t in e['touched_low_bars']]}")
    print("\nWorst intra-bar low by entry year (every 4h entry, "
          "trigger at closes / keeper dead):")
    for year in sorted(r["every_entry"]["worst_by_entry_year"]):
        a = r["every_entry"]["worst_by_entry_year"][year]
        b = r["every_entry_dead"]["worst_by_entry_year"][year]
        print(f"  {year}: {a['low_ratio']:.4f}x (bar opening "
              f"{_ms(a['low_bar_ms'])} UTC) / {b['low_ratio']:.4f}x "
              f"(bar opening {_ms(b['low_bar_ms'])} UTC)")
    print("\n-- Every 4h anchor, bars opened up (overlapping windows, "
          "not independent) --")
    for d, w in r["windows"].items():
        worst = w["worst"]
        print(f"{d:2d}d: n={w['n']}, floor touched intra-bar "
              f"{w['floor_touched']}, below 0.5x at a close inside "
              f"{w['floor_at_a_close_inside']}, at the end close "
              f"{w['floor_at_end_close']}, cap touched {w['cap_touched']}; "
              f"worst low {worst['low_ratio']:.4f}x (anchor bar opening "
              f"{_ms(worst['anchor_ms'])} UTC, its close {worst['p0']:,.2f} -> "
              f"low {worst['low_price']:,.2f} in bar opening "
              f"{_ms(worst['low_bar_ms'])} UTC; worst close inside that "
              f"window {worst['worst_close_ratio']:.4f}x, end close "
              f"{worst['end_close_ratio']:.4f}x); windows spanning the "
              f"missing bar {w['spans_missing_bar']}")
        if w["touched_anchor_range"]:
            lo, hi = w["touched_anchor_range"]
            print(f"     touched anchor bars opening {_ms(lo)} .. {_ms(hi)} UTC; "
                  f"distinct worst bars "
                  f"{[_ms(t) for t in w['touched_worst_bars']]}; "
                  f"hypothetical shortfall settled AT the worst low "
                  f"${hypothetical_shortfall_usd(worst['low_ratio']):,.2f} "
                  f"on $10,000")
    print("\nWhat this proves and does not: a 4h low is one venue's worst "
          "USDT trade, no duration, no size; the DLC settles on a "
          "four-source-median TWAP attestation checked hourly, so a "
          "touched floor here is not a measured holder loss and an "
          "untouched one is not safety. It is the mark the collateral "
          "actually went through while the defences read closes. One "
          "past path, mostly rising, not a forecast and not a peg proof.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Where the 20% stress line sits against five real crash months.

The March and crash-month replays left a design question with one
number attached: the 15-minute stress window never fired, and the
largest within-hour move that attested in the four later months was
7.74% against a line of strictly over 20%. That number alone cannot
say whether the line is wrong, because it confuses three different
things this module separates, on the committed snapshots only (no
new data, no network; provenance gates are the existing loaders'):

1. **The design variable, exactly.** The line does not read a
   15-minute move. It reads the clock hour's endpoint spot move
   (``stress_twap.stress_window_fires``, strictly over 20% in integer
   cents) and, if it fires, attests the last 15 minutes' TWAP instead
   of the hour's. Clock hours are reported attested, refused with
   both endpoint samples present, and refused with an endpoint
   missing -- a refused hour with no endpoints has no measured move,
   and none is invented for it.
2. **Alignment.** A crash does not start on the hour. Every rolling
   15/30/60/120-minute window starting on a minute sample inside the
   month (exact endpoint samples only, never interpolated), and a
   deterministic offset sampler: the non-overlapping hour grid
   shifted by each of the 60 minute offsets, offset 0 being the
   clock. Overlapping rolling windows are a distribution over start
   instants, never independent trials; an endpoint move over a
   window whose interior samples are missing is still just two
   prints, so the extreme rolling hour of each month is also put
   through the design's own ``attest_hour`` to say whether that
   window could have attested at all.
3. **Candidate lines, priced.** For attested clock hours only --
   the only hours a line can act on -- strict endpoint lines of
   3/5/7.5/10/20% and, because the loss the stress window exists to
   cut is TWAP lag rather than endpoint move, strict lag lines of
   1/2% (``|hour TWAP / end spot - 1|``). Each is priced by hours
   fired, hours the 15-minute density gate would then refuse, mean
   and worst lag before and after shortening, firings where the
   15-minute TWAP was no closer to the end spot (useless), and
   firings whose lag was already at most 1%. All comparisons are
   integer cross-multiplications in cents, so exactly on a line
   never fires, matching the design's own boundary.

What the locked data cannot do, stated rather than approximated:
every committed minute snapshot is a crash month, so a false-positive
rate outside crash months is not measurable here -- it needs a calm
month's minutes, collected and provenance-gated like these. The
within-month firing shares, useless firings and small-lag firings
are the honest proxies available. One snapshot artifact rides on
the density numbers: minute closes give at most 61 samples in an
hour against a gate of 60, so an attested snapshot hour is missing
at most one minute and its last quarter essentially cannot fail its
own gate; a live sampler reading oftener could attest an hour whose
last 15 minutes are sparse, and that refusal cost is unmeasured.
The end spot is one minute median, so any line read off it --
endpoint or lag -- is also a manipulation surface a council must
price; this module measures history and changes no constant.

Usage:  python3 prototype/backtest/stress_boundaries_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import bisect
import math
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import crash_months_backtest as cm  # noqa: E402
import twap_backtest as tb  # noqa: E402

ROLLING_WINDOWS_S = (900, 1800, 3600, 7200)
# (label, numerator, denominator); strict, integer cents. The 20%
# entry is the published design line, included so its zero is
# measured by the same code that prices the candidates.
ENDPOINT_LINES = (("3%", 3, 100), ("5%", 5, 100), ("7.5%", 75, 1000),
                  ("10%", 10, 100), ("20%", 20, 100))
LAG_LINES = (("1%", 1, 100), ("2%", 2, 100))


def _exceeds(value_cents, reference_cents, numerator, denominator):
    """|value - reference| / reference strictly over the line, exact."""
    return (abs(value_cents - reference_cents) * denominator
            > numerator * reference_cents)


def nearest_rank(values, quantile):
    """The ceil(q*n)-th smallest value; no interpolation invented."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(quantile * len(ordered)) - 1)]


def _move_summary(moves):
    """moves: [(start_s, signed fraction)]; extremes keep their start."""
    if not moves:
        return {"windows": 0}
    absolute = [abs(m) for _t, m in moves]
    down = min(moves, key=lambda x: x[1])
    up = max(moves, key=lambda x: x[1])
    return {
        "windows": len(moves),
        "worst_down": down[1], "worst_down_start_s": down[0],
        "worst_up": up[1], "worst_up_start_s": up[0],
        "p99_abs": nearest_rank(absolute, 0.99),
        "p999_abs": nearest_rank(absolute, 0.999),
        "over_10pct": sum(a > 0.10 for a in absolute),
        "over_20pct": sum(a > 0.20 for a in absolute),
    }


def rolling_moves(samples, start, end, window_s):
    """Every minute-start window inside [start, end], exact endpoints.

    A start or end instant with no sample produces no window: the
    contested and missing minutes stay holes, never interpolations.
    """
    by_time = dict(samples)
    return [(t, by_time[t + window_s] / price - 1)
            for t, price in samples
            if start <= t and t + window_s <= end
            and t + window_s in by_time]


def offset_sampler(samples, start, end, window_s=3600):
    """The non-overlapping hour grid at each of the 60 minute offsets.

    Offset 0 is the design's clock. A shifted grid that runs past
    the month end simply has fewer windows; the count is reported,
    never padded.
    """
    by_time = dict(samples)
    offsets = []
    for offset_min in range(60):
        moves, t = [], start + offset_min * 60
        while t + window_s <= end:
            if t in by_time and t + window_s in by_time:
                moves.append((t, by_time[t + window_s] / by_time[t] - 1))
            t += window_s
        summary = _move_summary(moves)
        summary["offset_min"] = offset_min
        summary["max_abs"] = max((abs(m) for _t, m in moves), default=None)
        offsets.append(summary)
    best = max(offsets, key=lambda o: o["max_abs"] or 0)
    return {
        "offsets": offsets,
        "clock": offsets[0],
        "best_offset_min": best["offset_min"],
        "best_max_abs": best["max_abs"],
        "offsets_with_over_20pct": [o["offset_min"] for o in offsets
                                    if o.get("over_20pct")],
        "offsets_with_over_10pct": sum(1 for o in offsets
                                       if o.get("over_10pct")),
    }


def price_line(records, fired):
    """What one candidate line would have done to attested hours.

    records carry lag (hour TWAP), quarter_lag (15-minute TWAP, None
    when its density gate refuses) and the hour; fired is the
    predicate. A fired hour the quarter gate refuses is a new blind
    hour, counted apart -- it is never averaged in as a lag.
    """
    chosen = [r for r in records if fired(r)]
    refused = [r for r in chosen if r["quarter_lag"] is None]
    kept = [r for r in chosen if r["quarter_lag"] is not None]
    out = {"fired": len(chosen), "newly_refused": len(refused),
           "useless": sum(r["quarter_lag"] >= r["lag"] for r in kept),
           "small_lag": sum(r["lag"] <= 0.01 for r in chosen)}
    if kept:
        out.update({
            "mean_lag": statistics.mean(r["lag"] for r in kept),
            "mean_quarter_lag": statistics.mean(
                r["quarter_lag"] for r in kept),
            "worst_lag": max(r["lag"] for r in kept),
            "worst_quarter_lag": max(r["quarter_lag"] for r in kept),
        })
    return out


def _attested_records(samples, hours):
    """Per attested hour: endpoint move, intra-hour range, both lags."""
    times = [t for t, _p in samples]
    records = []
    for hour in hours:
        if not hour["attested"]:
            continue
        lo = bisect.bisect_left(times, hour["start_s"])
        hi = bisect.bisect_right(times, hour["end_s"])
        prices = [p for _t, p in samples[lo:hi]]
        window = tb._slice(samples, hour["start_s"], hour["end_s"])
        quarter_start = hour["end_s"] - tb.stress_twap.STRESS_WINDOW_SECONDS
        try:
            tb.oracle.require_twap_density(window, quarter_start,
                                           hour["end_s"])
            quarter_cents = tb.oracle.round_to_cents(
                tb.oracle.twap(window, quarter_start, hour["end_s"]))
            quarter_lag = abs(quarter_cents / hour["end_spot_cents"] - 1)
        except ValueError:
            quarter_cents, quarter_lag = None, None
        records.append({
            "hour": hour,
            "move": hour["end_spot_cents"] / hour["start_spot_cents"] - 1,
            "range": max(prices) / min(prices) - 1,
            "samples_in_hour": len(prices),
            "signed_lag": hour["hour_twap_cents"] / hour["end_spot_cents"] - 1,
            "lag": abs(hour["hour_twap_cents"] / hour["end_spot_cents"] - 1),
            "quarter_cents": quarter_cents,
            "quarter_lag": quarter_lag,
        })
    return records


def run_month(label, start, end, rows):
    samples, _evidence = tb.minute_samples(rows)
    hours = [h for h in tb.attestations(samples, start, end) if h["march"]]
    by_time = dict(samples)
    clock = {"attested": [], "refused_measured": [],
             "refused_unmeasured": 0}
    for hour in hours:
        if hour["start_s"] in by_time and hour["end_s"] in by_time:
            move = by_time[hour["end_s"]] / by_time[hour["start_s"]] - 1
            key = "attested" if hour["attested"] else "refused_measured"
            clock[key].append((hour["start_s"], move))
        elif not hour["attested"]:
            clock["refused_unmeasured"] += 1
        else:
            # An attested snapshot hour can miss an endpoint minute;
            # its design move came from the oracle's price_at, and
            # the records below carry it. Counted, never dropped.
            clock.setdefault("attested_endpoint_missing", 0)
            clock["attested_endpoint_missing"] += 1
    records = _attested_records(samples, hours)
    rolling = {w: _move_summary(rolling_moves(samples, start, end, w))
               for w in ROLLING_WINDOWS_S}
    # The extreme rolling hour, put through the design's own gate:
    # two endpoint prints are not an attestation.
    hour_moves = rolling_moves(samples, start, end, 3600)
    extreme_start, extreme_move = max(hour_moves, key=lambda x: abs(x[1]))
    extreme = tb.attest_hour(samples, extreme_start, extreme_start + 3600,
                             None)
    lines = {}
    for name, num, den in ENDPOINT_LINES:
        lines[f"endpoint>{name}"] = price_line(records, lambda r, n=num, d=den:
            _exceeds(r["hour"]["end_spot_cents"],
                     r["hour"]["start_spot_cents"], n, d))
    for name, num, den in LAG_LINES:
        lines[f"lag>{name}"] = price_line(records, lambda r, n=num, d=den:
            _exceeds(r["hour"]["hour_twap_cents"],
                     r["hour"]["end_spot_cents"], n, d))
    lines["lag>2% or endpoint>5%"] = price_line(records, lambda r:
        _exceeds(r["hour"]["hour_twap_cents"],
                 r["hour"]["end_spot_cents"], 2, 100)
        or _exceeds(r["hour"]["end_spot_cents"],
                    r["hour"]["start_spot_cents"], 5, 100))
    worst_lag = max(records, key=lambda r: r["lag"])
    widest = max(records, key=lambda r: r["range"])
    return {
        "month": label, "hours": len(hours), "records": records,
        "attested": len(records),
        "clock_attested": _move_summary(clock["attested"]),
        "clock_refused_measured": _move_summary(clock["refused_measured"]),
        "clock_refused_unmeasured": clock["refused_unmeasured"],
        "clock_attested_endpoint_missing":
            clock.get("attested_endpoint_missing", 0),
        "rolling": rolling,
        "offsets": offset_sampler(samples, start, end),
        "extreme_rolling_hour": {
            "start_s": extreme_start, "move": extreme_move,
            "attested": extreme["attested"],
            "reason": extreme.get("reason"),
            "stress": extreme.get("stress")},
        "lines": lines,
        "max_range": widest["range"],
        "max_range_end_s": widest["hour"]["end_s"],
        "max_range_move": widest["move"],
        "range_over_5pct": sum(r["range"] > 0.05 for r in records),
        "range_over_10pct": sum(r["range"] > 0.10 for r in records),
        "lag_over_1pct": sum(r["lag"] > 0.01 for r in records),
        "lag_over_2pct": sum(r["lag"] > 0.02 for r in records),
        "worst_signed_lag_high": max(r["signed_lag"] for r in records),
        "worst_signed_lag_low": min(r["signed_lag"] for r in records),
        "worst_lag_end_s": worst_lag["hour"]["end_s"],
        "worst_lag_move": worst_lag["move"],
        # The mismatch a lower endpoint line cannot fix: hours whose
        # lag was over 2% while the endpoints stayed under the line
        # (a V inside the hour, or the move landing early).
        "lag_over_2pct_missed_by_endpoint_5pct": sum(
            _exceeds(r["hour"]["hour_twap_cents"],
                     r["hour"]["end_spot_cents"], 2, 100)
            and not _exceeds(r["hour"]["end_spot_cents"],
                             r["hour"]["start_spot_cents"], 5, 100)
            for r in records),
        "lag_over_2pct_missed_by_endpoint_3pct": sum(
            _exceeds(r["hour"]["hour_twap_cents"],
                     r["hour"]["end_spot_cents"], 2, 100)
            and not _exceeds(r["hour"]["end_spot_cents"],
                             r["hour"]["start_spot_cents"], 3, 100)
            for r in records),
        "min_samples_in_attested_hour":
            min(r["samples_in_hour"] for r in records),
    }


def run_all():
    months = []
    man, rows = tb.load_minutes()
    months.append(run_month("2020-03", man["march_start_s"],
                            man["april_start_s"], rows))
    for label in cm.MONTHS:
        man, rows = cm.load_month(label)
        months.append(run_month(label, man["month_start_s"],
                                man["month_end_s"], rows))
    totals = {}
    for name in months[0]["lines"]:
        totals[name] = {
            key: sum(m["lines"][name][key] for m in months)
            for key in ("fired", "newly_refused", "useless", "small_lag")}
    return {"months": months, "totals": totals,
            "attested_hours": sum(m["attested"] for m in months)}


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _pct(value):
    return "n/a" if value is None else f"{value:+.2%}"


def main():
    result = run_all()
    for m in result["months"]:
        print(f"\n== {m['month']}: hours {m['hours']}, attested "
              f"{m['attested']}, refused with endpoints "
              f"{m['clock_refused_measured'].get('windows', 0)}, refused "
              f"unmeasured {m['clock_refused_unmeasured']}, attested "
              f"endpoint missing {m['clock_attested_endpoint_missing']}, "
              f"min samples in an attested hour "
              f"{m['min_samples_in_attested_hour']}")
        for name in ("clock_attested", "clock_refused_measured"):
            s = m[name]
            if s["windows"]:
                print(f"  {name}: n {s['windows']}, down "
                      f"{_pct(s['worst_down'])} @{_utc(s['worst_down_start_s'])}, "
                      f"up {_pct(s['worst_up'])} @{_utc(s['worst_up_start_s'])}, "
                      f"p99 |move| {s['p99_abs']:.2%}, >10% {s['over_10pct']}, "
                      f">20% {s['over_20pct']}")
        for window_s, s in m["rolling"].items():
            print(f"  rolling {window_s // 60}m: n {s['windows']}, down "
                  f"{_pct(s['worst_down'])} @{_utc(s['worst_down_start_s'])}, "
                  f"up {_pct(s['worst_up'])} @{_utc(s['worst_up_start_s'])}, "
                  f"p99 {s['p99_abs']:.2%}, p99.9 {s['p999_abs']:.2%}, "
                  f">10% {s['over_10pct']}, >20% {s['over_20pct']}")
        o, e = m["offsets"], m["extreme_rolling_hour"]
        print(f"  offset sampler: clock max |move| {o['clock']['max_abs']:.2%}, "
              f"best offset {o['best_offset_min']}m {o['best_max_abs']:.2%}, "
              f"offsets with a >20% hour {o['offsets_with_over_20pct']}, "
              f"with a >10% hour {o['offsets_with_over_10pct']}/60")
        print(f"  extreme rolling hour {_utc(e['start_s'])} "
              f"{_pct(e['move'])}: attested {e['attested']} "
              f"({e['reason'] or 'stress=' + str(e['stress'])})")
        print(f"  attested hours: widest intra-hour range "
              f"{m['max_range']:.2%} (endpoint {_pct(m['max_range_move'])}, "
              f"ending {_utc(m['max_range_end_s'])}), range >5% "
              f"{m['range_over_5pct']}, >10% {m['range_over_10pct']}; "
              f"signed lag {m['worst_signed_lag_low']:+.2%}.."
              f"{m['worst_signed_lag_high']:+.2%}, lag >1% "
              f"{m['lag_over_1pct']}, >2% {m['lag_over_2pct']} (worst "
              f"ending {_utc(m['worst_lag_end_s'])}, endpoint "
              f"{_pct(m['worst_lag_move'])})")
        for name, line in m["lines"].items():
            detail = ""
            if "mean_lag" in line:
                detail = (f", mean lag {line['mean_lag']:.2%} -> "
                          f"{line['mean_quarter_lag']:.2%}, worst "
                          f"{line['worst_lag']:.2%} -> "
                          f"{line['worst_quarter_lag']:.2%}")
            print(f"  {name}: fired {line['fired']}/{m['attested']}, "
                  f"newly refused {line['newly_refused']}, useless "
                  f"{line['useless']}, small-lag {line['small_lag']}{detail}")
        print(f"  lag >2% missed by endpoint 5% "
              f"{m['lag_over_2pct_missed_by_endpoint_5pct']}, by 3% "
              f"{m['lag_over_2pct_missed_by_endpoint_3pct']}")
    print(f"\nTotals over {result['attested_hours']} attested hours: "
          f"{result['totals']}")
    print("No calm month's minutes are committed, so no false-positive "
          "rate outside crash months is measured here; no constant "
          "was changed.")


if __name__ == "__main__":
    main()

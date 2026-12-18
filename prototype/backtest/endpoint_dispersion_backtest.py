#!/usr/bin/env python3
"""Paired endpoint dispersion through real stress, measured.

The bridge council record (prototype/bridge/ENDPOINT_900S_DECISION.md)
built signed endpoint evidence and a paired-median aggregation rule,
then left the 900-second window unwired for three numbers. The first
owed measurement was this one: the dispersion of paired boundary
ratios (each side's own end close over its own start close) through
real stress hours, on a locked series, with the calm-hour rate beside
it, so a spread bound could be chosen from numbers instead of
invented. This module is that measurement, and only that: it wires
nothing, chooses no constant for the bridge, and its recommendation
(ENDPOINT_DISPERSION.md) is material for the council.

What the locked data can and cannot show, declared before any number:

* The snapshots hold three venues (A, B, D) of the design's four;
  source C serves none of these months (probed per manifest). An
  honest oracle's close is the spec median of at least three venues
  with a 1% discard, so on three locked venues every honest oracle
  that attests at all attests the *same* close: per-oracle dispersion
  on this data is zero by construction, and quoting that zero would
  be a lie by denominator. Two measurable quantities bracket the
  real one instead. The **paired venue spread** is max/min over each
  venue's own end/start ratio -- dispersion before any median. The
  **envelope** allows a different venue at each end
  (``[min_end/max_start, max_end/min_start]``): the median of any
  subset of the locked venues lies inside the venues' range at each
  end, so any honest subset-median ratio built from these closes
  lies inside the envelope. The envelope overstates median
  dispersion; that is what a bound is for.
* Candle closes are the last trade of a minute, identical for every
  reader. Live oracles sampling spot at slightly different instants,
  and the unmeasured fourth venue, can disagree in ways this data
  cannot show. Every number here is conditioned on shared closes.
* With three venues the 1% discard is fail-closed on any single
  disagreement; with the design's four, one discarded venue still
  leaves three. Refusal counts here therefore overstate the
  four-venue refusal rate, by an amount this data cannot measure.

Windows: the trigger reads clock-hour endpoints, so clock hours are
the primary denominator; crashes do not align to the clock (one
clock hour in five crash months moves more than 20%), so 60-minute
windows ending every minute supply the stress sample, overlapping
and never independent trials. 900-second windows ending every minute
are measured beside them because the shortened window's own endpoints
are the other boundary the design would price. Buckets are by the
median venue ratio's move. Percentiles are nearest-rank.

The arithmetic that frames the recommendation is computed here too,
in exact fractions: the theoretical honest spread cap the 1% discard
already implies for shared closes, the coordinator's median-shopping
range for each quorum size (brute force over subsets), and why a
max-minus-min band over all paired ratios is a Byzantine veto rather
than a bound.

Usage:  python3 prototype/backtest/endpoint_dispersion_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import functools
import itertools
import math
import statistics
import sys
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import crash_months_backtest as cm  # noqa: E402
import twap_backtest as tb  # noqa: E402

ORACLE = tb.oracle
VENUES = ("A", "B", "D")
TRIGGER = Fraction(1, 5)          # strict |ratio - 1| > 20%
BUCKETS = (                       # (name, low exclusive-or-None, high inclusive-or-None)
    ("calm <=2%", None, 0.02),
    ("2-5%", 0.02, 0.05),
    ("5-10%", 0.05, 0.10),
    ("10-20%", 0.10, 0.20),
    ("stress >20%", 0.20, None),
)
CANDIDATE_BANDS_BPS = (50, 100, 200, 300, 408, 500, 641)


@functools.lru_cache(maxsize=1)
def months():
    man, rows = tb.load_minutes()
    out = [("2020-03", man["march_start_s"], man["april_start_s"], rows)]
    for label in cm.MONTHS:
        man, rows = cm.load_month(label)
        out.append((label, man["month_start_s"], man["month_end_s"], rows))
    return out


def _endpoint_state(closes):
    """'ok', 'missing' (<3 venues) or 'contested' (discard empties)."""
    if len(closes) < ORACLE.MIN_SOURCES:
        return "missing"
    try:
        ORACLE.attested_median(closes)
    except ORACLE.SourceDisagreementError:
        return "contested"
    return "ok"


def window_record(by_open, end_s, span_s):
    """One paired window, or None if fewer than two venues pair up.

    The boundary close at instant t is the bar that opened at t-60,
    the same open+60 s stamping the TWAP replay uses.
    """
    start = by_open.get(end_s - span_s - 60, {})
    end = by_open.get(end_s - 60, {})
    common = [v for v in VENUES if v in start and v in end]
    if len(common) < 2:
        return None
    ratios = [end[v] / start[v] for v in common]
    lo = min(end.values()) / max(start.values())
    hi = max(end.values()) / min(start.values())
    start_state, end_state = _endpoint_state(start), _endpoint_state(end)
    return {
        "end_s": end_s, "venues": len(common),
        "median_ratio": statistics.median(ratios),
        "paired_spread_bps": (max(ratios) / min(ratios) - 1) * 10_000,
        "envelope_bps": (hi / lo - 1) * 10_000,
        "envelope": (lo, hi),
        "start_state": start_state, "end_state": end_state,
        "ok": start_state == end_state == "ok",
        # The envelope straddles a trigger line: some honest
        # subset-median ratio fires and some does not.
        "straddles": lo < 0.8 < hi or lo < 1.2 < hi,
    }


def collect(span_s=3600, step_s=3600):
    """Windows over all five locked months.

    Clock hours end on the hour inside the month. Rolling windows
    (step 60) end every minute from month start to month end, using
    the preceding hour the snapshots carry; overlapping by
    construction.
    """
    records = []
    for label, start_s, end_s, rows in months():
        by_open = dict(rows)
        if step_s == 3600:
            ends = range(start_s + 3600, end_s + 1, 3600)
        else:
            ends = range(start_s, end_s + 1, step_s)
        for end in ends:
            rec = window_record(by_open, end, span_s)
            if rec is not None:
                rec["month"] = label
                records.append(rec)
    return records


def bucket_of(record):
    move = abs(record["median_ratio"] - 1)
    for name, low, high in BUCKETS:
        if (low is None or move > low) and (high is None or move <= high):
            return name
    raise AssertionError(move)


def percentile(values, q):
    """Nearest-rank: the smallest value at or past q of the sample."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def summarize(records):
    out = {}
    for name, _, _ in BUCKETS:
        group = [r for r in records if bucket_of(r) == name]
        ok = [r for r in group if r["ok"]]
        out[name] = {
            "n": len(group), "ok": len(ok),
            "contested": sum("contested" in (r["start_state"],
                                             r["end_state"])
                             for r in group),
            "missing": sum("missing" in (r["start_state"], r["end_state"])
                           for r in group),
            "straddles": sum(r["straddles"] for r in group),
            "straddles_ok": sum(r["straddles"] for r in ok),
        }
        for tag, subset in (("all", group), ("ok", ok)):
            for key in ("paired_spread_bps", "envelope_bps"):
                vals = [r[key] for r in subset]
                out[name][f"{tag}_{key}"] = {
                    q: percentile(vals, p) for q, p in
                    (("p50", .50), ("p95", .95), ("p99", .99))}
                out[name][f"{tag}_{key}"]["max"] = max(vals) if vals else None
    return out


def band_refusals(records, key="envelope_bps"):
    """Honest windows each candidate band would refuse, ok ones only.

    A band on the envelope is the conservative reading: any honest
    subset-median spread on these closes is at most the envelope, so
    a window counted here *may* pass in life; a window not counted
    certainly passes, shared closes assumed.
    """
    ok = [r for r in records if r["ok"]]
    return {band: {"refused": sum(r[key] > band for r in ok),
                   "of": len(ok),
                   "stress_refused": sum(
                       r[key] > band for r in ok
                       if bucket_of(r) == "stress >20%"),
                   "stress_of": sum(bucket_of(r) == "stress >20%"
                                    for r in ok)}
            for band in CANDIDATE_BANDS_BPS}


def honest_spread_cap_bps():
    """What the 1% discard already implies, exact.

    An attesting oracle's kept venues all sit within the discard tolerance
    of its median, so one endpoint's venue range is at most
    (1+t)/(1-t), and two endpoints compound it: no honest envelope,
    hence no honest subset-median spread, past this cap -- for shared
    closes. Live sampling instants are outside the proof.
    """
    t = Fraction(str(ORACLE.DISCARD_TOL))
    return (((1 + t) / (1 - t)) ** 2 - 1) * 10_000


def subset_median_spread_cap_bps():
    """Safe (not tight) cap when honest oracles keep different venues.

    Two attesting kept sets of at least three of four venues share a
    venue. Each oracle's final median and that shared venue both sit
    in its kept range, a ratio of at most (1+t)/(1-t), so two honest
    medians at one endpoint differ by at most that squared and two
    endpoints raise it to the fourth. Shared closes assumed; the
    bridge record's 641 bps shopping example sits *inside* this cap,
    so arithmetic alone does not rule it out -- the measurement is
    what says how far real envelopes stayed from it.
    """
    t = Fraction(str(ORACLE.DISCARD_TOL))
    return (((1 + t) / (1 - t)) ** 4 - 1) * 10_000


def shopping_range(roster=7, quorum=5):
    """Which order statistics a coordinator can make the median.

    Ratios are the distinct ranks 1..roster; the rule takes the lower
    median, index (n-1)//2. Brute force over every quorum the
    coordinator could gather before the certificates burn.
    """
    medians = set()
    for subset in itertools.combinations(range(1, roster + 1), quorum):
        medians.add(subset[(quorum - 1) // 2])
    return sorted(medians)


def run_all():
    clock = collect(3600, 3600)
    rolling = collect(3600, 60)
    short = collect(900, 60)
    return {"clock": clock, "rolling": rolling, "short": short,
            "clock_summary": summarize(clock),
            "rolling_summary": summarize(rolling),
            "short_summary": summarize(short)}


def _fmt(value):
    return "-" if value is None else f"{value:.0f}"


def table(summary, title):
    lines = [f"**{title}**", "",
             "| move bucket | windows | both ends attest | contested | "
             "missing | envelope straddles line (attesting) | "
             "paired spread bps p50/p95/p99/max (attesting) | "
             "envelope bps p50/p95/p99/max (attesting) | "
             "envelope max, all |",
             "|---|---:|---:|---:|---:|---:|---|---|---:|"]
    for name, _, _ in BUCKETS:
        s = summary[name]
        def quad(key):
            d = s[key]
            return "/".join(_fmt(d[q]) for q in ("p50", "p95", "p99", "max"))
        lines.append(
            f"| {name} | {s['n']} | {s['ok']} | {s['contested']} | "
            f"{s['missing']} | {s['straddles']} ({s['straddles_ok']}) | "
            f"{quad('ok_paired_spread_bps')} | {quad('ok_envelope_bps')} | "
            f"{_fmt(s['all_envelope_bps']['max'])} |")
    return "\n".join(lines)


def published_tables(result=None):
    result = result or run_all()
    bands = band_refusals(result["rolling"])
    clock_bands = band_refusals(result["clock"])
    lines = [table(result["clock_summary"],
                   f"Clock hours, 60-minute endpoints "
                   f"({len(result['clock'])} hours, five locked months)"),
             "",
             table(result["rolling_summary"],
                   f"Rolling 60-minute windows ending every minute "
                   f"({len(result['rolling'])} windows, overlapping)"),
             "",
             table(result["short_summary"],
                   f"Rolling 900-second windows ending every minute "
                   f"({len(result['short'])} windows, overlapping)"),
             "",
             "**Candidate envelope bands: attesting windows refused**",
             "",
             "| band bps | clock hours | rolling 60m | rolling stress |",
             "|---:|---:|---:|---:|"]
    for band in CANDIDATE_BANDS_BPS:
        c, r = clock_bands[band], bands[band]
        lines.append(f"| {band} | {c['refused']} of {c['of']} | "
                     f"{r['refused']} of {r['of']} | "
                     f"{r['stress_refused']} of {r['stress_of']} |")
    return "\n".join(lines)


def main():
    result = run_all()
    print(published_tables(result))
    cap = honest_spread_cap_bps()
    print(f"\nhonest envelope cap from the 1% discard: {cap} bps "
          f"= {float(cap):.2f} bps (shared closes)")
    cap = subset_median_spread_cap_bps()
    print(f"different-subset honest spread cap (safe, not tight): "
          f"{float(cap):.2f} bps")
    for quorum in (5, 6, 7):
        print(f"coordinator median ranks, {quorum}-of-7: "
              f"{shopping_range(7, quorum)}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Calm false positives and a manipulation price for the stress line.

The boundaries round (``stress_boundaries_backtest.py``) left two
things owed before any council moves a constant: a calm-month
false-positive rate, and a manipulation price for a line read off
one minute median. This module measures what the locked data can
actually support, changes no constant, and names the rest.

**What is locked, and therefore what can be claimed.** Minute
snapshots exist only for five crash months (three sources, never
four); no calm month's minutes are committed, and none are fetched
here. So there is no measured calm-month minute rate in this file,
and nothing below may be quoted as one. Two honest substitutes:

1. **Exact, at minutes, on calm days inside those months.** Days are
   ranked by realized volatility (below) and the calmest quartile
   is measured hour by hour under the design's own attestation.
   These are calm days selected from crash months, with the
   selection bias that implies: they are not a calm month, and
   their hours are dependent, so no confidence interval that
   assumes independence is attached.
2. **Exact impossibility bounds, at 4h, over the calm months of
   2020-2026.** The pinned OHLC twin (one venue, USDT) covers the
   calm months the minutes miss. A clock hour nests inside a 4h
   bar, so a bar whose range is too narrow proves no hour in it
   could have crossed a line *on that venue's path*. That gives an
   upper bound on firing hours, never a firing count, and it is a
   source-A proxy: the design's median can in principle print
   outside source A's bar.

**Definitions, fixed before measuring** (this docstring is the
record; the code only implements it):

* *Calm* is a volatility rank, not a range cap. A range cap would
  be a tautology -- a day whose whole range is under 5% cannot
  contain a 5% endpoint hour by arithmetic, which measures
  nothing. Days (UTC, inside the minute months, at least 90% of
  the 1,440 adjacent minute returns present; excluded days are
  counted, never filled) are ranked by the RMS adjacent-minute
  log return of the minute medians; calm is the lowest quartile
  (``n // 4`` days), and all four quartiles are reported so the
  gradient is visible. Months (complete calendar months of the
  4h series) are ranked the same way on adjacent 4h close
  returns, per-bar RMS so February is not calm for being short.
* *False positive, primary:* a fired attested hour whose hour-TWAP
  lag ``|hour TWAP / end spot - 1|`` was at most 1%. One percent
  is the repository's own materiality scale: it is the oracle's
  source-discard tolerance, so below it the attested price and
  the end print agree within the disagreement the design already
  tolerates between venues, and it is the "small-lag" line the
  boundaries round already used. Lag over 2% is *material* (the
  candidate line the council is weighing); between them is a grey
  zone, reported as grey rather than forced into either class.
* The tautology is stated, not hidden: a lag-over-2% line has zero
  primary false positives by construction. Its real costs are
  the other columns -- *useless* firings (the 15-minute TWAP no
  closer to the end spot), *weak* firings (shortening buys under
  half a percentage point of lag), *refused* quarters (a new
  blind hour), firing frequency itself (each firing attests a
  shorter, cheaper-to-paint window), and manipulation below.
* Rates carry their denominators: firings per attested hour, and
  the classical false-positive rate, false positives per hour
  that had no material lag to catch (lag at most 1%).

**Manipulation pricing, a labelled model.** The locked data has
no volume and no order book, so a dollar cost of moving a venue
is *not* measurable here and none is invented. What is priced
exactly is the shape of the attack, on the real attested hours:

* The discard rule caps the drag. With honest sources printing
  the same price (the stated assumption; an honest spread moves
  the cap, see the spec's amplification corner), one bad source
  moves the minute median not at all, and two bad sources have a
  drag supremum of ``tol / (1 - tol)`` up and ``tol / (1 + tol)``
  down -- 1.0101% / 0.9901% at the 1% tolerance, not the round
  1.00% the spec's corner table used to state (corrected there
  2026-12-18, table locked by tests/test_spec_median_table.py) --
  whether three or four
  sources are present. Past the cap the minute refuses instead
  of moving (and the oracle's float comparison refuses the exact
  up boundary itself, which is why it is a supremum here).
  Three bad sources of four own the median;
  no line choice fixes that, and it is out of this model's scope.
* *Selection attack:* paint only the end minute, within that cap,
  to flip which window attests -- induce a shortening that would
  not have happened, or suppress one that would. For every real
  attested hour and line, the exact infimum push that flips it
  (thresholds in integer cents, TWAPs held fixed: the end sample
  is 1/120 of the hour trapezoid and 1/30 of the quarter on a
  minute grid, so a capped push also moves the quarter TWAP by
  at most about 0.034% of price, named rather than modelled),
  whether the cap allows it, and the prize: the settlement-value
  difference between the two windows, ``|E/H - E/Q|`` of settling
  notional, before fees, quantization and any question of whether
  a vault actually settles that hour. The cost side is left as
  the break-even it honestly is: venues to move, by how much, for
  how long, against prize per unit of settling notional.
* *Sustained painting:* moving the attested TWAP itself needs the
  capped drag held for minutes; a 15-minute window needs a
  quarter of the minutes of a 60-minute one for the same
  distortion (rectangle approximation, trapezoid edges ignored).
  Every extra firing is therefore an hour whose price is four
  times cheaper to paint in duration, which is the frequency
  column's security meaning.
* *Refusal attack:* pushing two venues past the discard does not
  move the minute, it deletes it; two consecutive deleted minutes
  break the density gate on a minute grid. Blindness can be
  cheaper than distortion. A live sampler reading oftener than
  once a minute changes that arithmetic; the spec requires only
  once a minute, and the snapshots are a minute grid.

Usage:  python3 prototype/backtest/stress_false_positives_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import calendar
import math
import statistics
import sys
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import crash_months_backtest as cm  # noqa: E402
import intrabar_backtest as ib  # noqa: E402
import stress_boundaries_backtest as sb  # noqa: E402
import twap_backtest as tb  # noqa: E402

NO_MATERIAL = Fraction(1, 100)      # lag at most 1%: discard tolerance
MATERIAL = Fraction(2, 100)         # lag over 2%: the candidate's scale
WEAK_BENEFIT = Fraction(1, 200)     # under 0.5pp of lag bought
DAY_S = 86_400
MIN_DAY_RETURNS = 1296              # 90% of 1,440 adjacent minutes

# A line is the set of end-spot intervals that do NOT fire it; an
# "or" line is two intervals, and the hour fires outside either.
# (kind, threshold) pairs; 20% endpoint is the published design.
LINES = {
    "endpoint>20% (published)": (("endpoint", Fraction(20, 100)),),
    "endpoint>10%": (("endpoint", Fraction(10, 100)),),
    "endpoint>7.5%": (("endpoint", Fraction(75, 1000)),),
    "endpoint>5%": (("endpoint", Fraction(5, 100)),),
    "endpoint>3%": (("endpoint", Fraction(3, 100)),),
    "lag>2%": (("lag", Fraction(2, 100)),),
    "lag>1%": (("lag", Fraction(1, 100)),),
    "lag>2% or endpoint>5%": (("lag", Fraction(2, 100)),
                               ("endpoint", Fraction(5, 100))),
}
BOUND_LINES = ("endpoint>20% (published)", "endpoint>5%",
               "endpoint>3%", "lag>2%", "lag>1%")
ATTACK_LINES = ("endpoint>20% (published)", "endpoint>5%",
                "endpoint>3%", "lag>2%", "lag>1%",
                "lag>2% or endpoint>5%")


def nonfire_intervals(start_cents, hour_cents, line):
    """End-spot intervals (exact cents) in which the line is silent.

    Endpoint: ``|E-S|/S <= x`` is ``S(1-x) <= E <= S(1+x)``. Lag:
    ``|H-E|/E <= x`` is ``H/(1+x) <= E <= H/(1-x)`` -- asymmetric,
    because the end spot is the denominator. Boundaries are silent:
    every line in this design is strict.
    """
    out = []
    for kind, x in LINES[line]:
        if kind == "endpoint":
            out.append((start_cents * (1 - x), start_cents * (1 + x)))
        else:
            out.append((Fraction(hour_cents) / (1 + x),
                        Fraction(hour_cents) / (1 - x)))
    return out


def fires(record, line, end_cents=None):
    hour = record["hour"]
    end = hour["end_spot_cents"] if end_cents is None else end_cents
    return any(not lo <= end <= hi for lo, hi in nonfire_intervals(
        hour["start_spot_cents"], hour["hour_twap_cents"], line))


def exact_lags(record):
    """(hour lag, quarter lag or None) as exact fractions of cents."""
    end = record["hour"]["end_spot_cents"]
    lag = Fraction(abs(record["hour"]["hour_twap_cents"] - end), end)
    quarter = record["quarter_cents"]
    return lag, (None if quarter is None
                 else Fraction(abs(quarter - end), end))


def classify(records, line):
    """One line against one set of attested hours, all denominators."""
    fired, no_material, material = [], 0, 0
    for record in records:
        lag, quarter_lag = exact_lags(record)
        no_material += lag <= NO_MATERIAL
        material += lag > MATERIAL
        if fires(record, line):
            fired.append((lag, quarter_lag))
    out = {
        "hours": len(records), "fired": len(fired),
        "no_material_hours": no_material, "material_hours": material,
        "false_positives": sum(l <= NO_MATERIAL for l, _q in fired),
        "grey": sum(NO_MATERIAL < l <= MATERIAL for l, _q in fired),
        "material_fired": sum(l > MATERIAL for l, _q in fired),
        "missed_material": material - sum(l > MATERIAL for l, _q in fired),
        "refused_quarter": sum(q is None for _l, q in fired),
        "useless": sum(q is not None and q >= l for l, q in fired),
        "weak": sum(q is not None and l - q < WEAK_BENEFIT
                    for l, q in fired),
    }
    out["firing_rate"] = (Fraction(out["fired"], len(records))
                          if records else None)
    out["false_positive_rate"] = (
        Fraction(out["false_positives"], no_material)
        if no_material else None)
    return out


def _rms_log_returns(pairs):
    """RMS log return over adjacent (price, price) pairs, or None."""
    if not pairs:
        return None
    return math.sqrt(statistics.mean(
        math.log(b / a) ** 2 for a, b in pairs))


def minute_months():
    """(label, start, end, samples) per locked minute snapshot."""
    man, rows = tb.load_minutes()
    out = [("2020-03", man["march_start_s"], man["april_start_s"],
            tb.minute_samples(rows)[0])]
    for label in cm.MONTHS:
        man, rows = cm.load_month(label)
        out.append((label, man["month_start_s"], man["month_end_s"],
                    tb.minute_samples(rows)[0]))
    return out


def ranked_days(months):
    """UTC days of the minute months, ranked by minute volatility.

    A day needs 90% of its adjacent minute returns; a crash day
    whose minutes were contested away is excluded and counted, so
    the calm quartile is never calm merely for being unmeasured --
    at the stated price that the wildest days may be the excluded
    ones, which only makes the remaining top quartile tamer.
    """
    days, excluded = [], []
    for label, start, end, samples in months:
        by_time = dict(samples)
        for day in range(start, end, DAY_S):
            pairs = [(by_time[t], by_time[t + 60])
                     for t in range(day, day + DAY_S, 60)
                     if t in by_time and t + 60 in by_time]
            row = {"month": label, "day_s": day, "returns": len(pairs),
                   "rms": _rms_log_returns(pairs)}
            (days if len(pairs) >= MIN_DAY_RETURNS else excluded).append(row)
    days.sort(key=lambda d: (d["rms"], d["day_s"]))
    n = len(days)
    quartiles = [days[i * n // 4:(i + 1) * n // 4] for i in range(4)]
    return {"days": days, "excluded": excluded, "quartiles": quartiles}


def records_of_days(records, days):
    starts = {d["day_s"] for d in days}
    return [r for r in records
            if r["hour"]["start_s"] - r["hour"]["start_s"] % DAY_S in starts]


# --- 4h calm months: impossibility bounds, never counts -------------

def complete_months(bars):
    """Complete calendar months of the 4h series, volatility-ranked.

    Complete in span (the one declared missing bar stays missing
    and its four hours are unmeasured, counted apart); the partial
    final month is excluded by name.
    """
    grouped = {}
    for bar in bars:
        when = datetime.fromtimestamp(bar[0] / 1000, timezone.utc)
        grouped.setdefault((when.year, when.month), []).append(bar)
    last_end_ms = bars[-1][0] + 4 * 3600 * 1000
    months, partial = [], []
    for (year, month), rows in sorted(grouped.items()):
        days = calendar.monthrange(year, month)[1]
        start_ms = int(datetime(year, month, 1,
                                tzinfo=timezone.utc).timestamp()) * 1000
        if start_ms < bars[0][0] or start_ms + days * DAY_S * 1000 > last_end_ms:
            partial.append(f"{year:04d}-{month:02d}")
            continue
        pairs = [(a[4], b[4]) for a, b in zip(rows, rows[1:], strict=False)
                 if b[0] - a[0] == 4 * 3600 * 1000]
        months.append({
            "month": f"{year:04d}-{month:02d}", "bars": rows,
            "expected_bars": days * 6, "rms": _rms_log_returns(pairs),
            "returns": len(pairs)})
    months.sort(key=lambda m: (m["rms"], m["month"]))
    return months, partial


def bar_possible_hours(bar, line):
    """How many of a 4h bar's clock hours could have fired, at most.

    Necessary conditions from OHLC alone, per hour: the first hour
    starts at the open, the last ends at the close, every unknown
    print and TWAP lies in [low, high]. An up-crossing is always
    the easier direction for an unconstrained pair, so the range
    test is ``high > low(1+x)``. These bounds need not be
    attainable -- one path cannot be at both extremes everywhere
    -- which is why they are bounds and not counts.
    """
    _t, o, h, l, c = (bar[0],) + tuple(Fraction(str(v)) for v in bar[1:])
    (kind, x), = LINES[line]        # bound lines are single-armed
    wide = h > l * (1 + x)
    if kind == "endpoint":
        return sum((h > o * (1 + x) or l < o * (1 - x), wide, wide,
                    c > l * (1 + x) or c < h * (1 - x)))
    return sum((wide, wide, wide, h > c * (1 + x) or l < c * (1 - x)))


def month_bounds(months):
    bars = [b for m in months for b in m["bars"]]
    return {
        "months": [m["month"] for m in months], "bars": len(bars),
        "clock_hours": 4 * len(bars),
        "unmeasured_hours": 4 * sum(m["expected_bars"] - len(m["bars"])
                                    for m in months),
        "possible": {line: sum(bar_possible_hours(b, line) for b in bars)
                     for line in BOUND_LINES},
    }


# --- Manipulation: the cap, the flip, the prize ----------------------

def drag_caps():
    """(up, down) minute-median drag two bad sources can buy.

    Honest sources equal, tolerance ``t``: the median may move
    until an honest print sits exactly ``t`` from it -- up
    ``t/(1-t)``, down ``t/(1+t)``. Past that the minute refuses.
    With four present the two venues must be pushed twice the
    drag; with three present (two bad) the push is the drag.
    """
    tol = Fraction(1, 100)
    if tb.oracle.DISCARD_TOL != float(tol):
        raise ValueError("oracle discard tolerance moved; re-derive caps")
    return tol / (1 - tol), tol / (1 + tol)


def flip_push(record, line):
    """Cheapest end-print flip of one hour, or why there is none.

    Returns the infimum relative push and its direction. Inducing
    a firing is strict (the push must exceed the infimum);
    suppressing one may land exactly on the silent boundary. An
    "or" line whose silent intervals do not overlap fires at every
    end print: no push suppresses it, and that is reported, not
    smoothed over.
    """
    hour = record["hour"]
    end = Fraction(hour["end_spot_cents"])
    intervals = nonfire_intervals(hour["start_spot_cents"],
                                  hour["hour_twap_cents"], line)
    lo, hi = max(i[0] for i in intervals), min(i[1] for i in intervals)
    if lo > hi:
        return {"state": "always_fires", "push": None, "direction": None}
    if lo <= end <= hi:                     # silent: induce, either way
        options = [(1 - lo / end, "down"), (hi / end - 1, "up")]
        push, direction = min(options)
        return {"state": "induce", "push": push, "direction": direction,
                "options": options}
    if end < lo:
        return {"state": "suppress", "push": lo / end - 1,
                "direction": "up", "options": [(lo / end - 1, "up")]}
    return {"state": "suppress", "push": 1 - hi / end,
            "direction": "down", "options": [(1 - hi / end, "down")]}


def _within_cap(flip):
    up, down = drag_caps()
    caps = {"up": up, "down": down}
    if flip["push"] is None:
        return False
    # Inducing must get strictly past the infimum, so the infimum
    # itself must sit strictly inside the cap; suppressing may
    # land on the boundary, cap included.
    test = (lambda p, c: p < c) if flip["state"] == "induce" \
        else (lambda p, c: p <= c)
    return any(test(p, caps[d]) for p, d in flip["options"])


def selection_prize(record):
    """|E/H - E/Q| of settling notional; None if the quarter refuses."""
    if record["quarter_cents"] is None:
        return None
    end = Fraction(record["hour"]["end_spot_cents"])
    return abs(end / record["hour"]["hour_twap_cents"]
               - end / record["quarter_cents"])


def attack_line(records, line):
    rows = []
    for record in records:
        flip = flip_push(record, line)
        rows.append({**flip, "feasible": _within_cap(flip),
                     "prize": selection_prize(record),
                     "end_s": record["hour"]["end_s"]})
    feasible = [r for r in rows if r["feasible"] and r["prize"] is not None]
    pushes = sorted(float(r["push"]) for r in rows if r["push"] is not None)
    best = max(feasible, key=lambda r: r["prize"], default=None)
    return {
        "hours": len(rows),
        "natural_firings": sum(r["state"] != "induce" for r in rows),
        "always_fires": sum(r["state"] == "always_fires" for r in rows),
        "feasible_induce": sum(r["feasible"] and r["state"] == "induce"
                               for r in rows),
        "feasible_suppress": sum(r["feasible"] and r["state"] == "suppress"
                                 for r in rows),
        "feasible_prize_over_0.5pct": sum(r["prize"] > Fraction(1, 200)
                                          for r in feasible),
        "feasible_prize_over_1pct": sum(r["prize"] > Fraction(1, 100)
                                        for r in feasible),
        "median_flip_push": statistics.median(pushes) if pushes else None,
        "p10_flip_push": sb.nearest_rank(pushes, 0.10),
        "best_feasible": None if best is None else {
            "state": best["state"], "direction": best["direction"],
            "push": best["push"], "prize": best["prize"],
            "end_s": best["end_s"],
            # Break-even, not a cost claim: settling notional at
            # which this prize equals $10,000 of attack cost.
            "notional_per_10k_cost": (Fraction(10_000) / best["prize"]
                                      if best["prize"] else None)},
        "max_natural_prize": max((r["prize"] for r in rows
                                  if r["prize"] is not None), default=None),
    }


def sustained_painting():
    """Minutes at the capped drag for a given TWAP distortion.

    Rectangle approximation: distortion = drag x minutes / window.
    The up cap is used; the down cap is 2% smaller and changes no
    conclusion. A distortion above the cap is impossible at any
    duration with two bad sources and an honest print present.
    """
    up, _down = drag_caps()
    out = {}
    for target in (Fraction(1, 400), Fraction(1, 200), Fraction(1, 100)):
        out[str(float(target))] = {
            f"{window}m": (float(target / up * window)
                           if target <= up else None)
            for window in (60, 15)}
    return out


def refusal_surface():
    """Blindness, executed against the oracle's own gates.

    Two venues pushed past the discard delete the minute; on a
    minute grid one deleted minute still attests (60 stamps, 120 s
    gap) and two consecutive ones do not.
    """
    def median_or_none(prices):
        try:
            return tb.oracle.attested_median(prices)[0]
        except tb.oracle.SourceDisagreementError:
            return None

    def attests(missing):
        samples = [(t, 100.0) for t in range(0, 3660, 60)
                   if t not in missing]
        try:
            tb.oracle.require_twap_density(samples, 0, 3600)
            return True
        except ValueError:
            return False

    return {
        "one_bad_of_four_plus_50pct": median_or_none(
            {"A": 100.0, "B": 100.0, "C": 100.0, "D": 150.0}),
        "two_bad_of_four_plus_3pct": median_or_none(
            {"A": 100.0, "B": 100.0, "C": 103.0, "D": 103.0}),
        "three_bad_of_four_plus_5pct": median_or_none(
            {"A": 100.0, "B": 105.0, "C": 105.0, "D": 105.0}),
        "hour_missing_one_minute_attests": attests({1800}),
        "hour_missing_two_consecutive_attests": attests({1800, 1860}),
    }


def run_all():
    boundaries = sb.run_all()
    records = [r for m in boundaries["months"] for r in m["records"]]
    ranked = ranked_days(minute_months())
    quartile_records = [records_of_days(records, q)
                        for q in ranked["quartiles"]]
    _man, bars = ib.load_ohlc()
    months, partial = complete_months(bars)
    calm_months = months[:len(months) // 4]
    crash_labels = {"2020-03", "2021-05", "2022-05", "2022-06", "2022-11"}
    return {
        "records": records, "ranked": ranked,
        "quartile_records": quartile_records,
        "excluded_day_hours": len(records) - sum(
            len(q) for q in quartile_records),
        "all_lines": {line: classify(records, line) for line in LINES},
        "quartile_lines": [{line: classify(q, line) for line in LINES}
                           for q in quartile_records],
        "months_ranked": months, "partial_months": partial,
        "calm_month_bounds": month_bounds(calm_months),
        "all_month_bounds": month_bounds(months),
        "crash_month_bounds": month_bounds(
            [m for m in months if m["month"] in crash_labels]),
        "attacks": {line: attack_line(records, line)
                    for line in ATTACK_LINES},
        "calm_day_attacks": {line: attack_line(quartile_records[0], line)
                             for line in ATTACK_LINES},
        "sustained": sustained_painting(),
        "refusal": refusal_surface(),
        "drag_caps": drag_caps(),
    }


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _pct(value, digits=2):
    return "n/a" if value is None else f"{float(value):.{digits}%}"


def _line_table(title, lines):
    print(f"\n{title}")
    for name, r in lines.items():
        print(f"  {name}: fired {r['fired']}/{r['hours']} "
              f"({_pct(r['firing_rate'])}), false positives "
              f"{r['false_positives']} (rate {_pct(r['false_positive_rate'])} "
              f"of {r['no_material_hours']} no-material hours), grey "
              f"{r['grey']}, material {r['material_fired']}/"
              f"{r['material_hours']} (missed {r['missed_material']}), "
              f"useless {r['useless']}, weak {r['weak']}, refused "
              f"quarter {r['refused_quarter']}")


def main():
    r = run_all()
    ranked = r["ranked"]
    print(f"Minute days ranked: {len(ranked['days'])} eligible, "
          f"{len(ranked['excluded'])} excluded under 90% minute "
          f"coverage ({[(d['month'], _utc(d['day_s'])[:10], d['returns']) for d in ranked['excluded']]}), "
          f"{r['excluded_day_hours']} attested hours in excluded days")
    for i, quartile in enumerate(ranked["quartiles"]):
        print(f"  quartile {i + 1}: {len(quartile)} days, RMS minute "
              f"log return {quartile[0]['rms']:.5f}.."
              f"{quartile[-1]['rms']:.5f}, "
              f"{len(r['quartile_records'][i])} attested hours, months "
              f"{ {d['month']: sum(x['month'] == d['month'] for x in quartile) for d in quartile} }")
    _line_table("Calmest quartile of days (exact, minutes; NOT a calm "
                "month):", r["quartile_lines"][0])
    for i in (1, 2, 3):
        _line_table(f"Quartile {i + 1} of days:", r["quartile_lines"][i])
    _line_table("All attested hours of the five crash months:",
                r["all_lines"])
    months = r["months_ranked"]
    print(f"\n4h series: {len(months)} complete months, partial "
          f"{r['partial_months']}; calmest quartile "
          f"{r['calm_month_bounds']['months']}")
    print("  calm month RMS 4h log return "
          f"{months[0]['rms']:.5f}..{months[len(months) // 4 - 1]['rms']:.5f}, "
          f"wildest {months[-1]['month']} {months[-1]['rms']:.5f}")
    for name in ("calm_month_bounds", "all_month_bounds",
                 "crash_month_bounds"):
        b = r[name]
        print(f"  {name}: {len(b['months'])} months, {b['bars']} bars, "
              f"{b['clock_hours']} clock hours, {b['unmeasured_hours']} "
              f"unmeasured; hours that could have fired at most: "
              + ", ".join(f"{line} {n} ({n / b['clock_hours']:.2%})"
                          for line, n in b["possible"].items()))
    up, down = r["drag_caps"]
    print(f"\nManipulation (labelled model; no volume or book in the "
          f"locked data, so no dollar cost is claimed). Two-bad-source "
          f"median drag cap: up {_pct(up, 4)}, down {_pct(down, 4)}; "
          f"one bad source 0; three of four own the median.")
    for title, attacks in (("all attested hours", r["attacks"]),
                           ("calmest-quartile days",
                            r["calm_day_attacks"])):
        print(f"  selection attack, {title}:")
        for name, a in attacks.items():
            best = a["best_feasible"]
            detail = "none feasible" if best is None else (
                f"best feasible {best['state']} {best['direction']} "
                f"push {_pct(best['push'], 3)} ending {_utc(best['end_s'])}, "
                f"prize {_pct(best['prize'], 3)} of settling notional "
                f"(${float(best['prize']) * 1_000_000:,.0f} per $1M; "
                f"break-even ${float(best['notional_per_10k_cost']):,.0f} "
                f"settling per $10,000 of attack cost)")
            print(f"    {name}: natural {a['natural_firings']}/"
                  f"{a['hours']}, always-fires {a['always_fires']}, "
                  f"feasible induce {a['feasible_induce']}, suppress "
                  f"{a['feasible_suppress']}, feasible prize >0.5% "
                  f"{a['feasible_prize_over_0.5pct']}, >1% "
                  f"{a['feasible_prize_over_1pct']}, median flip push "
                  f"{_pct(a['median_flip_push'])}, p10 "
                  f"{_pct(a['p10_flip_push'])}; {detail}; max natural "
                  f"window difference {_pct(a['max_natural_prize'])}")
    print(f"  sustained painting, minutes at the cap: {r['sustained']}")
    print(f"  refusal surface: {r['refusal']}")
    print("No calm month's minutes exist in this repository; no "
          "constant was changed.")


if __name__ == "__main__":
    main()

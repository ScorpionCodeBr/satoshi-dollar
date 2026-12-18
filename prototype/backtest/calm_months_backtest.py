#!/usr/bin/env python3
"""Real calm-month minutes: the exact false-positive rate, at last.

The false-positives round (``stress_false_positives_backtest.py``)
could not measure a calm month at minutes, because no calm month's
minutes existed in this repository; it measured calm days inside
crash months and 4h impossibility bounds instead, and named the
exact rate as still owed. This module closes that named debt for
one month and changes no constant.

**Month selection, declared before collecting and computed, not
remembered.** Complete calendar months of the pinned 4h series are
ranked by RMS adjacent 4h close log return (that round's own calm
definition, imported); calm is the lowest quartile (``n // 4``
months). Collected this round: the calmest month of the whole series. That
is the floor, and the limit is stated plainly: it is the quietest
path history offers, so its rates are a floor measurement, not a
calm-quartile rate. The least calm month still inside the quartile
(the edge, named by ``selection``) and the interior months remain
bounded at 4h in the earlier round and unmeasured at minutes,
and calm by a 4h rank does not promise calm in every hour, which is
exactly what the minutes are for. ``selection`` recomputes the
choice from the pinned series and refuses if the committed
snapshots are not the months the rule picks, so a refreshed 4h
series cannot silently re-label these snapshots.

**Collection is the crash collector unchanged** (same public
endpoints, sources A/B/D in prose, source C probed per month and
recorded in each manifest, preceding hour and boundary bar, exact
close text, missing minutes empty and declared, no filling, hash
in the manifest). Three sources under the spec's three-of-four
minimum, never the four-source price. One independent cross-check
is added here, not at collection: source A's minute close that ends
each 4h bar of these months against the pinned 4h close collected
in an earlier round -- two collections, different intervals, and
any disagreement is counted, never repaired.

**Measurement is the existing engine unchanged.** Minute median,
fail-closed minimum, density gate and attestation come from
``twap_backtest.py`` through ``stress_boundaries_backtest.run_month``;
the candidate lines, the false-positive definition (fired hour
whose hour-TWAP lag was at most 1%), grey and material zones, and
the selection-attack shape come from
``stress_false_positives_backtest.py``. Nothing was adjusted to
flatter a calm month. Denominators are stated with every rate:
attested hours for firing, no-material hours for the classical
false-positive rate, clock hours for blindness. Hours are
dependent and the months were selected for calm, so no
independence-based confidence interval is attached, and a zero in
one month is a zero in one month, never a probability.

Every seam of the earlier record rides on these numbers: candle
closes, not boundary spot samples; at most 61 samples against a
density gate of 60; a refused hour has no fallback price; the
lag-over-2% line has zero primary false positives by construction,
so its costs are frequency, useless and weak firings, refused
quarters and choosability.

Usage:  python3 prototype/backtest/calm_months_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import crash_months_backtest as cm  # noqa: E402
import intrabar_backtest as ib  # noqa: E402
import stress_boundaries_backtest as sb  # noqa: E402
import stress_false_positives_backtest as fp  # noqa: E402
import twap_backtest as tb  # noqa: E402


def selection():
    """Ranked months, calm quartile, the picked label, the edge.

    The rule in the docstring, executed: the calmest complete month
    is picked; the quartile edge is named as still owed, never
    silently treated as measured. Callers get the ranking too, so
    the printed record carries the denominator the choice came from.
    """
    _man, bars = ib.load_ohlc()
    months, partial = fp.complete_months(bars)
    calm = months[:len(months) // 4]
    return {"months": months, "partial": partial, "calm": calm,
            "picked": (calm[0]["month"],),
            "edge_owed": calm[-1]["month"]}


def cross_check_4h(rows, month_row):
    """Source A minutes against the pinned 4h closes of the month.

    A 4h bar's close is the last trade of its last minute, so the
    minute candle opening 60 s before the bar ends must close at
    the same price if both collections saw the same venue history.
    Compared as the floats both loaders parsed from the exact text;
    missing minutes and disagreements are counted apart.
    """
    by_open = dict(rows)
    matched, missing, disagreed = 0, [], []
    for open_ms, _o, _h, _l, close in month_row["bars"]:
        minute_open = open_ms // 1000 + 4 * 3600 - 60
        present = by_open.get(minute_open, {})
        if "A" not in present:
            missing.append(minute_open)
        elif present["A"] == close:
            matched += 1
        else:
            disagreed.append((minute_open, present["A"], close))
    return {"bars": len(month_row["bars"]), "matched": matched,
            "missing_minute_open_s": missing, "disagreed": disagreed}


def run_all():
    chosen = selection()
    ranked = {m["month"]: m for m in chosen["months"]}
    months = []
    for label in chosen["picked"]:
        man, rows = cm.load_month(label)
        month = sb.run_month(label, man["month_start_s"],
                             man["month_end_s"], rows)
        _samples, evidence = tb.minute_samples(rows)
        lags = sorted(r["lag"] for r in month["records"])
        months.append({
            **month,
            "manifest": man,
            "evidence": evidence,
            "rms_4h": ranked[label]["rms"],
            "rank": [m["month"] for m in chosen["months"]].index(label),
            "cross_check": cross_check_4h(rows, ranked[label]),
            "bounds_4h": fp.month_bounds([ranked[label]]),
            "line_classes": {line: fp.classify(month["records"], line)
                             for line in fp.LINES},
            "lag_median": sb.nearest_rank(lags, 0.50),
            "lag_p95": sb.nearest_rank(lags, 0.95),
            "lag_p99": sb.nearest_rank(lags, 0.99),
            "max_lag": lags[-1] if lags else None,
            "max_abs_move": max((abs(r["move"])
                                 for r in month["records"]), default=None),
        })
    records = [r for m in months for r in m["records"]]
    return {
        "selection": chosen, "months": months, "records": records,
        "combined_lines": {line: fp.classify(records, line)
                           for line in fp.LINES},
        "attacks": {line: fp.attack_line(records, line)
                    for line in fp.ATTACK_LINES},
        "clock_hours": sum(m["hours"] for m in months),
        "attested_hours": len(records),
    }


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _pct(value, digits=2):
    return "n/a" if value is None else f"{float(value):.{digits}%}"


def main():
    r = run_all()
    chosen = r["selection"]
    print(f"Selection: {len(chosen['months'])} complete 4h months "
          f"(partial {chosen['partial']}), calm quartile "
          f"{len(chosen['calm'])} months "
          f"{chosen['calm'][0]['month']}..{chosen['calm'][-1]['month']} "
          f"by rank; picked the calmest {chosen['picked']}, "
          f"quartile edge {chosen['edge_owed']} still owed at minutes")
    for m in r["months"]:
        man, ev, cc = m["manifest"], m["evidence"], m["cross_check"]
        print(f"\n{m['month']} (rank {m['rank'] + 1} of "
              f"{len(chosen['months'])}, RMS 4h log return "
              f"{m['rms_4h']:.5f}; collected {man['fetch_instant_utc']}, "
              f"sources {man['source_labels']}, source C probe rows in "
              f"month {[p['rows_in_month'] for p in man['source_c_probe']]}, "
              f"sha256 {man['sha256']})")
        print(f"  grid {ev['grid_minutes']} minutes, samples "
              f"{ev['samples']}, insufficient "
              f"{len(ev['insufficient_close_s'])}, contested "
              f"{len(ev['contested_close_s'])}; declared missing "
              f"{ {k: len(v) for k, v in man['declared_missing_open_s'].items()} }")
        print(f"  cross-check vs pinned 4h: {cc['matched']}/{cc['bars']} "
              f"bar closes identical to the ending source A minute, "
              f"missing {len(cc['missing_minute_open_s'])}, disagreed "
              f"{cc['disagreed']}")
        print(f"  clock hours {m['hours']}, attested {m['attested']}, "
              f"refused {m['hours'] - m['attested']} "
              f"({(m['hours'] - m['attested']) / m['hours']:.2%}); "
              f"min samples in an attested hour "
              f"{m['min_samples_in_attested_hour']}")
        print(f"  hour-TWAP lag: median {_pct(m['lag_median'], 3)}, p95 "
              f"{_pct(m['lag_p95'], 3)}, p99 {_pct(m['lag_p99'], 3)}, max "
              f"{_pct(m['max_lag'], 3)} ending {_utc(m['worst_lag_end_s'])} "
              f"UTC (that hour's endpoint move {_pct(m['worst_lag_move'])}); "
              f"max |endpoint move| {_pct(m['max_abs_move'])}, max "
              f"intra-hour range {_pct(m['max_range'])} ending "
              f"{_utc(m['max_range_end_s'])} UTC; lag over 1% "
              f"{m['lag_over_1pct']} hours, over 2% {m['lag_over_2pct']}")
        print(f"  4h impossibility bound for this month (source A path, "
              f"{m['bounds_4h']['clock_hours']} clock hours): "
              + ", ".join(f"{line} at most {n}"
                          for line, n in m["bounds_4h"]["possible"].items()))
        fp._line_table(f"  Lines at minutes, {m['month']}:",
                       m["line_classes"])
    fp._line_table(f"\nCollected calm month(s) ({r['attested_hours']} attested "
                   f"of {r['clock_hours']} clock hours):",
                   r["combined_lines"])
    print("\nSelection attack on the calm months (labelled model of "
          "the earlier round; cap and prize definitions unchanged):")
    for name, a in r["attacks"].items():
        best = a["best_feasible"]
        detail = "none feasible" if best is None else (
            f"best feasible {best['state']} {best['direction']} push "
            f"{_pct(best['push'], 3)} ending {_utc(best['end_s'])}, prize "
            f"{_pct(best['prize'], 3)} of settling notional")
        print(f"  {name}: natural {a['natural_firings']}/{a['hours']}, "
              f"always-fires {a['always_fires']}, feasible induce "
              f"{a['feasible_induce']}, suppress "
              f"{a['feasible_suppress']}, feasible prize >0.5% "
              f"{a['feasible_prize_over_0.5pct']}, >1% "
              f"{a['feasible_prize_over_1pct']}; {detail}")
    print("One selected month is one path, not a probability; no "
          "constant was changed.")


if __name__ == "__main__":
    main()

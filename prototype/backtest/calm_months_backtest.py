#!/usr/bin/env python3
"""Real calm-month minutes: the exact false-positive rate, at last.

The false-positives round (``stress_false_positives_backtest.py``)
could not measure a calm month at minutes, because no calm month's
minutes existed in this repository; it measured calm days inside
crash months and 4h impossibility bounds instead, and named the
exact rate as still owed. This module first closed that debt for the
calmest month, then the least calm month still inside the calm
quartile -- the edge the floor round named as owed, because a
floor month cannot discriminate endpoint 5% from lag over 2% --
and now the interior batch whose pinned-4h bound allows an
endpoint-over-5% hour at all, the only interior months in which
that candidate could speak on source A's path. It changes no
constant.

**Month selection, declared before collecting and computed, not
remembered.** Complete calendar months of the pinned 4h series are
ranked by RMS adjacent 4h close log return (that round's own calm
definition, imported); calm is the lowest quartile (``n // 4``
months). Collected first: the calmest month of the whole series
(the floor) and the least calm month still inside the quartile
(the edge). The interior batch added on 2026-12-18 was declared
from the pinned 4h series alone, before any of its minutes were
fetched: **every interior month whose 4h impossibility bound
allows an endpoint-over-5% firing hour** (``fp.month_bounds``,
source A's path, the earlier round's own bound) -- the only
interior months in which the endpoint candidate could speak at
all on that path, short of the median printing outside source A's
bar. Lag-only discrimination is *not* confined to the batch: the
unmeasured interior's lag bound is far from zero, so a material
hour endpoint 5% cannot see could still sit there, and this batch
does not settle that. That last seam is real and stays
named: the bound is a source-A proxy, so an unmeasured interior
month is bounded, never proved silent, and its lag lines are not
bounded to zero at all. The limit is stated plainly: selected
months of a quartile are not a calm-quartile rate -- the interior
months outside the batch remain bounded at 4h and unmeasured at
minutes, the batch was chosen *because* its months could fire, so
pooling it with the floor and edge into a quartile rate would be
selection bias wearing a denominator, and the edge is the hardest
month the quartile contains only by the 4h RMS rank, which does
not promise the hardest hour, the most lag or the most firings of
any interior month. Calm by a 4h rank does not promise calm in
every hour, which is exactly what the minutes are for.
``selection`` recomputes the choice from the pinned series, so a
refreshed 4h series cannot silently re-label these snapshots: the
loaders would ask for the newly picked months by name.

**Discrimination is counted hour by hour, not argued.** For each
month, ``discriminate`` puts endpoint over 5% and lag over 2% on the
same attested hours -- both, either alone, neither, the material
hours each misses, and every hour where they disagree, with its lag
and endpoint move -- plus how close each variable came to its own
line, so a month where both stay silent still says whether the
silence was comfortable or narrow. Agreement in one month is not
equivalence of the lines: lag over 2% fires on exactly the material
hours by construction, endpoint 5% only when the move also survives
to the endpoints.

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
    """Ranked months, calm quartile, floor, batch, edge, owed.

    The rule in the docstring, executed: the calmest complete month,
    the least calm month still inside the quartile, and every
    interior month whose pinned-4h bound allows an
    endpoint-over-5% hour are picked, in rank order; the rest of
    the interior is named as still owed, never silently treated as
    measured. The per-month bound that admitted each batch month
    rides along, so the record shows what the minutes were fetched
    to settle. Callers get the ranking too, so the printed record
    carries the denominator the choice came from.
    """
    _man, bars = ib.load_ohlc()
    months, partial = fp.complete_months(bars)
    calm = months[:len(months) // 4]
    interior_bounds = {m["month"]: fp.month_bounds([m])
                       for m in calm[1:-1]}
    batch = tuple(m["month"] for m in calm[1:-1]
                  if interior_bounds[m["month"]]["possible"]
                  ["endpoint>5%"] > 0)
    owed = tuple(m["month"] for m in calm[1:-1]
                 if m["month"] not in batch)
    return {"months": months, "partial": partial, "calm": calm,
            "picked": (calm[0]["month"],) + batch + (calm[-1]["month"],),
            "floor": calm[0]["month"], "edge": calm[-1]["month"],
            "interior_batch": batch, "interior_owed": owed,
            "interior_bounds_by_month": interior_bounds}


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


def discriminate(records):
    """Endpoint over 5% against lag over 2%, same attested hours.

    Firing is the earlier round's exact interval test (``fp.fires``);
    material is its definition too (lag over 2%), which is why the
    lag line's missed-material count is zero by construction and is
    reported as such, never as a finding. Disagreeing hours are
    listed with both variables, and ``closest`` is each variable's
    largest value as a fraction of its own line, so silence carries
    its margin.
    """
    from fractions import Fraction
    cells = {"both": [], "endpoint_only": [], "lag_only": [],
             "neither": []}
    for record in records:
        endpoint = fp.fires(record, "endpoint>5%")
        lag = fp.fires(record, "lag>2%")
        key = ("both" if endpoint and lag else
               "endpoint_only" if endpoint else
               "lag_only" if lag else "neither")
        cells[key].append(record)
    material = [r for r in records
                if fp.exact_lags(r)[0] > fp.MATERIAL]
    def detail(record):
        return {"end_s": record["hour"]["end_s"],
                "move": record["move"], "lag": record["lag"],
                "range": record["range"]}
    max_move = max((abs(r["move"]) for r in records), default=None)
    max_lag = max((r["lag"] for r in records), default=None)
    return {
        "hours": len(records),
        **{k: len(v) for k, v in cells.items()},
        "disagreements": [detail(r) for r in
                          cells["endpoint_only"] + cells["lag_only"]],
        "endpoint_only_hours": [detail(r)
                                for r in cells["endpoint_only"]],
        "lag_only_hours": [detail(r) for r in cells["lag_only"]],
        "material_hours": len(material),
        "endpoint_missed_material": sum(
            not fp.fires(r, "endpoint>5%") for r in material),
        "lag_missed_material": sum(
            not fp.fires(r, "lag>2%") for r in material),
        "max_abs_move": max_move, "max_lag": max_lag,
        "closest": {
            "endpoint>5%": None if max_move is None else max_move / 0.05,
            "lag>2%": None if max_lag is None else max_lag / 0.02},
        "material_is_lag_line": fp.MATERIAL == Fraction(2, 100),
    }


def refused_hours_detail(rows, manifest, evidence, records):
    """Every refused clock hour, on each source's own path.

    A refused hour has no design price, so no line can be scored on
    it -- but silence about *which* hour was refused would let a
    violent hour hide inside a calm denominator. For each refused
    hour: the insufficient and contested minute closes inside its
    window, and per source the closes present, first, last,
    endpoint move and range over the hour's 61 boundary closes.
    Source paths are labelled as source paths, never the median,
    and no firing is claimed for an hour the design refused.
    """
    by_open = dict(rows)
    attested_ends = {r["hour"]["end_s"] for r in records}
    out = []
    for end in range(manifest["month_start_s"] + 3600,
                     manifest["month_end_s"] + 1, 3600):
        if end in attested_ends:
            continue
        start = end - 3600
        sources = {}
        for name in manifest["source_labels"]:
            closes = [by_open[t][name]
                      for t in range(start - 60, end, 60)
                      if name in by_open.get(t, {})]
            sources[name] = None if not closes else {
                "closes": len(closes), "first": closes[0],
                "last": closes[-1],
                "move": closes[-1] / closes[0] - 1,
                "range": max(closes) / min(closes) - 1}
        out.append({
            "start_s": start, "end_s": end,
            "insufficient_close_s": [
                t for t in evidence["insufficient_close_s"]
                if start <= t <= end],
            "contested_close_s": [
                t for t in evidence["contested_close_s"]
                if start <= t <= end],
            "sources": sources})
    return out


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
            "discrimination": discriminate(month["records"]),
            "refused_detail": refused_hours_detail(
                rows, man, evidence, month["records"]),
            "attacks": {line: fp.attack_line(month["records"], line)
                        for line in fp.ATTACK_LINES},
        })
    records = [r for m in months for r in m["records"]]
    return {
        "selection": chosen, "months": months, "records": records,
        "combined_lines": {line: fp.classify(records, line)
                           for line in fp.LINES},
        "attacks": {line: fp.attack_line(records, line)
                    for line in fp.ATTACK_LINES},
        "discrimination": discriminate(records),
        # The unmeasured interior, as bounds only: what its 4h bars
        # still allow is the size of what the measured months do
        # not settle. The batch bound rides beside it, so what the
        # batch minutes were fetched to settle stays in the record.
        "interior_bounds_4h": fp.month_bounds(
            [m for m in chosen["calm"]
             if m["month"] in chosen["interior_owed"]]),
        "batch_bounds_4h": fp.month_bounds(
            [m for m in chosen["calm"]
             if m["month"] in chosen["interior_batch"]]),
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
          f"by rank; picked floor {chosen['floor']}, quartile "
          f"edge {chosen['edge']}, and the interior batch whose 4h "
          f"bound allows an endpoint>5% hour "
          f"{chosen['interior_batch']} (possible hours "
          f"{ {m: chosen['interior_bounds_by_month'][m]['possible']['endpoint>5%'] for m in chosen['interior_batch']} }); "
          f"interior {len(chosen['interior_owed'])} months still "
          f"owed at minutes {chosen['interior_owed']}")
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
        for h in m["refused_detail"]:
            print(f"  REFUSED hour ending {_utc(h['end_s'])} UTC: "
                  f"insufficient minutes "
                  f"{len(h['insufficient_close_s'])}, contested "
                  f"{len(h['contested_close_s'])}; no design price, "
                  f"no line scored; source paths " + "; ".join(
                      f"{name} {s['closes']} closes, endpoint move "
                      f"{_pct(s['move'])}, range {_pct(s['range'])}"
                      for name, s in h["sources"].items() if s))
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
        d = m["discrimination"]
        print(f"  discrimination endpoint>5% vs lag>2% on "
              f"{d['hours']} attested hours: both {d['both']}, "
              f"endpoint only {d['endpoint_only']}, lag only "
              f"{d['lag_only']}, neither {d['neither']}; material "
              f"{d['material_hours']}, endpoint missed "
              f"{d['endpoint_missed_material']}, lag missed "
              f"{d['lag_missed_material']} (by construction); "
              f"largest |move| {_pct(d['max_abs_move'])} = "
              f"{d['closest']['endpoint>5%']:.3f} of its line, "
              f"largest lag {_pct(d['max_lag'], 3)} = "
              f"{d['closest']['lag>2%']:.3f} of its line")
        for h in d["disagreements"]:
            print(f"    disagreeing hour ending {_utc(h['end_s'])} "
                  f"UTC: endpoint move {_pct(h['move'])}, lag "
                  f"{_pct(h['lag'], 3)}, intra-hour range "
                  f"{_pct(h['range'])}")
        for name, a in m["attacks"].items():
            best = a["best_feasible"]
            detail = "none feasible" if best is None else (
                f"best feasible {best['state']} {best['direction']} "
                f"push {_pct(best['push'], 3)} ending "
                f"{_utc(best['end_s'])}, prize "
                f"{_pct(best['prize'], 3)}")
            print(f"  attack {name}: natural "
                  f"{a['natural_firings']}/{a['hours']}, always-fires "
                  f"{a['always_fires']}, feasible induce "
                  f"{a['feasible_induce']}, suppress "
                  f"{a['feasible_suppress']}, prize >0.5% "
                  f"{a['feasible_prize_over_0.5pct']}, >1% "
                  f"{a['feasible_prize_over_1pct']}; {detail}")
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
    d = r["discrimination"]
    print(f"\nCombined discrimination: both {d['both']}, endpoint "
          f"only {d['endpoint_only']}, lag only {d['lag_only']}, "
          f"neither {d['neither']} of {d['hours']}")
    b = r["interior_bounds_4h"]
    print(f"Unmeasured interior {len(b['months'])} months, 4h "
          f"bounds only ({b['clock_hours']} clock hours, unmeasured "
          f"{b['unmeasured_hours']}): "
          + ", ".join(f"{line} at most {n}"
                      for line, n in b["possible"].items()))
    bb = r["batch_bounds_4h"]
    print(f"Batch bound the minutes were fetched to settle "
          f"({len(bb['months'])} months, {bb['clock_hours']} clock "
          f"hours): "
          + ", ".join(f"{line} at most {n}"
                      for line, n in bb["possible"].items()))
    print("Selected months are selected paths -- the batch chosen "
          "because it could fire -- not a probability and not a "
          "quartile rate; no constant was changed.")


if __name__ == "__main__":
    main()

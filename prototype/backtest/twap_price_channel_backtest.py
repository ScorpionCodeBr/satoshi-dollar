#!/usr/bin/env python3
"""The TWAP price channel, combined with execution delay, measured.

``twap_execution_stack_backtest.py`` stacked TWAP decision TIME on
roll-execution lag and named what it could not touch: the PRICE
channel -- settling at a lagged TWAP while spot has already moved --
"because the measured TWAP months executed instantly". This module
pays that debt on the minute snapshots already locked in ``data/``,
no new data: the five crash months (March 2020, May 2021,
May/June/November 2022) and the complete calm quartile (twenty
months, labels recomputed by ``calm_months_backtest.selection``, so a
refreshed 4h series cannot silently re-label these snapshots). The
two groups are never pooled into one rate: one was selected for
crashing, the other for calm, and a pool of the two is a selection
artifact wearing a denominator.

Nothing here re-implements the price or the settlement. Minute
medians, the fail-closed minimum, the density gate, the stress
window, refusals and the leg rule are imported from
``twap_backtest.py`` unchanged; the holder's coins come from the path
engine itself (``roll_execution_backtest.settle_leg`` at the attested
price, buffer waterfall and tails included), never from a copy of
its arithmetic. A refused hour has no fallback price, so a decision
that lands in a refusal really is taken at the next attestation --
the refusals are inside these numbers, not an add-on hypothesis.

What is measured, exactly, because the semantics decide what a
number may claim:

* The CET split is FIXED by the attested price. Execution delay
  after the attestation cannot change how many coins the holder
  receives; it changes what those coins are worth at the real
  instant the holder can sell them or re-anchor a successor vault
  without a top-up. So every delayed figure here is a mark at a
  real later spot of coins already fixed -- the unhedged gap
  between settlement and execution, crystallized only if the
  holder sells or rolls then. A holder who meant to hold BTC lost
  nothing to the delay itself. The decomposition is therefore
  exact and multiplicative: holder fraction at delay D equals the
  staleness fraction at the window end times the real spot move
  from the window end to the execution instant. The test suite
  checks that identity leg by leg instead of trusting this prose.
* Delays are declared hypotheses, not a distribution of anyone's
  operations: 0 (the published instant replay), 180 s and 600 s
  (the spec's stress and normal freshness bounds, imported from
  the keeper -- the longest the design itself allows between the
  window end and the signature, with execution still to come), then
  1h, 4h, 8h and 24h of successor, fee-market or operational delay.
  No delay here was calibrated to a venue, a mempool, or a clock.
* The execution price is the market median of the venues present in
  the first minute at or after the target instant -- deliberately
  NOT the oracle's fail-closed sample. A contested minute produces
  no attestation, but the venues still printed closes and a holder
  could still sell; waiting for the next consensus sample would
  charge the oracle's blindness to the market (in March 2020 that
  wait reaches hours). Whether the execution minute had a valid
  oracle sample at all is recorded per leg, and its cross-venue
  dispersion says how contested the print was. Delay 0 is
  the attestation's own window-end spot (the oracle's ``price_at``,
  interpolated only if that minute produced no sample), so delay 0
  is the earlier record's instant number, not a new one. A minute
  median close is the last trades of a minute on three venues,
  never an executable quote: no spread, depth, or size stands
  behind it.
* Legs are every attestation entry whose 7-day maturity falls
  inside the month, exiting at the first attestation that triggers
  +-30% or reaches maturity -- the existing leg rule. Overlapping
  legs are a distribution over entry instants, never independent
  trials or a probability. A leg whose delayed execution would
  fall past the snapshot's end is censored and counted, never
  settled at the last price; delays are compared on the COMMON
  denominator (legs measured at every delay) so a longer delay
  cannot look safer by dropping its last day, with the
  all-available worst printed beside it wherever the two differ.
* Staleness conditional on attesting is a selected number -- the
  refused hours were refused in the violence -- so each refused
  hour also gets a labelled diagnostic: the trapezoid TWAP of the
  market medians (the oracle's own ``twap``, no density or agreement
  gate) against the market spot at its end. That is what a fourth
  venue might have had to attest, never an attestation, and no leg
  settles at it.
* Entry staleness rides along: the vault locks 2M over the attested
  entry price, so a lagged entry moves the tail distance even
  though, inside the range, the holder's exit coins do not depend
  on the entry price at all.

Liquidity stays open, and this module says precisely how open. Every
locked manifest carries four columns -- an open time and three
closes -- which the code verifies rather than asserts: no volume, no
depth, no book, no quote, so no basis point here is a market cost
and none is invented. Two quantities bound the question without
answering it: the cross-venue dispersion of the execution minute
itself (what the three venues disagreed by at the instant, an
observable, never a slippage), and the haircut headroom -- how many
adverse basis points on top of the measured staleness would take a
leg to a 1% holder loss, negative where staleness alone already
passed it. The size that would need a book scales linearly and is
stated per $10,000 vault; what that size costs in a crash minute is
exactly what closes cannot say.

The plain one-hour window is priced beside the design's window on
the same decisions (coins at the hour TWAP against coins at the
attested, possibly stress-shortened, price). That is a price-only
counterfactual, labelled as such: a plain-window design would also
have decided at different hours, and this does not replay it.

No constant moves here. If these numbers argue for moving one, the
record carries a recommendation for the council, with the numbers.

Usage:  python3 prototype/backtest/twap_price_channel_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import bisect
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))  # repository root, for simulate
sys.path.insert(0, str(HERE.parent / "keeper"))
import calm_months_backtest as calm  # noqa: E402
import crash_months_backtest as cm  # noqa: E402
import roll_execution_backtest as rx  # noqa: E402
import stress_boundaries_backtest as sb  # noqa: E402
import threshold_policy  # noqa: E402
import twap_backtest as tb  # noqa: E402

MINT = rx.MINT
STRESS_FRESHNESS = threshold_policy.STRESS_FRESHNESS_BOUND_SECONDS  # 180
FRESHNESS = threshold_policy.FRESHNESS_BOUND_SECONDS                # 600
# Declared delay hypotheses (docstring): instant, the two published
# freshness bounds, then operational delay out to a day. Not a
# distribution, not a percentile of anything anyone did.
DELAYS_S = (0, STRESS_FRESHNESS, FRESHNESS, 3600, 4 * 3600, 8 * 3600,
            24 * 3600)
CRASH_MONTHS = ("2020-03",) + cm.MONTHS
# The only columns any locked minute snapshot may carry. A volume or
# book column appearing here is new evidence and a new module, not a
# silent upgrade of what these numbers claim.
CLOSE_ONLY_COLUMNS = ["open_time_s", "source_a_close_usdt",
                      "source_b_close_usd", "source_d_close_usd"]


def _load(label):
    """(manifest, rows, start_s, end_s) for one locked month.

    March 2020 keeps its own loader and manifest keys; every later
    month goes through the crash collector's gate, calm included.
    """
    if label == "2020-03":
        man, rows = tb.load_minutes()
        start, end = man["march_start_s"], man["april_start_s"]
    else:
        man, rows = cm.load_month(label)
        start, end = man["month_start_s"], man["month_end_s"]
    if man["columns"] != CLOSE_ONLY_COLUMNS:
        raise ValueError(f"{label} columns {man['columns']} are not "
                         f"close-only; liquidity evidence is a new "
                         f"measurement, not a silent upgrade")
    return man, rows, start, end


def _market_samples(rows):
    """(close_s, median of venues present) for every minute that
    printed at all. A market mark, never an attestation: contested
    minutes are included because the venues traded through them,
    and a two-venue minute's median is the mean of the two."""
    return [(open_s + 60, statistics.median(present.values()))
            for open_s, present in rows if present]


def _execution(samples, times, by_open, oracle_times, decision_s,
               end_spot_usd, delay_s):
    """The real spot a declared delay lands on, or a named censoring.

    Delay 0 is the attestation's window-end spot. Later, the first
    market minute at or after the target, overshoot recorded.
    ``worst_spot`` is the lowest market median in
    (decision, execution] -- adverse timing inside the delay, a mark
    at a real minute, never a settlement anyone was forced into.
    ``dispersion`` is max/min - 1 over the venues present in the
    execution minute: disagreement observed, not a cost paid.
    """
    if delay_s == 0:
        return {"target_s": decision_s, "actual_s": decision_s,
                "overshoot_s": 0, "spot": end_spot_usd,
                "worst_spot": None, "dispersion": None,
                "oracle_sample": decision_s in oracle_times}
    target = decision_s + delay_s
    i = bisect.bisect_left(times, target)
    if i >= len(samples):
        return None
    actual, spot = samples[i]
    lo = bisect.bisect_right(times, decision_s)
    inside = samples[lo:i + 1]
    present = by_open.get(actual - 60, {})
    prices = list(present.values())
    return {"target_s": target, "actual_s": actual,
            "overshoot_s": actual - target, "spot": spot,
            "worst_spot": min(p for _t, p in inside),
            "dispersion": (max(prices) / min(prices) - 1
                           if len(prices) >= 2 else None),
            "oracle_sample": actual in oracle_times,
            "venues_present": len(prices)}


def run_month(label):
    man, rows, start, end = _load(label)
    samples, evidence = tb.minute_samples(rows)
    hours = [h for h in tb.attestations(samples, start, end) if h["march"]]
    attested = [h for h in hours if h["attested"]]
    by_end = {h["end_s"]: h for h in attested}
    by_open = dict(rows)
    market = _market_samples(rows)
    times = [t for t, _ in market]
    oracle_times = {t for t, _ in samples}
    points = [(h["end_s"], h["price_cents"]) for h in attested]
    legs, censored = tb.scan_legs(points, True, end)
    for leg in legs:
        leg["month"] = label
        hour = by_end[leg["exit_s"]]
        entry_hour = by_end[leg["entry_s"]]
        entry_usd, attested_usd = leg["entry"] / 100, leg["exit"] / 100
        # Coins from the engine: holder USD at the attested price,
        # buffer waterfall and tails included, over that price.
        settled = rx.settle_leg(entry_usd, attested_usd)
        leg["holder_btc"] = settled["holder_usd"] / attested_usd
        leg["engine_shortfall_usd"] = settled["holder_shortfall_usd"]
        plain = rx.settle_leg(entry_usd, hour["hour_twap_cents"] / 100)
        leg["holder_btc_plain_window"] = (
            plain["holder_usd"] / (hour["hour_twap_cents"] / 100))
        leg["exit_stress"] = hour["stress"]
        leg["exit_window_s"] = hour["window_s"]
        leg["hour_twap_cents"] = hour["hour_twap_cents"]
        leg["end_spot_cents"] = hour["end_spot_cents"]
        leg["entry_staleness"] = (entry_hour["end_spot_cents"]
                                  / entry_hour["price_cents"])
        leg["vault_btc"] = 2 * MINT / entry_usd
        leg["executions"] = {}
        for delay in DELAYS_S:
            got = _execution(market, times, by_open, oracle_times,
                             leg["exit_s"],
                             hour["end_spot_cents"] / 100, delay)
            if got is None:
                continue
            got["holder_frac"] = leg["holder_btc"] * got["spot"] / MINT
            got["holder_frac_plain_window"] = (
                leg["holder_btc_plain_window"] * got["spot"] / MINT)
            got["worst_frac_in_delay"] = (
                None if got["worst_spot"] is None else
                leg["holder_btc"] * got["worst_spot"] / MINT)
            leg["executions"][delay] = got
    staleness = [h["end_spot_cents"] / h["price_cents"] for h in attested]
    # Diagnostic only (docstring): refused hours at market medians,
    # no gate, so attested staleness is never read as unconditional.
    refused_staleness = []
    market_by_time = dict(market)
    for h in hours:
        if h["attested"] or h["end_s"] not in market_by_time:
            continue
        window = tb._slice(market, h["start_s"], h["end_s"])
        refused_staleness.append(
            market_by_time[h["end_s"]]
            / tb.oracle.twap(window, h["start_s"], h["end_s"]))
    return {"month": label, "manifest": man, "evidence": evidence,
            "samples": samples, "market": market, "hours": hours, "attested": attested,
            "refused": [h for h in hours if not h["attested"]],
            "legs": legs, "censored_legs": censored,
            "hour_staleness": staleness,
            "refused_staleness": refused_staleness, "start_s": start, "end_s": end}


def _leg_id(leg):
    return {"month": leg["month"], "entry_s": leg["entry_s"],
            "exit_s": leg["exit_s"], "reason": leg["reason"],
            "exit_stress": leg["exit_stress"],
            "exit_ratio": leg["exit_ratio"]}


def delay_summary(legs, delay):
    """One delay over legs measured at it; None if there are none.

    ``headroom_bps_to_1pct`` is the adverse haircut, on top of the
    measured staleness, that would take the leg to exactly a 1%
    holder loss -- negative where staleness alone already passed
    it. It sizes the liquidity question; it is not a liquidity cost.
    """
    measured = [(leg, leg["executions"][delay]) for leg in legs
                if delay in leg["executions"]]
    if not measured:
        return None
    fracs = [x["holder_frac"] for _leg, x in measured]
    worst_leg, worst = min(measured, key=lambda pair: pair[1]["holder_frac"])
    out = {
        "delay_s": delay, "legs": len(measured),
        "censored": len(legs) - len(measured),
        "trigger_legs": sum(leg["reason"] == "trigger"
                            for leg, _x in measured),
        "worst_frac": worst["holder_frac"], "worst_leg": _leg_id(worst_leg),
        "worst_spot": worst["spot"], "worst_actual_s": worst["actual_s"],
        "worst_overshoot_s": worst["overshoot_s"],
        # Exact decomposition of the worst leg: staleness already
        # present at the window end, times the real spot move after
        # it. Coins never move; only the mark does.
        "worst_staleness_frac": worst_leg["executions"][0]["holder_frac"],
        "worst_post_move": (worst["spot"]
                            / worst_leg["executions"][0]["spot"]),
        "best_frac": max(fracs),
        "median_frac": sb.nearest_rank(fracs, 0.50),
        "p05_frac": sb.nearest_rank(fracs, 0.05),
        "below_1": sum(f < 1 for f in fracs),
        "below_099": sum(f < 0.99 for f in fracs),
        "below_095": sum(f < 0.95 for f in fracs),
        "below_090": sum(f < 0.90 for f in fracs),
        "max_overshoot_s": max(x["overshoot_s"] for _l, x in measured),
        "executions_without_oracle_sample": sum(
            not x["oracle_sample"] for _l, x in measured),
        "median_headroom_bps_to_1pct": sb.nearest_rank(
            [(1 - 0.99 / f) * 10_000 for f in fracs], 0.50),
        "worst_headroom_bps_to_1pct": (1 - 0.99 / worst["holder_frac"])
        * 10_000,
    }
    for reason in ("trigger", "maturity"):
        rows = [(leg, x) for leg, x in measured
                if leg["reason"] == reason]
        out[f"worst_{reason}_frac"] = (
            min(x["holder_frac"] for _l, x in rows) if rows else None)
        out[f"{reason}_count"] = len(rows)
    inside = [x["worst_frac_in_delay"] for _l, x in measured
              if x["worst_frac_in_delay"] is not None]
    out["worst_frac_in_delay"] = min(inside) if inside else None
    disp = [x["dispersion"] for _l, x in measured
            if x["dispersion"] is not None]
    out["dispersion_median"] = sb.nearest_rank(disp, 0.50) if disp else None
    out["dispersion_p95"] = sb.nearest_rank(disp, 0.95) if disp else None
    out["dispersion_max"] = max(disp) if disp else None
    return out


def group_summary(months):
    """A selected group whole: hours, legs, delays, common first."""
    legs = [leg for m in months for leg in m["legs"]]
    common = [leg for leg in legs
              if len(leg["executions"]) == len(DELAYS_S)]
    staleness = [s for m in months for s in m["hour_staleness"]]
    refused = [s for m in months for s in m["refused_staleness"]]
    stress_exits = [leg for leg in legs if leg["exit_stress"]]
    return {
        "months": [m["month"] for m in months],
        "clock_hours": sum(len(m["hours"]) for m in months),
        "attested_hours": sum(len(m["attested"]) for m in months),
        "refused_hours": sum(len(m["refused"]) for m in months),
        "stress_hours": sum(h["stress"] for m in months
                            for h in m["attested"]),
        "hour_staleness_min": min(staleness),
        "hour_staleness_p01": sb.nearest_rank(staleness, 0.01),
        "hour_staleness_median": sb.nearest_rank(staleness, 0.50),
        "hour_staleness_max": max(staleness),
        "hours_abs_staleness_over_1pct": sum(abs(s - 1) > 0.01
                                            for s in staleness),
        "hours_abs_staleness_over_5pct": sum(abs(s - 1) > 0.05
                                            for s in staleness),
        "refused_staleness_min": min(refused) if refused else None,
        "refused_staleness_max": max(refused) if refused else None,
        "refused_staleness_measured": len(refused),
        "legs": len(legs), "common_legs": len(common),
        "trigger_legs": sum(leg["reason"] == "trigger" for leg in legs),
        "engine_shortfall_legs": sum(leg["engine_shortfall_usd"] > 0
                                     for leg in legs),
        "worst_attested_exit_ratio": min(leg["exit_ratio"] for leg in legs),
        "entry_staleness_min": min(leg["entry_staleness"] for leg in legs),
        "entry_staleness_max": max(leg["entry_staleness"] for leg in legs),
        "stress_exits": len(stress_exits),
        "stress_exit_detail": [
            {**_leg_id(leg),
             "attested_cents": leg["exit"],
             "hour_twap_cents": leg["hour_twap_cents"],
             "end_spot_cents": leg["end_spot_cents"],
             "frac_0": leg["executions"][0]["holder_frac"],
             "frac_0_plain": leg["executions"][0]
             ["holder_frac_plain_window"]}
            for leg in stress_exits],
        "common": {d: delay_summary(common, d) for d in DELAYS_S},
        "available": {d: delay_summary(legs, d) for d in DELAYS_S},
        "all_legs": legs, "common_leg_list": common,
    }


def run_all():
    started = time.perf_counter()
    calm_labels = tuple(m["month"] for m in calm.selection()["calm"])
    selected = time.perf_counter()
    groups = {}
    for name, labels in (("crash", CRASH_MONTHS), ("calm", calm_labels)):
        months = [run_month(label) for label in labels]
        groups[name] = {"month_results": months,
                        "summary": group_summary(months)}
    return {"groups": groups, "calm_labels": calm_labels,
            "selection_seconds": selected - started,
            "total_seconds": time.perf_counter() - started}


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _delay_name(delay):
    return {0: "instant", 180: "180s (stress freshness)",
            600: "600s (normal freshness)", 3600: "1h", 14400: "4h",
            28800: "8h", 86400: "24h"}[delay]


def main():
    r = run_all()
    print("== TWAP price channel + execution delay: locked minute "
          "snapshots, no new data ==")
    print("Coins are fixed by the attested price (engine settlement, "
          "buffer and tails included); a delay marks those coins at "
          "the market median of the first minute at or after the target (contested minutes included: the venues traded through them). "
          "Crash and calm groups are selected and never pooled.")
    for name, group in r["groups"].items():
        s = group["summary"]
        print(f"\n-- {name}: {len(s['months'])} months {s['months']} --")
        print(f"hours {s['clock_hours']}: attested {s['attested_hours']}, "
              f"refused {s['refused_hours']}, stress {s['stress_hours']}; "
              f"window-end staleness spot/attested min "
              f"{s['hour_staleness_min']:.4f}, p01 "
              f"{s['hour_staleness_p01']:.4f}, median "
              f"{s['hour_staleness_median']:.4f}, max "
              f"{s['hour_staleness_max']:.4f}; |staleness| over 1% in "
              f"{s['hours_abs_staleness_over_1pct']} attested hours, over "
              f"5% in {s['hours_abs_staleness_over_5pct']}; refused-hour "
              f"market diagnostic ({s['refused_staleness_measured']} hours, "
              f"no gate, never an attestation) "
              f"{round(s['refused_staleness_min'], 4) if s['refused_staleness_min'] else None}.."
              f"{round(s['refused_staleness_max'], 4) if s['refused_staleness_max'] else None}")
        print(f"legs {s['legs']} ({s['trigger_legs']} trigger, "
              f"{s['common_legs']} measured at every delay), engine "
              f"shortfall at the attested price in "
              f"{s['engine_shortfall_legs']}, worst attested exit ratio "
              f"{s['worst_attested_exit_ratio']:.4f}x, entry staleness "
              f"{s['entry_staleness_min']:.4f}.."
              f"{s['entry_staleness_max']:.4f}, stress-window exits "
              f"{s['stress_exits']}")
        for delay in DELAYS_S:
            d, a = s["common"][delay], s["available"][delay]
            w = d["worst_leg"]
            print(f"  {_delay_name(delay)}: worst holder frac "
                  f"{d['worst_frac']:.4f} ({w['month']} {w['reason']}"
                  f"{', stress window' if w['exit_stress'] else ''}, entry "
                  f"{_utc(w['entry_s'])}, decision {_utc(w['exit_s'])}, "
                  f"execution {_utc(d['worst_actual_s'])} UTC, attested "
                  f"ratio {w['exit_ratio']:.4f}x; staleness at the window "
                  f"end {d['worst_staleness_frac']:.4f} x real move after "
                  f"it {d['worst_post_move']:.4f}); median "
                  f"{d['median_frac']:.4f}, p05 {d['p05_frac']:.4f}, best "
                  f"{d['best_frac']:.4f}; below 1/0.99/0.95/0.90: "
                  f"{d['below_1']}/{d['below_099']}/{d['below_095']}/"
                  f"{d['below_090']} of {d['legs']}; worst trigger "
                  f"{d['worst_trigger_frac'] if d['worst_trigger_frac'] is None else round(d['worst_trigger_frac'], 4)}, "
                  f"worst maturity {round(d['worst_maturity_frac'], 4)}; "
                  f"max overshoot {d['max_overshoot_s']}s, "
                  f"{d['executions_without_oracle_sample']} execution "
                  f"minutes with no oracle sample; median headroom "
                  f"to a 1% loss {d['median_headroom_bps_to_1pct']:.0f} bps, "
                  f"worst {d['worst_headroom_bps_to_1pct']:.0f} bps"
                  + ("" if d["worst_frac_in_delay"] is None else
                     f"; worst minute inside the delay "
                     f"{d['worst_frac_in_delay']:.4f}")
                  + ("" if d["dispersion_max"] is None else
                     f"; execution-minute venue dispersion median "
                     f"{d['dispersion_median'] * 10_000:.0f} bps, p95 "
                     f"{d['dispersion_p95'] * 10_000:.0f}, max "
                     f"{d['dispersion_max'] * 10_000:.0f}"))
            if a["worst_frac"] != d["worst_frac"] or a["legs"] != d["legs"]:
                print(f"      all-available ({a['legs']} legs, "
                      f"{a['censored']} censored past the snapshot): worst "
                      f"{a['worst_frac']:.4f} ({a['worst_leg']['month']} "
                      f"{a['worst_leg']['reason']}, decision "
                      f"{_utc(a['worst_leg']['exit_s'])} UTC)")
        for leg in s["stress_exit_detail"]:
            print(f"  stress exit {leg['month']} decision "
                  f"{_utc(leg['exit_s'])} UTC: attested "
                  f"{leg['attested_cents'] / 100:.2f}, plain hour TWAP "
                  f"{leg['hour_twap_cents'] / 100:.2f}, end spot "
                  f"{leg['end_spot_cents'] / 100:.2f}; holder frac instant "
                  f"{leg['frac_0']:.4f} against {leg['frac_0_plain']:.4f} "
                  f"at the plain window (same decision, price only)")
    print(f"\nTiming (this machine, under whatever load it carried): "
          f"selection {r['selection_seconds']:.3f}s, whole replay "
          f"{r['total_seconds']:.3f}s for 25 locked months.")
    print("\nLimits, attached to every number: three venues of the "
          "design's four, candle closes, hourly clock attestations "
          "(v3 checks every ten minutes, so a real decision can fall "
          "inside the hour this replay waits out); delays are declared "
          "hypotheses, never a distribution of successor, fee-market "
          "or operational behaviour; a delayed mark is crystallized "
          "only by selling or rolling then; every snapshot is "
          "close-only -- no volume, depth, book or quote -- so "
          "liquidity cost, spread and market impact remain unmeasured "
          "and open, sized here only as dispersion observed and "
          "haircut headroom; no CET quantization, L1 fees, or cleared "
          "stability rate; overlapping legs in selected past months, "
          "never a probability.")


if __name__ == "__main__":
    main()

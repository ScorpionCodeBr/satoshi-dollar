#!/usr/bin/env python3
"""Crash-minute execution bounded by real volume, and the lag size makes.

Two residues were left named by earlier rounds: what a crash minute
costs to execute in (``liquidity_book_backtest.py`` measured one calm
2026 book and said, correctly, that it must never be quoted as a
crash cost), and roll-execution lag. Fixed declared delays after an
attestation already exist (``twap_price_channel_backtest.py``, all 25
locked minute months: coins fixed by the attested price, marked at a
real later print). What did not exist is the lag an order makes for
itself: a print is not a fill, and an exit of any size takes as many
real minutes as the market's real traded volume allows. This module
measures that endogenous lag on the only real volume this repository
holds -- source E, March 2020, one-minute closes and traded BTC
volume, provenance-gated by its manifest (public endpoint, collected
2026-12-19, no account, no key) -- and proves, rather than asserts,
why the crash book itself stays unmeasured. No new data was collected.

What is a bound here, exactly, and what is not:

* A participation schedule. From a stated start instant, an order of
  a stated number of coins (coins are what a settlement fixes; a
  dollar notional is turned into coins once, at the arrival close)
  trades at most a stated fraction ``p`` of each later minute's real
  traded BTC volume -- volume that traded without this order -- as
  fast as that cap allows. Greedy-maximal is the fastest schedule
  respecting the cap minute by minute, so its completion time is a
  LOWER bound on the clock any cap-respecting schedule needed on that
  venue, in hindsight: it knows each minute's volume as the minute
  ends, which no live scheduler does, and it assumes the order's own
  presence changes neither volume nor price. ``p = 1`` is the
  absolute volume bound (the order equal to everything that traded),
  printed as a bound nobody could have had, never as a plan.
  10% and 25% are declared hypotheses, not calibrations to anyone's
  desk. Missing and zero-volume minutes contribute nothing and the
  clock still runs; an order the snapshot ends before filling is
  censored and counted, never filled at the last price.
* The price a schedule is marked at is each minute's CLOSE, because
  closes are what the snapshot holds. The minute's traded average is
  not in the data, so the schedule price is close-marked, not a
  VWAP anyone received. Its distance from arrival is the DRIFT
  component of execution cost -- the market moving while size takes
  time -- measured. Spread, market impact and fees are not in it:
  under the standard assumption that impact is adverse, total cost
  is drift plus something unmeasured and non-negative in the adverse
  direction, and this module never calls drift slippage, volume
  depth, or a calm book a crash cost. (The same qualifier corrects a
  loose sentence in the liquidity record: its dollar volumes are
  close times BTC volume, close-marked, not dollars that traded.)
* The crash book is not identifiable from closes and volume, and
  ``same_observables_different_books`` is the constructive proof:
  two books, both consistent with the same minute close and the same
  traded volume, whose cost to sell the same coins differs by about
  half the price. No arithmetic on this snapshot can prefer one, so
  historical depth and impact stay an honest limit -- obtainable
  only from historical book or trade-level data no public endpoint
  this project has used serves, and none was invented.

The roll, precisely. An on-chain roll sells no collateral, so its
lag is time (the fixed delays already measured, reprinted here for
March 2020 as the reference column, credited to that module). The
market trades a roll causes are the holder's exit to dollars and a
delta-hedged hedge provider's rebalance, and those get schedules:
the real March 2020 legs of ``twap_price_channel_backtest`` (same
oracle, refusals inside, holder coins from the path engine), exiting
on source E from the attestation instant or an hour later, at 1, 10,
100 and 1,000 correlated vaults of the same timing -- a stated
hypothesis about correlation, not a flow distribution. Executing on
E includes E's basis against the attesting median; E is the volume
venue, not adopted, and no other venue's volume exists here, so a
multi-venue exit would be faster by an amount this data cannot say.
The hedge delta is priced only inside the range (0.5x to 2.0x), where
its formula is true; tail legs are counted out loud.

Generic starts, declared: every minute of the crash window
2020-03-12T00:00Z to 2020-03-14T00:00Z (the violence the earlier
records located), against the rest of March starts before
2020-03-25T00:00Z, so every contrast start keeps at least seven days
of snapshot to fill in. Overlapping starts and legs are distributions
over timing in one crash month on one venue, never independent trials
or a probability. No constant, source set or accrual rule changes.

Usage:  python3 prototype/backtest/crash_execution_lag_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import bisect
import math
import sys
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import liquidity_book_backtest as lb  # noqa: E402
import stress_boundaries_backtest as sb  # noqa: E402
import twap_price_channel_backtest as pc  # noqa: E402

MINT = lb.MINT
NOTIONALS = lb.NOTIONALS
# Declared participation hypotheses (docstring): two desks and the
# absolute volume bound. None calibrated to anyone.
PARTICIPATIONS = (0.10, 0.25, 1.0)
VAULT_SCALES = (1, 10, 100, 1_000)
START_DELAYS_S = (0, 3600)          # attestation instant, an hour later
CRASH_START_S = 1_583_971_200       # 2020-03-12T00:00Z
CRASH_END_S = 1_584_144_000         # 2020-03-14T00:00Z
CONTRAST_END_S = 1_585_094_400      # 2020-03-25T00:00Z: 7 days of runway
# Hostile-input ceiling, declared: the locked grid is 44,701 minutes,
# so this leaves real snapshots room while a pathological grid is
# refused before any prefix sum. No ceiling would not be "fast", it
# would be unbounded.
MAX_MINUTES = 200_000


def build_grid(bars, first_open_s, last_open_s, step_s=60):
    """Prefix sums over the whole minute grid, holes kept as holes.

    One linear pass; every schedule after it is a binary search, so
    tens of thousands of starts cost logarithms, not rescans. A
    missing minute has no close and zero volume -- it still occupies
    its minute of clock.
    """
    if step_s != 60 or last_open_s < first_open_s \
            or (last_open_s - first_open_s) % step_s:
        raise ValueError("grid is not whole minutes")
    count = (last_open_s - first_open_s) // step_s + 1
    if count > MAX_MINUTES:
        raise ValueError(f"{count} minutes, over the declared "
                         f"{MAX_MINUTES} ceiling")
    closes, volumes = [None] * count, [0.0] * count
    for open_s, (close, volume) in bars.items():
        i, rest = divmod(open_s - first_open_s, step_s)
        if rest or not 0 <= i < count:
            raise ValueError(f"bar at {open_s} is off the grid")
        if not (math.isfinite(close) and close > 0
                and math.isfinite(volume) and volume >= 0):
            raise ValueError(f"bar at {open_s} is not a positive close "
                             f"with a real volume")
        closes[i], volumes[i] = close, volume
    cum_vol, cum_vol_close, cum_vol_index = [0.0], [0.0], [0.0]
    for i, (close, volume) in enumerate(zip(closes, volumes, strict=True)):
        cum_vol.append(cum_vol[-1] + volume)
        cum_vol_close.append(cum_vol_close[-1]
                             + (volume * close if close else 0.0))
        cum_vol_index.append(cum_vol_index[-1] + volume * i)
    return {"first_open_s": first_open_s, "closes": closes,
            "volumes": volumes, "cum_vol": cum_vol,
            "cum_vol_close": cum_vol_close,
            "cum_vol_index": cum_vol_index}


def schedule(grid, start_s, coins, participation):
    """Fastest cap-respecting schedule from ``start_s`` (docstring).

    Tradable minutes open at or after the start: the minute that
    priced arrival is already over, and none of its volume is
    claimed. Returns completion and volume-weighted mean lag in
    minutes (a minute's trades marked at its close, so the first
    tradable minute completes at lag 1), the close-marked average
    price, or a named censoring with the fraction that did fill.
    """
    if isinstance(coins, bool) or not isinstance(coins, (int, float)) \
            or not math.isfinite(coins) or coins <= 0:
        raise ValueError(f"coins must be positive and finite, not {coins!r}")
    if isinstance(participation, bool) \
            or not isinstance(participation, (int, float)) \
            or not 0 < participation <= 1:
        raise ValueError(f"participation must be in (0, 1], not "
                         f"{participation!r}: over everything that "
                         f"traded is not a bound, it is a fiction")
    i, rest = divmod(start_s - grid["first_open_s"], 60)
    count = len(grid["closes"])
    if rest or not 0 <= i <= count:
        raise ValueError(f"start {start_s} is not a minute boundary "
                         f"of this grid")
    cum = grid["cum_vol"]
    target = cum[i] + coins / participation
    if target > cum[count]:
        filled = participation * (cum[count] - cum[i])
        return {"filled": False, "filled_coins": filled,
                "filled_frac": filled / coins,
                "completion_min": None, "mean_lag_min": None,
                "avg_price": None}
    j = bisect.bisect_left(cum, target, i + 1, count + 1)
    last = j - 1
    before = participation * (cum[last] - cum[i])   # coins before `last`
    rest_coins = coins - before
    proceeds = (participation
                * (grid["cum_vol_close"][last] - grid["cum_vol_close"][i])
                + rest_coins * grid["closes"][last])
    weighted = (participation
                * (grid["cum_vol_index"][last] - grid["cum_vol_index"][i])
                + rest_coins * last)
    return {"filled": True, "filled_coins": coins, "filled_frac": 1.0,
            "completion_min": last - i + 1,
            "mean_lag_min": weighted / coins - i + 1,
            "avg_price": proceeds / coins,
            "last_open_s": grid["first_open_s"] + last * 60}


def _summary(rows):
    """Filled schedules summarised; censored ones counted, never mixed
    into a time or a price they never reached."""
    done = [r for r in rows if r["filled"]]
    out = {"starts": len(rows), "filled": len(done),
           "censored": len(rows) - len(done)}
    if not done:
        return out
    times = [r["completion_min"] for r in done]
    adverse = [r["adverse_drift_bps"] for r in done]
    worst = max(done, key=lambda r: r["adverse_drift_bps"])
    slowest = max(done, key=lambda r: r["completion_min"])
    out.update({
        "completion_median_min": sb.nearest_rank(times, 0.50),
        "completion_p90_min": sb.nearest_rank(times, 0.90),
        "completion_p99_min": sb.nearest_rank(times, 0.99),
        "completion_max_min": max(times),
        "mean_lag_median_min": sb.nearest_rank(
            [r["mean_lag_min"] for r in done], 0.50),
        "filled_within_60": sum(t <= 60 for t in times),
        "filled_within_240": sum(t <= 240 for t in times),
        "filled_within_1440": sum(t <= 1440 for t in times),
        "adverse_drift_bps_median": sb.nearest_rank(adverse, 0.50),
        "adverse_drift_bps_p95": sb.nearest_rank(adverse, 0.95),
        "adverse_drift_bps_max": max(adverse),
        "adverse_drift_bps_min": min(adverse),
        "worst_start_s": worst["start_s"],
        "slowest_start_s": slowest["start_s"],
    })
    return out


def generic_starts(grid, march_start_s):
    """Every declared start minute, stated sizes, sell direction.

    Arrival is source E's close of the minute ending at the start; a
    start whose arrival minute is missing is skipped and counted,
    never priced from a neighbour. Adverse drift for a sell is
    arrival minus the close-marked schedule average, in basis points
    of arrival: positive is the market falling away while size took
    time, negative is it rising into the seller -- both kept.
    """
    windows = {"crash": [], "rest_of_march": []}
    skipped = {"crash": 0, "rest_of_march": 0}
    for start in range(march_start_s, CONTRAST_END_S, 60):
        name = ("crash" if CRASH_START_S <= start < CRASH_END_S
                else "rest_of_march")
        if start >= CONTRAST_END_S:
            continue
        i = (start - grid["first_open_s"]) // 60
        arrival = grid["closes"][i - 1] if i else None
        if arrival is None:
            skipped[name] += 1
            continue
        windows[name].append((start, arrival))
    # The crash window runs to 03-14, inside the contrast runway, so
    # one pass over starts before 03-25 covers both, disjointly.
    out = {}
    for name, starts in windows.items():
        out[name] = {"skipped_no_arrival": skipped[name], "cells": {}}
        for notional in NOTIONALS:
            for p in PARTICIPATIONS:
                rows = []
                for start, arrival in starts:
                    row = schedule(grid, start, notional / arrival, p)
                    row["start_s"] = start
                    if row["filled"]:
                        row["adverse_drift_bps"] = (
                            1 - row["avg_price"] / arrival) * 10_000
                    rows.append(row)
                out[name]["cells"][(notional, p)] = _summary(rows)
    return out


def leg_schedules(grid, legs):
    """The real March legs: holder exit and hedge delta, sized.

    Holder coins are the engine's, fixed by the attested price; scale
    multiplies the order, never the per-vault fraction's numerator.
    The reference price is the attestation's window-end oracle spot,
    so drift here includes source E's basis against the median --
    that is what executing on the volume venue means, said once and
    kept attached. Hedge delta only inside the range.
    """
    exits, deltas, basis = {}, {}, []
    for leg in legs:
        i = (leg["exit_s"] - grid["first_open_s"]) // 60
        arrival_e = grid["closes"][i - 1] if 0 < i <= len(grid["closes"]) \
            else None
        if arrival_e is not None:
            basis.append(abs(arrival_e / (leg["end_spot_cents"] / 100) - 1)
                         * 10_000)
    for delay in START_DELAYS_S:
        for scale in VAULT_SCALES:
            for p in PARTICIPATIONS:
                rows, trigger_rows = [], []
                for leg in legs:
                    start = leg["exit_s"] + delay
                    row = schedule(grid, start,
                                   leg["holder_btc"] * scale, p) \
                        if start <= grid["first_open_s"] \
                        + len(grid["closes"]) * 60 else \
                        {"filled": False, "filled_frac": 0.0,
                         "completion_min": None, "mean_lag_min": None,
                         "avg_price": None}
                    row["start_s"] = leg["exit_s"]
                    if row["filled"]:
                        spot = leg["end_spot_cents"] / 100
                        row["adverse_drift_bps"] = (
                            1 - row["avg_price"] / spot) * 10_000
                        row["holder_frac"] = (leg["holder_btc"]
                                              * row["avg_price"] / MINT)
                        row["instant_frac"] = leg["executions"][0][
                            "holder_frac"]
                    rows.append(row)
                    if leg["reason"] == "trigger":
                        trigger_rows.append(row)
                cell = _summary(rows)
                done = [r for r in rows if r["filled"]]
                if done:
                    cell["holder_frac_median"] = sb.nearest_rank(
                        [r["holder_frac"] for r in done], 0.50)
                    cell["holder_frac_worst"] = min(
                        r["holder_frac"] for r in done)
                    cell["holder_frac_worst_instant"] = min(
                        done, key=lambda r: r["holder_frac"]
                    )["instant_frac"]
                    cell["below_099"] = sum(r["holder_frac"] < 0.99
                                            for r in done)
                    cell["below_095"] = sum(r["holder_frac"] < 0.95
                                            for r in done)
                cell["trigger"] = _summary(trigger_rows)
                tdone = [r for r in trigger_rows if r["filled"]]
                if tdone:
                    cell["trigger"]["holder_frac_worst"] = min(
                        r["holder_frac"] for r in tdone)
                exits[(delay, scale, p)] = cell
    inside = [leg for leg in legs if 0.5 <= leg["exit_ratio"] <= 2.0]
    for scale in (1, 100):
        for p in PARTICIPATIONS:
            rows = []
            for leg in inside:
                entry, attested = leg["entry"] / 100, leg["exit"] / 100
                delta = abs(2 * MINT / entry - 2 * MINT / attested)
                if delta == 0:
                    continue
                # Price fell: the hedged provider must short more --
                # a sell. Price rose: buy back. Adverse flips with it.
                selling = attested < entry
                row = schedule(grid, leg["exit_s"], delta * scale, p)
                row["start_s"] = leg["exit_s"]
                if row["filled"]:
                    spot = leg["end_spot_cents"] / 100
                    move = (row["avg_price"] / spot - 1) * 10_000
                    row["adverse_drift_bps"] = -move if selling else move
                rows.append(row)
            deltas[(scale, p)] = _summary(rows)
    return {"exits": exits, "hedge_delta": deltas,
            "legs": len(legs), "legs_inside_range": len(inside),
            "legs_tail_unpriced": len(legs) - len(inside),
            "trigger_legs": sum(leg["reason"] == "trigger" for leg in legs),
            "distinct_exits": len({leg["exit_s"] for leg in legs}),
            "distinct_trigger_exits": len({leg["exit_s"] for leg in legs
                                           if leg["reason"] == "trigger"}),
            "e_basis_at_exit_bps": {
                "measured": len(basis),
                "missing_arrival_minute": len(legs) - len(basis),
                "median_abs": sb.nearest_rank(basis, 0.50),
                "max_abs": max(basis) if basis else None}}


def same_observables_different_books():
    """Why no crash book is claimed: a constructive non-identification.

    One minute observable -- close 5,000, 100 BTC traded -- and two
    books both consistent with it (the volume traded earlier in the
    minute at prices the snapshot does not hold; the last trade
    printed the close). Selling the same 10 BTC costs nothing against
    the close on one and about half the price on the other, walked by
    the liquidity module's own exact walk. Closes and volume cannot
    prefer either, at any size, in any minute. That is the limit,
    proved at the size of an example, not a mood.
    """
    def book(bids):
        return lb.validate_book("X", {"bids": bids,
                                      "asks": [["5001", "1000"]],
                                      "request_cap_levels": None,
                                      "quote": "USD"})
    deep = book([["5000", "1000"]])
    hollow = book([["5000", "0.001"], ["2500", "1000"]])
    coins = Decimal(10)
    out = {"close": 5000, "traded_btc": 100, "sell_btc": 10}
    for name, got in (("deep", deep), ("hollow", hollow)):
        filled = lb.walk(got["bids"], coins)
        out[name] = {"vwap": filled["vwap"],
                     "cost_bps_vs_close": (1 - filled["vwap"] / 5000)
                     * 10_000}
    return out


def run_all(data_dir=lb.DATA):
    started = time.monotonic()
    e_man, bars = lb.load_source_e(data_dir)
    grid = build_grid(bars, e_man["first_open_s"], e_man["last_open_s"],
                      e_man["step_s"])
    loaded = time.monotonic()
    generic = generic_starts(grid, e_man["march_start_s"])
    generic_seconds = time.monotonic() - loaded
    month = pc.run_month("2020-03")
    legs = leg_schedules(grid, month["legs"])
    fixed = {delay: pc.delay_summary(month["legs"], delay)
             for delay in pc.DELAYS_S}
    return {"e_manifest": e_man, "grid": grid, "generic": generic,
            "legs": legs, "month_legs": month["legs"], "fixed_lags": fixed,
            "non_identification": same_observables_different_books(),
            "load_seconds": loaded - started,
            "generic_seconds": generic_seconds,
            "total_seconds": time.monotonic() - started}


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def _cell(c):
    if not c["filled"]:
        return f"starts {c['starts']}, none filled"
    return (f"filled {c['filled']}/{c['starts']} "
            f"(censored {c['censored']}), completion min median "
            f"{c['completion_median_min']}, p90 {c['completion_p90_min']}, "
            f"p99 {c['completion_p99_min']}, max {c['completion_max_min']}; "
            f"within 1h {c['filled_within_60']}, 4h {c['filled_within_240']}, "
            f"24h {c['filled_within_1440']}; adverse drift bps median "
            f"{c['adverse_drift_bps_median']:.1f}, p95 "
            f"{c['adverse_drift_bps_p95']:.1f}, worst "
            f"{c['adverse_drift_bps_max']:.1f} (start "
            f"{_utc(c['worst_start_s'])} UTC), best "
            f"{c['adverse_drift_bps_min']:.1f}")


def main():
    r = run_all()
    print("== Crash execution bounded by real volume, and the lag size "
          "makes: source E, March 2020 ==")
    print("Participation schedules on real traded BTC volume, "
          "close-marked: completion is a hindsight lower bound at the "
          "cap, drift is the measured component of cost, and spread, "
          "impact and fees are unmeasured on top. Drift is never "
          "slippage; volume is never depth.")
    for name in ("crash", "rest_of_march"):
        g = r["generic"][name]
        print(f"\n-- Generic sells, {name} starts (skipped, no arrival "
              f"minute: {g['skipped_no_arrival']}) --")
        for notional in NOTIONALS:
            for p in PARTICIPATIONS:
                print(f"${notional:,} at {p:.0%}: "
                      f"{_cell(g['cells'][(notional, p)])}")
    print("\n-- Fixed declared lags after attestation, March 2020 legs "
          "(twap_price_channel_backtest, the reference column) --")
    for delay, s in r["fixed_lags"].items():
        if s:
            print(f"delay {delay:6d}s: legs {s['legs']}, holder fraction "
                  f"median {s['median_frac']:.4f}, worst "
                  f"{s['worst_frac']:.4f}, below 0.99 {s['below_099']}, "
                  f"below 0.95 {s['below_095']}")
    legs = r["legs"]
    print(f"\n-- The same legs exiting at size on source E "
          f"({legs['legs']} legs at {legs['distinct_exits']} distinct "
          f"exits, {legs['trigger_legs']} trigger legs at "
          f"{legs['distinct_trigger_exits']} -- dependence, not trials; "
          f"E basis "
          f"at exit median {legs['e_basis_at_exit_bps']['median_abs']:.1f} "
          f"bps, max {legs['e_basis_at_exit_bps']['max_abs']:.1f}, arrival "
          f"minute missing in "
          f"{legs['e_basis_at_exit_bps']['missing_arrival_minute']}) --")
    for delay in START_DELAYS_S:
        for scale in VAULT_SCALES:
            for p in PARTICIPATIONS:
                if delay and p != 0.10:
                    continue
                c = legs["exits"][(delay, scale, p)]
                extra = (f"; holder fraction median "
                         f"{c['holder_frac_median']:.4f}, worst "
                         f"{c['holder_frac_worst']:.4f} (that leg instant "
                         f"{c['holder_frac_worst_instant']:.4f}), below 0.99 "
                         f"{c['below_099']}, below 0.95 {c['below_095']}; "
                         f"trigger legs: {_cell(c['trigger'])}"
                         if c["filled"] else "")
                print(f"start +{delay}s, {scale} vault(s) at {p:.0%}: "
                      f"{_cell(c)}{extra}")
    print(f"\n-- Hedge-provider delta rebalance ({legs['legs_inside_range']} "
          f"legs inside the range, {legs['legs_tail_unpriced']} tail "
          f"unpriced) --")
    for (scale, p), c in sorted(legs["hedge_delta"].items()):
        print(f"{scale} vault(s) at {p:.0%}: {_cell(c)}")
    n = r["non_identification"]
    print(f"\nNon-identification, constructive: close {n['close']}, "
          f"{n['traded_btc']} BTC traded, sell {n['sell_btc']} BTC -- deep "
          f"book {n['deep']['cost_bps_vs_close']} bps against the close, "
          f"hollow book {n['hollow']['cost_bps_vs_close']:.1f} bps. The "
          f"snapshot cannot prefer either; crash depth and impact stay "
          f"unmeasured, by proof at the size of an example.")
    print(f"\nTiming (shared, contended CPU): gated load and grid "
          f"{r['load_seconds']:.3f}s, all generic starts "
          f"{r['generic_seconds']:.3f}s, whole run "
          f"{r['total_seconds']:.3f}s. One venue, one crash month, "
          f"closes and BTC volume; no constant, source set or accrual "
          f"rule changed; nothing deployed, no real funds.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Roll-execution lag and slippage sensitivity on the pinned series.

The close-only replay (historical_backtest.py) rolls instantly and
cooperatively at the close that decided the roll, and names what it
owes: "roll-execution lag, slippage and liquidity". This module pays
the first two as labelled sensitivity on the SAME pinned series
(data/PROVENANCE.json, closes; data/PROVENANCE_OHLC.json for what the
bars of a delay printed inside) and leaves liquidity open, because
the snapshot is closes and bar extremes -- no volume, no depth, no
book -- so no number here is, or can be dressed up as, measured
liquidity. No new data was collected for this module.

What is modelled, exactly, because "slippage" is three different
channels and conflating them manufactures either comfort or panic:

1. Lag (measured prices, assumed delay). A leg's decision is the
   engine's own: the first 4h close where the 30% trigger is hit or
   7 days have passed. Execution then happens a fixed number of
   4h bars AFTER that close, the old leg riding the market in
   between, no new decision taken during the delay, and the next
   leg anchored at the execution close. Exact-lag execution is
   non-monotonic -- a fixed delay can land on a recovery -- so every
   lag is also read as a window: the worst close from the decision
   close through the execution close, and the worst intra-bar low
   of the delay bars (a mark on one venue, never a settlement).
2. Adverse roll-price deviation (hypothesis, in basis points). The
   effective settlement price is the execution close haircut by a
   declared number of bps. This is the quote/basis channel: a
   cooperative roll struck below the observed close, or a basis
   between the attested price and the price anyone could actually
   transact at. It is deliberately harsh -- it revalues the whole
   2x collateral, so the hedge provider (HP) pays roughly twice the
   bps on notional every roll -- and it is NOT a market-impact
   measurement: no bps value in the grid was calibrated to any
   venue, size, or book, a party who can refuse a quote is not
   forced to pay it, and the chain rows charge it adversely on
   EVERY roll -- a systematic upper bound, not a random error that
   would partly cancel. Its honest use is the breaking point: how many
   adverse bps the worst historical leg tolerates before the holder
   is short a dollar.
3. HP hedge-rebalance slippage (hypothesis, in basis points of the
   traded delta). An on-chain roll sells no collateral; what a
   delta-hedged HP actually trades at a roll is the change in his
   delta, 2*M/p0 to 2*M/p_execution, worth 2*M*|1 - r| dollars at
   the execution close inside the range. Charging bps on that, not
   on the collateral, is the external-execution channel. It cannot
   short the holder directly -- it is HP cost -- and it excludes
   funding, fees, margin, and the initial hedge and final unwind.
   A holder's own exit to dollars is the trivial third arithmetic:
   bps once, on what he received, not per roll.

The path engine is not changed. Decisions are found by the engine's
stated rule, and every leg is settled by calling
``simulate.simulate_price_path`` on that leg alone, so the buffer
waterfall, the low tail, and the HP ledger are the engine's, not a
copy. Per-leg calls are what let a haircut settlement price and an
unhaircut next anchor coexist, which one boundary price cannot say.
The test suite pins lag 0 / 0 bps against the published full-chain
replay leg for leg, so the wrapper is proved to be the old replay
before it is allowed to be a new one. One engine rule is carried
over explicitly: a chain that settles below 0.5x stops (no successor
at a loss), which is why chain totals across lags are not like for
like once one stops, and why the breaking points are read off the
every-entry single-leg denominator instead.

Denominators, declared: (a) every entry -- a vault opened at every
4h close that reaches a decision whose execution close exists,
overlapping legs, a distribution over entry timing and never
independent trials or a probability; (b) the published full chain
from the first close, for HP cost over the whole path; (c) a
threshold scan of every exact lag 0..84 bars (two cycles of delay)
on denominator (a), so "first breaks at" is scanned, not sampled
from the printed grid. The series' single declared missing bar
means a delay in bars crossing it spans four hours more than its
label; lags are bars, said once here and kept attached.

Usage:  python3 prototype/backtest/roll_execution_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))  # repository root, for simulate
import historical_backtest as hb  # noqa: E402
import intrabar_backtest as ib  # noqa: E402
from simulate import simulate_price_path  # noqa: E402

# 0 = the published replay; 1 = the next close; 2 = 8h; 6 = a day;
# 12 = two days; 24 = four days; 42 = a full cycle of delay. The grid
# brackets the operational question (hours) and the liveness one
# (days); the 0..84 scan below finds the actual thresholds.
LAG_BARS = (0, 1, 2, 6, 12, 24, 42)
# Basis points, spanning two orders of magnitude to bracket the
# break. Hypotheses, not calibrations: the series carries no book,
# so no row may be read as "what execution costs".
DEVIATION_BPS = (0, 10, 50, 100, 250, 500, 1000)
HEDGE_BPS = (10, 50, 100, 500)
THRESHOLD_MAX_LAG = 84        # bars: two full cycles of delay
MINT = hb.MINT


def _check(lag_bars, bps):
    if isinstance(lag_bars, bool) or not isinstance(lag_bars, int) \
            or lag_bars < 0:
        raise ValueError(f"lag_bars must be a non-negative int, "
                         f"not {lag_bars!r}")
    if isinstance(bps, bool) or not isinstance(bps, (int, float)) \
            or not 0 <= bps < 10_000:
        raise ValueError(f"bps must be in [0, 10000), not {bps!r}: a "
                         f"haircut of the whole price is not slippage")


def decision(obs, i, cycle_days=hb.CYCLE_DAYS, trigger=hb.TRIGGER):
    """(index, reason) of the engine's roll decision for a leg opened
    at observation i, or None if the series ends first. The rule is
    simulate_price_path's, restated only to locate the close the
    delay is measured from; the lag-0 equivalence test is what proves
    the restatement did not drift."""
    day0, p0 = obs[i]
    for j in range(i + 1, len(obs)):
        day, price = obs[j]
        hit = abs(price / p0 - 1) >= trigger
        mature = day - day0 >= cycle_days
        if hit or mature:
            return j, "trigger" if hit else "maturity"
    return None


def settle_leg(p0, p_execution, bps=0):
    """One leg settled by the engine itself, at the execution close
    haircut by `bps`. The buffer is the cycle's pre-funded buffer
    however long the delay made the leg: no extra buffer is invented
    for the waiting, which is a design question this measurement
    leaves visible rather than answers."""
    _check(0, bps)
    out = simulate_price_path(
        [(0.0, p0), (hb.CYCLE_DAYS, p_execution * (1 - bps / 10_000))])
    return out["legs"][0]


def _leg(obs, bars, i, j, reason, lag_bars):
    """Market facts of one delayed leg, before any bps hypothesis."""
    e = j + lag_bars
    p0 = obs[i][1]
    window = [obs[k][1] / p0 for k in range(j, e + 1)]
    lows = [bars[k][3] / p0 for k in range(j + 1, e + 1)] if bars else []
    return {"entry": i, "decision": j, "execution": e, "reason": reason,
            "p0": p0, "p_decision": obs[j][1], "p_execution": obs[e][1],
            "ratio_decision": obs[j][1] / p0,
            "ratio": obs[e][1] / p0,
            "window_worst_ratio": min(window),
            "window_best_ratio": max(window),
            "delay_low_ratio": min(lows) if lows else None,
            }


def every_entry_legs(obs, bars, decisions, lag_bars):
    """Denominator (a): every entry whose delayed execution exists.
    Entries whose execution would fall past the last close are
    excluded and counted by the caller, never settled at the end."""
    _check(lag_bars, 0)
    return [_leg(obs, bars, i, j, reason, lag_bars)
            for i, (j, reason) in decisions.items()
            if j + lag_bars < len(obs)]


def summarize(legs, bps):
    """Holder, floor, and dead-leg counts for one grid cell, every
    leg settled through the engine at the declared haircut. A dead
    leg is one settling below 0.5x: the HP leg is worth zero and the
    chain rule ends the dollar there, whether or not the buffer
    happens to cover the holder's last dollars."""
    _check(0, bps)
    losses, dead, hp_half, worst = [], 0, 0, None
    for leg in legs:
        settled = settle_leg(leg["p0"], leg["p_execution"], bps)
        r = settled["p1"] / settled["p0"]
        dead += r < 0.5
        hp_half += settled["hp_leg_pnl_usd"] <= -0.5 * MINT
        if settled["holder_shortfall_usd"] > 0:
            losses.append((settled["holder_shortfall_usd"], leg))
        if worst is None or r < worst[0]:
            worst = (r, leg)
    return {"bps": bps, "legs": len(legs),
            "holder_loss_legs": len(losses),
            "max_holder_loss_usd": max((x[0] for x in losses), default=0.0),
            "dead_legs": dead, "hp_lost_half_legs": hp_half,
            "worst_effective_ratio": worst[0], "worst_leg": worst[1]}


def breaking_bps(p0, p_execution):
    """Adverse bps at which this leg's holder first goes short, found
    by bisecting the engine's own settlement -- not by re-deriving
    its waterfall. 0.0 if the holder is already short unhaircut."""
    if settle_leg(p0, p_execution, 0)["holder_shortfall_usd"] > 0:
        return 0.0
    lo, hi = 0.0, 9_999.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if settle_leg(p0, p_execution, mid)["holder_shortfall_usd"] > 0:
            hi = mid
        else:
            lo = mid
    return hi


def chain(obs, bars, lag_bars, bps=0):
    """Denominator (b): the published chain's anchor, every roll
    delayed and haircut. The next leg anchors at the market execution
    close, never at the haircut price -- a haircut is a cost, not a
    cheaper entry -- so bps move money, not the path, until a leg
    settles below 0.5x and the engine's stop rule ends the chain.
    The terminal leg (the series simply ends) is neither delayed nor
    haircut: it is not a roll anyone executed."""
    _check(lag_bars, bps)
    legs, stopped, i = [], None, 0
    while True:
        found = decision(obs, i)
        if found is None or found[0] + lag_bars >= len(obs):
            settled = settle_leg(obs[i][1], obs[-1][1], 0)
            legs.append({"entry": i, "decision": None,
                         "execution": len(obs) - 1, "reason": "end",
                         "p0": obs[i][1], "p_execution": obs[-1][1],
                         "ratio": obs[-1][1] / obs[i][1],
                         "window_worst_ratio": obs[-1][1] / obs[i][1],
                         "delay_low_ratio": None, "settled": settled})
            break
        j, reason = found
        leg = _leg(obs, bars, i, j, reason, lag_bars)
        leg["settled"] = settle_leg(leg["p0"], leg["p_execution"], bps)
        legs.append(leg)
        if leg["settled"]["p1"] / leg["settled"]["p0"] < 0.5:
            stopped = "low_tail_settlement"
            break
        i = leg["execution"]
    rolls = [l for l in legs if l["reason"] != "end"]
    return {"lag_bars": lag_bars, "bps": bps, "legs": legs,
            "stopped": stopped,
            "holder_loss_usd": sum(l["settled"]["holder_shortfall_usd"]
                                   for l in legs),
            "hp_pnl_usd": sum(l["settled"]["hp_leg_pnl_usd"] for l in legs),
            "dead_legs": sum(l["settled"]["p1"] / l["settled"]["p0"] < 0.5
                             for l in legs),
            "hp_lost_half_legs": sum(
                l["settled"]["hp_leg_pnl_usd"] <= -0.5 * MINT for l in legs),
            # Delta a hedged HP trades per roll, inside the range
            # only; a tail leg's delta is not 2*M/p0 and is counted
            # out loud instead of priced by a formula that stopped
            # being true.
            "hedge_traded_usd": sum(2 * MINT * abs(1 - l["ratio"])
                                    for l in rolls if l["ratio"] >= 0.5),
            "hedge_rolls_priced": sum(l["ratio"] >= 0.5 for l in rolls),
            "hedge_rolls_unpriced": sum(l["ratio"] < 0.5 for l in rolls)}


def threshold_scan(obs, decisions, max_lag=THRESHOLD_MAX_LAG):
    """Denominator (c): every exact lag, so the first break is a
    scanned fact. Ratios locate candidates; the engine decides
    whether a holder was actually short (the buffer covers the first
    sliver below 0.5x, so below-floor and holder-loss are different
    counts). The window column is monotone by construction; the
    exact column is not, and both are kept."""
    rows, window_worst = [], {}
    for lag in range(max_lag + 1):
        exact, below, loss_legs, max_loss, above = [], 0, 0, 0.0, 0
        for i, (j, reason) in decisions.items():
            if j + lag >= len(obs):
                continue
            r = obs[j + lag][1] / obs[i][1]
            window_worst[i] = min(window_worst.get(i, r), r) \
                if lag else r
            exact.append((r, i, j, reason))
            above += r > 2.0
            if r < 0.5:
                below += 1
                loss = settle_leg(obs[i][1], obs[j + lag][1],
                                  0)["holder_shortfall_usd"]
                loss_legs += loss > 0
                max_loss = max(max_loss, loss)
        live = [i for i, (j, _) in decisions.items() if j + lag < len(obs)]
        rows.append({"lag_bars": lag, "legs": len(exact),
                     "worst_ratio": min(exact)[0],
                     "worst_entry": min(exact)[1],
                     "worst_decision": min(exact)[2],
                     "worst_reason": min(exact)[3],
                     "best_ratio": max(exact)[0], "below_floor": below,
                     "holder_loss_legs": loss_legs,
                     "max_holder_loss_usd": max_loss, "above_cap": above,
                     "window_worst_ratio": min(window_worst[i] for i in live),
                     "window_below_floor": sum(window_worst[i] < 0.5
                                               for i in live)})
    return rows


def run_all(data_dir=hb.DATA):
    started = time.perf_counter()
    man, rows = hb.load_series(data_dir)
    _ohlc_man, bars = ib.load_ohlc(data_dir)
    loaded = time.perf_counter()
    t0, obs = hb.observations(rows, man["step_ms"])
    decisions = {}
    for i in range(len(obs)):
        found = decision(obs, i)
        if found is not None:
            decisions[i] = found
    grid, lag_facts = {}, {}
    for lag in LAG_BARS:
        legs = every_entry_legs(obs, bars, decisions, lag)
        worst = min(legs, key=lambda l: l["ratio"])
        window = min(legs, key=lambda l: l["window_worst_ratio"])
        lows = [l for l in legs if l["delay_low_ratio"] is not None]
        lag_facts[lag] = {
            "legs": len(legs),
            "excluded_past_end": len(decisions) - len(legs),
            "trigger_legs": sum(l["reason"] == "trigger" for l in legs),
            "worst_ratio": worst["ratio"], "worst_leg": worst,
            "best_ratio": max(l["ratio"] for l in legs),
            "above_cap": sum(l["ratio"] > 2.0 for l in legs),
            "window_worst_ratio": window["window_worst_ratio"],
            "window_worst_leg": window,
            "window_below_floor": sum(l["window_worst_ratio"] < 0.5
                                      for l in legs),
            "delay_low_worst_ratio": (min(l["delay_low_ratio"] for l in lows)
                                      if lows else None),
            "delay_low_below_floor": sum(l["delay_low_ratio"] < 0.5
                                         for l in lows),
            "breaking_bps_exact": breaking_bps(worst["p0"],
                                               worst["p_execution"]),
            "breaking_bps_window": breaking_bps(
                window["p0"], window["p0"] * window["window_worst_ratio"])}
        for bps in DEVIATION_BPS:
            grid[(lag, bps)] = summarize(legs, bps)
    chains = {(lag, bps): chain(obs, bars, lag, bps)
              for lag in LAG_BARS for bps in DEVIATION_BPS}
    scan = threshold_scan(obs, decisions)
    return {"manifest": man, "rows": rows, "bars": bars, "t0": t0,
            "obs": obs, "decisions": decisions, "grid": grid,
            "lag_facts": lag_facts, "chains": chains, "scan": scan,
            "load_seconds": loaded - started,
            "total_seconds": time.perf_counter() - started}


def _date(t0, obs, index):
    return datetime.fromtimestamp(
        (t0 + obs[index][0] * 86_400_000) / 1000,
        timezone.utc).strftime("%Y-%m-%d %H:%M")


def main():
    r = run_all()
    t0, obs = r["t0"], r["obs"]
    print("== Roll-execution lag and slippage sensitivity: the pinned "
          "4h series, no new data ==")
    print(f"{len(obs)} closes, {len(r['decisions'])} entries reaching a "
          f"decision; lags in 4h bars (one declared missing bar: a delay "
          f"crossing it spans 4h more than its label). Bps grids are "
          f"hypotheses, never measured liquidity -- the snapshot has no "
          f"volume, depth, or book.")
    print("\n-- Every entry, exact lag vs the window the delay lived "
          "through (0 bps) --")
    for lag in LAG_BARS:
        f = r["lag_facts"][lag]
        g = r["grid"][(lag, 0)]
        w = f["worst_leg"]
        low = (f"delay lows worst {f['delay_low_worst_ratio']:.4f}x, "
               f"{f['delay_low_below_floor']} under the floor inside a bar"
               if f["delay_low_worst_ratio"] is not None else "no delay bars")
        print(f"lag {lag:2d} bars ({lag * 4:3d}h nominal): legs {f['legs']} "
              f"(excluded past end {f['excluded_past_end']}, trigger "
              f"{f['trigger_legs']}), worst execution {f['worst_ratio']:.4f}x "
              f"({w['reason']}, entry {_date(t0, obs, w['entry'])}, decision "
              f"{_date(t0, obs, w['decision'])}, execution "
              f"{_date(t0, obs, w['execution'])} UTC), best "
              f"{f['best_ratio']:.4f}x, above 2.0x {f['above_cap']}, dead "
              f"{g['dead_legs']}, holder short in {g['holder_loss_legs']} "
              f"(max ${g['max_holder_loss_usd']:,.2f}), HP lost half of "
              f"notional in {g['hp_lost_half_legs']}")
        print(f"    window worst close {f['window_worst_ratio']:.4f}x "
              f"({f['window_below_floor']} legs under the floor at a close "
              f"during the delay); {low}; adverse bps the worst leg "
              f"tolerates: exact {f['breaking_bps_exact']:,.0f}, at the "
              f"window's worst close {f['breaking_bps_window']:,.0f}")
    print("\n-- Adverse roll-price deviation: holder-short legs / max "
          "loss on $10,000 (dead legs in brackets) --")
    print("lag \\ bps  " + "  ".join(f"{b:>16d}" for b in DEVIATION_BPS))
    for lag in LAG_BARS:
        cells = []
        for bps in DEVIATION_BPS:
            g = r["grid"][(lag, bps)]
            cells.append(f"{g['holder_loss_legs']:3d}/${g['max_holder_loss_usd']:7,.0f}"
                         f" [{g['dead_legs']:3d}]")
        print(f"{lag:3d} bars  " + "  ".join(f"{c:>16s}" for c in cells))
    scan = r["scan"]
    first_loss = next((x for x in scan if x["holder_loss_legs"]), None)
    first_window = next((x for x in scan if x["window_below_floor"]), None)
    clean_after = [x["lag_bars"] for x in scan
                   if first_loss and x["lag_bars"] > first_loss["lag_bars"]
                   and not x["holder_loss_legs"]]
    print(f"\n-- Threshold scan, every exact lag 0..{THRESHOLD_MAX_LAG} "
          f"bars, 0 bps --")
    if first_loss:
        print(f"first holder loss at exact lag {first_loss['lag_bars']} bars: "
              f"worst {first_loss['worst_ratio']:.4f}x "
              f"({first_loss['worst_reason']}, entry "
              f"{_date(t0, obs, first_loss['worst_entry'])}, decision "
              f"{_date(t0, obs, first_loss['worst_decision'])} UTC), "
              f"{first_loss['below_floor']} below the floor, "
              f"{first_loss['holder_loss_legs']} holder-short, max "
              f"${first_loss['max_holder_loss_usd']:,.2f}; window first under "
              f"the floor at lag {first_window['lag_bars']}; exact lags after "
              f"that with no holder loss again: {clean_after} -- a fixed "
              f"delay landing on a recovery is luck, not tolerance")
    below_not_short = [x for x in scan
                       if x["below_floor"] > x["holder_loss_legs"]]
    print(f"lags where a leg settled below 0.5x yet the buffer still left "
          f"the holder whole: "
          f"{[(x['lag_bars'], x['below_floor'], x['holder_loss_legs']) for x in below_not_short]}")
    print(f"worst exact ratio in the scan "
          f"{min(x['worst_ratio'] for x in scan):.4f}x at lag "
          f"{min(scan, key=lambda x: x['worst_ratio'])['lag_bars']}; above "
          f"2.0x at any scanned lag: {max(x['above_cap'] for x in scan)} legs")
    print("\n-- Published chain anchor: delay, deviation cost to the HP, "
          "and hedge-rebalance slippage --")
    for lag in LAG_BARS:
        c = r["chains"][(lag, 0)]
        years = obs[-1][0] / 365.25
        print(f"lag {lag:2d}: legs {len(c['legs'])}, stopped {c['stopped']}, "
              f"holder loss ${c['holder_loss_usd']:,.2f}, HP "
              f"${c['hp_pnl_usd']:,.2f}, dead {c['dead_legs']}, HP lost half "
              f"in {c['hp_lost_half_legs']}, worst roll "
              f"{min(l['ratio'] for l in c['legs']):.4f}x")
        for bps in DEVIATION_BPS[1:]:
            d = r["chains"][(lag, bps)]
            same = len(d['legs']) == len(c['legs']) and not d['stopped']
            cost = (f"cost ${c['hp_pnl_usd'] - d['hp_pnl_usd']:,.2f} over "
                    f"the path (${(c['hp_pnl_usd'] - d['hp_pnl_usd']) / years:,.2f}/yr)"
                    if same else "chain stopped early: the P&L difference "
                    "is mostly a future that never happened, not a cost")
            print(f"    deviation {bps:4d} bps/roll: HP "
                  f"${d['hp_pnl_usd']:,.2f} ({cost}, "
                  f"legs {len(d['legs'])}, stopped {d['stopped']}, holder "
                  f"loss ${d['holder_loss_usd']:,.2f})")
        print(f"    hedge delta traded ${c['hedge_traded_usd']:,.2f} over "
              f"{c['hedge_rolls_priced']} priced rolls "
              f"({c['hedge_rolls_unpriced']} tail rolls unpriced); slippage "
              + ", ".join(f"{b} bps ${c['hedge_traded_usd'] * b / 10_000:,.2f}"
                          f" (${c['hedge_traded_usd'] * b / 10_000 / years:,.2f}/yr)"
                          for b in HEDGE_BPS))
    print(f"\nHolder exit, for scale: bps once on what he received -- "
          f"50 bps on $10,000 is ${MINT * 50 / 10_000:,.2f}, not per roll.")
    print(f"Timing (this machine, under whatever load it carried): series "
          f"load and provenance {r['load_seconds']:.3f}s, whole sensitivity "
          f"{r['total_seconds']:.3f}s.")
    print("\nLimits, attached to every number: one venue, USDT, 4h closes "
          "and bar extremes; the design's hourly TWAP decision is not this "
          "decision; delays are fixed bars, not a measured distribution of "
          "anyone's operations; every bps is a declared hypothesis with no "
          "book behind it, so liquidity -- depth at size, impact, who is "
          "there in a crash -- remains unmeasured and open; an HP always "
          "present at execution and re-injecting losses with no walkaway rule, so "
          "the deep-negative HP rows are arithmetic, not behaviour; 3% "
          "reference buffer, no extra buffer for "
          "the delay; overlapping entries, one past path, mostly rising.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""TWAP decision lag stacked on roll-execution lag, as a time budget.

``roll_execution_backtest.py`` measured execution delay alone and named
the sum it did not measure: "the design's TWAP decision plus execution
lag combined". This module pays that sum on the SAME pinned 4h series
(``data/PROVENANCE.json`` closes, ``data/PROVENANCE_OHLC.json`` bar
extremes), with no new data, and says first what it is not.

It is NOT a TWAP replay. The pinned series is 4h bars from one venue;
the design's price is an hourly (v3: ten-minute-checked) TWAP of a
median of at least three of four sources, and no arithmetic on 4h
closes can manufacture that price. The measured TWAP months elsewhere
in this directory are the real-price evidence, three sources, for the
months they cover. Here the TWAP contributes only a declared TIME
hypothesis, derived below from the design's published parameters,
stacked on the execution delay the previous module measured. Two
channels therefore stay outside every number here, and both are larger
than the time channel in a fast crash:

* The PRICE channel. Settling at a TWAP above spot pays the holder
  fewer coins than the peg (whitepaper section 5.3: 17.65% in the
  reference -30%/h hour at the plain 1-hour window). This module
  settles at observed closes, so it measures WHEN a delayed roll
  lands, never the staleness of the price it lands at.
* LIQUIDITY. The snapshot has no volume, depth, or book; no delay
  here is a measured distribution of anyone's operations, and a
  successor's availability in a crash remains unmeasured and open.

The time hypotheses, exactly. Published parameters are imported, not
copied: normal window 3600 s and stress window 900 s, v3 roll checks
every 600 s (``prototype/keeper/stress_twap.py``; whitepaper sections
5.2/5.4, DECISIONS.md section 3), freshness 600 s normal and 180 s
stress (``prototype/keeper/threshold_policy.py``; spec section 5.3).
Phase 1 checked hourly, so an hourly-cadence row is kept as the older
design, not as a straw man. For a TRIGGER decision the stack is

    TWAP crossing delay + worst wait for the next check + freshness

where the crossing delay is read two ways, both arithmetic, neither a
market measurement:

* HALF window -- the sustained linear move. A rolling TWAP of a linear
  path equals spot half a window ago, so it crosses the +-30% trigger
  half a window after spot does, at any rate. (The spot price at that
  moment is the whitepaper section 6.2 problem -- 0.40x in a sustained
  crash -- which is the price channel above, not a longer time.)
* FULL window -- the worst crossing delay IF spot stays beyond the
  trigger and attestations keep coming. After one full window every
  sample in a rolling TWAP is beyond the trigger, so the TWAP is too;
  a step to exactly the trigger, then flat, approaches this bound.
  A spot that crosses and comes back may never trigger the TWAP at
  all, and a refused attestation breaks the bound outright -- the
  measured crash months refused hours in exactly the crash (an 8-hour
  gap between attestations in May 2022; 29 of 744 hours refused in
  March 2020, HISTORICAL_BACKTEST.md), so +8h and +24h refusal
  add-ons are scanned as declared hypotheses, never as a distribution.

A MATURITY decision is known seven days in advance: its window can end
at maturity, so it is charged freshness only, never a crossing delay
it does not have. Charging trigger lag to every leg would manufacture
pessimism on the 99% of entries that mature.

Reference point, stated because it is conservative in one direction
and generous in another. The previous module's decision is a 4h CLOSE.
The design looks every ten minutes, so its decision would usually fall
BEFORE that close, not after it; stacking the TWAP time after the 4h
close double-counts part of the bar and is a declared conservative
placement, not a claim about when the design decides. The intra-bar
sensitivity moves the other way: the decision bar is the first whose
pinned low or high touched +-30% (decision taken at that bar's close,
since OHLC carries no timestamp for the touch), which is earlier than
the close decision whenever a touch recovered before a close.

Resolution, the finding's shape. Every v3 and Phase 1 stack without a
refusal add-on is under one 4h bar, so the pinned series cannot resolve
it at closes. Two readings are therefore printed and never merged:

1. CLOSE-QUANTIZED: execution lag in whole bars, settlement at the
   first close at or after decision + TWAP stack + execution lag. Any
   positive sub-bar stack costs a whole extra bar. That is an artifact
   of 4h sampling, and the module proves it is one: half window, full
   window, stress, and Phase 1 all give the identical quantized scan.
2. CONTINUOUS BUDGET: hours, not bars. The last clean close and the
   first holder-loss close of the execution-only scan are known
   instants; subtracting the TWAP stack says how much execution time
   remains before each. Between those closes the series knows only the
   containing bar's low, which is printed as a worst mark, never as a
   settlement.

Inside the bars there was never margin to spend: the TWAP stack alone,
with zero execution lag, already puts the roll inside a bar whose
pinned low is under the floor for some entries. A low is one venue's
worst trade, at an unknown instant inside the bar -- it may have
printed before or after the hypothetical execution -- so that count is
exposure, not loss.

Denominator: every entry reaching a decision whose delayed execution
exists (overlapping legs, a distribution over entry timing, never
independent trials or a probability), settled through the unchanged
engine via ``roll_execution_backtest.settle_leg``. Lags crossing the
series' one declared missing bar span four hours more than their label.

Usage:  python3 prototype/backtest/twap_execution_stack_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import math
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))  # repository root, for simulate
sys.path.insert(0, str(HERE.parent / "keeper"))
import historical_backtest as hb  # noqa: E402
import intrabar_backtest as ib  # noqa: E402
import roll_execution_backtest as rx  # noqa: E402
import stress_twap  # noqa: E402
import threshold_policy  # noqa: E402

BAR_SECONDS = 4 * 3600          # the pinned series' step, checked on load
NORMAL_WINDOW = stress_twap.NORMAL_WINDOW_SECONDS       # 3600
STRESS_WINDOW = stress_twap.STRESS_WINDOW_SECONDS       # 900
V3_CADENCE = stress_twap.ROLL_CHECK_INTERVAL_SECONDS    # 600
PHASE1_CADENCE = 3600           # hourly roll checks (spec section 6.1)
FRESHNESS = threshold_policy.FRESHNESS_BOUND_SECONDS    # 600
STRESS_FRESHNESS = threshold_policy.STRESS_FRESHNESS_BOUND_SECONDS  # 180
# Declared refusal add-ons. 8h is the longest attestation gap the
# measured crash months printed (May 2022); 24h is a round stress
# hypothesis with no observation behind it, labelled as such wherever
# it is printed. Neither is a rate, a percentile, or a bound.
REFUSAL_ADDONS = (8 * 3600, 24 * 3600)
MAX_EXECUTION_LAG = rx.THRESHOLD_MAX_LAG   # 84 bars, as the prior scan


def hypotheses():
    """The declared TWAP time stacks, in seconds, by decision reason.

    Trigger = crossing share of the window + worst cadence wait +
    freshness (+ refusal add-on where named); maturity = freshness
    (+ the same add-on, because a refused oracle refuses maturities
    too). Every component is a published constant or a labelled
    hypothesis; none was calibrated to a venue, a book, or a clock.
    """
    rows = []
    for name, window, cadence, fresh in (
            ("v3_normal", NORMAL_WINDOW, V3_CADENCE, FRESHNESS),
            ("v3_stress", STRESS_WINDOW, V3_CADENCE, STRESS_FRESHNESS),
            ("phase1_hourly", NORMAL_WINDOW, PHASE1_CADENCE, FRESHNESS)):
        for share_name, crossing in (("half", window // 2),
                                     ("full", window)):
            rows.append({
                "name": f"{name}_{share_name}", "window_s": window,
                "crossing_s": crossing, "cadence_s": cadence,
                "freshness_s": fresh, "refusal_s": 0,
                "trigger_s": crossing + cadence + fresh,
                "maturity_s": fresh})
    base = next(r for r in rows if r["name"] == "v3_normal_full")
    for addon in REFUSAL_ADDONS:
        rows.append({**base, "name": f"v3_normal_full_refused_{addon // 3600}h",
                     "refusal_s": addon,
                     "trigger_s": base["trigger_s"] + addon,
                     "maturity_s": base["maturity_s"] + addon})
    return rows


def intrabar_decision(obs, bars, i, cycle_days=hb.CYCLE_DAYS,
                      trigger=hb.TRIGGER):
    """First bar whose pinned low or high touched the trigger, or
    maturity; the decision is taken at that bar's close because OHLC
    does not say when inside the bar the touch printed. A touch is a
    spot print on one venue, not a TWAP attestation: this is the
    earliest-decision sensitivity, not the design's decision."""
    day0, p0 = obs[i]
    for j in range(i + 1, len(obs)):
        _t, _o, high, low, _c = bars[j]
        hit = low / p0 <= 1 - trigger or high / p0 >= 1 + trigger
        if hit or obs[j][0] - day0 >= cycle_days:
            return j, "trigger" if hit else "maturity"
    return None


def _extra_bars(seconds):
    """Whole 4h bars a positive delay costs at close resolution."""
    if seconds < 0:
        raise ValueError(f"negative delay {seconds!r} is not a lag")
    return math.ceil(seconds / BAR_SECONDS)


def quantized_scan(obs, decisions, extra, max_lag=MAX_EXECUTION_LAG):
    """Every whole-bar execution lag, TWAP stack quantized per reason.

    ``extra`` maps reason -> extra bars. Ratios locate candidates and
    the engine decides holder loss, exactly as the execution-only
    scan, so a leg below the floor yet left whole by the buffer is
    counted as what it is.
    """
    rows = []
    for lag in range(max_lag + 1):
        worst, below, loss_legs, max_loss, legs = None, 0, 0, 0.0, 0
        for i, (j, reason) in decisions.items():
            e = j + extra[reason] + lag
            if e >= len(obs):
                continue
            legs += 1
            r = obs[e][1] / obs[i][1]
            if worst is None or r < worst[0]:
                worst = (r, i, j, reason, e)
            if r < 0.5:
                below += 1
                loss = rx.settle_leg(obs[i][1], obs[e][1],
                                     0)["holder_shortfall_usd"]
                loss_legs += loss > 0
                max_loss = max(max_loss, loss)
        rows.append({"execution_lag_bars": lag, "legs": legs,
                     "worst_ratio": worst[0], "worst_entry": worst[1],
                     "worst_decision": worst[2], "worst_reason": worst[3],
                     "worst_execution": worst[4], "below_floor": below,
                     "holder_loss_legs": loss_legs,
                     "max_holder_loss_usd": max_loss})
    return rows


def stack_alone_exposure(obs, bars, decisions, hyp):
    """Zero execution lag: the bars the TWAP stack itself lives in.

    The hypothetical execution instant falls inside the last of those
    bars; every bar from the decision close to it is included, because
    the collateral rode all of them. Lows are worst marks at unknown
    instants, never settlements.
    """
    below, worst, counted = 0, None, 0
    for i, (j, reason) in decisions.items():
        span = _extra_bars(hyp[f"{reason}_s"])
        if j + span >= len(obs):
            continue
        counted += 1
        low = min(bars[k][3] for k in range(j + 1, j + span + 1)) / obs[i][1]
        below += low < 0.5
        if worst is None or low < worst[0]:
            worst = (low, i, j, reason)
    return {"legs": counted, "low_below_floor": below,
            "worst_low_ratio": worst[0], "worst_entry": worst[1],
            "worst_decision": worst[2], "worst_reason": worst[3]}


def run_all(data_dir=hb.DATA):
    started = time.perf_counter()
    man, rows = hb.load_series(data_dir)
    if man["step_ms"] != BAR_SECONDS * 1000:
        raise ValueError(f"pinned step {man['step_ms']} ms is not the 4h "
                         f"bar every conversion here divides by")
    _ohlc_man, bars = ib.load_ohlc(data_dir)
    loaded = time.perf_counter()
    t0, obs = hb.observations(rows, man["step_ms"])
    modes = {}
    for name, decide in (("close", lambda i: rx.decision(obs, i)),
                         ("intrabar", lambda i: intrabar_decision(obs, bars, i))):
        decisions = {i: f for i in range(len(obs))
                     if (f := decide(i)) is not None}
        # Execution-only scan first: the continuous budget is read off
        # its last clean and first loss closes, not assumed.
        base = quantized_scan(obs, decisions, {"trigger": 0, "maturity": 0})
        first_loss = next((r for r in base if r["holder_loss_legs"]), None)
        cache, per_hyp = {}, {}
        for hyp in hypotheses():
            extra = {"trigger": _extra_bars(hyp["trigger_s"]),
                     "maturity": _extra_bars(hyp["maturity_s"])}
            key = (extra["trigger"], extra["maturity"])
            if key not in cache:
                cache[key] = quantized_scan(obs, decisions, extra)
            scan = cache[key]
            loss = next((r for r in scan if r["holder_loss_legs"]), None)
            per_hyp[hyp["name"]] = {
                "hypothesis": hyp, "extra_bars": extra, "scan": scan,
                "first_loss": loss,
                "exposure": stack_alone_exposure(obs, bars, decisions, hyp),
                # Continuous budget against the execution-only closes.
                # The first-loss leg's reason selects the stack charged;
                # a maturity first loss would not be charged a crossing
                # delay it never had.
                "budget": None if first_loss is None else {
                    "charged_s": hyp[f"{first_loss['worst_reason']}_s"],
                    "last_clean_close_h": (first_loss["execution_lag_bars"] - 1) * 4,
                    "first_loss_close_h": first_loss["execution_lag_bars"] * 4,
                    "execution_h_to_last_clean": (
                        (first_loss["execution_lag_bars"] - 1) * 4
                        - hyp[f"{first_loss['worst_reason']}_s"] / 3600),
                    "execution_h_to_first_loss": (
                        first_loss["execution_lag_bars"] * 4
                        - hyp[f"{first_loss['worst_reason']}_s"] / 3600)}}
        modes[name] = {"decisions": decisions, "base_scan": base,
                       "base_first_loss": first_loss, "hypotheses": per_hyp,
                       "distinct_quantized_scans": len(cache),
                       "trigger_legs": sum(r == "trigger"
                                           for _j, r in decisions.values())}
    close, intra = modes["close"]["decisions"], modes["intrabar"]["decisions"]
    shifts = [close[i][0] - intra[i][0] for i in close if i in intra]
    return {"manifest": man, "t0": t0, "obs": obs, "bars": bars,
            "modes": modes,
            "intrabar_earlier_entries": sum(s > 0 for s in shifts),
            "intrabar_max_shift_bars": max(shifts),
            "intrabar_same_entries": sum(s == 0 for s in shifts),
            "load_seconds": loaded - started,
            "total_seconds": time.perf_counter() - started}


def _date(t0, obs, index):
    return datetime.fromtimestamp(
        (t0 + obs[index][0] * 86_400_000) / 1000,
        timezone.utc).strftime("%Y-%m-%d %H:%M")


def main():
    r = run_all()
    t0, obs = r["t0"], r["obs"]
    print("== TWAP time stack + roll-execution lag: the pinned 4h series, "
          "no new data ==")
    print(f"{len(obs)} closes. The TWAP contributes a declared time "
          f"hypothesis from published constants (window {NORMAL_WINDOW}s/"
          f"{STRESS_WINDOW}s stress, v3 cadence {V3_CADENCE}s, freshness "
          f"{FRESHNESS}s/{STRESS_FRESHNESS}s stress), never a TWAP price: "
          f"staleness loss and liquidity are outside every number.")
    print(f"intra-bar decision vs close decision: earlier for "
          f"{r['intrabar_earlier_entries']} entries (max "
          f"{r['intrabar_max_shift_bars']} bars), same bar for "
          f"{r['intrabar_same_entries']}")
    for mode_name, mode in r["modes"].items():
        base = mode["base_first_loss"]
        print(f"\n-- decision: {mode_name} ({len(mode['decisions'])} entries, "
              f"{mode['trigger_legs']} trigger) --")
        print(f"execution only: first holder loss at lag "
              f"{base['execution_lag_bars']} bars "
              f"({base['execution_lag_bars'] * 4}h nominal), worst "
              f"{base['worst_ratio']:.4f}x ({base['worst_reason']}, entry "
              f"{_date(t0, obs, base['worst_entry'])}, decision "
              f"{_date(t0, obs, base['worst_decision'])}, execution "
              f"{_date(t0, obs, base['worst_execution'])} UTC), "
              f"{base['holder_loss_legs']} holder-short, max "
              f"${base['max_holder_loss_usd']:,.2f}; worst at lag 0 "
              f"{mode['base_scan'][0]['worst_ratio']:.4f}x")
        for name, h in mode["hypotheses"].items():
            hyp, loss, b, x = (h["hypothesis"], h["first_loss"],
                               h["budget"], h["exposure"])
            print(f"{name}: trigger stack {hyp['trigger_s']}s "
                  f"({hyp['trigger_s'] / 3600:.3f}h = crossing "
                  f"{hyp['crossing_s']} + cadence {hyp['cadence_s']} + "
                  f"freshness {hyp['freshness_s']} + refusal "
                  f"{hyp['refusal_s']}), maturity {hyp['maturity_s']}s; "
                  f"quantized extra bars {h['extra_bars']}")
            print(f"    close-quantized first loss at execution lag "
                  f"{loss['execution_lag_bars']} bars (worst "
                  f"{loss['worst_ratio']:.4f}x, {loss['holder_loss_legs']} "
                  f"short, max ${loss['max_holder_loss_usd']:,.2f}); worst "
                  f"ratio at execution 0/6/12 bars "
                  + "/".join(f"{h['scan'][k]['worst_ratio']:.4f}x"
                             for k in (0, 6, 12)))
            print(f"    continuous budget: {b['execution_h_to_last_clean']:.3f}h "
                  f"of execution to the last clean close "
                  f"({b['last_clean_close_h']}h), "
                  f"{b['execution_h_to_first_loss']:.3f}h to the first-loss "
                  f"close ({b['first_loss_close_h']}h); between them closes "
                  f"know nothing")
            print(f"    stack alone, zero execution lag: {x['low_below_floor']} "
                  f"of {x['legs']} entries ride a bar whose pinned low is "
                  f"under the floor (worst {x['worst_low_ratio']:.4f}x, "
                  f"{x['worst_reason']}) -- a worst mark at an unknown "
                  f"instant, not a loss")
        print(f"distinct quantized scans across all hypotheses: "
              f"{mode['distinct_quantized_scans']} -- sub-bar stacks are "
              f"indistinguishable at 4h closes, which is the resolution "
              f"limit, not a finding about the TWAP")
    print(f"\nTiming (this machine, under whatever load it carried): series "
          f"load and provenance {r['load_seconds']:.3f}s, whole stack "
          f"{r['total_seconds']:.3f}s.")
    print("\nLimits, attached to every number: one venue, 4h closes and "
          "bar extremes; the TWAP is a time hypothesis stacked "
          "conservatively after a 4h close the design would usually "
          "precede, never its attested price, so staleness loss (17.65% "
          "in the whitepaper's reference hour) is not in these numbers; "
          "the full-window bound needs spot to stay beyond the trigger "
          "and attestations to keep coming, and the refusal add-ons are "
          "declared hypotheses (8h observed once in May 2022, 24h not "
          "observed), never a distribution; liquidity, successor "
          "availability, and any real delay distribution remain "
          "unmeasured; overlapping entries, one past path, mostly rising.")


if __name__ == "__main__":
    main()

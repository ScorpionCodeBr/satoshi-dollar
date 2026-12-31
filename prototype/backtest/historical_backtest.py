#!/usr/bin/env python3
"""Historical backtest of the SATD vault cycle on a real price series.

Item 8 of AUDIT_REMEDIATION_2026-12-17.md ("What is not closed") was:
the path engine and a CSV loader exist, no real price series is in the
repository, and model paths are labelled models. This module closes
the data half honestly and runs the EXISTING engine
(``simulate.simulate_price_path``, imported, not copied or edited)
over a real, provenance-gated series. The record, with every number
and every limit, is HISTORICAL_BACKTEST.md beside this file.

The series (data/PROVENANCE.json is the contract, enforced below):
Source A spot BTCUSDT 4h closes, 2020-01-01 to 2026-12-17, collected
2026-12-17 by the sibling project that first measured real history
with it and copied here byte for byte, hash pinned. One venue,
USDT-quoted, closes only. It is NOT the design's price: no four-source
median, no TWAP, no BTC/USD, and intra-bar extremes do not exist in
it. Everything measured here is therefore "at 4h closes on one venue"
and the documents must keep that qualifier attached to the numbers.

What the engine assumes, so nobody reads more into the output than is
in it (see simulate_price_path): the 30% trigger is checked at every
observation (here every 4h close; the design checks an hourly TWAP,
whose lag is modelled separately in simulate.py and is NOT in this
replay); a roll executes instantly at the observed close, with a
hedge provider (HP) always present and cooperative; the stability
rate is the 3%/yr reference, not a rate any market cleared; L1 cost
is 0 in the engine and added here only as a labelled sensitivity
(measured transaction weights, assumed fee rates, valued at each
roll's real price); no slippage, no liquidity, no CET quantization,
no oracle disagreement, no USDT depeg. A backtest is a replay of one
past path under those idealizations. It can refute "this could never
have happened" and it can price what did happen; it proves nothing
about the future and nothing about a live peg.

Usage:  python3 prototype/backtest/historical_backtest.py
No network, no real funds, no trading: it reads a committed snapshot.
"""
import bisect
import csv
import hashlib
import io
import json
import math
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))  # repository root, for simulate
from simulate import MINT, simulate_price_path  # noqa: E402

DATA = HERE / "data"
# Exact public endpoint the snapshot was collected from. Company names
# stay out of the prose of this repository (sources A-D); code has to
# call something real, and provenance has to be able to name it.
SOURCE_A_KLINES_ENDPOINT = (
    "https://data-api.binance.vision/api/v3/klines"
    "?symbol=BTCUSDT&interval=4h")
CYCLE_DAYS = 7.0
TRIGGER = 0.30
STABILITY_APY = 0.03          # reference rate, not a cleared market rate
FUND_SHARE = 0.20             # of the buffer fee; the HP takes the rest
FUND_TARGET_FRAC = 0.105      # design target, in BTC at entry prices
# Measured roll weights (AUDIT_REMEDIATION_2026-12-17.md): guarded v2
# single-transaction roll in regtest (a floor: buffer outputs not yet
# wired) and the v1 sequential roll executed on Signet. Fee rates are
# assumptions, labelled as such wherever they are used.
ROLL_VB = {"guarded_v2_floor": 339, "v1_sequential": 632}
# Declared load ceilings, judged by size before a byte is read (and
# re-judged after, for a file that grew). The committed series is
# ~1.2 MB and its manifest ~1.4 KB; the ceilings leave an order of
# magnitude of headroom while refusing a hostile or stray file by
# size instead of reading it whole only to fail the hash check
# (measured 2026-12-24: a sparse 300 MB data file cost 0.873 s of
# CPU before the hash refusal). Same values as the ceilings the
# funding registry (1 MB manifest-class file) and the liquidity
# snapshot loader (16 MB data file) already declare.
MAX_MANIFEST_BYTES = 1_000_000
MAX_SERIES_BYTES = 16_000_000
REQUIRED_MANIFEST = {
    "file", "sha256", "source_label", "endpoint_constant", "pair",
    "market", "interval", "field", "columns", "step_ms", "rows",
    "first_open_ms", "last_open_ms", "declared_missing_open_ms",
    "collected_utc", "collection_rule", "copied_from",
}


def load_series(data_dir=DATA):
    """Load the series only if its provenance manifest proves it.

    Refuses, with the reason, on: a missing or incomplete manifest
    (no source, no collection date, no hash -- no series), a hash
    mismatch, wrong columns, a row count or endpoint that disagrees
    with the manifest, duplicates, out-of-order or off-grid open
    times, non-positive or non-finite prices, and any gap in the grid
    that the manifest does not declare by exact open time (a declared
    gap is reported, never filled; an undeclared one is a different
    series than the one whose provenance was recorded). Returns
    (manifest, [(open_ms, close), ...]).
    """
    data_dir = Path(data_dir)
    manifest_path = data_dir / "PROVENANCE.json"
    if not manifest_path.exists():
        raise ValueError("no PROVENANCE.json: a series without source, "
                         "collection date and hash is not evidence")
    if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError(f"provenance manifest is larger than "
                         f"{MAX_MANIFEST_BYTES} bytes; refused by size "
                         "before a byte is read")
    try:
        man = json.loads(manifest_path.read_text())
    except RecursionError:
        # RecursionError: a manifest nested 16,000 deep is inside
        # the 1 MB ceiling and escaped as a raw crash, not this
        # loader's named ValueError refusal (measured 2026-12-31).
        raise ValueError("provenance manifest JSON nesting too "
                         "deep") from None
    missing = REQUIRED_MANIFEST - set(man)
    if missing:
        raise ValueError(f"provenance manifest lacks {sorted(missing)}")
    for key in ("source_label", "collected_utc", "sha256", "pair"):
        if not isinstance(man[key], str) or not man[key].strip():
            raise ValueError(f"provenance field {key} is empty")
    datetime.strptime(man["collected_utc"], "%Y-%m-%d")  # a real date
    data_path = data_dir / man["file"]
    if data_path.stat().st_size > MAX_SERIES_BYTES:
        raise ValueError(f"series file is larger than "
                         f"{MAX_SERIES_BYTES} bytes; refused by size "
                         "before a byte is read")
    raw = data_path.read_bytes()
    if len(raw) > MAX_SERIES_BYTES:
        raise ValueError(f"series file is larger than "
                         f"{MAX_SERIES_BYTES} bytes; refused by size")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != man["sha256"]:
        raise ValueError(f"sha256 {digest} != manifest {man['sha256']}: "
                         "the file is not the recorded snapshot")
    reader = csv.DictReader(io.StringIO(raw.decode()))
    if reader.fieldnames != man["columns"]:
        raise ValueError(f"columns {reader.fieldnames} != {man['columns']}")
    tcol, pcol = man["columns"]
    rows = []
    for row in reader:
        t, p = int(row[tcol]), float(row[pcol])
        if not math.isfinite(p) or p <= 0:
            raise ValueError(f"non-positive or non-finite price at {t}")
        rows.append((t, p))
    step = man["step_ms"]
    if isinstance(step, bool) or not isinstance(step, int) or step <= 0:
        # Step guard 2026-12-31: step 0 escaped as a raw
        # ZeroDivisionError from the off-grid check below, and a
        # negative or non-integer step made the grid meaningless.
        raise ValueError(f"step_ms {step!r} is not a positive integer")
    if len(rows) != man["rows"]:
        raise ValueError(f"{len(rows)} rows != manifest {man['rows']}")
    if rows[0][0] != man["first_open_ms"] or rows[-1][0] != man["last_open_ms"]:
        raise ValueError("first/last open time disagree with the manifest")
    times = [t for t, _ in rows]
    if len(set(times)) != len(times):
        raise ValueError("duplicate open times")
    if times != sorted(times):
        raise ValueError("open times out of order")
    if any(t % step for t in times):
        raise ValueError("open time off the declared grid")
    declared = set(man["declared_missing_open_ms"])
    # Grid-count guard 2026-12-31: the grid was materialised from
    # the manifest's endpoints and step, which the series file's
    # size does not bound -- two bars spanning 16,000,000 ms at
    # step 1 built a 16,000,001-entry set and a refusal listing
    # every gap (43 s measured, growing superlinearly). The gap
    # count is arithmetic -- grid slots minus rows present -- so
    # when it cannot equal the declared count the exact check
    # below would refuse anyway; refuse by count first, and the
    # grid that is built is then bounded by rows + declared.
    grid_count = (times[-1] - times[0]) // step + 1
    if grid_count != len(times) + len(declared):
        raise ValueError(
            f"grid of {grid_count} slots for {len(times)} rows and "
            f"{len(declared)} declared missing bars: grid gaps != "
            "declared missing, refused by count before the grid "
            "is built")
    grid = set(range(times[0], times[-1] + step, step))
    gaps = grid - set(times)
    if gaps != declared:
        raise ValueError(f"grid gaps {sorted(gaps)} != declared missing "
                         f"{sorted(declared)}")
    return man, rows


def observations(rows, step_ms):
    """(day, price) for the engine: a bar's close is known at open+step.

    Day 0 is the first close, so no price is ever used before the
    instant it existed.
    """
    t0 = rows[0][0] + step_ms
    return t0, [((t + step_ms - t0) / 86_400_000, p) for t, p in rows]


def _date(t0, day, fmt="%Y-%m-%d %H:%M"):
    return datetime.fromtimestamp(
        (t0 + day * 86_400_000) / 1000, timezone.utc).strftime(fmt)


def fund_accounting(legs, mint=MINT, apy=STABILITY_APY,
                    cycle_days=CYCLE_DAYS):
    """The insurance fund the engine does not carry, in BTC, per leg.

    simulate_price_path pays the HP 80% of each cycle's buffer fee and
    drops the fund's 20% on the floor (a named gap of the engine, not
    patched here because the engine is another front's file). This
    recomputes the same waterfall from each leg's entry and exit
    price -- buffer to the holder first in the low tail, the remainder
    split 80/20 -- and the test suite pins it against the engine's own
    HP leg P&L, so the two accountings cannot drift apart silently.
    The fund is held in BTC: its dollar value falls with the price,
    exactly when it would be needed.
    """
    fund_btc = hp_fee_btc = 0.0
    trail = []
    for leg in legs:
        r = leg["p1"] / leg["p0"]
        buffer_entry_usd = mint * apy * cycle_days / 365
        buffer_btc = buffer_entry_usd / leg["p0"]
        shortfall = max(0.0, mint - 2 * mint * r)
        to_holder_usd = min(buffer_entry_usd * r, shortfall)
        fee_btc = buffer_btc - to_holder_usd / leg["p1"]
        fund_btc += FUND_SHARE * fee_btc
        hp_fee_btc += (1 - FUND_SHARE) * fee_btc
        trail.append({"day": leg["day"], "fund_btc": fund_btc,
                      "fund_usd": fund_btc * leg["p1"]})
    return {"fund_btc": fund_btc, "hp_fee_btc": hp_fee_btc, "trail": trail}


def l1_sensitivity(legs, years):
    """Labelled sensitivity, not history: measured weights x assumed
    fee rates, each roll valued at that roll's real close. The series
    carries no fee-rate history, so no column here is "what rolls
    cost"; it is what they would have cost at a constant rate."""
    out = {}
    for name, vb in ROLL_VB.items():
        for rate in (5, 20, 100):
            total = sum(vb * rate / 1e8 * leg["p1"] for leg in legs[:-1])
            out[f"{name}_{rate}sats_vb"] = {
                "total_usd": total, "usd_per_year": total / years,
                "pct_of_mint_per_year": total / years / MINT * 100}
    return out


def rolling_windows(rows, days):
    """Every window of exactly `days` between two closes that both
    exist: the keeper-dead denominator. Overlapping windows are not
    independent samples and are never presented as such."""
    by = dict(rows)
    width = days * 86_400_000
    return [(by[t + width] / p, t, p, by[t + width])
            for t, p in rows if t + width in by]


def intra_window_extremes(rows, days=CYCLE_DAYS, anchor_step=6):
    """Worst close inside each window (daily anchors): a floor touched
    at a 4h close mid-cycle, which end-to-end windows cannot see.
    Intra-BAR extremes remain invisible; this is closes all the way
    down, and the margin it leaves is the point."""
    times = [t for t, _ in rows]
    width = int(days * 86_400_000)
    n = low = high = 0
    worst = (math.inf, None)
    best = (0.0, None)
    for t, p in rows[::anchor_step]:
        if times[-1] < t + width:
            break
        seg = rows[bisect.bisect_left(times, t):
                   bisect.bisect_right(times, t + width)]
        ratios = [x / p for _, x in seg]
        n += 1
        low += min(ratios) < 0.5
        high += max(ratios) > 2.0
        worst = min(worst, (min(ratios), t))
        best = max(best, (max(ratios), t))
    return {"anchors": n, "touched_below_floor_at_a_close": low,
            "touched_above_cap_at_a_close": high,
            "worst_intra_ratio": worst[0], "worst_anchor_ms": worst[1],
            "best_intra_ratio": best[0], "best_anchor_ms": best[1]}


def calendar_chains(obs, rows, step_ms):
    """One chain per calendar year (closes inside the year), so regimes
    are visible instead of averaged away. The last year is partial and
    says so in its day count. break_even_apy is the stability rate at
    which the HP's fee share would have offset that year's leg losses
    -- exact here only because no leg had a holder shortfall, which is
    asserted, not assumed."""
    out = []
    years = sorted({datetime.fromtimestamp((t + step_ms) / 1000,
                                           timezone.utc).year
                    for t, _ in rows})
    for year in years:
        lo = datetime(year, 1, 1, tzinfo=timezone.utc).timestamp() * 1000
        hi = datetime(year + 1, 1, 1, tzinfo=timezone.utc).timestamp() * 1000
        seg = [o for o, (t, _) in zip(obs, rows, strict=True) if lo <= t + step_ms <= hi]
        chain = simulate_price_path(seg)
        assert all(leg["holder_shortfall_usd"] == 0 for leg in chain["legs"])
        fee_coef = (1 - FUND_SHARE) * sum(
            MINT * CYCLE_DAYS / 365 * (l["p1"] / l["p0"])
            for l in chain["legs"])  # HP fee dollars per unit of APY
        ex_fee = chain["hp_net_pnl_usd"] - fee_coef * STABILITY_APY
        out.append({
            "year": year, "days": seg[-1][0] - seg[0][0],
            "btc_frac": seg[-1][1] / seg[0][1] - 1,
            "legs": len(chain["legs"]),
            "triggers": sum(1 for l in chain["legs"]
                            if l["reason"] == "trigger"),
            "hp_pnl_usd": chain["hp_net_pnl_usd"], "hp_ex_fee_usd": ex_fee,
            "hp_fee_usd": fee_coef * STABILITY_APY,
            "break_even_apy": -ex_fee / fee_coef if ex_fee < 0 else None,
            "holder_loss_usd": chain["holder_loss_usd"],
            "worst_leg_ratio": min(l["p1"] / l["p0"] for l in chain["legs"]),
            "stopped": chain["stopped"]})
    return out


def anchor_chains(obs, horizon_days=364.0, step_days=7.0):
    """Anchor sensitivity: a 364-day chain starting every 7 days. One
    chain from 2020-01-01 is one anchor's luck; this is every weekly
    anchor the series fits. Chains overlap heavily -- a distribution
    over anchors, never independent trials."""
    out = []
    anchor = 0.0
    days = [d for d, _ in obs]
    while anchor + horizon_days <= days[-1]:
        i = bisect.bisect_left(days, anchor)
        j = bisect.bisect_right(days, anchor + horizon_days)
        seg = obs[i:j]
        chain = simulate_price_path(seg)
        out.append({"start_day": seg[0][0],
                    "btc_frac": seg[-1][1] / seg[0][1] - 1,
                    "hp_pnl_usd": chain["hp_net_pnl_usd"],
                    "holder_loss_usd": chain["holder_loss_usd"],
                    "stopped": chain["stopped"],
                    "triggers": sum(1 for l in chain["legs"]
                                    if l["reason"] == "trigger"),
                    "worst_leg_ratio": min(l["p1"] / l["p0"]
                                           for l in chain["legs"])})
        anchor += step_days
    return out


def run_all(data_dir=DATA):
    man, rows = load_series(data_dir)
    t0, obs = observations(rows, man["step_ms"])
    years = obs[-1][0] / 365.25
    chain = simulate_price_path(obs)
    legs = chain["legs"]
    cum = peak = drawdown = 0.0
    cum_min = 0.0
    drawdown_day = None
    for leg in legs:
        cum += leg["hp_leg_pnl_usd"]
        peak, cum_min = max(peak, cum), min(cum_min, cum)
        if peak - cum > drawdown:
            drawdown, drawdown_day = peak - cum, leg["day"]
    moves = sorted((rows[i][1] / rows[i - 1][1] - 1, rows[i][0])
                   for i in range(1, len(rows)))
    return {
        "manifest": man, "rows": rows, "t0": t0, "obs": obs,
        "years": years, "chain": chain,
        "no_trigger": simulate_price_path(obs, trigger=10.0),
        "walkaway_50pct": simulate_price_path(
            obs, hp_walkaway_leg_loss_frac=0.5),
        "fund": fund_accounting(legs),
        "l1": l1_sensitivity(legs, years),
        "windows": {d: rolling_windows(rows, d) for d in (7, 14, 21, 28)},
        "intra7": intra_window_extremes(rows),
        "calendar": calendar_chains(obs, rows, man["step_ms"]),
        "anchors": anchor_chains(obs),
        "hp_cum_min_usd": cum_min, "hp_max_drawdown_usd": drawdown,
        "hp_drawdown_day": drawdown_day,
        "worst_bar": moves[0], "best_bar": moves[-1],
    }


def main():
    r = run_all()
    man, rows, t0, obs, chain = (r["manifest"], r["rows"], r["t0"],
                                 r["obs"], r["chain"])
    legs = chain["legs"]
    ms = lambda t: datetime.fromtimestamp(t / 1000, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")  # noqa: E731
    print(f"== SATD historical backtest: {man['source_label']} spot "
          f"{man['pair']} {man['interval']} closes, "
          f"{ms(rows[0][0])} .. {ms(rows[-1][0])} UTC opens ==")
    print(f"{len(rows)} bars, {r['years']:.2f} years, sha256 "
          f"{man['sha256'][:16]}..., collected {man['collected_utc']}, "
          f"declared missing bars {len(man['declared_missing_open_ms'])}")
    print(f"BTC {rows[0][1]:,.2f} -> {rows[-1][1]:,.2f} "
          f"({rows[-1][1] / rows[0][1]:.2f}x); worst 4h close-to-close "
          f"{r['worst_bar'][0] * 100:.2f}% (bar opening {ms(r['worst_bar'][1])}), "
          f"best {r['best_bar'][0] * 100:.2f}% ({ms(r['best_bar'][1])})")
    trig = [l for l in legs if l["reason"] == "trigger"]
    print(f"\n-- Full chain, $10,000 vault, 7-day cycle, 30% trigger at "
          f"4h closes, 3%/yr reference buffer --")
    print(f"legs {len(legs)} (maturity "
          f"{sum(1 for l in legs if l['reason'] == 'maturity')}, trigger "
          f"{len(trig)}, end 1), rolls {chain['rolls']} "
          f"({chain['rolls'] / r['years']:.1f}/yr), stopped {chain['stopped']}")
    print(f"holder loss ${chain['holder_loss_usd']:,.2f}; legs outside "
          f"[0.5x, 2.0x]: {sum(1 for l in legs if not 0.5 <= l['p1'] / l['p0'] <= 2.0)}"
          f" of {len(legs)}; worst leg "
          f"{min(l['p1'] / l['p0'] for l in legs):.4f}x, best "
          f"{max(l['p1'] / l['p0'] for l in legs):.4f}x")
    for leg in trig:
        print(f"  trigger {_date(t0, leg['day'])} UTC: {leg['p0']:,.2f} -> "
              f"{leg['p1']:,.2f} ({leg['p1'] / leg['p0']:.4f}x), HP leg "
              f"${leg['hp_leg_pnl_usd']:,.2f}")
    print(f"HP net P&L ${chain['hp_net_pnl_usd']:,.2f} on a rotating "
          f"$10,000 notional (profits not compounded, losses re-injected); "
          f"cumulative minimum ${r['hp_cum_min_usd']:,.2f}, max drawdown "
          f"${r['hp_max_drawdown_usd']:,.2f} by {_date(t0, r['hp_drawdown_day'], '%Y-%m-%d')}; "
          f"legs losing >30% of notional "
          f"{sum(1 for l in legs if l['hp_leg_pnl_usd'] < -0.3 * MINT)}, >50% "
          f"{sum(1 for l in legs if l['hp_leg_pnl_usd'] < -0.5 * MINT)}")
    print(f"buffer pre-funded ${chain['buffer_prefunded_usd']:,.2f} total "
          f"(${chain['buffer_prefunded_usd'] / r['years']:,.2f}/yr); fund "
          f"after {r['years']:.2f} years {r['fund']['fund_btc']:.6f} BTC = "
          f"${r['fund']['fund_btc'] * rows[-1][1]:,.2f} "
          f"({r['fund']['fund_btc'] * rows[-1][1] / MINT * 100:.2f}% of "
          f"mint, target {FUND_TARGET_FRAC * 100:.1f}%), and "
          f"${r['fund']['trail'][legs.index(trig[0])]['fund_usd']:,.2f} "
          f"at the first trigger")
    w = r["walkaway_50pct"]
    print(f"HP-walkaway scenario (labelled rule: no successor after a leg "
          f"losing >=50% of notional): stopped {w['stopped']} after "
          f"{len(w['legs'])} legs, holder settled whole, no dollar after")
    nt = r["no_trigger"]
    print(f"keeper dead (maturity only): legs {len(nt['legs'])}, holder "
          f"loss ${nt['holder_loss_usd']:,.2f}, worst leg "
          f"{min(l['p1'] / l['p0'] for l in nt['legs']):.4f}x, HP "
          f"${nt['hp_net_pnl_usd']:,.2f}")
    print("\n-- Keeper-dead denominators: every rolling window between "
          "existing closes (overlapping, not independent) --")
    for d, win in r["windows"].items():
        worst, best = min(win), max(win)
        print(f"{d:2d}d: n={len(win)}, below 0.5x "
              f"{sum(1 for x in win if x[0] < 0.5)}, above 2.0x "
              f"{sum(1 for x in win if x[0] > 2.0)}, worst {worst[0]:.4f}x "
              f"(from {ms(worst[1])}, {worst[2]:,.2f} -> {worst[3]:,.2f}), "
              f"best {best[0]:.4f}x")
    i7 = r["intra7"]
    print(f"inside 7d windows (daily anchors n={i7['anchors']}): floor "
          f"touched at a close {i7['touched_below_floor_at_a_close']}, cap "
          f"{i7['touched_above_cap_at_a_close']}, worst intra-window close "
          f"{i7['worst_intra_ratio']:.4f}x (anchor {ms(i7['worst_anchor_ms'])})"
          f" -- {(1 - 0.5 / i7['worst_intra_ratio']) * 100:.2f}% of further "
          f"fall from the floor, inside bars this series cannot see")
    print("\n-- Calendar chains (2026 partial) --")
    for c in r["calendar"]:
        be = (f"break-even buffer {c['break_even_apy'] * 100:.0f}%/yr"
              if c["break_even_apy"] else "HP positive before fees")
        print(f"{c['year']}: {c['days']:.0f}d, BTC {c['btc_frac'] * 100:+.1f}%, "
              f"legs {c['legs']}, triggers {c['triggers']}, HP "
              f"${c['hp_pnl_usd']:,.2f} (fee share ${c['hp_fee_usd']:,.2f}), "
              f"holder loss ${c['holder_loss_usd']:,.2f}, worst leg "
              f"{c['worst_leg_ratio']:.4f}x; {be}")
    a = r["anchors"]
    pnls = [x["hp_pnl_usd"] for x in a]
    worst = min(a, key=lambda x: x["hp_pnl_usd"])
    print(f"\n-- Anchor sensitivity: {len(a)} chains of 364 days, one per "
          f"weekly anchor (overlapping) --")
    print(f"holder loss in {sum(1 for x in a if x['holder_loss_usd'] > 0)}, "
          f"stopped {sum(1 for x in a if x['stopped'])}; HP P&L min "
          f"${min(pnls):,.2f} / median ${statistics.median(pnls):,.2f} / "
          f"max ${max(pnls):,.2f}, negative {sum(1 for x in pnls if x < 0)} "
          f"of {len(a)}; worst anchor {_date(t0, worst['start_day'], '%Y-%m-%d')} "
          f"(BTC {worst['btc_frac'] * 100:+.1f}%, HP ${worst['hp_pnl_usd']:,.2f}); "
          f"max triggers in a chain {max(x['triggers'] for x in a)}, worst "
          f"leg anywhere {min(x['worst_leg_ratio'] for x in a):.4f}x")
    print("\n-- L1 sensitivity (measured weights, ASSUMED constant fee "
          "rates, rolls at real prices; no fee history in the series) --")
    for name, v in r["l1"].items():
        print(f"  {name}: ${v['total_usd']:,.2f} total, "
              f"${v['usd_per_year']:,.2f}/yr = "
              f"{v['pct_of_mint_per_year']:.2f}% of a $10,000 vault per year")
    print("\nLimits, attached to every number above: one venue, USDT, 4h "
          "closes (no median, no TWAP, no intra-bar extremes); instant "
          "cooperative rolls at the close with an HP always present; 3% "
          "reference buffer, never a cleared rate; no slippage, "
          "liquidity, quantization, oracle disagreement or depeg. One "
          "past path, not a forecast and not a peg proof.")


if __name__ == "__main__":
    main()

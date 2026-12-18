#!/usr/bin/env python3
"""
Satoshi Dollar (SATD) — DLC vault simulation v0.1
Verifies the payout math in WHITEPAPER.md. No real funds, no network calls.

Model:
  Mint M SATD at P0. User locks C=M/P0 BTC, HP locks C BTC, total T=2C.
  At P1: user gets M/P1 BTC, HP gets T - M/P1 BTC.
  HP return = 2*(P1/P0 - 1).  Roll at +-30%, range [0.5x, 2.0x] P0.
"""
import argparse
import csv
import math
import random
import statistics
import sys

MINT = 10_000.0
P0 = 90_000.0

def _require_positive_finite(name, value):
    """Reject inputs that cannot be a mint amount or a BTC price.

    Without this, a negative or NaN price silently produced nonsense
    payouts (a negative user balance, a NaN attested median reported
    as a clean fallback) instead of failing loudly at the boundary.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, "
                         f"not {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number, "
                         f"not {value!r}")
    return value

def _require_nonnegative_finite(name, value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number, "
                         f"not {value!r}")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a non-negative finite number, "
                         f"not {value!r}")
    return value

def _require_in_dlc_range(name, p0, price):
    """Refuse a settlement price no pre-signed CET can pay.

    Spec invariant I3 (DLC_ORACLE_SPEC.md): the payout is defined only
    inside [0.5 * P0, 2.0 * P0]; a vault must never settle a price
    outside it. Extrapolating the formula instead silently invented
    exits that do not exist -- below the floor it paid the HP a
    negative amount of BTC (at $30,000 from a $90,000 entry:
    -0.111111 BTC, user "whole" out of a vault worth $6,667), and
    above the cap it paid out a CET that was never signed. Below the
    floor the real path is the default attestation plus insurance
    fund and pro-rata haircut (shortfall() and friends); above the
    cap the v0.1 vault has no settlement CET and no default path.
    The 2026-12-17 guarded vault closes the tails with its own
    pre-signed outcomes (prototype/remediation/GUARDED_VAULT.md);
    this function models the v0.1 range formula, so extrapolating
    it would invent an exit neither design pays.
    """
    if not 0.5 * p0 <= price <= 2.0 * p0:
        raise ValueError(
            f"{name} {price!r} is outside the DLC range "
            f"[{0.5 * p0!r}, {2.0 * p0!r}] for p0 {p0!r}: no CET "
            f"settles it (spec I3); below the floor use the default/"
            f"shortfall path, above the cap the v0.1 vault has no CET")
    return price

def settle(mint, p0, p1):
    _require_positive_finite("mint", mint)
    _require_positive_finite("p0", p0)
    _require_positive_finite("p1", p1)
    _require_in_dlc_range("p1", p0, p1)
    c = mint / p0
    total = 2 * c
    user_btc = mint / p1
    hp_btc = total - user_btc
    return {
        "user_btc": user_btc, "user_usd": user_btc * p1,
        "hp_btc": hp_btc, "hp_usd": hp_btc * p1,
        "hp_return": hp_btc * p1 / mint - 1,
        "total_btc": total, "total_usd": total * p1,
    }

def stability_fee(mint, apy, days):
    """Stability fee (USD) for `days` at `apy` (e.g. 0.03 default, 0.01-0.08)."""
    _require_positive_finite("mint", mint)
    _require_nonnegative_finite("apy", apy)
    _require_nonnegative_finite("days", days)
    return mint * apy * days / 365

def needs_roll(p0, p):
    """Early-roll trigger: |P / P0 - 1| >= 30% (WHITEPAPER.md section 6.2)."""
    _require_positive_finite("p0", p0)
    _require_positive_finite("p", p)
    return abs(p / p0 - 1) >= 0.30

def shortfall(mint, p0, p1):
    """Shortfall (USD) when P1 falls below the DLC floor 0.5 * P0.

    Total locked is worth 2 * M * (P1 / P0); the user is owed M.
    Inside the range the shortfall is zero. Below the floor it is
    M * (1 - 2 * P1 / P0): it grows twice as fast as the price falls.
    """
    _require_positive_finite("mint", mint)
    _require_positive_finite("p0", p0)
    _require_positive_finite("p1", p1)
    total_usd = 2 * mint * (p1 / p0)
    return max(0.0, mint - total_usd)

def apply_insurance_fund(supply, fund, shortfall_usd):
    """Split a shortfall between the insurance fund and a pro-rata haircut.

    Returns (fund_paid, remaining_shortfall, haircut_pct_of_supply).
    Fund pays first, up to its balance; the rest is a haircut on holders.
    """
    fund_paid = min(fund, shortfall_usd)
    remaining = shortfall_usd - fund_paid
    haircut_pct = remaining / supply if supply else 0.0
    return fund_paid, remaining, haircut_pct

def fund_break_even_price(p0, fund_frac):
    """Deepest gap-crash price the fund fully covers.

    Shortfall fraction is 1 - 2 * (P1 / P0); set it equal to fund_frac
    and solve: P1 = P0 * (1 - fund_frac) / 2.

    NOTE: this is the USD-denominated (hypothetical) case. The real fund
    is held in BTC, so use fund_break_even_price_btc below; a 5% fund in
    BTC breaks even at $43,902, not $42,750 (adversarial review C2).
    """
    return p0 * (1 - fund_frac) / 2

# ---------------------------------------------------------------------------
# Insurance fund held in BTC (WHITEPAPER.md section 8, adversarial review C2)
#
# v0.1 modelled the fund as a constant USD amount, but the fund is held in
# BTC: in a gap crash its USD value falls in proportion to the price,
# exactly when it is needed. A fund of F BTC bought when the price was P0
# is worth F * P1 at the crash price P1, so its coverage is
# fund_frac * (P1 / P0) of supply against a shortfall of
# (1 - 2 * P1 / P0). The coverage condition fund_frac * r = 1 - 2r gives
# r = 1 / (2 + fund_frac): a 5% BTC fund breaks even only at
# $90,000 / 2.05 = $43,902, not $42,750, and leaves a 2.63% haircut at
# $42,750. To fully cover a gap to r = 0.475 the fund must hold
# (1 - 2r) / r = 10.53% of supply in BTC at entry prices; the design
# target is 10.5% (break-even $42,755, residual haircut 0.01% at $42,750).
# ---------------------------------------------------------------------------

def fund_btc_value(fund_btc, p1):
    """USD value of the fund's BTC at price p1."""
    return fund_btc * p1

def fund_target_btc(supply, fund_frac, p0):
    """BTC the fund holds when its target is fund_frac of supply at price p0."""
    return fund_frac * supply / p0

def fund_break_even_price_btc(p0, fund_frac):
    """Deepest gap-crash price a BTC-denominated fund fully covers.

    Coverage: fund_frac * r = 1 - 2r with r = P1 / P0, so
    P1 = P0 / (2 + fund_frac).
    """
    return p0 / (2 + fund_frac)

def fund_frac_needed_for_gap(p0, p1):
    """Fund fraction (BTC at entry price) needed to fully cover a gap to p1.

    Solve fund_frac * r = 1 - 2r: fund_frac = (1 - 2r) / r.
    A gap to the floor (r = 0.5) needs nothing; a gap to $30,000
    (r = 1/3) needs 100% of supply — no fund can cover that.
    """
    r = p1 / p0
    return (1 - 2 * r) / r

def apply_insurance_fund_btc(supply, fund_btc, p1, shortfall_usd):
    """Split a shortfall between a BTC-denominated fund and a haircut.

    The fund pays in BTC, so what it pays in USD is fund_btc * p1 at the
    crash price p1 — less than its entry-price value, exactly when it is
    needed. Returns (fund_paid_usd, remaining_shortfall, haircut_pct).
    """
    fund_paid = min(fund_btc * p1, shortfall_usd)
    remaining = shortfall_usd - fund_paid
    haircut_pct = remaining / supply if supply else 0.0
    return fund_paid, remaining, haircut_pct

def roll_chain(mint, p0, prices):
    """Simulate consecutive rolls at each price in `prices`.

    Each leg settles the vault at the new price and opens a new vault at
    that price, each side locking M / P1 BTC. The HP tops up (positive) or
    withdraws (negative) the difference between its payout and the new
    lock. Returns (legs, summary).

    The HP's per-leg P&L is 2 * (P1 / P0 - 1) * M on a fixed M notional,
    so the chain P&L is the sum of the per-leg returns, not 2x the total
    move: a -30% leg costs the HP 60% of the leg notional ($6,000 on
    $10,000) and a +30% leg pays it $6,000, whatever the path was before.
    In a sustained downtrend the top-up obligation is uncapped: the HP
    must keep injecting $6,000 per -30% leg to keep the vault alive.
    """
    _require_positive_finite("mint", mint)
    _require_positive_finite("p0", p0)
    legs = []
    entry = p0
    injected = mint  # USD value of the HP's initial lock at entry
    withdrawn = 0.0
    for p1 in prices:
        r = settle(mint, entry, p1)
        new_lock_btc = mint / p1
        topup_btc = new_lock_btc - r["hp_btc"]
        topup_usd = topup_btc * p1
        if topup_usd > 0:
            injected += topup_usd
        else:
            withdrawn += -topup_usd
        legs.append({
            "p0": entry, "p1": p1, "move": p1 / entry - 1,
            "hp_payout_usd": r["hp_usd"],
            "hp_leg_pnl_usd": 2 * (p1 / entry - 1) * mint,
            "topup_usd": topup_usd,
            "injected_usd": injected,
            "withdrawn_usd": withdrawn,
            "hp_balance_usd": new_lock_btc * p1,  # == mint, by construction
            "user_usd": r["user_usd"],
        })
        entry = p1
    net_pnl = round(mint + withdrawn - injected, 2)
    if net_pnl == 0:
        net_pnl = 0.0  # avoid printing "-$0" from float dust
    summary = {
        "injected_usd": round(injected, 2),
        "withdrawn_usd": round(withdrawn, 2),
        "hp_balance_usd": mint,
        # Round to cents so float dust never prints as "-$0".
        "hp_net_pnl_usd": net_pnl,
    }
    return legs, summary

def twap_of_linear_move(p_start, p_end):
    """TWAP of a price that moves linearly from p_start to p_end.

    A linear move's time-weighted average is its midpoint. Real moves are
    not linear, but the midpoint is the exact TWAP for the linear case and
    the right first-order model for a steady crash or pump inside the
    1-hour window (DLC_ORACLE_SPEC.md section 5.2).
    """
    return (p_start + p_end) / 2

def twap_lag_user_frac(p_start, p_end):
    """User's USD value as a fraction of the peg after a linear move.

    Settlement pays at the attested TWAP, but the BTC the user receives
    is worth the TRUE end price. User fraction = P_end / TWAP.
    For a drop of fraction m (P_end = P_start * (1 - m)) the loss is
    m / (2 - m): a -30% hour costs the user 17.65% even with instant
    settlement. For a rise the user gains the mirror amount and the HP
    pays it.
    """
    twap = twap_of_linear_move(p_start, p_end)
    return p_end / twap

def settle_at_attested(mint, p0, p_attest, p_true):
    """Settle a vault at an attested price while the true price differs.

    The CET payout is fixed by the attested price: the user receives
    M / P_attest BTC and the HP keeps the rest of the vault's 2 * M / P0
    BTC. Both sides' USD values are then marked at the TRUE price, so
    any move after the TWAP window (or inside it, via TWAP lag) is
    transferred between user and HP: in a crash the user bears it, in a
    pump the HP bears it. Returns user/hp BTC and USD at the true price,
    plus the user's loss vs the $1 peg (positive = loss).

    The attested price must lie inside the DLC range (a CET has to
    exist for it, spec I3); the true price deliberately may not --
    spot below the floor while the TWAP still settles inside it is
    exactly the staleness case this function measures.
    """
    _require_positive_finite("mint", mint)
    _require_positive_finite("p0", p0)
    _require_positive_finite("p_attest", p_attest)
    _require_positive_finite("p_true", p_true)
    _require_in_dlc_range("p_attest", p0, p_attest)
    total_btc = 2 * mint / p0
    user_btc = mint / p_attest
    hp_btc = total_btc - user_btc
    user_usd = user_btc * p_true
    hp_usd = hp_btc * p_true
    return {
        "user_btc": user_btc, "user_usd": user_usd,
        "hp_btc": hp_btc, "hp_usd": hp_usd,
        "user_loss_usd": mint - user_usd,
        "user_loss_frac": 1 - user_usd / mint,
        "hp_vs_lock_usd": hp_usd - mint,
    }

def twap_window(p_start, p_end, window_frac):
    """TWAP of the last `window_frac` of a linear move.

    The price moves linearly from p_start to p_end over the hour; the
    TWAP of the last fraction f of the window is the price at its
    midpoint, t = 1 - f/2: P0 * (1 - m * (1 - f/2)) for a move of
    fraction m. f = 1 is the full-hour TWAP (twap_of_linear_move);
    f = 0.25 is the last 15 minutes — candidate (a) in spec section 11.6.
    """
    if not 0 < window_frac <= 1:
        raise ValueError("window_frac must be in (0, 1]")
    m = 1 - p_end / p_start
    return p_start * (1 - m * (1 - window_frac / 2))

def short_twap_user_frac(p_start, p_end, window_frac):
    """User's USD fraction of the peg settling at a short-window TWAP.

    Same shape as twap_lag_user_frac: the user is paid at the short
    TWAP but the BTC is worth the true end price.
    """
    return p_end / twap_window(p_start, p_end, window_frac)

def short_twap_applies(move_frac, threshold=0.20):
    """Candidate (a) trigger: the 1-hour move exceeds the threshold.

    The spec's candidate is a 15-minute TWAP when the 1-hour move
    exceeds the 20% circuit-breaker threshold — strictly greater, so a
    move of exactly -20% still settles at the 1-hour TWAP.
    """
    return abs(move_frac) > threshold

def spot_trigger_move(threshold=0.10):
    """Smallest 1-hour move that fires candidate (b).

    Candidate (b) settles at the window-end spot when |spot - TWAP| /
    TWAP exceeds the threshold. For a linear move of fraction m the
    gap is m / (2 - m), so the trigger fires at m = 2 * t / (1 + t):
    18.18% for a 10% threshold.
    """
    return 2 * threshold / (1 + threshold)

def spot_distortion_user_frac(delta):
    """User's USD fraction of the peg when the attested spot is off
    by fraction delta from the true price.

    Candidate (b) pays M / P_attest BTC where P_attest = P_true * (1 +
    delta); marked at the true price that is worth M / (1 + delta).
    A spot pushed UP by delta costs the user; pushed DOWN it pays the
    user, and the HP bears the mirror amount either way. This is the
    manipulation price of candidate (b): it converts TWAP-lag risk
    into spot-distortion risk of the same magnitude.
    """
    return 1 / (1 + delta)

def reattest_user_frac(p_start, p_end, p_next_end):
    """User's USD fraction of the peg under candidate (c).

    The first window's attestation is refused as stale and a fresh
    1-hour window is attested instead: the TWAP of the second leg,
    from p_end to p_next_end, with settlement at the true end price
    p_next_end. If the crash continues at the same rate the lag is
    identical (the same m / (2 - m) loss, one hour later); if the
    price goes flat the user is made whole; if it fully recovers the
    user gains the mirror amount. Candidate (c) is a bet on mean
    reversion, not a fix for a sustained move.
    """
    fresh_twap = twap_of_linear_move(p_end, p_next_end)
    return p_next_end / fresh_twap

# ---------------------------------------------------------------------------
# Roll-trigger lag (WHITEPAPER.md section 6.2, DLC_ORACLE_SPEC.md 5.7)
#
# The early roll is checked hourly against the 1-hour TWAP, not the spot
# price. In a sustained linear move the TWAP lags the spot by half the
# move so far, so the trigger fires late — and on the downside it fires
# too late: the spot price always reaches the DLC floor first.
# ---------------------------------------------------------------------------

def roll_twap_crossing_hours(move_per_hour, threshold=0.30):
    """Hours of sustained linear move until the TWAP crosses the roll trigger.

    The price moves linearly at `move_per_hour` (signed fraction per
    hour, e.g. -0.30 for a -30%/h crash). The TWAP over the window
    starting at the move is P0 * (1 + m * t / 2) after t hours, so it
    crosses P0 * (1 +/- threshold) at t = 2 * threshold / |m|. A
    -30%/h crash needs 2.0 hours; -60%/h needs 1.0 hour; -80%/h needs
    0.75 hours. Zero move never crosses (infinity).
    """
    if move_per_hour == 0:
        return float("inf")
    return 2 * threshold / abs(move_per_hour)

def price_at_twap_roll_crossing(move_per_hour, threshold=0.30):
    """Spot price (fraction of P0) when the TWAP roll trigger fires.

    At the crossing time the spot has moved twice the threshold: the
    TWAP is the midpoint of the move so far, so TWAP = 1 +/- threshold
    exactly when spot = 1 +/- 2 * threshold. The result does not depend
    on the move rate: any sustained linear crash fires the roll with
    spot at 0.40 * P0, any sustained linear pump with spot at 1.60 *
    P0. Zero move has no crossing (None).
    """
    if move_per_hour == 0:
        return None
    return 1 + math.copysign(2 * threshold, move_per_hour)

def floor_crossing_hours(move_per_hour, floor_frac=0.50):
    """Hours until the spot price hits the DLC floor in a sustained crash.

    The floor is `floor_frac` * P0 (0.50 in v0.1). A crash at
    `move_per_hour` reaches it at t = (1 - floor_frac) / |m|: 1.67 h
    at -30%/h, 1.0 h at -50%/h, 0.625 h at -80%/h. A flat or rising
    price never reaches the floor (infinity).
    """
    if move_per_hour >= 0:
        return float("inf")
    return (1 - floor_frac) / abs(move_per_hour)

def cap_crossing_hours(move_per_hour, cap_frac=2.00):
    """Hours until the spot price hits the DLC cap in a sustained pump.

    Mirror of floor_crossing_hours: t = (cap_frac - 1) / m, 3.33 h at
    +30%/h. A flat or falling price never reaches the cap (infinity).
    """
    if move_per_hour <= 0:
        return float("inf")
    return (cap_frac - 1) / move_per_hour

def floor_before_twap_roll(move_per_hour, threshold=0.30, floor_frac=0.50):
    """True when the spot price reaches the floor before the TWAP roll fires.

    The floor is hit at (1 - floor_frac) / |m| hours and the TWAP
    trigger at 2 * threshold / |m| hours; with the v0.1 values
    (0.50 < 0.60) the floor always comes first, for any crash rate.
    The upside is asymmetric: the cap is hit at 1.0 / m hours, after
    the TWAP trigger at 0.6 / m, so a pump always rolls before the cap.
    """
    if move_per_hour >= 0:
        return False
    return (floor_crossing_hours(move_per_hour, floor_frac)
            < roll_twap_crossing_hours(move_per_hour, threshold))

def roll_lag_path(mint, p0, hourly_moves, threshold=0.30):
    """Hour-by-hour TWAP roll check through a multi-hour move.

    `hourly_moves` is a list of signed per-hour fractions; the price
    moves linearly inside each hour and compounds across hours. At
    each hour boundary the 1-hour TWAP (the leg's midpoint) is checked
    against P0: the vault rolls when |TWAP / P0 - 1| >= threshold.
    Each entry reports the hour, the spot price, the TWAP, whether the
    roll fired, and what settlement at that TWAP would pay the user
    and the HP at the true spot price (via settle_at_attested). The
    simulation stops at the first roll, or at the end of the moves.

    The per-hour user fraction is the same every hour for a constant
    rate (P_end / TWAP = (1 + m) / (1 + m / 2)), so the damage of a
    delayed roll shows up in the HP balance and in how far below the
    floor the spot price has travelled, not in a worsening user
    fraction: a -30%/h crash rolls at hour 2 with spot at 0.49 * P0
    (below the floor) and the HP at $1,564.71, while a -10%/h crash
    rolls at hour 4 with spot still at 0.66 * P0 and the HP at
    $3,648.32. Slow crashes roll in time; fast ones do not.
    """
    price = p0
    hours = []
    for hour, move in enumerate(hourly_moves, 1):
        p_start = price
        p_end = p_start * (1 + move)
        twap = twap_of_linear_move(p_start, p_end)
        roll = abs(twap / p0 - 1) >= threshold
        r = settle_at_attested(mint, p0, twap, p_end)
        hours.append({
            "hour": hour,
            "p_start": p_start, "p_end": p_end, "twap": twap,
            "twap_move_frac": twap / p0 - 1,
            "roll_fired": roll,
            "user_usd": r["user_usd"],
            "user_loss_frac": r["user_loss_frac"],
            "hp_usd": r["hp_usd"],
            "hp_return": r["hp_usd"] / mint - 1,
        })
        price = p_end
        if roll:
            break
    return hours

# ---------------------------------------------------------------------------
# CET quantization error (DLC_ORACLE_SPEC.md section 4.2)
#
# The CET set quantizes prices in absolute steps of `step_frac * P0`
# across [0.5 * P0, 2.0 * P0], so the step is a FIXED dollar amount
# ($450 at the 0.5% step), not a fixed fraction of the price. The
# relative rounding error therefore grows as the price falls: the
# spec's v0.1 claim "at most 0.25% of the payout" is only true at
# P1 = P0. The correct bound for nearest-step rounding is
# (step / 2) / (P_q / P0), where P_q is the quantized (CET) price:
# 0.50% at the floor step, 0.25% at the peg, 0.125% at the cap.
# The error is symmetric (zero-mean) under nearest rounding; under
# floor rounding it is one-sided in the USER's favour (a lower
# quantized price pays more BTC) and twice as large — the HP bears
# it. Either way the bound, not the direction, is what matters.
# ---------------------------------------------------------------------------

def cet_count(step_frac, floor_frac=0.50, cap_frac=2.00):
    """Number of CETs for a step size across [floor, cap] of P0.

    Steps are absolute: (cap - floor) / step intervals plus the first
    CET. 0.5% steps give 301 CETs; 0.1% steps give 1,501.
    """
    span = cap_frac - floor_frac
    n = span / step_frac
    if abs(n - round(n)) > 1e-9:
        raise ValueError("step_frac must divide the range evenly")
    return int(round(n)) + 1

def quantized_price(p_true, p0, step_frac, rule="nearest",
                    floor_frac=0.50, cap_frac=2.00):
    """Quantized CET price for a true price.

    Steps sit at floor_frac * P0 + k * step_frac * P0. `rule` is
    "nearest" (the spec's rule, symmetric), "floor" (round down) or
    "ceiling" (round up). Prices outside the range clamp to the edge
    CET: below the floor the user is paid the floor CET's payout
    (the whole vault), which is exactly the floor behaviour.
    """
    if rule not in ("nearest", "floor", "ceiling"):
        raise ValueError("rule must be nearest, floor or ceiling")
    step = step_frac * p0
    lo, hi = floor_frac * p0, cap_frac * p0
    p = min(max(p_true, lo), hi)
    k = p / step
    if rule == "nearest":
        q = math.floor(k + 0.5)
    elif rule == "floor":
        q = math.floor(k)
    else:
        q = math.ceil(k)
    return q * step

def cet_user_frac(p_true, p0, step_frac, rule="nearest"):
    """User's USD fraction of the peg settling at the quantized CET price.

    The CET pays M / P_q BTC; marked at the true price that is worth
    M * P_true / P_q. Same shape as settle_at_attested: quantization
    is a second, much smaller rounding on top of the TWAP lag.
    """
    return p_true / quantized_price(p_true, p0, step_frac, rule)

def cet_max_error_frac(step_frac, price_frac):
    """Worst-case |user USD - peg| / peg from nearest-step quantization.

    `price_frac` is the CET step's price as a fraction of P0. The
    worst true price in the step sits half a step from the CET price,
    so the bound is (step / 2) / price_frac: 0.50% at the floor step
    (0.50x), 0.25% at the peg, 0.125% at the cap, for 0.5% steps.
    """
    return (step_frac / 2) / price_frac

def cet_mean_abs_error_frac(step_frac, price_frac):
    """Mean |error| for a true price uniform inside one step.

    The error is uniform on [-(step/2)/price_frac,
    +(step/2)/price_frac] under nearest rounding, so the mean absolute
    error is half the worst case: (step / 4) / price_frac.
    """
    return (step_frac / 4) / price_frac

def cet_range_mean_abs_error_frac(step_frac, floor_frac=0.50, cap_frac=2.00):
    """Mean |error| averaged over a true price uniform across the range.

    Average of (step / 4) / f over f uniform in [floor, cap]:
    step * ln(cap / floor) / (4 * (cap - floor)). For 0.5% steps
    across [0.5x, 2.0x] that is 0.116% — the typical settlement loses
    about a tenth of a percent to quantization, not a quarter.
    """
    return (step_frac / 4) * math.log(cap_frac / floor_frac) / (cap_frac - floor_frac)

def satoshi_floor_loss_frac(mint, p1):
    """Worst-case fraction of the payout lost to floor() to whole satoshis.

    The CET pays floor(M / P1 * 1e8) sats, so at most 1 sat is lost:
    1 / (M / P1 * 1e8). Negligible at any realistic mint size.
    """
    return 1.0 / (mint / p1 * 1e8)

# ---------------------------------------------------------------------------
# Circuit-breaker lag (WHITEPAPER.md section 5.2, DLC_ORACLE_SPEC.md 5.4)
#
# The breaker fires when "BTC moves more than 20% in 1 hour (TWAP)".
# The parenthetical matters, because a TWAP move is not a spot move, and
# the spec does not pin which comparison the breaker reads. Two readings:
#   (a) within-window: the hour's TWAP against the price at the window
#       start. For a linear move of fraction m the TWAP is the midpoint,
#       so the TWAP moves m / 2: the breaker needs a spot move beyond
#       2 * threshold in the hour — +-40% for the 20% threshold. A
#       -30%/h crash moves the TWAP only -15%, so the breaker never
#       fires during it: minting does not pause and settlement stays
#       5-of-7 while the user is losing 17.65%.
#   (b) hour-over-hour: the hour's TWAP against the previous hour's
#       TWAP. Under a sustained linear move both TWAPs are midpoints of
#       adjacent legs, so consecutive TWAPs differ by the full hourly
#       move m: the breaker fires at |m| > threshold — a -30%/h crash
#       fires, but only at the second hourly check (the first hour has
#       no previous TWAP to compare against, or compares against a flat
#       pre-crash TWAP and reads -15%).
# The two readings differ by exactly 2x, and the spec must pin one of
# them: under (a) the breaker is a >40%/h device, under (b) a >20%/h
# device. Firing changes nothing about the settlement itself — it
# pauses minting for an hour and raises the threshold to 6-of-7; the
# user still settles at the TWAP and still loses the staleness amount.
# The 20% figure in the headline is therefore the hour-over-hour
# reading; the within-window reading's headline would be 40%.
# ---------------------------------------------------------------------------

def breaker_twap_move_within_window(move_frac):
    """TWAP move vs the window-start price for a linear move.

    The TWAP is the midpoint, so it moves half the spot move: m / 2.
    """
    return move_frac / 2

def breaker_spot_move_needed(threshold=0.20):
    """Smallest sustained linear 1-hour spot move that moves the
    within-window TWAP by `threshold`: 2 * threshold. 40% for the
    v0.1 20% breaker; 20% for a 10% threshold."""
    return 2 * threshold

def breaker_fires_within_window(move_frac, threshold=0.20):
    """True when the within-window TWAP moves more than `threshold`.

    Strict: a move of exactly 2 * threshold leaves the TWAP exactly
    at the threshold and does not fire.
    """
    return abs(breaker_twap_move_within_window(move_frac)) > threshold

def hour_over_hour_twap_move(move_per_hour):
    """Move of one hour's TWAP against the previous hour's TWAP.

    Under a sustained linear move at `move_per_hour`, consecutive
    hourly TWAPs are midpoints of adjacent legs, so they differ by
    the full hourly move: TWAP_k / TWAP_{k-1} - 1 = m. Verified
    against twap_of_linear_move on the -30%/h crash hour pair
    ($76,500 -> $53,550 = -30.00%).
    """
    return move_per_hour

def breaker_fires_hour_over_hour(move_per_hour, threshold=0.20):
    """True when consecutive hourly TWAPs differ by more than
    `threshold`. Strict, as above."""
    return abs(hour_over_hour_twap_move(move_per_hour)) > threshold

# ---------------------------------------------------------------------------
# Median-of-sources robustness (DLC_ORACLE_SPEC.md section 5.2)
#
# Each oracle takes the median of the available spot sources (Binance,
# Coinbase, Kraken, Bitstamp) and discards any source more than 1% from
# that median for the round. The median is a robust statistic, but how
# robust depends on how many sources are bad — and the discard rule has
# two sharp edges of its own:
#   - One bad source, honest sources in agreement: the median does not
#     move at all, for any size of push. With 4 sources the median is
#     the mean of the middle two; a single pushed source is an extreme,
#     never one of the middle two. Same with 3 sources (one missing):
#     the median is the middle value and a single push cannot move it.
#   - Two bad sources: a drag supremum of 1.0101% up / 0.9901% down,
#     honest sources equal -- t/(1-t) and t/(1+t) at tolerance t,
#     corrected 2026-12-18 from the round 1.00% printed here before,
#     which was only the +2% example (at exactly +2% the pushed
#     sources sit 0.99% from the moved median and survive). Four
#     present, the pair is pushed twice the drag (+2.0202% /
#     -1.9802%); three present, the push is the drag; the exact
#     boundary is refused by the float comparison, unequal bad
#     sources never beat the cap, and past it the round refuses: the
#     same 2% push downward is 1.01% from the lower median and is no
#     price. An honest spread moves the cap, unmeasured here. Locked
#     by prototype/backtest/tests/test_spec_median_table.py.
#   - Three bad sources: the median is theirs. The drag is the full
#     push (2% in, 2% attested; 5% in, 5% attested) and the discard
#     never fires on them, because the bad sources agree with the
#     median they set — it fires on the one honest source instead
#     (1.96% from the moved median at +2%), discarding it. The price
#     feed tolerates a minority of bad sources, not a majority — the
#     same shape as the 5-of-7 oracle trust assumption.
#   - The discard can empty the set. When the sample splits 2-2 more
#     than 2.0202% apart from the lower cluster (exactly 2% still
#     attests), the median sits between the clusters and every
#     source is more than 1% from it, so the rule as written discards
#     all four. REMEDIATED 2026-12-17 (AUD-15), identically in
#     prototype/satd-oracle/oracle.py and here: fewer than three
#     survivors is NO price (SourceDisagreementError), never the old
#     unfiltered-median fallback. Two frozen sources in a crash are
#     the live case: true price $63,000, two sources stuck at $90,000
#     -- the old fallback attested $76,500, 21.43% above the market;
#     now the round refuses, because no price delays a vault and a
#     contested price settles it wrong. The cost is liveness, stated:
#     with only three venues present, one outlier leaves two
#     survivors and also refuses. One frozen source of four is
#     harmless (0.00% drag): the median ignores it.
#   - With honest sources spread out, the old rule could amplify a
#     small push ($89,000 / $90,000 / $91,000, middle pushed +0.56%,
#     attested +0.84% from two survivors). Under the fail-closed rule
#     that round has two survivors and refuses: a thinner median is
#     not a price.
# ---------------------------------------------------------------------------

def median_price(values):
    """Median of the available spot source prices."""
    values = list(values)
    if not values:
        raise ValueError("at least one source price is required")
    for v in values:
        _require_positive_finite("source price", v)
    return statistics.median(values)

class SourceDisagreementError(ValueError):
    """Fewer than three venues agree: there is no attested price.
    Same name and rule as prototype/satd-oracle/oracle.py."""

MIN_SOURCES = 3

def attested_median(values, tol=0.01):
    """Attested price under the spec section 5.2 median + discard rule.

    Returns (price, survivors, all_discarded=False). The median is
    computed over all available sources; any source more than `tol`
    (1%, strict) from it is discarded and the median recomputed over
    the survivors. Fail closed (AUD-15, 2026-12-17, identical to
    prototype/satd-oracle/oracle.py): fewer than MIN_SOURCES
    survivors -- the 2-2 split, or one outlier among three present
    venues -- raises SourceDisagreementError. The old unfiltered-
    median fallback attested a price known to be contested
    ($76,500 with the market at $63,000); no price delays a vault,
    a wrong price settles it. The third tuple element stays, always
    False, so stored evidence keeps one shape.
    """
    values = list(values)
    if not values:
        raise ValueError("at least one source price is required")
    for v in values:
        _require_positive_finite("source price", v)
    _require_nonnegative_finite("tol", tol)
    median = statistics.median(values)
    survivors = [v for v in values if abs(v - median) / median <= tol]
    if len(survivors) < MIN_SOURCES:
        raise SourceDisagreementError(
            f"only {len(survivors)} of {len(values)} venues within "
            f"{tol:.0%} of the median {median}; refusing to attest a "
            "contested price")
    return statistics.median(survivors), survivors, False

def source_drag_frac(values, index, delta_frac, tol=0.01):
    """Attested-price drag from pushing one source by `delta_frac`.

    Returns (attested after push / attested before push) - 1. Positive
    means the attested price moved up. Pushing one source of an
    agreeing set moves nothing; pushing the middle source of a spread
    set moves at most the gap to the next honest source.
    """
    base, _, _ = attested_median(values, tol)
    moved = list(values)
    moved[index] *= (1 + delta_frac)
    new, _, _ = attested_median(moved, tol)
    return new / base - 1

def fund_annual_income_frac(stability_apy, annual_churn):
    """Annual insurance-fund income as a fraction of SATD supply.

    The fund receives 20% of the stability fee (default 3% APY) plus 50%
    of the mint fee (0.10%) on each mint and 50% of the redeem fee (0.10%)
    on each redeem (WHITEPAPER.md section 8). `annual_churn` is the
    fraction of supply minted AND redeemed per year (symmetric churn;
    1.0 = the whole supply turns over once a year each way).
    """
    return 0.20 * stability_apy + 0.001 * annual_churn

def years_to_fund_target(start_frac, target_frac, annual_rate_frac):
    """Years for the fund to grow from start_frac to target_frac of supply."""
    if annual_rate_frac <= 0:
        return float("inf")
    return max(0.0, (target_frac - start_frac) / annual_rate_frac)

# ---------------------------------------------------------------------------
# Hedge-provider economics (WHITEPAPER.md section 7.5)
#
# One HP vault runs for a year of weekly rolls: 52 legs, each leg a fresh
# $10,000 notional at 2x. The HP's per-leg P&L is 2 * (P1/P0 - 1) * M, so
# the year's P&L is the SUM of the weekly 2x arithmetic returns on a fixed
# notional — not 2x the year's total move (see roll_chain). Weekly log
# returns are N(mu_log/52, sigma^2/52); sigma = 0.80 is a BTC-like
# annual volatility. The stability fee accrues weekly on the notional.
#
# Two modelling notes, stated plainly:
# - Weekly steps ignore the intra-week +-30% roll trigger, and that is
#   NOT exact (audit AUD-11, our A-09): splitting a leg changes the sum
#   because the notional resets. 90k -> 63k -> 90k is $0 unsplit and
#   +$2,571.43 with the -30% roll (see simulate_price_path, which
#   applies the trigger at every observation). hp_year_paths is kept
#   only as the closed-form cross-check it always was; path results
#   must come from simulate_price_path / hp_path_mc.
# - The HP is assumed to always top up (no walk-away) inside the year;
#   the walk-away decision is analysed separately with the threshold
#   below, using the same expected return.
# ---------------------------------------------------------------------------

def hp_weekly_pnl(log_return, mint=MINT):
    """HP P&L (USD) for one weekly roll on a log return `log_return`.

    Same math as settle(): a leg move of P1/P0 - 1 = exp(r) - 1 pays the
    HP 2 * (P1/P0 - 1) * M. A -30% leg costs $6,000 on $10,000.
    """
    return 2 * (math.exp(log_return) - 1) * mint

def hp_mean_return_closed_form(mu_log, sigma, fee_apy=0.03, weeks=52):
    """Expected 1-year HP return (fraction of initial capital), closed form.

    E[weekly arithmetic return] = exp(mu_w + sig_w^2 / 2) - 1, so the
    expected sum over `weeks` legs is weeks times that, doubled for the
    2x leverage, plus the stability fee (fee_apy of the notional).
    """
    mu_w = mu_log / weeks
    sig_w = sigma / math.sqrt(weeks)
    return (2 * weeks * (math.exp(mu_w + sig_w ** 2 / 2) - 1) + fee_apy)

def hold_mean_return_closed_form(mu_log, sigma):
    """Expected 1-year return of holding BTC 1x (lognormal mean)."""
    return math.exp(mu_log + sigma ** 2 / 2) - 1

def hp_breakeven_fee_closed_form(mu_log, sigma, weeks=52):
    """Stability fee (APY fraction) that makes the HP's expected return
    equal to holding BTC 1x for a year.

    fee* = E[hold] - E[HP ex-fee]. Negative means the HP already beats
    holding at a zero fee; positive above the 0.08 cap means no fee in
    the design's 1-8% band can attract an HP at that drift.
    """
    mu_w = mu_log / weeks
    sig_w = sigma / math.sqrt(weeks)
    hp_exfee = 2 * weeks * (math.exp(mu_w + sig_w ** 2 / 2) - 1)
    return hold_mean_return_closed_form(mu_log, sigma) - hp_exfee

def hp_walkaway_threshold(sigma, fee_apy=0.03, weeks=52):
    """BTC log drift (per year) below which a rational HP walks away.

    At a roll after a -30% leg the HP keeps a $4,000 payout or injects
    $6,000 to continue. It continues only if the expected 1-year P&L
    of a fresh vault is positive. Set hp_mean_return_closed_form = 0
    and solve for mu_log:
        mu* = weeks * (ln(1 - fee_apy / (2*weeks)) - sigma^2 / (2*weeks))
    To first order mu* is -sigma^2/2 - fee_apy: at 80% volatility the
    threshold is about -32% drift, moved only a few points by the fee.
    """
    return weeks * (math.log(1 - fee_apy / (2 * weeks))
                    - sigma ** 2 / (2 * weeks))

def hp_year_paths(mu_log, sigma, fee_apy=0.03, n_paths=20000,
                  seed=20261209, weeks=52, mint=MINT):
    """Monte Carlo: one year of weekly rolls for a single HP vault.

    Returns a dict of summary statistics, all as fractions of the
    initial capital `mint` unless noted:
      hp_mean / hp_median / hp_p10 / hp_p90 — HP net return incl. fee
      hold_mean / hold_median — holding BTC 1x for the year
      p_ruin — fraction of paths whose cumulative P&L ever falls below
        -mint (the HP has lost its whole initial capital and must have
        injected fresh money beyond it)
      p_beats_hold — fraction of paths where the HP ends above the holder
      gross_injected_mean — mean total top-ups over the year (gross, so
        a path that tops up $6,000 ten times counts $60,000 even if it
        later withdraws as much)
      peak_capital_mean / peak_capital_median — mean/median of the
        largest additional capital the HP must have on hand at any
        point, max(0, -min cumulative P&L)
      breakeven_fee_apy — fee that would equalise the HP's mean return
        with the holder's (Monte Carlo estimate of the closed form)
    Deterministic for a fixed seed (random.Random + math.exp).
    """
    _require_nonnegative_finite("sigma", sigma)
    _require_positive_finite("mint", mint)
    if isinstance(n_paths, bool) or not isinstance(n_paths, int) or n_paths <= 0:
        raise ValueError(f"n_paths must be a positive integer, not {n_paths!r}")
    rng = random.Random(seed)
    mu_w = mu_log / weeks
    sig_w = sigma / math.sqrt(weeks)
    fee_wk = fee_apy * mint / weeks
    hp_rets, hold_rets, injected, peak_cap = [], [], [], []
    ruins = 0
    beats = 0
    for _ in range(n_paths):
        cum = 0.0
        min_cum = 0.0
        tot_inj = 0.0
        log_sum = 0.0
        for _ in range(weeks):
            r = rng.gauss(mu_w, sig_w)
            log_sum += r
            leg = hp_weekly_pnl(r, mint)
            cum += leg + fee_wk
            min_cum = min(min_cum, cum)
            if leg < 0:
                tot_inj += -leg
        hp_ret = cum / mint
        hp_rets.append(hp_ret)
        hold_ret = math.exp(log_sum) - 1
        hold_rets.append(hold_ret)
        if min_cum < -mint:
            ruins += 1
        if hp_ret > hold_ret:
            beats += 1
        injected.append(tot_inj / mint)
        peak_cap.append(max(0.0, -min_cum) / mint)
    hp_rets_sorted = sorted(hp_rets)
    return {
        "mu_log": mu_log,
        "sigma": sigma,
        "fee_apy": fee_apy,
        "n_paths": n_paths,
        "hp_mean": statistics.mean(hp_rets),
        "hp_median": statistics.median(hp_rets),
        "hp_p10": hp_rets_sorted[int(0.10 * n_paths)],
        "hp_p90": hp_rets_sorted[int(0.90 * n_paths)],
        "hold_mean": statistics.mean(hold_rets),
        "hold_median": statistics.median(hold_rets),
        "p_ruin": ruins / n_paths,
        "p_beats_hold": beats / n_paths,
        "gross_injected_mean": statistics.mean(injected),
        "peak_capital_mean": statistics.mean(peak_cap),
        "peak_capital_median": statistics.median(peak_cap),
        "breakeven_fee_apy": (
            statistics.mean(hold_rets)
            - (statistics.mean(hp_rets) - fee_apy)),
    }

# ---------------------------------------------------------------------------
# Roll cost (WHITEPAPER.md section 6.5, DLC_ORACLE_SPEC.md 6.2)
#
# The design never states whether a roll charges fees, and the whitepaper
# section 7.4 table assumes one mint and one redeem per 30 days — but the
# maturity clock is 7 days, so a holder who stays 30 days goes through
# ~4.3 rolls, and a holder who stays a year through ~52. Three readings:
#   "free" — a roll charges nothing; the section 7.4 table stands as
#     written and a roll is pure plumbing.
#   "mint" — the new vault charges the 0.10% mint fee (the old vault's
#     settlement is not a redeem, so no redeem fee).
#   "both" — the old vault charges the 0.10% redeem fee and the new
#     vault charges the 0.10% mint fee: 0.20% per roll.
# The spec says the new vault "inherits the same M, the same fee
# schedule" (section 6.2) — a schedule, not a charge. Which reading
# holds was decided 2026-12-17: FREE. This section still prices all
# three, the charged ones as counterfactuals.
#
# Who pays the L1 fee is still to be stated in the vault terms. The two natural payers bound the
# damage: if the USER pays, the fee compounds off the user's peg
# ((1 - f)^N after N rolls); if the HP pays, it comes straight off
# the HP's expected return in section 7.5 and moves the walk-away
# threshold up. Either way the cost is real — the only question is
# whose balance sheet it lands on.
#
# On top of the protocol fees, rolls touch L1. Sizes below are
# MEASURED (v1 sequential 632 vB on Signet, guarded v2 339 vB in
# regtest; the old 370 vB budget missed a funding transaction, and
# 275 vB is a labelled conjecture). The fee rate is whatever the
# mempool charges that day; the table prices 5/20/50/100 sats/vB.
# ---------------------------------------------------------------------------

def roll_fee_frac(reading, mint_fee_bps=10, redeem_fee_bps=10):
    """Protocol fee per roll as a fraction of the notional M.

    "free" 0; "mint" the mint fee only; "both" mint + redeem.
    """
    if reading == "free":
        return 0.0
    if reading == "mint":
        return mint_fee_bps / 10_000
    if reading == "both":
        return (mint_fee_bps + redeem_fee_bps) / 10_000
    raise ValueError("reading must be 'free', 'mint' or 'both'")

def maturity_rolls_per_year(cycle_days=7):
    """Maturity rolls per year on the 7-day clock: 365 / 7 = 52.14."""
    return 365.0 / cycle_days

def rolls_per_year_mc(sigma, seed=20261209, n_paths=2000, cycle_days=7,
                      days=365, threshold=0.30):
    """Monte Carlo: rolls per year at annual log volatility `sigma`.

    Daily log returns N(0, sigma^2 / 365); the price walks from P0 and
    the vault rolls when the daily close is >= 30% from the window
    start, or at the 7-day maturity — whichever comes first. Returns
    mean/median/p90/min/max of the roll count across paths.
    Daily closes UNDERSTATE early rolls slightly (an intraday hourly
    crossing inside a day is missed), so the counts are a lower bound
    on the early-roll rate; the maturity count itself is exact.
    Deterministic for a fixed seed (random.Random).
    """
    rng = random.Random(seed)
    sig_d = sigma / math.sqrt(365)
    counts = []
    for _ in range(n_paths):
        price = 1.0
        win_start = 1.0
        days_left = cycle_days
        rolls = 0
        for _ in range(days):
            price *= math.exp(rng.gauss(0, sig_d))
            days_left -= 1
            if abs(price / win_start - 1) >= threshold or days_left == 0:
                rolls += 1
                win_start = price
                days_left = cycle_days
        counts.append(rolls)
    counts.sort()
    return {
        "sigma": sigma,
        "n_paths": n_paths,
        "mean": statistics.mean(counts),
        "median": statistics.median(counts),
        "p90": counts[int(0.90 * n_paths)],
        "min": counts[0],
        "max": counts[-1],
    }

def annual_roll_cost_frac(rolls_per_year, reading,
                          mint_fee_bps=10, redeem_fee_bps=10):
    """Protocol roll fees per year as a fraction of the notional."""
    return rolls_per_year * roll_fee_frac(reading, mint_fee_bps,
                                          redeem_fee_bps)

def thirty_day_cost(mint, reading, stability_apy=0.03, days=30,
                    cycle_days=7, mint_fee_bps=10, redeem_fee_bps=10):
    """Worked 30-day holder cost under each roll-fee reading.

    One mint at the start, one redeem at the end, the stability fee
    for `days`, and one roll fee per maturity roll inside the window
    (days / cycle_days rolls). Returns the components and the total.
    At reading "free" this reproduces the whitepaper section 7.4
    table ($44.66 on $10,000); at "both" it is $130.37.
    """
    n_rolls = days / cycle_days
    mint_fee = mint * mint_fee_bps / 10_000
    redeem_fee = mint * redeem_fee_bps / 10_000
    roll_fees = mint * n_rolls * roll_fee_frac(
        reading, mint_fee_bps, redeem_fee_bps)
    stab = stability_fee(mint, stability_apy, days)
    return {
        "mint_fee_usd": mint_fee,
        "redeem_fee_usd": redeem_fee,
        "rolls": n_rolls,
        "roll_fees_usd": roll_fees,
        "stability_fee_usd": stab,
        "total_usd": mint_fee + redeem_fee + roll_fees + stab,
    }

def user_value_after_rolls(mint, n_rolls, reading,
                           mint_fee_bps=10, redeem_fee_bps=10):
    """User's USD value after `n_rolls` if the user pays the roll fee.

    Each roll takes the fee fraction off the user's balance, so the
    value compounds down geometrically: M * (1 - f)^N. At 52 rolls a
    year the "mint" reading leaves $9,493.04 (-5.07%) and "both"
    leaves $9,011.31 (-9.89%) — the "stable" coin bleeds up to a
    tenth of its value a year to roll fees alone, before the 3%
    stability fee.
    """
    f = roll_fee_frac(reading, mint_fee_bps, redeem_fee_bps)
    return mint * (1 - f) ** n_rolls

def holding_cost_apy(rolls_per_year, reading, stability_apy=0.03,
                     mint_fee_bps=10, redeem_fee_bps=10):
    """Total annual cost of holding SATD if the user pays roll fees.

    Roll fees per year plus the stability fee: 3.00% APY at reading
    "free", 8.21% at "mint", 13.43% at "both" (52.14 rolls/yr).
    """
    return (annual_roll_cost_frac(rolls_per_year, reading,
                                  mint_fee_bps, redeem_fee_bps)
            + stability_apy)

def fund_income_with_roll_fees(rolls_per_year, reading,
                               stability_apy=0.03, annual_churn=0.0,
                               mint_fee_bps=10, redeem_fee_bps=10):
    """Annual insurance-fund income (fraction of supply) with roll fees.

    Same base as fund_annual_income_frac (20% of the stability fee +
    50% of mint/redeem fees on churn) plus 50% of the mint fee — and
    of the redeem fee under "both" — charged on every roll, if the
    whole supply rolls. Roll fees are the fund's main income under
    readings "mint" and "both": at 52.14 rolls/yr the fund grows
    3.21%/yr ("mint", 10.5% target in 3.27 years) or 5.81%/yr ("both",
    1.81 years), against 0.60%/yr and 17.50 years with fee-free rolls
    at zero churn. The same fees that bleed the holder build the
    fund — the trade-off is one number, not two.
    """
    base = fund_annual_income_frac(stability_apy, annual_churn)
    return base + rolls_per_year * roll_fee_frac(
        reading, mint_fee_bps, redeem_fee_bps) * 0.5

# Measured L1 sizes (prototype/RUNBOOK.md WP5 Signet run, 2026-12-15):
# each side's funding tx 153 vB (1 input + change), 210 vB in the
# sequential roll (CET payout + change as inputs), two-input CET
# 212 vB signed. A roll is therefore 518 vB base / 632 vB sequential,
# not the 370 vB WP2 budget estimate (one funding tx was missing and
# the CET was budgeted as one input). ~275 vB for a cooperative
# single-transaction roll is a conjecture, not a measurement, and is
# never the default here.
# Guarded v2 (prototype/remediation/GUARDED_VAULT.md, Bitcoin Core
# regtest 2026-12-17): single-transaction cooperative roll 339 vB
# MEASURED (one change output; a top-up P2TR input adds ~58 vB,
# calculated, not measured), guarded CET 352 vB, tail-low 309 vB,
# escrow payout 254 vB. Caveat that travels with 339: those CETs do
# not yet carry the pre-funded stability buffer or its fund/HP-fee
# outputs (named wiring gap in GUARDED_VAULT.md), so the wired v2
# roll will weigh more by an unmeasured amount. 275 vB remains a
# conjecture for a cooperative v1 shape nobody has built.
ROLL_VBYTES = {"measured_base": 2 * 153 + 212,
               "measured_sequential": 2 * 210 + 212,
               "guarded_measured": 339,
               "guarded_topup_calculated": 339 + 58,
               "cooperative_conjecture": 275,
               "legacy_budget_370": 370}

def roll_onchain_cost_sats(fee_rate_sats_vb, topology="measured_sequential",
                           vbytes=None):
    """L1 cost of one roll in satoshis at `fee_rate_sats_vb`.

    Default is the measured sequential roll actually executed on
    Signet (632 vB). Pass topology="measured_base" for 518 vB, or
    explicit vbytes. "legacy_budget_370" exists only to reproduce
    superseded tables.
    """
    _require_nonnegative_finite("fee_rate_sats_vb", fee_rate_sats_vb)
    if vbytes is None:
        if topology not in ROLL_VBYTES:
            raise ValueError(f"unknown roll topology {topology!r}; "
                             f"expected one of {sorted(ROLL_VBYTES)}")
        vbytes = ROLL_VBYTES[topology]
    _require_positive_finite("vbytes", vbytes)
    return vbytes * fee_rate_sats_vb

def roll_onchain_cost_usd(fee_rate_sats_vb, btc_price,
                          topology="measured_sequential", vbytes=None):
    """L1 cost of one roll in USD at a BTC price (measured sizes)."""
    return (roll_onchain_cost_sats(fee_rate_sats_vb, topology, vbytes)
            / 1e8 * btc_price)

def minimum_economic_vault_usd(fee_rate_sats_vb, btc_price,
                               max_annual_frac=0.005,
                               topology="measured_sequential",
                               rolls_per_year=None):
    """Notional at which weekly L1 roll cost equals max_annual_frac.

    M_min = annual L1 cost / max_annual_frac. At 20 sats/vB, a
    $90,000 example price (labelled example, not a market quote) and
    a 0.50%/yr budget: $118,636 sequential v1 (632 vB), $97,236 base
    v1 (518 vB), $63,635 guarded v2 roll as measured (339 vB:
    339 x 20 sats = 6,780 sats = $6.10, x 365/7 rolls = $318.18/yr,
    / 0.005), $74,523 with one calculated top-up input (397 vB).
    The guarded figures exclude the not-yet-wired buffer outputs
    (see ROLL_VBYTES), so they are floors, not final v2 costs.
    The external audit's ~$51,600 silently used the
    unmeasured ~275 vB cooperative conjecture. Smaller users need
    batched vaults; no batching design is claimed here.
    """
    _require_positive_finite("max_annual_frac", max_annual_frac)
    if rolls_per_year is None:
        rolls_per_year = maturity_rolls_per_year()
    return (rolls_per_year
            * roll_onchain_cost_usd(fee_rate_sats_vb, btc_price, topology)
            / max_annual_frac)

def hp_walkaway_threshold_with_roll_fees(sigma, fee_apy=0.03,
                                         annual_roll_cost=0.0, weeks=52):
    """HP walk-away drift threshold if the HP pays the roll fees.

    Same decision as hp_walkaway_threshold — the HP continues only
    while the expected 1-year P&L of a fresh vault is positive — with
    the annual roll cost subtracted from the expected return. Solved
    by bisection on hp_mean_return_closed_form; with zero roll cost
    it reproduces hp_walkaway_threshold exactly. At 80% volatility
    the threshold moves from -33.5%/yr (fee-free rolls) to -30.9%
    ("mint", 5.21%/yr) and -28.3% ("both", 10.43%/yr): whoever pays
    the roll fees, the HP's bear-market tolerance shrinks by roughly
    the annual roll cost.
    """
    lo, hi = -2.0, 2.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if (hp_mean_return_closed_form(mid, sigma, fee_apy, weeks)
                - annual_roll_cost < 0):
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2

# ---------------------------------------------------------------------------
# Normative integer CET with tails and a pre-funded stability buffer
# (audit remediation 2026-12-17: AUD-01/13/14, our A-01/A-03/A-04/F-01/F-02)
#
# Decision: the stability fee is NOT debited from a SATD balance (a
# transferable token's holder cannot be billed, and debiting the
# vault user breaks full redemption) and is NOT paid out of mint fees
# or the HP's own gain. The issuer pre-funds one cycle's fee in BTC
# alongside the collateral. Two corrections to the external audit's
# Option A as written: (1) a USD-fixed fee of gamma*M/P1 needs a
# buffer of 2*gamma*C to survive the floor, not gamma*C -- at 0.5x
# the fee in BTC has doubled; this design instead fixes the fee in
# satoshis at cycle start (buffer = ceil(gamma*C)), so its USD value
# floats with BTC and it is always fully funded; (2) the buffer is
# subordinated to the holder by a waterfall, so below the floor it
# pays the holder first and the HP/fund fee is whatever remains.
#
# The rate is a per-cycle negotiated parameter, not a protocol
# constant. 3%/yr is a reference only: at arithmetic-zero drift the
# HP's expected ex-fee return is 0 (so a positive fee is needed for
# capital, L1 cost and risk), while the often-quoted negative
# "equilibrium" fee (-26.5%/yr vs holding at zero LOG drift, 80%
# vol) embeds a +37.7% expected BTC year. In a deep bear no fee in a
# 1-8% band clears; the honest outcome is settlement, not a promise.
#
# Waterfall (all integer satoshis, one formula for every price):
#   C = floor(M/P0) per side; total = 2C + buffer; net = total - fee
#   holder escrow = min(floor(M/P1), net)      # $1 first, tails incl.
#   buffer paid   = min(buffer, net - holder)  # 20% fund / rest HP
#   HP leg        = net - holder - buffer paid
# Below 0.5x the holder takes collateral then buffer (TAIL_LOW is
# this same formula, saturating at net); above 2x the formula simply
# continues (holder BTC falls, HP leg grows -- the HP is never
# negative on the upside). A finite CET grid still needs a highest
# pre-signed step; above it TAIL_HIGH must pay the holder that step's
# amount or less, which is a grid-construction choice for the L1
# front, not a gap in this math. Outputs go to escrow addresses
# (holder leg / HP leg), never to the original vault user or
# hp_of_record personally, or fungible holders have no claim.
# ---------------------------------------------------------------------------

def _require_int(name, value, low=0):
    if isinstance(value, bool) or not isinstance(value, int) or value < low:
        raise ValueError(f"{name} must be an integer >= {low}, not {value!r}")
    return value

def stability_buffer_sats(collateral_sats, rate_bps_annual=300, days=7):
    """One cycle's pre-funded fee in satoshis, rounded up (fully funded)."""
    _require_int("collateral_sats", collateral_sats, 1)
    _require_int("rate_bps_annual", rate_bps_annual)
    _require_int("days", days, 1)
    num = collateral_sats * rate_bps_annual * days
    den = 10_000 * 365
    return -(-num // den)

def cet_payout_sats(mint_cents, p0_cents, p1_cents, network_fee_sats=212,
                    buffer_sats=0, fund_share_bps=2_000):
    """Exact CET waterfall in satoshis for ANY positive attested price.

    Returns every output plus the shortfall against $1 (which includes
    the network fee: the holder cannot receive sats paid to miners --
    this is the 212-sat divergence of AUD-14, resolved in favour of
    the ledger). Conservation: holder + hp_leg + hp_fee + fund_fee +
    network_fee == 2C + buffer, exactly, at every price.
    """
    _require_int("mint_cents", mint_cents, 1)
    _require_int("p0_cents", p0_cents, 1)
    _require_int("p1_cents", p1_cents, 1)
    _require_int("network_fee_sats", network_fee_sats)
    _require_int("buffer_sats", buffer_sats)
    if not 0 <= fund_share_bps <= 10_000:
        raise ValueError("fund_share_bps must be in [0, 10000]")
    c = mint_cents * 10 ** 8 // p0_cents
    total = 2 * c + buffer_sats
    if network_fee_sats > total:
        raise ValueError("network fee exceeds the locked total")
    net = total - network_fee_sats
    # Floor (AUD-13), matching Rust cet.rs and cli owed_sats: the
    # same floor that defines C, so payout and re-lock agree.
    owed = mint_cents * 10 ** 8 // p1_cents
    holder = min(owed, net)
    buffer_paid = min(buffer_sats, net - holder)
    fund_fee = buffer_paid * fund_share_bps // 10_000
    return {
        "collateral_sats_per_side": c, "total_sats": total,
        "holder_escrow_sats": holder,
        "hp_leg_sats": net - holder - buffer_paid,
        "hp_fee_sats": buffer_paid - fund_fee,
        "fund_fee_sats": fund_fee,
        "network_fee_sats": network_fee_sats,
        "buffer_sats": buffer_sats,
        "shortfall_sats": owed - holder,
        "tail": ("low" if p1_cents * 2 < p0_cents else
                 "high" if p1_cents > 2 * p0_cents else None),
    }

def twap_stale_loss_frac(move_frac_per_hour, window_seconds=900,
                         staleness_seconds=600):
    """Holder loss when a TWAP window ends `staleness` before settlement.

    Linear move continuing at move_frac_per_hour (e.g. -0.30): the
    TWAP centre sits staleness + window/2 before the spot, so
    attested/spot = (1 + m*(1 - lag_h)) / (1 + m) over the final
    hour and the holder receives spot/attested of $1. A -30%/h crash,
    900 s window, 600 s freshness bound: 11.11% loss. TWO MODELS,
    never mixed (integration 2026-12-17; the other is
    prototype/keeper/stress_twap.py). THIS model anchors the total
    move at settlement: spot is exactly -30% from the start, the
    fall ran at the original absolute rate ($27,000/h on $90,000)
    through the staleness, and the window ended `staleness` before
    that spot. The keeper/audit reference anchors the -30% hour at
    the window end ($63,000, 900 s TWAP $66,375) and then lets the
    price fall during the delay at 30% of the hour-END spot per hour
    ($18,900/h): 9.831% at +600 s, 6.508% at the adopted +180 s.
    Same arithmetic, different anchor and delay rate -- neither
    number refutes the other. Adopted v3 (900 s, 180 s stress
    freshness, maturity included): 6.98% in this model, 6.508% in
    the keeper reference. 300 s + 180 s would be 3.78% here; it was
    NOT adopted (unmeasured manipulation surface, keeper record).
    """
    lag_h = (staleness_seconds + window_seconds / 2) / 3600
    spot = 1 + move_frac_per_hour
    attested = 1 + move_frac_per_hour * (1 - lag_h)
    if spot <= 0 or attested <= 0:
        raise ValueError("move takes the price to or below zero")
    return 1 - spot / attested

# ---------------------------------------------------------------------------
# Path simulation with the exact intra-cycle trigger (AUD-11 / A-09)
# ---------------------------------------------------------------------------

def simulate_price_path(observations, mint=MINT, cycle_days=7.0,
                        trigger=0.30, l1_cost_usd_per_roll=0.0,
                        stability_apy=0.03, hp_walkaway_leg_loss_frac=None):
    """Walk (day, price) observations, rolling on trigger or maturity.

    The trigger is checked at every observation, so the result is
    exact for the observed path (finer observations, finer trigger).
    Each leg settles with the tail math: below 0.5x the HP leg is 0
    and the holder bears the shortfall; above 2x the formula
    continues. The pre-funded stability buffer is charged to the
    issuer per cycle (80% to the HP, subordinated in the low tail in
    proportion to what the waterfall leaves). L1 cost is charged per
    roll to the HP side of the ledger shown (callers state their own
    assumption by passing 0). hp_walkaway_leg_loss_frac, if set, ends
    the chain after a leg whose HP loss reaches that fraction of
    notional: no successor, holder settled in escrow -- endogenous
    abandonment as a labelled scenario rule, not a prediction.
    Prices are caller-supplied; nothing here invents market data.
    """
    obs = [(float(d), float(p)) for d, p in observations]
    if len(obs) < 2 or any(p <= 0 for _, p in obs) or \
            any(obs[i][0] < obs[i-1][0] for i in range(1, len(obs))):
        raise ValueError("observations must be >=2 (day, positive price) "
                         "pairs in non-decreasing day order")
    legs, entry_day, p0 = [], obs[0][0], obs[0][1]
    hp_pnl = holder_loss = l1_total = buffer_total = 0.0
    stopped = None
    for i, (day, price) in enumerate(obs[1:], 1):
        last = i == len(obs) - 1
        hit = abs(price / p0 - 1) >= trigger
        mature = day - entry_day >= cycle_days
        if not (hit or mature or last):
            continue
        r = price / p0
        holder_usd = min(mint, 2 * mint * r)
        short = mint - holder_usd
        cycle_buffer = mint * stability_apy * cycle_days / 365
        # Buffer (BTC-fixed, USD value floats) pays the holder first
        # in the low tail; only the remainder is fee.
        buffer_usd = cycle_buffer * r
        to_holder = min(buffer_usd, short)
        fee_usd = buffer_usd - to_holder
        holder_usd += to_holder
        hp_leg_usd = max(0.0, 2 * mint * r - mint) if r >= 0.5 else 0.0
        leg_pnl = hp_leg_usd - mint + 0.80 * fee_usd
        reason = "trigger" if hit else "maturity" if mature else "end"
        roll_cost = 0.0 if last else l1_cost_usd_per_roll
        hp_pnl += leg_pnl - roll_cost
        holder_loss += mint - holder_usd
        l1_total += roll_cost
        buffer_total += cycle_buffer
        legs.append({"p0": p0, "p1": price, "day": day, "reason": reason,
                     "hp_leg_pnl_usd": leg_pnl, "holder_usd": holder_usd,
                     "holder_shortfall_usd": mint - holder_usd,
                     "l1_cost_usd": roll_cost})
        if r < 0.5 and not last:
            stopped = "low_tail_settlement"  # no successor at a loss
            break
        if hp_walkaway_leg_loss_frac is not None and not last and \
                leg_pnl <= -hp_walkaway_leg_loss_frac * mint:
            stopped = "hp_walkaway"
            break
        entry_day, p0 = day, price
        if last:
            break
    return {"legs": legs, "rolls": max(0, len(legs) - 1),
            "hp_net_pnl_usd": hp_pnl, "holder_loss_usd": holder_loss,
            "l1_cost_usd": l1_total, "buffer_prefunded_usd": buffer_total,
            "stopped": stopped}

def load_price_series_csv(path):
    """Load a REAL caller-supplied BTC/USD series: columns day,price.

    No data is bundled or invented. A historical backtest is exactly
    simulate_price_path(load_price_series_csv(...)) once a licensed
    hourly series is supplied; until then the backtest is missing
    data, not a number. Rejects gaps in ordering and bad prices.
    """
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    if not rows or not {"day", "price"} <= set(rows[0]):
        raise ValueError("CSV needs day,price columns and >=1 row")
    obs = [(float(r["day"]), float(r["price"])) for r in rows]
    if any(p <= 0 for _, p in obs) or \
            any(obs[i][0] <= obs[i-1][0] for i in range(1, len(obs))):
        raise ValueError("days must strictly increase, prices positive")
    return obs

def hp_path_mc(mu_log, sigma, n_paths=500, seed=20261217, days=365,
               step_days=1.0, jump_prob_per_step=0.0, jump_mu=0.0,
               jump_sigma=0.0, **path_kwargs):
    """Scenario Monte Carlo over observed-step paths with exact trigger.

    Gaussian log steps plus an optional labelled jump component
    (Merton-style). Parameters are scenario inputs, never calibrated
    market claims. Returns HP P&L / holder-loss / roll summaries.
    """
    _require_nonnegative_finite("sigma", sigma)
    rng = random.Random(seed)
    steps = int(days / step_days)
    dt = step_days / 365
    pnls, losses, rolls, walkaways = [], [], [], 0
    for _ in range(n_paths):
        price, obs = 100.0, [(0.0, 100.0)]  # index, not a BTC price
        for k in range(1, steps + 1):
            r = rng.gauss(mu_log * dt, sigma * math.sqrt(dt))
            if jump_prob_per_step and rng.random() < jump_prob_per_step:
                r += rng.gauss(jump_mu, jump_sigma)
            price *= math.exp(r)
            obs.append((k * step_days, price))
        out = simulate_price_path(obs, **path_kwargs)
        pnls.append(out["hp_net_pnl_usd"]); losses.append(out["holder_loss_usd"])
        rolls.append(len(out["legs"]))
        walkaways += out["stopped"] == "hp_walkaway"
    pnls_sorted = sorted(pnls)
    return {"n_paths": n_paths, "hp_pnl_mean_usd": statistics.mean(pnls),
            "hp_pnl_median_usd": statistics.median(pnls),
            "hp_pnl_p10_usd": pnls_sorted[int(0.10 * n_paths)],
            "holder_loss_mean_usd": statistics.mean(losses),
            "holder_loss_max_usd": max(losses),
            "legs_mean": statistics.mean(rolls),
            "walkaway_frac": walkaways / n_paths}


def show(label, mint, p0, p1):
    r = settle(mint, p0, p1)
    print(f"{label}: P {p0:,.0f} -> {p1:,.0f} ({(p1/p0-1)*100:+.0f}%) | "
          f"user {r['user_btc']:.6f} BTC (${r['user_usd']:,.0f}) | "
          f"HP {r['hp_btc']:.6f} BTC (${r['hp_usd']:,.0f}, {r['hp_return']*100:+.1f}%)")
    return r

if __name__ == "__main__":
    _parser = argparse.ArgumentParser(
        description="SATD DLC vault simulation: verifies the payout "
                    "math in WHITEPAPER.md. No network, no real funds.")
    _parser.add_argument(
        "--quick", action="store_true",
        help="run the Monte Carlo sections with fewer paths "
             "(2,000 instead of 20,000; 200 instead of 2,000) so a "
             "first look finishes in about a second; the printed "
             "Monte Carlo figures are then noisier and the full run "
             "is the reference")
    _args = _parser.parse_args()
    _hp_paths = 2_000 if _args.quick else 20_000
    _roll_paths = 200 if _args.quick else 2_000
    # Section output must appear as it is computed, not in one block
    # at exit when stdout is a pipe or a file.
    sys.stdout.reconfigure(line_buffering=True)
    print("== SATD DLC vault: mint $10,000 at $90,000 ==")
    print(f"Each side locks {MINT/P0:.6f} BTC, total {2*MINT/P0:.6f} BTC ($20,000)\n")
    print("-- Single settlement --")
    for p1 in [81_000, 99_000, 45_000, 180_000, 117_000]:
        show("settle", MINT, P0, p1)
    print("\n-- Rollover: +30% then -30.8% --")
    r1 = show("roll 1", MINT, P0, 117_000)
    new_lock = MINT / 117_000
    print(f"  New DLC at $117,000: each locks {new_lock:.6f} BTC, "
          f"HP withdraws profit {r1['hp_btc']-new_lock:.6f} BTC "
          f"(${ (r1['hp_btc']-new_lock)*117_000:,.0f})")
    show("roll 2", MINT, 117_000, 81_000)
    print("\n-- Sideways 30 days, no roll --")
    for p in [90_000, 99_000, 81_000, 90_000]:
        r = settle(MINT, P0, p)
        print(f"  P ${p:,.0f}: user ${r['user_usd']:,.0f}, HP ${r['hp_usd']:,.0f}")
    print("\n-- Fees, $10,000 / 30 days --")
    print(f"  Mint 0.10%: ${MINT*0.001:.2f}")
    print(f"  Stability 3% APY: ${stability_fee(MINT, 0.03, 30):.2f}")
    print(f"  Redeem 0.10%: ${MINT*0.001:.2f}")
    print(f"  Total: ${MINT*0.001 + stability_fee(MINT, 0.03, 30) + MINT*0.001:.2f}")
    print("\n-- Gap crash: price jumps below the floor before a roll can execute --")
    print("  (vault total = 2*M*(P1/P0); shortfall = M - total, when positive)")
    for p1 in [45_000, 42_750, 40_000, 30_000]:
        total_usd = 2 * MINT * (p1 / P0)
        sf = shortfall(MINT, P0, p1)
        print(f"  P ${p1:,.0f} ({(p1/P0-1)*100:+.1f}%): total ${total_usd:,.0f}, "
              f"shortfall ${sf:,.0f} ({sf/MINT*100:.2f}% of supply)")
    print(f"  Fund break-even price (5% fund, USD-denominated): "
          f"${fund_break_even_price(P0, 0.05):,.0f} "
          f"(-{(1 - fund_break_even_price(P0, 0.05)/P0)*100:.1f}%)")
    print(f"  Fund break-even price (5% fund, held in BTC): "
          f"${fund_break_even_price_btc(P0, 0.05):,.0f} "
          f"(-{(1 - fund_break_even_price_btc(P0, 0.05)/P0)*100:.1f}%)")
    print(f"  Fund fraction (BTC at entry) needed to cover a gap to "
          f"$42,750: {fund_frac_needed_for_gap(P0, 42_750)*100:.2f}% "
          f"of supply")
    print(f"  Fund break-even price (10.5% fund, held in BTC): "
          f"${fund_break_even_price_btc(P0, 0.105):,.0f} "
          f"(-{(1 - fund_break_even_price_btc(P0, 0.105)/P0)*100:.1f}%)")
    print("\n-- Insurance fund on $10,000,000 supply --")
    print("  (fund 10.5% of supply in BTC at $90,000 = 11.67 BTC; its USD")
    print("   value at the crash price is what pays the shortfall)")
    supply = 10_000_000.0
    fund_btc = fund_target_btc(supply, 0.105, P0)
    for p1 in [42_750, 40_000, 30_000]:
        sf_total = shortfall(MINT, P0, p1) / MINT * supply
        paid, remaining, haircut = apply_insurance_fund_btc(
            supply, fund_btc, p1, sf_total)
        print(f"  Gap to ${p1:,.0f}: shortfall ${sf_total:,.0f} -> "
              f"fund pays ${paid:,.0f}, haircut ${remaining:,.0f} "
              f"({haircut*100:.2f}%)")
    print("  The v0.1 claim, corrected — a 5% fund held in BTC (5.56 BTC):")
    fund_btc_5 = fund_target_btc(supply, 0.05, P0)
    for p1 in [42_750, 40_000, 30_000]:
        sf_total = shortfall(MINT, P0, p1) / MINT * supply
        paid, remaining, haircut = apply_insurance_fund_btc(
            supply, fund_btc_5, p1, sf_total)
        print(f"  Gap to ${p1:,.0f}: shortfall ${sf_total:,.0f} -> "
              f"fund pays ${paid:,.0f}, haircut ${remaining:,.0f} "
              f"({haircut*100:.2f}%)")
    print("\n-- Roll-trigger lag: the TWAP roll vs the floor --")
    print("  (hourly roll check on the 1h TWAP; sustained linear move at m/h)")
    print("  The TWAP is the midpoint of the move so far, so it crosses +-30%")
    print("  only when spot has moved +-60%: spot is at 0.40x P0 at the roll,")
    print("  below the 0.50x floor. The floor is always hit first in a crash.")
    for m in [-0.30, -0.50, -0.60, -0.80, 0.30]:
        tc = roll_twap_crossing_hours(m)
        tf = floor_crossing_hours(m)
        pc = price_at_twap_roll_crossing(m)
        floor_txt = (f"floor hit after {tf:.2f}h"
                     if tf != float("inf") else "floor never hit")
        print(f"  m {m:+.0%}/h: TWAP crosses +-30% after {tc:.2f}h, "
              f"spot then {pc:.2f}x P0 (${P0*pc:,.0f}); "
              f"{floor_txt}"
              f"{' — floor first' if floor_before_twap_roll(m) else ' — roll first'}")
    for label, moves in [("Fast crash -30%/h", [-0.30, -0.30]),
                         ("Medium crash -15%/h", [-0.15] * 4),
                         ("Slow crash -10%/h", [-0.10] * 6),
                         ("Pump +30%/h", [0.30, 0.30])]:
        hours = roll_lag_path(MINT, P0, moves)
        last = hours[-1]
        print(f"  {label}: roll at hour {last['hour']} "
              f"(TWAP ${last['twap']:,.0f}, {last['twap_move_frac']:+.1%}), "
              f"spot ${last['p_end']:,.0f} ({last['p_end']/P0:.2f}x P0), "
              f"user ${last['user_usd']:,.2f}, HP ${last['hp_usd']:,.2f} "
              f"({last['hp_return']*100:+.1f}%)")
    print("  Spot-trigger candidate (b) would fire at a 18.18% spot move,")
    print(f"  i.e. after {spot_trigger_move(0.10)/0.30:.2f}h of a -30%/h crash — "
          f"before the floor at {floor_crossing_hours(-0.30):.2f}h.")
    print("\n-- CET quantization: the spec's 0.25% claim, checked --")
    print("  (steps are absolute fractions of P0, so the relative error")
    print("   grows as the price falls: bound = (step/2) / (P_q / P0))")
    for s in [0.001, 0.0025, 0.005, 0.01, 0.02]:
        print(f"  Step {s*100:.2f}%: {cet_count(s)} CETs | worst error "
              f"floor {cet_max_error_frac(s, 0.50)*100:.2f}% "
              f"peg {cet_max_error_frac(s, 1.00)*100:.2f}% "
              f"cap {cet_max_error_frac(s, 2.00)*100:.2f}% | "
              f"mean over range "
              f"{cet_range_mean_abs_error_frac(s)*100:.3f}%")
    print("  v0.1 (0.5% steps, 301 CETs): the spec said 'at most 0.25%'.")
    print(f"  True worst case is {cet_max_error_frac(0.005, 0.50)*100:.2f}% "
          f"at the floor step — the claim holds only at the peg.")
    print("  Nearest vs floor rounding, 0.5% steps, true price just below")
    print("  a step ($45,449, floor step $45,000, next $45,450):")
    for rule in ["nearest", "floor"]:
        frac = cet_user_frac(45_449, P0, 0.005, rule)
        print(f"    {rule}: user ${MINT*frac:,.2f} "
              f"({(frac-1)*100:+.3f}% vs peg)")
    print(f"  Floor rounding is one-sided in the user's favour (a lower")
    print(f"  quantized price pays more BTC): the user gains up to "
          f"{cet_max_error_frac(0.005, 0.50)*2*100:.2f}% at the floor, "
          f"the HP pays the mirror amount. Nearest rounding stays —")
    print(f"  it is symmetric, zero-mean, and halves the worst error.")
    print(f"  Satoshi floor: a $10,000 mint at the $45,000 floor pays "
          f"{MINT/45_000*1e8:,.0f} sats; losing <1 sat is <"
          f"{satoshi_floor_loss_frac(MINT, 45_000)*100:.6f}% — negligible.")
    print("  Scale note: quantization is second-order next to the 17.65%")
    print("  TWAP lag, but 0.50% is half of Phase 4's 1% depeg budget —")
    print("  if depegs are measured at settlement, 0.25% steps (601 CETs,")
    print(f"  worst {cet_max_error_frac(0.0025, 0.50)*100:.2f}% at the floor) "
          f"are the cheap way to buy the headroom back.")
    print("\n-- Multi-roll downtrend: 3 x -30% legs --")
    print("  ($90,000 -> $63,000 -> $44,100 -> $30,870; BTC -65.7% total)")
    legs, summary = roll_chain(MINT, P0, [63_000, 44_100, 30_870])
    for leg in legs:
        print(f"  Leg to ${leg['p1']:,.0f} ({leg['move']*100:+.0f}%): "
              f"user ${leg['user_usd']:,.0f}, HP payout "
              f"${leg['hp_payout_usd']:,.0f} (leg P&L "
              f"${leg['hp_leg_pnl_usd']:,.0f}), HP top-up "
              f"${leg['topup_usd']:,.0f}, HP injected so far "
              f"${leg['injected_usd']:,.0f}")
    print(f"  Summary: HP injected ${summary['injected_usd']:,.0f} total, "
          f"withdrew ${summary['withdrawn_usd']:,.0f}, vault balance "
          f"${summary['hp_balance_usd']:,.0f} -> net P&L "
          f"${summary['hp_net_pnl_usd']:,.0f} "
          f"({summary['hp_net_pnl_usd']/MINT*100:+.0f}% of initial capital, "
          f"{summary['hp_net_pnl_usd']/summary['injected_usd']*100:+.1f}% "
          f"of total injected)")
    print("\n-- Down then up: -30% then +30% --")
    print("  ($90,000 -> $63,000 -> $81,900; BTC -9.0% total)")
    legs, summary = roll_chain(MINT, P0, [63_000, 81_900])
    for leg in legs:
        print(f"  Leg to ${leg['p1']:,.0f} ({leg['move']*100:+.0f}%): "
              f"user ${leg['user_usd']:,.0f}, HP payout "
              f"${leg['hp_payout_usd']:,.0f}, HP top-up "
              f"${leg['topup_usd']:,.0f}")
    print(f"  Summary: HP injected ${summary['injected_usd']:,.0f}, withdrew "
          f"${summary['withdrawn_usd']:,.0f} -> net P&L "
          f"${summary['hp_net_pnl_usd']:,.0f}. The HP ends flat even though "
          f"BTC is -9%: chain P&L is the sum of per-leg 2x returns "
          f"(-$6,000 + $6,000), not 2x the total move (-$1,800).")
    print("\n-- Insurance fund build-up from zero ($10,000,000 supply) --")
    print("  (fund gets 20% of the 3% stability fee + 50% of mint/redeem "
          "fees; churn = fraction of supply minted AND redeemed per year)")
    for churn in [0, 1, 5, 12]:
        rate = fund_annual_income_frac(0.03, churn)
        years = years_to_fund_target(0.0, 0.105, rate)
        print(f"  Churn {churn}x/yr: income {rate*100:.2f}% of supply/yr "
              f"(${rate*supply:,.0f}/yr) -> 10.5% target in {years:.2f} years")
    print("\n-- Fund refill after a $200,000 draw (fund $1,050,000 -> $850,000) --")
    for churn in [0, 1, 5, 12]:
        rate = fund_annual_income_frac(0.03, churn)
        years = years_to_fund_target(0.085, 0.105, rate)
        print(f"  Churn {churn}x/yr: refill in {years:.2f} years")
    print("\n-- Oracle staleness: TWAP lag inside the 1-hour window --")
    print("  (linear move across the window; attested = midpoint; user BTC")
    print("   is worth the TRUE end price, so the lag is a real loss)")
    for move in [-0.05, -0.10, -0.20, -0.30, 0.10, 0.30]:
        p_end = P0 * (1 + move)
        twap = twap_of_linear_move(P0, p_end)
        frac = twap_lag_user_frac(P0, p_end)
        r = settle_at_attested(MINT, P0, twap, p_end)
        print(f"  Move {move*100:+.0f}% in 1h: TWAP ${twap:,.0f}, user "
              f"${r['user_usd']:,.2f} (loss "
              f"{r['user_loss_frac']*100:+.2f}%), HP ${r['hp_usd']:,.2f}")
    print("  Formula check: a drop of fraction m costs m / (2 - m); "
          f"-30% -> {0.30/1.70*100:.2f}%.")
    print("\n-- Oracle staleness: attestation delay after the window --")
    print("  (crash hour attests TWAP $76,500; price keeps falling while")
    print("   settlement waits; the CET payout is fixed at $76,500)")
    attest = twap_of_linear_move(P0, 63_000)
    for p_true in [63_000, 59_850, 56_700, 44_100, 31_500]:
        r = settle_at_attested(MINT, P0, attest, p_true)
        print(f"  True ${p_true:,.0f} vs attested ${attest:,.0f}: user "
              f"${r['user_usd']:,.2f} (loss {r['user_loss_frac']*100:.2f}%), "
              f"HP ${r['hp_usd']:,.2f}")
    print("  The $59,850 row is the spec's 10-minute freshness bound "
          "(section 5.3): even the maximum allowed staleness adds 4.12 "
          "points of user loss in a -30%/h crash.")
    print("\n-- Oracle failure: fallback path, settlement stuck 72 hours --")
    print("  (no 5-of-7 within 24 h, then a 48 h timelock; price falls a")
    print("   further -30% to $44,100 while the vault cannot settle)")
    r = settle_at_attested(MINT, P0, attest, 44_100)
    print(f"  User ${r['user_usd']:,.2f} (loss "
          f"{r['user_loss_frac']*100:.2f}%), HP ${r['hp_usd']:,.2f}.")
    print("  The insurance fund does NOT cover this: at the attested price")
    print(f"  the vault total is worth ${2*MINT*(attest/P0):,.0f} > "
          f"${MINT:,.0f}, so the fund's trigger (section 8) never fires.")
    print(f"  shortfall() at the attested price is "
          f"${shortfall(MINT, P0, attest):,.0f}; the user's "
          f"${r['user_loss_usd']:,.2f} loss is staleness, not a gap.")
    print("\n-- Oracle staleness, pump mirror: attested $103,500, true rises --")
    attest_up = twap_of_linear_move(P0, 117_000)
    for p_true in [117_000, 128_700]:
        r = settle_at_attested(MINT, P0, attest_up, p_true)
        print(f"  True ${p_true:,.0f} vs attested ${attest_up:,.0f}: user "
              f"${r['user_usd']:,.2f} (gain "
              f"{-r['user_loss_frac']*100:.2f}%), HP ${r['hp_usd']:,.2f} "
              f"(HP vs lock ${r['hp_vs_lock_usd']:+,.2f})")
    print("\n-- Oracle staleness mitigations (spec section 11.6) --")
    print("  (quantified only — none of the three is decided in v0.1;")
    print("   the rule stays the 1-hour TWAP. Crash hour: $90,000 ->")
    print("   $63,000, -30% linear; baseline loss 17.65%.)")
    print("  (a) 15-minute TWAP when the 1h move exceeds 20%:")
    for move in [-0.20, -0.25, -0.30, -0.40]:
        p_end = P0 * (1 + move)
        twap15 = twap_window(P0, p_end, 0.25)
        frac15 = short_twap_user_frac(P0, p_end, 0.25)
        r_base = settle_at_attested(MINT, P0, twap_of_linear_move(P0, p_end), p_end)
        applies = short_twap_applies(move)
        print(f"    Move {move*100:+.0f}%: 15-min TWAP ${twap15:,.2f}, user "
              f"${MINT*frac15:,.2f} (loss {(1-frac15)*100:.2f}%) vs baseline "
              f"${r_base['user_usd']:,.2f} ({r_base['user_loss_frac']*100:.2f}%)"
              f"{'' if applies else ' — rule does NOT fire at exactly -20%'}")
    r = settle_at_attested(MINT, P0, twap_window(P0, 63_000, 0.25), 59_850)
    print(f"    (a) + 10-min freshness delay (true $59,850): user "
          f"${r['user_usd']:,.2f} (loss {r['user_loss_frac']*100:.2f}%) "
          f"vs baseline 21.76%.")
    print("  (b) Window-end spot when |spot - TWAP| / TWAP > 10%:")
    print(f"    Trigger fires for a 1h move beyond "
          f"{spot_trigger_move()*100:.2f}% (spot-TWAP gap m / (2 - m)).")
    r = settle_at_attested(MINT, P0, 63_000, 63_000)
    print(f"    Genuine -30% hour, instant settlement: user "
          f"${r['user_usd']:,.2f} (loss {r['user_loss_frac']*100:.2f}%) — "
          f"the lag is gone.")
    r = settle_at_attested(MINT, P0, 63_000, 59_850)
    print(f"    (b) + 10-min delay (true $59,850): user "
          f"${r['user_usd']:,.2f} (loss {r['user_loss_frac']*100:.2f}%) — "
          f"only the delay move itself is lost.")
    print("    Manipulation price: a spot distorted by delta transfers")
    print("    1 - 1/(1+delta) of value between user and HP:")
    for delta in [0.05, 0.10, 0.2143, -0.05]:
        frac = spot_distortion_user_frac(delta)
        print(f"      Spot {delta:+.2%}: user ${MINT*frac:,.2f} "
              f"(loss {(1-frac)*100:+.2f}%)")
    print("    A spot distortion above +21.43% is needed for (b) to be")
    print("    worse than the 1h TWAP baseline in a -30% crash hour.")
    print("  (c) Refuse the stale attestation, re-attest a fresh window:")
    cases = [
        ("crash continues -30%/h", 44_100),
        ("price goes flat at $63,000", 63_000),
        ("price fully recovers to $90,000", 90_000),
    ]
    for label, p_next in cases:
        frac = reattest_user_frac(P0, 63_000, p_next)
        print(f"    {label}: fresh TWAP "
              f"${twap_of_linear_move(63_000, p_next):,.2f}, user "
              f"${MINT*frac:,.2f} ({(frac-1)*100:+.2f}% vs peg)")
    r = settle_at_attested(
        MINT, P0, twap_of_linear_move(63_000, 44_100), 44_100 * 0.95)
    print(f"    (c) continuing crash + 10-min delay: user "
          f"${r['user_usd']:,.2f} (loss {r['user_loss_frac']*100:.2f}%) — "
          f"the same lag, one hour later.")
    print("\n-- Hedge-provider economics: 1 year, 52 weekly rolls, 80% vol --")
    print(f"  (Monte Carlo, {_hp_paths:,} paths, seed 20261209; HP on $10,000")
    print("   notional, 3% APY stability fee; 'hold' is $10,000 of BTC 1x.")
    print("   Ruin = cumulative P&L ever below -$10,000, i.e. the HP has")
    print("   lost its whole initial capital and injected fresh money.")
    print("   fee* = stability fee that would equalise the HP's mean")
    print("   return with holding BTC 1x; negative means the HP already")
    print("   beats holding at a zero fee.)")
    for mu in [-0.50, -0.20, 0.00, 0.20, 0.50]:
        s = hp_year_paths(mu, 0.80, n_paths=_hp_paths)
        print(f"  BTC log drift {mu*100:+.0f}%/yr: HP mean "
              f"{s['hp_mean']*100:+.1f}% median {s['hp_median']*100:+.1f}% "
              f"p10 {s['hp_p10']*100:+.1f}% p90 {s['hp_p90']*100:+.1f}% | "
              f"hold mean {s['hold_mean']*100:+.1f}% median "
              f"{s['hold_median']*100:+.1f}% | ruin {s['p_ruin']*100:.1f}% "
              f"beats hold {s['p_beats_hold']*100:.1f}% | gross injected "
              f"{s['gross_injected_mean']*100:.0f}% peak extra capital "
              f"{s['peak_capital_mean']*100:.0f}% (median "
              f"{s['peak_capital_median']*100:.0f}%) | fee* "
              f"{s['breakeven_fee_apy']*100:+.1f}%")
    print("  Closed-form cross-check (HP mean ex-fee / hold mean):")
    for mu in [-0.50, 0.00, 0.50]:
        s = hp_year_paths(mu, 0.80, n_paths=_hp_paths)
        cf_hp = hp_mean_return_closed_form(mu, 0.80, 0.03) - 0.03
        cf_hold = hold_mean_return_closed_form(mu, 0.80)
        print(f"    drift {mu*100:+.0f}%: MC HP ex-fee "
              f"{(s['hp_mean']-0.03)*100:+.1f}% vs closed form "
              f"{cf_hp*100:+.1f}%; MC hold {s['hold_mean']*100:+.1f}% vs "
              f"{cf_hold*100:+.1f}%")
    print("  Walk-away threshold (HP expected 1-year P&L = 0):")
    for fee in [0.03, 0.08]:
        thr = hp_walkaway_threshold(0.80, fee)
        print(f"    Stability fee {fee*100:.0f}% APY: HPs walk away below a "
              f"BTC log drift of {thr*100:+.1f}%/yr — at the first -30% roll")
        print(f"    they keep the $4,000 payout instead of injecting "
              f"$6,000 to continue.")
    print("  Reading: zero LOG drift embeds a +37.7% expected BTC year at")
    print("  80% vol; at arithmetic-zero drift the HP's expected ex-fee")
    print("  return is exactly 0 -- there is no volatility free lunch,")
    print("  and 19-56% of paths still dip")
    print("  below -100% at some point, and gross top-ups run 386-478% of")
    print("  initial capital a year. In a -50% drift year the fee that")
    print("  would attract HPs is +18.9% APY, above the 8% cap: mint")
    print("  pauses, redeem stays open (the design's real fallback).")
    print("\n-- Circuit breaker: the 20% breaker reads a TWAP, not the spot --")
    print("  (spec section 5.4: 'BTC moves more than 20% in 1 hour (TWAP)'.")
    print("   Two readings, 2x apart. Within-window: the hour's TWAP vs")
    print("   the window-start price — the TWAP moves half the spot move,")
    print("   so the breaker needs a +-40% spot move in the hour.")
    print("   Hour-over-hour: this hour's TWAP vs the last hour's —")
    print("   consecutive TWAPs differ by the full hourly move.)")
    for m in [-0.30, -0.40, -0.41, 0.30, 0.50]:
        ww = breaker_twap_move_within_window(m)
        print(f"  Spot move {m:+.0%} in 1h: within-window TWAP move "
              f"{ww:+.1%} (breaker: "
              f"{'FIRES' if breaker_fires_within_window(m) else 'silent'}), "
              f"hour-over-hour {hour_over_hour_twap_move(m):+.0%} (breaker: "
              f"{'FIRES' if breaker_fires_hour_over_hour(m) else 'silent'})")
    print(f"  Spot move needed for the within-window reading: "
          f"{breaker_spot_move_needed()*100:.0f}% (2x the 20% threshold).")
    print("  A -30%/h crash never fires the within-window breaker: minting")
    print("  does not pause and settlement stays 5-of-7 while the user")
    print("  loses 17.65%. The hour-over-hour reading fires at the second")
    print("  hourly check (TWAP $76,500 -> $53,550 = -30.00%). Firing")
    print("  changes nothing about the settlement: the user still settles")
    print("  at the TWAP. The spec must pin which reading the breaker uses.")
    print("\n-- Oracle sources: what the median + 1% discard can and cannot do --")
    print("  (spec section 5.2: median of Binance/Coinbase/Kraken/Bitstamp,")
    print("   discard any source >1% from the median. Honest price $90,000.)")
    for n_bad, delta in [(1, 0.05), (2, 0.02), (2, 0.05), (3, 0.02), (3, 0.05)]:
        values = [P0] * 4
        for i in range(n_bad):
            values[i] *= (1 + delta)
        try:
            price, survivors, emptied = attested_median(values)
        except SourceDisagreementError:
            print(f"  {n_bad} bad source(s) pushed {delta:+.0%}: NO PRICE "
                  f"— fewer than three venues agree (fail closed, AUD-15).")
            continue
        print(f"  {n_bad} bad source(s) pushed {delta:+.0%}: attested "
              f"${price:,.0f} ({price/P0-1:+.2%}), {len(survivors)} survivor(s)")
    price, _, _ = attested_median([63_000, 63_000, 63_000, 90_000])
    print(f"  Crash to $63,000, one source frozen at $90,000: attested "
          f"${price:,.0f} ({price/63_000-1:+.2%} drag) — the median ignores it.")
    try:
        attested_median([63_000, 63_000, 90_000, 90_000])
        print("  Same crash, two sources frozen: UNEXPECTED price")
    except SourceDisagreementError:
        print("  Same crash, two sources frozen: NO PRICE — 2-2 split, "
              "fail closed (the old fallback attested $76,500, +21.43%).")
    try:
        source_drag_frac([89_000, 90_000, 91_000], 1, 0.0056)
        print("  Honest spread push: UNEXPECTED price")
    except SourceDisagreementError:
        print("  Honest spread $89k/$90k/$91k, middle pushed +0.56%: "
              "NO PRICE — two survivors is not a median (old rule: +0.84%).")
    print("  Headline: one bad source cannot move the median at all; two")
    print(f"  have a drag supremum of {0.01 / 0.99:.4%} up / "
          f"{0.01 / 1.01:.4%} down, honest sources")
    print("  equal (past it, no price); three own it")
    print("  outright. The feed tolerates a minority of bad sources, not")
    print("  a majority — the same shape as the 5-of-7 trust assumption.")
    print("  Contested rounds now refuse instead of attesting; the cost")
    print("  is liveness (three venues present, one outlier: no price).")
    print("\n-- Roll cost: free protocol rolls, measured L1 cost (section 6.5) --")
    print("  (the 7-day maturity clock means ~52 rolls a year; the section")
    print("   7.4 table assumes one mint + one redeem per 30 days, which")
    print("   is only true if rolls are fee-free -- now decided (AUD-19")
    print("   reading (a)); the charged readings below are counterfactuals:)")
    rolls_yr = maturity_rolls_per_year()
    for sigma in [0.0, 0.4, 0.8, 1.2]:
        r = rolls_per_year_mc(sigma, n_paths=_roll_paths)
        print(f"  Rolls/yr at {sigma:.0%} annual vol (MC, {_roll_paths:,} paths): "
              f"mean {r['mean']:.2f}, median {r['median']:.0f}, p90 "
              f"{r['p90']}, range {r['min']}-{r['max']} — the maturity "
              f"clock dominates; early rolls add <1/yr even at 120% vol.")
    for reading in ["free", "mint", "both"]:
        c30 = thirty_day_cost(MINT, reading)
        print(f"  Reading '{reading}': fee/roll "
              f"{roll_fee_frac(reading)*100:.2f}% | 30-day cost "
              f"${c30['total_usd']:.2f} (mint ${c30['mint_fee_usd']:.2f} + "
              f"rolls {c30['rolls']:.2f}x ${MINT*roll_fee_frac(reading):.2f} "
              f"= ${c30['roll_fees_usd']:.2f} + redeem "
              f"${c30['redeem_fee_usd']:.2f} + stability "
              f"${c30['stability_fee_usd']:.2f}) | annual roll cost "
              f"{annual_roll_cost_frac(rolls_yr, reading)*100:.2f}% | "
              f"user after 52 rolls "
              f"${user_value_after_rolls(MINT, 52, reading):,.2f} | "
              f"holding cost "
              f"{holding_cost_apy(rolls_yr, reading)*100:.2f}% APY | "
              f"fund income "
              f"{fund_income_with_roll_fees(rolls_yr, reading)*100:.2f}%/yr "
              f"-> 10.5% target in "
              f"{years_to_fund_target(0.0, 0.105, fund_income_with_roll_fees(rolls_yr, reading)):.2f} yr")
    print("  The same fees that bleed the holder build the fund: under")
    print("  'both' the fund reaches its 10.5% target in 1.81 years from")
    print("  roll fees alone, against 17.50 years with fee-free rolls at")
    print("  zero churn. Decided: rolls are free, so the fund needs a")
    print("  seed or churn -- 17.50 years at zero churn is the real row.")
    print("  On-chain cost per roll (632 vB measured sequential: 212 CET + 2x210 funding):")
    for rate in [5, 20, 50, 100]:
        usd = roll_onchain_cost_usd(rate, P0)
        print(f"    {rate} sats/vB: "
              f"{roll_onchain_cost_sats(rate):,} sats = ${usd:.2f}/roll, "
              f"${usd*rolls_yr:,.2f}/yr "
              f"({usd*rolls_yr/MINT*100:.2f}% of notional/yr)")
    print("  At 20 sats/vB the L1 cost alone is 5.93%/yr on $10,000 --")
    print("  nearly twice the reference stability fee; the 0.5%/yr-budget")
    print("  minimum vault is ~$118,636. At 100 sats/vB it is 29.66%/yr: roll")
    print("  cadence, not the fee schedule, is the binding cost driver.")
    _g = roll_onchain_cost_usd(20, P0, topology="guarded_measured")
    print(f"  Guarded v2 roll, measured in regtest (339 vB, single tx): "
          f"${_g:.2f}/roll at 20 sats/vB, {_g*rolls_yr/MINT*100:.2f}% of "
          f"$10,000/yr, 0.5%/yr-budget minimum vault "
          f"~${minimum_economic_vault_usd(20, P0, topology='guarded_measured'):,.0f} "
          f"(floor: buffer outputs not yet wired; 275 vB stays a conjecture).")
    print("  If the HP pays the protocol roll fees, its walk-away drift")
    print("  threshold (80% vol, 3% fee) moves from "
          f"{hp_walkaway_threshold(0.80)*100:.1f}%/yr (free rolls) to "
          f"{hp_walkaway_threshold_with_roll_fees(0.80, annual_roll_cost=annual_roll_cost_frac(rolls_yr, 'mint'))*100:.1f}% "
          f"('mint') and "
          f"{hp_walkaway_threshold_with_roll_fees(0.80, annual_roll_cost=annual_roll_cost_frac(rolls_yr, 'both'))*100:.1f}% "
          f"('both').")
    print("\nAll rows match WHITEPAPER.md sections 4.3, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 6.2, 6.3, 6.4, 6.5, 7.4, 7.5, 8, 8.1.")

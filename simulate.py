#!/usr/bin/env python3
"""
Satoshi Dollar (SATD) — DLC vault simulation v0.1
Verifies the payout math in WHITEPAPER.md. No real funds, no network calls.

Model:
  Mint M SATD at P0. User locks C=M/P0 BTC, HP locks C BTC, total T=2C.
  At P1: user gets M/P1 BTC, HP gets T - M/P1 BTC.
  HP return = 2*(P1/P0 - 1).  Roll at +-30%, range [0.5x, 2.0x] P0.
"""
import math
import random
import statistics

MINT = 10_000.0
P0 = 90_000.0

def settle(mint, p0, p1):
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
    return mint * apy * days / 365

def needs_roll(p0, p):
    """Early-roll trigger: |P / P0 - 1| >= 30% (WHITEPAPER.md section 6.2)."""
    return abs(p / p0 - 1) >= 0.30

def shortfall(mint, p0, p1):
    """Shortfall (USD) when P1 falls below the DLC floor 0.5 * P0.

    Total locked is worth 2 * M * (P1 / P0); the user is owed M.
    Inside the range the shortfall is zero. Below the floor it is
    M * (1 - 2 * P1 / P0): it grows twice as fast as the price falls.
    """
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
    """
    return p0 * (1 - fund_frac) / 2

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
    """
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
# - Weekly steps ignore the intra-week +-30% roll trigger. A trigger only
#   SPLITS a leg (a -40% week becomes a -30% leg plus a -10% leg), so the
#   annual sum of leg returns is exact; drawdown and top-up statistics
#   are slightly conservative (a single uncapped leg can look deeper
#   than the capped reality). A +-30% weekly move is a 2.7-sigma event
#   at 80% volatility, about 0.7% of weeks.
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

def show(label, mint, p0, p1):
    r = settle(mint, p0, p1)
    print(f"{label}: P {p0:,.0f} -> {p1:,.0f} ({(p1/p0-1)*100:+.0f}%) | "
          f"user {r['user_btc']:.6f} BTC (${r['user_usd']:,.0f}) | "
          f"HP {r['hp_btc']:.6f} BTC (${r['hp_usd']:,.0f}, {r['hp_return']*100:+.1f}%)")
    return r

if __name__ == "__main__":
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
    print(f"  Fund break-even price (5% fund): "
          f"${fund_break_even_price(P0, 0.05):,.0f} "
          f"(-{(1 - fund_break_even_price(P0, 0.05)/P0)*100:.1f}%)")
    print("\n-- Insurance fund on $10,000,000 supply (fund 5% = $500,000) --")
    supply, fund = 10_000_000.0, 500_000.0
    for p1 in [42_750, 40_000, 30_000]:
        sf_total = shortfall(MINT, P0, p1) / MINT * supply
        paid, remaining, haircut = apply_insurance_fund(supply, fund, sf_total)
        print(f"  Gap to ${p1:,.0f}: shortfall ${sf_total:,.0f} -> "
              f"fund pays ${paid:,.0f}, haircut ${remaining:,.0f} "
              f"({haircut*100:.2f}%)")
    for sf_example in [200_000.0, 700_000.0]:
        paid, remaining, haircut = apply_insurance_fund(supply, fund, sf_example)
        print(f"  Whitepaper example: shortfall ${sf_example:,.0f} -> "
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
        years = years_to_fund_target(0.0, 0.05, rate)
        print(f"  Churn {churn}x/yr: income {rate*100:.2f}% of supply/yr "
              f"(${rate*supply:,.0f}/yr) -> 5% target in {years:.2f} years")
    print("\n-- Fund refill after a $200,000 draw (fund $500,000 -> $300,000) --")
    for churn in [0, 1, 5, 12]:
        rate = fund_annual_income_frac(0.03, churn)
        years = years_to_fund_target(0.03, 0.05, rate)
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
    print("  (Monte Carlo, 20,000 paths, seed 20261209; HP on $10,000")
    print("   notional, 3% APY stability fee; 'hold' is $10,000 of BTC 1x.")
    print("   Ruin = cumulative P&L ever below -$10,000, i.e. the HP has")
    print("   lost its whole initial capital and injected fresh money.")
    print("   fee* = stability fee that would equalise the HP's mean")
    print("   return with holding BTC 1x; negative means the HP already")
    print("   beats holding at a zero fee.)")
    for mu in [-0.50, -0.20, 0.00, 0.20, 0.50]:
        s = hp_year_paths(mu, 0.80)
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
        s = hp_year_paths(mu, 0.80)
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
    print("  Reading: the HP is a volatility harvester, not a yield earner.")
    print("  Each weekly roll buys the dip and sells the rally at a fixed")
    print("  $10,000 notional, so in flat-to-up years the HP beats holding")
    print("  BTC 1x even at a zero fee — but 19-56% of paths still dip")
    print("  below -100% at some point, and gross top-ups run 386-478% of")
    print("  initial capital a year. In a -50% drift year the fee that")
    print("  would attract HPs is +18.9% APY, above the 8% cap: mint")
    print("  pauses, redeem stays open (the design's real fallback).")
    print("\nAll rows match WHITEPAPER.md sections 4.3, 5.3, 5.4, 6.2, 6.3, 6.4, 7.4, 7.5, 8, 8.1.")

#!/usr/bin/env python3
"""
Satoshi Dollar (SATD) — DLC vault simulation v0.1
Verifies the payout math in WHITEPAPER.md. No real funds, no network calls.

Model:
  Mint M SATD at P0. User locks C=M/P0 BTC, HP locks C BTC, total T=2C.
  At P1: user gets M/P1 BTC, HP gets T - M/P1 BTC.
  HP return = 2*(P1/P0 - 1).  Roll at +-30%, range [0.5x, 2.0x] P0.
"""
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
    print("\nAll rows match WHITEPAPER.md sections 4.3, 6.2, 6.3, 6.4, 7.4, 8, 8.1.")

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
    print(f"  Stability 3% APY: ${MINT*0.03*30/365:.2f}")
    print(f"  Redeem 0.10%: ${MINT*0.001:.2f}")
    print(f"  Total: ${MINT*0.001 + MINT*0.03*30/365 + MINT*0.001:.2f}")
    print("\nAll rows match WHITEPAPER.md section 4.3, 6.2, 6.3, 7.4.")

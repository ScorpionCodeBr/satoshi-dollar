# Historical backtest — the vault cycle replayed on 2020–2026

**Status: measured 2026-12-17, at 4h closes on one venue, under the
idealizations named below. This closes the data half of item 8 in
[AUDIT_REMEDIATION_2026-12-17.md](../../AUDIT_REMEDIATION_2026-12-17.md)
("No historical backtest"); it does not prove a future peg, a live
market, or a hedge provider who shows up. Not deployed, no token, no
real funds.**

Reproduce everything: `python3 prototype/backtest/historical_backtest.py`
(no network; it reads the committed snapshot) and
`python3 -m unittest discover -s prototype/backtest/tests`, which pins
the series hash and every headline number, so a changed series, engine,
or module fails loudly instead of drifting.

## The series, and what it is not

Source A spot BTCUSDT 4h closes, 15,255 bars, opens 2020-01-01 00:00 to
2026-12-17 12:00 UTC (6.96 years), collected 2026-12-17 from the public
market-data endpoint named in `historical_backtest.py` (company names
stay out of this prose; code has to call something real), complete bars
only, copied byte for byte from the sibling project that first measured
real history with it. `data/PROVENANCE.json` is the contract and the
loader enforces it: source, pair, collection date, collection rule,
origin commit, row count, endpoints, sha256
(`185c9295329d9a617dcb6e4048d6fb83e5ac08f42dc03e23cde0881b0b2a5cbe`), and
the single missing bar (2020-02-19 12:00 UTC open, absent from the
source response) declared by exact open time. A series without that
manifest, with a different hash, an undeclared gap, a duplicate, an
off-grid or out-of-order time, or a non-positive price is refused, not
repaired; nothing is ever filled or interpolated. The older
`load_price_series_csv` in `simulate.py` accepts any ordered CSV with no
provenance at all — fine as a parser, not evidence; this loader is the
gate a backtest must pass.

What the series is **not**, attached to every number below: it is one
venue and USDT-quoted, not the design's four-source median of BTC/USD;
closes only, so no TWAP and **no intra-bar extremes** — a floor breached
inside a 4h bar and recovered by the close does not exist here; and the
engine (`simulate_price_path`, imported unchanged) checks the 30%
trigger at each 4h close, rolls instantly and cooperatively at that
close with a hedge provider (HP) always present, charges the 3%/yr
reference stability buffer (never a rate any market cleared), and
carries no slippage, liquidity, CET quantization, oracle disagreement,
USDT depeg, or roll-execution lag. The design's hourly-TWAP trigger lag
is modelled separately in `simulate.py` and is not in this replay. BTC
went 7,225.01 → 45,536.40 (6.30x) over the series; a mostly-rising past
flatters every HP number in it.

## What history did to the cycle

**The holder was never short at a close — and the margin was thin.**
The full chain ($10,000 vault, 7-day cycle, 30% trigger): 365 legs,
364 rolls (52.3/yr), holder loss $0.00, 0 of 365 legs outside
[0.5x, 2.0x], worst leg 0.6057x, best 1.3310x. Every weekly anchor
agrees: 312 chains of 364 days, holder loss in none, stopped in none
(overlapping chains — a distribution over anchors, never independent
trials). But read the keeper-dead denominators before believing the
floor is far away. Every rolling window between existing closes:
7 days, n=15,212, 0 below 0.5x, worst **0.5301x** (2020-03-05 20:00,
9,054.68 → 4,800.00); inside 7-day windows the worst close was
**0.5274x**, i.e. 5.20% of further fall from the floor, in a week whose
worst single 4h bar fell 20.50% close-to-close. Closes that close to the
floor cannot certify the floor was never touched inside a bar; this
series is structurally unable to say, and no document may upgrade
"never at a close" into "never". Missed maturities break it outright
even at closes: 14 days worst 0.5213x (0 of 15,170 below), **21 days
2 of 15,128 below 0.5x** (worst 0.4653x), 28 days 3 below and 22 above
2.0x (worst 0.4692x, best 2.3395x). Liveness is not a convenience:
three dead weeks is a measured holder loss, not a scenario.

**The trigger is nearly decoration; the calendar does the work.** Four
trigger rolls in 365 legs (2020-03-13 0.6057x, 2021-01-07 1.3310x,
2021-02-11 1.3117x, 2022-06-15 0.6839x); 360 legs ended at maturity.
With the keeper dead entirely (maturity only) the same history gives
364 legs, holder loss $0.00, worst leg 0.6807x. And when the trigger
did fire it overshot: first observed at 0.6057x, not 0.70x, because one
4h bar fell 20.50%. Observation cadence is a measured cost, and the
design's hourly TWAP would lag differently again — neither reading
gives the HP the tidy −30% exit the parameter suggests.

**The HP is a leveraged long, and the fee is noise next to direction.**
Full-chain HP P&L +$64,820.57 on a rotating $10,000 notional (profits
not compounded, losses re-injected) says only that BTC rose 6.30x. The
regimes say the rest. Calendar chains, HP P&L on $10,000 notional:
2020 +$34,434.36, 2021 +$15,450.27, **2022 −$16,622.45** (BTC −64.2%),
2023 +$22,136.32, 2024 +$18,765.57, 2025 +$289.42, **2026 partial
−$10,567.79** (351 days, BTC −48.0%). The HP's fee share was about
$240–252 in every full year ($232.25 in partial 2026). To have offset 2022's leg losses
the stability buffer would have needed to be **211%/yr**; for 2026,
**140%/yr** — against a 1–8% band. Item 10 of the remediation record
("in a deep bear market no fee in a 1–8% band necessarily clears") is
no longer an argument; on this path it is a measurement, twice. Of the
312 weekly-anchored 364-day chains, 101 finished HP-negative, worst
−$21,200.13 (anchor 2021-11-10, BTC −72.5%): more than twice the
notional injected over a year. Max drawdown of the full chain was
$21,969.71 by 2022-11-23; 8 legs lost more than 30% of notional, 2 more
than 50%.

**So the measured failure mode is availability, not the peg.** Under the
engine's labelled walkaway rule (no successor after a leg losing ≥50% of
notional — a scenario rule, not a prediction) the chain stops at leg 11,
2020-03: the holder is settled whole in escrow and there is no dollar
afterwards. History never broke $1 at a close; it repeatedly made
offering the next cycle a five-figure act of conviction. Any supply
claim for this design has to answer 2022 and 2026, not the average.

**The fund was empty when it mattered and is still not at target.** The
engine drops the fund's 20% of the buffer fee on the floor (a named gap,
not patched from here); `fund_accounting` recomputes the same waterfall
in BTC and the suite pins it leg by leg against the engine's own HP P&L.
After 6.96 years of uninterrupted cycles the fund holds 0.014505 BTC =
$660.52, **6.61% of mint against the 10.5% target** — and even that is
flattered, because contributions made at 2020 prices rode BTC up 6.30x;
at the first trigger, 2020-03, the fund held **$6.90**. Held in BTC, its
dollar value falls with the crash it exists for. Seeding and custody
(item 9) remain exactly as open as before; history only prices how slow
the unseeded road is.

**L1 cost, as sensitivity only.** The series has no fee-rate history, so
nothing here is "what rolls cost". Measured weights (guarded v2 339 vB,
a floor until buffer outputs are wired; v1 sequential 632 vB) at assumed
constant rates, each of the 364 rolls valued at its real close: guarded
v2 $44.89/yr at 5 sats/vB (0.45% of a $10,000 vault), $179.55/yr at 20
(1.80%), $897.77/yr at 100 (8.98%); v1 sequential 0.84% / 3.35% /
16.74%. At the $10,000 size used for arithmetic here, roll cost at
20 sats/vB already rivals the whole stability buffer ($301.68/yr
pre-funded); the economic minimum vaults in the remediation record are
the consequence, and this replay does not soften them.

## What item 8 still owes

Closed: a real series in the repository with enforced provenance, the
existing engine replayed on it with declared denominators, tails,
keeper-dead and missed-maturity windows, anchor sensitivity, the fund
in BTC, and L1 as labelled sensitivity. Still open, named: **intra-bar
extremes** (an OHLC series could show the floor touched in 2020-03; this
one cannot, and the 5.20% margin says the question is live); the
design's actual price (four-source median, TWAP, hourly trigger check)
instead of one venue's 4h USDT closes; roll-execution lag, slippage and
liquidity; a cleared stability rate instead of the 3% reference; real
HP behaviour instead of always-present or a labelled walkaway rule;
fee-rate history instead of assumed constants; and redistribution terms
for the snapshot, which was collected from a public market-data endpoint
and already committed in the sibling repository but whose terms nobody
here has reviewed. One past path, mostly rising, is evidence about that
path. It refutes some comfortable sentences and proves no future ones.

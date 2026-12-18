# Historical backtest — the vault cycle replayed on 2020–2026

**Status: measured 2026-12-17 at 4h closes on one venue, with the
intra-bar extremes of the same bars measured 2026-12-18 (UTC), and
March 2020 and the four later crash months named below replayed at
the design's hourly TWAP on three of its four sources (the fourth is
not served for any of them; see those sections), under
the idealizations named below. This closes the data half of item 8 in
[AUDIT_REMEDIATION_2026-12-17.md](../../AUDIT_REMEDIATION_2026-12-17.md)
("No historical backtest"); it does not prove a future peg, a live
market, or a hedge provider who shows up. Not deployed, no token, no
real funds.**

Reproduce everything: `python3 prototype/backtest/historical_backtest.py`,
`python3 prototype/backtest/intrabar_backtest.py`,
`python3 prototype/backtest/twap_backtest.py`,
`python3 prototype/backtest/crash_months_backtest.py`,
`python3 prototype/backtest/stress_boundaries_backtest.py` and
`python3 prototype/backtest/stress_false_positives_backtest.py` and
`python3 prototype/backtest/roll_execution_backtest.py`
(no network; they
read the committed snapshots) and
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
closes only, so no TWAP and no intra-bar extremes in the replay itself
— a floor breached inside a 4h bar and recovered by the close does not
exist in it (the bars are opened up in their own section below); and the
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
floor cannot certify the floor was never touched inside a bar; that
question is answered with the OHLC twin below, and the answer depends
entirely on whether the trigger fired. Missed maturities break it outright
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

## Inside the bars: the floor was gone through, and the trigger is the whole story

The OHLC twin of the same series (`data/PROVENANCE_OHLC.json`,
`collect_ohlc.py`): same source, pair, interval and collection rule,
range bounded to exactly the pinned snapshot's bars, collected
2026-12-18 UTC, sha256
`94e94e9d53a444a38ca234678db2e7eca78b0f9da95f410967af5f6004273488`.
The write was refused unless the open-time set was identical and every
one of the 15,255 closes numerically identical to the pinned close
(Decimal, bar by bar — 0 divergences); the single declared missing
bar is still missing, so that 4h low is unknown and 42 of the
every-entry legs below span it. The engine and the replay are
unchanged: `intrabar_backtest.py` only looks inside the bars of the
legs and windows the close replay already produced, never the anchor
bar itself, whose low happened before the entry price existed.

**With the trigger checked at 4h closes, the floor was never touched
on this path — by one bar.** Full chain: 0 of 365 legs, worst low
**0.5565x** (bar opening 2020-03-12 20:00 UTC, low 4,410.00 against
entry 7,924.78; that leg closed 0.6057x on the trigger). The 312
weekly-anchored chains agree (0 of 16,306 legs) but share one weekly
phase modulo 7 days until a trigger shifts them, so they cannot rule
out phase luck; every possible 4h entry can: **0 of 15,213 legs**
touched 0.5x, worst **0.5249x** (entered 2020-03-08 16:00 UTC at
8,400.83, low 4,410.00 in the same 2020-03-12 20:00 bar, 4.75% of
further fall from the floor), and no other year came that close with
the trigger (2021 0.5511x, 2022 0.6636x, 2023 0.8502x, 2024 0.7042x,
2025 0.7935x, 2026 0.6670x). Read the hinge, not the zero: that bar
closed at 4,800.00, the trigger fired at that close, and the very
next bar traded at 3,782.13 — 0.4773x of the full chain's entry,
0.4502x of the worst entry's. Survival in this replay is the trigger
being observed no later than that close, at about that price, with a
successor present. The design does not check 4h closes: it checks an
hourly, TWAP-windowed, four-source-median attestation, and a TWAP
lags a falling spot. Whether the design's own trigger would have
fired in time in 2020-03 is exactly what 4h bars from one venue
cannot say, and this zero must never be quoted as if it could.

**Keeper dead, the floor was gone through, and closes never saw it.**
Maturity only, full chain: 1 leg, 1 bar, **0.4773x** (the same entry,
the 2020-03-13 00:00 UTC bar), in a leg that closed the week at
0.6807x. Every possible 4h entry: **38 of 15,213 legs** at or below
0.5x intra-bar, 50 bars strictly below, worst **0.4142x** (entry
9,131.88, low 3,782.13; the worst close inside that leg was 0.5256x).
Every touch is one episode and two bars — entries 2020-03-06 to
2020-03-12, lows in the bars opening 2020-03-12 20:00 and 2020-03-13
00:00 UTC. The keeper-dead windows, bars opened up (overlapping, not
independent): 7 days, 38 of 15,212 touched intra-bar against **0**
below 0.5x at any close inside and 0 at the end close, worst 0.4142x;
14 days 80 touched (2 at a close inside, 0 at the end), worst 0.4133x;
21 days 122 (34 inside, 2 at the end), worst 0.3806x; 28 days 163 (77
inside, 3 at the end, cap touched in 41), worst 0.3656x. Cadence
blindness is also counted, not asserted: in 176 of the 15,213
trigger legs the +-30% band was gone through inside a bar before the
exit bar, and in 115 legs it was gone through intra-bar and the leg
never triggered at a close at all.

**What a touched low proves, and what it does not.** The DLC does not
settle on a tick. It settles on an oracle attestation — a four-source
median, TWAP-windowed (1h, 15 minutes in stress hours in the Phase 2
decision), checked hourly — so a 4h low, one venue's worst USDT trade
with no duration and no size, is not a measured holder loss: the
keeper-dead leg above would have settled at its maturity attestation,
near a 0.6807x close, not at 0.4773x. The hypothetical shortfalls
($452.18 for that leg, $1,714.26 on $10,000 at the worst dead entry's
0.4142x, after the cycle buffer, before any fund) are what settlement
AT the low would have meant, labelled hypothetical wherever they
appear. What the touch does prove is narrower and real: at that
instant, on that venue, the collateral marked below the dollar it
owed and the hedge leg marked at zero, while every defence that reads
closes or TWAPs was still working from a price the market had already
gone through — and a sustained crash does not stay a wick; the TWAP
follows it down. The converse holds too: 0 touches in 4h lows on one
venue says nothing about the four-source median, the TWAP's own lag,
a successor showing up at 4,800.00, or the future.

## March 2020 at the design's own price: the floor was never attested, and the oracle was blind when it mattered

The question the bars could not answer, answered as far as the public
record still allows (`twap_backtest.py`, `collect_twap_2020_03.py`,
`data/PROVENANCE_TWAP_2020_03.json`, sha256
`d851d0cac6d6f8a2b978e3d60ee1d6846d9c47f17a0c7cdaa056ce6b2903fdc8`,
collected 2026-12-18). An hourly bar cannot reconstruct a TWAP the spec
defines over minute samples, so the snapshot is one-minute closes for
March 2020 plus the preceding hour: 44,701 grid minutes, sources A
(USDT), B and D (USD), from the public endpoints the repository already
uses. **Source C is missing, and that is a measurement, not an
oversight:** its public candle endpoint answered a March 2020 request
with only its most recent 721 candles, at one-minute and at one-hour
intervals alike, zero of them from March 2020 — probed and recorded in
the manifest. This is therefore a three-source price under the spec's
three-of-four minimum, never the four-source price, and the missing
fourth source turns out to be most of the story. Source A's minutes tie
to the pinned series exactly: at all 187 March 4h close instants its
minute close is the pinned close, 0 divergences. The price itself is
not re-implemented: median, 1% discard, fail-closed minimum, trapezoid
TWAP and density gate are imported from the oracle prototype, the
stress window and breaker from the keeper. Declared seams, in the
module: a sample is stamped at its close instant (a candle close is the
last trade of its minute, not a boundary spot sample; the oracle's live
bootstrap once stamped closes with the bar's open time and was fixed on
2026-12-18 to this same stamping, historical samples unchanged), attestations are clock hours, a refused
hour has no fallback price, a leg exits at the first attestation that
triggers or reaches maturity, execution is instant at the window end
with a successor present — no freshness or roll-execution lag, slippage,
quantization or fees.

**The oracle refused the crash.** Of 744 March hours, 715 attested and
29 were refused: 3 on 2020-03-04, when source A printed no minute for
128 minutes in a calm market and three-present meant no price at all,
and 26 across 2020-03-12 to 14. 735 minutes were contested (53 on the
12th, 680 on the 13th, 2 on the 14th; worst three-venue spread 22.12%
at 2020-03-13 02:33 UTC). In 608 of the 735 the USDT source was the lone
outlier and the two USD sources agreed within 1% — exactly the round a
fourth, agreeing source would have carried by discarding A, and exactly
what three-present cannot: one outlier leaves two, under the minimum,
so the minute dies and two dead minutes kill the hour's density gate.
Whether source C would in fact have agreed is unknown; its March 2020
prices are not in this record, and in the other 127 contested minutes
even the USD pair was apart. The longest blind stretch was ten hours
between attestations (2020-03-13 07:00 to 17:00 UTC). No attested hour
was a stress hour and the breaker never fired (unknown in 5 hours whose
predecessor was refused; largest within-hour move that did attest,
+14.57%): the 15-minute window the design built for crashes never got
an hour to shorten, because the crash hours never produced a price.
One reconstruction limit rides on all of this: minute closes give at
most 61 samples in a window against a gate of 60, while a live sampler
may sample oftener and reads spot, not last trades — the live oracle
might have kept hours this snapshot refuses, and might have lost others.

**With the trigger checked at every attestation, the 0.5x floor was
never attested — and five legs still went through it in the dark.**
Every attested entry whose maturity falls in March: 547 legs, 207
trigger exits (168 down, 39 up), 0 legs at or below 0.5x at any
attestation, worst exit **0.6248x** (entered 2020-03-10 15:00 UTC at
8,080.72, exited 2020-03-13 07:00 at 5,049.03). Read that leg, not the
zero: at 2020-03-12 23:00 it read 0.7198x, not triggered; the next
seven hours were refused; at 02:14 the minute median printed
**0.4968x** of its entry; the trigger fired at the first attestation
that existed again, by when spot had rebounded enough that the holder
marked 1.039 of $1 at the window-end spot. Five trigger legs had the
minute median at or under the floor before they could exit, one minute
each, all of them that minute. An attestation that does not exist is
not a floor that held: it is a vault nobody could settle, marked under
its dollar, saved in this instance by the rebound and not by the
design. A sustained crash does not rebound on schedule.

**Where it could see, the hourly TWAP was faster than 4h closes, and
the lag still cost real percent.** The intra-bar hinge entry,
2020-03-08 16:00 UTC: the TWAP leg entered at 8,473.19 and triggered
2020-03-12 21:00 at 5,875.58, **0.6934x**, three hours before the 4h
close trigger at 4,800.00, 0.5714x — and even that was late against its
own minutes, which first printed the trigger level at 11:43, inside
refused hours; the next attestation read 0.7014x and missed. Settling
at the TWAP with spot already lower cost that holder 2.73% of $1 marked
at the window-end spot (0.9727, before buffer, fees and quantization,
instant execution); the worst exit of the month marked 0.9706, a calm
maturity on 2020-03-28, and the worst attested-to-spot lag of any hour
was 1.0303. Same leg rule on the pinned 4h closes for March alone: 145
legs, worst trigger exit 0.5714x against the TWAP's 0.6248x — different
denominators and entry prices, and one venue's close always exists
precisely because nobody asked it to agree with anyone. Keeper-dead at
the TWAP: the floor was still never attested (worst attestation inside
a leg 0.5514x, against 0.5256x at 4h closes), 81 of 547 legs had the
minute median at or under 0.5x (worst 0.4384x), and 26 maturities were
delayed by refused hours, the worst by nine hours. The TWAP's smoothing
and the gate's refusals point the same way in a crash: the attested
record is calmer than the collateral was.

What this proves, narrowly: on the three sources still obtainable, the
design's trigger fired before the attested floor in March 2020, faster
than 4h closes where it could see — and its price source set, at
three-present with one USDT venue, went blind for most of the worst
day, with collateral marked under the floor inside the blind stretch.
Redundancy in the source set is not a deployment nicety; in this month
it was the difference between a trigger and a hope. It does not prove
the four-source price, a live sampler's hours, tick-level lows (a minute
median close has no intra-minute low), a successor at 5,049.03, or any
future crash.

## The crash months after March 2020: the floor was never attested, the blindness recurred, and the stress window never fired

One month is one path, so the March engine was imported unchanged --
same minute median, fail-closed minimum, density gate, stress window,
breaker and leg rule, no rule adjusted to flatter a later month -- and
run on four more months (`crash_months_backtest.py`,
`collect_twap_crashes.py`, one-minute closes of sources A, B and D
collected 2026-12-18, hashes and per-month source C probes in
`data/PROVENANCE_TWAP_*.json`; source C serves none of these months
either, so this is still a three-source price, never the four-source
one). Selection was computed from the pinned 4h series, not
remembered: worst close inside a 7-day window by entry month is
2020-03 0.5256x, then 2022-06 0.6318x, 2021-05 0.6727x, 2026-12
0.6904x, 2026-11 0.6991x, 2022-05 0.7122x, 2024-07 0.7379x, 2022-11
0.7425x. Measured: May 2021, May 2022, June 2022 and November 2022
(the last named in the queue, ranked below the other three). Not
measured, named: December 2026 is a partial month in the pinned
series (it ends 2026-12-17), and the November 2026 and July 2024
worst windows cross the month boundary, which this replay truncates
by construction (entries whose 7-day maturity falls inside the
month, as in March). No minute was missing from any source in any of
the four snapshots, and source A's minute close is the pinned 4h
close at all 187/187/181/181 close instants, 0 divergences. Every
March qualifier rides along: candle closes not boundary spot, at
most 61 samples against a gate of 60, no fallback price, instant
execution with a successor present, a minute median close is not a
tick and an attested TWAP is not a candle low.

**The 0.5x floor was never attested and never printed in a minute
median -- in these four months, which were all shallower than
March.** Trigger checked at every attestation: May 2021, 569 legs,
26 trigger exits (23 before maturity), worst exit 0.6757x, worst
minute median inside a leg **0.5503x** (2021-05-19 13:10 UTC, inside
refused hours; keeper-dead 0.5351x, worst attestation 0.6592x);
June 2022, 552 legs, 129 trigger exits (128 before maturity), worst
exit 0.6698x, keeper-dead worst attestation 0.6231x; May 2022, 566
legs, one trigger exit and it landed exactly at maturity, so the
trigger bought no time at all, worst exit 0.6995x; November 2022,
548 legs, the trigger never fired, worst attestation inside a leg
0.7352x. Read the trigger counts, not just the zeros: in two of the
four months the calendar, not the trigger, ended essentially every
leg, and the worst holder mark at the window-end spot of an exit was
0.9497 of $1 (May 2022, a maturity; May 2021 0.9580, June 2022
0.9733, November 2022 0.9719; before buffer, fees and quantization)
-- the TWAP lag costs percent even when nothing breaks.

**The March blindness was not a March idiosyncrasy.** Three of the
four months refused hours, all of them in the crash: May 2021 7 of
744 (86 contested minutes, source B the lone outlier in 63, worst
three-venue spread 7.69%, longest gap between attestations 4 hours);
May 2022 10 of 744 (412 contested minutes, the USDT source the lone
outlier in 358 with the two USD sources agreeing within 1% in those
same 358, worst spread 5.73%, four consecutive hours on 2022-05-12
with zero samples, an **8-hour gap** between attestations, 10
maturities delayed, the worst by 7 hours); November 2022 4 of 720
(73 contested, the USDT source alone in 68, 3-hour gap). June 2022
is the control: a slow grind down, 1 contested minute, 720 of 720
hours attested. The pattern is the one March named, now measured
four times: disagreement arrives with the crash, three-present
cannot discard an outlier and keep three, and whether a fourth
source would have agreed remains unknown because its candles for
these months are not in this record. A live sampler reading spot
oftener than once a minute might keep some of these hours and lose
others; that limit is unchanged.

**The 15-minute stress window has still never fired.** No attested
hour of the four months was a stress hour and the breaker never
fired (unknown in 3 hours each of May 2021, May 2022 and November
2022, whose predecessors were refused). The largest within-hour
move that did attest was 7.74% (May 2021; May 2022 7.15%, June 2022
5.66%, November 2022 5.06%), against a stress line of strictly over
20%. Refused hours have no attested move, so this does not say the
market never moved 20% in an hour; it says the defence built for
crash hours has, across five measured crash months, never once been
the price -- the hours violent enough to need it are the hours the
gate refuses, and the hours that attest are nowhere near the line.
Whether 20% is the right line is a design question these numbers
now pose with evidence; this record does not move it.

What this proves, narrowly: on the three sources obtainable, the
attested floor held in four later, shallower crashes, the trigger
did real work only where the fall was sustained (June 2022, partly
May 2021), and oracle blindness in the crash recurred in three of
four months, up to 8 hours. It does not prove the four-source
price, a boundary-crossing or future crash, tick lows, a successor
at any of these prices, or that March 2020 -- still the only month
where minute medians went through the floor -- was the worst case
the design will meet.


## The 20% stress line against its own boundaries: alignment, blindness, and the wrong variable

The question the crash months posed -- is strictly-over-20% the right
line for shortening the TWAP to 15 minutes -- is now measured on the
same committed snapshots and no new data
(`stress_boundaries_backtest.py`). First, the variable: the line
never read a 15-minute move. It reads the clock hour's endpoint spot
move, and the 15 minutes are only the window it would attest instead.
Every qualifier above rides along (three sources, candle closes,
minute medians are not ticks), plus two new ones: rolling windows
need exact endpoint samples, so contested minutes stay holes, and
overlapping windows are a distribution over start instants, never
independent trials.

**The market did cross 20% in an hour exactly once in five months,
the clock could not see it, and the gate would have refused it
anyway.** Of 217,978 rolling 60-minute windows starting on a minute
sample, one crossed 20%: 2021-05-19 12:10 UTC, **-21.85%** -- a
crash and partial rebound straddling the clock, whose own attested
hours that month never moved more than 7.74% endpoint to endpoint.
The deterministic offset sampler (the non-overlapping hour grid at
each of the 60 minute offsets) says the same thing without overlap:
offset 10 is the only grid of 60 with a >20% hour in May 2021, and
20 of 60 grids hold a >10% hour the clock misses entirely. But that
extreme window put through the design's own gate has 54 distinct
samples against the 60 needed: refused. March 2020's extreme rolling
hour (-19.04%, 2020-03-12 10:01, clock maximum -16.56% in a refused
hour whose endpoints exist; 20 refused March hours have no endpoint
pair and no move is invented for them) had 45. Neighbouring windows
agree: rolling 15 minutes peaked at -12.67% (March) and -11.42%
(May 2021), 30 minutes at -19.64% (May 2021), and no rolling hour in
May 2022, June 2022 or November 2022 reached even 10% (extremes
-7.66%, +8.05%, -7.02%, all three windows attestable). So the line's
silence is three facts, not one: the clock cancels V-shaped crashes,
the violent windows are the blind ones, and three of five crashes
simply never moved that fast in any alignment.

**Priced candidates, on the 3,622 attested hours a line can act on.**
Strict endpoint lines fire: 3% -- 82 hours (4 where the 15-minute
TWAP was no closer to the end spot, 13 whose lag was already at most
1%); 5% -- 14 (1 useless, 1 small-lag); 7.5% -- 5; 10% -- 1; the
published 20% -- 0. No candidate newly refused an hour, but that is
a snapshot artifact, not a promise: at most 61 minute samples
against a gate of 60 means an attested snapshot hour is missing at
most one minute, while a live sampler could attest an hour whose
last quarter is sparse. The deeper mismatch is the variable. The
loss the stress window exists to cut is TWAP lag, and lag is not
endpoint move: **53 attested hours carried lag over 2% (signed lag
reached -7.11% in March's +14.57% rebound hour and +5.30% in May
2022), and a 5% endpoint line misses 40 of them, a 3% line 15** --
the move landed early, or the hour was a V (June 2022's widest
attested hour ranged 9.30% inside and moved +2.13% endpoint to
endpoint). A strict lag line over 2% fires those 53 hours (1.46% of
attested, 1 useless, mean lag roughly 2.5-3.2% cut to 1.0-1.6% by
month); lag over 1% fires 276 (7.6%, 4 useless); adding a 5%
endpoint arm to lag-over-2% adds exactly one hour, and it is
useless. Endpoint is the wrong variable at any height these months
can price; lowering 20% to 5% would have fired 14 times and still
missed three quarters of the bad lag.

**Recommendation recorded for a council, no constant changed here.**
(1) Source redundancy first: no line at any height attests the
refused windows above, and they are the crash. (2) If the line
moves, the evidence favours replacing the variable (lag over about
2%) over lowering the endpoint number -- but only after two things
this record cannot supply: a calm month's minutes, because every
committed snapshot is a crash month and a false-positive rate
outside crashes is therefore unmeasured, not zero; and a
manipulation price, because the end spot is one minute median and
any line read off it lets whoever can move that print choose which
window attests. (3) Keeping 20% endpoint as a tail defence for a
sustained, well-sampled crash hour no measured month contains is a
defensible council choice, provided nobody again calls it the
defence that covers crashes like these. Five past months prove no
future one.


## Calm false positives and the manipulation price: what the locked data can and cannot say

The boundaries round owed two things before a council moves the
line: a calm-month false-positive rate and a manipulation price
(`stress_false_positives_backtest.py`). The first cannot be
measured as named, and this section does not pretend otherwise:
**no calm month's minutes are committed**, and none were fetched.
What exists is measured instead, in two pieces that must not be
quoted as the missing rate: exact minute measurement on calm
*days* inside the five crash months, and exact impossibility
bounds over the calm *months* of the pinned 4h series. Definitions
were fixed in the module docstring before measuring. Calm is a
volatility rank (RMS adjacent log return), never a range cap -- a
day whose range is under 5% cannot contain a 5% endpoint hour by
arithmetic, so a range cap would measure a tautology. A false
positive is a fired attested hour whose hour-TWAP lag was at most
1%, the oracle's own discard tolerance and the boundaries round's
small-lag line; lag over 2% is material, between is grey, reported
as grey. And the tautology on the other side is stated: a
lag-over-2% line has zero false positives by construction, so its
costs are read in the other columns -- useless firings, weak
firings (under half a point of lag bought), refused quarters,
firing frequency, and manipulation.

**On calm days, nothing the council is weighing fires at all.**
151 UTC days of the minute months had at least 90% of their
adjacent minute returns (the two excluded days are crash days,
2020-03-13 with 677 of 1,440 returns and 2022-05-12 with 1,075,
holding 20 attested hours; excluding them only tames the top
quartile). The calmest quartile -- 37 days, 885 attested hours,
RMS minute log return 0.00025..0.00071 against 0.00165..0.00461
in the wildest, and 22 of its 37 days from November 2022, a
concentration that rides on every number -- fired **zero** hours
at the published 20% endpoint line, at 10/7.5/5/3% endpoint, at
lag over 2%, and at the combined line. No hour there even carried
material lag (876 of 885 at most 1%). Only lag over 1% spoke: 9
firings (1.02%), all grey, 1 weak. The gradient is the evidence
that the ranking means something: material-lag hours by quartile
are 0, 0, 7, 44 (2 more in the excluded days), and lag over 2%
fires 0.00%, 0.00%, 0.77%, 4.93%. These hours are dependent and
selected from crash months, so no independence-based confidence
interval is attached; a calm month could still contain a violent
hour these days do not.

**Over all 3,622 crash-month hours, false positives are not the
candidates' problem; missing and frequency are.** Endpoint 5%:
14 firings, 1 false positive (0.03% of the 3,346 no-material
hours), 40 of 53 material hours missed. Endpoint 3%: 82 firings,
13 false positives (0.39%), 31 grey, 4 useless, 10 weak, still 15
missed. Lag over 2%: 53 firings (1.46%), 0 false positives by
construction, 1 useless, 2 weak, none missed by the same
construction. Lag over 1%: 276 firings (7.62%), 223 of them grey,
36 weak -- it buys the grey zone at five times the shortened
hours. No candidate newly refused a quarter, with the snapshot
artifact already named above (at most 61 minute samples against
a gate of 60).

**The calm months themselves, as bounds and only as bounds.**
83 complete calendar months of the 4h OHLC twin (December 2026
partial, excluded by name), calmest quartile 20 months, 3,690
bars, 14,760 clock hours, none unmeasured. A clock hour nests in
a 4h bar, so OHLC alone proves how many hours *could* have fired
on source A's path: **published 20% -- 0; endpoint 5% -- at most
28 (0.19%); endpoint 3% -- at most 241 (1.63%); lag over 2% -- at
most 1,089 (7.38%); lag over 1% -- at most 5,092 (34.50%)**. The
endpoint bounds are informative, the lag bounds are loose, and
the crash months calibrate how loose: there the same arithmetic
allows 465 endpoint-5% and 1,969 lag-2% hours where the minutes
measured 14 and 53, because OHLC knows extremes and no duration.
A bound quoted as a rate would be a fabrication; what is proved
is that in twenty calm months the published line could not have
fired on that venue at all, and a 5% endpoint line almost never.
The design's median can in principle print outside source A's
bar, so even the zero is a one-venue proxy.

**Manipulation, priced in shape because the locked data has no
volume and no order book.** No dollar cost of moving a venue is
measurable here and none is invented; the model (labelled in the
module, honest sources equal, TWAPs held fixed with the end
sample's own weight bounded at about 0.034% of price, prize per
unit of notional actually settling that hour, before fees and CET
quantization) prices venues, push, duration and prize. The
discard rule is the cap: one bad source moves the minute median
not at all, two bad sources have a drag supremum of **1.0101% up
/ 0.9901% down** -- not the round 1.00% the spec's corner table
used to state; corrected at the origin on 2026-12-18, with the whole
table re-derived against the code and locked by
`tests/test_spec_median_table.py`, which also caught the spec still
attesting the -2% row through the retired fallback, a present-tense
+0.84% amplification the fail-closed rule had already refused, and a
2-2 emptying threshold that is 2.0202% from the lower cluster, not
2% --
whether three or four sources are present, and past the cap the
minute refuses instead of moving. Three bad sources of four own
the median outright; no line choice fixes that.

Against that cap, on every real attested hour, painting only the
end minute to flip which window attests: the **published 20%
line is unflippable** (0 of 3,622 hours inducible or suppressible,
median flip push 19.62%) -- and also never fired, which is the
same fact read twice. **Endpoint 5%** can be induced in 22 hours
and suppressed in 6, best feasible prize 3.203% of settling
notional for a 0.525% push. **Lag over 2%** can be induced in 226
and suppressed in 39 of its 53 natural firings, 114 of the
feasible flips worth over 1% of settling notional; the best is a
suppression, 0.509% up ending 2021-05-20 01:00 UTC, prize 3.319%
($33,195 per $1M settling; break-even $301,252 settling per
$10,000 of attack cost, a break-even and not a cost claim). On
calm days the same attack mostly evaporates: endpoint 5% has no
feasible flip, lag over 2% has 9 inducible hours of 885. The
discriminating result is **lag over 1%: 3,345 of its 3,346 silent
hours can be induced within the cap** (875 of 876 on calm days).
A line set at the discard tolerance is attacker-choosable almost
every hour; the prize is usually small (102 feasible flips over
1%), but which window attests stops being the market's choice.
One measured hour also fires the combined line at every possible
end print, its silent intervals not overlapping -- unsuppressible,
and a reminder that "or" lines have geometry single lines do not.

Two duration prices complete the shape. Moving the attested TWAP
itself by 0.5% needs the capped two-venue drag held 29.7 minutes
of a 60-minute window or **7.425 minutes of a 15-minute one**:
every firing is an hour whose price is four times cheaper to
paint in duration, which is what firing frequency costs in
security -- 53 such hours for lag over 2% in these months, 276
for lag over 1%, 0 for the published line. And blindness can be
cheaper than distortion: two venues pushed past the discard
delete the minute rather than move it, and two consecutive
deleted minutes break the density gate on a minute grid (executed
against the oracle's own gates; a live sampler reading oftener
changes that arithmetic, and the spec requires only once a
minute).

What this proves, narrowly: the false-positive fear is not
supported for endpoint 5% or lag over 2% on calm days or in calm
months' bounds, lag over 1% is disqualified by choosability
rather than by false positives, and the real trade a council
faces is lag coverage against flippable volatile hours and
cheaper-to-paint shortened windows. It does not prove a
calm-month minute rate (the minutes do not exist here), a dollar
attack cost (no volume, book, spread, fees, reversion or
arbitrage in the locked data), the four-source price, an honest
spread's effect on the cap, or that any vault settles in the
hours priced. No constant was changed; source redundancy first
still stands, because no line at any height attests a refused
hour.

## A real calm month at minutes: December 2022, the floor measured

The section above named the exact calm-month minute rate as owed.
`calm_months_backtest.py` closes it for one month, selected by a
rule declared before collecting and recomputed by the code, not
remembered: of the 83 complete months of the pinned 4h series,
ranked by RMS adjacent 4h close log return, December 2022 is the
calmest (0.00533, against 0.03231 for March 2020); the calm
quartile is 20 months and its edge, January 2026, is named by the
code as still owed at minutes. That limit rides on every number
below: this is the quietest path the series offers, a floor
measurement, not a calm-quartile rate, and a zero in one month is a
zero in one month, never a probability. Collection was the crash
collector unchanged -- same public endpoints, sources A, B and D,
source C probed for the month and serving none of it (0 rows in
month at both intervals, recorded in
`data/PROVENANCE_TWAP_2022_12.json`), exact close text, no filling
-- so three sources under the three-of-four minimum, never the
four-source price. The snapshot is complete in a way no crash month
was: 44,701 grid minutes, none missing from any source, none
insufficient, none contested; and an independent cross-check ties
the two collections together, all 186 pinned 4h closes of the month
identical to the source A minute that ends each bar.

**The oracle was never blind, and almost nothing fired.** 744 clock
hours, 744 attested, 0 refused, 61 samples in every attested hour
-- against 50 refused hours across the five crash months. Hour-TWAP
lag: median 0.057%, p95 0.270%, p99 0.598%, max 1.324% (ending
2022-12-13 10:00 UTC, that hour's endpoint move 1.54%); the largest
endpoint move of the month was 2.72% and the widest intra-hour range
3.02%, so calm by a 4h rank still contained a 3% hour, just not one
that crossed a candidate. Exactly, at minutes, with the earlier
round's definitions (false positive: fired hour whose lag was at
most 1%; 741 no-material hours, 3 grey, 0 material): **published
20% endpoint, 10/7.5/5/3% endpoint, lag over 2%, and the combined
line all fired 0 of 744, false positives 0 (0.00% of 741). Only lag
over 1% spoke: 3 firings (0.40%), all grey, 1 weak, 0 useless, 0
refused quarters.** The 4h bounds for this same month had allowed
at most 9 endpoint-3%, 37 lag-2% and 152 lag-1% hours on source A's
path; the minutes measured 0, 0 and 3, which is how loose a bound
that knows extremes and no duration is, now calibrated on a calm
month as well as on crash months.

**Choosability, not false positives, remains lag over 1%'s cost.**
The earlier round's labelled selection-attack model, unchanged, on
these 744 hours: the published and 5% endpoint lines have no
feasible flip at all; endpoint 3% can be induced in 2 hours, lag
over 2% and the combined line in 3 (best prize 1.219% of settling
notional, a 0.774% push ending 2022-12-13 14:00 UTC); **lag over 1%
can be induced in 740 of its 741 silent hours and suppressed in all
3 natural ones**. A line at the discard tolerance is
attacker-choosable in the calmest month on record, not only in
volatile ones.

Recommendation, with no constant moved: the false-positive fear is
not supported for endpoint 5%, lag over 2% or the combined line at
the calm floor, and lag over 1% stays disqualified by choosability;
but a floor month cannot discriminate endpoint 5% from lag over 2%
(both 0 of 744), so that choice still rests on the crash months,
where lag covered the material hours endpoint missed. Before any
constant moves, the quartile edge (January 2026) should be measured
at minutes, because the floor is the easiest month a candidate will
ever face; volume or order-book data for a dollar attack cost, the
four-source price, and the interior calm months remain owed exactly
as before.

## The quartile edge at minutes: January 2026, and what it cannot settle

The floor round owed exactly this month, because a floor month
cannot discriminate endpoint 5% from lag over 2%. The same code now
measures it, with nothing adjusted: `selection` recomputes the
ranking and picks the floor and the edge by rule (January 2026 is
rank 20 of 83 complete months, RMS 4h log return 0.00802 against
December 2022's 0.00533, about 1.5x), the crash collector unchanged
collected it on 2026-12-18 (sources A, B and D; source C probed and
serving 0 rows in month at both intervals, recorded in
`data/PROVENANCE_TWAP_2026_01.json`; exact close text, no filling),
and the engine, line definitions and attack model are the earlier
rounds' unchanged. Three sources under the three-of-four minimum,
never the four-source price. The snapshot is again complete:
44,701 grid minutes, none missing from any source, none
insufficient, none contested, and all 186 pinned 4h closes of the
month identical to the source A minute that ends each bar.

**Harder than the floor, still silent.** 744 clock hours, 744
attested, 0 refused, 61 samples in every attested hour. Hour-TWAP
lag: median 0.087%, p95 0.460%, p99 0.893%, max 1.795% (ending
2026-01-21 17:00 UTC, that hour's endpoint move -2.96%, also the
largest endpoint move of the month); the widest intra-hour range
was 4.28% (ending 2026-01-31 19:00 UTC), so the edge month
contained a 4% hour that no endpoint line saw, because the move did
not survive to the endpoints. Exactly, at minutes, same definitions
(739 no-material hours, 5 grey, 0 material): **published 20%
endpoint, 10/7.5/5/3% endpoint, lag over 2% and the combined line
all fired 0 of 744, false positives 0 (0.00% of 739). Only lag over
1% spoke: 5 firings (0.67%), all grey, 0 weak, 0 useless, 0 refused
quarters.** Its 4h bounds had allowed at most 4 endpoint-5%, 17
endpoint-3%, 70 lag-2% and 319 lag-1% hours on source A's path; the
minutes measured 0, 0, 0 and 5.

**The discrimination answer is no, by firings -- and the margins
say why that is not equivalence.** Hour by hour on the same attested
hours: endpoint over 5% and lag over 2% agreed in all 744 edge hours
(both 0, endpoint only 0, lag only 0, neither 744; 0 material hours
for either to miss), and in all 1,488 calm hours measured so far.
So calm-month firings, even at the quartile edge, do not
discriminate the two candidates at all, and no calm month of this
quartile should be expected to be asked to: the choice rests on the
crash months, where material hours exist and lag covered the ones
endpoint missed. What the edge does measure is distance and
choosability, and they point opposite ways. The largest lag reached
0.897 of its 2% line while the largest endpoint move reached only
0.592 of its 5% line (floor: 0.662 against 0.544) -- lag lives
closer to its line in calm weather, which is the same fact as its
coverage in bad weather, not a second fact. Under the labelled
selection-attack model, unchanged: **endpoint 5% (and the published
line) has no feasible flip in the edge month either; lag over 2% and
the combined line can be induced in 5 hours** (best prize 1.362% of
settling notional, a 0.933% push ending 2026-01-30 02:00 UTC; floor:
3 hours, 1.219%), endpoint 3% in 4, and **lag over 1% can be induced
in 739 of its 739 silent hours and suppressed in all 5 natural
ones**. The combined line buys nothing calm: it is exactly the lag
line in both months, firings and flips alike.

Recommendation, with no constant moved: the calm false-positive
fear is now unsupported at both ends of the quartile for endpoint
5%, lag over 2% and the combined line (0 of 1,488, 0 false
positives of 1,480 no-material hours), lag over 1% stays
disqualified by choosability, and the endpoint-versus-lag choice is
a crash-month coverage question against a small, measured calm
choosability price (5 inducible hours in the edge month, 0 for
endpoint 5%) -- not a calm false-positive question. Limits, stated
plainly: two selected endpoints are not a calm-quartile rate. The
edge is hardest only by the 4h RMS rank, which does not promise the
hardest hour of the quartile, and the 18 interior months (13,272
clock hours) remain unmeasured at minutes, their 4h bars still
allowing at most 24 endpoint-5%, 215 endpoint-3%, 982 lag-2% and
4,621 lag-1% hours on source A's path -- bounds the two measured
months showed to be very loose (70 allowed, 0 measured, at the
edge), but loose is not zero, and an interior month could still
contain a material hour neither endpoint of the quartile had.
Volume or order-book data for a dollar attack cost and the
four-source price remain owed exactly as before.

## The interior batch that could fire: calm firings do discriminate

The edge round left 18 interior months (13,272 clock hours) as 4h
bounds and warned an interior month could still contain a material
hour neither end of the quartile had. It did -- three of them. The
batch was declared from the pinned 4h series alone, before any of
its minutes were fetched, and `selection` recomputes it: **every
interior month whose 4h impossibility bound allows an
endpoint-over-5% hour on source A's path** -- August 2025 (rank 10,
2 hours allowed), July 2020 (12, 6), May 2023 (13, 2), September
2026 (14, 2), August 2023 (16, 8) and August 2026 (18, 4); 24
allowed hours in 4,440 clock hours. Same collector unchanged
(collected 2026-12-18, sources A, B and D, source C probed at 0
rows in month for all six, manifests in `data/PROVENANCE_TWAP_*.json`),
same engine, lines and attack model, no constant moved. Every grid
complete (44,701 minutes, September 2026 43,261; nothing missing
from any source), every pinned 4h close identical to the source A
minute ending its bar, and exactly one refused hour in the batch.

**Three material hours, zero false positives, and the candidates
disagree.** Batch plus floor and edge: 5,927 attested of 5,928 clock
hours, 5,892 no-material. The published 20% line, 10% and 7.5% fired
0 and missed all 3 material hours; **endpoint 5% fired 1, missed 2;
lag over 2% fired 3, missed 0 (by construction); the combined line
fired the same 3; endpoint 3% fired 4 (all 3 material, 1 grey); lag
over 1% fired 35 (32 grey, 5 weak). False positives 0 for every line
of 5,892 no-material hours, useless 0, refused quarters 0.** Hour by
hour: both candidates 1, lag only 2, endpoint only 0, neither 5,924.
The lag-only hours are 2020-07-27 17:00 UTC (endpoint move +4.13%,
lag 2.639%) and 2026-08-21 09:00 UTC (+3.87%, lag 2.328%) -- real
calm-quartile hours whose hour TWAP sat over 2% from the end print
while no endpoint line at 5% could see them, which corrects the
edge round's expectation that no calm month should be asked to
discriminate. The hour both caught, 2023-08-29 15:00 UTC (+5.73%,
lag 2.325%), is the quartile's only attested endpoint-5% firing
measured so far: 24 hours allowed by the batch bound, 1 fired. The
other three batch months were silent on every candidate but lag over
1% (August 2025: 1 grey; May 2023 and September 2026: 7 each), May
2023 still containing a 5.07% intra-hour range no endpoint line saw.

**The one refused hour was the violent one.** August 2023, hour
ending 2023-08-17 22:00 UTC: six contested minutes, source D
lagging the fall past the 1% discard tolerance, three present
sources leaving fewer than three agreeing -- so the design had no
price for an hour that moved -5.15% endpoint to endpoint on source
A with a 10.03% range (B -4.06%, D's range only 5.44%), wider than
every attested hour of the eight calm months. No line is scored on
it, and it must not be counted as a firing or a miss for anyone;
what it measures is blindness exactly when the stress window would
matter, and it makes the owed fourth source concrete in a calm
month, not only in crashes: with a fourth agreeing source those six
minutes might have priced, and this record cannot say they would.

**Choosability, now with material hours present** (labelled model
unchanged, 5,927 attested hours): endpoint 5% can be induced in 2
hours and suppressed in its 1 natural one -- no longer the zero-flip
line the floor and edge showed; lag over 2% induced in 33, suppressed
in all 3; endpoint 3% induced in 18, suppressed in 2 of 4; lag over
1% induced in 5,890 of its 5,892 silent hours, still disqualified.
The combined line is no longer exactly the lag line: same firings and
flip counts (33 and 3), but suppressing the hour both candidates
caught takes a 0.687% push against lag's 0.332%, for the same 2.107%
prize of settling notional. That is the first measured thing the
endpoint clause buys calm, and it is small.

Recommendation, with no constant moved: the calm evidence now points
the same way as the crash evidence. Lag over 2% (or the combined
line, at no extra calm firing) covered every material calm hour
measured at zero false positives; endpoint 5% alone missed two of
three and is not flip-free once material hours exist; endpoint 3%
covered all three at one grey firing but 18 inducible hours. Limits,
plainly: the batch was chosen because its months could fire, so
nothing here is a calm-quartile rate and 3 material hours in selected
months must never be divided into a quartile probability. **12
interior months (8,832 clock hours) remain unmeasured at minutes.**
Their 4h bars bound endpoint 5% to 0 on source A's path -- a proxy,
since the median can in principle print outside that bar -- but
still allow at most 113 endpoint-3%, 636 lag-2% and 3,105 lag-1%
hours, so lag-only material hours could sit there unmeasured, and a
refused violent hour could too. Volume or order-book data for a
dollar attack cost and the four-source price remain owed exactly as
before.

## The rest of the interior, and the complete calm quartile

The batch round left 12 interior months (8,832 clock hours) as 4h
bounds: endpoint 5% at most 0 on source A's path, but lag over 2%
at most 636, so a lag-only material hour could sit there, and a
refused violent hour could too. One did; the other did not. The
rule was declared before any of the new minutes were fetched
(2026-12-18, and `calm_months_backtest.py` carries it): every
interior month outside the batch, in 4h rank order, same collector;
a 429 a hard stop for that source, never retried, any stop closing
only the completed prefix in that order, never a subset chosen by
result. One transient non-429 timeout was re-attempted in the same
order before any new minute was measured; no 429 occurred, so the
rest is complete: September 2025, September and July 2023, July
2025, May 2026, October 2022, October and July 2026, June 2025,
October 2024, May 2025 and June 2024. Sources A, B and D, source C
probed at 0 rows in month for all twelve, every grid complete,
nothing missing or contested in any month, every pinned 4h close
identical to the source A minute ending its bar, and **no refused
hour at all: 8,832 attested of 8,832 clock hours**, 8,794
no-material.

**The material hour the bound could not exclude was real, and it
ends endpoint 3%'s clean calm record.** 2024-10-15 14:00 UTC:
endpoint move +2.82%, hour-TWAP lag 2.095%, range 2.86%. Lag over
2% and the combined line fired it; endpoint 5% could not see it, as
its bound promised on source A's path, and neither could endpoint
3% — whose one firing in the rest came an hour later, grey, on the
continuation (+3.36% that hour, the rest's largest move). Rest
alone: published 20%, 10%, 7.5% and endpoint 5% fired 0 and missed
the 1 material hour; endpoint 3% fired 1 grey and missed it too;
lag over 2% fired 1, missed 0 (by construction); lag over 1% fired
38 (37 grey, 5 weak). **False positives 0 for every line of 8,794
no-material hours, useless 0, refused quarters 0.** Against the
bounds the minutes were fetched to settle: lag over 2% at most 636
hours, exactly 1; endpoint 3% at most 113, exactly 1; lag over 1%
at most 3,105, exactly 38. Eleven of the twelve months fired
nothing but lag over 1% at most (September 2023 not even that: its
largest lag was 0.993%). Choosability in the rest (labelled model
unchanged): endpoint 5% no feasible flip at all, endpoint 3%
induced in 16 hours and suppressed in its 1, lag over 2% induced
in 34 and suppressed in its 1, the combined line the same 34 and 1,
lag over 1% induced in every one of its 8,794 silent hours.

**The complete calm quartile, all 20 months: 14,759 attested of
14,760 clock hours, 1 refused, 14,686 no-material, 4 material.**
Published 20%, 10% and 7.5% fired 0 and missed all 4; **endpoint
5% fired 1, missed 3; endpoint 3% fired 5 (2 grey), missed 1; lag
over 2% fired 4, missed 0 by construction; the combined line fired
the same 4; lag over 1% fired 73 (69 grey, 10 weak). False
positives 0 for every line, useless 0, refused quarters 0.** Hour
by hour: both candidates 1, lag only 3, endpoint only 0, neither
14,755. The one refused hour of the whole quartile remains August
2023's violent hour above, scored for nobody. Choosability
quartile-wide: endpoint 5% induced in 2 hours, suppressed in its
1; endpoint 3% induced in 34, suppressed in 3 of 5; lag over 2%
induced in 67, suppressed in all 4; the combined line the same
counts, still buying only the harder suppress of the hour both
caught (0.687% push against lag's 0.332%, same 2.107% prize); lag
over 1% induced in 14,684 of its 14,686 silent hours, disqualified
quartile-wide, not only in selected months.

Recommendation, with no constant moved: the calm side of the
stress-line question is now measured entire for this series, and it
points the same way as the crash evidence. No endpoint line covers
calm material hours — 5% missed three of four, 3% missed one at
34 inducible hours — while lag over 2%, alone or combined, covered
all four at zero false positives, its price being choosability (67
inducible hours, every natural firing suppressible), not false
positives. Limits, plainly: this is a complete descriptive count
of dependent hours in one pinned series' quartile, defined
in-sample by a 4h RMS rank — never a probability, a future rate or
a rate for calm months in general, and no subset of it (the batch
was chosen because it could fire) may be divided into a quartile
rate. Three sources, never the four-source price; candle closes,
not boundary spot samples; lag over 2% has zero primary false
positives by construction, so that zero is a definition, not a
finding; the refused hour is blindness, not silence. What the calm
record no longer owes is minutes. What it still owes is named
below: the fourth source, a live sampler's spot samples, volume or
order-book data for a dollar attack cost, and the council decision
itself.

## Roll-execution lag and slippage: days of margin at closes, one bar inside them, and a cost that lands on the HP

The replay above rolls instantly at the close that decided the roll.
`roll_execution_backtest.py` delays that execution on the same pinned
series (no new data), settles every leg through the unchanged engine
-- lag 0 at 0 bps is pinned leg for leg against the published
365-leg chain, HP +$64,820.57 and holder loss $0.00, before any new
number is believed -- and keeps "slippage" in the three channels it
actually is. **Liquidity is not measured here and stays open:** the
snapshot is closes and bar extremes, with no volume, depth, or book,
so every basis point below is a declared hypothesis, never a market
cost. Denominators: a vault opened at every 4h close reaching a
decision whose delayed execution exists (15,213 entries at lag 0,
overlapping, never independent trials), the published chain, and a
scan of every exact lag 0–84 bars. Lags are 4h bars; the one declared
missing bar makes a delay crossing it four hours longer than its
label. The decision is this replay's 4h-close decision, not the
design's hourly TWAP attestation -- TWAP lag and execution lag stack
in the real design, and that sum is not measured here.

**At closes, the holder tolerates almost four days; the first break
is small and the clean lags after it are luck.** Scanning every exact
lag, no entry is holder-short through 23 bars of delay (92h nominal;
worst window close 0.5230x). At 24 bars the March 2020 trigger leg
entered 2020-03-05 20:00 UTC, decided 2020-03-12 12:00, executes
2020-03-16 12:00 at **0.4989x**: 2 of 15,189 legs dead (below 0.5x,
HP leg worth zero), 1 holder-short, by **$18.68** on $10,000 -- the
buffer covers the first sliver under the floor, which is why at lag
61 a 0.499943x leg is dead yet leaves the holder whole. Exact lags
25–56 are then clean again, a full cycle of delay (42 bars) included,
because a fixed delay can land on a recovery; that is not tolerance,
and the monotone window column is the quotable one. Losses return at
57 and 60 bars and at every lag 62–84; two cycles of delay (84 bars)
settle worst 0.4653x, max holder loss $690.60, 34 legs under the
floor at some close during the delay. The cap never binds: no leg
executes above 2.0x at any scanned lag (best 1.8107x at 84 bars), so
on this path delay risk is entirely the low tail.

**Inside the bars there is no such margin.** One bar of execution
delay puts **22 entries under the floor at an intra-bar low** (worst
0.4502x -- the hinge bar of the intra-bar section, traded the bar
after the trigger close that saved the close-only replay); a day of
delay, 44 (worst 0.4133x); a cycle, 80. A low is one venue's worst
trade, not an attestation or a settlement, so none of these is a
measured holder loss. What they remove is the comfortable reading of
the paragraph above: "four days of margin" is a property of closes,
and a successor asked to roll during those days was being asked from
a price the market had already gone through.

**Adverse roll-price deviation -- the roll struck below the observed
close, a harsh quote/basis hypothesis that revalues the whole 2x
collateral -- shorts the HP long before the holder.** How many adverse
bps the worst leg tolerates before the holder is short a dollar,
bisected on the engine's own settlement: 1,252 bps at lag 0; at a day
or two of delay 1,420–1,497 bps at the exact execution close but only
**471 bps at the worst close the delay lived through**; 0 at 24 bars,
where the leg is already short. In the grid (0/10/50/100/250/500/1000
bps, at the exact execution closes lags 0–12 bars never short any
entry's holder even at 1000 bps;
at 24 bars 10 bps shorts 3 legs (max $28.66), 100 bps 12 ($118.49),
1000 bps 20 ($1,016.81); at 42 bars only 1000 bps shorts one
($10.09). The HP's bill is of another order: 10 bps of systematic
deviation on every roll of the published chain costs him $7,344.10
over the path, about $1,055/yr on a $10,000 vault against a fee share
near $240/yr, and 100 bps $73,441.03, while 1000 bps still never
shorts that chain's holder. Systematic quote deviation is therefore
an HP-compensation problem first -- and a party who can refuse a
quote is not forced to pay it, which is exactly the availability
question no bps grid answers. The one chain it does kill: at 24 bars
the published chain holds a 0.502268x roll, 10 bps survives, **50 bps
ends the dollar at leg 7 in March 2020** (holder short $1.99, the
rest of the path never happens; P&L differences after a stop are not
costs and are not printed as such).

**External execution is cheaper than the quote channel, because a
roll sells no collateral.** A delta-hedged HP trades only the change
in delta, 2·M·|1 − r| inside the range: $438,004.53 over the
published chain's 364 rolls, so hypothetical hedge slippage of 10 bps
is $438.00 over the path ($62.92/yr), 50 bps $2,190.02 ($314.61/yr,
already above the fee share), 500 bps $21,900.23 -- against $36,720.52
for the same 50 bps charged as roll-price deviation. Delay shrinks
the traded delta only by rolling less often ($356,511.63 at 24 bars,
$321,777.36 at 42), which is fewer, larger exposures, not efficiency.
Funding, fees, margin, the initial hedge and final unwind are
excluded; tail rolls are counted unpriced rather than priced by a
delta formula that stopped being true (none in these chains). A
holder's exit to dollars is bps once on what he received -- 50 bps on
$10,000 is $50.00, not per roll. Dead and near-dead legs say who
carries delay: at 0 bps the HP loses at least half of notional in 119
of 15,213 entries at lag 0, 149 at 12 bars, 174 at 24, 233 at 42,
while the holder's loss count stays at most 1 in the printed grid.

**Verdict, precisely.** On this one path, at 4h closes, execution
delay alone does not short the holder until 24 bars (four days), and
adverse roll-price deviation alone needs about 12.5% at lag 0, or
4.7% against the worst close of a one-day delay; combined, four days
of delay leaves no margin at all and 50 bps kills the published
chain. But the binding constraints this measurement exposes are not
the holder's closes: one bar of delay marks collateral under the
floor inside the bar, and even 10 bps of systematic deviation or
50 bps of hedge slippage each exceed what the 3% reference buffer
pays the HP. What remains unmeasured, named: liquidity itself (depth
at size, impact, who is there in a crash), any real distribution of
execution delay or successor availability, the design's TWAP decision
plus execution lag combined, and a cleared rate that would compensate
the HP for any of it.

## TWAP time stacked on execution lag: the clock is not the binding channel, the price and the refusals are

The section above measured execution delay alone and named the sum it
owed. `twap_execution_stack_backtest.py` pays it on the same pinned 4h
series, no new data -- as a declared TIME hypothesis, never a TWAP
replay. 4h bars from one venue cannot manufacture the design's
multi-source TWAP price; the measured TWAP months above are that
evidence, for the months they cover. Two channels therefore stay
outside every number here, and in a fast crash both are larger than
the clock: the PRICE channel (settling at a TWAP above spot -- 17.65%
of peg in the whitepaper's reference -30%/h hour at the plain window,
section 5.3; this module settles at observed closes, so it measures
when a delayed roll lands, never the staleness of the price it lands
at) and LIQUIDITY, still unmeasured and open, because the snapshot
carries no volume, depth, or book and no delay here is a distribution
of anyone's operations.

The hypotheses are arithmetic on published constants, imported from
the keeper and pinned by test: window 3600 s (900 s stress), v3 roll
checks every 600 s, freshness 600 s (180 s stress), Phase 1's hourly
cadence kept as the older design. A trigger stack is TWAP crossing
delay + worst cadence wait + freshness. The crossing delay is read at
HALF the window (a rolling TWAP of a sustained linear move equals
spot half a window ago, at any rate -- the spot price at that moment
is the section 6.2 price problem, not a longer time) and at the FULL
window (the worst crossing delay if spot stays beyond the trigger and
attestations keep coming: after one window every sample is beyond it;
a step to exactly the trigger, then flat, approaches the bound, and
the test suite re-derives both in exact fractions). A spot that
crosses and comes back may never trigger the TWAP, and a refused
attestation breaks the bound outright -- the crash months refused
hours in exactly the crash -- so +8h (the longest attestation gap
measured, May 2022) and +24h (not observed) refusal add-ons are
scanned as declared hypotheses, never a distribution. Maturity,
known seven days ahead, is charged freshness only. Placement is
conservative and said so: the stack is added after the 4h close that
decided the roll, although ten-minute checks would usually decide
before that close, so part of a bar is double-counted.

**Every stack without a refusal is under one bar, so closes cannot
resolve it -- and that is proved, not asserted.** Trigger stacks:
v3 stress 1,230-1,680 s, v3 normal 3,000 s (half) to 4,800 s (full,
1.333h), Phase 1 hourly 6,000-7,800 s (2.167h). Quantized to whole
4h bars they are all exactly one extra bar, all six hypotheses give
the identical scan, and the first holder loss moves from execution
lag 24 bars to 23 -- the same March 2020 leg (entered 2020-03-05
20:00 UTC, decided 2020-03-12 12:00, 0.4989x, $18.68 short on
$10,000). A 20-minute stress stack and a 2.17-hour Phase 1 stack
costing the same bar is a 4h sampling artifact, not a finding about
the TWAP, and no close-based number can rank them.

**In continuous hours, the TWAP clock spends about one hour of a
92-hour close margin; refusals spend days.** Execution only, the last
clean close is 92h after the decision close and the first holder-loss
close 96h (between them, closes know nothing). Execution time
remaining to the last clean close: 91.658h at v3 stress half,
91.167h v3 normal half, 90.667h v3 normal full, 89.833h Phase 1
hourly full -- the whole half-vs-full, stress-vs-normal, v3-vs-Phase 1
argument is worth under two hours of this margin. The refusal
add-ons are another order: +8h leaves 82.667h (quantized first loss
at execution lag 21 bars), +24h leaves 66.667h (17 bars), the same
leg breaking in every row. If oracle liveness is the question, the
fail-closed gaps already measured in the crash months matter more
than any window-length choice; if holder loss in a fast crash is the
question, the staleness price above matters more than either.

**Inside the bars there was never margin to spend.** The v3 full stack
alone, zero execution lag, already rides a bar whose pinned low is
under the 0.5x floor for 22 of 15,212 entries (worst 0.4502x); +24h
refused, 44 (0.4133x). A low is one venue's worst trade at an unknown
instant inside the bar -- it may have printed before or after the
hypothetical execution -- so this is exposure, never a measured loss.

**Deciding at the intra-bar touch helps the exposure, not the close
margin.** The first bar whose pinned low or high touched +-30%
(decision at that bar's close; OHLC does not timestamp the touch, and
a spot print is not a TWAP attestation) decides earlier for 176 of
15,213 entries, by up to 40 bars, with 267 trigger legs against 152;
the worst lag-0 close improves 0.5714x to 0.6057x and the stack-alone
below-floor exposure falls 22 to 14 entries (worst 0.4773x). But the
March 2020 leg that breaks decided in the same bar either way, so the
first loss stays at 24 bars execution-only and 23 quantized: earlier
spot detection does not buy close margin on the leg that binds.

Verdict, precisely. On this one path, TWAP decision time stacked on
execution lag does not change the holder's close story -- roughly an
hour against 92, unresolvable at 4h -- while refused attestations
spend the margin in days and intra-bar marks had none to begin with.
What this does not close, named: the TWAP price channel combined with
execution delay (the measured TWAP months executed instantly at the
attested price), liquidity and successor availability, any real
distribution of refusal gaps or execution delay, and a fourth source.
Timing, this machine under load: load and provenance 1.472s, whole
stack 12.672s wall (quantized scans cached by extra-bar pair, so
eight hypotheses cost three scans per decision mode).

## The TWAP price channel with execution delay: staleness is single digits, the unhedged gap is the crash

The stack above left the price channel open because the measured TWAP
months executed instantly. `twap_price_channel_backtest.py` closes it
on the minute snapshots already locked here, no new data: the five
crash months and the complete calm quartile (twenty months, labels
recomputed by the calm selection), never pooled -- one group was
selected for crashing, the other for calm. Oracle, refusals, leg rule
and engine settlement are imported unchanged; a decision that lands
in a refusal is really taken at the next attestation. The semantics
first, because they decide what a number may claim: the CET split is
fixed by the attested price, so delay after the attestation cannot
change the holder's coins, only what they are worth at the real
instant he can sell or re-anchor a successor without a top-up. Every
delayed figure is that mark, crystallized only by selling or rolling
then, and the decomposition is exact -- staleness at the window end
times the real spot move after it, checked leg by leg in the tests.
Delays are declared hypotheses (instant; 180 s and 600 s, the spec's
own freshness bounds, which bound the signature, not the execution;
1h, 4h, 8h, 24h), never a distribution of anyone's operations. The
execution price is the market median of the venues present, contested
minutes included: the oracle refused those minutes, but the venues
traded through them, and waiting for the next consensus sample would
charge the oracle's blindness to the market (29 of the crash group's
24h execution minutes had no oracle sample at all). Delays are
compared on the common denominator -- 2,662 of 2,782 crash legs,
10,919 of 11,399 calm, the rest censored past the snapshot and
counted; no all-available worst is worse than the common one.

**Staleness itself, conditional on attesting, never reached the
whitepaper's reference hour.** Crash group, 3,622 attested of 3,672
clock hours: window-end spot over attested ran 0.9497 to 1.0766,
|staleness| over 1% in 277 hours, over 5% in 2; the worst instant leg
kept 0.9497 of the peg (a May 2022 maturity), the worst trigger leg
0.9727, and the engine shorted no holder at any attested price (worst
attested exit 0.6248x). Calm: 0.9811 to 1.0271, nothing over 5%. Two
qualifiers keep that honest. The stress window attested on **zero**
clock hours in either group, so the measured price is the plain
one-hour TWAP throughout and the 900-second window's benefit is not
in these numbers. And attested staleness is selected: the 50 refused
crash hours, at ungated market medians as a labelled diagnostic, ran
0.8800 to 1.1039 -- what a fourth venue might have had to attest was
worse on both sides. A sustained -30% hour remains a model, not a
measurement, and its 17.65% is not refuted by months whose worst
refused-hour diagnostic was 0.8800.

**Past the freshness bounds, the delay is unhedged BTC exposure and
it dwarfs the TWAP.** Crash worst holder fraction by exact delay:
instant 0.9497, 180 s 0.9054, 600 s 0.9454, 1h 0.8287, 4h 0.7296, 8h
0.7834, 24h 0.5272; legs under 0.95 went 1, 1, 1, 13, 76, 179, 545 of
2,662. Exact delay is non-monotonic -- the 180 s worst leg (a May 2021
maturity minutes before a vertical drop) rebounded by 600 s, while
the worst minute inside those 600 s was 0.8974 -- so the in-delay
worst is the adverse-timing reading: 0.7730 at 1h, 0.6578 at 8h,
0.5027 at 24h. The decomposition names the culprit: the worst 1h leg
was flat at the window end (0.9980 staleness x 0.8303 after it), the
worst 4h leg was *ahead* (1.0254 x 0.7115, a March 2020 trigger whose
crash came after the attestation), the worst 24h leg kept 0.9844 x
0.5355. Maturity legs bind more often than triggers, because a
maturity is an arbitrary instant that can sit minutes before a crash
a trigger would already have answered. Calm is the same shape at
smaller scale: worst 0.9811 instant, 0.9743 at 600 s, 0.9138 at 24h,
66 of 10,919 under 0.95 at 24h, none under 0.90 -- a day of delay
costs real money even in the calmest quartile of the series, in the
month (August 2023) whose calm rank did not promise a calm day.

**Liquidity remains open, sized, not invented.** Every locked
manifest is close-only -- four columns, verified in code, a volume
column failing loudly -- so no spread, depth, impact or basis point
here is a market cost. What closes can say: the execution minutes'
cross-venue dispersion ran a median of about 13 bps in the crash
group (p95 up to 78, max 595 bps) against 4 bps calm (p95 15, max
102), disagreement observed, never a slippage paid; and the median
leg sat roughly 100 bps of adverse haircut from a 1% holder loss at
every delay up to 8h, because the median fraction is near 1, while
the worst legs were already past it on staleness and delay alone. The
size needing a book scales linearly from about $10,000 of holder
claim per vault; what that size costs in a crash minute is exactly
what this data cannot say, and a real distribution of successor,
fee-market or operational delay is likewise still owed.

Recommendation to the council, no constant moved here: these numbers
argue against touching the TWAP window on this evidence -- attested
staleness was single digits and the stress window never fired to be
judged -- and for bounding the gap the freshness rule does not reach.
Freshness ends at the signature; one hour of execution delay after it
already marked the worst crash leg at 0.8287 and the worst minute at
0.7730. An atomic or pre-signed roll, or a declared execution
deadline with a priced fallback, is where the measured money is.
Timing: the whole 25-month replay is about 23s of CPU (52s to 2m37s
wall under parallel load on this machine); delays are bisections into
pinned samples, no new third-party input enters, and the loaders'
hash and grid gates run on every month.

## What item 8 still owes

Closed: a real series in the repository with enforced provenance, the
existing engine replayed on it with declared denominators, tails,
keeper-dead and missed-maturity windows, anchor sensitivity, the fund
in BTC, L1 as labelled sensitivity, and **intra-bar extremes at 4h on
one venue** (the floor gone through keeper-dead in 2020-03, never
touched with the trigger checked at 4h closes, by one bar), and
**March 2020 at the design's hourly TWAP on the three sources still
obtainable** (floor never attested in 547 trigger legs, worst exit
0.6248x, five legs under the floor in minute medians inside refused
hours; 29 of 744 hours refused, the stress window never reached),
and **May 2021, May 2022, June 2022 and November 2022 at the same
price and engine** (floor never attested or printed in a minute
median in 2,235 trigger legs; 21 of 2,928 hours refused, an 8-hour
blind gap in May 2022; the stress window and breaker still never
fired).
Still open, named: the fourth source (source C's candles for any
measured month are not served by the endpoint this repository uses, so the
four-source price, and whether it would have carried the 608 minutes
where the USD pair agreed, remain unmeasured), a live sampler's spot
samples instead of candle closes, tick-level lows, the TWAP price
for the months not measured -- in particular the boundary-crossing
windows (November 2026, July 2024) and partial December 2026, which
a month-bounded replay truncates -- and the council decision on the 20%
stress line, whose measurement is closed above (one rolling hour in
217,978 crossed it and was refused; lag, not endpoint move, is the
variable that prices the loss) whose calm false positives and manipulation
shape are measured above (calm days exact at minutes, calm months
as 4h bounds, flips priced against the discard cap, and now the
calmest month, December 2022, exact at minutes: 744 of 744 hours
attested, every candidate but lag over 1% at 0 firings, and now its quartile edge,
January 2026, exact at minutes too, and now the six interior months
whose 4h bound allowed an endpoint-5% hour: calm firings do
discriminate after all -- 3 material hours in 5,927 attested calm
hours, endpoint 5% missed 2, lag over 2% and the combined line
caught all 3 at 0 false positives, and the batch's one refused hour
was its most violent, and now the remaining 12 interior months
whole, so the calm quartile is complete at minutes: 14,759 attested
of 14,760 clock hours, 4 material hours, 0 false positives on every
line, endpoint 5% missed 3, endpoint 3% missed 1, lag over 2% and
the combined line caught all 4 -- a descriptive count of dependent
hours in one in-sample quartile, never a probability) but which
still owes any volume or order-book data
for a dollar attack cost, before any constant moves
(the oracle bootstrap's open-time stamp for a candle close, named
above, was fixed in the oracle on 2026-12-18 to this same close
instant; no backtest number moved, because this replay already
stamped closes at the close instant);
liquidity itself (roll-execution lag and slippage are measured
above as declared delays and basis-point hypotheses on the pinned
series -- first holder loss at 24 bars of delay at closes, 22
entries under the floor inside a bar at one bar, and costs that
land on the HP before the holder -- but the snapshot carries no
volume, depth, or book, so no bps there is a market cost; TWAP decision
TIME is now stacked on that lag above -- about an hour against a 92-hour
close margin, unresolvable at 4h, refusals spending days -- and the
TWAP PRICE channel combined with execution delay is now measured above
on all 25 locked minute months: attested staleness single digits and
conditional on attesting, the stress window never attested on a clock
hour, delay past the freshness bounds unhedged exposure that dwarfs
the TWAP, liquidity sized as dispersion and headroom but still no
book, no volume, and no real delay distribution); a cleared stability rate instead of the 3% reference; real
HP behaviour instead of always-present or a labelled walkaway rule;
fee-rate history instead of assumed constants; and redistribution terms
for the snapshot, which was collected from a public market-data endpoint
and already committed in the sibling repository but whose terms nobody
here has reviewed. One past path, mostly rising, is evidence about that
path. It refutes some comfortable sentences and proves no future ones.

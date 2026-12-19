# Liquidity with a book, and a fourth present source

Measured 2026-12-19 (UTC) by `liquidity_book_backtest.py` on the
snapshots `collect_liquidity_evidence.py` collected once from public
endpoints — no account, no key, no trading, no real funds. Sources
are A–E in prose, as everywhere in this repository; the exact
endpoint constants are code, and each manifest in `data/` records
source labels, collection instants, rules and hashes, which the
loaders enforce. Numbers below are what the code printed; the tests
pin them and re-derive the walks in Fractions and the sample rule
from the spec text.

## The book, at its instant

One aggregated order-book snapshot per design venue, fetched
sequentially 2026-12-19T00:35:48Z to 00:35:51Z (A quotes USDT, the
rest USD; A capped by the request at 1,000 levels a side, C at 500,
B and D uncapped in the request). Stated sizes are declared
hypotheses anchored to the design — one $10,000 mint leg, a whole
vault, correlated exits of 10, 100 and 1,000 mints — walked as the
same coins both directions (notional over that book's own mid), in
exact decimal arithmetic, fees excluded, venues never consolidated
(seconds apart, mixed quote, transfers are an operation: a merged
book would be an upper bound wearing an executable price).

Cost against the mid, basis points (sell / buy):

| size | A | B | C | D |
|---|---|---|---|---|
| $10,000 | 1.22 / 0.00 | 0.26 / 1.88 | 3.08 / 1.62 | 0.89 / 0.47 |
| $100,000 | 1.65 / 0.00 | 1.90 / 2.25 | 4.34 / 4.68 | 1.38 / 0.80 |
| $1,000,000 | 4.47 / 1.93 | 5.02 / 5.90 | 6.62 / 7.61 | 4.35 / 6.63 |
| $10,000,000 | 22.42 / 23.73 | 99.84 / 111.65 | 73.99 / 58.72 | 1,498.45 / 7,661.22 |

Spreads at that instant were 0.002 bps (A, B), 0.949 (D) and 2.642
(C). Depth within 10 bps ran about $0.74M–$2.07M a side. Three
readings, each with its qualifier:

- At design scale the calm book is not the problem: a mint leg, a
  vault, even 100 correlated mints ($1,000,000) cost single-digit
  basis points on every venue, before fees. That is one calm
  instant in 2026, and it must never be quoted as a crash cost.
- The venues are not interchangeable at size. $10,000,000 (1,000
  mints leaving through one door at once) is 22–24 bps on A and
  15–77% on D, whose uncapped book "fills" only by walking into far
  displayed levels. Filled is not reasonable, and the table keeps
  the number instead of hiding it behind a refusal.
- A capped side proves nothing past its cap. Source A's returned
  book ends inside 75 bps, so its 100 and 200 bps depth are the same
  lower bound (>= $10,824,145 bids), printed as one. The first run
  of this module printed them as equal totals, which would have
  invented an empty ring; the defect is fixed in code and pinned by
  test.

What a crash minute costs remains unmeasured: no public endpoint
this collection used serves historical books, and none was invented
from closes or volume. What real volume does bound --
execution time at stated participation, and the drift while size
takes it -- is measured in
[CRASH_EXECUTION_LAG.md](CRASH_EXECUTION_LAG.md), with a constructive
proof that the book itself is not identifiable from closes and
volume.

## The fourth chair, filled by a candidate

Source C's public candle endpoint still serves no March 2020
history (probed in the locked manifest). Source E is **not C and not
adopted**: chosen, before any number was computed from it, for the
one declared reason that its public endpoint serves one-minute
BTC/USD March 2020 history with traded volume (44,470 of 44,701 grid
minutes present, 231 declared missing). An archive that survived is
a selection effect. The spec's source set is unchanged; adopting,
replacing or adding a venue is a council/author decision this
measurement only informs.

Same imported oracle median, discard rule, density gate, stress
window and clock hours, three sources against four, March 2020:

- Minute samples 43,838 → 44,544 of 44,701: **713 rescued, 7 lost**
  (a fourth print moves the median and can contest a minute three
  venues agreed on; the lost minutes are all in the March 12–13
  violence). Contested minutes 735 → 155; insufficient 128 → 2.
- Clock hours attested **715 → 733 of 744: 18 rescued, 0 lost**,
  including March 12 12:00–13:00 and most of March 13 afternoon.
  Eleven hours still refuse — a fourth source narrows the blindness,
  it does not end it, and the worst hours (March 12 11:00, March 13
  00:00–06:00 among them) are largely the ones that stay refused.
- On the 715 common hours the attested price moved median 2.14 bps,
  p95 7.98, max 21.79: the fourth chair changes availability far
  more than price, in this month.

One crash month, candle closes not quotes, a candidate venue: never
a probability, and no other month is claimed.

## Real traded volume, March 2020 (source E)

The only real crash-liquidity observable obtained. Dollar figures
here are close times real traded BTC volume -- close-marked, since
the snapshot holds no traded average, not dollars that traded
(corrected 2026-12-18; the BTC volume is the real observable). Per
traded minute (44,411 in March): median $14,063, p05 $253, p95 $354,872,
max $14,279,185. In the hours the three-source price refused (1,738
minutes) the median minute traded $186,799 — the market was trading
hardest exactly where the price went blind, which is an availability
argument, not evidence an exit was cheap. Scale check: a $10,000
mint leg is over a tenth of everything E traded in 37,262 of 44,411
minutes, a $1,000,000 correlated exit in 44,409. An exit need not
execute in one minute on one venue, and volume is not depth — no
slippage is derived from it here. But anyone sizing SATD exits
against 2020 conditions has to face that one mint leg was not small
against one venue's minute.

## Speed, main and hostile paths

Shared, contended CPU, so ranges rather than a flattering single
number: whole run 2.0s on the first pass and 11.6–11.9s under later
load; books loaded and gated about 1.0–1.5s under that load,
measuring all four books 0.19–0.44s. Hostile ceilings are declared
(16 MB snapshot checked by stat before the read, 100,000 levels a
side, 8 venues, plain unsigned decimal text only): a valid book at
the ceiling (100,000 levels a side) validated in about 3.2s and
measured in 0.8–1.7s under load — linear in levels, no quadratic
term — and a 500,000-level side is refused immediately, before any
walk. Crossed, locked, duplicated, unordered, NaN/infinity/signed
and non-positive levels are refused by name.

## What this closes, and what stays open

Closed as measured evidence: an executable-cost mechanism on real
books of all four design venues at a stated instant and stated
sizes; what a fourth present source would have done in March 2020,
both directions; real crash traded volume as a scale.

Still open, named: any crash-minute book or market-impact cost
(historical depth was not obtainable from the public endpoints
used); fees, transfers and consolidation as operations; a delay or
flow distribution; the other crash and calm months with a fourth
source; source C history itself; and whether E, or any venue,
belongs in the source set — a decision, not a measurement. Nothing
here wires the frozen accrual, moves a constant, or changes the
spec.

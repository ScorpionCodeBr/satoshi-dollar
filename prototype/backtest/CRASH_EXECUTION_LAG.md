# Crash execution bounded by real volume, and the lag size makes

Measured by `crash_execution_lag_backtest.py` on committed snapshots
only — no new data, no network, no account, no trading, no real
funds. The volume is source E, March 2020, one-minute closes and real
traded BTC volume (public endpoint, collected 2026-12-19, manifest in
`data/`, loaders enforce it); the legs are the real March 2020 legs of
`twap_price_channel_backtest.py`, same oracle, refusals inside, holder
coins from the path engine. Numbers below are what the code printed;
the tests pin them and re-walk schedules minute by minute in Fractions
from the raw CSV, no prefix sums and none of the module's floats.

Fixed declared delays after an attestation already existed. This
record adds the lag an order makes for itself, and settles what can
and cannot be said about a crash book from this data.

## What a participation bound is, and is not

From a stated start, an order of stated coins trades at most a stated
fraction of each later minute's real traded BTC volume — volume that
traded without it — as fast as the cap allows. That completion time
is a hindsight **lower bound** at the cap: it knows each minute's
volume as the minute ends, and assumes the order changes neither
volume nor price. 10% and 25% are declared hypotheses; 100% is the
absolute volume bound nobody could have had. The schedule price is
close-marked (closes are what the snapshot holds; the traded average
of a minute is not in it), so its distance from arrival is the
**drift** component of cost — the market moving while size takes
time. Spread, impact and fees are unmeasured on top. Drift is never
slippage, volume is never depth, and the calm 2026 book of
[LIQUIDITY_AND_FOURTH_SOURCE.md](LIQUIDITY_AND_FOURTH_SOURCE.md) is
never a crash cost. (One correction travels with this: that record's
dollar volumes are close times BTC volume, close-marked, not dollars
that traded; its wording now says so.)

The crash book itself is not identifiable from closes and volume, and
the code carries the constructive proof: two books consistent with
the same minute (close 5,000, 100 BTC traded) cost 0 and 4,999.5 bps
to sell the same 10 BTC against the close. No arithmetic on this
snapshot can prefer either. Historical depth and impact stay an
honest limit, obtainable only from historical book or trade-level
data no public endpoint this project has used serves.

## Every crash minute, stated sizes

Starts: every minute of 2020-03-12T00:00Z to 2020-03-14T00:00Z with
an arrival close (2,878; 2 skipped, never priced from a neighbour),
including the minutes the price oracle refused. Sells at 10%
participation, completion minutes and adverse drift (positive is the
market falling away; the best starts were strongly negative, the
market rising into the seller):

| size | median | p99 | max | drift median | p95 | worst |
|---|---|---|---|---|---|---|
| $10,000 | 1 min | 14 | 23 | 2.2 bps | 97.1 | 479.1 |
| $100,000 | 6 | 50 | 64 | 9.3 | 143.4 | 479.1 |
| $1,000,000 | 45 | 205 | 224 | 64.0 | 300.2 | 588.4 |
| $10,000,000 | 385 | 1,509 | 1,525 | 367.6 | 1,015.1 | 1,382.7 |

At 25%, $1,000,000 took median 20 minutes (max 125, worst drift
585.3 bps) and $10,000,000 median 169 (max 700, worst 1,103.1). The
absolute bound is not comfort either: $10,000,000 at 100% of
everything E traded still needed median 45 minutes. The crash traded
*faster* than the rest of March (31,487 contrast starts before
2020-03-25, seven days of runway each: $1,000,000 at 10% median 203
minutes there against 45 in the crash) — volume arrived with the
violence, at a far worse drift tail. One venue: a multi-venue exit
would be faster by an amount this data cannot say, because no other
venue's volume exists here.

## The roll's lag: waiting hurt more than size, until a thousand vaults

An on-chain roll sells no collateral; its lag is time. The fixed-lag
reference for the 547 March legs (348 distinct exits; 207 trigger
legs at only 10 — dependence, not trials): worst holder fraction
0.9706 instant, 0.8287 at +1h, 0.7296 at +4h, 0.5272 at +24h.

The market trades a roll causes — holder exit, hedge rebalance — got
schedules on E, whose basis against the attesting median at exit was
median 25.8 bps, max 166.3, and is inside every drift below. Holder
exits at 10%, started at the attestation instant:

- **1 vault:** median 1 minute, max 24, worst holder fraction 0.9612,
  none below 0.95. Design scale was not the problem even in March
  2020, on this venue, before impact and fees.
- **100 correlated vaults:** median 101 minutes, max 553, worst
  0.9548, none below 0.95.
- **1,000 correlated vaults:** median 918 minutes, max 3,068 among
  the 502 the snapshot lasted to fill (45 censored by the snapshot's
  end, not proved impossible), worst 0.9013 on a leg whose instant
  mark was 0.9980, 54 below 0.95. This is where size bites.
- **One vault, started an hour late:** worst 0.8061, adverse drift
  1,922.6 bps (the 2020-03-12 10:00 UTC exit riding the plunge).
  Waiting an hour before starting hurt far more than a hundred
  vaults starting at once. Attested exits are a selected set — no
  leg exits inside a refused hour — which is why the every-minute
  table above stands beside this one.

The hedge provider's delta (all 547 legs inside the range, none
tail-unpriced) at 100 vaults and 10% took median 33 minutes, max
288, worst adverse drift 191.2 bps of the delta — a cost channel on
the rebalance, not a holder shortfall.

Council material, no constant moved: operational latency before the
first trade dominated size up to about a hundred correlated vaults in
this month, so keeper freshness and prompt execution buy more than
any plausible participation refinement; correlated exits in the
thousands on one venue are a multi-day, double-digit-percent drift
exposure before impact. What would change these numbers — other
venues' volume, real books, a flow distribution — is named below,
not assumed.

## Speed, main and hostile paths

Shared, contended CPU, ranges rather than a flattering single number:
gated load and grid 0.72–0.89 s; all 515,475 generic schedules
5.7–6.8 s wall (one linear prefix pass, then a binary search per
schedule — no rescans, no quadratic term); whole run 8.6–10.8 s,
about 3–4 s of it CPU. A grid at the declared 200,000-minute ceiling
built in about 0.29 s, 10,000 schedules on it in about 0.10 s, and a
grid over the ceiling is refused immediately. Participation over
100%, non-finite or non-positive coins, off-boundary starts and
off-grid or negative-volume bars are refused by name.

## What this closes, and what stays open

Closed as measured evidence: a labelled lower bound on crash-minute
execution time at stated sizes and participation, with the measured
drift component, on real March 2020 volume; the endogenous,
size-made lag of the real March legs' exits and hedge rebalances
beside the fixed declared lags; and a constructive proof that crash
depth is not identifiable from closes and volume.

Still open, named: crash depth, spread, impact and fees (historical
book or trade-level data, not obtainable from the public endpoints
used); every other venue's volume and multi-venue consolidation as an
operation; other crash months with volume; a measured operational
delay or correlated-flow distribution (the hour and the vault counts
here are hypotheses); and whether source E belongs in the source set
— a decision, not a measurement. Nothing here wires the frozen
accrual, moves a constant, or changes the spec.

# Paired endpoint dispersion: the measurement the 900-second decision owed

2026-12-18. The bridge council record
(`prototype/bridge/ENDPOINT_900S_DECISION.md`) left the 900-second
window unwired and named its first debt: measured dispersion of
paired per-oracle boundary ratios through real stress hours, on a
locked series, calm hours beside it, before any spread bound is
chosen. This is that measurement (`endpoint_dispersion_backtest.py`,
tables locked to the code by `tests/test_endpoint_dispersion.py`).
It wires nothing and sets no constant; the tier stays off until the
council acts on these numbers. Emulation and history only: no real
money, no mainnet, no deploy, no token.

## What could be measured, and what could not

The locked snapshots (March 2020, May 2021, May/June/November 2022;
provenance manifests in `data/`, collected 2026-12-18, hashes gated
by the loaders) hold three venues of the design's four. An honest
oracle attests the spec median of at least three venues with a 1%
discard, so on three locked venues every attesting honest oracle
attests the same close: literal per-oracle dispersion here is zero
by construction, and that zero would be a lie by denominator. Two
quantities bracket the real one instead: the **paired venue spread**
(max/min over each venue's own end/start ratio, dispersion before
any median) and the **envelope**
(`[min_end/max_start, max_end/min_start]`), which contains every
honest subset-median ratio buildable from these closes, because a
subset median lies inside the venues' range at each end.

Three qualifiers ride on every number. Candle closes are identical
for every reader; live oracles sampling spot at different instants,
and the unmeasured fourth venue, can disagree in ways this data
cannot show. With three venues the 1% discard fails closed on any
single disagreement, where the design's four would discard one and
attest, so refusal counts overstate the four-venue rate by an
unmeasurable amount. Rolling windows overlap by construction and are
never independent trials; contested and missing can both mark one
window. Percentiles are nearest-rank; buckets are by the median
venue ratio's move; a boundary close is the bar opened 60 seconds
before the instant.

## The numbers

**Clock hours, 60-minute endpoints (3672 hours, five locked months)**

| move bucket | windows | both ends attest | contested | missing | envelope straddles line (attesting) | paired spread bps p50/p95/p99/max (attesting) | envelope bps p50/p95/p99/max (attesting) | envelope max, all |
|---|---:|---:|---:|---:|---:|---|---|---:|
| calm <=2% | 3415 | 3398 | 14 | 3 | 0 (0) | 5/17/31/96 | 23/63/102/186 | 617 |
| 2-5% | 231 | 223 | 8 | 0 | 0 (0) | 10/34/56/106 | 31/139/192/226 | 544 |
| 5-10% | 20 | 13 | 7 | 0 | 0 (0) | 32/91/91/91 | 57/156/156/156 | 1033 |
| 10-20% | 5 | 2 | 3 | 0 | 0 (0) | 79/120/120/120 | 87/121/121/121 | 548 |
| stress >20% | 1 | 0 | 1 | 0 | 1 (0) | -/-/-/- | -/-/-/- | 847 |

**Rolling 60-minute windows ending every minute (220325 windows, overlapping)**

| move bucket | windows | both ends attest | contested | missing | envelope straddles line (attesting) | paired spread bps p50/p95/p99/max (attesting) | envelope bps p50/p95/p99/max (attesting) | envelope max, all |
|---|---:|---:|---:|---:|---:|---|---|---:|
| calm <=2% | 205441 | 204412 | 841 | 188 | 0 (0) | 5/17/30/172 | 23/63/101/273 | 1472 |
| 2-5% | 13142 | 12584 | 558 | 0 | 0 (0) | 10/39/75/223 | 32/119/167/306 | 2304 |
| 5-10% | 1439 | 1143 | 296 | 0 | 0 (0) | 22/90/157/229 | 49/187/237/274 | 2099 |
| 10-20% | 268 | 138 | 130 | 0 | 15 (0) | 61/169/182/185 | 95/199/231/231 | 3265 |
| stress >20% | 35 | 1 | 34 | 0 | 17 (0) | 128/128/128/128 | 137/137/137/137 | 2150 |

**Rolling 900-second windows ending every minute (220325 windows, overlapping)**

| move bucket | windows | both ends attest | contested | missing | envelope straddles line (attesting) | paired spread bps p50/p95/p99/max (attesting) | envelope bps p50/p95/p99/max (attesting) | envelope max, all |
|---|---:|---:|---:|---:|---:|---|---|---:|
| calm <=2% | 217170 | 215912 | 1115 | 143 | 0 (0) | 4/17/29/239 | 23/67/112/311 | 1748 |
| 2-5% | 2817 | 2482 | 335 | 0 | 0 (0) | 15/62/104/186 | 42/164/218/270 | 2212 |
| 5-10% | 292 | 163 | 129 | 0 | 0 (0) | 38/135/174/230 | 83/218/276/329 | 3055 |
| 10-20% | 37 | 12 | 25 | 0 | 8 (0) | 60/173/173/173 | 130/257/257/257 | 2178 |
| stress >20% | 9 | 0 | 9 | 0 | 8 (0) | -/-/-/- | -/-/-/- | 2569 |

**Candidate envelope bands: attesting windows refused**

| band bps | clock hours | rolling 60m | rolling stress |
|---:|---:|---:|---:|
| 50 | 372 of 3636 | 21871 of 218278 | 1 of 1 |
| 100 | 57 of 3636 | 3409 of 218278 | 1 of 1 |
| 200 | 1 of 3636 | 117 of 218278 | 0 of 1 |
| 300 | 0 of 3636 | 2 of 218278 | 0 of 1 |
| 408 | 0 of 3636 | 0 of 218278 | 0 of 1 |
| 500 | 0 of 3636 | 0 of 218278 | 0 of 1 |
| 641 | 0 of 3636 | 0 of 218278 | 0 of 1 |

## Reading them

**Dispersion where a price exists is small, and bounded by a rule
already signed.** Among clock hours whose both ends attest (3,636 of
3,672), the envelope never passed 226 bps; among 218,278 attesting
rolling 60-minute windows it never passed 306 bps, with calm p95 at
63 bps and the 10-20% bucket at 199 bps. That is not luck: kept
venues sit within the 1% discard of the median, so one venue set's
envelope is capped at 408.12 bps in exact arithmetic, and honest
oracles keeping different subsets of four venues are safely (not
tightly) capped at 832.90 bps, shared closes assumed. The bridge
record's 641 bps shopping example sits inside that safe cap, so
arithmetic does not rule it out; the measurement says real attesting
envelopes stayed under half of it, on three venues.

**In real stress the binding constraint is refusal, not spread.**
One clock hour in five crash months moved more than 20%, and it was
contested. Of 35 rolling 60-minute windows past 20%, 34 had a
contested end and exactly one attested at both ends (paired spread
128 bps, envelope 137 bps); of 268 windows at 10-20%, 130 were
contested. Envelopes of all windows reach 3,265 bps there, but those
are windows the oracle already refuses to price. No attesting window
in any table had an envelope straddling the 20% line (0 of 218,278
rolling); the straddles that exist (32 rolling 60-minute) are all in
refused windows. The stress sample that attests is one window, so
"dispersion in attesting stress" remains nearly unmeasured in the
only regime that matters -- because on three venues the design
mostly declines to attest there. That, not a missing band, is the
honest headline, and the fourth venue is exactly the missing
evidence: with four, some of those 34 windows attest, at a
dispersion this repository cannot yet state.

**No max-minus-min band closes the option.** The bridge verifier's
`max_spread_bps` spans all paired ratios, Byzantine included, and a
signed boundary close is unbounded (one cent at zero TWAP deviation,
per the bridge tests). Any finite band is therefore a veto two
Byzantine oracles -- or one -- can pull at will. What refusal would mean is
not yet built -- the verifier only raises, and no caller policy is
wired -- but both candidate policies lose: if refusal fell back to
the 1-hour TWAP it would hand them suppression of the 900-second
window in every crash, and if refusal meant no price it would hand
them the price itself. Neither is observed behavior; both are what
a band would buy. A band under the
honest spread also refuses honest windows (100 bps refuses 3,409 of
218,278 attesting rolling windows and the one attesting stress
window; 300 bps refuses 2), and a band at or past 408 bps refuses no
honest same-set window at all while still leaving the binary flip
possible whenever the line falls inside the honest core. Bands
shrink a zone or buy a veto; none removes the 8.349% step at the
line.

**Quorum shape is what limits shopping, and it trades against
suppression.** Brute force over the subsets a coordinator can gather
from seven ratios: the lower median can be rank 3, 4 or 5 at 5-of-7,
rank 3 or 4 at 6-of-7, and only rank 4 at 7-of-7. Ranks 3-5 are
honest under at most two Byzantine, so the 5-of-7 shopping range is
the honest core itself -- at most the envelope numbers above, and a
flip only when the 20% line falls inside it (never observed in an
attesting window here, on a stress sample of one). Requiring 7-of-7
paired makes shopping impossible and suppression trivial: one
withholding oracle would force whatever fallback the council
wires, in 100% of stress hours,
though visibly and attributably, where 5-of-7 shopping is silent but
confined to a few hundred bps around the line.

## Recommendation to the council (numbered, not adopted here)

1. **Never set a max-minus-min spread band over all paired ratios.**
   It is a Byzantine veto at every finite value, redundant for
   honest same-set windows at 408 bps and up, and refuses honest
   windows below that. If a coherence check is wanted at all, it
   must be a trimmed core (ranks 3-5 of seven, 3-4 of six; five
   guarantees only the median itself) and it would catch live
   sampling disagreement, not shopping -- at a refusal cost no data
   here can price.
2. **Keep the 5-of-7 lower median as the aggregation, and spend the
   liveness budget on the paired session instead** (the bridge
   record's item 2): five paired oracles guaranteed by construction
   removes the three-oracle intersection without buying the 7-of-7
   suppression option. The residual shopping zone is the honest
   core, measured here at or under 306 bps of envelope in attesting
   windows, capped at 832.90 bps for differing subsets on shared
   closes.
3. **Do not call the stress dispersion measured.** One attesting
   stress window of 35 is the sample. Before wiring, the council
   should want either a four-venue stress series (the fourth venue
   is what turns refusals into attestations) or an explicit decision
   that fail-closed refusal in the worst hours -- the 1-hour TWAP
   with its whole lag, or no price -- is the accepted crash behavior,
   because on this evidence that is what the 900-second tier would
   mostly do when it matters.
4. **If the flip itself is the concern, change the step, not the
   band**: a dead zone or a window that shortens continuously with
   the median move removes the 8.349% discontinuity a band can only
   fence. That is a design change for the council, with its own
   backtest owed; nothing here adopts it.

What this does not prove: live sampling dispersion, fourth-venue
behavior, future crashes, or that five crash months bound the next
one. Overlapping windows are a distribution over instants, the
attesting stress sample is one, and every cap assumes shared closes.

# The attested price selects a presigned outcome, or no compelled exit

Decision, 2026-12-18. The residue `GRID_COMPLETENESS_DECISION.md`
named exactly, twice: "the guarded vault's selection rule
(`outcome_for_price_v2`) is not wired into this module, so the grid
is committed and judge-signed, not yet the exit mechanism", and
"restricting exits to the presigned grid is the quantisation
decision, taken whole or not at all". Taken whole, for the compelled
exit; what recovery still is, is named below and not dressed as
quantized.

## Measured before

A whole test world, attested price 10,010,000 cents against a
10,000,000 entry — between the 10,000 and 10,050 bps steps. The
continuous waterfall at that price, a transaction nobody presigned
and no judge signed, booked whole (holder 999,000 satoshis, no
outcome named anywhere). The presigned 1.0x CET the birth had
committed for exactly that price was refused as a lying split. The
grid narrowed the theft ambiguity on paper while the legitimate
exit walked around it.

## Which rule, and why not a bridge rule

The guarded vault's, imported, not copied. `cet_terms.outcome_for_price`
calls `coverage/combined_coverage.py`'s exact mirror of
`guarded::outcome_for_price_v2` — strictly below 0.5x tail-low,
strictly above 8.0x tail-high, otherwise the nearest step by exact
integer distance `|P1*10000 - P0*bps|` (AUD-12: one comparison, no
price-to-bps double rounding), an exact midpoint to the even grid
index — so Python holds one selection rule, and this module adds only
guards around it, both fail-closed:

- **The domain is the Rust type, not the bridge ceiling.** An entry
  price with no presigned grid here is refused by the 8.0x ceiling
  that already existed; an attested price must be a positive u64 of
  cents, tails included. Capping the attested price at the grid's
  10**12 cents was rejected with its consequence stated: a vault the
  guarded vault settles at tail-high would strand here at a price
  above a policy number. Past u64 there is no Rust price to agree
  with; zero, negative, boolean, non-integer and a 200,000-digit
  integer (refused by bit length, before any product) name no
  outcome and invent no fallback.
- **The answer must name this module's grid.** Index, kind and bps
  are checked against the outcomes a birth here commits, so two
  drifted mirrors settle nothing until they agree. Distance is
  against the exact ratio, never the rounded grid cents: for entry
  9,999,999 the cent below the half-cent floor is the tail and the
  cent above is the floor step, and a 100-cent entry whose grid
  prices round onto single cents still separates its outcomes.

The split is one function now (`_split_for_outcome`), read by the
birth grid and by the exit alike: tail-low the whole net, every other
outcome the shared waterfall at the outcome's price, a zero-satoshi
holder outcome nonexistent. The compelled settlement must be that
outcome's transaction **byte for byte**, not outputs that resemble
it — the old outputs-only check would have booked a presigned split
carrying an extra data object, a txid in no judge-signed set.

## What quantization costs, measured, not rounded away

Canonical vault (mint 100,000 cents, entry 10,000,000, lock
2,000,580), every grid price, midpoint and one cent either side
scanned — 2,401 interior prices. Nearest step is at most 25 bps of
the entry price away in the core, 100 in the upper band; against par
at the attested price the holder's worst shortfall is **496 cents**
(one cent past the 5,025,000 midpoint, settling at 5,050 bps) and
worst excess **500 cents** (the midpoint itself, tie to the even
floor step) — about 0.5% of the mint, at the floor, shrinking in
relative terms up the grid (the 20,100,000 kink midpoint: 500 cents
excess at 2.0x; 10,040,000 settling at 10,050,000: 100 cents short).
The books take the attested price's side of every one of those
numbers: assets are satoshis times the attested price, capped at par.
Accounting at the grid price was rejected because it lies in both
tails — tail-low one cent below the floor would book 100,018 cents of
assets and no loss in a crash that deepens without bound, and an
interior shortfall would vanish into the rounding that caused it. So
a step above the market books a real, named global loss (the
continuous path already booked a 1-cent floor-division loss at most
prices; quantization makes the number honest and up to ~500 times
larger, never hidden), a step below leaves excess satoshis in the
pool against a claim capped at par, and the floor discontinuity the
grid decision declared stands: one cent below 0.5x the holder takes
the whole net, 2,000,368 satoshis against the floor step's 2,000,000.

One mismatch this slice names and does not fix, because it lives in
the engine's cents books, not the bridge: any positive loss makes
`record_l1_settlement_without_roll` release the stability buffer to
the holder in cents, while the presigned CET at a core step paid the
buffer satoshis to the hedge provider and the fund. The continuous
path had the same mismatch at its 1-cent losses; quantization makes
it routine, and reconciling the buffer's cents story with the CET's
satoshis is the next named slice, not a detail to absorb silently.

## What stands

`redeem_live` re-derives the settlement price from Round 0 evidence
as before, selects the outcome, and books only its presigned bytes;
the log entry names the outcome (index, kind, bps, grid cents) beside
the attested price, and replay refuses a present outcome that is not
one of the 603 shaped exactly. Stores written before the decision
replay as the continuous settlements they were — the log is the
books, and rewriting history would prove nothing about the chain.
Selection is tested against the interval specification, not the
producer copied back: at the canonical entry every grid bucket
centre, every midpoint (tie to even, kink included) and one cent
either side, the tails strict at both ends;
the Rust vectors at $90,000, AUD-12's $90,225.00 midpoint included;
odd-entry half-cent boundaries; hostile prices by bound, and a replayed
outcome that is not one of the 603 refused beside the legacy entry
that carries none. Legs are
checked against the live-redeem suite's independent waterfall, the
selected bytes against the birth grid's own member, and whole worlds
prove the continuous settlement refused by outcome name with nothing
booked, the presigned one booked, and the grid-above loss exact.

## Speed, measured on shared CPU (load ~8.6, declared)

Selection 1.49 ms interior, 0.76 ms tail (the mirror's linear scan of
601 steps plus this module's grid rebuilt for the drift check — no
cache, because the grid's dicts are mutable and a settlement already
spends seconds re-deriving price evidence); the whole presigned
settlement 1.14 ms; birth grid derivation 86 ms under the same load,
unchanged in shape. A prebuilt 200,000-digit attested price refuses
in 1.17 ms, most of it the entry grid, none of it arithmetic on the
hostile integer. No new unbounded path: the attested domain is u64,
the scan is the grid's own 601, and the compelled check replaces an
outputs comparison with one byte comparison.

## What this is not, exact

- **No adaptor signature, still.** Inputs are unsigned in this
  emulation; "presigned" is the committed, judge-signed, re-derived
  set, and selection here is bookkeeping truth, not a scalar that
  completes a signature. Joining the regtest vault's transaction
  format to this one remains the named residue it already was.
- **Recovery is not quantized, deliberately.** `fund_escrow` books a
  settlement that already happened at what is actually there, holder
  leg at or below par — refusing holders the remainder of a theft or
  a non-presigned spend would be the worse rule, and its two-output
  shape cannot even carry a three-leg CET. The asymmetry the exits
  module already declared now reads: compulsion is exactly the
  presigned grid, recovery is bounded. An unbooked continuous spend
  is no longer a legitimate compelled exit, but presented through
  recovery it is still only bounded, and rolls and refunds stay
  outside the set for the reasons already named.
- **The buffer-cents mismatch above**, the floor discontinuity, no
  dust rule, no fee bumping, beneficiaries static, the author's
  rollup/L2 and wrapped-BTC decision untouched.

No real money, no mainnet, no deploy, no token. Test keys only.

# The presigned set is the whole grid, or no birth

Decision, 2026-12-18. The residue `PRESIGNED_SET_DECISION.md` named
exactly: "a one-CET set is a true set and an insufficient grid, and
this module says only the first. That is the next named slice, and
it needs the grid definition, not more verification." The grid
definition already existed; this slice refuses to invent a second
one.

## Measured before

A birth carrying one true CET at the entry price, every shard
judge's signature over its one txid, was accepted whole (supply
100,000 cents, one authorized txid; 9.9 s for the whole test-world
mint at load ~1.7, dominated as always by whole-chain validation
and pure-Python ECDSA). 602 outcomes had no presigned settlement,
and an unbooked legitimate exit at any of them was
indistinguishable from a theft at the proof door. The honest test
world itself carried three outcomes.

## Which grid, and why not a bridge grid

The guarded vault's, constant for constant: tail-low, 301 core
steps 0.5x-2.0x at 50 bps, 300 upper steps to 8.0x at 200 bps,
tail-high — 603 outcomes (`terms.rs` / `cet.rs` / `guarded.rs`,
the same constants `coverage/combined_coverage.py` mirrors), prices
rounded the guarded vault's way, `(P0 * bps + 5000) // 10000`
cents. The tests parse the Rust sources and enumerate the 603
outcomes from those constants, so a drift in either copy fails a
test instead of quietly becoming two grids. No parameter here is
new: the step, the tails and the rounding are the design's own
decisions, already regtest-proved on the other front.

Two adaptations are this module's, recorded with numbers:

- **Tail-low pays the holder the whole net**, the buffered vault's
  rule (`buffered_cet_payout`), not the floor-price waterfall: a
  single presigned tail cannot know how far below 0.5x the attested
  price is, and the buffer is subordinated to the holder. The
  declared cost travels with it — on the canonical test vault
  (exposure 2,000,580, fee 212, buffer 580) the tail pays 2,000,368
  against the floor step's 2,000,000 to the holder, a 368-satoshi
  discontinuity one cent below the floor, pinned by test. Removing
  it needs priced steps below 0.5x, which changes the 603-outcome
  coverage decision and is not this module's call. Tail-high keeps
  the 8.0x clamp: 603 outcomes, 602 distinct transactions on the
  canonical vault, fewer for a small vault whose adjacent steps
  coincide — completeness is over outcomes, never a txid count a
  small vault could not reach.
- **The guarded vault's dust minimum is not imposed.** 2,648 sats a
  side exists because P2TR dust folds there; this emulation folds
  no dust and its honest fund leg can be 116 satoshis, so borrowing
  the number without the dust rule would be a policy wearing a
  mirror's name. What is refused, by name, is the terms no CET
  exists for: a buffer dwarfing the mint whose 8.0x holder share is
  zero satoshis — the emulated chain carries no zero-satoshi
  output, and version 5 would have presigned one.

## What stands

Record version 6. A presigned entry is an outcome index and its
transaction; the birth demands indices 0..602 exactly, in order,
each transaction re-derived from the record's terms and matched
byte for byte, the judge-signed authorized set exactly the distinct
txids. Refused by name, nothing booked, no sequence consumed,
terms re-signed by every judge where a stale signature could have
done the refusing: the one-CET and three-outcome sets version 5
accepted, tail-low missing, tail-high missing, one core step
missing (named with its index), the whole upper band missing, the
core-only grid of the old shape, an extra outcome past the grid, an
outcome off it, one outcome twice, another entry price's whole
grid, another vault's whole grid, a bare txid beside the true grid,
a signed set past 603, the version 5 record. The other doors demand
the same grid: post-hoc theft registration refuses a one-CET set
and an unknown vault before any chain is hashed, and every loader
re-derives the grid from the stored terms — the store now carries
no prices and no transactions to trust — so a store born on bare
txids or edited down to one true CET does not resume. Expected
splits are stated from the arithmetic in the test (tail 2,000,368;
floor 2,000,000 / 295 / 73; 8.0x 125,000 / 1,875,252 / 116),
conservation checked over all 603 decoded transactions, never read
from the producer.

## Speed, measured on shared CPU (load ~2.5)

The check in isolation: grid derivation 0.042 s, the whole honest
603-outcome verification 0.049 s, against version 5's measured
0.003 s at 3 outcomes and 0.10 s at 603 under heavier load — the
completeness itself is set arithmetic beside the re-derivation
that already existed. Hostile shapes refuse by length or bound
first: 100,000 entries, a 200,000-digit outcome and a 100 KB
transaction each under 0.0001 s; one CET 0.0001 s; a duplicate
0.0007 s; the worst honest-shaped cost is a full grid with the last
transaction garbage, 0.058 s, declared. Ceilings tightened to the
grid's own: authorized txids 603, not the 10,000 emulation ceiling
that was waiting for this slice, and an entry price whose 8.0x end
passes the 10**12-cent outcome ceiling is refused by bound in the
shape check, before the terms hash formats a 200,000-digit integer
(version 5 bounded the outcome price but not the entry price the
grid derives from). The presenter's bundle is about 652 KB of JSON
at 603 outcomes; the store carries the 602 signed txids it already
carried and no copy of the grid. Honest test worlds now carry the
full grid: the suites are slower by the re-derivations and the
larger signed terms, measured in the round log, and no assertion
was weakened to buy it back.

## What this is not, exact

- **No adaptor signature.** Emulated L1 inputs are unsigned; no
  script enforces who may spend, and no oracle attestation selects
  an outcome here — the guarded vault's selection rule
  (`outcome_for_price_v2`) is not wired into this module, so the
  grid is committed and judge-signed, not yet the exit mechanism.
  Joining the regtest vault's transaction format to this one
  remains the named residue it already was.
- **The continuous settlement path is unchanged.** A compelled
  settlement at an attested price between grid points still books,
  and at proof time it is the books' own legitimate spend, not a
  member of this set. Restricting exits to the presigned grid is
  the quantisation decision, taken whole or not at all; until it
  is taken, the grid narrows the theft ambiguity by exactly the
  603 outcomes, not to zero.
- **Rolls and refunds are not in the set.** A roll successor spends
  the lock beside coins that do not exist at birth; no refund
  transaction exists in this emulation at all. Both stay booked
  spends the proof door refuses as thefts, and an unbooked
  legitimate spend outside the grid remains indistinguishable from
  a theft — the contract's declared price.
- **No dust rule and no fee bumping here**, as before: the fixed
  212-satoshi fee, legs below real dust representable, the guarded
  vault's anchor and folds not emulated. The floor discontinuity
  stands until the coverage decision itself changes.
- Beneficiaries static, seizure prices caller attestations, custody
  of tribunal units not claimed, the author's rollup/L2 and
  wrapped-BTC decision untouched.

No real money, no mainnet, no deploy, no token. Test keys only.

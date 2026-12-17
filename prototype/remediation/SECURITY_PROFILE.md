# Security is the product — the default profile (2026-12-17)

Code: [`prototype/judges/security_profile.py`](../judges/security_profile.py),
21 tests in `prototype/judges/tests/test_security_profile.py` (51 in the
judges suite). Simulation and executable arithmetic only; no mainnet, no
real money, no token, nothing deployed.

## The owner's decision, and the rule it becomes

Presented with full coverage at an EXAMPLE 21%/yr or a declared partial
bond near 3%/yr, the owner decided: **the best product is security.**
This document supersedes the partial-bond recommendation in
[BONDED_JUDGES.md](BONDED_JUDGES.md). Partial coverage is not the default,
not a tier, and not marketed. Cost may fall only by smarter design, never
by cutting coverage.

**The central rule: no SATD is born without full coverage of everything
theft can reach.** Posted stake is a supply cap, in satoshis. If coverage
is short, issuance stops — it does not issue uncovered. Growing slowly is
acceptable; uncovered, never. The gate accepts a mint exactly at the cap
and refuses one satoshi or one cent above it.

One limit stands before every number: **a coverage gate does not create a
tribunal.** On Bitcoin today only equivocation is self-proving; theft and
one false price signed once are not script-decidable (see
[BONDED_JUDGES.md](BONDED_JUDGES.md)). The gate proves refusal and sizing.
Compensation in the rehearsal takes "a tribunal or fraud-proof
construction adjudicated the theft and can take the stake" as an explicit
input. If nobody can take the stake, coverage is a number, not
compensation. Security as the product therefore has two halves: never
issue beyond coverage, and build the adjudicator that makes coverage
collectible. The adjudicator now exists as a local prototype for the
guarded vault ([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md), rehearsed
against Core: signing judges slashed, victims paid) — and it changes
this document's price, because a seizable bond lives on the tribunal
chain in an asset that is not bitcoin: the price-invariant 17.308%/yr
becomes 24.725%/yr at an EXAMPLE 30% adverse-move margin. 17.3% was
the price of coverage nobody could collect. The escrow remains outside
the court, and the gate below is not wired to the tribunal.

## The epoch cap was a mirage — tested, refused

The tempting saving was covering only what one epoch can reach: stagger
seven cohorts, bond one seventh, call the user fully covered at ~3%/yr.
It does not survive a patient coalition. All cohorts are live at once —
that is what supply is. Pre-signed settlements cannot be halted, an
attestation can be released early, and even granting locktimes that unlock
one cohort at a time, the guarded vault has no guard-independent exit:
any new spend needs the guards, the pre-signed refund pays the guarded
escrow, and the long CLTV pays the original user, not the holders. The
coalition steals cohort one, is detected, is slashed — and the rest is
still there, now with no deterrence at all, waiting for its locktimes.
Reachable is the sum of live exposure: vaults plus undistributed escrow,
whatever epoch label they carry. The gate sums exactly that, with no
switch to pretend otherwise.

An epoch cap would become real only with an executable guard-independent
exit plus detection before the next unlock. That conditional is modelled
(`patient_coalition_reachable_sats`) and never counted. A pair-only CLTV
leaf would reintroduce pair theft; a second guard set is a second
coalition needing its own stake.

## What actually lowers cost, and what only looks like it does

All rows: safety margin 1.5x reachable, 2C vault, stake in bitcoin,
EXAMPLE 5%/yr cost of capital, EXAMPLE 3%/yr yield **with risk** where
shown. The fee is the stake alone — collateral cost, hedge-provider
economics, operations and salaries are extra.

| Design | Stake / $1 | Total locked / $1 | Stake fee / yr | With EXAMPLE yield |
|---|---:|---:|---:|---:|
| Naive combined 5-of-7 | 4.2000 | 6.2000 | 21.000% | 8.400% |
| **Chosen: 13-of-15, disjoint shards** | 3.4615 | 5.4615 | **17.308%** | **6.923%** |
| 9-of-10 (tolerates 1 dead) / 18-of-20 (tolerates 2) | 3.3333 | 5.3333 | 16.667% | 6.667% |
| Theoretical floor (threshold ratio to 1) | 3.0000 | 5.0000 | 15.000% | 6.000% |
| Claimed 1/7 epoch cap | 0.6000 | — | 3.000% | **refused, above** |

- **Higher threshold is the only real engineering saving**: the redundancy
  tax n/t. 13-of-15 keeps the v2 liveness (two dead guards tolerated) at
  15/13 instead of 7/5. The price is declared: fifteen coordinators, 603
  settlements signed by fifteen, a larger witness. 18-of-20 is 0.64 points
  cheaper for more coordination; the whole frontier is in
  `design_comparison()`. No threshold engineering crosses $3.00 of stake
  per $1 with a 2C vault and a 1.5 margin.
- **Disjoint shards** cap the blast radius at one shard and save no capital
  at all — partitioning a sum does not shrink it (identity tested for any
  partition; a judge in two shards is refused in code). Worth having for
  containment, not for price.
- **Separating oracle from guards is worse, not better.** At entry price
  the escrow looks like par; in satoshis, at or below 0.5x the holder leg
  *is* the whole vault, and a false-floor oracle can redirect most of it
  again. Two near-full pots: about 40.7%/yr in the model. If honest guards
  police the price, they have become the oracle — the trust moved, it did
  not shrink.
- **Yield-bearing stake** lowers the annual fee, never the capital, and
  never for free: lending, restaking, an issuer who can freeze, or an asset
  that falls against bitcoin in the crisis. A 3-month US Treasury bill
  yielded 4.39%/yr on 2026-12-16 — and stake in bills puts a custodian, a
  bank and a freeze switch exactly inside the judges' collateral. Yield is
  shown only as a labelled example beside the no-yield number.
- **Lowering the 1.5 margin** is a policy choice about bribes, external
  profit and the probability that slashing actually lands — not
  engineering. It stays 1.5 in every row.

EXAMPLE, $1,000,000 of supply: naive stake $4,200,000 ($600,000 per judge),
$210,000/yr. Chosen: $3,461,538.46 ($230,769.23 per judge — a smaller seat,
which helps recruitment), $173,076.92/yr, or $69,230.77/yr with the EXAMPLE
yield. Full security stays expensive. No honest trick found changes the
order of magnitude, and this document does not pretend one did.

## The gate, exactly

Satoshis first: coverage is price-invariant, the dollar cap is derived —
bitcoin halves, the dollar cap halves, no top-up heroism required. The cap
is set by the cheapest threshold coalition. Undistributed escrow keeps
counting until distributed; an epoch ending frees no stake. No epoch turns
and no roll enters beyond renewed coverage plus its challenge window; a
refused roll leaves the old vault standing (atomic). Stake does not leave
from under live supply.

On adjudicated theft: the thieves' full stake is taken, victims are paid
**in full in satoshis**, and the remainder is **reserved**, not burned, for
what the same keys can still reach — the patient coalition's second theft
is tested and paid in full from the reserve. All new issuance halts, the
affected shard freezes, a disjoint shard is untouched in vault and stake.
There is no resume method: reconstitution is a new system, with new keys
and new stake. Deterrence (1.5x, if slashing is certain enough) and
compensation (at least the loss) are kept apart in code and tests.

Not wired, named: the gate is not yet in the real mint/roll path (the
wrapped simulation keeps its own custodian model deliberately; forcing a
judge-set gate into it would blur two custody models), there is no Bitcoin
verifier here (vault, escrow and price arrive as numbers the caller must
verify), and the tribunal that slashes vault theft
([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md)) is a construction now but is
not wired to this gate: its contract now refuses a consent whose
summed coverage charge would pass the bond (1x the registered
coverage, bond-asset units, THEFT_TRIBUNAL.md section 4), but the
1.5 margin, disjoint shards, the incident halt and satoshi exposure
through the mint path this document requires are not in it.

## Who pays for security — dated comparables, no promised market

Researched 2026-12-17; profiles, not brands; secondary sources labelled
in the working notes. The finding that decides positioning: **security
alone is worth about 0.1–1%/yr in the market; liquidity without selling
bitcoin is worth about 10%/yr.**

Holders paying for safekeeping: a large US qualified custodian lists
0.50%/yr (own pricing page, 2026-12-17), less at fund scale in secondary
summaries of regulatory filings, with insurance that is a shared policy,
not dollar-for-dollar. Insured collaborative bitcoin custody, including
key-holder collusion, runs 0.6–0.8% of the insured limit (primary page).
Spot bitcoin ETFs charge 0.25% at the large funds (2026-11-24). Allocated
insured gold is 0.12%/yr published; segregated offshore 0.40–0.85%; Swiss
private-bank custody alone 0.20–0.40% (2026 fee schedules). Nobody in any
comparable found pays 3%/yr, sustained, just to be kept safe where legal
custody exists — because security through law is cheap for those the law
protects.

The custodial incumbent charges the holder 0% explicitly and keeps the
reserve yield: 4.39%/yr on 3-month bills at 2026-12-16, so a holder who
could earn that pays it implicitly, and one without access pays truly
nothing. Its risks are dated facts, not rhetoric: in March 2023 a failed
reserve bank trapped $3.3 billion of a large regulated stablecoin's
reserves and the price fell to about $0.86–0.87 until a federal guarantee;
freezing is routine capability (on-chain analysis counted 4,163 addresses
and about $1.26 billion frozen by the largest offshore issuer in 2025,
mostly declared crime and sanctions — that proves the switch exists, not
that ordinary lawful users are often frozen). The immutable
collateral-only alternative traded at a crisis premium that weekend and
holds roughly $127 million of collateral in November 2026: a real niche,
a tiny one.

The only double-digit cheque found is the borrower's: a large
crypto-collateral CDP charged 10.25–11.50%/yr in October 2026 (contracts
read on-chain by a third party). Borrowers buy leverage and liquidity, not
security — but that is the money that could fund judges. People under
capital controls pay a one-off access premium, choose the most liquid
freezable coin, and the premium vanishes when controls fall; that is demand
for dollars, not for premium security. Treasuries and funds pay the least
and require law and audit; they are not the niche. Those who fear sanctions
freezing would perhaps pay much; they are not counted as a market, legally
or ethically.

Judgment, without a promise: charged to the **holder**, full-coverage SATD
at 17.3%/yr, or 6.9% with risky EXAMPLE yield, has no comparable — probably
nobody pays it sustained. Charged to the **minter** who wants dollars
without selling bitcoin, the yield-assisted figure sits inside the observed
CDP range and the no-yield figure sits above it — and only if the coin is
liquid, which is the true chicken-and-egg bottleneck, with collateral and
liquidation terms not much worse than incumbents. So the honest product is
small, expensive, minter-funded, and sold as liquidity that happens to be
fully covered — or it is research that prices security correctly and waits
for the tribunal and cheaper capital. Both are acceptable under the owner's
decision. Issuing uncovered to look cheaper is not.

## What this project refuses to do to look cheaper

No partial bond as default. No epoch cap that a patient coalition walks
through. No custodial wrapped backing. No stake yield counted without its
counterparty. No supply growth ahead of posted coverage. No security claim
beyond what an adjudicator can collect. If that makes SATD small, SATD is
small. The best product is security.

# Recovery: the observed coins, and no claim invented

Decision, 2026-12-18. The residue `BUFFER_SATS_DECISION.md` named:
"`fund_escrow` books a bounded one-or-two-output settlement that
already happened; no presigned split is known there, the fund has
no output to read, and its buffer cents remain the old inference
from the loss" — plus that decision's prior-accrual residue, on
this door. The presigned door still refuses prior accrual whole;
recovery cannot, for the reason below.

## Measured before, canonical vault

Mint 100,000 cents, entry 10,000,000, lock 2,000,580 satoshis, a
580-satoshi buffer sized at 58 entry cents, settlement at the entry
price:

- **No loss, no hedge-provider output** (1,000,000 satoshis to
  holder escrow, 1,000,580 to the network fee): the books created
  47 claimable hedge-provider cents and an 11-cent fund claim.
  Neither was paid; no coins were named behind either claim, and
  `claim_fee_sink` would have honoured the 47.
- **A loss**: 58 cents released "to the holder" on top of whatever
  the holder leg actually held.
- **Three accrued days first** (24 cents booked exact: 20 hedge
  provider, 4 fund, 34 remaining), then the no-loss spend that paid
  the hedge provider nothing: 48 claimable and 10 fund cents — the
  earned 24 silently merged with 34 invented, all claimable from a
  lock that no longer exists.
- **A haircut first**: its 58-cent guess stayed beside the coins.

## What is observable, and what is not

The transaction is observed whole: the vault's lock alone in
(checked, and now also re-derived from the vault's terms, as
compulsion already demanded — recovery had skipped that check), the
holder escrow, at most one hedge-provider output, the rest network
fee, conserving to the satoshi. Which satoshis were the buffer is
not unknown-to-this-code; it is unobservable. The lock is one
unsegregated coin and there is no fund output: in the first case
above the 580 buffer satoshis fit wholly in the holder leg, wholly
in the fee, or split between them, and every split is the same
transaction. A waterfall convention ("buffer subordinated, so call
the top satoshis the buffer") would attribute a theft remainder or
a spend nobody presigned by a rule that spend never followed, and
would recreate claimable cents whenever the convention landed the
buffer somewhere no output went. Refusing the booking strands
holders' remainder, the rule this door already rejected.

Fail closed is therefore: **book the observation, create no claim
from the buffer.** `cet_terms.recovery_buffer_observation` returns
the funded buffer satoshis (`total - 2*floor(M/P0)`, the waterfall's
own residual), the three observed destinations and the attested
price, attributed to nobody; no pre-signed fee is demanded, zero
and most-of-the-lock both book. The engine re-checks conservation,
bounds, and that the cent legs passed are exactly the observed
satoshis at the attested price (holder capped at remaining
notional), closes the un-accrued entry cents as
`unattributed_buffer_cents` with the buffer's valuation named but
not distributed, reverses a prior haircut release by name, and
books the observed outputs only as themselves — the
hedge-provider output whole to BULL2, never split by a guessed fee
share. The observation travels in the exit log; a present one must
be its entry's own coins at load, so a hand-edited satoshi fails
there. Events and stores written before the record replay exactly
as written.

## Prior accrual, exact and frozen

Accrued days and cents are facts already booked, so neither
erasing nor honouring them is honest: the lock that pre-funded them
was spent unsegregated, and leaving the open claims claimable would
pay, from no named coins, fees the hedge-provider output may
already have paid; deleting them confiscates earned fees by
accounting. The still-open hedge-provider and fund claims move
whole into the record as `unresolved_accrued_claims_cents` and out
of the claimable books (`claim_fee_sink` then refuses: nothing
claimable); an amount claimed before the spend stays distributed.
Canonical: 3 days, 24 cents, unresolved 20/4, unattributed 34,
claims created 0. Buffer cents the invariant
`initial = accrued + remaining + prior release`, or open claims
past what accrued, refuse whole and atomically. Presigned and
recovered records at once refuse: two stories about one buffer.

## Speed, measured on shared CPU (load ~17-18, declared)

One observation 0.0126 ms; a prebuilt 200,000-digit lock refuses by
bound in 0.0084 ms, none of it arithmetic on the hostile integer.
Activation plus settlement under that load: legacy inference
5.44 ms, recovery record 3.61 ms, accrual-then-recovery 5.37 ms —
load noise dominates the difference, so the claim is only that the
record costs nothing measurable on a path that spends seconds
re-deriving price evidence, not that it is faster. No new unbounded
path: satoshis bounded by the coins that can exist, prices u64,
mint and valuation by the books' amount bound, in the bridge, the
engine and the log replay alike.

## What this is not, exact

- **Unresolved is not resolved.** Releasing a frozen accrued claim
  needs a recovery/tribunal rule that names its coins (which
  output, whose share, what proof); this slice freezes the exact
  amount and invents no such rule. That rule is the next named
  residue of this door, beside the fund's sats-paid claim from the
  presigned door, which still has no sweep wiring.
- **The engine still verifies no chain.** The wired bridge derives
  the observation from a transaction it verified; a direct attested
  caller can present any internally consistent observation, or
  neither record and get the legacy inference old events need to
  replay. Internal consistency, not provenance.
- **Bounded stays bounded.** Holder at or below par, one or two
  outputs, any fee: a continuous or theft spend presented here is
  still only bounded, the hedge-provider output may in fact contain
  buffer satoshis and is booked whole because no split is
  observable, and unearned-buffer, dust, fee bumping and the
  author's rollup/L2 and wrapped-BTC decision are untouched.

No real money, no mainnet, no deploy, no token. Test keys only.

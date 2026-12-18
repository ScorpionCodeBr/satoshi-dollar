# The buffer satoshis decide, not the sign of the loss

Decision, 2026-12-18. The mismatch `QUANTIZATION_DECISION.md` named
and did not absorb: "any positive loss makes
`record_l1_settlement_without_roll` release the stability buffer to
the holder in cents, while the presigned CET at a core step paid the
buffer satoshis to the hedge provider and the fund... reconciling the
buffer's cents story with the CET's satoshis is the next named
slice." This is that slice, for the compelled presigned exit. What
recovery still is, is named below and not dressed as reconciled.

## Measured before, canonical vault

Mint 100,000 cents, entry 10,000,000, lock 2,000,580 satoshis
(2,000,000 collateral, a 580-satoshi buffer sized at 58 entry cents,
the 212-satoshi pre-signed fee), the selected CET beside the books
the old inference wrote. The named mismatch was one of four:

- **Core step, 100-cent quantization loss** (attested 10,040,000,
  settling at 10,050 bps): the CET paid the buffer whole, 464
  satoshis to the hedge provider and 116 to the fund; the books
  released all 58 entry cents to the holder, credited the fund
  nothing, and distributed the hedge provider's buffer fee to BULL2
  holders inside the combined output (100,924 cents).
- **Core step, no loss** (10,010,000): the same 464/116 satoshis
  paid, BULL2 paid the combined output again, and the books added
  47 claimable hedge-provider cents and 11 fund cents on top — the
  buffer fee counted twice, once to the wrong people.
- **The floor step** (5,000,000): only 368 buffer satoshis were
  paid (295/73), the 212-satoshi network fee eating the rest; the
  books spent all 58 entry cents as if the buffer had been paid
  whole.
- **One cent below the floor** (4,999,999): the tail pays the holder
  the whole net, 368 buffer satoshis included, and books *no* loss,
  the holder leg capping at par — so the inference invented 47
  hedge-provider and 11 fund cents of claims on coins the holder
  holds. Deep in the tail it flipped to 58 cents "to the holder"
  for coins worth 3.

No threshold on the loss fixes this: the loss is a fact about the
attested price inside a grid bucket, the buffer's destination is a
fact about the presigned transaction, and the two vary independently.

## The disposition, exact in satoshis

`cet_terms.buffer_sats_disposition` re-derives where every buffer
satoshi of a verified split went, from the waterfall's own algebra,
not a new rule. With `unpaid = buffer - paid`: a positive `unpaid`
means the holder leg consumed the net down to the buffer, the
hedge-provider leg is zero, and the holder holds
`2C + unpaid - network fee` — the network fee is borne by the buffer
first, and only an unpaid buffer past the whole fee reaches the
holder. A zero `unpaid` means the buffer was paid whole and the fee
fell on the hedge-provider leg. Floor (368 paid, 212 to the fee),
tail (368 to the holder, 212 to the fee), a buffer under the fee
(100 satoshis, all to the fee, 112 collateral satoshis beside it)
and a zero buffer are the same rule, not four cases. Conservation is
exact at every one of the 603 outcomes, checked over five terms: no
satoshi created, none destroyed, the fund holding its stated fifth
of the paid part, a live hedge-provider leg only beside a buffer
paid whole.

A split that does not conserve the lock, pay that fifth, carry the
pre-signed fee and subordinate the buffer at once is a divergent
CET, refused by name in the bridge and again in the engine, which
re-checks the disposition it is handed rather than believing the
caller. Hostile integers (200,000 digits, past the coins that can
exist, past u64, boolean) refuse by bound before any product.

Rejected with reasons: changing the CET to pay the buffer to the
holder on a loss (a presigned transaction knows its grid price, not
the attested loss inside its bucket, and the guarded vault's mirror
is not this module's to bend); allocating the 58 entry cents across
the legs (entry cents do not survive a price move — at tail-high the
same 580 satoshis are worth 522 cents — and forcing them to equal a
later valuation invents a rounding winner); grid-price valuation
(rejected in the quantization decision already, for the same lie).

## The cents books

Satoshis are the authority, cents a valuation: each buffer leg is
floored at the attested price, exactly as the holder and
hedge-provider legs already enter the engine, so no cent is created
and the under-four-cents flooring residual is named in the vault's
`stability_buffer_settlement` record beside the entry cents closed,
instead of distributed to whoever rounded best. The hedge provider's
buffer fee was paid on chain, so it is distributed, never claimable
again (`claim_fee_sink` after a compelled settlement refuses: there
is nothing left to claim), and the BULL2 leg the bridge passes is now
the hedge-provider leg alone — the buffer fee inside the same output
is the hedge provider of record's pay, and a BULL2 buyer gets the leg
(100,878 cents in the canonical loss case) while the hedge provider
keeps the fee (46). The fund's share is booked as the sats-paid claim
it is, not pending SATD; the holder's subordinated remainder is
booked only when the CET paid it. The disposition travels in the
engine event and the bridge exit log; a present one must re-derive
from its own split and attested price at load, so a hand-edited
buffer satoshi fails there, and the engine's audit replays it whole.

A defaulted vault is still compellable and its haircut already
released the entry cents to the holder by the old inference; the
satoshis known, that guess is reversed by name in the record rather
than left beside the coins, or refused at the price of a live exit.
Prior accrual refuses, by name: a split presigned before any day
accrued cannot say which satoshis the accrual earned, and netting the
two would invent that answer. The wired bridge path never accrues;
accrual against a presigned set is a named incompatibility, not a
silent adjustment, and it is the residue a future accrual wiring must
decide before it accrues a day.

## Speed, measured on shared CPU (load ~3.0-6.7, declared)

One disposition 0.047 ms; all 603 outcomes 35.3 ms; the engine
settlement with the record 1.120 ms against 1.022 ms for the legacy
inference, activation included in both — the reconciliation costs
about a tenth of a millisecond on a path that already spends seconds
re-deriving price evidence. A prebuilt 200,000-digit buffer and price
refuse in 0.296 ms, none of it arithmetic on the hostile integer. No
new unbounded path: satoshis are bounded by the coins that can exist,
the price by u64, and a valuation past the books' amount bound
refuses rather than booking a leg the ledger cannot name.

## What this is not, exact

- **Recovery is not reconciled.** `fund_escrow` books a bounded
  one-or-two-output settlement that already happened; no presigned
  split is known there, the fund has no output to read, and its
  buffer cents remain the old inference from the loss — pinned by
  test, named here, never presented as the CET's story. Events and
  stores written before this record replay exactly as written, for
  the same reason: rewriting history would prove nothing about the
  chain.
- **The engine still verifies no chain.** The bridge re-derives the
  disposition from bytes it verified; a direct attested caller of
  the engine can present any internally consistent disposition, as
  it could always present any cent legs. The refusal surface is
  internal consistency, not provenance.
- **Unearned buffer, unchanged.** A presigned CET pays the cycle's
  whole buffer however early it settles; this slice books that fact
  honestly and does not re-decide the waterfall, the fee, dust, fee
  bumping, or the accrual incompatibility above. The fund's
  sats-paid claim has no sweep wiring here, and the author's
  rollup/L2 and wrapped-BTC decision is untouched.

No real money, no mainnet, no deploy, no token. Test keys only.

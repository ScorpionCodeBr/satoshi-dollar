# Multi-coin escrow payout: the aggregate promise, payable

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision). This closes the residue
`CHANGE_REBOOKING_DECISION.md` named: "One coin at a time. Multi-coin
consolidation, batching a payout larger than any single coin, fee
bumping and child-pays-for-parent are not designed. A claim
instructed above every single coin's size cannot execute until
consolidation exists; the pool's aggregate pro-rata can instruct such
a payout today, and that gap is real." Fee bumping and
child-pays-for-parent stay named below; the payable pool is what
closes here.

## The hole, measured

Two escrow coins of 1,000,000 satoshis each against 200,000 claim
cents. A 150,000-cent burn instructed 1,498,500 satoshis — honestly,
by the pool's own aggregate pro-rata, and more than any coin held —
beside a 99,900-satoshi instruction, 401,600 satoshis un-instructed.
The guards executed honestly: both coins in, both instructions out
at their signed destinations, a 500-satoshi fee, 401,100 of committed
change, six confirmations. No record could book it. The one-coin
shape refused the second input, a set-shaped record was not a record
at all, and every later burn died on "escrow outpoint ... is no
longer unspent". The pool could promise what its coins could never
pay, and following the promise killed the books.

Measuring that measured a neighbour, and it was worse. Coins of
190,000 and 10,000 satoshis, instructions of 99,900 and 99,700
outstanding, 400 satoshis un-claimed: a one-coin payout of the first
instruction at a fee of 1,000 — inside the pinned cap — booked whole.
Six hundred of that fee was the second holder's money (99,700 owed
against 99,100 coins left), the pool went to -600, and the store then
refused its own replay on load: a capped fee had shorted whoever
executed last and bricked the books in one record. A cap on the fee
is not a bound on whose satoshis pay it.

## The well-defined case, and the choices inside it

The one-coin rule, generalised exactly as far as it stays exact:

- **Version 2 names the set; version 1 keeps the coin.** Two to 64
  distinct pooled coins in outpoint order. One case, one encoding: a
  one-coin payout in the set shape, a set in the one-coin shape, an
  unordered, repeated or unbounded set, or a set with a stranger
  inside is refused before anything books, so the same execution can
  never be presented two ways. Stores and log entries written before
  this slice replay exactly as they did.
- **Inputs are the named coins, whole, in that order.** No foreign
  input inflating the change (the hedge provider's leg beside the
  escrow refuses), no pooled coin hiding inside unnamed, none named
  and absent. Six confirmations, read from the canonical chain,
  never typed.
- **Outputs are exactly issued instructions plus committed change.**
  Unchanged from the one-coin case: each payout under the payout
  script committing to one outstanding nullifier and the destination
  its holder signed, at the instructed satoshis, in nullifier order,
  at least one; then at most one change output, last, under the
  escrow script committing to the exact parent set under its own
  domain. Change committed to one of the coins, or to a set with a
  stranger inside, is a different commitment and books nothing, as do
  theft, a redirected, invented, duplicated or out-of-order
  instruction, one satoshi moved, two changes, and a consolidation
  that pays nobody.
- **The fee cap does not scale, and the fee has an owner.** The same
  1,000 satoshis whatever the input count — a per-coin allowance
  would let the guards buy fee headroom by sweeping in coins a payout
  never needed — and the fee may only come from the pool satoshis no
  instruction has claimed, in both record shapes, checked at booking
  and again on every load. Parents = executed + change + fee, here
  and in the replay, every coin's satoshis re-proved against the
  books. No change output is the exact drain of the set, fee still
  bounded both ways.
- **Which coins a payout sweeps is not second-guessed.** The pool is
  one pool and the fee cannot grow with the sweep, so a minimality
  rule would refuse honest consolidation — one change coin where
  dust was — to police a choice the books already make exact. Other
  pooled coins are still not required unspent, for the one-coin
  reason: each record repairs its own coins, and pool records keep
  refusing until every coin is accounted for.
- **The gates already standing stay in front.** Live tip, the
  operator's mempool snapshot (the consolidated change itself
  leaving refuses whole and consumes nothing), one sequence,
  all-or-nothing.

Measured after: the same honest two-coin execution re-books exactly
401,100 satoshis (pool 401,100 against 40,160 claim cents), a later
burn pays the exact floored share of the consolidated coin and its
one-coin execution re-books too; replay of the set refuses, the
parents are nullifiers. The fee that shorted the second holder
refuses in both shapes, a fee of exactly the un-claimed 400 books with
the change equal to the second instruction to the satoshi, and the
two coins drain exactly with no change output at all.

## Named residues, not hidden

- **A pool instructed to the last satoshi cannot pay its own fee.**
  That is the honest price of the fee having an owner: when nothing
  un-claimed remains, execution needs a zero fee, an external fee
  input or child-pays-for-parent, and none of those is designed here
  — fee bumping included. A foreign fee input is exactly what the
  exact-inputs rule refuses today, on purpose, until a design says
  whose coin it is and what it may claim back. Named, not smoothed:
  the guards' cheapest honest path is to execute before the pool is
  instructed dry, and the books never make the last holder pay for
  their timing.
- **The fee cap is still policy, now visibly.** 1,000 satoshis for a
  64-coin transaction is emulation generosity in one direction and
  stinginess in the other; a real deployment must re-derive it from
  transaction weight and a fee-rate ceiling, and then the
  no-scaling argument above must be re-made against weight, not
  copied. The destination is still a plain id, not a real address.
- **Custody is still the guards, censorship still open.** Tag scripts
  are not Bitcoin Script and inputs are unsigned; this verifies the
  accounting of an execution, never who signed it. Which instructions
  execute, from which coins, and when, stays the guards' choice; a
  theft books nothing and a stolen pool stays frozen in these books
  until tribunal recovery exists as a path. Consolidation also
  concentrates: one change coin is one outpoint to watch, spend or
  steal, where the pool's dust was many — exactness is unchanged, the
  blast radius of a guard failure is not, and a real deployment owes
  that trade a number.
- **Bounds are bounds.** More than 64 coins or more instructions than
  a batch allows is two records, and between them the pool's coins
  are partly spent and pool records refuse — recoverable by
  presenting the second record, never by pretending the first was
  the whole story.
- **Reorgs and rollback, unchanged.** A deep reorganisation can
  un-confirm a re-booked set; the change outpoint then fails the
  unspent check and records refuse rather than pay against air.
  Persistence rollback un-books everything, as in every store here.

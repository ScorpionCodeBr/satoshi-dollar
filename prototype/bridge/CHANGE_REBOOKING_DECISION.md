# Escrow change re-booking: custody becomes a path

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision). This closes the residue
`EXIT_MEMPOOL_DECISION.md` named: "any confirmed escrow spend still
ends pool records, legitimate payout included; a payout transaction
whose change re-books as escrow under a verified commitment is the
design that would make custody a path instead of a limit."

## The hole, measured

The exits issued verified payout instructions and then could not
survive anyone following one. Measured before this slice: escrow of
1,000,000 satoshis booked, a 10,000-cent burn instructed 99,900
satoshis (pool books 900,100 satoshis against 90,010 claim cents),
and the guards executed honestly — 99,900 to the holder, a
500-satoshi fee, 899,600 of change back under the escrow script, six
confirmations. Every later record refused: a burn and an exit lock
both died on "escrow outpoint ... is no longer unspent", the holder's
89,900 cents stranded behind coins that were visibly there, and no
method in the system could book the change back. The first payout was
also the last, which made the whole exit side a one-shot.

## What is the well-defined case, and why not the general one?

The tempting general rule — "any confirmed spend whose change returns
to the escrow script re-books the change" — is a theft laundry. Guards
who steal 900,000 and return 100,000 of committed change would get
books that bless the remainder and holders who redeem against it as if
nothing happened; an uncapped fee is the same theft to miners in
instalments; and a pool that is one aggregate number cannot even say
which coin held what. So the closed case is deliberately exact, the
compelled-settlement shape applied to custody:

- **Coins and instructions are books, derived, never stored twice.**
  The log replay now also proves every pooled coin with the satoshis
  its verified booking read off the chain, and every positive payout
  instruction issued and not yet executed. The invariant is checked
  on every load: pool satoshis are the live coins minus the
  instructions issued against them, because a payout left the books
  when instructed and leaves the coins only when executed. Stores
  written before this slice replay exactly as they did.
- **One coin, alone, confirmed.** The record names only the parent
  outpoint. The transaction is read from the canonical chain at six
  confirmations, spends that one pooled coin and nothing else — no
  extra input inflating the change, no second escrow coin inside.
- **Outputs are exactly issued instructions plus committed change.**
  Each payout output carries the payout script and a commitment to
  one outstanding nullifier and the destination its holder signed,
  at the instructed satoshis to the satoshi, in nullifier order, at
  least one; then at most one change output, last, under the escrow
  script committing to the parent coin. A foreign script, an
  invented, replayed, redirected or duplicated instruction, one
  satoshi moved, two candidate changes, change of some other origin,
  or a consolidation that pays nobody books nothing.
- **Conservation and a capped fee.** Parent = executed + change +
  fee, here and again on every load. The fee is pinned emulation
  policy, 0 to 1,000 satoshis (roughly five pre-signed CET fees), not
  a fee market: a real deployment must re-derive it from transaction
  weight and a fee-rate ceiling, never copy the number. Only the fee
  leaves `pool_sats` at re-booking — the payouts left when instructed
  — and claim cents do not move, because executing an instruction
  owes nobody anything new. No change output is the exact drain, fee
  still capped, not an ambiguity.
- **The gates already standing stay in front.** Live tip, the
  operator's mempool snapshot (the change itself leaving refuses
  whole and consumes nothing), one sequence, all-or-nothing. Other
  pooled coins are deliberately not required unspent: guards who
  executed against two coins before anyone presented a record would
  otherwise deadlock both forever. Each record repairs one coin;
  pool records keep refusing until every coin is accounted for.

Measured after: the same honest execution re-books exactly 899,600
satoshis (pool 899,600 against 90,010 claim cents), a second
10,000-cent burn pays the exact floored share, 99,844 satoshis, and
its execution — change of change, 212-satoshi fee — re-books 799,544.
Replay of the first execution refuses; the parent is a nullifier.

## Named residues, not hidden

- **Custody is still the guards.** Tag scripts are not Bitcoin
  Script and inputs are unsigned, so this verifies the accounting of
  an execution, never who signed it. A theft books nothing and pool
  records keep refusing — recovery is the theft tribunal's and the
  guards' bonds, not an accounting entry, and holders of a stolen
  pool are still frozen in these books until that recovery exists as
  a path. That is the sharpest remaining edge and it is stated, not
  smoothed.
- **Execution censorship is open.** Which outstanding instructions
  one coin executes, and when, is the guards' choice; an instruction
  they never execute stays outstanding forever in this slice, its
  satoshis reserved out of the pool. A deadline with teeth belongs to
  the guard policy, not to bookkeeping invented here.
- **One coin at a time.** Multi-coin consolidation, batching a payout
  larger than any single coin, fee bumping and child-pays-for-parent
  are not designed. A claim instructed above every single coin's size
  cannot execute until consolidation exists; the pool's aggregate
  pro-rata can instruct such a payout today, and that gap is real.
- **The fee cap is policy, the destination is a tag.** 1,000 satoshis
  is emulation generosity, and the payout commitment binds a plain
  destination id, not a real address or script; both must be
  re-derived in any real deployment. Zero-satoshi instructions have
  no L1 output and complete as issued; their remainder stayed pooled.
- **Reorgs and rollback, unchanged.** A deep reorganisation can
  un-confirm a re-booked execution (Bitcoin's own finality limit);
  the change outpoint then fails the unspent check and records refuse
  rather than pay against air. Persistence rollback un-books
  everything, as in every store here.

# The mempool on the exits: leaving coins are not backing

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision). This closes the residue
`EXIT_CLOCK_DECISION.md` named in the same round's earlier slice:
"exits read confirmed absence only, so a payout instruction can
race an unconfirmed guard spend of the escrow inside the window...
a snapshot on exits is a real next slice, not assumed."

## The hole, measured

The wall-clock gate made the absence current; it did not make it
complete. A fresh tip proves the escrow unspent *in blocks*, and
the spend emptying it can sit unconfirmed in the operator's own
node, one block from truth. The exits could not even be handed the
evidence: no exit method took a snapshot. Measured before this
slice, tip age zero against the operator's clock and a raw spend of
the 1,000,000-satoshi escrow unconfirmed:

- a **burn** destroyed 10,000 cents of SATD for a 99,900-satoshi
  payout instruction, and the next block — the mempool transaction
  confirming — left that instruction against coins that were gone,
  the claim already erased;
- **escrow booking** pooled 1,000,000 phantom satoshis against
  100,000 claim cents, the settlement escrow already leaving;
- an **exit lock** locked 10,000 cents, with no cancel, behind the
  leaving escrow;
- a **forced exit** paid 99,900 satoshis and marked the lock paid;
- a **compelled redeem** destroyed 50,000 cents, paid 499,500
  satoshis and pooled 500,500 phantom ones for the holders behind.

## Is a mempool spend proof enough to refuse?

The serious objection first: a mempool transaction is not
consensus. It may drop, be replaced, never confirm, or be the
guards' own legitimate payout — and an exit side built so a stop
never traps money should not freeze on gossip. The answer is in
what the refusal costs and what the record costs, and they are not
symmetric:

- **Every irreversible half is the holder's.** A burn destroys
  SATD, a lock has no cancel, a booking pools phantom satoshis
  other holders then redeem against. A refusal consumes no
  sequence, no nonce, no nullifier and no balance (all tested), so
  the same record applies the moment the snapshot clears. No exit
  expires — the forced-exit window is a minimum with no maximum, a
  settlement stays bookable, a claim keeps its nonce — so the gate
  can only delay, exactly the wall-clock gate's shape. If the spend
  confirms instead of dropping, the confirmed check refuses on the
  truth with the SATD still intact (tested): the loss stays the
  guards' theft to answer for, not a burn that erased the claim a
  block earlier.
- **A valid spend is not gossip anyone can mint.** In the real
  design the escrow moves only under the guard threshold, so a
  spend in a validated node's mempool is the threshold already
  having acted — theft or payout, the coins are leaving either
  way, and pausing the books is the correct reading of both. A
  low-fee spend sitting for hours is still leaving coins. What
  this emulation cannot model is the signature: inputs here are
  unsigned, so the snapshot must be the operator's validated node,
  and a crafted raw spend planted in it can only delay records,
  never take a satoshi. That boundary is stated, not hidden.
- **The legitimate payout is not made worse.** Custody was already
  blunt: an escrow outpoint spent on L1, by theft or by the guards
  paying an instruction, refuses every later pool record, because
  change-output re-booking is not designed. The mempool gate moves
  that refusal one block earlier, before the next holder burns
  against coins on their way out. It sharpens the custody limit;
  it does not solve it, and the re-booking design stays named.
- **Rotation is deliberately not gated.** It rests on no coin, only
  on the live tip height, and gating it on the escrow's mempool
  would hand whoever spends the escrow a second weapon: hold a
  cancellation hostage until its timelock runs out. Tested: the
  burn against the leaving escrow refuses, the announcement beside
  it goes whole. The clock gates rotation because a stale height
  is its own evidence failing; the mempool is not rotation's
  evidence at all.

Only the unspent escrow output is watched. The settlement's
confirmed-spent input is not: a double-spend of a
six-confirmation input is a reorganisation, which no honest
mempool holds and canonical adoption already judges. The
hedge-provider and fund legs are not: they are not the holders'
coins, and the hedge provider moving its own leg blocks nobody
(tested). Anchor and request outputs are not: a forced exit rests
on their inclusion a window deep, not on their satoshis staying.

## What was built

The birth gate's evidence pattern, its constant included
(`engine_wiring.MAX_MEMPOOL_TXS`), at the exits' one `_canonical`
choke point — which now takes the snapshot as a required argument,
so every caller must say what its record rests on: the operator's
raw snapshot, or `None` only for rotation, in writing. Escrow
booking, burn, exit lock, forced exit and compelled redeem take
`mempool=()` as births do, the default empty snapshot being the
operator asserting his node's mempool holds nothing against the
pool. The snapshot is parsed whole in the producer — bounded, raw
bytes, every transaction decoded; an opaque id, a state string, a
cached "clear" or unparseable bytes refuse the record, because
evidence that cannot be parsed cannot clear an exit. Any snapshot
transaction spending a pooled escrow outpoint refuses at the choke
point (the pool is one pool; no record acts on books whose coins
are leaving), and the escrow a record is about to book is checked
on its verified outpoint inside the record, compelled settlements
each. `mempool_txs_checked` rides in the `live_tip` facts of every
exit log entry and return value, so an empty snapshot is visible in
the books as exactly what it was. Stores written before this slice
load unchanged.

Six new tests (`tests/test_exit_mempool.py`), adversarial first:
the plain spend, the escrow hidden among inputs, two conflicting
replacements, opaque and unparseable and unbounded snapshots, each
refusing with balance, sequence, nonces and pool intact, and the
honest record after every refusal as the proof nothing burned.

## Named residues, not hidden

- **Omission is undetectable, and unseen spends exist.** A snapshot
  that hides a known conflict, the default empty snapshot taken on
  faith, a spend relayed privately to a miner or mined by its
  author — all invisible until they confirm, when the confirmed
  check takes over. The source must be the operator's own node;
  this gate closes the race the operator can see, not the one
  nobody showed him. Births carry the same boundary.
- **Custody and change.** Any confirmed escrow spend still ends
  pool records, legitimate payout included; a payout transaction
  whose change re-books as escrow under a verified commitment is
  the design that would make custody a path instead of a limit,
  and it is not built here.
- **Unsigned inputs.** Tag scripts are not Bitcoin Script, so the
  emulation cannot tell a threshold-signed spend from a crafted
  one; the validated-node boundary above is doing that work, and a
  real deployment inherits it from the node, not from this code.
- **The un-wired doors and censorship are unchanged.** The Phase 1
  `Bridge` has neither clock nor snapshot, the raw engine door
  stays the engine regime decision, and whoever presents records
  can still withhold a fresh chain or a clearing snapshot and delay
  every exit — delay made visible and non-destructive, not
  prevented.

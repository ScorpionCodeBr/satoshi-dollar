# A wall clock on the exits: absences current, rights never expiring

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision). This closes the residue
`BIRTH_LIVE_DECISION.md` named in the same round's earlier slice:
"exits, escrow and redeems did not gain a wall-clock gate... whether
the same freshness policy should bind them is a named next question,
not silently assumed either way." The answer is yes, for a reason
that is not symmetry with births, and the shape matters more than
the yes.

## The hole, measured

Births re-derive live against the operator's clock (7,200 seconds
either way). Exits never read the clock at all. Measured before this
slice, in the test world, with the operator's clock 30 days
(2,592,000 seconds) past the tip and the escrow already spent in
blocks the operator had not seen — the eclipse, the node behind, the
withheld chain, all the same shape:

- a **burn** destroyed 10,000 cents of SATD for a 99,900-satoshi
  payout instruction against coins that were not there;
- **escrow booking** pooled 1,000,000 phantom satoshis against
  100,000 claim cents;
- an **exit lock** locked 10,000 cents and reserved them behind the
  spent escrow — and a lock has no cancel, so this one is a trap
  the exit side builds itself;
- a **forced exit** paid 99,900 satoshis and marked the lock paid;
- a **compelled redeem** settled a vault in the books, paid 499,500
  satoshis and pooled 500,500 phantom ones for the holders behind;
- a clock 30 days *behind* the tip paid whole, and so did a clock
  returning the string `"live"`, because nothing ever called it.

The common structure: every exit rests on an **absence** read from
the known chain — `_escrow_still_there` above all, an unspent escrow
outpoint, a lock still the vault's to settle — and a stale tip
proves no absence at all. The spend that empties the escrow sits in
exactly the blocks the operator has not seen. Inclusion proofs age
well; absences do not age at all.

## The trade-off, taken seriously

The design's asymmetry is load-bearing: a breaker, a failed oracle
set and the terminal theft halt stop births and must never trap
money, and escrow evidence is deliberately fresh at settlement, not
at presentation, so booking a settlement long after it happened
works. A naive freshness gate could break both — if it bound the
*evidence*, or if any exit could *expire* while the operator was
behind. Neither is true here, and that is what decides it:

- **Freshness binds the tip, never the record.** A settlement two
  hundred blocks old books whole under a current tip (tested); the
  price evidence keeps its settlement-time rule untouched.
  Crystallised rights are not re-priced, re-proved or re-windowed.
- **No exit expires.** The forced-exit window is a minimum of 1,008
  blocks with no maximum (tested fifty blocks past it), a claim's
  nonce does not age, a booked escrow's pool does not decay, and no
  liability end binds an exit the way it binds a birth. A refusal
  consumes no sequence, no nonce, no nullifier and no balance, so
  the gate can only delay a record until the operator's node and
  clock agree with the chain again. Delay is not forfeiture.
- **The one indefinite pause is a halted L1.** No block for two hours
  means no exit record applies — and no escrow coin moves either,
  because a payout is an instruction the guard threshold settles on
  that same L1. The gate pauses the books exactly when the coins
  are already paused. On Bitcoin's mean a given block gap reaching
  two hours is about e^-12 before miner timestamp slack; the 7,200-second
  figure is the birth policy's, consensus's own +2 h header bound
  mirrored, policy and not measured behaviour, as there.
- **What the gate buys is the holder, not the system.** The stale
  burn's victim is the burner: SATD destroyed for an unbacked
  instruction, irreversibly, where a refusal costs a retry. When
  the node then syncs and the escrow is really gone, the record
  refuses on the truth with the SATD still intact (tested) — the
  loss is the guards' theft to answer for, not a burn that erased
  the claim first.

The alternative shapes were considered and refused: gating only the
priced exits (escrow, compelled redeem) leaves the burn and the
no-cancel lock acting on unchecked absences, which are the two
irreversible ones; a longer exit-specific window invents a second
policy number with no derivation, where one published policy from
one pair of constants cannot drift apart; warning instead of
refusing is an opaque claim in a return value nobody must read.

## What was built

One choke point. `WiredExitsEngine._canonical` — already the single
door every exit and rotation record passes, adoption first as a node
would, so a heavier chain is kept even when the record riding it is
refused — now checks the adopted tip against the operator's pinned
clock (`engine_wiring.MAX_TIP_AGE_SECONDS` and its future twin, the
birth constants themselves, wall clock by default, a non-integer or
boolean clock refusing whole). Escrow, burn, exit lock, forced exit
and compelled redeem are gated, and so is roster rotation through
the same door: an announcement timed from a tip thirty days behind
could name an effective block the real chain had already passed, the
cancellation window evaporated before anyone saw it open. A future
exit added to this class cannot forget the gate, because there is
no other way to a canonical chain. The re-derived facts
(`live_tip`: observed time, tip height and timestamp, age) ride in
every exit log entry and return value, as `live_at_birth` rides in
the registry; stores written before this slice load unchanged, their
older entries simply carrying no certificate, which is the truth
about those exits.

Inside the freshness window the old risk remains by policy, stated:
a tip 7,199 seconds old can still miss a spend, exactly as a birth
can. The window is the price of miner-claimed timestamps and real
block variance, not a proof of absence — six confirmations and the
guard threshold carry what they always carried.

## Named residues, not hidden

- **Mempool absence.** Births take the operator's mempool snapshot;
  exits read confirmed absence only, so a payout instruction can
  race an unconfirmed guard spend of the escrow inside the window.
  Custody was already the guard threshold's; a snapshot on exits is
  a real next slice, not assumed.
  **Closed 2026-12-18, `EXIT_MEMPOOL_DECISION.md`:** the same choke
  point takes the operator's raw snapshot, any spend of a pooled or
  about-to-be-booked escrow refusing whole and consuming nothing,
  rotation deliberately ungated because it rests on no coin. The
  residues that remain are named there (omission and unseen spends,
  custody and change, unsigned inputs).
- **Clock and node wrong together.** An operator whose clock and
  node agree on a stale world is uncatchable in any evidence format,
  the birth boundary kept. Header times here are miner-claimed with
  no median-time-past rule, so a miner timestamping fresh blocks old
  pauses exits until an honest header lands — delay, never
  forfeiture.
- **The un-wired doors.** The Phase 1 `Bridge` has no clock at all
  (its mint, escrow and payouts included) and the raw engine door
  stays the engine regime decision already named; the wired path
  keeps the Phase 1 balances empty, and neither door is the
  mandatory path.
- **Censorship is unchanged.** Whoever presents records can still
  withhold a fresh chain and delay every exit; the gate makes
  staleness visible and non-destructive, it does not make the
  operator honest or the lock censorship-resistant.

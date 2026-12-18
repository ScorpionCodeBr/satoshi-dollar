# Theft wiring: the bridge registers, proves and carries claims

Decision, 2026-12-18. The residue the thirteenth and fourteenth
rounds named exactly: "the bridge caller still does not register
vaults, present proofs or carry claims." It does now, in labelled
emulation, and this note states the two places where the obvious
wiring was not honest, with the numbers that decided them.

## Measured before

A vault born in the wired path, its 2,000,580-sat lock spent on the
canonical chain and buried six deep: no registration, proof or claim
door existed on the wired system at all, and the ledger underneath
still declared the attested coverage regime, so its own theft gate
refused by name ("attested bond numbers are not money a proof can
seize"). Every judge's 400,000,000-sat bond stood untouched, the
1,500,435-sat charge stood, issuance stayed NORMAL. The bridge
re-derived bonds at every birth and then synced the numbers into a
gate that could not seize them.

## What stands

Genesis declares the verified coverage regime. A shard is first
seen by the engine registered from the tribunal evidence itself,
every mint and roll carries that evidence into the booking, the
engine's re-derivation must equal this module's or the birth
refuses, and no attested top-up, withdrawal or bond number is an
argument anywhere in the path. The genesis fingerprint moved to v3:
a store whose ledger took synced numbers is refused, never upgraded
by loading it.

On top of that, three unsequenced doors — unsequenced like the
contract's, because a sequencer that could order a theft proof
could censor it. Registration terms are re-derived from the charge
and signed by every shard judge; a proof is checked against the
canonical L1 chain this node follows (a privately mined fork seizes
nothing here, whatever it descends from), live against the
operator's pinned clock at the birth window, then re-derived whole
by the engine gate, seized and halted in its one atomic step and
persisted in the same step here; compensation and bounty claims
carry no amount, work under the terminal halt, and a restart
re-derives all of it through the ledger's audit replay. Measured
after, the world above: 800,000,000 units seized from the two
signers, 8,000,000 bounty, compensation capped at the signed
3,000,870, 788,999,130 to mutual reserve, signers at zero, issuance
halted terminally, shares and bounty claimed once each, the same
proof again a no-op. The proof in the test is also late — presented
past the liability end — because the hearing does not expire with
the promise.

## Two clocks, not one

The engine's verified gate read one `attested_now` for both chains.
The bridge cannot: coverage time is the L1 tip the Round 0 price is
fresh against, bond time is the operator instant the tribunal chain
was observed at. At the published birth boundary the intersection
is empty, in numbers: operator 7,200 seconds past the L1 tip, a
tribunal tip fresh against the operator necessarily in
[L1+3,600, L1+7,200], the single-clock gate requiring it at or
before the L1 tip. Switching regimes without saying this would have
silently tightened the birth window and broken the boundary test
that pins it. The minimal engine edit is therefore an optional
`bond_observed_at`, bounded to the same 7,200-second window so it
cannot resurrect a stale tribunal chain from another era, defaulting
to the old single clock for every existing caller and event log.

## The authorized set is signed, not enumerated here

In the contract the guarded vault qualifies because its legitimate
spends are the presigned CETs plus refunds, txids fixed before
funding. This emulation presigns nothing: a roll successor, an
escrow settlement and a compelled redeem are all built later, at
prices nobody knows at birth (the compelled holder leg alone is
`floor(M/P1)`), so a bridge that claimed to enumerate the authorized
set at birth would be writing fiction into signed terms. What is
honest is the contract's own filter plus the books' own knowledge:
the set and the beneficiaries ride inside terms every shard judge
signs, and a spend these books already booked legitimate — a roll
successor, a booked settlement — is refused at proof time whatever
the set forgot, because on the canonical chain a booked spend is
the only spend of that outpoint there can be. Registration is
therefore a door after birth, not a field of the birth record: the
terms bind the charge and the buried lock's tip, which exist only
once the birth books. The window between birth and registration is
real and named below, not papered over.

## Limits, exact

- Registration is not mandatory at birth: an unregistered vault has
  only the attested halt, as the engine states. Making it mandatory
  needs presigned spends this emulation does not have.
- An unbooked legitimate spend outside the signed set, with a
  threshold of judge witness signatures presented for it, is
  indistinguishable from a theft here — exactly the contract's
  declared price, and the reason the judges' signatures gate the
  set. Emulated L1 inputs are unsigned; the witness sits beside the
  transaction, no script enforces who could spend.
- The two seizure prices are dated caller attestations. They create
  no unit and move only the pool-versus-reserve split and the stated
  shortfall; the operator's pinned bond-price source is not imposed
  at seizure, because the engine takes one attestation instant for
  both prices and relabelling either date would be a lie in the
  record.
- No SPV relay, heaviest-chain rule beyond this node's canonical
  adoption, challenge window or collective slashing; six
  confirmations at emulation difficulty are not the contract's 144
  and 18 days. Custody of tribunal units is not claimed: a paid
  claim is engine accounting. Beneficiaries are static. Guard
  custody, censorship of records, and the author's rollup/L2 and
  wrapped-BTC decision are unchanged; nothing here chooses them.
- Every birth's event log now carries the whole tribunal chain, so
  audit replay re-validates it: correctness bought with store size
  and load time, both unbounded in the chain's length (the record
  already caps tribunal blocks at 100,000). A state proof replacing
  whole chains is the production shape nobody has built.

No real money, no mainnet, no deploy, no token. Test keys only.

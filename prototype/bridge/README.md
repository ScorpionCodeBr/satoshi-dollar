# Bridge protocol, demonstrated in labelled emulation

Audit gap 7 in [AUDIT_REMEDIATION_2026-12-17.md](../../AUDIT_REMEDIATION_2026-12-17.md)
says the engine books attested proof ids: it does not verify Bitcoin
transactions, rollup burns, or L1 inclusion, and double-mint
exclusion, forced exit, and escrow distribution against real burns
were undemonstrated. This directory is the protocol that closes the
**emulation** half of that gap. The real-rollup half stays open, for
the reasons at the bottom.

**No L2 is chosen here.** The rollup direction and any wrapped-BTC
design are the author's undecided decisions. The issuance side is
deliberately generic — blocks, Merkle inclusion proofs, a finality
depth, signed holder records — because that is the least any real
candidate must supply. Proof of work on both emulated chains is a
stand-in for "whatever makes a chain canonical", verifiable from
headers without inventing a sequencer or a validator set. Choosing a
real L2 replaces the finality rule; it must not replace these checks.

## The protocol

**Mint.** The presenter brings a whole L1 chain, a Merkle inclusion
proof for the lock transaction, and the vault claim. The bridge
re-validates the chain (pinned genesis, work, linkage, pinned
difficulty, no double spend, coinbase cap) and adopts it only with
strictly more work than the chain it already follows — a privately
mined fork with invented coinbases is not canonical and mints
nothing — checks the branch reaches the header root at
the claimed position, requires 6 confirmations, recomputes the
output commitment from the claim — inflating the mint or swapping
the recipient breaks it — and requires the lock outpoint unspent at
the tip. Two permanent nullifiers, persisted atomically with the
state, exclude double mint: the lock **outpoint** (replay, restart,
and re-inclusion after a reorganisation all fail) and the **vault
id** (a second funding transaction for the same vault fails too).

**Escrow in.** Settlement money is booked only from a verified L1
escrow transaction committing to the vault and the obligation in
cents, once per vault and once per outpoint. The satoshi amount is
read from the output, never from the presenter.

**Burns and distribution.** Holder records (transfer, burn, exit
lock) are BIP340-signed by the account key with a sequential nonce.
Before any payout the issuance chain is **replayed from genesis**:
mint records must match locks this bridge verified byte for byte,
balances may not go negative, nonces may not skip or repeat. A
wholly forged issuance chain with real proof of work drains nothing.
The burn nullifier is `(account, nonce)`, not the record hash, so two
burns signed with one nonce on two forks are paid once. Distribution
is one batch against one snapshot: the entitled pool is floored, so
rounding remainder stays with holders who have not redeemed and
redeeming first is provably never an advantage; inside the batch,
largest remainder with a deterministic tie-break. Conservation is
exact in satoshis, checked in the tests against exact rational
arithmetic and brute enumeration, not against the producer's formula.

**Forced exit.** The holder locks SATD on the issuance side (signed,
finalised), that state is anchored on L1, a request transaction
committing to the exact lock record is included on L1, and after
1,008 L1 blocks anyone can execute the pro-rata payout. The anchor
requirement kills the pre-anchoring attack found while building
this: writing a lock record, anchoring its request, letting the
window run, and locking only afterwards would otherwise give an exit
with no operator window at all. The clock is L1 block height, not an
attested timestamp.

## Wired to the engine (2026-12-17)

`engine_wiring.py` is the one emulated path where the regime is not
opt-in. Constructing it requires the pinned v3 tier keys (the oracle
set id is derived, never typed), the pinned Round 0 identity roster
whole, and at least one bonded shard with a pinned key per judge; it
declares stake coverage and the oracle set on a fresh ledger, and its
only births are a mint and a roll, each taking one sequenced issuance
record plus the L1 chain and inclusion proof. The lock is verified
here, not attested, and its satoshis must equal 2C plus buffer at the
attested price to the satoshi; the price is re-derived from the signed
Round 0 proposals and quorum certificate in the record (existing
coherence band, fresh at funding, refused when over an hour old at the
tip); every judge of the named shard signs a consent binding sequence,
vault, shard, set, outpoint, terms, price and evidence root; the terms
hash in the lock commitment re-derives from the record; records apply
in strict sequence, and a refusal consumes no sequence number and no
nullifier; a roll's successor lock must spend its predecessor's
outpoint. Then the engine's own gates run unchanged — supply cap,
buffer, summed stake coverage, breaker, failed set, theft halt — and
SATD is booked in the engine only, the bridge claiming nullifiers with
no issuance-chain mint, so one lock is never two supplies. Bridge,
engine, sequence and registry persist in one atomic version 1 file;
the engine store (version 6) is untouched and needs no migration.

Exits followed (2026-12-18, `engine_exits.py`, a subclass -- the
births module, the bridge and the engine untouched). Escrow books
only a settlement whose single input is the vault's verified lock,
obligation equal to the engine's remaining notional, satoshis read
from the outputs and turned into the engine's cent books at a
re-derived Round 0 settlement price fresh when L1 settled, not when
presented; the holder leg is capped at par and any shortfall enters
the socialised loss pool. Burns are batches of holder-signed claims
against real engine balances, sequential nonces, permanent
(account, nonce) nullifiers, the engine's own fee, and a floored
pro-rata sats pool paid on the net cents, so redeeming first is never
an advantage and conservation is exact, the residual being the claim
cents of those who have not left. Forced exit locks SATD in the
engine and reserves its obligation against later burns, then pays
the same pool share after an L1 anchor, a request committing to that
lock, and 1,008 L1 blocks. One sequence for births and exits, one
atomic store (version 2; a version 1 store loads with empty exit
books), the exit log replayed on load, and no issuance state
consulted: breaker, failed set and terminal theft halt stop births
and are tested not trapping money.

Live-vault redeem followed (2026-12-18, same module). One
holder-signed claim is paid from unreserved escrow first, and live
vaults are compelled only for the shortfall: exactly the FIFO head
by birth sequence (a roll successor is as young as its own birth),
whole vaults because the lock is one outpoint, stopping as soon as
the shortfall is covered, so a skipped, extra, repeated or younger
vault refuses the record whole and a claim the pool already covers
settles nothing. Each compelled settlement spends that vault's
verified lock alone and must carry exactly the outputs re-derived
from the books and the re-derived Round 0 price -- locked total
re-checked against the terms, buffer as the residual over 2C, fixed
pre-signed 212-satoshi CET fee, holder first at floor(M/P1), buffer
subordinated, 20% of the paid buffer to the fund tag, the rest to
the hedge-provider tag -- so no leg, fee or obligation is typed by
the presenter and one satoshi moved is refused. What the claim does
not consume stays pooled; forced-exit reservations are never spent;
settlements and payout are one sequence number in one atomic store
(version 3; versions 1 and 2 load as they were), the log replayed on
load, exits open under breaker, failed set and terminal halt. What
that is not: compulsion is verification of a settlement on the
emulated L1, not force over guards -- tag scripts are not Bitcoin
Script, the split is the continuous waterfall, not the regtest
vault's 603 pre-signed outcomes, there is no fee bumping behind the
fixed fee, and a small shortfall can end a large vault's cycle early
because a partial redeem with a change lock is not designed here.
The voluntary escrow booking stays bounded on purpose, as the
recovery path for a settlement that already happened badly; exactness
holds for vaults this system compels, not for every coin in escrow.
Fee accounts' sats stay pooled, and a payout is still an instruction
the guard threshold must move.

Rotation to a new pinned roster followed (2026-12-18,
`engine_rotation.py`, a subclass again). The engine's transitions
run on heights read from the verified canonical L1, never typed,
and the successor arrives whole under a certificate anyone can
re-verify: genesis fingerprint, outgoing set, epoch, successor tier
and identity keys (set id derived, keys fresh against every roster
ever pinned and every judge key), the fresh audit note by hash, and
the effective block. The authorisation rule is pinned at genesis or
absent -- the one rule built, quorum continuity, takes 5 of the
outgoing 7 identity keys plus an acceptance from every successor
key, adding no trusted party the price quorum does not already
have; which rule a deployment should pin, and whether
pre-committed successors, a holder vote or bonded electors should
exist instead, is the author's open decision, not adopted here, and
the audit note is a hash, unread. Announcement changes nothing that
issues: a healthy set issues until the atomic switch, a failed one
issues nothing while it waits and never births again, a pending or
retired set issues nothing ever, and the 1,008 verified blocks are a
window in which a holder who distrusts the successor can exit
first. Cancellation takes the same quorum before the effective
block and burns the certificate; activation is permissionless; a
theft halt drops a pending rotation for good. Vaults keep their
birth roster (spec section 5.1): escrow and compelled redeem
re-derive an old vault's settlement price under the roster recorded
at its birth, and the current roster's evidence for it refuses.
Balances, escrow, reservations, nonces, nullifiers and coverage
charges cross the switch untouched and are summed across it in the
tests; one sequence, one atomic store (version 4; versions 1 to 3
load as one genesis roster), the rotation log replayed on load,
signatures included. What that is not: a set with fewer than five
keys able to sign cannot rotate under this rule, so births stay
stopped and only the price-free exits are guaranteed -- the honest
price of no admin key, with any recovery rule still the author's
decision. Seven fresh keys prove seven keys, not seven independent
organisations, and shard rosters do not rotate here.

The combined stress tier followed (2026-12-18,
`tests/test_engine_stress.py`): the failures the other suites prove
one at a time, run as one crisis and one bank run, the books checked
after every step against an oracle kept in the test from what went
in and what was paid out — pool satoshis, claim cents and supply
exact, one nullifier per payout, every share within one satoshi of
the exact rational share. Breaker, a halved price booked at 80% of
par (20,000 cents of real loss), a forced-exit reservation, a
concurrent run at the unreserved remainder, a refusal barrage that
moves nothing at all, set failure under the breaker, exits inside
the 1,008-block rotation window, the lock taken under the dead set
paid under its successor, FIFO compulsion still crashed, a successor
birth, a restart replaying none of it: 3,600,000 satoshis in,
2,380,122 paid in five payouts, 1,219,878 left against 62,361 claim
cents. The bank run pays the same four claims in two orders and
groupings against an impaired, theft-halted pool and the totals are
identical to the satoshi (2,049,047), the rate left behind never
falling; drained to exhaustion, the residual is exactly the pooled
fee claims (5,239 satoshis, 403 cents) and one cent more refuses.
No defect was found; that is the result, not a proof none exists,
and two scenarios are not a search.

Breaker-at-time evidence and the 6-of-7 booking tier followed
(2026-12-18, `breaker_evidence.py`, `tests/test_breaker_evidence.py`).
The stress round had named the structural block — no tier in the
record, no evidence of the breaker state at funding or settlement
time — and the defect was reproduced before fixing it: a settlement
at half the entry price booked at 5-of-7, because omission was the
loophole. The breaker is a function of signed prices (`delta_hoh`,
strict >20% hour over hour) and the record's own re-derived price is
the current hour, so every priced record (mint and roll, version 3
since the verified bonds below; escrow and compelled settlement,
version 2) now carries the signed reference hour
immediately before its window, bound to the pinned roster, the vault
and the derived window, and the verifier computes the state nobody
states. Active refuses a mint by the prices themselves and books a
roll or settlement only at 6-of-7; inactive books only at 5-of-7, so
the presenter never picks between two re-derived prices. A birth's
evidence digest is inside the terms hash in the L1 lock commitment,
so evidence swapped or assembled after funding does not match the
lock; settlement evidence is bound by session and freshness, signing
time unprovable, stated. Version 1 priced records are refused, not
kept as the omission path. The 900-second window stays unwired on
purpose: its trigger is `delta_intra` spot endpoints no oracle signs
today (proposals carry a TWAP and a closes hash, and no endpoint
aggregation rule exists), and gating it on breaker evidence would
silently change the policy, since the breaker does not change which
price is attested. A crash record therefore prices at the 1-hour
TWAP under 6-of-7, lag and all; the exact remainder is signed
endpoint evidence plus a council aggregation rule, then the
180-second stress freshness. Also named there: no one-hour latch
(the attested boolean remains the mint latch), boundary shopping
within the freshness bound and coherence band near exactly 20%, and
the booking rule's real limit — the normal grid remains spendable
on L1 without covenants.

Signed endpoint evidence followed (2026-12-18,
`endpoint_evidence.py`, `ENDPOINT_900S_DECISION.md`,
`tests/test_endpoint_evidence.py`), and the 900-second window stayed
unwired by registered council decision. The endpoints turned out to
be signed all along as a commitment: a proposal's `samples_hash`
binds its sixty 1-minute closes, spot at the hour's end is its last
close, and spot at the start is the last close of the breaker
reference hour, so the evidence is the opening of two signed hashes
and nobody states an endpoint. The aggregation rule is paired
per-oracle ratios over exactly the quorum-certificate intersection,
at least five oracles, lower median, strict >20%, exact spread
reported and no coherence constant invented. Three run numbers keep
it off: the 10 bps TWAP band bounds no endpoint (a signed hour at
exactly the quorum TWAP can end at one cent); the window choice at
the exact trigger is worth 8.349% of the attested price while
per-oracle endpoint dispersion has never been measured (locked crash
months saw 7.69% three-venue minute spreads, so the shopping scale
is real); and honest 5-of-7/5-of-7 quorums can intersect in three
oracles, under the five the median needs, with closes availability
unbuilt beside it. Adoption needs the dispersion measurement, a
five-paired liveness guarantee, and a record carrying both the
3,600- and 900-second prices with 180-second stress freshness.

What that does not close: the raw engine and the Phase 1 bridge keep
their undeclared, attested regimes and are not covered paths;
a set that cannot sign cannot rotate (above);
the 900-second stress window is not wired (below); a
sequence number in a Python object is not chain
ordering, and censorship of a record is open. No L2 is chosen or
presupposed by any of it.

Shard bonds stopped being pinned genesis numbers on 2026-12-18
(`engine_wiring.py`, `tests/test_bridge_verified_bonds.py`).
Measured before: 10,000,000,000 sats per judge typed at genesis, no
bond or tribunal field in the record, 100,000 cents minted against a
1,500,435-sat charge. Genesis now pins keys, a threshold and the
tribunal contract id only; every version 3 record carries the whole
emulated tribunal chain, and mint and roll re-derive the shard's
judge-signed, maturity-bound, buried locks at the operator's birth
instant (the engine's `verified_bonds.py`, one verifier), on a chain
that must descend from the last accepted tip, converting units to
satoshis floored at the re-derived bitcoin price and the operator's
bond-price attestation -- pinned at construction, so the presenter
has no price field to inflate. The ledger's shard is registered from,
or moved to, the derived numbers before its coverage gate charges,
and the certificate (units, outpoints, prices, tip) persists in the
registry. A seized, absent, stale, forked-away or price-shrunk bond
refuses the birth and burns nothing. What remains, named: the real
contract's state proof under a finality rule nobody has chosen (no L2
decided here), a bond-asset price with Round 0's property instead of
an operator attestation, seizure only on a theft proof, drift seen
at the next birth rather than the instant it happens, the raw
ledger's attested door, and pre-change stores refused by fingerprint
rather than migrated (no live system exists).

The exits gained the birth wall clock on 2026-12-18
(`EXIT_CLOCK_DECISION.md`, `tests/test_exit_clock.py`). Measured
before: with the operator's clock thirty days past the tip and the
escrow spent in withheld blocks, a burn destroyed 10,000 cents for a
99,900-satoshi instruction against coins that were not there, an
exit lock locked 10,000 cents with no cancel behind that spent
escrow, and a compelled redeem pooled 500,500 phantom satoshis --
the clock was never read, and a clock returning the string "live"
paid whole. Every exit rests on an absence a stale tip cannot prove,
so the one `_canonical` choke point now checks the adopted tip
against the pinned operator clock, the birth constants themselves,
7,200 seconds either way: escrow, burn, exit lock, forced exit,
compelled redeem and roster rotation alike. The no-trap asymmetry
survives because freshness binds the tip, never the evidence, and no
exit expires -- an old settlement still books under a current tip,
the forced-exit window is a minimum with no maximum, and a refusal
consumes no sequence, nonce, nullifier or balance. The one
indefinite pause is an L1 with no block for two hours, on which the
escrow coins could not move anyway. Named residues: clock and node
wrong together, the un-wired Phase 1 and raw engine doors,
censorship unchanged.

The exits gained the operator's mempool snapshot the same day
(`EXIT_MEMPOOL_DECISION.md`, `tests/test_exit_mempool.py`), closing
that gate's named residue. Measured before, tip age zero and a raw
spend of the 1,000,000-satoshi escrow unconfirmed, a burn destroyed
10,000 cents for a 99,900-satoshi instruction the next block
unbacked, booking pooled 1,000,000 phantom satoshis, a no-cancel
lock locked 10,000 cents behind leaving coins, and a compelled
redeem destroyed 50,000 cents and pooled 500,500 phantom satoshis
-- no exit method could even be handed a snapshot. The one
`_canonical` choke point now takes it as a required argument, raw
transactions parsed in the producer under the birth gate's bound,
any spend of a pooled escrow or of the escrow a record is about to
book refusing whole and consuming no sequence, nonce, nullifier or
balance: a spend that drops costs a retry, a spend that confirms is
refused on the truth with the SATD intact, and no exit expires, so
the gate delays and never forfeits. Only the holders' escrow output
is watched -- the hedge provider moving its own leg blocks nobody --
and roster rotation is deliberately ungated, because it rests on no
coin and a guard spend must not hold a cancellation hostage until
its timelock runs out. Named residues: omission and privately
relayed spends undetectable, any confirmed escrow spend still ends
pool records (change re-booking not designed), unsigned inputs, the
un-wired doors.

Custody then became a path, the same day
(`CHANGE_REBOOKING_DECISION.md`, `tests/test_escrow_change.py`):
measured before, the guards' honest first payout -- 99,900 satoshis
executed, a 500-satoshi fee, 899,600 of change -- stranded every
later record on a spent outpoint, so the first payout was also the
last. A confirmed payout now re-books exactly the change that
exists: outputs are the outstanding instructions it executes
(nullifier, holder-signed destination and satoshis from the books,
in nullifier order) plus at most one change output committed to its
parents, fee capped, conservation re-proved on every load, the
live-tip and mempool gates in front; a theft, a redirected or
invented instruction or one satoshi moved books nothing. The exact
set of two or more coins followed (`MULTICOIN_PAYOUT_DECISION.md`,
`tests/test_escrow_multicoin.py`), because the pool's aggregate
pro-rata could instruct 1,498,500 satoshis against coins of
1,000,000 each and no one-coin record could ever pay it -- and
measuring that measured a neighbour: a fee inside the cap but paid
out of another holder's outstanding instruction booked, drove the
pool to -600 satoshis and bricked the store on its next load. The
fee cap does not scale with the input count and the fee may only
come from satoshis no instruction has claimed. The external fee
input followed (`EXTERNAL_FEE_INPUT_DECISION.md`,
`tests/test_escrow_fee_input.py`), because a pool instructed to the
last satoshi -- the ordinary end of every pool that pays everyone --
cannot pay its own fee from these coins: one fee coin beside the
pooled coins, read from the chain under its own script committed to
the payer's x-only key, each side conserving alone (the pool's fee
zero, never mixed; the coin its capped fee plus change above dust,
back to the payer), the fee outpoint a nullifier in the log, and the
payer's BIP 340 consent over the exact payout, the fee ceiling and
the change destination verified at booking and again on every replay
-- an earmark alone books nothing, though the signature governs the
books and not the emulated chain's unsigned inputs. Named
residues: custody is still the guards (tag scripts, unsigned inputs;
a stolen pool stays frozen until tribunal recovery exists as a
path), execution censorship, replacement fee bumping and package
relay not emulated (a child may spend the payer's fee change without
bricking the books, and no more is claimed), and a policy fee cap
and dust floor a real deployment must re-derive from weight.

The fund's own coins then got their path, the same day
(`FUND_SWEEP_DECISION.md`, `tests/test_fund_sweep.py`): measured
before, a compelled CET's 116-satoshi fund output and its 11-cent
sats-paid claim sat beside a BTC reserve of zero and no operation
that could move either, the only sweep burning pending SATD this
coin never was. Fund coins are derived from the exit log alone --
a presigned settlement's positive fund leg, never a recovery, a
legacy inference or a tail -- and one record consolidates one to
64 of them, read off the canonical chain under the fund script and
each vault's commitment, into one reserve output committed to the
exact set, fee under the payout's pinned cap, conservation and the
nullifier re-proved on every replay, the holders' pool untouched.
A recovery's frozen unresolved accrual is pinned not released: it
is cents with no named coins, and who may sign a verdict naming
coins, shares and a price is an authority decision no sweep may
invent. Named residues: that verdict mechanism, the SATD fee
accounts in the pool, spending the reserve, an external fee coin
for dust sweeps, custody still the guards.

## Run

```
python3 -m unittest discover -s prototype/bridge/tests
```

Standard library only; BIP340 is imported from
`prototype/satd-oracle/bip340.py` so the repository keeps one curve
implementation.

## What this does not prove

- **Emulation is not a rollup.** No data availability, no validity or
  fraud proof, no sequencer, no L1 inbox; finality is a block depth
  on a 8-bit chain, scripts are tags, input signatures are not
  modelled (the guarded vault itself is proved in Bitcoin Core
  regtest elsewhere in this repository; this module does not
  re-claim it).
- **Censorship resistance is still a conjecture.** A holder whose
  exit *lock* is never included has no exit here. Solving that needs
  the real L2's inbox and data-availability design, which does not
  exist before the author decides the direction.
- **Threshold custody stays.** Bitcoin Script cannot see
  issuance-side burns without covenants or a ZK bridge. This code
  emits a verified payout *instruction*; moving escrow coins still
  takes the guard threshold. "No custodian" remains false for the
  whole system, and better accounting does not change that.
- **Deep reorgs are Bitcoin's limit.** A reorganisation deeper than
  6 confirmations can un-back a mint. The nullifier still prevents a
  second mint; nothing here pretends finality is absolute.
- **Live-vault compulsion is verification, not force.** A compelled
  redeem verifies an exactly re-derived settlement already on the
  emulated L1; it cannot make guards sign or broadcast one, which in
  the real design is the pre-signed CET's work, and tag scripts are
  not Bitcoin Script.
- **The verifier is a full node** of both emulated chains.
  `state_checkpoint.py` adds a signed L1 state checkpoint with
  suffix-only replay and floor/ancestry rollback refusal
  (`STATE_CHECKPOINT_DECISION.md`), but a signature is trust in the
  key holder, not a state proof, so no live path adopts it and
  whole-chain replay remains the authority. Light-client
  verification depends on the real L2's proofs.
- **Mint and roll are wired; the rest is not.** `engine_wiring.py`
  above replaces the attested proof id with this verifier for births
  in emulation, and `engine_exits.py` and `engine_rotation.py` add
  escrow, burns, forced exit, live FIFO redeem and roster rotation
  in the same emulation. A real rollup testnet exit is what remains
  of gap 7, and it waits on a direction nobody has decided.
- **Item ids are not Bitcoin txids.** Stored ids stay internal byte
  order -- they sit inside hashed inputs and judge signatures, so
  flipping them would break every chain while naming no wire
  transaction. Crossings go through the typed, labelled boundary in
  `chains.py` (`BridgeItemId` / `DisplayOrderId`), and a reversed id
  is refused by name, never silent (`ID_ORDER_DECISION.md`). No
  bridge-to-wire translation exists; that design decision is stated,
  not taken.
- **Persistence rollback.** One checksummed atomic file; restoring an
  older copy un-burns nullifiers. No external monotonic witness,
  same declared limit as the evidence burn store.

No real money, no mainnet, no deploy, no token. Test keys only.

# Phase 2 emulated rollup engine

`token_ledger.py` is an in-memory emulation of the rollup accounting
in `DLC_ORACLE_SPEC.md` section 9: SATD balances, per-vault BULL2
series, vault lifecycle state, fee splitting, the insurance fund,
haircuts, rolls, and the section 5.4 circuit breaker. Pure Python,
integer cents only, no floats, deterministic, standard library only.

It implements the 2026-12-15 decisions in `DECISIONS.md`: Citrea is
the Phase 2 deployment target (this engine is rollup-agnostic and
deploys nothing), and BULL2 is a tradable token issued 1:1 against
funded vaults only, minted and burned with the vault lifecycle.
BULL2 is a single-cycle claim on the locked HP leg, distributed to
holders of record at settlement; nobody carries an uncapped top-up
obligation (a roll happens only if a hedge provider funds the next
cycle). Rolls are fee-free by decision (AUD-19 reading (a)), in the
Phase 1 ledger too.

## Model in one paragraph

Activation against a caller-attested funded-lock id mints `M` SATD in
total: `M - mint_fee` to the user, the fee split 50% insurance fund /
remainder fee sink (floored share, parts sum exactly). BULL2 is
issued `M` units to the hedge provider of record. Redeem burns gross
SATD against one vault, takes the 10 bps fee from the burned amount
rounded up — floor charged 0 on any redeem of at most 999 cents, so
slicing made the fee optional; ceiling means no slicing pays less
than the whole, a positive redeem pays at least 1 cent (a 1-cent
redeem claims 0), and every exit path that charges the fee uses the
same formula — and pays a net claim reduced by any recorded haircut
(ceil). A roll
touches no SATD — the same supply stays outstanding against the
successor vault — and only swaps the BULL2 series, burning the old
one with per-holder settlement claims recorded. The stability fee is pre-funded by the issuer in BTC with the lock,
one negotiated-rate cycle at a time (300 bps is a reference default,
not a protocol constant): no SATD balance is ever billed, so full
redemption and 1 SATD = $1 survive transfers. Accrual draws the
buffer 20% BTC fund claim / 80% HP claim; `claim_fee_sink` pays a BTC
claim and moves no SATD. Mint/redeem fees split 50% fund (pending
SATD, swept to a satoshi reserve by `sweep_fund_to_btc`), 30% keeper
pool, 20% oracle pool. Every accepted
operation appends to an event log; `audit()` replays the log and must
reproduce every balance and vault record exactly, and
`to_dict`/`from_dict` reject tampered state through the same check.
Rejected operations are atomic: state is byte-identical afterwards.

## Phase 1 bridge

`vault_bridge.py` is the integration seam between the Phase 1 vault
ledger (`prototype/cli/ledger.py`, which books DLC vaults and mints
no token) and this engine. It consumes vault records exactly as
`Ledger.status(vault_id)` returns them -- audit verdict included; a
flagged record is never synced -- and drives the matching engine
operation: `sync_activation`, `sync_roll` (a still-PROPOSED successor
reports `pending_successor_funding` and changes nothing),
`sync_stability_fees` (delta only, cumulative formula checked before
anything moves), `sync_settlement` (redeem, maturity/manual close,
joint-refund cancellation), `sync_gap_default`, and a read-only
`reconcile`. Syncs are idempotent: the bridge registry fingerprints
each vault (mint, party pubkeys, funding mode and txids,
`rolled_from`), re-syncing the same record is a no-op, and a
divergent record for a known vault id is rejected atomically.
`to_dict`/`from_dict` round-trip registry + engine and reject
tampering.

Account ids are `"pk:" + compressed pubkey hex` -- deterministic
naming, not authentication; nothing proves key control. The
`lock_proof_id` handed to the engine is `"lock:" + sha256` of a
canonical string binding vault id, funding mode, both funding txids,
funding address, and collateral per side: an attestation id over the
Phase 1 record, not a verified L1 proof, and `offline-fixture`
records are labelled as such in every result (no lock exists behind
them; they must never pass as Signet). Divergences between the two
ledgers are reported, not hidden: a Phase 1 roll successor books a
mint fee in Phase 1 accounting while the engine roll charges none
(roll fee open, spec section 11.7), and a Phase 1 gap default's BTC
insurance draw in satoshis is not mirrored into the engine's
SATD-cent fund (unit mismatch, no invented conversion), and the
engine rounds its redeem fee up while Phase 1 still floors its
one-per-vault fee — the bridge validates the record against the
Phase 1 formula and reports both fees, at most 1 cent apart on a
full vault. Redeem/close
burns the full remaining gross `M` while activation issued the user
`M - mint_fee`, so the presenter may need SATD acquired elsewhere;
the bridge never fabricates the difference.

## Persistence

`engine_store.py` makes the integrated bridge + engine state durable
across restarts, together with the signed-intent nonce state below:
ledger and nonces live in the same envelope, under the same
checksum, written by the same atomic rename, so they can never be
persisted separately and a restart can never resurrect a spent
signed intent by pairing a current ledger with reset nonces.
`EngineStore.open(path)` starts fresh (empty bridge, empty nonce
state, generation 0, no state file yet) when the file is absent, and
loads fail-closed when it is present. The on-disk format is one JSON
envelope -- `format`, `version` (2), `generation`, `payload`
(exactly `{"bridge": VaultBridge.to_dict(), "signed_intents":
AuthenticatedEngine.to_dict()}`), and a `sha256` checksum over the
canonical serialization of generation + payload. Loading validates
the exact shape and types, verifies the checksum, and restores
through `VaultBridge.from_dict`, whose event-log audit must
reproduce the bridge payload exactly, and through
`restore_nonces`, whose ledger fingerprint must match the restored
ledger and whose nonce values must be canonical (integers in
[1, 2**63 - 1]; absent means zero). Any corruption, truncation,
tampering, or wrong version raises `StoreError` and leaves the file
untouched: the store never silently starts empty and never falls
back to an older state, because silently rolling back a money
ledger is the failure mode to prevent. Version 1 files, which
carried only the bridge and never persisted nonces, are refused
rather than silently migrated -- loading one would reset nonces and
re-open replay.

`transact(fn)` is the only supported mutation path, and
`store.submit_intent(intent, signature_hex)` is the supported path
for signed user intents: it runs the submission inside `transact`,
so success persists the ledger change and the nonce increment in
one generation, while a rejected intent persists nothing, leaves
the generation and file untouched, and may be retried. Signed
submission inside `transact(fn)` (via `store.intents.submit(...)` or
a nested `store.submit_intent(...)`) persists or rolls back with
the outer transaction; calling `store.intents.submit` outside a
transaction is refused, because it would move the ledger and
consume a nonce without persisting either, and `restore_nonces` on
the store-backed engine is refused outright. If `fn` raises,
in-memory state (bridge and nonces) is restored byte-identical and
nothing is persisted. If `fn` changes nothing, nothing is written
and the generation does not move (an idempotent re-sync after a
restart is exactly this). If state changed, the new envelope is
written to a temp file in the same directory, fsynced, atomically
renamed over the state path, and the directory fsynced -- all
before `transact` returns, so a transaction is acknowledged only
once it is durable; the generation increments by one per persisted
change and the file mode is 0600. A failed save restores the
in-memory snapshot, leaves the previous generation on disk, and
raises instead of acknowledging. The store holds an exclusive
non-blocking `flock` on `<path>.lock` for its lifetime (a second
opener fails immediately; `close()` releases it) and refuses a
symlink at the state path before loading and before saving. It
also carries the filesystem aliasing/replacement resistance of
the frost package's durable roster/burn stores, reimplemented
locally so this component stays standalone: a hard-linked state
or lock file refuses (an alias name carries a different lock and
could open the same ledger concurrently, then fork it at the
first atomic-replace write), as does a state or lock file owned
by a uid other than the process's effective user (a squatted
lock inode would be its owner's to unlink/replace at will), and
so does a parent or ancestor directory writable by group/others
without the sticky bit or owned by neither the effective user
nor root (another local user could replace the state tree
despite the 0600 files); a sticky 1777 directory stays allowed.
The chain, the held lock inode, and the state file are
re-verified on every save, so an alias, foreign owner, unsafe
directory, or replaced lock appearing mid-lifetime refuses the
write byte-identically instead of persisting unexcluded.
Mutations that bypass the bridge registry -- for example activating
a vault directly on `bridge.ledger` -- are rejected at the transact
boundary, because they could never be reloaded.

## Signed user intents

`signed_intents.py` is the authentication layer for user-initiated
actions. An acting account must be named `"pk:" + compressed
secp256k1 pubkey hex` (the naming the bridge already derives), and
`transfer_satd`, `transfer_bull2`, `redeem`, `close_vault`,
`claim_fee_sink` (claimant pinned to the signer, who must also be
the vault's `hp_of_record`), and the three forced-exit actions
below arrive
as intents — `{version, domain, account, nonce, action, params}` in
canonical JSON — signed ECDSA/secp256k1 (low-s; high-s rejected) over
the sha256 of that encoding. The actor field in params must equal the
signing account, so a valid signature can never move someone else's
balance; the per-account nonce must match the next expected value and
increments only on success, so replays fail and a rejected intent
consumes nothing. Shape validation is exact: no extra fields, no
floats, bool is not an int. Activation, roll, stability-fee accrual,
haircut/insurance draw, and the breaker are deliberately not
user-signed — they are sequencer/bridge/oracle-attested inputs, and a
user signature would prove nothing about the L1 lock or the oracle.
Nonce state serializes bound to a fingerprint of the ledger state;
restoring it against a different ledger is rejected.
`engine_store.py` persists that state atomically with the ledger
(above), and `store.submit_intent(...)` is the submission path that
keeps the two together across restarts, so replay protection
survives a restart. A caller who bypasses the store and persists
only the ledger, resetting nonces, still re-opens replay -- the
store path exists so nobody has to. The crypto is pure-Python
prototype code (no side-channel hardening); test keys only.

## Forced exit (emulated)

`request_force_exit` / `cancel_force_exit` / `execute_force_exit` in
`token_ledger.py` emulate the section 9 censorship escape: the vault
user (the DLC party — a SATD holder who is not the vault user holds
fungible SATD and has no claim on this vault's leg) records a
request, which opens the 7-day window without freezing the vault,
and executes after the deadline. Execution has exactly the economics
of a full redeem of the remaining gross notional — same 10 bps fee,
same split, same ceil haircut — so forced exit is never a fee dodge,
only a censorship escape; the BULL2 series is burned with holder
claims recorded and the vault closes with reason `force_exit`. If
the sequencer does include a full redeem or a close during the
window, the pending request is cleared as moot; a partial redeem
leaves it pending; a roll transfers it to the successor vault with
the same deadline, so rolling cannot defeat or reset the window.
The circuit breaker never blocks requesting, cancelling, or
executing. All three actions are user-signed intents (above). The
timestamps are attested values under a monotonic ledger clock, not
L1 block time: a lying clock defeats the window in this emulation,
and L1 anchoring of the request is what makes the window real.
Forced exit records the exit claim and closes the vault; the BTC
payout still needs the oracle attestation and the L1 DLC settlement
— no BTC moves here, and demonstrating the path on the target
rollup's testnet remains a pre-deployment gate (DECISIONS.md).

## Run the tests

```bash
python3 -m unittest discover -s prototype/engine/tests -v
```

## Limits (read before trusting any of this)

- Emulation only: no Citrea deployment, no contract, no token, no
  real funds, no audit.
- User actions require signed intents (above) and nonce state is
  persisted atomically with the ledger by `engine_store.py`, but
  sequencer-side operations (activation, roll, stability fee,
  haircut, breaker) are still trusted-sequencer calls.
- A `lock_proof_id` alone is an opaque attestation string in the
  undeclared regime, stated in the ledger's own state; under the
  genesis birth-proof regime (`birth_proof.py`, below) every mint and
  roll instead carries a pinned verifier's certificate the engine
  re-derives and binds to the exact birth. Nothing here checks that
  BTC was actually locked either way: the chain check is the
  verifier's (the bridge's emulated chain, the funding tracker's node
  evidence), and a pinned key signing a fiction is a compromised
  verifier, named as such. One lock proof births once in both
  regimes.
- The fund is split by unit: pending SATD fees (sweep due above
  0.25% of supply) and a BTC reserve in satoshis. The sweep price
  and L1 proof are attested inputs here, not verified chain facts.
- Keeper/oracle pools accrue their 30%/20% shares; paying individual
  keepers/oracles against proofs is not modeled.
- No admin functions exist by design: no mint without activation, no
  balance editing, and pause/rotation/halt enter only as sequenced
  attested input events (`issuance_state.py`) that can stop births,
  never redemption. A lying sequencer can halt issuance with a false
  verdict — terminally, which is the stated cost of attestation
  until the verified bridge replaces it.
- The persistence checksum is integrity protection against corruption
  and tamper detection, not authentication: anyone with write access
  can recompute it. `VaultBridge.from_dict` plus the nonce ledger
  fingerprint still constrain a forged file to states the event log
  derives with nonce state bound to that ledger, so pairing an old
  nonce map with a newer ledger is caught; but a forger who
  recomputes checksum and fingerprint can still lower a nonce
  against the genuine ledger, or substitute a different
  self-consistent history. Preventing that needs signed state or an
  external anchor.
- Rollback to an older valid state file (for example restoring a
  backup) is undetectable from the file alone -- and the older file
  carries older nonces, so intents spent after that generation
  would replay against it. The generation counter only helps a
  caller who remembers the last generation it saw.
- Persisted state is not encrypted. It holds no secrets (account ids
  are public keys), but it is readable by anyone the 0600 file mode
  admits.
- Persistence is single-host, single-writer emulation: not Citrea or
  rollup persistence, no data availability, no L1 anchoring. The
  forced-exit window runs on attested timestamps, not L1 time (see
  above). `flock` is advisory (cooperating processes only;
  same-user direct edit/replacement and NFS/multi-host sharing are
  not excluded), check-then-use races between the filesystem
  checks remain, a sticky shared directory still exposes file
  names and lets others squat on not-yet-created names (denial of
  service, never silent adoption), and a stale hard link/copy left
  behind by an atomic-replace write is still just an older valid
  ledger under another name (the rollback limit above).

## Audit remediation 2026-12-17 (economics)

`record_l1_settlement_without_roll` books an attested L1 settlement
with no successor: remaining notional becomes an escrow obligation
backed by the holder leg, any shortfall enters a socialised loss
pool that every later redemption (vault, escrow, close, forced)
bears pro-rata regardless of order, and the HP leg is distributed
to BULL2 holders of record -- a seller who walks away keeps none of
it. `request_forced_redeem`/`execute_forced_redeem` give any
secondary holder a FIFO forced redemption clocked in Bitcoin block
height (1,008 blocks), consuming the oldest vaults first.
`supply_cap.py` is the autonomous cap state machine (no admin key;
its depeg input is attested, which is its stated limit), wired into
mint on 2026-12-17: `activate_vault` refuses a mint that would take
total supply, system accounts included, past the tier, while rolls,
redemptions and closes are never gated; block heights never regress;
and a loss the ledger itself books (draw, haircut, socialised loss)
dirties the clean clock until a heighted adverse record restarts it.
The second gate is `stake_coverage.py` (2026-12-17): under a regime
declared at genesis or not at all, mint and roll are charged against
disjoint bonded shards by the tribunal contract's summed rule
(`ceil(coverage / threshold)` per judge, parity-pinned to the
Solidity and to the security profile's 1.5 margin), exposure is the
whole lock in satoshis -- 2C plus buffer -- at a dated price
attestation refused when stale, future or backwards, liability must
outlast the cycle plus a week, a roll is charged beside its
predecessor, and bonds do not leave from under live coverage. A
ledger that never declares the regime says so in its state: the
Phase 1 bridge records carry no shard, bond or price yet, so making
coverage the only regime is that integration, not claimed. Bonds and
prices are attestations, and depeg is still an attested event. Tests:
`tests/test_stake_coverage.py`.

The third gate is `issuance_state.py` (2026-12-17): pause, oracle
rotation and the incident halt as one explicit state machine, built
from the conditions the documents already declare. States: `NORMAL`,
`PAUSED_BREAKER` (section 5.4; mint only, rolls and exits open, and
resume is only the declared attested transition — no silent timeout
on an attested clock), `PAUSED_ORACLE_SET_FAILED` (a set that keeps
conflicting; the section 5.5 fallback is settlement only, so mint
and roll refuse until a rotation completes), the combined pause, and
`HALTED_ADJUDICATED_THEFT` (terminal, no resume method, per the
security profile; exits stay open, a second verdict on another vault
still records, the same vault is never judged twice). Rotation is
announce-with-audit-note, timelock (1,008 blocks, a declared policy
constant — the documents require the timelock, not the duration),
atomic switch of one current-set pointer: retired and not-yet-active
sets issue nothing, existing vaults keep the set recorded on them,
and cancellation exists only before the effective block. Events are
strictly sequenced: gaps and rewritten payloads refuse, an exact
replay is an idempotent no-op (a replayed resume never resumes a
later pause), a refused transition consumes no sequence number, and
the state persists inside the store envelope, so a restart forgets
neither a halt nor a timelock. The oracle set is declared at genesis
or absent, like coverage: the bridge does not forward `oracle_set_id`
yet, so an undeclared ledger says so and rotation is unavailable
rather than decorative, while breaker and theft halt work in both
regimes. What it is not: no oracle signature is checked and no
tribunal verdict is verified — the verdict is an attestation, and
the module states the asymmetry plainly (the switch can only stop
births, terminally; abusing it griefs growth, never holders) instead
of calling it proof. Shard-level bond freezing stays in the tribunal
records, depeg pauses scaling only because no document makes it
pause issuance, and making either regime mandatory waits on bridge
records carrying shard, price and oracle set. Tests:
`tests/test_issuance_state.py`, including the full state × event
tables written from the documents. Store format is version 6 for the
new ledger shape. All of this
is emulation over attested proofs: the L1 half requires CET legs
paying escrow addresses and an inclusion-proof queue, which this
engine does not verify. Tests: `tests/test_audit_remediation.py`.

The fourth gate is `birth_proof.py` (2026-12-18), closing the raw
door the funding minter named: measured before it, a direct
`activate_vault` with an invented string minted 1,000,000 cents, the
identical string minted a second vault to 2,000,000, and `roll_vault`
birthed a successor on another invented string. Under a regime
declared at genesis or not at all -- pinned secp256k1 verifier keys,
a confirmation floor of six the declaration cannot lower, no off
switch, no redeclaration -- mint and roll require the verifier's
certificate over exactly the resolved birth (kind, vault and
predecessor, accounts, notional, `txid:vout` outpoint, collateral
satoshis, terms hash, stability rate/cycle/buffer, depth, instant),
re-derived and signature-checked by the engine itself, replayed by
`audit()`. An opaque string, an unpinned key, a tampered or
mismatched field, a mint certificate in roll costume and a shallow
lock are refused whole, by name. The lock nullifier is unconditional:
one proof, one birth, even undeclared. An undeclared ledger says so
and refuses a certificate as decoration. What remains integration,
not claimed: the bridge's `_birth` still books on the bare outpoint,
so its ledger is undeclared until it pins a key and signs after its
own live check (the funding `LiveMinter` now does). Format v2
(2026-12-18) binds the ledger identity derived from the pinned
genesis -- deployment block, keys, floored depth and an
engine-generated nonce, never a caller label -- and the resolved
mint fee: measured before it, one certificate minted 1,000,000 cents
on each of two ledgers pinning the same key, the second at an unsigned
500 bps. A copy now refuses whole, a v1 certificate refuses, and a
genesis cloned entire shares the identity by construction, stated.
Format v3 (2026-12-18) binds coverage and the oracle set: measured
before it, one v2 certificate over a 22,228,615-sat lock, refused at
the honest price (charge 33,342,935 sats against a 4,000,000 bond),
minted 1,000,000 cents at a presenter-typed ten-times price (charge
3,334,295), and a certificate signed under oracle set A booked under
set B after rotation. V3 signs the gate's own derived charge record
(shard, judges, threshold, exposure/coverage/charge satoshis, price,
instants, liability) and the issuing set id and epoch, re-derived in
the same atomic booking; signed exposure must reach the signed lock,
so no price prices the lock smaller than itself, and v2 refuses
whole. Format v4 (2026-12-18) makes the verified-bond door this
door, as a genesis regime: measured before it, typed shard bonds of
1,000,000,000 sats per judge (no chain, key or lock) and a signed v3
certificate minted 1,000,000 cents against a 16,671,468-sat charge.
A ledger declaring `require_verified_stake_coverage` refuses pinned
registration, attested top-up and withdrawal by the gate itself;
shards exist only from judge-signed tribunal chains, every mint or
roll presents fresh tribunal evidence, the engine re-derives units,
outpoints, tip and satoshi bonds in the same atomic booking that
charges coverage, and the certificate signs that derived set with a
commitment hash re-derived at verify -- repriced, seized or forked
between signing and booking refuses whole, a flattered denomination
does not even build, v3 refuses whole, and `audit()` replay
re-validates the evidence in the event log. The attested regime
remains named and separately declared (its certificate signs
`verified_bonds: None`); the bridge caller still declares it and
syncs numbers it derived itself, so switching that caller is
bridge-area work. Limits, exact: no oracle keys exist here (pinned
id and epoch only), both prices are dated attestations (the bitcoin
price bounded by the lock, the bond-asset price by freshness), the
tribunal chain is labelled emulation, not a contract state proof,
no L2 or finality rule chosen,
seizure on a theft proof modelled 2026-12-18 to the depth the
emulation's evidence allows (judge-signed vault registration pinning
the authorized set and the L1 tip, a buried unauthorized spend
descending from that tip, threshold pinned-key signatures over the
exact transaction, signers seized whole in bond units with bounty,
capped compensation pool and mutual reserve conserved to the unit,
slashed keys frozen forever, seizure and terminal halt one atomic
step, the patient second theft paid from the reserve with its
shortfall stated; `tests/test_bond_seizure.py`) -- but no script, so
no collective slashing, no SPV relay or challenge window, and no
custody of tribunal units. Pool claims closed 2026-12-18, the
contract's shape (`TheftTribunal.sol`), nothing invented at seizure
time: beneficiaries and basis-point shares (at most 256, summing to
10,000) pinned inside the terms every judge signs, compensation
pro-rata and floored from the total fixed at sentence time so order
dilutes nobody and a shortfall stays a shortfall, floor dust to the
mutual reserve when the last beneficiary claims, the bounty pulled
per sentence by the presenter's key (a bare name is no longer
expressible); a claim carries no amount -- the claimant signs
(contract, kind, vault, theft transaction, claimant) and the gate
re-derives the entitlement, so inflated, partial and repeated
amounts are not expressible, replays across vaults, sentences, kinds
or contracts refuse whole, and the same authenticated claim again
pays nothing twice. Claims stay open under the terminal theft halt
deliberately (the seizure halts issuance; blocking claims would
strand the victims the sentence exists for, as exits stay open), the
reserve has no claimant, claim state serializes and `audit()` replay
re-derives every payment (`tests/test_pool_claims.py`). Residues,
exact: a paid balance is engine accounting over units this engine
cannot move -- custody and the real transfer are the contract's, and
no bridge between the two exists; beneficiaries are static, the
contract's own named simplification (no holder snapshot at theft
time, the judges' consent is the filter); nothing forbids a slashed
judge in a signed beneficiary set or a thief presenting their own
theft for the 1%, because the contract forbids neither; state
serialized before claims keeps its pool unclaimable and a bare-name
bounty unauthenticatable; the bridge caller still does not register
vaults, present proofs or carry claims. Seizure prices attested
(they move only the pool-versus-reserve split, never a seized unit),
a cloned genesis is that ledger, custody and funding-side rolls
remain.
Tests: `tests/test_birth_proof.py`, `tests/test_birth_coverage_oracle.py`,
`tests/test_birth_verified_bonds.py`.

## The wired path, where the regime is mandatory

The statements above describe this engine raw, and the Phase 1 bridge:
coverage and the oracle set declared at genesis or absent, prices and
proof ids attested. `prototype/bridge/engine_wiring.py` (2026-12-17)
is the emulated path where that stops being optional: pinned oracle
set, Round 0 roster and bonded shards at construction, no flag, and
mint and roll only against a sequenced record whose L1 lock the bridge
verifier checks whole, whose price re-derives from signed Round 0
proposals and a quorum certificate, and whose shard judges all signed
a consent binding the vault, outpoint, terms and evidence. A stale or
forged price, a ghost or wrong shard, a divergent set, a replay, a gap
and a roll that does not spend its predecessor are all refused, and a
refusal burns no nullifier. It chooses no rollup. Escrow, burns and
forced exit against engine balances, rotation to a new pinned roster,
the stress window, verified tribunal bonds, censorship and custody
stay open there, stated in that module; nothing in the raw paths above
becomes covered by association.

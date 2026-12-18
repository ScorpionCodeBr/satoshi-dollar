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
- **Live-vault forced settlement is not demonstrated.** Exits pay
  from funded escrow; an exit with no escrow behind it stays a claim.
- **The verifier is a full node** of both emulated chains.
  Light-client verification depends on the real L2's proofs.
- **Not wired into the engine.** Supply cap, fees, buffer and BULL2
  live in the engine, which still books attested proof ids until an
  integration front replaces them with this verifier. That wiring,
  and a real rollup testnet exit, are what remain of gap 7.
- **Persistence rollback.** One checksummed atomic file; restoring an
  older copy un-burns nullifiers. No external monotonic witness,
  same declared limit as the evidence burn store.

No real money, no mainnet, no deploy, no token. Test keys only.

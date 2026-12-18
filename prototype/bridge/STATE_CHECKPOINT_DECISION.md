# Signed L1 state checkpoint, and what it is not

Internal technical decision, 2026-12-18. Emulation only: no real
money, no mainnet, no deploy, no token. This chooses no L2, no
finality rule and no wrapped-BTC direction; those are the author's,
undecided.

## The residue and the measured gap

`THEFT_WIRING_DECISION.md`: correctness bought with whole chains,
"a state proof replacing whole chains is the production shape
nobody has built". `CHAIN_CAP_DECISION.md` bounded that shape; it
did not replace it. Measured before this change, shared CPU, best
of three: validating 3,001 coinbase blocks whole 0.121 s, paid
again at every restart, birth and audit, linearly in the chain.
Nothing could resume from a state already verified.

## What was built (`state_checkpoint.py`)

The L1 state at one tip — UTXO set, every txid seen (without it a
suffix could re-mine a prefix transaction the whole chain refuses),
tip height/hash/timestamp — canonically encoded, state-hashed, and
signed BIP 340. The verifier pins the key out of band (a checkpoint
naming its own key proves only that someone signed it), checks
ceilings by length, every entry, the state hash and the signature,
then replays only the suffix through the whole chain's own
`validate_block` and `apply_block`, extracted in `chains.py` so
there is one copy of every rule and the cheap path cannot drift
weaker. Whole-chain validation calls the same two functions;
equivalence is tested against replay from the pinned genesis as an
independent oracle, UTXOs and seen set both.

Rollback and forks: the verifier's floor is the last accepted tip.
Below it refuses, at it must be the same header hash, above it must
prove descent with the headers alone (linkage, pinned difficulty,
timestamps, proof of work) ending at the signed tip. A validly
signed fork therefore refuses against a kept floor.

Ceilings, declared like the chain's and refused by length before
hashing: 64,000,000 bytes (a quarter of the store ceiling),
250,000 UTXOs, 500,000 txids, checkpoint plus suffix within the
100,000-block chain ceiling. Emulation ceilings, not proofs about
legitimate maxima: a larger state keeps whole-chain replay, refused
by name.

## The trust statement (the important part)

A signature is not a proof the prefix was valid. The key holder can
sign a state no chain produced, and a test demonstrates exactly
that, so this can never be read as a contract state proof, SPV, or
a validity/fraud proof. With the node's own key it is the trust a
node already places in its own verified database — no new trust.
From anyone else it is real, named trust in the signer. Therefore
nothing is wired into a birth, payout or store loader: whole-chain
replay remains the authority in every live path, and adopting a
checkpoint there is a separate decision taken with this statement
in front of it. The tribunal chain in every birth record — the
residue's original site — still travels whole, and its chain lives
outside this module; this slice does not claim to have replaced it.

## Measured, shared CPU, best of three

Difficulty 1 bit for the long chains (mining only; validation
hashes each header once whatever the difficulty), so validation
costs are the emulation's, mining time is not claimed.

- Confirmation-heavy, 50,011 blocks, 100 coinbases, 13,195,244
  chain bytes: whole validation 0.956 s; checkpoint (16,010 bytes)
  plus 10 suffix blocks 0.143 s — 6.7x, and the checkpoint cost is
  almost entirely the pure-Python BIP 340 verification floor,
  0.143 s alone. A 10,000-header ancestry proof on top: 0.302 s.
- Transaction-dense, 20,011 blocks, 20,000 UTXOs and txids,
  10,170,435 chain bytes: whole 0.730 s; checkpoint (3,131,410
  bytes) plus 10 blocks 0.366 s — 2.0x. The state is most of the
  chain when nothing is spent, and the numbers say so.
- Small chains lose, honestly: 501 blocks whole 0.018 s against
  0.141 s to verify a checkpoint; 3,001 blocks 0.109 s against
  0.153 s. Below a few thousand blocks the BIP 340 floor makes
  whole replay the faster path, and a caller should simply replay.
- Hostile: 250,001 UTXOs refused by length in under 0.001 s;
  64,000,001 bytes refused before parsing; deeply nested and
  non-canonical JSON are the named refusal.

Two optimisations, equivalence kept: the signature binds the state
through its hash instead of re-encoding megabytes, and hash shape
is checked by a C regex tested to accept exactly what
`chains.check_hex` accepts. No check was skipped to buy speed.

## Residues

- Not adopted in any live path, for the trust reason above; the
  birth record still carries the whole tribunal chain.
- Issuance-chain and tribunal-chain checkpoints are not built;
  issuance state retains every record, so its checkpoint shape is
  its own question.
- The seen-txid set makes a checkpoint O(transactions ever), not
  O(UTXOs): cheap replay, not small state. An accumulator with
  non-membership proofs is the real fix and is not claimed.
- No checkpoint key custody, rotation or threshold signing; one
  test key. A floor kept only in memory rolls back with the
  process — persisting it monotonically is the same declared
  limit as the stores' rollback.
- The real contract state proof still waits on the author's L2
  direction. This is the emulation's cheap-replay shape, labelled.

No real money, no mainnet, no deploy, no token. Test keys only.

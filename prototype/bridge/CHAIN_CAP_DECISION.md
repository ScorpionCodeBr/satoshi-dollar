# Declared chain and store ceilings

Internal technical decision, 2026-12-18. Emulation only: no real
money, no mainnet, no deploy, no token.

## What the code actually had

`THEFT_WIRING_DECISION.md` named the residue: every birth's event
log carries the whole tribunal chain, so store size and load time
grow with the chain, "both unbounded in the chain's length (the
record already caps tribunal blocks at 100,000)". Inspection found
the 100,000 cap existed only in the birth record's shape check
(`engine_wiring.MAX_TRIBUNAL_BLOCKS`). Under it, nothing was
bounded:

- `chains.EmulatedChain.validate` capped no chain length (L1,
  issuance, or a tribunal chain presented anywhere else), no items
  per block, and no item size. Measured on the code before this
  change, under shared CPU: a block of 200,000 distinct 4-byte
  items validated and was accepted in 6.689 s; a single 20 MB item
  validated and was accepted; cost scaled with whatever the
  presenter chose. An input with no declared ceiling is unbounded,
  not fast.
- All four bridge store loaders (`bridge.py`, `engine_wiring.py`,
  `engine_exits.py`, `engine_rotation.py`) read the whole file and
  called `json.loads` unguarded: a giant file was loaded before any
  record cap could speak, and deeply nested JSON escaped as
  `RecursionError`, malformed or giant-integer JSON as a bare
  `ValueError` -- crashes, not the named refusal every other load
  failure here is.

Validation itself is linear in bytes (hashing, Merkle roots, set
scans); no quadratic or exponential path was found in it. The
defect was the missing ceiling, not the algorithm, so no
verification was weakened or skipped to buy speed.

## The ceilings, each derived from a published bound

All in `chains.py`, enforced by lengths alone before hex decoding
or hashing, on the verifier and on the producer (`add_block`), so
no producer here mines what no verifier will read:

- `MAX_CHAIN_BLOCKS = 100_000`: the birth record's already
  published tribunal ceiling, now the ceiling of every emulated
  chain and the single source `MAX_TRIBUNAL_BLOCKS` reads. No chain
  this system can use is longer than a record may carry, so this
  rejects no legitimate long chain the record would have accepted.
- `MAX_ITEM_BYTES = 100_000`: the CLI's Phase 1 raw-transaction cap
  (`prototype/cli/satd.py`). The largest legitimate item here is a
  pooled payout -- at most 64 coins and 257 outputs by
  `engine_exits` policy, roughly 33 KB of canonical JSON; a
  coinbase measures 118 bytes. About 3x headroom.
- `MAX_ITEMS_PER_BLOCK = 10_000`: `engine_wiring.MAX_MEMPOOL_TXS`,
  the bounded mempool snapshot. Producers here mine one item per
  block; bond batches are a handful.
- `MAX_BLOCK_ITEM_BYTES = 1_000_000`: ten maximum items, the CLI's
  1 MB evidence ceiling, so the item and count caps cannot multiply
  into a gigabyte block.
- `MAX_STORE_BYTES = 256_000_000`: a declared emulation ceiling,
  honestly not a proof about legitimate maxima. An empty block is
  262 bytes of canonical JSON (measured: 524,628 bytes for 2,001
  blocks), so a maximum-length empty chain is about 26 MB and the
  ceiling holds about ten such copies -- the
  whole-chain-in-every-birth shape. Size is refused from `fstat`
  before reading, and saving past it refuses before the atomic
  replace, so growth leaves the last loadable store standing
  instead of bricking it. The production shape remains the state
  proof `THEFT_WIRING_DECISION.md` names, not a larger number.
- `MAX_STORE_JSON_DEPTH = 64`: `prototype/engine/engine_store.py`'s
  published depth. Malformed, non-UTF-8, giant-integer and deeply
  nested stores are now each loader's named refusal.

## Measured, before and after

Shared CPU, so absolute times carry load noise and are not a parity
proof; the refusals are length checks and their cost does not scale
with the hostile payload beyond the list already in memory.

- 200,000-item block: accepted, 6.689 s -> refused in 0.0002 s.
- 20 MB item: accepted -> refused in under 0.0001 s.
- 11 maximum items in one block, a 200,002-block chain, and a
  256,000,001-byte store: each refused in at most 0.001 s, the
  store unread.
- Valid path unchanged in result: 501 empty blocks validated in
  0.102 s and 2,001 in 0.294 s before; after, a 101-block L1 chain
  with a coinbase validated in 0.0032 s, chains at the item cap and
  with 1,000-item blocks validate identically, and the existing
  bridge tests pass unmodified. The ceilings add `len` checks only.

## Limits, exact

- Replay is still whole-chain and linear in chain length up to the
  ceiling: a maximum-length chain in every birth is bounded now,
  not cheap, and about ten maximum empty copies fill the store
  ceiling. That is the emulation's declared end, reached by a named
  refusal with the last loadable store intact, not by an OOM.
- The ceilings bind this emulation's chains and bridge stores.
  Other prototypes keep their own published bounds; the engine's
  ledger event log is bounded here only through the store ceiling
  and the chain caps on what its events carry.
- A presenter can still spend a verifier's time proportional to a
  ceiling-sized legitimate-looking chain. Bounding that further is
  the state-proof design, not a cap.

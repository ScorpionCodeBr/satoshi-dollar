# Live at birth: re-derive here, never accept a certificate

Council decision, 2026-12-18. Labelled emulation only; no mainnet,
no real funds, no L2 or wrapped-BTC direction chosen (that remains
the author's open decision).

## The hole, measured

The funding side closed its mint gate first
(`prototype/funding/mint_wiring.py`: `observe()` then
`require_live()` at the mint instant, a 7,200-second tip-freshness
policy, one outpoint one birth) and named the seam exactly: the
bridge's `_birth` was not wired to it. Measured before this slice:
the bridge test world's chain, tip 1,129 days behind the wall clock,
minted 100,000 cents whole. Every freshness rule in `_birth`
compared chain times with each other (price fresh at funding, price
at most an hour old at the tip); nothing compared them with now, so
an internally consistent replay was a birth. `mint`/`roll` also
took no mempool evidence, so a lock output already being spent in
the operator's mempool was invisible by construction.

## Why not call the funding tracker, with numbers

The two emulations do not share a transaction, so there is nothing
honest to hand it:

- The bridge lock is canonical JSON with a tag script; its txid is a
  hash of that JSON. The funding transaction is Bitcoin bytes with a
  34-byte P2TR vault script; its txid is double-SHA256 of the
  stripped serialization. One lock cannot be both, and no field
  maps one txid to the other.
- Terms hashes commit different bodies (`satd-wired-terms-v2` over
  shard, oracle set, price session and breaker evidence, versus
  `SATD-GUARDED-TERMS-v2` over settlement scripts, guard keys and
  the CET fee); party keys are 32-byte x-only here and 33-byte
  compressed there; the vault id is record-named here and derived
  from keys, price, notional and creation time there.
- Even the satoshis disagree, by design on both sides: for
  1,000,000 cents at 9,000,000 cents/BTC the bridge lock must hold
  exactly 22,228,623 sats (ceiling exposure, 576-cent buffer) and
  the funding vault exactly 22,228,615 (floored collateral
  11,111,111 per side plus 6,393 buffer sats). Eight satoshis is
  small and fatal: both gates refuse any amount but their own.

Accepting the funding minter's `live_funding` certificate instead
was refused outright: a dictionary a presenter carries is an opaque
claim, the exact shape every gate here exists to reject. Booking
through `LiveMinter.mint` beside the bridge lock would mean two
different locks backing one supply in fiction. The honest
unification is one real Bitcoin transaction format under both
verifiers, which is a chain-replacement slice, not a wiring slice;
it stays named below.

## What `_birth` now does

Live is re-derived at the birth instant on the bridge's own verified
chain, for mint and roll alike, fail-closed, before any ledger state
moves and burning no sequence or nullifier on refusal:

1. `verify_lock` whole, unchanged: canonical work, inclusion, six
   confirmations, commitment, unspent outpoint, outpoint and vault
   nullifiers (a reused outpoint refuses here).
2. Freshness against the **operator's clock**, pinned at
   construction, never a per-record argument a presenter could type:
   tip at most 7,200 seconds old or future, the funding minter's
   published policy. No clock injected means the real wall clock,
   so an unconfigured system refuses stale evidence rather than
   skipping the check. A clock that does not return an integer time
   refuses the birth.
3. No birth at or after the consented liability end. Stated plainly:
   with a fresh tip and the coverage gate's own price-age rule this
   is defense in depth, unreachable in honest shapes today.
4. The operator's mempool snapshot, raw transactions parsed here:
   any transaction spending the lock outpoint or an input the lock
   spent refuses the birth; opaque ids, state strings, cached
   verdicts and unparseable bytes refuse it whole.

The re-derived facts (`live_at_birth`: observed time, tip time and
age, confirmations, mempool transactions checked, outpoint) ride in
the registry and the return value. Stores written before this slice
load unchanged; their older registry entries simply carry no
certificate, which is the truth about those births.

## Named residues, not hidden

- **One transaction format.** Until the bridge's tag-script chain is
  replaced by Bitcoin-shaped evidence (or the funding tracker reads
  the bridge's), the funding-only states have no bridge analogue:
  the six-hour funding window and free option (here the price must
  end within 600 seconds of the lock block, a tighter but different
  rule), anchor pins, CPFP packages, terminal double-spend abort.
  A confirmed-then-reorged lock is caught by canonical-chain
  adoption and the nullifiers, not by a tracker state machine.
- **The raw engine door stays open.** `TokenLedger.activate_vault`
  and `roll_vault` called directly still accept an opaque proof;
  closing that is the engine regime decision the funding module
  already named, outside this area.
- **Omission is undetectable.** A mempool snapshot that hides a
  known conflict, or a clock the operator sets wrong, is not
  catchable in any evidence format; the source must be the
  operator's own node and clock. Header times here are
  miner-claimed with no median-time-past rule, as the module
  docstring already states.
- Exits, escrow and redeems did not gain a wall-clock gate in this
  slice: they pay against verified chains whose staleness can delay
  or misprice, and whether the same freshness policy should bind
  them is a named next question, not silently assumed either way.
  **Answered 2026-12-18, `EXIT_CLOCK_DECISION.md`:** yes, the same
  policy at the exits' one `_canonical` choke point, because every
  exit rests on an absence a stale tip cannot prove and no exit
  expires, so freshness delays and never forfeits. The residues
  that remain are named there (mempool absence, the un-wired
  doors, censorship unchanged).

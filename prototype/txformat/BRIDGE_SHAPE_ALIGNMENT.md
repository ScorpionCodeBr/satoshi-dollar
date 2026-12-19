# The production caller, and the shape decision it cannot take alone

Round 2026-12-18aa, following DECISIONS 6 and
[BRIDGE_WIRE_DECISION.md](BRIDGE_WIRE_DECISION.md). Two things:
the correspondence now has a production caller in the doors that
book, and the economic-shape alignment is priced with numbers
instead of forced. The second is **decision material, not a
decision**: aligning the shapes moves satoshis between holder,
hedge provider and fund, and that is not a technical detail a
round may settle alone.

## The caller, exactly

No bridge path received wire bytes before this round, proved from
the code: `bridge.py`, `engine_wiring.py` and `engine_exits.py`
contain no reference to `bridge_wire`, `funding_v2` or a funding
plan's raw bytes, and the wired birth record carries terms, an
outpoint and evidence roots -- no plan. The real wire producers
live in `funding/`, `coverage/` and the Rust vault; the bridge
books JSON read from its own verified chain.

So the narrow entry point is wired into the closest real booking
paths, in `bridge/bridge.py` only:

- `Bridge.seed_wire_coin(bridge_id, wire_txid)` -- the one trust
  boundary, typed and bijective; nothing seeds implicitly.
- `verify_lock(..., wire=WireEvidence(...))`, and through it
  `mint` and `claim_lock_for_engine`: the lock book **read from
  the verified chain** (never a book the presenter also supplied)
  must correspond to the strict wire field for field, through
  parents seeded or already verified, after every book check and
  before any claim. The result carries `wire_txid`, read from the
  bytes.
- `fund_escrow(..., wire=...)`: the same, before a satoshi books.

`WireEvidence` (in [bridge_wire.py](bridge_wire.py)) carries bytes,
one expected scriptPubKey per output derived from the terms, and
the declared policy -- no parent mapping, no txid claim, no
tolerance. Bare bytes refuse by name, because accepting them would
default a locktime. Wire is never synthesized; the adapter still
contains no encoder and its pin test is untouched. The registry is
in memory and fail-closed: a restart forgets every pair, so a
wire-checked booking then refuses on the unregistered parent until
coins are re-seeded and parents re-verified -- never a stored
mapping trusted without the bytes that proved it. Persistence with
ceilings and restart re-verification remains named.

What this is not, said plainly: **no upstream caller supplies wire
yet.** The wired birth and exit paths still book the emulation
alone, because their records carry no funding plan and the
settlement shapes below do not correspond. The door is wired and
proved; its supplier is the remainder.

Proved in `tests/test_bridge_caller.py` on the real funding
producer, expectations from producer terms: a wire-checked mint
books and names the producer's own txid; no wire books exactly as
before; one satoshi moved in a change output the chain itself
accepts refuses and books and registers nothing; an unseeded
parent and bare bytes refuse by name; an escrow whose book truly
matches its wire books; today's bridge CET against the wire
settlement form refuses **in `fund_escrow` itself** as "book has 3
outputs, wire 5", books nothing, and the emulation path can still
book it after; hostile wire (150,064 bytes past the ceiling,
garbage, trailing bytes) and NaN/infinity/bool policies refuse by
name.

Measured cost (2026-12-18aa, shared machine, load about 8, best of
repeats): the seam inside the door 0.098 ms honest, 0.047 ms for
the oversize refusal and 0.051 ms for 100,000 bytes of junk, the
caps speaking before any parse. Whole `verify_lock` is several
milliseconds of chain re-validation either way under this
contention; the wire check is not its cost. No test was cut for
these numbers.

## The shapes, counted over the whole grid

Canonical terms run through both producers (mint 1,000,000 cents,
P0 9,000,000 cents, buffer 6,393 satoshis, vault 22,228,615;
bridge `cet_terms.presigned_grid_txs`, wire
`buffered_coverage.cet_payout`, the Rust waterfall mirror), all
603 outcomes, same 212-satoshi fee both sides so the anchor is
isolated:

| | bridge CET | wire settlement |
|---|---|---|
| outputs | 1 (tail-low), 3 (602) | 2 (tail-low), 4 (the 0.5x step), 5 (601) |
| order | holder escrow; HP leg **+ HP fee combined**; fund | holder escrow; HP leg escrow; HP fee; fund; **240 anchor last** |
| cost deducted | fixed 212 | declared fee + 240 |
| dust | a 1-satoshi leg is a book output | shares of 1..330 folded to the holder; holder at or below 330 refuses |
| scripts | tags + commitments | four **distinct** P2TR scripts, enforced distinct |

The five wire outputs are not three plus decoration:

1. **Holder escrow** -- the same claim both sides.
2. **HP leg escrow** and 3. **HP fee** are separate because they
   are different custody: `SettlementScripts` refuses repeated
   scripts precisely so escrows, HP fee and fund stay distinct.
   The bridge pays leg and buffer fee as one output to one
   commitment. Splitting the book needs a second tag, a second
   commitment, and a statement of who may spend each -- custody,
   not encoding.
4. **Fund share** -- same claim, but see who pays the anchor.
5. **The 240-satoshi P2A anchor** -- the fee-bumping handle. The
   bridge has no CPFP, so it never needed one; deleting it from
   the wire to make counts meet would delete the bumping path.

Who pays the 240, measured outcome by outcome at equal fee: in 601
outcomes the hedge provider alone (holder and fund unchanged to
the satoshi); at the 0.5x step, where the HP leg is already zero,
the buffer pays it split HP fee -192, fund -48; in tail-low the
**holder** pays it (-240, shortfall 240 larger). At the oracle
terms' declared 1,000-satoshi CET fee instead of 212, the same
pattern costs 1,028 (HP in 601, -822/-206 at 0.5x, holder in
tail-low). Aligning the bridge to the wire is therefore a
redistribution with a named loser per region, largest exactly
where the holder is already short.

Dust folding is invisible at canonical size (0 of 603 outcomes)
and dominant at small size: mint 100,000 cents folds in 602 of 603
outcomes (at most 187 satoshis to the holder), mint 10,000 in 601
(at most 63). Every folded satoshi is HP-fee or fund money paid to
the holder because relay policy would not carry it separately --
correct on chain, still a transfer the book does not make today.
And the wire refuses a holder leg at or below 330 satoshis
outright; the bridge books it. A minimum vault size hides inside
that refusal.

The fee itself disagrees in kind: the bridge fixes 212
(`CET_FEE_SATS`, "212 vB at 1 sat/vB"), the wire takes a
terms-declared `cet_fee_sats` (CLI default and floor 212, oracle
terms 1,000) -- and the signed buffered CET is **438 vbytes**
(Rust pin), so 212 satoshis is under 0.5 sat/vbyte for the
transaction that would actually broadcast. Whichever shape wins,
the fee constant is stale for the buffered form; that is a pricing
decision with a relay floor, named here and not taken.

The lock diverges more quietly: the wired bridge lock is one vault
output; the funding plan is four (vault 22,228,615, user change
493,337, HP change 399,730, anchor 240, fee 300 on the oracle
vector). `verify_lock` already accepts the four-output book -- it
judges the vault vout and conservation is the chain's -- which is
why the wire-checked mint above works today. What does not exist
is a birth that **produces** that book: exposure checked to the
satoshi, changes and anchor booked, scripts derived per role.

## What aligning costs, and the options

Changing the bridge CET changes every one of the 603 presigned
transactions per vault, hence presigned-set commitments,
judge-signed authorized sets, checkpoints and stored ids
(271 references to the CET terms functions across 33 files, tests
included), plus the compelled and recovery exit paths that
re-derive three outputs, escrow vout assumptions, and the fund
sweep. It is a migration with a version story for vaults already
born, not an edit. Changing the wire instead (drop the anchor,
combine the HP legs) gives up CPFP bumping and the escrow/fee
custody split the Rust vault enforces, and invalidates the regtest
proofs of the buffered form.

Options for the author, with the recommendation first:

- **A. The wire is the economic truth; the bridge book aligns to
  it** (recommended). One waterfall, anchor and dust included, HP
  custody split, fee declared in terms and repriced for 438 vbytes.
  Cost: the migration above, and the redistributions measured here
  become the design's stated economics -- holder pays the anchor
  in tail-low unless the author decides otherwise, which is
  exactly the sub-decision to take explicitly.
- **B. Keep both, correspondence only where they already agree**
  (today). Funding can be wire-checked now; settlement never can.
  The emulation stays a logic test whose satoshis differ from the
  chain's by the numbers above, stated forever.
- **C. Simplify the wire to the book.** Cheapest bookkeeping,
  loses the anchor and custody split; not recommended.

Sub-decisions inside A, none taken here: who pays the anchor in
tail-low; the CET fee rule and floor for 438 vbytes; the minimum
vault the dust refusal implies; HP fee custody in book terms;
migration for already-born vaults. No real money, no mainnet, and
the frozen accrual rule, rollup/L2 and wrapped-BTC directions are
untouched.

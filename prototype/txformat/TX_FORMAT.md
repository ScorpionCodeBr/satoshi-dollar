# One transaction format: what is agreed, what diverges

Evidence round, 2026-12-18. The residue was "one transaction format
across bridge, funding, regtest vault and FROST". This file is the
inventory and the verdict; [oracle.py](oracle.py) is the independent
parity oracle and [tests/test_txformat_parity.py](tests/test_txformat_parity.py)
pins every claim below against bytes produced by importing the real
producers. The reference rules are Bitcoin's own serialization rules.
The evidence round edited no module; **round 2026-12-18w then fixed
D1/D2/D3/D4 and the chain-parser half of D5/D7/D8 at their owners,
and guarded D11's boundary without flipping stored ids** -- each
item below now states what closed and what residue stays named, and
the parity tests were updated in the same round, never deleted.
**Round 2026-12-18x then closed D6, D9, D10, the frozen-form
residues and the offset witness splice at their owners, and round
2026-12-18y closed D7's signed version (the unsigned readers were
the wart), the rehearsal splices and the tracker's discarded
witness.** **Round 2026-12-18z then took the bridge-to-wire
decision** ([BRIDGE_WIRE_DECISION.md](BRIDGE_WIRE_DECISION.md),
DECISIONS 6): the JSON is a permanent emulation boundary, wire is
the only authority where real wire exists, and the seam is a
checked correspondence -- books verified against strict wire or
derived from it, wire never synthesized from JSON. The first slice
is landed and tested; the economic-shape alignment it exposed is
the named remainder.

## The short answer

There is not one format today. There are three, plus one absence:

1. **Bitcoin wire bytes**, spoken by funding, coverage, guard,
   regtest, the CLI, the Rust vault and the Solidity tribunal — with
   nine separate parsers that agree on every honest transaction and
   disagreed on eleven hostile or edge shapes (D1–D11 below; the
   chain-evidence half closed 2026-12-18w, the frozen-form half
   2026-12-18x, residues named per item).
2. **The bridge emulation's canonical JSON**
   (`bridge/chains.py:462` `encode_tx` / `:468` `decode_tx`): exactly
   one encoding, duplicate keys and reordered keys refused, but not
   Bitcoin bytes, no scripts, no sequences, no locktime, no witness,
   vout capped at 10,000, and its txid (`item_id`, `chains.py:183`)
   is the double-SHA256 in **internal** order while every Bitcoin
   txid in the repository is display order (D11; stored order kept
   on purpose 2026-12-18w, the boundary now typed and guarded). A bridge lock and
   the regtest vault transaction it stands for are therefore two
   different objects with two different names; since 2026-12-18z a
   checked correspondence relates them where real wire exists
   (`bridge_wire.py`), and nothing synthesizes one from the other.
3. **PSBT**, inside Rust only (`satd-vault/src/tx.rs`, side funding),
   never crossing into Python.
4. **FROST has no transaction serialization at all** — verified by
   inventory, not assumed: `prototype/frost/` signs messages and
   sighashes other modules build. The same holds for keeper,
   satd-oracle, judges (Python), backtest and remediation.

## Inventory

Wire parsers (9):

| Parser | Reads | Strictness, in one line |
| --- | --- | --- |
| `funding/confirmation_tracking.py` `parse_tx_any` | witness + legacy | canonical varints, flag exactly 1, no empty lists, consensus shape since 2026-12-18w (no duplicate outpoint, no superfluous witness, values inside the money supply), 4,000,000-byte cap; witness stacks kept since 2026-12-18y; coinbase/version caller policy |
| `cli/satd.py:1376` `_raw_tx_txid` | witness + legacy, txid only | the strictest: canonical, version 1..3, no coinbase, no duplicate outpoint, no superfluous witness, money supply, 100,000-byte cap, signature material required except one declared, exactly-empty P2A anchor input (`--anchor-input`, D4) |
| `judges/contracts/src/BitcoinSPV.sol:302` `parseTx` | witness + legacy | canonical, flag exactly 1, non-empty lists, counts bounded by length, trailing refused; no size cap beyond gas |
| `regtest/btc_proof.py` `parse_tx_at` | witness + legacy, blocks | canonical varints, flag exactly 1, counts bounded before any loop, consensus shape, named `ValueError`s since 2026-12-18w; 4,000,000-byte block-weight cap and D9 closed 2026-12-18x; its signed version was the consensus reading all along (D7, 2026-12-18y) |
| `funding/verify_funding.py` `parse_tx` | frozen legacy only | canonical, marker refused by name, consensus shape, 100,000-byte Phase 1 cap since 2026-12-18x |
| `coverage/guard_crypto.py` `_parse_tx` | non-witness CET only | canonical, marker refused by name, consensus shape, 100,000-byte cap since 2026-12-18x |
| `coverage/buffered_coverage.py` `_parse_outputs` | non-witness CET only | canonical, marker refused by name, consensus shape, 100,000-byte cap since 2026-12-18x; exact-byte equality still decides the rest |
| `funding/funding_cpfp.py` `verify_anchor_cpfp` (inline) | non-witness child | canonical varints since 2026-12-18w (D2), 100,000-byte cap since 2026-12-18x; duplicates/outputs/values owned by its exact-equality checks |
| Rust `bitcoin` crate 0.32 | builds, never deserializes | `satd-vault` constructs `Transaction` values and serializes; no wire bytes are ever parsed back in Rust |

Wire producers (Python): `funding_v2.FundingPlan.raw`,
`funding_v2.expected_initial_refund` (`funding_v2.py:574`),
`buffered_coverage._raw_tx` (`:308`),
`buffered_guard.roll_transaction` (`:296`, also the roll tracker's
bytes), `funding_cpfp.CpfpChild.raw` and
`assemble_child_witness` (`:221`), and two rehearsal witness builders
(`regtest/rehearse_funding_builder.py`,
`regtest/rehearse_subset_tail.py`) that parse with the strict
frozen-form reader before splicing since 2026-12-18y. Rust producers: `tx.rs` (CET, two-input CET,
refund, partial refund, side funding PSBT), `guarded.rs:495`
`spend_tx`, `buffered.rs` (CET/refund/roll), `bond.rs:673` `bond_tx`.
Compact-size encoders: six in Python (`funding_v2.py:418`,
`buffered_coverage.py:286`, `confirmation_tracking.py:178`,
`btc_proof.py:78`, `buffered_guard.py:288`, `guard_crypto.py:235`),
one leaf-only (`guard/taproot_scripts.py:157`, refuses past 65,535),
two rehearsal lambdas. Txid helpers are re-implemented in at least
seven modules; all agree on honest bytes.

## What is agreed, pinned by test

- Every honest legacy vector — funding plan, CET, initial refund,
  roll, CPFP child, and all four Rust-printed CETs read from their
  existing pin in the coverage tests — parses **field-for-field
  identically** in all six importable parsers: version, inputs
  (outpoint, scriptSig, sequence), outputs, locktime.
- Witnessed CET and witnessed CPFP child agree between the reference,
  `btc_proof` and the tracker, txid included; the CLI agrees on the
  witnessed CET's txid. The frozen-form parsers refuse those shapes
  rather than misreading them.
- One txid: producer, tracker, regtest reader, CLI and reference all
  name the same honest transaction the same way, witness stripped.
- Trailing bytes are refused by every parser, CLI included.
- The six compact-size encoders agree on every value inside their
  ranges; the bridge JSON has exactly one encoding.
- Rust bytes are the same wire format: version 2, one input, anchor
  last at 240 sats, stripped form identical to the printed bytes.

## Divergences, named

Severity is about consequence inside this design, not style.


- **D1 — closed at every owner (2026-12-18w, last reader
  2026-12-18x).** `btc_proof` refuses non-canonical varints, bounds
  counts by the bytes present before any loop, and raises named
  `ValueError`s instead of `struct.error`/`OverflowError`/
  `IndexError` crashes; with canonicity enforced, `stripped_tx`
  re-encoding is the identity on parsed bytes, so no txid is
  reassigned. `buffered_coverage`'s reader, the one residue, now
  refuses both bent widths by name instead of being read loosely
  and caught later as an unexplained divergence.


- **D2 — closed 2026-12-18w.** The CPFP verifier's inline reader is
  canonical at every varint position; bent bytes refuse by name end
  to end and the honest child still verifies under its own txid.


- **D3 — closed 2026-12-18w.** `btc_proof` requires segwit flag
  exactly 1, like tracker, CLI and Solidity.


- **D4 — settled by layering 2026-12-18w.** The bytes do not show
  the previous output, so signature material is caller policy for
  exactly one declared input (`--anchor-input`): that input must be
  exactly empty, every other input still needs material, and
  `--expect-txid` still binds the hex. Undeclared still refuses as
  an unsigned draft. The declaration is not proof the coin is an
  anchor -- the node judges that, and a misdeclared draft is refused
  there, never confirmed by this gate.


- **D5 — closed (chain 2026-12-18w, frozen 2026-12-18x).** No
  parser accepts the empty or the outputless transaction; the
  parsers say so themselves instead of their callers re-checking.

- **D6 — closed 2026-12-18x.** The crafted marker shape (flag read
  as an output count) that came back from `verify_funding` as a
  plausible zero-input transaction paying 5,000 sats now refuses by
  name at all three frozen-form parsers: a zero input count is the
  witness marker or an empty transaction, and neither is the frozen
  form.

- **D7 — closed 2026-12-18y, and `btc_proof` was not the wart.**
  The all-ones value is refused everywhere as outside the money
  supply (2026-12-18w/x). For the version, the evidence round had
  the direction backwards: Bitcoin serializes `nVersion` as a
  **signed int32**, and this repository's own CLI gate already read
  it signed (`cli/satd.py`, `signed=True`, refusing outside 1..3),
  so parity meant moving the unsigned readers, never the consensus
  truth. It is not cosmetic: all-ones unsigned is 2^32-1, which
  passes a `>= 2` BIP 68 gate that -1 fails, and logs and error
  messages named a version no node would name. Now the reference,
  tracker, `verify_funding`, `buffered_coverage`, the CPFP verifier
  and Solidity (`ParsedTx.version` and the header's, both `int32`
  with two's complement spelled out) read signed; `guard_crypto`
  keeps the four bytes the sighash wants and the oracle reads them
  signed; Rust never deserializes. Pinned at -1, -2^31, 2^31-1, 0,
  1, 2, 3 in every importable parser and at the boundaries in the
  contract tests, with re-serialization the identity and the txid
  unmoved (the tracker's strip was the place a signed parse would
  have crashed on an unsigned `to_bytes`). Which versions are
  acceptable stays caller policy exactly as before: the CLI refuses
  -1 by name, frozen forms still demand 2, chain readers still
  report what a block carried.


- **D8 — consensus shape at every parser (chain 2026-12-18w,
  frozen 2026-12-18x).** Duplicate outpoints and over-supply values
  (per output and summed; the summed shape is a mutation since this
  round) are refused by `btc_proof`, the tracker, the CLI and all
  three frozen-form parsers; superfluous witness (BIP 144) where
  witness is read. Coinbase shape and version stay caller policy on
  purpose -- the tribunal needs coinbases, version is relay policy
  -- refused only by the CLI gate, and the parity tests still pin
  the coinbase and version-zero shapes as accepted everywhere else.
  Layering, not the CLI copied everywhere: no guard is asked to
  sighash a transaction no block can contain, and no tribunal
  reader lost a coinbase to get there.

- **D9 — closed 2026-12-18x.** `btc_proof.witness_commitment`
  accepts 38 bytes or more and returns exactly bytes 6..38, as
  Bitcoin and `BitcoinSPV.sol` do; highest matching index still
  wins, 37 bytes or a bent prefix still none. A 39-byte commitment
  is no longer a commitment on chain and in the contract that the
  Python extractor cannot see.
- **D10 — closed 2026-12-18x, by layer, not by one number.** The
  two existing caps were each right for their layer, so the uncapped
  parsers joined their own instead of a third value being invented:

  | Layer | Cap | Why that number |
  | --- | --- | --- |
  | frozen form (`verify_funding`, `guard_crypto`, `buffered_coverage`, CPFP verifier and assembler output) | 100,000 bytes | the CLI broadcast gate's Phase 1 cap. Witness serialization is never shorter than the frozen form, so nothing that could broadcast is refused — lossless, not merely generous. Largest fixed honest shape 236 bytes (five-output CET/refund, measured), funding 210 bytes at two inputs and 41 bytes per input after that, so the cap is a 423x margin on fixed shapes and still admits about 2,400 funding inputs |
  | chain evidence (`btc_proof` transaction and block, tracker) | 4,000,000 bytes | block weight: weight is three times the stripped size plus the total, never below the raw count, so no mined transaction or block passes it. A theft transaction owes the design no shape, so the tribunal's reader keeps the consensus bound, never the design's 100,000 |
  | reference oracle | none, on purpose | it is the yardstick that judges the caps; capping it would hide what the others refuse |
  | Solidity `parseTx` | none added | gas is the bound, and a 4,000,000-byte clause would be dead code: calldata alone at 16 gas per byte prices 100,000 bytes at 1.6M gas before any parsing. Stated as design, not silently uncapped |
  | Rust | n/a | never deserializes wire bytes |

  Refusal is by name and before any parse or hash work; exactly at
  each cap still parses, one byte past refuses, pinned by test at
  100,000/100,001 and 4,000,001. All six compact-size encoders now
  write the 8-byte form (`buffered_guard._varint` and
  `guard_crypto._compact` were the two raising `OverflowError` past
  2^32-1), pinned at 2^32 and 2^64-1. What a per-transaction cap
  does not bound, stated: a caller already holding 603 submitted
  CETs holds the bytes before any parser speaks — each is now
  bounded before parse work, the bundle's total size is the
  transport's problem, not this parser's.
- **D11 — stored order kept, boundary guarded 2026-12-18w**
  (`bridge/ID_ORDER_DECISION.md`). Stored item ids do not flip:
  they sit inside hashed transaction inputs, judge-signed
  authorized sets, nullifiers and checkpoints, so a flip breaks
  every existing chain and signature while canonical JSON still
  names no Bitcoin transaction. `BridgeItemId` and `DisplayOrderId`
  are distinct types with explicit conversion and a labelled data
  form; `require_bridge_item` and `proof_for` refuse a display-order
  copy -- typed, smuggled or bare -- as a named byte-order mismatch
  instead of the silent `None` measured before. Bridge-to-wire
  unification was decided 2026-12-18z as a checked correspondence,
  not a conversion ([BRIDGE_WIRE_DECISION.md](BRIDGE_WIRE_DECISION.md)):
  a display-order bridge id is still the name of a JSON item printed
  the other way, a `WireTxId` is a third type again, and only a
  verified pair relates them.

The offset splice closed 2026-12-18x with the rest:
`assemble_child_witness` parses with the strict frozen-form reader
before splicing, so anchor-only garbage refuses by name instead of
returning unchanged, a 254-input child (0xFD count the old `raw[4]`
splice refused outright) assembles and reads back stack for stack,
an empty bumper stack, a non-bytes witness item and an over-cap
assembly all refuse, and honest bytes are byte-identical to the old
splice with the txid unmoved. That input 0 really is the anchor and
what the sequences say stay caller policy — `verify_anchor_cpfp`
against a plan decides that.

The two residues that paragraph used to name closed 2026-12-18y.
Both rehearsal witness builders parse with the strict frozen-form
reader first and demand their own known shape (version 2 signed,
exactly one input, empty scriptSig, bytes items): a two-input
transaction no longer comes back with one stack for two inputs,
trailing, bent, scripted or already-witnessed bytes refuse by name
instead of as an unexplained Core refusal, a witness item past
65,535 bytes encodes instead of crashing a two-byte varint lambda,
and honest bytes are byte-identical to the old offset splice with
the txid unmoved. And the tracker keeps the witness it parsed, one
stack per input (empty stacks legacy), identical to the reference
and to `btc_proof`, so two witness variants of one txid are
distinguishable in the parse itself. Kept is not verified, stated
and pinned: no tracker verdict reads the stacks — a mined txid was
judged by consensus, and the block's txid merkle tree does not
commit to the witness presented beside it — so a garbage-witness
variant of a mined transaction still classifies by its stripped
bytes, exactly as before; witness attribution remains the
tribunal's commitment-checked business, not the tracker's.

## The shared format, stated from evidence

What every honest producer already emits, and what a single shared
parser would have to say — a description, not an adoption:

- Version 2, little-endian; legacy form for everything pre-signed
  (funding, CETs, refunds, roll, child), witness form only at
  broadcast, marker 0x00 and flag exactly 0x01.
- Canonical compact sizes everywhere; counts bounded by the bytes
  present before any loop.
- Inputs: internal-order prev txid, vout, empty scriptSig for every
  SATD-built input, sequence per role (final for funding,
  0xfffffffe for CET/roll/refund, 0xfffffffd for the CPFP child).
- Outputs in producer order, anchor (240 sats, `51024e73`) last
  where the design carries one; locktime 0 except refunds.
- Txid: double-SHA256 of the stripped bytes **as serialized**,
  display order in text, internal order only in fields that say so.
- Refusals a shared parser should own: non-canonical varints,
  trailing bytes, empty lists, duplicate outpoints, superfluous
  witness, over-supply values, a declared size cap. Since
  2026-12-18x every production parser owns all of those that its
  layer can see, with the cap declared per layer (D10) rather than
  common — the one place the evidence says one number would be
  wrong in both directions.
  Coinbase shape and signature material are caller policy (the
  tribunal needs coinbases; the anchor child has no signature),
  which is how D4 and D8 were in fact settled -- by layering, not
  by copying the CLI everywhere.

The bridge JSON cannot join this format by renaming: it has no
scripts, sequences, locktime or witness, and its ids run the other
way (D11). That design decision was taken 2026-12-18z
([BRIDGE_WIRE_DECISION.md](BRIDGE_WIRE_DECISION.md)): permanent
emulation boundary, checked correspondence, no synthesized wire --
synthesis would invent 10 fields and drop 10 on the funding
vector alone, and of the three chains on the JSON shape exactly
one is Bitcoin-shaped. The adapter verifies the funding, CET,
CPFP child and refund pairs from producer terms and refuses
today's bridge CET against today's wire settlement by name (3
outputs against 5, no anchor): the shapes, not the encoding, are
the remainder.

## Measured cost (2026-12-18, shared machine, best of repeats)

Best-of, stated: a mean on this machine reports the neighbours.
Honest funding (210 bytes): 0.008–0.026 ms per parser. Witnessed
CET (283 bytes): 0.012–0.024 ms where witness is read, CLI 0.015 ms.
2,000-input transaction (82,021 bytes): 7.8 ms reference, 8.0–12.5 ms
most parsers, 28.2 ms tracker (it hex-encodes every prev txid).
Hostile claims — input count 2^64-1, script length 2^63, witness
count 2^64-1 — refuse in 0.002–0.017 ms in every parser: **no parser
allocates or iterates by the claim**; each dies on the first missing
byte or bound. The tracker's over-cap refusal is 0.001 ms (length
checked first); the CLI spends 0.98 ms hex-decoding a 150,000-byte
transaction before its cap speaks. A 150,000-byte script parses in
0.009–0.53 ms where uncapped — linear, but uncapped is unbounded,
not fast (D10).

Re-measured 2026-12-18x, before/after on the same shared machine
(load average 4–9, other fronts running, best of repeats — the
honest-path deltas below are at that noise floor, the hostile ones
are not). Honest funding (210 bytes): frozen parsers 0.0083–0.0098
ms before, 0.0093–0.0107 ms after (the duplicate set and supply
sum); CET 0.0062–0.0072 to 0.0068–0.0078 ms; 2,000-input
transaction (82,021 bytes, inside the cap) 2.9–4.0 to 3.1–4.5 ms
frozen, 7.0 ms `btc_proof`, 11.1 ms tracker. Hostile: the
150,064-byte script parsed in ~0.009 ms frozen before and refuses
unparsed in 0.0010–0.0013 ms after; a 4.1 MB blob cost `btc_proof`
12.3 ms of parsing and hashing before and 0.0013 ms of length check
after, matching the tracker's 0.0011 ms. Giant count and length
claims still refuse in 0.003–0.006 ms everywhere: no parser
allocates or iterates by the claim. `assemble_child_witness` on the
honest child: 0.0052 ms splicing blind, 0.0119 ms parsing first —
the price of knowing what it witnessed, stated rather than hidden.
No test, check or verification was cut for any of these numbers.

Re-measured 2026-12-18y (load average 3.3-4.2, best of repeats;
the large-witness figure moved by more than the change under
contention, so it is stated as a range, not a delta). Honest
funding (210 bytes): 0.0094-0.0299 ms across parsers after, against
0.0097-0.0297 before -- a signed read costs nothing measurable.
Witnessed CET in the tracker 0.0105-0.0108 ms, witness kept,
against 0.0107 discarded. A 1,003,066-byte witness (1,000 items of
1,000 bytes, inside the chain cap) parses in 1.6-4.7 ms on this
contended machine (1.42 ms discarded, quieter run) -- linear in the
bytes kept, bounded by the 4,000,000-byte cap, which still refuses
one byte past in 0.0010 ms unparsed. Giant count and length claims
refuse in 0.0038-0.0158 ms: keeping the witness did not make any
parser allocate by the claim, because each item is taken only from
bytes present.

## Honest limits

- Solidity parity is pinned by source clause in the Python suite;
  the contract's own tests are its execution evidence (the signed
  version boundaries run there, full forge suite green
  2026-12-18y). Rust is judged
  by its printed bytes, not rebuilt in this round.
- Vectors use hashed test labels for keys and scripts: wire parity
  is proved, script and signature validity are not claimed.
- Divergence tests assert current behaviour under each defect name;
  fixing a defect breaks its test on purpose, and the fix finishes
  by updating test and table together -- done 2026-12-18w for the
  items above, parity suite green after. Measured cost was
  re-measured 2026-12-18x before/after, on a contended machine and
  labelled as such; an uncontended re-measurement is still owed.
- The strict reference reader lives in `wire_reader.py` since
  2026-12-18z, extracted unchanged when the bridge-to-wire adapter
  became its second caller; the oracle re-exports it. The adapter
  has tests, not a production caller yet, and its registry is in
  memory -- both named in the decision record, neither quoted as
  wired.
- No network, no real money, no mainnet bytes anywhere in this area.

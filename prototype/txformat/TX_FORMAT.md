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
Still open as written: D6, D9, D10, the frozen-form residues, and
the bridge-to-wire unification decision, which no round has taken.

## The short answer

There is not one format today. There are three, plus one absence:

1. **Bitcoin wire bytes**, spoken by funding, coverage, guard,
   regtest, the CLI, the Rust vault and the Solidity tribunal — with
   nine separate parsers that agree on every honest transaction and
   disagreed on eleven hostile or edge shapes (D1–D11 below; the
   chain-evidence half closed 2026-12-18w, residues named per item).
2. **The bridge emulation's canonical JSON**
   (`bridge/chains.py:462` `encode_tx` / `:468` `decode_tx`): exactly
   one encoding, duplicate keys and reordered keys refused, but not
   Bitcoin bytes, no scripts, no sequences, no locktime, no witness,
   vout capped at 10,000, and its txid (`item_id`, `chains.py:183`)
   is the double-SHA256 in **internal** order while every Bitcoin
   txid in the repository is display order (D11; stored order kept
   on purpose 2026-12-18w, the boundary now typed and guarded). A bridge lock and
   the regtest vault transaction it stands for are therefore two
   different objects with two different names; nothing translates
   between them.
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
| `funding/confirmation_tracking.py` `parse_tx_any` | witness + legacy | canonical varints, flag exactly 1, no empty lists, consensus shape since 2026-12-18w (no duplicate outpoint, no superfluous witness, values inside the money supply), 4,000,000-byte cap; witness discarded; coinbase/version caller policy |
| `cli/satd.py:1376` `_raw_tx_txid` | witness + legacy, txid only | the strictest: canonical, version 1..3, no coinbase, no duplicate outpoint, no superfluous witness, money supply, 100,000-byte cap, signature material required except one declared, exactly-empty P2A anchor input (`--anchor-input`, D4) |
| `judges/contracts/src/BitcoinSPV.sol:302` `parseTx` | witness + legacy | canonical, flag exactly 1, non-empty lists, counts bounded by length, trailing refused; no size cap beyond gas |
| `regtest/btc_proof.py` `parse_tx_at` | witness + legacy, blocks | canonical varints, flag exactly 1, counts bounded before any loop, consensus shape, named `ValueError`s since 2026-12-18w; signed version and D9 remain |
| `funding/verify_funding.py:85` `parse_tx` | frozen legacy only | canonical, trailing refused; empty and outputless accepted (D5 residue, D6) |
| `coverage/guard_crypto.py:192` `_parse_tx` | non-witness CET only | canonical, marker refused by name; outputless accepted (D5/D8 residue) |
| `coverage/buffered_coverage.py:362` `_parse_outputs` | non-witness CET only | non-canonical varints accepted by the reader; exact-byte equality downstream saves the verifier (D1 reader residue) |
| `funding/funding_cpfp.py` `verify_anchor_cpfp` (inline) | non-witness child | canonical varints since 2026-12-18w (D2 closed end to end) |
| Rust `bitcoin` crate 0.32 | builds, never deserializes | `satd-vault` constructs `Transaction` values and serializes; no wire bytes are ever parsed back in Rust |

Wire producers (Python): `funding_v2.FundingPlan.raw`,
`funding_v2.expected_initial_refund` (`funding_v2.py:574`),
`buffered_coverage._raw_tx` (`:308`),
`buffered_guard.roll_transaction` (`:296`, also the roll tracker's
bytes), `funding_cpfp.CpfpChild.raw` and
`assemble_child_witness` (`:221`), and two rehearsal witness splices
(`regtest/rehearse_funding_builder.py:152`,
`regtest/rehearse_subset_tail.py:155`) that splice by offset and
assume one input. Rust producers: `tx.rs` (CET, two-input CET,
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


- **D1 — closed at the owner 2026-12-18w; one reader residue.**
  `btc_proof` now refuses non-canonical varints, bounds counts by
  the bytes present before any loop, and raises named `ValueError`s
  instead of `struct.error`/`OverflowError`/`IndexError` crashes;
  with canonicity enforced, `stripped_tx` re-encoding is the
  identity on parsed bytes, so no txid is reassigned. Residue:
  `buffered_coverage`'s reader alone still accepts the long form --
  exact-byte equality downstream saves its verifier, which is not
  the same as a canonical reader.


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


- **D5 — chain half closed 2026-12-18w; frozen residue.**
  `btc_proof` and the tracker refuse empty and outputless bytes.
  `verify_funding`, `guard_crypto` and `buffered_coverage` still
  accept outputless ones, two of them the empty transaction;
  callers mostly re-check, the parsers do not say so.

- **D6 — low. `verify_funding` misreads the segwit marker as zero
  inputs** on a crafted shape (marker, flag-as-output-count),
  returning a plausible empty-input transaction instead of refusing
  the marker by name as `guard_crypto` does.

- **D7 — value half settled 2026-12-18w; signed version remains.**
  The all-ones value is refused by `btc_proof` and the tracker as
  outside the money supply instead of reported -1 versus 2^64-1
  (the frozen-form parsers still accept it, D8 residue). Version is
  still signed in `btc_proof` (-1) against unsigned elsewhere:
  caller policy, a named wart in logs and comparisons.


- **D8 — consensus shape at the chain parsers 2026-12-18w; frozen
  residue.** Duplicate outpoints, superfluous witness (BIP 144) and
  over-supply values (per output and summed) are refused by
  `btc_proof`, the tracker and the CLI. Coinbase shape and version
  stay caller policy on purpose -- the tribunal needs coinbases,
  version is relay policy -- refused only by the CLI gate. The
  frozen-form parsers (`verify_funding`, `guard_crypto`,
  `buffered_coverage`) still accept duplicates and over-supply
  values; that is the named residue, not a silent pass.

- **D9 — low. Witness commitment length.** `btc_proof.py:173`
  requires exactly 38 bytes; Bitcoin and `BitcoinSPV.sol` accept
  38 or more. A 39-byte commitment is a commitment on chain and in
  the contract, and invisible to the Python extractor.
- **D10 — low. Size caps and encoder ranges disagree.** CLI 100,000
  bytes, tracker 4,000,000, everyone else uncapped (uncapped is not
  "fast", it is unbounded — a 150,000-byte script parses everywhere
  but the CLI). Two of six compact-size encoders
  (`buffered_guard._varint`, `guard_crypto._compact`) cannot write
  the 8-byte form and raise `OverflowError` past 2^32-1.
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
  unification remains stated, not taken: a display-order bridge id
  is still the name of a JSON item printed the other way, not of any
  Bitcoin transaction.

Also recorded, below defect grade: `assemble_child_witness` splices
by offset without parsing (anchor-only garbage returns unchanged),
the rehearsal witness splices assume one input and a count under
0xFD, and the tracker discards witness contents it parsed.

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
  2026-12-18w the chain-evidence parsers own all of those except a
  common size cap (D10); the frozen-form parsers are the residue.
  Coinbase shape and signature material are caller policy (the
  tribunal needs coinbases; the anchor child has no signature),
  which is how D4 and D8 were in fact settled -- by layering, not
  by copying the CLI everywhere.

The bridge JSON cannot join this format by renaming: it has no
scripts, sequences, locktime or witness, and its ids run the other
way (D11). Unifying it is a design decision — teach the emulation
wire bytes, or declare the JSON a permanent emulation boundary with
a translation that is tested — and this round does not make it.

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

## Honest limits

- Solidity is pinned by source clause, not executed here; the
  contract's own tests are its execution evidence. Rust is judged
  by its printed bytes, not rebuilt in this round.
- Vectors use hashed test labels for keys and scripts: wire parity
  is proved, script and signature validity are not claimed.
- Divergence tests assert current behaviour under each defect name;
  fixing a defect breaks its test on purpose, and the fix finishes
  by updating test and table together -- done 2026-12-18w for the
  items above, parity suite green after. Measured-cost numbers
  predate that round's added checks; the hostile-cost bounds still
  pass in suite, an uncontended re-measurement is owed.
- No network, no real money, no mainnet bytes anywhere in this area.

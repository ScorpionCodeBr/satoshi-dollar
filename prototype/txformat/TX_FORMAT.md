# One transaction format: what is agreed, what diverges

Evidence round, 2026-12-18. The residue was "one transaction format
across bridge, funding, regtest vault and FROST". This file is the
inventory and the verdict; [oracle.py](oracle.py) is the independent
parity oracle and [tests/test_txformat_parity.py](tests/test_txformat_parity.py)
pins every claim below against bytes produced by importing the real
producers. **Nothing here was adopted by any module.** The reference
rules are Bitcoin's own serialization rules; no module was edited in
this round, and every divergence is a named defect for its owner's
round, not a fix smuggled in from the side.

## The short answer

There is not one format today. There are three, plus one absence:

1. **Bitcoin wire bytes**, spoken by funding, coverage, guard,
   regtest, the CLI, the Rust vault and the Solidity tribunal — with
   nine separate parsers that agree on every honest transaction and
   disagree on eleven hostile or edge shapes (D1–D11 below).
2. **The bridge emulation's canonical JSON**
   (`bridge/chains.py:462` `encode_tx` / `:468` `decode_tx`): exactly
   one encoding, duplicate keys and reordered keys refused, but not
   Bitcoin bytes, no scripts, no sequences, no locktime, no witness,
   vout capped at 10,000, and its txid (`item_id`, `chains.py:183`)
   is the double-SHA256 in **internal** order while every Bitcoin
   txid in the repository is display order (D11). A bridge lock and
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
| `funding/confirmation_tracking.py:188` `parse_tx_any` | witness + legacy | canonical varints, flag exactly 1, no empty lists, 4,000,000-byte cap; witness discarded |
| `cli/satd.py:1376` `_raw_tx_txid` | witness + legacy, txid only | the strictest: canonical, version 1..3, no coinbase, no duplicate outpoint, no superfluous witness, money supply, 100,000-byte cap, signature material required |
| `judges/contracts/src/BitcoinSPV.sol:302` `parseTx` | witness + legacy | canonical, flag exactly 1, non-empty lists, counts bounded by length, trailing refused; no size cap beyond gas |
| `regtest/btc_proof.py:84` `parse_tx_at` | witness + legacy, blocks | the loosest: see D1, D3, D5, D7, D9 |
| `funding/verify_funding.py:85` `parse_tx` | frozen legacy only | canonical, trailing refused; empty transaction accepted (D5, D6) |
| `coverage/guard_crypto.py:192` `_parse_tx` | non-witness CET only | canonical, marker refused by name; outputless accepted |
| `coverage/buffered_coverage.py:362` `_parse_outputs` | non-witness CET only | non-canonical varints accepted by the reader; exact-byte equality downstream saves the verifier |
| `funding/funding_cpfp.py:238` `verify_anchor_cpfp` (inline) | non-witness child | non-canonical varints accepted **end to end** (D2) |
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

- **D1 — high. `btc_proof` accepts non-canonical varints and
  reassigns the txid.** `_varint` (`btc_proof.py:71`) never checks
  canonicity, and `stripped_tx` (`:129`) re-encodes instead of
  slicing, so a long-form input count parses and reports the
  *canonical* transaction's txid — two serializations, one txid, in
  the theft tribunal's own reader, while the Solidity tribunal and
  Bitcoin refuse those bytes outright. Its hostile-input refusals
  are also crashes (`struct.error`, `OverflowError`, `IndexError`),
  which no caller catching `ValueError` will hold.
- **D2 — high. The CPFP verifier blesses a non-canonical child end
  to end.** `verify_anchor_cpfp`'s inline varint (`funding_cpfp.py:254`)
  accepts the long form and the verifier compares parsed fields, not
  bytes, so bent bytes verify as "the one honest child" under a txid
  no node would relay them with. The buffered CET verifier has the
  same loose reader but exact-byte equality downstream; the CPFP
  verifier does not.
- **D3 — medium. `btc_proof` accepts any non-zero segwit flag**
  (`btc_proof.py:90`); tracker, CLI and Solidity require exactly 1.
- **D4 — medium, interoperability. The CLI refuses the anchor child
  it should broadcast.** The P2A anchor input carries empty scriptSig
  and empty stack by design; `_raw_tx_txid` reads that as an unsigned
  draft. The CPFP path and the CLI broadcast path cannot be used
  together today.
- **D5 — low. Empty and outputless transactions.** `btc_proof` and
  `verify_funding` accept a zero-input zero-output transaction;
  four parsers accept outputless ones. Callers mostly re-check;
  the parsers do not say so.
- **D6 — low. `verify_funding` misreads the segwit marker as zero
  inputs** on a crafted shape (marker, flag-as-output-count),
  returning a plausible empty-input transaction instead of refusing
  the marker by name as `guard_crypto` does.
- **D7 — low. Signed versus unsigned.** `btc_proof` reports version
  and value signed (-1); every other parser unsigned (2^32-1,
  2^64-1). Same bytes, different numbers in logs and comparisons.
- **D8 — medium. Consensus-shape checks live in one parser only.**
  Duplicate outpoints, superfluous witness (BIP 144), coinbase
  shape, over-supply values and version zero are refused by the CLI
  and accepted by every wire parser, the chain-evidence tracker
  included. Some callers re-check some of them; no table said which,
  until this one.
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
- **D11 — medium, naming. The bridge txid is not display order**
  (`chains.py:183`): same double-SHA256, opposite byte order from
  every Bitcoin txid in the repository. Any future bridge-to-wire
  translation that copies an id across will name the wrong
  transaction silently.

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
- Refusals a shared parser should own, because today only the CLI
  does: non-canonical varints, trailing bytes, empty lists,
  duplicate outpoints, superfluous witness, over-supply values, a
  declared size cap. Coinbase shape and signature material are
  caller policy (the tribunal needs coinbases; the anchor child has
  no signature), which is exactly why D4 and D8 should be settled by
  layering, not by copying the CLI everywhere.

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
  by updating test and table together.
- No network, no real money, no mainnet bytes anywhere in this area.

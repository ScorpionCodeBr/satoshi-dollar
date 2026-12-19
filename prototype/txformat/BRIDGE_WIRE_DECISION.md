# Bridge to wire: a checked correspondence, never a synthesized transaction

Decision round, 2026-12-18z. Internal technical decision, taken by
the council rule with numbers (DECISIONS 6); no author decision is
inside it -- the rollup/L2 and wrapped-BTC direction, real money
and the frozen accrual rule are untouched, and nothing here wires
any of them. The residue was TX_FORMAT.md's last open sentence:
"teach the emulation wire bytes, or declare the JSON a permanent
emulation boundary with a translation that is tested -- and this
round does not make it." Three rounds repeated it. This one takes
it, and lands the bounded first slice that proves the choice:
[bridge_wire.py](bridge_wire.py), [wire_reader.py](wire_reader.py)
extracted unchanged from the oracle, and the bridge reader's own
door fixed at its owner.

## The two objects, counted

A bridge L1 item (`bridge/chains.py` `encode_tx`) is `v`, `kind`
(six: coinbase, lock, escrow, exit_request, anchor, spend), inputs
as `[bridge_item_id, vout]` with vout at most 10,000, outputs as
`{sats >= 1, script tag of 1..128 printable ASCII, commitment or
null}`, and a data object. A wire transaction is a signed-int32
version, inputs with a scriptSig and a sequence each, outputs
with a scriptPubKey each, an optional witness, and a locktime.

What the book does not carry, per transaction: the version policy
and the locktime (2), one sequence and one scriptSig-or-witness
per input (2 each), one scriptPubKey per output. What the wire
does not carry: the kind and the data object (2), the tag and the
32-byte commitment per output (2 each). On the honest funding
vector (2 inputs, 4 outputs, 423 bytes of JSON against 210 of
wire) any synthesis invents 10 fields and drops 10; on the CET
(1 input, 3 outputs) it invents 7 and drops 8. The mismatches are
not only missing fields:

- **Coinbase is unrepresentable both ways.** The bridge coinbase
  has no inputs and commits its height in data; the wire coinbase
  has one null input at vout 2^32-1, past the bridge's 10,000 by a
  factor of 429,497.
- **Zero satoshis.** A bridge output's floor is 1, so an OP_RETURN
  commitment -- the obvious wire home for the anchor and
  exit-request commitments -- is not a book output.
- **Data has real contents.** A bond lock carries its terms and a
  judge signature; the tribunal chain that carries them reuses
  this encoding counting bond units, and the issuance chain
  carries records. Of the three chains on this format, exactly
  one is Bitcoin-shaped. "Unify the format" was always three
  decisions wearing one coat, and two of them are not Bitcoin.
- **The economic shapes already differ.** At the same terms the
  bridge CET is 3 outputs -- escrow, hedge-provider leg and buffer
  fee combined, fund; fixed fee 212 satoshis, no anchor, no dust
  folding, a 1-satoshi leg allowed -- and the wire settlement is
  5: separate fee leg, dust folded to the holder, 240-satoshi
  anchor last, cost fee plus anchor. The bridge lock books the
  vault coin; the wire funding also pays two changes and the
  anchor. No encoding translation fixes a disagreement about
  which outputs exist, and an adapter that ignored the anchor to
  make the counts meet would be the exact failure this project
  keeps refusing.
- **Stored ids are load-bearing** (D11, unchanged): 147 `item_id`
  references in 29 files, ids inside hashed inputs, judge-signed
  authorized sets, nullifiers and checkpoints; 64 `encode_tx` and
  36 `decode_tx` references, 31 files importing `chains`.

## Alternatives

**A. Teach the emulation wire bytes** (replace the JSON L1).
Rewrites `chains`, `bridge`, `engine_exits`, `engine_wiring` and
the tribunal's reuse of the shape (7,318 lines across those five
modules alone), invalidates every stored id, signature and
checkpoint, and demands a real script, key and signature for
every scenario coin -- the emulation exists precisely to test
bridge logic without custody, and the real wire producers already
exist (funding, CETs, refunds, roll, CPFP child, the Rust vault,
all pinned field for field in TX_FORMAT.md). It would also force
the CET shape disagreement, the commitment home and the bond
terms to be settled in one unreviewable motion. Highest cost,
and the production L1 it imitates is already built.

**B. Synthesize wire from JSON.** The cheapest code and the worst
truth: 10 invented and 10 dropped fields on the funding vector,
stand-in scripts that are anyone-can-spend or unspendable, and a
txid naming a transaction nobody built -- broadcastable in shape,
false in substance. Refused outright; the adapter contains no
wire encoder and a test pins the absence.

**C. Permanent emulation boundary, checked correspondence**
(chosen). The JSON stays the emulation's book, wire bytes stay the
only authority where real wire exists, and the seam verifies a
book against strict wire -- or derives the book from the wire so
its satoshis cannot be presented at all. Cost: one module, no
stored id moves, no emulation semantics change, and every
disagreement (the CET shapes first) surfaces as a named refusal
instead of a tolerance. Risk, stated: the seam is only as adopted
as its callers, and this slice has tests, not a production caller
yet.

**D. Dual-write both in the emulation.** Every scenario builds
JSON and wire side by side: A's script-and-key burden without A's
honesty, two producers to drift, and the shape disagreements
detonating everywhere at once rather than at one checked seam.

**E. Declare the boundary, translate nothing.** Zero cost, and
the bridge books are never checked against a real satoshi. The
residue would be renamed, not closed.

## The slice that landed

`Correspondence` in [bridge_wire.py](bridge_wire.py): a bijection
between typed `BridgeItemId`s and typed `WireTxId`s (a third type,
because a display-order bridge id is a JSON item printed the other
way and a wire txid is a transaction; there is no conversion,
only a verified pair). Parents are the teeth -- an external coin
seeded explicitly, the one stated trust boundary, or a pair
already verified; a mapping presented with the transaction would
verify anything, so that door does not exist.
`verify_and_register` compares every outpoint through the
registry, every output's satoshis in order against the
scriptPubKey the caller derived from the terms, and the declared
`WirePolicy` (version held to the CLI gate's 1..3 as the signed
int32 it is, one sequence per input, locktime -- required, no
defaults, because a defaulted locktime is how a refund's clock
gets verified as zero). `derive_bridge_item` takes outpoints and
satoshis from strict wire bytes and only the annotation (kind,
tag, commitment) from the caller. Registration happens after
every field agreed; a refused pair leaves the registry as it was.

Proved on the real producers, expectations from producer terms
never from a parse of the bytes under check: the funding plan
(2 inputs, 4 outputs, anchor included, txid the producer's own),
the CET spending it frozen and witnessed as the same pair with
the same txid, the CPFP child spending the funding anchor and a
seeded bumper at its own sequence, and the initial refund derived
only at its real locktime. The derived funding book is
cross-checked against the regtest reader, a different parser from
the adapter's, so the round trip is not the adapter agreeing with
itself. Refused by name, each pinned: one satoshi moved, swapped
scriptPubKeys, a dropped anchor, an unregistered parent, a
reversed parent (byte order, not unknown), wrong vout, sequence,
locktime, version -1 and 0, a policy declaring -1 or 2^32-1,
non-canonical varints, trailing bytes, superfluous witness,
duplicate outpoints, coinbases both sides, zero-satoshi outputs,
vout 10,001, a scriptSig, values past the supply summed on either
side, a data object, non-canonical JSON, and both bijection
conflicts. Today's bridge CET against today's wire settlement
refuses as "book has 3 outputs, wire 5" -- the remainder, pinned
as evidence.

The strict reader moved unchanged to [wire_reader.py](wire_reader.py):
the oracle imports everything it judges, and a correspondence
check must not drag the CLI, funding and coverage into its process
to read 210 bytes. One reader, two callers, never a tenth parser;
the oracle re-exports the names and its parity suite is the proof
nothing moved in substance.

## Defects found at the bridge's own door, fixed at the owner

`chains.decode_tx` was the one reader here that capped nothing
(measured before the fix): a 200,174-byte item past the declared
100,000-byte ceiling decoded whole (block callers were saved by
`check_block_items`, direct callers were not), `"v":true` passed
because `True == 1`, `NaN` and `Infinity` in data passed the
canonical check byte for byte because the JSON module writes back
what it accepted, 5,000 nested lists decoded and 20,000 escaped
as `RecursionError` past every `ChainError` handler. Now: the
declared item ceiling before parsing, the declared 64-level JSON
depth, non-JSON constants refused by name, the version an exact
integer. Output sums are deliberately not capped there -- the
tribunal counts bond units in this shape and conservation is the
chain's rule; the L1 adapter refuses a sum past the money supply.
An honest bond lock's data still decodes, pinned: the door
narrowed to the declared ceilings, not to this adapter's scope.

## Measured cost (2026-12-18z, shared machine, load about 5, best of repeats)

Honest: verifying the funding pair (423 bytes of book, 210 of
wire) 0.114 ms, deriving the book 0.117 ms, against 0.026 ms for
the wire parse and 0.039 ms for the book decode alone -- the seam
costs about two parses and a comparison, no hidden work.
`decode_tx` honest 0.029 ms before, 0.038 ms after (the depth
walk); the 200,174-byte item it used to accept in 0.93 ms refuses
unparsed in 0.0011 ms, and 5,000-deep nesting it accepted in
1.32 ms refuses in 0.59 ms. Hostile wire -- giant input count,
giant script length, non-canonical varint, summed over-supply,
150,064 bytes past the ceiling -- refuses in 0.045..0.070 ms
including the book read; no claim drives allocation, because both
caps speak before either parse and the reader bounds counts by
the bytes present. Inside the caps the cost is linear and stated:
a 2,000-input wire transaction (82,025 bytes) refuses on count in
4.6 ms after a whole strict parse, a 1,500-output book (63,126
bytes) decodes in 4.5 ms. Caller lists are bounded too (sequences
and output books at 10,000, expected scripts non-empty inside the
wire ceiling), so the policy cannot be the unbounded input the
caps forgot. No test or check was cut for any of these numbers.

## What this does not prove, and the named remainder

A verified pair is not mined, confirmed or unspent (chain
evidence stays with the tracker and the tribunal); no witness or
signature is judged (frozen and witnessed verify alike, on
purpose and stated); the expected scriptPubKeys' provenance
cannot be checked here -- a caller copying them out of the wire
defeats its own check, so honest callers derive them from terms,
as the tests do. Still open, in the order they bite:

1. **The economic shapes.** Bridge CET against wire settlement
   (anchor, separate fee leg, dust folding, 212 against fee plus
   240), the lock's changes and anchor, escrow and payout shapes.
   Aligning them changes presigned sets and checkpoints and is
   its own rounds with a migration story, not a tolerance here.
2. **A production caller.** Birth is where a real funding plan
   first exists; until a path calls the seam, it is a proved
   adapter, not a wired one, and must be quoted as such.
3. **Persistence.** The registry is in memory; whichever store
   adopts it owes ceilings and restart re-verification.
4. **Script derivation per role.** Settlement scripts already
   live in the terms; vault, escrow, payout and change scripts
   need the same one-home derivation before callers can be honest
   without assembling expectations by hand.
5. **The commitment home.** Anchor and exit-request commitments
   have no wire output today (zero satoshis is unrepresentable);
   which real construction carries them is a design question
   this round names and does not smuggle an answer into.
6. **Chain inclusion and signatures** stay where they already
   live; joining them to the pair is caller work, not new
   cryptography here.

No network, no real money, no mainnet bytes. The frozen accrual
rule remains the author's open decision and nothing here decides
or wires it.

# Bridge item-id byte order: typed boundary, stored ids do not flip

Internal technical decision, 2026-12-18. Emulation only: no real
money, no mainnet, no deploy, no token. Answers D11 in
`prototype/txformat/TX_FORMAT.md` from the bridge side.

## The defect, measured before the fix

`chains.item_id` is the double-SHA256 of canonical JSON in internal
byte order; every Bitcoin txid text in the repository is display
order. D11's hazard was not the order itself but the silence: on the
code before this change, `proof_for` given an item's id printed in
display order returned `None`, byte-for-byte the same answer as an
absent transaction. A future bridge-to-wire translation copying id
text across would name the wrong transaction, or none, with no
signal. No boundary type, label or conversion existed anywhere.

## Why the stored id does not flip

Aligning `item_id` to display order was rejected on evidence, not
taste:

- **The id is inside hashed and signed bytes.** Transaction inputs
  embed it in the canonical JSON (`encode_tx`), so flipping it
  changes every spending transaction's bytes recursively; existing
  chains fail with missing inputs, and headers and Merkle roots no
  longer match. Judge-signed `authorized_txids` and birth terms
  (`engine_wiring.py`), permanent outpoint nullifiers, checkpoint
  `seen_txids` and store records all carry the old text. Signatures
  cannot be re-made by a migration script -- the keys are the
  judges'. There is no id-order version field (`"v": 1`, chain ids
  `...-v1`), so a flip is a silent format break, not a migration.
- **It would buy no interoperability.** Canonical JSON is not wire
  bytes -- no scripts, sequences, locktime or witness -- so the
  flipped text still names no Bitcoin transaction. It would only
  look more like one, which is the confusion D11 warns about.
- **Unification is not this decision.** Teaching the emulation wire
  bytes, or declaring JSON a permanent boundary with a tested
  translation, is stated in `TX_FORMAT.md` and not taken here. This
  change makes either future choice safe to attempt; it chooses
  neither.

A literal vector in the tests pins a fixed coinbase's stored id, so
any future flip fails on purpose and must argue the migration.

## What was built (`chains.py` only)

- `BridgeItemId` and `DisplayOrderId`: frozen, distinct types,
  validated 32-byte lowercase hex. Same hex text in the two types
  is not equal, does not collapse in a set, and neither equals the
  bare string it wraps. Conversion is explicit
  (`to_display_order()` / `to_bridge_item_id()`), round-trip exact.
- Labelled data form `{"id": ..., "order": "bridge-internal" |
  "bitcoin-display"}`; `parse_labelled_id` is the only door for an
  id arriving as data and refuses a bare string, a missing or extra
  key, an unknown order and malformed hex.
- `require_bridge_item(item, claimed)` checks a claim against the
  bytes: a display-order copy, typed or smuggled into a bridge
  field, is a named byte-order mismatch; a bare string is refused
  for not saying its order; another item's id says so.
- `proof_for` accepts a `BridgeItemId` or the stored string its own
  callers hold, refuses a `DisplayOrderId` by name, and -- in the
  same scan, one hash per item, the wanted id reversed once --
  raises a named byte-order mismatch when the string is an item in
  the chain printed reversed, instead of the silent `None`. It also
  applies the declared block ceilings before hex decoding, which
  the scan previously skipped.
- `bridge_item_id` refuses non-bytes and anything past
  `MAX_ITEM_BYTES` by length, before hashing.

Adversarial cases in `tests/test_item_id_order.py`: reversed-id
confusion at every door, an id and its reversal as two inputs
(spends nothing; the correct input beside its reversal still
refuses), duplicate item in a block, same-hex opposite-order types,
unlabelled/extra-key/nested labels, a 10 MB id and a 10 MB order
string, an oversize item and an oversize block. The oracle is
independent of `chains.py`: `hashlib` double-SHA256 computed in the
test, the published empty-string vector in both orders, and literal
pins. Two distinct items whose ids are exact reversals cannot be
constructed without a preimage; that case is covered at the id and
input level, not claimed at the item level.

## Measured cost (2026-12-18, shared machine, best of repeats)

201-block chain, 121-byte items. `bridge_item_id` 0.005 ms;
convert there and back 0.008 ms; labelled round trip 0.004 ms;
`require_bridge_item` 0.005 ms; a maximum 100,000-byte item hashes
in 0.11 ms. `proof_for` stays the linear scan it was -- last item,
absent and reversed-named all about 0.50-0.52 ms, the reversal
check adding one string compare per item, not a second pass or a
second hash. Hostile refusals by length: 100,001-byte item
0.002 ms, 10 MB labelled id 0.002 ms, 10 MB order string 0.001 ms.
Linear scan over a chain capped at 100,000 blocks is declared, not
hidden; no verification was skipped to buy speed.

## Honest limits

- Internal callers still pass stored strings among themselves
  (`item_id` is unchanged); the typed boundary governs crossings
  and claims, it does not retype every store field. A string copied
  from Bitcoin text into an internal field that never passes
  `proof_for`, `require_bridge_item` or `parse_labelled_id` is
  still only caught downstream as a missing input or unknown id.
- A display-order bridge id names a JSON item printed the other
  way, never a Bitcoin transaction. No bridge-to-wire translation
  exists; when one is designed it must map objects, not id text.
- `prototype/txformat/` still asserts D11's current behaviour and
  that assertion still passes, because the stored order did not
  change; its table should be updated by its owner to record the
  guarded boundary rather than the silent one.

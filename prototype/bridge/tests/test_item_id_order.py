"""Bridge item-id byte order (ID_ORDER_DECISION.md, txformat D11).

The oracle is independent of chains.py: hashlib's double-SHA256
computed here, plus published/literal vectors pinned below.  The
bridge id stays internal order -- it is embedded in transaction
inputs, judge-signed authorized sets, outpoint nullifiers and
checkpoints, so flipping it would invalidate every existing chain
and signature while still naming no Bitcoin transaction (canonical
JSON is not wire bytes).  What closes D11's hazard is the typed,
labelled boundary: a reversed id is refused by name, never silently
"not found" and never silently another transaction.
"""

import hashlib
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chains import (  # noqa: E402
    BRIDGE_ID_ORDER, DISPLAY_ID_ORDER, MAX_ITEM_BYTES, BridgeItemId,
    ChainError, DisplayOrderId, L1Chain, bridge_item_id, encode_tx,
    item_id, parse_labelled_id, require_bridge_item)

BITS = 2
# Published double-SHA256 of the empty string, internal order, and
# the same hash as Bitcoin text would print it (display order).
EMPTY_INTERNAL = ("5df6e0e2761359d30a8275058e299fcc"
                  "0381534545f55cf43e41983f5d4c9456")
EMPTY_DISPLAY = ("56944c5d3f98413ef45cf54545538103"
                 "cc9f298e0575820ad3591376e2e0f65d")
# Literal pin: the fixed coinbase below, before this change.  If a
# future change flips stored ids, this fails on purpose -- that is a
# chain-format migration, not a refactor.
COINBASE_ID = ("aa3d012c4ec4096cdc820ac8fe385802"
               "498cb3c610d46308459d50bff2a3d473")
COINBASE_DISPLAY = ("73d4a3f2bf509d450863d410c6b38c49"
                    "025838fec80a82dc6c09c44e2c013daa")


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def coinbase_tx():
    return encode_tx("coinbase", [],
                     [{"sats": 10_000, "script": "miner",
                       "commitment": None}], {"height": 1})


def chain_with_coin():
    chain = L1Chain(bits=BITS)
    tx = coinbase_tx()
    chain.add_block([tx])
    return chain, tx


class KnownVectors(unittest.TestCase):
    def test_empty_vector_both_orders(self):
        self.assertEqual(bridge_item_id(b"").hex, EMPTY_INTERNAL)
        self.assertEqual(bridge_item_id(b"").to_display_order().hex,
                         EMPTY_DISPLAY)
        self.assertEqual(DisplayOrderId(EMPTY_DISPLAY)
                         .to_bridge_item_id().hex, EMPTY_INTERNAL)

    def test_stored_id_is_not_flipped(self):
        tx = coinbase_tx()
        self.assertEqual(item_id(tx), COINBASE_ID)
        self.assertEqual(bridge_item_id(tx).hex, COINBASE_ID)
        self.assertEqual(bridge_item_id(tx).to_display_order().hex,
                         COINBASE_DISPLAY)

    def test_against_hashlib_oracle(self):
        for raw in (b"", b"\x00", coinbase_tx(), bytes(range(256))):
            self.assertEqual(bridge_item_id(raw).hex,
                             dsha256(raw).hex())
            self.assertEqual(
                bridge_item_id(raw).to_display_order().hex,
                dsha256(raw)[::-1].hex())


class TypedBoundary(unittest.TestCase):
    def test_round_trips(self):
        bridge = bridge_item_id(coinbase_tx())
        self.assertEqual(bridge.to_display_order().to_bridge_item_id(),
                         bridge)
        display = bridge.to_display_order()
        self.assertEqual(display.to_bridge_item_id().to_display_order(),
                         display)
        for typed, order in ((bridge, BRIDGE_ID_ORDER),
                             (display, DISPLAY_ID_ORDER)):
            labelled = typed.labelled()
            self.assertEqual(labelled,
                             {"id": typed.hex, "order": order})
            self.assertEqual(parse_labelled_id(labelled), typed)

    def test_orders_never_compare_or_collapse(self):
        # Same hex text, opposite meanings: not equal, not one set
        # entry, and neither equals the bare string it wraps.
        bridge, display = BridgeItemId(COINBASE_ID), \
            DisplayOrderId(COINBASE_ID)
        self.assertNotEqual(bridge, display)
        self.assertEqual(len({bridge, display}), 2)
        self.assertNotEqual(bridge, COINBASE_ID)
        # An id and its reversal are two ids, typed or not.
        self.assertNotEqual(BridgeItemId(COINBASE_ID),
                            BridgeItemId(COINBASE_DISPLAY))

    def test_bare_and_malformed_labels_refused(self):
        for bad in (COINBASE_ID,                       # unlabelled
                    {"id": COINBASE_ID},               # no order
                    {"order": BRIDGE_ID_ORDER},        # no id
                    {"id": COINBASE_ID, "order": "display"},
                    {"id": COINBASE_ID, "order": BRIDGE_ID_ORDER,
                     "extra": 1},
                    {"id": COINBASE_ID.upper(),
                     "order": BRIDGE_ID_ORDER},
                    {"id": COINBASE_ID[:-2], "order": BRIDGE_ID_ORDER},
                    {"id": 7, "order": BRIDGE_ID_ORDER},
                    {"id": {"id": COINBASE_ID},
                     "order": BRIDGE_ID_ORDER},
                    None, [], 7):
            with self.assertRaises(ChainError, msg=repr(bad)[:60]):
                parse_labelled_id(bad)

    def test_require_names_the_reversal(self):
        tx = coinbase_tx()
        self.assertEqual(require_bridge_item(tx, bridge_item_id(tx)),
                         bridge_item_id(tx))
        # The D11 accident itself: display text copied into a bridge
        # field.  Refused as a byte-order mismatch, not as "unknown".
        with self.assertRaisesRegex(ChainError, "byte order"):
            require_bridge_item(tx, BridgeItemId(COINBASE_DISPLAY))
        with self.assertRaisesRegex(ChainError, "byte order|display"):
            require_bridge_item(tx, DisplayOrderId(COINBASE_DISPLAY))
        with self.assertRaises(ChainError):            # bare string
            require_bridge_item(tx, COINBASE_ID)
        with self.assertRaisesRegex(ChainError, "does not name"):
            require_bridge_item(tx, bridge_item_id(b"another item"))


class ChainBehaviour(unittest.TestCase):
    def test_proof_for_exact_typed_and_absent(self):
        chain, tx = chain_with_coin()
        self.assertIsNotNone(chain.proof_for(item_id(tx)))
        self.assertIsNotNone(chain.proof_for(bridge_item_id(tx)))
        self.assertIsNone(chain.proof_for(item_id(b"not in chain")))

    def test_proof_for_reversed_id_is_named_not_silent(self):
        # Regression: before this change a display-order copy came
        # back None -- indistinguishable from an absent transaction,
        # exactly D11's silent wrong name.
        chain, _tx = chain_with_coin()
        with self.assertRaisesRegex(ChainError, "byte order"):
            chain.proof_for(COINBASE_DISPLAY)
        with self.assertRaisesRegex(ChainError, "byte order|display"):
            chain.proof_for(DisplayOrderId(COINBASE_DISPLAY))

    def test_reversed_input_spends_nothing(self):
        chain, _tx = chain_with_coin()
        out = [{"sats": 9_000, "script": "alice", "commitment": None}]
        for inputs in ([(COINBASE_DISPLAY, 0)],
                       [(COINBASE_ID, 0), (COINBASE_DISPLAY, 0)]):
            fork = L1Chain(bits=BITS, blocks=chain.blocks)
            fork.add_block([encode_tx("spend", inputs, out)])
            with self.assertRaisesRegex(ChainError, "missing"):
                fork.validate()

    def test_duplicate_item_still_refused(self):
        chain = L1Chain(bits=BITS)
        chain.add_block([coinbase_tx(), coinbase_tx()])
        with self.assertRaisesRegex(ChainError, "duplicate"):
            chain.validate()


class HostileCost(unittest.TestCase):
    def test_oversize_and_giant_labels_refuse_by_length(self):
        # Generous bounds (shared machine): the claim is refusal by
        # length before hashing/decoding, measured in the decision.
        cases = [
            lambda: bridge_item_id(b"x" * (MAX_ITEM_BYTES + 1)),
            lambda: bridge_item_id("not bytes"),
            lambda: parse_labelled_id(
                {"id": "a" * 10_000_000, "order": BRIDGE_ID_ORDER}),
            lambda: parse_labelled_id(
                {"id": COINBASE_ID, "order": "a" * 10_000_000}),
            lambda: BridgeItemId("a" * 10_000_000),
        ]
        for case in cases:
            start = time.perf_counter()
            with self.assertRaises(ChainError):
                case()
            self.assertLess(time.perf_counter() - start, 1.0)

    def test_proof_for_oversize_block_refused_before_decode(self):
        chain, tx = chain_with_coin()
        chain.blocks[1]["items"] = ["ab" * (MAX_ITEM_BYTES + 1)]
        with self.assertRaisesRegex(ChainError, "ceiling"):
            chain.proof_for(item_id(tx))


if __name__ == "__main__":
    unittest.main()

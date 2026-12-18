"""Declared chain and store ceilings (CHAIN_CAP_DECISION.md).

Before these, chain validation capped nothing: measured on this
code, a 200,000-item block validated in 6.689 s and a 20 MB item
validated too, both unbounded in the presenter's choice, and a
deeply nested store escaped the loaders as RecursionError.  Every
hostile case here must be the named refusal, by lengths alone,
before hashing; every boundary case that is legitimate must still
validate exactly as before.
"""

import copy
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import chains  # noqa: E402
from bridge import Bridge, BridgeError  # noqa: E402
from chains import (MAX_BLOCK_ITEM_BYTES, MAX_CHAIN_BLOCKS,  # noqa: E402
                    MAX_ITEM_BYTES, MAX_ITEMS_PER_BLOCK, ChainError,
                    IssuanceChain, L1Chain, load_store_json, store_bytes)


def mutated(items):
    """A mined block whose items a presenter replaced: proof of
    work stands, so only the ceilings can refuse it before the
    Merkle root is recomputed over the hostile payload."""
    chain = IssuanceChain()
    chain.add_block([b"honest"])
    blocks = copy.deepcopy(chain.blocks)
    blocks[1]["items"] = items
    return chain, blocks


class ChainCeilings(unittest.TestCase):
    def test_constants_are_the_published_derivation(self):
        self.assertEqual(MAX_CHAIN_BLOCKS, 100_000)
        self.assertEqual(MAX_ITEM_BYTES, 100_000)
        self.assertEqual(MAX_ITEMS_PER_BLOCK, 10_000)
        self.assertEqual(MAX_BLOCK_ITEM_BYTES, 1_000_000)
        self.assertEqual(chains.MAX_STORE_BYTES, 256_000_000)
        self.assertEqual(chains.MAX_STORE_JSON_DEPTH, 64)

    def test_chain_past_ceiling_refused_before_linkage(self):
        chain = IssuanceChain()
        hostile = chain.blocks * (MAX_CHAIN_BLOCKS + 1)
        start = time.time()
        with self.assertRaisesRegex(ChainError, "emulation ceiling"):
            chain.validate(hostile)
        self.assertLess(time.time() - start, 2.0)
        # At the ceiling the length is not the refusal: these copies
        # fail linkage, which proves the cap did not move the rule.
        with self.assertRaisesRegex(ChainError, "linkage"):
            chain.validate(chain.blocks * MAX_CHAIN_BLOCKS)

    def test_giant_item_many_items_and_giant_block(self):
        cases = {
            "item": ["78" * (MAX_ITEM_BYTES + 1)],
            "items": ["00"] * (MAX_ITEMS_PER_BLOCK + 1),
            "block": ["78" * MAX_ITEM_BYTES] * 11,
            "not a list": "78",
            "not hex strings": [7],
        }
        for name, items in cases.items():
            chain, blocks = mutated(items)
            start = time.time()
            with self.assertRaises(ChainError, msg=name):
                chain.validate(blocks)
            self.assertLess(time.time() - start, 2.0, name)

    def test_producer_cannot_mine_what_no_verifier_reads(self):
        chain = IssuanceChain()
        for items in ([b"x" * (MAX_ITEM_BYTES + 1)],
                      [b"\x00"] * (MAX_ITEMS_PER_BLOCK + 1),
                      [b"x" * MAX_ITEM_BYTES] * 11):
            with self.assertRaises(ChainError):
                chain.add_block(items)
        self.assertEqual(len(chain.blocks), 1)   # nothing mined

    def test_legitimate_chains_validate_identically(self):
        l1 = L1Chain()
        l1.coinbase(1_000)
        l1.mine(6)
        self.assertEqual(l1.validate(), l1.blocks)
        chain = IssuanceChain()
        chain.add_block([b"x" * MAX_ITEM_BYTES])      # at the cap
        chain.add_block([i.to_bytes(3, "big")
                         for i in range(1_000)])
        chain.mine(3)
        self.assertEqual(chain.validate(), chain.blocks)
        clone = IssuanceChain(blocks=copy.deepcopy(chain.blocks))
        self.assertEqual(clone.validate(), chain.blocks)


class StoreCeilings(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.unlink, self.path)

    def write(self, data):
        with open(self.path, "wb") as fh:
            fh.write(data)

    def test_giant_store_refused_from_fstat_unread(self):
        with open(self.path, "wb") as fh:
            fh.truncate(chains.MAX_STORE_BYTES + 1)   # sparse
        start = time.time()
        with self.assertRaisesRegex(BridgeError, "refusing to read"):
            load_store_json(self.path, BridgeError)
        self.assertLess(time.time() - start, 2.0)

    def test_nested_malformed_and_giant_integer_are_named(self):
        for data in (b'{"a":' * 100_000 + b"1" + b"}" * 100_000,
                     b'{"a":' * 65 + b"1" + b"}" * 65,
                     b"not json", b"\xff\xfe",
                     b'{"a": ' + b"9" * 10_000 + b"}"):
            self.write(data)
            with self.assertRaises(BridgeError):
                load_store_json(self.path, BridgeError)

    def test_bridge_load_names_the_refusal_not_recursion(self):
        self.write(b'{"a":' * 100_000 + b"1" + b"}" * 100_000)
        with self.assertRaises(BridgeError):
            Bridge(path=self.path)

    def test_save_past_ceiling_refuses_and_roundtrip_is_exact(self):
        envelope = {"state": {"blocks": [1, 2, 3]}, "checksum": "ab"}
        self.write(store_bytes(envelope, BridgeError))
        self.assertEqual(load_store_json(self.path, BridgeError),
                         envelope)
        old = chains.MAX_STORE_BYTES
        chains.MAX_STORE_BYTES = 16
        try:
            with self.assertRaisesRegex(BridgeError, "last loadable"):
                store_bytes(envelope, BridgeError)
        finally:
            chains.MAX_STORE_BYTES = old


if __name__ == "__main__":
    unittest.main()

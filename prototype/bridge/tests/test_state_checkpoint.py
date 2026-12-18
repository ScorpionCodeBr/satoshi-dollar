"""Signed L1 state checkpoint (STATE_CHECKPOINT_DECISION.md).

The oracle is whole-chain replay from the pinned genesis, computed
independently here; the checkpoint path must land on exactly that
state or refuse by name.  One test deliberately shows the limit --
a key holder can sign a state no chain produced -- so the module
can never be read as a contract state proof.
"""

import copy
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import state_checkpoint as sc  # noqa: E402
from chains import L1Chain, encode_tx, item_id  # noqa: E402
from state_checkpoint import (CheckpointRefused, checkpoint_bytes,  # noqa: E402
                              load_checkpoint, make_checkpoint,
                              pubkey_from_secret, replay_from_checkpoint,
                              verify_checkpoint)

BITS = 2          # mining only; validation hashes each header once
SECRET = b"\x11" * 32
OTHER = b"\x22" * 32
PINNED = pubkey_from_secret(SECRET)


def spend(chain, txid, sats, script="alice"):
    tx = encode_tx("spend", [(txid, 0)],
                   [{"sats": sats, "script": script,
                     "commitment": None}])
    chain.add_block([tx])
    return item_id(tx)


def build():
    chain = L1Chain(bits=BITS)
    coins = [chain.coinbase(10_000 + i) for i in range(6)]
    spend(chain, coins[0], 9_000)            # spent before the tip
    chain.mine(3)
    return chain, coins


class Checkpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chain, cls.coins = build()
        cls.at = len(cls.chain.blocks) - 1   # checkpoint tip height
        cls.cp = make_checkpoint(cls.chain.blocks, SECRET, bits=BITS)
        spend(cls.chain, cls.coins[1], 9_500, script="bob")
        cls.chain.coinbase(20_000)
        cls.chain.mine(2)
        cls.suffix = cls.chain.blocks[cls.at + 1:]

    def test_constants_locked(self):
        self.assertEqual(sc.MAX_CHECKPOINT_BYTES, 64_000_000)
        self.assertEqual(sc.MAX_CHECKPOINT_UTXOS, 250_000)
        self.assertEqual(sc.MAX_CHECKPOINT_TXIDS, 500_000)

    def test_suffix_replay_equals_whole_chain_replay(self):
        whole = L1Chain(bits=BITS)
        whole.validate(self.chain.blocks)
        got = replay_from_checkpoint(self.cp, self.suffix, PINNED,
                                     bits=BITS)
        self.assertEqual(got["utxos"],
                         L1Chain.utxo_set(self.chain.blocks))
        self.assertEqual(got["seen_txids"],
                         {item_id(bytes.fromhex(i))
                          for b in self.chain.blocks for i in b["items"]})
        tip = self.chain.blocks[-1]["header"]
        self.assertEqual((got["tip_height"], got["tip_hash"],
                          got["tip_timestamp"]),
                         (tip["height"], L1Chain.header_hash(tip),
                          tip["timestamp"]))
        # Empty suffix is the checkpoint state itself.
        same = replay_from_checkpoint(self.cp, [], PINNED, bits=BITS)
        self.assertEqual(same["utxos"], L1Chain.utxo_set(
            self.chain.blocks[:self.at + 1]))

    def test_round_trip_bytes_and_canonical_only(self):
        data = checkpoint_bytes(self.cp)
        self.assertEqual(load_checkpoint(data), self.cp)
        with self.assertRaises(CheckpointRefused):
            load_checkpoint(data + b" ")
        with self.assertRaises(CheckpointRefused):
            load_checkpoint(b"[" * 5000 + b"]" * 5000)
        with self.assertRaises(CheckpointRefused):
            load_checkpoint(b"x" * (sc.MAX_CHECKPOINT_BYTES + 1))

    def test_forged_tampered_and_wrong_pin_refused(self):
        tampered = copy.deepcopy(self.cp)
        tampered["utxos"][0][2] += 1                 # one satoshi
        resigned = make_checkpoint(
            self.chain.blocks[:self.at + 1], OTHER, bits=BITS)
        for bad in (tampered, resigned):
            with self.assertRaises(CheckpointRefused):
                verify_checkpoint(bad, PINNED, bits=BITS)
        with self.assertRaises(CheckpointRefused):   # easier chain
            verify_checkpoint(self.cp, PINNED, bits=BITS + 1)
        # Tamper plus a repaired state hash still fails the signature.
        tampered["state_hash"] = sc._state_hash(tampered)
        with self.assertRaises(CheckpointRefused):
            verify_checkpoint(tampered, PINNED, bits=BITS)

    def test_the_limit_a_key_holder_can_sign_any_state(self):
        # Not a defect to fix here: the named trust.  Without a
        # floor, a state the pinned key invented verifies, which is
        # why this is never called a state proof of the contract.
        fake = copy.deepcopy(self.cp)
        fake["utxos"][0][2] += 1_000_000
        fake["state_hash"] = sc._state_hash(fake)
        fake["sig"] = sc._bip340.schnorr_sign(
            SECRET, sc._digest(fake), aux_rand=b"\x00" * 32).hex()
        utxos, _, _ = verify_checkpoint(fake, PINNED, bits=BITS)
        self.assertTrue(utxos)

    def test_rollback_fork_and_descent(self):
        floor = {"tip_height": self.cp["tip_height"],
                 "tip_hash": self.cp["tip_hash"],
                 "tip_timestamp": self.cp["tip_timestamp"]}
        verify_checkpoint(self.cp, PINNED, bits=BITS, floor=floor)
        older = make_checkpoint(self.chain.blocks[:self.at], SECRET,
                                bits=BITS)
        with self.assertRaises(CheckpointRefused):   # rollback
            verify_checkpoint(older, PINNED, bits=BITS, floor=floor)
        fork = self.chain.fork_at(self.at)
        fork.coinbase(77_777)
        forked = make_checkpoint(fork.blocks, SECRET, bits=BITS)
        self.assertEqual(forked["tip_height"], floor["tip_height"])
        with self.assertRaises(CheckpointRefused):   # signed fork
            verify_checkpoint(forked, PINNED, bits=BITS, floor=floor)
        # Above the floor: descent is proved by headers, or refused.
        later = make_checkpoint(self.chain.blocks, SECRET, bits=BITS)
        with self.assertRaises(CheckpointRefused):
            verify_checkpoint(later, PINNED, bits=BITS, floor=floor)
        headers = [b["header"] for b in self.suffix]
        verify_checkpoint(later, PINNED, bits=BITS, floor=floor,
                          ancestry_headers=headers)
        fork.mine(len(self.suffix))
        grown_fork = make_checkpoint(fork.blocks, SECRET, bits=BITS)
        with self.assertRaises(CheckpointRefused):
            verify_checkpoint(
                grown_fork, PINNED, bits=BITS, floor=floor,
                ancestry_headers=[b["header"]
                                  for b in fork.blocks[self.at + 1:]])

    def test_suffix_refuses_what_genesis_refuses(self):
        # Double spend of a checkpoint coin, in the second block.
        chain, _ = build()
        spend(chain, self.coins[2], 9_000)
        spend(chain, self.coins[2], 8_000, script="mallory")
        with self.assertRaises(CheckpointRefused):
            replay_from_checkpoint(self.cp, chain.blocks[self.at + 1:],
                                   PINNED, bits=BITS)
        # A prefix transaction mined again: the seen set speaks.
        chain, _ = build()
        chain.add_block([bytes.fromhex(
            self.chain.blocks[1]["items"][0])])
        with self.assertRaises(CheckpointRefused):
            replay_from_checkpoint(self.cp, chain.blocks[self.at + 1:],
                                   PINNED, bits=BITS)
        # A block that does not descend from the signed tip.
        with self.assertRaises(CheckpointRefused):
            replay_from_checkpoint(self.cp, self.suffix[1:], PINNED,
                                   bits=BITS)
        # Coinbase over cap after the checkpoint.
        chain, _ = build()
        chain.coinbase(500_000_001)
        with self.assertRaises(CheckpointRefused):
            replay_from_checkpoint(self.cp, chain.blocks[self.at + 1:],
                                   PINNED, bits=BITS)

    def test_hostile_state_refused_by_length_and_shape(self):
        huge = dict(self.cp,
                    utxos=[None] * (sc.MAX_CHECKPOINT_UTXOS + 1))
        start = time.perf_counter()
        with self.assertRaises(CheckpointRefused):
            verify_checkpoint(huge, PINNED, bits=BITS)
        self.assertLess(time.perf_counter() - start, 2.0)
        cases = []
        for mutate in (
                lambda c: c.update(tip_height=True),
                lambda c: c.update(seen_txids=[1, "x"]),
                lambda c: c.update(utxos=c["utxos"] + [c["utxos"][0]]),
                lambda c: c["utxos"][0].__setitem__(0, "ab" * 32),
                lambda c: c["utxos"][0].__setitem__(2, 2 ** 63),
                lambda c: c.pop("sig"),
                lambda c: c.update(extra=1),
                lambda c: c.update(tip_height=100_000),
        ):
            bad = copy.deepcopy(self.cp)
            mutate(bad)
            cases.append(bad)
        for bad in cases:
            with self.assertRaises(CheckpointRefused):
                verify_checkpoint(bad, PINNED, bits=BITS)
        with self.assertRaises(CheckpointRefused):   # suffix ceiling
            replay_from_checkpoint(self.cp, [None] * 100_000, PINNED,
                                   bits=BITS)


    def test_fast_hex_accepts_exactly_what_chains_accepts(self):
        from chains import ChainError, check_hex
        for value in ("ab" * 32, "AB" * 32, "ab" * 31, "zz" * 32,
                      "ab" * 32 + "\n", "", None, 7, "a b" + "ab" * 30):
            try:
                check_hex(value, "x")
                slow = True
            except ChainError:
                slow = False
            try:
                sc._hex64(value, "x")
                fast = True
            except CheckpointRefused:
                fast = False
            self.assertEqual(fast, slow, repr(value))


if __name__ == "__main__":
    unittest.main()

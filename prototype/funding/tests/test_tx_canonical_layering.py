"""Confirmation tracker wire shape: TX_FORMAT.md D8, at the owner.

Hand-built bytes, Bitcoin's rules.  The tracker already refused
non-canonical varints and a wrong segwit flag; what it waved through
was consensus shape -- duplicate outpoints, a superfluous witness
(BIP 144), values over the money supply -- so chain evidence could
name a transaction no block can contain.  Coinbase shape and version
stay caller policy: the tracker reads what a chain hands back and
compares stripped bytes against the frozen ones downstream.
"""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import confirmation_tracking as ct  # noqa: E402

MAX_MONEY = 21_000_000 * 100_000_000


def vin(prev=None, vout=0, script=b""):
    prev = hashlib.sha256(b"prev").digest() if prev is None else prev
    return (prev + vout.to_bytes(4, "little") + bytes([len(script)])
            + script + b"\xff" * 4)


def vout(value=5_000):
    return (value % 2 ** 64).to_bytes(8, "little") + b"\x01\x51"


def legacy(inputs=(vin(),), outputs=(vout(),), version=2):
    return ((version % 2 ** 32).to_bytes(4, "little")
            + bytes([len(inputs)]) + b"".join(inputs)
            + bytes([len(outputs)]) + b"".join(outputs) + bytes(4))


class Shape(unittest.TestCase):
    def test_consensus_shape_refused(self):
        a = vin()
        b = vin(prev=hashlib.sha256(b"other").digest())
        superfluous = ((2).to_bytes(4, "little") + b"\x00\x01\x02" + a + b
                       + b"\x01" + vout() + b"\x00\x00" + bytes(4))
        cases = {
            "duplicate": legacy((a, a)),
            "superfluous": superfluous,
            "all-ones value": legacy(outputs=(vout(2 ** 64 - 1),)),
            "over supply": legacy(outputs=(vout(MAX_MONEY + 1),)),
            "sum over": legacy(outputs=(vout(MAX_MONEY), vout(1))),
        }
        for name, bad in cases.items():
            with self.assertRaises(ct.TrackingError, msg=name):
                ct.parse_tx_any(bad)

    def test_honest_and_caller_policy_shapes_still_parse(self):
        self.assertEqual(ct.parse_tx_any(legacy())["outputs"], [(5_000, b"\x51")])
        self.assertEqual(len(ct.parse_tx_any(
            legacy((vin(), vin(vout=1))))["inputs"]), 2)
        # One empty witness item is a stack, not a superfluous record.
        w = ((2).to_bytes(4, "little") + b"\x00\x01\x01" + vin()
             + b"\x01" + vout() + b"\x01\x00" + bytes(4))
        self.assertTrue(ct.parse_tx_any(w)["segwit"])
        coinbase = legacy((vin(prev=bytes(32), vout=0xFFFFFFFF,
                               script=b"abcd"),), version=1)
        self.assertEqual(ct.parse_tx_any(coinbase)["inputs"][0]["vout"],
                         0xFFFFFFFF)
        self.assertEqual(ct.parse_tx_any(legacy(version=0))["version"], 0)
        self.assertEqual(ct.parse_tx_any(
            legacy(outputs=(vout(MAX_MONEY),)))["outputs"][0][0], MAX_MONEY)


if __name__ == "__main__":
    unittest.main()

"""btc_proof wire strictness: TX_FORMAT.md D1/D3/D8, at the owner.

Bytes are hand-built here from Bitcoin's serialization rules
(canonical compact sizes, segwit marker 0x00 / flag exactly 0x01,
BIP 144 superfluous witness, consensus shape), not produced by the
module under test.  Layering pinned too: this is the chain-evidence
reader, so a coinbase and any version stay readable -- those are
caller policy, and the theft tribunal needs coinbases.
"""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import btc_proof as bp  # noqa: E402

MAX_MONEY = 21_000_000 * 100_000_000


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def vin(prev=None, vout=0, script=b"", seq=0xFFFFFFFF):
    prev = hashlib.sha256(b"prev").digest() if prev is None else prev
    return (prev + vout.to_bytes(4, "little")
            + bytes([len(script)]) + script + seq.to_bytes(4, "little"))


def vout(value=5_000, script=b"\x51"):
    return (value % 2 ** 64).to_bytes(8, "little") + bytes([len(script)]) + script


def legacy(inputs=(vin(),), outputs=(vout(),), version=2):
    return ((version % 2 ** 32).to_bytes(4, "little")
            + bytes([len(inputs)]) + b"".join(inputs)
            + bytes([len(outputs)]) + b"".join(outputs) + bytes(4))


def segwit(stacks=((b"\xaa" * 64,),), inputs=None, flag=1):
    inputs = (vin(),) * len(stacks) if inputs is None else inputs
    wit = b"".join(bytes([len(s)]) + b"".join(
        bytes([len(x)]) + x for x in s) for s in stacks)
    return ((2).to_bytes(4, "little") + b"\x00" + bytes([flag])
            + bytes([len(inputs)]) + b"".join(inputs)
            + b"\x01" + vout() + wit + bytes(4))


class Canonical(unittest.TestCase):
    def test_noncanonical_varints_refused_everywhere(self):
        raw = legacy()
        bent_in = raw[:4] + b"\xfd\x01\x00" + raw[5:]
        bent_8 = raw[:4] + b"\xff" + (1).to_bytes(8, "little") + raw[5:]
        # scriptSig length 0 in the 2-byte form (offset 4+1+36)
        bent_script = raw[:41] + b"\xfd\x00\x00" + raw[42:]
        # output count (offset 4+1+41)
        bent_out = raw[:46] + b"\xfe\x01\x00\x00\x00" + raw[47:]
        w = segwit()
        # witness item count, just before the 64-byte item + locktime
        at = len(w) - 4 - 65 - 1
        bent_wit = w[:at] + b"\xfd\x01\x00" + w[at + 1:]
        for bad in (bent_in, bent_8, bent_script, bent_out, bent_wit):
            with self.assertRaisesRegex(ValueError, "non-canonical"):
                bp.parse_tx(bad)
        # Block transaction count too.
        block = bytes(80) + b"\xfd\x01\x00" + raw
        with self.assertRaisesRegex(ValueError, "non-canonical"):
            bp.parse_block(block)

    def test_honest_bytes_keep_their_txid(self):
        raw, w = legacy(), segwit()
        self.assertEqual(bp.parse_tx(raw)["txid_internal"], dsha(raw))
        self.assertEqual(bp.parse_tx(w)["txid_internal"], dsha(raw))
        self.assertEqual(bp.parse_tx(w)["wtxid_internal"], dsha(w))
        header, txs = bp.parse_block(bytes(80) + b"\x01" + raw)
        self.assertEqual(txs[0]["txid_internal"], dsha(raw))

    def test_segwit_flag_is_exactly_one(self):
        for flag in (2, 0xFF):
            with self.assertRaisesRegex(ValueError, "segwit flag"):
                bp.parse_tx(segwit(flag=flag))

    def test_hostile_bytes_are_named_value_errors(self):
        cases = (
            b"", b"\x02\x00", (2).to_bytes(4, "little"),
            (2).to_bytes(4, "little") + b"\x00",          # marker, no flag
            (2).to_bytes(4, "little") + b"\xff" + (2 ** 64 - 1).to_bytes(8, "little") + bytes(50),
            (2).to_bytes(4, "little") + b"\x01" + bytes(36)
            + b"\xff" + (2 ** 63).to_bytes(8, "little"),  # giant script
            legacy()[:-3],                                  # truncated locktime
            legacy()[:46] + b"\xff" + (2 ** 64 - 1).to_bytes(8, "little"),
            segwit()[:-4] + bytes(2),                       # cut witness/locktime
            bytes(79),                                      # block: short header
        )
        for bad in cases[:-1]:
            with self.assertRaises(ValueError, msg=bad.hex()[:40]):
                bp.parse_tx(bad)
        with self.assertRaises(ValueError):
            bp.parse_block(cases[-1])


class ConsensusShape(unittest.TestCase):
    def test_universal_shape_checks(self):
        a, b = vin(), vin(prev=hashlib.sha256(b"other").digest())
        cases = {
            "duplicate": legacy((a, a)),
            "superfluous": segwit(((), ()), inputs=(a, b)),
            "negative": legacy(outputs=(vout(-1),)),
            "over supply": legacy(outputs=(vout(MAX_MONEY + 1),)),
            "sum over": legacy(outputs=(vout(MAX_MONEY), vout(1))),
            "no inputs": (2).to_bytes(4, "little") + b"\x00\x00" + bytes(4),
            "no outputs": legacy(outputs=()),
        }
        for name, bad in cases.items():
            with self.assertRaises(ValueError, msg=name):
                bp.parse_tx(bad)
        # Same prev txid, different vout is not a duplicate; a stack
        # holding one empty item is not a superfluous witness.
        self.assertEqual(len(bp.parse_tx(legacy((a, vin(vout=1))))["inputs"]), 2)
        self.assertTrue(bp.parse_tx(segwit(((b"",),)))["segwit"])
        self.assertEqual(bp.parse_tx(legacy(outputs=(vout(MAX_MONEY),)))
                         ["outputs"][0]["value_sats"], MAX_MONEY)
        self.assertEqual(len(bp.parse_tx(legacy((a, b)))["inputs"]), 2)

    def test_caller_policy_stays_with_the_caller(self):
        # The tribunal reads coinbases; version is relay policy in
        # the CLI, not a chain-evidence refusal here.
        coinbase = legacy((vin(prev=bytes(32), vout=0xFFFFFFFF,
                               script=b"abcd"),), version=1)
        self.assertEqual(bp.parse_tx(coinbase)["inputs"][0]["vout"], 0xFFFFFFFF)
        self.assertEqual(bp.parse_tx(legacy(version=0))["version"], 0)
        self.assertEqual(bp.parse_tx(legacy(version=-1))["version"], -1)


if __name__ == "__main__":
    unittest.main()

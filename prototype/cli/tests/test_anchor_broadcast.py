"""The anchor child through the broadcast gate: TX_FORMAT.md D4.

A P2A anchor input carries empty scriptSig and an empty witness
stack by design, and the pre-broadcast parser cannot see the
previous output, so "no signature material" cannot be settled from
the bytes alone.  Layering, not a hole: the operator declares which
input is the anchor (``--anchor-input``), that input must be exactly
empty, every other input still needs authorization material, and
--expect-txid still binds the hex.  The declaration is not proof the
previous output is P2A -- the node is the judge of that, and an
unsigned draft misdeclared as an anchor is refused there, never
confirmed by this gate.
"""
import hashlib
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import satd as satd_mod  # noqa: E402
from ledger import LedgerError  # noqa: E402


def vin(tag, vout=0, script=b""):
    return (hashlib.sha256(tag).digest() + vout.to_bytes(4, "little")
            + bytes([len(script)]) + script + (0xFFFFFFFD).to_bytes(4, "little"))


def child(stacks=((), (b"\x33" * 64,)), inputs=None):
    inputs = (vin(b"parent", 3), vin(b"bumper", 2)) if inputs is None else inputs
    out = (150_240).to_bytes(8, "little") + b"\x16\x00\x14" + bytes(20)
    body = (bytes([len(inputs)]) + b"".join(inputs) + b"\x01" + out)
    if stacks is None:
        raw = (2).to_bytes(4, "little") + body + bytes(4)
        return raw, raw
    wit = b"".join(bytes([len(s)]) + b"".join(
        bytes([len(x)]) + x for x in s) for s in stacks)
    raw = (2).to_bytes(4, "little") + b"\x00\x01" + body + wit + bytes(4)
    return raw, (2).to_bytes(4, "little") + body + bytes(4)


def txid(stripped):
    return hashlib.sha256(hashlib.sha256(stripped).digest()).digest()[::-1].hex()


class AnchorInput(unittest.TestCase):
    def test_declared_anchor_child_passes_undeclared_refuses(self):
        raw, stripped = child()
        with self.assertRaisesRegex(LedgerError, "no signature material"):
            satd_mod._raw_tx_txid(raw.hex())
        self.assertEqual(satd_mod._raw_tx_txid(raw.hex(), anchor_input=0),
                         txid(stripped))

    def test_anchor_only_legacy_child(self):
        raw, stripped = child(stacks=None, inputs=(vin(b"parent", 3),))
        self.assertEqual(satd_mod._raw_tx_txid(raw.hex(), anchor_input=0),
                         txid(stripped))

    def test_declaration_covers_exactly_one_empty_input(self):
        # The other input unsigned too: still a draft.
        raw, _ = child(stacks=((), (b"",)))
        with self.assertRaisesRegex(LedgerError, "no signature material"):
            satd_mod._raw_tx_txid(raw.hex(), anchor_input=0)
        # Declared anchor carrying material is not an anchor spend.
        raw, _ = child(stacks=((b"\x33" * 64,), (b"\x33" * 64,)))
        with self.assertRaisesRegex(LedgerError, "anchor"):
            satd_mod._raw_tx_txid(raw.hex(), anchor_input=0)
        raw, _ = child(inputs=(vin(b"parent", 3, b"\x51"), vin(b"bumper", 2)))
        with self.assertRaisesRegex(LedgerError, "anchor"):
            satd_mod._raw_tx_txid(raw.hex(), anchor_input=0)

    def test_bad_anchor_index_refused(self):
        raw, _ = child()
        for bad in (2, -1, True, "0", 0.0):
            with self.assertRaises(LedgerError, msg=repr(bad)):
                satd_mod._raw_tx_txid(raw.hex(), anchor_input=bad)

    def test_superfluous_witness_still_refused_with_anchor(self):
        raw, _ = child(stacks=((), ()))
        with self.assertRaisesRegex(LedgerError, "superfluous"):
            satd_mod._raw_tx_txid(raw.hex(), anchor_input=0)


if __name__ == "__main__":
    unittest.main()

"""The strict Bitcoin wire reader, on its own (2026-12-18z).

Extracted unchanged from ``oracle.py`` when the bridge-to-wire
adapter (``bridge_wire.py``) became its second caller: the oracle
imports every producer and parser it judges, and a correspondence
check must not drag the CLI, funding and coverage into its process
to read 210 bytes.  One reader, two callers -- never a tenth parser
copied from the ninth.  ``oracle`` re-exports these names, so its
surface and every parity test read exactly as before.

Uncapped on purpose, as in the oracle: it is the yardstick that
judges caps.  Every caller declares its own ceiling and refuses by
length before calling (TX_FORMAT.md D10); ``bridge_wire`` caps at
the frozen-form 100,000 bytes.

Standard library only.  No network, no real money, no mainnet.
"""

from __future__ import annotations

import hashlib

__all__ = ["TxFormatError", "parse_reference", "dsha256"]


class TxFormatError(ValueError):
    """The bytes are not one strict Bitcoin wire transaction."""


def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


# ------------------------------------------------------- reference parser

def parse_reference(raw):
    """Strict Bitcoin wire parse; the yardstick, not a new format.

    Counts are bounded by the minimum serialized size of what they
    count before any loop runs, so a count claim can never drive
    allocation or iteration past the bytes present.  The version
    is reported as Bitcoin serializes it, a signed int32
    (nVersion): all-ones is -1, never 2^32-1, which unsigned
    would also pass a >= 2 BIP 68 gate.  Output values stay
    unsigned here and are flagged over-supply rather than refused,
    so the layer that refuses them remains visible.  Consensus questions above the
    serialization layer (duplicate outpoints, coinbase shape,
    money supply, superfluous witness) are reported as flags, not
    refusals: which layer refuses them is exactly where the
    repository's parsers differ, and the oracle must see it.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TxFormatError("raw transaction must be non-empty bytes")
    raw = bytes(raw)
    at = 0

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(raw):
            raise TxFormatError("transaction truncated")
        out, at = raw[at:at + n], at + n
        return out

    def uint(n):
        return int.from_bytes(take(n), "little")

    def varint():
        first = take(1)[0]
        if first < 0xFD:
            return first
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = uint(n)
        if value < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[n]:
            raise TxFormatError("non-canonical varint")
        return value

    def counted(min_each, what):
        n = varint()
        if n > (len(raw) - at) // min_each + 1:
            raise TxFormatError(f"{what} count {n} impossible for "
                                f"{len(raw)} bytes")
        return n

    version = int.from_bytes(take(4), "little", signed=True)
    segwit = False
    if raw[at:at + 1] == b"\x00":
        take(1)
        if take(1) != b"\x01":
            raise TxFormatError("segwit flag is not exactly 0x01")
        segwit = True
    body_start = at
    inputs = []
    for _ in range(counted(41, "input")):
        prev = take(32)
        vout = uint(4)
        script = take(varint())
        inputs.append({"prev_txid_internal": prev,
                       "txid": prev[::-1].hex(), "vout": vout,
                       "script_sig": script, "sequence": uint(4)})
    if not inputs:
        raise TxFormatError("transaction with no inputs")
    outputs = []
    for _ in range(counted(9, "output")):
        value = uint(8)
        outputs.append((value, take(varint())))
    if not outputs:
        raise TxFormatError("transaction with no outputs")
    body_end = at
    witness = [[] for _ in inputs]
    if segwit:
        witness = []
        for _ in inputs:
            stack = [take(varint()) for _ in range(counted(1, "witness"))]
            witness.append(stack)
    locktime = uint(4)
    if at != len(raw):
        raise TxFormatError("trailing bytes after locktime")
    stripped = raw[:4] + raw[body_start:body_end] + raw[-4:]
    outpoints = [(i["prev_txid_internal"], i["vout"]) for i in inputs]
    return {
        "version": version, "segwit": segwit, "inputs": inputs,
        "outputs": outputs, "witness": witness, "locktime": locktime,
        "stripped": stripped,
        "txid": dsha256(stripped)[::-1].hex(),
        "wtxid": dsha256(raw)[::-1].hex() if segwit
                 else dsha256(stripped)[::-1].hex(),
        "duplicate_inputs": len(set(outpoints)) != len(outpoints),
        "coinbase": len(inputs) == 1
                    and inputs[0]["prev_txid_internal"] == bytes(32)
                    and inputs[0]["vout"] == 0xFFFFFFFF,
        "superfluous_witness": segwit and not any(witness),
        "over_money_supply": any(v > 21_000_000 * 100_000_000
                                 for v, _ in outputs),
    }

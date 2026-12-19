"""CPFP for a stuck frozen funding transaction (the anchor, spent).

``funding_v2.py`` decided the fee-market shape -- final sequences, a
240-sat P2A anchor last -- and the regtest builder rehearsal left the
bump itself undone: "the anchor is only shown created, not spent".
This module is that bump, and only that bump.

Why a child is the only honest path: every pre-signed CET and the
initial refund spend the frozen funding outpoint, so a replacement
funding transaction at a higher fee has a different txid and orphans
the whole bundle (tested: same terms, higher fee, different txid, and
the verifier here refuses those bytes by name).  A child spending the
anchor changes no parent byte: the txid the bundle signed against,
the vault output at vout 0 and both changes survive exactly, and the
package -- parent plus child -- is what a miner prices.

What the anchor is and is not:

* **Anyone can bump.**  P2A is anyone-can-spend with an empty witness,
  so the bumper needs no party's key or cooperation -- the point,
  since a stalling party is one of the reasons funding gets stuck.
* **The anchor alone buys almost nothing.**  240 sats is the whole
  output: an anchor-only child can pay at most 240 sats of fee (one
  zero-value OP_RETURN output, because a transaction with no outputs
  is invalid), under 1 sat/vB of package lift on the canonical
  shape.  A real bump brings the bumper's own coin and takes change;
  the builder refuses dust change rather than folding it silently.
* **The child signals RBF (``0xfffffffd``), the parent stays final.**
  The child's txid commits nothing pre-signed, so re-bumping the
  child is free and safe; the parent's commits 12,663 entries.
* **Version 2, deliberately.**  A v3 (TRUC) child may not have a v2
  parent, and the frozen funding transaction is v2 -- Core's verdict
  on both versions is in ``regtest/rehearse_funding_cpfp.py``.

Two limits no builder can remove, measured against Core there rather
than asserted here: final sequences do not make the parent
unreplaceable under a full-RBF mempool (a party can still double-spend
its own funding input and abort the vault -- abort, never steal: the
other side's coin needs the other side's key), and an anyone-can-spend
anchor can be spent first by a griefer, so the honest child may have
to replace a pinning child rather than merely join the mempool.

Input signing stays a wallet act, as in the funding builder: this
emits non-witness bytes plus ``assemble_child_witness`` (empty anchor
stack, bumper stacks as supplied).  No network, no fee estimation
from a live market -- ``required_child_fee_sats`` is arithmetic over a
target the caller names, ceiling, and says 0 when the parent already
meets it.  Regtest/test design only.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import funding_v2 as fv  # noqa: E402
import verify_funding as vf  # noqa: E402  (strict frozen-form reader)

__all__ = ["BumperInput", "CpfpChild", "build_anchor_cpfp",
           "verify_anchor_cpfp", "assemble_child_witness",
           "required_child_fee_sats", "CHILD_SEQUENCE"]

CHILD_SEQUENCE = 0xFFFFFFFD   # BIP-125: the child may be re-bumped
# TX_FORMAT.md D10: the CLI broadcast gate's Phase 1 cap, restated.
# The honest child is 123 bytes frozen, 232 witnessed with one
# bumper coin, and scales at 41 frozen bytes per bumper input, so
# 100,000 refuses nothing that could broadcast and bounds both the
# verifier's inline reader and the assembler's output.
MAX_RAW_TX_BYTES = 100_000
# Padded on purpose: a bare anchor-only child is 61 bytes and Core
# refuses it as tx-size-small (measured, regtest rehearsal); this
# script makes the smallest honest child 66.
OP_RETURN = b"\x6a\x04SATD"
# Full witness stacks, never optimistic ones: P2WPKH count + 72-byte
# signature + 33-byte key with lengths; P2TR key path count + 64.
_WITNESS = {"p2wpkh": 1 + 73 + 34, "p2tr": 1 + 65}


def _kind(script):
    script = bytes(script)
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return "p2wpkh"
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return "p2wsh"
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return "p2tr"
    return None


@dataclass(frozen=True)
class BumperInput:
    """One coin the bumper brings.  SegWit only, so signing the child
    cannot move the child txid a re-bump or a watcher already named."""
    txid_hex: str
    vout: int
    value_sats: int
    prev_script: bytes

    def __post_init__(self):
        try:
            raw = bytes.fromhex(self.txid_hex)
        except (ValueError, TypeError):
            raise fv.FundingError("bumper txid must be 64 hex characters")
        if len(raw) != 32:
            raise fv.FundingError("bumper txid must be 64 hex characters")
        fv._int("vout", self.vout)
        fv._int("value_sats", self.value_sats, minimum=1)
        if _kind(self.prev_script) is None:
            raise fv.FundingError("bumper inputs must be SegWit")


def _anchor(plan):
    value, script = plan.outputs[-1]
    if (value, bytes(script)) != (fv.ANCHOR_SATS, fv.ANCHOR_SCRIPT):
        raise fv.FundingError("the plan's last output is not the P2A anchor")
    return len(plan.outputs) - 1


def _expected(plan, bumper_inputs, change_script, child_fee_sats):
    """(inputs, outputs) the one honest child has, or a refusal."""
    anchor_vout = _anchor(plan)
    fv._int("child_fee_sats", child_fee_sats, minimum=1)
    if _kind(change_script) is None:
        raise fv.FundingError("change_script must be a SegWit script")
    inputs = tuple(sorted(bumper_inputs,
                          key=lambda i: (i.txid_hex.lower(), i.vout)))
    if any(not isinstance(i, BumperInput) for i in inputs):
        raise fv.FundingError("bumper inputs must be BumperInput objects")
    seen = [(i.txid_hex.lower(), i.vout) for i in inputs]
    if len(set(seen)) != len(seen):
        raise fv.FundingError("the same bumper outpoint appears twice")
    for i in inputs:
        out = (i.txid_hex.lower(), i.vout)
        if out == (plan.txid_hex, fv.VAULT_VOUT):
            raise fv.FundingError(
                "the vault output can never be a bump input: it is what "
                "the pre-signed bundle spends")
        if out == (plan.txid_hex, anchor_vout):
            raise fv.FundingError("the anchor is already the first input")
        if out in {(x.txid_hex.lower(), x.vout) for x in plan.inputs}:
            raise fv.FundingError(
                "a funding input is spent by the parent; a child "
                "spending it again is a replacement, not a bump")
    total = fv.ANCHOR_SATS + sum(i.value_sats for i in inputs)
    change = total - child_fee_sats
    if change < 0:
        raise fv.FundingError(
            f"child fee {child_fee_sats} exceeds the anchor plus bumper "
            f"coins ({total} sats)")
    if 0 < change <= fv.P2TR_DUST_SATS:
        raise fv.FundingError(
            f"bumper change {change} sats is dust; adjust the fee or "
            "the coins -- dust is refused, never silently folded")
    outputs = ((change, bytes(change_script)),) if change \
        else ((0, OP_RETURN),)
    return anchor_vout, inputs, outputs


@dataclass(frozen=True)
class CpfpChild:
    parent_txid_hex: str
    anchor_vout: int
    bumper_inputs: tuple
    outputs: tuple
    child_fee_sats: int

    @property
    def raw(self):
        """Non-witness serialization, anchor first, bumper coins in
        outpoint order, every sequence replaceable."""
        b = bytearray((2).to_bytes(4, "little"))
        outs = [(self.parent_txid_hex, self.anchor_vout)] + \
            [(i.txid_hex, i.vout) for i in self.bumper_inputs]
        b += fv._varint(len(outs))
        for txid, vout in outs:
            b += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
            b += b"\x00" + CHILD_SEQUENCE.to_bytes(4, "little")
        b += fv._varint(len(self.outputs))
        for value, script in self.outputs:
            b += value.to_bytes(8, "little")
            b += fv._varint(len(script)) + script
        return bytes(b) + (0).to_bytes(4, "little")

    @property
    def txid_hex(self):
        return hashlib.sha256(hashlib.sha256(self.raw).digest()) \
            .digest()[::-1].hex()

    @property
    def vsize_estimate(self):
        """Ceiling vsize with full witnesses.  A P2WSH bumper's witness
        is unknowable from its script, so it is refused, not guessed."""
        witness = 1                       # the anchor's empty stack
        for i in self.bumper_inputs:
            kind = _kind(i.prev_script)
            if kind not in _WITNESS:
                raise fv.FundingError(
                    "a P2WSH bumper witness cannot be sized from its "
                    "script; measure the signed child instead")
            witness += _WITNESS[kind]
        base = len(self.raw)
        return -(-(base * 3 + base + 2 + witness) // 4)


def build_anchor_cpfp(plan, bumper_inputs, change_script, child_fee_sats):
    anchor_vout, inputs, outputs = _expected(
        plan, tuple(bumper_inputs), change_script, child_fee_sats)
    return CpfpChild(plan.txid_hex, anchor_vout, inputs, outputs,
                     child_fee_sats)


def required_child_fee_sats(*, parent_fee_sats, parent_vsize, child_vsize,
                            target_milli_sat_per_vb):
    """Fee the child must add for the package to meet the target,
    ceiling; 0 when the frozen parent already meets it alone."""
    for name, v in (("parent_fee_sats", parent_fee_sats),
                    ("parent_vsize", parent_vsize),
                    ("child_vsize", child_vsize),
                    ("target_milli_sat_per_vb", target_milli_sat_per_vb)):
        fv._int(name, v)
    need = -(-(target_milli_sat_per_vb * (parent_vsize + child_vsize)) // 1000)
    return max(0, need - parent_fee_sats)


def assemble_child_witness(raw, bumper_stacks):
    """SegWit serialization: empty stack for the anchor, then one
    supplied stack per bumper input, in the child's input order.

    The bytes are parsed first, with the strict frozen-form reader
    (canonical varints, no marker, no duplicate outpoint, outputs
    inside the money supply, the Phase 1 cap, no trailing bytes).
    The offset splice this replaces trusted ``raw[4]``: anchor-only
    garbage came back unchanged and unparsed, a child with 253 or
    more inputs refused on a count byte it could not read, and any
    truncated or bent serialization was witnessed as if honest.
    What stays caller policy, stated: that input 0 really is the
    anchor and what the sequences say -- ``verify_anchor_cpfp``
    against a plan decides that; this decides only that the bytes
    are one version-2, empty-scriptSig child shape and that every
    bumper stack carries material (an all-empty witness record is
    superfluous under BIP 144 and no node relays it)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise fv.FundingError("child bytes must be bytes")
    raw = bytes(raw)
    try:
        tx = vf.parse_tx(raw)
    except vf.FundingTxError as exc:
        raise fv.FundingError(f"child bytes do not parse: {exc}") from exc
    if tx["version"] != 2:
        raise fv.FundingError(
            f"child version {tx['version']}: the frozen parent is "
            "v2, and a v3 (TRUC) child may not have a v2 parent")
    if any(i["script_sig"] for i in tx["inputs"]):
        raise fv.FundingError("child scriptSig must be empty: SegWit "
                              "inputs sign in the witness")
    n = len(tx["inputs"])
    stacks = [tuple(s) for s in bumper_stacks]
    if len(stacks) != n - 1:
        raise fv.FundingError(
            f"the child has {n - 1} bumper inputs, "
            f"{len(stacks)} witness stacks were supplied")
    for stack in stacks:
        if not stack:
            raise fv.FundingError(
                "a bumper witness stack is empty: only the anchor "
                "signs with nothing, and an unsigned bumper coin "
                "is a draft, not a bump")
        if any(not isinstance(x, (bytes, bytearray)) for x in stack):
            raise fv.FundingError("witness items must be bytes")
    if n == 1:
        return raw   # anchor only: no witness at all, never an empty one
    witness = b"".join(fv._varint(len(s)) + b"".join(
        fv._varint(len(x)) + bytes(x) for x in s)
        for s in [()] + stacks)
    assembled = raw[:4] + b"\x00\x01" + raw[4:-4] + witness + raw[-4:]
    if len(assembled) > MAX_RAW_TX_BYTES:
        raise fv.FundingError(
            f"assembled child is {len(assembled)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte Phase 1 cap the broadcast "
            "gate enforces; refused here, not at the gate")
    return assembled


def verify_anchor_cpfp(plan, raw, bumper_inputs, change_script,
                       child_fee_sats):
    """Re-read the child bytes and refuse anything but the one honest
    child of this plan -- a replacement parent first of all."""
    if not isinstance(raw, (bytes, bytearray)):
        raise fv.FundingError("child bytes must be bytes")
    raw = bytes(raw)
    if len(raw) > MAX_RAW_TX_BYTES:
        raise fv.FundingError(
            f"child bytes are {len(raw)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte Phase 1 cap; refused unparsed")
    anchor_vout, inputs, outputs = _expected(
        plan, tuple(bumper_inputs), change_script, child_fee_sats)
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(raw):
            raise fv.FundingError("child bytes are truncated")
        out, pos = raw[pos:pos + n], pos + n
        return out

    def varint():
        # TX_FORMAT.md D2: canonical or refused.  The loose reader
        # plus field comparison verified bent bytes as the one
        # honest child, under a txid no node would relay them with.
        first = take(1)[0]
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = int.from_bytes(take(size), "little")
        if value < {2: 0xFD, 4: 0x1_0000, 8: 0x1_0000_0000}[size]:
            raise fv.FundingError(
                f"non-canonical varint in child bytes: {value} in "
                f"{size}-byte form; no node relays that serialization")
        return value

    # Signed int32 (TX_FORMAT.md D7): all-ones refuses as -1.
    version = int.from_bytes(take(4), "little", signed=True)
    if version != 2:
        raise fv.FundingError(
            f"child version {version}: the frozen parent is v2, and a "
            "v3 (TRUC) child may not have a v2 parent")
    parsed, sequences = [], []
    for _ in range(varint()):
        txid = take(32)[::-1].hex()
        vout = int.from_bytes(take(4), "little")
        if take(varint()):
            raise fv.FundingError("child scriptSig must be empty")
        sequences.append(int.from_bytes(take(4), "little"))
        parsed.append((txid, vout))
    if set(parsed) & {(x.txid_hex.lower(), x.vout) for x in plan.inputs}:
        raise fv.FundingError(
            "these bytes spend a funding input: that is a replacement "
            "funding transaction, with a different txid, and it would "
            "orphan every pre-signed CET and refund")
    parsed_outputs = []
    for _ in range(varint()):
        value = int.from_bytes(take(8), "little")
        parsed_outputs.append((value, take(varint())))
    locktime = int.from_bytes(take(4), "little")
    want = [(plan.txid_hex, anchor_vout)] + \
        [(i.txid_hex.lower(), i.vout) for i in inputs]
    if pos != len(raw) or locktime or parsed != want \
            or tuple(parsed_outputs) != outputs \
            or sequences != [CHILD_SEQUENCE] * len(want):
        raise fv.FundingError(
            "child bytes are not the anchor child of this plan "
            "(inputs, outputs, sequences, locktime or trailing bytes)")
    return {"parent_txid_hex": plan.txid_hex,
            "anchor_outpoint": (plan.txid_hex, anchor_vout),
            "inputs": tuple(parsed), "outputs": tuple(parsed_outputs),
            "sequences": tuple(sequences), "version": version,
            "child_fee_sats": child_fee_sats,
            "child_txid_hex": hashlib.sha256(
                hashlib.sha256(raw).digest()).digest()[::-1].hex()}

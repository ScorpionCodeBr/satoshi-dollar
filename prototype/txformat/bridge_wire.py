"""Bridge books checked against strict wire bytes.  EMULATION SEAM.

The decision is ``BRIDGE_WIRE_DECISION.md`` (2026-12-18z, DECISIONS
6): the bridge's canonical JSON is a permanent emulation boundary,
Bitcoin wire bytes are the only authority where real wire exists,
and the two meet in a *checked correspondence* -- never in wire
bytes synthesized from JSON.  Synthesizing would have to invent,
per transaction, the version policy, one sequence and one
scriptSig-or-witness per input, one scriptPubKey per output and
the locktime, and silently drop the kind, the script tags, the
32-byte commitments and the data object; the txid of that invention
would name a transaction nobody built, and its anyone-can-spend
stand-in scripts would be a broadcastable lie.  This module
therefore contains no wire encoder at all, and a test pins that.

What it does, in the two directions that are honest:

- :meth:`Correspondence.verify_and_register` -- a bridge item and
  the wire transaction it claims to stand for are compared field
  for field: every input outpoint (through parents already
  registered, never a mapping presented with the transaction),
  every output's satoshis in order against the scriptPubKey the
  caller derived from the terms, the declared version, sequences
  and locktime.  One satoshi moved, an anchor output dropped, a
  parent renamed or a byte order flipped is a refusal by name.
- :meth:`Correspondence.derive_bridge_item` -- the book entry is
  derived *from* strict wire bytes, so its outpoints and satoshis
  cannot be presented at all; only the book annotation the wire
  does not carry (kind, script tag, commitment) is supplied.

Parents are the teeth.  A bridge input names a bridge item id and
a wire input names a Bitcoin txid; the two are equal for no honest
pair, so a correspondence needs a registry -- and a registry the
presenter may extend per transaction would verify anything.
Here a parent is either an external coin seeded explicitly (the
one stated trust boundary: which real coin a scenario starts
from) or a pair this module already verified.  The registry is a
bijection: one bridge item never stands for two wire
transactions, and one wire transaction never backs two books.

What a verified pair does NOT prove, stated because the seam is
exactly where overclaiming starts: that the wire transaction is
mined, confirmed or unspent (chain evidence is the tracker and
the tribunal's business); that any witness or signature is valid
(the witness is read, never judged -- frozen and witnessed forms
of one transaction verify as the same pair, same txid); that the
caller's expected scriptPubKeys were derived from the terms
rather than copied out of the wire bytes (provenance cannot be
checked here, so honest callers derive them the way the producers
do and the tests take them from producer terms, never from a
parse); or that a script tag or commitment means what the book
says beyond the scriptPubKey it was checked against.

Scope, refused by name rather than approximated: coinbases (the
bridge has no inputs, the wire has one null input at vout
2^32-1, past the bridge's 10,000 -- unrepresentable both ways;
external coins are seeded), a non-empty data object (a bond
lock's terms and signature have no wire home, and the tribunal
chain that carries them is not Bitcoin at all), zero-satoshi
outputs (an OP_RETURN commitment is not a bridge output, whose
floor is 1 satoshi), vouts past 10,000, versions outside the CLI
gate's 1..3 read as the signed int32 they are, non-empty
scriptSigs (every SATD-built input is empty there, TX_FORMAT.md),
duplicate outpoints, superfluous witness, and values past the
money supply per output or summed.  The current bridge CET and
the wire CET do not correspond output for output -- no 240-satoshi
anchor, hedge-provider leg and fee combined, no dust folding --
and this adapter refuses that pair instead of ignoring the
anchor; aligning the economic shapes is the named remainder in
the decision record, not a tolerance here.

Caps before parsing, both declared numbers reused: bridge item
and wire transaction each at most 100,000 bytes (the item ceiling
and the frozen-form ceiling, TX_FORMAT.md D10 -- the largest
honest shape either side is 497 bytes of JSON or 283 of wire,
measured).  A theft transaction owes the design no shape and
stays with the tribunal's 4,000,000-byte chain reader; this seam
judges SATD-built transactions only.

Standard library only.  No network, no real money, no mainnet.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "bridge")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import chains  # noqa: E402
from chains import BridgeItemId, ChainError  # noqa: E402
from wire_reader import TxFormatError, parse_reference  # noqa: E402

__all__ = ["BridgeWireError", "WireTxId", "WirePolicy", "OutputBook",
           "VerifiedPair", "WireEvidence", "Correspondence", "MAX_WIRE_BYTES",
           "L1_KINDS"]

MAX_WIRE_BYTES = 100_000      # frozen-form ceiling, TX_FORMAT D10
MAX_BRIDGE_VOUT = 10_000      # chains.decode_tx
# The Bitcoin-shaped kinds.  "coinbase" is refused by name below,
# never silently absent; issuance records and tribunal bond locks
# are not L1 transactions and never reach this module.
L1_KINDS = ("lock", "escrow", "exit_request", "anchor", "spend")
_MAX_FIELDS = 10_000          # caller lists, bounded before any parse


class BridgeWireError(ValueError):
    """The book and the wire do not correspond, by name."""


def _int(value, name, lo, hi):
    if isinstance(value, bool) or not isinstance(value, int) \
            or not lo <= value <= hi:
        raise BridgeWireError(f"{name} must be an integer in {lo}..{hi}")
    return value


@dataclass(frozen=True)
class WireTxId:
    """A Bitcoin txid in display order.  A distinct type from
    ``BridgeItemId`` and from ``chains.DisplayOrderId`` on purpose:
    a display-order bridge id is a JSON item printed the other way,
    and this is the name of an actual wire transaction.  Neither
    substitutes for the other, and there is no conversion -- only a
    verified pair relates them."""
    hex: str

    def __post_init__(self):
        try:
            chains.check_hex(self.hex, "wire txid")
        except ChainError as exc:
            raise BridgeWireError(str(exc)) from None


@dataclass(frozen=True)
class WirePolicy:
    """What the caller declares the wire must say where the book is
    silent: version, one sequence per input, locktime.  Required,
    no defaults -- a defaulted locktime is how a refund's clock
    gets verified as zero.  The version is the signed int32 Bitcoin
    serializes, held to the CLI gate's 1..3: a caller may not
    declare -1 acceptable, and 2^32-1 is not a version at all."""
    version: int
    sequences: tuple
    locktime: int

    def __post_init__(self):
        _int(self.version, "version (signed int32, CLI gate)", 1, 3)
        if not isinstance(self.sequences, (tuple, list)) \
                or not 1 <= len(self.sequences) <= _MAX_FIELDS:
            raise BridgeWireError(
                "sequences must name every input, at most "
                f"{_MAX_FIELDS}")
        object.__setattr__(self, "sequences", tuple(
            _int(s, "sequence", 0, 2 ** 32 - 1)
            for s in self.sequences))
        _int(self.locktime, "locktime", 0, 2 ** 32 - 1)


@dataclass(frozen=True)
class OutputBook:
    """The book annotation for one derived output: the tag and
    commitment the wire does not carry.  Satoshis are absent on
    purpose -- they come from the wire or not at all."""
    script: str
    commitment: object = None

    def __post_init__(self):
        try:
            chains.check_id(self.script, "output script")
            if self.commitment is not None:
                chains.check_hex(self.commitment, "output commitment")
        except ChainError as exc:
            raise BridgeWireError(str(exc)) from None


@dataclass(frozen=True)
class WireEvidence:
    """What a booking door is handed when real wire exists.

    The wire bytes themselves, one expected scriptPubKey per output
    derived from the terms (never copied out of the bytes under
    check -- provenance cannot be judged here, so the caller's code
    must show the derivation), and the declared policy.  There is
    deliberately no field for a parent mapping, a txid claim or a
    tolerance: parents come from the registry, the txid is read
    from the bytes, and every field agrees or the booking refuses.
    Bounds are the correspondence's own, applied before parsing;
    this type only refuses shapes no check could start from."""

    wire_raw: bytes
    output_scripts: tuple
    policy: WirePolicy

    def __post_init__(self):
        if not isinstance(self.wire_raw, (bytes, bytearray)) \
                or not self.wire_raw:
            raise BridgeWireError("wire evidence carries wire bytes")
        if not isinstance(self.output_scripts, (tuple, list)) \
                or not 1 <= len(self.output_scripts) <= _MAX_FIELDS:
            raise BridgeWireError(
                "wire evidence names one expected scriptPubKey per "
                f"output, at most {_MAX_FIELDS}")
        object.__setattr__(self, "output_scripts",
                           tuple(self.output_scripts))
        if not isinstance(self.policy, WirePolicy):
            raise BridgeWireError("wire evidence declares a WirePolicy")


@dataclass(frozen=True)
class VerifiedPair:
    bridge_id: BridgeItemId
    wire_txid: WireTxId
    kind: str
    total_sats: int
    inputs: int
    outputs: int
    segwit: bool


def _reversed_hex(value):
    return bytes.fromhex(value)[::-1].hex()


def _read_wire(raw, policy):
    """Strict wire, capped first, in the shape a book can hold.

    Every refusal the correspondence layer owns, before any book
    is compared: the reader's canonicity, then consensus shape,
    then representability, then the declared policy.  The witness
    is read and reported, never judged."""
    if not isinstance(raw, (bytes, bytearray)):
        raise BridgeWireError("wire transaction is not bytes")
    if len(raw) > MAX_WIRE_BYTES:
        raise BridgeWireError(
            f"wire transaction of {len(raw)} bytes, past the "
            f"declared {MAX_WIRE_BYTES}-byte frozen-form ceiling; "
            "refused before parsing (chain evidence has its own "
            "reader and its own bound)")
    try:
        tx = parse_reference(bytes(raw))
    except TxFormatError as exc:
        raise BridgeWireError(f"wire bytes refused: {exc}") from None
    if tx["coinbase"]:
        raise BridgeWireError(
            "a coinbase has no bridge book: the wire's null input "
            "sits at vout 2^32-1 and the bridge's coinbase has no "
            "inputs at all; seed the external coin instead")
    if tx["duplicate_inputs"]:
        raise BridgeWireError("wire spends the same outpoint twice")
    if tx["superfluous_witness"]:
        raise BridgeWireError(
            "superfluous witness: marker and flag with no witness "
            "item is not a form any producer here emits")
    total = sum(v for v, _s in tx["outputs"])
    if tx["over_money_supply"] or total > chains.MAX_SATS:
        raise BridgeWireError(
            "wire outputs past the money supply, per output or summed")
    for vout, (value, script) in enumerate(tx["outputs"]):
        if value == 0:
            raise BridgeWireError(
                f"output {vout} carries zero satoshis; a bridge "
                "output's floor is 1, so an OP_RETURN commitment "
                "is not a book entry and is never dropped silently")
        if not script:
            raise BridgeWireError(
                f"output {vout} has an empty scriptPubKey; no "
                "SATD-built output is anyone-can-spend")
    for index, inp in enumerate(tx["inputs"]):
        if inp["vout"] > MAX_BRIDGE_VOUT:
            raise BridgeWireError(
                f"input {index} spends vout {inp['vout']}, past "
                f"the bridge's {MAX_BRIDGE_VOUT}; unrepresentable, "
                "not truncated")
        if inp["script_sig"]:
            raise BridgeWireError(
                f"input {index} carries a scriptSig; every "
                "SATD-built input is empty there and signs in the "
                "witness")
    if tx["version"] != policy.version:
        raise BridgeWireError(
            f"wire version {tx['version']} (signed int32), "
            f"declared {policy.version}")
    if tx["locktime"] != policy.locktime:
        raise BridgeWireError(
            f"wire locktime {tx['locktime']}, declared "
            f"{policy.locktime}; a refund's clock is not a detail")
    if len(policy.sequences) != len(tx["inputs"]):
        raise BridgeWireError(
            f"{len(policy.sequences)} sequences declared for "
            f"{len(tx['inputs'])} wire inputs")
    for index, (inp, want) in enumerate(
            zip(tx["inputs"], policy.sequences, strict=True)):
        if inp["sequence"] != want:
            raise BridgeWireError(
                f"input {index} sequence {inp['sequence']:#010x}, "
                f"declared {want:#010x}")
    tx["total_sats"] = total
    return tx


def _read_book(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise BridgeWireError("bridge item is not bytes")
    try:
        tx = chains.decode_tx(bytes(raw))   # caps before parsing
    except ChainError as exc:
        raise BridgeWireError(f"bridge item refused: {exc}") from None
    if tx["kind"] == "coinbase":
        raise BridgeWireError(
            "a bridge coinbase has no wire transaction; seed the "
            "external coin it stands for")
    if tx["kind"] not in L1_KINDS:
        raise BridgeWireError(f"kind {tx['kind']!r} is not L1")
    if not tx["inputs"]:
        raise BridgeWireError("a non-coinbase book needs inputs")
    if tx["data"]:
        raise BridgeWireError(
            "the book carries a data object, which has no wire "
            "home; terms and signatures are never dropped to make "
            "a pair verify")
    if sum(o["sats"] for o in tx["outputs"]) > chains.MAX_SATS:
        raise BridgeWireError(
            "book outputs summed past the money supply; each "
            "output inside it is not the same check")
    return tx


class Correspondence:
    """The bijection between bridge items and wire transactions.

    In memory, deliberately: persistence belongs to whichever
    store adopts the seam, with its own ceilings and restart
    re-verification, and inventing a store here would be a second
    decision smuggled into the first slice.  Named in the record."""

    def __init__(self):
        self._by_bridge = {}
        self._by_wire = {}

    def __len__(self):
        return len(self._by_bridge)

    def _record(self, bridge_id, wire_txid):
        known = self._by_bridge.get(bridge_id)
        if known is not None and known != wire_txid:
            raise BridgeWireError(
                "that bridge item already stands for a different "
                "wire transaction; one book, one transaction")
        other = self._by_wire.get(wire_txid)
        if other is not None and other != bridge_id:
            raise BridgeWireError(
                "that wire transaction already backs a different "
                "bridge item; one transaction, one book")
        self._by_bridge[bridge_id] = wire_txid
        self._by_wire[wire_txid] = bridge_id

    def seed_external(self, bridge_id, wire_txid):
        """The one trust boundary: which real coin a scenario
        starts from.  Typed on both sides, bijective like every
        other pair, and never a door for a transaction this module
        could have verified -- seeding what is checkable is the
        caller's stated choice, visible in its code."""
        if not isinstance(bridge_id, BridgeItemId) \
                or not isinstance(wire_txid, WireTxId):
            raise BridgeWireError(
                "seed with BridgeItemId and WireTxId; bare strings "
                "do not say which namespace or byte order they are in")
        self._record(bridge_id, wire_txid)

    def wire_txid_for(self, bridge_id):
        return self._by_bridge.get(bridge_id)

    def bridge_id_for(self, wire_txid):
        return self._by_wire.get(wire_txid)

    # ------------------------------------------------------ verify
    def verify_and_register(self, bridge_raw, wire_raw, *,
                            output_scripts, policy):
        """One book against one wire transaction, whole or refused.

        ``output_scripts`` is one expected scriptPubKey per output,
        derived from the terms the way the producer derived them.
        Registration happens only after every field agreed, so a
        refused pair leaves the registry exactly as it was."""
        if not isinstance(policy, WirePolicy):
            raise BridgeWireError("declare a WirePolicy")
        book = _read_book(bridge_raw)
        if not isinstance(output_scripts, (tuple, list)) \
                or len(output_scripts) != len(book["outputs"]):
            raise BridgeWireError(
                "one expected scriptPubKey per book output, "
                f"{len(book['outputs'])} of them")
        for script in output_scripts:
            if not isinstance(script, (bytes, bytearray)) \
                    or not 1 <= len(script) <= MAX_WIRE_BYTES:
                raise BridgeWireError(
                    "an expected scriptPubKey is non-empty bytes "
                    "inside the wire ceiling")
        wire = _read_wire(wire_raw, policy)
        if len(wire["inputs"]) != len(book["inputs"]):
            raise BridgeWireError(
                f"book spends {len(book['inputs'])} inputs, wire "
                f"{len(wire['inputs'])}")
        if len(wire["outputs"]) != len(book["outputs"]):
            raise BridgeWireError(
                f"book has {len(book['outputs'])} outputs, wire "
                f"{len(wire['outputs'])}; an anchor or a change "
                "output is never ignored to make the counts meet")
        for index, ((parent, vout), inp) in enumerate(
                zip(book["inputs"], wire["inputs"], strict=True)):
            known = self._by_bridge.get(BridgeItemId(parent))
            if known is None:
                raise BridgeWireError(
                    f"input {index} parent is not registered: seed "
                    "the external coin or verify the parent pair "
                    "first; a mapping presented with the "
                    "transaction would verify anything")
            if inp["txid"] == _reversed_hex(known.hex) \
                    and inp["txid"] != known.hex:
                raise BridgeWireError(
                    f"input {index} byte order mismatch: the wire "
                    "parent is the registered txid printed "
                    "reversed, not the registered transaction")
            if inp["txid"] != known.hex:
                raise BridgeWireError(
                    f"input {index} spends a different transaction "
                    "than the book's registered parent")
            if inp["vout"] != vout:
                raise BridgeWireError(
                    f"input {index} spends vout {inp['vout']}, "
                    f"the book says {vout}")
        for vout, (out, (value, script), want) in enumerate(zip(
                book["outputs"], wire["outputs"], output_scripts, strict=True)):
            if value != out["sats"]:
                raise BridgeWireError(
                    f"output {vout} carries {value} satoshis on "
                    f"the wire, {out['sats']} in the book")
            if script != bytes(want):
                raise BridgeWireError(
                    f"output {vout} scriptPubKey is not the one "
                    "the terms derive for its book tag")
        pair = VerifiedPair(
            bridge_id=chains.bridge_item_id(bytes(bridge_raw)),
            wire_txid=WireTxId(wire["txid"]), kind=book["kind"],
            total_sats=wire["total_sats"],
            inputs=len(wire["inputs"]),
            outputs=len(wire["outputs"]), segwit=wire["segwit"])
        self._record(pair.bridge_id, pair.wire_txid)
        return pair

    # ------------------------------------------------------ derive
    def derive_bridge_item(self, wire_raw, *, kind, output_books,
                           policy):
        """The book entry, derived from strict wire bytes.

        Outpoints (through registered parents, reversed copies
        refused by name) and satoshis come from the wire; kind,
        tags and commitments are the annotation.  Nothing is
        registered: deriving and then verifying the same bytes
        with the same reader is a round trip, not an independent
        proof, and the caller says which act it means."""
        if kind not in L1_KINDS:
            raise BridgeWireError(
                f"kind {kind!r} has no derived book; coinbases are "
                "seeded and records are not L1 transactions")
        if not isinstance(policy, WirePolicy):
            raise BridgeWireError("declare a WirePolicy")
        if not isinstance(output_books, (tuple, list)) \
                or not 1 <= len(output_books) <= _MAX_FIELDS \
                or not all(isinstance(b, OutputBook)
                           for b in output_books):
            raise BridgeWireError(
                "one OutputBook per output, bounded before parsing")
        wire = _read_wire(wire_raw, policy)
        if len(output_books) != len(wire["outputs"]):
            raise BridgeWireError(
                f"{len(output_books)} output books for "
                f"{len(wire['outputs'])} wire outputs; the anchor "
                "gets a book entry like every other output")
        inputs = []
        for index, inp in enumerate(wire["inputs"]):
            parent = self._by_wire.get(WireTxId(inp["txid"]))
            if parent is None:
                if WireTxId(_reversed_hex(inp["txid"])) in self._by_wire:
                    raise BridgeWireError(
                        f"input {index} byte order mismatch: that "
                        "parent is registered printed the other way")
                raise BridgeWireError(
                    f"input {index} parent is not registered: seed "
                    "the external coin or verify the parent pair first")
            inputs.append((parent.hex, inp["vout"]))
        raw = chains.encode_tx(kind, inputs, [
            {"sats": value, "script": book.script,
             "commitment": book.commitment}
            for (value, _s), book in zip(wire["outputs"],
                                         output_books, strict=True)])
        _read_book(raw)      # the derived book passes its own door
        return raw

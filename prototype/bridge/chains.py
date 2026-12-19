"""Emulated chains for the SATD bridge protocol. EMULATION ONLY.

Two hash-linked, proof-of-work chains with Merkle inclusion proofs:

- an L1 chain shaped like Bitcoin in the respects the bridge depends
  on (transactions with inputs and outputs, outpoints, no double
  spend inside the canonical chain, coinbase cap, confirmations,
  reorganisations decided by cumulative work), and
- an issuance chain whose blocks carry mint / transfer / burn /
  exit-lock records.

Neither is Bitcoin and neither is a rollup. The rollup/L2 direction
is NOT decided by the author; proof of work here is a stand-in for
"whatever makes a chain canonical and final", chosen because it can
be verified from the headers alone without inventing a sequencer, a
validator set, or a data-availability layer. A real L2 would replace
the finality rule; it must not replace the checks in ``bridge.py``
(inclusion, commitments, nullifiers, replay).

What is real here: the hashes, the Merkle branches, the work
comparison, the double-spend scan, the arithmetic. What is not:
difficulty (8 bits, so a test can mine 1,008 blocks), scripts
(output "scripts" are tags, not Bitcoin Script), fees (inputs may
exceed outputs; the difference is burned in the emulation), and
networking (a chain is a list of blocks handed to the verifier,
which re-validates it whole -- a full node, not SPV).

Standard library only. No real money, no mainnet, no token.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from dataclasses import dataclass

EMULATION_BITS = 8            # leading zero bits; a test parameter
MAX_SATS = 21_000_000 * 100_000_000
COINBASE_CAP_SATS = 500_000_000  # per block, emulation subsidy cap
ZERO32 = "00" * 32

# Declared size bounds (CHAIN_CAP_DECISION.md).  An input with no
# declared ceiling is unbounded, not fast: before these, the birth
# record capped tribunal blocks at 100,000 but chain validation
# itself capped nothing -- a 200,000-item block and a 20 MB item
# both validated, and every store loader read the whole file and
# let deeply nested JSON escape as RecursionError.  Each number is
# derived from a bound already published in this repository:
# - blocks: the birth record's published tribunal ceiling, now the
#   ceiling of every emulated chain, so no chain this system can
#   use is longer than a record may carry;
# - item bytes: the CLI's Phase 1 raw-transaction cap
#   (prototype/cli/satd.py _MAX_RAW_TX_BYTES).  The largest
#   legitimate item here is a pooled payout -- at most 64 coins
#   and 257 outputs by engine_exits policy, roughly 33 KB of
#   canonical JSON -- so the cap keeps about 3x headroom;
# - items per block: engine_wiring.MAX_MEMPOOL_TXS, the bounded
#   mempool snapshot; producers here mine one item per block;
# - item bytes per block: ten maximum items, the CLI's 1 MB
#   evidence ceiling, so the per-item and per-block counts cannot
#   multiply into a gigabyte block;
# - store bytes: a declared emulation ceiling, not a proof about
#   legitimate maxima.  An empty block is 262 bytes of canonical
#   JSON (measured), so a maximum-length empty chain is about
#   26 MB and this ceiling holds about ten such copies -- the
#   whole-chain-in-every-birth shape.  Saving past it refuses
#   before the atomic replace, so the last loadable store stands;
#   production needs the state proof THEFT_WIRING_DECISION.md
#   already names, not a larger number here;
# - JSON depth: prototype/engine/engine_store.py's 64.
MAX_CHAIN_BLOCKS = 100_000
MAX_ITEM_BYTES = 100_000
MAX_ITEMS_PER_BLOCK = 10_000
MAX_BLOCK_ITEM_BYTES = 10 * MAX_ITEM_BYTES
MAX_STORE_BYTES = 256_000_000
MAX_STORE_JSON_DEPTH = 64


class ChainError(ValueError):
    pass


def check_chain_length(blocks):
    if not isinstance(blocks, list) or not blocks:
        raise ChainError("empty chain")
    if len(blocks) > MAX_CHAIN_BLOCKS:
        raise ChainError(
            f"chain of {len(blocks)} blocks, past the declared "
            f"{MAX_CHAIN_BLOCKS}-block emulation ceiling; refused "
            "before any header or item is hashed")


def check_block_items(items, hex_encoded=True):
    """Refuse a pathological block by its lengths alone, before
    hex decoding, Merkle hashing or duplicate scanning."""
    if not isinstance(items, list):
        raise ChainError("block items must be a list")
    if len(items) > MAX_ITEMS_PER_BLOCK:
        raise ChainError(
            f"block of {len(items)} items, past the declared "
            f"{MAX_ITEMS_PER_BLOCK}-item ceiling")
    unit = 2 if hex_encoded else 1
    total = 0
    for raw in items:
        if hex_encoded and not isinstance(raw, str):
            raise ChainError("item is not hex")
        if not hex_encoded and not isinstance(raw, (bytes, bytearray)):
            raise ChainError("item is not bytes")
        if len(raw) > unit * MAX_ITEM_BYTES:
            raise ChainError(
                f"item past the declared {MAX_ITEM_BYTES}-byte "
                "ceiling; no legitimate transaction or record "
                "here is that large")
        total += len(raw)
        if total > unit * MAX_BLOCK_ITEM_BYTES:
            raise ChainError(
                f"block items past the declared "
                f"{MAX_BLOCK_ITEM_BYTES}-byte ceiling")


def load_store_json(path, error):
    """Read one bridge store, bounded before it is read.

    Size is refused from fstat, so a giant file is never loaded;
    malformed, non-UTF-8, giant-integer and deeply nested JSON are
    the caller's named refusal, never a RecursionError or a bare
    ValueError escaping the load."""
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size > MAX_STORE_BYTES:
            raise error(
                f"store of {size} bytes, past the declared "
                f"{MAX_STORE_BYTES}-byte emulation ceiling; "
                "refusing to read it")
        raw = fh.read(MAX_STORE_BYTES + 1)
    if len(raw) > MAX_STORE_BYTES:
        raise error("store grew past the declared ceiling while "
                    "being read; refusing")
    try:
        envelope = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise error(f"store is not bounded JSON: {exc}") from exc
    stack = [(envelope, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_STORE_JSON_DEPTH:
            raise error(
                f"store JSON nested past the declared "
                f"{MAX_STORE_JSON_DEPTH} levels; refusing")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values()
                         if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node
                         if isinstance(v, (dict, list)))
    return envelope


def store_bytes(envelope, error):
    """Canonical store bytes, refused past the ceiling the loader
    enforces -- before the atomic replace, so growth can never
    brick a store into one this code will not read back."""
    data = canonical(envelope)
    if len(data) > MAX_STORE_BYTES:
        raise error(
            f"store would be {len(data)} bytes, past the declared "
            f"{MAX_STORE_BYTES}-byte emulation ceiling; the last "
            "loadable store stands, and the production shape is a "
            "state proof, not a larger store")
    return data


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def item_id(item: bytes) -> str:
    """The bridge emulation's stored id: double-SHA256 hex in
    INTERNAL byte order, never a Bitcoin txid.

    Deliberately not flipped to display order
    (ID_ORDER_DECISION.md): this text is embedded in transaction
    inputs, judge-signed authorized sets, outpoint nullifiers and
    checkpoints, so flipping it invalidates every existing chain
    and signature -- and canonical JSON is not wire bytes, so the
    flipped text would still name no Bitcoin transaction.  Code
    crossing toward Bitcoin text goes through the typed, labelled
    boundary below (BridgeItemId / DisplayOrderId), never a bare
    string copy."""
    return sha256d(item).hex()


def _leaf(item: bytes) -> bytes:
    # Domain-separated so a leaf can never be replayed as a node.
    return sha256d(b"satd-bridge-leaf\x00" + item)


def _node(left: bytes, right: bytes) -> bytes:
    return sha256d(b"satd-bridge-node\x00" + left + right)


def merkle_root(items) -> str:
    if not items:
        return sha256d(b"satd-bridge-empty\x00").hex()
    level = [_leaf(i) for i in items]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])  # Bitcoin-style odd duplication
        level = [_node(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_branch(items, index: int):
    """[(sibling_hex, sibling_is_left), ...] from leaf to root."""
    if not 0 <= index < len(items):
        raise ChainError("branch index out of range")
    level = [_leaf(i) for i in items]
    branch = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = index ^ 1
        branch.append([level[sibling].hex(), sibling < index])
        level = [_node(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
        index //= 2
    return branch


def verify_branch(item: bytes, branch, root_hex: str) -> bool:
    try:
        cur = _leaf(item)
        for sibling_hex, is_left in branch:
            sibling = bytes.fromhex(sibling_hex)
            if len(sibling) != 32 or not isinstance(is_left, bool):
                return False
            cur = _node(sibling, cur) if is_left else _node(cur, sibling)
        return cur.hex() == root_hex
    except (ValueError, TypeError):
        return False


def check_int(value, name, lo=0, hi=2 ** 63 - 1):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ChainError(f"{name} must be an integer")
    if not lo <= value <= hi:
        raise ChainError(f"{name} out of range")
    return value


def check_hex(value, name, nbytes=32):
    if (not isinstance(value, str) or len(value) != 2 * nbytes
            or any(c not in "0123456789abcdef" for c in value)):
        raise ChainError(f"{name} must be {nbytes} bytes of lowercase hex")
    return value


def check_id(value, name):
    if (not isinstance(value, str) or not 1 <= len(value) <= 128
            or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise ChainError(f"{name} must be a short printable ASCII id")
    return value


# ------------------------------------------------- id byte-order boundary
# txformat D11: the same double-SHA256, opposite byte order from
# every Bitcoin txid text in the repository, so a future
# bridge-to-wire translation copying an id across would name the
# wrong transaction silently.  The stored id does not flip (see
# item_id); instead the boundary is typed and labelled, conversion
# is explicit, and a reversal is refused by name.  This does NOT
# unify bridge JSON with wire bytes: that design decision is stated
# in prototype/txformat/TX_FORMAT.md and not taken here.  A
# display-order bridge id is still the name of a JSON item printed
# the other way, not of any Bitcoin transaction.

BRIDGE_ID_ORDER = "bridge-internal"
DISPLAY_ID_ORDER = "bitcoin-display"


def _reversed_hex(value: str) -> str:
    return bytes.fromhex(value)[::-1].hex()


@dataclass(frozen=True)
class BridgeItemId:
    """A bridge item id in stored (internal) byte order."""
    hex: str

    def __post_init__(self):
        check_hex(self.hex, "bridge item id")

    def to_display_order(self) -> "DisplayOrderId":
        return DisplayOrderId(_reversed_hex(self.hex))

    def labelled(self) -> dict:
        return {"id": self.hex, "order": BRIDGE_ID_ORDER}


@dataclass(frozen=True)
class DisplayOrderId:
    """The same hash printed as Bitcoin text prints txids.  A
    distinct type on purpose: it never equals, hashes as, or
    silently substitutes for a BridgeItemId or a bare string."""
    hex: str

    def __post_init__(self):
        check_hex(self.hex, "display-order id")

    def to_bridge_item_id(self) -> BridgeItemId:
        return BridgeItemId(_reversed_hex(self.hex))

    def labelled(self) -> dict:
        return {"id": self.hex, "order": DISPLAY_ID_ORDER}


def bridge_item_id(item) -> BridgeItemId:
    """Typed id of one item, refused past the declared item ceiling
    by length alone, before any hashing."""
    if not isinstance(item, (bytes, bytearray)):
        raise ChainError("item is not bytes")
    if len(item) > MAX_ITEM_BYTES:
        raise ChainError(
            f"item past the declared {MAX_ITEM_BYTES}-byte ceiling; "
            "refused before hashing")
    return BridgeItemId(item_id(bytes(item)))


def parse_labelled_id(obj):
    """The only door for an id arriving as data: exactly
    {"id": ..., "order": ...}.  A bare string carries no order and
    is refused, however plausible its hex."""
    if not isinstance(obj, dict) or set(obj) != {"id", "order"}:
        raise ChainError(
            "an id crossing a boundary must be labelled "
            '{"id", "order"}; a bare string does not say which '
            "byte order it is in")
    if obj["order"] == BRIDGE_ID_ORDER:
        return BridgeItemId(obj["id"])
    if obj["order"] == DISPLAY_ID_ORDER:
        return DisplayOrderId(obj["id"])
    raise ChainError(
        f"unknown id byte order; expected {BRIDGE_ID_ORDER!r} or "
        f"{DISPLAY_ID_ORDER!r}")


def require_bridge_item(item, claimed) -> BridgeItemId:
    """Check a claimed id against the item bytes themselves.

    A display-order copy -- typed or smuggled into a bridge field --
    is a named byte-order mismatch, never an unknown transaction."""
    actual = bridge_item_id(item)
    if isinstance(claimed, DisplayOrderId):
        raise ChainError(
            "display-order id where a bridge item id belongs; "
            "convert explicitly with to_bridge_item_id(), never "
            "copy id text across the byte-order boundary")
    if not isinstance(claimed, BridgeItemId):
        raise ChainError(
            "a bare string does not say which byte order it is in; "
            "use BridgeItemId or parse_labelled_id()")
    if claimed == actual:
        return actual
    if claimed.hex == _reversed_hex(actual.hex):
        raise ChainError(
            "byte order mismatch: the claimed id is this item "
            "printed in Bitcoin display order, not its bridge id")
    raise ChainError("the claimed id does not name this item")


# ---------------------------------------------------------------- chain

class EmulatedChain:
    """A list of blocks; every verifier re-validates the whole list.

    Block = {"header": {...}, "items": [hex, ...]}. Headers commit to
    chain id, height, previous header hash, Merkle root, timestamp,
    difficulty bits and nonce. Bits are pinned by the verifier, so a
    presenter cannot lower the difficulty and call it the same chain.
    """

    chain_id = "abstract"

    def __init__(self, bits=EMULATION_BITS, blocks=None):
        self.bits = bits
        if blocks:
            check_chain_length(blocks)   # before the deepcopy
        self.blocks = copy.deepcopy(blocks) if blocks else [self._genesis()]

    # -- construction (the emulated miner / sequencer) --
    def _mine(self, height, prev, root, timestamp):
        header = {"chain": self.chain_id, "height": height, "prev": prev,
                   "merkle_root": root, "timestamp": timestamp,
                   "bits": self.bits, "nonce": 0}
        while not self._pow_ok(header):
            header["nonce"] += 1
        return header

    def _genesis(self):
        return {"header": self._mine(0, ZERO32, merkle_root([]), 0),
                "items": []}

    @staticmethod
    def header_hash(header) -> str:
        return sha256d(b"satd-bridge-header\x00" + canonical(header)).hex()

    @classmethod
    def _pow_ok(cls, header) -> bool:
        return int(cls.header_hash(header), 16) >> (256 - header["bits"]) == 0

    @property
    def tip_height(self):
        return self.blocks[-1]["header"]["height"]

    def add_block(self, items=(), timestamp=None):
        items = list(items)
        check_block_items(items, hex_encoded=False)
        if len(self.blocks) >= MAX_CHAIN_BLOCKS:
            raise ChainError(
                f"chain already at the declared {MAX_CHAIN_BLOCKS}"
                "-block emulation ceiling; a producer does not "
                "mine what no verifier will read")
        prev = self.blocks[-1]["header"]
        ts = prev["timestamp"] + 600 if timestamp is None else timestamp
        block = {"header": self._mine(prev["height"] + 1,
                                      self.header_hash(prev),
                                      merkle_root(items), ts),
                 "items": [i.hex() for i in items]}
        self.blocks.append(block)
        return block

    def mine(self, n=1):
        for _ in range(n):
            self.add_block()

    def fork_at(self, height):
        """A competing chain sharing blocks below ``height``."""
        other = object.__new__(type(self))
        other.bits = self.bits
        other.blocks = copy.deepcopy(self.blocks[:height])
        if not other.blocks:
            raise ChainError("cannot fork below genesis")
        return other

    def proof_for(self, wanted_id):
        """Inclusion proof for an item, or None. The proof is data a
        presenter could forge; ``verify_inclusion`` is the check.

        Accepts a BridgeItemId or the stored internal-order string
        this chain's own callers already hold.  A display-order id
        is refused by name, and so is a string that turns out to be
        an item here printed reversed: before ID_ORDER_DECISION.md
        that copy came back None, indistinguishable from an absent
        transaction (txformat D11).  The reversal check rides the
        same scan -- one hash per item, no second pass."""
        if isinstance(wanted_id, DisplayOrderId):
            raise ChainError(
                "display-order id where a bridge item id belongs; "
                "convert explicitly with to_bridge_item_id()")
        if isinstance(wanted_id, BridgeItemId):
            wanted_id = wanted_id.hex
        check_hex(wanted_id, "bridge item id")
        reversed_seen = False
        reversed_wanted = _reversed_hex(wanted_id)
        for block in self.blocks:
            check_block_items(block["items"])
            items = [bytes.fromhex(i) for i in block["items"]]
            for index, item in enumerate(items):
                found = item_id(item)
                if found == wanted_id:
                    return {"item": item.hex(),
                            "height": block["header"]["height"],
                            "index": index,
                            "branch": merkle_branch(items, index)}
                if found == reversed_wanted:
                    reversed_seen = True
        if reversed_seen:
            raise ChainError(
                "byte order mismatch: that id is an item in this "
                "chain printed in Bitcoin display order, not its "
                "bridge id; convert explicitly, never copy id "
                "text across the boundary")
        return None

    # -- verification (never trusts the presenter) --
    def validate_header(self, header, height, prev_hash, prev_ts):
        """One header against its expected place; returns its hash.

        The single copy of these rules: whole-chain validation, the
        suffix replay after a state checkpoint, and the header-only
        ancestry proof between two checkpoints all call it, so a
        cheap path can never drift into a weaker one."""
        h = header
        if not isinstance(h, dict) or set(h) != {
                "chain", "height", "prev", "merkle_root",
                "timestamp", "bits", "nonce"}:
            raise ChainError("malformed header")
        if h["chain"] != self.chain_id:
            raise ChainError("wrong chain id")
        if h["height"] != height or h["prev"] != prev_hash:
            raise ChainError("broken header linkage")
        if h["bits"] != self.bits:
            raise ChainError("difficulty not the pinned difficulty")
        check_int(h["timestamp"], "timestamp")
        check_int(h["nonce"], "nonce")
        if h["timestamp"] <= prev_ts and height:
            raise ChainError("timestamps must increase in the emulation")
        if not self._pow_ok(h):
            raise ChainError("insufficient proof of work")
        return self.header_hash(h)

    def validate_block(self, block, height, prev_hash, prev_ts):
        """One whole block (header, ceilings, Merkle root, duplicate
        items) against its expected place; returns the header hash.
        State transitions are the subclass's, applied separately."""
        if not isinstance(block, dict) or set(block) != {"header", "items"}:
            raise ChainError("malformed block")
        header_hash = self.validate_header(
            block["header"], height, prev_hash, prev_ts)
        check_block_items(block["items"])
        items = []
        for raw in block["items"]:
            try:
                items.append(bytes.fromhex(raw))
            except (ValueError, TypeError):
                raise ChainError("item is not hex") from None
        if merkle_root(items) != block["header"]["merkle_root"]:
            raise ChainError("merkle root does not match block items")
        if len({item_id(i) for i in items}) != len(items):
            raise ChainError("duplicate item in one block")
        return header_hash

    def validate(self, blocks=None):
        blocks = self.blocks if blocks is None else blocks
        check_chain_length(blocks)
        prev_hash, prev_ts = ZERO32, -1
        for height, block in enumerate(blocks):
            prev_hash = self.validate_block(block, height, prev_hash,
                                            prev_ts)
            prev_ts = block["header"]["timestamp"]
        if blocks[0] != self._genesis():
            raise ChainError("genesis is not the pinned genesis")
        self.validate_items(blocks)
        return blocks

    def validate_items(self, blocks):
        """Subclass state-transition rules, replayed from genesis."""

    @staticmethod
    def work(blocks):
        return sum(2 ** b["header"]["bits"] for b in blocks)

    def adopt_if_more_work(self, candidate_blocks) -> bool:
        """Reorganisation rule: strictly more cumulative work, and the
        candidate must validate whole. Ties keep the incumbent, so a
        same-work fork never flips the canonical chain."""
        self.validate(candidate_blocks)
        if self.work(candidate_blocks) > self.work(self.blocks):
            self.blocks = copy.deepcopy(candidate_blocks)
            return True
        return False

    def verify_inclusion(self, blocks, proof, min_confirmations):
        """Check a Merkle inclusion proof against a validated chain.

        Returns (item_bytes, height, confirmations). Raises on a
        forged branch, a height outside the chain, an item that is
        not the one in the block at that index, or too few
        confirmations. The index cross-check matters: with odd-leaf
        duplication a branch alone does not pin the position."""
        self.validate(blocks)
        if not isinstance(proof, dict) or set(proof) != {
                "item", "height", "index", "branch"}:
            raise ChainError("malformed inclusion proof")
        height = check_int(proof["height"], "proof height")
        index = check_int(proof["index"], "proof index")
        if height >= len(blocks):
            raise ChainError("proof height outside the chain")
        block = blocks[height]
        if index >= len(block["items"]):
            raise ChainError("proof index outside the block")
        try:
            item = bytes.fromhex(proof["item"])
        except (ValueError, TypeError):
            raise ChainError("proof item is not hex") from None
        if block["items"][index] != proof["item"]:
            raise ChainError("item is not at the claimed position")
        if not verify_branch(item, proof["branch"],
                             block["header"]["merkle_root"]):
            raise ChainError("merkle branch does not reach the header root")
        confirmations = len(blocks) - height
        if confirmations < min_confirmations:
            raise ChainError(
                f"{confirmations} confirmations, need {min_confirmations}")
        return item, height, confirmations


# ------------------------------------------------------------------- L1

def encode_tx(kind, inputs, outputs, data=None) -> bytes:
    return canonical({"v": 1, "kind": kind,
                      "inputs": [[t, v] for t, v in inputs],
                      "outputs": outputs, "data": data or {}})


def _refuse_json_constant(name):
    # json.loads accepts NaN / Infinity / -Infinity, which are not
    # JSON, and canonical() writes them back -- so a data object
    # carrying one passed the canonical check byte for byte
    # (measured 2026-12-18z).  A value no other reader can name is
    # not a transaction field.
    raise ChainError(f"transaction carries {name}, which is not JSON")


def decode_tx(raw: bytes) -> dict:
    # Bounded before it is read, like every other door here.  Until
    # 2026-12-18z this reader alone capped nothing: a 200,174-byte
    # item past the declared ceiling decoded (callers that came
    # through a block were saved by check_block_items, direct
    # callers were not), 20,000 nested lists escaped as
    # RecursionError, 5,000 decoded whole, and "v":true passed
    # because True == 1.  The ceilings are the ones already
    # declared: MAX_ITEM_BYTES for the item, MAX_STORE_JSON_DEPTH
    # for the nesting.  Output sums are deliberately not capped
    # here -- the tribunal chain counts bond units in this shape,
    # and conservation is the chain's rule; the L1 bridge-to-wire
    # adapter refuses a sum past the money supply by name.
    if not isinstance(raw, (bytes, bytearray)):
        raise ChainError("transaction is not bytes")
    if len(raw) > MAX_ITEM_BYTES:
        raise ChainError(
            f"transaction of {len(raw)} bytes, past the declared "
            f"{MAX_ITEM_BYTES}-byte ceiling; refused before parsing")
    raw = bytes(raw)
    try:
        tx = json.loads(raw, parse_constant=_refuse_json_constant)
    except ChainError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise ChainError("transaction is not canonical JSON") from None
    stack = [(tx, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_STORE_JSON_DEPTH:
            raise ChainError(
                f"transaction JSON nested past the declared "
                f"{MAX_STORE_JSON_DEPTH} levels; refusing")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values()
                         if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node
                         if isinstance(v, (dict, list)))
    if canonical(tx) != raw:
        raise ChainError("transaction encoding is not canonical")
    if not isinstance(tx, dict) or set(tx) != {"v", "kind", "inputs",
                                               "outputs", "data"}:
        raise ChainError("malformed transaction")
    if type(tx["v"]) is not int or tx["v"] != 1 \
            or tx["kind"] not in ("coinbase", "lock", "escrow",
                                          "exit_request", "anchor", "spend"):
        raise ChainError("unknown transaction kind")
    if not isinstance(tx["inputs"], list) or not isinstance(tx["outputs"], list):
        raise ChainError("malformed inputs/outputs")
    if not tx["outputs"] or not isinstance(tx["data"], dict):
        raise ChainError("transaction needs outputs and a data object")
    seen = set()
    for inp in tx["inputs"]:
        if not isinstance(inp, list) or len(inp) != 2:
            raise ChainError("malformed input")
        check_hex(inp[0], "input txid")
        check_int(inp[1], "input vout", hi=10_000)
        if tuple(inp) in seen:
            raise ChainError("same input twice")
        seen.add(tuple(inp))
    for out in tx["outputs"]:
        if not isinstance(out, dict) or set(out) != {"sats", "script",
                                                     "commitment"}:
            raise ChainError("malformed output")
        check_int(out["sats"], "output sats", lo=1, hi=MAX_SATS)
        check_id(out["script"], "output script")
        if out["commitment"] is not None:
            check_hex(out["commitment"], "output commitment")
    return tx


class L1Chain(EmulatedChain):
    """Bitcoin-shaped emulation: UTXOs, no double spend, coinbase cap.

    No signatures on inputs: the emulation does not model who may
    spend an output (Bitcoin Script does that, and the guarded vault
    is proved in regtest elsewhere in this repository). What the
    bridge needs from L1 -- that an outpoint exists once, is unspent,
    and sits under a header with work on it -- is enforced here.
    """

    chain_id = "satd-emulated-l1-v1"

    def validate_items(self, blocks):
        self.utxo_set(blocks)

    @staticmethod
    def utxo_set(blocks):
        utxos, seen_txids = {}, set()
        for block in blocks:
            L1Chain.apply_block(utxos, seen_txids, block)
        return utxos

    @staticmethod
    def apply_block(utxos, seen_txids, block):
        """Apply one validated block's transactions to a state.

        The single copy of the L1 transition rules: replay from
        genesis and replay of the suffix after a state checkpoint
        both call it, so the cheap path refuses exactly what the
        whole chain refuses (double spend, a txid seen before the
        checkpoint, coinbase over cap).  Mutates both arguments;
        a refusal may leave them partly applied, so a caller that
        must keep its old state copies first."""
        coinbases = 0
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            tx, txid = decode_tx(raw), item_id(raw)
            if txid in seen_txids:
                raise ChainError("duplicate txid in chain")
            seen_txids.add(txid)
            total_out = sum(o["sats"] for o in tx["outputs"])
            if tx["kind"] == "coinbase":
                coinbases += 1
                if tx["inputs"] or total_out > COINBASE_CAP_SATS:
                    raise ChainError("coinbase over cap or with inputs")
                if tx["data"].get("height") != block["header"]["height"]:
                    raise ChainError("coinbase must commit to its height")
            else:
                if not tx["inputs"]:
                    raise ChainError("non-coinbase without inputs")
                total_in = 0
                for t, v in tx["inputs"]:
                    if (t, v) not in utxos:
                        raise ChainError(
                            "input missing or already spent (double spend)")
                    total_in += utxos.pop((t, v))["sats"]
                if total_out > total_in:
                    raise ChainError("outputs exceed inputs")
            for v, out in enumerate(tx["outputs"]):
                utxos[(txid, v)] = out
        if coinbases > 1:
            raise ChainError("more than one coinbase in a block")

    def coinbase(self, sats, script="miner"):
        height = self.tip_height + 1
        tx = encode_tx("coinbase", [], [{"sats": sats, "script": script,
                                         "commitment": None}],
                       {"height": height})
        self.add_block([tx])
        return item_id(tx)


class IssuanceChain(EmulatedChain):
    """Record carrier only; the state-transition replay lives in
    ``bridge.replay_issuance``, because mint validity depends on
    which L1 locks the bridge has verified."""

    chain_id = "satd-emulated-issuance-v1"

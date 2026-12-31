#!/usr/bin/env python3
"""Bitcoin half of the SATD theft tribunal: real SPV proofs, no trust.

A theft is not judged by intent. For a registered guarded vault UTXO,
theft is a confirmed transaction that spends the outpoint and whose
txid is not in the authorized set committed before funding (the
pre-signed CETs plus the initial refund; witness data is not part of
a txid, so those ids are fixed at setup). This module extracts, from
a real Bitcoin Core node, everything a contract on another chain
needs to check that statement by itself, and re-verifies every proof
locally before handing it over:

  * the full raw spending transaction, witness included;
  * its block header, and the headers that confirm it;
  * a Merkle proof of its txid against the header;
  * a Merkle proof of its wtxid against the coinbase witness
    commitment -- this is what binds the WITNESS (hence who signed)
    to the block, since the txid tree alone says nothing about it;
  * the raw coinbase and its own txid proof;
  * a non-membership proof against the sorted authorized-set root
    (adjacent predecessor/successor leaves).

Signer attribution needs no signature verification here or in the
contract: in tapscript a non-empty CHECKSIG/CHECKSIGADD signature
that does not verify aborts the script, so in a confirmed spend a
non-empty guard slot means that guard's key really signed. Core
already checked; the witness commitment proves the stack we are
reading is the stack that was mined.

Byte order, exactly (shared tribunal interface):
  * txid / wtxid / block hash / Merkle root are INTERNAL order, the
    raw double-SHA256 output bytes, never the reversed display hex.
    Display hex appears only in fields named *_display.
  * Authorized-set tree: txids sorted ascending as uint256, plus
    sentinels 0x00..00 and 0xff..ff; leaf = sha256(0x00 || txid),
    node = sha256(0x01 || left || right); padded with the max
    sentinel leaf to the next power of two. Duplicate txids are
    removed before sorting (the vault's 603 CET outcomes are 601
    distinct transactions -- the tails pay the end grid splits).
  * Bitcoin Merkle proofs: double-SHA256 pairs, odd leaf duplicated,
    siblings bottom-up, index bits LSB first.

Regtest only in the rehearsals; the proof code itself is network
agnostic. No real money, no mainnet transactions.
"""
import hashlib, json, os, shutil, struct, subprocess, tempfile, time

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")

# Guarded-vault leaf witness, 0-based, as `assemble_witness` in
# prototype/satd-vault/src/guarded.rs builds it:
#   [HP, U, G7, G6, G5, G4, G3, G2, G1, leaf script, control block]
# Guard indices are 0-based (G1..G7 = 0..6), so guard i is at 8 - i.
# Clean-stack rules force exactly nine stack items; the only legal
# extra is a Taproot annex after the control block (12 items, indices
# 0..10 unchanged). The Rust example's `witness_info` mode prints the
# same layout with the leaf script and its hashes, so a rehearsal can
# check this table against the code that built the vault.
HP_SLOT, USER_SLOT = 0, 1
GUARD_SLOTS = {i: 8 - i for i in range(7)}
LEAF_SCRIPT_SLOT, CONTROL_BLOCK_SLOT, ANNEX_SLOT = 9, 10, 11
WITNESS_ITEMS = 11

def sha256(b): return hashlib.sha256(b).digest()
def dsha256(b): return sha256(sha256(b))
def display(internal): return internal[::-1].hex()

# ------------------------------------------------------------ parsing

# TX_FORMAT.md D1/D3/D8, settled at this owner: canonical compact
# sizes, segwit flag exactly 1, counts bounded by the bytes present
# before any loop, and the consensus shape no block can violate
# (non-empty lists, no duplicate outpoint, no superfluous witness,
# values inside the money supply).  Hostile bytes are named
# ValueErrors, never struct/overflow crashes a caller catching
# ValueError would miss.  Coinbase shape and version stay caller
# policy on purpose: the tribunal needs coinbases, and version is
# relay policy (the CLI's gate), not chain evidence.  With canonicity
# enforced, stripped_tx re-encoding is the identity on parsed bytes,
# so the txid is the serialized transaction's, never a reassigned one.
MAX_MONEY_SATS = 21_000_000 * 100_000_000
# D10, declared and coherent with the tracker: a block weighs at
# most 4,000,000 weight units and weight (three times the stripped
# size plus the total) is never below the raw byte count, so neither
# a mined transaction nor a whole block can pass 4,000,000 raw
# bytes.  Chain evidence past that is forged, not big, and refuses
# before any parse or hash work -- measured 12.3 ms of parsing and
# hashing a 4.1 MB blob before this cap, a length check after.  The
# frozen-form parsers carry the CLI's 100,000-byte Phase 1 cap
# instead: a theft transaction on chain owes the design no shape,
# so the tribunal's reader keeps the consensus bound, not the
# design's.
MAX_BLOCK_BYTES = 4_000_000

def _need(data, off, n, what):
    if n < 0 or off < 0 or off + n > len(data):
        raise ValueError(f"transaction ends inside {what}")

def _varint(data, off):
    _need(data, off, 1, "a varint")
    n = data[off]
    if n < 0xfd: return n, off + 1
    size, floor = {0xfd: (2, 0xfd), 0xfe: (4, 0x1_0000),
                   0xff: (8, 0x1_0000_0000)}[n]
    _need(data, off + 1, size, "a varint")
    value = int.from_bytes(data[off + 1:off + 1 + size], "little")
    if value < floor:
        raise ValueError(f"non-canonical varint: {value} in {size}-byte form")
    return value, off + 1 + size

def _put_varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)

def _count(data, off, minimum, what):
    """A count that cannot fit in the bytes present refuses before
    any loop or allocation is sized by the claim."""
    n, off = _varint(data, off)
    if n > (len(data) - off) // minimum + 1:
        raise ValueError(f"{what} count {n} is impossible for "
                         f"{len(data) - off} remaining bytes")
    return n, off

def _bytes(data, off, what):
    n, off = _varint(data, off)
    _need(data, off, n, what)
    return data[off:off + n], off + n

def parse_tx_at(data, off=0):
    """Parse one transaction at `off`; return (tx dict, next offset).

    Txids inside inputs stay in internal order, as serialized."""
    data = bytes(data)
    if len(data) > MAX_BLOCK_BYTES:
        raise ValueError(f"{len(data)} bytes is past the "
                         f"{MAX_BLOCK_BYTES}-byte block weight limit; "
                         "no mined transaction or block is this "
                         "large, so it is refused unparsed")
    start = off
    _need(data, off, 4, "the version")
    version = struct.unpack_from("<i", data, off)[0]; off += 4
    _need(data, off, 1, "the input count")
    segwit = data[off] == 0x00 and off + 1 < len(data) and data[off + 1] != 0x00
    if segwit:
        if data[off + 1] != 0x01:
            raise ValueError(f"unknown segwit flag {data[off + 1]}; "
                             "exactly 1 is the serialization Bitcoin relays")
        off += 2  # marker + flag
    n_in, off = _count(data, off, 41, "input")
    if n_in == 0: raise ValueError("transaction with no inputs")
    inputs, seen = [], set()
    for _ in range(n_in):
        _need(data, off, 36, "an input outpoint")
        prev, vout = data[off:off + 32], struct.unpack_from("<I", data, off + 32)[0]
        off += 36
        if (prev, vout) in seen:
            raise ValueError("duplicate input outpoint; the same coin "
                             "cannot be spent twice in one transaction")
        seen.add((prev, vout))
        script, off = _bytes(data, off, "a scriptSig")
        _need(data, off, 4, "an input sequence")
        seq = struct.unpack_from("<I", data, off)[0]; off += 4
        inputs.append({"prev_txid_internal": prev, "vout": vout,
                       "script_sig": script, "sequence": seq})
    n_out, off = _count(data, off, 9, "output")
    if n_out == 0: raise ValueError("transaction with no outputs")
    outputs, total = [], 0
    for _ in range(n_out):
        _need(data, off, 8, "an output value")
        value = struct.unpack_from("<q", data, off)[0]; off += 8
        if not 0 <= value <= MAX_MONEY_SATS:
            raise ValueError(f"output value {value} sats is outside "
                             "the money supply")
        total += value
        if total > MAX_MONEY_SATS:
            raise ValueError("outputs exceed the money supply")
        script, off = _bytes(data, off, "an output script")
        outputs.append({"value_sats": value, "script_pubkey": script})
    witness = [[] for _ in inputs]
    if segwit:
        for i in range(len(inputs)):
            n, off = _count(data, off, 1, "witness item")
            for _ in range(n):
                item, off = _bytes(data, off, "a witness item")
                witness[i].append(item)
        if not any(witness):
            raise ValueError("superfluous witness record (BIP 144): "
                             "segwit serialization with every stack empty")
    _need(data, off, 4, "the locktime")
    locktime = struct.unpack_from("<I", data, off)[0]; off += 4
    tx = {"version": version, "segwit": segwit, "inputs": inputs,
          "outputs": outputs, "witness": witness, "locktime": locktime,
          "raw": data[start:off]}
    tx["txid_internal"] = dsha256(stripped_tx(tx))
    tx["wtxid_internal"] = dsha256(tx["raw"]) if segwit else tx["txid_internal"]
    return tx, off

def parse_tx(raw):
    tx, off = parse_tx_at(raw)
    if off != len(raw): raise ValueError("trailing bytes after transaction")
    return tx

def stripped_tx(tx):
    """Non-witness serialization: what the txid commits to."""
    out = struct.pack("<i", tx["version"]) + _put_varint(len(tx["inputs"]))
    for i in tx["inputs"]:
        out += (i["prev_txid_internal"] + struct.pack("<I", i["vout"])
                + _put_varint(len(i["script_sig"])) + i["script_sig"]
                + struct.pack("<I", i["sequence"]))
    out += _put_varint(len(tx["outputs"]))
    for o in tx["outputs"]:
        out += (struct.pack("<q", o["value_sats"])
                + _put_varint(len(o["script_pubkey"])) + o["script_pubkey"])
    return out + struct.pack("<I", tx["locktime"])

def parse_header(raw, height=None):
    if len(raw) != 80: raise ValueError("header is not 80 bytes")
    version, = struct.unpack_from("<i", raw, 0)
    time_, bits, nonce = struct.unpack_from("<III", raw, 68)
    h = dsha256(raw)
    return {"raw_hex": raw.hex(), "height": height, "version": version,
            "hash_internal": h.hex(), "hash_display": display(h),
            "prev_hash_internal": raw[4:36].hex(),
            "merkle_root_internal": raw[36:68].hex(),
            "timestamp": time_, "bits": bits, "bits_hex": f"{bits:08x}",
            "nonce": nonce}

def parse_block(raw):
    if len(raw) > MAX_BLOCK_BYTES:
        raise ValueError(f"block is {len(raw)} bytes, past the "
                         f"{MAX_BLOCK_BYTES}-byte block weight limit; "
                         "refused unparsed")
    header = parse_header(raw[:80])
    n, off = _count(raw, 80, 60, "block transaction")
    txs = []
    for _ in range(n):
        tx, off = parse_tx_at(raw, off)
        txs.append(tx)
    if off != len(raw): raise ValueError("trailing bytes after block")
    return header, txs

def pow_target(bits):
    exp, mantissa = bits >> 24, bits & 0x00ffffff
    return mantissa << (8 * (exp - 3)) if exp > 3 else mantissa >> (8 * (3 - exp))

def header_pow_ok(header):
    """Block hash, read little-endian as Bitcoin reads it, <= target."""
    h = bytes.fromhex(header["hash_internal"])
    return int.from_bytes(h, "little") <= pow_target(header["bits"])

def witness_commitment(coinbase_tx):
    """BIP-141 commitment: OP_RETURN 0x24 aa21a9ed <32 bytes>; if
    several outputs match, the highest index is the one that counts.

    TX_FORMAT.md D9: 38 bytes *or more*, as Bitcoin and the Solidity
    reader have it -- trailing bytes past the commitment do not
    unmake it, and the commitment is exactly bytes 6..38.  Requiring
    exactly 38 made a 39-byte commitment a commitment on chain and
    in the contract, and invisible here, so this extractor would
    have reported no witness proof for a block the tribunal could
    in fact judge."""
    found = None
    for o in coinbase_tx["outputs"]:
        s = o["script_pubkey"]
        if len(s) >= 38 and s[:6] == bytes.fromhex("6a24aa21a9ed"):
            found = s[6:38]
    return found

# ------------------------------------------------------ Merkle proofs

def bitcoin_merkle_root(leaves):
    level = list(leaves)
    if not level: raise ValueError("empty Merkle tree")
    while len(level) > 1:
        if len(level) % 2: level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]

def bitcoin_merkle_proof(leaves, index):
    """Siblings bottom-up; the odd last leaf is its own sibling."""
    level, proof, i = list(leaves), [], index
    while len(level) > 1:
        if len(level) % 2: level.append(level[-1])
        proof.append(level[i ^ 1])
        level = [dsha256(level[j] + level[j + 1]) for j in range(0, len(level), 2)]
        i //= 2
    return proof

def verify_bitcoin_merkle(leaf, index, proof, root):
    node, i = leaf, index
    for sibling in proof:
        node = dsha256(sibling + node) if i & 1 else dsha256(node + sibling)
        i //= 2
    return node == root

class AuthorizedSet:
    """Sorted txid tree a vault registration commits to, per the
    shared interface in this module's docstring. Txids are internal
    order bytes; sorting bytes lexicographically is sorting the
    uint256 a contract reads from the same bytes32."""

    ZERO, MAX = bytes(32), bytes([0xff]) * 32

    def __init__(self, txids):
        distinct = sorted(set(txids))
        if self.ZERO in distinct or self.MAX in distinct:
            raise ValueError("a sentinel is not a transaction")
        self.txids = distinct
        self.leaves = [self.ZERO] + distinct + [self.MAX]
        self.padded_size = 1
        while self.padded_size < len(self.leaves): self.padded_size *= 2
        hashes = [self.leaf_hash(t) for t in self.leaves]
        hashes += [self.leaf_hash(self.MAX)] * (self.padded_size - len(hashes))
        self._levels = [hashes]
        while len(self._levels[-1]) > 1:
            lvl = self._levels[-1]
            self._levels.append([sha256(b"\x01" + lvl[i] + lvl[i + 1])
                                 for i in range(0, len(lvl), 2)])

    @staticmethod
    def leaf_hash(txid): return sha256(b"\x00" + txid)

    @property
    def root(self): return self._levels[-1][0]

    def __contains__(self, txid): return txid in self.txids

    def proof(self, index):
        out, i = [], index
        for lvl in self._levels[:-1]:
            out.append(lvl[i ^ 1]); i //= 2
        return out

    @staticmethod
    def verify_leaf(txid, index, proof, root):
        node, i = AuthorizedSet.leaf_hash(txid), index
        for sibling in proof:
            node = (sha256(b"\x01" + sibling + node) if i & 1
                    else sha256(b"\x01" + node + sibling))
            i //= 2
        return node == root

    def _pair(self, pred_index):
        return {"pred_txid_internal": self.leaves[pred_index].hex(),
                "pred_index": pred_index,
                "pred_proof": [p.hex() for p in self.proof(pred_index)],
                "succ_txid_internal": self.leaves[pred_index + 1].hex(),
                "succ_index": pred_index + 1,
                "succ_proof": [p.hex() for p in self.proof(pred_index + 1)]}

    def non_membership(self, txid):
        """Adjacent predecessor/successor proof, or None when the txid
        IS authorized -- a legitimate spend has no such proof, which
        is the whole point."""
        if txid in self: return None
        pred = max(i for i, t in enumerate(self.leaves) if t < txid)
        return self._pair(pred)

    def forged_pair_for_member(self, txid):
        """The closest a liar can get for an authorized txid: the real
        adjacent pair ending at the txid itself, so the contract's
        strict txid < successor check must refuse it. For rehearsals
        of the negative case only."""
        i = self.leaves.index(txid)
        return self._pair(i - 1)

    @staticmethod
    def verify_non_membership(txid, proof, root):
        pred = bytes.fromhex(proof["pred_txid_internal"])
        succ = bytes.fromhex(proof["succ_txid_internal"])
        i = proof["pred_index"]
        return (proof["succ_index"] == i + 1 and pred < txid < succ
                and AuthorizedSet.verify_leaf(
                    pred, i, [bytes.fromhex(p) for p in proof["pred_proof"]], root)
                and AuthorizedSet.verify_leaf(
                    succ, i + 1, [bytes.fromhex(p) for p in proof["succ_proof"]], root))

# ------------------------------------------------------------- a node

class RegtestCore:
    """One throwaway regtest node on its own port and data directory.
    Reusable by any rehearsal that needs Core as the judge."""

    def __init__(self, port=29621, datadir=None):
        self.port = port
        self.datadir = datadir or tempfile.mkdtemp(prefix="satd-tribunal-")
        self.proc = None

    def __enter__(self): return self.start()
    def __exit__(self, *exc): self.stop()

    def start(self):
        self.proc = subprocess.Popen(
            [BITCOIND, "-regtest", f"-datadir={self.datadir}", "-listen=0",
             "-fallbackfee=0.0001", "-txindex=1", f"-rpcport={self.port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            try: self.rpc("getblockcount"); return self
            except Exception: time.sleep(0.2)
        raise RuntimeError("regtest node did not come up")

    def stop(self):
        try: self.rpc("stop")
        except Exception:
            if self.proc: self.proc.terminate()
        if self.proc: self.proc.wait(timeout=30)
        shutil.rmtree(self.datadir, ignore_errors=True)

    def rpc(self, *args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={self.datadir}", f"-rpcport={self.port}"]
        if wallet: cmd.append(f"-rpcwallet={wallet}")
        out = subprocess.run(cmd + [str(a) for a in args],
                             capture_output=True, text=True)
        if out.returncode: raise RuntimeError(out.stderr.strip())
        s = out.stdout.strip()
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback

    def header_at(self, height):
        h = self.rpc("getblockhash", height)
        return parse_header(bytes.fromhex(self.rpc("getblockheader", h, "false")), height)

    def headers(self, from_height, to_height):
        return [self.header_at(h) for h in range(from_height, to_height + 1)]

# -------------------------------------------------------- SPV bundles

def extract_spv(core, txid_display):
    """Everything a contract needs about one confirmed transaction,
    computed from the raw block bytes -- Core is asked only where the
    transaction is, never trusted for a hash or a proof.

    Returns a JSON-ready dict; field names map one to one onto the
    tribunal's proveTheft inputs (raw_tx_hex, block_hash_internal,
    tx_merkle_proof, tx_index, wtxid_merkle_proof, coinbase_raw_hex,
    coinbase_merkle_proof). The coinbase is index 0 by consensus, and
    its wtxid-tree leaf is 32 zero bytes, also by consensus."""
    info = core.rpc("getrawtransaction", txid_display, "true")
    block_hash = info["blockhash"]
    header, txs = parse_block(bytes.fromhex(core.rpc("getblock", block_hash, 0)))
    header["height"] = core.rpc("getblockheader", block_hash)["height"]
    index = next(i for i, t in enumerate(txs)
                 if display(t["txid_internal"]) == txid_display)
    tx, coinbase = txs[index], txs[0]
    if display(tx["wtxid_internal"]) != info["hash"]:
        raise ValueError("recomputed wtxid disagrees with Core")
    txids = [t["txid_internal"] for t in txs]
    wtxids = [bytes(32)] + [t["wtxid_internal"] for t in txs[1:]]
    commitment = witness_commitment(coinbase)
    reserved = coinbase["witness"][0][0] if coinbase["witness"][0] else bytes(32)
    return {
        "raw_tx_hex": tx["raw"].hex(),
        "txid_internal": tx["txid_internal"].hex(),
        "txid_display": txid_display,
        "wtxid_internal": tx["wtxid_internal"].hex(),
        "tx_index": index,
        "block_tx_count": len(txs),
        "block_hash_internal": header["hash_internal"],
        "block_hash_display": header["hash_display"],
        "block_height": header["height"],
        "header": header,
        "tx_merkle_proof": [p.hex() for p in bitcoin_merkle_proof(txids, index)],
        "wtxid_merkle_proof": [p.hex() for p in bitcoin_merkle_proof(wtxids, index)],
        "wtxid_merkle_root_internal": bitcoin_merkle_root(wtxids).hex(),
        "coinbase_raw_hex": coinbase["raw"].hex(),
        "coinbase_index": 0,
        "coinbase_merkle_proof": [p.hex() for p in bitcoin_merkle_proof(txids, 0)],
        "witness_commitment": commitment.hex() if commitment else None,
        "coinbase_reserved_value": reserved.hex(),
        "inputs": [{"prev_txid_internal": i["prev_txid_internal"].hex(),
                    "prev_txid_display": display(i["prev_txid_internal"]),
                    "vout": i["vout"]} for i in tx["inputs"]],
        "outputs": [{"value_sats": o["value_sats"],
                     "script_pubkey_hex": o["script_pubkey"].hex()}
                    for o in tx["outputs"]],
    }

def verify_spv(p):
    """Re-check an SPV bundle the way the contract must, from the raw
    bytes alone. Returns {check name: bool}; nothing is taken from
    the bundle's own claims where it can be recomputed."""
    tx = parse_tx(bytes.fromhex(p["raw_tx_hex"]))
    coinbase = parse_tx(bytes.fromhex(p["coinbase_raw_hex"]))
    header = parse_header(bytes.fromhex(p["header"]["raw_hex"]))
    root = bytes.fromhex(header["merkle_root_internal"])
    unhex = lambda xs: [bytes.fromhex(x) for x in xs]
    commitment = witness_commitment(coinbase)
    reserved = coinbase["witness"][0][0] if coinbase["witness"][0] else bytes(32)
    wtxid_root = bytes.fromhex(p["wtxid_merkle_root_internal"])
    return {
        "txid recomputes from raw tx":
            tx["txid_internal"].hex() == p["txid_internal"],
        "wtxid recomputes from raw tx":
            tx["wtxid_internal"].hex() == p["wtxid_internal"],
        "header hash recomputes":
            header["hash_internal"] == p["block_hash_internal"],
        "header proof of work": header_pow_ok(header),
        "txid Merkle proof reaches header root": verify_bitcoin_merkle(
            tx["txid_internal"], p["tx_index"], unhex(p["tx_merkle_proof"]), root),
        "coinbase Merkle proof reaches header root": verify_bitcoin_merkle(
            coinbase["txid_internal"], 0, unhex(p["coinbase_merkle_proof"]), root),
        "wtxid Merkle proof reaches witness root": verify_bitcoin_merkle(
            tx["wtxid_internal"], p["tx_index"], unhex(p["wtxid_merkle_proof"]),
            wtxid_root),
        "coinbase carries a witness commitment": commitment is not None,
        "commitment = dsha256(witness root || reserved)":
            commitment == dsha256(wtxid_root + reserved),
    }

def verify_header_chain(checkpoint, headers):
    """Linkage and proof of work from a checkpoint through `headers`
    (dicts as parse_header returns). Difficulty rules are the relay
    contract's job; regtest pins its bits."""
    checks, prev = {}, checkpoint
    for h in headers:
        raw = parse_header(bytes.fromhex(h["raw_hex"]))
        checks[f"height {h['height']} links and has work"] = (
            raw["prev_hash_internal"] == prev["hash_internal"]
            and raw["hash_internal"] == h["hash_internal"]
            and header_pow_ok(raw))
        prev = h
    return checks

def witness_attribution(raw_tx_hex, input_index, leaf_script_hex=None):
    """Who signed a guarded-vault spend, read from the witness stack
    Core already verified. `layout_ok` is False for anything that is
    not the one leaf in the one legal shape (11 items, or 12 with an
    annex; leaf script as expected when given) -- the case where a
    tribunal must fall back to collective slashing rather than guess,
    because the spend is confirmed and unauthorized either way."""
    tx = parse_tx(bytes.fromhex(raw_tx_hex))
    stack = tx["witness"][input_index]
    annex = len(stack) == 12 and stack[ANNEX_SLOT][:1] == b"\x50"
    layout = len(stack) == WITNESS_ITEMS or annex
    leaf = stack[LEAF_SCRIPT_SLOT] if len(stack) > LEAF_SCRIPT_SLOT else b""
    if leaf_script_hex is not None:
        layout = layout and leaf.hex() == leaf_script_hex
    slots = {i: stack[s] for i, s in GUARD_SLOTS.items() if len(stack) > s}
    return {
        "input_index": input_index,
        "witness_items": len(stack),
        "annex": annex,
        "layout_ok": layout,
        "leaf_script_hex": leaf.hex(),
        "leaf_sha256": sha256(leaf).hex(),
        "control_block_hex": (stack[CONTROL_BLOCK_SLOT].hex()
                              if len(stack) > CONTROL_BLOCK_SLOT else None),
        "guard_slots": {str(i): s for i, s in GUARD_SLOTS.items()},
        "guard_signature_lengths": {str(i): len(x) for i, x in slots.items()},
        "signing_guards": sorted(i for i, x in slots.items() if x),
        "silent_guards": sorted(i for i, x in slots.items() if not x),
        "user_signed": bool(len(stack) > USER_SLOT and stack[USER_SLOT]),
        "hp_signed": bool(len(stack) > HP_SLOT and stack[HP_SLOT]),
    }

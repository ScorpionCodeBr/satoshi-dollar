"""Funding confirmation tracking: broadcast is not alive.

``FundingSession.fund`` ends at state ``funded`` on one fact: a
broadcaster returned the frozen txid.  That is a mempool admission
claim by one node, and everything measured since says it cannot be
the moment a vault counts as live (``regtest/rehearse_funding_cpfp.py``,
Core v32.1): final sequences do not stop a full-RBF mempool accepting
a party double-spending its own funding input, a stranger can spend
the anyone-can-spend anchor first and pin a stuck parent, and a
transaction with no confirmations can simply never mine.  Minting
against ``funded`` would mint against a promise either party can
still revoke alone.  This module is the missing gate, gap item 4 of
``AUDIT_REMEDIATION_2026-12-17.md``: the state machine between
broadcast and live, driven only by evidence it re-verifies.

What counts as evidence, and what is never trusted:

* A node's ``{"confirmations": 6}`` counts for nothing.  An
  observation carries block headers (80 bytes each) and the full txid
  list of every block from a pinned checkpoint to the tip.  Heights
  are derived from the checkpoint and position, never claimed; every
  header must link to its predecessor, carry the bits the policy
  expects at that height, meet its own proof-of-work target, and
  commit -- merkle root recomputed here from the txid list -- to
  exactly those transactions.  Confirmations are tip height minus
  funding height plus one, arithmetic over verified headers.
* Inclusion of the txid is not enough on its own: the raw funding
  bytes must be presented, witness stripped here, and equal to the
  frozen transaction byte for byte, with vout 0 re-parsed and checked
  exact (``2C + buffer`` sats, the pinned vault script).  A swapped
  txid, a one-satoshi neighbour, another vault's confirmed funding
  replayed at this tracker -- none of them is this transaction, and
  none declares anything.
* Mempool claims are raw transactions, parsed here.  The exact
  funding transaction is 0-conf; a registered CPFP child spending
  the anchor is a package; an *unregistered* anchor spender is a pin,
  never assumed helpful; any transaction spending a funding input
  other than the funding transaction itself is a double-spend, and
  it outranks everything else in the mempool, including a snapshot
  forged to show both.

States, fail-closed in every direction that matters:

    broadcast_unseen -> in_mempool -> in_mempool_cpfp / anchor_pinned
    -> confirming -> live            (only at N confirmations)
    double_spend_in_mempool -> conflict_confirming
    -> aborted_double_spend          (terminal; no resurrection)
    expired_unconfirmed / confirmed_too_late / reorged_out
    vault_spend_pending / vault_spent

* **Live needs N confirmations** (policy, default 6) of the exact
  transaction, confirmed inside the funding window, vault output not
  spent or being spent.  ``require_live()`` is the gate a minter
  calls; every other state raises.
* **The funding window is a security parameter, not patience.**
  Until funding confirms, either party can abort alone by
  double-spending its own input, so a stuck funding transaction is a
  free option against the entry price ``P0``: let it confirm if the
  price moved your way, kill it if not.  The default window is six
  hours from creation (six confirmations expect about one; the CPFP
  child is the remedy for a stale fee), after which an unconfirmed
  vault is ``expired_unconfirmed`` and one that mines late is
  ``confirmed_too_late`` -- real coins in a real vault output, never
  declared live, never minted against.  Settlement of a too-late
  vault is the pre-signed refund's job, not this tracker's.
* **Reorgs demote, loudly.**  A chain that does not extend the last
  one seen is measured (common prefix, depth) and alarmed.  Funding
  removed after having confirmed is ``reorged_out`` -- not live,
  however many confirmations it had -- until the exact transaction
  re-confirms to N in the new chain, and the alarm stays in the
  record either way.  A tip seen before and since superseded is
  refused as replayed evidence rather than re-lived.
* **Abort is terminal.**  A conflict confirmed to N ends the vault;
  a later, deeper reorg that resurrects the funding transaction does
  not resurrect the vault.  Fail-closed means a human starts a new
  vault, not that software quietly changes its mind.

Trust boundary, stated exactly.  This verifies what is presented:
header linkage, proof of work against policy bits, merkle
commitments, exact bytes.  It does not choose the best chain,
validate difficulty adjustment (policy names the expected bits per
height; a window crossing a retarget needs a policy that knows it),
check block contents beyond the txid list, or prove a mempool or
UTXO scan was complete -- a node that omits a conflict it knows
about is lying by omission no evidence format can catch, which is
why the source must be the operator's own full node, never a third
party's API.  That same omission argument sizes the evidence: a
whole-mempool dump proves no more than the transactions touching
this vault's outpoints, because completeness was never provable
either way, so raw-transaction evidence is relevant transactions
only and every evidence dimension carries a declared cap
(``TrackingPolicy``) -- above a cap the observation is refused
whole and fast, never truncated, sampled, or accepted with less
verification, and refused evidence moves no state.  Header times are miner-claimed within consensus bounds
(median-time-past, +2 h); the funding window is judged by the funding
block's header time with that slack understood.  Regtest and labelled
emulation only; no mainnet, no real funds, no network code here.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import funding_v2 as fv  # noqa: E402

__all__ = ["TrackingError", "TrackingPolicy", "Checkpoint",
           "BlockEvidence", "ChainEvidence", "MempoolEvidence",
           "FundingTracker", "strip_witness", "txid_of",
           "merkle_root", "target_of_bits", "REGTEST_BITS",
           "verify_chain_evidence", "check_raw_evidence",
           "BLOCK_WEIGHT_LIMIT", "MAX_TXIDS_PER_BLOCK",
           "MAX_RAW_TX_BYTES"]

REGTEST_BITS = 0x207FFFFF

# Consensus bounds, not policy.  A block weighs at most 4,000,000
# weight units and the smallest stripped transaction is 60 bytes
# (4 version + 1 count + 41 one input + 1 count + 9 one output + 4
# locktime), 240 weight units, so no real block lists more than
# 16,666 txids.  Weight is three times the stripped size plus the
# total, so it is never below the raw byte count: a transaction
# past 4,000,000 raw bytes can never be mined at all.  Evidence
# past either bound is not a big chain, it is a forged one, and is
# refused before any merkle or parse work is spent on it.
BLOCK_WEIGHT_LIMIT = 4_000_000
MAX_TXIDS_PER_BLOCK = BLOCK_WEIGHT_LIMIT // 240
MAX_RAW_TX_BYTES = BLOCK_WEIGHT_LIMIT
MAX_MONEY_SATS = 21_000_000 * 100_000_000

LIVE = "live"
TERMINAL = ("aborted_double_spend",)


class TrackingError(ValueError):
    """Evidence refused, or a gate asked for a vault that is not live."""


def _dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _int(name, value, *, minimum=0):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < minimum:
        raise TrackingError(f"{name} must be an integer >= {minimum}")
    return value


# --------------------------------------------------------------- bytes
class _Reader:
    def __init__(self, raw):
        self.raw, self.at = bytes(raw), 0

    def take(self, n):
        if n < 0 or self.at + n > len(self.raw):
            raise TrackingError("transaction truncated")
        out = self.raw[self.at:self.at + n]
        self.at += n
        return out

    def uint(self, n):
        return int.from_bytes(self.take(n), "little")

    def varint(self):
        first = self.take(1)[0]
        if first < 0xFD:
            return first
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = self.uint(n)
        if value < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[n]:
            raise TrackingError("non-canonical varint")
        return value


def _varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def parse_tx_any(raw):
    """Parse witness or non-witness bytes; refuse anything malformed.

    ``verify_funding.parse_tx`` deliberately reads only the frozen
    non-witness form.  A chain hands back witness serialization, so
    the tracker needs its own reader -- and then compares the stripped
    bytes against the frozen ones, which is where exactness lives.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TrackingError("raw transaction must be non-empty bytes")
    if len(raw) > MAX_RAW_TX_BYTES:
        raise TrackingError(
            f"raw transaction is {len(raw)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte block weight limit; it can "
            "never be mined, so it is refused unparsed")
    r = _Reader(raw)
    # TX_FORMAT.md D7 closed 2026-12-18y: the version is a signed
    # int32 in Bitcoin's own serialization (nVersion), so all-ones
    # is -1 here as in btc_proof and the CLI, never 2^32-1 -- an
    # unsigned reading would also make -1 look >= 2, the BIP 68
    # gate.  Which versions are acceptable stays caller policy.
    version = int.from_bytes(r.take(4), "little", signed=True)
    segwit = False
    count = r.varint()
    if count == 0:                      # marker; a real tx has inputs
        flag = r.take(1)[0]
        if flag != 1:
            raise TrackingError(f"unknown segwit flag {flag}")
        segwit = True
        count = r.varint()
    if count == 0:
        raise TrackingError("transaction with no inputs")
    # TX_FORMAT.md D8 at this owner: the consensus shape no block
    # can violate, so chain evidence cannot name an impossible
    # transaction.  Coinbase shape and version stay caller policy
    # (the tribunal needs coinbases; version is CLI relay policy).
    inputs, seen = [], set()
    for _ in range(count):
        prev = r.take(32)[::-1].hex()
        vout = r.uint(4)
        if (prev, vout) in seen:
            raise TrackingError("duplicate input outpoint; the same "
                                "coin cannot be spent twice in one "
                                "transaction")
        seen.add((prev, vout))
        script_sig = r.take(r.varint())
        inputs.append({"txid": prev, "vout": vout,
                       "script_sig": script_sig, "sequence": r.uint(4)})
    outputs, total = [], 0
    for _ in range(r.varint()):
        value = r.uint(8)
        if value > MAX_MONEY_SATS:
            raise TrackingError(f"output value {value} sats is "
                                "outside the money supply")
        total += value
        if total > MAX_MONEY_SATS:
            raise TrackingError("outputs exceed the money supply")
        outputs.append((value, r.take(r.varint())))
    if not outputs:
        raise TrackingError("transaction with no outputs")
    # The witness is kept, one stack per input (empty stacks for the
    # legacy form), as btc_proof and the reference keep it.  It used
    # to be walked for shape and thrown away, so a caller holding
    # only the parse could not tell two witness variants of one txid
    # apart, name the wtxid's contents, or attribute a signature --
    # it had to re-parse the raw bytes with another parser.  Kept is
    # not verified, stated: no tracker verdict reads the stacks
    # (a mined txid was judged by consensus, and the block's txid
    # merkle tree does not commit to the witness presented here), so
    # a garbage-witness variant of a mined transaction still
    # classifies by its stripped bytes, exactly as before.
    witness = [[] for _ in inputs]
    if segwit:
        witness = [[r.take(r.varint()) for _ in range(r.varint())]
                   for _ in inputs]
        if not any(witness):
            raise TrackingError("superfluous witness record (BIP "
                                "144): segwit serialization with "
                                "every stack empty")
    locktime = r.uint(4)
    if r.at != len(r.raw):
        raise TrackingError("trailing bytes after locktime")
    return {"version": version, "inputs": inputs, "outputs": outputs,
            "locktime": locktime, "segwit": segwit, "witness": witness}


def strip_witness(raw):
    """The non-witness serialization: the bytes the txid commits to."""
    tx = parse_tx_any(raw)
    b = bytearray(tx["version"].to_bytes(4, "little", signed=True))  # int32, D7
    b += _varint(len(tx["inputs"]))
    for i in tx["inputs"]:
        b += bytes.fromhex(i["txid"])[::-1]
        b += i["vout"].to_bytes(4, "little")
        b += _varint(len(i["script_sig"])) + i["script_sig"]
        b += i["sequence"].to_bytes(4, "little")
    b += _varint(len(tx["outputs"]))
    for value, script in tx["outputs"]:
        b += value.to_bytes(8, "little") + _varint(len(script)) + script
    b += tx["locktime"].to_bytes(4, "little")
    return bytes(b)


def txid_of(raw):
    return _dsha(strip_witness(raw))[::-1].hex()


def merkle_root(txids_hex):
    """Internal-byte-order root of display-order txids, Bitcoin's tree.

    The odd level duplicates its last hash, as consensus does; the
    duplicate-txid ambiguity that creates (CVE-2012-2459) is closed
    by the caller refusing a block that lists any txid twice and by
    evidence carrying the whole list, never a bare branch.
    """
    level = [bytes.fromhex(t)[::-1] for t in txids_hex]
    if not level:
        raise TrackingError("a block with no transactions is not a block")
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_dsha(level[i] + level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0]


def target_of_bits(bits):
    exponent, mantissa = bits >> 24, bits & 0xFFFFFF
    if mantissa & 0x800000 or mantissa == 0:
        raise TrackingError(f"bits {bits:#010x} name no positive target")
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


# -------------------------------------------------------------- policy
@dataclass(frozen=True)
class TrackingPolicy:
    """Numbers with reasons; ``expected_bits`` has no safe default.

    Six confirmations: the vault lives seven days and the refund
    schedule moves daily, so an hour of depth costs little and a
    reorg that deep is an event, not weather.  Six hours to confirm:
    six blocks expect about one, the anchor child exists for a stale
    fee, and every extra hour unconfirmed is an hour either party
    holds a free option against ``P0``.  Bits must be named -- an
    integer, or a callable of height -- because a tracker that
    accepts whatever difficulty a header claims accepts a chain
    anyone can print.
    """
    expected_bits: object
    required_confirmations: int = 6
    confirm_within_seconds: int = 6 * 3600
    # Evidence caps, derived, raisable only by the operator naming
    # a bigger policy -- never by the evidence arriving bigger.
    # 4,032 blocks is 28 days at 144 a day (two difficulty epochs):
    # the six-hour funding window, the seven-day vault, the refund
    # horizon fourteen days past maturity, and slack, all from one
    # pinned checkpoint.  Raw transactions are the ones touching
    # this vault's outpoints, and an honest mempool holds one
    # spender per outpoint: the widest case in this design is a
    # roll (the predecessor, up to 16 top-ups, the successor, the
    # roll itself -- 19 roles), so 128 per evidence set is over six
    # times the honest need, duplicates and forged neighbours
    # included; a funding plan built with over a hundred inputs
    # must raise this consciously.  1,000,000 raw bytes per set:
    # every relevant transaction here is kilobytes, a standard
    # transaction weighs at most 400,000 units, so the set may
    # still carry two maximum standard strangers beside the vault's
    # own bytes.  Above any cap: refused whole, state unmoved --
    # a cap that truncated could drop exactly the conflict that
    # changes the verdict, which is the one thing it must never do.
    max_blocks: int = 4_032
    max_raw_txs: int = 128
    max_raw_bytes: int = 1_000_000

    def __post_init__(self):
        _int("required_confirmations", self.required_confirmations,
             minimum=1)
        _int("confirm_within_seconds", self.confirm_within_seconds,
             minimum=1)
        for _name in ("max_blocks", "max_raw_txs", "max_raw_bytes"):
            _int(_name, getattr(self, _name), minimum=1)
        if not (callable(self.expected_bits)
                or isinstance(self.expected_bits, int)):
            raise TrackingError("expected_bits must be an integer or a "
                                "callable of height; difficulty is policy, "
                                "never whatever a header claims")

    def bits_at(self, height):
        bits = self.expected_bits(height) if callable(self.expected_bits) \
            else self.expected_bits
        return _int("expected_bits", bits, minimum=1)


@dataclass(frozen=True)
class Checkpoint:
    """The pinned ancestor every observation must extend."""
    height: int
    hash_hex: str

    def __post_init__(self):
        _int("checkpoint height", self.height)
        h = str(self.hash_hex).lower()
        if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
            raise TrackingError("checkpoint hash must be 32 bytes of hex")
        object.__setattr__(self, "hash_hex", h)


@dataclass(frozen=True)
class BlockEvidence:
    header: bytes            # exactly 80 bytes
    txids: tuple             # display-order hex, block order, whole list


@dataclass(frozen=True)
class ChainEvidence:
    """Blocks from checkpoint+1 to the tip, plus relevant raw txs.

    ``raw_txs`` carries the bytes of any transaction the source says
    matters (funding, a conflict, a vault spender).  Bytes whose txid
    is not in the verified blocks prove nothing and are ignored;
    a funding txid in a block *without* its bytes is refused.
    """
    blocks: tuple = ()
    raw_txs: tuple = ()


@dataclass(frozen=True)
class MempoolEvidence:
    raw_txs: tuple = ()      # raw bytes, parsed here, never summarised


def check_raw_evidence(policy, raw_txs, what):
    """Count and bytes of one raw set, judged before anything parses.

    Shared by the funding and roll trackers, like the chain proof.
    Returns the set as a tuple; refuses whole past a cap, because
    the transaction a truncation dropped could be the conflict.
    """
    raw_txs = tuple(raw_txs)
    if len(raw_txs) > policy.max_raw_txs:
        raise TrackingError(
            f"{what} evidence carries {len(raw_txs)} raw transactions, "
            f"past the policy cap of {policy.max_raw_txs}; evidence is "
            "the transactions touching this vault's outpoints, not a "
            "mempool dump -- filter at the node or raise the policy, "
            "but nothing here truncates")
    total = 0
    for raw in raw_txs:
        if not isinstance(raw, (bytes, bytearray)):
            raise TrackingError(f"{what} evidence holds a non-bytes "
                                "transaction")
        total += len(raw)
        if total > policy.max_raw_bytes:
            raise TrackingError(
                f"{what} evidence is past the policy cap of "
                f"{policy.max_raw_bytes} raw bytes; refused whole "
                "and unparsed, never truncated to fit")
    return raw_txs


def verify_chain_evidence(checkpoint, policy, chain):
    """Headers, work, merkle commitments; heights derived, not claimed.

    The one chain proof, shared: the funding tracker and the roll
    tracker (``roll_tracking.py``) must not each grow a verifier
    that can drift from the other.
    """
    if len(chain.blocks) > policy.max_blocks:
        raise TrackingError(
            f"chain evidence carries {len(chain.blocks)} blocks, past "
            f"the policy cap of {policy.max_blocks} from the pinned "
            "checkpoint; re-baseline the checkpoint or raise the "
            "policy consciously -- a window nobody declared is not "
            "verified just because it arrived")
    blocks, prev = [], checkpoint.hash_hex
    seen_txids = {}
    for offset, block in enumerate(chain.blocks):
        height = checkpoint.height + 1 + offset
        if len(block.txids) > MAX_TXIDS_PER_BLOCK:
            raise TrackingError(
                f"height {height}: {len(block.txids)} txids listed, "
                f"past the {MAX_TXIDS_PER_BLOCK} a "
                f"{BLOCK_WEIGHT_LIMIT}-weight-unit block can hold; "
                "no such block exists, so none is merkle-checked")
        header = bytes(block.header)
        if len(header) != 80:
            raise TrackingError(f"height {height}: header is "
                                f"{len(header)} bytes, not 80")
        if header[4:36][::-1].hex() != prev:
            raise TrackingError(
                f"height {height}: header does not extend "
                f"{'the pinned checkpoint' if offset == 0 else 'its predecessor'}; "
                "a chain from somewhere else proves nothing here")
        bits = int.from_bytes(header[72:76], "little")
        if bits != policy.bits_at(height):
            raise TrackingError(
                f"height {height}: bits {bits:#010x} are not the "
                f"policy bits {policy.bits_at(height):#010x}; "
                "difficulty a header claims for itself is not work")
        digest = _dsha(header)
        if int.from_bytes(digest, "little") > target_of_bits(bits):
            raise TrackingError(f"height {height}: header does not "
                                "meet its own proof-of-work target")
        txids = tuple(str(t).lower() for t in block.txids)
        if any(len(t) != 64 or any(c not in "0123456789abcdef" for c in t)
               for t in txids):
            raise TrackingError(f"height {height}: malformed txid")
        if len(set(txids)) != len(txids):
            raise TrackingError(f"height {height}: a txid listed twice "
                                "in one block (the merkle ambiguity "
                                "is refused, not resolved)")
        for t in txids:
            if t in seen_txids:
                raise TrackingError(f"txid {t[:16]}.. in two blocks, "
                                    f"{seen_txids[t]} and {height}")
            seen_txids[t] = height
        if merkle_root(txids) != header[36:68]:
            raise TrackingError(
                f"height {height}: txid list does not recompute the "
                "header's merkle root; inclusion is forged or the "
                "list is not the block's")
        prev = digest[::-1].hex()
        blocks.append({"height": height, "hash": prev,
                       "time": int.from_bytes(header[68:72], "little"),
                       "txids": txids})
    return blocks

# ------------------------------------------------------------- tracker
@dataclass
class FundingTracker:
    plan: object             # funding_v2.FundingPlan, frozen
    checkpoint: Checkpoint
    policy: TrackingPolicy
    state: str = "broadcast_unseen"
    alarms: list = field(default_factory=list)
    history: list = field(default_factory=list)
    _children: set = field(default_factory=set, repr=False)
    _last_hashes: tuple = field(default=(), repr=False)
    _seen_tips: set = field(default_factory=set, repr=False)
    _last_tip: object = field(default=None, repr=False)
    _was_confirmed: bool = field(default=False, repr=False)
    _reorged_pending: bool = field(default=False, repr=False)
    _verdict: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if not isinstance(self.plan, fv.FundingPlan):
            raise TrackingError("plan must be a funding_v2.FundingPlan; "
                                "the tracker tracks frozen bytes, not a "
                                "description of some")
        outputs = self.plan.outputs
        if outputs[-1] != (fv.ANCHOR_SATS, fv.ANCHOR_SCRIPT):
            raise TrackingError("frozen plan does not end in the P2A anchor")

    # -- the frozen facts, derived once from the plan, never supplied
    @property
    def txid_hex(self):
        return self.plan.txid_hex

    @property
    def vault_outpoint(self):
        return (self.txid_hex, fv.VAULT_VOUT)

    @property
    def anchor_outpoint(self):
        return (self.txid_hex, len(self.plan.outputs) - 1)

    @property
    def funding_inputs(self):
        return {(i.txid_hex.lower(), i.vout) for i in self.plan.inputs}

    @property
    def deadline(self):
        return self.plan.terms.created_at + self.policy.confirm_within_seconds

    @property
    def live(self):
        return self.state == LIVE

    def require_live(self):
        """The minting gate: live, with the verdict that proved it, or raise."""
        if not self.live:
            raise TrackingError(
                f"vault is {self.state!r}, not live: no mint, no credit, "
                f"no 'probably confirmed' -- {self._verdict.get('why', 'unobserved')}")
        return dict(self._verdict)

    def register_cpfp_child(self, raw):
        """Name an honest anchor child before it is seen, or it is a pin.

        The child must spend this anchor, must not touch the vault
        output or any funding input.  Its fee and change are
        ``funding_cpfp.verify_anchor_cpfp``'s business; identity is
        this tracker's.
        """
        tx = parse_tx_any(raw)
        spends = {(i["txid"], i["vout"]) for i in tx["inputs"]}
        if self.anchor_outpoint not in spends:
            raise TrackingError("registered child does not spend this "
                                "funding transaction's anchor")
        if self.vault_outpoint in spends:
            raise TrackingError("a CPFP child never spends the vault output")
        if spends & self.funding_inputs:
            raise TrackingError("child spends a funding input; that is a "
                                "double-spend wearing a child's name")
        child = txid_of(raw)
        self._children.add(child)
        return child

    # ---------------------------------------------------- chain proof
    def _verify_chain(self, chain):
        return verify_chain_evidence(self.checkpoint, self.policy,
                                     chain)

    def _classify(self, raw):
        """One raw transaction against the frozen facts."""
        tx = parse_tx_any(raw)
        txid = _dsha(strip_witness(raw))[::-1].hex()
        spends = {(i["txid"], i["vout"]) for i in tx["inputs"]}
        return {"txid": txid, "raw": bytes(raw), "tx": tx, "spends": spends,
                "is_funding": txid == self.txid_hex,
                "conflict": txid != self.txid_hex
                and bool(spends & self.funding_inputs),
                "vault_spender": self.vault_outpoint in spends,
                "anchor_spender": self.anchor_outpoint in spends,
                "known_child": txid in self._children}

    def _check_funding_bytes(self, found):
        if strip_witness(found["raw"]) != self.plan.raw:
            raise TrackingError("bytes presented for the funding txid are "
                                "not the frozen transaction; a hash "
                                "collision is not a funding event")
        value, script = found["tx"]["outputs"][fv.VAULT_VOUT]
        if (value, bytes(script)) != (self.plan.terms.vault_sats,
                                      bytes(self.plan.terms.vault_script)):
            raise TrackingError("vault output is not 2C + buffer to the "
                                "pinned script; exact or nothing")
        return value

    # ------------------------------------------------------- observe
    def observe(self, chain, mempool=None, *, observed_at):
        """One polling round: verified chain, raw mempool, one verdict.

        The chain is required every time -- a mempool without a tip
        cannot distinguish unconfirmed from already mined.  Refused
        evidence raises and moves nothing; accepted evidence always
        re-derives the state from scratch, so no state is sticky
        except the two that must be: terminal abort, and the alarm
        record.
        """
        _int("observed_at", observed_at, minimum=1)
        if not isinstance(chain, ChainEvidence):
            raise TrackingError("chain must be ChainEvidence")
        mempool = mempool or MempoolEvidence()
        chain_raw = check_raw_evidence(self.policy, chain.raw_txs, "chain")
        pool_raw = check_raw_evidence(self.policy, mempool.raw_txs,
                                      "mempool")
        blocks = self._verify_chain(chain)
        tip_height = blocks[-1]["height"] if blocks else self.checkpoint.height
        tip_hash = blocks[-1]["hash"] if blocks else self.checkpoint.hash_hex
        hashes = tuple(b["hash"] for b in blocks)

        # Replayed evidence: a tip already superseded does not come back.
        if tip_hash in self._seen_tips and tip_hash != self._last_tip:
            raise TrackingError("tip was seen before and superseded; "
                                "stale or replayed evidence is refused, "
                                "not re-lived (re-baseline by hand if a "
                                "real chain flip-flopped)")
        reorg_depth = 0
        if self._last_hashes:
            common = 0
            # Not strict: a chain that grew since the last poll is
            # the normal case, and strict zip raised a bare
            # ValueError on it instead of counting the common
            # prefix (measured 2026-12-24: every observe-after-
            # growth path errored, 8 suite tests red on HEAD).
            for a, b in zip(self._last_hashes, hashes):
                if a != b:
                    break
                common += 1
            reorg_depth = len(self._last_hashes) - common
            if reorg_depth:
                self.alarms.append(
                    {"alarm": "reorg", "depth": reorg_depth,
                     "common_height": self.checkpoint.height + common,
                     "observed_at": observed_at})

        in_chain = {t: b for b in blocks for t in b["txids"]}
        presented = {}
        for raw in chain_raw:
            c = self._classify(raw)
            if c["txid"] in in_chain:
                presented[c["txid"]] = c
        pool = [self._classify(raw) for raw in pool_raw]
        pool = [c for c in pool if c["txid"] not in in_chain]

        funding_block = in_chain.get(self.txid_hex)
        conflicts = [c for c in presented.values() if c["conflict"]]
        spenders = [c for c in presented.values() if c["vault_spender"]]
        if funding_block and conflicts:
            raise TrackingError("chain contains both the funding "
                                "transaction and a spend of its input; "
                                "no honest chain does, so this evidence "
                                "is forged whole")
        if spenders and not funding_block:
            raise TrackingError("vault output spent in a chain that never "
                                "created it; forged evidence")
        for s in spenders:
            if in_chain[s["txid"]]["height"] < funding_block["height"]:
                raise TrackingError("vault spent before it was funded; "
                                    "forged evidence")

        n = self.policy.required_confirmations
        verdict = {"txid": self.txid_hex, "tip_height": tip_height,
                   "tip_hash": tip_hash, "required_confirmations": n,
                   "confirmations": 0, "block_height": None,
                   "block_hash": None, "reorg_depth": reorg_depth,
                   "deadline": self.deadline, "observed_at": observed_at,
                   "vault_sats": self.plan.terms.vault_sats}

        def confs(block):
            return tip_height - block["height"] + 1

        if self.state in TERMINAL:
            state, why = self.state, ("terminal: a conflict confirmed to "
                                      "depth ends the vault; a deeper reorg "
                                      "does not resurrect it")
            if funding_block:
                self.alarms.append({"alarm": "resurrection_refused",
                                    "observed_at": observed_at})
        elif funding_block:
            found = presented.get(self.txid_hex)
            if found is None:
                raise TrackingError("funding txid in a verified block but "
                                    "its bytes were not presented; the "
                                    "output is checked exact or the "
                                    "observation is refused")
            self._check_funding_bytes(found)
            verdict.update(confirmations=confs(funding_block),
                            block_height=funding_block["height"],
                            block_hash=funding_block["hash"],
                            block_time=funding_block["time"])
            if self._reorged_pending and confs(funding_block) >= n:
                self._reorged_pending = False
            self._was_confirmed = True
            pending_spend = [c for c in pool if c["vault_spender"]]
            if spenders:
                state, why = "vault_spent", (
                    f"vault output spent by {spenders[0]['txid'][:16]}.. "
                    f"at height {in_chain[spenders[0]['txid']]['height']}; "
                    "settlement or refund, either way not a live vault")
            elif funding_block["time"] > self.deadline:
                state, why = "confirmed_too_late", (
                    f"mined at header time {funding_block['time']}, past "
                    f"the {self.deadline} funding deadline; a stale entry "
                    "price one party chose to let confirm is an option "
                    "exercised, not a vault to mint against")
            elif confs(funding_block) < n:
                state, why = "confirming", (
                    f"{confs(funding_block)} of {n} confirmations; "
                    "depth is the policy, not a feeling")
            elif pending_spend:
                state, why = "vault_spend_pending", (
                    "a spend of the vault output is in the mempool; "
                    "not declared live while it is leaving")
            else:
                state, why = LIVE, (
                    f"exact transaction, exact output, "
                    f"{confs(funding_block)} confirmations inside the "
                    "funding window, output unspent in the evidence")
        elif conflicts:
            worst = max(conflicts, key=lambda c: confs(in_chain[c["txid"]]))
            block = in_chain[worst["txid"]]
            verdict.update(confirmations=confs(block),
                            block_height=block["height"],
                            conflict_txid=worst["txid"])
            if self._was_confirmed:
                self.alarms.append({"alarm": "funding_replaced_by_conflict",
                                    "observed_at": observed_at})
                self._reorged_pending = True
            if confs(block) >= n:
                state, why = "aborted_double_spend", (
                    f"a party double-spent its funding input and the "
                    f"conflict has {confs(block)} confirmations; abort, "
                    "never theft -- the other side's coin was never at risk")
            else:
                state, why = "conflict_confirming", (
                    f"conflict {worst['txid'][:16]}.. at "
                    f"{confs(block)} of {n} confirmations; the funding "
                    "transaction cannot confirm in this chain")
        else:
            if self._was_confirmed and not self._reorged_pending:
                self._reorged_pending = True
                self.alarms.append({"alarm": "funding_reorged_out",
                                    "observed_at": observed_at})
            pool_conflict = [c for c in pool if c["conflict"]]
            pool_funding = [c for c in pool if c["is_funding"]]
            for c in pool_funding:
                self._check_funding_bytes(c)
            pins = [c for c in pool if c["anchor_spender"]
                    and not c["known_child"]]
            children = [c for c in pool if c["known_child"]
                        and c["anchor_spender"]]
            verdict.update(in_mempool=bool(pool_funding),
                           anchor_pin=pins[0]["txid"] if pins else None,
                           cpfp_child=children[0]["txid"] if children else None)
            if pool_conflict:
                verdict["conflict_txid"] = pool_conflict[0]["txid"]
                state, why = "double_spend_in_mempool", (
                    "a spend of a funding input is in the mempool"
                    + (" beside the funding transaction itself, which no "
                       "honest mempool holds; fail-closed either way"
                       if pool_funding else
                       "; full RBF let a party revoke its own input"))
            elif self._reorged_pending:
                state, why = "reorged_out", (
                    "funding had confirmed and this chain does not "
                    "contain it; not live at any former depth, until the "
                    "exact transaction re-confirms to "
                    f"{n} here" + (" (it is back in the mempool)"
                                   if pool_funding else ""))
            elif observed_at > self.deadline:
                state, why = "expired_unconfirmed", (
                    f"unconfirmed past the {self.deadline} funding "
                    "deadline; the free option is over -- abort by "
                    "spending a funding input, or start a new vault at "
                    "a fresh price, but never mint against this one")
            elif pool_funding and pins:
                state, why = "anchor_pinned", (
                    f"a stranger's child {pins[0]['txid'][:16]}.. spends "
                    "the anyone-can-spend anchor; an unregistered anchor "
                    "spender is a pin, never assumed to be help -- the "
                    "honest child must replace it")
            elif pool_funding and children:
                state, why = "in_mempool_cpfp", (
                    "exact funding transaction plus its registered anchor "
                    "child; a package at 0 confirmations is still 0")
            elif pool_funding:
                state, why = "in_mempool", (
                    "exact transaction at 0 confirmations; either party "
                    "can still revoke its own input alone")
            else:
                state, why = "broadcast_unseen", (
                    "neither chain nor mempool evidence contains the "
                    "frozen txid; a broadcaster's word is not a sighting")

        self.state = state
        verdict.update(state=state, live=state == LIVE, why=why,
                       alarms=list(self.alarms))
        self._verdict = verdict
        self.history.append(dict(verdict))
        self._last_hashes = hashes
        self._seen_tips.add(tip_hash)
        self._last_tip = tip_hash
        return dict(verdict)

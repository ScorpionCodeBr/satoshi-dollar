"""Signed L1 state checkpoint: replay the suffix, not the chain.

EMULATION ONLY.  ``THEFT_WIRING_DECISION.md`` named the residue --
"correctness bought with store size and load time... A state proof
replacing whole chains is the production shape nobody has built" --
and ``CHAIN_CAP_DECISION.md`` bounded the whole-chain shape without
replacing it.  Measured on the code before this module, shared CPU:
validating 3,001 coinbase blocks whole took 0.121 s and every
restart, birth or audit paid it again, linearly, forever; nothing
in the bridge could resume from a state it had already verified.

What this is, precisely
-----------------------
A checkpoint is the L1 state at one tip -- the UTXO set, every txid
seen so far (without it a suffix could re-mine a prefix transaction
the whole chain would refuse as a duplicate), tip height, tip header
hash and tip timestamp -- canonically encoded, hashed, and signed
BIP 340 by a checkpoint key.  A verifier that *pins* that key out of
band checks the signature and the state hash, then validates only
the blocks after the tip, with the same ``validate_block`` and
``apply_block`` the whole chain uses: one copy of every rule, so the
cheap path cannot drift into a weaker one.

The trust statement, not hidden: a signature is not a proof that
the prefix was ever valid.  Whoever holds the checkpoint key can
sign a state no chain produced, and this verifier will replay a
suffix on top of it.  That is exactly the trust a node places in
its own previously verified database when the key is its own --
no new trust -- and it is real, named trust in the signer when the
checkpoint comes from anyone else.  It is NOT a contract state
proof, NOT SPV, NOT a validity or fraud proof, and it chooses no
L2, no finality rule and no wrapped-BTC direction: those are the
author's, undecided.  Nothing here is wired into a birth, a payout
or a store loader; whole-chain replay remains the authority in
every live path, and adopting a checkpoint there is a separate
decision with this trust statement in front of it.

Rollback and forks
-------------------
A verifier keeps a floor: the last tip it accepted.  A checkpoint
below the floor refuses; at the floor it must be the same header
hash; above the floor it must *prove descent* -- the headers alone
from the floor to its tip, each checked for linkage, pinned
difficulty, increasing timestamp and proof of work, ending at the
signed tip hash.  A signed fork that un-spends a coin a birth
already saw spent therefore refuses even with a valid signature,
as long as the verifier kept its floor.  A verifier with no floor
has nothing to roll back from, and says so by passing ``None``.

Ceilings, declared like the chain's
-----------------------------------
An input with no declared ceiling is unbounded, not fast.  Counts
are refused by length before any entry is hashed or the signature
is checked, and the byte ceiling binds a checkpoint read from disk
before it is parsed.  The numbers are emulation ceilings, honestly
not proofs about legitimate maxima: a maximum-length chain of
maximum blocks holds more txids than this accepts, and such a chain
keeps whole-chain replay, refused here by name rather than loaded
without bound.  The seen-txid set also means a checkpoint is
O(transactions ever), not O(UTXOs): cheap replay, not small state,
and an accumulator that fixes that is named residue, not claimed.

Standard library only, plus the repository's one BIP 340.  No real
money, no mainnet, no deploy, no token.  Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from chains import (EMULATION_BITS, MAX_CHAIN_BLOCKS, MAX_SATS,  # noqa: E402
                    ChainError, L1Chain, canonical, check_hex,
                    check_int)

_spec = importlib.util.spec_from_file_location(
    "satd_bip340_checkpoint",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

CHECKPOINT_DOMAIN = "satd-bridge-l1-state-checkpoint-v1"
# A quarter of chains.MAX_STORE_BYTES: a checkpoint that needs the
# whole store ceiling is the whole-chain shape again.
MAX_CHECKPOINT_BYTES = 64_000_000
MAX_CHECKPOINT_UTXOS = 250_000
MAX_CHECKPOINT_TXIDS = 500_000
_FIELDS = {"v", "chain", "bits", "tip_height", "tip_hash",
           "tip_timestamp", "utxos", "seen_txids", "state_hash",
           "sig"}


class CheckpointRefused(ValueError):
    pass


pubkey_from_secret = _bip340.pubkey_from_secret


def _state_hash(body) -> str:
    return hashlib.sha256(
        (CHECKPOINT_DOMAIN + "-state").encode() + b"\x00"
        + canonical({k: body[k] for k in
                     ("chain", "bits", "tip_height", "tip_hash",
                      "tip_timestamp", "utxos", "seen_txids")})
    ).hexdigest()


def _digest(body) -> bytes:
    # The state enters through its hash, checked before the
    # signature: signing the lists again would re-encode megabytes
    # to bind exactly what the hash already binds.
    return hashlib.sha256(
        CHECKPOINT_DOMAIN.encode() + b"\x00"
        + canonical({k: body[k] for k in
                     ("v", "chain", "bits", "tip_height", "tip_hash",
                      "tip_timestamp", "state_hash")})
    ).digest()


_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[!-~]{1,128}\Z")


def _hex64(value, name):
    # Same acceptance as chains.check_hex(value, name, 32), in C:
    # a state holds hundreds of thousands of hashes and a Python
    # character loop over each was most of the verify cost.
    if not isinstance(value, str) or not _HEX64.match(value):
        raise CheckpointRefused(
            f"{name} must be 32 bytes of lowercase hex")


def make_checkpoint(blocks, secret: bytes, bits=EMULATION_BITS) -> dict:
    """Producer: validate the whole chain first, then sign its state.

    A producer here never signs what it did not replay from the
    pinned genesis in this call -- but that is this function's
    behaviour, not something the signature proves to anyone else
    (see the module trust statement)."""
    chain = L1Chain(bits=bits)
    chain.validate(blocks)
    utxos, seen = {}, set()
    for block in blocks:
        L1Chain.apply_block(utxos, seen, block)
    tip = blocks[-1]["header"]
    body = {
        "v": 1, "chain": L1Chain.chain_id, "bits": bits,
        "tip_height": tip["height"],
        "tip_hash": L1Chain.header_hash(tip),
        "tip_timestamp": tip["timestamp"],
        "utxos": [[t, v, o["sats"], o["script"], o["commitment"]]
                  for (t, v), o in sorted(utxos.items())],
        "seen_txids": sorted(seen),
    }
    if len(body["utxos"]) > MAX_CHECKPOINT_UTXOS or \
            len(body["seen_txids"]) > MAX_CHECKPOINT_TXIDS:
        raise CheckpointRefused(
            "state past the declared checkpoint ceilings; this chain "
            "keeps whole-chain replay, and a producer does not sign "
            "what no verifier will read")
    body["state_hash"] = _state_hash(body)
    body["sig"] = _bip340.schnorr_sign(secret, _digest(body),
                                       aux_rand=b"\x00" * 32).hex()
    if len(canonical(body)) > MAX_CHECKPOINT_BYTES:
        raise CheckpointRefused(
            "checkpoint past the declared byte ceiling; refusing to "
            "produce what the loader refuses")
    return body


def checkpoint_bytes(checkpoint) -> bytes:
    data = canonical(checkpoint)
    if len(data) > MAX_CHECKPOINT_BYTES:
        raise CheckpointRefused(
            f"checkpoint of {len(data)} bytes, past the declared "
            f"{MAX_CHECKPOINT_BYTES}-byte ceiling")
    return data


def load_checkpoint(data: bytes) -> dict:
    """Parse checkpoint bytes, bounded before parsing.  Shape and
    signature are ``verify_checkpoint``'s; this only refuses what
    must never reach a JSON parser unbounded or escape as a crash."""
    if not isinstance(data, (bytes, bytearray)):
        raise CheckpointRefused("checkpoint is bytes")
    if len(data) > MAX_CHECKPOINT_BYTES:
        raise CheckpointRefused(
            f"checkpoint of {len(data)} bytes, past the declared "
            f"{MAX_CHECKPOINT_BYTES}-byte ceiling; refusing to parse it")
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CheckpointRefused(
            f"checkpoint is not bounded JSON: {exc}") from exc
    if not isinstance(obj, dict) or canonical(obj) != bytes(data):
        raise CheckpointRefused("checkpoint encoding is not canonical")
    return obj


def _check_state(cp):
    """Shape, ceilings by length, then every entry.  Returns the
    UTXO dict and seen set; raises the named refusal, never a bare
    KeyError or TypeError, on anything a presenter can type."""
    if not isinstance(cp, dict) or set(cp) != _FIELDS:
        raise CheckpointRefused("malformed checkpoint shape")
    if cp["v"] != 1 or cp["chain"] != L1Chain.chain_id:
        raise CheckpointRefused("not a version 1 L1 state checkpoint")
    try:
        check_int(cp["bits"], "bits", lo=1, hi=256)
        check_int(cp["tip_height"], "tip height",
                  hi=MAX_CHAIN_BLOCKS - 1)
        check_int(cp["tip_timestamp"], "tip timestamp")
        check_hex(cp["tip_hash"], "tip hash")
        check_hex(cp["state_hash"], "state hash")
        check_hex(cp["sig"], "signature", nbytes=64)
    except ChainError as exc:
        raise CheckpointRefused(str(exc)) from exc
    if not isinstance(cp["utxos"], list) or \
            not isinstance(cp["seen_txids"], list):
        raise CheckpointRefused("state must be lists")
    if len(cp["utxos"]) > MAX_CHECKPOINT_UTXOS or \
            len(cp["seen_txids"]) > MAX_CHECKPOINT_TXIDS:
        raise CheckpointRefused(
            "state past the declared checkpoint ceilings; refused "
            "by length before any entry is hashed")
    seen = cp["seen_txids"]
    if any(not isinstance(t, str) for t in seen) or \
            seen != sorted(set(seen)):
        raise CheckpointRefused("seen txids are sorted and unique")
    utxos, total, keys = {}, 0, []
    try:
        for txid in seen:
            _hex64(txid, "seen txid")
        seen_set = set(seen)
        for entry in cp["utxos"]:
            if not isinstance(entry, list) or len(entry) != 5:
                raise CheckpointRefused("malformed UTXO entry")
            txid, vout, sats, script, commitment = entry
            _hex64(txid, "UTXO txid")
            check_int(vout, "UTXO vout", hi=10_000)
            check_int(sats, "UTXO sats", lo=1, hi=MAX_SATS)
            if not isinstance(script, str) or not _ID.match(script):
                raise CheckpointRefused(
                    "UTXO script must be a short printable ASCII id")
            if commitment is not None:
                _hex64(commitment, "UTXO commitment")
            if txid not in seen_set:
                raise CheckpointRefused(
                    "UTXO from a transaction the state never saw; "
                    "no replay produces this state")
            keys.append((txid, vout))
            total += sats
            utxos[(txid, vout)] = {"sats": sats, "script": script,
                                   "commitment": commitment}
    except ChainError as exc:
        raise CheckpointRefused(str(exc)) from exc
    if keys != sorted(set(keys)):
        raise CheckpointRefused("UTXOs are sorted and unique")
    if total > MAX_SATS:
        raise CheckpointRefused(
            "UTXO set holds more satoshis than can exist")
    return utxos, set(seen)


def verify_checkpoint(cp, pinned_pubkey: bytes, bits=EMULATION_BITS,
                      floor=None, ancestry_headers=None):
    """Independent verifier: pin, signature, state hash, floor.

    ``pinned_pubkey`` comes from the verifier, never from the
    checkpoint -- a checkpoint that names its own key proves only
    that someone signed it.  ``floor`` is ``{"tip_height",
    "tip_hash", "tip_timestamp"}`` of the last tip accepted, or
    ``None``.  Returns ``(utxos, seen_txids, tip)`` with fresh
    objects the caller may mutate."""
    utxos, seen = _check_state(cp)
    if cp["bits"] != bits:
        raise CheckpointRefused(
            "difficulty not the pinned difficulty; a checkpoint of "
            "an easier chain is not this chain's state")
    if _state_hash(cp) != cp["state_hash"]:
        raise CheckpointRefused("state does not hash to the signed hash")
    try:
        ok = _bip340.schnorr_verify(pinned_pubkey, _digest(cp),
                                    bytes.fromhex(cp["sig"]))
    except (ValueError, TypeError):
        ok = False
    if not ok:
        raise CheckpointRefused(
            "signature is not the pinned checkpoint key's; a forged "
            "or re-signed state guarantees nothing")
    if floor is not None:
        _check_floor(cp, floor, ancestry_headers, bits)
    tip = {"tip_height": cp["tip_height"], "tip_hash": cp["tip_hash"],
           "tip_timestamp": cp["tip_timestamp"]}
    return utxos, seen, tip


def _check_floor(cp, floor, headers, bits):
    if not isinstance(floor, dict) or set(floor) != {
            "tip_height", "tip_hash", "tip_timestamp"}:
        raise CheckpointRefused("malformed floor")
    if cp["tip_height"] < floor["tip_height"]:
        raise CheckpointRefused(
            f"checkpoint at height {cp['tip_height']}, floor at "
            f"{floor['tip_height']}: a rollback cannot un-spend what "
            "this verifier already saw spent")
    if cp["tip_height"] == floor["tip_height"]:
        if cp["tip_hash"] != floor["tip_hash"]:
            raise CheckpointRefused(
                "same height, different tip: a signed fork does not "
                "replace the accepted chain")
        return
    want = cp["tip_height"] - floor["tip_height"]
    if not isinstance(headers, list) or len(headers) != want:
        raise CheckpointRefused(
            f"checkpoint {want} blocks past the floor needs exactly "
            "those headers to prove descent; a signature alone does "
            "not prove a fork descends")
    chain = L1Chain(bits=bits)
    prev, ts = floor["tip_hash"], floor["tip_timestamp"]
    try:
        for offset, header in enumerate(headers, start=1):
            prev = chain.validate_header(
                header, floor["tip_height"] + offset, prev, ts)
            ts = header["timestamp"]
    except ChainError as exc:
        raise CheckpointRefused(
            f"ancestry does not descend from the floor: {exc}") from exc
    if prev != cp["tip_hash"] or ts != cp["tip_timestamp"]:
        raise CheckpointRefused(
            "ancestry ends somewhere other than the signed tip")


def replay_from_checkpoint(cp, suffix_blocks, pinned_pubkey: bytes,
                           bits=EMULATION_BITS, floor=None,
                           ancestry_headers=None):
    """Verify a checkpoint, then replay only the blocks after it.

    Every suffix block goes through the whole chain's own block and
    transition rules, linked to the signed tip: a double spend of a
    checkpoint coin, a prefix txid mined again, a coinbase over cap
    or a block that does not descend from the tip refuses exactly
    as it would from genesis.  Returns ``{"utxos", "seen_txids",
    "tip_height", "tip_hash", "tip_timestamp"}``; the tip is the
    caller's next floor."""
    utxos, seen, tip = verify_checkpoint(
        cp, pinned_pubkey, bits=bits, floor=floor,
        ancestry_headers=ancestry_headers)
    if not isinstance(suffix_blocks, list):
        raise CheckpointRefused("suffix must be a list of blocks")
    if tip["tip_height"] + 1 + len(suffix_blocks) > MAX_CHAIN_BLOCKS:
        raise CheckpointRefused(
            "checkpoint plus suffix past the declared "
            f"{MAX_CHAIN_BLOCKS}-block emulation ceiling; refused "
            "before any suffix block is hashed")
    chain = L1Chain(bits=bits)
    prev, ts, height = (tip["tip_hash"], tip["tip_timestamp"],
                        tip["tip_height"])
    utxos, seen = copy.deepcopy(utxos), set(seen)
    try:
        for block in suffix_blocks:
            height += 1
            prev = chain.validate_block(block, height, prev, ts)
            ts = block["header"]["timestamp"]
            L1Chain.apply_block(utxos, seen, block)
    except ChainError as exc:
        raise CheckpointRefused(
            f"suffix does not replay from the checkpoint: {exc}") from exc
    return {"utxos": utxos, "seen_txids": seen, "tip_height": height,
            "tip_hash": prev, "tip_timestamp": ts}

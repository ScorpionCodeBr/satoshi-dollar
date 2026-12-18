"""Re-derive the guarded vault and escrow scripts, never trust them.

A guard that accepts a declared ``escrow_script`` as opaque bytes has
approved whatever address the requester wrote: the whole point of
setup verification is that the user leg pays the 5-of-7 escrow, not
the pair.  This module rebuilds, in pure Python, the exact scripts
``prototype/satd-vault/src/guarded.rs`` builds -- NUMS internal key,
one tapscript leaf for the vault (``G1 CHECKSIG G2..G7 CHECKSIGADD
5 GREATERTHANOREQUAL VERIFY <U> CHECKSIGVERIFY <HP> CHECKSIG``),
two leaves for the escrow (5-of-7 guards, and the long CLTV fallback
to the original user) -- and the BIP 341 P2TR scriptPubKey each tree
tweaks to.  The HP payout script reuses the CLI's key-path-only
derivation (``prototype/cli/vault_address.py``), which is already
pinned against Rust there.

Honest limit, stated where it matters: the leaf construction and the
BIP 341 hashing here follow the Rust source and the BIP, but this
round had no Rust toolchain, so these bytes are **not yet pinned
byte-for-byte against a Rust run** the way the CLI funding address
is.  The wiring round must add that vector (one fixed guard set,
party keys and fallback locktime, scripts printed by Rust and
asserted here) before any guard signs a real sighash from this
derivation.  Inside the emulation the property that is proved is
the policy one: a declared script that is not the re-derived
guarded script is refused, whoever wrote it.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from functools import lru_cache
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE.parent / "satd-oracle", _HERE.parent / "cli"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
import vault_address  # noqa: E402

__all__ = [
    "ScriptError", "nums_internal_key", "guard_fragment",
    "guarded_leaf", "escrow_leaves", "vault_script", "escrow_script",
    "hp_payout_script", "p2tr_script",
]

_OP_VERIFY = 0x69
_OP_DROP = 0x75
_OP_GREATERTHANOREQUAL = 0xA2
_OP_CHECKSIG = 0xAC
_OP_CHECKSIGVERIFY = 0xAD
_OP_CLTV = 0xB1
_OP_CHECKSIGADD = 0xBA
_OP_1 = 0x51
_LEAF_VERSION = 0xC0          # BIP 341 tapscript
GUARD_THRESHOLD = 5
GUARD_COUNT = 7


class ScriptError(ValueError):
    """A key or locktime no guarded script can be built from."""


def _xonly(key, what):
    key = bytes(key)
    if len(key) != 32 or bip340._lift_x(int.from_bytes(key, "big")) is None:
        raise ScriptError(f"{what} is not a 32-byte x-only curve point")
    return key


def _party_xonly(pubkey33, what):
    try:
        vault_address.parse_compressed_pubkey(bytes(pubkey33))
    except Exception as exc:
        raise ScriptError(f"{what}: {exc}") from exc
    return bytes(pubkey33[1:])


@lru_cache(maxsize=None)
def nums_internal_key():
    """Rust ``guarded::nums_internal_key``: hash-to-curve, public string."""
    counter = 0
    while True:
        x = hashlib.sha256(
            b"SATD-NUMS-INTERNAL-KEY-v2" + counter.to_bytes(4, "big")
        ).digest()
        if bip340._lift_x(int.from_bytes(x, "big")) is not None:
            return x
        counter += 1


def _push(data):
    if len(data) < 0x4C:
        return bytes([len(data)]) + data
    raise ScriptError("push too long for a guarded leaf")


def _push_int(value):
    """Bitcoin script number push, the way the Rust Builder encodes it."""
    if value == 0:
        return b"\x00"
    if 1 <= value <= 16:
        return bytes([0x50 + value])          # OP_PUSHNUM_1..16
    if value < 0:
        raise ScriptError("negative script number in a guarded leaf")
    encoded = value.to_bytes((value.bit_length() + 8) // 8, "little")
    while len(encoded) > 1 and encoded[-1] == 0 \
            and not encoded[-2] & 0x80:
        encoded = encoded[:-1]
    return _push(encoded)


def guard_fragment(guard_xonly):
    """``5-of-7 guards`` fragment, leaving nothing on the stack."""
    keys = [_xonly(k, f"guard key {i + 1}")
            for i, k in enumerate(guard_xonly)]
    if len(keys) != GUARD_COUNT or len(set(keys)) != GUARD_COUNT:
        raise ScriptError("5-of-7 needs seven distinct guard keys")
    script = b""
    for i, key in enumerate(keys):
        script += _push(key)
        script += bytes([_OP_CHECKSIG if i == 0 else _OP_CHECKSIGADD])
    return (script + _push_int(GUARD_THRESHOLD)
            + bytes([_OP_GREATERTHANOREQUAL, _OP_VERIFY]))


def guarded_leaf(guard_xonly, user_pubkey33, hp_pubkey33):
    """The single vault leaf: >=5 guards, then user, then HP."""
    return (guard_fragment(tuple(guard_xonly))
            + _push(_party_xonly(user_pubkey33, "user pubkey"))
            + bytes([_OP_CHECKSIGVERIFY])
            + _push(_party_xonly(hp_pubkey33, "HP pubkey"))
            + bytes([_OP_CHECKSIG]))


def escrow_leaves(guard_xonly, user_pubkey33, fallback_locktime):
    """(5-of-7 guard leaf, CLTV fallback leaf), Rust ``escrow_output``."""
    if not isinstance(fallback_locktime, int) \
            or isinstance(fallback_locktime, bool) \
            or not 500_000_000 <= fallback_locktime <= 0xFFFF_FFFF:
        raise ScriptError(
            "fallback locktime must be a unix-time CLTV value "
            "(>= 500000000); a block-height value here would unlock "
            "the escrow to the original user on a different clock")
    guard_leaf = guard_fragment(tuple(guard_xonly)) + bytes([_OP_1])
    fallback = (_push_int(fallback_locktime)
                + bytes([_OP_CLTV, _OP_DROP])
                + _push(_party_xonly(user_pubkey33, "user pubkey"))
                + bytes([_OP_CHECKSIG]))
    return guard_leaf, fallback


def _compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    raise ScriptError("leaf too long")


def _tap_leaf_hash(script):
    return bip340._tagged_hash(
        "TapLeaf",
        bytes([_LEAF_VERSION]) + _compact_size(len(script)) + script)


def _merkle_root(leaves):
    hashes = [_tap_leaf_hash(leaf) for leaf in leaves]
    if len(hashes) == 1:
        return hashes[0]
    if len(hashes) == 2:
        # BIP 341: branch hashes are sorted, so leaf order in the
        # builder cannot produce two escrows for one pair of leaves.
        first, second = sorted(hashes)
        return bip340._tagged_hash("TapBranch", first + second)
    raise ScriptError("guarded trees have one or two leaves, never more")


def p2tr_script(output_xonly):
    return b"\x51\x20" + _xonly(output_xonly, "output key")


@lru_cache(maxsize=256)
def _script_for_leaves(leaves):
    internal = nums_internal_key()
    point = bip340._lift_x(int.from_bytes(internal, "big"))
    tweak = int.from_bytes(bip340._tagged_hash(
        "TapTweak", internal + _merkle_root(leaves)), "big")
    if tweak >= bip340._N:
        raise ScriptError("TapTweak scalar out of range")
    output = bip340._point_add(point, bip340._point_mul(tweak))
    if output is None:
        raise ScriptError("Taproot output key is infinity")
    return p2tr_script(output[0].to_bytes(32, "big"))


def vault_script(guard_xonly, user_pubkey33, hp_pubkey33):
    """P2TR scriptPubKey of the NUMS + one-leaf guarded vault."""
    return _script_for_leaves(
        (guarded_leaf(tuple(guard_xonly), bytes(user_pubkey33),
                      bytes(hp_pubkey33)),))


def escrow_script(guard_xonly, user_pubkey33, fallback_locktime):
    """P2TR scriptPubKey of the guard-leaf + CLTV-fallback escrow."""
    return _script_for_leaves(
        escrow_leaves(tuple(guard_xonly), bytes(user_pubkey33),
                      fallback_locktime))


@lru_cache(maxsize=256)
def hp_payout_script(hp_pubkey33):
    """Key-path P2TR payout script of the HP, via the CLI derivation."""
    _party_xonly(hp_pubkey33, "HP pubkey")
    return p2tr_script(vault_address.taproot_output_key(
        bytes(hp_pubkey33[1:])))

# SATD Phase 1 vault funding-address derivation (PHASE1_PLAN.md WP4/WP5).
#
# Pure-Python (stdlib only) derivation of the vault's Taproot funding
# address from the two party keys, so the ledger can record at propose
# time exactly which address funding must pay, and refuse funding
# evidence that pays anywhere else. Before this module the ledger
# recorded only the party pubkeys and accepted any confirmed txid as
# funding -- including a payment to a single-signature wallet one
# party controls alone, with no 2-of-2 backing behind the mint.
#
# The derivation mirrors prototype/satd-vault (Rust) exactly:
#   1. BIP 327 MuSig2 KeyAgg over the two compressed keys, sorted by
#      compressed bytes first (keys.rs::aggregate_keys sorts because
#      the musig2 crate does not), including the second-key
#      coefficient rule (the first key that differs from the first
#      key gets coefficient 1).
#   2. The aggregate's x-only form is the Taproot internal key
#      (tx.rs::aggregate_internal_key).
#   3. BIP 341 key-path-only TapTweak: output key =
#      lift_x(internal) + tagged_hash("TapTweak", internal) * G
#      (tx.rs::taproot_output_key).
#   4. BIP 350 bech32m encoding, witness version 1, Signet hrp "tb"
#      (tx.rs::funding_address).
# The secret-1/secret-2 test keys pin the result byte-for-byte
# against the Rust side in tests/test_cli.py and in tx.rs.
#
# Signet only. No mainnet address is ever derived here.

import hashlib

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_BECH32M_CONST = 0x2BC830A3
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


class VaultAddressError(ValueError):
    """A key or derivation the funding address cannot be built from."""


def _tagged_hash(tag, msg):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k, point=_G):
    if k % _N == 0 or point is None:
        return None
    if k < 0:
        return _point_mul(-k, (point[0], (-point[1]) % _P))
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _lift_x(x):
    """Point with this x and even y (BIP 340 lift_x), or None."""
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    if y % 2 == 1:
        y = _P - y
    return (x, y)


def parse_compressed_pubkey(pubkey33):
    """Validate a 33-byte compressed pubkey; return its point.

    Rejects a bad prefix, an x at/above the field prime, and an x
    whose y does not exist (quadratic non-residue) -- the exact
    failure the Rust HP_PK test fixture carried until 2026-12-10,
    when it worked as opaque vault-id bytes but was not a key.
    The prefix parity must match the point it names.
    """
    if len(pubkey33) != 33 or pubkey33[0] not in (2, 3):
        raise VaultAddressError(
            "pubkey must be 33-byte compressed (02/03 prefix)")
    x = int.from_bytes(pubkey33[1:], "big")
    point = _lift_x(x)
    if point is None:
        raise VaultAddressError("pubkey x-coordinate is not a curve point")
    if (point[1] % 2 == 1) != (pubkey33[0] == 3):
        point = (point[0], _P - point[1])
    return point


def validate_xonly_pubkey(pubkey32):
    """Validate a 32-byte x-only pubkey (the oracle key)."""
    if len(pubkey32) != 32:
        raise VaultAddressError("x-only pubkey must be 32 bytes")
    if _lift_x(int.from_bytes(pubkey32, "big")) is None:
        raise VaultAddressError("x-only pubkey is not a curve point")


def aggregate_pubkey(user_pubkey33, hp_pubkey33):
    """BIP 327 KeyAgg of the two party keys, sorted first.

    Returns (aggregate_point, aggregate_compressed_bytes). Mirrors
    keys.rs::aggregate_keys, including its sort. Keys sharing an
    x-coordinate are rejected here, unlike the Rust wrapper: a
    2-of-2 whose two keys are one key is a 1-of-1, and the ledger
    must never mint against it (the second-key rule would also
    degenerate). The same holds for a negation pair -- same x,
    opposite parity prefix (premise check 2026-12-14): the secrets
    are d and n-d, so whoever holds one holds both, the MuSig2
    aggregate secret is theirs alone, and both CET payout
    addresses coincide because payout derivation drops the prefix.
    Byte equality judged the pair distinct and status() audited
    the vault clean.
    """
    if bytes(user_pubkey33[1:]) == bytes(hp_pubkey33[1:]):
        raise VaultAddressError(
            "user and HP pubkeys share an x-coordinate (identical "
            "or negation pair): one secret controls both, not a "
            "2-of-2 vault")
    keys = sorted([bytes(user_pubkey33), bytes(hp_pubkey33)])
    points = [parse_compressed_pubkey(k) for k in keys]
    key_list_hash = _tagged_hash("KeyAgg list", b"".join(keys))
    second_key = next(k for k in keys if k != keys[0])
    aggregate = None
    for key, point in zip(keys, points, strict=True):
        if key == second_key:
            coefficient = 1
        else:
            coefficient = int.from_bytes(
                _tagged_hash("KeyAgg coefficient",
                             key_list_hash + key), "big") % _N
            if coefficient == 0:
                raise VaultAddressError("KeyAgg coefficient is zero")
        aggregate = _point_add(aggregate,
                               _point_mul(coefficient, point))
    if aggregate is None:
        raise VaultAddressError("MuSig2 aggregate is the point at infinity")
    prefix = b"\x03" if aggregate[1] % 2 else b"\x02"
    return aggregate, prefix + aggregate[0].to_bytes(32, "big")


def taproot_output_key(internal_xonly32):
    """BIP 341 key-path-only output key for an x-only internal key."""
    internal = _lift_x(int.from_bytes(internal_xonly32, "big"))
    if internal is None:
        raise VaultAddressError("internal key is not a curve point")
    tweak = int.from_bytes(
        _tagged_hash("TapTweak", bytes(internal_xonly32)), "big")
    if tweak >= _N:
        raise VaultAddressError("TapTweak scalar out of range")
    output = _point_add(internal, _point_mul(tweak))
    if output is None:
        raise VaultAddressError("Taproot output key is infinity")
    return output[0].to_bytes(32, "big")


def _bech32_polymod(values):
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD,
                  0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i, gen in enumerate(generators):
            if (top >> i) & 1:
                chk ^= gen
    return chk


def _convertbits(data, frombits, tobits):
    acc = 0
    bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits:
        out.append((acc << (tobits - bits)) & maxv)
    return out


def bech32m_segwit_address(hrp, witness_version, program):
    """BIP 350 bech32m address for a Signet P2TR witness program.

    Phase 1 is Signet only (PHASE1_PLAN.md section 2), and this
    helper is the one place the Python side turns a witness
    program into an address string, so it refuses every other
    shape instead of minting it: a mainnet hrp ("bc") would hand
    the operator a real-money address for the unaudited 2-of-2
    vault, witness version 0 is bech32 (not bech32m) encoding,
    and a P2TR program is exactly 32 bytes. All three were
    previously accepted and produced plausible-looking strings.
    """
    if hrp != "tb":
        raise VaultAddressError(
            f"hrp {hrp!r} refused: Phase 1 addresses Signet "
            "('tb') only, never mainnet")
    if type(witness_version) is not int or witness_version != 1:
        raise VaultAddressError(
            "witness version must be 1 (P2TR); version 0 is "
            "bech32, not bech32m")
    if not isinstance(program, (bytes, bytearray)) \
            or len(program) != 32:
        raise VaultAddressError(
            "P2TR witness program must be exactly 32 bytes")
    data = [witness_version] + _convertbits(bytes(program), 8, 5)
    hrp_expanded = [ord(c) >> 5 for c in hrp] + [0] + \
        [ord(c) & 31 for c in hrp]
    polymod = _bech32_polymod(hrp_expanded + data + [0] * 6) ^ \
        _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d]
                               for d in data + checksum)


_funding_address_cache = {}


def funding_address(user_pubkey33, hp_pubkey33):
    """The vault's Signet P2TR funding address and its derivation.

    Returns a dict with the MuSig2 aggregate (compressed hex), the
    Taproot internal and output keys (x-only hex), and the bech32m
    Signet address funding must pay (spec section 4.1).
    """
    # Pure-Python point multiplication is slow enough to cache: the
    # same party keys recur across propose/fund/roll of one vault.
    cache_key = (bytes(user_pubkey33), bytes(hp_pubkey33))
    if cache_key not in _funding_address_cache:
        aggregate, aggregate_compressed = aggregate_pubkey(
            user_pubkey33, hp_pubkey33)
        internal_xonly = aggregate[0].to_bytes(32, "big")
        output_xonly = taproot_output_key(internal_xonly)
        _funding_address_cache[cache_key] = {
            "aggregate_pubkey": aggregate_compressed.hex(),
            "internal_key": internal_xonly.hex(),
            "output_key": output_xonly.hex(),
            "address": bech32m_segwit_address("tb", 1, output_xonly),
        }
    return dict(_funding_address_cache[cache_key])


_payout_address_cache = {}


def payout_address(party_pubkey33):
    """One party's Signet P2TR payout address (CET output).

    Mirrors tx.rs::payout_script_pubkey: the party's compressed key
    drops its prefix, the x-only form is the Taproot internal key,
    and the output is the key-path-only TapTweak of it. The ledger
    derives both payout addresses from the recorded party keys when
    it verifies CET evidence, so a settlement transaction paying
    anyone else -- or the right people the wrong split -- is refused
    instead of booked.
    """
    cache_key = bytes(party_pubkey33)
    if cache_key not in _payout_address_cache:
        parse_compressed_pubkey(party_pubkey33)
        output_xonly = taproot_output_key(bytes(party_pubkey33[1:]))
        _payout_address_cache[cache_key] = bech32m_segwit_address(
            "tb", 1, output_xonly)
    return _payout_address_cache[cache_key]

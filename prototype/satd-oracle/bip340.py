# BIP340 Schnorr signatures, pure Python (stdlib only).
#
# SATD Phase 1 oracle service (PHASE1_PLAN.md WP3; DLC_ORACLE_SPEC.md
# section 5.3): the single-oracle attestation is a plain Schnorr
# signature over the SHA-256 of the canonical attestation message.
# No third-party secp256k1 library is available in this environment
# (no coincurve/ecdsa installed, crates.io unreachable), so the
# signing and verification are implemented here from BIP340 and
# cross-checked against the Rust `secp256k1` crate (see
# RUNBOOK.md section 4 and tests/test_oracle.py).
#
# Test only. No mainnet keys, no real funds, no real value.
# The oracle never holds funds and cannot move them.

import hashlib
import os

# Field prime and group order of secp256k1 (BIP340).
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _is_infinite(point):
    return point is None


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


def _point_mul(k: int, point=_G):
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


def _lift_x(x: int):
    """Return the point with the given x-coordinate and even y, or None."""
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    if y % 2 != 0:
        y = _P - y
    return (x, y)


def _bytes_from_int(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _has_even_y(point) -> bool:
    return point[1] % 2 == 0


def _xonly_bytes(point) -> bytes:
    return _bytes_from_int(point[0])


def pubkey_from_secret(secret: bytes) -> bytes:
    """32-byte x-only public key for a 32-byte secret key."""
    if len(secret) != 32:
        raise ValueError("secret key must be 32 bytes")
    d = _int_from_bytes(secret)
    if not 1 <= d <= _N - 1:
        raise ValueError("secret key out of range")
    point = _point_mul(d)
    return _xonly_bytes(point)


def schnorr_sign(secret: bytes, msg: bytes, aux_rand: bytes | None = None) -> bytes:
    """BIP340 signing. `msg` is the 32-byte hash of the canonical message.

    `aux_rand` defaults to fresh randomness; pass b"\\x00" * 32 for
    deterministic test vectors.
    """
    if len(secret) != 32:
        raise ValueError("secret key must be 32 bytes")
    if len(msg) != 32:
        raise ValueError("message must be 32 bytes")
    if aux_rand is None:
        aux_rand = os.urandom(32)
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    d = _int_from_bytes(secret)
    if not 1 <= d <= _N - 1:
        raise ValueError("secret key out of range")
    point = _point_mul(d)
    pub = _xonly_bytes(point)
    if not _has_even_y(point):
        d = _N - d
    t = _int_from_bytes(_tagged_hash("BIP0340/aux", aux_rand)) ^ d
    rand = _tagged_hash("BIP0340/nonce", _bytes_from_int(t) + pub + msg)
    k = _int_from_bytes(rand) % _N
    if k == 0:
        raise RuntimeError("nonce is zero (retry with fresh aux_rand)")
    r_point = _point_mul(k)
    r = _xonly_bytes(r_point)
    if not _has_even_y(r_point):
        k = _N - k
    e = _int_from_bytes(_tagged_hash("BIP0340/challenge", r + pub + msg)) % _N
    sig = r + _bytes_from_int((k + e * d) % _N)
    return sig


def schnorr_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP340 verification. Returns False instead of raising on bad input."""
    if len(pubkey) != 32 or len(msg) != 32 or len(sig) != 64:
        return False
    point = _lift_x(_int_from_bytes(pubkey))
    if point is None:
        return False
    r = _int_from_bytes(sig[0:32])
    s = _int_from_bytes(sig[32:64])
    if r >= _P or s >= _N:
        return False
    e = _int_from_bytes(_tagged_hash("BIP0340/challenge", sig[0:32] + pubkey + msg)) % _N
    r_point = _point_add(_point_mul(s), _point_mul(_N - e, point))
    if r_point is None:
        return False
    if not _has_even_y(r_point):
        return False
    return r_point[0] == r


def compressed_pubkey(secret: bytes) -> bytes:
    """33-byte compressed public key for a 32-byte secret (test fixtures).

    Validates like `pubkey_from_secret`: premise check 2026-12-15
    found this helper accepted a short secret and aliased an
    out-of-range one (`n + 1` derived the same key as `1`), and
    crashed with a bare TypeError on zero instead of refusing.
    """
    if len(secret) != 32:
        raise ValueError("secret key must be 32 bytes")
    d = _int_from_bytes(secret)
    if not 1 <= d <= _N - 1:
        raise ValueError("secret key out of range")
    point = _point_mul(d)
    prefix = b"\x02" if point[1] % 2 == 0 else b"\x03"
    return prefix + _bytes_from_int(point[0])


def _effective_secret(secret: bytes) -> int:
    """BIP340 effective secret: negated when the public key has odd y,
    so it matches the even-y lift of the x-only key. Same adjustment
    as `satd-vault::oracle::effective_secret`."""
    if len(secret) != 32:
        raise ValueError("secret key must be 32 bytes")
    d = _int_from_bytes(secret)
    if not 1 <= d <= _N - 1:
        raise ValueError("secret key out of range")
    if not _has_even_y(_point_mul(d)):
        d = _N - d
    return d


def schnorr_sign_with_nonce(secret: bytes, nonce_secret: bytes,
                            msg: bytes) -> bytes:
    """BIP340 signing with a pre-announced nonce (DLC attestation).

    The DLC construction (spec section 4.2) announces the nonce point
    R = k*G before the vault is funded, so the attestation signature
    must use exactly that k — a fresh random nonce, as in
    `schnorr_sign`, would adapt no CET. Returns R_x || s with
    s = k' + e*d' (parity-adjusted), so s*G = R + e*P = T(m), the
    outcome adaptor point. Mirrors `satd-vault::oracle::attest`.

    WARNING: signing two different messages with the same nonce
    secret leaks `secret` (two equations, two unknowns). The caller
    must announce a fresh nonce per vault event and attest at most
    one outcome with it; `attest.py` enforces that with its event
    state file.
    """
    if len(msg) != 32:
        raise ValueError("message must be 32 bytes")
    d = _effective_secret(secret)
    k = _effective_secret(nonce_secret)
    pub = pubkey_from_secret(secret)
    r = pubkey_from_secret(nonce_secret)
    # Premise check 2026-12-15: the oracle layer above refuses
    # R == P and the Rust `attest` refuses it in the primitive,
    # but this function still signed under it for a direct
    # caller. With R == P the published scalar is s = d'*(1+e),
    # so anyone recovers the oracle secret as s/(1+e). Comparing
    # x-only points also catches the negated secret n-d. A zero
    # challenge is refused for the same parity reason: the Rust
    # `challenge` rejects it as a degenerate scalar, while here
    # it published s = k, the nonce secret itself.
    if r == pub:
        raise ValueError(
            "event nonce point equals the oracle key; attesting "
            "under it would leak the oracle secret")
    e = _int_from_bytes(_tagged_hash("BIP0340/challenge", r + pub + msg)) % _N
    if e == 0:
        raise RuntimeError("challenge is zero (degenerate nonce)")
    s = (k + e * d) % _N
    if s == 0:
        raise RuntimeError("attestation scalar is zero (degenerate nonce)")
    return r + _bytes_from_int(s)


def adaptor_point(oracle_pubkey: bytes, nonce_xonly: bytes,
                  msg: bytes) -> bytes:
    """Outcome adaptor point T(m) = R + e(m)*P, compressed (33 bytes).

    R and P are the even-y lifts of the announced x-only nonce and
    the oracle x-only key; e(m) is the BIP340 challenge over
    R_x || P_x || m. Mirrors
    `satd-vault::oracle::OracleAnnouncement::adaptor_point`. CETs for
    this outcome are adaptor-signed under this point; only the
    attestation scalar s (with s*G = T(m)) adapts them.
    """
    if len(oracle_pubkey) != 32 or len(nonce_xonly) != 32 or len(msg) != 32:
        raise ValueError("pubkey, nonce and message must be 32 bytes each")
    # Degenerate announcements yield no adaptor point, matching
    # the Rust `OracleAnnouncement::adaptor_point`: R == P would
    # let the attestation scalar leak the oracle secret (see
    # `schnorr_sign_with_nonce`), so no CET is pre-signed under it.
    if nonce_xonly == oracle_pubkey:
        raise ValueError(
            "announced nonce point equals the oracle key; "
            "attesting under it would leak the oracle secret")
    r_point = _lift_x(_int_from_bytes(nonce_xonly))
    p_point = _lift_x(_int_from_bytes(oracle_pubkey))
    if r_point is None:
        raise ValueError("announced nonce is not a curve point")
    if p_point is None:
        raise ValueError("oracle pubkey is not a curve point")
    e = _int_from_bytes(
        _tagged_hash("BIP0340/challenge", nonce_xonly + oracle_pubkey + msg)
    ) % _N
    if e == 0:
        # T would collapse to R itself, whose discrete log the
        # attestation would publish as s = k; the Rust challenge
        # refuses a zero scalar the same way.
        raise ValueError("adaptor challenge is zero (degenerate nonce)")
    t_point = _point_add(r_point, _point_mul(e, p_point))
    if t_point is None:
        raise ValueError("adaptor point is the point at infinity")
    prefix = b"\x02" if t_point[1] % 2 == 0 else b"\x03"
    return prefix + _bytes_from_int(t_point[0])


def scalar_point_compressed(scalar: bytes) -> bytes:
    """Compressed point scalar*G for a 32-byte scalar.

    Used to check that an attestation scalar s really is the
    discrete log of the outcome adaptor point: s*G == T(m).
    """
    if len(scalar) != 32:
        raise ValueError("scalar must be 32 bytes")
    value = _int_from_bytes(scalar)
    if not 1 <= value <= _N - 1:
        raise ValueError("scalar out of range")
    point = _point_mul(value)
    prefix = b"\x02" if point[1] % 2 == 0 else b"\x03"
    return prefix + _bytes_from_int(point[0])

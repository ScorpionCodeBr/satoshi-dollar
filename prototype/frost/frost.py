"""FROST-style threshold Schnorr prototype for Satoshi Dollar (SATD).

Phase 2 threshold oracle (``DLC_ORACLE_SPEC.md`` section 5.1): the
three threshold tiers -- normal 5-of-7, stress 6-of-7, fallback
4-of-7 -- each need their own FROST group key so that the tier of an
attestation is proven by which group key verifies its signature
(``prototype/keeper/threshold_policy.py`` judges that policy; this
module is the missing signing math). This is a pure-Python,
standard-library-only prototype of standard FROST (two-round,
binding-factor Schnorr threshold signing) adapted to BIP340 x-only
keys, so an aggregate signature is an ordinary 64-byte BIP340
signature verifiable by ``prototype/satd-oracle/bip340.py`` under the
tier group key -- and its scalar adapts a CET exactly like the
Phase 1 single-oracle attestation (spec section 4.2/5.3).

TRUSTED DEALER -- NOT PRODUCTION KEY GENERATION. Shares here come
from Feldman verifiable secret sharing run by a dealer who knows the
group secret. Spec section 5.1 requires a separate distributed key
generation (DKG) per tier, in which no party ever holds the group
secret, plus an audited FROST implementation (RFC 9591 ciphersuite).
``dkg.py`` in this directory prototypes that DKG (in-process message
exchange, no transport) and produces shares for this signing path.
This module proves the threshold math and BIP340 compatibility
locally; it must never generate keys that protect value. Likewise
there is no network transport or coordinator protocol here: one
process plays every role, which is also why a public-data session
cache below is a memoization detail, not a trust shortcut between
machines.

Nonce freshness is load-bearing, as in Phase 1: a signer's
hiding+binding nonce pair is consumed by one signing session and
refuses a second use, because two partial signatures under one nonce
pair leak the signer's share. A fresh pair is required per message
-- in particular per outcome step and separately for price-evidence
signing (spec section 5.1 note).

Test design only. No mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import secrets
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

# One curve implementation: reuse the Phase 1 BIP340 module. Its
# directory name (satd-oracle) is not importable as a package, so it
# goes on sys.path the same way the keeper/cli tests import siblings.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "satd-oracle"))

import bip340  # noqa: E402

__all__ = [
    "FrostError",
    "InvalidPartialError",
    "Share",
    "GroupPublic",
    "DealerSetup",
    "NonceCommitment",
    "PartialSignature",
    "Signer",
    "dealer_setup",
    "verify_share",
    "verify_partial",
    "derive_session",
    "aggregate",
    "threshold_sign",
    "generate_tier_setups",
    "tier_group_pubkeys",
    "TIER_THRESHOLDS",
    "ORACLE_COUNT",
]

#: Threshold per tier (spec section 5.1); mirrors
#: ``keeper/threshold_policy.py``. Each tier is its own group key.
TIER_THRESHOLDS = {"normal": 5, "stress": 6, "fallback": 4}

#: Oracle set size: every tier is t-of-7 (spec section 5.1).
ORACLE_COUNT = 7

_N = bip340._N
_P = bip340._P

_BINDING_TAG = "SATD-FROST/binding-v1"


class FrostError(ValueError):
    """A FROST prototype rule was violated; nothing was signed."""


class InvalidPartialError(FrostError):
    """Identifiable abort: a partial signature failed verification.

    ``signer_id`` names the signer whose partial is invalid, so the
    coordinator can exclude that signer instead of guessing.
    """

    def __init__(self, signer_id: int, detail: str = "") -> None:
        self.signer_id = signer_id
        message = f"invalid partial signature from signer {signer_id}"
        if detail:
            message += f": {detail}"
        super().__init__(message)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _encode_point(point) -> bytes:
    prefix = b"\x02" if point[1] % 2 == 0 else b"\x03"
    return prefix + bip340._bytes_from_int(point[0])


def _decode_point(encoded: bytes, what: str):
    """Decode a compressed point, refusing anything malformed.

    The point at infinity has no compressed encoding, so it is
    refused by construction; off-curve x-coordinates and wrong
    parity prefixes are refused explicitly.
    """
    if not isinstance(encoded, bytes) or len(encoded) != 33:
        raise FrostError(f"{what} must be a 33-byte compressed point")
    if encoded[0] not in (0x02, 0x03):
        raise FrostError(f"{what} has an invalid compressed-point prefix")
    x = bip340._int_from_bytes(encoded[1:])
    if x >= _P:
        raise FrostError(f"{what} x-coordinate is out of field range")
    point = bip340._lift_x(x)  # even-y lift, or None if not on curve
    if point is None:
        raise FrostError(f"{what} is not a secp256k1 curve point")
    if (point[1] % 2 == 1) != (encoded[0] == 0x03):
        point = (point[0], _P - point[1])
    return point


def _negate(point):
    return None if point is None else (point[0], (-point[1]) % _P)


@lru_cache(maxsize=1024)
def _public_mul(scalar: int, point) -> object:
    """Scalar multiplication of public data, memoized.

    Only ever called with public scalars and points (binding factors,
    challenges, nonce/verification commitments): every signer and the
    aggregator recompute the same session values in this
    single-process prototype, and the affine arithmetic in
    ``bip340.py`` is slow enough that recomputing them per signer
    would dominate the test suite. Secret scalars (shares, nonces,
    dealer coefficients) never enter this cache.
    """
    return bip340._point_mul(scalar, point)


def _nonce_point_key(encoded: bytes) -> bytes:
    """Reuse key of a validated compressed nonce point: its x.

    A negated point (same x, flipped parity) is the same nonce
    scalar with a known sign, and known-relation nonce reuse across
    sessions is share-leak material, so no reuse check may compare
    whole encoded points.  Call only after ``_decode_point`` has
    refused malformed encodings; per x there are exactly two curve
    points, so the x key leaves no third encoding to slip past.
    """
    return encoded[1:]


def _nonce_scalar_key(value: int) -> int:
    """Reuse key of a secret nonce scalar in [1, n-1]: min(k, n-k).

    ``k`` and ``n - k`` are the two scalars whose points share one
    x-coordinate, so this is the secret-side form of
    ``_nonce_point_key``: exact-value comparison would let a negated
    scalar through every distinctness check.
    """
    return min(value, _N - value)


def _random_scalar() -> int:
    return secrets.randbelow(_N - 1) + 1


def _check_scalar(value: object, what: str) -> int:
    if not _is_int(value) or not 1 <= value <= _N - 1:
        raise FrostError(f"{what} must be an integer in [1, n-1]")
    return value


@dataclass(frozen=True)
class Share:
    """One signer's secret share s_i = f(i). Secret: never publish."""

    signer_id: int
    value: int


@dataclass(frozen=True)
class GroupPublic:
    """Public parameters of one threshold group (one tier key).

    ``commitments`` are the Feldman coefficient commitments
    C_j = a_j*G (compressed); ``verification_shares`` maps each signer
    id to Y_i = s_i*G (compressed). ``group_pubkey`` is the 32-byte
    BIP340 x-only group key, i.e. the x-coordinate of C_0, whose
    y-coordinate is even by construction (see ``dealer_setup``).
    """

    threshold: int
    participant_ids: tuple
    group_pubkey: bytes
    commitments: tuple
    verification_shares: tuple  # tuple[tuple[int, bytes], ...], sorted

    def __post_init__(self) -> None:
        ids = self.participant_ids
        if (
            not _is_int(self.threshold)
            or not ids
            or not 1 <= self.threshold <= len(ids)
        ):
            raise FrostError("threshold must be in [1, number of participants]")
        if (
            tuple(sorted(ids)) != tuple(ids)
            or len(set(ids)) != len(ids)
            or any(not _is_int(i) or not 1 <= i < _N for i in ids)
        ):
            raise FrostError(
                "participant ids must be distinct sorted integers in [1, n-1]"
            )
        if len(self.commitments) != self.threshold:
            raise FrostError("need exactly threshold coefficient commitments")
        decoded = [
            _decode_point(c, f"coefficient commitment {j}")
            for j, c in enumerate(self.commitments)
        ]
        if not isinstance(self.group_pubkey, bytes) or len(self.group_pubkey) != 32:
            raise FrostError("group pubkey must be 32 bytes (BIP340 x-only)")
        if bip340._xonly_bytes(decoded[0]) != self.group_pubkey:
            raise FrostError("group pubkey does not match commitment C_0")
        if decoded[0][1] % 2 != 0:
            raise FrostError("group key point must have even y (BIP340)")
        if tuple(i for i, _ in self.verification_shares) != tuple(ids):
            raise FrostError("verification shares must cover exactly the participants")
        for signer_id, encoded in self.verification_shares:
            _decode_point(encoded, f"verification share of signer {signer_id}")

    def verification_share(self, signer_id: int) -> bytes:
        for known_id, encoded in self.verification_shares:
            if known_id == signer_id:
                return encoded
        raise FrostError(f"unknown signer id {signer_id!r}")


@dataclass(frozen=True)
class DealerSetup:
    """Output of the trusted dealer: public parameters plus shares.

    Holding this object means holding every share (and, during
    generation, the group secret). Production replaces it with a DKG
    in which each signer only ever sees its own share.
    """

    public: GroupPublic
    shares: tuple  # tuple[Share, ...], sorted by signer id

    @property
    def threshold(self) -> int:
        return self.public.threshold

    @property
    def group_pubkey(self) -> bytes:
        return self.public.group_pubkey

    def share(self, signer_id: int) -> Share:
        for share in self.shares:
            if share.signer_id == signer_id:
                return share
        raise FrostError(f"unknown signer id {signer_id!r}")

    def signer(self, signer_id: int, nonce_pair=None) -> "Signer":
        return Signer(self.public, self.share(signer_id), nonce_pair=nonce_pair)


def dealer_setup(
    threshold: int,
    participant_count: int = ORACLE_COUNT,
    *,
    coefficients=None,
) -> DealerSetup:
    """Trusted-dealer Feldman VSS setup for a t-of-n group.

    The dealer picks a degree-(t-1) polynomial f over Z_n with
    f(0) = group secret, publishes commitments C_j = a_j*G, and hands
    signer i the share s_i = f(i) (ids 1..n, never 0: f(0) is the
    secret). If the group point f(0)*G has odd y, every coefficient
    is negated so the group point is the even-y BIP340 lift of its
    x-only key; shares and commitments follow the negated polynomial.

    ``coefficients`` injects the polynomial for deterministic tests;
    by default coefficients come from ``secrets``. Either way the
    dealer knows the group secret -- see the module docstring.
    """
    if not _is_int(threshold) or not _is_int(participant_count):
        raise FrostError("threshold and participant_count must be integers")
    if not 1 <= threshold <= participant_count:
        raise FrostError("need 1 <= threshold <= participant_count")
    if coefficients is None:
        coefficients = [_random_scalar() for _ in range(threshold)]
    else:
        coefficients = list(coefficients)
        if len(coefficients) != threshold:
            raise FrostError("coefficients must number exactly threshold")
        # A zero coefficient has no commitment point (infinity); the
        # group secret (a_0) being zero would be no secret at all.
        coefficients = [
            _check_scalar(a, f"coefficient a_{j}")
            for j, a in enumerate(coefficients)
        ]
    if bip340._point_mul(coefficients[0])[1] % 2 != 0:
        coefficients = [(-a) % _N for a in coefficients]
    commitments = tuple(
        _encode_point(bip340._point_mul(a)) for a in coefficients
    )
    shares = []
    verification_shares = []
    for signer_id in range(1, participant_count + 1):
        value = 0
        for a in reversed(coefficients):
            value = (value * signer_id + a) % _N
        if value == 0:
            raise FrostError(
                f"degenerate polynomial: share of signer {signer_id} is zero"
            )
        shares.append(Share(signer_id, value))
        verification_shares.append(
            (signer_id, _encode_point(bip340._point_mul(value)))
        )
    public = GroupPublic(
        threshold=threshold,
        participant_ids=tuple(range(1, participant_count + 1)),
        group_pubkey=commitments[0][1:],
        commitments=commitments,
        verification_shares=tuple(verification_shares),
    )
    return DealerSetup(public=public, shares=tuple(shares))


def verify_share(share: Share, commitments) -> bool:
    """Feldman check: s_i*G == sum_j i^j * C_j. False on any mismatch."""
    if not isinstance(share, Share):
        return False
    if not _is_int(share.signer_id) or not 1 <= share.signer_id < _N:
        return False
    if not _is_int(share.value) or not 1 <= share.value <= _N - 1:
        return False
    try:
        points = [
            _decode_point(c, f"coefficient commitment {j}")
            for j, c in enumerate(commitments)
        ]
    except FrostError:
        return False
    if not points:
        return False
    expected = None
    power = 1
    for point in points:
        expected = bip340._point_add(
            expected, bip340._point_mul(power, point)
        )
        power = power * share.signer_id % _N
    return expected is not None and bip340._point_mul(share.value) == expected


@dataclass(frozen=True)
class NonceCommitment:
    """Round 1 output: hiding/binding nonce commitments D_i, E_i."""

    signer_id: int
    hiding: bytes  # compressed D_i = d_i*G
    binding: bytes  # compressed E_i = e_i*G


@dataclass(frozen=True)
class PartialSignature:
    """Round 2 output: partial scalar z_i for one signing session."""

    signer_id: int
    value: int


def _check_message(msg: bytes) -> bytes:
    # The attestation layer signs SHA-256 hashes (spec section 5.3);
    # anything else is a caller bug, refused rather than hashed here.
    if not isinstance(msg, bytes) or len(msg) != 32:
        raise FrostError("message must be exactly 32 bytes (a SHA-256 hash)")
    return msg


def _canonical_commitments(public: GroupPublic, commitments) -> tuple:
    """Validate a round-1 commitment list; return it sorted by id."""
    commitments = tuple(commitments)
    if len(commitments) < public.threshold:
        raise FrostError(
            f"need at least {public.threshold} signers, got {len(commitments)}"
        )
    ids = []
    for commitment in commitments:
        if not isinstance(commitment, NonceCommitment):
            raise FrostError("commitments must be NonceCommitment values")
        if commitment.signer_id not in public.participant_ids:
            raise FrostError(f"unknown signer id {commitment.signer_id!r}")
        ids.append(commitment.signer_id)
        _decode_point(
            commitment.hiding, f"hiding commitment of signer {commitment.signer_id}"
        )
        _decode_point(
            commitment.binding,
            f"binding commitment of signer {commitment.signer_id}",
        )
    if len(set(ids)) != len(ids):
        raise FrostError("duplicate signer id in commitment list")
    return tuple(sorted(commitments, key=lambda c: c.signer_id))


def _binding_factor(
    public: GroupPublic, msg: bytes, commitments: tuple, signer_id: int
) -> int:
    """rho_i: binds signer i's binding nonce to this exact session.

    Hash-to-scalar under a domain-separation tag over the group key,
    the message, the canonical (sorted) commitment list, and the
    signer id. Because rho_i depends on the message, the group nonce
    R differs per message -- the per-outcome session requirement
    recorded in spec section 5.1.
    """
    canonical = len(commitments).to_bytes(4, "big") + b"".join(
        c.signer_id.to_bytes(4, "big") + c.hiding + c.binding
        for c in commitments
    )
    payload = (
        public.group_pubkey
        + msg
        + canonical
        + signer_id.to_bytes(4, "big")
    )
    rho = bip340._int_from_bytes(bip340._tagged_hash(_BINDING_TAG, payload)) % _N
    if rho == 0:
        raise FrostError("binding factor is zero (degenerate session)")
    return rho


def _lagrange_coefficient(signer_id: int, signer_ids: tuple) -> int:
    """lambda_i for the signer set S, interpolating at x = 0."""
    numerator = 1
    denominator = 1
    for other in signer_ids:
        if other == signer_id:
            continue
        numerator = numerator * (-other) % _N
        denominator = denominator * (signer_id - other) % _N
    return numerator * pow(denominator, -1, _N) % _N


@dataclass(frozen=True)
class _Session:
    commitments: tuple  # canonical, sorted by signer id
    binding_factors: tuple  # tuple[tuple[int, int], ...]
    group_nonce_x: bytes  # R_x of the aggregate signature
    flip: int  # +1, or -1 when R has odd y (BIP340 even-y R)
    challenge: int  # BIP340 challenge c
    lagrange: tuple  # tuple[tuple[int, int], ...]

    def binding_factor(self, signer_id: int) -> int:
        return dict(self.binding_factors)[signer_id]

    def lagrange_coefficient(self, signer_id: int) -> int:
        return dict(self.lagrange)[signer_id]


@lru_cache(maxsize=256)
def _session_context(
    public: GroupPublic, msg: bytes, commitments: tuple
) -> _Session:
    """Derive rho_i, R, flip, c, lambda_i from public session data.

    Memoized on public inputs only (see ``_public_mul``); validation
    of the commitment list happens in ``_canonical_commitments``
    before this is called, on every call.
    """
    signer_ids = tuple(c.signer_id for c in commitments)
    binding_factors = tuple(
        (c.signer_id, _binding_factor(public, msg, commitments, c.signer_id))
        for c in commitments
    )
    group_nonce = None
    for commitment, (_, rho) in zip(commitments, binding_factors, strict=True):
        hiding = _decode_point(commitment.hiding, "hiding commitment")
        binding = _decode_point(commitment.binding, "binding commitment")
        group_nonce = bip340._point_add(
            group_nonce,
            bip340._point_add(hiding, _public_mul(rho, binding)),
        )
    if group_nonce is None:
        raise FrostError("group nonce is the point at infinity (degenerate session)")
    flip = 1 if group_nonce[1] % 2 == 0 else -1
    group_nonce_x = bip340._xonly_bytes(group_nonce)
    challenge = (
        bip340._int_from_bytes(
            bip340._tagged_hash(
                "BIP0340/challenge", group_nonce_x + public.group_pubkey + msg
            )
        )
        % _N
    )
    if challenge == 0:
        raise FrostError("challenge is zero (degenerate session)")
    lagrange = tuple(
        (signer_id, _lagrange_coefficient(signer_id, signer_ids))
        for signer_id in signer_ids
    )
    return _Session(
        commitments=commitments,
        binding_factors=binding_factors,
        group_nonce_x=group_nonce_x,
        flip=flip,
        challenge=challenge,
        lagrange=lagrange,
    )


class Signer:
    """One signer's single signing session (one nonce pair, one use).

    Round 1: ``commitment()`` publishes D_i, E_i. Round 2:
    ``sign(msg, commitments)`` consumes the nonce pair and returns
    the partial signature; any second use is refused. A signer that
    must sign again -- another outcome step, price evidence, another
    tier -- is a new ``Signer`` with a fresh nonce pair.
    """

    def __init__(self, public: GroupPublic, share: Share, nonce_pair=None):
        if share.signer_id not in public.participant_ids:
            raise FrostError(f"unknown signer id {share.signer_id!r}")
        if not verify_share(share, public.commitments):
            raise FrostError(
                f"share of signer {share.signer_id} fails Feldman verification"
            )
        if nonce_pair is None:
            nonce_pair = (_random_scalar(), _random_scalar())
        try:
            hiding_nonce, binding_nonce = nonce_pair
        except (TypeError, ValueError) as exc:
            raise FrostError("nonce_pair must be a (hiding, binding) pair") from exc
        self._public = public
        self._share = share
        self._hiding_nonce = _check_scalar(hiding_nonce, "hiding nonce")
        self._binding_nonce = _check_scalar(binding_nonce, "binding nonce")
        self._commitment = None
        self._consumed = False

    @property
    def signer_id(self) -> int:
        return self._share.signer_id

    def commitment(self) -> NonceCommitment:
        if self._consumed:
            raise FrostError(
                f"signer {self.signer_id} nonce pair already consumed; "
                "a fresh session is required"
            )
        if self._commitment is None:
            self._commitment = NonceCommitment(
                signer_id=self.signer_id,
                hiding=_encode_point(bip340._point_mul(self._hiding_nonce)),
                binding=_encode_point(bip340._point_mul(self._binding_nonce)),
            )
        return self._commitment

    def sign(self, msg: bytes, commitments) -> PartialSignature:
        if self._consumed:
            raise FrostError(
                f"signer {self.signer_id} nonce pair already consumed; "
                "signing twice under one nonce pair leaks the share"
            )
        if self._commitment is None:
            raise FrostError(
                "round 1 first: publish commitment() before signing"
            )
        msg = _check_message(msg)
        canonical = _canonical_commitments(self._public, commitments)
        own = [c for c in canonical if c.signer_id == self.signer_id]
        if not own:
            raise FrostError(
                f"signer {self.signer_id} is not in the commitment list"
            )
        if own[0] != self._commitment:
            raise FrostError(
                f"commitment list does not carry signer {self.signer_id}'s "
                "published nonce commitment"
            )
        session = _session_context(self._public, msg, canonical)
        # Burn the nonce pair before releasing the partial: from here
        # the session can never sign again, whatever happens next.
        hiding_nonce, binding_nonce = self._hiding_nonce, self._binding_nonce
        self._hiding_nonce = self._binding_nonce = None
        self._consumed = True
        rho = session.binding_factor(self.signer_id)
        lam = session.lagrange_coefficient(self.signer_id)
        value = (
            session.flip * (hiding_nonce + rho * binding_nonce)
            + session.challenge * lam * self._share.value
        ) % _N
        return PartialSignature(signer_id=self.signer_id, value=value)


def verify_partial(
    public: GroupPublic,
    msg: bytes,
    commitments,
    partial: PartialSignature,
) -> bool:
    """Check z_i*G == flip*(D_i + rho_i*E_i) + c*lambda_i*Y_i.

    Returns False for a well-formed session with a bad partial;
    raises ``FrostError`` for a malformed session (bad message,
    commitment list, or partial shape), like the signing API.
    """
    msg = _check_message(msg)
    canonical = _canonical_commitments(public, commitments)
    if not isinstance(partial, PartialSignature):
        raise FrostError("partial must be a PartialSignature value")
    if partial.signer_id not in [c.signer_id for c in canonical]:
        raise FrostError(f"partial from signer {partial.signer_id!r} not in session")
    if not _is_int(partial.value) or not 0 <= partial.value < _N:
        raise FrostError("partial value must be an integer in [0, n-1]")
    session = _session_context(public, msg, canonical)
    commitment = next(c for c in canonical if c.signer_id == partial.signer_id)
    hiding = _decode_point(commitment.hiding, "hiding commitment")
    binding = _decode_point(commitment.binding, "binding commitment")
    rho = session.binding_factor(partial.signer_id)
    nonce_point = bip340._point_add(hiding, _public_mul(rho, binding))
    if session.flip < 0:
        nonce_point = _negate(nonce_point)
    verification = _decode_point(
        public.verification_share(partial.signer_id), "verification share"
    )
    share_term = _public_mul(
        session.challenge * session.lagrange_coefficient(partial.signer_id) % _N,
        verification,
    )
    expected = bip340._point_add(nonce_point, share_term)
    # The partial value is public wire data, so its multiplication
    # may share the public memo: aggregation re-verifies every
    # partial (identifiable abort) and used to pay z_i*G again for
    # each -- about 0.6 CPU seconds of the coordinator's deadline
    # tail at seven signers, measured 2026-12-18.  Same deterministic
    # point, never a remembered verdict: the comparison above is
    # still made in full on every call, and a different value is a
    # different memo key.
    return _public_mul(partial.value, bip340._G) == expected


def derive_session(public: GroupPublic, msg: bytes, commitments) -> None:
    """Derive (and memoise) a session's public context, or refuse it.

    Binding factors, the group nonce, the challenge and the Lagrange
    coefficients depend only on the commitment list, so a coordinator
    can pay that CPU when the commitments complete -- a phase with
    slack -- instead of inside the first partial's handler, where it
    measured 0.51-0.58 CPU seconds of the partials' deadline tail at
    seven signers (2026-12-18).  A degenerate list (group nonce at
    infinity, zero challenge) raises ``FrostError`` here, before any
    round-2 request exists, rather than naming whichever signer
    happened to send the first partial.  Returns nothing: this is
    placement of work, not a verdict anyone may cite -- every later
    verification re-validates the list and reads the same memoised
    public derivation.
    """
    msg = _check_message(msg)
    _session_context(public, msg, _canonical_commitments(public, commitments))


def aggregate(
    public: GroupPublic, msg: bytes, commitments, partials
) -> bytes:
    """Aggregate partials into a 64-byte BIP340 signature.

    Every partial is verified first (identifiable abort: the first
    invalid partial raises ``InvalidPartialError`` naming its
    signer). The partial set must match the commitment set exactly.
    The result is checked with ``bip340.schnorr_verify`` under the
    group key before it is released.
    """
    msg = _check_message(msg)
    canonical = _canonical_commitments(public, commitments)
    partials = tuple(partials)
    for partial in partials:
        if not isinstance(partial, PartialSignature):
            raise FrostError("partials must be PartialSignature values")
    partial_ids = [p.signer_id for p in partials]
    if len(set(partial_ids)) != len(partial_ids):
        raise FrostError("duplicate signer id in partial list")
    if set(partial_ids) != {c.signer_id for c in canonical}:
        raise FrostError("partial set must match the commitment set exactly")
    for partial in sorted(partials, key=lambda p: p.signer_id):
        if not verify_partial(public, msg, canonical, partial):
            raise InvalidPartialError(partial.signer_id)
    session = _session_context(public, msg, canonical)
    total = sum(p.value for p in partials) % _N
    signature = session.group_nonce_x + bip340._bytes_from_int(total)
    if not bip340.schnorr_verify(public.group_pubkey, msg, signature):
        raise FrostError("aggregate signature failed BIP340 verification")
    return signature


def threshold_sign(
    setup: DealerSetup, signer_ids, msg: bytes, *, nonce_pairs=None
) -> bytes:
    """Run both rounds in-process for ``signer_ids``; return the signature.

    Convenience wrapper over ``Signer``/``aggregate`` for tests and
    local proofs. ``nonce_pairs`` optionally injects deterministic
    (hiding, binding) pairs keyed by signer id.
    """
    msg = _check_message(msg)
    signer_ids = tuple(signer_ids)
    if len(set(signer_ids)) != len(signer_ids):
        raise FrostError("duplicate signer id")
    if len(signer_ids) < setup.threshold:
        raise FrostError(
            f"need at least {setup.threshold} signers, got {len(signer_ids)}"
        )
    nonce_pairs = nonce_pairs or {}
    signers = [
        setup.signer(signer_id, nonce_pair=nonce_pairs.get(signer_id))
        for signer_id in signer_ids
    ]
    commitments = [signer.commitment() for signer in signers]
    partials = [signer.sign(msg, commitments) for signer in signers]
    return aggregate(setup.public, msg, commitments, partials)


def generate_tier_setups(coefficients_by_tier=None) -> dict:
    """The three tier setups (spec section 5.1), each independent.

    Normal 5-of-7, stress 6-of-7, fallback 4-of-7 -- separate dealer
    setups here, separate DKGs in production, so each tier has its
    own group key and a signature under one tier key never verifies
    under another. ``coefficients_by_tier`` injects deterministic
    polynomials per tier for tests.
    """
    coefficients_by_tier = coefficients_by_tier or {}
    unknown = set(coefficients_by_tier) - set(TIER_THRESHOLDS)
    if unknown:
        raise FrostError(f"unknown tier(s) {sorted(unknown)}")
    setups = {
        tier: dealer_setup(
            threshold,
            ORACLE_COUNT,
            coefficients=coefficients_by_tier.get(tier),
        )
        for tier, threshold in TIER_THRESHOLDS.items()
    }
    # Tier separation is the whole point of three keys (spec section
    # 5.1): two tiers sharing a group key -- e.g. injected polynomials
    # with the same constant term -- would make the tiers
    # indistinguishable to a verifier. Refuse, never silently merge.
    if len({setup.group_pubkey for setup in setups.values()}) != len(setups):
        raise FrostError("tier setups must have distinct group pubkeys")
    return setups


def tier_group_pubkeys(setups: dict) -> dict:
    """Map tier name -> 32-byte BIP340 x-only group pubkey."""
    return {tier: setups[tier].group_pubkey for tier in TIER_THRESHOLDS}

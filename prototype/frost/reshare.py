"""Proactive resharing of FROST shares for Satoshi Dollar (SATD).

Post-v1.0 hardening slice. The Phase 2 threshold oracle
(``DLC_ORACLE_SPEC.md`` section 5.1) holds one FROST group key per
tier; over a long-lived deployment the shares behind a tier key
should be refreshed periodically (proactive secret sharing) so that
an adversary who compromises fewer than ``threshold`` signers in one
epoch and a different fewer-than-``threshold`` set in the next epoch
cannot combine old and new shares into the group secret. Resharing
keeps the same participants, the same threshold, and the same group
key -- only the shares (and therefore the Feldman commitments and
verification shares) change. It is not a membership change and not a
replacement for a fresh DKG after a suspected threshold compromise:
if ``threshold`` or more shares of one epoch may have leaked, the
group secret itself must be assumed gone and only a new key helps.

Protocol (in-process core; ``reshare_transport.py`` wires it over
the authenticated channels):

1. Each contributing dealer ``d`` picks a delta polynomial
   ``g_d(x) = sum_{j=1}^{t-1} b_{d,j} x^j``. The constant term is
   structurally zero -- a contribution carries commitments only for
   ``j >= 1``, so there is no encoding in which a dealer could shift
   the group secret. Dealer publishes Feldman commitments
   ``B_{d,j} = b_{d,j} * G`` and sends subshare ``g_d(i)`` to each
   participant ``i`` (including itself). Subshares are secret and, on
   a real transport, must travel only over the authenticated
   confidential channels of ``auth_transport.py``; this module models
   the message exchange in one process, like ``dkg.py``.
2. Each recipient verifies its subshare against the dealer's delta
   commitments: ``g_d(i) * G == sum_{j>=1} i^j * B_{d,j}``. A dealer
   whose subshare fails is disqualified by complaint (below) and its
   delta is excluded entirely.
3. The qualified set is the contributors minus the disqualified. It
   must number at least ``threshold`` -- with fewer, the refresh is
   too weak to be worth the epoch change and the session aborts,
   keeping the old sharing. (This mirrors the DKG qualified-set
   rule; a single honest dealer's delta already refreshes the
   sharing, but requiring ``threshold`` contributors bounds how much
   of the new sharing one coalition can predict.)
4. Participant ``i`` derives ``s'_i = s_i + sum_{qualified d} g_d(i)``.
   The new public parameters are derivable by anyone from public
   data: ``C'_0 = C_0`` (same group key), ``C'_j = C_j + sum_d
   B_{d,j}`` for ``j >= 1``, and each verification share
   ``Y'_i = Y_i + sum_d sum_{j>=1} i^j * B_{d,j}``.

Complaints reveal subshares, and reveals are capped. A complaint
carries the revealed subshare as evidence; anyone can check it
against the dealer's commitments, so a false complaint is provably
false and the dealer stays qualified. But ``t - 1`` revealed
subshares of one dealer plus the known zero constant term are ``t``
points of ``g_d``, which reconstructs that dealer's whole delta --
bridging old and new shares for a mobile adversary. The session
therefore aborts (fail-closed, old sharing kept) before accepting a
complaint that would bring one dealer's revealed count to ``t - 1``.
For ``t = 2`` that means any complaint aborts the session: one
revealed subshare of a linear delta determines it. That is the
honest price of evidence-carrying complaints at small thresholds.

Contributions are bound to a session id hashing the old public
parameters and a caller-supplied epoch number, so a contribution
replayed from another epoch, tier, or group is refused. The epoch
must increase between sessions; this module cannot see other
sessions, so monotonicity across sessions is the operator's duty
(recorded in ``OPERATIONS.md`` terms: never reuse an epoch).

Honest limits: old-share deletion cannot be proven -- a participant
who secretly keeps its old share keeps whatever it could do with it,
which is why resharing only helps against adversaries bounded per
epoch. Persistence and epoch scheduling live outside this module.
Test design only. No mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

import frost  # noqa: E402  (puts satd-oracle on sys.path)
import bip340  # noqa: E402
from frost import FrostError, GroupPublic, Share

__all__ = [
    "ReshareAbortError",
    "ReshareContribution",
    "ReshareSession",
    "make_contribution",
    "reshare_session_id",
    "verify_subshare",
]

_N = bip340._N
_SESSION_TAG = "SATD-FROST/reshare-session-v1"


class ReshareAbortError(FrostError):
    """The resharing session aborted; the old sharing stays in force."""


def _check_epoch(epoch) -> int:
    if not frost._is_int(epoch) or epoch < 1:
        raise FrostError("epoch must be a positive integer")
    return epoch


def _check_public(public) -> GroupPublic:
    if not isinstance(public, GroupPublic):
        raise FrostError("public must be a GroupPublic value")
    if public.threshold < 2:
        # A 1-of-n delta polynomial has degree 0 and zero constant
        # term, i.e. it is identically zero: there is nothing to
        # refresh, and pretending otherwise would fake an epoch.
        raise FrostError("resharing needs threshold >= 2")
    return public


def reshare_session_id(public: GroupPublic, epoch: int) -> bytes:
    """Bind a session to one sharing and one epoch (32-byte digest)."""
    _check_public(public)
    _check_epoch(epoch)
    digest = hashlib.sha256()
    digest.update(_SESSION_TAG.encode())
    digest.update(public.group_pubkey)
    for commitment in public.commitments:
        digest.update(commitment)
    digest.update(epoch.to_bytes(8, "big"))
    return digest.digest()


@dataclass(frozen=True)
class ReshareContribution:
    """One dealer's delta commitments plus its secret subshares.

    ``delta_commitments`` holds ``B_j`` for ``j = 1..t-1`` only; the
    zero constant term has no commitment and no encoding, which is
    what makes shifting the group secret structurally impossible.
    ``subshares`` maps recipient id to ``g(recipient_id)`` and is
    secret: on a transport each entry goes only to its recipient.
    A public-only contribution (what a recipient may hold of another
    dealer's contribution) carries ``subshares == ()``: commitments
    only, no secret material.
    """

    dealer_id: int
    session: bytes
    delta_commitments: tuple  # tuple[bytes, ...], length threshold-1
    subshares: tuple  # tuple[tuple[int, int], ...], sorted by recipient

    def subshare_for(self, recipient_id: int) -> int:
        for known_id, value in self.subshares:
            if known_id == recipient_id:
                return value
        raise FrostError(f"no subshare for recipient {recipient_id!r}")


def make_contribution(
    public: GroupPublic,
    dealer_id: int,
    epoch: int,
    *,
    coefficients=None,
) -> ReshareContribution:
    """Build one dealer's contribution to the ``epoch`` resharing.

    ``coefficients`` injects the delta coefficients ``b_1..b_{t-1}``
    for deterministic tests; by default they come from ``secrets``.
    A zero coefficient is refused: it has no commitment point, and
    refusing costs nothing at random (probability ~2^-256 each).
    """
    _check_public(public)
    session = reshare_session_id(public, epoch)
    if dealer_id not in public.participant_ids:
        raise FrostError(f"dealer {dealer_id!r} is not a participant")
    degree = public.threshold - 1
    if coefficients is None:
        coefficients = [secrets.randbelow(_N - 1) + 1 for _ in range(degree)]
    else:
        coefficients = list(coefficients)
        if len(coefficients) != degree:
            raise FrostError(
                f"delta coefficients must number exactly {degree}"
            )
        coefficients = [
            frost._check_scalar(b, f"delta coefficient b_{j + 1}")
            for j, b in enumerate(coefficients)
        ]
    delta_commitments = tuple(
        frost._encode_point(bip340._point_mul(b)) for b in coefficients
    )
    subshares = []
    for recipient_id in public.participant_ids:
        value = 0
        power = recipient_id
        for b in coefficients:
            value = (value + b * power) % _N
            power = power * recipient_id % _N
        subshares.append((recipient_id, value))
    return ReshareContribution(
        dealer_id=dealer_id,
        session=session,
        delta_commitments=delta_commitments,
        subshares=tuple(subshares),
    )


def _delta_point(delta_commitments, recipient_id: int):
    """``sum_{j>=1} recipient_id^j * B_j`` (None = point at infinity)."""
    expected = None
    power = recipient_id % _N
    for encoded in delta_commitments:
        point = frost._decode_point(encoded, "delta commitment")
        expected = bip340._point_add(
            expected, frost._public_mul(power, point)
        )
        power = power * recipient_id % _N
    return expected


def verify_subshare(
    public: GroupPublic,
    contribution: ReshareContribution,
    recipient_id: int,
    value,
) -> bool:
    """Feldman check of one subshare against the delta commitments."""
    if not isinstance(contribution, ReshareContribution):
        return False
    if recipient_id not in public.participant_ids:
        return False
    if len(contribution.delta_commitments) != public.threshold - 1:
        return False
    if not frost._is_int(value) or not 0 <= value < _N:
        return False
    try:
        expected = _delta_point(contribution.delta_commitments, recipient_id)
    except FrostError:
        return False
    # A zero subshare is legitimate (g(i) can vanish); its point is
    # the identity, matching an identity expected point.
    actual = None if value == 0 else bip340._point_mul(value)
    return actual == expected


class ReshareSession:
    """Collect contributions and complaints; derive the new sharing.

    One session object models the public transcript plus each
    participant's local derivation. ``derive_new_share`` takes only
    the caller's own old share and the subshares addressed to it, so
    no participant needs anyone else's secret to refresh its own.
    """

    def __init__(self, public: GroupPublic, epoch: int) -> None:
        self._public = _check_public(public)
        self._epoch = _check_epoch(epoch)
        self._session = reshare_session_id(public, epoch)
        self._contributions = {}  # dealer_id -> ReshareContribution
        self._disqualified = set()
        self._reveals = {}  # dealer_id -> revealed subshare count
        self._false_complaints = set()  # (dealer_id, recipient_id)
        self._aborted = False

    @property
    def session_id(self) -> bytes:
        return self._session

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def disqualified(self) -> tuple:
        return tuple(sorted(self._disqualified))

    @property
    def false_complaints(self) -> tuple:
        return tuple(sorted(self._false_complaints))

    @property
    def qualified(self) -> tuple:
        return tuple(
            sorted(
                dealer_id
                for dealer_id in self._contributions
                if dealer_id not in self._disqualified
            )
        )

    def _require_live(self) -> None:
        if self._aborted:
            raise ReshareAbortError(
                "resharing session aborted; old sharing stays in force"
            )

    def add_contribution(self, contribution: ReshareContribution) -> None:
        """Accept a dealer's public commitments into the transcript.

        The secret subshares ride along in this in-process model; a
        transport must deliver each subshare only to its recipient
        and publish only the commitments.
        """
        self._require_live()
        if not isinstance(contribution, ReshareContribution):
            raise FrostError("contribution must be a ReshareContribution")
        if contribution.session != self._session:
            raise FrostError(
                "contribution belongs to a different resharing session "
                "(epoch, tier, or sharing mismatch); refusing replay"
            )
        if contribution.dealer_id not in self._public.participant_ids:
            raise FrostError(
                f"dealer {contribution.dealer_id!r} is not a participant"
            )
        if contribution.dealer_id in self._contributions:
            raise FrostError(
                f"duplicate contribution from dealer "
                f"{contribution.dealer_id}"
            )
        if len(contribution.delta_commitments) != self._public.threshold - 1:
            raise FrostError(
                "delta commitments must number exactly threshold-1 "
                "(the zero constant term has no commitment)"
            )
        for encoded in contribution.delta_commitments:
            frost._decode_point(encoded, "delta commitment")
        if contribution.subshares and tuple(
            i for i, _ in contribution.subshares
        ) != tuple(self._public.participant_ids):
            raise FrostError(
                "subshares must cover exactly the participants, or be "
                "empty for a public-only contribution"
            )
        self._contributions[contribution.dealer_id] = contribution

    def add_public_contribution(
        self, dealer_id: int, session: bytes, delta_commitments
    ) -> None:
        """Accept only a dealer's public delta commitments.

        This is the form a transport recipient holds: the commitments
        are broadcast data, while each subshare travels confidentially
        to its one recipient and never enters the shared transcript.
        """
        self.add_contribution(
            ReshareContribution(
                dealer_id=dealer_id,
                session=session,
                delta_commitments=tuple(delta_commitments),
                subshares=(),
            )
        )

    def complain(
        self, dealer_id: int, recipient_id: int, revealed_value
    ) -> bool:
        """Judge a complaint carrying the recipient's revealed subshare.

        Returns True when the dealer is disqualified. A revealed
        subshare that actually verifies makes the complaint provably
        false: it is recorded and the dealer stays qualified. Raises
        ``ReshareAbortError`` before accepting a reveal that would
        bring the dealer's revealed count to ``threshold - 1``, where
        the zero constant term would let anyone reconstruct the delta.
        """
        self._require_live()
        contribution = self._contributions.get(dealer_id)
        if contribution is None:
            raise FrostError(f"no contribution from dealer {dealer_id!r}")
        if recipient_id not in self._public.participant_ids:
            raise FrostError(f"recipient {recipient_id!r} is not a participant")
        reveals = self._reveals.get(dealer_id, 0) + 1
        if reveals >= self._public.threshold - 1:
            self._aborted = True
            raise ReshareAbortError(
                f"complaint would reveal {reveals} subshares of dealer "
                f"{dealer_id}; with the zero constant term that "
                f"reconstructs its delta -- session aborted, old "
                f"sharing stays in force"
            )
        self._reveals[dealer_id] = reveals
        if verify_subshare(
            self._public, contribution, recipient_id, revealed_value
        ):
            self._false_complaints.add((dealer_id, recipient_id))
            return False
        self._disqualified.add(dealer_id)
        return True

    def _require_qualified(self) -> tuple:
        self._require_live()
        qualified = self.qualified
        if len(qualified) < self._public.threshold:
            raise ReshareAbortError(
                f"only {len(qualified)} qualified dealers, need at "
                f"least threshold {self._public.threshold}; old "
                f"sharing stays in force"
            )
        return qualified

    def new_public(self) -> GroupPublic:
        """Public parameters of the refreshed sharing (same group key)."""
        qualified = self._require_qualified()
        public = self._public
        commitments = [public.commitments[0]]
        for j in range(1, public.threshold):
            point = frost._decode_point(
                public.commitments[j], f"coefficient commitment {j}"
            )
            for dealer_id in qualified:
                delta = frost._decode_point(
                    self._contributions[dealer_id].delta_commitments[j - 1],
                    "delta commitment",
                )
                point = bip340._point_add(point, delta)
            if point is None:
                raise ReshareAbortError(
                    f"refreshed commitment C_{j} is the identity; "
                    f"degenerate delta sum, old sharing stays in force"
                )
            commitments.append(frost._encode_point(point))
        verification_shares = []
        for signer_id in public.participant_ids:
            point = frost._decode_point(
                public.verification_share(signer_id), "verification share"
            )
            for dealer_id in qualified:
                point = bip340._point_add(
                    point,
                    _delta_point(
                        self._contributions[dealer_id].delta_commitments,
                        signer_id,
                    ),
                )
            if point is None:
                raise ReshareAbortError(
                    f"refreshed verification share of signer {signer_id} "
                    f"is the identity; old sharing stays in force"
                )
            verification_shares.append((signer_id, frost._encode_point(point)))
        return GroupPublic(
            threshold=public.threshold,
            participant_ids=public.participant_ids,
            group_pubkey=public.group_pubkey,
            commitments=tuple(commitments),
            verification_shares=tuple(verification_shares),
        )

    def derive_new_share(self, old_share: Share, received: dict) -> Share:
        """Refresh one participant's own share from its subshares.

        ``received`` maps dealer id to the subshare addressed to this
        participant. Every qualified dealer's subshare must be present
        and verify; a missing or invalid one refuses derivation
        (complain first, then derive) rather than silently refreshing
        with a partial delta that would not match ``new_public``.
        """
        qualified = self._require_qualified()
        if not isinstance(old_share, Share):
            raise FrostError("old_share must be a Share value")
        if old_share.signer_id not in self._public.participant_ids:
            raise FrostError(
                f"share signer {old_share.signer_id!r} is not a participant"
            )
        if not frost.verify_share(old_share, self._public.commitments):
            raise FrostError(
                "old share does not verify against the current sharing"
            )
        value = old_share.value
        for dealer_id in qualified:
            if dealer_id not in received:
                raise FrostError(
                    f"missing subshare from qualified dealer {dealer_id}"
                )
            subshare = received[dealer_id]
            if not verify_subshare(
                self._public,
                self._contributions[dealer_id],
                old_share.signer_id,
                subshare,
            ):
                raise FrostError(
                    f"subshare from dealer {dealer_id} does not verify; "
                    f"complain before deriving"
                )
            value = (value + subshare) % _N
        if value == 0:
            raise ReshareAbortError(
                "refreshed share is zero; degenerate delta sum, old "
                "sharing stays in force"
            )
        return Share(old_share.signer_id, value)

"""Distributed key generation (DKG) for the SATD FROST oracle tiers.

Replaces the trusted dealer of ``frost.dealer_setup`` for prototype
purposes (``DLC_ORACLE_SPEC.md`` section 5.1 requires a separate DKG
per tier in production, in which no party ever holds the group
secret). Each of the n participants contributes its own degree-(t-1)
polynomial; the group secret is the sum of the constant terms, a
value no participant computes or can compute from its own view, and
each participant's final share is the sum of the shares it receives.
There is no dealer and no group-secret variable anywhere in this
module: a participant object only ever holds its own polynomial and
its own final share.

Protocol (Feldman VSS contributions + proof of knowledge, following
the shape of the FROST DKG in RFC 9591):

- Round 1 (broadcast): participant i publishes coefficient
  commitments C_i_j = a_i_j*G for its polynomial f_i, plus a Schnorr
  proof of knowledge of the constant term a_i_0. The proof stops a
  rogue participant from registering a constant-term commitment it
  does not know the discrete log of (for example the negation of the
  other contributions) to force the group key.
- Round 2 (point-to-point): participant i sends share f_i(k) to
  participant k, for every k including itself. In production these
  messages travel over authenticated, encrypted channels; here they
  are explicit data structures, and ``dkg_transport.py`` carries
  exactly these messages over wire bytes (round 2 encrypted to the
  recipient's transport key). This module does no networking.
- Complaint round (only when a recipient claims a bad or missing
  share, ``ComplaintSession`` below): the complaint is a public
  broadcast naming dealer and complainant and carrying no secret.
  The dealer must answer by publicly revealing the share
  f_dealer(complainant) it sent. Anyone can Feldman-check the
  reveal against the dealer's round 1 commitments: a valid reveal
  makes the complaint provably not upheld (the complainant is
  recorded as the faulty party, and the recipient uses the revealed
  share in place of whatever it privately received), while an
  invalid reveal, or no reveal before the round closes, proves the
  dealer faulty and aborts the DKG naming it. Reveals are capped
  (see ``ComplaintSession``): a revealed share is a public point on
  the dealer's degree-(t-1) polynomial, so the session aborts
  fail-closed before a reveal count that could reconstruct that
  polynomial or a recipient's final share.
- Verdict agreement (over the wire/session layer,
  ``dkg_transport.py``): before finalizing, every participant
  broadcasts a verdict digest over the session identity, the
  round 1 commitments set, and its adjudication transcript
  (``ComplaintSession.verdict_digest``), and finalizes only when
  a digest from every participant equals its own -- selective
  broadcast delivery therefore blocks finalization fail-closed
  instead of splitting verdicts.
- Finalize: each participant verifies every received share against
  the sender's commitments (Feldman check, ``frost.verify_share``),
  sums the shares into its final share s_k = sum_i f_i(k), and
  derives the public parameters: aggregate commitments
  C_j = sum_i C_i_j, group key point C_0, and verification shares
  Y_k = sum_j k^j * C_j, all from public data. Every honest
  participant derives byte-identical ``frost.GroupPublic`` values,
  and the resulting shares sign through the existing FROST path
  (``frost.Signer`` / ``frost.aggregate`` / ``frost.threshold_sign``)
  producing ordinary BIP340 signatures.

BIP340 even-y normalization mirrors ``frost.dealer_setup``: if the
group point C_0 has odd y, every participant negates its final share
and the aggregate commitments are negated, so the group point is the
even-y lift of the x-only group key and shares stay consistent with
the published commitments. Negation is a public, deterministic rule
applied identically by everyone; it reveals nothing about any share.

Identifiable abort: a missing, duplicated, or malformed commitment
message, a failed proof of knowledge, or a missing, duplicated,
misaddressed, or Feldman-invalid share message aborts finalization
with ``DkgAbortError`` naming the responsible participant id. The
DKG never silently proceeds with a subset of contributions, because
dropping a contributor after round 1 would change the group key the
others derived and break threshold semantics -- which is also why a
dealer proven faulty by complaint adjudication aborts the whole run
instead of being disqualified and excluded, unlike ``reshare.py``
where a disqualified dealer's delta can simply be dropped. The
complaint round above removes the old unadjudicated-complaint
limit in this core module: a false bad-share claim is exposed by
the dealer's valid reveal, and a dealer that sent a bad share and
cannot or will not reveal a valid one is named. Two honest limits
remain. First, a valid reveal proves the dealer can produce the
share its commitments promise and makes the recipient whole; it
does not by itself prove what the dealer originally sent over the
private round 2 channel, so a dealer that first withheld or
corrupted a share and then reveals the correct one is
indistinguishable here from a false complainant (the protocol
records the complaint as not upheld either way; transferable
evidence of the private delivery would need signed round 2
messages, which this core does not have). Second, broadcast
delivery can still split views in principle -- a complaint or
reveal delivered to only some participants leaves the others
judging a different transcript -- so finalization over the
wire/session layer (``dkg_transport.py``) now requires
all-participant verdict-digest agreement first, as
``reshare_transport.py`` does for resharing: every participant
broadcasts a digest of its adjudication transcript
(``ComplaintSession.verdict_digest`` here: the round 1
commitments, complaints filed, reveals, verdicts, and any
cap/abort outcome) bound to the session, and an endpoint
finalizes only when every participant's digest equals its own.
Agreement proves every participant judged the same transcript;
it does not prove what any dealer sent privately (first limit),
and a participant withholding its digest blocks finalization
for everyone -- abort/restart is the griefing bound. Dropout
recovery is likewise not implemented. A failed DKG restarts from scratch with fresh
polynomials; shares, reveals, and proof nonces from an aborted run
must never be reused.

Randomness: coefficients and proof nonces come from ``secrets`` by
default. An explicit ``seed`` parameter derives them deterministically
for tests only -- anyone holding the seed can recompute every share,
so a seeded DKG must never protect value. Injected ``coefficients``
serve the same test-only purpose, mirroring ``dealer_setup``.

Test design only. No mainnet keys, no real funds, no token, not
audited: production still needs an audited FROST implementation
(RFC 9591 ciphersuite) with its DKG, real transport, and reviewed
nonce generation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache

import frost
from frost import FrostError, GroupPublic, Share

__all__ = [
    "DkgAbortError",
    "ProofOfKnowledge",
    "CommitmentMessage",
    "ShareMessage",
    "ComplaintMessage",
    "RevealMessage",
    "ComplaintSession",
    "DkgParticipant",
    "verify_commitment_message",
    "DkgResult",
    "run_dkg",
    "generate_tier_dkgs",
]

_bip340 = frost.bip340
_N = frost._N

# Public-data memoization, same rationale as frost._public_mul: in
# this single-process prototype every participant re-derives the same
# public values from the same round 1 transcript, and the affine
# arithmetic is slow. Only public inputs (broadcast commitments,
# proofs, transcripts) are cached -- never shares or coefficients.
@lru_cache(maxsize=4096)
def _decode_cached(encoded: bytes):
    return frost._decode_point(encoded, "public commitment point")


def _decode_public_point(encoded):
    if not isinstance(encoded, bytes):
        raise FrostError("public commitment point must be bytes")
    return _decode_cached(encoded)


_POK_TAG = "SATD-FROST-DKG/proof-of-knowledge-v1"
_SEED_TAG = "SATD-FROST-DKG/test-seed-v1"


class DkgAbortError(FrostError):
    """Identifiable abort: one participant's contribution is at fault.

    ``participant_id`` names the participant whose message was
    missing, duplicated, malformed, or invalid, so the run can be
    restarted without that participant (or with it fixed) instead of
    guessing. Degenerate-sum failures that no single participant
    caused raise plain ``FrostError`` instead.
    """

    def __init__(self, participant_id: int, detail: str) -> None:
        self.participant_id = participant_id
        super().__init__(
            f"DKG abort: participant {participant_id}: {detail}"
        )


@dataclass(frozen=True)
class ProofOfKnowledge:
    """Schnorr proof of knowledge of a constant term a_i_0.

    ``nonce_commitment`` is R = k*G (compressed) for a one-time k;
    ``response`` is z = k + c*a_i_0 (mod n) where c hashes the
    participant id, the constant-term commitment, and R. The nonce k
    is burned by this proof: reusing it under another challenge would
    leak a_i_0, the same rule as signing nonces.
    """

    nonce_commitment: bytes
    response: int


@dataclass(frozen=True)
class CommitmentMessage:
    """Round 1 broadcast: Feldman commitments plus proof of knowledge.

    ``commitments[j]`` is the compressed point a_i_j*G. Public data:
    a transport layer broadcasts this to every participant unchanged.
    """

    sender_id: int
    commitments: tuple  # tuple[bytes, ...], length == threshold
    proof: ProofOfKnowledge


@dataclass(frozen=True)
class ShareMessage:
    """Round 2 point-to-point message: f_sender(recipient_id).

    Secret: in production this travels over an authenticated,
    encrypted channel to exactly one recipient and is never
    broadcast. Here it is a plain data structure so tests (and a
    later transport) can carry, drop, duplicate, or tamper with it.
    """

    sender_id: int
    recipient_id: int
    value: int


@dataclass(frozen=True)
class ComplaintMessage:
    """Complaint-round broadcast: a bad/missing-share claim.

    Public data carrying no secret: ``complainant_id`` claims the
    round 2 share from ``dealer_id`` was missing or Feldman-invalid.
    The claim alone proves nothing -- adjudication is the dealer's
    public reveal (``RevealMessage``) checked against the dealer's
    round 1 commitments, judged by ``ComplaintSession``. Sender
    attribution is the transport's job in a deployment, exactly as
    for the round messages above; this core trusts the caller to
    attribute each broadcast to its authenticated sender.
    """

    dealer_id: int
    complainant_id: int


@dataclass(frozen=True)
class RevealMessage:
    """Complaint-round broadcast: the dealer's revealed share.

    ``value`` is f_dealer(complainant_id), published by the dealer
    in answer to a complaint. Unlike ``ShareMessage`` this value is
    public once broadcast -- that publicity is the evidence, and
    also the leak the reveal caps in ``ComplaintSession`` bound.
    """

    dealer_id: int
    complainant_id: int
    value: int


def _check_seed(seed) -> bytes:
    if not isinstance(seed, bytes) or not seed:
        raise FrostError("seed must be non-empty bytes (test-only)")
    return seed


def _seeded_scalar(seed: bytes, participant_id: int, label: str, index: int) -> int:
    """Derive a deterministic test scalar in [1, n-1] from ``seed``."""
    payload = (
        seed
        + participant_id.to_bytes(4, "big")
        + label.encode()
        + index.to_bytes(4, "big")
    )
    digest = _bip340._tagged_hash(_SEED_TAG, payload)
    return _bip340._int_from_bytes(digest) % (_N - 1) + 1


def _pok_challenge(sender_id: int, constant_commitment: bytes, nonce_commitment: bytes) -> int:
    payload = (
        sender_id.to_bytes(4, "big") + constant_commitment + nonce_commitment
    )
    return _bip340._int_from_bytes(_bip340._tagged_hash(_POK_TAG, payload)) % _N


def _share_matches_commitments(recipient_id: int, value: int, commitments) -> bool:
    """Feldman check value*G == sum_j recipient_id^j * C_j.

    Same equation as ``frost.verify_share``; the expected point is
    public data, so it goes through the memoized public arithmetic
    (repeated finalization attempts over one transcript, as in the
    abort tests, then stay cheap). The share value itself is secret
    and its multiplication is never cached.
    """
    expected = None
    power = 1
    for encoded in commitments:
        expected = _bip340._point_add(
            expected,
            frost._public_mul(power, _decode_public_point(encoded)),
        )
        power = power * recipient_id % _N
    return expected is not None and _bip340._point_mul(value) == expected


def verify_commitment_message(message: CommitmentMessage, threshold: int) -> None:
    """Verify one round 1 message standalone; abort naming its sender.

    Checks the commitment count against ``threshold``, that every
    commitment is a valid curve point, and the Schnorr proof of
    knowledge of the constant term (z*G == R + c*C_0). This is the
    receipt-time check a transport/coordinator layer runs on each
    broadcast before accepting it into a transcript, and the same
    check ``DkgParticipant.finalize`` runs over the full round 1 set:
    one implementation, so the two can never disagree. All inputs
    are public data, so the memoized public multiplication applies.
    Raises ``DkgAbortError`` naming ``message.sender_id`` on any
    failure; returns None on success.
    """
    if not isinstance(message, CommitmentMessage):
        raise FrostError("commitment message must be a CommitmentMessage value")
    sender_id = message.sender_id
    if not frost._is_int(sender_id) or not 1 <= sender_id < _N:
        raise FrostError("commitment sender_id must be an integer in [1, n-1]")
    if not isinstance(message.commitments, tuple) or \
            len(message.commitments) != threshold:
        got = (
            len(message.commitments)
            if isinstance(message.commitments, (tuple, list))
            else type(message.commitments).__name__
        )
        raise DkgAbortError(
            sender_id,
            f"expected {threshold} coefficient commitments, got {got}",
        )
    for j, encoded in enumerate(message.commitments):
        try:
            _decode_public_point(encoded)
        except FrostError as exc:
            raise DkgAbortError(
                sender_id, f"commitment C_{j} of participant {sender_id}: {exc}"
            ) from exc
    proof = message.proof
    if not isinstance(proof, ProofOfKnowledge):
        raise DkgAbortError(sender_id, "missing proof of knowledge")
    try:
        nonce_point = _decode_public_point(proof.nonce_commitment)
        constant_point = _decode_public_point(message.commitments[0])
    except FrostError as exc:
        raise DkgAbortError(sender_id, str(exc)) from exc
    if not frost._is_int(proof.response) or not 0 <= proof.response < _N:
        raise DkgAbortError(sender_id, "proof response out of range")
    challenge = _pok_challenge(
        sender_id, message.commitments[0], proof.nonce_commitment
    )
    if challenge == 0:
        raise DkgAbortError(sender_id, "proof-of-knowledge challenge is zero")
    lhs = frost._public_mul(proof.response, _bip340._G)
    rhs = _bip340._point_add(
        nonce_point, frost._public_mul(challenge, constant_point)
    )
    if lhs != rhs:
        raise DkgAbortError(
            sender_id, "proof of knowledge of constant term failed"
        )


def _check_participant_set(threshold, participant_ids) -> tuple:
    """Validate (threshold, participant ids); return ids as a tuple."""
    participant_ids = tuple(participant_ids)
    if (
        not frost._is_int(threshold)
        or not participant_ids
        or not 1 <= threshold <= len(participant_ids)
    ):
        raise FrostError("threshold must be in [1, number of participants]")
    if (
        tuple(sorted(participant_ids)) != participant_ids
        or len(set(participant_ids)) != len(participant_ids)
        or any(not frost._is_int(i) or not 1 <= i < _N for i in participant_ids)
    ):
        raise FrostError(
            "participant ids must be distinct sorted integers in [1, n-1]"
        )
    return participant_ids


def _validate_commitment_messages(threshold, participant_ids, commitment_messages) -> dict:
    """Check the round 1 transcript; return it keyed by sender id.

    Every participant must contribute exactly one well-formed
    message with a valid proof of knowledge. Any deviation aborts
    naming the responsible participant: proceeding without a
    contribution would silently change the group key. Shared by
    ``DkgParticipant.finalize`` and ``ComplaintSession`` so the
    transcript a complaint is judged against is validated by exactly
    the code finalization uses.
    """
    by_sender = {}
    for message in commitment_messages:
        if not isinstance(message, CommitmentMessage):
            raise FrostError("commitment messages must be CommitmentMessage values")
        sender_id = message.sender_id
        if sender_id not in participant_ids:
            raise DkgAbortError(sender_id, "commitment from unknown participant")
        if sender_id in by_sender:
            raise DkgAbortError(sender_id, "duplicate commitment message")
        by_sender[sender_id] = message
    for participant_id in participant_ids:
        if participant_id not in by_sender:
            raise DkgAbortError(participant_id, "missing commitment message")
    for sender_id in participant_ids:
        verify_commitment_message(by_sender[sender_id], threshold)
    return by_sender


class DkgParticipant:
    """One participant's local state for a single DKG run.

    Holds only its own polynomial (secret) and, after ``finalize``,
    its own final share. One object is one run: after finalizing or
    aborting, discard it and start a fresh participant with fresh
    coefficients for any retry.
    """

    def __init__(
        self,
        participant_id: int,
        threshold: int,
        participant_ids,
        *,
        seed: bytes = None,
        coefficients=None,
    ) -> None:
        participant_ids = _check_participant_set(threshold, participant_ids)
        if participant_id not in participant_ids:
            raise FrostError(f"participant id {participant_id!r} not in participant set")
        if seed is not None and coefficients is not None:
            raise FrostError("pass seed or coefficients, not both")
        self._participant_id = participant_id
        self._threshold = threshold
        self._participant_ids = participant_ids
        if coefficients is not None:
            coefficients = list(coefficients)
            if len(coefficients) != threshold:
                raise FrostError("coefficients must number exactly threshold")
            # A zero coefficient has no commitment point (infinity);
            # a zero constant term would contribute no secret at all.
            # Refuse degenerate contributions, like dealer_setup.
            self._coefficients = tuple(
                frost._check_scalar(a, f"coefficient a_{j}")
                for j, a in enumerate(coefficients)
            )
            self._proof_nonce = frost._random_scalar()
        elif seed is not None:
            seed = _check_seed(seed)
            self._coefficients = tuple(
                _seeded_scalar(seed, participant_id, "coefficient", j)
                for j in range(threshold)
            )
            self._proof_nonce = _seeded_scalar(seed, participant_id, "proof-nonce", 0)
        else:
            self._coefficients = tuple(
                frost._random_scalar() for _ in range(threshold)
            )
            self._proof_nonce = frost._random_scalar()
        self._commitment_message = None
        self._finalized = False

    @property
    def participant_id(self) -> int:
        return self._participant_id

    @property
    def threshold(self) -> int:
        return self._threshold

    def commitment_message(self) -> CommitmentMessage:
        """Round 1: this participant's broadcast message.

        Idempotent within the run (the same message object content is
        returned on repeat calls); the proof nonce behind it is used
        for this one proof only.
        """
        if self._commitment_message is None:
            commitments = tuple(
                frost._encode_point(_bip340._point_mul(a))
                for a in self._coefficients
            )
            nonce_commitment = frost._encode_point(
                _bip340._point_mul(self._proof_nonce)
            )
            challenge = _pok_challenge(
                self._participant_id, commitments[0], nonce_commitment
            )
            if challenge == 0:
                raise FrostError("proof-of-knowledge challenge is zero; restart DKG")
            response = (
                self._proof_nonce + challenge * self._coefficients[0]
            ) % _N
            self._commitment_message = CommitmentMessage(
                sender_id=self._participant_id,
                commitments=commitments,
                proof=ProofOfKnowledge(
                    nonce_commitment=nonce_commitment, response=response
                ),
            )
        return self._commitment_message

    def share_message_for(self, recipient_id: int) -> ShareMessage:
        """Round 2: this participant's share for one recipient.

        Refuses a recipient outside the participant set and a zero
        share value (a polynomial root at a participant id): either
        would make the run degenerate, and restarting with a fresh
        polynomial is the only safe response.
        """
        if recipient_id not in self._participant_ids:
            raise FrostError(f"unknown recipient id {recipient_id!r}")
        if self._coefficients is None:
            raise FrostError(
                "participant already finalized; its polynomial is "
                "burned and no share can be produced -- start a "
                "fresh DKG run"
            )
        value = 0
        for a in reversed(self._coefficients):
            value = (value * recipient_id + a) % _N
        if value == 0:
            raise FrostError(
                f"degenerate polynomial: share for participant "
                f"{recipient_id} is zero; restart DKG"
            )
        return ShareMessage(
            sender_id=self._participant_id,
            recipient_id=recipient_id,
            value=value,
        )

    def share_messages(self) -> tuple:
        """Round 2 messages for every participant, including itself."""
        return tuple(
            self.share_message_for(recipient_id)
            for recipient_id in self._participant_ids
        )

    def reveal_message_for(self, complainant_id: int) -> RevealMessage:
        """Complaint round: publicly reveal this dealer's share.

        Answers a ``ComplaintMessage`` naming this participant as
        dealer: the broadcast value is exactly the round 2 share for
        ``complainant_id``, so a dealer that sent a valid share
        proves the complaint not upheld by revealing it. Refused
        after ``finalize`` -- finalization burns the polynomial, so
        a complaint arriving after finalization cannot be answered
        and the run must restart fresh instead of revealing from
        retained secret material.
        """
        if self._finalized or self._coefficients is None:
            raise FrostError(
                "participant already finalized; its polynomial is "
                "burned and no reveal is possible -- start a fresh "
                "DKG run"
            )
        share = self.share_message_for(complainant_id)
        return RevealMessage(
            dealer_id=self._participant_id,
            complainant_id=complainant_id,
            value=share.value,
        )

    def _validate_commitment_messages(self, commitment_messages) -> dict:
        return _validate_commitment_messages(
            self._threshold, self._participant_ids, commitment_messages
        )

    def finalize(self, commitment_messages, share_messages):
        """Verify the transcript and derive (own Share, GroupPublic).

        ``share_messages`` must be exactly the round 2 messages
        addressed to this participant, one per sender including
        itself. Any missing, duplicated, misaddressed, or
        Feldman-invalid share aborts naming its sender. On success
        the polynomial and proof nonce are discarded; only the final
        share and public parameters leave this method. The
        participant is single-use: success or abort burns it, so a
        retry is always a fresh participant with fresh coefficients
        and a coordinator cannot equivocate transcripts against one
        contribution.
        """
        if self._finalized:
            raise FrostError("participant already finalized; start a fresh DKG run")
        self._finalized = True
        try:
            return self._finalize(commitment_messages, share_messages)
        finally:
            self._coefficients = None
            self._proof_nonce = None

    def _finalize(self, commitment_messages, share_messages):
        by_sender = self._validate_commitment_messages(commitment_messages)
        if by_sender[self._participant_id] != self.commitment_message():
            # The transcript substituted this participant's own
            # contribution: the group key would not be the one this
            # participant contributed to. Abort rather than adopt it.
            raise FrostError(
                "transcript does not carry this participant's own "
                "commitment message; DKG refused"
            )

        received = {}
        for message in share_messages:
            if not isinstance(message, ShareMessage):
                raise FrostError("share messages must be ShareMessage values")
            sender_id = message.sender_id
            if sender_id not in self._participant_ids:
                raise DkgAbortError(sender_id, "share from unknown participant")
            if message.recipient_id != self._participant_id:
                raise DkgAbortError(
                    sender_id,
                    f"share addressed to participant {message.recipient_id}, "
                    f"not participant {self._participant_id}",
                )
            if sender_id in received:
                raise DkgAbortError(sender_id, "duplicate share message")
            received[sender_id] = message
        for participant_id in self._participant_ids:
            if participant_id not in received:
                raise DkgAbortError(participant_id, "missing share message")

        final_value = 0
        for sender_id in self._participant_ids:
            value = received[sender_id].value
            if not frost._is_int(value) or not 1 <= value <= _N - 1:
                raise DkgAbortError(sender_id, "share value out of range")
            if not _share_matches_commitments(
                self._participant_id, value, by_sender[sender_id].commitments
            ):
                raise DkgAbortError(
                    sender_id, "share fails Feldman verification against "
                    "the sender's commitments"
                )
            final_value = (final_value + value) % _N
        if final_value == 0:
            raise FrostError(
                "degenerate DKG: final share is zero; restart with fresh "
                "polynomials"
            )

        # Aggregate commitments and verification shares are public:
        # every participant derives the same values from the round 1
        # transcript alone.
        aggregate_points = []
        for j in range(self._threshold):
            point = None
            for sender_id in self._participant_ids:
                point = _bip340._point_add(
                    point,
                    _decode_public_point(by_sender[sender_id].commitments[j]),
                )
            if point is None:
                raise FrostError(
                    f"degenerate DKG: aggregate commitment C_{j} is the "
                    "point at infinity; restart with fresh polynomials"
                )
            aggregate_points.append(point)

        # BIP340 even-y normalization, mirroring dealer_setup: negate
        # the final share and every aggregate commitment together.
        if aggregate_points[0][1] % 2 != 0:
            aggregate_points = [frost._negate(point) for point in aggregate_points]
            final_value = (-final_value) % _N

        commitments = tuple(
            frost._encode_point(point) for point in aggregate_points
        )
        verification_shares = []
        for participant_id in self._participant_ids:
            point = None
            power = 1
            for aggregate_point in aggregate_points:
                point = _bip340._point_add(
                    point, frost._public_mul(power, aggregate_point)
                )
                power = power * participant_id % _N
            if point is None:
                raise FrostError(
                    f"degenerate DKG: verification share of participant "
                    f"{participant_id} is the point at infinity; restart "
                    "with fresh polynomials"
                )
            verification_shares.append(
                (participant_id, frost._encode_point(point))
            )

        public = GroupPublic(
            threshold=self._threshold,
            participant_ids=self._participant_ids,
            group_pubkey=commitments[0][1:],
            commitments=commitments,
            verification_shares=tuple(verification_shares),
        )
        share = Share(self._participant_id, final_value)
        if not frost.verify_share(share, public.commitments):
            # Unreachable if the per-sender checks passed; refuse
            # rather than hand out an inconsistent share.
            raise FrostError("final share fails Feldman verification")
        return share, public


class ComplaintSession:
    """Adjudicate bad/missing-share complaints from public evidence.

    One session judges every complaint of one DKG run against its
    round 1 transcript (validated here by the same code
    ``finalize`` uses, so a complaint can never be judged against
    commitments finalization would refuse). The flow mirrors
    ``reshare.ReshareSession.complain`` discipline -- evidence
    checked against Feldman commitments, false complaints recorded,
    reveals capped fail-closed -- adapted to DKG semantics, where
    the evidence is the dealer's reveal rather than the
    complainant's: a complainant revealing the value it received
    could fabricate a bad value and frame an honest dealer, while
    the dealer revealing f_dealer(complainant) is checkable against
    its own commitments and either makes the recipient whole or
    proves the dealer faulty. And where resharing disqualifies a
    bad dealer and continues, a DKG dealer proven faulty aborts the
    whole run naming it: its constant term is already inside the
    group key every participant derived, so excluding it would
    silently change that key.

    Reveal caps. A revealed share is a public point
    (complainant_id, f_dealer(complainant_id)) on the dealer's
    degree-(t-1) polynomial, whose constant term is the dealer's
    secret contribution to the group secret. t points reconstruct
    that polynomial and contribution, and every participant already
    privately holds one point of it (its own round 2 share), so
    t-1 public reveals plus any one participant's own share would
    reconstruct it: reveals per dealer are capped at t-2, the same
    bound ``reshare.py`` applies (there t-1 reveals plus the known
    zero constant term reconstruct the delta). For t <= 2 the cap
    is zero -- at t=2 one reveal plus a participant's own share
    determines the linear polynomial, and at t=1 the share is the
    contribution itself -- so any complaint aborts the run
    fail-closed instead of leaking. Reveals naming one recipient
    are likewise capped at n-2: each is one public term of that
    recipient's final share s_r = sum_i f_i(r), and without a cap a
    complainant could force every dealer to reveal and publish its
    whole final share, silently reducing the threshold by one for
    any observer. Leaving at least two terms unrevealed keeps s_r
    masked from the public transcript even if one further term is
    later learned. A complaint reserves its reveal slot against
    both caps when filed, so parallel pending complaints cannot
    jointly overshoot a cap before any reveal lands; a complaint
    that would exceed either cap aborts the session (plain
    ``FrostError``: no single participant is proven faulty by the
    cap itself, the run simply cannot be adjudicated without
    leaking too much, and recovery is a fresh run -- with the
    complaining pattern visible to operators when choosing who
    participates in it).

    Verdicts: a valid reveal records the pair in
    ``false_complaints`` and returns the revealed ``ShareMessage``
    for the recipient to substitute into its ``finalize`` inputs
    (finalize Feldman-checks it against the transcript again, so a
    session judged against a different transcript cannot smuggle a
    bad share into finalization). An invalid or malformed reveal,
    an equivocating second reveal, an unsolicited reveal with no
    pending complaint, or a complaint still unanswered at
    ``close()`` aborts naming the dealer. Malformed, duplicate,
    replayed, self-, or unknown-participant complaints, and
    complaints or reveals after ``close()``, are refused with
    ``FrostError`` without disturbing the session -- unauthenticated
    junk must not abort an adjudicable run, and one reveal never
    counts twice against a cap. After an abort every operation
    re-raises the stored abort naming the faulty party.

    ``verdict_digest`` hashes the whole adjudication transcript
    this session judged -- threshold, participant set, every
    round 1 commitment, complaints filed, complaints pending,
    complaints proven not upheld, revealed share values, whether
    the round closed, and any cap/abort outcome -- canonically
    (sorted, arrival-order independent), so two sessions that
    judged the same broadcasts digest identically and any
    selective-delivery split (a complaint, reveal, or abort seen
    by only some participants) digests differently. The
    transport layer binds this digest to the session identity
    and requires every participant's digest to agree before
    finalization; agreement proves the same transcript view, not
    what any dealer sent privately.
    """

    def __init__(self, threshold: int, participant_ids, commitment_messages) -> None:
        self._participant_ids = _check_participant_set(
            threshold, participant_ids
        )
        self._threshold = threshold
        self._by_sender = _validate_commitment_messages(
            threshold, self._participant_ids, commitment_messages
        )
        self._pending = set()  # (dealer_id, complainant_id)
        self._filed = set()  # every accepted complaint pair
        self._revealed = {}  # (dealer_id, complainant_id) -> value
        self._false_complaints = set()
        self._closed = False
        self._abort = None  # stored exception, re-raised thereafter
        # (kind, dealer_id, complainant_id, value-or-None) for the
        # cap/abort outcome verdict_digest binds, if aborted.
        self._abort_outcome = None

    @property
    def dealer_reveal_cap(self) -> int:
        """Max public reveals of one dealer's shares (t-2)."""
        return self._threshold - 2

    @property
    def recipient_reveal_cap(self) -> int:
        """Max public reveals naming one recipient (n-2)."""
        return len(self._participant_ids) - 2

    @property
    def false_complaints(self) -> tuple:
        return tuple(sorted(self._false_complaints))

    @property
    def pending_complaints(self) -> tuple:
        return tuple(sorted(self._pending))

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def is_aborted(self) -> bool:
        return self._abort is not None

    @property
    def filed_complaints(self) -> tuple:
        """Every accepted (dealer_id, complainant_id) complaint pair."""
        return tuple(sorted(self._filed))

    @property
    def abort_outcome(self):
        """Cap/abort outcome bound by ``verdict_digest``, if aborted.

        ``(kind, dealer_id, complainant_id, value)`` with kind one
        of ``dealer_reveal_cap``, ``recipient_reveal_cap``,
        ``equivocating_reveal``, ``unsolicited_reveal``,
        ``malformed_reveal``, ``invalid_reveal``, or
        ``absent_reveal``; ``value`` is the offending revealed
        share for reveal aborts, else None.
        """
        return self._abort_outcome

    def verdict_digest(self) -> bytes:
        """Canonical digest of the adjudication transcript judged.

        Domain-separated SHA-256 over the threshold, participant
        set, every participant's round 1 commitments, and the
        adjudication state as sorted sets -- complaints filed,
        pending, and proven not upheld, revealed share values,
        round closed or open, and any cap/abort outcome -- so
        arrival order never matters and any difference in the
        broadcasts judged (selective delivery included) changes
        the digest. This core digest binds no session identity;
        the transport layer wraps it with the session binding
        before participants compare digests.
        """
        hasher = hashlib.sha256()
        hasher.update(b"SATD-FROST-DKG/adjudication-verdict-v1")
        hasher.update(b"\x00")
        hasher.update(self._threshold.to_bytes(8, "big"))
        hasher.update(len(self._participant_ids).to_bytes(8, "big"))
        for participant_id in self._participant_ids:
            hasher.update(participant_id.to_bytes(32, "big"))
            commitments = self._by_sender[participant_id].commitments
            hasher.update(len(commitments).to_bytes(8, "big"))
            for encoded in commitments:
                hasher.update(encoded)

        def pairs(label, values):
            hasher.update(label)
            hasher.update(len(values).to_bytes(8, "big"))
            for dealer_id, complainant_id in sorted(values):
                hasher.update(dealer_id.to_bytes(32, "big"))
                hasher.update(complainant_id.to_bytes(32, "big"))

        pairs(b"filed", self._filed)
        pairs(b"pending", self._pending)
        pairs(b"false", self._false_complaints)
        hasher.update(b"revealed")
        hasher.update(len(self._revealed).to_bytes(8, "big"))
        for pair in sorted(self._revealed):
            hasher.update(pair[0].to_bytes(32, "big"))
            hasher.update(pair[1].to_bytes(32, "big"))
            hasher.update(self._revealed[pair].to_bytes(32, "big"))
        hasher.update(b"closed" if self._closed else b"open")
        if self._abort_outcome is None:
            hasher.update(b"no-abort")
        else:
            kind, dealer_id, complainant_id, value = self._abort_outcome
            hasher.update(b"abort")
            hasher.update(kind.encode("ascii"))
            hasher.update(b"\x00")
            hasher.update(dealer_id.to_bytes(32, "big"))
            hasher.update(complainant_id.to_bytes(32, "big"))
            if value is None:
                hasher.update(b"no-value")
            elif frost._is_int(value):
                # Decimal text: exact for out-of-range integers a
                # malformed reveal may carry, unlike fixed width.
                encoded = str(value).encode("ascii")
                hasher.update(len(encoded).to_bytes(8, "big"))
                hasher.update(encoded)
            else:
                hasher.update(type(value).__name__.encode("ascii"))
        return hasher.digest()

    def revealed_share(self, dealer_id: int, complainant_id: int) -> ShareMessage:
        """The publicly revealed share for a resolved complaint."""
        pair = (dealer_id, complainant_id)
        if pair not in self._revealed:
            raise FrostError(
                f"no revealed share from dealer {dealer_id!r} for "
                f"complainant {complainant_id!r}"
            )
        return ShareMessage(
            sender_id=dealer_id,
            recipient_id=complainant_id,
            value=self._revealed[pair],
        )

    def _require_live(self) -> None:
        if self._abort is not None:
            raise self._abort
        if self._closed:
            raise FrostError(
                "complaint round already closed; complaints and "
                "reveals after finalization cannot be adjudicated -- "
                "start a fresh DKG run"
            )

    def _fail(self, error, outcome):
        """Abort the session with ``error`` and raise it.

        ``outcome`` is the cap/abort descriptor ``verdict_digest``
        binds, so a participant who never saw the broadcast that
        aborted this session digests a different transcript.
        """
        self._abort = error
        self._abort_outcome = outcome
        raise error

    def complain(self, message: ComplaintMessage) -> None:
        """File a public bad/missing-share complaint for adjudication.

        The dealer named must answer with ``reveal`` before
        ``close()``. Filing reserves one reveal slot against both
        caps; a complaint that would exceed either cap aborts the
        session fail-closed (see class docstring).
        """
        self._require_live()
        if not isinstance(message, ComplaintMessage):
            raise FrostError("complaint must be a ComplaintMessage value")
        dealer_id, complainant_id = message.dealer_id, message.complainant_id
        for role, participant_id in (
            ("dealer", dealer_id),
            ("complainant", complainant_id),
        ):
            if not frost._is_int(participant_id) or \
                    participant_id not in self._participant_ids:
                raise FrostError(
                    f"complaint {role} {participant_id!r} is not a participant"
                )
        if dealer_id == complainant_id:
            raise FrostError(
                "self-complaint refused: a dealer holds its own "
                "polynomial and cannot claim its own share was bad"
            )
        pair = (dealer_id, complainant_id)
        if pair in self._pending or pair in self._revealed:
            raise FrostError(
                f"duplicate complaint from participant {complainant_id} "
                f"against dealer {dealer_id}; one reveal is never "
                f"counted twice"
            )
        dealer_reserved = sum(
            1 for d, _ in self._pending | self._revealed.keys()
            if d == dealer_id
        )
        if dealer_reserved + 1 > self.dealer_reveal_cap:
            self._fail(FrostError(
                f"complaint against dealer {dealer_id} would require "
                f"reveal {dealer_reserved + 1} of its shares; cap is "
                f"threshold-2 = {self.dealer_reveal_cap}, beyond which "
                f"public reveals plus one participant's own share "
                f"reconstruct the dealer's polynomial -- DKG aborted "
                f"fail-closed, restart with fresh polynomials"
            ), ("dealer_reveal_cap", dealer_id, complainant_id, None))
        recipient_reserved = sum(
            1 for _, r in self._pending | self._revealed.keys()
            if r == complainant_id
        )
        if recipient_reserved + 1 > self.recipient_reveal_cap:
            self._fail(FrostError(
                f"complaint by participant {complainant_id} would "
                f"require reveal {recipient_reserved + 1} naming it; "
                f"cap is n-2 = {self.recipient_reveal_cap}, beyond "
                f"which public reveals could sum to its final share "
                f"-- DKG aborted fail-closed, restart with fresh "
                f"polynomials"
            ), ("recipient_reveal_cap", dealer_id, complainant_id, None))
        self._pending.add(pair)
        self._filed.add(pair)

    def reveal(self, message: RevealMessage) -> ShareMessage:
        """Judge a dealer's public reveal answering a complaint.

        A Feldman-valid reveal proves the complaint not upheld: the
        pair is recorded in ``false_complaints`` and the revealed
        share is returned for the recipient to finalize with. An
        invalid, malformed, equivocating, or unsolicited reveal
        aborts the DKG naming the dealer.
        """
        self._require_live()
        if not isinstance(message, RevealMessage):
            raise FrostError("reveal must be a RevealMessage value")
        dealer_id, complainant_id = message.dealer_id, message.complainant_id
        for role, participant_id in (
            ("dealer", dealer_id),
            ("complainant", complainant_id),
        ):
            if not frost._is_int(participant_id) or \
                    participant_id not in self._participant_ids:
                raise FrostError(
                    f"reveal {role} {participant_id!r} is not a participant"
                )
        pair = (dealer_id, complainant_id)
        if pair in self._revealed:
            if message.value == self._revealed[pair]:
                raise FrostError(
                    f"duplicate reveal from dealer {dealer_id} for "
                    f"participant {complainant_id}; one reveal is "
                    f"never counted twice"
                )
            self._fail(DkgAbortError(
                dealer_id,
                f"equivocating reveal for participant {complainant_id}: "
                f"second, different revealed share in the same run",
            ), ("equivocating_reveal", dealer_id, complainant_id,
                message.value))
        if pair not in self._pending:
            self._fail(DkgAbortError(
                dealer_id,
                f"unsolicited reveal for participant {complainant_id} "
                f"with no pending complaint; a share is never "
                f"published outside adjudication",
            ), ("unsolicited_reveal", dealer_id, complainant_id,
                message.value))
        value = message.value
        if not frost._is_int(value) or not 1 <= value <= _N - 1:
            self._fail(DkgAbortError(
                dealer_id,
                f"malformed reveal for participant {complainant_id}: "
                f"share value out of range",
            ), ("malformed_reveal", dealer_id, complainant_id, value))
        if not _share_matches_commitments(
            complainant_id, value, self._by_sender[dealer_id].commitments
        ):
            self._fail(DkgAbortError(
                dealer_id,
                f"revealed share for participant {complainant_id} "
                f"fails Feldman verification against the dealer's "
                f"own commitments; complaint upheld",
            ), ("invalid_reveal", dealer_id, complainant_id, value))
        self._pending.discard(pair)
        self._revealed[pair] = value
        self._false_complaints.add(pair)
        return ShareMessage(
            sender_id=dealer_id, recipient_id=complainant_id, value=value
        )

    def close(self) -> None:
        """Close the complaint round before finalization.

        A complaint still unanswered at close is an absent reveal:
        the dealer is proven faulty and the DKG aborts naming it
        (the first such dealer, deterministically). With no pending
        complaints the round closes cleanly and no further complaint
        or reveal is accepted.
        """
        if self._abort is not None:
            raise self._abort
        if self._closed:
            return
        if self._pending:
            dealer_id, complainant_id = sorted(self._pending)[0]
            self._fail(DkgAbortError(
                dealer_id,
                f"no reveal answering the complaint from participant "
                f"{complainant_id} before the complaint round closed; "
                f"absent reveal proves the dealer faulty, complaint "
                f"upheld",
            ), ("absent_reveal", dealer_id, complainant_id, None))
        self._closed = True


@dataclass(frozen=True)
class DkgResult:
    """Collected output of an in-process DKG run.

    Holding this object means holding every share, which only the
    in-process simulation (and its tests) ever does: in a deployment
    each participant keeps its own share and only ``public`` is
    shared. The ``threshold`` / ``signer`` surface mirrors
    ``frost.DealerSetup`` so ``frost.threshold_sign`` works unchanged
    on DKG shares.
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

    def signer(self, signer_id: int, nonce_pair=None) -> frost.Signer:
        return frost.Signer(self.public, self.share(signer_id), nonce_pair=nonce_pair)


def run_dkg(
    threshold: int,
    participant_count: int = frost.ORACLE_COUNT,
    *,
    seed: bytes = None,
    coefficients_by_participant=None,
) -> DkgResult:
    """Run one honest in-process DKG for a t-of-n group.

    Every participant generates its own polynomial (from ``secrets``
    by default; ``seed`` or ``coefficients_by_participant`` inject
    deterministic test material), broadcasts round 1, sends round 2
    shares, and finalizes independently. All participants must
    derive identical public parameters; a mismatch is refused rather
    than papered over. No participant -- and no code path here --
    computes the group secret.
    """
    if not frost._is_int(threshold) or not frost._is_int(participant_count):
        raise FrostError("threshold and participant_count must be integers")
    if not 1 <= threshold <= participant_count:
        raise FrostError("need 1 <= threshold <= participant_count")
    if seed is not None and coefficients_by_participant is not None:
        raise FrostError("pass seed or coefficients_by_participant, not both")
    if seed is not None:
        seed = _check_seed(seed)
    participant_ids = tuple(range(1, participant_count + 1))
    if coefficients_by_participant is not None:
        coefficients_by_participant = tuple(coefficients_by_participant)
        if len(coefficients_by_participant) != participant_count:
            raise FrostError(
                "coefficients_by_participant must have one entry per participant"
            )
    participants = []
    for index, participant_id in enumerate(participant_ids):
        if coefficients_by_participant is not None:
            participant = DkgParticipant(
                participant_id,
                threshold,
                participant_ids,
                coefficients=coefficients_by_participant[index],
            )
        elif seed is not None:
            # Per-participant seed material: the run seed alone still
            # determines every share (test-only, see module docstring).
            participant_seed = hashlib.sha256(
                seed + participant_id.to_bytes(4, "big")
            ).digest()
            participant = DkgParticipant(
                participant_id, threshold, participant_ids, seed=participant_seed
            )
        else:
            participant = DkgParticipant(participant_id, threshold, participant_ids)
        participants.append(participant)

    commitment_messages = tuple(p.commitment_message() for p in participants)
    shares_by_recipient = {pid: [] for pid in participant_ids}
    for participant in participants:
        for message in participant.share_messages():
            shares_by_recipient[message.recipient_id].append(message)

    shares = []
    public = None
    for participant in participants:
        share, derived = participant.finalize(
            commitment_messages, shares_by_recipient[participant.participant_id]
        )
        if public is None:
            public = derived
        elif derived != public:
            raise FrostError(
                "participants derived different public parameters; DKG refused"
            )
        shares.append(share)
    return DkgResult(public=public, shares=tuple(shares))


def generate_tier_dkgs(seed: bytes = None, coefficients_by_tier=None) -> dict:
    """The three tier DKGs (spec section 5.1), each independent.

    Normal 5-of-7, stress 6-of-7, fallback 4-of-7 -- separate DKG
    runs over the same 7 participants, so each tier has its own group
    key and a signature under one tier key never verifies under
    another. ``seed`` derives per-tier test material;
    ``coefficients_by_tier`` injects per-participant polynomials per
    tier for tests. Tier group-key collisions are refused, mirroring
    ``frost.generate_tier_setups``.
    """
    if seed is not None and coefficients_by_tier is not None:
        raise FrostError("pass seed or coefficients_by_tier, not both")
    if seed is not None:
        seed = _check_seed(seed)
    coefficients_by_tier = coefficients_by_tier or {}
    unknown = set(coefficients_by_tier) - set(frost.TIER_THRESHOLDS)
    if unknown:
        raise FrostError(f"unknown tier(s) {sorted(unknown)}")
    results = {}
    for tier, threshold in frost.TIER_THRESHOLDS.items():
        if tier in coefficients_by_tier:
            results[tier] = run_dkg(
                threshold,
                frost.ORACLE_COUNT,
                coefficients_by_participant=coefficients_by_tier[tier],
            )
        elif seed is not None:
            tier_seed = hashlib.sha256(seed + tier.encode()).digest()
            results[tier] = run_dkg(
                threshold, frost.ORACLE_COUNT, seed=tier_seed
            )
        else:
            results[tier] = run_dkg(threshold, frost.ORACLE_COUNT)
    if len({result.group_pubkey for result in results.values()}) != len(results):
        raise FrostError("tier DKGs must have distinct group pubkeys")
    return results

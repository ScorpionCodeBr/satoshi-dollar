"""Proactive resharing over authenticated channels (post-v1.0).

``reshare.py`` is the in-process core: zero-constant delta
polynomials, Feldman-verified subshares, evidence-carrying
complaints with a reveal cap, qualified-set minimum, same group
key. This module is the transport slice that core named as next:
each participant runs one ``AuthenticatedReshareParticipant`` for
one epoch, holds only its own old share, and exchanges three
message kinds over the mutually authenticated, encrypted,
sequenced peer channels of ``auth_transport.py``:

1. Contribution (dealer -> each recipient): the dealer's public
   delta commitments plus exactly that recipient's subshare. The
   subshare is secret and travels only on the dealer-recipient
   channel; no participant ever receives another recipient's
   subshare, and the shared transcript holds commitments only
   (``ReshareSession.add_public_contribution``). A participant's
   subshare to itself is local loopback -- there is no channel to
   itself.
2. Complaint (complainant -> every peer): dealer id plus the
   revealed subshare as evidence, judged by the core exactly as
   in-process. An honest endpoint complains only about a subshare
   that failed its own Feldman check and only while the dealer is
   not already disqualified locally; duplicate complaint pairs are
   refused so one reveal is never counted twice against the cap.
3. Transcript digest (each participant -> every peer): a hash of
   the session id, every dealer's delta commitments, and the
   disqualified/qualified sets as this participant sees them.
   Derivation requires a digest from *every* participant and all
   digests equal. A dealer who equivocates on commitments, sends
   to only some participants, or a complaint seen by only some
   participants therefore makes digests disagree (or never arrive)
   and nobody derives -- fail-closed, old sharing stays in force,
   rather than two subgroups refreshing into different sharings of
   the same key.

Sender identity is always the channel's handshake-derived
``peer_id``; the dealer/complainant/sender id claimed inside a
message must equal it or the message is refused with the session
undisturbed. Only fellow participants of this sharing get peer
channels: an authenticated roster identity outside the participant
set is refused registration, so it cannot inject contributions or
complaints. Every message binds the reshare session id (old
sharing + epoch), so a contribution from another epoch, tier, or
sharing is refused even from the right dealer; channel sequencing
refuses exact frame replay. Round discipline is enforced locally:
contributions and complaints close once this participant has sent
its transcript digest, and the digest is only produced once a
contribution from every participant has arrived.

Honest limits: this is the same custom, unaudited composition as
``auth_transport.py`` -- production needs an audited transport
(Noise/mTLS) and audited FROST. Full participation is required to
derive (every digest must arrive), so one offline participant
stalls the epoch; that is the price of transcript agreement
without a coordinator or bulletin board, and stalling is safe
because the old sharing remains valid. Old-share deletion is
still unprovable. Epoch monotonicity across sessions remains the
operator's duty. Test design only: no mainnet keys, no real
funds, no token.
"""

from __future__ import annotations

import hashlib
import hmac

import bip340
import frost
import reshare
from auth_transport import (
    AuthTransportError,
    HandshakeError,
    ResponderHandshake,
    Roster,
    _EndpointClaimedAdapter,
    _adapter_endpoint,
)
from frost import FrostError, GroupPublic, Share
from reshare import ReshareAbortError, ReshareSession

__all__ = [
    "AuthenticatedReshareParticipant",
    "ReshareTransportError",
    "encode_complaint_message",
    "encode_contribution_message",
    "encode_transcript_message",
    "transcript_digest",
]

_N = bip340._N
_VERSION = 1
_TYPE_CONTRIBUTION = 1
_TYPE_COMPLAINT = 2
_TYPE_TRANSCRIPT = 3
_DIGEST_TAG = b"SATD-FROST/reshare-transcript-v1"


class ReshareTransportError(FrostError):
    """A resharing transport message or round step was refused."""


def _check_id(value, what):
    if not frost._is_int(value) or not 0 < value < 2**32:
        raise ReshareTransportError(f"{what} must be a positive u32 id")
    return value


def _check_session(session):
    if not isinstance(session, (bytes, bytearray)) or len(session) != 32:
        raise ReshareTransportError("session id must be exactly 32 bytes")
    return bytes(session)


def _check_scalar_bytes(value, what):
    if not frost._is_int(value) or not 0 <= value < _N:
        raise ReshareTransportError(f"{what} must be a scalar in [0, n)")
    return value.to_bytes(32, "big")


def encode_contribution_message(
    session, dealer_id, recipient_id, delta_commitments, subshare
):
    """Dealer -> recipient: public commitments + that subshare only."""
    session = _check_session(session)
    dealer_id = _check_id(dealer_id, "dealer_id")
    recipient_id = _check_id(recipient_id, "recipient_id")
    commitments = b"".join(bytes(c) for c in delta_commitments)
    if len(commitments) % 33 or not commitments:
        raise ReshareTransportError(
            "delta commitments must be compressed points (33 bytes each)"
        )
    return b"".join(
        [
            bytes([_VERSION, _TYPE_CONTRIBUTION]),
            session,
            dealer_id.to_bytes(4, "big"),
            recipient_id.to_bytes(4, "big"),
            commitments,
            _check_scalar_bytes(subshare, "subshare"),
        ]
    )


def encode_complaint_message(session, dealer_id, complainant_id, revealed):
    """Complainant -> every peer: dealer + revealed subshare evidence."""
    session = _check_session(session)
    return b"".join(
        [
            bytes([_VERSION, _TYPE_COMPLAINT]),
            session,
            _check_id(dealer_id, "dealer_id").to_bytes(4, "big"),
            _check_id(complainant_id, "complainant_id").to_bytes(4, "big"),
            _check_scalar_bytes(revealed, "revealed subshare"),
        ]
    )


def encode_transcript_message(session, sender_id, digest):
    """Participant -> every peer: its transcript digest."""
    session = _check_session(session)
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ReshareTransportError("transcript digest must be 32 bytes")
    return b"".join(
        [
            bytes([_VERSION, _TYPE_TRANSCRIPT]),
            session,
            _check_id(sender_id, "sender_id").to_bytes(4, "big"),
            bytes(digest),
        ]
    )


def transcript_digest(session, commitments_by_dealer, disqualified, qualified):
    """Hash the public transcript one participant sees.

    ``commitments_by_dealer`` maps dealer id to its delta
    commitments; ``disqualified``/``qualified`` are the core
    session's sets. Two participants with the same digest saw the
    same commitments and judged the same complaints.
    """
    digest = hashlib.sha256()
    digest.update(_DIGEST_TAG)
    digest.update(_check_session(session))
    for dealer_id in sorted(commitments_by_dealer):
        digest.update(dealer_id.to_bytes(4, "big"))
        for commitment in commitments_by_dealer[dealer_id]:
            digest.update(bytes(commitment))
    digest.update(b"disqualified")
    for dealer_id in sorted(disqualified):
        digest.update(dealer_id.to_bytes(4, "big"))
    digest.update(b"qualified")
    for dealer_id in sorted(qualified):
        digest.update(dealer_id.to_bytes(4, "big"))
    return digest.digest()


class AuthenticatedReshareParticipant(_EndpointClaimedAdapter):
    """One participant's resharing endpoint for one epoch.

    Holds its own old share and transport identity; peer channels
    to every fellow participant are established with the same
    handshake dance as ``AuthenticatedDkgParticipant`` (one live
    channel per peer, which side initiates is the caller's
    convention). Rounds: ``contribution_frames`` ->
    ``receive_frame`` (contributions, then complaints via
    ``complaint_frames``) -> ``transcript_frames`` ->
    ``receive_frame`` (digests) -> ``derive``.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this epoch runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` closes the
    peer channels and releases the claim (idempotently; using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction; mismatches raise
    ``ReshareTransportError``. ``endpoint=None`` (the default)
    builds a fresh in-memory endpoint, exactly as before.
    """

    def __init__(self, public, epoch, share, identity, roster, *,
                 endpoint=None):
        if not isinstance(public, GroupPublic):
            raise ReshareTransportError("public must be a GroupPublic value")
        if not isinstance(share, Share):
            raise ReshareTransportError("share must be a Share value")
        # Endpoint next (before share verification): a
        # mismatched/quarantined durable endpoint, and garbage
        # identity/roster values, refuse as ReshareTransportError.
        try:
            endpoint, claim_token = _adapter_endpoint(
                identity, roster, endpoint, self
            )
        except AuthTransportError as exc:
            raise ReshareTransportError(str(exc)) from exc
        if identity.participant_id != share.signer_id:
            raise ReshareTransportError(
                "identity participant id must equal the share signer id"
            )
        if share.signer_id not in public.participant_ids:
            raise ReshareTransportError(
                f"share signer {share.signer_id!r} is not a participant"
            )
        missing = [pid for pid in public.participant_ids if pid not in roster]
        if missing:
            raise ReshareTransportError(
                f"roster does not pin participants {missing}; refusing "
                f"an epoch some participant cannot authenticate into"
            )
        if not frost.verify_share(share, public.commitments):
            raise ReshareTransportError(
                "old share does not verify against the current sharing"
            )
        self._public = public
        self._share = share
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._session = ReshareSession(public, epoch)
        self._commitments = {}  # dealer_id -> delta commitments seen
        self._received = {}  # dealer_id -> subshare addressed to me
        self._complaints_seen = set()  # (dealer_id, complainant_id)
        self._digests = {}  # participant_id -> transcript digest
        self._own_digest = None
        self._own_contribution = None
        self._contribution_sent = set()
        self._derived = False
        self._peer_pending = {}
        self._peer_channels = {}

    @property
    def participant_id(self):
        return self._share.signer_id

    @property
    def endpoint(self):
        """The (possibly durable, caller-supplied) AuthEndpoint."""
        return self._endpoint

    @property
    def session_id(self):
        return self._session.session_id

    @property
    def connected_peer_ids(self):
        return tuple(sorted(self._peer_channels))

    @property
    def qualified(self):
        return self._session.qualified

    @property
    def disqualified(self):
        return self._session.disqualified

    # -- peer channels (same dance as AuthenticatedDkgParticipant) -------

    def _check_peer_id(self, peer_id):
        if peer_id not in self._public.participant_ids:
            raise AuthTransportError(
                f"peer {peer_id!r} is not a participant of this "
                f"sharing; refusing a peer channel it could inject "
                f"contributions or complaints on"
            )
        if peer_id == self.participant_id:
            raise AuthTransportError(
                "a participant has no peer channel to itself; its own "
                "subshare is accepted by local loopback"
            )
        return peer_id

    def begin_peer_handshake(self, peer_id, context_id=None,
                             ephemeral_secret=None):
        """Start a handshake to a fellow participant; return the hello."""
        self._check_peer_id(peer_id)
        existing = self._peer_channels.get(peer_id)
        if peer_id in self._peer_pending or (
            existing is not None and not existing.closed
        ):
            raise AuthTransportError(
                f"peer handshake/channel to participant {peer_id} "
                f"already started; one live channel per peer"
            )
        pending = self._endpoint.initiate(
            peer_id, context_id=context_id,
            ephemeral_secret=ephemeral_secret,
        )
        self._peer_pending[peer_id] = pending
        return pending.hello

    def accept_peer_response(self, peer_id, response, aux_rand=None):
        """Verify a peer's response flight; return the confirm flight."""
        pending = self._peer_pending.get(peer_id)
        if pending is None:
            raise AuthTransportError(
                f"begin_peer_handshake({peer_id}) first"
            )
        try:
            return pending.accept_response(response, aux_rand=aux_rand)
        except HandshakeError:
            del self._peer_pending[peer_id]
            raise

    def accept_peer_finished(self, peer_id, finished_frame):
        """Verify a peer's finished frame; register the peer channel."""
        pending = self._peer_pending.get(peer_id)
        if pending is None:
            raise AuthTransportError(
                f"begin_peer_handshake({peer_id}) first"
            )
        try:
            channel = pending.accept_finished(finished_frame)
        except HandshakeError:
            del self._peer_pending[peer_id]
            raise
        del self._peer_pending[peer_id]
        self._register_peer_channel(channel)
        return channel

    def begin_peer_response(self, hello, ephemeral_secret=None,
                            aux_rand=None):
        """Answer a fellow participant's hello; return (pending, response).

        The claimed initiator is not authenticated until
        ``finish_peer_handshake`` verifies its confirm against the
        pinned roster key, so nothing is registered here.
        """
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
        )
        return pending, pending.response

    def finish_peer_handshake(self, pending, confirm):
        """Verify a peer confirm; return (channel, finished frame)."""
        if not isinstance(pending, ResponderHandshake):
            raise AuthTransportError(
                "pending must come from begin_peer_response"
            )
        channel, finished = pending.accept_confirm(confirm)
        try:
            self._check_peer_id(channel.peer_id)
        except AuthTransportError:
            channel.close()
            raise
        self._register_peer_channel(channel)
        return channel, finished

    def _register_peer_channel(self, channel):
        existing = self._peer_channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise AuthTransportError(
                f"participant {channel.peer_id} already has a live "
                f"peer channel; close it before reconnecting"
            )
        self._peer_channels[channel.peer_id] = channel

    def peer_channel_for(self, peer_id):
        """Established channel to a fellow participant, or None."""
        return self._peer_channels.get(peer_id)

    def _require_peer_channel(self, peer_id):
        self._check_peer_id(peer_id)
        channel = self._peer_channels.get(peer_id)
        if channel is None:
            raise AuthTransportError(
                f"no established peer channel to participant {peer_id}; "
                f"complete the peer handshake first"
            )
        return channel

    def _require_all_channels(self):
        return {
            peer_id: self._require_peer_channel(peer_id)
            for peer_id in self._public.participant_ids
            if peer_id != self.participant_id
        }

    def close(self):
        """Close every peer channel, drop its keys, release claim.

        Idempotent. Releasing the endpoint claim (the
        ``_EndpointClaimedAdapter`` behavior) lets the next
        session be constructed on the endpoint and rotation
        adoption proceed; using the adapter after ``close()``
        is caller error.
        """
        for channel in self._peer_channels.values():
            channel.close()
        self._peer_channels.clear()
        super().close()

    # -- round 1: contributions -------------------------------------------

    def prepare_contribution(self, coefficients=None):
        """Build my contribution and register it by local loopback.

        My own commitments enter my transcript and my subshare to
        myself is stored; nothing is sent yet -- ``contribution_frame``
        produces one peer frame at a time, so delivery can stream.
        ``coefficients`` injects delta coefficients for deterministic
        tests only.
        """
        if self._own_contribution is not None:
            raise ReshareTransportError("contribution already prepared")
        contribution = reshare.make_contribution(
            self._public,
            self.participant_id,
            self._session.epoch,
            coefficients=coefficients,
        )
        self._session.add_public_contribution(
            self.participant_id,
            self.session_id,
            contribution.delta_commitments,
        )
        self._commitments[self.participant_id] = (
            contribution.delta_commitments
        )
        self._received[self.participant_id] = contribution.subshare_for(
            self.participant_id
        )
        self._own_contribution = contribution

    def contribution_frame(self, peer_id):
        """My contribution frame for one peer: commitments + its subshare."""
        if self._own_contribution is None:
            raise ReshareTransportError("prepare_contribution first")
        if peer_id in self._contribution_sent:
            raise ReshareTransportError(
                f"contribution frame to participant {peer_id} already "
                f"produced; retransmit the exact frame bytes instead"
            )
        channel = self._require_peer_channel(peer_id)
        self._contribution_sent.add(peer_id)
        return channel.send(
            encode_contribution_message(
                self.session_id,
                self.participant_id,
                peer_id,
                self._own_contribution.delta_commitments,
                self._own_contribution.subshare_for(peer_id),
            )
        )

    def contribution_frames(self, coefficients=None):
        """My contribution as one frame per peer, by recipient id."""
        self.prepare_contribution(coefficients=coefficients)
        return {
            peer_id: self.contribution_frame(peer_id)
            for peer_id in self._public.participant_ids
            if peer_id != self.participant_id
        }

    # -- round 2: complaints ----------------------------------------------

    def complaint_frames(self):
        """Complaint frames for every bad subshare I received.

        Returns ``{peer_id: [frame, ...]}`` (empty when nothing to
        complain about). Each complaint is applied to my own session
        first; if applying one hits the core reveal cap the session
        aborts and no frames are returned -- peers then never see my
        transcript digest and cannot derive either, so the epoch
        fails closed everywhere. Dealers already disqualified locally
        are not complained about again.
        """
        if self._own_digest is not None:
            raise ReshareTransportError(
                "transcript digest already sent; complaint round closed"
            )
        channels = self._require_all_channels()
        frames = {peer_id: [] for peer_id in channels}
        for dealer_id in sorted(self._received):
            if dealer_id == self.participant_id:
                continue
            if dealer_id in self._session.disqualified:
                continue
            if (dealer_id, self.participant_id) in self._complaints_seen:
                continue
            contribution = reshare.ReshareContribution(
                dealer_id=dealer_id,
                session=self.session_id,
                delta_commitments=self._commitments[dealer_id],
                subshares=(),
            )
            if reshare.verify_subshare(
                self._public, contribution, self.participant_id,
                self._received[dealer_id],
            ):
                continue
            revealed = self._received[dealer_id]
            self._complaints_seen.add((dealer_id, self.participant_id))
            self._session.complain(
                dealer_id, self.participant_id, revealed
            )
            message = encode_complaint_message(
                self.session_id, dealer_id, self.participant_id, revealed
            )
            for peer_id, channel in channels.items():
                frames[peer_id].append(channel.send(message))
        return {peer_id: f for peer_id, f in frames.items() if f}

    # -- round 3: transcript agreement and derivation ---------------------

    def transcript_frames(self):
        """My transcript digest as one frame per peer, by recipient id.

        Refuses until a contribution from every participant has
        arrived: a digest over a partial transcript could agree with
        a subgroup and refresh it into a different sharing.
        """
        if self._own_digest is not None:
            raise ReshareTransportError("transcript digest already sent")
        missing = [
            pid for pid in self._public.participant_ids
            if pid not in self._commitments
        ]
        if missing:
            raise ReshareTransportError(
                f"no contribution yet from participants {missing}; "
                f"refusing a transcript digest over a partial round"
            )
        channels = self._require_all_channels()
        self._own_digest = transcript_digest(
            self.session_id,
            self._commitments,
            self._session.disqualified,
            self._session.qualified,
        )
        message = encode_transcript_message(
            self.session_id, self.participant_id, self._own_digest
        )
        return {
            peer_id: channel.send(message)
            for peer_id, channel in channels.items()
        }

    def derive(self):
        """Refresh my share once every participant's digest agrees.

        Returns ``(new_share, new_public)``: same group key, new
        shares/commitments. Any missing or disagreeing digest, or a
        qualified set below threshold, raises ``ReshareAbortError``
        and the old sharing stays in force.
        """
        if self._derived:
            raise ReshareTransportError("share already derived this epoch")
        if self._own_digest is None:
            raise ReshareAbortError(
                "transcript digest not sent yet; old sharing stays "
                "in force"
            )
        missing = [
            pid for pid in self._public.participant_ids
            if pid != self.participant_id and pid not in self._digests
        ]
        if missing:
            raise ReshareAbortError(
                f"no transcript digest from participants {missing}; "
                f"old sharing stays in force"
            )
        disagreeing = [
            pid for pid, digest in self._digests.items()
            if not hmac.compare_digest(digest, self._own_digest)
        ]
        if disagreeing:
            raise ReshareAbortError(
                f"transcript digest disagrees with participants "
                f"{sorted(disagreeing)} (equivocation, partial "
                f"delivery, or unseen complaint); old sharing stays "
                f"in force"
            )
        new_share = self._session.derive_new_share(
            self._share,
            {
                dealer_id: self._received[dealer_id]
                for dealer_id in self._session.qualified
            },
        )
        new_public = self._session.new_public()
        self._derived = True
        return new_share, new_public

    # -- receiving ----------------------------------------------------------

    def receive_frame(self, channel, frame):
        """Decrypt and judge one frame from a fellow participant.

        Returns ``(kind, sender_id)`` with kind ``"contribution"``,
        ``"complaint"``, or ``"transcript"``. The sender is the
        channel's handshake-derived peer id; a message claiming a
        different dealer/complainant/sender, another session, or a
        closed round is refused with the session undisturbed.
        Frame-level defects raise ``FrameRejected`` before any of
        this, exactly as the channel does.
        """
        if self._peer_channels.get(
            getattr(channel, "peer_id", None)
        ) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this participant did not "
                "establish as a peer channel; refusing to attribute "
                "it to any participant"
            )
        message = channel.receive(frame)
        sender_id = channel.peer_id
        if len(message) < 34 or message[0] != _VERSION:
            raise ReshareTransportError("malformed resharing message")
        if not hmac.compare_digest(message[2:34], self.session_id):
            raise ReshareTransportError(
                "message belongs to a different resharing session "
                "(epoch, tier, or sharing mismatch); refusing replay"
            )
        kind = message[1]
        if kind == _TYPE_CONTRIBUTION:
            self._receive_contribution(sender_id, message)
            return "contribution", sender_id
        if kind == _TYPE_COMPLAINT:
            self._receive_complaint(sender_id, message)
            return "complaint", sender_id
        if kind == _TYPE_TRANSCRIPT:
            self._receive_transcript(sender_id, message)
            return "transcript", sender_id
        raise ReshareTransportError(f"unknown resharing message type {kind}")

    def _require_round_open(self, what):
        if self._own_digest is not None:
            raise ReshareTransportError(
                f"{what} arrived after my transcript digest was sent; "
                f"round closed, refusing"
            )

    def _receive_contribution(self, sender_id, message):
        self._require_round_open("contribution")
        threshold = self._public.threshold
        expected = 34 + 8 + 33 * (threshold - 1) + 32
        if len(message) != expected:
            raise ReshareTransportError(
                "contribution message has the wrong length for this "
                "threshold"
            )
        dealer_id = int.from_bytes(message[34:38], "big")
        recipient_id = int.from_bytes(message[38:42], "big")
        if dealer_id != sender_id:
            raise ReshareTransportError(
                f"contribution claims dealer {dealer_id} but arrived "
                f"on participant {sender_id}'s authenticated channel; "
                f"refusing impersonation"
            )
        if recipient_id != self.participant_id:
            raise ReshareTransportError(
                f"contribution is addressed to participant "
                f"{recipient_id}, not me; refusing another "
                f"recipient's subshare"
            )
        commitments = tuple(
            message[42 + 33 * j:42 + 33 * (j + 1)]
            for j in range(threshold - 1)
        )
        subshare = int.from_bytes(message[-32:], "big")
        if subshare >= _N:
            raise ReshareTransportError("subshare is not a scalar in [0, n)")
        # Core validates session, dealer, duplicates, and that every
        # commitment is a curve point; only then is anything stored.
        self._session.add_public_contribution(
            dealer_id, self.session_id, commitments
        )
        self._commitments[dealer_id] = commitments
        self._received[dealer_id] = subshare

    def _receive_complaint(self, sender_id, message):
        self._require_round_open("complaint")
        if len(message) != 34 + 8 + 32:
            raise ReshareTransportError("complaint message has wrong length")
        dealer_id = int.from_bytes(message[34:38], "big")
        complainant_id = int.from_bytes(message[38:42], "big")
        if complainant_id != sender_id:
            raise ReshareTransportError(
                f"complaint claims complainant {complainant_id} but "
                f"arrived on participant {sender_id}'s authenticated "
                f"channel; refusing impersonation"
            )
        if (dealer_id, complainant_id) in self._complaints_seen:
            raise ReshareTransportError(
                "duplicate complaint pair; one reveal is never "
                "counted twice against the cap"
            )
        revealed = int.from_bytes(message[42:], "big")
        if revealed >= _N:
            raise ReshareTransportError(
                "revealed subshare is not a scalar in [0, n)"
            )
        self._complaints_seen.add((dealer_id, complainant_id))
        # Core judges the evidence; hitting the reveal cap aborts
        # this session fail-closed, exactly as in-process.
        self._session.complain(dealer_id, complainant_id, revealed)

    def _receive_transcript(self, sender_id, message):
        if len(message) != 34 + 4 + 32:
            raise ReshareTransportError(
                "transcript message has wrong length"
            )
        claimed = int.from_bytes(message[34:38], "big")
        if claimed != sender_id:
            raise ReshareTransportError(
                f"transcript claims sender {claimed} but arrived on "
                f"participant {sender_id}'s authenticated channel; "
                f"refusing impersonation"
            )
        if sender_id in self._digests:
            raise ReshareTransportError(
                f"duplicate transcript digest from participant {sender_id}"
            )
        self._digests[sender_id] = message[38:]

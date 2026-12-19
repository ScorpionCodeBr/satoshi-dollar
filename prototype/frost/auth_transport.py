"""Authenticated transport for the SATD FROST oracle tiers (Phase 2).

``coordinator.py`` and ``dkg_transport.py`` are session layers over an
abstract transport: every receive call takes a transport-authenticated
sender id as an explicit, caller-asserted parameter, and both modules
record sender authentication itself (mTLS/Noise in production) as not
implemented. This module builds that missing piece as code, over an
emulated in-memory pipe, so the authentication claim can be tested
instead of assumed:

- **Identity roster.** Each participant (the signing coordinator is
  participant 0; oracle signers are 1..7) has a long-term BIP340
  identity keypair. A ``Roster`` pins participant id -> x-only identity
  public key, with a domain-separated roster digest. Identity is the
  pinned key for an id, never a key a peer merely presents.
- **Mutual-authentication handshake** between two endpoints over an
  untrusted byte pipe, four flights: hello (initiator id, intended
  responder id, roster digest, fresh context id, ephemeral ECDH
  public key), response (responder ephemeral key plus its BIP340
  signature over the handshake transcript), confirm (initiator
  signature over the same transcript), and finished (the responder's
  first channel frame, proving it derived the channel keys and
  accepted the confirm). The transcript binds the roster digest, the
  context id, both participant ids in initiator/responder roles, and
  both ephemeral public keys; each signature additionally binds the
  signer's own id and role, so a signature cannot be reflected or
  replayed into another session, roster, pairing, or role. Each side
  verifies the peer signature against the *pinned roster key for the
  claimed id*: claiming another participant's id, or presenting a
  valid key that is not pinned for that id, fails the handshake.
  There is no fallback or unauthenticated mode: a channel object
  exists only after mutual authentication succeeds, and a failed
  handshake attempt is terminal (recovery is a fresh attempt with a
  fresh context and fresh ephemeral keys).
- **Authenticated channel.** Directional encryption/MAC keys come
  from HKDF-SHA256 over the ephemeral ECDH shared point, salted and
  domain-separated by the transcript, so keys are bound to this
  roster, context, pairing, and ephemeral exchange. Frames are
  encrypt-then-MAC (HMAC-SHA256 keystream XOR, HMAC-SHA256 tag over
  the transcript hash, direction, sequence number, length, and
  ciphertext, verified with ``hmac.compare_digest`` before any
  decryption -- the same composition pattern as the share encryption
  in ``dkg_transport.py``). Each direction has its own keys and a
  strict sequence counter starting at 0: replay, duplication,
  reordering past the expected sequence, tampering, truncation,
  trailing data, and frames injected from another channel or session
  all fail closed with ``FrameRejected`` and leave the channel's
  sequence state untouched, so an honest retransmission of the
  expected frame still succeeds. A frame carries no sender field at
  all: the sender identity is ``channel.peer_id``, derived from the
  handshake, never from a caller-supplied value.
- **Emulated adversarial relay.** ``EmulatedRelay`` is an in-memory
  pipe for tests that records frames and can drop, duplicate, hold
  (reorder), and tamper them. It is emulation only -- labelled as
  such wherever it appears -- not sockets, TLS, or Noise.
  ``socket_transport.py`` carries these same flights and frames
  over real TCP (length-prefixed framing, deadlines, fail-closed
  teardown; loopback-proven, still not production transport).
- **Signing-session adapter.** ``AuthenticatedCoordinator`` and
  ``AuthenticatedParticipant`` wire channels to
  ``coordinator.SigningCoordinator`` / ``SigningParticipant`` without
  changing their semantics: the coordinator adapter decrypts a frame
  on one of its established channels and passes ``channel.peer_id``
  as the authenticated signer id. Selecting which connection a frame
  arrived on is routing (like choosing a socket); the identity
  asserted to the coordinator comes only from that connection's
  handshake.
- **DKG-session adapter.** ``AuthenticatedDkgCoordinator`` and
  ``AuthenticatedDkgParticipant`` wire the same channels to
  ``dkg_transport.DkgCoordinator`` / ``DkgParticipantEndpoint``
  without changing their semantics. Participants hold one channel to
  the DKG coordinator (round 1 broadcasts and round 2 share
  submissions in, the round 1 transcript out) and one channel to
  each fellow participant. Share bytes travel sender-to-recipient
  over the peer channel, so the authenticated sender id handed to
  the recipient endpoint is that channel's handshake-derived
  ``peer_id`` -- never the sender id claimed inside the share wire
  message, and never the coordinator vouching for a share it
  forwarded (the coordinator records authenticated submissions for
  routing, equivocation detection, and completion, and retains only
  share wire hashes, exactly as in ``dkg_transport.py``; it cannot
  substitute share bytes a recipient will accept, because recipients
  accept shares only on the sender's own channel, plus their own
  share by local loopback). Complaint-round broadcasts travel
  the same way: a complaint or dealer reveal is framed to every peer
  on the sender's own peer channels -- so each endpoint adjudicates
  it under the sender's handshake identity through its own
  ``dkg.ComplaintSession`` -- with a copy on the coordinator channel
  as the session record; the coordinator never relays broadcasts,
  because a relayed broadcast's claimed complainant/dealer would be
  the coordinator's word, not the sender's. Verdict-digest
  broadcasts travel the same way before finalization: each
  participant frames its digest of the adjudication transcript it
  judged to every peer (coordinator copy as record), and an
  endpoint finalizes only when every participant's digest equals
  its own, so selective broadcast delivery blocks everyone
  fail-closed instead of splitting verdicts; no verdict is
  trusted from the coordinator. Only DKG
  participants (1..7) get registered channels: a fully
  authenticated roster peer outside
  the participant set is refused a channel it could inject DKG
  messages on.
- **Evidence-signing adapter.** ``AuthenticatedEvidenceCoordinator``
  and ``AuthenticatedEvidenceParticipant`` wire the attestation v2
  price-evidence signer (``attestation_v2.py``, spec sections
  5.1/5.3) over the same channels, replacing the collected-setup
  in-process path for distributed signing: the coordinator and
  every selected participant independently prepare (and thereby
  validate) the exact unsigned attestation from the same fields --
  tier, pinned tier keys, vault, type, price, TWAP window, sources,
  and the opt-in policy state / ``P0`` domain -- and derive the
  session message hash from it, so a participant never signs a
  hash it did not itself validate and a coordinator that prepared
  different fields cannot collect partials for them. Each
  participant wraps only its own ``frost.Signer`` (its own share,
  one fresh nonce pair) in a ``SigningParticipant`` bound to that
  hash, tier, group key, session id, and selected signer set; its
  commitment and partial travel only on its own authenticated
  channel, and the coordinator attributes them by
  ``channel.peer_id``, never by the signer id claimed in the wire
  message. Only selected signers get registered channels: an
  impersonator (unpinned key, or another participant's key claimed
  under a selected id) fails the handshake, and a fully
  authenticated roster peer outside the selected set is refused
  registration, so neither can inject a commitment or partial the
  coordinator would attribute to a selected signer -- and the
  coordinator, holding only public parameters, commitments, and
  partials (never shares or nonce secrets), cannot substitute or
  forge a partial for a signer who did not send it, because each
  partial is verified against that signer's verification share on
  receipt and the aggregate only forms from the selected set's
  verified partials. On completion the coordinator assembles the
  attestation through ``attestation_v2.assemble_attestation_v2``
  (the same bytes/format as the in-process signer for the same
  fields and nonce pairs) and, when policy state was supplied,
  re-verifies it through ``verify_attestation_v2`` before handing
  out the result; each participant likewise accepts a result frame
  only if it is bound to its own session/tier/group key/message
  hash and selected set and its signature verifies under the
  pinned tier key over the participant's own prepared hash. The
  selected set is fixed for the session (the coordinator's exact-
  set semantics): price evidence keeps any-``t``-of-7 flexibility
  in choosing the set per session, but a stalled session recovers
  as a fresh session with a possibly different set and fresh nonce
  pairs, never an in-session subset fallback.
- **Outcome-signing adapter.** ``AuthenticatedOutcomeCoordinator``
  and ``AuthenticatedOutcomeParticipant`` wire the threshold
  outcome attestation (``outcome_v2.py``, spec sections 4.2/5.3)
  over the same channels, replacing the collected-setup in-process
  path for distributed signing. Announcement: each designated
  signer generates its own per-step nonce pairs, holds only its
  own share and pairs, and publishes only commitments on its own
  authenticated channel; the coordinator (public data only, no
  share and no nonce pair) aggregates them through
  ``outcome_v2.build_outcome_announcement`` into the identical
  ``OutcomeAnnouncement`` the in-process creator derives for the
  same pairs, and each participant accepts the announcement only
  after rebuilding it from its commitments (``R_m``/``T(m)``
  recomputed for every step) and checking its own commitments.
  Signing: the coordinator sends the price evidence plus the
  policy inputs (breaker, maturity, quorum, ``now``; tier keys
  stay pinned at construction, never wire-supplied) and every
  designated participant independently runs the exact
  ``outcome_v2.verified_outcome_evidence_or_refuse`` gate -- tier
  match, ``verify_attestation_v2``, ``default`` refused, step
  derivation -- before burning or signing, so unverified evidence
  burns nothing. A participant burns its step (durably first,
  when its opt-in per-signer burn store is configured) before
  producing its partial, pins the first outcome it partials for,
  and never re-signs a burned step: an identical re-request after
  release re-releases the recorded outcome byte-identically
  without re-signing, a conflicting outcome is refused, and a
  burned-but-unreleased step never signs again. Only designated
  signers get registered channels; sender attribution is
  ``channel.peer_id``, never the wire-claimed signer id; the
  coordinator verifies each partial against that signer's
  verification share on receipt (invalid partial or equivocation
  aborts naming the signer), aggregates, and self-verifies
  through ``verify_outcome_v2`` before releasing a result that is
  byte-identical to the in-process signer's for the same
  announcement, evidence, and nonce pairs. Wire messages are
  strict canonical JSON binding session, tier, group key,
  announcement fingerprint, step, and outcome message, so frames
  cannot be replayed across announcements, steps, or sessions.
  The designated announced set and its liveness tradeoff are
  unchanged: only the announced ``t`` signers can sign.
- **Durable endpoint injection.** Every application adapter above
  (and ``AuthenticatedReshareParticipant`` in
  ``reshare_transport.py``) accepts an optional ``endpoint=``: the
  caller's durable ``AuthEndpoint`` -- roster-state store,
  monotonic anchor, adopted rotation certificates, quarantine
  state, ephemeral-reuse tracking -- that this one session runs
  on, reused sequentially across sessions. The endpoint must
  match the supplied identity (participant id and identity key)
  and pin the same roster digest as the supplied roster, and a
  quarantined endpoint refuses adapter construction immediately;
  ``endpoint=None`` (the default) builds a fresh in-memory
  endpoint, exactly as before. One live adapter per endpoint at
  a time is enforced by an in-process endpoint claim taken at
  adapter construction (a second adapter on the same endpoint
  refuses while the first is live; ``close()`` or dropping the
  adapter releases the claim), and rotation adoption / chain
  import refuse while a claim is live, even before any
  handshake, as they already did while channels/handshakes are
  live. Cross-process exclusion sits one layer down, at the
  durable files themselves: opening or creating the roster-state
  store or the monotonic anchor takes ownership of that file
  (``owner_lock.py``, a non-blocking advisory flock held for
  the store/anchor object's lifetime), so a second process
  opening the same store/anchor -- to build an endpoint, run an
  adapter, or adopt a rotation -- fails closed immediately
  instead of operating on one durable identity concurrently.
  Ownership is released by ``AuthEndpoint.close()`` (or closing
  the store/anchor), dropping the last owning object, or
  process exit/crash; an adapter's ``close()`` ends only its
  in-process claim, not the endpoint's ownership between
  sessions.

Honest limits: this is a custom, unaudited crypto composition
(ephemeral secp256k1 ECDH reusing ``frost.bip340`` point arithmetic,
HKDF-SHA256, HMAC keystream/MAC, BIP340 transcript signatures) in
pure Python -- neither constant-time nor fast -- and production needs
an audited transport (Noise/mTLS) with reviewed key handling. This
module's own pipe is an emulated in-memory relay;
``socket_transport.py`` adds loopback-proven TCP framing, deadlines,
and fail-closed teardown around the same bytes (the signing, DKG,
evidence, and outcome adapters are all driven over loopback
sockets in tests), but retransmission beyond a manual
last-frame primitive (`SocketConnection.resend_last_frame()` --
no ACK/NACK protocol, no automatic retransmission, no
multi-frame buffer), reconnection beyond the manual
primitives (``SocketConnection.reconnect()`` on a closed
``connect``-created connection, plus the opt-in bounded
caller-driven ``reconnect_with_backoff()`` retrying it with a
deterministic capped exponential delay schedule: fresh
handshake to the same pinned peer on every attempt -- an
impersonator just fails it each time -- nothing resent
automatically; no background thread, no automatic
reconnection on send/receive failure,
pooling only as the opt-in caller-driven ``SocketConnectionPool``
(bounded idle connections per pinned peer, optional idle expiry,
exclusive checkout; closed/buffered-message/expired connections
discarded, never pooled; no background thread, no health-check ping on
checkout so liveness is unproven and a stale connection may fail
fail-closed on first use for the caller to discard and retry, no automatic
reconnection or replacement; borrowers share one authenticated session
-- sequences, session keys, retained last frame, and counters carry
over -- so pool only within one trust/application context), no session
resumption/replay), and production connection management remain
deployment
work, as do identity-key provisioning and revocation (the roster
is pinned in code here; who pins it, and how a compromised
identity key is replaced, is an operational decision this module
cannot make). Identity-key rotation certificates
(``roster_rotation.py``) can be adopted by a live endpoint between
sessions via ``AuthEndpoint.apply_roster_rotation``, but that
proves continuity, not legitimacy: a compromised old key rotates
to the attacker just as validly, a lost key cannot rotate, there
is no revocation or membership change, and agreement on which
certificate chain is current is deployment work. Adopted roster
state is durable only when the endpoint opts into the roster-state
store (``roster_state.py``): then each adopted certificate is
persisted atomically before it takes effect in memory and restore
re-verifies the chain from genesis. With the separate monotonic
anchor (``roster_anchor.py``) also attached, rolling the store
file alone back to an older valid state is detected on restore
and the current chain can be re-imported from any honest peer
(``export_roster_chain``/``import_roster_chain``); rolling back
both files, or every peer, remains undetectable without a truly
external witness, and the identity secret is never persisted. Without a store, endpoint
state (including the local ephemeral-reuse guard and any adopted
roster epoch) is in-memory only, so rolling an endpoint back to
saved pre-rotation state revives the pre-rotation roster. The
coordinators remain single points for liveness, not safety: the
signing coordinator (and the evidence coordinator built on it)
holds only public data and partials and now also
identity/channel keys for its own connections, but no shares or
nonce secrets, so it still cannot forge a signature or a partial
for a signer who did not send one; the DKG
coordinator holds public round 1 data, share wire hashes, and its
own identity/channel keys, but no transport secret, share, or
polynomial, so it cannot decrypt a share or forge a contribution,
and its completion still means shares were submitted, not that
recipients accepted them; the outcome coordinator holds public
announcement data, evidence, and partials, but no share or nonce
pair, so it cannot forge a partial or an outcome, and each
designated participant's burns are durable only when it opts into
its per-signer burn store (in-memory otherwise, with the store's
checksum/rollback limits from ``outcome_v2.py``). The outcome
signing request carries the policy inputs the participant verifies
evidence against; a deployment participant must check them against
its own authoritative vault state and wall clock rather than
trusting the coordinator's values. Any coordinator can stall or
censor a session.
Complaint adjudication is wired over these channels
(``dkg.ComplaintSession`` at the coordinator and independently at
every endpoint, complaint/reveal broadcasts on the sender's peer
channels with a coordinator copy), and verdict-digest agreement
gates finalization on every participant having judged the same
adjudication transcript, but a valid reveal proves the dealer
can produce the promised share, not what it sent privately,
agreement proves the same transcript view rather than private
delivery, and a participant withholding its verdict digest
blocks finalization for everyone (abort/restart is the griefing
bound; there is no dropout recovery).
Injected identity secrets, ephemeral secrets, context ids, and
signature aux randomness are deterministic test fixtures only --
anyone holding an identity secret *is* that participant.
Signet/test design only -- no mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import weakref
from dataclasses import dataclass, field

import attestation_v2
import coordinator
import dkg_transport
import frost
import outcome_v2

_bip340 = frost.bip340
_N = frost._N

__all__ = [
    "AuthTransportError",
    "HandshakeError",
    "FrameRejected",
    "Identity",
    "generate_identity",
    "Roster",
    "roster_digest",
    "AuthEndpoint",
    "InitiatorHandshake",
    "ResponderHandshake",
    "AuthenticatedChannel",
    "EmulatedRelay",
    "AuthenticatedCoordinator",
    "AuthenticatedParticipant",
    "AuthenticatedDkgCoordinator",
    "AuthenticatedDkgParticipant",
    "AuthenticatedEvidenceCoordinator",
    "AuthenticatedEvidenceParticipant",
    "AuthenticatedOutcomeCoordinator",
    "AuthenticatedOutcomeParticipant",
    "encode_outcome_announcement_commitments",
    "encode_outcome_announcement",
    "encode_outcome_signing_request",
    "encode_outcome_partial",
    "encode_outcome_re_release",
    "encode_outcome_result",
    "decode_outcome_message",
    "COORDINATOR_ID",
    "MAX_PLAINTEXT_BYTES",
]

#: Participant id of the signing-session coordinator in the roster.
#: Oracle signers keep their FROST ids 1..7.
COORDINATOR_ID = 0

#: Largest plaintext one frame carries. Coordinator wire messages are
#: a few hundred bytes; the cap exists so a hostile length field
#: cannot make a receiver buffer or keystream unbounded data.
MAX_PLAINTEXT_BYTES = 1_048_576

_MAGIC = b"SAT1"
_TYPE_HELLO = 0x01
_TYPE_RESPONSE = 0x02
_TYPE_CONFIRM = 0x03
_TYPE_FRAME = 0x10

_ROSTER_TAG = b"SATD-AUTH/roster-v1"
_TRANSCRIPT_TAG = b"SATD-AUTH/handshake-transcript-v1"
_SIGNATURE_TAG = b"SATD-AUTH/handshake-signature-v1"
_CHANNEL_KDF_TAG = b"SATD-AUTH/channel-keys-v1"
_KEYSTREAM_TAG = b"SATD-AUTH/frame-keystream-v1"
_FRAME_MAC_TAG = b"SATD-AUTH/frame-mac-v1"
_FINISHED_PAYLOAD_TAG = b"SATD-AUTH/finished-v1"

_ROLE_INITIATOR = b"initiator"
_ROLE_RESPONDER = b"responder"

# Fixed handshake flight layouts (all integers big-endian):
#   hello:    magic(4) type(1) context(32) initiator_id(4)
#             responder_id(4) roster_digest(32) ephemeral(33)
#   response: hello fields with the responder ephemeral key, plus
#             the responder transcript signature(64)
#   confirm:  magic(4) type(1) context(32) initiator_id(4)
#             responder_id(4) roster_digest(32) initiator_ephemeral(33)
#             responder_ephemeral(33) initiator signature(64)
#   frame:    magic(4) type(1) sequence(8) ciphertext_length(4)
#             ciphertext(N) mac(32)
_HELLO_LENGTH = 4 + 1 + 32 + 4 + 4 + 32 + 33
_RESPONSE_LENGTH = _HELLO_LENGTH + 64
_CONFIRM_LENGTH = 4 + 1 + 32 + 4 + 4 + 32 + 33 + 33 + 64
_FRAME_HEADER_LENGTH = 4 + 1 + 8 + 4
_MAC_LENGTH = 32

_MAX_SEQUENCE = (1 << 64) - 1


class AuthTransportError(ValueError):
    """An authenticated-transport rule was violated; fail closed."""


class HandshakeError(AuthTransportError):
    """Mutual authentication failed; no channel was established.

    The handshake attempt is terminal: retrying means a fresh attempt
    with a fresh context id and fresh ephemeral keys, never resuming
    a failed one.
    """


class FrameRejected(AuthTransportError):
    """A channel frame was rejected; the channel is undisturbed.

    Replay, reordering past the expected sequence, tampering,
    truncation, and cross-channel/cross-session injection all land
    here. The expected sequence does not advance, so an honest
    retransmission of the expected frame can still succeed; junk
    frames cannot abort an honest channel (denial of service only,
    which no transport can prevent).
    """


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_participant_id(value, what="participant_id"):
    if not _is_int(value) or not 0 <= value <= 0xFFFFFFFF:
        raise AuthTransportError(
            f"{what} must be an integer in [0, 2^32 - 1]"
        )
    return value


def _check_secret_scalar(value, what):
    if not _is_int(value) or not 1 <= value <= _N - 1:
        raise AuthTransportError(f"{what} must be an integer in [1, n-1]")
    return value


def _hkdf_sha256(ikm, salt, info, length):
    """HKDF-SHA256 extract+expand (RFC 5869), as in dkg_transport.py."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(
            prk, block + info + bytes([counter]), hashlib.sha256
        ).digest()
        output += block
        counter += 1
    return output[:length]


# ---------------------------------------------------------------------------
# Identities and the pinned roster.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """One participant's long-term identity keypair.

    ``secret`` is the 32-byte BIP340 secret; ``pubkey`` is the x-only
    public key a roster pins for ``participant_id``. Holding the
    secret *is* being that participant: it never appears in a
    handshake flight or frame.
    """

    participant_id: int
    secret: bytes = field(repr=False)

    def __post_init__(self):
        _check_participant_id(self.participant_id)
        if not isinstance(self.secret, bytes) or len(self.secret) != 32:
            raise AuthTransportError("identity secret must be 32 bytes")
        _check_secret_scalar(
            int.from_bytes(self.secret, "big"), "identity secret"
        )
        # Cached: deriving it is a point multiplication, and the
        # pure-Python arithmetic here is slow.
        object.__setattr__(
            self, "_pubkey", _bip340.pubkey_from_secret(self.secret)
        )

    @property
    def pubkey(self):
        """32-byte x-only identity public key."""
        return self._pubkey


def generate_identity(participant_id, secret=None):
    """A fresh identity for ``participant_id``.

    ``secret`` (32 bytes) may be injected for deterministic tests
    only; the default is secure randomness. Provisioning -- who
    generates identity keys, where secrets live, how they rotate or
    are revoked -- is deployment work, not done here.
    """
    _check_participant_id(participant_id)
    if secret is None:
        while True:
            candidate = secrets.token_bytes(32)
            if 1 <= int.from_bytes(candidate, "big") <= _N - 1:
                secret = candidate
                break
    return Identity(participant_id=participant_id, secret=bytes(secret))


def _validate_roster_keys(identity_pubkeys):
    if not isinstance(identity_pubkeys, dict) or len(identity_pubkeys) < 2:
        raise AuthTransportError(
            "identity_pubkeys must pin at least two participants"
        )
    validated = {}
    for participant_id, pubkey in identity_pubkeys.items():
        _check_participant_id(participant_id)
        if not isinstance(pubkey, bytes) or len(pubkey) != 32:
            raise AuthTransportError(
                f"identity public key of participant {participant_id} "
                "must be 32 bytes (x-only)"
            )
        if _bip340._lift_x(int.from_bytes(pubkey, "big")) is None:
            raise AuthTransportError(
                f"identity public key of participant {participant_id} "
                "is not a curve point"
            )
        validated[participant_id] = pubkey
    if len(set(validated.values())) != len(validated):
        raise AuthTransportError(
            "identity public keys must be distinct per participant; a "
            "shared key would let one secret holder be two participants"
        )
    return validated


def _digest_of(validated_pubkeys):
    hasher = hashlib.sha256()
    hasher.update(_ROSTER_TAG)
    hasher.update(b"\x00")
    hasher.update(len(validated_pubkeys).to_bytes(4, "big"))
    for participant_id in sorted(validated_pubkeys):
        hasher.update(participant_id.to_bytes(4, "big"))
        hasher.update(validated_pubkeys[participant_id])
    return hasher.digest()


def roster_digest(identity_pubkeys):
    """Domain-separated SHA-256 over sorted ids + identity pubkeys."""
    return _digest_of(_validate_roster_keys(identity_pubkeys))


class Roster:
    """Pinned participant id -> identity public key mapping.

    The roster is the trust root of the handshake: a peer is who the
    roster says its id's key is, and the roster digest is bound into
    every handshake transcript, so two endpoints pinning different
    rosters (for example an attacker roster pinning the attacker's
    key under a victim's id) cannot complete a handshake.
    """

    def __init__(self, identity_pubkeys):
        self._pubkeys = _validate_roster_keys(identity_pubkeys)
        self._digest = _digest_of(self._pubkeys)

    @classmethod
    def from_identities(cls, identities):
        """Roster pinning each identity's public key under its id."""
        pubkeys = {}
        for identity in identities:
            if not isinstance(identity, Identity):
                raise AuthTransportError("identities must be Identity values")
            if identity.participant_id in pubkeys:
                raise AuthTransportError(
                    f"duplicate identity for participant "
                    f"{identity.participant_id}"
                )
            pubkeys[identity.participant_id] = identity.pubkey
        return cls(pubkeys)

    @property
    def digest(self):
        return self._digest

    @property
    def participant_ids(self):
        return tuple(sorted(self._pubkeys))

    def __contains__(self, participant_id):
        return participant_id in self._pubkeys

    def pubkey_for(self, participant_id):
        """Pinned identity public key for an id; refuses unknown ids."""
        try:
            return self._pubkeys[participant_id]
        except KeyError:
            raise AuthTransportError(
                f"participant {participant_id!r} is not in the roster"
            ) from None


# ---------------------------------------------------------------------------
# Handshake transcript, signatures, and channel keys.
# ---------------------------------------------------------------------------


def _transcript_bytes(roster_digest_value, context_id, initiator_id,
                      responder_id, initiator_ephemeral,
                      responder_ephemeral):
    return b"".join(
        [
            _TRANSCRIPT_TAG,
            b"\x00",
            roster_digest_value,
            context_id,
            initiator_id.to_bytes(4, "big"),
            responder_id.to_bytes(4, "big"),
            initiator_ephemeral,
            responder_ephemeral,
        ]
    )


def _transcript_hash(*args):
    return hashlib.sha256(_transcript_bytes(*args)).digest()


def _signature_message(transcript_hash, signer_id, role):
    """32-byte message one side signs to authenticate the transcript.

    Binding the signer's own id and role prevents reflection: the
    responder's signature can never be presented as the initiator's,
    even between the same pair in the opposite direction.
    """
    return hashlib.sha256(
        _SIGNATURE_TAG
        + b"\x00"
        + transcript_hash
        + signer_id.to_bytes(4, "big")
        + role
        + b"\x00"
    ).digest()


def _sign_transcript(identity, transcript_hash, role, aux_rand):
    return _bip340.schnorr_sign(
        identity.secret,
        _signature_message(transcript_hash, identity.participant_id, role),
        aux_rand=aux_rand,
    )


def _verify_transcript_signature(pinned_pubkey, transcript_hash, signer_id,
                                 role, signature):
    return _bip340.schnorr_verify(
        pinned_pubkey,
        _signature_message(transcript_hash, signer_id, role),
        signature,
    )


def _channel_keys(shared_point, transcript_hash, roster_digest_value,
                  context_id, initiator_id, responder_id,
                  initiator_ephemeral, responder_ephemeral):
    """Directional (enc, mac) key pairs from the ECDH shared point.

    HKDF-SHA256 with the transcript hash as salt and a
    domain-separated info string re-binding the full handshake
    context, split into initiator->responder and responder->initiator
    encryption and MAC keys, so a frame can never verify in the
    opposite direction or in another session.
    """
    if shared_point is None:
        raise HandshakeError(
            "ECDH shared secret is the point at infinity; handshake refused"
        )
    info = b"".join(
        [
            _CHANNEL_KDF_TAG,
            b"\x00",
            roster_digest_value,
            context_id,
            initiator_id.to_bytes(4, "big"),
            responder_id.to_bytes(4, "big"),
            initiator_ephemeral,
            responder_ephemeral,
        ]
    )
    material = _hkdf_sha256(
        ikm=frost._encode_point(shared_point),
        salt=transcript_hash,
        info=info,
        length=128,
    )
    return (
        (material[0:32], material[32:64]),    # initiator -> responder
        (material[64:96], material[96:128]),  # responder -> initiator
    )


def _keystream(encryption_key, sequence, length):
    """HMAC-SHA256 keystream blocks for one frame.

    The sequence number is part of every block input and the
    encryption key is unique to this channel and direction, so a
    keystream block is never reused within a channel (the same
    construction as the share encryption in ``dkg_transport.py``,
    there with a single block at counter 0).
    """
    output = b""
    counter = 0
    while len(output) < length:
        output += hmac.new(
            encryption_key,
            _KEYSTREAM_TAG
            + b"\x00"
            + sequence.to_bytes(8, "big")
            + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        counter += 1
    return output[:length]


# ---------------------------------------------------------------------------
# The authenticated channel.
# ---------------------------------------------------------------------------


class AuthenticatedChannel:
    """One mutually authenticated, encrypted, sequenced channel.

    Instances are handed out only by a successful handshake; the
    adapters accept no channel they did not establish that way.
    ``peer_id`` is
    the authenticated identity of the other end, derived from the
    handshake against the pinned roster -- frames carry no sender
    field, so nothing a sender writes can change it.
    """

    def __init__(self, *, local_id, peer_id, roster_digest_value,
                 transcript_hash, send_keys, receive_keys,
                 send_sequence=0, receive_sequence=0):
        self._local_id = local_id
        self._peer_id = peer_id
        self._roster_digest = roster_digest_value
        self._transcript_hash = transcript_hash
        self._send_encryption_key, self._send_mac_key = send_keys
        self._receive_encryption_key, self._receive_mac_key = receive_keys
        self._send_sequence = send_sequence
        self._receive_sequence = receive_sequence
        self._closed = False

    @property
    def local_id(self):
        return self._local_id

    @property
    def peer_id(self):
        """Authenticated identity of the peer, from the handshake."""
        return self._peer_id

    @property
    def roster_digest(self):
        return self._roster_digest

    @property
    def transcript_hash(self):
        return self._transcript_hash

    @property
    def closed(self):
        return self._closed

    @property
    def next_send_sequence(self):
        return self._send_sequence

    @property
    def next_receive_sequence(self):
        return self._receive_sequence

    def close(self):
        """Close the channel and drop its keys; further use refuses."""
        self._closed = True
        self._send_encryption_key = None
        self._send_mac_key = None
        self._receive_encryption_key = None
        self._receive_mac_key = None

    def _frame_mac(self, mac_key, sender_id, recipient_id, sequence,
                   ciphertext):
        return hmac.new(
            mac_key,
            b"".join(
                [
                    _FRAME_MAC_TAG,
                    b"\x00",
                    self._transcript_hash,
                    sender_id.to_bytes(4, "big"),
                    recipient_id.to_bytes(4, "big"),
                    sequence.to_bytes(8, "big"),
                    len(ciphertext).to_bytes(4, "big"),
                    ciphertext,
                ]
            ),
            hashlib.sha256,
        ).digest()

    def send(self, plaintext):
        """Encrypt+MAC one plaintext into a frame for the untrusted pipe."""
        if self._closed:
            raise AuthTransportError("channel is closed")
        if not isinstance(plaintext, (bytes, bytearray)):
            raise AuthTransportError("plaintext must be bytes")
        plaintext = bytes(plaintext)
        if len(plaintext) > MAX_PLAINTEXT_BYTES:
            raise AuthTransportError(
                f"plaintext exceeds {MAX_PLAINTEXT_BYTES} bytes"
            )
        if self._send_sequence > _MAX_SEQUENCE:
            raise AuthTransportError(
                "sequence space exhausted; a fresh handshake is required"
            )
        sequence = self._send_sequence
        keystream = _keystream(
            self._send_encryption_key, sequence, len(plaintext)
        )
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream, strict=True))
        mac = self._frame_mac(
            self._send_mac_key, self._local_id, self._peer_id,
            sequence, ciphertext,
        )
        self._send_sequence += 1
        return b"".join(
            [
                _MAGIC,
                bytes([_TYPE_FRAME]),
                sequence.to_bytes(8, "big"),
                len(ciphertext).to_bytes(4, "big"),
                ciphertext,
                mac,
            ]
        )

    def receive(self, frame):
        """Verify, sequence-check, and decrypt one frame.

        Returns the plaintext. Any defect -- malformed, truncated,
        trailing data, wrong sequence (replay/reorder/gap), MAC
        mismatch (tamper or a frame from another channel/session) --
        raises ``FrameRejected`` before decryption and leaves the
        expected sequence unchanged.
        """
        if self._closed:
            raise AuthTransportError("channel is closed")
        if not isinstance(frame, (bytes, bytearray)):
            raise FrameRejected("frame must be bytes")
        frame = bytes(frame)
        if len(frame) < _FRAME_HEADER_LENGTH + _MAC_LENGTH:
            raise FrameRejected("frame is truncated")
        if frame[:4] != _MAGIC or frame[4] != _TYPE_FRAME:
            raise FrameRejected("frame has a bad magic or type")
        sequence = int.from_bytes(frame[5:13], "big")
        length = int.from_bytes(frame[13:17], "big")
        if length > MAX_PLAINTEXT_BYTES:
            raise FrameRejected("frame length exceeds the maximum")
        if len(frame) != _FRAME_HEADER_LENGTH + length + _MAC_LENGTH:
            raise FrameRejected(
                "frame length does not match its header "
                "(truncated or trailing data)"
            )
        if sequence != self._receive_sequence:
            raise FrameRejected(
                f"frame sequence {sequence} is not the expected "
                f"{self._receive_sequence} (replay, duplication, or "
                "reordering past the expected frame)"
            )
        ciphertext = frame[_FRAME_HEADER_LENGTH:_FRAME_HEADER_LENGTH + length]
        mac = frame[_FRAME_HEADER_LENGTH + length:]
        expected_mac = self._frame_mac(
            self._receive_mac_key, self._peer_id, self._local_id,
            sequence, ciphertext,
        )
        if not hmac.compare_digest(expected_mac, mac):
            raise FrameRejected(
                "frame MAC verification failed (tampered frame, or a "
                "frame from another channel/session/direction)"
            )
        keystream = _keystream(
            self._receive_encryption_key, sequence, length
        )
        plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream, strict=True))
        self._receive_sequence += 1
        return plaintext


# ---------------------------------------------------------------------------
# Handshake state machines.
# ---------------------------------------------------------------------------


def _parse_hello_like(frame, expected_type, expected_length, what):
    if not isinstance(frame, (bytes, bytearray)):
        raise HandshakeError(f"{what} must be bytes")
    frame = bytes(frame)
    if len(frame) != expected_length:
        raise HandshakeError(
            f"{what} must be exactly {expected_length} bytes "
            "(truncated or trailing data)"
        )
    if frame[:4] != _MAGIC or frame[4] != expected_type:
        raise HandshakeError(f"{what} has a bad magic or type")
    return frame


def _hello_fields(frame):
    return {
        "context_id": frame[5:37],
        "initiator_id": int.from_bytes(frame[37:41], "big"),
        "responder_id": int.from_bytes(frame[41:45], "big"),
        "roster_digest": frame[45:77],
        "ephemeral": frame[77:110],
    }


def _encode_hello_like(message_type, context_id, initiator_id,
                       responder_id, roster_digest_value, ephemeral,
                       signature=None):
    parts = [
        _MAGIC,
        bytes([message_type]),
        context_id,
        initiator_id.to_bytes(4, "big"),
        responder_id.to_bytes(4, "big"),
        roster_digest_value,
        ephemeral,
    ]
    if signature is not None:
        parts.append(signature)
    return b"".join(parts)


class AuthEndpoint:
    """One participant's transport endpoint: identity plus pinned roster.

    The endpoint deliberately does not require its own identity key
    to match the roster pin: authentication is the *peer's* check of
    the transcript signature against the pinned key, and an endpoint
    holding a wrong or unpinned key for its claimed id simply fails
    every handshake (which is exactly what an impersonator with its
    own key experiences). ``identity_matches_roster`` lets an honest
    deployment fail fast on misprovisioning instead.

    The endpoint remembers the ephemeral public keys it has used and
    refuses reuse: an ephemeral secret must never serve two
    handshakes. That state is in-memory only.

    ``roster_epoch`` is the epoch of the pinned roster in the
    ``roster_rotation.py`` chain (genesis is 0, the default, so
    existing construction is unchanged). A deployment that pins a
    successor roster directly must pass its epoch, or rotation
    certificates will be judged against the wrong epoch and refused.
    ``apply_roster_rotation`` adopts a verified successor roster
    (and, for a self-rotation, the successor identity) between
    sessions; see its docstring for the rules and honest limits.

    ``roster_store`` optionally attaches a durable roster-state
    store (``roster_state.RosterStateStore``, accepted duck-typed
    because that module imports this one): its current roster and
    epoch must match ``roster``/``roster_epoch`` exactly, and
    ``apply_roster_rotation`` then persists each adopted
    certificate through the store before the in-memory adoption
    takes effect. Prefer ``from_roster_store`` (or the
    ``roster_state`` create/restore helpers), which also require
    the identity to match the stored roster pin. Without a store,
    adoption is in-memory only, exactly as before.

    ``roster_anchor`` optionally attaches a durable monotonic
    anchor (``roster_anchor.RosterAnchor``, duck-typed for the
    same reason, kept in a separate file from the store): the
    highest epoch/roster/chain digest observed, bound to one
    genesis digest. Adoption and chain import then observe the
    new epoch in the anchor after any store persist and before
    the in-memory swap, and ``from_roster_store``/the
    ``roster_state`` restore helper check the stored state
    against the anchor and refuse a rolled-back or forked store
    before the endpoint exists. Plain construction with an
    anchor ahead of (or forked at) this endpoint's epoch is the
    recovery path, not a serving path: the endpoint is
    quarantined (``roster_recovery_required``; handshakes and
    single-certificate adoption refuse) until
    ``import_roster_chain`` brings it to at least the anchored
    epoch. An anchor needs the genesis roster and certificate
    history to compute chain digests, so it requires either a
    store carrying them or a genesis (epoch 0) pin; a directly
    pinned successor roster without its chain refuses an anchor
    rather than guessing. Without an anchor, behavior is
    exactly as before.

    One live application adapter per endpoint is enforced, not
    caller discipline: constructing an adapter (signing, DKG,
    evidence, outcome, reshare) claims this endpoint for that
    adapter's lifetime, a second adapter construction on the
    same endpoint refuses while the first is live, and rotation
    adoption / chain import refuse while a claim is live -- even
    before the adapter starts a handshake -- because the
    adapter's session state was derived from the roster it was
    constructed under. The claim ends when the adapter's
    ``close()`` is called or the adapter is dropped and
    collected (the endpoint holds only a weak reference to it;
    ``adapter_claim_live`` reports whether a claim is held).
    The claim itself is in-process; cross-process exclusion is
    the durable files' ownership (``owner_lock.py``): the
    attached store/anchor objects own their files from
    open/create until closed or dropped, so a second process
    opening the same files refuses, while objects for the same
    file inside one process share ownership and the claim above
    still governs adapters. ``close()`` on the endpoint ends
    its serving life and releases that ownership; an adapter's
    ``close()`` does not, because the endpoint remains the
    durable identity between sessions.
    """

    def __init__(self, identity, roster, roster_epoch=0,
                 roster_store=None, roster_anchor=None):
        if not isinstance(identity, Identity):
            raise AuthTransportError("identity must be an Identity value")
        if not isinstance(roster, Roster):
            raise AuthTransportError("roster must be a Roster value")
        if not _is_int(roster_epoch) or not (
            0 <= roster_epoch <= (1 << 64) - 1
        ):
            raise AuthTransportError(
                "roster_epoch must be an integer in [0, 2^64 - 1]"
            )
        if roster_store is not None:
            store_roster = getattr(roster_store, "roster", None)
            store_epoch = getattr(roster_store, "epoch", None)
            if (
                not isinstance(store_roster, Roster)
                or not _is_int(store_epoch)
                or not callable(
                    getattr(roster_store, "append_certificate", None)
                )
            ):
                raise AuthTransportError(
                    "roster_store must be a roster_state."
                    "RosterStateStore (roster, epoch, and "
                    "append_certificate)"
                )
            if store_epoch != roster_epoch or not hmac.compare_digest(
                store_roster.digest, roster.digest
            ):
                raise AuthTransportError(
                    "roster_store state (epoch "
                    f"{store_epoch}) does not match the roster/"
                    f"epoch this endpoint pins (epoch "
                    f"{roster_epoch}); refusing to bind an endpoint "
                    "to a store holding a different chain -- "
                    "restore the endpoint from the store instead"
                )
        for attached, what in (
            (roster_store, "roster_store"),
            (roster_anchor, "roster_anchor"),
        ):
            if attached is not None and getattr(
                attached, "closed", False
            ):
                raise AuthTransportError(
                    f"{what} is closed; its cross-process "
                    "ownership was released and another process "
                    "may own the file now -- reopen it instead "
                    "of building an endpoint on a closed object"
                )
        # Genesis roster + accepted certificate history, when
        # known: from the store (which re-verified the chain on
        # load), or trivially at a genesis pin. A directly
        # pinned successor roster without a store has unknown
        # history, so chain export/import and anchoring refuse
        # rather than guessing a chain digest.
        genesis_roster = None
        certificates = None
        if roster_store is not None:
            store_genesis = getattr(roster_store, "genesis_roster", None)
            store_certificates = getattr(
                roster_store, "certificates", None
            )
            if isinstance(store_genesis, Roster) and isinstance(
                store_certificates, (tuple, list)
            ):
                if len(store_certificates) != roster_epoch:
                    raise AuthTransportError(
                        "roster_store certificate history does not "
                        "match its epoch; refusing to bind an "
                        "endpoint to an inconsistent store"
                    )
                genesis_roster = store_genesis
                certificates = tuple(store_certificates)
        elif roster_epoch == 0:
            genesis_roster = roster
            certificates = ()
        recovery_required = False
        if roster_anchor is not None:
            anchor_epoch = getattr(roster_anchor, "epoch", None)
            anchor_genesis = getattr(
                roster_anchor, "genesis_digest", None
            )
            anchor_roster_digest = getattr(
                roster_anchor, "roster_digest", None
            )
            anchor_chain_digest = getattr(
                roster_anchor, "chain_digest", None
            )
            if (
                not _is_int(anchor_epoch)
                or not 0 <= anchor_epoch <= (1 << 64) - 1
                or not all(
                    isinstance(value, bytes) and len(value) == 32
                    for value in (
                        anchor_genesis, anchor_roster_digest,
                        anchor_chain_digest,
                    )
                )
                or not callable(getattr(roster_anchor, "check", None))
                or not callable(getattr(roster_anchor, "observe", None))
            ):
                raise AuthTransportError(
                    "roster_anchor must be a roster_anchor."
                    "RosterAnchor (epoch, genesis_digest, "
                    "roster_digest, chain_digest, check, and "
                    "observe)"
                )
            if genesis_roster is None:
                raise AuthTransportError(
                    "roster_anchor requires the genesis roster and "
                    "certificate history (a roster_state store, or "
                    "a genesis epoch-0 pin) to compute chain "
                    "digests; refusing to anchor a directly "
                    "pinned successor roster whose chain this "
                    "endpoint does not hold"
                )
            if not hmac.compare_digest(
                anchor_genesis, genesis_roster.digest
            ):
                raise AuthTransportError(
                    "roster_anchor is bound to a different genesis "
                    "roster than this endpoint pins; refusing to "
                    "bind an anchor provisioned for another roster"
                )
            # Plain construction is the recovery path: an anchor
            # ahead of this epoch (rolled-back state) or forked
            # at it quarantines the endpoint from handshakes
            # until a chain import reaches the anchor. The
            # restore helpers refuse outright instead. An anchor
            # behind this epoch is merely stale and heals on the
            # next adoption/import (or restore observe).
            if anchor_epoch > roster_epoch:
                recovery_required = True
            elif anchor_epoch == roster_epoch and not (
                hmac.compare_digest(anchor_roster_digest, roster.digest)
                and hmac.compare_digest(
                    anchor_chain_digest,
                    self._chain_digest_of(genesis_roster, certificates),
                )
            ):
                recovery_required = True
        self._identity = identity
        self._roster = roster
        self._roster_epoch = roster_epoch
        self._roster_store = roster_store
        self._roster_anchor = roster_anchor
        self._genesis_roster = genesis_roster
        self._certificates = certificates
        self._roster_recovery_required = recovery_required
        self._used_ephemeral_pubkeys = set()
        # Weak registries of the handshakes/channels this endpoint
        # established, so rotation adoption can refuse to run
        # mid-session. Weak: a dropped handshake/channel is gone
        # and cannot be used, so it must not block adoption forever;
        # a live one is held by its caller and stays visible here.
        self._handshakes = weakref.WeakSet()
        self._channels = weakref.WeakSet()
        # The one live application adapter claiming this endpoint
        # (weak reference plus its claim token), or None. Weak
        # for the same reason as the registries above: a dropped
        # adapter cannot be used, so its claim must not block the
        # next session or a rotation forever. The token makes
        # release exact: only the claiming adapter's close() can
        # release, and a stale close() can never release a
        # successor adapter's claim.
        self._adapter_ref = None
        self._adapter_claim_token = None
        self._closed = False

    @property
    def participant_id(self):
        return self._identity.participant_id

    @property
    def identity_pubkey(self):
        """32-byte x-only identity public key (never the secret)."""
        return self._identity.pubkey

    @property
    def roster(self):
        return self._roster

    @property
    def roster_epoch(self):
        """Epoch of the pinned roster (genesis 0, +1 per rotation)."""
        return self._roster_epoch

    @property
    def roster_store(self):
        """Attached durable roster-state store, or None (in-memory)."""
        return self._roster_store

    @property
    def roster_anchor(self):
        """Attached durable monotonic anchor, or None."""
        return self._roster_anchor

    @property
    def roster_recovery_required(self):
        """True while quarantined behind/forked from the anchor.

        Set only by plain construction with an anchor ahead of
        (or forked at) this endpoint's epoch: handshakes and
        single-certificate adoption refuse until
        ``import_roster_chain`` reaches the anchored epoch.
        Always False without an anchor.
        """
        return self._roster_recovery_required

    @property
    def adapter_claim_live(self):
        """True while a live application adapter claims this endpoint.

        The claim is taken at adapter construction (after the
        endpoint/identity/roster validation) and ends at the
        adapter's ``close()`` or when the adapter is dropped and
        collected. While it is live, constructing another
        adapter on this endpoint and adopting a roster rotation
        or importing a certificate chain all refuse.
        """
        return self._live_adapter() is not None

    @property
    def closed(self):
        """True after close(): no serving, ownership released."""
        return self._closed

    def close(self):
        """End this endpoint's serving life; release ownership.

        Idempotent. Refuses, changing nothing, while an adapter
        claim is live or a handshake/channel this endpoint
        established is still active -- close the adapter and
        channels first, between sessions. On success the
        attached roster-state store and monotonic anchor are
        closed, releasing their cross-process ownership
        (``owner_lock.py``) so another process may open the
        durable files and take over the identity; handshakes,
        rotation adoption, chain import, and adapter
        construction on this endpoint then refuse. In-memory
        snapshots (roster, epoch, exported chain) remain
        readable. An in-memory endpoint (no store/anchor)
        simply stops serving. Dropping a durable endpoint
        without closing releases ownership once the store/
        anchor objects are collected, and process exit or
        crash releases it via the kernel; explicit close is
        the deterministic handover. Closing closes the attached
        store/anchor objects themselves, so an endpoint sharing
        those objects with another endpoint must not be closed
        while the other still serves.
        """
        if self._closed:
            return
        self._refuse_if_adapter_claimed("endpoint close")
        if self._has_active_session():
            raise AuthTransportError(
                "endpoint close refused while a handshake is in "
                "flight or a channel established by this "
                "endpoint is open; close between sessions"
            )
        self._closed = True
        for attached in (self._roster_store, self._roster_anchor):
            close = getattr(attached, "close", None)
            if callable(close):
                close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _refuse_if_closed(self, action):
        if self._closed:
            raise AuthTransportError(
                f"{action} refused: this endpoint is closed and "
                "its durable ownership was released, so another "
                "process may own the state files now -- restore "
                "a fresh endpoint from the store instead"
            )

    @staticmethod
    def _chain_digest_of(genesis_roster, certificates):
        # Imported here, not at module level: roster_rotation
        # imports this module for Roster/Identity, so a top-level
        # import would be circular.
        from roster_rotation import chain_digest, encode_certificate

        return chain_digest(
            genesis_roster.digest,
            tuple(
                encode_certificate(certificate)
                for certificate in certificates
            ),
        )

    def _refuse_if_recovery_required(self, action):
        if self._roster_recovery_required:
            raise AuthTransportError(
                f"{action} refused: this endpoint's roster state "
                "is behind (or forked from) its monotonic "
                "anchor, so serving it would revive a retired "
                "identity key; import the current certificate "
                "chain from an honest peer with "
                "import_roster_chain first"
            )

    @classmethod
    def from_roster_store(cls, identity, roster_store,
                          roster_anchor=None):
        """Endpoint restored from a durable roster-state store.

        The roster and epoch come from the store's verified chain
        (see ``roster_state.py``), and unlike plain construction
        the identity must match the current roster pin for its
        participant id: a retired pre-rotation secret, a wrong
        secret, or an id outside the roster refuses construction
        instead of resurrecting an endpoint that cannot (or must
        no longer) authenticate. The store stays attached, so
        later rotations persist before they adopt.

        With ``roster_anchor`` attached, the stored epoch/roster/
        chain digests are checked against the anchor's
        high-water mark before the endpoint exists: a store
        rolled back below the anchored epoch refuses with the
        anchor's rollback error, and a fork at the anchored
        epoch refuses likewise -- this restore path never starts
        on a rolled-back roster. (Recovery is a manually
        constructed, quarantined endpoint plus
        ``import_roster_chain``, or restoring the current store
        file.) A stale anchor below the stored epoch is healed
        by observing the stored state before serving; if that
        observe fails, construction refuses.
        """
        if not isinstance(identity, Identity):
            raise AuthTransportError("identity must be an Identity value")
        for attached, what in (
            (roster_store, "roster_store"),
            (roster_anchor, "roster_anchor"),
        ):
            if attached is not None and getattr(
                attached, "closed", False
            ):
                raise AuthTransportError(
                    f"{what} is closed; its cross-process "
                    "ownership was released and another process "
                    "may own the file now -- reopen it instead "
                    "of building an endpoint on a closed object"
                )
        store_roster = getattr(roster_store, "roster", None)
        store_epoch = getattr(roster_store, "epoch", None)
        if not isinstance(store_roster, Roster) or not _is_int(
            store_epoch
        ):
            raise AuthTransportError(
                "roster_store must be a roster_state.RosterStateStore"
            )
        if identity.participant_id not in store_roster:
            raise AuthTransportError(
                f"identity participant {identity.participant_id} is "
                "not in the stored roster; refusing to construct "
                "the endpoint"
            )
        if not hmac.compare_digest(
            store_roster.pubkey_for(identity.participant_id),
            identity.pubkey,
        ):
            raise AuthTransportError(
                "identity key does not match the stored roster pin "
                f"for participant {identity.participant_id} (a "
                "retired pre-rotation key, or the wrong secret); "
                "refusing to construct the endpoint"
            )
        if roster_anchor is not None:
            store_genesis = getattr(roster_store, "genesis_roster", None)
            store_certificates = getattr(
                roster_store, "certificates", None
            )
            if not isinstance(store_genesis, Roster) or not isinstance(
                store_certificates, (tuple, list)
            ):
                raise AuthTransportError(
                    "roster_anchor requires a roster_store carrying "
                    "its genesis roster and certificate history "
                    "(roster_state.RosterStateStore)"
                )
            digest = cls._chain_digest_of(
                store_genesis, tuple(store_certificates)
            )
            # Check first (rollback/fork refuse before any
            # endpoint exists), then observe to heal a stale
            # anchor before serving. The anchor's named errors
            # propagate unchanged.
            roster_anchor.check(
                store_epoch, store_roster.digest, digest,
                genesis_digest=store_genesis.digest,
            )
            roster_anchor.observe(
                store_epoch, store_roster.digest, digest,
                genesis_digest=store_genesis.digest,
            )
        return cls(
            identity, store_roster, roster_epoch=store_epoch,
            roster_store=roster_store, roster_anchor=roster_anchor,
        )

    def _register_handshake(self, handshake):
        self._handshakes.add(handshake)
        return handshake

    def _register_channel(self, channel):
        self._channels.add(channel)
        return channel

    def _live_adapter(self):
        """The claiming adapter if still alive, else None.

        A dropped/collected adapter's claim dies with it; the
        stale reference and token are cleared here so the next
        claim starts clean.
        """
        if self._adapter_ref is None:
            return None
        adapter = self._adapter_ref()
        if adapter is None:
            self._adapter_ref = None
            self._adapter_claim_token = None
        return adapter

    def _claim_adapter(self, adapter):
        """Claim this endpoint for ``adapter``; return the token.

        Refuses, naming the live adapter's type, while another
        adapter holds the claim. Callers validate identity,
        roster, and quarantine first, so a refused construction
        never takes or steals a claim.
        """
        self._refuse_if_closed("adapter construction")
        live = self._live_adapter()
        if live is not None:
            raise AuthTransportError(
                "endpoint already has a live adapter "
                f"({type(live).__name__}); one live adapter per "
                "endpoint at a time is enforced -- close() or "
                "drop the live adapter before constructing "
                "another session on this endpoint"
            )
        token = object()
        self._adapter_ref = weakref.ref(adapter)
        self._adapter_claim_token = token
        return token

    def _release_adapter_claim(self, token):
        """Release the claim held under ``token``; else a no-op.

        Token-checked and idempotent: releasing twice, or a
        stale adapter closing after a successor has claimed the
        endpoint, changes nothing and can never release the
        successor's claim.
        """
        if token is not None and token is self._adapter_claim_token:
            self._adapter_ref = None
            self._adapter_claim_token = None

    def _refuse_if_adapter_claimed(self, action):
        live = self._live_adapter()
        if live is not None:
            raise AuthTransportError(
                f"{action} refused while an adapter session "
                f"({type(live).__name__}) is live on this "
                "endpoint, even before any handshake: the "
                "adapter's session state was derived from the "
                "roster it was constructed under, so adopting "
                "a rotation under it would split session state "
                "from handshake state; close() or drop the "
                "adapter first, then adopt between sessions"
            )

    def _has_active_session(self):
        if any(
            handshake._state
            in ("awaiting_response", "awaiting_finished",
                "awaiting_confirm")
            for handshake in list(self._handshakes)
        ):
            return True
        return any(
            not channel.closed for channel in list(self._channels)
        )

    def apply_roster_rotation(self, certificate, new_identity=None):
        """Adopt a verified identity-key rotation; return new epoch.

        The certificate (``roster_rotation.RotationCertificate``) is
        verified against the roster and epoch this endpoint
        currently pins, at exactly ``roster_epoch + 1``, by
        ``roster_rotation.apply_rotation``: a gap, replay, forged or
        reflected signature, foreign predecessor roster, membership
        change, or key aliasing raises ``RosterRotationError`` and
        changes nothing. Adoption is only between sessions: while
        any handshake this endpoint started or answered is still in
        flight, or any channel it established is still open, this
        raises ``AuthTransportError`` and changes nothing -- close
        the channels (and let in-flight attempts finish or fail)
        first. A live application adapter claiming this endpoint
        (see the class docstring) also refuses adoption, even
        before it starts a handshake, since its session state was
        derived from the roster it was constructed under:
        ``close()`` or drop the adapter first.
        Handshakes/channels created outside this endpoint are not
        tracked and cannot be gated here; serializing
        adoption against the deployment's own session management
        remains the caller's duty.

        If the rotating participant is this endpoint itself, the
        caller must supply ``new_identity``: an ``Identity`` for the
        same participant id whose public key is exactly the
        certificate's new key. The endpoint then handshakes under
        the new key and the old key no longer works as this
        endpoint. Rotating another participant must not supply an
        identity. Either mistake raises ``AuthTransportError`` with
        no state change. On success the successor roster, the
        incremented epoch, and (for a self-rotation) the new
        identity replace the old ones together; later handshakes
        pin the successor roster, so the rotated participant's new
        key is accepted and its old key is refused like an
        impersonator's, and a peer still on the previous epoch
        fails the handshake on roster digest.

        When a durable roster-state store is attached
        (``roster_state.py``), the certificate is persisted
        through it atomically *before* the in-memory adoption
        takes effect: if persistence fails, the error propagates,
        nothing changes in memory, and the old roster remains in
        force. Without a store, adoption is in-memory only, as
        before. When a monotonic anchor is attached
        (``roster_anchor.py``), adoption ordering is: persist in
        the store (if any), observe the new epoch in the anchor,
        then swap roster/epoch/identity in memory. An anchor
        failure after a store persist leaves the store one epoch
        ahead of the anchor with memory unchanged -- discard
        this endpoint and restore from the store, which heals
        the stale anchor by observing the stored state before
        serving; without a store, the same adoption may simply
        be retried. A quarantined endpoint (anchor ahead of its
        state; see the class docstring) refuses single-
        certificate adoption: recovery is ``import_roster_chain``
        to at least the anchored epoch.

        Honest limits: rotation proves continuity, not legitimacy
        -- whoever holds the old secret (including an attacker who
        compromised it) can rotate the id to any key, so recovery
        from compromise is an out-of-band re-pin of a new genesis
        roster, not a certificate. A lost old key cannot rotate;
        there is no revocation and no membership change here.
        Agreement on which certificate chain is current
        (distribution, ordering, fork choice) is deployment work.
        Without a store, endpoint state is in-memory only, so
        rolling this endpoint back to saved pre-rotation state
        revives the pre-rotation roster and identity. With a
        store, the adopted chain survives restart and restore
        re-verifies it from genesis; rolling the whole store
        file back to an older valid state revives the
        pre-rotation roster unless a separately kept monotonic
        anchor is attached, in which case restore detects the
        rollback and the current chain can be re-imported from
        an honest peer (rolling back both files, or every peer,
        remains undetectable; see ``roster_anchor.py``). The
        identity secret itself is never persisted by the store.
        """
        # Imported here, not at module level: roster_rotation
        # imports this module for Roster/Identity, so a top-level
        # import would be circular.
        from roster_rotation import apply_rotation

        self._refuse_if_closed("roster rotation adoption")
        self._refuse_if_recovery_required("roster rotation adoption")
        if self._has_active_session():
            raise AuthTransportError(
                "roster rotation refused while a handshake is in "
                "flight or a channel established by this endpoint "
                "is open; adopt rotations only between sessions"
            )
        self._refuse_if_adapter_claimed("roster rotation adoption")
        successor, new_epoch = apply_rotation(
            self._roster, self._roster_epoch, certificate
        )
        if certificate.participant_id == self.participant_id:
            if new_identity is None:
                raise AuthTransportError(
                    "self-rotation requires supplying the new "
                    "identity for this participant; refusing to "
                    "adopt a roster this endpoint cannot "
                    "authenticate under"
                )
            if not isinstance(new_identity, Identity):
                raise AuthTransportError(
                    "new_identity must be an Identity value"
                )
            if new_identity.participant_id != self.participant_id:
                raise AuthTransportError(
                    "new_identity is for participant "
                    f"{new_identity.participant_id}, not "
                    f"{self.participant_id}; rotation keeps the id"
                )
            if not hmac.compare_digest(
                new_identity.pubkey, certificate.new_pubkey
            ):
                raise AuthTransportError(
                    "new_identity public key is not the "
                    "certificate's new key for this participant"
                )
        elif new_identity is not None:
            raise AuthTransportError(
                "new_identity supplied while rotating participant "
                f"{certificate.participant_id}, not this endpoint "
                f"({self.participant_id}); refusing to swap this "
                "endpoint's identity on another participant's "
                "rotation"
            )
        # All checks passed. Ordering: persist in the store,
        # observe in the anchor, then swap in memory. A store
        # persistence failure propagates with nothing mutated, so
        # the old roster stays in force in memory and on disk.
        # An anchor failure after a store persist leaves the
        # store ahead of the anchor and memory unchanged --
        # discard this endpoint and restore from the store
        # (restore heals the stale anchor); without a store the
        # adoption may be retried. The swap is plain assignment
        # and cannot fail.
        if self._roster_store is not None:
            stored_roster, stored_epoch = (
                self._roster_store.append_certificate(certificate)
            )
            if stored_epoch != new_epoch or not hmac.compare_digest(
                stored_roster.digest, successor.digest
            ):
                raise AuthTransportError(
                    "roster store persisted a different successor "
                    "than the certificate verified here; refusing "
                    "to adopt in memory -- discard this endpoint "
                    "and restore it from the store"
                )
        new_certificates = None
        if self._certificates is not None:
            new_certificates = self._certificates + (certificate,)
        if self._roster_anchor is not None:
            # Construction guarantees the history is known when
            # an anchor is attached.
            self._roster_anchor.observe(
                new_epoch, successor.digest,
                self._chain_digest_of(
                    self._genesis_roster, new_certificates
                ),
                genesis_digest=self._genesis_roster.digest,
            )
        if certificate.participant_id == self.participant_id:
            self._identity = new_identity
        self._roster = successor
        self._roster_epoch = new_epoch
        if new_certificates is not None:
            self._certificates = new_certificates
        return new_epoch

    def export_roster_chain(self):
        """Canonical wire bytes of the accepted chain, in epoch order.

        The peer-recovery export: certificates are self-verifying
        from the pinned genesis roster, so any honest current
        peer can hand this tuple to a rolled-back endpoint,
        whose ``import_roster_chain`` re-verifies the whole
        chain from genesis before adopting it. Refuses when this
        endpoint does not hold its history (a directly pinned
        successor roster without a store); restore from the
        store to export.
        """
        from roster_rotation import encode_certificate

        if self._certificates is None:
            raise AuthTransportError(
                "this endpoint does not hold its certificate "
                "history (directly pinned successor roster "
                "without a roster store); refusing to export a "
                "chain it cannot produce -- restore from the "
                "store instead"
            )
        return tuple(
            encode_certificate(certificate)
            for certificate in self._certificates
        )

    def import_roster_chain(self, chain, new_identity=None):
        """Adopt a peer's longer certificate chain; return new epoch.

        ``chain`` is a tuple/list of canonical certificate wire
        bytes as produced by ``export_roster_chain``. The whole
        chain is decoded strictly and verified from this
        endpoint's pinned genesis roster (every step's epoch,
        predecessor digest, exactly-one-key rule, and both
        signatures), so a forged, gapped, reordered, or foreign
        chain raises and changes nothing. Adoption requires the
        chain to be strictly longer than the current epoch and
        to extend the history this endpoint already accepted:
        a shorter or equal chain refuses, and a chain whose
        prefix diverges from the accepted certificates (a fork
        at or below the current epoch) refuses -- this endpoint
        never silently switches forks. With an anchor attached,
        the imported epoch must also reach at least the anchored
        epoch with matching digests (checked before anything is
        persisted), so a partial recovery that still revives a
        retired key is refused whole. Like single-certificate
        adoption, import is only between sessions: an in-flight
        handshake or open channel refuses with no state change,
        and so does a live application adapter claiming this
        endpoint (even before any handshake; ``close()`` or drop
        it first) -- recovery included, since the adapter's
        session state was derived from the pre-import roster.

        If the imported roster pins a different key for this
        endpoint than its current identity (its own rotation is
        in the imported suffix), the caller must supply
        ``new_identity`` matching the final pin, mirroring
        ``apply_roster_rotation``; if the pin is unchanged, a
        supplied identity refuses.

        Ordering is all-or-nothing: verify everything, check
        the anchor, persist the suffix through the store in one
        atomic append (if a store is attached), observe the
        anchor (if attached), then swap roster/epoch/identity/
        history in memory and clear any recovery quarantine. A
        failure before the swap changes nothing in memory; an
        anchor failure after a store persist leaves the store
        ahead of the anchor, so discard this endpoint and
        restore from the store (which heals the anchor). This
        is the recovery path after a state-file rollback
        detected by the anchor: any honest current peer can
        re-supply the chain, and no trust in the peer is needed
        beyond the genesis pin and the anchor mark.

        Honest limits: import proves the chain is *a* valid
        continuation of genesis reaching the anchor, not that
        it is the chain the deployment agreed is current --
        fork choice above the anchored epoch remains deployment
        work, and a forked (not merely rolled-back) local state
        whose prefix diverges refuses import and needs operator
        recovery. Rolling back both files, or every peer,
        remains undetectable (see ``roster_anchor.py``).
        """
        from roster_rotation import (
            RosterRotationError,
            decode_certificate,
            encode_certificate,
            verify_chain,
        )

        self._refuse_if_closed("roster chain import")
        if self._has_active_session():
            raise AuthTransportError(
                "roster chain import refused while a handshake "
                "is in flight or a channel established by this "
                "endpoint is open; import only between sessions"
            )
        self._refuse_if_adapter_claimed("roster chain import")
        if self._genesis_roster is None or self._certificates is None:
            raise AuthTransportError(
                "this endpoint does not hold its genesis roster "
                "and certificate history (directly pinned "
                "successor roster without a roster store); "
                "refusing to import a chain it cannot verify "
                "from genesis -- restore from the store instead"
            )
        if isinstance(chain, (bytes, str)) or not isinstance(
            chain, (tuple, list)
        ):
            raise AuthTransportError(
                "chain must be a tuple or list of certificate "
                "wire bytes, as produced by export_roster_chain"
            )
        if len(chain) > 1024:
            raise AuthTransportError(
                "chain exceeds 1024 certificates; refusing to "
                "verify an unbounded import"
            )
        certificates = []
        for wire in chain:
            if not isinstance(wire, bytes) or not wire:
                raise AuthTransportError(
                    "each chain entry must be non-empty "
                    "certificate wire bytes"
                )
            try:
                certificate = decode_certificate(wire)
            except RosterRotationError as exc:
                raise AuthTransportError(
                    f"chain entry does not decode: {exc}"
                ) from exc
            if encode_certificate(certificate) != wire:
                raise AuthTransportError(
                    "chain entry wire form is not canonical"
                )
            certificates.append(certificate)
        certificates = tuple(certificates)
        if len(certificates) <= self._roster_epoch:
            raise AuthTransportError(
                f"imported chain produces epoch "
                f"{len(certificates)}, not beyond this "
                f"endpoint's epoch {self._roster_epoch}; "
                "shorter or equal chains refuse -- import only "
                "moves forward"
            )
        # Fork check before signature work: the imported chain
        # must extend the history already accepted here.
        accepted_wire = self.export_roster_chain()
        imported_wire = tuple(chain)
        if imported_wire[: self._roster_epoch] != accepted_wire:
            raise AuthTransportError(
                "imported chain diverges from the certificate "
                "history this endpoint already accepted (a fork "
                "at or below the current epoch); refusing to "
                "switch forks silently"
            )
        # Self-verifying from the pinned genesis: a forged or
        # foreign chain raises RosterRotationError here and
        # nothing has changed.
        successor, new_epoch = verify_chain(
            self._genesis_roster, certificates
        )
        if self.participant_id not in successor:
            raise AuthTransportError(
                f"identity participant {self.participant_id} is "
                "not in the imported roster; refusing to import"
            )
        final_pin = successor.pubkey_for(self.participant_id)
        if not hmac.compare_digest(final_pin, self._identity.pubkey):
            if new_identity is None:
                raise AuthTransportError(
                    "the imported chain rotates this endpoint's "
                    "own key; supplying the successor identity "
                    "matching the imported roster pin is required "
                    "-- refusing to adopt a roster this endpoint "
                    "cannot authenticate under"
                )
            if not isinstance(new_identity, Identity):
                raise AuthTransportError(
                    "new_identity must be an Identity value"
                )
            if new_identity.participant_id != self.participant_id:
                raise AuthTransportError(
                    "new_identity is for participant "
                    f"{new_identity.participant_id}, not "
                    f"{self.participant_id}; rotation keeps the id"
                )
            if not hmac.compare_digest(new_identity.pubkey, final_pin):
                raise AuthTransportError(
                    "new_identity public key is not the imported "
                    "roster pin for this participant"
                )
        elif new_identity is not None:
            raise AuthTransportError(
                "new_identity supplied but the imported chain "
                "does not change this endpoint's roster pin; "
                "refusing to swap this endpoint's identity on "
                "another participant's rotation"
            )
        new_chain_digest = self._chain_digest_of(
            self._genesis_roster, certificates
        )
        if self._roster_anchor is not None:
            # Refuse a partial/forked recovery before persisting
            # anything: the import must reach the anchor.
            self._roster_anchor.check(
                new_epoch, successor.digest, new_chain_digest,
                genesis_digest=self._genesis_roster.digest,
            )
        if self._roster_store is not None:
            append_certificates = getattr(
                self._roster_store, "append_certificates", None
            )
            if not callable(append_certificates):
                raise AuthTransportError(
                    "roster_store does not support atomic chain "
                    "append (append_certificates); refusing a "
                    "non-atomic import"
                )
            stored_roster, stored_epoch = append_certificates(
                certificates[self._roster_epoch:]
            )
            if stored_epoch != new_epoch or not hmac.compare_digest(
                stored_roster.digest, successor.digest
            ):
                raise AuthTransportError(
                    "roster store persisted a different chain "
                    "than the one verified here; refusing to "
                    "adopt in memory -- discard this endpoint "
                    "and restore it from the store"
                )
        if self._roster_anchor is not None:
            self._roster_anchor.observe(
                new_epoch, successor.digest, new_chain_digest,
                genesis_digest=self._genesis_roster.digest,
            )
        if new_identity is not None:
            self._identity = new_identity
        self._roster = successor
        self._roster_epoch = new_epoch
        self._certificates = certificates
        self._roster_recovery_required = False
        return new_epoch

    def identity_matches_roster(self):
        """True when this endpoint's key is the roster pin for its id."""
        return (
            self.participant_id in self._roster
            and hmac.compare_digest(
                self._roster.pubkey_for(self.participant_id),
                self._identity.pubkey,
            )
        )

    def _fresh_ephemeral(self, ephemeral_secret):
        """(secret, compressed pubkey), refusing local reuse.

        ``ephemeral_secret`` may be injected for deterministic tests
        only; the default is secure randomness.
        """
        if ephemeral_secret is None:
            ephemeral_secret = secrets.randbelow(_N - 1) + 1
        _check_secret_scalar(ephemeral_secret, "ephemeral secret")
        pubkey = frost._encode_point(_bip340._point_mul(ephemeral_secret))
        if pubkey in self._used_ephemeral_pubkeys:
            raise AuthTransportError(
                "ephemeral key reuse refused; each handshake needs a "
                "fresh ephemeral secret"
            )
        self._used_ephemeral_pubkeys.add(pubkey)
        return ephemeral_secret, pubkey

    def initiate(self, peer_id, context_id=None, ephemeral_secret=None):
        """Start a handshake to ``peer_id``; returns InitiatorHandshake.

        Send ``handshake.hello`` over the untrusted pipe, feed the
        reply to ``accept_response``, send the confirm it returns,
        and feed the finished frame to ``accept_finished`` to obtain
        the channel. ``context_id`` (32 bytes) may be injected for
        deterministic tests only; it must be fresh per attempt.
        """
        self._refuse_if_closed("handshake initiation")
        self._refuse_if_recovery_required("handshake initiation")
        _check_participant_id(peer_id, "peer_id")
        if peer_id == self.participant_id:
            raise AuthTransportError("an endpoint cannot handshake with itself")
        if peer_id not in self._roster:
            raise AuthTransportError(
                f"peer {peer_id} is not in the roster; refusing to "
                "authenticate an unpinned identity"
            )
        if context_id is None:
            context_id = secrets.token_bytes(32)
        if not isinstance(context_id, bytes) or len(context_id) != 32:
            raise AuthTransportError("context_id must be exactly 32 bytes")
        secret, pubkey = self._fresh_ephemeral(ephemeral_secret)
        return self._register_handshake(InitiatorHandshake(
            endpoint=self,
            peer_id=peer_id,
            context_id=context_id,
            ephemeral_secret=secret,
            ephemeral_pubkey=pubkey,
        ))

    def respond(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a hello flight; returns ResponderHandshake.

        Send ``handshake.response`` back, then feed the confirm to
        ``accept_confirm`` to obtain the channel and the finished
        frame to send. A hello naming another responder, an unknown
        initiator, a different roster, or an off-curve ephemeral key
        raises ``HandshakeError`` and establishes nothing.
        ``aux_rand`` may be injected for deterministic tests only.
        """
        self._refuse_if_closed("handshake response")
        self._refuse_if_recovery_required("handshake response")
        frame = _parse_hello_like(hello, _TYPE_HELLO, _HELLO_LENGTH, "hello")
        fields = _hello_fields(frame)
        if fields["responder_id"] != self.participant_id:
            raise HandshakeError(
                f"hello is addressed to participant "
                f"{fields['responder_id']}, not {self.participant_id}"
            )
        if fields["initiator_id"] == self.participant_id:
            raise HandshakeError("hello claims this endpoint as initiator")
        if fields["initiator_id"] not in self._roster:
            raise HandshakeError(
                f"initiator {fields['initiator_id']} is not in the "
                "roster; unpinned identities are refused"
            )
        if not hmac.compare_digest(
            fields["roster_digest"], self._roster.digest
        ):
            raise HandshakeError(
                "hello roster digest does not match the pinned roster "
                "(the peer pins different identity keys)"
            )
        try:
            initiator_point = frost._decode_point(
                fields["ephemeral"], "initiator ephemeral public key"
            )
        except frost.FrostError as exc:
            raise HandshakeError(str(exc)) from exc
        secret, pubkey = self._fresh_ephemeral(ephemeral_secret)
        return self._register_handshake(ResponderHandshake(
            endpoint=self,
            initiator_id=fields["initiator_id"],
            context_id=fields["context_id"],
            initiator_ephemeral=fields["ephemeral"],
            initiator_point=initiator_point,
            ephemeral_secret=secret,
            ephemeral_pubkey=pubkey,
            aux_rand=aux_rand,
        ))


class InitiatorHandshake:
    """Initiator side of one handshake attempt; single-use.

    States: awaiting response -> awaiting finished -> established.
    Any verification failure is terminal for this attempt.
    """

    def __init__(self, *, endpoint, peer_id, context_id,
                 ephemeral_secret, ephemeral_pubkey):
        self._endpoint = endpoint
        self._peer_id = peer_id
        self._context_id = context_id
        self._ephemeral_secret = ephemeral_secret
        self._ephemeral_pubkey = ephemeral_pubkey
        self._state = "awaiting_response"
        self._transcript_hash = None
        self._pending_channel = None
        self.hello = _encode_hello_like(
            _TYPE_HELLO,
            context_id,
            endpoint.participant_id,
            peer_id,
            endpoint.roster.digest,
            ephemeral_pubkey,
        )

    @property
    def peer_id(self):
        return self._peer_id

    @property
    def context_id(self):
        return self._context_id

    @property
    def transcript_hash(self):
        return self._transcript_hash

    def _fail(self, detail):
        self._state = "failed"
        self._ephemeral_secret = None
        self._pending_channel = None
        raise HandshakeError(detail)

    def accept_response(self, response, aux_rand=None):
        """Verify the responder flight; return the confirm flight.

        The responder is authenticated here: its signature must
        verify under the pinned roster key for the intended peer id,
        over a transcript matching this attempt exactly (context,
        ids, roster, initiator ephemeral key). ``aux_rand`` may be
        injected for deterministic tests only.
        """
        if self._state != "awaiting_response":
            raise HandshakeError(
                f"handshake is {self._state}; a fresh attempt is required"
            )
        try:
            frame = _parse_hello_like(
                response, _TYPE_RESPONSE, _RESPONSE_LENGTH, "response"
            )
        except HandshakeError as exc:
            self._fail(str(exc))
        fields = _hello_fields(frame)
        signature = frame[_HELLO_LENGTH:]
        endpoint = self._endpoint
        if (
            fields["context_id"] != self._context_id
            or fields["initiator_id"] != endpoint.participant_id
            or fields["responder_id"] != self._peer_id
            or not hmac.compare_digest(
                fields["roster_digest"], endpoint.roster.digest
            )
        ):
            self._fail(
                "response does not match this handshake attempt "
                "(context, ids, or roster; replay or cross-session "
                "confusion)"
            )
        try:
            responder_point = frost._decode_point(
                fields["ephemeral"], "responder ephemeral public key"
            )
        except frost.FrostError as exc:
            self._fail(str(exc))
        transcript_hash = _transcript_hash(
            endpoint.roster.digest,
            self._context_id,
            endpoint.participant_id,
            self._peer_id,
            self._ephemeral_pubkey,
            fields["ephemeral"],
        )
        pinned = endpoint.roster.pubkey_for(self._peer_id)
        if not _verify_transcript_signature(
            pinned, transcript_hash, self._peer_id, _ROLE_RESPONDER,
            signature,
        ):
            self._fail(
                f"responder signature does not verify under the "
                f"pinned identity key for participant {self._peer_id} "
                "(impersonation or wrong identity key)"
            )
        shared_point = _bip340._point_mul(
            self._ephemeral_secret, responder_point
        )
        try:
            initiator_keys, responder_keys = _channel_keys(
                shared_point,
                transcript_hash,
                endpoint.roster.digest,
                self._context_id,
                endpoint.participant_id,
                self._peer_id,
                self._ephemeral_pubkey,
                fields["ephemeral"],
            )
        except HandshakeError as exc:
            self._fail(str(exc))
        self._transcript_hash = transcript_hash
        # The channel exists internally but is not handed out until
        # the responder's finished frame proves it accepted our
        # confirm; until then no application frame can be sent.
        self._pending_channel = AuthenticatedChannel(
            local_id=endpoint.participant_id,
            peer_id=self._peer_id,
            roster_digest_value=endpoint.roster.digest,
            transcript_hash=transcript_hash,
            send_keys=initiator_keys,
            receive_keys=responder_keys,
        )
        confirm_signature = _sign_transcript(
            endpoint._identity, transcript_hash, _ROLE_INITIATOR, aux_rand
        )
        confirm = b"".join(
            [
                _MAGIC,
                bytes([_TYPE_CONFIRM]),
                self._context_id,
                endpoint.participant_id.to_bytes(4, "big"),
                self._peer_id.to_bytes(4, "big"),
                endpoint.roster.digest,
                self._ephemeral_pubkey,
                fields["ephemeral"],
                confirm_signature,
            ]
        )
        self._state = "awaiting_finished"
        self._ephemeral_secret = None
        return confirm

    def accept_finished(self, finished_frame):
        """Verify the finished frame; return the established channel.

        The finished frame is the responder's sequence-0 channel
        frame carrying the transcript hash, so it proves the
        responder authenticated us, derived the same keys, and
        accepted the confirm. Anything else fails the attempt.
        """
        if self._state != "awaiting_finished":
            raise HandshakeError(
                f"handshake is {self._state}; a fresh attempt is required"
            )
        try:
            payload = self._pending_channel.receive(finished_frame)
        except FrameRejected as exc:
            self._fail(f"finished frame rejected: {exc}")
        expected = _FINISHED_PAYLOAD_TAG + b"\x00" + self._transcript_hash
        if not hmac.compare_digest(payload, expected):
            self._fail("finished frame payload does not match the transcript")
        channel = self._pending_channel
        self._pending_channel = None
        self._state = "established"
        return self._endpoint._register_channel(channel)


class ResponderHandshake:
    """Responder side of one handshake attempt; single-use.

    The response flight authenticates the responder to the
    initiator; the channel is established only when the confirm
    flight authenticates the initiator against its pinned key.
    """

    def __init__(self, *, endpoint, initiator_id, context_id,
                 initiator_ephemeral, initiator_point,
                 ephemeral_secret, ephemeral_pubkey, aux_rand):
        self._endpoint = endpoint
        self._initiator_id = initiator_id
        self._context_id = context_id
        self._initiator_ephemeral = initiator_ephemeral
        self._initiator_point = initiator_point
        self._ephemeral_secret = ephemeral_secret
        self._ephemeral_pubkey = ephemeral_pubkey
        self._state = "awaiting_confirm"
        self._transcript_hash = _transcript_hash(
            endpoint.roster.digest,
            context_id,
            initiator_id,
            endpoint.participant_id,
            initiator_ephemeral,
            ephemeral_pubkey,
        )
        signature = _sign_transcript(
            endpoint._identity, self._transcript_hash, _ROLE_RESPONDER,
            aux_rand,
        )
        self.response = _encode_hello_like(
            _TYPE_RESPONSE,
            context_id,
            initiator_id,
            endpoint.participant_id,
            endpoint.roster.digest,
            ephemeral_pubkey,
            signature=signature,
        )

    @property
    def peer_id(self):
        return self._initiator_id

    @property
    def context_id(self):
        return self._context_id

    @property
    def transcript_hash(self):
        return self._transcript_hash

    def _fail(self, detail):
        self._state = "failed"
        self._ephemeral_secret = None
        raise HandshakeError(detail)

    def accept_confirm(self, confirm):
        """Verify the confirm flight; return (channel, finished frame).

        The initiator is authenticated here: its signature must
        verify under the pinned roster key for the claimed initiator
        id, over exactly this attempt's transcript. A valid signature
        under any other key -- including a key the initiator honestly
        owns but that is not pinned for that id -- fails.
        """
        if self._state != "awaiting_confirm":
            raise HandshakeError(
                f"handshake is {self._state}; a fresh attempt is required"
            )
        try:
            frame = _parse_hello_like(
                confirm, _TYPE_CONFIRM, _CONFIRM_LENGTH, "confirm"
            )
        except HandshakeError as exc:
            self._fail(str(exc))
        endpoint = self._endpoint
        context_id = frame[5:37]
        initiator_id = int.from_bytes(frame[37:41], "big")
        responder_id = int.from_bytes(frame[41:45], "big")
        roster_digest_value = frame[45:77]
        initiator_ephemeral = frame[77:110]
        responder_ephemeral = frame[110:143]
        signature = frame[143:]
        if (
            context_id != self._context_id
            or initiator_id != self._initiator_id
            or responder_id != endpoint.participant_id
            or not hmac.compare_digest(
                roster_digest_value, endpoint.roster.digest
            )
            or initiator_ephemeral != self._initiator_ephemeral
            or responder_ephemeral != self._ephemeral_pubkey
        ):
            self._fail(
                "confirm does not match this handshake attempt "
                "(context, ids, roster, or ephemeral keys; replay or "
                "cross-session confusion)"
            )
        pinned = endpoint.roster.pubkey_for(self._initiator_id)
        if not _verify_transcript_signature(
            pinned, self._transcript_hash, self._initiator_id,
            _ROLE_INITIATOR, signature,
        ):
            self._fail(
                f"initiator signature does not verify under the "
                f"pinned identity key for participant "
                f"{self._initiator_id} (impersonation or wrong "
                "identity key)"
            )
        shared_point = _bip340._point_mul(
            self._ephemeral_secret, self._initiator_point
        )
        try:
            initiator_keys, responder_keys = _channel_keys(
                shared_point,
                self._transcript_hash,
                endpoint.roster.digest,
                self._context_id,
                self._initiator_id,
                endpoint.participant_id,
                self._initiator_ephemeral,
                self._ephemeral_pubkey,
            )
        except HandshakeError as exc:
            self._fail(str(exc))
        channel = AuthenticatedChannel(
            local_id=endpoint.participant_id,
            peer_id=self._initiator_id,
            roster_digest_value=endpoint.roster.digest,
            transcript_hash=self._transcript_hash,
            send_keys=responder_keys,
            receive_keys=initiator_keys,
        )
        finished = channel.send(
            _FINISHED_PAYLOAD_TAG + b"\x00" + self._transcript_hash
        )
        self._state = "established"
        self._ephemeral_secret = None
        return self._endpoint._register_channel(channel), finished


# ---------------------------------------------------------------------------
# Emulated adversarial relay (emulation only, not a network).
# ---------------------------------------------------------------------------


class EmulatedRelay:
    """In-memory untrusted pipe for tests -- EMULATION, not a network.

    ``transmit(direction, frame)`` records the frame in ``history``
    (so tests can capture and replay it) and returns the list of
    frames actually delivered, after applying any queued adversarial
    action for that direction: ``drop_next``, ``duplicate_next``,
    ``tamper_next`` (flip bits at an offset), or ``hold_next``
    (deliver nothing now; ``release_held`` delivers later, which is
    how reordering is emulated). Directions are caller-chosen labels
    such as ``"signer1->coordinator"``. Nothing here opens a socket;
    a real deployment replaces this with its network stack and keeps
    the handshake/channel bytes unchanged.
    """

    def __init__(self):
        self.history = []  # [(direction, frame)] as transmitted
        self._actions = {}  # direction -> [action, ...]
        self._held = {}  # direction -> [frame, ...]

    def _queue(self, direction, action):
        self._actions.setdefault(direction, []).append(action)

    def drop_next(self, direction):
        self._queue(direction, ("drop",))

    def duplicate_next(self, direction):
        self._queue(direction, ("duplicate",))

    def tamper_next(self, direction, offset=0, xor=0x01):
        self._queue(direction, ("tamper", offset, xor))

    def hold_next(self, direction):
        self._queue(direction, ("hold",))

    def release_held(self, direction):
        """Deliver frames held for a direction, in held order."""
        return self._held.pop(direction, [])

    def transmit(self, direction, frame):
        """Pass one frame through the emulated pipe; return deliveries."""
        frame = bytes(frame)
        self.history.append((direction, frame))
        actions = self._actions.get(direction)
        if not actions:
            return [frame]
        action = actions.pop(0)
        if action[0] == "drop":
            return []
        if action[0] == "duplicate":
            return [frame, frame]
        if action[0] == "hold":
            self._held.setdefault(direction, []).append(frame)
            return []
        if action[0] == "tamper":
            _, offset, xor = action
            if not 0 <= offset < len(frame):
                raise AuthTransportError(
                    "tamper offset is outside the frame"
                )
            mutated = bytearray(frame)
            mutated[offset] ^= xor
            return [bytes(mutated)]
        raise AuthTransportError(f"unknown relay action {action[0]!r}")


# ---------------------------------------------------------------------------
# Durable endpoint injection, shared by every application adapter.
# ---------------------------------------------------------------------------


def _adapter_endpoint(identity, roster, endpoint, owner):
    """The endpoint one adapter session runs on, validated + claimed.

    Returns ``(endpoint, claim_token)``; the adapter stores both
    and its ``close()`` releases the claim by token (see
    ``_EndpointClaimedAdapter``).

    ``endpoint=None`` builds a fresh in-memory
    ``AuthEndpoint(identity, roster)`` -- exactly the historical
    adapter behavior -- and the adapter claims that fresh
    endpoint too, so the claim rule is uniform (harmless: nobody
    else holds a fresh endpoint, and two ``endpoint=None``
    adapters each claim their own). A supplied ``endpoint`` is
    the caller's durable identity: the adapter uses that object
    itself, so its roster-state store, monotonic anchor,
    adopted rotation certificates, quarantine state, and
    ephemeral-reuse tracking are the ones the session actually
    runs under, and the caller reuses it sequentially across
    sessions.

    One live adapter per endpoint at a time is enforced by the
    endpoint claim, not caller discipline: constructing an
    adapter claims the endpoint for ``owner`` (the adapter
    itself), and a second construction on the same endpoint
    refuses, naming the live adapter's type, until the first
    adapter's ``close()`` is called or it is dropped and
    collected. The claim is in-process; cross-process
    exclusion is the durable store/anchor ownership taken at
    open/create (``owner_lock.py``), which a second process
    cannot take while this endpoint's store/anchor objects
    live, and which the adapter's ``close()`` deliberately
    does not release between sessions.

    Validation order is deliberate: identity/roster type,
    endpoint type, participant id, identity key, roster digest,
    and quarantine all refuse *before* the claim is taken, so a
    refused construction never takes or steals a claim, and the
    claim is taken here -- before any session preparation,
    nonce generation, or burn-store attachment in the caller --
    so a claim refusal also has no session side effects. A
    supplied endpoint must be an ``AuthEndpoint`` whose
    participant id and identity public key equal ``identity``'s
    and whose pinned roster digest equals ``roster``'s: session
    preparation derives state from the ``roster`` argument, so a
    split roster (endpoint rotated, adapter handed the genesis
    roster, or the reverse) refuses instead of silently
    diverging. A quarantined endpoint
    (``roster_recovery_required``) refuses immediately, before
    any session preparation or side effect: recover it with
    ``import_roster_chain`` first. Garbage ``identity``/``roster``
    values raise ``AuthTransportError``, never ``AttributeError``.

    If the adapter's ``__init__`` raises after claiming (a
    participant-id mismatch against its session object, session
    preparation failure), the partially constructed adapter is
    unreachable once the exception propagates, so the endpoint's
    weak reference clears and the claim dies with it -- no live
    object can leak a claim.
    """
    if not isinstance(identity, Identity):
        raise AuthTransportError("identity must be an Identity value")
    if not isinstance(roster, Roster):
        raise AuthTransportError("roster must be a Roster value")
    if endpoint is None:
        endpoint = AuthEndpoint(identity, roster)
        return endpoint, endpoint._claim_adapter(owner)
    if not isinstance(endpoint, AuthEndpoint):
        raise AuthTransportError(
            "endpoint must be an AuthEndpoint value (or None for "
            "a fresh in-memory endpoint)"
        )
    if endpoint.participant_id != identity.participant_id:
        raise AuthTransportError(
            f"endpoint participant {endpoint.participant_id} does "
            f"not match identity participant "
            f"{identity.participant_id}; refusing to run this "
            "session on another participant's durable endpoint"
        )
    if not hmac.compare_digest(endpoint.identity_pubkey, identity.pubkey):
        raise AuthTransportError(
            "endpoint identity key does not match the supplied "
            f"identity for participant {identity.participant_id} "
            "(a retired pre-rotation key, or the wrong secret); "
            "refusing to run this session on a mismatched endpoint"
        )
    if not hmac.compare_digest(endpoint.roster.digest, roster.digest):
        raise AuthTransportError(
            "endpoint pinned roster does not match the roster "
            "supplied for this session (split roster: one side "
            "rotated, the other not); refusing to let session "
            "state and handshake state diverge -- pass the "
            "endpoint's current roster"
        )
    if endpoint.roster_recovery_required:
        raise AuthTransportError(
            "endpoint roster state is quarantined behind (or "
            "forked from) its monotonic anchor; refusing to "
            "construct an adapter on it -- import the current "
            "certificate chain with import_roster_chain first"
        )
    return endpoint, endpoint._claim_adapter(owner)


class _EndpointClaimedAdapter:
    """Base for adapters holding one endpoint claim; ``close()``.

    Every application adapter claims its endpoint at
    construction (``_adapter_endpoint``) and stores the endpoint
    as ``_endpoint`` and the claim token as
    ``_endpoint_claim_token``. ``close()`` releases that claim --
    token-checked and idempotent -- so the next session may be
    constructed on the endpoint and rotation adoption / chain
    import may proceed. Dropping the adapter releases the claim
    the same way once it is collected (the endpoint holds only a
    weak reference).

    Honest semantics: ``close()`` ends only the claim. It does
    not close channels or handshakes (their existing close
    semantics are unchanged, and an open channel still refuses
    rotation adoption until closed), and using an adapter after
    ``close()`` is caller error -- the endpoint may already be
    claimed by the next session or rotated under it.
    """

    def close(self):
        """Release this adapter's endpoint claim (idempotent).

        Does not close channels; using the adapter afterwards
        is caller error. See the class docstring.
        """
        endpoint = getattr(self, "_endpoint", None)
        if endpoint is not None:
            endpoint._release_adapter_claim(
                getattr(self, "_endpoint_claim_token", None)
            )


# ---------------------------------------------------------------------------
# Signing-session adapter (coordinator.py semantics unchanged).
# ---------------------------------------------------------------------------


class AuthenticatedCoordinator(_EndpointClaimedAdapter):
    """A ``SigningCoordinator`` reached only over authenticated channels.

    Signers initiate handshakes to the coordinator endpoint;
    ``begin_handshake``/``finish_handshake`` drive the responder side
    and register each established channel under its authenticated
    peer id (one live channel per signer; a second established
    channel for the same signer refuses, so frames can never be
    ambiguous about which connection they belong to). Application
    frames enter through ``receive_frame(channel, frame)``: choosing
    the channel object is connection routing, and the signer id
    handed to the coordinator is ``channel.peer_id`` from the
    handshake -- there is no parameter by which a caller or a frame
    could assert a different sender. Coordinator replies (round-2
    request, result) leave through ``frame_for(signer_id, wire)``,
    encrypted on that signer's channel; the signer id there selects
    a destination connection, it asserts nothing about a sender.

    Frame-level rejection (tamper/replay/reorder/injection) raises
    ``FrameRejected`` before the coordinator sees anything, leaving
    the session undisturbed; coordinator-level rejection/abort
    semantics are exactly ``coordinator.py``'s.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, signing_coordinator, identity, roster, *,
                 endpoint=None):
        if not isinstance(
            signing_coordinator, coordinator.SigningCoordinator
        ):
            raise AuthTransportError(
                "signing_coordinator must be a coordinator.SigningCoordinator"
            )
        self._coordinator = signing_coordinator
        self._endpoint, self._endpoint_claim_token = (
            _adapter_endpoint(identity, roster, endpoint, self)
        )
        self._channels = {}  # authenticated signer_id -> channel

    @property
    def coordinator(self):
        return self._coordinator

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def connected_signer_ids(self):
        return tuple(sorted(self._channels))

    def channel_for(self, signer_id):
        """Established channel to a signer, or None."""
        return self._channels.get(signer_id)

    def begin_handshake(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a signer's hello; return (pending, response flight)."""
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
        )
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        """Verify a confirm; return (channel, finished frame).

        Registers the channel under its authenticated peer id. An
        impersonator's confirm raises ``HandshakeError`` here and
        registers nothing, so it has no connection on which to
        inject a commitment or partial.
        """
        if not isinstance(pending, ResponderHandshake):
            raise AuthTransportError("pending must come from begin_handshake")
        channel, finished = pending.accept_confirm(confirm)
        existing = self._channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise AuthTransportError(
                f"signer {channel.peer_id} already has a live channel; "
                "close it before reconnecting"
            )
        self._channels[channel.peer_id] = channel
        return channel, finished

    def receive_frame(self, channel, frame):
        """Decrypt one frame and feed the coordinator.

        Returns the coordinator's reply wire bytes (round-2 request
        or result) or ``None``, exactly as
        ``SigningCoordinator.receive`` does. The authenticated
        signer id is the channel's handshake-derived peer id.
        """
        if self._channels.get(getattr(channel, "peer_id", None)) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this coordinator did not "
                "establish; refusing to attribute it to any signer"
            )
        wire = channel.receive(frame)
        return self._coordinator.receive(channel.peer_id, wire)

    def frame_for(self, signer_id, wire):
        """Encrypt coordinator reply wire bytes for one signer."""
        channel = self._channels.get(signer_id)
        if channel is None:
            raise AuthTransportError(
                f"no established channel to signer {signer_id}"
            )
        return channel.send(wire)


class AuthenticatedParticipant(_EndpointClaimedAdapter):
    """A ``SigningParticipant`` speaking over one authenticated channel.

    The participant initiates the handshake to the coordinator
    (participant ``COORDINATOR_ID`` by default) and must complete it
    -- including verifying the coordinator's identity against the
    pinned roster -- before any commitment frame can be produced, so
    a forged coordinator cannot collect commitments or partials.
    Round-2 requests and results arrive as frames and are decrypted
    on the channel; the participant's own binding/digest checks in
    ``coordinator.py`` still run on the plaintext wire bytes.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, participant, identity, roster,
                 coordinator_id=COORDINATOR_ID, *, endpoint=None):
        if not isinstance(participant, coordinator.SigningParticipant):
            raise AuthTransportError(
                "participant must be a coordinator.SigningParticipant"
            )
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        if identity.participant_id != participant.signer_id:
            raise AuthTransportError(
                "identity participant id must equal the participant's "
                "signer id"
            )
        self._participant = participant
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._coordinator_id = coordinator_id
        self._pending = None
        self._channel = None

    @property
    def participant(self):
        return self._participant

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def signer_id(self):
        return self._participant.signer_id

    @property
    def channel(self):
        """Established channel to the coordinator, or None."""
        return self._channel

    def begin_handshake(self, context_id=None, ephemeral_secret=None):
        """Start the handshake to the coordinator; return the hello."""
        if self._pending is not None or self._channel is not None:
            raise AuthTransportError("handshake already started")
        self._pending = self._endpoint.initiate(
            self._coordinator_id,
            context_id=context_id,
            ephemeral_secret=ephemeral_secret,
        )
        return self._pending.hello

    def accept_response(self, response, aux_rand=None):
        """Verify the coordinator flight; return the confirm flight."""
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        return self._pending.accept_response(response, aux_rand=aux_rand)

    def accept_finished(self, finished_frame):
        """Verify the finished frame; the channel is now established."""
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        self._channel = self._pending.accept_finished(finished_frame)
        self._pending = None
        return self._channel

    def _require_channel(self):
        if self._channel is None:
            raise AuthTransportError(
                "no established channel; complete the handshake first"
            )
        return self._channel

    def commitment_frame(self):
        """Round-1 commitment wire bytes as an authenticated frame."""
        return self._require_channel().send(
            self._participant.commitment_wire()
        )

    def receive_round2_frame(self, frame):
        """Decrypt a round-2 request frame; return the partial frame.

        A forged request fails either frame authentication or the
        participant's own checks, without burning the nonce pair.
        """
        channel = self._require_channel()
        wire = channel.receive(frame)
        return channel.send(self._participant.receive_round2(wire))

    def receive_result_frame(self, frame):
        """Decrypt a result frame; return the result wire bytes."""
        return self._require_channel().receive(frame)


# ---------------------------------------------------------------------------
# DKG-session adapter (dkg_transport.py semantics unchanged).
# ---------------------------------------------------------------------------

#: DKG participant ids (spec section 5.1: exactly the 7 oracles).
_DKG_PARTICIPANT_IDS = tuple(range(1, frost.ORACLE_COUNT + 1))


class AuthenticatedDkgCoordinator(_EndpointClaimedAdapter):
    """A ``DkgCoordinator`` reached only over authenticated channels.

    The DKG counterpart of ``AuthenticatedCoordinator``. Participants
    initiate handshakes to the coordinator endpoint;
    ``begin_handshake``/``finish_handshake`` drive the responder side
    and register each established channel under its authenticated
    peer id (one live channel per participant; a second established
    channel for the same participant refuses, so frames can never be
    ambiguous about which connection they belong to). A peer that
    authenticates honestly but is not a DKG participant (for example
    another roster identity) is refused registration at
    ``finish_handshake``: it gets no connection on which to inject a
    round 1 broadcast or a share. An impersonator -- an unpinned key
    claiming a participant id, or a valid roster key pinned for a
    different id -- fails the handshake confirm and registers
    nothing.

    Application frames enter through ``receive_frame(channel,
    frame)``: choosing the channel object is connection routing, and
    the sender id handed to the DKG coordinator is
    ``channel.peer_id`` from the handshake -- there is no parameter
    by which a caller or a frame could assert a different sender, so
    a participant sending a wire message that claims another
    participant's id is rejected by ``dkg_transport.py``'s sender
    check with the session undisturbed. Returns are exactly
    ``DkgCoordinator.receive``'s: the round 1 transcript wire bytes
    once every broadcast is in, a ``ShareDelivery`` routing record
    for an accepted share submission, True/False for a complaint,
    reveal, or verdict-digest broadcast copy newly recorded /
    exactly retransmitted, else ``None``. The coordinator
    adjudicates its copy as the session record and never relays
    broadcasts to participants -- they travel sender-to-peer, so
    attribution stays the sender's handshake identity, and no
    verdict is trusted from the coordinator. The transcript leaves through
    ``frame_for(participant_id, wire)``, encrypted on
    that participant's channel; the participant id there selects a
    destination connection, it asserts nothing about a sender.

    Share submissions are recorded here for routing, equivocation
    detection, and completion (hashes only, as in
    ``dkg_transport.py``), but the share bytes themselves are
    delivered sender-to-recipient over the participants' peer
    channels (see ``AuthenticatedDkgParticipant``), so a recipient's
    authenticated sender id is the sender's own handshake identity,
    never this coordinator vouching for bytes it forwarded.

    Frame-level rejection (tamper/replay/reorder/injection) raises
    ``FrameRejected`` before the coordinator sees anything, leaving
    the session undisturbed; coordinator-level rejection/abort
    semantics are exactly ``dkg_transport.py``'s, including
    identifiable abort naming an equivocating participant.
    Retransmission after a dropped frame means resending the exact
    frame bytes: a fresh frame for the same wire message would
    arrive past the expected sequence and fail closed.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, dkg_coordinator, identity, roster,
                 coordinator_id=COORDINATOR_ID, *, endpoint=None):
        if not isinstance(dkg_coordinator, dkg_transport.DkgCoordinator):
            raise AuthTransportError(
                "dkg_coordinator must be a dkg_transport.DkgCoordinator"
            )
        _check_participant_id(coordinator_id, "coordinator_id")
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        if identity.participant_id != coordinator_id:
            raise AuthTransportError(
                "identity participant id must equal the coordinator id"
            )
        self._coordinator = dkg_coordinator
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._channels = {}  # authenticated participant_id -> channel

    @property
    def coordinator(self):
        return self._coordinator

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def connected_participant_ids(self):
        return tuple(sorted(self._channels))

    def channel_for(self, participant_id):
        """Established channel to a participant, or None."""
        return self._channels.get(participant_id)

    def begin_handshake(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a participant's hello; return (pending, response)."""
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
        )
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        """Verify a confirm; return (channel, finished frame).

        Registers the channel under its authenticated peer id. An
        impersonator's confirm raises ``HandshakeError`` here and
        registers nothing. A peer that authenticates as an id
        outside the DKG participant set is refused registration
        (channel closed, ``AuthTransportError``): authentication
        alone does not make a roster identity a DKG participant.
        """
        if not isinstance(pending, ResponderHandshake):
            raise AuthTransportError("pending must come from begin_handshake")
        channel, finished = pending.accept_confirm(confirm)
        if channel.peer_id not in self._coordinator.participant_ids:
            channel.close()
            raise AuthTransportError(
                f"authenticated peer {channel.peer_id} is not a DKG "
                "participant; refusing to register a channel it could "
                "inject DKG messages on"
            )
        existing = self._channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise AuthTransportError(
                f"participant {channel.peer_id} already has a live "
                "channel; close it before reconnecting"
            )
        self._channels[channel.peer_id] = channel
        return channel, finished

    def receive_frame(self, channel, frame):
        """Decrypt one frame and feed the DKG coordinator.

        Returns the transcript wire bytes, a ``ShareDelivery``,
        True/False for a complaint/reveal/verdict-digest copy, or
        ``None``, exactly as ``DkgCoordinator.receive`` does. The
        authenticated sender id is the channel's handshake-derived
        peer id.
        """
        if self._channels.get(getattr(channel, "peer_id", None)) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this coordinator did not "
                "establish; refusing to attribute it to any participant"
            )
        wire = channel.receive(frame)
        return self._coordinator.receive(channel.peer_id, wire)

    def frame_for(self, participant_id, wire):
        """Encrypt coordinator wire bytes (the transcript) for one
        participant."""
        channel = self._channels.get(participant_id)
        if channel is None:
            raise AuthTransportError(
                f"no established channel to participant {participant_id}"
            )
        return channel.send(wire)


class AuthenticatedDkgParticipant(_EndpointClaimedAdapter):
    """A ``DkgParticipantEndpoint`` speaking over authenticated channels.

    The DKG counterpart of ``AuthenticatedParticipant``, with one
    channel to the DKG coordinator plus one channel to each fellow
    participant:

    - Coordinator channel: this participant initiates the handshake
      to the coordinator (participant ``COORDINATOR_ID`` by default)
      and must complete it -- including verifying the coordinator's
      identity against the pinned roster -- before any round 1 frame
      can be produced, so a forged coordinator cannot collect
      broadcasts or share submissions. Round 1 broadcasts and round 2
      share submissions leave on this channel; the round 1
      transcript arrives on it and is validated by the endpoint
      (binding, digest, proofs, its own published commitment)
      before any share is produced.
    - Peer channels: share bytes, complaint-round broadcasts, and
      verdict-digest broadcasts travel sender-to-recipient over a
      channel between the two
      participants, so the authenticated sender id handed to the
      endpoint's receive methods is that channel's
      handshake-derived ``peer_id`` -- never the sender id claimed
      inside the wire message, and never the coordinator vouching
      for a forwarded share or broadcast. A participant
      delivering a share wire message that claims another
      participant's id is therefore rejected by the endpoint's
      sender check with the endpoint undisturbed, and the
      coordinator cannot substitute share bytes a recipient will
      accept. Each pair needs one channel (frames flow both ways);
      which side initiates is the caller's convention, and a second
      live channel for the same peer refuses. Only fellow DKG
      participants get peer channels: an authenticated roster peer
      outside the participant set (the coordinator included) is
      refused registration, so it cannot inject shares.
    - Own share: a participant cannot handshake with itself, so its
      share to itself is accepted by local loopback
      (``accept_own_share``), with its own identity as the sender.

    The sender submits every share wire message to the coordinator
    as well (``share_submission_frames``), which is what lets the
    coordinator detect equivocation and judge completion from
    authenticated submissions while retaining only hashes. If a
    sender delivered different bytes directly to a recipient than
    it submitted, the recipient's MAC and Feldman checks and the
    identifiable-abort attribution still name that authenticated
    sender; the coordinator's hash record is a routing/completion
    record, not the recipient's acceptance proof.

    Frame-level rejection raises ``FrameRejected`` before the
    endpoint sees anything; endpoint-level rejection/abort semantics
    are exactly ``dkg_transport.py``'s. Retransmission after a
    dropped frame means resending the exact frame bytes.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, participant, identity, roster,
                 coordinator_id=COORDINATOR_ID, *, endpoint=None):
        if not isinstance(
            participant, dkg_transport.DkgParticipantEndpoint
        ):
            raise AuthTransportError(
                "participant must be a "
                "dkg_transport.DkgParticipantEndpoint"
            )
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        if identity.participant_id != participant.participant_id:
            raise AuthTransportError(
                "identity participant id must equal the participant's "
                "participant id"
            )
        _check_participant_id(coordinator_id, "coordinator_id")
        if coordinator_id == participant.participant_id:
            raise AuthTransportError(
                "coordinator id must differ from the participant id"
            )
        self._participant = participant
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._coordinator_id = coordinator_id
        self._pending = None
        self._channel = None
        self._peer_pending = {}  # peer_id -> InitiatorHandshake
        self._peer_channels = {}  # authenticated peer_id -> channel

    @property
    def participant(self):
        return self._participant

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def participant_id(self):
        return self._participant.participant_id

    @property
    def channel(self):
        """Established channel to the coordinator, or None."""
        return self._channel

    @property
    def connected_peer_ids(self):
        return tuple(sorted(self._peer_channels))

    def peer_channel_for(self, peer_id):
        """Established channel to a fellow participant, or None."""
        return self._peer_channels.get(peer_id)

    # -- coordinator channel ----------------------------------------------

    def begin_handshake(self, context_id=None, ephemeral_secret=None):
        """Start the handshake to the coordinator; return the hello."""
        if self._pending is not None or self._channel is not None:
            raise AuthTransportError("handshake already started")
        self._pending = self._endpoint.initiate(
            self._coordinator_id,
            context_id=context_id,
            ephemeral_secret=ephemeral_secret,
        )
        return self._pending.hello

    def accept_response(self, response, aux_rand=None):
        """Verify the coordinator flight; return the confirm flight.

        A failed attempt is terminal and cleared, so recovery is a
        fresh ``begin_handshake`` with a fresh context and ephemeral
        keys, never a resumed attempt.
        """
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            return self._pending.accept_response(
                response, aux_rand=aux_rand
            )
        except HandshakeError:
            self._pending = None
            raise

    def accept_finished(self, finished_frame):
        """Verify the finished frame; the channel is now established."""
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            self._channel = self._pending.accept_finished(finished_frame)
        except HandshakeError:
            self._pending = None
            raise
        self._pending = None
        return self._channel

    def _require_channel(self):
        if self._channel is None:
            raise AuthTransportError(
                "no established channel; complete the handshake first"
            )
        return self._channel

    # -- peer channels ------------------------------------------------------

    def _check_peer_id(self, peer_id):
        if peer_id not in _DKG_PARTICIPANT_IDS:
            raise AuthTransportError(
                f"peer {peer_id!r} is not a DKG participant; refusing "
                "a peer channel it could inject shares on"
            )
        if peer_id == self.participant_id:
            raise AuthTransportError(
                "a participant has no peer channel to itself; its own "
                "share is accepted by local loopback"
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
                "already started; one live channel per peer"
            )
        pending = self._endpoint.initiate(
            peer_id,
            context_id=context_id,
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
        """Verify a peer confirm; return (channel, finished frame).

        Registers the channel under its authenticated peer id. An
        impersonator's confirm raises ``HandshakeError`` and
        registers nothing; a peer that authenticates as an id
        outside the DKG participant set (or as this participant) is
        refused registration with the channel closed.
        """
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
                "peer channel; close it before reconnecting"
            )
        self._peer_channels[channel.peer_id] = channel

    def _require_peer_channel(self, peer_id):
        self._check_peer_id(peer_id)
        channel = self._peer_channels.get(peer_id)
        if channel is None:
            raise AuthTransportError(
                f"no established peer channel to participant {peer_id}; "
                "complete the peer handshake first"
            )
        return channel

    # -- DKG messages over the channels -------------------------------------

    def round1_frame(self):
        """Round 1 commitment broadcast wire bytes as a frame to the
        coordinator."""
        return self._require_channel().send(self._participant.round1_wire())

    def receive_transcript_frame(self, frame):
        """Decrypt a transcript frame from the coordinator.

        Returns True if newly accepted, False for an exact
        retransmission, exactly as the endpoint does. A forged
        transcript fails either frame authentication or the
        endpoint's own checks, without burning or revealing shares.
        """
        wire = self._require_channel().receive(frame)
        return self._participant.receive_transcript(wire)

    def share_submission_frames(self, ephemeral_secrets=None):
        """Round 2 share submissions to the coordinator, by recipient.

        Returns ``{recipient_id: frame}`` covering every participant
        including this one, in recipient order on the coordinator
        channel. The coordinator records each authenticated
        submission's hash for routing, equivocation detection, and
        completion; the share bytes themselves reach recipients over
        the peer channels (``share_delivery_frame``).
        ``ephemeral_secrets`` is passed to the endpoint for
        deterministic tests only.
        """
        channel = self._require_channel()
        share_wires = self._participant.produce_share_wires(
            ephemeral_secrets
        )
        return {
            recipient_id: channel.send(share_wires[recipient_id])
            for recipient_id in _DKG_PARTICIPANT_IDS
        }

    def share_delivery_frame(self, recipient_id, ephemeral_secrets=None):
        """This participant's share to ``recipient_id`` as a frame on
        that recipient's peer channel.

        The recipient attributes the share to this participant
        because the frame arrives on a channel whose handshake
        authenticated this participant, not because the wire message
        claims this sender id.
        """
        channel = self._require_peer_channel(recipient_id)
        share_wires = self._participant.produce_share_wires(
            ephemeral_secrets
        )
        return channel.send(share_wires[recipient_id])

    def accept_own_share(self, ephemeral_secrets=None):
        """Accept this participant's share to itself by local loopback.

        There is no channel to itself; the sender identity is this
        participant's own, and the endpoint still runs its binding,
        sender, MAC, and duplicate checks on the wire bytes.
        """
        share_wires = self._participant.produce_share_wires(
            ephemeral_secrets
        )
        return self._participant.receive_share(
            self.participant_id, share_wires[self.participant_id]
        )

    def receive_share_frame(self, channel, frame):
        """Decrypt one share frame from a fellow participant.

        Returns True if newly accepted, False for an exact
        retransmission, exactly as the endpoint does. The
        authenticated sender id is the channel's handshake-derived
        peer id; a share wire message claiming a different sender is
        rejected by the endpoint with the endpoint undisturbed, and
        a frame on a channel this participant did not establish as a
        peer channel is attributed to nobody.
        """
        if self._peer_channels.get(
            getattr(channel, "peer_id", None)
        ) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this participant did not "
                "establish as a peer channel; refusing to attribute "
                "it to any participant"
            )
        wire = channel.receive(frame)
        return self._participant.receive_share(channel.peer_id, wire)

    def _broadcast_frames(self, wire):
        """One broadcast wire as frames keyed by recipient id.

        Peers get it on their peer channels and the coordinator
        gets its record copy on the coordinator channel (key
        ``coordinator_id``); the sender's own endpoint already
        applied the broadcast locally when producing it. Call once
        per broadcast: each call frames fresh channel sequences.
        """
        # Require every channel before framing any, so a missing
        # channel consumes no frame sequence anywhere.
        coordinator_channel = self._require_channel()
        peer_channels = {
            peer_id: self._require_peer_channel(peer_id)
            for peer_id in _DKG_PARTICIPANT_IDS
            if peer_id != self.participant_id
        }
        frames = {self._coordinator_id: coordinator_channel.send(wire)}
        for peer_id, channel in peer_channels.items():
            frames[peer_id] = channel.send(wire)
        return frames

    def complaint_frames(self, dealer_id):
        """Complaint against ``dealer_id`` as broadcast frames.

        Returns ``{recipient_id: frame}`` covering every peer plus
        the coordinator copy, keyed by recipient id. The endpoint
        files the complaint in its own adjudication session first
        (``DkgParticipantEndpoint.complaint_wire``); each receiving
        endpoint adjudicates it under this participant's handshake
        identity, never a wire-claimed complainant id.
        """
        return self._broadcast_frames(
            self._participant.complaint_wire(dealer_id)
        )

    def reveal_frames(self, complainant_id):
        """Dealer reveal answering ``complainant_id`` as broadcast frames.

        Returns ``{recipient_id: frame}`` covering every peer plus
        the coordinator copy. Refused by the endpoint unless a
        complaint from that participant is actually pending against
        this dealer, so a share is never published outside
        adjudication.
        """
        return self._broadcast_frames(
            self._participant.reveal_wire(complainant_id)
        )

    def verdict_digest_frames(self):
        """Verdict digest as broadcast frames, before finalization.

        Returns ``{recipient_id: frame}`` covering every peer plus
        the coordinator copy. The endpoint produces its digest
        first (``DkgParticipantEndpoint.verdict_digest_wire``:
        every share in, none Feldman-invalid, no complaint
        pending, complaint round closed over the digested
        transcript); each receiving endpoint records it under this
        participant's handshake identity and finalizes only when
        every participant's digest equals its own.
        """
        return self._broadcast_frames(
            self._participant.verdict_digest_wire()
        )

    def receive_broadcast_frame(self, channel, frame):
        """Decrypt one broadcast frame from a fellow participant.

        Complaint, reveal, and verdict-digest broadcasts all
        arrive this way. Returns True if newly
        adjudicated/recorded, False for an exact retransmission,
        exactly as the endpoint does. The authenticated sender id
        is the channel's handshake-derived peer id; a broadcast
        claiming a different complainant/dealer/digest owner is
        rejected by the endpoint with the endpoint undisturbed,
        and a frame on a channel this participant did not establish
        as a peer channel is attributed to nobody. An invalid or
        unsolicited reveal, or an equivocating verdict digest,
        aborts the endpoint naming the dealer/sender.
        """
        if self._peer_channels.get(
            getattr(channel, "peer_id", None)
        ) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this participant did not "
                "establish as a peer channel; refusing to attribute "
                "it to any participant"
            )
        wire = channel.receive(frame)
        message = dkg_transport.decode_message(wire)
        if message["type"] == "complaint":
            return self._participant.receive_complaint(
                channel.peer_id, wire
            )
        if message["type"] == "reveal":
            return self._participant.receive_reveal(channel.peer_id, wire)
        if message["type"] == "verdict_digest":
            return self._participant.receive_verdict_digest(
                channel.peer_id, wire
            )
        raise dkg_transport.MessageRejected(
            f"expected a complaint/reveal/verdict-digest broadcast, "
            f"got {message['type']}"
        )


# ---------------------------------------------------------------------------
# Evidence-signing adapter (attestation_v2.py over authenticated channels).
# ---------------------------------------------------------------------------


def _copy_attestation(attestation):
    if attestation is None:
        return None
    copied = dict(attestation)
    copied["sources"] = list(attestation["sources"])
    return copied


def _prepare_evidence_session(*, tier, public, tier_pubkeys, signer_ids,
                              session_id, coordinator_id, roster,
                              vault_id, attestation_type,
                              price_usd_cents, twap_window_seconds,
                              twap_start, twap_end, sources,
                              breaker_active, maturity_at,
                              quorum_reached_within_24h, now, p0_cents):
    """Validate one evidence session's shared parameters.

    Returns ``(unsigned_attestation, selected_signer_ids,
    message_hash, state)`` where ``state`` is the policy-state dict
    for final verification, or ``None`` when no state was supplied.
    Attestation-field refusals are ``attestation_v2``'s
    (``AttestationV2Error``); session-shape refusals (public
    parameters not the declared tier's pinned key, roster not
    pinning the coordinator/selected signers, malformed session id)
    are ``AuthTransportError``. Both fail closed before any channel
    or partial exists.
    """
    unsigned = attestation_v2.prepare_attestation_v2(
        tier=tier,
        signer_ids=signer_ids,
        tier_pubkeys=tier_pubkeys,
        vault_id=vault_id,
        attestation_type=attestation_type,
        price_usd_cents=price_usd_cents,
        twap_window_seconds=twap_window_seconds,
        twap_start=twap_start,
        twap_end=twap_end,
        sources=sources,
        breaker_active=breaker_active,
        maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h,
        now=now,
        p0_cents=p0_cents,
    )
    selected = tuple(sorted(signer_ids))
    if not isinstance(public, frost.GroupPublic):
        raise AuthTransportError(
            "public must be a frost.GroupPublic value (public "
            "parameters only; shares stay with their signers)"
        )
    if public.threshold != frost.TIER_THRESHOLDS[tier]:
        raise AuthTransportError(
            f"public threshold {public.threshold} does not match the "
            f"{tier} tier threshold {frost.TIER_THRESHOLDS[tier]}"
        )
    if public.group_pubkey != tier_pubkeys[tier]:
        raise AuthTransportError(
            f"public group pubkey does not match the pinned {tier} "
            "tier pubkey; refusing to sign a tier label with another "
            "tier's key"
        )
    if tuple(public.participant_ids) != tuple(
        range(1, frost.ORACLE_COUNT + 1)
    ):
        raise AuthTransportError(
            f"public participants must be exactly signer ids "
            f"1..{frost.ORACLE_COUNT}"
        )
    if not isinstance(session_id, bytes) or len(session_id) != 32:
        raise AuthTransportError("session_id must be exactly 32 bytes")
    _check_participant_id(coordinator_id, "coordinator_id")
    if coordinator_id in selected:
        raise AuthTransportError(
            "coordinator id must not be a selected signer"
        )
    if not isinstance(roster, Roster):
        raise AuthTransportError("roster must be a Roster value")
    if coordinator_id not in roster:
        raise AuthTransportError(
            f"coordinator {coordinator_id} is not in the roster; "
            "refusing an unpinned coordinator identity"
        )
    unpinned = [signer_id for signer_id in selected
                if signer_id not in roster]
    if unpinned:
        raise AuthTransportError(
            f"selected signer(s) {unpinned} are not in the roster; "
            "refusing unpinned signer identities"
        )
    state = None
    if now is not None:
        # prepare_attestation_v2 already enforced all-or-nothing.
        state = {
            "breaker_active": breaker_active,
            "maturity_at": maturity_at,
            "quorum_reached_within_24h": quorum_reached_within_24h,
            "now": now,
        }
    return (
        unsigned,
        selected,
        attestation_v2.attestation_message_hash_v2(unsigned),
        state,
    )


def _verify_assembled_evidence(unsigned, signature, *, tier, tier_pubkeys,
                               message_hash, state, vault_id, p0_cents):
    """Assemble and check a completed evidence attestation.

    The signature must verify under the pinned tier key over the
    prepared message hash, and when policy state was supplied the
    assembled attestation must pass ``verify_attestation_v2``
    unchanged. Returns the assembled dict, or ``None`` if any check
    fails (callers fail closed with their own error type).
    """
    if not _bip340.schnorr_verify(
        tier_pubkeys[tier], message_hash, signature
    ):
        return None
    attestation = attestation_v2.assemble_attestation_v2(
        unsigned, signature
    )
    if state is not None:
        verdict = attestation_v2.verify_attestation_v2(
            attestation,
            tier_pubkeys,
            expected_vault_id=vault_id,
            p0_cents=p0_cents,
            **state,
        )
        if not verdict.accepted:
            return None
    return attestation


class AuthenticatedEvidenceCoordinator(_EndpointClaimedAdapter):
    """Attestation v2 evidence signing over authenticated channels.

    The coordinator side of the distributed evidence signer. It is
    constructed from public data only -- the tier's
    ``frost.GroupPublic`` parameters, the pinned tier keys, the
    selected signer set, and the attestation fields -- and prepares
    the exact unsigned attestation itself
    (``attestation_v2.prepare_attestation_v2``), so every refusal
    the in-process signer makes happens here before any channel
    exists. It holds no shares and no nonce secrets and therefore
    cannot forge a signature or substitute a partial for a signer
    who did not send one; it is a single point for liveness only.

    Selected signers initiate handshakes to the coordinator
    endpoint; ``begin_handshake``/``finish_handshake`` drive the
    responder side and register each established channel under its
    authenticated peer id. Only selected signers get registered
    channels (one live channel per signer): an impersonator fails
    the handshake confirm and registers nothing, and a fully
    authenticated roster peer outside the selected set is refused
    registration with its channel closed, so neither has a
    connection on which to inject a commitment or partial.
    Application frames enter through ``receive_frame(channel,
    frame)``: choosing the channel object is connection routing,
    and the signer id handed to the signing coordinator is
    ``channel.peer_id`` from the handshake -- there is no parameter
    by which a caller or a frame could assert a different sender,
    so a selected signer sending a wire message that claims another
    signer's id is rejected with the session undisturbed. Returns
    are exactly ``SigningCoordinator.receive``'s: the round-2
    request wire bytes once every selected commitment is in, the
    result wire bytes once every partial is in and aggregated, else
    ``None``. On completion the attestation is assembled and
    checked (see ``_verify_assembled_evidence``) before the result
    is handed out; ``attestation`` then carries the signed dict in
    exactly the in-process signer's shape. Coordinator replies
    leave through ``frame_for(signer_id, wire)``, encrypted on that
    signer's channel; the signer id there selects a destination
    connection, it asserts nothing about a sender.

    Frame-level rejection (tamper/replay/reorder/injection) raises
    ``FrameRejected`` before the coordinator sees anything, leaving
    the session undisturbed; coordinator-level rejection/abort
    semantics are exactly ``coordinator.py``'s, including
    identifiable abort naming an equivocating signer or an invalid
    partial. Retransmission after a dropped frame means resending
    the exact frame bytes: a fresh frame for the same wire message
    would arrive past the expected sequence and fail closed.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction -- validated
    before the evidence session is prepared. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 session_id, deadline, identity, roster,
                 coordinator_id=COORDINATOR_ID, clock=None,
                 vault_id, attestation_type, price_usd_cents,
                 twap_window_seconds, twap_start, twap_end, sources,
                 breaker_active=None, maturity_at=None,
                 quorum_reached_within_24h=None, now=None,
                 p0_cents=None, endpoint=None):
        # Endpoint first: a mismatched/quarantined durable
        # endpoint refuses before any session preparation.
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        _check_participant_id(coordinator_id, "coordinator_id")
        if identity.participant_id != coordinator_id:
            raise AuthTransportError(
                "identity participant id must equal the coordinator id"
            )
        unsigned, selected, message_hash, state = (
            _prepare_evidence_session(
                tier=tier, public=public, tier_pubkeys=tier_pubkeys,
                signer_ids=signer_ids, session_id=session_id,
                coordinator_id=coordinator_id, roster=roster,
                vault_id=vault_id, attestation_type=attestation_type,
                price_usd_cents=price_usd_cents,
                twap_window_seconds=twap_window_seconds,
                twap_start=twap_start, twap_end=twap_end,
                sources=sources, breaker_active=breaker_active,
                maturity_at=maturity_at,
                quorum_reached_within_24h=quorum_reached_within_24h,
                now=now, p0_cents=p0_cents,
            )
        )
        signing_coordinator_kwargs = {}
        if clock is not None:
            signing_coordinator_kwargs["clock"] = clock
        self._coordinator = coordinator.SigningCoordinator(
            tier, public, session_id, message_hash, selected, deadline,
            **signing_coordinator_kwargs,
        )
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._channels = {}  # authenticated signer_id -> channel
        self._tier = tier
        self._tier_pubkeys = dict(tier_pubkeys)
        self._selected = selected
        self._session_id = session_id
        self._message_hash = message_hash
        self._unsigned = unsigned
        self._state = state
        self._vault_id = vault_id
        self._p0_cents = p0_cents
        self._attestation = None

    @property
    def coordinator(self):
        return self._coordinator

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def tier(self):
        return self._tier

    @property
    def session_id(self):
        return self._session_id

    @property
    def message_hash(self):
        return self._message_hash

    @property
    def selected_signer_ids(self):
        return self._selected

    @property
    def connected_signer_ids(self):
        return tuple(sorted(self._channels))

    @property
    def state(self):
        return self._coordinator.state

    @property
    def missing_signers(self):
        return self._coordinator.missing_signers

    @property
    def unsigned_attestation(self):
        """The exact unsigned attestation this session signs (a copy)."""
        return _copy_attestation(self._unsigned)

    @property
    def attestation(self):
        """The assembled signed attestation once complete, else None."""
        return _copy_attestation(self._attestation)

    def channel_for(self, signer_id):
        """Established channel to a selected signer, or None."""
        return self._channels.get(signer_id)

    def begin_handshake(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a signer's hello; return (pending, response flight)."""
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
        )
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        """Verify a confirm; return (channel, finished frame).

        Registers the channel under its authenticated peer id. An
        impersonator's confirm raises ``HandshakeError`` here and
        registers nothing. A peer that authenticates as an id
        outside the selected signer set is refused registration
        (channel closed, ``AuthTransportError``): authentication
        alone does not make a roster identity a signer in this
        session.
        """
        if not isinstance(pending, ResponderHandshake):
            raise AuthTransportError("pending must come from begin_handshake")
        channel, finished = pending.accept_confirm(confirm)
        if channel.peer_id not in self._selected:
            channel.close()
            raise AuthTransportError(
                f"authenticated peer {channel.peer_id} is not a "
                "selected signer in this evidence session; refusing "
                "to register a channel it could inject commitments "
                "or partials on"
            )
        existing = self._channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise AuthTransportError(
                f"signer {channel.peer_id} already has a live "
                "channel; close it before reconnecting"
            )
        self._channels[channel.peer_id] = channel
        return channel, finished

    def receive_frame(self, channel, frame):
        """Decrypt one frame and feed the signing coordinator.

        Returns the round-2 request or result wire bytes, or
        ``None``, exactly as ``SigningCoordinator.receive`` does.
        The authenticated signer id is the channel's
        handshake-derived peer id. When the session completes, the
        attestation is assembled and checked before the result is
        handed out; a completed aggregate that does not verify as
        this session's attestation raises ``AuthTransportError``
        and no result is released.
        """
        if self._channels.get(getattr(channel, "peer_id", None)) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this coordinator did not "
                "establish; refusing to attribute it to any signer"
            )
        wire = channel.receive(frame)
        reply = self._coordinator.receive(channel.peer_id, wire)
        if self._coordinator.state == coordinator.STATE_COMPLETE:
            self._assemble_completed()
        return reply

    def _assemble_completed(self):
        signature = self._coordinator.signature
        if self._attestation is not None:
            if self._attestation["signature"] != signature.hex():
                raise AuthTransportError(
                    "completed aggregate changed after assembly; "
                    "refusing to release a substituted attestation"
                )
            return
        attestation = _verify_assembled_evidence(
            self._unsigned, signature,
            tier=self._tier, tier_pubkeys=self._tier_pubkeys,
            message_hash=self._message_hash, state=self._state,
            vault_id=self._vault_id, p0_cents=self._p0_cents,
        )
        if attestation is None:
            raise AuthTransportError(
                "completed aggregate does not verify as this "
                "session's attestation; refusing to release it"
            )
        self._attestation = attestation

    def frame_for(self, signer_id, wire):
        """Encrypt coordinator reply wire bytes for one selected signer."""
        channel = self._channels.get(signer_id)
        if channel is None:
            raise AuthTransportError(
                f"no established channel to signer {signer_id}"
            )
        return channel.send(wire)


class AuthenticatedEvidenceParticipant(_EndpointClaimedAdapter):
    """One selected signer's evidence endpoint over an authenticated
    channel.

    The participant is constructed with only its own ``frost.Signer``
    (its own share, one fresh nonce pair -- never reused across
    messages, tiers, or between price-evidence and outcome signing)
    plus the same public session parameters and attestation fields
    the coordinator was constructed with. It independently prepares
    the unsigned attestation and derives the message hash, and its
    ``SigningParticipant`` is bound to that hash, the tier, the
    group key, the session id, and the selected set: a coordinator
    that prepared different fields (a different price, vault, tier,
    or window) produces round-2 requests bound to a different hash,
    which this participant refuses without burning its nonce pair.

    The participant initiates the handshake to the coordinator and
    must complete it -- including verifying the coordinator's
    identity against the pinned roster -- before any commitment
    frame can be produced, so a forged coordinator cannot collect
    commitments or partials. A failed handshake attempt is terminal
    and cleared, so recovery is a fresh ``begin_handshake`` with a
    fresh context and ephemeral keys, never a resumed attempt.
    Round-2 requests and results arrive as frames and are decrypted
    on the channel; the participant's own binding/digest checks in
    ``coordinator.py`` still run on the plaintext wire bytes before
    signing, and a result is accepted only if it is bound to this
    session/tier/group key/message hash and selected set and its
    signature verifies under the pinned tier key over this
    participant's own prepared hash (plus full
    ``verify_attestation_v2`` when policy state was supplied), so a
    coordinator cannot substitute a different attestation or
    signature at result time either. Retransmission after a dropped
    frame means resending the exact frame bytes.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction -- validated
    before the evidence session is prepared. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 session_id, signer, identity, roster,
                 coordinator_id=COORDINATOR_ID,
                 vault_id, attestation_type, price_usd_cents,
                 twap_window_seconds, twap_start, twap_end, sources,
                 breaker_active=None, maturity_at=None,
                 quorum_reached_within_24h=None, now=None,
                 p0_cents=None, endpoint=None):
        # Endpoint first: a mismatched/quarantined durable
        # endpoint refuses before any session preparation.
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        if not isinstance(signer, frost.Signer):
            raise AuthTransportError(
                "signer must be a frost.Signer value holding only "
                "this signer's own share"
            )
        if identity.participant_id != signer.signer_id:
            raise AuthTransportError(
                "identity participant id must equal the participant's "
                "signer id"
            )
        unsigned, selected, message_hash, state = (
            _prepare_evidence_session(
                tier=tier, public=public, tier_pubkeys=tier_pubkeys,
                signer_ids=signer_ids, session_id=session_id,
                coordinator_id=coordinator_id, roster=roster,
                vault_id=vault_id, attestation_type=attestation_type,
                price_usd_cents=price_usd_cents,
                twap_window_seconds=twap_window_seconds,
                twap_start=twap_start, twap_end=twap_end,
                sources=sources, breaker_active=breaker_active,
                maturity_at=maturity_at,
                quorum_reached_within_24h=quorum_reached_within_24h,
                now=now, p0_cents=p0_cents,
            )
        )
        if signer.signer_id not in selected:
            raise AuthTransportError(
                f"signer {signer.signer_id} is not in the selected "
                "signer set for this evidence session"
            )
        self._participant = coordinator.SigningParticipant(
            tier, public, session_id, message_hash, selected, signer
        )
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._coordinator_id = coordinator_id
        self._pending = None
        self._channel = None
        self._tier = tier
        self._tier_pubkeys = dict(tier_pubkeys)
        self._selected = selected
        self._session_id = session_id
        self._message_hash = message_hash
        self._unsigned = unsigned
        self._state = state
        self._vault_id = vault_id
        self._p0_cents = p0_cents
        self._attestation = None
        self._accepted_result_wire = None

    @property
    def participant(self):
        return self._participant

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def signer_id(self):
        return self._participant.signer_id

    @property
    def channel(self):
        """Established channel to the coordinator, or None."""
        return self._channel

    @property
    def tier(self):
        return self._tier

    @property
    def session_id(self):
        return self._session_id

    @property
    def message_hash(self):
        return self._message_hash

    @property
    def selected_signer_ids(self):
        return self._selected

    @property
    def has_signed(self):
        return self._participant.has_signed

    @property
    def unsigned_attestation(self):
        """The exact unsigned attestation this participant signs (a copy)."""
        return _copy_attestation(self._unsigned)

    @property
    def attestation(self):
        """The accepted signed attestation once received, else None."""
        return _copy_attestation(self._attestation)

    def begin_handshake(self, context_id=None, ephemeral_secret=None):
        """Start the handshake to the coordinator; return the hello."""
        if self._pending is not None or self._channel is not None:
            raise AuthTransportError("handshake already started")
        self._pending = self._endpoint.initiate(
            self._coordinator_id,
            context_id=context_id,
            ephemeral_secret=ephemeral_secret,
        )
        return self._pending.hello

    def accept_response(self, response, aux_rand=None):
        """Verify the coordinator flight; return the confirm flight.

        A forged coordinator (unpinned key, or another participant's
        key claimed as the coordinator) fails here, before any
        commitment exists; the attempt is cleared so the honest
        handshake can proceed as a fresh attempt.
        """
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            return self._pending.accept_response(
                response, aux_rand=aux_rand
            )
        except HandshakeError:
            self._pending = None
            raise

    def accept_finished(self, finished_frame):
        """Verify the finished frame; the channel is now established."""
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            self._channel = self._pending.accept_finished(finished_frame)
        except HandshakeError:
            self._pending = None
            raise
        self._pending = None
        return self._channel

    def _require_channel(self):
        if self._channel is None:
            raise AuthTransportError(
                "no established channel; complete the handshake first"
            )
        return self._channel

    def commitment_frame(self):
        """Round-1 commitment wire bytes as an authenticated frame."""
        return self._require_channel().send(
            self._participant.commitment_wire()
        )

    def receive_round2_frame(self, frame):
        """Decrypt a round-2 request frame; return the partial frame.

        A forged or misbound request fails either frame
        authentication or the participant's own checks, without
        burning the nonce pair; the honest request can still be
        signed afterwards.
        """
        channel = self._require_channel()
        wire = channel.receive(frame)
        return channel.send(self._participant.receive_round2(wire))

    def receive_result_frame(self, frame):
        """Decrypt a result frame; return the signed attestation dict.

        The result must be bound to this participant's own session,
        tier, group key, prepared message hash, and selected set,
        and its signature must verify under the pinned tier key
        over that hash (plus full ``verify_attestation_v2`` when
        policy state was supplied). Anything else raises
        ``coordinator.MessageRejected`` (or ``WireError`` for
        malformed bytes) and no attestation is accepted; an exact
        retransmission of an accepted result, re-framed by the
        coordinator, returns the same attestation.
        """
        wire = self._require_channel().receive(frame)
        if self._accepted_result_wire is not None:
            if wire == self._accepted_result_wire:
                return _copy_attestation(self._attestation)
            raise coordinator.MessageRejected(
                "a different result after an accepted attestation "
                "cannot substitute it"
            )
        message = coordinator.decode_message(wire)
        if message["type"] != "result":
            raise coordinator.MessageRejected("expected a result message")
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["group_pubkey"]
            != self._tier_pubkeys[self._tier].hex()
            or message["message_hash"] != self._message_hash.hex()
        ):
            raise coordinator.MessageRejected(
                "result is bound to a different session/tier/group "
                "key/message hash than this participant prepared"
            )
        if message["payload"]["signer_ids"] != list(self._selected):
            raise coordinator.MessageRejected(
                "result signer set does not match the selected set "
                "agreed for this session"
            )
        signature = bytes.fromhex(message["payload"]["signature"])
        attestation = _verify_assembled_evidence(
            self._unsigned, signature,
            tier=self._tier, tier_pubkeys=self._tier_pubkeys,
            message_hash=self._message_hash, state=self._state,
            vault_id=self._vault_id, p0_cents=self._p0_cents,
        )
        if attestation is None:
            raise coordinator.MessageRejected(
                "result signature does not verify as this "
                "participant's prepared attestation under the "
                "pinned tier key"
            )
        self._attestation = attestation
        self._accepted_result_wire = bytes(wire)
        return _copy_attestation(attestation)


# ---------------------------------------------------------------------------
# Outcome-signing adapter (outcome_v2.py over authenticated channels).
#
# Wire codec first: strict canonical JSON, mirroring coordinator.py.
# Every message binds version, type, session id, tier, and group
# pubkey; signing-phase messages additionally bind the announcement
# fingerprint, CET step, and outcome message, so a frame cannot be
# replayed across announcements, steps, or sessions even if it is
# re-framed on a fresh channel. Decoding fails closed on duplicate
# keys, unknown/missing fields, floats, booleans where integers
# belong, bad or uppercase hex, out-of-bounds values, trailing
# data, and any non-canonical encoding.
# ---------------------------------------------------------------------------

_OUTCOME_WIRE_VERSION = 1
_TYPE_OUTCOME_COMMITMENTS = "outcome_announcement_commitments"
_TYPE_OUTCOME_ANNOUNCEMENT = "outcome_announcement"
_TYPE_OUTCOME_REQUEST = "outcome_signing_request"
_TYPE_OUTCOME_PARTIAL = "outcome_partial"
_TYPE_OUTCOME_RE_RELEASE = "outcome_re_release"
_TYPE_OUTCOME_RESULT = "outcome_result"

_OUTCOME_COMMON_FIELDS = {
    "version", "type", "session_id", "tier", "group_pubkey", "payload",
}
_OUTCOME_FIELDS_BY_TYPE = {
    _TYPE_OUTCOME_COMMITMENTS: _OUTCOME_COMMON_FIELDS | {"signer_id"},
    _TYPE_OUTCOME_ANNOUNCEMENT: _OUTCOME_COMMON_FIELDS,
    _TYPE_OUTCOME_REQUEST: _OUTCOME_COMMON_FIELDS,
    _TYPE_OUTCOME_PARTIAL: _OUTCOME_COMMON_FIELDS | {"signer_id"},
    _TYPE_OUTCOME_RE_RELEASE: _OUTCOME_COMMON_FIELDS | {"signer_id"},
    _TYPE_OUTCOME_RESULT: _OUTCOME_COMMON_FIELDS,
}
_OUTCOME_PAYLOAD_FIELDS_BY_TYPE = {
    _TYPE_OUTCOME_COMMITMENTS: {
        "vault_id", "p0_usd_cents", "signer_ids", "steps",
        "commitments",
    },
    _TYPE_OUTCOME_ANNOUNCEMENT: {
        "announcement", "announcement_fingerprint",
    },
    _TYPE_OUTCOME_REQUEST: {
        "announcement_fingerprint", "signer_ids", "evidence",
        "breaker_active", "maturity_at", "quorum_reached_within_24h",
        "now", "cet_step", "attested_price_usd_cents",
        "outcome_message",
    },
    _TYPE_OUTCOME_PARTIAL: {
        "announcement_fingerprint", "cet_step", "outcome_message",
        "value",
    },
    _TYPE_OUTCOME_RE_RELEASE: {
        "announcement_fingerprint", "cet_step", "outcome_message",
        "outcome",
    },
    _TYPE_OUTCOME_RESULT: {
        "announcement_fingerprint", "cet_step", "outcome_message",
        "outcome",
    },
}
_EVIDENCE_WIRE_FIELDS = {
    "version", "oracle_set_id", "vault_id", "attestation_type",
    "threshold_tier", "price_usd_cents", "twap_window_seconds",
    "twap_start", "twap_end", "sources", "signature",
}
_OUTCOME_DICT_FIELDS = {
    "version", "oracle_set_id", "threshold_tier", "vault_id",
    "p0_usd_cents", "attested_price_usd_cents", "cet_step",
    "price_bps", "grid_price_usd_cents", "outcome_message",
    "group_nonce", "adaptor_point", "signer_ids", "cet_locktime",
    "signature", "adaptation_secret",
}
_OUTCOME_HEX_DIGITS = frozenset("0123456789abcdef")
_MAX_WIRE_TIMESTAMP = 2**63 - 1
_MAX_WIRE_CENTS = 2**64 - 1


def _outcome_check_hex(value, byte_length, what):
    if (
        not isinstance(value, str)
        or len(value) != 2 * byte_length
        or any(char not in _OUTCOME_HEX_DIGITS for char in value)
    ):
        raise coordinator.WireError(
            f"{what} must be {2 * byte_length} lowercase hex characters"
        )
    return value


def _outcome_check_int(value, what, low, high):
    if not _is_int(value) or not low <= value <= high:
        raise coordinator.WireError(
            f"{what} must be an integer in [{low}, {high}]"
        )
    return value


def _outcome_check_signer_ids(value, what="signer_ids"):
    if not isinstance(value, list) or not 1 <= len(value) <= frost.ORACLE_COUNT:
        raise coordinator.WireError(
            f"{what} must be a list of 1..{frost.ORACLE_COUNT} signer ids"
        )
    for signer_id in value:
        _outcome_check_int(
            signer_id, f"{what} entry", 1, frost.ORACLE_COUNT
        )
    if value != sorted(value) or len(set(value)) != len(value):
        raise coordinator.WireError(
            f"{what} must be sorted and distinct"
        )
    return value


def _outcome_check_steps(value):
    if not isinstance(value, list) or not 1 <= len(value) <= outcome_v2.CET_COUNT:
        raise coordinator.WireError(
            f"steps must be a list of 1..{outcome_v2.CET_COUNT} CET steps"
        )
    for step in value:
        _outcome_check_int(step, "steps entry", 0, outcome_v2.CET_COUNT - 1)
    if value != sorted(value) or len(set(value)) != len(value):
        raise coordinator.WireError("steps must be sorted and distinct")
    return value


def _validate_evidence_wire(evidence):
    """Strict shape of a signed attestation v2 dict on the wire.

    Shape only: policy, tier, vault, price domain, and signature
    are judged by ``verify_attestation_v2`` through the outcome
    evidence gate, never by the codec.
    """
    if not isinstance(evidence, dict) or set(evidence) != _EVIDENCE_WIRE_FIELDS:
        raise coordinator.WireError(
            "evidence fields must be exactly the attestation v2 field set"
        )
    _outcome_check_int(evidence["version"], "evidence version", 2, 2)
    _outcome_check_hex(evidence["oracle_set_id"], 32, "evidence oracle_set_id")
    _outcome_check_hex(evidence["vault_id"], 32, "evidence vault_id")
    for field in ("attestation_type", "threshold_tier"):
        value = evidence[field]
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 32
            or any(not 33 <= ord(char) <= 126 for char in value)
        ):
            raise coordinator.WireError(
                f"evidence {field} must be a short printable string"
            )
    _outcome_check_int(
        evidence["price_usd_cents"], "evidence price_usd_cents",
        1, _MAX_WIRE_CENTS,
    )
    _outcome_check_int(
        evidence["twap_window_seconds"], "evidence twap_window_seconds",
        1, 86_400,
    )
    _outcome_check_int(
        evidence["twap_start"], "evidence twap_start", 0, _MAX_WIRE_TIMESTAMP
    )
    _outcome_check_int(
        evidence["twap_end"], "evidence twap_end", 0, _MAX_WIRE_TIMESTAMP
    )
    sources = evidence["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 16:
        raise coordinator.WireError("evidence sources must be a short list")
    for source in sources:
        if (
            not isinstance(source, str)
            or not 1 <= len(source) <= 64
            or any(not 33 <= ord(char) <= 126 for char in source)
        ):
            raise coordinator.WireError(
                "evidence sources must be short printable strings"
            )
    if sources != sorted(sources) or len(set(sources)) != len(sources):
        raise coordinator.WireError(
            "evidence sources must be sorted and distinct (canonical form)"
        )
    _outcome_check_hex(evidence["signature"], 64, "evidence signature")
    return evidence


def _validate_outcome_dict_wire(outcome):
    """Strict shape of an outcome dict on the wire (shape only)."""
    if not isinstance(outcome, dict) or set(outcome) != _OUTCOME_DICT_FIELDS:
        raise coordinator.WireError(
            "outcome fields must be exactly the attested field set"
        )
    _outcome_check_int(outcome["version"], "outcome version", 2, 2)
    _outcome_check_hex(outcome["oracle_set_id"], 32, "outcome oracle_set_id")
    if outcome["threshold_tier"] not in frost.TIER_THRESHOLDS:
        raise coordinator.WireError("outcome threshold_tier is unknown")
    _outcome_check_hex(outcome["vault_id"], 32, "outcome vault_id")
    _outcome_check_int(
        outcome["p0_usd_cents"], "outcome p0_usd_cents", 1, _MAX_WIRE_CENTS
    )
    _outcome_check_int(
        outcome["attested_price_usd_cents"],
        "outcome attested_price_usd_cents", 1, _MAX_WIRE_CENTS,
    )
    _outcome_check_int(
        outcome["cet_step"], "outcome cet_step", 0, outcome_v2.CET_COUNT - 1
    )
    _outcome_check_int(
        outcome["price_bps"], "outcome price_bps",
        outcome_v2.RANGE_MIN_BPS, 20_000,
    )
    _outcome_check_int(
        outcome["grid_price_usd_cents"], "outcome grid_price_usd_cents",
        1, _MAX_WIRE_CENTS,
    )
    _outcome_check_hex(outcome["outcome_message"], 32, "outcome_message")
    _outcome_check_hex(outcome["group_nonce"], 32, "outcome group_nonce")
    _outcome_check_hex(outcome["adaptor_point"], 33, "outcome adaptor_point")
    _outcome_check_signer_ids(outcome["signer_ids"], "outcome signer_ids")
    locktime = outcome["cet_locktime"]
    if locktime is not None:
        _outcome_check_int(locktime, "outcome cet_locktime", 1, _MAX_WIRE_TIMESTAMP)
    _outcome_check_hex(outcome["signature"], 64, "outcome signature")
    _outcome_check_hex(
        outcome["adaptation_secret"], 32, "outcome adaptation_secret"
    )
    return outcome


def _validate_outcome_message(message):
    if not isinstance(message, dict):
        raise coordinator.WireError("outcome wire message must be an object")
    message_type = message.get("type")
    if message_type not in _OUTCOME_FIELDS_BY_TYPE:
        raise coordinator.WireError(
            f"unknown outcome wire message type {message_type!r}"
        )
    if set(message) != _OUTCOME_FIELDS_BY_TYPE[message_type]:
        raise coordinator.WireError(
            f"{message_type} message fields must be exactly "
            f"{sorted(_OUTCOME_FIELDS_BY_TYPE[message_type])}"
        )
    _outcome_check_int(
        message["version"], "wire version",
        _OUTCOME_WIRE_VERSION, _OUTCOME_WIRE_VERSION,
    )
    _outcome_check_hex(message["session_id"], 32, "session_id")
    if message["tier"] not in frost.TIER_THRESHOLDS:
        raise coordinator.WireError(f"unknown tier {message['tier']!r}")
    _outcome_check_hex(message["group_pubkey"], 32, "group_pubkey")
    if "signer_id" in message:
        _outcome_check_int(
            message["signer_id"], "signer_id", 1, frost.ORACLE_COUNT
        )
    payload = message["payload"]
    if not isinstance(payload, dict) or set(payload) != (
        _OUTCOME_PAYLOAD_FIELDS_BY_TYPE[message_type]
    ):
        raise coordinator.WireError(
            f"{message_type} payload fields must be exactly "
            f"{sorted(_OUTCOME_PAYLOAD_FIELDS_BY_TYPE[message_type])}"
        )
    if message_type == _TYPE_OUTCOME_COMMITMENTS:
        _outcome_check_hex(payload["vault_id"], 32, "vault_id")
        _outcome_check_int(
            payload["p0_usd_cents"], "p0_usd_cents", 1, _MAX_WIRE_CENTS
        )
        _outcome_check_signer_ids(payload["signer_ids"])
        steps = _outcome_check_steps(payload["steps"])
        commitments = payload["commitments"]
        if not isinstance(commitments, list) or len(commitments) != len(steps):
            raise coordinator.WireError(
                "commitments must carry exactly one entry per announced step"
            )
        for entry, step in zip(commitments, steps, strict=True):
            if not isinstance(entry, dict) or set(entry) != {
                "cet_step", "hiding", "binding",
            }:
                raise coordinator.WireError(
                    "commitment entries must have exactly "
                    "cet_step/hiding/binding"
                )
            if entry["cet_step"] != step or not _is_int(entry["cet_step"]):
                raise coordinator.WireError(
                    "commitment entries must be in announced-step order"
                )
            _outcome_check_hex(entry["hiding"], 33, "hiding commitment")
            _outcome_check_hex(entry["binding"], 33, "binding commitment")
    elif message_type == _TYPE_OUTCOME_ANNOUNCEMENT:
        _outcome_check_hex(
            payload["announcement_fingerprint"], 32,
            "announcement_fingerprint",
        )
        try:
            parsed = outcome_v2.outcome_announcement_from_dict(
                payload["announcement"]
            )
        except outcome_v2.OutcomeV2Error as exc:
            raise coordinator.WireError(
                f"announcement does not parse strictly: {exc}"
            ) from exc
        if parsed.to_dict() != payload["announcement"]:
            raise coordinator.WireError(
                "announcement is not in canonical form (lowercase "
                "hex, sorted signer ids and steps)"
            )
    elif message_type == _TYPE_OUTCOME_REQUEST:
        _outcome_check_hex(
            payload["announcement_fingerprint"], 32,
            "announcement_fingerprint",
        )
        _outcome_check_signer_ids(payload["signer_ids"])
        _validate_evidence_wire(payload["evidence"])
        for field in ("breaker_active", "quorum_reached_within_24h"):
            if not isinstance(payload[field], bool):
                raise coordinator.WireError(f"{field} must be a boolean")
        _outcome_check_int(
            payload["maturity_at"], "maturity_at", 0, _MAX_WIRE_TIMESTAMP
        )
        _outcome_check_int(payload["now"], "now", 0, _MAX_WIRE_TIMESTAMP)
        _outcome_check_int(
            payload["cet_step"], "cet_step", 0, outcome_v2.CET_COUNT - 1
        )
        _outcome_check_int(
            payload["attested_price_usd_cents"],
            "attested_price_usd_cents", 1, _MAX_WIRE_CENTS,
        )
        _outcome_check_hex(payload["outcome_message"], 32, "outcome_message")
    elif message_type == _TYPE_OUTCOME_PARTIAL:
        _outcome_check_hex(
            payload["announcement_fingerprint"], 32,
            "announcement_fingerprint",
        )
        _outcome_check_int(
            payload["cet_step"], "cet_step", 0, outcome_v2.CET_COUNT - 1
        )
        _outcome_check_hex(payload["outcome_message"], 32, "outcome_message")
        _outcome_check_hex(payload["value"], 32, "partial value")
        if int(payload["value"], 16) >= _N:
            raise coordinator.WireError(
                "partial value must be an integer in [0, n-1]"
            )
    else:  # re-release and result carry a full outcome dict
        _outcome_check_hex(
            payload["announcement_fingerprint"], 32,
            "announcement_fingerprint",
        )
        _outcome_check_int(
            payload["cet_step"], "cet_step", 0, outcome_v2.CET_COUNT - 1
        )
        _outcome_check_hex(payload["outcome_message"], 32, "outcome_message")
        _validate_outcome_dict_wire(payload["outcome"])
        if payload["outcome"]["cet_step"] != payload["cet_step"]:
            raise coordinator.WireError(
                "outcome cet_step does not match the message cet_step"
            )
        if payload["outcome"]["outcome_message"] != payload["outcome_message"]:
            raise coordinator.WireError(
                "outcome outcome_message does not match the message"
            )
    return message


def _outcome_canonical_bytes(message):
    return json.dumps(
        message, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _encode_outcome_message(message):
    return _outcome_canonical_bytes(_validate_outcome_message(message))


def decode_outcome_message(wire):
    """Decode and strictly validate outcome wire bytes; return the dict.

    Fail closed (``coordinator.WireError``) on anything malformed or
    non-canonical: trailing data, duplicate keys, unknown/missing
    fields, floats, booleans where integers belong, bad hex,
    out-of-bounds values, whitespace, unsorted keys.
    """
    if not isinstance(wire, (bytes, bytearray)):
        raise coordinator.WireError("outcome wire message must be bytes")
    wire = bytes(wire)
    try:
        text = wire.decode("ascii")
    except UnicodeDecodeError as exc:
        raise coordinator.WireError(
            "outcome wire message must be ASCII"
        ) from exc

    def reject_float(value):
        raise coordinator.WireError(
            f"floats are not allowed in outcome wire messages: {value!r}"
        )

    def reject_constant(value):
        raise coordinator.WireError(
            f"non-finite numbers are not allowed: {value!r}"
        )

    def without_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise coordinator.WireError(
                    f"duplicate key {key!r} in outcome wire message"
                )
            result[key] = value
        return result

    decoder = json.JSONDecoder(
        object_pairs_hook=without_duplicates,
        parse_float=reject_float,
        parse_constant=reject_constant,
    )
    try:
        message, end = decoder.raw_decode(text)
    except coordinator.WireError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise coordinator.WireError(
            f"malformed outcome wire message: {exc}"
        ) from exc
    if end != len(text):
        raise coordinator.WireError("trailing data after outcome wire message")
    _validate_outcome_message(message)
    if _outcome_canonical_bytes(message) != wire:
        raise coordinator.WireError(
            "outcome wire message is not in canonical encoding"
        )
    return message


def _outcome_base_message(message_type, session_id, tier, group_pubkey):
    for what, value in (
        ("session_id", session_id), ("group_pubkey", group_pubkey),
    ):
        if not isinstance(value, bytes) or len(value) != 32:
            raise AuthTransportError(f"{what} must be exactly 32 bytes")
    if tier not in frost.TIER_THRESHOLDS:
        raise AuthTransportError(f"unknown tier {tier!r}")
    return {
        "version": _OUTCOME_WIRE_VERSION,
        "type": message_type,
        "session_id": session_id.hex(),
        "tier": tier,
        "group_pubkey": group_pubkey.hex(),
    }


def encode_outcome_announcement_commitments(
    session_id, tier, group_pubkey, signer_id, *, vault_id,
    p0_cents, signer_ids, steps, commitments,
):
    """Wire bytes for one designated signer's announcement commitments.

    ``commitments`` maps each announced step to that signer's
    ``frost.NonceCommitment`` -- public points only, never the
    nonce pairs behind them.
    """
    message = _outcome_base_message(
        _TYPE_OUTCOME_COMMITMENTS, session_id, tier, group_pubkey
    )
    message["signer_id"] = signer_id
    message["payload"] = {
        "vault_id": vault_id,
        "p0_usd_cents": p0_cents,
        "signer_ids": list(signer_ids),
        "steps": list(steps),
        "commitments": [
            {
                "cet_step": step,
                "hiding": commitments[step].hiding.hex(),
                "binding": commitments[step].binding.hex(),
            }
            for step in steps
        ],
    }
    return _encode_outcome_message(message)


def encode_outcome_announcement(
    session_id, tier, group_pubkey, announcement, fingerprint,
):
    """Wire bytes carrying the aggregated public announcement."""
    message = _outcome_base_message(
        _TYPE_OUTCOME_ANNOUNCEMENT, session_id, tier, group_pubkey
    )
    message["payload"] = {
        "announcement": copy.deepcopy(announcement),
        "announcement_fingerprint": fingerprint,
    }
    return _encode_outcome_message(message)


def encode_outcome_signing_request(
    session_id, tier, group_pubkey, *, fingerprint, signer_ids,
    evidence, breaker_active, maturity_at, quorum_reached_within_24h,
    now, cet_step, attested_price_cents, outcome_message,
):
    """Wire bytes for the coordinator's outcome signing request.

    Carries the price evidence and the policy inputs each
    participant independently verifies it against; the tier keys
    themselves stay pinned at construction and never travel.
    """
    message = _outcome_base_message(
        _TYPE_OUTCOME_REQUEST, session_id, tier, group_pubkey
    )
    message["payload"] = {
        "announcement_fingerprint": fingerprint,
        "signer_ids": list(signer_ids),
        "evidence": copy.deepcopy(evidence),
        "breaker_active": breaker_active,
        "maturity_at": maturity_at,
        "quorum_reached_within_24h": quorum_reached_within_24h,
        "now": now,
        "cet_step": cet_step,
        "attested_price_usd_cents": attested_price_cents,
        "outcome_message": outcome_message.hex(),
    }
    return _encode_outcome_message(message)


def encode_outcome_partial(
    session_id, tier, group_pubkey, partial, *, fingerprint,
    cet_step, outcome_message,
):
    """Wire bytes for one designated signer's outcome partial."""
    if not isinstance(partial, frost.PartialSignature):
        raise AuthTransportError("partial must be a PartialSignature value")
    if not _is_int(partial.value) or not 0 <= partial.value < _N:
        raise AuthTransportError("partial value must be an integer in [0, n-1]")
    message = _outcome_base_message(
        _TYPE_OUTCOME_PARTIAL, session_id, tier, group_pubkey
    )
    message["signer_id"] = partial.signer_id
    message["payload"] = {
        "announcement_fingerprint": fingerprint,
        "cet_step": cet_step,
        "outcome_message": outcome_message.hex(),
        "value": partial.value.to_bytes(32, "big").hex(),
    }
    return _encode_outcome_message(message)


def _encode_outcome_with_outcome(
    message_type, session_id, tier, group_pubkey, *, fingerprint,
    outcome, signer_id=None,
):
    message = _outcome_base_message(
        message_type, session_id, tier, group_pubkey
    )
    if signer_id is not None:
        message["signer_id"] = signer_id
    message["payload"] = {
        "announcement_fingerprint": fingerprint,
        "cet_step": outcome["cet_step"],
        "outcome_message": outcome["outcome_message"],
        "outcome": copy.deepcopy(outcome),
    }
    return _encode_outcome_message(message)


def encode_outcome_re_release(
    session_id, tier, group_pubkey, signer_id, *, fingerprint, outcome,
):
    """Wire bytes for a participant's identical-outcome re-release."""
    return _encode_outcome_with_outcome(
        _TYPE_OUTCOME_RE_RELEASE, session_id, tier, group_pubkey,
        fingerprint=fingerprint, outcome=outcome, signer_id=signer_id,
    )


def encode_outcome_result(
    session_id, tier, group_pubkey, *, fingerprint, outcome,
):
    """Wire bytes for the coordinator's completed outcome result."""
    return _encode_outcome_with_outcome(
        _TYPE_OUTCOME_RESULT, session_id, tier, group_pubkey,
        fingerprint=fingerprint, outcome=outcome,
    )



def _prepare_outcome_session(*, tier, public, tier_pubkeys, signer_ids,
                             vault_id, p0_cents, steps, session_id,
                             coordinator_id, roster):
    """Validate one outcome session's shared public parameters.

    Returns ``(designated, steps, vault_id, oracle_set_id)`` with
    the designated set and steps sorted and the vault id in
    lowercase canonical form. Every refusal is fail-closed before
    any channel, commitment, or partial exists.
    """
    if tier not in frost.TIER_THRESHOLDS:
        raise AuthTransportError(f"unknown tier {tier!r}")
    # Validates the pinned key set (distinct tier keys etc.) and
    # derives the commitment; never caller-claimed.
    oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)
    if not isinstance(public, frost.GroupPublic):
        raise AuthTransportError(
            "public must be a frost.GroupPublic value (public "
            "parameters only; shares stay with their signers)"
        )
    if public.threshold != frost.TIER_THRESHOLDS[tier]:
        raise AuthTransportError(
            f"public threshold {public.threshold} does not match the "
            f"{tier} tier threshold {frost.TIER_THRESHOLDS[tier]}"
        )
    if public.group_pubkey != tier_pubkeys[tier]:
        raise AuthTransportError(
            f"public group pubkey does not match the pinned {tier} "
            "tier pubkey; refusing to announce/sign a tier label "
            "with another tier's key"
        )
    if tuple(public.participant_ids) != tuple(
        range(1, frost.ORACLE_COUNT + 1)
    ):
        raise AuthTransportError(
            f"public participants must be exactly signer ids "
            f"1..{frost.ORACLE_COUNT}"
        )
    if not isinstance(signer_ids, (list, tuple)) or not all(
        _is_int(signer_id) for signer_id in signer_ids
    ):
        raise AuthTransportError(
            "signer_ids must be a list or tuple of integer ids"
        )
    designated = tuple(sorted(signer_ids))
    if len(set(designated)) != len(designated) or not set(designated) <= set(
        range(1, frost.ORACLE_COUNT + 1)
    ):
        raise AuthTransportError(
            f"designated signer ids must be distinct ids within "
            f"1..{frost.ORACLE_COUNT}"
        )
    if len(designated) != frost.TIER_THRESHOLDS[tier]:
        raise AuthTransportError(
            f"the designated {tier} signer set must be exactly the "
            f"tier threshold ({frost.TIER_THRESHOLDS[tier]} signers): "
            "R_m is derived from the whole commitment list, so "
            "every announced signer must sign and a larger set only "
            "loses liveness"
        )
    if (
        not isinstance(vault_id, str)
        or len(vault_id) != 64
        or any(char not in _OUTCOME_HEX_DIGITS | set("ABCDEF")
               for char in vault_id)
    ):
        raise AuthTransportError("vault_id must be 64 hex chars")
    vault_id = vault_id.lower()
    if not _is_int(p0_cents) or not 0 < p0_cents <= _MAX_WIRE_CENTS:
        raise AuthTransportError("p0_cents must be a positive u64 integer")
    if steps is None:
        announced_steps = tuple(range(outcome_v2.CET_COUNT))
    else:
        if not isinstance(steps, (list, tuple)) or not steps or not all(
            _is_int(step) for step in steps
        ):
            raise AuthTransportError(
                "steps must be a non-empty list of integer CET steps"
            )
        if len(set(steps)) != len(steps):
            raise AuthTransportError("duplicate CET step in steps")
        for step in steps:
            if not 0 <= step < outcome_v2.CET_COUNT:
                raise AuthTransportError(
                    f"CET step {step} outside 0..{outcome_v2.CET_COUNT - 1}"
                )
        announced_steps = tuple(sorted(steps))
    if not isinstance(session_id, bytes) or len(session_id) != 32:
        raise AuthTransportError("session_id must be exactly 32 bytes")
    _check_participant_id(coordinator_id, "coordinator_id")
    if coordinator_id in designated:
        raise AuthTransportError(
            "coordinator id must not be a designated signer"
        )
    if not isinstance(roster, Roster):
        raise AuthTransportError("roster must be a Roster value")
    if coordinator_id not in roster:
        raise AuthTransportError(
            f"coordinator {coordinator_id} is not in the roster; "
            "refusing an unpinned coordinator identity"
        )
    unpinned = [signer_id for signer_id in designated
                if signer_id not in roster]
    if unpinned:
        raise AuthTransportError(
            f"designated signer(s) {unpinned} are not in the "
            "roster; refusing unpinned signer identities"
        )
    return designated, announced_steps, vault_id, oracle_set_id


def _validate_announcement_for_session(announcement, *, tier, public,
                                       tier_pubkeys, designated,
                                       vault_id, p0_cents, steps,
                                       oracle_set_id):
    """Parse an announcement and prove it is this session's.

    Structural parse, binding to the session parameters (oracle
    set, tier, vault, ``P0``, designated set, announced steps),
    and a full rebuild from the step commitments, so every
    ``R_m``/``T(m)`` is recomputed rather than trusted. Returns the
    ``OutcomeAnnouncement``; refusals raise ``OutcomeV2Error``.
    """
    if isinstance(announcement, dict):
        parsed = outcome_v2.outcome_announcement_from_dict(announcement)
    elif isinstance(announcement, outcome_v2.OutcomeAnnouncement):
        parsed = outcome_v2.outcome_announcement_from_dict(
            announcement.to_dict()
        )
    else:
        raise outcome_v2.OutcomeV2Error(
            "announcement must be an OutcomeAnnouncement or its dict."
        )
    if (
        parsed.oracle_set_id != oracle_set_id.hex()
        or parsed.threshold_tier != tier
        or parsed.vault_id != vault_id
        or parsed.p0_usd_cents != p0_cents
        or parsed.signer_ids != designated
        or tuple(entry.cet_step for entry in parsed.steps) != steps
    ):
        raise outcome_v2.OutcomeV2Error(
            "announcement does not bind this session's oracle set, "
            "tier, vault, P0, designated signer set, and announced "
            "steps; refusing it."
        )
    rebuilt = outcome_v2.build_outcome_announcement(
        tier=tier,
        public=public,
        signer_ids=designated,
        tier_pubkeys=tier_pubkeys,
        vault_id=vault_id,
        p0_cents=p0_cents,
        commitments_by_step={
            entry.cet_step: {
                commitment.signer_id: commitment
                for commitment in entry.commitments()
            }
            for entry in parsed.steps
        },
    )
    if rebuilt.to_dict() != parsed.to_dict():
        raise outcome_v2.OutcomeV2Error(
            "announcement group nonces/adaptor points do not "
            "recompute from its nonce commitments; refusing it."
        )
    return parsed


class AuthenticatedOutcomeCoordinator(_EndpointClaimedAdapter):
    """Threshold outcome signing over authenticated channels.

    The coordinator side of the distributed outcome signer. It is
    constructed from public data only -- the tier's
    ``frost.GroupPublic`` parameters, the pinned tier keys, the
    designated signer set (exactly the tier threshold), the vault,
    ``P0``, the announced steps (the full 0..300 grid by default),
    and a session id identifying this announcement/signing session
    -- and holds no share and no nonce pair, so it cannot forge a
    partial or an outcome; it is a single point for liveness only.
    An existing public ``announcement`` may be supplied instead of
    collecting commitments again (coordinator restart); it is
    validated and rebuilt from its commitments before use.

    Designated signers initiate handshakes to the coordinator
    endpoint; only designated signers get registered channels (one
    live channel per signer): an impersonator fails the handshake
    confirm and registers nothing, and a fully authenticated
    roster peer outside the designated set is refused registration.
    Application frames enter through ``receive_frame(channel,
    frame)``: choosing the channel object is connection routing,
    and the signer id attributed is ``channel.peer_id`` from the
    handshake -- a wire message claiming another signer is
    rejected with the session undisturbed. Announcement
    commitments aggregate into the announcement (returned as wire
    bytes to broadcast with ``frame_for``); ``begin_signing``
    verifies the price evidence itself, then returns the signing
    request wire bytes (or ``None`` when the identical outcome was
    already released and ``outcome`` carries it byte-identically;
    a conflicting outcome is refused). Partials are verified
    against the sender's verification share on receipt: an invalid
    partial or an equivocating signer aborts identifiably
    (``coordinator.SessionAborted`` naming the signer), exact
    duplicates are idempotent, and misbound/replayed junk is
    rejected without disturbing the session. On completion the
    aggregate is assembled through
    ``outcome_v2.assemble_outcome_v2`` and self-verified through
    ``verify_outcome_v2`` before the result wire is handed out; a
    participant's identical-outcome re-release frame is likewise
    verified before it completes the session. Retransmission after
    a dropped frame means resending the exact frame bytes.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction -- validated
    before the outcome session is prepared. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 vault_id, p0_cents, session_id, identity, roster,
                 steps=None, coordinator_id=COORDINATOR_ID,
                 announcement=None, endpoint=None):
        # Endpoint first: a mismatched/quarantined durable
        # endpoint refuses before any session preparation.
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        _check_participant_id(coordinator_id, "coordinator_id")
        if identity.participant_id != coordinator_id:
            raise AuthTransportError(
                "identity participant id must equal the coordinator id"
            )
        designated, announced_steps, vault_id, oracle_set_id = (
            _prepare_outcome_session(
                tier=tier, public=public, tier_pubkeys=tier_pubkeys,
                signer_ids=signer_ids, vault_id=vault_id,
                p0_cents=p0_cents, steps=steps, session_id=session_id,
                coordinator_id=coordinator_id, roster=roster,
            )
        )
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._channels = {}  # authenticated signer_id -> channel
        self._tier = tier
        self._public = public
        self._tier_pubkeys = dict(tier_pubkeys)
        self._designated = designated
        self._vault_id = vault_id
        self._p0_cents = p0_cents
        self._steps = announced_steps
        self._session_id = session_id
        self._oracle_set_id = oracle_set_id
        self._commitment_wires = {}  # signer_id -> accepted wire bytes
        self._commitments = {}  # signer_id -> {step: NonceCommitment}
        self._announcement = None
        self._fingerprint = None
        self._request = None  # current signing request record
        self._partials = {}  # signer_id -> PartialSignature
        self._partial_wires = {}  # signer_id -> accepted wire bytes
        self._outcome = None
        self._result_wire = None
        self._culprit_signer_id = None
        self._failure_reason = None
        self._state = "collecting_announcement_commitments"
        if announcement is not None:
            parsed = _validate_announcement_for_session(
                announcement, tier=tier, public=public,
                tier_pubkeys=self._tier_pubkeys, designated=designated,
                vault_id=vault_id, p0_cents=p0_cents,
                steps=announced_steps, oracle_set_id=oracle_set_id,
            )
            self._set_announcement(parsed)

    # -- read-only session view -------------------------------------------

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def tier(self):
        return self._tier

    @property
    def session_id(self):
        return self._session_id

    @property
    def designated_signer_ids(self):
        return self._designated

    @property
    def connected_signer_ids(self):
        return tuple(sorted(self._channels))

    @property
    def state(self):
        return self._state

    @property
    def missing_signers(self):
        if self._state == "collecting_announcement_commitments":
            return tuple(
                signer_id for signer_id in self._designated
                if signer_id not in self._commitments
            )
        if self._state == "collecting_partials":
            return tuple(
                signer_id for signer_id in self._designated
                if signer_id not in self._partials
            )
        return ()

    @property
    def announcement(self):
        """The aggregated public announcement dict, or None."""
        if self._announcement is None:
            return None
        return self._announcement.to_dict()

    @property
    def announcement_fingerprint(self):
        return self._fingerprint

    @property
    def outcome(self):
        """The released outcome dict once complete, else None."""
        return copy.deepcopy(self._outcome)

    @property
    def culprit_signer_id(self):
        return self._culprit_signer_id

    @property
    def failure_reason(self):
        return self._failure_reason

    def channel_for(self, signer_id):
        """Established channel to a designated signer, or None."""
        return self._channels.get(signer_id)

    def _set_announcement(self, announcement):
        self._announcement = announcement
        self._fingerprint = outcome_v2.outcome_announcement_fingerprint(
            announcement
        )
        self._state = "announced"

    def _announcement_wire(self):
        return encode_outcome_announcement(
            self._session_id, self._tier, self._public.group_pubkey,
            self._announcement.to_dict(), self._fingerprint,
        )

    def _result_wire_bytes(self):
        if self._result_wire is None:
            self._result_wire = encode_outcome_result(
                self._session_id, self._tier, self._public.group_pubkey,
                fingerprint=self._fingerprint, outcome=self._outcome,
            )
        return self._result_wire

    def _abort_naming(self, signer_id, detail):
        self._state = "aborted"
        self._culprit_signer_id = signer_id
        self._failure_reason = f"signer {signer_id}: {detail}"
        raise coordinator.SessionAborted(signer_id, detail)

    # -- handshake ---------------------------------------------------------

    def begin_handshake(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a designated signer's hello; return (pending, response)."""
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
        )
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        """Verify a confirm; return (channel, finished frame).

        Registers the channel under its authenticated peer id. An
        impersonator's confirm raises ``HandshakeError`` and
        registers nothing. A peer that authenticates as an id
        outside the designated set is refused registration
        (channel closed, ``AuthTransportError``).
        """
        if not isinstance(pending, ResponderHandshake):
            raise AuthTransportError("pending must come from begin_handshake")
        channel, finished = pending.accept_confirm(confirm)
        if channel.peer_id not in self._designated:
            channel.close()
            raise AuthTransportError(
                f"authenticated peer {channel.peer_id} is not a "
                "designated signer in this outcome session; "
                "refusing to register a channel it could inject "
                "commitments or partials on"
            )
        existing = self._channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise AuthTransportError(
                f"signer {channel.peer_id} already has a live "
                "channel; close it before reconnecting"
            )
        self._channels[channel.peer_id] = channel
        return channel, finished

    def frame_for(self, signer_id, wire):
        """Encrypt coordinator wire bytes for one designated signer."""
        channel = self._channels.get(signer_id)
        if channel is None:
            raise AuthTransportError(
                f"no established channel to signer {signer_id}"
            )
        return channel.send(wire)

    # -- signing request ---------------------------------------------------

    def begin_signing(self, *, evidence, breaker_active, maturity_at,
                      quorum_reached_within_24h, now):
        """Verify evidence and issue the signing request wire bytes.

        The coordinator runs the same evidence gate participants
        run, before any request exists: unverified, wrong-tier, or
        ``default`` evidence and an unannounced step refuse with
        ``OutcomeV2Error`` and nothing is sent. Returns the request
        wire bytes to send to every designated signer with
        ``frame_for``. Once an outcome is released, an identical
        re-request returns ``None`` with ``outcome`` carrying the
        recorded outcome byte-identically (nothing re-signs), and a
        different outcome is refused as conflicting. Once a partial
        for one outcome is in, a different outcome is likewise
        refused: the designated signers who partialed have burned
        that step.
        """
        if self._state == "aborted":
            raise coordinator.MessageRejected(
                f"session aborted: {self._failure_reason}"
            )
        if self._announcement is None:
            raise AuthTransportError(
                "no announcement yet; collect every designated "
                "signer's commitments first"
            )
        price, step = outcome_v2.verified_outcome_evidence_or_refuse(
            self._announcement, evidence, self._tier_pubkeys,
            breaker_active=breaker_active, maturity_at=maturity_at,
            quorum_reached_within_24h=quorum_reached_within_24h,
            now=now,
        )
        if self._announcement.step_announcement(step) is None:
            raise outcome_v2.OutcomeV2Error(
                f"CET step {step} was not announced for this "
                "tier/vault; no CET was adaptor-signed under an "
                "outcome point for it."
            )
        if self._outcome is not None:
            if (
                self._outcome["cet_step"] == step
                and self._outcome["attested_price_usd_cents"] == price
            ):
                return None
            raise outcome_v2.OutcomeV2Error(
                "an outcome was already released for this "
                f"tier/vault (step {self._outcome['cet_step']} at "
                f"{self._outcome['attested_price_usd_cents']} "
                "cents); a second, different outcome is a "
                "conflicting attestation and is refused -- only "
                "the identical outcome re-releases (spec sections "
                "4.2/5.4)."
            )
        if self._partials and self._request is not None and (
            self._request["cet_step"] != step
            or self._request["attested_price_cents"] != price
        ):
            raise outcome_v2.OutcomeV2Error(
                "partials are already collected for step "
                f"{self._request['cet_step']} at "
                f"{self._request['attested_price_cents']} cents; "
                "those designated signers have burned that step, "
                "so a different outcome is refused."
            )
        message = outcome_v2.outcome_message_v2(
            oracle_set_id=self._oracle_set_id,
            tier=self._tier,
            vault_id=bytes.fromhex(self._vault_id),
            p0_cents=self._p0_cents,
            step=step,
        )
        wire = encode_outcome_signing_request(
            self._session_id, self._tier, self._public.group_pubkey,
            fingerprint=self._fingerprint,
            signer_ids=self._designated,
            evidence=evidence,
            breaker_active=breaker_active,
            maturity_at=maturity_at,
            quorum_reached_within_24h=quorum_reached_within_24h,
            now=now,
            cet_step=step,
            attested_price_cents=price,
            outcome_message=message,
        )
        self._request = {
            "evidence": copy.deepcopy(evidence),
            "breaker_active": breaker_active,
            "maturity_at": maturity_at,
            "quorum_reached_within_24h": quorum_reached_within_24h,
            "now": now,
            "cet_step": step,
            "attested_price_cents": price,
            "outcome_message": message,
            "wire": wire,
        }
        self._state = "collecting_partials"
        return wire

    # -- receive path ------------------------------------------------------

    def receive_frame(self, channel, frame):
        """Decrypt one frame and feed the outcome session.

        Returns the announcement wire bytes once every designated
        commitment is in, the result wire bytes once the outcome
        completes (or on an exact duplicate after completion), else
        ``None``. The attributed signer is ``channel.peer_id``.
        Frame-level rejection raises ``FrameRejected`` before the
        session sees anything; misbound or misattributed messages
        raise ``coordinator.MessageRejected`` with the session
        undisturbed; an invalid partial or equivocation aborts
        identifiably naming the signer.
        """
        if self._channels.get(getattr(channel, "peer_id", None)) is not channel:
            raise AuthTransportError(
                "frame arrived on a channel this coordinator did not "
                "establish; refusing to attribute it to any signer"
            )
        wire = channel.receive(frame)
        message = decode_outcome_message(wire)
        if self._state == "aborted":
            raise coordinator.MessageRejected(
                f"session aborted: {self._failure_reason}"
            )
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["group_pubkey"] != self._public.group_pubkey.hex()
        ):
            raise coordinator.MessageRejected(
                "message is bound to a different session/tier/group "
                "key (replay or cross-session confusion)"
            )
        if message["type"] == _TYPE_OUTCOME_COMMITMENTS:
            return self._receive_commitments(channel.peer_id, wire, message)
        if message["type"] == _TYPE_OUTCOME_PARTIAL:
            return self._receive_partial(channel.peer_id, wire, message)
        if message["type"] == _TYPE_OUTCOME_RE_RELEASE:
            return self._receive_re_release(channel.peer_id, wire, message)
        raise coordinator.MessageRejected(
            f"coordinator does not accept {message['type']} messages"
        )

    def _check_sender(self, peer_id, message):
        if message["signer_id"] != peer_id:
            raise coordinator.MessageRejected(
                f"transport-authenticated sender {peer_id} does not "
                f"match claimed signer_id {message['signer_id']}; "
                "sender identity comes from the handshake, never "
                "from the wire"
            )

    def _receive_commitments(self, peer_id, wire, message):
        self._check_sender(peer_id, message)
        payload = message["payload"]
        if (
            payload["vault_id"] != self._vault_id
            or payload["p0_usd_cents"] != self._p0_cents
            or tuple(payload["signer_ids"]) != self._designated
            or tuple(payload["steps"]) != self._steps
        ):
            raise coordinator.MessageRejected(
                "announcement commitments are bound to a different "
                "vault/P0/designated set/step grid than this session"
            )
        commitments = {}
        points = set()
        for entry in payload["commitments"]:
            hiding = bytes.fromhex(entry["hiding"])
            binding = bytes.fromhex(entry["binding"])
            for label, encoded in (("hiding", hiding), ("binding", binding)):
                try:
                    frost._decode_point(
                        encoded,
                        f"{label} commitment of signer {peer_id} "
                        f"at step {entry['cet_step']}",
                    )
                except frost.FrostError as exc:
                    raise coordinator.MessageRejected(str(exc)) from exc
                if frost._nonce_point_key(encoded) in points:
                    raise coordinator.MessageRejected(
                        "a nonce commitment x-coordinate repeats "
                        f"within signer {peer_id}'s submission; "
                        "reused nonce material (the negated point "
                        "included) leaks the signer's share"
                    )
                points.add(frost._nonce_point_key(encoded))
            if hiding[1:] == binding[1:]:
                raise coordinator.MessageRejected(
                    f"signer {peer_id} at step {entry['cet_step']} "
                    "reuses one point as both hiding and binding "
                    "commitment"
                )
            commitments[entry["cet_step"]] = frost.NonceCommitment(
                signer_id=peer_id, hiding=hiding, binding=binding
            )
        if self._announcement is not None:
            # The announcement is fixed: an exact resubmission of
            # the announced commitments is idempotent, anything
            # else is rejected without disturbing signing.
            for step in self._steps:
                announced = {
                    commitment.signer_id: commitment
                    for commitment in self._announcement
                    .step_announcement(step).commitments()
                }[peer_id]
                if commitments[step] != announced:
                    raise coordinator.MessageRejected(
                        "announcement is already fixed and these "
                        "commitments differ from the announced ones"
                    )
            return self._announcement_wire()
        existing_wire = self._commitment_wires.get(peer_id)
        if existing_wire is not None:
            if existing_wire == wire:
                return None
            self._abort_naming(
                peer_id,
                "equivocating announcement commitments (a second, "
                "different commitment set for the same announcement)",
            )
        for other_id, other in self._commitments.items():
            for commitment in other.values():
                if (
                    frost._nonce_point_key(commitment.hiding) in points
                    or frost._nonce_point_key(commitment.binding)
                    in points
                ):
                    raise coordinator.MessageRejected(
                        "a nonce commitment x-coordinate repeats "
                        f"across signers {other_id} and {peer_id}; "
                        "reused nonce material (the negated point "
                        "included) leaks a share"
                    )
        self._commitment_wires[peer_id] = wire
        self._commitments[peer_id] = commitments
        if len(self._commitments) < len(self._designated):
            return None
        try:
            announcement = outcome_v2.build_outcome_announcement(
                tier=self._tier,
                public=self._public,
                signer_ids=self._designated,
                tier_pubkeys=self._tier_pubkeys,
                vault_id=self._vault_id,
                p0_cents=self._p0_cents,
                commitments_by_step={
                    step: {
                        signer_id: self._commitments[signer_id][step]
                        for signer_id in self._designated
                    }
                    for step in self._steps
                },
            )
        except outcome_v2.OutcomeV2Error as exc:
            self._state = "aborted"
            self._failure_reason = (
                f"announcement derivation refused: {exc}"
            )
            raise AuthTransportError(self._failure_reason) from exc
        self._set_announcement(announcement)
        return self._announcement_wire()

    def _check_signing_binding(self, peer_id, message):
        self._check_sender(peer_id, message)
        if self._announcement is None or self._request is None:
            raise coordinator.MessageRejected(
                "no signing request is open in this session"
            )
        payload = message["payload"]
        if (
            payload["announcement_fingerprint"] != self._fingerprint
            or payload["cet_step"] != self._request["cet_step"]
            or payload["outcome_message"]
            != self._request["outcome_message"].hex()
        ):
            raise coordinator.MessageRejected(
                "message is bound to a different announcement/step/"
                "outcome message than the open signing request "
                "(replay across announcements or steps)"
            )

    def _receive_partial(self, peer_id, wire, message):
        self._check_signing_binding(peer_id, message)
        existing_wire = self._partial_wires.get(peer_id)
        if existing_wire is not None:
            if existing_wire == wire:
                return (
                    self._result_wire_bytes()
                    if self._state == "complete" else None
                )
            if self._state == "complete":
                raise coordinator.MessageRejected(
                    "outcome is already released; a different "
                    "partial cannot substitute it"
                )
            self._abort_naming(
                peer_id,
                "equivocating partial (a second, different partial "
                "for the same outcome step)",
            )
        if self._state == "complete":
            raise coordinator.MessageRejected(
                "outcome is already released; no further partial "
                "is accepted"
            )
        partial = frost.PartialSignature(
            signer_id=peer_id,
            value=int(message["payload"]["value"], 16),
        )
        commitments = self._announcement.step_announcement(
            self._request["cet_step"]
        ).commitments()
        try:
            valid = frost.verify_partial(
                self._public, self._request["outcome_message"],
                commitments, partial,
            )
        except frost.FrostError as exc:
            raise coordinator.MessageRejected(str(exc)) from exc
        if not valid:
            self._abort_naming(
                peer_id,
                "invalid partial signature for the announced "
                "outcome step",
            )
        self._partials[peer_id] = partial
        self._partial_wires[peer_id] = wire
        if len(self._partials) < len(self._designated):
            return None
        signature = frost.aggregate(
            self._public, self._request["outcome_message"],
            commitments,
            [self._partials[signer_id] for signer_id in self._designated],
        )
        outcome = outcome_v2.assemble_outcome_v2(
            self._announcement,
            price_cents=self._request["attested_price_cents"],
            step=self._request["cet_step"],
            maturity_at=self._request["maturity_at"],
            signature=signature,
        )
        verdict = outcome_v2.verify_outcome_v2(
            self._announcement, outcome, self._request["evidence"],
            self._tier_pubkeys,
            breaker_active=self._request["breaker_active"],
            maturity_at=self._request["maturity_at"],
            quorum_reached_within_24h=self._request[
                "quorum_reached_within_24h"
            ],
            now=self._request["now"],
        )
        if not verdict.accepted:
            self._state = "aborted"
            self._failure_reason = (
                "completed aggregate does not verify as this "
                f"session's outcome ({verdict.reason}): "
                f"{verdict.detail}"
            )
            raise AuthTransportError(self._failure_reason)
        self._outcome = outcome
        self._state = "complete"
        return self._result_wire_bytes()

    def _receive_re_release(self, peer_id, wire, message):
        self._check_signing_binding(peer_id, message)
        outcome = message["payload"]["outcome"]
        if (
            outcome["attested_price_usd_cents"]
            != self._request["attested_price_cents"]
        ):
            raise coordinator.MessageRejected(
                "re-released outcome price does not match the open "
                "signing request"
            )
        if self._state == "complete":
            if outcome == self._outcome:
                return self._result_wire_bytes()
            raise coordinator.MessageRejected(
                "outcome is already released; a different "
                "re-release cannot substitute it"
            )
        verdict = outcome_v2.verify_outcome_v2(
            self._announcement, outcome, self._request["evidence"],
            self._tier_pubkeys,
            breaker_active=self._request["breaker_active"],
            maturity_at=self._request["maturity_at"],
            quorum_reached_within_24h=self._request[
                "quorum_reached_within_24h"
            ],
            now=self._request["now"],
        )
        if not verdict.accepted:
            raise coordinator.MessageRejected(
                "re-released outcome does not verify against this "
                f"session's announcement and evidence "
                f"({verdict.reason}): {verdict.detail}"
            )
        self._outcome = copy.deepcopy(outcome)
        self._state = "complete"
        return self._result_wire_bytes()



class AuthenticatedOutcomeParticipant(_EndpointClaimedAdapter):
    """One designated signer's outcome endpoint over an authenticated
    channel.

    The participant is constructed with only its own ``frost.Share``
    and its own per-step nonce pairs (generated fresh from
    ``secrets`` by default; ``nonce_pairs_by_step`` injects
    ``{step: (hiding, binding)}`` for exactly the announced steps,
    for deterministic tests only -- each participant receives only
    its own pairs, and injected values must be distinct across its
    steps) plus the same public session parameters the coordinator
    was constructed with. It publishes only commitments, accepts
    the announcement only after rebuilding it from its commitments
    and checking its own, and independently verifies the price
    evidence in every signing request through
    ``outcome_v2.verified_outcome_evidence_or_refuse`` before
    burning or signing: wrong-tier, unverified, stale, or
    ``default`` evidence, and any request misbound to another
    session/announcement/step/message, refuses with nothing
    burned. The step burns before the partial is produced --
    durably first when ``burn_store_path`` configures this
    signer's own opt-in burn store (one file per signer per
    announcement, attached when the announcement is accepted;
    ``burn_store_must_exist`` refuses a missing store on restart
    instead of silently un-burning) -- and the first outcome
    partialed for is pinned: an identical re-request after release
    re-releases the recorded outcome byte-identically without
    re-signing, a conflicting outcome is refused, and a
    burned-but-unreleased step never signs again (recovery is
    retransmitting the exact partial frame, another tier's grid,
    the refund path, or a fresh announcement -- never a retry
    under the burned pair). A result is accepted only if it binds
    this session/announcement/step/message, matches the verified
    request, and passes ``verify_outcome_v2``; the release is then
    recorded (durably, when configured) before it is handed out.

    The participant initiates the handshake to the coordinator and
    must complete it -- including verifying the coordinator's
    identity against the pinned roster -- before any commitment
    frame can be produced, so a forged coordinator cannot collect
    commitments or partials. A failed handshake attempt is
    terminal and cleared, so recovery is a fresh ``begin_handshake``
    with a fresh context and ephemeral keys.

    ``endpoint`` optionally supplies the durable ``AuthEndpoint``
    (roster-state store, monotonic anchor, adopted rotations)
    this session runs on; the adapter is one session on that
    endpoint, which the caller reuses sequentially across
    sessions -- one live adapter per endpoint at a time is
    enforced by an endpoint claim taken at construction: a
    second adapter on the same endpoint refuses while this one
    is live, and rotation adoption refuses while the claim is
    live (even before any handshake). ``close()`` releases the
    claim (idempotently; it does not close channels, and using
    the adapter after ``close()`` is caller error), as does
    dropping the adapter. The
    endpoint must match ``identity`` (participant id and identity
    key) and pin the same roster digest as ``roster``, and a
    quarantined endpoint refuses construction -- validated
    before the outcome session is prepared, any nonce pair is
    generated, or a burn store is attached. ``endpoint=None``
    (the default) builds a fresh in-memory endpoint, exactly as
    before.
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 vault_id, p0_cents, session_id, share, identity,
                 roster, steps=None, coordinator_id=COORDINATOR_ID,
                 nonce_pairs_by_step=None, burn_store_path=None,
                 burn_store_must_exist=False, announcement=None,
                 endpoint=None):
        # Endpoint first: a mismatched/quarantined durable
        # endpoint refuses before session preparation, nonce
        # generation, or burn-store attachment.
        endpoint, claim_token = _adapter_endpoint(
            identity, roster, endpoint, self
        )
        if not isinstance(share, frost.Share):
            raise AuthTransportError(
                "share must be a frost.Share value holding only "
                "this signer's own share"
            )
        if identity.participant_id != share.signer_id:
            raise AuthTransportError(
                "identity participant id must equal the share's signer id"
            )
        designated, announced_steps, vault_id, oracle_set_id = (
            _prepare_outcome_session(
                tier=tier, public=public, tier_pubkeys=tier_pubkeys,
                signer_ids=signer_ids, vault_id=vault_id,
                p0_cents=p0_cents, steps=steps, session_id=session_id,
                coordinator_id=coordinator_id, roster=roster,
            )
        )
        if share.signer_id not in designated:
            raise AuthTransportError(
                f"signer {share.signer_id} is not in the designated "
                "signer set for this outcome session"
            )
        if not frost.verify_share(share, public.commitments):
            raise AuthTransportError(
                f"share of signer {share.signer_id} fails Feldman "
                "verification against the tier public parameters"
            )
        # Only this signer's own nonce pairs, one per announced
        # step, values distinct across its steps.
        nonce_pairs = {}
        seen_values = set()
        if nonce_pairs_by_step is not None:
            if not isinstance(nonce_pairs_by_step, dict) or (
                set(nonce_pairs_by_step) != set(announced_steps)
            ):
                raise AuthTransportError(
                    "nonce_pairs_by_step must map exactly the "
                    "announced steps to this signer's own pairs"
                )
        for step in announced_steps:
            if nonce_pairs_by_step is not None:
                try:
                    pair = outcome_v2._check_nonce_pair(
                        nonce_pairs_by_step[step],
                        f"nonce pair of signer {share.signer_id} "
                        f"at step {step}",
                    )
                except outcome_v2.OutcomeV2Error as exc:
                    raise AuthTransportError(str(exc)) from exc
            else:
                while True:
                    pair = (
                        secrets.randbelow(_N - 1) + 1,
                        secrets.randbelow(_N - 1) + 1,
                    )
                    keys = {frost._nonce_scalar_key(v) for v in pair}
                    if len(keys) == 2 and not seen_values & keys:
                        break
            pair_keys = {frost._nonce_scalar_key(v) for v in pair}
            if seen_values & pair_keys:
                raise AuthTransportError(
                    "nonce values must be distinct across every "
                    "step, negated scalars included; a reused "
                    "nonce pair leaks the signer's share"
                )
            seen_values.update(pair_keys)
            nonce_pairs[step] = pair
        self._endpoint = endpoint
        self._endpoint_claim_token = claim_token
        self._coordinator_id = coordinator_id
        self._pending = None
        self._channel = None
        self._tier = tier
        self._public = public
        self._tier_pubkeys = dict(tier_pubkeys)
        self._designated = designated
        self._vault_id = vault_id
        self._p0_cents = p0_cents
        self._steps = announced_steps
        self._session_id = session_id
        self._oracle_set_id = oracle_set_id
        self._share = share
        self._nonce_pairs = nonce_pairs
        self._commitments = {
            step: outcome_v2.outcome_nonce_commitment(
                share.signer_id, nonce_pairs[step]
            )
            for step in announced_steps
        }
        self._burn_store_path = burn_store_path
        self._burn_store_must_exist = burn_store_must_exist
        self._announcement = None
        self._fingerprint = None
        self._burn_record = None
        self._pending_outcome = None  # (step, price) first partialed for
        self._last_request = None  # last verified signing request
        if announcement is not None:
            self._accept_announcement(announcement)

    # -- read-only session view -------------------------------------------

    @property
    def endpoint(self):
        return self._endpoint

    @property
    def signer_id(self):
        return self._share.signer_id

    @property
    def channel(self):
        """Established channel to the coordinator, or None."""
        return self._channel

    @property
    def tier(self):
        return self._tier

    @property
    def session_id(self):
        return self._session_id

    @property
    def designated_signer_ids(self):
        return self._designated

    @property
    def announcement(self):
        """The accepted public announcement dict, or None."""
        if self._announcement is None:
            return None
        return self._announcement.to_dict()

    @property
    def announcement_fingerprint(self):
        return self._fingerprint

    @property
    def burned_steps(self):
        if self._burn_record is None:
            return ()
        return self._burn_record.burned_steps

    @property
    def released_outcome(self):
        if self._burn_record is None:
            return None
        return self._burn_record.released_outcome

    @property
    def has_signed(self):
        return bool(self.burned_steps)

    # -- handshake ---------------------------------------------------------

    def begin_handshake(self, context_id=None, ephemeral_secret=None):
        """Start the handshake to the coordinator; return the hello."""
        if self._pending is not None or self._channel is not None:
            raise AuthTransportError("handshake already started")
        self._pending = self._endpoint.initiate(
            self._coordinator_id,
            context_id=context_id,
            ephemeral_secret=ephemeral_secret,
        )
        return self._pending.hello

    def accept_response(self, response, aux_rand=None):
        """Verify the coordinator flight; return the confirm flight.

        A forged coordinator (unpinned key, or another
        participant's key claimed as the coordinator) fails here,
        before any commitment exists; the attempt is cleared so
        the honest handshake can proceed as a fresh attempt.
        """
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            return self._pending.accept_response(
                response, aux_rand=aux_rand
            )
        except HandshakeError:
            self._pending = None
            raise

    def accept_finished(self, finished_frame):
        """Verify the finished frame; the channel is now established."""
        if self._pending is None:
            raise AuthTransportError("begin_handshake first")
        try:
            self._channel = self._pending.accept_finished(finished_frame)
        except HandshakeError:
            self._pending = None
            raise
        self._pending = None
        return self._channel

    def _require_channel(self):
        if self._channel is None:
            raise AuthTransportError(
                "no established channel; complete the handshake first"
            )
        return self._channel

    def _check_message_binding(self, message):
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["group_pubkey"] != self._public.group_pubkey.hex()
        ):
            raise coordinator.MessageRejected(
                "message is bound to a different session/tier/group "
                "key (replay or cross-session confusion)"
            )

    # -- announcement ------------------------------------------------------

    def announcement_commitments_frame(self):
        """Own per-step nonce commitments as an authenticated frame.

        Public points only: the nonce pairs behind them never
        leave this participant.
        """
        return self._require_channel().send(
            encode_outcome_announcement_commitments(
                self._session_id, self._tier,
                self._public.group_pubkey, self.signer_id,
                vault_id=self._vault_id,
                p0_cents=self._p0_cents,
                signer_ids=self._designated,
                steps=self._steps,
                commitments=self._commitments,
            )
        )

    def _accept_announcement(self, announcement):
        parsed = _validate_announcement_for_session(
            announcement, tier=self._tier, public=self._public,
            tier_pubkeys=self._tier_pubkeys,
            designated=self._designated, vault_id=self._vault_id,
            p0_cents=self._p0_cents, steps=self._steps,
            oracle_set_id=self._oracle_set_id,
        )
        for step in self._steps:
            announced = {
                commitment.signer_id: commitment
                for commitment in parsed.step_announcement(
                    step
                ).commitments()
            }[self.signer_id]
            if announced != self._commitments[step]:
                raise outcome_v2.OutcomeV2Error(
                    "announcement does not carry this signer's own "
                    f"nonce commitment at step {step}; refusing an "
                    "announcement this signer cannot sign under."
                )
        if self._announcement is not None:
            if parsed.to_dict() != self._announcement.to_dict():
                raise coordinator.MessageRejected(
                    "a different announcement was already accepted "
                    "for this session; refusing to substitute it"
                )
            return self._announcement.to_dict()
        # Attach this signer's burn record (durable when
        # configured) before the announcement is accepted, so no
        # partial can ever precede its burn record.
        burn_record = outcome_v2.OutcomeBurnRecord(
            parsed,
            burn_store_path=self._burn_store_path,
            tier_pubkey=self._tier_pubkeys[self._tier],
            create_if_absent=not self._burn_store_must_exist,
        )
        self._announcement = parsed
        self._fingerprint = outcome_v2.outcome_announcement_fingerprint(
            parsed
        )
        self._burn_record = burn_record
        return parsed.to_dict()

    def receive_announcement_frame(self, frame):
        """Decrypt and accept the announcement frame; return its dict.

        The announcement must bind this session and recompute from
        its commitments, and must carry this signer's own
        commitments; anything else is refused and nothing is
        accepted or burned. An exact retransmission (re-framed)
        returns the same dict.
        """
        wire = self._require_channel().receive(frame)
        message = decode_outcome_message(wire)
        self._check_message_binding(message)
        if message["type"] != _TYPE_OUTCOME_ANNOUNCEMENT:
            raise coordinator.MessageRejected(
                "expected an outcome announcement message"
            )
        announcement = message["payload"]["announcement"]
        fingerprint = outcome_v2.outcome_announcement_fingerprint(
            announcement
        )
        if message["payload"]["announcement_fingerprint"] != fingerprint:
            raise coordinator.MessageRejected(
                "announcement fingerprint does not match the "
                "announcement it carries"
            )
        try:
            return self._accept_announcement(announcement)
        except outcome_v2.OutcomeV2Error as exc:
            raise coordinator.MessageRejected(str(exc)) from exc

    # -- signing -----------------------------------------------------------

    def receive_signing_request_frame(self, frame):
        """Decrypt a signing request; return the partial frame.

        Evidence is verified independently before anything burns
        (see the class docstring); refusals raise
        ``OutcomeV2Error`` (evidence/burn rules) or
        ``coordinator.MessageRejected`` (misbound request) with
        nothing burned, so an honest request can still be signed.
        An identical re-request after release returns a re-release
        frame carrying the recorded outcome byte-identically,
        without re-signing.
        """
        wire = self._require_channel().receive(frame)
        message = decode_outcome_message(wire)
        self._check_message_binding(message)
        if message["type"] != _TYPE_OUTCOME_REQUEST:
            raise coordinator.MessageRejected(
                "expected an outcome signing request message"
            )
        if self._announcement is None:
            raise coordinator.MessageRejected(
                "no announcement accepted yet; refusing to sign "
                "under an announcement this signer never verified"
            )
        payload = message["payload"]
        if (
            payload["announcement_fingerprint"] != self._fingerprint
            or tuple(payload["signer_ids"]) != self._designated
        ):
            raise coordinator.MessageRejected(
                "signing request is bound to a different "
                "announcement/designated set than the accepted one"
            )
        evidence = payload["evidence"]
        policy = {
            "breaker_active": payload["breaker_active"],
            "maturity_at": payload["maturity_at"],
            "quorum_reached_within_24h": payload[
                "quorum_reached_within_24h"
            ],
            "now": payload["now"],
        }
        # The evidence gate runs before any burn check that could
        # consume anything, exactly as in-process signing orders it.
        price, step = outcome_v2.verified_outcome_evidence_or_refuse(
            self._announcement, evidence, self._tier_pubkeys, **policy
        )
        step_announcement = self._announcement.step_announcement(step)
        if step_announcement is None:
            raise outcome_v2.OutcomeV2Error(
                f"CET step {step} was not announced for this "
                "tier/vault; no CET was adaptor-signed under an "
                "outcome point for it."
            )
        outcome_message = outcome_v2.outcome_message_v2(
            oracle_set_id=self._oracle_set_id,
            tier=self._tier,
            vault_id=bytes.fromhex(self._vault_id),
            p0_cents=self._p0_cents,
            step=step,
        )
        if (
            payload["cet_step"] != step
            or payload["attested_price_usd_cents"] != price
            or payload["outcome_message"] != outcome_message.hex()
        ):
            raise coordinator.MessageRejected(
                "signing request claims a different step/price/"
                "outcome message than the verified evidence "
                "derives; refusing to sign a coordinator-claimed "
                "outcome"
            )
        request_record = {
            "evidence": copy.deepcopy(evidence),
            "cet_step": step,
            "attested_price_cents": price,
            "outcome_message": outcome_message,
            **policy,
        }
        with self._burn_record.locked(self._tier_pubkeys[self._tier]):
            released = self._burn_record.released_outcome
            if released is not None:
                if (
                    released["cet_step"] == step
                    and released["attested_price_usd_cents"] == price
                ):
                    verdict = outcome_v2.verify_outcome_v2(
                        self._announcement, released, evidence,
                        self._tier_pubkeys, **policy,
                    )
                    if not verdict.accepted:
                        raise outcome_v2.OutcomeV2Error(
                            "recorded released outcome does not "
                            f"verify ({verdict.reason}): "
                            f"{verdict.detail} Refusing to "
                            "re-release it; nothing was signed."
                        )
                    self._last_request = request_record
                    return self._channel.send(
                        encode_outcome_re_release(
                            self._session_id, self._tier,
                            self._public.group_pubkey, self.signer_id,
                            fingerprint=self._fingerprint,
                            outcome=released,
                        )
                    )
                raise outcome_v2.OutcomeV2Error(
                    "an outcome was already released for this "
                    f"tier/vault (step {released['cet_step']} at "
                    f"{released['attested_price_usd_cents']} cents); "
                    "a second, different outcome is a conflicting "
                    "attestation and is refused -- only the "
                    "identical outcome re-releases (spec sections "
                    "4.2/5.4)."
                )
            burned = self._burn_record.burned_steps
            if self._pending_outcome is not None and (
                self._pending_outcome != (step, price)
            ):
                raise outcome_v2.OutcomeV2Error(
                    "this signer already produced a partial for "
                    f"step {self._pending_outcome[0]} at "
                    f"{self._pending_outcome[1]} cents and that "
                    "outcome may already be released; a different "
                    "outcome is a conflicting attestation and is "
                    "refused."
                )
            if step in burned:
                raise outcome_v2.OutcomeV2Error(
                    f"step {step}'s nonce pair is already burned "
                    "without a recorded release; it must never "
                    "sign again (two partials under one pair leak "
                    "the signer's share). Retransmit the exact "
                    "partial frame, or recover via another tier's "
                    "grid, the refund path, or a fresh "
                    "announcement/vault."
                )
            if burned and self._pending_outcome is None:
                # Restarted with a durable burn but no release
                # record and no memory of which outcome was
                # partialed for: any new outcome could conflict
                # with the unknown pending one. Fail closed.
                raise outcome_v2.OutcomeV2Error(
                    "this signer has a burned step without a "
                    "recorded release and no memory of the outcome "
                    "it partialed for; refusing to sign any outcome "
                    "that could conflict with it."
                )
            signer = frost.Signer(
                self._public, self._share,
                nonce_pair=self._nonce_pairs[step],
            )
            announced_own = {
                commitment.signer_id: commitment
                for commitment in step_announcement.commitments()
            }[self.signer_id]
            if signer.commitment() != announced_own:
                raise outcome_v2.OutcomeV2Error(
                    "this signer's nonce pair does not reproduce "
                    f"the announced commitment at step {step}; "
                    "refusing to sign under unannounced nonce "
                    "material (nothing burned)."
                )
            # Burn before the partial exists; durable first when a
            # burn store is configured. A persist failure raises
            # here with the burn standing and no partial produced.
            self._burn_record.burn_step(step)
            self._pending_outcome = (step, price)
            self._last_request = request_record
            partial = signer.sign(
                outcome_message, step_announcement.commitments()
            )
            return self._channel.send(
                encode_outcome_partial(
                    self._session_id, self._tier,
                    self._public.group_pubkey, partial,
                    fingerprint=self._fingerprint,
                    cet_step=step,
                    outcome_message=outcome_message,
                )
            )

    def receive_result_frame(self, frame):
        """Decrypt a result frame; return the accepted outcome dict.

        The result must bind this session/announcement/step/
        message, match the verified signing request, and pass
        ``verify_outcome_v2`` against that request's evidence and
        policy inputs; a coordinator-substituted outcome is
        refused and nothing is recorded. The release is recorded
        (durably, when configured) before the outcome is handed
        out; an exact retransmission (re-framed) returns the same
        dict and heals a failed release persist.
        """
        wire = self._require_channel().receive(frame)
        message = decode_outcome_message(wire)
        self._check_message_binding(message)
        if message["type"] != _TYPE_OUTCOME_RESULT:
            raise coordinator.MessageRejected(
                "expected an outcome result message"
            )
        if self._announcement is None:
            raise coordinator.MessageRejected(
                "no announcement accepted yet; refusing a result "
                "for an announcement this signer never verified"
            )
        payload = message["payload"]
        if payload["announcement_fingerprint"] != self._fingerprint:
            raise coordinator.MessageRejected(
                "result is bound to a different announcement than "
                "the accepted one"
            )
        outcome = payload["outcome"]
        released = self._burn_record.released_outcome
        if released is not None:
            if outcome != released:
                raise coordinator.MessageRejected(
                    "a different result after a recorded release "
                    "cannot substitute it"
                )
            with self._burn_record.locked(self._tier_pubkeys[self._tier]):
                # Heal a release persist that failed earlier.
                self._burn_record.record_release(outcome)
            return copy.deepcopy(released)
        if self._last_request is None:
            raise coordinator.MessageRejected(
                "result arrived without a verified signing request "
                "from this signer; refusing to accept an outcome "
                "it never partialed for"
            )
        if (
            payload["cet_step"] != self._last_request["cet_step"]
            or payload["outcome_message"]
            != self._last_request["outcome_message"].hex()
            or outcome["attested_price_usd_cents"]
            != self._last_request["attested_price_cents"]
        ):
            raise coordinator.MessageRejected(
                "result does not match the verified signing "
                "request's step/price/outcome message"
            )
        verdict = outcome_v2.verify_outcome_v2(
            self._announcement, outcome, self._last_request["evidence"],
            self._tier_pubkeys,
            breaker_active=self._last_request["breaker_active"],
            maturity_at=self._last_request["maturity_at"],
            quorum_reached_within_24h=self._last_request[
                "quorum_reached_within_24h"
            ],
            now=self._last_request["now"],
        )
        if not verdict.accepted:
            raise coordinator.MessageRejected(
                "result does not verify as this session's outcome "
                f"({verdict.reason}): {verdict.detail}"
            )
        with self._burn_record.locked(self._tier_pubkeys[self._tier]):
            recorded = self._burn_record.released_outcome
            if recorded is not None and recorded != outcome:
                raise coordinator.MessageRejected(
                    "a different outcome was already recorded as "
                    "released; refusing to substitute it"
                )
            self._burn_record.record_release(outcome)
        return copy.deepcopy(outcome)

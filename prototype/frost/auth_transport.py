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
  such wherever it appears -- not sockets, TLS, or Noise, and nothing
  here moves bytes between machines.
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
  share by local loopback). Only DKG participants (1..7) get
  registered channels: a fully authenticated roster peer outside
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
  pairs, never an in-session subset fallback. This changes nothing
  about outcome signing: its designated announced set and liveness
  tradeoff (``outcome_v2.py``) are unchanged.

Honest limits: this is a custom, unaudited crypto composition
(ephemeral secp256k1 ECDH reusing ``frost.bip340`` point arithmetic,
HKDF-SHA256, HMAC keystream/MAC, BIP340 transcript signatures) in
pure Python -- neither constant-time nor fast -- and production needs
an audited transport (Noise/mTLS) with reviewed key handling. The
network is an emulated in-memory relay, not a real deployment:
framing, retransmission, timeouts, and connection management over
sockets remain deployment work, as do identity-key provisioning,
rotation, and revocation (the roster is pinned in code here; who
pins it, and how a compromised identity key is replaced, is an
operational decision this module cannot make). Endpoint state
(including the local ephemeral-reuse guard) is in-memory only. The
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
recipients accepted them. Any of them can stall or censor a
session.
There is still no complaint/disqualification round: wiring the DKG
over authenticated channels attributes a bad-share claim to an
authenticated reporter, but the claim itself remains unadjudicated
(the coordinator cannot decrypt the share to check it).
Injected identity secrets, ephemeral secrets, context ids, and
signature aux randomness are deterministic test fixtures only --
anyone holding an identity secret *is* that participant.
Signet/test design only -- no mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

import attestation_v2
import coordinator
import dkg_transport
import frost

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
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))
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
        plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream))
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
    """

    def __init__(self, identity, roster):
        if not isinstance(identity, Identity):
            raise AuthTransportError("identity must be an Identity value")
        if not isinstance(roster, Roster):
            raise AuthTransportError("roster must be a Roster value")
        self._identity = identity
        self._roster = roster
        self._used_ephemeral_pubkeys = set()

    @property
    def participant_id(self):
        return self._identity.participant_id

    @property
    def roster(self):
        return self._roster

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
        return InitiatorHandshake(
            endpoint=self,
            peer_id=peer_id,
            context_id=context_id,
            ephemeral_secret=secret,
            ephemeral_pubkey=pubkey,
        )

    def respond(self, hello, ephemeral_secret=None, aux_rand=None):
        """Answer a hello flight; returns ResponderHandshake.

        Send ``handshake.response`` back, then feed the confirm to
        ``accept_confirm`` to obtain the channel and the finished
        frame to send. A hello naming another responder, an unknown
        initiator, a different roster, or an off-curve ephemeral key
        raises ``HandshakeError`` and establishes nothing.
        ``aux_rand`` may be injected for deterministic tests only.
        """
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
        return ResponderHandshake(
            endpoint=self,
            initiator_id=fields["initiator_id"],
            context_id=fields["context_id"],
            initiator_ephemeral=fields["ephemeral"],
            initiator_point=initiator_point,
            ephemeral_secret=secret,
            ephemeral_pubkey=pubkey,
            aux_rand=aux_rand,
        )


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
        return channel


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
        return channel, finished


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
# Signing-session adapter (coordinator.py semantics unchanged).
# ---------------------------------------------------------------------------


class AuthenticatedCoordinator:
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
    """

    def __init__(self, signing_coordinator, identity, roster):
        if not isinstance(
            signing_coordinator, coordinator.SigningCoordinator
        ):
            raise AuthTransportError(
                "signing_coordinator must be a coordinator.SigningCoordinator"
            )
        self._coordinator = signing_coordinator
        self._endpoint = AuthEndpoint(identity, roster)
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


class AuthenticatedParticipant:
    """A ``SigningParticipant`` speaking over one authenticated channel.

    The participant initiates the handshake to the coordinator
    (participant ``COORDINATOR_ID`` by default) and must complete it
    -- including verifying the coordinator's identity against the
    pinned roster -- before any commitment frame can be produced, so
    a forged coordinator cannot collect commitments or partials.
    Round-2 requests and results arrive as frames and are decrypted
    on the channel; the participant's own binding/digest checks in
    ``coordinator.py`` still run on the plaintext wire bytes.
    """

    def __init__(self, participant, identity, roster,
                 coordinator_id=COORDINATOR_ID):
        if not isinstance(participant, coordinator.SigningParticipant):
            raise AuthTransportError(
                "participant must be a coordinator.SigningParticipant"
            )
        if identity.participant_id != participant.signer_id:
            raise AuthTransportError(
                "identity participant id must equal the participant's "
                "signer id"
            )
        self._participant = participant
        self._endpoint = AuthEndpoint(identity, roster)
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


class AuthenticatedDkgCoordinator:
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
    for an accepted share submission, else ``None``. The transcript
    leaves through ``frame_for(participant_id, wire)``, encrypted on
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
    """

    def __init__(self, dkg_coordinator, identity, roster,
                 coordinator_id=COORDINATOR_ID):
        if not isinstance(dkg_coordinator, dkg_transport.DkgCoordinator):
            raise AuthTransportError(
                "dkg_coordinator must be a dkg_transport.DkgCoordinator"
            )
        _check_participant_id(coordinator_id, "coordinator_id")
        if identity.participant_id != coordinator_id:
            raise AuthTransportError(
                "identity participant id must equal the coordinator id"
            )
        self._coordinator = dkg_coordinator
        self._endpoint = AuthEndpoint(identity, roster)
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

        Returns the transcript wire bytes, a ``ShareDelivery``, or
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


class AuthenticatedDkgParticipant:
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
    - Peer channels: share bytes travel sender-to-recipient over a
      channel between the two participants, so the authenticated
      sender id handed to ``DkgParticipantEndpoint.receive_share``
      is that channel's handshake-derived ``peer_id`` -- never the
      sender id claimed inside the share wire message, and never
      the coordinator vouching for a forwarded share. A participant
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
    """

    def __init__(self, participant, identity, roster,
                 coordinator_id=COORDINATOR_ID):
        if not isinstance(
            participant, dkg_transport.DkgParticipantEndpoint
        ):
            raise AuthTransportError(
                "participant must be a "
                "dkg_transport.DkgParticipantEndpoint"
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
        self._endpoint = AuthEndpoint(identity, roster)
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


class AuthenticatedEvidenceCoordinator:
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
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 session_id, deadline, identity, roster,
                 coordinator_id=COORDINATOR_ID, clock=None,
                 vault_id, attestation_type, price_usd_cents,
                 twap_window_seconds, twap_start, twap_end, sources,
                 breaker_active=None, maturity_at=None,
                 quorum_reached_within_24h=None, now=None,
                 p0_cents=None):
        if not isinstance(identity, Identity):
            raise AuthTransportError("identity must be an Identity value")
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
        self._endpoint = AuthEndpoint(identity, roster)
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


class AuthenticatedEvidenceParticipant:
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
    """

    def __init__(self, *, tier, public, tier_pubkeys, signer_ids,
                 session_id, signer, identity, roster,
                 coordinator_id=COORDINATOR_ID,
                 vault_id, attestation_type, price_usd_cents,
                 twap_window_seconds, twap_start, twap_end, sources,
                 breaker_active=None, maturity_at=None,
                 quorum_reached_within_24h=None, now=None,
                 p0_cents=None):
        if not isinstance(identity, Identity):
            raise AuthTransportError("identity must be an Identity value")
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
        self._endpoint = AuthEndpoint(identity, roster)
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

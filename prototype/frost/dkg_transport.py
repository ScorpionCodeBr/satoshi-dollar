"""DKG transport/session layer for the SATD FROST oracle tiers (Phase 2).

``dkg.py`` runs the distributed key generation math with round
messages as in-process data structures. This module adds the session
layer between machines, without choosing a network protocol: a
strict canonical wire format for the six DKG session messages
(round 1 commitment broadcast, the coordinator's round 1 transcript,
the round 2 encrypted share, the complaint-round complaint and
dealer-reveal broadcasts, and the verdict-digest broadcast), a ``DkgCoordinator`` state machine
that collects round 1 broadcasts and routes round 2 share
ciphertexts for one tier DKG (normal 5-of-7, stress 6-of-7, fallback
4-of-7; spec ``DLC_ORACLE_SPEC.md`` section 5.1), and a
``DkgParticipantEndpoint`` wrapping one ``dkg.DkgParticipant`` plus
its transport key. Everything crosses the boundary as wire bytes, so
an authenticated transport (mTLS, Noise, a message bus -- not
implemented here) can carry the bytes unchanged. This is the DKG
counterpart of ``coordinator.py`` (signing sessions) and follows the
same codec and abort-versus-reject discipline.

Every wire message binds the wire version, session id, tier,
threshold, participant count, and a participant-set digest: a
domain-separated SHA-256 over the sorted participant ids and their
transport public keys. A message replayed into another session,
relabelled to another tier, or presented to a different participant
set (or the same ids with different transport keys) therefore fails
the binding check and is rejected. The transport keys are separate
from the FROST shares: each endpoint holds its own transport secret,
publishes only the public key (pinned in the participant-set
digest), and never puts the secret in a message or log.

Round 2 shares are confidential on the wire. A share value never
appears in plaintext: the sender encrypts it to the recipient's
transport public key with an ephemeral secp256k1 ECDH exchange
(point arithmetic reused from ``frost.bip340``), HKDF-SHA256 key
derivation domain-separated and bound to the session, tier,
threshold, participant count, participant-set digest, sender,
recipient, ephemeral key, and recipient transport key, and
encrypt-then-MAC (HMAC-SHA256 keystream XOR, HMAC-SHA256 tag over
the message header and ciphertext, compared with
``hmac.compare_digest``). This is a prototype custom composition,
unaudited: production needs an audited transport (Noise/mTLS) and
an audited FROST implementation with its DKG (RFC 9591). The
coordinator routes share ciphertext but cannot decrypt it: it
retains only the SHA-256 hash of each routed share wire message
(presence and equivocation detection), never the ciphertext, and
holds no transport secret, share, or polynomial.

AUTHENTICATION IS THE TRANSPORT'S JOB. Every coordinator and
endpoint receive call that takes a message from a participant takes
``authenticated_sender_id`` as an explicit parameter: the identity
the transport established for the sender (for example the
participant id bound to a client certificate). The session layer
checks that this identity matches the sender claimed inside the
wire message; it cannot check the identity itself, and the
transport must also provide integrity, or a tampered retransmission
is indistinguishable from equivocation. A deployment that passes an
unauthenticated, sender-claimed id here gets no equivocation
attribution at all. ``auth_transport.py`` now wires this session
layer over its authenticated channels
(``AuthenticatedDkgCoordinator``/``AuthenticatedDkgParticipant``),
supplying the handshake-derived channel peer id as
``authenticated_sender_id`` for every message -- round 1, share
submissions, and complaint/reveal copies to the coordinator,
share bytes and complaint/reveal broadcasts sender-to-recipient
on peer channels -- over an emulated in-memory relay; production
identity binding remains mTLS/Noise or an audited equivalent.

Abort versus reject policy (deliberate; see also the tests):

- REJECTED, session undisturbed: malformed wire bytes, a message
  bound to another session/tier/threshold/participant set (replay
  or cross-session confusion), an authenticated sender that does not
  match the claimed sender id, a sender or recipient outside the
  participant set, a round 2 share before the round 1 transcript
  exists, a share addressed to a different recipient, a share whose
  ephemeral key is off-curve, a share whose MAC does not verify
  at the recipient endpoint, and a malformed, duplicate, self-,
  unknown-participant, misbound (wrong commitments digest), or
  late (complaint round already closed, endpoint finalized)
  complaint, and a malformed, misbound, unknown-participant,
  self-, or late (before the transcript, after finalization)
  verdict digest. Unauthenticated or misbound junk must
  never be able to abort (denial-of-service) an honest session, and
  none of these prove misbehavior by a participant *in this
  session*.
- ABORTED, naming the participant (identifiable abort): an
  authenticated participant equivocating inside this session -- a
  second, different round 1 commitment, or a second, different
  share ciphertext to the same recipient (at the endpoint, a second
  different MAC-valid share from the same sender) -- an
  authenticated round 1 commitment that fails verification on
  receipt (wrong commitment count, off-curve commitment, or invalid
  proof of knowledge, checked with ``dkg.verify_commitment_message``),
  a MAC-valid share whose decrypted value is out of range, and a
  dealer whose complaint-round reveal is invalid, malformed,
  equivocating, or unsolicited, or who does not reveal before the
  complaint round closes (judged by ``dkg.ComplaintSession``
  against the dealer's own round 1 commitments, at the coordinator
  and independently at every endpoint that receives the
  broadcasts), and a participant equivocating on its verdict
  digest (a second, different digest in the same session). These
  are attributable misbehavior, and continuing
  could only produce a group key some participants never agreed to,
  or none. One abort names nobody: a complaint that would exceed a
  reveal cap (threshold-2 per dealer, n-2 per recipient, slots
  reserved at filing) aborts fail-closed with no participant proven
  faulty, because adjudicating further would leak enough public
  points to reconstruct a dealer's polynomial or a recipient's
  final share; griefing complaints up to the cap therefore force a
  restart, which is the honest price of evidence-carrying reveals.
- Exact duplicates of an accepted round 1 commitment, share,
  complaint, reveal, or verdict digest are idempotent (transport
  retransmission),
  including after completion, where they return the already-issued
  transcript or delivery. A conflicting duplicate after completion
  is rejected without changing the completed state: routed shares
  cannot be un-routed, and participants may already have finalized.

Complaint round over the wire: a recipient that received a
Feldman-invalid share (``invalid_share_senders``) or no share files
a complaint broadcast naming the dealer; the dealer must answer
with a reveal broadcast publishing the share it sent, which every
receiver Feldman-checks against the transcript commitments through
its own ``dkg.ComplaintSession`` -- the coordinator's verdict is a
session record, never trusted in place of the endpoint's own. A
valid reveal exposes the complaint as not upheld (recorded in
``false_complaints``) and the revealed share replaces whatever the
complainant privately received, so finalization rechecks it like
any other share; a private share arriving afterwards that differs
from the public reveal is equivocation naming the dealer. Both
broadcasts bind the session and a commitments digest over the
round 1 commitment set they are judged against, so a complaint
from another session or transcript rejects. Broadcasts travel
sender-to-every-participant (in ``auth_transport.py``, over the
peer channels, with a copy to the coordinator): a coordinator
relaying them could forge the claimed complainant/dealer, so it is
never the attribution authority. Finalization refuses while a
complaint is pending; ``close_complaint_round`` (or the
coordinator deadline) is how an absent reveal becomes an
identifiable abort naming the dealer.

Verdict-digest agreement before finalization: once an endpoint
holds every share (a valid reveal filling its slot), no share it
holds is Feldman-invalid, and no complaint is pending in its
view, it closes its complaint round and broadcasts a verdict
digest binding the session identity, the commitments digest over
the round 1 set, and its core adjudication digest
(``dkg.ComplaintSession.verdict_digest``: complaints filed,
reveals, verdicts, cap/abort outcome). The digest travels
sender-to-every-participant with a coordinator copy, never
relayed, exactly like the complaint broadcasts. Finalization
refuses -- without burning the endpoint -- until the endpoint's
own digest is produced and a digest from every other participant
has arrived, and aborts fail-closed naming nobody (the
disagreeing participants are listed, not blamed: selective
delivery can make an honest participant the disagreeing one)
when any received digest differs from its own. A complaint or
reveal delivered to only some participants therefore blocks
everyone instead of splitting verdicts: the participants who saw
it digest a different transcript, and a participant who never
saw it cannot finalize over their disagreement. An equivocating
second digest aborts naming its sender. No verdict is trusted
from the coordinator: its digest copies are the session record,
and each endpoint compares peer digests against its own.

The coordinator is a single point for liveness, not for safety: it
holds only public round 1 data and share hashes, so it cannot
decrypt a share, forge a contribution, or learn the group secret,
but it can stall, censor, or selectively drop a session, and its
"complete" state means every share ciphertext was routed, not that
every recipient accepted it. Participants therefore verify the
transcript themselves (exact session binding, transcript digest,
every proof of knowledge, and that the transcript carries their own
published commitment exactly) before producing shares, so a forged
transcript is refused without burning or revealing shares; a
recipient verifies each share's MAC on receipt and its Feldman
validity through the ``dkg`` finalize path. Dropout is handled by a
deadline: past it the session expires naming the missing
participants, and recovery is a fresh session with fresh polynomials
and fresh ephemeral keys -- contributions from an aborted or expired
session must be discarded, never reused.

Honest limits: this module is session coordination over an abstract
authenticated transport, not a network protocol; the authenticated
transport and DKG adapter in ``auth_transport.py`` run over an
emulated in-memory relay, not sockets/TLS/Noise, and identity-key
provisioning/rotation/revocation remain deployment work. There is
no persistence of coordinator or endpoint state across restarts.
Complaint adjudication is wired over this layer (above), but a
valid reveal proves the dealer can produce the share its
commitments promise and makes the recipient whole, not what it
originally sent privately: a dealer that first withheld or
corrupted a share and then reveals the correct one is
indistinguishable from a false complainant without signed round 2
evidence, and the complaint is recorded as not upheld either way.
Broadcast delivery is still the transport's job, but selective
delivery can no longer split the outcome: verdict-digest
agreement (above) means a complaint or reveal seen by only some
participants makes digests disagree (or a digest never arrive)
and nobody finalizes. Agreement proves every participant judged
the same adjudication transcript, not what any dealer sent
privately, and it is all-participant: a participant withholding
its verdict digest -- or going offline before producing one --
blocks finalization for everyone, so griefing or dropout forces
an abort/restart with fresh polynomials; that is the price of
transcript agreement without a bulletin board, exactly as in
``reshare_transport.py``. There is likewise no dropout recovery:
a participant that goes offline mid-session stalls the DKG to
its deadline, and recovery is a fresh session.
The share
encryption is a custom unaudited composition (above), the
pure-Python affine arithmetic is neither constant-time nor fast,
and seeded/injected DKG or transport material is test-only.
Custom prototype crypto, not audited, not for production.
Signet/test design only -- no mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
import time
from dataclasses import dataclass

import dkg
import frost
from dkg import (
    CommitmentMessage,
    ComplaintMessage,
    DkgAbortError,
    ProofOfKnowledge,
    RevealMessage,
    ShareMessage,
)
from frost import FrostError

__all__ = [
    "DkgTransportError",
    "WireError",
    "MessageRejected",
    "SessionAborted",
    "ShareDelivery",
    "DkgCoordinator",
    "DkgParticipantEndpoint",
    "encode_message",
    "decode_message",
    "encode_round1_commitment",
    "encode_round1_transcript",
    "encode_round2_share",
    "encode_complaint",
    "encode_reveal",
    "encode_verdict_digest",
    "verdict_digest",
    "commitments_digest",
    "participant_set_digest",
    "transcript_digest",
    "generate_transport_keypair",
    "transport_pubkey_from_secret",
    "new_session_id",
    "WIRE_VERSION",
    "STATE_COLLECTING_ROUND1",
    "STATE_COLLECTING_ROUND2",
    "STATE_COMPLETE",
    "STATE_ABORTED",
    "STATE_EXPIRED",
]

WIRE_VERSION = 1

STATE_COLLECTING_ROUND1 = "collecting_round1"
STATE_COLLECTING_ROUND2 = "collecting_round2"
STATE_COMPLETE = "complete"
STATE_ABORTED = "aborted"
STATE_EXPIRED = "expired"

_TERMINAL_STATES = (STATE_COMPLETE, STATE_ABORTED, STATE_EXPIRED)

_TYPE_ROUND1 = "round1_commitment"
_TYPE_TRANSCRIPT = "round1_transcript"
_TYPE_SHARE = "round2_share"
_TYPE_COMPLAINT = "complaint"
_TYPE_REVEAL = "reveal"
_TYPE_VERDICT = "verdict_digest"

_PARTICIPANT_IDS = tuple(range(1, frost.ORACLE_COUNT + 1))

_SET_DIGEST_TAG = b"SATD-FROST-DKG/participant-set-v1"
_TRANSCRIPT_TAG = b"SATD-FROST-DKG/transcript-v1"
_COMMITMENTS_TAG = b"SATD-FROST-DKG/commitments-v1"
_VERDICT_TAG = b"SATD-FROST-DKG/verdict-digest-v1"
_SHARE_KDF_TAG = b"SATD-FROST-DKG/share-encryption-v1"
_SHARE_KEYSTREAM_TAG = b"SATD-FROST-DKG/share-keystream-v1"
_SHARE_MAC_TAG = b"SATD-FROST-DKG/share-mac-v1"

_bip340 = frost.bip340
_N = frost._N

_HEX_DIGITS = set("0123456789abcdef")


class DkgTransportError(ValueError):
    """A DKG transport rule was violated; nothing was accepted."""


class WireError(DkgTransportError):
    """Wire bytes are malformed or non-canonical; fail closed."""


class MessageRejected(DkgTransportError):
    """A message was rejected; the session is undisturbed."""


class SessionAborted(DkgTransportError):
    """Identifiable abort: the session aborted naming a participant.

    ``participant_id`` is the authenticated participant whose
    equivocation or invalid contribution aborted the session. It is
    ``None`` for the one abort that proves nobody faulty: a
    complaint exceeding a reveal cap, where adjudicating further
    would leak reconstructing material (see the module docstring).
    """

    def __init__(self, participant_id, detail):
        self.participant_id = participant_id
        self.detail = detail
        if participant_id is None:
            super().__init__(f"DKG session aborted: {detail}")
        else:
            super().__init__(
                f"DKG session aborted, participant {participant_id}: {detail}"
            )


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _abort_detail(exc):
    """Core abort detail without its "DKG abort: participant N:" prefix."""
    text = str(exc)
    prefix = f"DKG abort: participant {exc.participant_id}: "
    return text[len(prefix):] if text.startswith(prefix) else text


def new_session_id():
    """A fresh random 32-byte session id."""
    return secrets.token_bytes(32)


# ---------------------------------------------------------------------------
# Transport keys and the participant-set digest.
#
# A transport keypair is a secp256k1 keypair used only to encrypt
# round 2 shares to a participant; it is not a FROST share and not a
# signing key. The endpoint holds the secret; everyone pins the
# public keys through the participant-set digest.
# ---------------------------------------------------------------------------


def _check_secret(value, what):
    if not _is_int(value) or not 1 <= value <= _N - 1:
        raise DkgTransportError(f"{what} must be an integer in [1, n-1]")
    return value


def transport_pubkey_from_secret(secret):
    """Compressed transport public key for a transport secret scalar."""
    _check_secret(secret, "transport secret")
    return frost._encode_point(_bip340._point_mul(secret))


def generate_transport_keypair():
    """A fresh (transport_secret, transport_pubkey) pair.

    The secret stays at the participant endpoint; only the public
    key is published (and pinned in the participant-set digest).
    """
    secret = secrets.randbelow(_N - 1) + 1
    return secret, transport_pubkey_from_secret(secret)


def _validate_transport_pubkeys(transport_pubkeys):
    """Validate the pinned participant set; return it as a sorted dict.

    The set is exactly the 7 oracle participants (spec section 5.1),
    each with a distinct on-curve compressed transport public key.
    Two participants sharing one transport key would let one secret
    holder decrypt both participants' shares, so duplicates refuse.
    """
    if not isinstance(transport_pubkeys, dict):
        raise DkgTransportError(
            "transport_pubkeys must be a dict of participant id to "
            "compressed transport public key"
        )
    if set(transport_pubkeys) != set(_PARTICIPANT_IDS):
        raise DkgTransportError(
            f"transport_pubkeys must pin exactly participants "
            f"{list(_PARTICIPANT_IDS)}"
        )
    validated = {}
    for participant_id in _PARTICIPANT_IDS:
        pubkey = transport_pubkeys[participant_id]
        if not isinstance(pubkey, bytes) or len(pubkey) != 33:
            raise DkgTransportError(
                f"transport public key of participant {participant_id} "
                "must be 33 bytes (compressed point)"
            )
        try:
            frost._decode_point(
                pubkey, f"transport public key of participant {participant_id}"
            )
        except FrostError as exc:
            raise DkgTransportError(str(exc)) from exc
        validated[participant_id] = pubkey
    if len(set(validated.values())) != len(validated):
        raise DkgTransportError(
            "transport public keys must be distinct per participant"
        )
    return validated


def _set_digest(validated_pubkeys):
    hasher = hashlib.sha256()
    hasher.update(_SET_DIGEST_TAG)
    hasher.update(b"\x00")
    hasher.update(len(validated_pubkeys).to_bytes(4, "big"))
    for participant_id in sorted(validated_pubkeys):
        hasher.update(participant_id.to_bytes(4, "big"))
        hasher.update(validated_pubkeys[participant_id])
    return hasher.digest()


def participant_set_digest(transport_pubkeys):
    """Domain-separated SHA-256 over sorted ids + transport pubkeys.

    ``SHA-256(tag || 0x00 || count_be32 || per participant
    id_be32 || transport_pubkey)``. Every wire message carries this
    digest, so a message from a session with a different participant
    set -- or the same ids pinning different transport keys -- fails
    the binding check instead of being accepted into this session.
    """
    return _set_digest(_validate_transport_pubkeys(transport_pubkeys))


def _validate_session_params(tier, session_id, transport_pubkeys):
    if tier not in frost.TIER_THRESHOLDS:
        raise DkgTransportError(f"unknown tier {tier!r}")
    if not isinstance(session_id, bytes) or len(session_id) != 32:
        raise DkgTransportError("session_id must be exactly 32 bytes")
    pubkeys = _validate_transport_pubkeys(transport_pubkeys)
    return frost.TIER_THRESHOLDS[tier], pubkeys, _set_digest(pubkeys)


# ---------------------------------------------------------------------------
# Strict canonical wire codec.
#
# Same discipline as coordinator.py: a wire message is canonical JSON
# bytes (sorted keys, no whitespace, lowercase hex, integers only).
# Decoding fails closed on duplicate keys, unknown or missing fields,
# wrong types, bad hex, floats, trailing data, and any non-canonical
# encoding: the parsed value is re-encoded canonically and must
# reproduce the input bytes exactly. The only field anywhere in the
# schema that carries a plaintext share value is the reveal
# broadcast's ``revealed_share`` -- publishing that one share is the
# complaint evidence itself, bounded by the reveal caps.
# ---------------------------------------------------------------------------

_COMMON_FIELDS = {
    "version",
    "type",
    "session_id",
    "tier",
    "threshold",
    "participant_count",
    "participant_set_digest",
    "payload",
}

_FIELDS_BY_TYPE = {
    _TYPE_ROUND1: _COMMON_FIELDS | {"sender_id"},
    _TYPE_SHARE: _COMMON_FIELDS | {"sender_id", "recipient_id"},
    _TYPE_TRANSCRIPT: _COMMON_FIELDS,
    _TYPE_COMPLAINT: _COMMON_FIELDS | {"sender_id"},
    _TYPE_REVEAL: _COMMON_FIELDS | {"sender_id"},
    _TYPE_VERDICT: _COMMON_FIELDS | {"sender_id"},
}

_PAYLOAD_FIELDS_BY_TYPE = {
    _TYPE_ROUND1: {"commitments", "proof"},
    _TYPE_SHARE: {"ephemeral_pubkey", "ciphertext", "mac"},
    _TYPE_TRANSCRIPT: {"entries", "transcript_digest"},
    _TYPE_COMPLAINT: {"dealer_id", "commitments_digest"},
    _TYPE_REVEAL: {"complainant_id", "revealed_share", "commitments_digest"},
    _TYPE_VERDICT: {"commitments_digest", "verdict_digest"},
}


def _check_hex(value, byte_length, what):
    if (
        not isinstance(value, str)
        or len(value) != 2 * byte_length
        or any(char not in _HEX_DIGITS for char in value)
    ):
        raise WireError(
            f"{what} must be {2 * byte_length} lowercase hex characters"
        )
    return value


def _check_participant_id(value, what):
    if not _is_int(value) or not 1 <= value <= 0xFFFFFFFF:
        raise WireError(f"{what} must be an integer in [1, 2^32 - 1]")
    return value


def _validate_commitments(value, what):
    if not isinstance(value, list) or not 1 <= len(value) <= frost.ORACLE_COUNT:
        raise WireError(
            f"{what} must be a list of 1 to {frost.ORACLE_COUNT} "
            "commitment points"
        )
    for index, encoded in enumerate(value):
        _check_hex(encoded, 33, f"{what}[{index}]")


def _validate_proof(value, what):
    if not isinstance(value, dict) or set(value) != {
        "nonce_commitment",
        "response",
    }:
        raise WireError(
            f"{what} must have exactly nonce_commitment/response"
        )
    _check_hex(value["nonce_commitment"], 33, f"{what} nonce_commitment")
    _check_hex(value["response"], 32, f"{what} response")


def _validate_message(message):
    """Validate a decoded message dict against the strict schema."""
    if not isinstance(message, dict):
        raise WireError("wire message must be a JSON object")
    message_type = message.get("type")
    if message_type not in _FIELDS_BY_TYPE:
        raise WireError(f"unknown wire message type {message_type!r}")
    if set(message) != _FIELDS_BY_TYPE[message_type]:
        raise WireError(
            f"{message_type} message fields must be exactly "
            f"{sorted(_FIELDS_BY_TYPE[message_type])}"
        )
    if message["version"] != WIRE_VERSION or not _is_int(message["version"]):
        raise WireError(f"wire version must be {WIRE_VERSION}")
    _check_hex(message["session_id"], 32, "session_id")
    if message["tier"] not in frost.TIER_THRESHOLDS:
        raise WireError(f"unknown tier {message['tier']!r}")
    if (
        not _is_int(message["threshold"])
        or message["threshold"] != frost.TIER_THRESHOLDS[message["tier"]]
    ):
        raise WireError(
            f"threshold must be {frost.TIER_THRESHOLDS[message['tier']]} "
            f"for tier {message['tier']!r}"
        )
    if (
        not _is_int(message["participant_count"])
        or message["participant_count"] != frost.ORACLE_COUNT
    ):
        raise WireError(
            f"participant_count must be {frost.ORACLE_COUNT} (spec 5.1)"
        )
    _check_hex(message["participant_set_digest"], 32, "participant_set_digest")
    if "sender_id" in message:
        _check_participant_id(message["sender_id"], "sender_id")
    if "recipient_id" in message:
        _check_participant_id(message["recipient_id"], "recipient_id")
    payload = message["payload"]
    if not isinstance(payload, dict) or set(payload) != (
        _PAYLOAD_FIELDS_BY_TYPE[message_type]
    ):
        raise WireError(
            f"{message_type} payload fields must be exactly "
            f"{sorted(_PAYLOAD_FIELDS_BY_TYPE[message_type])}"
        )
    if message_type == _TYPE_ROUND1:
        _validate_commitments(payload["commitments"], "commitments")
        _validate_proof(payload["proof"], "proof")
    elif message_type == _TYPE_SHARE:
        _check_hex(payload["ephemeral_pubkey"], 33, "ephemeral_pubkey")
        _check_hex(payload["ciphertext"], 32, "ciphertext")
        _check_hex(payload["mac"], 32, "mac")
    elif message_type == _TYPE_TRANSCRIPT:
        entries = payload["entries"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= (
            frost.ORACLE_COUNT
        ):
            raise WireError(
                f"transcript entries must be a list of 1 to "
                f"{frost.ORACLE_COUNT} entries"
            )
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) or set(entry) != {
                "participant_id",
                "commitments",
                "proof",
            }:
                raise WireError(
                    f"entries[{index}] must have exactly "
                    "participant_id/commitments/proof"
                )
            _check_participant_id(
                entry["participant_id"], f"entries[{index}] participant_id"
            )
            _validate_commitments(
                entry["commitments"], f"entries[{index}] commitments"
            )
            _validate_proof(entry["proof"], f"entries[{index}] proof")
        ids = [entry["participant_id"] for entry in entries]
        if ids != sorted(ids) or len(set(ids)) != len(ids):
            raise WireError(
                "transcript entries must be sorted by distinct participant_id"
            )
        _check_hex(payload["transcript_digest"], 32, "transcript_digest")
    elif message_type == _TYPE_COMPLAINT:
        _check_participant_id(payload["dealer_id"], "dealer_id")
        _check_hex(payload["commitments_digest"], 32, "commitments_digest")
    elif message_type == _TYPE_REVEAL:
        _check_participant_id(payload["complainant_id"], "complainant_id")
        _check_hex(payload["revealed_share"], 32, "revealed_share")
        _check_hex(payload["commitments_digest"], 32, "commitments_digest")
    elif message_type == _TYPE_VERDICT:
        _check_hex(payload["commitments_digest"], 32, "commitments_digest")
        _check_hex(payload["verdict_digest"], 32, "verdict_digest")
    return message


def _canonical_bytes(message):
    return json.dumps(
        message, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def encode_message(message):
    """Validate a message dict and return its canonical wire bytes."""
    return _canonical_bytes(_validate_message(message))


def _reject_float(text):
    raise WireError(f"floats are not allowed in wire messages: {text!r}")


def _reject_constant(text):
    raise WireError(f"non-finite numbers are not allowed: {text!r}")


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise WireError(f"duplicate key {key!r} in wire message")
        result[key] = value
    return result


def decode_message(wire):
    """Decode and strictly validate wire bytes; return the dict.

    Fail closed (``WireError``) on anything malformed or
    non-canonical: trailing data, duplicate keys, unknown/missing
    fields, floats, bad hex, whitespace, unsorted keys.
    """
    if not isinstance(wire, (bytes, bytearray)):
        raise WireError("wire message must be bytes")
    wire = bytes(wire)
    try:
        text = wire.decode("ascii")
    except UnicodeDecodeError as exc:
        raise WireError("wire message must be ASCII") from exc
    decoder = json.JSONDecoder(
        object_pairs_hook=_object_without_duplicates,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )
    try:
        message, end = decoder.raw_decode(text)
    except WireError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise WireError(f"malformed wire message: {exc}") from exc
    if end != len(text):
        raise WireError("trailing data after wire message")
    _validate_message(message)
    if _canonical_bytes(message) != wire:
        raise WireError("wire message is not in canonical encoding")
    return message


def _base_message(message_type, session_id, tier, set_digest):
    for what, value in (
        ("session_id", session_id),
        ("participant_set_digest", set_digest),
    ):
        if not isinstance(value, bytes) or len(value) != 32:
            raise DkgTransportError(f"{what} must be exactly 32 bytes")
    if tier not in frost.TIER_THRESHOLDS:
        raise DkgTransportError(f"unknown tier {tier!r}")
    return {
        "version": WIRE_VERSION,
        "type": message_type,
        "session_id": session_id.hex(),
        "tier": tier,
        "threshold": frost.TIER_THRESHOLDS[tier],
        "participant_count": frost.ORACLE_COUNT,
        "participant_set_digest": set_digest.hex(),
    }


def _proof_dict(proof):
    return {
        "nonce_commitment": proof.nonce_commitment.hex(),
        "response": proof.response.to_bytes(32, "big").hex(),
    }


def _check_commitment_message(message):
    if not isinstance(message, CommitmentMessage):
        raise DkgTransportError(
            "commitment message must be a dkg.CommitmentMessage value"
        )
    _check_participant_id(message.sender_id, "sender_id")
    if not isinstance(message.commitments, tuple) or not message.commitments:
        raise DkgTransportError("commitments must be a non-empty tuple")
    for encoded in message.commitments:
        if not isinstance(encoded, bytes) or len(encoded) != 33:
            raise DkgTransportError("each commitment must be 33 bytes")
    proof = message.proof
    if not isinstance(proof, ProofOfKnowledge):
        raise DkgTransportError("proof must be a dkg.ProofOfKnowledge value")
    if not isinstance(proof.nonce_commitment, bytes) or len(
        proof.nonce_commitment
    ) != 33:
        raise DkgTransportError("proof nonce commitment must be 33 bytes")
    if not _is_int(proof.response) or not 0 <= proof.response < _N:
        raise DkgTransportError("proof response must be an integer in [0, n-1]")


def encode_round1_commitment(session_id, tier, set_digest, commitment_message):
    """Wire bytes for one participant's round 1 commitment broadcast."""
    _check_commitment_message(commitment_message)
    message = _base_message(_TYPE_ROUND1, session_id, tier, set_digest)
    message["sender_id"] = commitment_message.sender_id
    message["payload"] = {
        "commitments": [c.hex() for c in commitment_message.commitments],
        "proof": _proof_dict(commitment_message.proof),
    }
    return encode_message(message)


def _commitment_message_from_payload(sender_id, payload):
    return CommitmentMessage(
        sender_id=sender_id,
        commitments=tuple(
            bytes.fromhex(encoded) for encoded in payload["commitments"]
        ),
        proof=ProofOfKnowledge(
            nonce_commitment=bytes.fromhex(payload["proof"]["nonce_commitment"]),
            response=int(payload["proof"]["response"], 16),
        ),
    )


def transcript_digest(session_id, tier, set_digest, commitment_messages):
    """Domain-separated SHA-256 over the binding + round 1 transcript.

    Computed identically by coordinator and participants:
    ``SHA-256(tag || 0x00 || session_id || tier || 0x00 ||
    threshold_be32 || participant_count_be32 || set_digest ||
    count_be32 || per entry participant_id_be32 ||
    commitment_count_be32 || commitments || proof nonce commitment ||
    proof response)`` over the canonical participant-id-sorted
    entries. Binding the session, tier, threshold, participant
    count, and participant-set digest into the digest means a
    transcript from one session can never be presented as another
    session's transcript.
    """
    _base_message(_TYPE_TRANSCRIPT, session_id, tier, set_digest)
    commitment_messages = tuple(
        sorted(commitment_messages, key=lambda m: m.sender_id)
    )
    ids = [m.sender_id for m in commitment_messages]
    if len(set(ids)) != len(ids):
        raise DkgTransportError("duplicate participant id in transcript")
    hasher = hashlib.sha256()
    hasher.update(_TRANSCRIPT_TAG)
    hasher.update(b"\x00")
    hasher.update(session_id)
    hasher.update(tier.encode("ascii"))
    hasher.update(b"\x00")
    hasher.update(frost.TIER_THRESHOLDS[tier].to_bytes(4, "big"))
    hasher.update(frost.ORACLE_COUNT.to_bytes(4, "big"))
    hasher.update(set_digest)
    hasher.update(len(commitment_messages).to_bytes(4, "big"))
    for commitment_message in commitment_messages:
        _check_commitment_message(commitment_message)
        hasher.update(commitment_message.sender_id.to_bytes(4, "big"))
        hasher.update(len(commitment_message.commitments).to_bytes(4, "big"))
        for encoded in commitment_message.commitments:
            hasher.update(encoded)
        hasher.update(commitment_message.proof.nonce_commitment)
        hasher.update(commitment_message.proof.response.to_bytes(32, "big"))
    return hasher.digest()


def encode_round1_transcript(session_id, tier, set_digest, commitment_messages):
    """Wire bytes for the coordinator's round 1 transcript.

    ``commitment_messages`` is the full round 1 set; entries are
    sorted by participant id and the transcript digest is computed
    over the same session binding and entries.
    """
    commitment_messages = tuple(
        sorted(commitment_messages, key=lambda m: m.sender_id)
    )
    message = _base_message(_TYPE_TRANSCRIPT, session_id, tier, set_digest)
    message["payload"] = {
        "entries": [
            {
                "participant_id": m.sender_id,
                "commitments": [c.hex() for c in m.commitments],
                "proof": _proof_dict(m.proof),
            }
            for m in commitment_messages
        ],
        "transcript_digest": transcript_digest(
            session_id, tier, set_digest, commitment_messages
        ).hex(),
    }
    return encode_message(message)


def encode_round2_share(
    session_id,
    tier,
    set_digest,
    sender_id,
    recipient_id,
    ephemeral_pubkey,
    ciphertext,
    mac,
):
    """Wire bytes for one encrypted round 2 share.

    Low-level codec entry point: honest shares are produced by
    ``DkgParticipantEndpoint.produce_share_wires`` (which encrypts);
    this exists so the wire format has one encoder. The payload
    carries only the ephemeral public key, ciphertext, and MAC --
    there is no field for a plaintext share value.
    """
    for what, value, length in (
        ("ephemeral_pubkey", ephemeral_pubkey, 33),
        ("ciphertext", ciphertext, 32),
        ("mac", mac, 32),
    ):
        if not isinstance(value, bytes) or len(value) != length:
            raise DkgTransportError(f"{what} must be exactly {length} bytes")
    message = _base_message(_TYPE_SHARE, session_id, tier, set_digest)
    message["sender_id"] = sender_id
    message["recipient_id"] = recipient_id
    message["payload"] = {
        "ephemeral_pubkey": ephemeral_pubkey.hex(),
        "ciphertext": ciphertext.hex(),
        "mac": mac.hex(),
    }
    return encode_message(message)


def commitments_digest(session_id, tier, set_digest, commitment_messages):
    """Domain-separated SHA-256 over the binding + commitment set.

    The digest complaint and reveal broadcasts bind: exactly the
    round 1 commitments a complaint is judged against, without the
    proofs of knowledge (a transcript differing only in proofs
    yields identical verdicts, and every endpoint verifies the
    proofs of the transcript it accepted before judging). Binding
    the session, tier, threshold, participant count, and
    participant-set digest means a broadcast from one session can
    never be presented as another session's complaint.
    """
    _base_message(_TYPE_COMPLAINT, session_id, tier, set_digest)
    commitment_messages = tuple(
        sorted(commitment_messages, key=lambda m: m.sender_id)
    )
    ids = [m.sender_id for m in commitment_messages]
    if len(set(ids)) != len(ids):
        raise DkgTransportError("duplicate participant id in commitments")
    hasher = hashlib.sha256()
    hasher.update(_COMMITMENTS_TAG)
    hasher.update(b"\x00")
    hasher.update(session_id)
    hasher.update(tier.encode("ascii"))
    hasher.update(b"\x00")
    hasher.update(frost.TIER_THRESHOLDS[tier].to_bytes(4, "big"))
    hasher.update(frost.ORACLE_COUNT.to_bytes(4, "big"))
    hasher.update(set_digest)
    hasher.update(len(commitment_messages).to_bytes(4, "big"))
    for commitment_message in commitment_messages:
        _check_commitment_message(commitment_message)
        hasher.update(commitment_message.sender_id.to_bytes(4, "big"))
        hasher.update(len(commitment_message.commitments).to_bytes(4, "big"))
        for encoded in commitment_message.commitments:
            hasher.update(encoded)
    return hasher.digest()


def _check_digest_arg(value, what):
    if not isinstance(value, bytes) or len(value) != 32:
        raise DkgTransportError(f"{what} must be exactly 32 bytes")
    return value


def encode_complaint(
    session_id, tier, set_digest, commitments_digest_value,
    dealer_id, complainant_id,
):
    """Wire bytes for one complaint broadcast (sender = complainant).

    Low-level codec entry point: an honest endpoint produces its
    complaint through ``DkgParticipantEndpoint.complaint_wire``,
    which also applies it to its own adjudication session. The
    payload names the dealer and binds the commitments digest the
    complaint is judged against; it carries no secret.
    """
    _check_digest_arg(commitments_digest_value, "commitments_digest")
    message = _base_message(_TYPE_COMPLAINT, session_id, tier, set_digest)
    message["sender_id"] = complainant_id
    message["payload"] = {
        "dealer_id": dealer_id,
        "commitments_digest": commitments_digest_value.hex(),
    }
    return encode_message(message)


def encode_reveal(
    session_id, tier, set_digest, commitments_digest_value,
    dealer_id, complainant_id, revealed_value,
):
    """Wire bytes for one dealer reveal broadcast (sender = dealer).

    Low-level codec entry point: an honest endpoint produces its
    reveal through ``DkgParticipantEndpoint.reveal_wire``, which
    refuses to publish a share outside a pending complaint. Any
    32-byte value encodes here -- including an out-of-range or
    Feldman-invalid one -- because judging the reveal (and aborting
    naming the dealer when it is wrong) is the adjudication
    session's job, not the codec's.
    """
    _check_digest_arg(commitments_digest_value, "commitments_digest")
    if not _is_int(revealed_value) or not 0 <= revealed_value < 2**256:
        raise DkgTransportError(
            "revealed share value must be an integer in [0, 2^256)"
        )
    message = _base_message(_TYPE_REVEAL, session_id, tier, set_digest)
    message["sender_id"] = dealer_id
    message["payload"] = {
        "complainant_id": complainant_id,
        "revealed_share": revealed_value.to_bytes(32, "big").hex(),
        "commitments_digest": commitments_digest_value.hex(),
    }
    return encode_message(message)


def verdict_digest(
    session_id, tier, set_digest, commitments_digest_value,
    adjudication_digest,
):
    """Domain-separated SHA-256 binding a verdict to this session.

    ``adjudication_digest`` is the core
    ``dkg.ComplaintSession.verdict_digest`` over the round 1
    commitments and the adjudication transcript (complaints
    filed, reveals, verdicts, cap/abort outcome). Wrapping it
    with the session id, tier, threshold, participant count,
    participant-set digest, and commitments digest means a
    verdict digest from one session -- or judged against a
    different round 1 set -- can never be presented as agreement
    in another. Two participants with the same verdict digest
    judged the same broadcasts against the same commitments in
    the same session; agreement proves that shared transcript
    view, not what any dealer sent privately.
    """
    _base_message(_TYPE_VERDICT, session_id, tier, set_digest)
    _check_digest_arg(commitments_digest_value, "commitments_digest")
    _check_digest_arg(adjudication_digest, "adjudication_digest")
    hasher = hashlib.sha256()
    hasher.update(_VERDICT_TAG)
    hasher.update(b"\x00")
    hasher.update(session_id)
    hasher.update(tier.encode("ascii"))
    hasher.update(b"\x00")
    hasher.update(frost.TIER_THRESHOLDS[tier].to_bytes(4, "big"))
    hasher.update(frost.ORACLE_COUNT.to_bytes(4, "big"))
    hasher.update(set_digest)
    hasher.update(commitments_digest_value)
    hasher.update(adjudication_digest)
    return hasher.digest()


def encode_verdict_digest(
    session_id, tier, set_digest, commitments_digest_value,
    verdict_digest_value, sender_id,
):
    """Wire bytes for one verdict-digest broadcast (sender = owner).

    Low-level codec entry point: an honest endpoint produces its
    digest through ``DkgParticipantEndpoint.verdict_digest_wire``,
    which refuses until every share is in, none is
    Feldman-invalid, and no complaint is pending in its view.
    The payload binds the commitments digest and carries the
    verdict digest; it contains no secret -- the revealed shares
    inside the adjudication transcript were already public
    evidence, and only their hash travels here.
    """
    _check_digest_arg(commitments_digest_value, "commitments_digest")
    _check_digest_arg(verdict_digest_value, "verdict_digest")
    message = _base_message(_TYPE_VERDICT, session_id, tier, set_digest)
    message["sender_id"] = sender_id
    message["payload"] = {
        "commitments_digest": commitments_digest_value.hex(),
        "verdict_digest": verdict_digest_value.hex(),
    }
    return encode_message(message)


# ---------------------------------------------------------------------------
# Round 2 share encryption (prototype custom composition, unaudited).
#
# Ephemeral secp256k1 ECDH to the recipient's transport public key,
# HKDF-SHA256 (RFC 5869, stdlib hmac/hashlib) with the
# participant-set digest as salt and a domain-separated info string
# binding the full session context, then encrypt-then-MAC: the
# 32-byte share value XOR an HMAC-SHA256 keystream block, tagged by
# HMAC-SHA256 over the canonical message header (every field except
# the MAC itself, ciphertext included). Production needs an audited
# transport (Noise/mTLS) and RFC 9591 DKG instead of this.
# ---------------------------------------------------------------------------


def _hkdf_sha256(ikm, salt, info, length=64):
    """HKDF-SHA256 extract+expand (RFC 5869)."""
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


def _share_context(
    session_id, tier, set_digest, sender_id, recipient_id,
    ephemeral_pubkey, recipient_pubkey,
):
    """Domain-separated KDF info binding the whole share context."""
    return b"".join(
        [
            _SHARE_KDF_TAG,
            b"\x00",
            session_id,
            tier.encode("ascii"),
            b"\x00",
            frost.TIER_THRESHOLDS[tier].to_bytes(4, "big"),
            frost.ORACLE_COUNT.to_bytes(4, "big"),
            set_digest,
            sender_id.to_bytes(4, "big"),
            recipient_id.to_bytes(4, "big"),
            ephemeral_pubkey,
            recipient_pubkey,
        ]
    )


def _share_keys(shared_point, session_id, tier, set_digest, sender_id,
                recipient_id, ephemeral_pubkey, recipient_pubkey):
    """(encryption key, MAC key) from an ECDH shared point."""
    if shared_point is None:
        # Point at infinity: an ephemeral/transport key combination
        # that must never produce key material.
        raise MessageRejected(
            "ECDH shared secret is the point at infinity; share refused"
        )
    material = _hkdf_sha256(
        ikm=frost._encode_point(shared_point),
        salt=set_digest,
        info=_share_context(
            session_id, tier, set_digest, sender_id, recipient_id,
            ephemeral_pubkey, recipient_pubkey,
        ),
        length=64,
    )
    return material[:32], material[32:]


def _share_mac(mac_key, message_without_mac):
    return hmac.new(
        mac_key,
        _SHARE_MAC_TAG + b"\x00" + _canonical_bytes(message_without_mac),
        hashlib.sha256,
    ).digest()


def _encrypt_share_value(
    value,
    *,
    session_id,
    tier,
    set_digest,
    sender_id,
    recipient_id,
    recipient_pubkey,
    ephemeral_secret,
):
    """Encrypt one share value to a recipient; return share wire bytes."""
    if not _is_int(value) or not 1 <= value <= _N - 1:
        raise DkgTransportError("share value must be an integer in [1, n-1]")
    _check_secret(ephemeral_secret, "ephemeral secret")
    try:
        recipient_point = frost._decode_point(
            recipient_pubkey, "recipient transport public key"
        )
    except FrostError as exc:
        raise DkgTransportError(str(exc)) from exc
    ephemeral_pubkey = frost._encode_point(
        _bip340._point_mul(ephemeral_secret)
    )
    shared_point = _bip340._point_mul(ephemeral_secret, recipient_point)
    encryption_key, mac_key = _share_keys(
        shared_point, session_id, tier, set_digest, sender_id,
        recipient_id, ephemeral_pubkey, recipient_pubkey,
    )
    keystream = hmac.new(
        encryption_key,
        _SHARE_KEYSTREAM_TAG + b"\x00" + (0).to_bytes(4, "big"),
        hashlib.sha256,
    ).digest()
    plaintext = value.to_bytes(32, "big")
    ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream, strict=True))
    message = _base_message(_TYPE_SHARE, session_id, tier, set_digest)
    message["sender_id"] = sender_id
    message["recipient_id"] = recipient_id
    message["payload"] = {
        "ephemeral_pubkey": ephemeral_pubkey.hex(),
        "ciphertext": ciphertext.hex(),
    }
    mac = _share_mac(mac_key, message)
    return encode_round2_share(
        session_id, tier, set_digest, sender_id, recipient_id,
        ephemeral_pubkey, ciphertext, mac,
    )


def _decrypt_share_message(message, *, transport_secret, recipient_pubkey):
    """Decrypt a decoded share message at its recipient endpoint.

    The caller has already checked the session binding, sender
    authentication, and recipient. Fail closed: an off-curve
    ephemeral key or a MAC mismatch is ``MessageRejected`` (junk or
    tampering; the honest share can still arrive), while a MAC-valid
    share decrypting out of range is attributable sender misbehavior
    and aborts naming the sender. The MAC is verified before any
    decryption (encrypt-then-MAC).
    """
    payload = message["payload"]
    ephemeral_pubkey = bytes.fromhex(payload["ephemeral_pubkey"])
    try:
        ephemeral_point = frost._decode_point(
            ephemeral_pubkey, "ephemeral public key"
        )
    except FrostError as exc:
        raise MessageRejected(str(exc)) from exc
    shared_point = _bip340._point_mul(transport_secret, ephemeral_point)
    encryption_key, mac_key = _share_keys(
        shared_point,
        bytes.fromhex(message["session_id"]),
        message["tier"],
        bytes.fromhex(message["participant_set_digest"]),
        message["sender_id"],
        message["recipient_id"],
        ephemeral_pubkey,
        recipient_pubkey,
    )
    header = {
        key: value for key, value in message.items() if key != "payload"
    }
    header["payload"] = {
        "ephemeral_pubkey": payload["ephemeral_pubkey"],
        "ciphertext": payload["ciphertext"],
    }
    expected_mac = _share_mac(mac_key, header)
    if not hmac.compare_digest(expected_mac, bytes.fromhex(payload["mac"])):
        raise MessageRejected(
            "share MAC verification failed (tampered or misbound share)"
        )
    keystream = hmac.new(
        encryption_key,
        _SHARE_KEYSTREAM_TAG + b"\x00" + (0).to_bytes(4, "big"),
        hashlib.sha256,
    ).digest()
    ciphertext = bytes.fromhex(payload["ciphertext"])
    plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream, strict=True))
    value = int.from_bytes(plaintext, "big")
    if not 1 <= value <= _N - 1:
        raise SessionAborted(
            message["sender_id"],
            "MAC-valid share decrypts to an out-of-range value",
        )
    return value


# ---------------------------------------------------------------------------
# Coordinator.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShareDelivery:
    """Routing instruction returned by ``DkgCoordinator.receive_share``.

    The transport delivers ``wire`` (the share ciphertext message,
    unchanged) to ``recipient_id``. The coordinator itself retains
    only the wire message's SHA-256 hash, never the ciphertext, so
    this return value is the one place the ciphertext passes through
    its hands. ``session_complete`` is True when this delivery was
    the last routed share (or an exact duplicate after completion):
    every share ciphertext has been routed, which is not the same as
    every recipient having accepted its shares.
    """

    recipient_id: int
    wire: bytes
    session_complete: bool


class DkgCoordinator:
    """One tier DKG session over an abstract authenticated transport.

    Created for a fixed ``tier``, ``session_id``, the pinned
    ``transport_pubkeys`` participant set (exactly participants
    1..7), and a ``deadline`` in the units of the injectable
    ``clock`` (default ``time.monotonic``; the session expires when
    ``clock() >= deadline``). Every participant must broadcast round
    1 and then send an encrypted share to every participant
    (including itself), or the session aborts/expires -- there is no
    subset DKG, because dropping a contributor after round 1 would
    change the group key.

    Receive methods take the transport-authenticated sender id plus
    wire bytes. ``receive_round1`` returns the round 1 transcript
    wire bytes once every broadcast is in (each verified on receipt
    with ``dkg.verify_commitment_message``), else ``None``.
    ``receive_share`` returns a ``ShareDelivery`` routing instruction
    for the transport; the coordinator records only the share wire
    hash and cannot decrypt the share. ``receive_complaint`` /
    ``receive_reveal`` adjudicate the complaint round through a
    ``dkg.ComplaintSession`` over the round 1 transcript and return
    True for a newly recorded broadcast, False for an exact
    retransmission; the broadcast itself travels participant to
    participant (the coordinator copy is the session record, never
    the attribution authority). ``receive_verdict_digest`` records
    each participant's verdict-digest copy the same way (True
    newly recorded, False exact retransmission, equivocation
    aborting naming the sender); the coordinator never judges
    agreement -- endpoints compare digests against their own, and
    no verdict is trusted from the coordinator. Rejections raise
    ``MessageRejected`` (or ``WireError``) with the session
    undisturbed; attributable misbehavior raises ``SessionAborted``
    naming the participant and moves the session to ``aborted``.
    """

    def __init__(self, tier, session_id, transport_pubkeys, deadline,
                 clock=time.monotonic):
        self._threshold, self._transport_pubkeys, self._set_digest = (
            _validate_session_params(tier, session_id, transport_pubkeys)
        )
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
        ):
            raise DkgTransportError("deadline must be a finite number")
        if not callable(clock):
            raise DkgTransportError("clock must be callable")
        self._tier = tier
        self._session_id = session_id
        self._deadline = deadline
        self._clock = clock
        self._state = STATE_COLLECTING_ROUND1
        self._round1 = {}  # participant_id -> CommitmentMessage
        self._round1_wire_hashes = {}  # participant_id -> sha256(wire)
        self._share_hashes = {}  # (sender_id, recipient_id) -> sha256(wire)
        self._transcript_wire = None
        self._transcript_digest = None
        self._commitments_digest = None
        self._complaint_session = None
        self._complaint_wires = {}  # (dealer_id, complainant_id) -> wire
        self._reveal_wires = {}  # (dealer_id, complainant_id) -> wire
        self._verdict_wires = {}  # participant_id -> wire
        self._verdict_digests = {}  # participant_id -> digest bytes
        self._culprit_participant_id = None
        self._failure_reason = None
        self._missing_at_expiry = ()

    # -- read-only session view -------------------------------------------

    @property
    def state(self):
        self.check_expiry()
        return self._state

    @property
    def tier(self):
        return self._tier

    @property
    def threshold(self):
        return self._threshold

    @property
    def session_id(self):
        return self._session_id

    @property
    def participant_ids(self):
        return _PARTICIPANT_IDS

    @property
    def participant_set_digest(self):
        return self._set_digest

    @property
    def transcript_wire(self):
        """Round 1 transcript wire bytes, once round 2 opens."""
        return self._transcript_wire

    @property
    def transcript_digest(self):
        return self._transcript_digest

    @property
    def share_hashes(self):
        """Copy of {(sender_id, recipient_id): sha256(share wire)}.

        Hashes only: the coordinator never retains share ciphertext,
        let alone plaintext.
        """
        return dict(self._share_hashes)

    @property
    def commitments_digest(self):
        """Digest complaint/reveal broadcasts bind, once round 2 opens."""
        return self._commitments_digest

    @property
    def pending_complaints(self):
        """(dealer_id, complainant_id) pairs awaiting a dealer reveal."""
        if self._complaint_session is None:
            return ()
        return self._complaint_session.pending_complaints

    @property
    def false_complaints(self):
        """Complaint pairs a valid dealer reveal proved not upheld."""
        if self._complaint_session is None:
            return ()
        return self._complaint_session.false_complaints

    @property
    def complaint_round_closed(self):
        return (
            self._complaint_session is not None
            and self._complaint_session.is_closed
        )

    @property
    def verdict_digests(self):
        """Copy of {participant_id: verdict digest} copies recorded.

        The session record only: agreement is judged by each
        endpoint against its own digest, never trusted from here.
        """
        return dict(self._verdict_digests)

    @property
    def missing_verdict_digests(self):
        """Participants whose verdict-digest copy is not recorded."""
        return tuple(
            participant_id
            for participant_id in _PARTICIPANT_IDS
            if participant_id not in self._verdict_digests
        )

    @property
    def culprit_participant_id(self):
        """Participant named by an identifiable abort, if any."""
        return self._culprit_participant_id

    @property
    def failure_reason(self):
        return self._failure_reason

    @property
    def missing_participants(self):
        """Participants still owed for the current round.

        Round 1: participants whose broadcast has not arrived.
        Round 2: participants who have not yet sent a share to every
        recipient. For an expired session, the participants missing
        at expiry.
        """
        self.check_expiry()
        if self._state == STATE_EXPIRED:
            return self._missing_at_expiry
        if self._state == STATE_COLLECTING_ROUND1:
            return tuple(p for p in _PARTICIPANT_IDS if p not in self._round1)
        if self._state == STATE_COLLECTING_ROUND2:
            return tuple(
                sender_id
                for sender_id in _PARTICIPANT_IDS
                if any(
                    (sender_id, recipient_id) not in self._share_hashes
                    for recipient_id in _PARTICIPANT_IDS
                )
            )
        return ()

    @property
    def missing_share_pairs(self):
        """(sender_id, recipient_id) pairs not yet routed in round 2."""
        self.check_expiry()
        if self._state not in (STATE_COLLECTING_ROUND2, STATE_EXPIRED):
            return ()
        return tuple(
            (sender_id, recipient_id)
            for sender_id in _PARTICIPANT_IDS
            for recipient_id in _PARTICIPANT_IDS
            if (sender_id, recipient_id) not in self._share_hashes
        )

    # -- deadline / abort --------------------------------------------------

    def check_expiry(self):
        """Expire the session if the deadline has passed.

        Returns True if this call expired or aborted the session. An
        expired session names the missing participants (dropout
        handling); a complaint still unanswered at the deadline is
        an absent reveal and aborts naming the dealer instead, even
        after every share was routed. Recovery is a fresh session
        with fresh polynomials.
        """
        if self._state in (STATE_ABORTED, STATE_EXPIRED):
            return False
        if self._clock() < self._deadline:
            return False
        if self._complaint_session is not None and (
            self._complaint_session.pending_complaints
        ):
            dealer_id, complainant_id = (
                self._complaint_session.pending_complaints[0]
            )
            self._state = STATE_ABORTED
            self._culprit_participant_id = dealer_id
            self._failure_reason = (
                f"participant {dealer_id}: no reveal answering the "
                f"complaint from participant {complainant_id} before "
                f"the session deadline; absent reveal proves the "
                f"dealer faulty, complaint upheld"
            )
            return True
        if self._state == STATE_COMPLETE:
            return False
        if self._state == STATE_COLLECTING_ROUND1:
            self._missing_at_expiry = tuple(
                p for p in _PARTICIPANT_IDS if p not in self._round1
            )
            detail = (
                f"deadline passed waiting for round 1 commitments "
                f"from participants {list(self._missing_at_expiry)}"
            )
        else:
            missing_pairs = tuple(
                (sender_id, recipient_id)
                for sender_id in _PARTICIPANT_IDS
                for recipient_id in _PARTICIPANT_IDS
                if (sender_id, recipient_id) not in self._share_hashes
            )
            self._missing_at_expiry = tuple(
                sender_id
                for sender_id in _PARTICIPANT_IDS
                if any(pair[0] == sender_id for pair in missing_pairs)
            )
            detail = (
                f"deadline passed waiting for round 2 shares from "
                f"participants {list(self._missing_at_expiry)} "
                f"(missing sender/recipient pairs {list(missing_pairs)})"
            )
        self._state = STATE_EXPIRED
        self._failure_reason = detail
        return True

    def abort(self, reason="aborted by coordinator operator"):
        """Operator abort; no transcript or completion is issued."""
        self.check_expiry()
        if self._state in _TERMINAL_STATES:
            raise MessageRejected(f"session is already {self._state}")
        self._state = STATE_ABORTED
        self._failure_reason = reason

    def _abort_naming(self, participant_id, detail):
        self._state = STATE_ABORTED
        self._culprit_participant_id = participant_id
        self._failure_reason = f"participant {participant_id}: {detail}"
        raise SessionAborted(participant_id, detail)

    def _abort_unnamed(self, detail):
        # Reveal-cap abort: nobody is proven faulty, adjudication
        # simply cannot continue without leaking (module docstring).
        self._state = STATE_ABORTED
        self._failure_reason = detail
        raise SessionAborted(None, detail)

    # -- receive path ------------------------------------------------------

    def _check_binding(self, message):
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["threshold"] != self._threshold
            or message["participant_count"] != frost.ORACLE_COUNT
            or message["participant_set_digest"] != self._set_digest.hex()
        ):
            raise MessageRejected(
                "message is bound to a different session/tier/threshold/"
                "participant set (replay or cross-session confusion)"
            )

    def _check_sender(self, authenticated_sender_id, message):
        if authenticated_sender_id != message["sender_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_sender_id!r} does not match claimed "
                f"sender_id {message['sender_id']}"
            )
        if message["sender_id"] not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"sender {message['sender_id']} is not in the "
                "participant set"
            )

    def _check_live(self):
        self.check_expiry()
        if self._state == STATE_EXPIRED:
            raise MessageRejected(f"session expired: {self._failure_reason}")
        if self._state == STATE_ABORTED:
            raise MessageRejected(f"session aborted: {self._failure_reason}")

    def receive(self, authenticated_sender_id, wire):
        """Dispatch one wire message by type; see the round methods."""
        message = decode_message(wire)
        if message["type"] == _TYPE_ROUND1:
            return self.receive_round1(authenticated_sender_id, wire)
        if message["type"] == _TYPE_SHARE:
            return self.receive_share(authenticated_sender_id, wire)
        if message["type"] == _TYPE_COMPLAINT:
            return self.receive_complaint(authenticated_sender_id, wire)
        if message["type"] == _TYPE_REVEAL:
            return self.receive_reveal(authenticated_sender_id, wire)
        if message["type"] == _TYPE_VERDICT:
            return self.receive_verdict_digest(
                authenticated_sender_id, wire
            )
        raise MessageRejected(
            f"coordinator does not accept {message['type']} messages"
        )

    def receive_round1(self, authenticated_sender_id, wire):
        """Accept one round 1 commitment broadcast wire message.

        The commitment count, curve points, and proof of knowledge
        are verified on receipt (``dkg.verify_commitment_message``);
        an authenticated participant's invalid broadcast aborts the
        session naming it, as does equivocation. Returns the round 1
        transcript wire bytes when the last broadcast arrives (and
        again for an exact duplicate afterwards), else ``None``.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_ROUND1:
            raise MessageRejected("expected a round1_commitment message")
        self._check_live()
        self._check_binding(message)
        self._check_sender(authenticated_sender_id, message)
        sender_id = message["sender_id"]
        wire_hash = hashlib.sha256(bytes(wire)).digest()
        existing_hash = self._round1_wire_hashes.get(sender_id)
        if existing_hash is not None:
            if hmac.compare_digest(existing_hash, wire_hash):
                # Exact retransmission: idempotent in every state
                # that has seen the broadcast, complete included.
                return self._transcript_wire
            if self._state == STATE_COMPLETE:
                raise MessageRejected(
                    "session already complete; conflicting round 1 "
                    "commitment cannot un-route the shares"
                )
            self._abort_naming(
                sender_id,
                "equivocated: second, different round 1 commitment in "
                "the same session",
            )
        if self._state != STATE_COLLECTING_ROUND1:
            # Every participant already broadcast, so a first
            # broadcast here is impossible for a participant; keep
            # the state machine total anyway.
            raise MessageRejected(
                f"round 1 commitments are closed ({self._state})"
            )
        commitment_message = _commitment_message_from_payload(
            sender_id, message["payload"]
        )
        try:
            dkg.verify_commitment_message(commitment_message, self._threshold)
        except DkgAbortError as exc:
            self._abort_naming(
                sender_id, f"invalid round 1 commitment: {exc}"
            )
        self._round1[sender_id] = commitment_message
        self._round1_wire_hashes[sender_id] = wire_hash
        if len(self._round1) < len(_PARTICIPANT_IDS):
            return None
        ordered = [self._round1[p] for p in _PARTICIPANT_IDS]
        self._transcript_digest = transcript_digest(
            self._session_id, self._tier, self._set_digest, ordered
        )
        self._transcript_wire = encode_round1_transcript(
            self._session_id, self._tier, self._set_digest, ordered
        )
        self._commitments_digest = commitments_digest(
            self._session_id, self._tier, self._set_digest, ordered
        )
        self._complaint_session = dkg.ComplaintSession(
            self._threshold, _PARTICIPANT_IDS, ordered
        )
        self._state = STATE_COLLECTING_ROUND2
        return self._transcript_wire

    def receive_share(self, authenticated_sender_id, wire):
        """Route one round 2 encrypted share wire message.

        The coordinator checks the binding, sender authentication,
        recipient membership, and that the ephemeral key is on-curve,
        records only the wire hash, and returns a ``ShareDelivery``
        for the transport to carry to the recipient. It cannot
        decrypt the share or verify its MAC/Feldman validity -- that
        is the recipient endpoint's job -- so completion here means
        routed, not accepted. A second, different share ciphertext
        from the same authenticated sender to the same recipient is
        equivocation and aborts naming the sender; an exact duplicate
        is idempotent.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_SHARE:
            raise MessageRejected("expected a round2_share message")
        self._check_live()
        self._check_binding(message)
        self._check_sender(authenticated_sender_id, message)
        sender_id = message["sender_id"]
        recipient_id = message["recipient_id"]
        if recipient_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"recipient {recipient_id} is not in the participant set"
            )
        wire_hash = hashlib.sha256(bytes(wire)).digest()
        existing_hash = self._share_hashes.get((sender_id, recipient_id))
        if existing_hash is not None:
            if hmac.compare_digest(existing_hash, wire_hash):
                return ShareDelivery(
                    recipient_id=recipient_id,
                    wire=bytes(wire),
                    session_complete=self._state == STATE_COMPLETE,
                )
            if self._state == STATE_COMPLETE:
                raise MessageRejected(
                    "session already complete; conflicting share "
                    "cannot un-route the routed shares"
                )
            self._abort_naming(
                sender_id,
                f"equivocated: second, different share ciphertext to "
                f"participant {recipient_id} in the same session",
            )
        if self._state != STATE_COLLECTING_ROUND2:
            raise MessageRejected(
                "round 2 shares are only accepted after the round 1 "
                f"transcript (session is {self._state})"
            )
        # Malformed/off-curve ephemeral keys are rejected, not an
        # abort: the sender can still send a correct share, and the
        # coordinator cannot verify more than this without the
        # recipient's transport secret (which it must never hold).
        try:
            frost._decode_point(
                bytes.fromhex(message["payload"]["ephemeral_pubkey"]),
                "ephemeral public key",
            )
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        self._share_hashes[(sender_id, recipient_id)] = wire_hash
        complete = len(self._share_hashes) == len(_PARTICIPANT_IDS) ** 2
        if complete:
            self._state = STATE_COMPLETE
        return ShareDelivery(
            recipient_id=recipient_id,
            wire=bytes(wire),
            session_complete=complete,
        )

    # -- complaint round ----------------------------------------------------

    def _check_complaint_open(self, message):
        """Shared complaint/reveal gates; session undisturbed on refusal."""
        self._check_live()
        self._check_binding(message)
        if self._complaint_session is None:
            raise MessageRejected(
                "complaint round opens with the round 1 transcript; "
                f"session is {self._state}"
            )
        if message["payload"]["commitments_digest"] != (
            self._commitments_digest.hex()
        ):
            raise MessageRejected(
                "broadcast binds a different commitments digest "
                "(judged against a different round 1 transcript)"
            )
        if self._clock() >= self._deadline:
            # _check_live already aborted on a pending complaint;
            # with none pending the round simply closes at the
            # deadline and a late broadcast is refused.
            if not self._complaint_session.is_closed:
                self._complaint_session.close()
            raise MessageRejected(
                "complaint round closed at the session deadline; "
                "late broadcast refused"
            )
        if self._complaint_session.is_closed:
            raise MessageRejected(
                "complaint round already closed; late broadcast refused"
            )

    def receive_complaint(self, authenticated_sender_id, wire):
        """Record and adjudicate one complaint broadcast copy.

        The complainant is the authenticated sender; the payload
        names the dealer. Returns True when newly recorded, False
        for an exact retransmission. Malformed, misbound, self-,
        unknown-dealer, duplicate-pair, and late complaints are
        rejected with the session undisturbed; a complaint that
        would exceed a reveal cap aborts the session fail-closed
        naming nobody (``SessionAborted.participant_id is None``).
        The dealer must answer with ``receive_reveal`` before
        ``close_complaint_round`` or the deadline.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_COMPLAINT:
            raise MessageRejected("expected a complaint message")
        self._check_complaint_open(message)
        self._check_sender(authenticated_sender_id, message)
        complainant_id = message["sender_id"]
        dealer_id = message["payload"]["dealer_id"]
        if dealer_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"dealer {dealer_id} is not in the participant set"
            )
        if dealer_id == complainant_id:
            raise MessageRejected(
                "self-complaint refused: a dealer holds its own "
                "polynomial and cannot claim its own share was bad"
            )
        pair = (dealer_id, complainant_id)
        existing = self._complaint_wires.get(pair)
        if existing is not None:
            if existing == bytes(wire):
                return False
            raise MessageRejected(
                f"duplicate complaint from participant {complainant_id} "
                f"against dealer {dealer_id}; one reveal is never "
                "counted twice"
            )
        try:
            self._complaint_session.complain(
                ComplaintMessage(
                    dealer_id=dealer_id, complainant_id=complainant_id
                )
            )
        except FrostError as exc:
            if self._complaint_session.is_aborted:
                self._abort_unnamed(str(exc))
            raise MessageRejected(str(exc)) from exc
        self._complaint_wires[pair] = bytes(wire)
        return True

    def receive_reveal(self, authenticated_sender_id, wire):
        """Judge one dealer reveal broadcast copy.

        The dealer is the authenticated sender; the payload names
        the complainant and publishes the revealed share. Returns
        True when newly judged, False for an exact retransmission.
        A Feldman-valid reveal records the complaint as not upheld
        (``false_complaints``); an invalid, malformed, equivocating,
        or unsolicited reveal aborts the session naming the dealer.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_REVEAL:
            raise MessageRejected("expected a reveal message")
        self._check_complaint_open(message)
        self._check_sender(authenticated_sender_id, message)
        dealer_id = message["sender_id"]
        complainant_id = message["payload"]["complainant_id"]
        if complainant_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"complainant {complainant_id} is not in the "
                "participant set"
            )
        pair = (dealer_id, complainant_id)
        existing = self._reveal_wires.get(pair)
        if existing is not None and existing == bytes(wire):
            return False
        value = int(message["payload"]["revealed_share"], 16)
        try:
            self._complaint_session.reveal(
                RevealMessage(
                    dealer_id=dealer_id,
                    complainant_id=complainant_id,
                    value=value,
                )
            )
        except DkgAbortError as exc:
            self._abort_naming(exc.participant_id, _abort_detail(exc))
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        self._reveal_wires[pair] = bytes(wire)
        return True

    def close_complaint_round(self):
        """Close the complaint round; absent reveal aborts naming dealer.

        With no pending complaints the round closes cleanly and no
        further complaint or reveal is accepted. A complaint still
        unanswered is an absent reveal: the session aborts naming
        the dealer (``SessionAborted``). Closing twice is a no-op.
        """
        self._check_live()
        if self._complaint_session is None:
            raise MessageRejected(
                "complaint round opens with the round 1 transcript; "
                f"session is {self._state}"
            )
        try:
            self._complaint_session.close()
        except DkgAbortError as exc:
            self._abort_naming(exc.participant_id, _abort_detail(exc))

    def receive_verdict_digest(self, authenticated_sender_id, wire):
        """Record one participant's verdict-digest broadcast copy.

        The sender is the authenticated participant; the payload
        binds the commitments digest and carries its verdict
        digest over the adjudication transcript it judged.
        Returns True when newly recorded, False for an exact
        retransmission. Malformed, misbound, unknown-sender, and
        late (before the transcript, after the deadline) copies
        are rejected with the session undisturbed; a second,
        different digest from the same authenticated participant
        is equivocation and aborts the session naming it. Whether
        the recorded digests agree is not judged here -- each
        endpoint compares them against its own digest before
        finalizing, and no verdict is trusted from the
        coordinator, whose own view selective delivery could
        equally have split.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_VERDICT:
            raise MessageRejected("expected a verdict_digest message")
        self._check_live()
        self._check_binding(message)
        if self._complaint_session is None:
            raise MessageRejected(
                "verdict digests open with the round 1 transcript; "
                f"session is {self._state}"
            )
        if message["payload"]["commitments_digest"] != (
            self._commitments_digest.hex()
        ):
            raise MessageRejected(
                "verdict digest binds a different commitments digest "
                "(judged against a different round 1 transcript)"
            )
        if self._clock() >= self._deadline:
            raise MessageRejected(
                "session deadline passed; late verdict digest refused"
            )
        self._check_sender(authenticated_sender_id, message)
        sender_id = message["sender_id"]
        existing = self._verdict_wires.get(sender_id)
        if existing is not None:
            if existing == bytes(wire):
                return False
            self._abort_naming(
                sender_id,
                "equivocated: second, different verdict digest in "
                "the same session",
            )
        self._verdict_wires[sender_id] = bytes(wire)
        self._verdict_digests[sender_id] = bytes.fromhex(
            message["payload"]["verdict_digest"]
        )
        return True


# ---------------------------------------------------------------------------
# Participant endpoint.
# ---------------------------------------------------------------------------


class DkgParticipantEndpoint:
    """One participant's endpoint for one tier DKG session.

    Wraps one ``dkg.DkgParticipant`` (its polynomial and, after
    finalize, its final share) and its transport secret. The
    endpoint is created knowing the session binding it agreed to --
    tier, session id, and the pinned ``transport_pubkeys``
    participant set -- and its ``transport_secret`` must match the
    public key pinned for ``participant_id`` in that set. The
    transport secret never leaves the endpoint: it appears in no
    wire message, and the endpoint exposes only its public key.

    Flow: ``round1_wire`` publishes the round 1 broadcast;
    ``receive_transcript`` validates the coordinator's transcript
    (binding, digest, exact participant set, every proof of
    knowledge, and its own published commitment present exactly as
    published) before any share is produced, so a forged transcript
    is refused without burning or revealing shares and the honest
    transcript can still be accepted afterwards;
    ``produce_share_wires`` returns the per-recipient encrypted
    round 2 wire bytes (cached, so retransmission is byte-identical);
    ``receive_share`` decrypts and stores shares addressed to this
    participant; the complaint round (``complaint_wire`` /
    ``reveal_wire`` production, ``receive_complaint`` /
    ``receive_reveal`` adjudication through this endpoint's own
    ``dkg.ComplaintSession`` over the accepted transcript) resolves
    a bad or missing share from public evidence before
    finalization; ``verdict_digest_wire`` then broadcasts this
    endpoint's digest of the adjudication transcript it judged
    and ``receive_verdict_digest`` records every peer's, so
    ``finalize`` proceeds only on all-participant agreement;
    ``finalize`` runs the ``dkg`` finalize path
    (Feldman verification of every share against the transcript)
    and returns ``(Share, GroupPublic)``. One endpoint is one
    session: after finalize or abort it is burned, and recovery is
    a fresh endpoint with fresh polynomial and ephemeral keys.

    ``seed``/``coefficients`` inject deterministic DKG material for
    tests only, mirroring ``dkg.DkgParticipant``; anyone holding
    them can recompute this participant's contribution.
    """

    def __init__(
        self,
        participant_id,
        tier,
        session_id,
        transport_pubkeys,
        transport_secret,
        *,
        seed=None,
        coefficients=None,
    ):
        self._threshold, self._transport_pubkeys, self._set_digest = (
            _validate_session_params(tier, session_id, transport_pubkeys)
        )
        if participant_id not in _PARTICIPANT_IDS:
            raise DkgTransportError(
                f"participant id {participant_id!r} not in the "
                "participant set"
            )
        _check_secret(transport_secret, "transport secret")
        own_pubkey = transport_pubkey_from_secret(transport_secret)
        if not hmac.compare_digest(
            own_pubkey, self._transport_pubkeys[participant_id]
        ):
            raise DkgTransportError(
                "transport secret does not match the transport public "
                f"key pinned for participant {participant_id}"
            )
        self._participant_id = participant_id
        self._tier = tier
        self._session_id = session_id
        self._transport_secret = transport_secret
        self._participant = dkg.DkgParticipant(
            participant_id,
            self._threshold,
            _PARTICIPANT_IDS,
            seed=seed,
            coefficients=coefficients,
        )
        self._published_commitment = None
        self._round1_wire = None
        self._transcript_wire = None
        self._commitment_messages = None  # tuple, participant-id sorted
        self._share_wires = None  # dict recipient_id -> wire bytes
        self._received_shares = {}  # sender_id -> ShareMessage
        self._received_share_hashes = {}  # sender_id -> sha256(wire)
        self._commitments_digest = None
        self._complaint_session = None
        self._complaint_wires = {}  # (dealer_id, complainant_id) -> wire
        self._reveal_wires = {}  # (dealer_id, complainant_id) -> wire
        self._revealed_senders = set()  # dealers whose reveal filled my slot
        self._own_verdict_digest = None
        self._verdict_digest_wire = None
        self._verdict_wires = {}  # participant_id -> wire
        self._verdict_digests = {}  # participant_id -> digest bytes
        self._finalized = False
        self._aborted_reason = None
        self._culprit_participant_id = None

    # -- read-only endpoint view ------------------------------------------

    @property
    def participant_id(self):
        return self._participant_id

    @property
    def tier(self):
        return self._tier

    @property
    def threshold(self):
        return self._threshold

    @property
    def session_id(self):
        return self._session_id

    @property
    def participant_set_digest(self):
        return self._set_digest

    @property
    def transport_pubkey(self):
        """This endpoint's pinned transport public key (never the secret)."""
        return self._transport_pubkeys[self._participant_id]

    @property
    def has_published_round1(self):
        return self._round1_wire is not None

    @property
    def has_accepted_transcript(self):
        return self._transcript_wire is not None

    @property
    def has_produced_shares(self):
        return self._share_wires is not None

    @property
    def is_finalized(self):
        return self._finalized

    @property
    def is_aborted(self):
        return self._aborted_reason is not None

    @property
    def culprit_participant_id(self):
        return self._culprit_participant_id

    @property
    def failure_reason(self):
        return self._aborted_reason

    @property
    def missing_share_senders(self):
        """Senders whose share to this participant has not arrived."""
        return tuple(
            sender_id
            for sender_id in _PARTICIPANT_IDS
            if sender_id not in self._received_shares
        )

    @property
    def invalid_share_senders(self):
        """Senders whose received share fails Feldman verification.

        Empty before the transcript is accepted. These are the
        dealers an honest endpoint files a complaint against (a
        missing share after round 2 is the other complaint ground);
        the complaint itself proves nothing -- the dealer's reveal
        is the evidence.
        """
        if self._commitment_messages is None:
            return ()
        invalid = []
        for sender_id in _PARTICIPANT_IDS:
            received = self._received_shares.get(sender_id)
            if received is None:
                continue
            commitments = self._commitment_messages[
                sender_id - 1
            ].commitments
            if not frost.verify_share(
                frost.Share(
                    signer_id=self._participant_id, value=received.value
                ),
                commitments,
            ):
                invalid.append(sender_id)
        return tuple(invalid)

    @property
    def commitments_digest(self):
        """Digest complaint/reveal broadcasts bind, once accepted."""
        return self._commitments_digest

    @property
    def pending_complaints(self):
        """(dealer_id, complainant_id) pairs awaiting a dealer reveal."""
        if self._complaint_session is None:
            return ()
        return self._complaint_session.pending_complaints

    @property
    def false_complaints(self):
        """Complaint pairs a valid dealer reveal proved not upheld."""
        if self._complaint_session is None:
            return ()
        return self._complaint_session.false_complaints

    @property
    def complaint_round_closed(self):
        return (
            self._complaint_session is not None
            and self._complaint_session.is_closed
        )

    @property
    def verdict_digest(self):
        """This endpoint's own verdict digest, once produced."""
        return self._own_verdict_digest

    @property
    def received_verdict_digests(self):
        """Copy of {participant_id: verdict digest} from peers."""
        return dict(self._verdict_digests)

    @property
    def missing_verdict_digest_senders(self):
        """Peers whose verdict digest has not arrived yet."""
        return tuple(
            participant_id
            for participant_id in _PARTICIPANT_IDS
            if participant_id != self._participant_id
            and participant_id not in self._verdict_digests
        )

    # -- internal guards ----------------------------------------------------

    def _check_not_aborted(self):
        if self._aborted_reason is not None:
            raise MessageRejected(
                f"endpoint aborted: {self._aborted_reason}; start a "
                "fresh DKG session with fresh polynomials"
            )

    def _abort_naming(self, participant_id, detail):
        self._aborted_reason = f"participant {participant_id}: {detail}"
        self._culprit_participant_id = participant_id
        raise SessionAborted(participant_id, detail)

    def _abort_unnamed(self, detail):
        # Reveal-cap abort: nobody is proven faulty (module docstring).
        self._aborted_reason = detail
        raise SessionAborted(None, detail)

    def _check_binding(self, message):
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["threshold"] != self._threshold
            or message["participant_count"] != frost.ORACLE_COUNT
            or message["participant_set_digest"] != self._set_digest.hex()
        ):
            raise MessageRejected(
                "message is bound to a different session/tier/threshold/"
                "participant set (replay or cross-session confusion)"
            )

    # -- round 1 --------------------------------------------------------------

    def round1_wire(self):
        """Round 1 commitment broadcast wire bytes (idempotent)."""
        if self._round1_wire is None:
            self._check_not_aborted()
            if self._finalized:
                raise MessageRejected(
                    "endpoint already finalized; start a fresh DKG session"
                )
            self._published_commitment = (
                self._participant.commitment_message()
            )
            self._round1_wire = encode_round1_commitment(
                self._session_id,
                self._tier,
                self._set_digest,
                self._published_commitment,
            )
        return self._round1_wire

    def receive_transcript(self, wire):
        """Validate and accept the round 1 transcript wire bytes.

        Returns True if newly accepted, False for an exact
        retransmission. Any refusal raises ``MessageRejected`` (or
        ``WireError``) with the endpoint undisturbed -- no share has
        been produced or revealed, and the honest transcript can
        still be accepted afterwards. In particular the transcript
        must carry this participant's own published commitment
        exactly as published, so a coordinator cannot substitute a
        different contribution for this participant.
        """
        if self._transcript_wire is not None:
            if bytes(wire) == self._transcript_wire:
                return False
            raise MessageRejected(
                "a different round 1 transcript was already accepted "
                "for this session; refusing a second transcript"
            )
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; start a fresh DKG session"
            )
        message = decode_message(wire)
        if message["type"] != _TYPE_TRANSCRIPT:
            raise MessageRejected("expected a round1_transcript message")
        self._check_binding(message)
        if self._published_commitment is None:
            raise MessageRejected(
                "publish round1_wire() before accepting a transcript, "
                "so the transcript can be checked against the "
                "commitment actually published"
            )
        entries = message["payload"]["entries"]
        if tuple(e["participant_id"] for e in entries) != _PARTICIPANT_IDS:
            raise MessageRejected(
                "transcript does not carry exactly the participant "
                f"set {list(_PARTICIPANT_IDS)}"
            )
        commitment_messages = tuple(
            _commitment_message_from_payload(entry["participant_id"], entry)
            for entry in entries
        )
        digest = transcript_digest(
            self._session_id, self._tier, self._set_digest,
            commitment_messages,
        )
        if digest.hex() != message["payload"]["transcript_digest"]:
            raise MessageRejected(
                "transcript digest does not match the transcript entries"
            )
        own = commitment_messages[self._participant_id - 1]
        if own != self._published_commitment:
            raise MessageRejected(
                "transcript does not carry this participant's own "
                "published commitment; refusing a substituted "
                "contribution"
            )
        for commitment_message in commitment_messages:
            try:
                dkg.verify_commitment_message(
                    commitment_message, self._threshold
                )
            except DkgAbortError as exc:
                raise MessageRejected(
                    f"transcript entry fails verification: {exc}"
                ) from exc
        self._commitment_messages = commitment_messages
        self._transcript_wire = bytes(wire)
        self._commitments_digest = commitments_digest(
            self._session_id, self._tier, self._set_digest,
            commitment_messages,
        )
        self._complaint_session = dkg.ComplaintSession(
            self._threshold, _PARTICIPANT_IDS, commitment_messages
        )
        return True

    # -- round 2 --------------------------------------------------------------

    def produce_share_wires(self, ephemeral_secrets=None):
        """Encrypted round 2 share wire bytes per recipient.

        Requires an accepted transcript. Returns a dict
        ``{recipient_id: wire}`` covering every participant
        including this one; each share value is encrypted to that
        recipient's pinned transport public key and never appears in
        plaintext. The result is cached: retransmission returns the
        identical bytes (a re-encryption under a fresh ephemeral key
        would look like equivocation to the coordinator/recipient).

        ``ephemeral_secrets`` optionally injects a dict of
        recipient_id to ephemeral secret scalar for deterministic
        tests; by default each ephemeral secret is fresh from
        ``secrets``. Ephemeral secrets are single-use: reusing one
        across shares or sessions would link and weaken them.
        """
        if self._share_wires is not None:
            if self._aborted_reason is not None:
                raise MessageRejected(
                    f"endpoint aborted: {self._aborted_reason}; shares "
                    "from an aborted session must not be sent"
                )
            return dict(self._share_wires)
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; start a fresh DKG session"
            )
        if self._transcript_wire is None:
            raise MessageRejected(
                "accept the round 1 transcript before producing shares, "
                "so shares are only revealed for the agreed transcript"
            )
        if ephemeral_secrets is not None:
            if not isinstance(ephemeral_secrets, dict) or set(
                ephemeral_secrets
            ) != set(_PARTICIPANT_IDS):
                raise DkgTransportError(
                    "ephemeral_secrets must map exactly the participant "
                    "set to ephemeral secret scalars"
                )
            for recipient_id in _PARTICIPANT_IDS:
                _check_secret(
                    ephemeral_secrets[recipient_id],
                    f"ephemeral secret for participant {recipient_id}",
                )
            if len(set(ephemeral_secrets.values())) != len(ephemeral_secrets):
                raise DkgTransportError(
                    "ephemeral secrets must be distinct per recipient"
                )
        share_wires = {}
        for recipient_id in _PARTICIPANT_IDS:
            share_message = self._participant.share_message_for(recipient_id)
            ephemeral_secret = (
                ephemeral_secrets[recipient_id]
                if ephemeral_secrets is not None
                else secrets.randbelow(_N - 1) + 1
            )
            share_wires[recipient_id] = _encrypt_share_value(
                share_message.value,
                session_id=self._session_id,
                tier=self._tier,
                set_digest=self._set_digest,
                sender_id=self._participant_id,
                recipient_id=recipient_id,
                recipient_pubkey=self._transport_pubkeys[recipient_id],
                ephemeral_secret=ephemeral_secret,
            )
        self._share_wires = share_wires
        return dict(share_wires)

    def receive_share(self, authenticated_sender_id, wire):
        """Decrypt and store one round 2 share addressed to this endpoint.

        Returns True if newly accepted, False for an exact
        retransmission. Misbound, misaddressed, unauthenticated, or
        MAC-invalid shares are rejected with the endpoint undisturbed
        (the honest share can still arrive); a second, different
        MAC-valid share from the same authenticated sender is
        equivocation and aborts the endpoint naming the sender.
        Feldman validity is checked at ``finalize`` through the
        ``dkg`` path, against the accepted transcript (and early,
        for complaint filing, through ``invalid_share_senders``).
        A share arriving after the dealer's public reveal filled
        this slot is idempotent when its value matches the reveal
        and equivocation naming the dealer when it does not: the
        revealed share is the one finalization rechecks.
        """
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; start a fresh DKG session"
            )
        message = decode_message(wire)
        if message["type"] != _TYPE_SHARE:
            raise MessageRejected("expected a round2_share message")
        self._check_binding(message)
        if authenticated_sender_id != message["sender_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_sender_id!r} does not match claimed "
                f"sender_id {message['sender_id']}"
            )
        sender_id = message["sender_id"]
        if sender_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"sender {sender_id} is not in the participant set"
            )
        if message["recipient_id"] != self._participant_id:
            raise MessageRejected(
                f"share is addressed to participant "
                f"{message['recipient_id']}, not participant "
                f"{self._participant_id}"
            )
        if self._transcript_wire is None:
            raise MessageRejected(
                "accept the round 1 transcript before receiving shares"
            )
        wire_hash = hashlib.sha256(bytes(wire)).digest()
        existing_hash = self._received_share_hashes.get(sender_id)
        if existing_hash is not None and hmac.compare_digest(
            existing_hash, wire_hash
        ):
            return False
        try:
            value = _decrypt_share_message(
                message,
                transport_secret=self._transport_secret,
                recipient_pubkey=self.transport_pubkey,
            )
        except SessionAborted as exc:
            self._abort_naming(exc.participant_id, exc.detail)
        if sender_id in self._revealed_senders:
            if value == self._received_shares[sender_id].value:
                return False
            self._abort_naming(
                sender_id,
                "equivocated: private share to participant "
                f"{self._participant_id} differs from the share the "
                "dealer publicly revealed in the complaint round",
            )
        if existing_hash is not None:
            self._abort_naming(
                sender_id,
                "equivocated: second, different MAC-valid share to "
                f"participant {self._participant_id} in the same session",
            )
        self._received_shares[sender_id] = ShareMessage(
            sender_id=sender_id,
            recipient_id=self._participant_id,
            value=value,
        )
        self._received_share_hashes[sender_id] = wire_hash
        return True

    # -- complaint round ------------------------------------------------------

    def _check_complaint_open(self, message):
        """Shared complaint/reveal gates; endpoint undisturbed on refusal."""
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; complaint round is closed "
                "and a late broadcast cannot be adjudicated"
            )
        self._check_binding(message)
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before the complaint round"
            )
        if message["payload"]["commitments_digest"] != (
            self._commitments_digest.hex()
        ):
            raise MessageRejected(
                "broadcast binds a different commitments digest "
                "(judged against a different round 1 transcript)"
            )
        if self._complaint_session.is_closed:
            raise MessageRejected(
                "complaint round already closed; late broadcast refused"
            )

    def complaint_wire(self, dealer_id):
        """Complaint broadcast wire bytes against ``dealer_id`` (cached).

        Files the complaint in this endpoint's own adjudication
        session first, then returns the wire bytes for the caller
        to broadcast to every participant and the coordinator.
        Filing is the caller's decision -- an honest endpoint files
        for a dealer in ``invalid_share_senders`` or, after round 2,
        ``missing_share_senders`` -- and the claim alone proves
        nothing: the dealer's reveal is the evidence. A complaint
        that would exceed a reveal cap aborts this endpoint
        fail-closed naming nobody, and no wire is produced.
        Retransmission returns the identical bytes.
        """
        pair = (dealer_id, self._participant_id)
        existing = self._complaint_wires.get(pair)
        if existing is not None:
            return existing
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; complaint round is closed"
            )
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before filing a complaint"
            )
        if self._complaint_session.is_closed:
            raise MessageRejected(
                "complaint round already closed; late complaint refused"
            )
        if dealer_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"dealer {dealer_id!r} is not in the participant set"
            )
        if dealer_id == self._participant_id:
            raise MessageRejected(
                "self-complaint refused: a dealer holds its own "
                "polynomial and cannot claim its own share was bad"
            )
        try:
            self._complaint_session.complain(
                ComplaintMessage(
                    dealer_id=dealer_id,
                    complainant_id=self._participant_id,
                )
            )
        except FrostError as exc:
            if self._complaint_session.is_aborted:
                self._abort_unnamed(str(exc))
            raise MessageRejected(str(exc)) from exc
        wire = encode_complaint(
            self._session_id, self._tier, self._set_digest,
            self._commitments_digest, dealer_id, self._participant_id,
        )
        self._complaint_wires[pair] = wire
        return wire

    def reveal_wire(self, complainant_id):
        """Reveal broadcast wire bytes answering a pending complaint.

        Only for a complaint this endpoint has actually received
        naming it as dealer: a share is never published outside
        adjudication, so an unsolicited reveal is refused before
        any value is produced. The reveal is judged in this
        endpoint's own session first (an honest dealer's reveal is
        Feldman-valid by construction and records the complaint as
        not upheld locally), then returned for broadcast to every
        participant and the coordinator. Cached; retransmission is
        byte-identical. Refused after finalization, when the
        polynomial is burned and no reveal is possible.
        """
        pair = (self._participant_id, complainant_id)
        existing = self._reveal_wires.get(pair)
        if existing is not None:
            return existing
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; its polynomial is burned "
                "and no reveal is possible -- start a fresh DKG session"
            )
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before revealing"
            )
        if pair not in self._complaint_session.pending_complaints:
            raise MessageRejected(
                f"no pending complaint from participant "
                f"{complainant_id!r} against this dealer; a share is "
                "never published outside adjudication"
            )
        try:
            reveal = self._participant.reveal_message_for(complainant_id)
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        self._complaint_session.reveal(reveal)
        wire = encode_reveal(
            self._session_id, self._tier, self._set_digest,
            self._commitments_digest, self._participant_id,
            complainant_id, reveal.value,
        )
        self._reveal_wires[pair] = wire
        return wire

    def receive_complaint(self, authenticated_sender_id, wire):
        """Adjudicate one complaint broadcast from its complainant.

        Returns True when newly recorded, False for an exact
        retransmission (including the echo of this endpoint's own
        complaint). Malformed, misbound, self-, unknown-dealer,
        duplicate-pair, and late complaints are rejected with the
        endpoint undisturbed; a complaint exceeding a reveal cap
        aborts the endpoint fail-closed naming nobody. When the
        complaint names this participant as dealer, answer it with
        ``reveal_wire``.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_COMPLAINT:
            raise MessageRejected("expected a complaint message")
        self._check_complaint_open(message)
        if authenticated_sender_id != message["sender_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_sender_id!r} does not match claimed "
                f"sender_id {message['sender_id']}"
            )
        complainant_id = message["sender_id"]
        if complainant_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"complainant {complainant_id} is not in the "
                "participant set"
            )
        dealer_id = message["payload"]["dealer_id"]
        if dealer_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"dealer {dealer_id} is not in the participant set"
            )
        if dealer_id == complainant_id:
            raise MessageRejected(
                "self-complaint refused: a dealer holds its own "
                "polynomial and cannot claim its own share was bad"
            )
        pair = (dealer_id, complainant_id)
        existing = self._complaint_wires.get(pair)
        if existing is not None:
            if existing == bytes(wire):
                return False
            raise MessageRejected(
                f"duplicate complaint from participant {complainant_id} "
                f"against dealer {dealer_id}; one reveal is never "
                "counted twice"
            )
        try:
            self._complaint_session.complain(
                ComplaintMessage(
                    dealer_id=dealer_id, complainant_id=complainant_id
                )
            )
        except FrostError as exc:
            if self._complaint_session.is_aborted:
                self._abort_unnamed(str(exc))
            raise MessageRejected(str(exc)) from exc
        self._complaint_wires[pair] = bytes(wire)
        return True

    def receive_reveal(self, authenticated_sender_id, wire):
        """Judge one dealer reveal broadcast against the transcript.

        Returns True when newly judged, False for an exact
        retransmission (including the echo of this endpoint's own
        reveal). A Feldman-valid reveal records the complaint as
        not upheld (``false_complaints``); when this endpoint is
        the complainant, the revealed share replaces whatever it
        privately received from that dealer, so ``finalize``
        rechecks the revealed value. An invalid, malformed,
        equivocating, or unsolicited reveal aborts the endpoint
        naming the dealer.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_REVEAL:
            raise MessageRejected("expected a reveal message")
        self._check_complaint_open(message)
        if authenticated_sender_id != message["sender_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_sender_id!r} does not match claimed "
                f"sender_id {message['sender_id']}"
            )
        dealer_id = message["sender_id"]
        if dealer_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"dealer {dealer_id} is not in the participant set"
            )
        complainant_id = message["payload"]["complainant_id"]
        if complainant_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"complainant {complainant_id} is not in the "
                "participant set"
            )
        pair = (dealer_id, complainant_id)
        existing = self._reveal_wires.get(pair)
        if existing is not None and existing == bytes(wire):
            return False
        value = int(message["payload"]["revealed_share"], 16)
        try:
            revealed = self._complaint_session.reveal(
                RevealMessage(
                    dealer_id=dealer_id,
                    complainant_id=complainant_id,
                    value=value,
                )
            )
        except DkgAbortError as exc:
            self._abort_naming(exc.participant_id, _abort_detail(exc))
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        self._reveal_wires[pair] = bytes(wire)
        if complainant_id == self._participant_id:
            self._received_shares[dealer_id] = revealed
            self._revealed_senders.add(dealer_id)
        return True

    def close_complaint_round(self):
        """Close the complaint round; absent reveal aborts naming dealer.

        With no pending complaints the round closes cleanly and no
        further complaint or reveal is accepted. A complaint still
        unanswered is an absent reveal: the endpoint aborts naming
        the dealer (``SessionAborted``). Closing twice is a no-op.
        """
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; complaint round is closed"
            )
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before closing the "
                "complaint round"
            )
        try:
            self._complaint_session.close()
        except DkgAbortError as exc:
            self._abort_naming(exc.participant_id, _abort_detail(exc))

    # -- verdict-digest agreement ---------------------------------------------

    def verdict_digest_wire(self):
        """Verdict-digest broadcast wire bytes for this endpoint (cached).

        Produced only when this endpoint is ready to finalize but
        for agreement: transcript accepted, one share per sender
        (a valid dealer reveal filling its slot), no received
        share Feldman-invalid -- a bad share is complained about
        first, never digested over -- and no complaint pending in
        this endpoint's view. Producing the digest closes this
        endpoint's complaint round, so its adjudication transcript
        is frozen exactly as digested; a complaint or reveal
        arriving afterwards is late and refused, and if peers saw
        it their digests disagree and nobody finalizes.
        Retransmission returns the identical bytes.
        """
        if self._verdict_digest_wire is not None:
            return self._verdict_digest_wire
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; start a fresh DKG session"
            )
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before producing a "
                "verdict digest"
            )
        pending = self._complaint_session.pending_complaints
        if pending:
            raise MessageRejected(
                f"complaints still awaiting a dealer reveal: "
                f"{list(pending)}; a verdict digest is produced only "
                "over a resolved adjudication transcript"
            )
        missing = self.missing_share_senders
        if missing:
            raise MessageRejected(
                f"missing shares from participants {list(missing)}; "
                "a verdict digest over a partial round could agree "
                "with a subgroup the missing share would split"
            )
        invalid = self.invalid_share_senders
        if invalid:
            raise MessageRejected(
                f"Feldman-invalid shares from participants "
                f"{list(invalid)}; complain against the dealer "
                "before producing a verdict digest"
            )
        self._complaint_session.close()
        self._own_verdict_digest = verdict_digest(
            self._session_id, self._tier, self._set_digest,
            self._commitments_digest,
            self._complaint_session.verdict_digest(),
        )
        self._verdict_digest_wire = encode_verdict_digest(
            self._session_id, self._tier, self._set_digest,
            self._commitments_digest, self._own_verdict_digest,
            self._participant_id,
        )
        return self._verdict_digest_wire

    def receive_verdict_digest(self, authenticated_sender_id, wire):
        """Record one peer's verdict-digest broadcast.

        Returns True when newly recorded, False for an exact
        retransmission. Malformed, misbound, unknown-sender,
        self-, and late (before the transcript, after
        finalization) digests are rejected with the endpoint
        undisturbed; a second, different digest from the same
        authenticated participant is equivocation and aborts the
        endpoint naming it. A digest that merely disagrees with
        this endpoint's own is stored, not judged here: the
        disagreement may still resolve while this endpoint's own
        transcript is open, and ``finalize`` aborts fail-closed
        on it once both views are frozen.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_VERDICT:
            raise MessageRejected("expected a verdict_digest message")
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; late verdict digest "
                "refused"
            )
        self._check_binding(message)
        if self._complaint_session is None:
            raise MessageRejected(
                "accept the round 1 transcript before verdict digests"
            )
        if message["payload"]["commitments_digest"] != (
            self._commitments_digest.hex()
        ):
            raise MessageRejected(
                "verdict digest binds a different commitments digest "
                "(judged against a different round 1 transcript)"
            )
        if authenticated_sender_id != message["sender_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_sender_id!r} does not match claimed "
                f"sender_id {message['sender_id']}"
            )
        sender_id = message["sender_id"]
        if sender_id not in _PARTICIPANT_IDS:
            raise MessageRejected(
                f"sender {sender_id} is not in the participant set"
            )
        if sender_id == self._participant_id:
            raise MessageRejected(
                "self verdict digest refused: this endpoint's own "
                "digest is produced locally, never received"
            )
        existing = self._verdict_wires.get(sender_id)
        if existing is not None:
            if existing == bytes(wire):
                return False
            self._abort_naming(
                sender_id,
                "equivocated: second, different verdict digest in "
                "the same session",
            )
        self._verdict_wires[sender_id] = bytes(wire)
        self._verdict_digests[sender_id] = bytes.fromhex(
            message["payload"]["verdict_digest"]
        )
        return True

    # -- finalize ---------------------------------------------------------------

    def finalize(self):
        """Verify the full transcript and derive (own Share, GroupPublic).

        Requires the accepted transcript, no pending complaint, one
        received share per sender (a valid dealer reveal fills its
        slot), and all-participant verdict-digest agreement: this
        endpoint's own digest produced (``verdict_digest_wire``,
        which closes its complaint round) and an equal digest
        received from every other participant. Pending complaints,
        missing shares, an unproduced own digest, and missing peer
        digests are named in a ``MessageRejected`` without burning
        the endpoint, so the reveal, share, or digest can still
        arrive -- a participant withholding its digest blocks
        finalization, which is the griefing bound. A received
        digest that differs from this endpoint's own aborts the
        endpoint fail-closed naming nobody (the disagreeing
        participants are listed, not blamed: selective broadcast
        delivery can split honest views, and the two frozen
        transcripts can never agree, so recovery is a fresh DKG
        with fresh polynomials). Otherwise the ``dkg`` finalize
        path Feldman-verifies every share against the transcript
        -- revealed shares included, rechecked like any other --
        and derives the public parameters: an invalid contribution
        aborts naming its sender (``dkg.DkgAbortError``) and burns
        the endpoint.
        """
        self._check_not_aborted()
        if self._finalized:
            raise MessageRejected(
                "endpoint already finalized; start a fresh DKG session"
            )
        if self._transcript_wire is None:
            raise MessageRejected(
                "accept the round 1 transcript before finalizing"
            )
        pending = self._complaint_session.pending_complaints
        if pending:
            raise MessageRejected(
                f"complaints still awaiting a dealer reveal: "
                f"{list(pending)}; finalize after the reveal or "
                "close_complaint_round() to abort on an absent reveal"
            )
        missing = self.missing_share_senders
        if missing:
            raise MessageRejected(
                f"missing shares from participants {list(missing)}"
            )
        if self._own_verdict_digest is None:
            raise MessageRejected(
                "produce and broadcast verdict_digest_wire() before "
                "finalizing; finalization requires all-participant "
                "verdict-digest agreement"
            )
        disagreeing = [
            participant_id
            for participant_id, digest in self._verdict_digests.items()
            if not hmac.compare_digest(digest, self._own_verdict_digest)
        ]
        if disagreeing:
            self._abort_unnamed(
                f"verdict digest disagrees with participants "
                f"{sorted(disagreeing)} (selective complaint/reveal "
                "delivery or divergent adjudication transcripts); "
                "finalization aborted fail-closed, restart with "
                "fresh polynomials"
            )
        missing_digests = self.missing_verdict_digest_senders
        if missing_digests:
            raise MessageRejected(
                f"missing verdict digests from participants "
                f"{list(missing_digests)}; finalization requires "
                "agreement from every participant"
            )
        self._complaint_session.close()
        self._finalized = True
        share_messages = tuple(
            self._received_shares[sender_id]
            for sender_id in _PARTICIPANT_IDS
        )
        return self._participant.finalize(
            self._commitment_messages, share_messages
        )

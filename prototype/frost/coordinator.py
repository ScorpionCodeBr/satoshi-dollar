"""Transport-agnostic FROST signing-session coordinator (Phase 2).

``frost.py`` proves the threshold signing math in one process. This
module adds the session layer a deployment needs between machines,
without choosing a network protocol: a strict canonical wire format
for the four messages of a signing session (commitment, round-2
request, partial, result), a ``SigningCoordinator`` state machine
that collects commitments and partials for one fixed selected signer
set, and a ``SigningParticipant`` endpoint wrapping one
``frost.Signer``. Everything crosses the boundary as wire bytes, so
an authenticated transport (mTLS, Noise, a message bus -- not
implemented here) can carry the bytes unchanged.

AUTHENTICATION IS THE TRANSPORT'S JOB. Every coordinator receive
call takes ``authenticated_signer_id`` as an explicit parameter: the
identity the transport established for the sender (for example the
signer id bound to a client certificate). The coordinator checks
that this identity is consistent with the signer id claimed inside
the wire message; it cannot check the identity itself. A deployment
that passes an unauthenticated, sender-claimed id here gets no
equivocation attribution at all.

Abort versus reject policy (deliberate; see also the tests):

- REJECTED, session undisturbed: malformed wire bytes, a message
  bound to another session/tier/group key/message hash (replay or
  cross-session confusion), an authenticated sender that does not
  match the claimed signer id, a signer outside the selected set, a
  partial before round 2 opens, and a malformed/off-curve commitment
  point. Unauthenticated or misbound junk must never be able to
  abort (denial-of-service) an honest session, and none of these
  prove misbehavior by a selected signer *in this session*.
- ABORTED, naming the signer (identifiable abort): an authenticated
  selected signer equivocating inside this session -- a second,
  different commitment or partial after a first accepted one -- or
  submitting a partial that fails ``frost.verify_partial`` (including
  an out-of-range scalar). These are attributable misbehavior, and
  continuing could only produce a signature some participants never
  agreed to, or none at all.
- Exact duplicates of an accepted commitment or partial are
  idempotent (transport retransmission), including after completion,
  where they return the already-released round-2 request or result.
  A conflicting duplicate after completion is rejected without
  changing the completed state: the aggregate is already released
  and cannot be un-released.

The coordinator is a single point for liveness, not for safety: it
holds only public data (group parameters, commitments) and partial
signatures -- never shares or nonce secrets -- so it cannot forge a
signature, but it can stall, censor, or selectively drop a session.
Participants therefore verify the round-2 request themselves (exact
session binding, the commitment-list digest, and that the list
carries their own published commitment) before signing, and a
refused round-2 request does not burn the participant's nonce pair.
Dropout is handled by a deadline: past it the session expires naming
the missing signers, and a fresh session with a different selected
set (and fresh nonce pairs for everyone -- a published commitment
from an aborted or expired session must be discarded, never reused)
is the recovery path. There is no in-session subset fallback: the
binding factors commit to the exact commitment list, so the
selected set is fixed when the session is created.

Honest limits: this is session coordination over an abstract
authenticated transport, not a network protocol. There is no
transport or signer authentication in this module (the DKG
session layer, including its complaint round, is the separate
``dkg_transport.py``), no persistence of coordinator or
participant state across restarts, and no complaint round beyond
the identifiable aborts above. Custom prototype crypto, not audited, not
for production. Signet/test design only -- no mainnet keys, no real
funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import time

import frost
from frost import FrostError, GroupPublic, NonceCommitment, PartialSignature

__all__ = [
    "CoordinatorError",
    "WireError",
    "MessageRejected",
    "SessionAborted",
    "SigningCoordinator",
    "SigningParticipant",
    "encode_message",
    "decode_message",
    "encode_commitment",
    "encode_partial",
    "encode_round2_request",
    "encode_result",
    "commitment_list_digest",
    "new_session_id",
    "WIRE_VERSION",
    "MAX_WIRE_SIGNERS",
    "STATE_COLLECTING_COMMITMENTS",
    "STATE_COLLECTING_PARTIALS",
    "STATE_COMPLETE",
    "STATE_ABORTED",
    "STATE_EXPIRED",
]

WIRE_VERSION = 1

#: Every tier is t-of-7 (``frost.ORACLE_COUNT``), so no wire list
#: here can honestly carry more signers than the oracle set has.
#: Without the cap a frame at the socket's 1 MiB plaintext limit
#: carried 4,000 commitment entries through full validation
#: (44 ms of CPU, measured 2026-12-18) for a list the participant
#: then refused by comparison; the count is refused first now.
MAX_WIRE_SIGNERS = frost.ORACLE_COUNT

STATE_COLLECTING_COMMITMENTS = "collecting_commitments"
STATE_COLLECTING_PARTIALS = "collecting_partials"
STATE_COMPLETE = "complete"
STATE_ABORTED = "aborted"
STATE_EXPIRED = "expired"

_TERMINAL_STATES = (STATE_COMPLETE, STATE_ABORTED, STATE_EXPIRED)

_TYPE_COMMITMENT = "commitment"
_TYPE_ROUND2_REQUEST = "round2_request"
_TYPE_PARTIAL = "partial"
_TYPE_RESULT = "result"

_DIGEST_TAG = b"SATD-FROST/coordinator-commitments-v1"

# secp256k1 group order, for the partial-scalar range check. Mirrors
# frost._N; duplicated as a literal so the wire layer does not reach
# into frost internals for a constant.
_GROUP_ORDER = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)

_HEX_DIGITS = set("0123456789abcdef")


class CoordinatorError(ValueError):
    """A coordinator rule was violated; nothing was signed."""


class WireError(CoordinatorError):
    """Wire bytes are malformed or non-canonical; fail closed."""


class MessageRejected(CoordinatorError):
    """A message was rejected; the session is undisturbed."""


class SessionAborted(CoordinatorError):
    """Identifiable abort: the session aborted naming a signer.

    ``signer_id`` is the authenticated selected signer whose
    equivocation or invalid partial aborted the session.
    """

    def __init__(self, signer_id, detail):
        self.signer_id = signer_id
        super().__init__(f"session aborted, signer {signer_id}: {detail}")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def new_session_id():
    """A fresh random 32-byte session id."""
    return secrets.token_bytes(32)


# ---------------------------------------------------------------------------
# Strict canonical wire codec.
#
# A wire message is canonical JSON bytes: sorted keys, no whitespace,
# lowercase hex strings, integers only (no floats anywhere). Decoding
# fails closed on duplicate keys, unknown or missing fields, wrong
# types, bad hex, floats, trailing data, and any non-canonical
# encoding (whitespace, unsorted keys, string escapes): the parsed
# value is re-encoded canonically and must reproduce the input bytes
# exactly, so the bytes a reader inspects are the bytes that verify.
# ---------------------------------------------------------------------------

_COMMON_FIELDS = {
    "version",
    "type",
    "session_id",
    "tier",
    "group_pubkey",
    "message_hash",
    "payload",
}

_FIELDS_BY_TYPE = {
    _TYPE_COMMITMENT: _COMMON_FIELDS | {"signer_id"},
    _TYPE_PARTIAL: _COMMON_FIELDS | {"signer_id"},
    _TYPE_ROUND2_REQUEST: _COMMON_FIELDS,
    _TYPE_RESULT: _COMMON_FIELDS,
}

_PAYLOAD_FIELDS_BY_TYPE = {
    _TYPE_COMMITMENT: {"hiding", "binding"},
    _TYPE_PARTIAL: {"value"},
    _TYPE_ROUND2_REQUEST: {"commitments", "commitment_list_digest"},
    _TYPE_RESULT: {"signer_ids", "signature"},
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


def _check_signer_id(value, what="signer_id"):
    if not _is_int(value) or not 1 <= value <= 0xFFFFFFFF:
        raise WireError(f"{what} must be an integer in [1, 2^32 - 1]")
    return value


def _validate_commitment_entry(entry, what):
    if not isinstance(entry, dict) or set(entry) != {
        "signer_id",
        "hiding",
        "binding",
    }:
        raise WireError(f"{what} must have exactly signer_id/hiding/binding")
    _check_signer_id(entry["signer_id"], f"{what} signer_id")
    _check_hex(entry["hiding"], 33, f"{what} hiding commitment")
    _check_hex(entry["binding"], 33, f"{what} binding commitment")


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
    _check_hex(message["group_pubkey"], 32, "group_pubkey")
    _check_hex(message["message_hash"], 32, "message_hash")
    if "signer_id" in message:
        _check_signer_id(message["signer_id"])
    payload = message["payload"]
    if not isinstance(payload, dict) or set(payload) != (
        _PAYLOAD_FIELDS_BY_TYPE[message_type]
    ):
        raise WireError(
            f"{message_type} payload fields must be exactly "
            f"{sorted(_PAYLOAD_FIELDS_BY_TYPE[message_type])}"
        )
    if message_type == _TYPE_COMMITMENT:
        _check_hex(payload["hiding"], 33, "hiding commitment")
        _check_hex(payload["binding"], 33, "binding commitment")
    elif message_type == _TYPE_PARTIAL:
        _check_hex(payload["value"], 32, "partial value")
    elif message_type == _TYPE_ROUND2_REQUEST:
        commitments = payload["commitments"]
        if not isinstance(commitments, list) or not commitments \
                or len(commitments) > MAX_WIRE_SIGNERS:
            raise WireError(
                "round2_request commitments must be a non-empty list "
                f"of at most {MAX_WIRE_SIGNERS} signers, the oracle set")
        for index, entry in enumerate(commitments):
            _validate_commitment_entry(entry, f"commitments[{index}]")
        ids = [entry["signer_id"] for entry in commitments]
        if ids != sorted(ids) or len(set(ids)) != len(ids):
            raise WireError(
                "round2_request commitments must be sorted by distinct signer_id"
            )
        _check_hex(
            payload["commitment_list_digest"], 32, "commitment_list_digest"
        )
    elif message_type == _TYPE_RESULT:
        signer_ids = payload["signer_ids"]
        if not isinstance(signer_ids, list) or not signer_ids \
                or len(signer_ids) > MAX_WIRE_SIGNERS:
            raise WireError(
                "result signer_ids must be a non-empty list of at "
                f"most {MAX_WIRE_SIGNERS} signers, the oracle set")
        for signer_id in signer_ids:
            _check_signer_id(signer_id, "result signer_id")
        if signer_ids != sorted(signer_ids) or len(set(signer_ids)) != len(
            signer_ids
        ):
            raise WireError("result signer_ids must be sorted and distinct")
        _check_hex(payload["signature"], 64, "signature")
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
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        # ValueError beyond JSONDecodeError: an integer past the
        # interpreter's digit limit (100,000 digits measured
        # escaping as a plain ValueError, a type no caller here was
        # told to expect).  The promised refusal is WireError.
        raise WireError(f"malformed wire message: {exc}") from exc
    if end != len(text):
        raise WireError("trailing data after wire message")
    _validate_message(message)
    if _canonical_bytes(message) != wire:
        raise WireError("wire message is not in canonical encoding")
    return message


def _base_message(message_type, session_id, tier, group_pubkey, message_hash):
    for what, value in (
        ("session_id", session_id),
        ("group_pubkey", group_pubkey),
        ("message_hash", message_hash),
    ):
        if not isinstance(value, bytes) or len(value) != 32:
            raise CoordinatorError(f"{what} must be exactly 32 bytes")
    if tier not in frost.TIER_THRESHOLDS:
        raise CoordinatorError(f"unknown tier {tier!r}")
    return {
        "version": WIRE_VERSION,
        "type": message_type,
        "session_id": session_id.hex(),
        "tier": tier,
        "group_pubkey": group_pubkey.hex(),
        "message_hash": message_hash.hex(),
    }


def encode_commitment(session_id, tier, group_pubkey, message_hash, commitment):
    """Wire bytes for one signer's round-1 nonce commitment."""
    if not isinstance(commitment, NonceCommitment):
        raise CoordinatorError("commitment must be a NonceCommitment value")
    for what, point in (
        ("hiding", commitment.hiding),
        ("binding", commitment.binding),
    ):
        if not isinstance(point, bytes) or len(point) != 33:
            raise CoordinatorError(f"{what} commitment must be 33 bytes")
    message = _base_message(
        _TYPE_COMMITMENT, session_id, tier, group_pubkey, message_hash
    )
    message["signer_id"] = commitment.signer_id
    message["payload"] = {
        "hiding": commitment.hiding.hex(),
        "binding": commitment.binding.hex(),
    }
    return encode_message(message)


def encode_partial(session_id, tier, group_pubkey, message_hash, partial):
    """Wire bytes for one signer's round-2 partial signature."""
    if not isinstance(partial, PartialSignature):
        raise CoordinatorError("partial must be a PartialSignature value")
    if not _is_int(partial.value) or not 0 <= partial.value < _GROUP_ORDER:
        raise CoordinatorError("partial value must be an integer in [0, n-1]")
    message = _base_message(
        _TYPE_PARTIAL, session_id, tier, group_pubkey, message_hash
    )
    message["signer_id"] = partial.signer_id
    message["payload"] = {"value": partial.value.to_bytes(32, "big").hex()}
    return encode_message(message)


def _commitment_entry(commitment):
    return {
        "signer_id": commitment.signer_id,
        "hiding": commitment.hiding.hex(),
        "binding": commitment.binding.hex(),
    }


def encode_round2_request(
    session_id, tier, group_pubkey, message_hash, commitments, digest
):
    """Wire bytes for the coordinator's round-2 request.

    ``commitments`` is the canonical (signer-id-sorted) commitment
    list; ``digest`` is ``commitment_list_digest`` over the same
    session binding and list.
    """
    commitments = tuple(sorted(commitments, key=lambda c: c.signer_id))
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise CoordinatorError("commitment list digest must be 32 bytes")
    message = _base_message(
        _TYPE_ROUND2_REQUEST, session_id, tier, group_pubkey, message_hash
    )
    message["payload"] = {
        "commitments": [_commitment_entry(c) for c in commitments],
        "commitment_list_digest": digest.hex(),
    }
    return encode_message(message)


def encode_result(
    session_id, tier, group_pubkey, message_hash, signer_ids, signature
):
    """Wire bytes for the completed session's aggregate signature."""
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise CoordinatorError("signature must be 64 bytes (BIP340)")
    message = _base_message(
        _TYPE_RESULT, session_id, tier, group_pubkey, message_hash
    )
    message["payload"] = {
        "signer_ids": sorted(signer_ids),
        "signature": signature.hex(),
    }
    return encode_message(message)


def commitment_list_digest(session_id, tier, group_pubkey, message_hash, commitments):
    """Domain-separated SHA-256 over the session binding + list.

    Computed identically by coordinator and participants:
    ``SHA-256(tag || 0x00 || session_id || tier || 0x00 ||
    group_pubkey || message_hash || count_be32 || per commitment
    signer_id_be32 || hiding || binding)`` over the canonical
    signer-id-sorted list. Binding the session, tier, group key, and
    message hash into the digest means a commitment list from one
    session can never be presented as another session's list.
    """
    _base_message(_TYPE_ROUND2_REQUEST, session_id, tier, group_pubkey, message_hash)
    commitments = tuple(sorted(commitments, key=lambda c: c.signer_id))
    ids = [c.signer_id for c in commitments]
    if len(set(ids)) != len(ids):
        raise CoordinatorError("duplicate signer id in commitment list")
    hasher = hashlib.sha256()
    hasher.update(_DIGEST_TAG)
    hasher.update(b"\x00")
    hasher.update(session_id)
    hasher.update(tier.encode("ascii"))
    hasher.update(b"\x00")
    hasher.update(group_pubkey)
    hasher.update(message_hash)
    hasher.update(len(commitments).to_bytes(4, "big"))
    for commitment in commitments:
        if not _is_int(commitment.signer_id):
            raise CoordinatorError("commitment signer_id must be an integer")
        for point in (commitment.hiding, commitment.binding):
            if not isinstance(point, bytes) or len(point) != 33:
                raise CoordinatorError("commitment points must be 33 bytes")
        hasher.update(commitment.signer_id.to_bytes(4, "big"))
        hasher.update(commitment.hiding)
        hasher.update(commitment.binding)
    return hasher.digest()


# ---------------------------------------------------------------------------
# Shared session-parameter validation.
# ---------------------------------------------------------------------------


def _validate_session_params(tier, public, session_id, message_hash, selected):
    if tier not in frost.TIER_THRESHOLDS:
        raise CoordinatorError(f"unknown tier {tier!r}")
    if not isinstance(public, GroupPublic):
        raise CoordinatorError("public must be a frost.GroupPublic value")
    if public.threshold != frost.TIER_THRESHOLDS[tier]:
        raise CoordinatorError(
            f"tier {tier!r} requires threshold "
            f"{frost.TIER_THRESHOLDS[tier]}, public parameters have "
            f"threshold {public.threshold}"
        )
    for what, value in (("session_id", session_id), ("message_hash", message_hash)):
        if not isinstance(value, bytes) or len(value) != 32:
            raise CoordinatorError(f"{what} must be exactly 32 bytes")
    selected = tuple(selected)
    if any(not _is_int(signer_id) for signer_id in selected):
        raise CoordinatorError("selected signer ids must be integers")
    if len(set(selected)) != len(selected):
        raise CoordinatorError("duplicate signer id in selected set")
    if len(selected) < public.threshold:
        raise CoordinatorError(
            f"selected set of {len(selected)} is below the "
            f"{tier} threshold {public.threshold}"
        )
    unknown = [s for s in selected if s not in public.participant_ids]
    if unknown:
        raise CoordinatorError(f"selected signer ids not in group: {unknown}")
    return tuple(sorted(selected))


# ---------------------------------------------------------------------------
# Coordinator.
# ---------------------------------------------------------------------------


class SigningCoordinator:
    """One FROST signing session over an abstract transport.

    Created for a fixed ``tier``, the tier's ``GroupPublic``
    parameters, the 32-byte ``message_hash`` FROST signs, a
    ``selected_signer_ids`` set of at least the tier threshold, a
    ``session_id``, and a ``deadline`` in the units of the injectable
    ``clock`` (default ``time.monotonic``; the session expires when
    ``clock() >= deadline``). The selected set is exact: every
    selected signer must commit and then partially sign, or the
    session aborts/expires -- there is no in-session subset fallback.

    Receive methods take the transport-authenticated sender id plus
    wire bytes and return wire bytes to send onward, or ``None`` when
    the round is still incomplete: ``receive_commitment`` returns the
    round-2 request once every selected commitment is in;
    ``receive_partial`` returns the result once every partial is in
    and aggregated. Rejections raise ``MessageRejected`` (or
    ``WireError``) with the session undisturbed; attributable
    misbehavior raises ``SessionAborted`` naming the signer and moves
    the session to ``aborted``. The coordinator holds only public
    data and partials -- never shares or nonce secrets.
    """

    def __init__(
        self,
        tier,
        public,
        session_id,
        message_hash,
        selected_signer_ids,
        deadline,
        clock=time.monotonic,
    ):
        self._selected = _validate_session_params(
            tier, public, session_id, message_hash, selected_signer_ids
        )
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
        ):
            raise CoordinatorError("deadline must be a finite number")
        if not callable(clock):
            raise CoordinatorError("clock must be callable")
        self._tier = tier
        self._public = public
        self._session_id = session_id
        self._message_hash = message_hash
        self._deadline = deadline
        self._clock = clock
        self._state = STATE_COLLECTING_COMMITMENTS
        self._commitments = {}  # signer_id -> NonceCommitment
        self._partials = {}  # signer_id -> PartialSignature
        self._commitment_digest = None
        self._round2_wire = None
        self._result_wire = None
        self._signature = None
        self._culprit_signer_id = None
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
    def session_id(self):
        return self._session_id

    @property
    def message_hash(self):
        return self._message_hash

    @property
    def group_pubkey(self):
        return self._public.group_pubkey

    @property
    def selected_signer_ids(self):
        return self._selected

    @property
    def commitment_digest(self):
        """Digest of the round-2 commitment list, once round 2 opens."""
        return self._commitment_digest

    @property
    def round2_wire(self):
        return self._round2_wire

    @property
    def result_wire(self):
        return self._result_wire

    @property
    def signature(self):
        """The 64-byte aggregate signature; only when complete."""
        return self._signature

    @property
    def culprit_signer_id(self):
        """Signer named by an identifiable abort, if any."""
        return self._culprit_signer_id

    @property
    def failure_reason(self):
        return self._failure_reason

    @property
    def missing_signers(self):
        """Selected signers still owed for the current round.

        For an expired session, the signers missing at expiry.
        """
        self.check_expiry()
        if self._state == STATE_EXPIRED:
            return self._missing_at_expiry
        if self._state == STATE_COLLECTING_COMMITMENTS:
            return tuple(s for s in self._selected if s not in self._commitments)
        if self._state == STATE_COLLECTING_PARTIALS:
            return tuple(s for s in self._selected if s not in self._partials)
        return ()

    # -- deadline / abort --------------------------------------------------

    def check_expiry(self):
        """Expire the session if the deadline has passed.

        Returns True if this call expired the session. An expired
        session never releases an aggregate and names the signers
        whose commitment or partial never arrived (dropout handling).
        """
        if self._state in _TERMINAL_STATES:
            return False
        if self._clock() < self._deadline:
            return False
        present = (
            self._commitments
            if self._state == STATE_COLLECTING_COMMITMENTS
            else self._partials
        )
        self._missing_at_expiry = tuple(
            s for s in self._selected if s not in present
        )
        round_name = (
            "commitments"
            if self._state == STATE_COLLECTING_COMMITMENTS
            else "partials"
        )
        self._state = STATE_EXPIRED
        self._failure_reason = (
            f"deadline passed waiting for {round_name} from signers "
            f"{list(self._missing_at_expiry)}"
        )
        return True

    def abort(self, reason="aborted by coordinator operator"):
        """Operator abort; never releases an aggregate."""
        self.check_expiry()
        if self._state in _TERMINAL_STATES:
            raise MessageRejected(f"session is already {self._state}")
        self._state = STATE_ABORTED
        self._failure_reason = reason

    def _abort_naming(self, signer_id, detail):
        self._state = STATE_ABORTED
        self._culprit_signer_id = signer_id
        self._failure_reason = f"signer {signer_id}: {detail}"
        raise SessionAborted(signer_id, detail)

    # -- receive path ------------------------------------------------------

    def _check_binding_and_sender(self, authenticated_signer_id, message):
        """Reject misbound or misattributed messages, session intact."""
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["group_pubkey"] != self._public.group_pubkey.hex()
            or message["message_hash"] != self._message_hash.hex()
        ):
            raise MessageRejected(
                "message is bound to a different session/tier/group "
                "key/message hash (replay or cross-session confusion)"
            )
        if authenticated_signer_id != message["signer_id"]:
            raise MessageRejected(
                f"transport-authenticated sender "
                f"{authenticated_signer_id!r} does not match claimed "
                f"signer_id {message['signer_id']}"
            )
        if message["signer_id"] not in self._selected:
            raise MessageRejected(
                f"signer {message['signer_id']} is not in the selected set"
            )

    def _check_live(self):
        self.check_expiry()
        if self._state == STATE_EXPIRED:
            raise MessageRejected(
                f"session expired: {self._failure_reason}"
            )
        if self._state == STATE_ABORTED:
            raise MessageRejected(f"session aborted: {self._failure_reason}")

    def receive(self, authenticated_signer_id, wire):
        """Dispatch one wire message by type; see the round methods."""
        message = decode_message(wire)
        if message["type"] == _TYPE_COMMITMENT:
            return self.receive_commitment(authenticated_signer_id, wire)
        if message["type"] == _TYPE_PARTIAL:
            return self.receive_partial(authenticated_signer_id, wire)
        raise MessageRejected(
            f"coordinator does not accept {message['type']} messages"
        )

    def receive_commitment(self, authenticated_signer_id, wire):
        """Accept one round-1 commitment wire message.

        Returns the round-2 request wire bytes when the last selected
        commitment arrives (and again for an exact duplicate after
        round 2 opens), else ``None``.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_COMMITMENT:
            raise MessageRejected("expected a commitment message")
        self._check_live()
        self._check_binding_and_sender(authenticated_signer_id, message)
        signer_id = message["signer_id"]
        commitment = NonceCommitment(
            signer_id=signer_id,
            hiding=bytes.fromhex(message["payload"]["hiding"]),
            binding=bytes.fromhex(message["payload"]["binding"]),
        )
        # Malformed/off-curve points are rejected, not an abort: the
        # signer can still send a correct commitment, and junk points
        # prove nothing about the session's other participants.
        try:
            frost._decode_point(commitment.hiding, "hiding commitment")
            frost._decode_point(commitment.binding, "binding commitment")
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        existing = self._commitments.get(signer_id)
        if existing is not None:
            if existing == commitment:
                # Exact retransmission: idempotent in every state
                # that has seen the commitment, complete included.
                return self._round2_wire
            if self._state == STATE_COMPLETE:
                raise MessageRejected(
                    "session already complete; conflicting commitment "
                    "cannot un-release the aggregate"
                )
            self._abort_naming(
                signer_id,
                "equivocated: second, different nonce commitment in "
                "the same session",
            )
        if self._state != STATE_COLLECTING_COMMITMENTS:
            # Every selected signer already committed, so a first
            # commitment here is impossible for a selected signer;
            # keep the state machine total anyway.
            raise MessageRejected(f"commitments are closed ({self._state})")
        self._commitments[signer_id] = commitment
        if len(self._commitments) < len(self._selected):
            return None
        ordered = [self._commitments[s] for s in self._selected]
        try:
            # Pay the session derivation in the commitments phase,
            # which has the slack, not in the first partial's
            # handler at the partials deadline (frost.derive_session).
            frost.derive_session(self._public, self._message_hash, ordered)
        except FrostError as exc:
            # No signer is identifiable from a degenerate list, so
            # none is named; no round-2 request is released.
            self._state = STATE_ABORTED
            self._failure_reason = f"degenerate signing session: {exc}"
            raise CoordinatorError(self._failure_reason) from exc
        self._commitment_digest = commitment_list_digest(
            self._session_id,
            self._tier,
            self._public.group_pubkey,
            self._message_hash,
            ordered,
        )
        self._round2_wire = encode_round2_request(
            self._session_id,
            self._tier,
            self._public.group_pubkey,
            self._message_hash,
            ordered,
            self._commitment_digest,
        )
        self._state = STATE_COLLECTING_PARTIALS
        return self._round2_wire

    def receive_partial(self, authenticated_signer_id, wire):
        """Accept one round-2 partial-signature wire message.

        Each partial is verified on receipt with
        ``frost.verify_partial``; an invalid partial aborts the
        session naming the signer. Returns the result wire bytes when
        the last partial arrives and aggregates (and again for an
        exact duplicate after completion), else ``None``.
        """
        message = decode_message(wire)
        if message["type"] != _TYPE_PARTIAL:
            raise MessageRejected("expected a partial message")
        self._check_live()
        self._check_binding_and_sender(authenticated_signer_id, message)
        signer_id = message["signer_id"]
        value = int(message["payload"]["value"], 16)
        existing = self._partials.get(signer_id)
        if existing is not None:
            if existing.value == value:
                return self._result_wire
            if self._state == STATE_COMPLETE:
                raise MessageRejected(
                    "session already complete; conflicting partial "
                    "cannot un-release the aggregate"
                )
            self._abort_naming(
                signer_id,
                "equivocated: second, different partial signature in "
                "the same session",
            )
        if self._state != STATE_COLLECTING_PARTIALS:
            raise MessageRejected(
                "partials are only accepted after the round-2 request "
                f"(session is {self._state})"
            )
        if value >= _GROUP_ORDER:
            self._abort_naming(
                signer_id, "partial scalar is out of range [0, n-1]"
            )
        partial = PartialSignature(signer_id=signer_id, value=value)
        ordered = [self._commitments[s] for s in self._selected]
        try:
            valid = frost.verify_partial(
                self._public, self._message_hash, ordered, partial
            )
        except FrostError as exc:
            self._abort_naming(signer_id, f"partial failed verification: {exc}")
        if not valid:
            self._abort_naming(
                signer_id, "partial signature failed verification"
            )
        self._partials[signer_id] = partial
        if len(self._partials) < len(self._selected):
            return None
        try:
            signature = frost.aggregate(
                self._public,
                self._message_hash,
                ordered,
                [self._partials[s] for s in self._selected],
            )
        except frost.InvalidPartialError as exc:
            self._abort_naming(exc.signer_id, "partial failed aggregation check")
        except FrostError as exc:
            self._state = STATE_ABORTED
            self._failure_reason = f"aggregation failed: {exc}"
            raise SessionAborted(signer_id, self._failure_reason) from exc
        self._signature = signature
        self._result_wire = encode_result(
            self._session_id,
            self._tier,
            self._public.group_pubkey,
            self._message_hash,
            self._selected,
            signature,
        )
        self._state = STATE_COMPLETE
        return self._result_wire


# ---------------------------------------------------------------------------
# Participant endpoint.
# ---------------------------------------------------------------------------


class SigningParticipant:
    """One signer's endpoint for one session, wrapping a ``frost.Signer``.

    The participant is created knowing the session binding it agreed
    to -- tier, group public parameters, session id, message hash,
    and the exact selected signer set -- and holding its own
    single-use ``frost.Signer``. ``commitment_wire`` publishes the
    round-1 commitment; ``receive_round2`` validates a round-2
    request against that binding (including the commitment-list
    digest and that the list carries this participant's own published
    commitment) *before* signing, so a forged or mismatched request
    is refused without burning the nonce pair and the honest request
    can still be signed afterwards. Signing happens at most once:
    an exact retransmission of the signed round-2 request returns the
    same partial wire bytes, and any different request after signing
    is refused.
    """

    def __init__(
        self, tier, public, session_id, message_hash, selected_signer_ids, signer
    ):
        self._selected = _validate_session_params(
            tier, public, session_id, message_hash, selected_signer_ids
        )
        if not isinstance(signer, frost.Signer):
            raise CoordinatorError("signer must be a frost.Signer value")
        if signer.signer_id not in self._selected:
            raise CoordinatorError(
                f"signer {signer.signer_id} is not in the selected set"
            )
        # The wrapped signer must belong to the same group: its
        # commitment/partial are only meaningful under these public
        # parameters. frost.Signer keeps them private; compare the
        # group key it will sign under via its public attribute if
        # present, else rely on the coordinator's verify_partial.
        signer_public = getattr(signer, "_public", None)
        if signer_public is not None and signer_public != public:
            raise CoordinatorError(
                "signer belongs to different group public parameters"
            )
        self._tier = tier
        self._public = public
        self._session_id = session_id
        self._message_hash = message_hash
        self._signer = signer
        self._published_commitment = None
        self._commitment_wire = None
        self._signed_round2_wire = None
        self._partial_wire = None

    @property
    def signer_id(self):
        return self._signer.signer_id

    @property
    def selected_signer_ids(self):
        return self._selected

    @property
    def has_signed(self):
        return self._partial_wire is not None

    def commitment_wire(self):
        """Round-1 commitment wire bytes (idempotent retransmission)."""
        if self._commitment_wire is None:
            self._published_commitment = self._signer.commitment()
            self._commitment_wire = encode_commitment(
                self._session_id,
                self._tier,
                self._public.group_pubkey,
                self._message_hash,
                self._published_commitment,
            )
        return self._commitment_wire

    def receive_round2(self, wire):
        """Validate a round-2 request and return the partial wire bytes.

        Any refusal raises ``MessageRejected`` (or ``WireError``)
        before the nonce pair is touched: the honest request can
        still be signed after a forged one is refused.
        """
        if self._partial_wire is not None:
            if wire == self._signed_round2_wire:
                return self._partial_wire
            raise MessageRejected(
                f"signer {self.signer_id} already signed this session; "
                "a second signing under one nonce pair leaks the share"
            )
        message = decode_message(wire)
        if message["type"] != _TYPE_ROUND2_REQUEST:
            raise MessageRejected("expected a round2_request message")
        if (
            message["session_id"] != self._session_id.hex()
            or message["tier"] != self._tier
            or message["group_pubkey"] != self._public.group_pubkey.hex()
            or message["message_hash"] != self._message_hash.hex()
        ):
            raise MessageRejected(
                "round-2 request is bound to a different "
                "session/tier/group key/message hash"
            )
        if self._published_commitment is None:
            raise MessageRejected(
                "publish commitment_wire() before accepting a round-2 "
                "request, so the list can be checked against the "
                "commitment actually published"
            )
        commitments = tuple(
            NonceCommitment(
                signer_id=entry["signer_id"],
                hiding=bytes.fromhex(entry["hiding"]),
                binding=bytes.fromhex(entry["binding"]),
            )
            for entry in message["payload"]["commitments"]
        )
        if tuple(c.signer_id for c in commitments) != self._selected:
            raise MessageRejected(
                "round-2 commitment list does not carry exactly the "
                "selected signer set agreed for this session"
            )
        own = next(c for c in commitments if c.signer_id == self.signer_id)
        if own != self._published_commitment:
            raise MessageRejected(
                "round-2 commitment list does not carry this signer's "
                "published nonce commitment"
            )
        digest = commitment_list_digest(
            self._session_id,
            self._tier,
            self._public.group_pubkey,
            self._message_hash,
            commitments,
        )
        if digest.hex() != message["payload"]["commitment_list_digest"]:
            raise MessageRejected(
                "round-2 commitment-list digest does not match the list"
            )
        # Validate every point before signing so no refusal path can
        # burn the nonce pair (frost.Signer.sign also validates
        # before burning; this keeps the guarantee local).
        try:
            for commitment in commitments:
                frost._decode_point(commitment.hiding, "hiding commitment")
                frost._decode_point(commitment.binding, "binding commitment")
        except FrostError as exc:
            raise MessageRejected(str(exc)) from exc
        partial = self._signer.sign(self._message_hash, commitments)
        self._signed_round2_wire = bytes(wire)
        self._partial_wire = encode_partial(
            self._session_id,
            self._tier,
            self._public.group_pubkey,
            self._message_hash,
            partial,
        )
        return self._partial_wire

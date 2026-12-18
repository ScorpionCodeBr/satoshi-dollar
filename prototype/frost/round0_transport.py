"""Round 0 and v3 fields over the authenticated transport.

Closes the wiring gap recorded as item 3 of
``AUDIT_REMEDIATION_2026-12-17.md`` ("v3 transport is not wired"):
Round 0 proposals, the proposal set, acceptances, the unsigned v3
fields and the finished v3 attestation now travel over the mutually
authenticated, sequenced, encrypt-then-MAC channels of
``auth_transport.py``, and the FROST session that signs the v3
message hash is the existing distributed signing adapter
(``AuthenticatedCoordinator`` / ``AuthenticatedParticipant`` over
``coordinator.py``), never the in-process collected setup.

What each step does and does not trust:

1. **Proposals travel on the proposer's own channel.**  The
   coordinator accepts a proposal only when ``channel.peer_id``
   (handshake-derived, pinned roster) equals the ``oracle_id`` inside
   the signed record *and* ``price_consensus.verify_proposal``
   passes.  A validly signed proposal relayed on another oracle's
   channel is refused: the coordinator never has to guess who sent
   what, and an oracle cannot stuff the session with other people's
   records.  An identical retransmission is idempotent; a second,
   different signed proposal from one oracle is kept, because it is
   equivocation evidence, and ``select_consensus`` excludes that
   oracle and exports the proof.  A third is refused -- the evidence
   is already complete and unbounded storage is not a feature.
2. **The coordinator relays the proposal set; nobody trusts it.**
   Proposals are identity-signed, so a relay can omit or reorder but
   cannot forge or alter.  Each oracle recomputes consensus itself
   from the set it received, and refuses a set that does not carry
   its own exact proposal -- omission of the receiver is visible to
   the receiver, and silent exclusion would otherwise let a
   coordinator shop for the view whose median it likes.  Omission of
   a *third* oracle is not detectable by the receiver; that is the
   split-view case the quorum certificate exists for (safety from
   quorum intersection plus the durable single-acceptance burn,
   liveness only when views converge -- see ``price_consensus.py``).
3. **Acceptances are burned before they travel.**  A
   ``Round0Oracle`` cannot be constructed without a burn store, and
   ``make_acceptance`` burns ``(session, root, price)`` durably
   before signing.  The coordinator checks channel peer, signature
   and session at the door, keeps a second different acceptance as
   double-acceptance evidence, and the certificate check refuses it.
4. **The signing offer is verified, not obeyed.**  The coordinator
   sends the unsigned v3 fields, the acceptances and the selected
   signer set.  An oracle re-derives the unsigned fields from *its
   own* consensus through ``attestation_v3.unsigned_attestation_v3``
   (which verifies the quorum certificate and policy) and requires
   byte-for-byte field equality, plus a selected set of at least the
   tier threshold drawn only from oracles that accepted this root.
   Only then does it hand ``message_hash_v3`` to a
   ``SigningParticipant``.  A coordinator that changes one cent, the
   root, the window or the vault in the offer collects no partials.
5. **The result comes back over the channel and is verified whole**
   with ``attestation_v3.verify_attestation_v3`` against the pinned
   tier keys, and its unsigned fields must equal the ones the oracle
   agreed to sign.

Downgrade is refused, not negotiated.  Decision, with reasons: there
is no v2 compatibility mode on this wire.  v2 has no Round 0
evidence and still commits a 4-of-7 fallback key (AUD-04); a
transport that accepted v2 where v3 is required would re-open
exactly the threshold-lowering and coordinator-priced paths the
remediation closed, and no deployed v2 fleet exists to stay
compatible with (nothing is deployed).  Concretely: the envelope
tag and ``version`` must be exactly this v3 wire, message types and
field sets are exact, ``fallback`` is not a constructible session
tier, proposal/acceptance records must pass the v3 verifiers, and
the FROST signing session is bound to the v3 message hash and the
Round 0 session id, so v2 evidence-signing frames cannot be
substituted for any step.  The old v2 adapters remain in
``auth_transport.py`` as history and test surface; nothing here
calls them.

Replay has two layers: channel sequence numbers reject a replayed
or reordered frame before decryption is even attempted on the
plaintext (``FrameRejected``), and the session id inside every
envelope and signed record binds set, vault, type, tier and window,
so a record from another session is refused even on a fresh channel
with fresh sequence numbers.

Honest limits.  This is labelled local emulation.  This module's
sessions are exercised over real loopback TCP by
``round0_socket.py`` (phase deadlines, exact-frame retransmission,
adversarial wire bytes), but loopback with roles in threads of one
process is not a live oracle network: no live oracle set,
discovery, wide-area latency or deployment exists, and the deadline
numbers are policy, not measurements.  Each phase (Round 0, FROST signing) runs on its
own in-memory endpoint under the same pinned identities; sequential
reuse of one durable roster-state endpoint across phases, and
rotation between them, is not exercised here.  The coordinator is a
single relay: it can withhold (liveness), it cannot forge, alter or
lower the threshold (safety) -- but no coordinator-replacement or
gossip protocol is built.  The 10 bps coherence band remains policy,
not measured venue behaviour; nothing here measures a venue.
Pure-Python crypto, not constant-time, not audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v3  # noqa: E402
import auth_transport as auth  # noqa: E402
import coordinator as signing  # noqa: E402
import price_consensus as pc  # noqa: E402
import threshold_policy  # noqa: E402

__all__ = [
    "Round0TransportError", "Round0Session", "Round0Coordinator",
    "Round0Oracle", "decode_round0_message", "encode_round0_message",
    "signing_coordinator",
    "WIRE_TAG", "MAX_WIRE_BYTES",
]

WIRE_TAG = "SATD-ROUND0-TRANSPORT/v3"

#: A proposal set of at most 14 signed records is a few kilobytes;
#: the cap keeps a hostile frame from making a receiver parse the
#: channel maximum (1 MiB) of JSON for a session that needs neither.
MAX_WIRE_BYTES = 65_536

_ORACLE_IDS = tuple(range(1, threshold_policy.ORACLE_COUNT + 1))
#: Two different signed records per oracle are evidence (equivocation
#: or double acceptance); a third adds storage, not proof.
_MAX_RECORDS_PER_ORACLE = 2

_FIELDS_BY_TYPE = {
    "proposal": {"proposal"},
    "proposal_set": {"proposals"},
    "acceptance": {"acceptance"},
    "signing_offer": {"unsigned", "acceptances", "selected_signer_ids"},
    "attestation_result": {"attestation"},
}
_COMMON_FIELDS = {"wire", "version", "type", "session_id"}
_HEX = frozenset("0123456789abcdef")


class Round0TransportError(ValueError):
    """A Round 0 transport rule was violated; nothing was accepted."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


# --- Wire -----------------------------------------------------------------


def encode_round0_message(message):
    """Canonical bytes for one envelope, validated before sending."""
    _validate_envelope(message)
    wire = json.dumps(message, sort_keys=True,
                      separators=(",", ":")).encode()
    if len(wire) > MAX_WIRE_BYTES:
        raise Round0TransportError("round0 wire message over the cap")
    return wire


def _validate_envelope(message):
    if not isinstance(message, dict):
        raise Round0TransportError("round0 message must be an object")
    if message.get("wire") != WIRE_TAG:
        raise Round0TransportError(
            "not the v3 Round 0 wire; there is no v2 mode to fall back to")
    if not _is_int(message.get("version")) or message["version"] != 3:
        raise Round0TransportError(
            f"version {message.get('version')!r} refused; v3 only, "
            "downgrade is not negotiated")
    kind = message.get("type")
    if kind not in _FIELDS_BY_TYPE:
        raise Round0TransportError(f"unknown round0 message type {kind!r}")
    if set(message) != _COMMON_FIELDS | _FIELDS_BY_TYPE[kind]:
        raise Round0TransportError(
            f"{kind} fields must be exactly "
            f"{sorted(_COMMON_FIELDS | _FIELDS_BY_TYPE[kind])}")
    session_id = message["session_id"]
    if not isinstance(session_id, str) or len(session_id) != 64 \
            or not all(c in _HEX for c in session_id):
        raise Round0TransportError("session_id must be 64 lowercase hex")


def decode_round0_message(wire):
    """Strict decode: canonical JSON, no duplicates, no floats.

    The plaintext already survived channel authentication; strictness
    here is about meaning, not origin -- two parsers must never be
    able to read one frame as two different sessions.
    """
    if not isinstance(wire, (bytes, bytearray)) \
            or not 0 < len(wire) <= MAX_WIRE_BYTES:
        raise Round0TransportError("round0 wire size outside the cap")

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise Round0TransportError(f"duplicate field {key!r}")
            out[key] = value
        return out

    def refuse(text):
        raise Round0TransportError(f"non-integer number {text!r} on the wire")

    try:
        message = json.loads(bytes(wire).decode("utf-8"),
                             object_pairs_hook=no_duplicates,
                             parse_float=refuse, parse_constant=refuse)
    except Round0TransportError:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise Round0TransportError(f"malformed round0 wire: {exc}") from exc
    _validate_envelope(message)
    if encode_round0_message(message) != bytes(wire):
        raise Round0TransportError("round0 wire is not canonical JSON")
    return message


def _envelope(session, kind, **fields):
    return {"wire": WIRE_TAG, "version": 3, "type": kind,
            "session_id": session.session_id, **fields}


# --- Session ----------------------------------------------------------------


@dataclass(frozen=True)
class Round0Session:
    """Everything both sides must agree on before any frame exists.

    ``identity_pubkeys`` pins exactly the seven oracles; the
    coordinator's key lives only in the transport roster, because the
    coordinator signs no price evidence.  ``fallback`` cannot be
    constructed: the tier must be a v3 tier.
    """

    tier: str
    tier_pubkeys: dict
    vault_id: str
    attestation_type: str
    twap_start: int
    twap_end: int
    identity_pubkeys: dict
    band_bps: int = pc.COHERENCE_BAND_BPS

    def __post_init__(self):
        if self.tier not in threshold_policy.V3_TIER_THRESHOLDS:
            raise Round0TransportError(
                f"tier {self.tier!r} is not a v3 tier; silence never "
                "lowers the threshold and neither does this transport")
        if not isinstance(self.identity_pubkeys, dict) \
                or set(self.identity_pubkeys) != set(_ORACLE_IDS):
            raise Round0TransportError(
                "identity_pubkeys must pin exactly oracles 1..7")
        # Raises on a v2/fallback key set, bad points, bad window,
        # malformed vault: a session that exists is a session whose
        # bindings were all checkable.
        object.__setattr__(self, "_set_id", attestation_v3
                           .tier_oracle_set_id_v3(self.tier_pubkeys).hex())
        object.__setattr__(self, "_session_id", pc.session_id_for(
            oracle_set_id=self._set_id, vault_id=self.vault_id,
            attestation_type=self.attestation_type, tier=self.tier,
            twap_start=self.twap_start, twap_end=self.twap_end))

    @property
    def oracle_set_id(self):
        return self._set_id

    @property
    def session_id(self):
        return self._session_id

    @property
    def threshold(self):
        return threshold_policy.V3_TIER_THRESHOLDS[self.tier]

    def consensus_from(self, proposals):
        return pc.select_consensus(
            proposals, session_id=self.session_id,
            twap_start=self.twap_start, twap_end=self.twap_end,
            identity_pubkeys=self.identity_pubkeys,
            threshold=self.threshold, band_bps=self.band_bps)

    def unsigned_from(self, consensus, acceptances, *,
                      breaker_active, now):
        return attestation_v3.unsigned_attestation_v3(
            tier=self.tier, tier_pubkeys=self.tier_pubkeys,
            vault_id=self.vault_id,
            attestation_type=self.attestation_type,
            consensus=consensus, acceptances=acceptances,
            identity_pubkeys=self.identity_pubkeys,
            breaker_active=breaker_active, now=now)


def _check_roster(session, roster):
    """The transport roster and the evidence roster are one roster."""
    if not isinstance(roster, auth.Roster):
        raise Round0TransportError("roster must be an auth_transport.Roster")
    if auth.COORDINATOR_ID not in roster:
        raise Round0TransportError("roster pins no coordinator")
    for oracle_id in _ORACLE_IDS:
        if oracle_id not in roster or roster.pubkey_for(oracle_id) \
                != session.identity_pubkeys[oracle_id]:
            raise Round0TransportError(
                f"transport roster and Round 0 identity pins disagree "
                f"for oracle {oracle_id}; one identity, one key")


def _record(store, oracle_id, record, what):
    """Idempotent identical, evidence-keeping different, capped."""
    records = store.setdefault(oracle_id, [])
    if record in records:
        return False
    if len(records) >= _MAX_RECORDS_PER_ORACLE:
        raise Round0TransportError(
            f"oracle {oracle_id} already sent two different {what}s; "
            "the evidence is complete, a third is refused")
    records.append(record)
    return True


# --- Coordinator --------------------------------------------------------------


class Round0Coordinator(auth._EndpointClaimedAdapter):
    """Relay and collector for one Round 0 session; trusted for nothing.

    Holds no shares, no identity secrets but its own, and no price of
    its own: every number it forwards is inside a record an oracle
    signed, and every receiver recomputes.
    """

    def __init__(self, session, identity, roster, *, endpoint=None):
        if identity.participant_id != auth.COORDINATOR_ID:
            raise Round0TransportError("coordinator identity must be id 0")
        _check_roster(session, roster)
        self._session = session
        self._endpoint, self._endpoint_claim_token = \
            auth._adapter_endpoint(identity, roster, endpoint, self)
        self._channels = {}
        self._proposals = {}      # oracle_id -> [records]
        self._acceptances = {}    # oracle_id -> [records]
        self._unsigned = None

    @property
    def session(self):
        return self._session

    @property
    def endpoint(self):
        return self._endpoint

    def channel_for(self, oracle_id):
        return self._channels.get(oracle_id)

    def begin_handshake(self, hello, ephemeral_secret=None, aux_rand=None):
        pending = self._endpoint.respond(
            hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand)
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        if not isinstance(pending, auth.ResponderHandshake):
            raise Round0TransportError("pending must come from begin_handshake")
        channel, finished = pending.accept_confirm(confirm)
        if channel.peer_id not in _ORACLE_IDS:
            channel.close()
            raise Round0TransportError(
                f"peer {channel.peer_id} is not an oracle of this session")
        existing = self._channels.get(channel.peer_id)
        if existing is not None and not existing.closed:
            channel.close()
            raise Round0TransportError(
                f"oracle {channel.peer_id} already has a live channel")
        self._channels[channel.peer_id] = channel
        return channel, finished

    def _receive(self, channel, frame, kind):
        if self._channels.get(getattr(channel, "peer_id", None)) is not channel:
            raise Round0TransportError(
                "frame arrived on a channel this coordinator did not "
                "establish; refusing to attribute it to any oracle")
        message = decode_round0_message(channel.receive(frame))
        if message["session_id"] != self._session.session_id:
            raise Round0TransportError(
                "record belongs to another session (set/vault/type/"
                "tier/window); replay across sessions is refused")
        if message["type"] != kind:
            raise Round0TransportError(
                f"expected {kind}, got {message['type']}")
        return message

    def _frame(self, oracle_id, message):
        channel = self._channels.get(oracle_id)
        if channel is None:
            raise Round0TransportError(
                f"no established channel to oracle {oracle_id}")
        return channel.send(encode_round0_message(message))

    def receive_proposal_frame(self, channel, frame):
        message = self._receive(channel, frame, "proposal")
        proposal = message["proposal"]
        if not isinstance(proposal, dict) \
                or proposal.get("oracle_id") != channel.peer_id:
            raise Round0TransportError(
                f"proposal claims oracle "
                f"{proposal.get('oracle_id') if isinstance(proposal, dict) else '?'!r} "
                f"on oracle {channel.peer_id}'s channel; proposals "
                "travel on the proposer's own channel or not at all")
        if not pc.verify_proposal(
                proposal, session_id=self._session.session_id,
                twap_start=self._session.twap_start,
                twap_end=self._session.twap_end,
                identity_pubkeys=self._session.identity_pubkeys):
            raise Round0TransportError(
                "proposal does not verify under the pinned identity "
                "key for this session; refused at the door")
        _record(self._proposals, channel.peer_id, proposal, "proposal")
        return proposal

    @property
    def proposals(self):
        return tuple(r for i in sorted(self._proposals)
                     for r in self._proposals[i])

    @property
    def acceptances(self):
        return tuple(r for i in sorted(self._acceptances)
                     for r in self._acceptances[i])

    def proposal_set_frame(self, oracle_id):
        return self._frame(oracle_id, _envelope(
            self._session, "proposal_set",
            proposals=list(self.proposals)))

    def consensus(self):
        return self._session.consensus_from(list(self.proposals))

    def receive_acceptance_frame(self, channel, frame):
        message = self._receive(channel, frame, "acceptance")
        record = message["acceptance"]
        if not isinstance(record, dict) \
                or record.get("oracle_id") != channel.peer_id:
            raise Round0TransportError(
                "acceptance claims another oracle than the channel's "
                "authenticated peer")
        if not pc.verify_acceptance(
                record, session_id=self._session.session_id,
                identity_pubkeys=self._session.identity_pubkeys):
            raise Round0TransportError(
                "acceptance does not verify under the pinned identity key")
        _record(self._acceptances, channel.peer_id, record, "acceptance")
        return record

    def signing_offer(self, selected_signer_ids, *, breaker_active, now):
        """The offer every selected oracle will independently check."""
        consensus = self.consensus()
        acceptors = pc.verify_quorum_certificate(
            list(self.acceptances), result=consensus,
            identity_pubkeys=self._session.identity_pubkeys,
            threshold=self._session.threshold)
        selected = _checked_selected(selected_signer_ids, acceptors,
                                     self._session.threshold)
        self._unsigned = self._session.unsigned_from(
            consensus, list(self.acceptances),
            breaker_active=breaker_active, now=now)
        return _envelope(self._session, "signing_offer",
                         unsigned=self._unsigned,
                         acceptances=list(self.acceptances),
                         selected_signer_ids=list(selected))

    def signing_offer_frame(self, oracle_id, offer):
        if offer.get("type") != "signing_offer" \
                or offer.get("session_id") != self._session.session_id:
            raise Round0TransportError("offer is not this session's")
        return self._frame(oracle_id, offer)

    def attestation_result_frame(self, oracle_id, attestation, *,
                                 breaker_active, now):
        if self._unsigned is None:
            raise Round0TransportError("no signing offer was made")
        if not isinstance(attestation, dict) or {
                k: v for k, v in attestation.items() if k != "signature"
        } != self._unsigned:
            raise Round0TransportError(
                "result fields are not the fields that were offered")
        verdict = attestation_v3.verify_attestation_v3(
            attestation, tier_pubkeys=self._session.tier_pubkeys,
            breaker_active=breaker_active, now=now,
            expected_vault_id=self._session.vault_id)
        if not verdict.accepted:
            raise Round0TransportError(
                f"result does not verify: {verdict.reason} {verdict.detail}")
        return self._frame(oracle_id, _envelope(
            self._session, "attestation_result",
            attestation=attestation))


def _checked_selected(selected, acceptors, threshold):
    if not isinstance(selected, (list, tuple)) \
            or not all(_is_int(i) for i in selected) \
            or len(set(selected)) != len(selected) \
            or list(selected) != sorted(selected):
        raise Round0TransportError(
            "selected_signer_ids must be distinct sorted integers")
    if len(selected) < threshold:
        raise Round0TransportError(
            f"selected set of {len(selected)} is below the tier "
            f"threshold {threshold}")
    outside = sorted(set(selected) - set(acceptors))
    if outside:
        raise Round0TransportError(
            f"selected signer(s) {outside} never accepted this root; "
            "a FROST session is drawn from the quorum certificate")
    return tuple(selected)


# --- Oracle -------------------------------------------------------------------


class Round0Oracle(auth._EndpointClaimedAdapter):
    """One oracle's Round 0 endpoint: propose, judge, accept, sign.

    The burn store is mandatory, not a parameter with a default:
    quorum intersection proves uniqueness only if an honest oracle
    accepts at most one root per session, durably.
    """

    def __init__(self, session, identity, roster, burn_store, *,
                 endpoint=None):
        if identity.participant_id not in _ORACLE_IDS:
            raise Round0TransportError("oracle identity must be 1..7")
        if burn_store is None or not callable(
                getattr(burn_store, "burn_acceptance", None)):
            raise Round0TransportError(
                "a durable burn store is required; an oracle that can "
                "forget an acceptance can accept two roots")
        _check_roster(session, roster)
        if identity.pubkey != session.identity_pubkeys[identity.participant_id]:
            raise Round0TransportError(
                "identity key is not the pinned key for this oracle")
        self._session = session
        self._identity = identity
        self._burn_store = burn_store
        self._endpoint, self._endpoint_claim_token = \
            auth._adapter_endpoint(identity, roster, endpoint, self)
        self._pending = None
        self._channel = None
        self._proposal = None
        self._consensus = None
        self._unsigned = None
        self._selected = None

    @property
    def oracle_id(self):
        return self._identity.participant_id

    @property
    def consensus(self):
        return self._consensus

    @property
    def channel(self):
        return self._channel

    def begin_handshake(self, context_id=None, ephemeral_secret=None):
        if self._pending is not None or self._channel is not None:
            raise Round0TransportError("handshake already started")
        self._pending = self._endpoint.initiate(
            auth.COORDINATOR_ID, context_id=context_id,
            ephemeral_secret=ephemeral_secret)
        return self._pending.hello

    def accept_response(self, response, aux_rand=None):
        if self._pending is None:
            raise Round0TransportError("begin_handshake first")
        return self._pending.accept_response(response, aux_rand=aux_rand)

    def accept_finished(self, finished_frame):
        if self._pending is None:
            raise Round0TransportError("begin_handshake first")
        self._channel = self._pending.accept_finished(finished_frame)
        self._pending = None
        return self._channel

    def _require_channel(self):
        if self._channel is None:
            raise Round0TransportError("no established channel")
        return self._channel

    def _receive(self, frame, kind):
        message = decode_round0_message(self._require_channel().receive(frame))
        if message["session_id"] != self._session.session_id:
            raise Round0TransportError("message belongs to another session")
        if message["type"] != kind:
            raise Round0TransportError(
                f"expected {kind}, got {message['type']}")
        return message

    def proposal_frame(self, closes_cents, sources):
        """Sign this oracle's proposal from its closes; frame it."""
        if self._proposal is not None:
            raise Round0TransportError(
                "this oracle already proposed in this session; a second "
                "different proposal is equivocation, not a retry")
        self._proposal = pc.make_proposal(
            identity_secret=self._identity.secret,
            oracle_id=self.oracle_id, session_id=self._session.session_id,
            closes_cents=closes_cents, sources=sources,
            twap_start=self._session.twap_start,
            twap_end=self._session.twap_end)
        return self._require_channel().send(encode_round0_message(
            _envelope(self._session, "proposal", proposal=self._proposal)))

    def receive_proposal_set_frame(self, frame):
        """Judge the relayed set; return the acceptance frame.

        Consensus is recomputed here from signed records; the set
        must carry this oracle's own exact proposal, and the
        acceptance is durably burned before it is signed.
        """
        message = self._receive(frame, "proposal_set")
        proposals = message["proposals"]
        if not isinstance(proposals, list) \
                or len(proposals) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE:
            raise Round0TransportError("proposal set is not a bounded list")
        if self._proposal is None:
            raise Round0TransportError("propose before judging a set")
        if self._proposal not in proposals:
            raise Round0TransportError(
                "the relayed set does not carry this oracle's own exact "
                "proposal; silent exclusion is refused, not accepted")
        self._consensus = self._session.consensus_from(proposals)
        acceptance = pc.make_acceptance(
            identity_secret=self._identity.secret,
            oracle_id=self.oracle_id, result=self._consensus,
            burn_store=self._burn_store)
        return self._require_channel().send(encode_round0_message(
            _envelope(self._session, "acceptance", acceptance=acceptance)))

    def receive_signing_offer_frame(self, frame, *, breaker_active, now):
        """Verify the offer against this oracle's own consensus.

        Returns ``(unsigned, selected_signer_ids)``; anything else
        raises before a signing participant can exist.
        """
        if self._consensus is None:
            raise Round0TransportError("no consensus judged yet")
        message = self._receive(frame, "signing_offer")
        acceptances = message["acceptances"]
        if not isinstance(acceptances, list) \
                or len(acceptances) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE:
            raise Round0TransportError("acceptances are not a bounded list")
        acceptors = pc.verify_quorum_certificate(
            acceptances, result=self._consensus,
            identity_pubkeys=self._session.identity_pubkeys,
            threshold=self._session.threshold)
        selected = _checked_selected(message["selected_signer_ids"],
                                     acceptors, self._session.threshold)
        if self.oracle_id not in selected:
            raise Round0TransportError(
                "offer does not select this oracle; it signs nothing")
        unsigned = self._session.unsigned_from(
            self._consensus, acceptances,
            breaker_active=breaker_active, now=now)
        if message["unsigned"] != unsigned:
            raise Round0TransportError(
                "offered v3 fields are not the fields this oracle "
                "derived from its own Round 0 consensus; one changed "
                "cent, root, window or vault collects no partials")
        self._unsigned, self._selected = unsigned, selected
        return unsigned, selected

    def signing_participant(self, public, signer):
        """The ``coordinator.SigningParticipant`` for the verified offer.

        Bound to the v3 message hash and the Round 0 session id: the
        FROST wire itself carries no price, so this binding is what
        makes its commitments and partials v3-only.
        """
        if self._unsigned is None:
            raise Round0TransportError("no verified signing offer")
        if public.group_pubkey != \
                self._session.tier_pubkeys[self._session.tier]:
            raise Round0TransportError(
                "group public parameters are not the pinned tier key")
        return signing.SigningParticipant(
            self._session.tier, public,
            bytes.fromhex(self._session.session_id),
            attestation_v3.message_hash_v3(self._unsigned),
            self._selected, signer)

    def receive_attestation_result_frame(self, frame, *,
                                         breaker_active, now):
        message = self._receive(frame, "attestation_result")
        attestation = message["attestation"]
        if self._unsigned is None or not isinstance(attestation, dict) \
                or {k: v for k, v in attestation.items()
                    if k != "signature"} != self._unsigned:
            raise Round0TransportError(
                "result fields are not the fields this oracle signed")
        verdict = attestation_v3.verify_attestation_v3(
            attestation, tier_pubkeys=self._session.tier_pubkeys,
            breaker_active=breaker_active, now=now,
            expected_vault_id=self._session.vault_id)
        if not verdict.accepted:
            raise Round0TransportError(
                f"result does not verify: {verdict.reason} {verdict.detail}")
        return attestation


def signing_coordinator(session, offer, public, *, deadline, clock=None):
    """The ``coordinator.SigningCoordinator`` matching a verified offer.

    Kept beside the oracle's participant builder so both sides bind
    the same session id and message hash by construction; each side
    still checks the other's frames through ``coordinator.py``.
    """
    if offer.get("type") != "signing_offer" \
            or offer.get("session_id") != session.session_id:
        raise Round0TransportError("offer is not this session's")
    if public.group_pubkey != session.tier_pubkeys[session.tier]:
        raise Round0TransportError(
            "group public parameters are not the pinned tier key")
    kwargs = {} if clock is None else {"clock": clock}
    return signing.SigningCoordinator(
        session.tier, public, bytes.fromhex(session.session_id),
        attestation_v3.message_hash_v3(offer["unsigned"]),
        tuple(offer["selected_signer_ids"]), deadline=deadline, **kwargs)

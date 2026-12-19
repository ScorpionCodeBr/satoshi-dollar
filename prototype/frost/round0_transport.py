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
6. **A dead or malicious coordinator is replaced, never trusted
   harder** (``CoordinatorSuccession``, driven over sockets by
   ``round0_socket.py``).  The decision, with its numbers: the
   roster pins an ordered list of coordinator identities, epoch 0
   being the primary (id 0) and each standby a further pinned
   identity holding no oracle share (ids 1..7 are refused in the
   plan); three epochs are the recommended shape -- two coordinator
   failures tolerated, the same ``f = 2`` budget the 5-of-7 tier
   already assumes -- and eight is a sanity cap, because freshness
   is the real bound (600 s normal, 180 s stress, and one epoch
   failing by silence costs about one phase deadline, so the stress
   tier needs shorter deadlines to afford the same epochs).  The
   epoch is the position of the *authenticated* coordinator
   identity in that pinned order; it is never a wire field, so
   there is no epoch claim to forge -- a peer is its pinned key or
   the handshake fails, and an envelope carrying an ``epoch`` field
   is refused by the exact-field rule.  An oracle's epoch is
   monotonic: it may re-handshake the same epoch (a restart of the
   same key) but never an earlier one, so a replaced coordinator
   that comes back is refused before any socket is opened.  There
   is no coordinator-to-coordinator state transfer and no channel
   between them to trust: the replacement rebuilds its state from
   the oracles, who re-frame their *identical* signed proposal and,
   when the relayed set still recomputes to the burned
   ``(evidence_root, price)``, their identical burned acceptance on
   the fresh channel.  Committed state never regresses: a set that
   recomputes to a different root is refused outright (the original
   consensus object is kept), the verified unsigned fields never
   change, the selected signer set freezes the moment a FROST
   participant exists, and that participant is minted at most once
   per session -- a replacement therefore collects the identical
   nonce commitment, regenerates the byte-identical round-2 request
   if it relays the identical list, and receives the identical
   partial, while a different round-2 list after signing is refused
   by ``coordinator.py`` exactly as in one epoch.  The offer now
   goes to every acceptor, selected or not, so every oracle learns
   the verified fields and can wait for the result instead of
   guessing whether an epoch finished; only a selected oracle can
   mint a participant.  Split brain is fail-closed by those same
   rules, not by an election: one channel per oracle, monotonic
   epochs, the durable single-acceptance burn and quorum
   intersection mean two coordinators serving different views can
   at most leave the session with no quorum certificate (liveness,
   retried next window), never with two conflicting certificates
   or two partials under one nonce pair from an honest signer.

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
rotation between them, is not exercised here.  Coordinator
replacement recovers a crash, silence or a malicious relay only
while the committed state stays compatible: a coordinator that
first splits the views so no root can collect a certificate has
poisoned that window, and the honest outcome is no attestation and
the next window, never a second acceptance.  Which addresses serve
which epoch, and that every oracle pins the same succession order
(the roster digest binds the keys, not their order), is deployment
configuration this module cannot check; disagreeing orders cost
liveness, not safety.  Peer gossip between the pinned oracles is
``round0_gossip.py`` (2026-12-18); this module's coordinator path
is unchanged by it, and both paths share the one judging function.
An oracle process that
restarts mid-session is resumed from the burn store's committed
state (below), with one deliberate exception: a FROST participant
minted before the crash is never re-minted, because nonce secrets
are never persisted -- that window may die, it does not sign twice.
The 10 bps coherence band
remains policy, not measured venue behaviour; nothing here measures
a venue.
Pure-Python crypto, not constant-time, not audited.

Durable restart (2026-12-18).  Every committed step is persisted in
the mandatory burn store *before* the bytes it justifies are
released: the epoch before the hello, the signed proposal before
its frame, the judged set and burned acceptance before the
acceptance frame, the verified unsigned fields and signer set
before the offer is answered, and the participant-minted mark --
with the nonce commitment durably burned, which this path never
did before -- before the participant is handed out.  A fresh
``Round0Oracle`` over the same store therefore resumes instead of
starting over: it cannot equivocate against itself with a revised
candle, cannot speak to a replaced coordinator again, cannot move
a signer set frozen by a minted participant, and two live copies
cannot diverge, because the store checks each save against what is
already committed.  Restore trusts nothing from disk: the checksum
is unkeyed, so the proposal and acceptance are re-verified against
the pinned keys, consensus is recomputed from the judged set, and
the acceptance must match the durable burn.  The unsigned fields
are restored only as a commitment to compare against -- signing
still needs a fresh offer verified in this process, so freshness
and the quorum certificate are re-checked after every restart.
Crash windows, honestly: a crash between the acceptance burn and
the state save leaves the burn standing, and re-judging the same
set re-derives the identical acceptance while a different root is
refused by the burn; a crash after the minted mark but before the
partial was delivered loses that window (no acknowledgement wire
exists to learn otherwise), and the next window is the retry.
Rolling the store and its anchor back together still un-commits,
exactly as it un-burns; no external witness is claimed.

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
    "Round0Oracle", "CoordinatorSuccession",
    "decode_round0_message", "encode_round0_message",
    "signing_coordinator",
    "WIRE_TAG", "MAX_WIRE_BYTES", "MAX_COORDINATOR_EPOCHS",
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
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        # RecursionError included, measured 2026-12-18: 30,000
        # nested arrays inside the 64 KiB cap escaped as a traceback
        # type no caller was told to expect, where every other
        # decoder in this tree already refuses it by name.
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

    def consensus_from(self, proposals, *, verified=None):
        # ``verified`` is the calling actor's own signature memo,
        # never the session's: a session object is shared between
        # roles in emulation, and a shared memo would blur whose
        # verification happened (``signature_memo.py``).
        return pc.select_consensus(
            proposals, session_id=self.session_id,
            twap_start=self.twap_start, twap_end=self.twap_end,
            identity_pubkeys=self.identity_pubkeys,
            threshold=self.threshold, band_bps=self.band_bps,
            verified=verified)

    def unsigned_from(self, consensus, acceptances, *,
                      breaker_active, now, verified=None):
        return attestation_v3.unsigned_attestation_v3(
            tier=self.tier, tier_pubkeys=self.tier_pubkeys,
            vault_id=self.vault_id,
            attestation_type=self.attestation_type,
            consensus=consensus, acceptances=acceptances,
            identity_pubkeys=self.identity_pubkeys,
            breaker_active=breaker_active, now=now,
            verified=verified)


#: Sanity cap on succession length.  Three epochs (primary plus two
#: standbys, the 5-of-7 tier's f = 2 budget) is the recommended
#: shape; freshness, not this number, is what really bounds epochs.
MAX_COORDINATOR_EPOCHS = 8


@dataclass(frozen=True)
class CoordinatorSuccession:
    """The pinned coordinator order; an epoch is a position in it.

    Epoch 0 is the primary coordinator (id 0); every standby is a
    further identity the roster must pin, never an oracle id -- a
    coordinator holding a share or an oracle identity key would blur
    the one separation the relay design relies on, and a dual-role
    oracle could not even open a channel to itself.  The epoch is
    derived from the handshake-authenticated identity, never read
    from the wire, so it cannot be claimed, only held.  The default
    single epoch is exactly the pre-replacement behaviour.
    """

    coordinator_ids: tuple = (auth.COORDINATOR_ID,)

    def __post_init__(self):
        ids = self.coordinator_ids
        if isinstance(ids, list):
            ids = tuple(ids)
            object.__setattr__(self, "coordinator_ids", ids)
        if not isinstance(ids, tuple) \
                or not 1 <= len(ids) <= MAX_COORDINATOR_EPOCHS \
                or not all(_is_int(i) and 0 <= i <= 0xFFFFFFFF
                           for i in ids):
            raise Round0TransportError(
                f"succession must be 1..{MAX_COORDINATOR_EPOCHS} "
                "coordinator ids")
        if ids[0] != auth.COORDINATOR_ID:
            raise Round0TransportError(
                "epoch 0 is the pinned primary coordinator, id 0")
        if len(set(ids)) != len(ids):
            raise Round0TransportError(
                "succession ids must be distinct; one key is one epoch")
        oracles = sorted(set(ids) & set(_ORACLE_IDS))
        if oracles:
            raise Round0TransportError(
                f"oracle id(s) {oracles} cannot coordinate; the relay "
                "holds no share and no oracle identity key")

    def __len__(self):
        return len(self.coordinator_ids)

    def id_at(self, epoch):
        if not _is_int(epoch) or not 0 <= epoch < len(self):
            raise Round0TransportError(
                f"epoch {epoch!r} is outside the succession of "
                f"{len(self)} epoch(s); there is no coordinator "
                "beyond the pinned order")
        return self.coordinator_ids[epoch]

    def epoch_of(self, coordinator_id):
        if coordinator_id not in self.coordinator_ids:
            raise Round0TransportError(
                f"identity {coordinator_id!r} is not in the pinned "
                "succession; a pinned key is not a mandate to relay")
        return self.coordinator_ids.index(coordinator_id)


def _succession(succession):
    if succession is None:
        return CoordinatorSuccession()
    if not isinstance(succession, CoordinatorSuccession):
        raise Round0TransportError(
            "succession must be a CoordinatorSuccession")
    return succession


def _check_roster(session, roster, succession):
    """The transport roster and the evidence roster are one roster."""
    if not isinstance(roster, auth.Roster):
        raise Round0TransportError("roster must be an auth_transport.Roster")
    for coordinator_id in succession.coordinator_ids:
        if coordinator_id not in roster:
            raise Round0TransportError(
                f"roster pins no key for coordinator {coordinator_id} "
                f"(epoch {succession.epoch_of(coordinator_id)}); a "
                "standby nobody pinned is an impostor with a title")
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

    def __init__(self, session, identity, roster, *, endpoint=None,
                 succession=None):
        self._succession = _succession(succession)
        # Raises unless this identity holds a place in the pinned
        # order; which epoch this relay is, is then a fact about its
        # key, not a parameter it could lie about.
        self._epoch = self._succession.epoch_of(identity.participant_id)
        self._coordinator_id = identity.participant_id
        _check_roster(session, roster, self._succession)
        self._session = session
        self._endpoint, self._endpoint_claim_token = \
            auth._adapter_endpoint(identity, roster, endpoint, self)
        self._channels = {}
        self._proposals = {}      # oracle_id -> [records]
        self._acceptances = {}    # oracle_id -> [records]
        self._unsigned = None
        self._result_verdict = None   # (exact inputs, verdict), one entry
        # This coordinator's own bounded signature memo: records
        # verified at ingest are not paid again -- the certificate
        # twice -- when the offer is built (``SLOT_BUDGET.md``).
        self._verified = pc.VerifiedSignatures()

    @property
    def session(self):
        return self._session

    @property
    def epoch(self):
        return self._epoch

    @property
    def coordinator_id(self):
        return self._coordinator_id

    @property
    def succession(self):
        return self._succession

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
                identity_pubkeys=self._session.identity_pubkeys,
                verified=self._verified):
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
        return self._session.consensus_from(list(self.proposals),
                                         verified=self._verified)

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
                identity_pubkeys=self._session.identity_pubkeys,
                verified=self._verified):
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
            threshold=self._session.threshold,
            verified=self._verified)
        selected = _checked_selected(selected_signer_ids, acceptors,
                                     self._session.threshold)
        self._unsigned = self._session.unsigned_from(
            consensus, list(self.acceptances),
            breaker_active=breaker_active, now=now,
            verified=self._verified)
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
        # Verified once per exact inputs, not once per peer: seven
        # identical verifications were 1.000 CPU seconds of the
        # result broadcast (slot_deadlines.py).  The key is the
        # canonical attestation plus every other input, so a
        # tampered field, another instant or the breaker moving
        # is verified in full; one entry, never a cache a sender
        # can grow.
        try:
            key = (json.dumps(attestation, sort_keys=True,
                              separators=(",", ":")),
                   bool(breaker_active), now)
        except (TypeError, ValueError):
            key = None      # unserialisable: verified, never memoised
        if key is None or self._result_verdict is None \
                or self._result_verdict[0] != key:
            self._result_verdict = (key, attestation_v3
                .verify_attestation_v3(
                    attestation, tier_pubkeys=self._session.tier_pubkeys,
                    breaker_active=breaker_active, now=now,
                    expected_vault_id=self._session.vault_id))
        verdict = self._result_verdict[1]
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
                 endpoint=None, succession=None):
        if identity.participant_id not in _ORACLE_IDS:
            raise Round0TransportError("oracle identity must be 1..7")
        if burn_store is None or not all(callable(
                getattr(burn_store, name, None)) for name in (
                    "burn_acceptance", "burn_nonce_commitment",
                    "round0_session", "save_round0_session", "snapshot")):
            raise Round0TransportError(
                "a durable burn store with committed Round 0 state is "
                "required; an oracle that can forget an acceptance "
                "can accept two roots, and one that forgets its "
                "proposal can equivocate against itself")
        self._succession = _succession(succession)
        _check_roster(session, roster, self._succession)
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
        self._epoch = None          # highest epoch ever attempted
        self._proposal = None
        self._consensus = None
        self._acceptance = None
        self._unsigned = None
        self._committed_unsigned = None
        self._selected = None
        self._participant = None
        self._minted = False
        self._peer_acceptances = []
        self._peer_proposals = []
        # This oracle's own bounded signature memo, minted before
        # the restore so the records the restore re-verifies are
        # not paid again by the first offer (``SLOT_BUDGET.md``).
        self._verified = pc.VerifiedSignatures()
        self._restore()

    def _persist(self, **fields):
        self._burn_store.save_round0_session(
            self._session.session_id, fields)

    def _restore(self):
        """Resume committed state, re-verifying everything signed.

        The store checksum is unkeyed, so disk is a claim, not a
        fact: signatures against the pinned keys, consensus
        recomputed, the acceptance matched against the durable
        burn.  Anything inconsistent refuses construction -- an
        oracle that cannot prove what it already released must not
        release anything else in this session.
        """
        state = self._burn_store.round0_session(self._session.session_id)
        if not state:
            return
        bad = Round0TransportError(
            "stored Round 0 state does not re-verify; refusing to "
            "resume a session whose released records cannot be proved")
        if not isinstance(state, dict) or not set(state) <= {
                "epoch", "proposal", "judged_proposals", "acceptance",
                "unsigned", "selected", "participant_minted",
                "peer_acceptances", "peer_proposals"}:
            raise bad
        if "peer_proposals" in state:
            # Disk is a claim here too: every record re-verified
            # under the pinned keys for this session and window
            # (the size cap rides in that verifier), at most two
            # claims per oracle, in the one bounded form the writer
            # produces -- a tampered price, a foreign session, a
            # third claim or a duplicate dressed as evidence all
            # refuse construction, checksum or no checksum.
            held = state["peer_proposals"]
            if not isinstance(held, list) \
                    or len(held) > len(_ORACLE_IDS) \
                    * _MAX_RECORDS_PER_ORACLE \
                    or not all(pc.verify_proposal(
                        r, session_id=self._session.session_id,
                        twap_start=self._session.twap_start,
                        twap_end=self._session.twap_end,
                        identity_pubkeys=self._session.identity_pubkeys,
                        verified=self._verified)
                        for r in held) \
                    or self._bounded_proposals(held) != held:
                raise bad
            self._peer_proposals = [dict(r) for r in held]
        if "peer_acceptances" in state:
            held = state["peer_acceptances"]
            if not isinstance(held, list) \
                    or len(held) > len(_ORACLE_IDS) \
                    * _MAX_RECORDS_PER_ORACLE \
                    or not all(pc.verify_acceptance(
                        r, session_id=self._session.session_id,
                        identity_pubkeys=self._session.identity_pubkeys,
                        verified=self._verified)
                        for r in held) \
                    or self._bounded_acceptances(held) != held:
                raise bad
            self._peer_acceptances = [dict(r) for r in held]
        if "epoch" in state:
            self._succession.id_at(state["epoch"])   # in the order, or raise
            self._epoch = state["epoch"]
        if "proposal" in state:
            proposal = state["proposal"]
            if not isinstance(proposal, dict) \
                    or proposal.get("oracle_id") != self.oracle_id \
                    or not pc.verify_proposal(
                        proposal, session_id=self._session.session_id,
                        twap_start=self._session.twap_start,
                        twap_end=self._session.twap_end,
                        identity_pubkeys=self._session.identity_pubkeys,
                verified=self._verified):
                raise bad
            self._proposal = proposal
        if ("judged_proposals" in state) != ("acceptance" in state):
            raise bad
        if "acceptance" in state:
            judged, acceptance = (state["judged_proposals"],
                                  state["acceptance"])
            if self._proposal is None or not isinstance(judged, list) \
                    or len(judged) > len(_ORACLE_IDS) \
                    * _MAX_RECORDS_PER_ORACLE \
                    or self._proposal not in judged:
                raise bad
            try:
                consensus = self._session.consensus_from(judged, verified=self._verified)
            except Exception as exc:
                raise bad from exc
            burned = self._burn_store.snapshot()["payload"][
                "acceptances"].get(self._session.session_id)
            if not pc.verify_acceptance(
                    acceptance, session_id=self._session.session_id,
                    identity_pubkeys=self._session.identity_pubkeys,
                    verified=self._verified) \
                    or acceptance["oracle_id"] != self.oracle_id \
                    or (acceptance["evidence_root"],
                        acceptance["price_usd_cents"]) != (
                            consensus.evidence_root,
                            consensus.price_usd_cents) \
                    or burned != {"evidence_root": consensus.evidence_root,
                                  "price_usd_cents":
                                      consensus.price_usd_cents}:
                raise bad
            self._consensus, self._acceptance = consensus, acceptance
        if "unsigned" in state or "selected" in state:
            unsigned, selected = state.get("unsigned"), state.get("selected")
            if self._consensus is None or not isinstance(unsigned, dict) \
                    or not isinstance(selected, list) \
                    or selected != sorted(set(selected)) \
                    or not self._session.threshold <= len(selected) \
                    <= len(_ORACLE_IDS) \
                    or not all(_is_int(i) and i in _ORACLE_IDS
                               for i in selected):
                raise bad
            # A commitment to compare a fresh offer against, never
            # signable by itself: _unsigned stays None until an offer
            # is verified in this process.
            self._committed_unsigned = unsigned
            self._selected = tuple(selected)
        if "participant_minted" in state:
            if state["participant_minted"] is not True \
                    or self._selected is None \
                    or self.oracle_id not in self._selected:
                raise bad
            self._minted = True

    @property
    def oracle_id(self):
        return self._identity.participant_id

    @property
    def session(self):
        return self._session

    @property
    def consensus(self):
        return self._consensus

    @property
    def channel(self):
        return self._channel

    @property
    def epoch(self):
        """Highest epoch attempted, or None before the first."""
        return self._epoch

    @property
    def succession(self):
        return self._succession

    @property
    def proposal(self):
        return None if self._proposal is None else dict(self._proposal)

    @property
    def acceptance(self):
        return None if self._acceptance is None \
            else dict(self._acceptance)

    @property
    def peer_acceptances(self):
        return tuple(dict(r) for r in self._peer_acceptances)

    @property
    def peer_proposals(self):
        return tuple(dict(r) for r in self._peer_proposals)

    @staticmethod
    def _bounded_acceptances(records):
        """At most two claims per oracle, smallest signature each.

        Two different claims are complete double-acceptance
        evidence; a third is storage.  Deterministic order, so a
        restored store can be checked byte for byte.
        """
        claims = {}
        for record in records:
            key = (record["oracle_id"], record["evidence_root"],
                   record["price_usd_cents"])
            held = claims.get(key)
            if held is None or record["signature"] < held["signature"]:
                claims[key] = dict(record)
        out = []
        for oracle_id in _ORACLE_IDS:
            mine = sorted((r for r in claims.values()
                           if r["oracle_id"] == oracle_id),
                          key=lambda r: (r["evidence_root"],
                                         r["price_usd_cents"]))
            out.extend(mine[:_MAX_RECORDS_PER_ORACLE])
        return out

    @staticmethod
    def _proposal_claim(record):
        return (record["oracle_id"], json.dumps(
            {k: v for k, v in record.items() if k != "signature"},
            sort_keys=True, separators=(",", ":")).encode())

    @classmethod
    def _bounded_proposals(cls, records):
        """At most two claims per oracle, smallest signature each.

        Two different claims are the complete equivocation proof; a
        third is storage.  Deterministic order -- oracle, then the
        unsigned claim bytes -- so a restored store can be checked
        byte for byte, exactly as for acceptances.
        """
        claims = {}
        for record in records:
            key = cls._proposal_claim(record)
            held = claims.get(key)
            if held is None or record["signature"] < held["signature"]:
                claims[key] = dict(record)
        out = []
        for oracle_id in _ORACLE_IDS:
            mine = sorted((r for r in claims.values()
                           if r["oracle_id"] == oracle_id),
                          key=cls._proposal_claim)
            out.extend(mine[:_MAX_RECORDS_PER_ORACLE])
        return out

    @staticmethod
    def _grow(held_records, records, bounded, claim):
        """Evidence only grows, and only into a free slot.

        Claims already held are never displaced by later ones, and
        an oracle at two claims gains no third -- the burn store
        refuses a shrinking list outright, this keeps the honest
        path inside it.  A smaller re-signature of a held claim
        still converges, because the evidence root commits to
        signature bytes.
        """
        held_claims = {claim(r) for r in held_records}
        counts = {i: sum(1 for c in held_claims if c[0] == i)
                  for i in _ORACLE_IDS}
        fresh = []
        for record in bounded(records):
            if claim(record) in held_claims:
                fresh.append(record)
            elif counts[record["oracle_id"]] < _MAX_RECORDS_PER_ORACLE:
                counts[record["oracle_id"]] += 1
                fresh.append(record)
        return bounded(held_records + fresh)

    def note_peer_acceptances(self, records):
        """Keep verified acceptances learned from peers, durably.

        Measured before this existed (2026-12-18): with acceptances
        collected only by the coordinator, one that hid oracle 7's
        second, rival-root acceptance got its offer accepted --
        the certificate check refuses that set only with the record
        in hand -- and one that presented 4 of 7 existing
        acceptances left the oracle unable to tell a quorum existed
        at all.  Records noted here are signature-checked under the
        pinned keys for this session (a forged or off-session one
        refuses the whole batch, nothing is kept), bounded, and
        persisted beside the burn, so a restart does not un-learn
        them; ``receive_signing_offer_frame`` judges the union of
        these and whatever the coordinator presents.  A coordinator
        can still withhold an offer entirely -- liveness, the next
        pinned epoch -- but it cannot edit the evidence this oracle
        already holds.  Returns the records now held.
        """
        records = list(records)
        # A record byte-identical to one already verified into the
        # store is not re-verified: the window persists on every
        # change, and pure-Python signatures are the expensive part.
        # Anything one byte different verifies in full.
        if len(records) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE \
                or not all(r in self._peer_acceptances
                           or pc.verify_acceptance(
                               r, session_id=self._session.session_id,
                               identity_pubkeys=(
                                   self._session.identity_pubkeys),
                               verified=self._verified)
                           for r in records):
            raise Round0TransportError(
                "peer acceptances must be a bounded list of records "
                "that verify for this session under the pinned keys; "
                "nothing unverified is kept, and no batch is half-kept")
        merged = self._grow(
            self._peer_acceptances, records, self._bounded_acceptances,
            lambda r: (r["oracle_id"], r["evidence_root"],
                       r["price_usd_cents"]))
        if merged != self._peer_acceptances:
            self._persist(peer_acceptances=merged)
            self._peer_acceptances = merged
        return self.peer_acceptances

    def note_peer_proposals(self, records):
        """Keep verified proposals learned from peers, durably.

        The proposal half of ``note_peer_acceptances``, measured
        before it existed (2026-12-18 probe): a node holding all
        seven proposals plus oracle 7's equivocating second record
        restarted with exactly one proposal, its own, missing
        (2, 3, 4, 5, 6, 7) and the equivocation proof gone --
        evidence only it had seen died with the process, and a set
        complete but never quiet, judged after the window, could
        not be re-served by the restart that burned from it.
        Records noted here are signature-checked under the pinned
        keys for this session and window, size cap included (a
        forged, foreign or oversize one refuses the whole batch,
        nothing is kept), bounded at two claims per oracle, and
        persisted beside the burn in the same file, so the burn
        and the evidence around it are not separable by restoring
        one file without the other.  Restore re-verifies every
        record; the store's unkeyed checksum is never the defence.
        Returns the records now held.
        """
        records = list(records)
        if len(records) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE \
                or not all(r in self._peer_proposals
                           or pc.verify_proposal(
                               r, session_id=self._session.session_id,
                               twap_start=self._session.twap_start,
                               twap_end=self._session.twap_end,
                               identity_pubkeys=(
                                   self._session.identity_pubkeys),
                               verified=self._verified)
                           for r in records):
            raise Round0TransportError(
                "peer proposals must be a bounded list of records "
                "that verify for this session under the pinned keys; "
                "nothing unverified is kept, and no batch is half-kept")
        merged = self._grow(self._peer_proposals, records,
                            self._bounded_proposals,
                            self._proposal_claim)
        if merged != self._peer_proposals:
            self._persist(peer_proposals=merged)
            self._peer_proposals = merged
        return self.peer_proposals

    def begin_handshake(self, epoch=None, context_id=None,
                        ephemeral_secret=None):
        """Handshake to one epoch's pinned coordinator identity.

        ``epoch=None`` is epoch 0 first, then the current epoch
        again (a restart of the same key).  An earlier epoch is
        refused here, before any socket exists: once this oracle
        has moved to a replacement, the replaced coordinator cannot
        come back and collect anything, however alive it turns out
        to be.  One channel at a time -- abandon the old one first,
        so an oracle is never in two coordinators' sessions at once.
        """
        if self._pending is not None or self._channel is not None:
            raise Round0TransportError(
                "a channel or handshake is already live; "
                "abandon_channel() before re-handshaking")
        if epoch is None:
            epoch = 0 if self._epoch is None else self._epoch
        coordinator_id = self._succession.id_at(epoch)
        if self._epoch is not None and epoch < self._epoch:
            raise Round0TransportError(
                f"epoch {epoch} is behind this oracle's epoch "
                f"{self._epoch}; epochs are monotonic and a replaced "
                "coordinator is never spoken to again")
        self._pending = self._endpoint.initiate(
            coordinator_id, context_id=context_id,
            ephemeral_secret=ephemeral_secret)
        try:
            self._persist(epoch=epoch)   # before the hello is released
        except Exception:
            self._pending = None
            raise
        self._epoch = epoch
        return self._pending.hello

    def abandon_channel(self):
        """Drop the channel or pending handshake; keep every record.

        The proposal, the burned consensus and acceptance, the
        verified offer and the FROST participant all survive: they
        are the committed state a replacement must be compatible
        with, not connection state to be forgotten with the socket.
        """
        if self._channel is not None:
            self._channel.close()
        self._channel = None
        self._pending = None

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
        self.sign_proposal(closes_cents, sources)
        return self.identical_proposal_frame()

    def sign_proposal(self, closes_cents, sources):
        """Sign and durably commit the proposal; return the record.

        Channel-free, for the peer-gossip path (``round0_gossip.py``):
        an oracle cut off from every coordinator still has exactly
        one proposal, committed before it is released to anyone, and
        the coordinator path above is this same record framed.
        """
        if self._proposal is not None:
            raise Round0TransportError(
                "this oracle already proposed in this session; a second "
                "different proposal is equivocation, not a retry")
        proposal = pc.make_proposal(
            identity_secret=self._identity.secret,
            oracle_id=self.oracle_id, session_id=self._session.session_id,
            closes_cents=closes_cents, sources=sources,
            twap_start=self._session.twap_start,
            twap_end=self._session.twap_end)
        # Durable before released: a crash after this frame must find
        # the identical proposal waiting, not a blank oracle free to
        # sign a revised candle and equivocate against itself.  A
        # second live copy is refused by the store, unassigned here.
        self._persist(proposal=proposal)
        self._proposal = proposal
        return dict(proposal)

    def identical_proposal_frame(self):
        """The already-signed proposal, framed on the current channel.

        What a replacement coordinator is offered: the identical
        record under fresh channel keys and sequence numbers, never
        a re-signing -- a second different proposal would be
        equivocation, and even a re-signed identical claim would be
        a second signed record nobody needs.
        """
        if self._proposal is None:
            raise Round0TransportError("no proposal signed yet")
        return self._require_channel().send(encode_round0_message(
            _envelope(self._session, "proposal", proposal=self._proposal)))

    def receive_proposal_set_frame(self, frame):
        """Judge the relayed set; return the acceptance frame.

        Consensus is recomputed here from signed records; the set
        must carry this oracle's own exact proposal, and the
        acceptance is durably burned before it is signed.  In a
        later epoch the set must additionally recompute to the
        burned ``(evidence_root, price)``: a replacement relaying a
        view that would move this oracle to another root is refused
        with the original consensus kept, and a compatible view is
        answered with the identical burned acceptance record, never
        a re-burn or a re-signing.
        """
        message = self._receive(frame, "proposal_set")
        self.judge_proposal_set(message["proposals"])
        return self._require_channel().send(encode_round0_message(
            _envelope(self._session, "acceptance",
                      acceptance=self._acceptance)))

    def judge_proposal_set(self, proposals):
        """Judge a set however it arrived; return the acceptance.

        The one judging path: the coordinator's relayed set and a
        set converged over peer gossip (``round0_gossip.py``) pass
        the identical checks -- bounded, carrying this oracle's own
        exact proposal, consensus recomputed here, burn before
        signing, a different root than the burned one refused with
        the original kept.  Gossip therefore adds a way for evidence
        to arrive, never a second, weaker way to accept it.
        """
        if not isinstance(proposals, list) \
                or len(proposals) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE:
            raise Round0TransportError("proposal set is not a bounded list")
        if self._proposal is None:
            raise Round0TransportError("propose before judging a set")
        if self._proposal not in proposals:
            raise Round0TransportError(
                "the relayed set does not carry this oracle's own exact "
                "proposal; silent exclusion is refused, not accepted")
        candidate = self._session.consensus_from(proposals, verified=self._verified)
        if self._consensus is not None:
            if (candidate.evidence_root, candidate.price_usd_cents) != (
                    self._consensus.evidence_root,
                    self._consensus.price_usd_cents):
                raise Round0TransportError(
                    "this coordinator's set recomputes to a different "
                    "root than the one this oracle durably burned; "
                    "committed state does not regress for a "
                    "replacement, and no second acceptance exists")
            # Compatible view (the root commits to the selected
            # proposals, so the price and sources are the burned
            # ones too); keep the original consensus object.
        else:
            acceptance = pc.make_acceptance(
                identity_secret=self._identity.secret,
                oracle_id=self.oracle_id, result=candidate,
                burn_store=self._burn_store)
            self._persist(judged_proposals=proposals,
                          acceptance=acceptance)
            self._consensus, self._acceptance = candidate, acceptance
        return dict(self._acceptance)

    def receive_signing_offer_frame(self, frame, *, breaker_active, now):
        """Verify the offer against this oracle's own consensus.

        Returns ``(unsigned, selected_signer_ids)``; anything else
        raises before a signing participant can exist.  Every
        acceptor is offered the same fields, selected or not, so
        each oracle can tell a finished epoch from a dead one and
        verify the result; only a selected oracle can mint a
        participant.  Across epochs the unsigned fields never
        change (they are derived from the burned consensus), and
        the selected set may still move only while no FROST
        participant exists -- after that a different set is a
        different signing session under a published nonce
        commitment, and is refused.
        """
        if self._consensus is None:
            raise Round0TransportError("no consensus judged yet")
        message = self._receive(frame, "signing_offer")
        acceptances = message["acceptances"]
        if not isinstance(acceptances, list) \
                or len(acceptances) > len(_ORACLE_IDS) * _MAX_RECORDS_PER_ORACLE:
            raise Round0TransportError("acceptances are not a bounded list")
        # The union, never the coordinator's edit of it: a record
        # this oracle verified from a peer -- a double acceptance
        # above all -- is judged here whether or not the offer
        # presents it, and acceptances the coordinator suppresses
        # still count from the store.  Unverified offered records
        # are ignored by the certificate check exactly as before.
        acceptances = acceptances + [r for r in self._peer_acceptances
                                     if r not in acceptances]
        acceptors = pc.verify_quorum_certificate(
            acceptances, result=self._consensus,
            identity_pubkeys=self._session.identity_pubkeys,
            threshold=self._session.threshold,
            verified=self._verified)
        selected = _checked_selected(message["selected_signer_ids"],
                                     acceptors, self._session.threshold)
        if self.oracle_id not in acceptors:
            raise Round0TransportError(
                "the certificate in this offer does not carry this "
                "oracle's acceptance; it is not this oracle's epoch")
        unsigned = self._session.unsigned_from(
            self._consensus, acceptances,
            breaker_active=breaker_active, now=now,
            verified=self._verified)
        if message["unsigned"] != unsigned:
            raise Round0TransportError(
                "offered v3 fields are not the fields this oracle "
                "derived from its own Round 0 consensus; one changed "
                "cent, root, window or vault collects no partials")
        if self._committed_unsigned is not None \
                and unsigned != self._committed_unsigned:
            raise Round0TransportError(
                "verified v3 fields do not change across epochs "
                "or restarts")
        if self._minted and selected != self._selected:
            raise Round0TransportError(
                f"a FROST participant already exists for signer set "
                f"{list(self._selected)}; a replacement offering "
                f"{list(selected)} is asking for a second signing "
                "session under one nonce pair, and is refused")
        self._persist(unsigned=unsigned, selected=list(selected))
        self._unsigned = self._committed_unsigned = unsigned
        self._selected = selected
        return unsigned, selected

    def signing_participant(self, public, signer):
        """The ``coordinator.SigningParticipant`` for the verified offer.

        Bound to the v3 message hash and the Round 0 session id: the
        FROST wire itself carries no price, so this binding is what
        makes its commitments and partials v3-only.  Minted at most
        once per session: a replacement epoch gets this same
        participant -- the identical commitment, the identical
        partial for the identical round-2 list, refusal for any
        other -- never a fresh nonce pair for the same message.
        """
        if self._unsigned is None:
            raise Round0TransportError("no verified signing offer")
        if self.oracle_id not in self._selected:
            raise Round0TransportError(
                "the verified offer does not select this oracle; "
                "it signs nothing")
        if public.group_pubkey != \
                self._session.tier_pubkeys[self._session.tier]:
            raise Round0TransportError(
                "group public parameters are not the pinned tier key")
        if self._participant is None:
            if self._minted:
                raise Round0TransportError(
                    "a FROST participant was already minted for this "
                    "session before a restart; nonce secrets are never "
                    "persisted, so it is not re-minted under a fresh "
                    "or an identical pair -- this window may die, it "
                    "does not sign twice")
            participant = signing.SigningParticipant(
                self._session.tier, public,
                bytes.fromhex(self._session.session_id),
                attestation_v3.message_hash_v3(self._unsigned),
                self._selected, signer)
            # The raw commitment points, not the session-bound wire:
            # the identical caller-injected pair in another session
            # must burn to the identical refusal.  Burned and marked
            # before the participant is handed out.
            commitment = signer.commitment()
            self._burn_store.burn_nonce_commitment(
                bytes([commitment.signer_id]) + commitment.hiding
                + commitment.binding)
            self._persist(participant_minted=True)
            self._minted = True
            self._participant = participant
        return self._participant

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

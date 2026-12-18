"""Window agreement over the authenticated channels, before Round 0.

``window_agreement.py`` closed the protocol half of the boundary
split and named its residue exactly: records were dicts, no socket
carried observations or acceptances, and the 60-second stress
budget was unproven.  This module wires that protocol to the
transport that already exists -- the mutually authenticated,
sequenced, encrypt-then-MAC channels of ``auth_transport.py``, the
same channels Round 0 gossip (``round0_gossip.py``) and the v3
attestation path ride.  No new cryptography and no new trust: the
handshake pins who the peer is, ``window_agreement`` verifies every
record under the pinned identity keys, and only the verified store
is ever sent, so a relay can omit or delay but cannot forge, alter
or attribute.

Shape, and why it is smaller than gossip's.  A slot's whole
agreement evidence is at most two observations and two acceptances
per oracle (two different signed records are complete equivocation
or double-acceptance evidence; a third proves nothing new), about
thirteen kilobytes of JSON.  Anti-entropy inventories exist in
gossip because proposals are bigger and sessions longer; here one
frame carries the whole verified store, a node that missed every
push converges from a single frame from any peer that has the
records, and convergence is "exchange until no store changes".
Records travel through third oracles on purpose, as in gossip:
every receiver verifies the signature itself.

What the wiring enforces, fail-closed:

- **Pinned oracles only.**  Peers are oracles 1..7 of the pinned
  roster; a coordinator or stranger gets no channel, and sender
  identity is the handshake-derived ``channel.peer_id``, never a
  field.  Budgets (frames, malformed frames, invalid records) are
  per peer per slot and survive reconnection, the measured gossip
  lesson; exhaustion drops the peer for the slot.
- **Replay dies at the channel.**  Sequence counters refuse a
  replayed, duplicated, reordered-past-expected or tampered frame
  before any JSON is parsed; a record replayed *inside* a fresh
  frame is a byte-identical duplicate (stored once, not
  re-verified) or, for another slot, vault or set, invalid by
  agreement id and counted against the sender.
- **Bounds before work.**  Wire bytes are capped before parsing,
  integers longer than 19 digits are refused by the parser hook
  before conversion, floats and duplicate fields are refused, the
  envelope must be canonical JSON naming this agreement id, and
  each list is capped at the store's own maximum -- a longer list
  is flood, not evidence.  Signature verification, the expensive
  step, runs only on records that are not already in the store.
- **One window before any price.**  A node decides from its
  converged store, burns its single acceptance durably before
  releasing it (``window_agreement`` owns that rule), exchanges
  again, and holds a quorum certificate at the tier's threshold
  before a job may be built.  :func:`check_proposal_against_agreement`
  is the named gate on the other side: a Round 0 proposal whose
  window or tier is not the agreed one is refused by name
  (``proposal_outside_agreed_window``), so a node that skipped or
  lost the agreement cannot quietly propose in its own session.
- **Silence stays silence.**  A silent operator, split views that
  never converge, dispersion outside the boundary band, or a
  missing certificate are refusals with names, never a fallback
  window; the next slot is the retry.

Levels, labelled exactly.  The channels are real code -- real
handshakes, real frames -- and the tests carry them over both the
in-memory pipe and a real TCP loopback socket through
``socket_transport`` framing, because a frame is bytes either way.
What is *not* built here: a socket driver for the agreement window
(listen/dial cadence, deadlines, bans -- ``round0_gossip_socket.py``
is that driver for gossip, and this module's node is shaped to be
driven the same way), wiring into ``scheduled_node.run_slot`` so
the scheduled node runs the agreement before building its job, and
any wide-area or venue-fetch timing.  ``run_agreement_emulation``
is a synchronous in-memory driver for tests and measurement, not a
network.  The 60-second stress budget (a 900-second slot opens at
+60s, must start by +120s, fetch and Round 0 included) is measured
here only for the agreement's own local CPU; that number, in
``WINDOW_AGREEMENT.md``, proves nothing about wide-area rounds or
venue latency, and late remains a declared slot failure at job
build.  Signet/test design only: no mainnet, no real funds, no
token.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import auth_transport as auth  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement as wa  # noqa: E402

__all__ = [
    "WindowTransportError", "WindowAgreementNode", "AgreementRun",
    "check_proposal_against_agreement", "exchange_until_quiet",
    "run_agreement_emulation", "encode_records_message",
    "decode_records_message", "WIRE_TAG", "MAX_WIRE_BYTES",
    "MAX_FRAMES_PER_PEER", "MAX_MALFORMED_PER_PEER",
    "MAX_INVALID_RECORDS_PER_PEER", "STRESS_BUDGET_SECONDS",
]

WIRE_TAG = "SATD-WINDOW-AGREEMENT/v1"
#: The whole slot store is ~13 KB; twice that is generous, not flood.
MAX_WIRE_BYTES = 32_768
_ORACLE_IDS = tuple(range(1, tp.ORACLE_COUNT + 1))
_MAX_PER_ORACLE = 2          # two different records are the evidence
_MAX_PER_KIND = len(_ORACLE_IDS) * _MAX_PER_ORACLE
# Flood policy for one slot, stated as policy: honest convergence
# needs a handful of frames per link in either phase.
MAX_FRAMES_PER_PEER = 256
MAX_MALFORMED_PER_PEER = 8
MAX_INVALID_RECORDS_PER_PEER = 32
#: 900s slot opens +60s, latest start +120s: fetch+agreement+Round 0.
STRESS_BUDGET_SECONDS = 60
_FIELDS = {"wire", "version", "type", "agreement_id",
           "observations", "acceptances"}
_HEX = frozenset("0123456789abcdef")


class WindowTransportError(ValueError):
    """A transport rule was violated; nothing was stored or sent."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _validate_envelope(message):
    if not isinstance(message, dict) or set(message) != _FIELDS \
            or message["wire"] != WIRE_TAG \
            or not _is_int(message["version"]) or message["version"] != 1 \
            or message["type"] != "records" \
            or not isinstance(message["agreement_id"], str) \
            or len(message["agreement_id"]) != 64 \
            or not all(c in _HEX for c in message["agreement_id"]):
        raise WindowTransportError("malformed_envelope",
                                   "not the v1 window-agreement wire")
    for name in ("observations", "acceptances"):
        if not isinstance(message[name], list) \
                or len(message[name]) > _MAX_PER_KIND:
            raise WindowTransportError(
                "too_many_records",
                f"{name} holds more than {_MAX_PER_KIND} records; a "
                "slot store holds no more, so a longer list is flood, "
                "not evidence; refused by length, not verified")


def encode_records_message(message):
    _validate_envelope(message)
    wire = _canonical(message)
    if len(wire) > MAX_WIRE_BYTES:
        raise WindowTransportError("wire_too_large",
                                   "records message over the cap")
    return wire


def decode_records_message(wire):
    """Strict canonical JSON, every bound before the work it bounds."""
    if not isinstance(wire, (bytes, bytearray)) \
            or not 0 < len(wire) <= MAX_WIRE_BYTES:
        raise WindowTransportError(
            "wire_too_large",
            f"wire size outside 1..{MAX_WIRE_BYTES} bytes; refused "
            "by length before parsing")

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise WindowTransportError("malformed_wire",
                                           f"duplicate field {key!r}")
            out[key] = value
        return out

    def bounded_int(text):
        if len(text.lstrip("-")) > 19:
            raise WindowTransportError(
                "malformed_wire",
                "integer longer than 19 digits; refused before "
                "conversion, never serialised back")
        return int(text)

    def refuse(text):
        raise WindowTransportError("malformed_wire",
                                   f"non-integer number {text!r}")

    try:
        message = json.loads(bytes(wire).decode("utf-8"),
                             object_pairs_hook=no_duplicates,
                             parse_int=bounded_int,
                             parse_float=refuse, parse_constant=refuse)
    except WindowTransportError:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise WindowTransportError("malformed_wire", str(exc)) from exc
    _validate_envelope(message)
    if encode_records_message(message) != bytes(wire):
        raise WindowTransportError("malformed_wire",
                                   "wire is not canonical JSON")
    return message


def check_proposal_against_agreement(decision, proposal, *, tier):
    """The named gate: only the agreed window and tier may be proposed.

    ``proposal`` is a Round 0 proposal record (it names its own
    ``twap_start``/``twap_end``); ``tier`` is the session tier the
    proposal would enter, which the record itself does not carry.
    Anything else -- the long window after a 900-second agreement, a
    normal session under an agreed breaker, another slot -- is
    refused by name, never reinterpreted.
    """
    if not isinstance(proposal, dict) \
            or proposal.get("twap_end") != decision.twap_end \
            or proposal.get("twap_start") != \
            decision.twap_end - decision.window_seconds \
            or tier != decision.tier:
        raise wa.AgreementRefusal(
            "proposal_outside_agreed_window",
            f"the quorum agreed {decision.window_seconds}s "
            f"({decision.tier} tier) ending {decision.twap_end}; a "
            "proposal for any other window, tier or slot does not "
            "enter Round 0")
    return True


class WindowAgreementNode:
    """One oracle's verified agreement store and its peer channels.

    Its own ``AuthEndpoint`` under the pinned identity, as in
    gossip.  Only verified records are stored, only the store is
    sent, and the decision and certificate are recomputed from the
    store by ``window_agreement`` -- this class adds carriage and
    budgets, no second copy of any rule.
    """

    def __init__(self, identity, roster, *, oracle_set_id, vault_id,
                 twap_end, identity_pubkeys, burn_store=None):
        if identity.participant_id not in _ORACLE_IDS:
            raise WindowTransportError(
                "not_an_oracle",
                "agreement peers are oracles 1..7; a coordinator "
                "observes no market and gets no peer channel")
        if set(identity_pubkeys) != set(_ORACLE_IDS) \
                or identity.pubkey != identity_pubkeys[
                    identity.participant_id]:
            raise WindowTransportError(
                "roster", "identity key is not the pinned key of the "
                "seven-oracle roster")
        self._identity = identity
        self._endpoint = auth.AuthEndpoint(identity, roster)
        self._oracle_set_id = oracle_set_id
        self._vault_id = vault_id
        self._twap_end = twap_end
        self._pubkeys = dict(identity_pubkeys)
        self._burn_store = burn_store
        self.agreement_id = wa.agreement_id_for(
            oracle_set_id=oracle_set_id, vault_id=vault_id,
            twap_end=twap_end)
        self._channels = {}
        self._budgets = {}
        self._store = {"observations": {}, "acceptances": {}}
        self._decision = None
        # One memo for the slot: records are verified at ingest, so
        # the judgment that follows must not pay pure-Python BIP340
        # for them again on every store change (the slot-end CPU
        # overrun in SLOT_BUDGET.md).  Structure and arithmetic are
        # still re-checked every judgment; only the deterministic
        # signature answer for exactly (key, digest, signature) is
        # remembered, bounded, and eviction only costs time.
        self._verified = wa.VerifiedSignatures()

    @property
    def oracle_id(self):
        return self._identity.participant_id

    @property
    def peers(self):
        return tuple(sorted(self._channels))

    @property
    def decision(self):
        return self._decision

    def peer_counters(self, peer_id):
        return dict(self._budgets.get(peer_id, {}))

    # --- channels (the gossip pattern, same reasons) -----------------

    def _admit(self, channel):
        peer = channel.peer_id
        if peer not in _ORACLE_IDS or peer == self.oracle_id:
            channel.close()
            raise WindowTransportError(
                "not_an_oracle", f"peer {peer} is not another pinned "
                "oracle; refused after the handshake, before records")
        existing = self._channels.get(peer)
        if existing is not None and not existing.closed:
            channel.close()
            raise WindowTransportError(
                "duplicate_channel",
                f"oracle {peer} already has a live channel")
        self._channels[peer] = channel
        # Per peer per slot, never per connection: reconnecting must
        # not refund a flood budget (measured in gossip).
        self._budgets.setdefault(peer, {"frames": 0, "malformed": 0,
                                        "invalid_records": 0,
                                        "stored": 0})
        return channel

    def begin_handshake(self, peer_id, **kw):
        if peer_id not in _ORACLE_IDS or peer_id == self.oracle_id:
            raise WindowTransportError("not_an_oracle",
                                       "peers are the other oracles")
        pending = self._endpoint.initiate(peer_id, **kw)
        return pending, pending.hello

    def accept_response(self, pending, response, **kw):
        return pending.accept_response(response, **kw)

    def accept_finished(self, pending, finished):
        return self._admit(pending.accept_finished(finished))

    def accept_hello(self, hello, **kw):
        pending = self._endpoint.respond(hello, **kw)
        if pending.peer_id not in _ORACLE_IDS:
            raise WindowTransportError(
                "not_an_oracle", f"hello from {pending.peer_id}, not "
                "a pinned oracle")
        return pending, pending.response

    def finish_handshake(self, pending, confirm):
        channel, finished = pending.accept_confirm(confirm)
        return self._admit(channel), finished

    def drop_peer(self, peer_id):
        channel = self._channels.pop(peer_id, None)
        if channel is not None:
            channel.close()

    # --- the verified store -------------------------------------------

    def _verify(self, kind, record):
        if kind == "observations":
            return wa.verify_observation(
                record, agreement_id=self.agreement_id,
                twap_end=self._twap_end, identity_pubkeys=self._pubkeys,
                verified=self._verified)
        return wa.verify_window_acceptance(
            record, agreement_id=self.agreement_id,
            identity_pubkeys=self._pubkeys, verified=self._verified)

    def records(self, kind):
        return [dict(r) for records in self._store[kind].values()
                for r in records]

    def _add(self, kind, record):
        """``stored`` / ``duplicate`` / ``invalid`` / ``capped``."""
        if isinstance(record, dict) and any(
                record == held for held in self.records(kind)):
            return "duplicate"   # verified once; see gossip._add
        if not self._verify(kind, record):
            return "invalid"
        records = self._store[kind].setdefault(record["oracle_id"], [])
        unsigned = {k: v for k, v in record.items() if k != "signature"}
        for index, held in enumerate(records):
            if {k: v for k, v in held.items()
                    if k != "signature"} == unsigned:
                if record["signature"] < held["signature"]:
                    # Same claim, smaller signature: converge byte-
                    # identical everywhere; the decision root commits
                    # to signature bytes.
                    records[index] = dict(record)
                    return "stored"
                return "duplicate"
        if len(records) >= _MAX_PER_ORACLE:
            return "capped"       # the evidence is already complete
        records.append(dict(record))
        return "stored"

    def observe(self, closes_cents):
        """Sign this oracle's observation from its grid; store it."""
        record = wa.make_observation(
            identity_secret=self._identity.secret,
            oracle_id=self.oracle_id, agreement_id=self.agreement_id,
            closes_cents=closes_cents, twap_end=self._twap_end)
        if self._add("observations", record) == "invalid":
            raise WindowTransportError("own_observation_refused")
        return record

    # --- frames ---------------------------------------------------------

    def records_frame(self, peer_id):
        """The whole verified store, sealed on the peer's channel."""
        channel = self._channels.get(peer_id)
        if channel is None:
            raise WindowTransportError("no_channel",
                                       f"no live channel to {peer_id}")
        return channel.send(encode_records_message({
            "wire": WIRE_TAG, "version": 1, "type": "records",
            "agreement_id": self.agreement_id,
            "observations": self.records("observations"),
            "acceptances": self.records("acceptances")}))

    def _spend(self, peer, counter, cap, reason):
        self._budgets[peer][counter] += 1
        if self._budgets[peer][counter] > cap:
            self.drop_peer(peer)
            raise WindowTransportError(
                reason, f"oracle {peer} exhausted its {counter} "
                f"budget ({cap}) for this slot; dropped, counters "
                "kept so reconnecting refunds nothing")

    def handle_frame(self, peer_id, frame):
        """Merge one frame; True iff the store changed.  Fail-closed."""
        channel = self._channels.get(peer_id)
        if channel is None:
            raise WindowTransportError("no_channel",
                                       f"no live channel to {peer_id}")
        self._spend(peer_id, "frames", MAX_FRAMES_PER_PEER,
                    "frame_budget_exhausted")
        try:
            wire = channel.receive(frame)
        except auth.FrameRejected as exc:
            self._spend(peer_id, "malformed", MAX_MALFORMED_PER_PEER,
                        "malformed_budget_exhausted")
            raise WindowTransportError(
                "replayed_or_tampered_frame",
                "the channel refused the frame (replay, duplication, "
                f"reordering or tampering): {exc}") from exc
        try:
            message = decode_records_message(wire)
            if message["agreement_id"] != self.agreement_id:
                raise WindowTransportError(
                    "wrong_agreement",
                    "records for another slot, vault or set; refused "
                    "by identity, not by a clock")
        except WindowTransportError:
            self._spend(peer_id, "malformed", MAX_MALFORMED_PER_PEER,
                        "malformed_budget_exhausted")
            raise
        changed = False
        for kind in ("observations", "acceptances"):
            for record in message[kind]:
                result = self._add(kind, record)
                if result == "stored":
                    changed = True
                    self._budgets[peer_id]["stored"] += 1
                elif result == "invalid":
                    self._spend(peer_id, "invalid_records",
                                MAX_INVALID_RECORDS_PER_PEER,
                                "invalid_budget_exhausted")
        return changed

    # --- decide, accept, certify ----------------------------------------

    def decide_and_accept(self):
        """Decide from the converged store; burn and store acceptance.

        Refusals keep their ``window_agreement`` names (no quorum,
        outside the band, not an observer).  Deciding twice on the
        same store is the same decision; a different decision after
        acceptance is refused here even before the burn store is
        asked, because the acceptance already left this node.
        """
        decision = wa.decide_window(
            self.records("observations"),
            oracle_set_id=self._oracle_set_id, vault_id=self._vault_id,
            twap_end=self._twap_end, identity_pubkeys=self._pubkeys,
            verified=self._verified)
        if self._decision is not None:
            if decision.decision_root != self._decision.decision_root:
                raise wa.AgreementRefusal(
                    "already_accepted",
                    "this oracle accepted a different decision in "
                    "this slot; a late record does not reopen it")
            return self._decision
        own = next((r for r in decision.observations
                    if r["oracle_id"] == self.oracle_id), None)
        if own is None:
            raise wa.AgreementRefusal(
                "not_an_observer",
                "this oracle's observation is not in the decided set "
                "(absent or equivocating); it accepts nothing")
        acceptance = wa.make_window_acceptance(
            identity_secret=self._identity.secret,
            oracle_id=self.oracle_id, decision=decision,
            own_observation=own, burn_store=self._burn_store)
        self._add("acceptances", acceptance)
        self._decision = decision
        return decision

    def certificate(self):
        """Accepting ids at the tier threshold, or a named refusal."""
        if self._decision is None:
            raise wa.AgreementRefusal(
                "no_decision", "no decision was accepted here; there "
                "is nothing to certify")
        return wa.verify_window_certificate(
            self.records("acceptances"), decision=self._decision,
            identity_pubkeys=self._pubkeys, verified=self._verified)


@dataclass
class AgreementRun:
    """One emulated slot: outcomes by oracle, and measured time.

    ``wall_seconds`` serialises every node's CPU in one process, so
    it is *not* deployment latency; ``per_node_seconds`` attributes
    each node's own work (frames handled, deciding, certifying),
    which is the number comparable to a per-node budget -- still
    without fetch, wide-area rounds or handshake, each named where
    the numbers are recorded.
    """
    decisions: dict = field(default_factory=dict)
    certificates: dict = field(default_factory=dict)
    refusals: dict = field(default_factory=dict)
    rounds: int = 0
    wall_seconds: float = 0.0
    per_node_seconds: dict = field(default_factory=dict)


def exchange_until_quiet(nodes, links, *, max_rounds=16, timing=None):
    """Push whole stores along ``links`` until no store changes.

    Synchronous in-memory delivery (labelled emulation): each round
    every linked pair exchanges one frame each way, frames built
    from the store at send time.  A peer that exhausts a budget is
    dropped by the node itself and its links go quiet.
    """
    timing = timing if timing is not None else {}
    for round_number in range(1, max_rounds + 1):
        changed = False
        for a, b in links:
            for sender, receiver in ((a, b), (b, a)):
                if receiver not in nodes[sender].peers \
                        or sender not in nodes[receiver].peers:
                    continue
                frame = nodes[sender].records_frame(receiver)
                started = time.perf_counter()
                try:
                    changed |= nodes[receiver].handle_frame(sender, frame)
                except WindowTransportError:
                    continue      # dropped peer; the slot goes on
                finally:
                    timing[receiver] = timing.get(receiver, 0.0) \
                        + time.perf_counter() - started
        if not changed:
            return round_number
    raise WindowTransportError(
        "no_convergence", f"stores still changing after {max_rounds} "
        "rounds; silence, not a decision on a moving set")


def run_agreement_emulation(nodes, links, *, max_rounds=16):
    """Converge, decide and accept, converge again, certify.

    Nodes must already hold their own observations and channels.
    Every refusal is recorded by name per oracle; one node's
    refusal never stops the others, and no certificate is invented
    for a node that has none.
    """
    run = AgreementRun()
    started = time.perf_counter()
    run.rounds = exchange_until_quiet(
        nodes, links, max_rounds=max_rounds,
        timing=run.per_node_seconds)
    for oracle_id, node in sorted(nodes.items()):
        node_started = time.perf_counter()
        try:
            run.decisions[oracle_id] = node.decide_and_accept()
        except wa.AgreementRefusal as exc:
            run.refusals[oracle_id] = exc.reason
        run.per_node_seconds[oracle_id] = \
            run.per_node_seconds.get(oracle_id, 0.0) \
            + time.perf_counter() - node_started
    run.rounds += exchange_until_quiet(
        nodes, links, max_rounds=max_rounds,
        timing=run.per_node_seconds)
    for oracle_id in sorted(run.decisions):
        node_started = time.perf_counter()
        try:
            run.certificates[oracle_id] = nodes[oracle_id].certificate()
        except wa.AgreementRefusal as exc:
            run.refusals[oracle_id] = exc.reason
        run.per_node_seconds[oracle_id] += \
            time.perf_counter() - node_started
    run.wall_seconds = time.perf_counter() - started
    return run

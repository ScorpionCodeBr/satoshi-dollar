"""Authenticated peer gossip for Round 0 evidence, pinned roster only.

The named residue this closes, measured before it was built (probe
against the previous tree, 2026-12-18): oracles spoke only to the
current coordinator, so what the coordinator omitted, nobody could
see.  With seven signed proposals in existence, a relayed set
silently missing oracle 7 recomputed to a different evidence root
and a price 250 cents lower, and the receiver had no channel on
which the missing record could ever arrive; oracle 7 signing two
different proposals was likewise invisible to every oracle shown
only one of them (no equivocation proof in the judged set), while
the same set plus the second record excludes 7 with the proof in
hand.  ``Round0Oracle`` exposed no peer API at all.  Quorum
intersection plus the burn kept all of that safe -- at most one
certificate -- but a view-shopping or dead coordinator owned
liveness and the price the quorum happened to see.

What is built here: oracle-to-oracle anti-entropy gossip of the
self-authenticating Round 0 records -- proposals and acceptances,
from which equivocation and double-acceptance evidence is derived
locally, never taken on a peer's word -- over the existing mutually
authenticated, sequenced, encrypt-then-MAC channels of
``auth_transport.py``.  No new cryptography: the handshake pins who
the peer is, ``price_consensus`` verifies every record under the
pinned identity keys, and the only hash added is a domain-separated
record id for inventories.

Deliberate shape, with reasons:

- **No discovery, and that is the design, not a gap.**  The roster
  is pinned out of band (``round0_node.py``); a peer is one of
  oracles 1..7 or the handshake refuses it.  Open discovery would
  add an unauthenticated identity source to a system whose safety
  argument starts "the roster is pinned", so it is not built and
  not a residue.  Which addresses serve which oracle stays static
  deployment configuration, exactly as for coordinator epochs.
- **Coordinators are not gossip peers.**  The relay holds no share
  and signs no evidence; giving it a second, peer-shaped channel
  into every oracle would widen the one role the design keeps
  untrusted and replaceable.  Oracles converge among themselves;
  a coordinator is still needed to collect a FROST session, and
  what gossip removes is its power to decide which evidence the
  quorum sees.
- **Records may travel through third oracles** -- the opposite of
  the coordinator's own-channel rule, on purpose.  That rule stops
  an oracle stuffing a collector; here every receiver verifies the
  signature itself, so a relay can omit or delay but cannot forge,
  alter or attribute.  A forged or off-session record is dropped,
  counted against the sending peer's budget, and never forwarded,
  because only the verified store is ever sent.
- **Anti-entropy, not broadcast-and-hope.**  A node sends a sorted
  inventory of record ids; the peer answers with the records the
  sender lacks and a request for the ones it lacks itself.  A node
  that missed every push -- offline, restarted, partitioned --
  converges from one inventory exchange with any peer that has the
  records, and a ring with no coordinator at all converges by
  repeated exchanges.  Push (``records_frame``) exists for the
  common case; inventories are what make loss recoverable.
- **Bounded store, bounded work.**  At most two different proposals
  and two different acceptances per oracle -- two are complete
  evidence, a third is storage -- so a session store holds at most
  28 records, an inventory or request naming more is refused, and
  a request is answered only from the store (no amplification
  beyond 28 small records).  A re-signature of identical content
  is not a second record: the lexicographically smallest signature
  is kept, so nodes that first saw different re-signatures of one
  claim still converge on byte-identical records, which matters
  because the evidence root commits to signature bytes.  An
  equivocator with three or more versions may leave different
  nodes holding different pairs; every pair is a valid proof and
  consensus excludes the equivocator either way, so the root over
  the honest remainder is the same.
- **Flood budgets are per peer and fail closed.**  Policy numbers,
  not measurements: wire and list caps first, then per channel a
  total frame budget for the session, a small budget of malformed
  frames and of records that fail verification (signature checks
  are the expensive part in pure Python, so that is what is
  rationed).  Exhausting one closes that peer's channel; the other
  five peers are unaffected, and nothing already verified is lost.
- **Replay and staleness.**  Channel sequence numbers refuse a
  replayed frame before decryption; the envelope and every record
  are bound to this session id, so last window's records are
  refused even on a fresh channel; the handshake binds the roster
  digest, so a peer pinning a rotated or forged roster never
  establishes a channel.  There is no coordinator epoch in gossip
  to go stale: records carry none, and acceptance still goes
  through the burn.

Judging is not duplicated here.  A converged set is handed to
``Round0Oracle.judge_proposal_set`` -- the same function the
coordinator's relayed set passes, own-exact-proposal check, burn
and burned-root refusal included -- and acceptances gathered here
are checked by ``price_consensus.verify_quorum_certificate``.
``missing_proposal_oracle_ids`` makes completeness explicit: a set
carrying a verified proposal from every pinned oracle is one no
coordinator omission can have shopped, and an incomplete set names
exactly who is missing.  When to stop waiting for the missing --
the liveness policy against a silent oracle -- is not decided
here; this module makes the choice visible instead of silent.
The node caller decided it (``round0_node.py``): only a complete
set is judged and burned from gossip, an incomplete one burns
nothing and the coordinator path proceeds exactly as before.

Honest limits.  Labelled local emulation: this module is the
protocol over authenticated channels; ``round0_gossip_socket.py``
drives it over real loopback TCP and ``round0_node.py`` version 2
wires it into the pinned node configuration, with the limits named
there -- no NAT, DNS, wide-area latency or independent machines,
and the budget numbers are policy.  This module's store is the
in-memory working set; durability is the caller's wiring, and the
node does it -- every verified proposal and acceptance persisted
beside the burn on each change, re-verified on restore, and
re-seeded by ``node_for_oracle`` -- because measured before that,
a node holding all seven proposals plus an equivocation proof
restarted with one proposal and no proof.  The socket driver now
takes the durable oracle itself and refuses to exist without it,
so no driven window can skip that wiring; a bare ``GossipNode``
driven by hand over in-memory channels is still only a working
set, which is what the protocol checks use it as.
Gossip cannot make a
silent oracle propose, cannot distinguish crashed from partitioned,
and a partition that never heals inside the freshness window still
costs that window.  Metadata privacy is not claimed: peers learn
who holds what, inside a seven-oracle pinned set that already knows
itself.  Pure-Python crypto, not constant-time, not audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import auth_transport as auth  # noqa: E402
import price_consensus as pc  # noqa: E402
import round0_transport as rt  # noqa: E402

__all__ = [
    "GossipError", "GossipNode", "record_id",
    "node_for_oracle", "persist_node_store",
    "encode_gossip_message", "decode_gossip_message",
    "WIRE_TAG", "MAX_WIRE_BYTES", "MAX_RECORDS",
    "MAX_FRAMES_PER_PEER", "MAX_MALFORMED_PER_PEER",
    "MAX_INVALID_RECORDS_PER_PEER",
]

WIRE_TAG = "SATD-ROUND0-GOSSIP/v1"
MAX_WIRE_BYTES = 65_536
_ORACLE_IDS = tuple(range(1, 8))
_MAX_PER_ORACLE = 2          # two different records are the evidence
#: 7 oracles x (2 proposals + 2 acceptances): the whole session.
MAX_RECORDS = len(_ORACLE_IDS) * 2 * _MAX_PER_ORACLE
# Flood policy for one session channel, stated as policy.  Honest
# convergence needs a handful of frames per link; these bounds are
# generous to retries and still finite work per peer.
MAX_FRAMES_PER_PEER = 1024
MAX_MALFORMED_PER_PEER = 8
MAX_INVALID_RECORDS_PER_PEER = 32

_FIELDS_BY_TYPE = {
    "inventory": {"record_ids"},
    "request": {"record_ids"},
    "records": {"proposals", "acceptances"},
}
_COMMON_FIELDS = {"wire", "version", "type", "session_id"}
_HEX = frozenset("0123456789abcdef")


class GossipError(ValueError):
    """A gossip rule was violated; nothing was stored or sent."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def record_id(kind, record):
    """Inventory name of one verified record; kind is in the hash."""
    if kind not in ("proposal", "acceptance"):
        raise GossipError(f"unknown record kind {kind!r}")
    return hashlib.sha256(
        b"SATD-ROUND0-GOSSIP-RECORD-v1\x00" + kind.encode() + b"\x00"
        + _canonical(record)).hexdigest()


def _checked_ids(value, what):
    if not isinstance(value, list) or len(value) > MAX_RECORDS \
            or value != sorted(set(value)) \
            or not all(isinstance(i, str) and len(i) == 64
                       and all(c in _HEX for c in i) for i in value):
        raise GossipError(
            f"{what} must be at most {MAX_RECORDS} sorted distinct "
            "record ids; a session store holds no more, so a longer "
            "list is flood, not evidence")
    return value


def _validate_envelope(message):
    if not isinstance(message, dict) \
            or message.get("wire") != WIRE_TAG \
            or not _is_int(message.get("version")) \
            or message["version"] != 1:
        raise GossipError("not the v1 Round 0 gossip wire")
    kind = message.get("type")
    if kind not in _FIELDS_BY_TYPE \
            or set(message) != _COMMON_FIELDS | _FIELDS_BY_TYPE[kind]:
        raise GossipError(f"unknown or misshapen gossip message {kind!r}")
    session_id = message["session_id"]
    if not isinstance(session_id, str) or len(session_id) != 64 \
            or not all(c in _HEX for c in session_id):
        raise GossipError("session_id must be 64 lowercase hex")
    if kind in ("inventory", "request"):
        _checked_ids(message["record_ids"], kind)
    else:
        for name in ("proposals", "acceptances"):
            if not isinstance(message[name], list) \
                    or len(message[name]) > len(_ORACLE_IDS) * _MAX_PER_ORACLE:
                raise GossipError(f"{name} is not a bounded list")


def encode_gossip_message(message):
    _validate_envelope(message)
    wire = _canonical(message)
    if len(wire) > MAX_WIRE_BYTES:
        raise GossipError("gossip wire message over the cap")
    return wire


def decode_gossip_message(wire):
    """Strict canonical JSON, as on the coordinator wire."""
    if not isinstance(wire, (bytes, bytearray)) \
            or not 0 < len(wire) <= MAX_WIRE_BYTES:
        raise GossipError("gossip wire size outside the cap")

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise GossipError(f"duplicate field {key!r}")
            out[key] = value
        return out

    def refuse(text):
        raise GossipError(f"non-integer number {text!r} on the wire")

    try:
        message = json.loads(bytes(wire).decode("utf-8"),
                             object_pairs_hook=no_duplicates,
                             parse_float=refuse, parse_constant=refuse)
    except GossipError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        # RecursionError included, measured 2026-12-31: deeply nested
        # arrays inside the 64 KiB cap escaped as a traceback type no
        # caller was told to expect, where every other malformed wire
        # is refused by name (round0_transport closed the same hole
        # on 2026-12-18).
        raise GossipError(f"malformed gossip wire: {exc}") from exc
    _validate_envelope(message)
    if encode_gossip_message(message) != bytes(wire):
        raise GossipError("gossip wire is not canonical JSON")
    return message


class GossipNode:
    """One oracle's verified evidence store and its peer channels.

    Its own ``AuthEndpoint`` under the same pinned identity and
    roster as the oracle's coordinator adapter (adapters claim an
    endpoint exclusively; identities, not endpoints, are what the
    roster pins).  Only verified records are stored, and only the
    store is ever sent.
    """

    def __init__(self, session, identity, roster, *, succession=None):
        if identity.participant_id not in _ORACLE_IDS:
            raise GossipError(
                "gossip peers are oracles 1..7; a coordinator holds "
                "no evidence of its own and gets no peer channel")
        rt._check_roster(session, roster, rt._succession(succession))
        if identity.pubkey != session.identity_pubkeys[
                identity.participant_id]:
            raise GossipError("identity key is not the pinned key")
        self._session = session
        self._identity = identity
        self._endpoint = auth.AuthEndpoint(identity, roster)
        self._channels = {}       # peer_id -> channel
        self._budgets = {}        # peer_id -> counters
        self._store = {"proposal": {}, "acceptance": {}}

    @property
    def oracle_id(self):
        return self._identity.participant_id

    @property
    def session(self):
        return self._session

    @property
    def peers(self):
        return tuple(sorted(self._channels))

    def channel_for(self, peer_id):
        return self._channels.get(peer_id)

    def peer_counters(self, peer_id):
        return dict(self._budgets.get(peer_id, {}))

    # --- channels -----------------------------------------------------

    def _admit(self, channel):
        peer = channel.peer_id
        if peer not in _ORACLE_IDS or peer == self.oracle_id:
            channel.close()
            raise GossipError(
                f"peer {peer} is not another pinned oracle; refused "
                "after the handshake, before any record")
        existing = self._channels.get(peer)
        if existing is not None and not existing.closed:
            channel.close()
            raise GossipError(f"oracle {peer} already has a live channel")
        self._channels[peer] = channel
        # Budgets are per peer per session, never per connection:
        # measured before the socket driver existed, a peer that had
        # spent 6 frames reconnected to counters of 0, so disconnect
        # and re-handshake would have made every flood budget
        # infinite.  A peer that already exhausted one is dropped
        # again by its first frame on the new channel.
        self._budgets.setdefault(
            peer, {"frames": 0, "malformed": 0,
                   "invalid_records": 0, "stored": 0})
        return channel

    def begin_handshake(self, peer_id, **kw):
        if peer_id not in _ORACLE_IDS or peer_id == self.oracle_id:
            raise GossipError("gossip peers are the other oracles 1..7")
        pending = self._endpoint.initiate(peer_id, **kw)
        return pending, pending.hello

    def accept_response(self, pending, response, **kw):
        return pending.accept_response(response, **kw)

    def accept_finished(self, pending, finished):
        return self._admit(pending.accept_finished(finished))

    def accept_hello(self, hello, **kw):
        pending = self._endpoint.respond(hello, **kw)
        if pending.peer_id not in _ORACLE_IDS:
            raise GossipError(
                f"hello from {pending.peer_id}, not a pinned oracle; "
                "coordinators and strangers get no gossip channel")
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
        if kind == "proposal":
            return pc.verify_proposal(
                record, session_id=self._session.session_id,
                twap_start=self._session.twap_start,
                twap_end=self._session.twap_end,
                identity_pubkeys=self._session.identity_pubkeys)
        return pc.verify_acceptance(
            record, session_id=self._session.session_id,
            identity_pubkeys=self._session.identity_pubkeys)

    def _add(self, kind, record):
        """``stored`` / ``duplicate`` / ``invalid`` / ``capped``."""
        if isinstance(record, dict) and any(
                record == held for held in self._records(kind)):
            # Byte-identical to a record already verified into the
            # store: re-verifying it is the expensive part of
            # anti-entropy (pure-Python signatures, records frames
            # crossing in flight) and can only reach the same
            # verdict.  Anything one byte different verifies in full.
            return "duplicate"
        if not self._verify(kind, record):
            return "invalid"
        records = self._store[kind].setdefault(record["oracle_id"], [])
        unsigned = {k: v for k, v in record.items() if k != "signature"}
        for index, held in enumerate(records):
            if {k: v for k, v in held.items()
                    if k != "signature"} == unsigned:
                if record["signature"] < held["signature"]:
                    # Same claim, smaller signature: converge on the
                    # byte-identical record everywhere, because the
                    # evidence root commits to signature bytes.
                    records[index] = dict(record)
                    return "stored"
                return "duplicate"
        if len(records) >= _MAX_PER_ORACLE:
            return "capped"       # the evidence is already complete
        records.append(dict(record))
        return "stored"

    def add_proposal(self, record):
        """Ingest one proposal (own or relayed); True if store changed."""
        result = self._add("proposal", record)
        if result == "invalid":
            raise GossipError(
                "proposal does not verify for this session under the "
                "pinned keys; nothing unverified enters the store")
        return result == "stored"

    def add_acceptance(self, record):
        result = self._add("acceptance", record)
        if result == "invalid":
            raise GossipError(
                "acceptance does not verify for this session under "
                "the pinned keys")
        return result == "stored"

    def _records(self, kind):
        return tuple(dict(r) for i in sorted(self._store[kind])
                     for r in self._store[kind][i])

    @property
    def proposals(self):
        return self._records("proposal")

    @property
    def acceptances(self):
        return self._records("acceptance")

    def inventory(self):
        return sorted(record_id(kind, r)
                      for kind in ("proposal", "acceptance")
                      for r in self._records(kind))

    @property
    def missing_proposal_oracle_ids(self):
        return tuple(i for i in _ORACLE_IDS
                     if not self._store["proposal"].get(i))

    @property
    def proposal_set_complete(self):
        """A verified proposal from every pinned oracle is in hand.

        The set no coordinator omission can have shopped.  It does
        not say the set reaches a coherent quorum -- that is
        ``select_consensus``'s judgment, equivocations included.
        """
        return not self.missing_proposal_oracle_ids

    def equivocation_proofs(self):
        proofs = []
        for oracle_id, records in sorted(self._store["proposal"].items()):
            if len(records) == 2:
                proof = pc.EquivocationProof(
                    oracle_id, self._session.session_id,
                    dict(records[0]), dict(records[1]))
                if pc.verify_equivocation_proof(
                        proof, twap_start=self._session.twap_start,
                        twap_end=self._session.twap_end,
                        identity_pubkeys=self._session.identity_pubkeys):
                    proofs.append(proof)
        return tuple(proofs)

    def acceptors_of(self, evidence_root, price_usd_cents):
        """Oracles whose verified acceptance of this root is in hand.

        Cheap on purpose: records were signature-checked at ingest,
        so this is a store lookup the socket driver may poll each
        inventory round, never a re-verification.  It is not a
        quorum certificate -- that judgment, double acceptance
        included, stays ``price_consensus.verify_quorum_certificate``.
        """
        return tuple(i for i, records in
                     sorted(self._store["acceptance"].items())
                     if any(r["evidence_root"] == evidence_root
                            and r["price_usd_cents"] == price_usd_cents
                            for r in records))

    def double_acceptance_oracle_ids(self):
        return tuple(
            i for i, records in sorted(self._store["acceptance"].items())
            if len({(r["evidence_root"], r["price_usd_cents"])
                    for r in records}) > 1)

    # --- wire ----------------------------------------------------------

    def _frame(self, peer_id, kind, **fields):
        channel = self._channels.get(peer_id)
        if channel is None or channel.closed:
            raise GossipError(f"no live gossip channel to oracle {peer_id}")
        return channel.send(encode_gossip_message(
            {"wire": WIRE_TAG, "version": 1, "type": kind,
             "session_id": self._session.session_id, **fields}))

    def inventory_frame(self, peer_id):
        return self._frame(peer_id, "inventory",
                           record_ids=self.inventory())

    def records_frame(self, peer_id, ids=None):
        """Push the store, or only the named records it actually holds."""
        wanted = None if ids is None else set(ids)
        fields = {}
        for kind, name in (("proposal", "proposals"),
                           ("acceptance", "acceptances")):
            fields[name] = [r for r in self._records(kind)
                            if wanted is None
                            or record_id(kind, r) in wanted]
        return self._frame(peer_id, "records", **fields)

    def _spend(self, peer_id, counter, limit, what):
        budget = self._budgets[peer_id]
        budget[counter] += 1
        if budget[counter] > limit:
            self.drop_peer(peer_id)
            raise GossipError(
                f"oracle {peer_id} exhausted its {what} budget "
                f"({limit}) for this session; its channel is closed, "
                "verified evidence and other peers are unaffected")

    def receive_frame(self, channel, frame):
        """One frame in; the reply frames to send back, possibly none.

        Inventory answers with what the sender lacks plus a request
        for what this node lacks -- one exchange moves both stores
        toward their union.  Records are verified one by one;
        invalid ones are dropped and rationed, never stored, so
        they can never be forwarded from here.
        """
        peer = getattr(channel, "peer_id", None)
        if self._channels.get(peer) is not channel:
            raise GossipError(
                "frame arrived on a channel this node did not "
                "establish; unauthenticated bytes are attributed to "
                "nobody and stored nowhere")
        self._spend(peer, "frames", MAX_FRAMES_PER_PEER, "frame")
        try:
            message = decode_gossip_message(channel.receive(frame))
            if message["session_id"] != self._session.session_id:
                raise GossipError(
                    "gossip for another session (set/vault/type/tier/"
                    "window); last window's evidence is refused even "
                    "on a fresh channel")
        except auth.FrameRejected:
            raise        # replay/tamper: the channel already judged it
        except GossipError:
            self._spend(peer, "malformed", MAX_MALFORMED_PER_PEER,
                        "malformed-frame")
            raise
        kind = message["type"]
        if kind == "records":
            for record_kind, name in (("proposal", "proposals"),
                                      ("acceptance", "acceptances")):
                for record in message[name]:
                    result = self._add(record_kind, record)
                    if result == "invalid":
                        self._spend(peer, "invalid_records",
                                    MAX_INVALID_RECORDS_PER_PEER,
                                    "invalid-record")
                    elif result == "stored":
                        self._budgets[peer]["stored"] += 1
            return []
        mine = set(self.inventory())
        if kind == "request":
            known = sorted(mine & set(message["record_ids"]))
            return [self.records_frame(peer, known)] if known else []
        theirs = set(message["record_ids"])       # inventory
        replies = []
        if mine - theirs:
            replies.append(self.records_frame(peer, sorted(mine - theirs)))
        if theirs - mine:
            replies.append(self._frame(
                peer, "request", record_ids=sorted(theirs - mine)))
        return replies


def node_for_oracle(session, identity, roster, oracle, *,
                    succession=None):
    """One oracle's gossip node, seeded with everything durable.

    The one seeding path, so a restart cannot forget a category the
    way the in-memory proposal store did: the oracle's own proposal
    and burned acceptance, plus every proposal and acceptance it
    had verified from peers and persisted beside the burn.  A set
    that was complete but never quiet -- judged after the window,
    its acceptance reaching no peer in that run -- is therefore in
    the first inventory of the next run, set and acceptance alike,
    and a peer that never saw one oracle converges from this node
    alone.  Records pass the store's own verification again on the
    way in; restore already re-verified them, and a disagreement
    between the two would raise here rather than gossip.
    """
    node = GossipNode(session, identity, roster,
                      succession=succession)
    if oracle.proposal is not None:
        node.add_proposal(oracle.proposal)
    for record in oracle.peer_proposals:
        node.add_proposal(record)
    if oracle.acceptance is not None:
        node.add_acceptance(oracle.acceptance)
    for record in oracle.peer_acceptances:
        node.add_acceptance(record)
    return node


def persist_node_store(oracle, node):
    """Make the verified store durable beside the burn, whole.

    Proposals first, then acceptances: a crash between the two
    leaves evidence without the acceptance that judged it, which
    the next window re-learns or re-derives, never an acceptance
    whose set this node can no longer show.  Both notes are
    monotonic and bounded in ``round0_transport.py``; calling this
    on every inventory change costs verification only for records
    not already held byte for byte.
    """
    oracle.note_peer_proposals(node.proposals)
    oracle.note_peer_acceptances(node.acceptances)

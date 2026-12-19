"""Round 0 / v3 sessions over real TCP sockets, with a named policy.

``round0_transport.py`` defines what a v3 session says and refuses;
``socket_transport.py`` already carries authenticated channels over
TCP (length-prefixed framing, whole-frame deadlines, junk-frame
budgets, exact last-frame retransmission).  This module is only the
driver that runs one Round 0 session -- proposals, proposal set,
acceptances, signing offer, the distributed FROST signing session,
the attestation result -- over those real connections, and the
timeout/retry policy for peers that are silent, slow, junky or gone.
It adds no wire fields and no trust: every record is still judged by
``round0_transport`` / ``coordinator`` exactly as in memory, and
sender identity is still the handshake-derived ``channel.peer_id``.

The policy, named so it can be disagreed with:

- **Phase deadlines, per connection.**  Each collect phase (accept,
  proposals, acceptances, commitments, partials) has one wall-clock
  deadline and one thread per connection.  A peer that sends nothing,
  drips bytes, disconnects mid-frame or violates the protocol is
  dropped from the phase with the reason recorded; it never holds
  the other connections hostage.  The round then proceeds if the
  surviving records still make a quorum (``select_consensus`` /
  the quorum certificate decide, not this driver) and fails with a
  named error if they do not.  Silence lowers nobody's threshold.
- **Retry is exact-frame retransmission, never re-signing.**  An
  oracle waiting for the next coordinator message waits
  ``retry_wait`` seconds for the socket to become readable
  (``select``, so zero bytes are consumed -- a timed-out framed
  read is terminal in ``socket_transport`` because the stream state
  would be unknown) and then resends the *identical* last frame,
  at most ``max_retransmissions`` times.  If the original was
  tampered in transit, the coordinator's sequence never advanced
  and the exact bytes are accepted; if the original arrived and the
  reply was merely slow, the duplicate is a replay and is rejected
  undisturbed.  Either way no proposal is re-signed (a second
  different proposal would be equivocation) and no acceptance is
  re-burned or re-signed: burn-first survives retry by construction,
  because the bytes that travel again are the bytes burned first.
- **Junk is budgeted, not fatal and not free.**  A frame that fails
  MAC/sequence (tampered, replayed, another session's bytes) is
  rejected with the stream still framed; the connection keeps
  waiting inside the phase deadline until the consecutive-junk
  budget (``max_rejected_frames``, enforced by
  ``socket_transport``) closes it.  A frame that authenticates but
  violates the Round 0 protocol (cross-session record, v2 envelope,
  wrong sender, bad signature) drops that peer from the phase at
  once: an authenticated peer speaking the wrong protocol is not a
  transient network fault, and retrying it would only re-read the
  same refusal.
- **No resynchronization, no fallback.**  Truncation, EOF, an
  oversized prefix or a whole-frame timeout closes the connection
  (``socket_transport`` semantics).  There is no v2 mode, no
  plaintext mode and no unauthenticated mode to fall back to.
- **Replacement is a fresh epoch, not a resumed connection**
  (``ReplacingRound0Oracle``; the succession rule and its numbers
  are ``round0_transport.CoordinatorSuccession``).  One attempt is
  the whole session against one epoch's pinned coordinator --
  re-handshake, the identical signed proposal re-framed, the set
  judged against the burned root, the identical acceptance, the
  offer, the same single FROST participant on a signing channel
  authenticated as that same epoch's identity, the result.  A
  crash (EOF), silence past a phase deadline, a tampered frame, a
  regression set, a tampered offer or a different round-2 list
  ends that attempt with the reason recorded and advances to the
  next pinned identity; it never re-signs, re-burns or mints a
  second nonce pair, and a burn refusal or a local crypto failure
  aborts instead of advancing, because those are this oracle's own
  state, not a coordinator's fault.  Exhausting the pinned order
  is a named failure carrying every epoch's reason -- no result is
  invented and no unpinned coordinator is tried.

Honest limits.  This is labelled local emulation over real sockets:
loopback TCP on one machine, roles in threads of one process in the
tests, is not a live oracle network -- no discovery, no NAT, no
wide-area latency or loss, no independent machines or clocks, and
the deadline numbers are policy defaults, not measurements of any
deployment.  Coordinator replacement is built to exactly that
extent: pinned standbys on loopback, killed, silenced or malicious
in tests, not independent operators -- who runs a standby, how its
key is kept, how oracles learn its address and that every oracle
pins the same order are deployment questions nothing here answers.
A coordinator that splits the views before dying can still poison
the window (no certificate, next window), and a session whose
signer set froze around a signer who then vanishes is not patched
mid-flight.  An oracle that restarts resumes at its durably
restored epoch (``round0_transport.py``) and never replays a
replaced coordinator, but a participant minted before the crash is
not re-minted, and no process supervisor, discovery or address
configuration is built here.  Each phase group (Round 0, FROST signing) still runs
on its own connections under the same pinned identities, as in
``round0_transport``.  Exact-frame retry is still one-directional
inside an epoch: a tampered coordinator-to-oracle frame is refused
and ends that epoch, and recovery is the next pinned coordinator,
not an acknowledgement wire.  Pure-Python crypto, not
constant-time, not audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import math
import select
import sys
import threading
import time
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
import round0_transport as rt  # noqa: E402
import slot_deadlines  # noqa: E402
import socket_transport as st  # noqa: E402

__all__ = [
    "SocketPolicy", "Round0SocketError", "PhaseOutcome",
    "SocketRound0Coordinator", "SocketRound0Oracle",
    "SocketSigningCoordinator", "SocketSigningParticipant",
    "EpochAddresses", "ReplacingRound0Oracle",
]

#: Authenticated but protocol-violating: drop the peer from the phase.
_PROTOCOL_ERRORS = (rt.Round0TransportError, signing.CoordinatorError,
                    auth.AuthTransportError)


class Round0SocketError(RuntimeError):
    """A socket Round 0 session could not proceed; nothing was faked."""


@dataclass(frozen=True)
class SocketPolicy:
    """Deadline/retry numbers for one session.  Policy, not measured.

    ``io_timeout`` bounds one framed read/write (and each handshake
    flight) as a whole; ``phase_deadline`` bounds one collect phase;
    ``retry_wait`` is how long an oracle waits for the next message
    before resending its identical last frame, at most
    ``max_retransmissions`` times; ``max_rejected_frames`` is the
    consecutive-junk budget per connection and must exceed the
    retransmissions an honest peer can produce, or honesty would
    exhaust the budget meant for junk.
    """

    # Derived from the session reserve, not defaulted beside it
    # (``slot_deadlines.py``): six phases plus four sends
    # plus the unallocated CPU allowance are the 60-second reserve
    # exactly.  The old defaults (phase 60, I/O 15) let one silent
    # peer spend the whole reserve in a single phase.  An explicit
    # pinned policy may choose otherwise; ``slot_deadlines.
    # policy_fits_reserve`` sums the choice.
    io_timeout: float = slot_deadlines.DERIVED_IO_TIMEOUT_SECONDS
    phase_deadline: float = slot_deadlines.DERIVED_PHASE_DEADLINE_SECONDS
    retry_wait: float = slot_deadlines.DERIVED_RETRY_WAIT_SECONDS
    max_retransmissions: int = 3
    max_rejected_frames: int = 8
    # How far apart oracle and coordinator may start and still
    # meet (``slot_deadlines.START_SKEW_ALLOWANCE_SECONDS``,
    # policy, counted once in the reserve): a refused connect is
    # retried inside it instead of losing the epoch at once.
    start_skew_allowance: float = \
        slot_deadlines.START_SKEW_ALLOWANCE_SECONDS

    def __post_init__(self):
        for name in ("io_timeout", "phase_deadline", "retry_wait"):
            value = getattr(self, name)
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                raise Round0SocketError(
                    f"{name} must be positive, finite seconds; an "
                    "infinite deadline is no deadline")
        for name in ("max_retransmissions", "max_rejected_frames"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 0:
                raise Round0SocketError(f"{name} must be a count >= 0")
        if isinstance(self.start_skew_allowance, bool) \
                or not isinstance(self.start_skew_allowance, (int, float)) \
                or not math.isfinite(self.start_skew_allowance) \
                or self.start_skew_allowance < 0:
            raise Round0SocketError(
                "start_skew_allowance must be finite seconds >= 0; "
                "an infinite allowance is a slot that never starts")
        if self.max_rejected_frames <= self.max_retransmissions:
            raise Round0SocketError(
                "junk budget must exceed honest retransmissions")


@dataclass(frozen=True)
class PhaseOutcome:
    """Who delivered in one phase, and who was dropped and why."""

    delivered: dict          # peer_id -> handler result
    dropped: dict            # peer_id -> reason string


class _Connection:
    """A ``SocketConnection`` plus its raw socket, for ``select``.

    The raw socket is held only to ask "readable yet?" without
    consuming bytes; all reads and writes go through
    ``socket_transport``.
    """

    def __init__(self, sock, connection):
        self.sock = sock
        self.conn = connection

    @property
    def peer_id(self):
        return self.conn.peer_id

    @property
    def channel(self):
        return self.conn.channel

    def readable(self, seconds):
        if seconds <= 0:
            return False
        try:
            ready, _, _ = select.select([self.sock], [], [], seconds)
        except (ValueError, OSError):
            return False        # closed under us (a failed broadcast)
        return bool(ready)

    def close(self):
        self.conn.close()


def _wrap(sock, channel, policy):
    return _Connection(sock, st.SocketConnection(
        sock, channel, timeout=policy.io_timeout,
        max_consecutive_rejected_frames=policy.max_rejected_frames))


def _remaining(deadline, what):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Round0SocketError(
            f"{what} did not finish inside its one total deadline; "
            f"a slow flight does not buy the next flight a fresh "
            f"timeout")
    return remaining


def _connect_adapter(adapter, address, policy, **handshake):
    """Initiator handshake for any adapter with the shared shape.

    The hello is built before the socket is opened, so an adapter
    refusal (an epoch behind the oracle's monotonic epoch, say)
    means no connection to that coordinator ever existed.  Connect
    and every flight share one total deadline, a whole phase
    (``slot_deadlines.py``): five flights of one timeout each let
    a handshake alone spend more than the session reserve, and
    anything shorter than a phase refuses the oracles queued
    behind a coordinator's serialised handshake crypto.  An
    explicit policy whose I/O timeout exceeds its phase (a short
    silence deadline over slow crypto) keeps the larger number;
    ``policy_fits_reserve`` sums it that way too.
    """
    hello = adapter.begin_handshake(**handshake)
    started = time.monotonic()
    # Skew, then the accept phase, then its priced handshake tail:
    # an oracle that arrived at the wire deadline is judged inside
    # the grace, and one whose coordinator starts late inside the
    # skew allowance still meets it.  One total deadline still --
    # no flight buys the next a fresh timeout.
    deadline = (started + policy.start_skew_allowance
                + max(policy.phase_deadline, policy.io_timeout)
                + slot_deadlines.handshake_grace_seconds(
                    policy.io_timeout))
    sock = None
    while sock is None:
        try:
            sock = st.connect_socket(
                address, timeout=_remaining(deadline, "handshake"))
        except st.SocketTransportError as exc:
            # Only a refusal is a coordinator not yet listening;
            # the hello was never transmitted, so retrying it
            # replays nothing.  Any other failure, and skew past
            # the allowance, ends the epoch by name.
            if not isinstance(exc.__cause__, ConnectionRefusedError) \
                    or time.monotonic() >= (started
                                            + policy.start_skew_allowance):
                raise
            time.sleep(min(0.05, max(
                0.0, started + policy.start_skew_allowance
                - time.monotonic())))
    try:
        st.write_framed(sock, hello,
                        timeout=_remaining(deadline, "handshake"))
        confirm = adapter.accept_response(st.read_framed(
            sock, timeout=_remaining(deadline, "handshake")))
        st.write_framed(sock, confirm,
                        timeout=_remaining(deadline, "handshake"))
        channel = adapter.accept_finished(st.read_framed(
            sock, timeout=_remaining(deadline, "handshake")))
    except BaseException:
        sock.close()
        raise
    return _wrap(sock, channel, policy)


def _accept_adapter(adapter, sock, policy, lock, deadline):
    # The phase's one absolute join deadline, wire deadline plus
    # the priced handshake grace -- never a fresh phase from
    # whenever this connection happened to land, which let a late
    # handshake outlive the phase that had already answered
    # without it.  The hello itself gets one I/O timeout: an
    # honest oracle built it before dialling and sends it at once,
    # so a stalled stranger holds its slot for an I/O timeout, not
    # a phase, and the slot then frees for an honest connection.
    hello = st.read_framed(sock, timeout=min(
        policy.io_timeout, _remaining(deadline, "handshake")))
    with lock:      # adapter endpoint state is not thread-safe
        pending, response = adapter.begin_handshake(hello)
    st.write_framed(sock, response,
                    timeout=_remaining(deadline, "handshake"))
    confirm = st.read_framed(
        sock, timeout=_remaining(deadline, "handshake"))
    with lock:
        channel, finished = adapter.finish_handshake(pending, confirm)
    st.write_framed(sock, finished,
                    timeout=_remaining(deadline, "handshake"))
    return _wrap(sock, channel, policy)


class _Server:
    """Accept adapter handshakes and collect phases under deadlines."""

    def __init__(self, adapter, listener, policy):
        self._adapter = adapter
        self._listener = listener
        self._policy = policy
        self._lock = threading.Lock()
        self.connections = {}       # peer_id -> _Connection
        self.handshake_errors = ()

    @property
    def address(self):
        return self._listener.address

    def accept_peers(self, expected, deadline=None):
        """Handshakes for up to ``expected`` peers, one thread each.

        Admission ends at the wire deadline; the priced handshake
        grace (``slot_deadlines.handshake_grace_seconds``) then
        joins the serialised-crypto tail, counted in the reserve.
        A connection that fails, stalls its hello or is junk is
        closed and frees its slot -- before, the first ``expected``
        connections were the phase, so seven stalled strangers
        spent it whole and no honest oracle was ever accepted.
        Total admissions are capped at ``expected`` plus the junk
        budget, in-flight handshakes at ``expected``, so a flood
        buys bounded threads and bounded crypto.  Nothing mutates
        the connection table after the phase returns: a handshake
        still running at the join deadline is discarded and its
        socket closed whenever it surfaces.  Returns the peer ids
        actually established.
        """
        wire = time.monotonic() + (self._policy.phase_deadline
                                   if deadline is None else deadline)
        join_deadline = wire + slot_deadlines.handshake_grace_seconds(
            self._policy.io_timeout)
        cap = expected + self._policy.max_rejected_frames
        threads, errors, established = [], [], set()
        state = {"in_flight": 0, "admitted": 0, "closed": False}
        state_lock = threading.Lock()

        def serve(sock):
            try:
                conn = _accept_adapter(self._adapter, sock,
                                       self._policy, self._lock,
                                       join_deadline)
            except Exception as exc:            # noqa: BLE001 - recorded
                with state_lock:
                    errors.append(f"{type(exc).__name__}: {exc}")
                    state["in_flight"] -= 1
                sock.close()
                return
            with state_lock:
                state["in_flight"] -= 1
                if state["closed"] or conn.peer_id in established:
                    conn.close()    # late or duplicate: never a ghost
                    return
                established.add(conn.peer_id)
                self.connections[conn.peer_id] = conn

        while True:
            with state_lock:
                done = (len(established) >= expected
                        or state["admitted"] >= cap)
                busy = state["in_flight"] >= expected
            remaining = wire - time.monotonic()
            if done or remaining <= 0:
                break
            if busy:
                time.sleep(min(0.01, remaining))
                continue
            try:
                sock = self._listener.accept_socket(
                    timeout=min(remaining, 0.05))
            except st.SocketTransportError as exc:
                if isinstance(exc.__cause__, TimeoutError):
                    continue        # re-check who established meanwhile
                break
            with state_lock:
                state["admitted"] += 1
                state["in_flight"] += 1
            thread = threading.Thread(target=serve, args=(sock,),
                                      daemon=True)
            thread.start()
            threads.append(thread)
        with state_lock:
            full = len(established) >= expected
        if not full:    # success never waits out a stranger's tail
            for thread in threads:
                thread.join(max(0.0, join_deadline - time.monotonic()))
        with state_lock:
            state["closed"] = True
            self.handshake_errors = tuple(errors)
        return tuple(sorted(self.connections))

    def collect(self, peer_ids, handler, deadline=None, grace=None):
        """One frame per peer, judged by ``handler(conn, frame)``.

        Junk frames are rejected inside the budget and the wait
        continues; protocol violations, socket failures and the
        deadline drop the peer with the reason.  Threads are joined
        against the deadline plus ``grace`` -- derived from the
        handler's priced CPU by the named phases
        (``slot_deadlines.collect_grace_seconds``), one I/O timeout
        when no grace is named -- so a phase always returns, and a
        pile-up of frames landing at the wire deadline is judged
        instead of losing its tail to a grace sized for a socket.
        Admission does not move: a frame must still land by the wire
        deadline, and a silent peer ends its thread there, so the
        grace delays nothing but a handler actually running.
        """
        if grace is None:
            grace = self._policy.io_timeout
        if isinstance(grace, bool) or not isinstance(grace, (int, float)) \
                or not math.isfinite(grace) or grace <= 0:
            raise Round0SocketError(
                f"collect grace {grace!r} is not positive seconds")
        deadline = time.monotonic() + (self._policy.phase_deadline
                                       if deadline is None else deadline)
        delivered, dropped = {}, {}

        def wait_one(peer_id):
            conn = self.connections[peer_id]
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not conn.readable(remaining):
                        dropped[peer_id] = "silent: phase deadline"
                        return
                    frame = conn.conn.receive_frame_before(deadline)
                    try:
                        with self._lock:
                            result = handler(conn, frame)
                    except auth.FrameRejected:
                        conn.conn.record_frame_rejected()  # may close
                        continue
                    conn.conn.record_frame_accepted()
                    delivered[peer_id] = result
                    return
            except st.SocketTransportError as exc:  # subclass: first
                dropped[peer_id] = f"socket: {exc}"
            except _PROTOCOL_ERRORS as exc:
                dropped[peer_id] = f"protocol: {exc}"

        threads = [threading.Thread(target=wait_one, args=(i,),
                                     daemon=True) for i in peer_ids]
        for thread in threads:
            thread.start()
        # One absolute join deadline: the handlers' serial local
        # crypto may outrun the wire deadline by the grace, once --
        # joined per thread, each stuck peer used to buy it again.
        join_deadline = deadline + grace
        for thread in threads:
            thread.join(max(0.0, join_deadline - time.monotonic()))
        for peer_id in peer_ids:
            if peer_id not in delivered and peer_id not in dropped:
                dropped[peer_id] = "silent: phase deadline"
                self.connections[peer_id].close()
        return PhaseOutcome(delivered, dropped)

    def grace_for(self, phase):
        return slot_deadlines.collect_grace_seconds(
            phase, self._policy.io_timeout)

    def send(self, peer_id, frame):
        self.connections[peer_id].conn.send_frame(frame)

    def broadcast(self, peer_ids, frame_for):
        """One frame per peer, one I/O deadline for every peer.

        Frames are built serially first -- channel sequence state
        is the adapter's, and the priced frame CPU is milliseconds
        (the result's one verification apart, ``slot_deadlines``)
        -- then sent in parallel against one absolute deadline, so
        the budget's one I/O term per broadcast is the worst case,
        not a seventh of it.  Serial sends let a peer that stopped
        reading block every peer behind it for an I/O timeout each,
        and a send that raised -- a disconnect, a timeout -- meant
        the peers after it were never sent anything at all: one
        dead oracle could cost the honest rest the result.  Now a
        failure is that peer's alone, recorded by name; the caller
        decides what a dropped peer costs the epoch (the next
        collect drops it again, silent).  Returns {peer_id: reason}.
        """
        peer_ids = tuple(peer_ids)
        frames = {peer_id: frame_for(peer_id) for peer_id in peer_ids}
        deadline = time.monotonic() + self._policy.io_timeout
        dropped, delivered = {}, set()

        def send_one(peer_id):
            try:
                self.connections[peer_id].conn.send_frame_before(
                    frames[peer_id], deadline)
                delivered.add(peer_id)
            except Exception as exc:            # noqa: BLE001 - recorded
                dropped[peer_id] = f"{type(exc).__name__}: {exc}"

        threads = [threading.Thread(target=send_one, args=(i,),
                                     daemon=True) for i in peer_ids]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        for peer_id in peer_ids:
            if peer_id not in delivered and peer_id not in dropped:
                dropped[peer_id] = "silent: broadcast deadline"
                self.connections[peer_id].close()
        return dropped

    def close(self):
        self._listener.close()
        for conn in self.connections.values():
            conn.close()


class _Client:
    """One connection, with exact-frame retransmission while waiting."""

    def __init__(self, adapter, policy, progress=None):
        # ``progress(stage)``, when given, is called from this
        # thread at every checkpoint below -- never from a timer
        # thread, so a main thread stuck anywhere stops reporting
        # and a supervisor's watchdog can tell (round0_node.py).
        self._adapter = adapter
        self._policy = policy
        self._progress = progress
        self._conn = None
        self.retransmissions = 0

    def beat(self, stage):
        if self._progress is not None:
            self._progress(stage)

    def connect(self, address, **handshake):
        self.beat("connecting")
        self._conn = _connect_adapter(self._adapter, address,
                                      self._policy, **handshake)
        self.beat("connected")
        return self

    @property
    def connection(self):
        return self._conn

    def send(self, frame):
        self._conn.conn.send_frame(frame)

    def wait_seconds(self, wait):
        return slot_deadlines.oracle_wait_seconds(
            wait, self._policy.phase_deadline, self._policy.io_timeout)

    def receive(self, wait=None, *, retry=True):
        """Next coordinator frame, inside the wait it actually spans.

        ``wait`` names the frame (``slot_deadlines.ORACLE_WAITS``):
        the coordinator timeline that frame ends, graces included,
        not one phase -- one phase abandoned exactly the collect
        pile-up the grace judges, and never held an unselected
        oracle's signing at all.  Unnamed, one phase, for a caller
        whose frame no timeline here prices.  While the socket
        stays unreadable the identical last frame is resent, at
        most ``max_retransmissions`` times; after that the wait
        simply continues to the deadline -- a slow honest
        coordinator under load is not a dead one.
        """
        seconds = (self._policy.phase_deadline if wait is None
                   else self.wait_seconds(wait))
        deadline = time.monotonic() + seconds
        attempts = 0
        while True:
            self.beat("waiting-for-coordinator")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Round0SocketError(
                    "coordinator silent past the phase deadline and "
                    f"{attempts} exact-frame retransmission(s); "
                    "the session ends, nothing is re-signed")
            if self._conn.readable(min(self._policy.retry_wait,
                                       remaining)):
                return self._conn.conn.receive_frame_before(deadline)
            if retry and attempts < self._policy.max_retransmissions \
                    and time.monotonic() < deadline:
                self._conn.conn.resend_last_frame_before(deadline)
                attempts += 1
                self.retransmissions += 1

    def close(self):
        if self._conn is not None:
            self._conn.close()


# --- Round 0 ----------------------------------------------------------------


class SocketRound0Coordinator:
    """``rt.Round0Coordinator`` served over TCP; trusted for nothing."""

    def __init__(self, coordinator, listener, policy=SocketPolicy()):
        self.coordinator = coordinator
        self._server = _Server(coordinator, listener, policy)

    @property
    def address(self):
        return self._server.address

    @property
    def connections(self):
        return self._server.connections

    def accept_oracles(self, expected, deadline=None):
        return self._server.accept_peers(expected, deadline)

    def collect_proposals(self, peer_ids=None, deadline=None):
        peer_ids = tuple(sorted(self.connections)) \
            if peer_ids is None else tuple(peer_ids)
        return self._server.collect(
            peer_ids,
            lambda c, f: self.coordinator.receive_proposal_frame(
                c.channel, f), deadline,
            grace=self._server.grace_for("proposals"))

    def send_proposal_sets(self, peer_ids):
        return self._server.broadcast(
            peer_ids, self.coordinator.proposal_set_frame)

    def collect_acceptances(self, peer_ids, deadline=None):
        return self._server.collect(
            tuple(peer_ids),
            lambda c, f: self.coordinator.receive_acceptance_frame(
                c.channel, f), deadline,
            grace=self._server.grace_for("acceptances"))

    def send_offer(self, offer, peer_ids):
        return self._server.broadcast(
            peer_ids,
            lambda i: self.coordinator.signing_offer_frame(i, offer))

    def send_result(self, attestation, peer_ids, *, breaker_active, now):
        return self._server.broadcast(
            peer_ids,
            lambda i: self.coordinator.attestation_result_frame(
                i, attestation, breaker_active=breaker_active, now=now))

    def close(self):
        self._server.close()


class SocketRound0Oracle:
    """``rt.Round0Oracle`` over TCP: propose, judge, accept, verify."""

    def __init__(self, oracle, policy=SocketPolicy(), progress=None):
        self.oracle = oracle
        self._client = _Client(oracle, policy, progress)

    @property
    def retransmissions(self):
        return self._client.retransmissions

    @property
    def connection(self):
        return self._client.connection

    def connect(self, address, epoch=None):
        self._client.connect(address, epoch=epoch)
        return self

    def propose(self, closes_cents, sources):
        self._client.send(self.oracle.proposal_frame(closes_cents,
                                                     sources))

    def propose_or_resend(self, closes_cents, sources):
        """Sign once, in whichever epoch comes first; re-frame after."""
        if self.oracle.proposal is None:
            self.propose(closes_cents, sources)
        else:
            self._client.send(self.oracle.identical_proposal_frame())

    def judge_set_and_accept(self):
        """Wait for the set (retrying the identical proposal frame),
        judge it locally, burn first, then send the acceptance."""
        frame = self._client.receive("proposal_set")
        self._client.send(self.oracle.receive_proposal_set_frame(frame))

    def receive_offer(self, *, breaker_active, now):
        return self.oracle.receive_signing_offer_frame(
            self._client.receive("offer"),
            breaker_active=breaker_active, now=now)

    def receive_result(self, *, breaker_active, now, selected=False):
        # No retry here: the last frame sent was the acceptance, and
        # the coordinator reads nothing more on this connection.
        # Unselected is the default because it is the longer,
        # honest span: the whole signing happens inside this wait.
        frame = self._receive_result_frame(selected=selected)
        return self.oracle.receive_attestation_result_frame(
            frame, breaker_active=breaker_active, now=now)

    def _receive_result_frame(self, *, selected=False):
        conn = self._client.connection
        # The result wait's own span, waited in retry_wait slices so
        # progress is reported while legitimately waiting: one
        # unbroken select would look exactly like a hung process
        # to any watchdog, and the deadline itself is unchanged.
        deadline = time.monotonic() + self._client.wait_seconds(
            "result_selected" if selected else "result_unselected")
        while True:
            self._client.beat("waiting-for-result")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Round0SocketError(
                    "coordinator silent past the phase deadline; "
                    "no result is invented")
            if conn.readable(min(self._client._policy.retry_wait,
                                 remaining)):
                return conn.conn.receive_frame_before(deadline)

    def close(self):
        self._client.close()


# --- FROST signing session ----------------------------------------------------


class SocketSigningCoordinator:
    """``auth.AuthenticatedCoordinator`` over TCP, same policy."""

    def __init__(self, coordinator, listener, policy=SocketPolicy()):
        self.coordinator = coordinator
        self._server = _Server(coordinator, listener, policy)

    @property
    def address(self):
        return self._server.address

    def accept_signers(self, expected):
        return self._server.accept_peers(expected)

    def _round(self, peer_ids, what):
        outcome = self._server.collect(
            tuple(peer_ids),
            lambda c, f: self.coordinator.receive_frame(c.channel, f),
            grace=self._server.grace_for(what))
        if outcome.dropped:
            raise Round0SocketError(
                f"signing {what} incomplete, dropped "
                f"{outcome.dropped}; a FROST session is not patched "
                "mid-flight -- start a new session")
        replies = [r for r in outcome.delivered.values() if r]
        if len(replies) != 1:
            raise Round0SocketError(
                f"signing {what} produced {len(replies)} replies, "
                "expected exactly one")
        return replies[0]

    def collect_commitments(self, peer_ids):
        """Returns the round-2 wire once every commitment is in."""
        return self._round(peer_ids, "commitments")

    def send_round2(self, wire, peer_ids):
        return self._server.broadcast(
            peer_ids, lambda i: self.coordinator.frame_for(i, wire))

    def collect_partials(self, peer_ids):
        """Returns the result wire carrying the group signature."""
        return self._round(peer_ids, "partials")

    def close(self):
        self._server.close()


class SocketSigningParticipant:
    """``auth.AuthenticatedParticipant`` over TCP."""

    def __init__(self, participant, policy=SocketPolicy(),
                 progress=None):
        self.participant = participant
        self._client = _Client(participant, policy, progress)

    @property
    def retransmissions(self):
        return self._client.retransmissions

    def connect(self, address):
        self._client.connect(address)
        return self

    def commit(self):
        self._client.send(self.participant.commitment_frame())

    def answer_round2(self):
        frame = self._client.receive("round2")
        self._client.send(self.participant.receive_round2_frame(frame))

    def close(self):
        self._client.close()


# --- Coordinator replacement --------------------------------------------------

#: Failures a coordinator can cause -- crash, silence, tampering,
#: a regression view, a tampered offer, a different round-2 list --
#: end the epoch and advance.  A burn refusal or a local FROST
#: failure is deliberately not here: that is this oracle's own
#: state, and trying the next coordinator would only repeat it.
_EPOCH_FAILURES = (Round0SocketError, rt.Round0TransportError,
                   auth.AuthTransportError, signing.CoordinatorError,
                   pc.ConsensusRefusal,
                   attestation_v3.AttestationV3Error)


@dataclass(frozen=True)
class EpochAddresses:
    """Where one epoch's coordinator listens, per phase group.

    An address is routing, never identity: whoever answers must
    still handshake as that epoch's pinned key, so a wrong or
    hostile address costs the epoch, not the session's safety.
    """

    round0: tuple
    signing: tuple = None


class ReplacingRound0Oracle:
    """One oracle's whole session, epoch by pinned epoch.

    ``run`` attempts the session against epoch 0, then each standby
    in the pinned order, until a verified result exists or the
    order is exhausted.  The ``rt.Round0Oracle`` -- proposal, burned
    consensus and acceptance, verified offer, single FROST
    participant -- is the same object in every epoch; only sockets,
    channels and the signing adapter are fresh, and the signing
    channel must authenticate as the current epoch's coordinator,
    so the phases can never be split across two relays.
    """

    def __init__(self, oracle, identity, roster, policy=SocketPolicy(),
                 progress=None):
        if identity.participant_id != oracle.oracle_id:
            raise Round0SocketError(
                "signing identity is not this oracle's identity")
        self.oracle = oracle
        self._identity = identity
        self._roster = roster
        self._policy = policy
        self._progress = progress
        self.failures = ()      # ((epoch, reason), ...), in order
        self._ran = False

    def run(self, epochs, *, closes_cents, sources, breaker_active,
            now, public=None, signer=None, policies=None):
        """The verified attestation, or a named exhaustion.

        ``epochs`` is one ``EpochAddresses`` per epoch, from epoch 0;
        fewer than the succession is allowed (a standby may simply
        have no known address), more is refused -- there is no
        coordinator beyond the pinned order to try.  ``policies``
        optionally gives one ``SocketPolicy`` per epoch, so a short
        silence deadline for a suspect primary need not starve the
        honest standby's crypto.
        """
        epochs = tuple(epochs)
        if not 1 <= len(epochs) <= len(self.oracle.succession) \
                or not all(isinstance(e, EpochAddresses)
                           for e in epochs):
            raise Round0SocketError(
                "epochs must be EpochAddresses for epoch 0 up to at "
                "most the pinned succession")
        if self._ran:
            raise Round0SocketError(
                "this driver already ran; one run owns the whole "
                "succession, so epochs cannot be replayed by calling "
                "run again")
        self._ran = True
        # A restarted oracle resumes at its durably restored epoch --
        # retrying that epoch first, because the crash may have been
        # the oracle's and the coordinator may be alive -- and never
        # replays an earlier, replaced one.  A participant minted
        # before the crash still ends the signing step fail-closed
        # in round0_transport.py; no driver can sign twice for it.
        start = self.oracle.epoch or 0
        if start >= len(epochs):
            raise Round0SocketError(
                f"this oracle already reached epoch {start}, but no "
                "address for that epoch was supplied; a replaced "
                "coordinator is not retried for want of an address")
        policies = (self._policy,) * len(epochs) \
            if policies is None else tuple(policies)
        if len(policies) != len(epochs):
            raise Round0SocketError("one policy per epoch, or none")
        failures = []
        for epoch, (addresses, policy) in enumerate(
                zip(epochs, policies, strict=True)):
            if epoch < start:
                continue
            try:
                attestation = self._attempt(
                    epoch, addresses, policy,
                    closes_cents=closes_cents, sources=sources,
                    breaker_active=breaker_active, now=now,
                    public=public, signer=signer)
            except _EPOCH_FAILURES as exc:
                failures.append(
                    (epoch, f"{type(exc).__name__}: {exc}"))
                self.failures = tuple(failures)
                self.oracle.abandon_channel()
                continue
            self.failures = tuple(failures)
            return attestation
        raise Round0SocketError(
            "every pinned coordinator epoch failed and no result is "
            f"invented: {failures}")

    def _attempt(self, epoch, addresses, policy, *, closes_cents,
                 sources, breaker_active, now, public, signer):
        if self._progress is not None:
            self._progress(f"epoch-{epoch}")
        client = SocketRound0Oracle(self.oracle, policy,
                                    progress=self._progress)
        try:
            client.connect(addresses.round0, epoch=epoch)
            client.propose_or_resend(closes_cents, sources)
            client.judge_set_and_accept()
            _, selected = client.receive_offer(
                breaker_active=breaker_active, now=now)
            signing = self.oracle.oracle_id in selected
            if signing:
                self._sign(epoch, addresses, policy, public, signer)
            return client.receive_result(
                breaker_active=breaker_active, now=now,
                selected=signing)
        finally:
            client.close()

    def _sign(self, epoch, addresses, policy, public, signer):
        if addresses.signing is None or public is None or signer is None:
            raise Round0SocketError(
                "selected to sign, but this epoch has no signing "
                "address or the oracle was given no signer")
        adapter = auth.AuthenticatedParticipant(
            self.oracle.signing_participant(public, signer),
            self._identity, self._roster,
            coordinator_id=self.oracle.succession.id_at(epoch))
        participant = SocketSigningParticipant(
            adapter, policy, progress=self._progress)
        try:
            participant.connect(addresses.signing)
            participant.commit()
            participant.answer_round2()
        finally:
            participant.close()
            adapter.close()

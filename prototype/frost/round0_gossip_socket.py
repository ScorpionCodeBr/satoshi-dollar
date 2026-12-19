"""Round 0 gossip over real TCP sockets, pinned peers only.

``round0_gossip.py`` defines what oracle-to-oracle anti-entropy says
and refuses; ``socket_transport.py`` carries authenticated channels
over TCP.  This module is only the driver: listen, dial the
configured peers, exchange inventories until the store is complete
and quiet or the window ends, and drop -- for the session, not the
connection -- any peer that exhausts a budget.  It adds no wire
fields and no trust: sender identity is the handshake-derived
``channel.peer_id``, every record is verified by ``GossipNode``
under the pinned keys before storage, and an address is routing,
never identity.

The policy, named so it can be disagreed with:

- **Configured peers only, in both directions.**  The handshake
  already refuses strangers and coordinators; this driver adds the
  deployment shape on top: it dials only configured oracle ids and
  an inbound hello from a pinned oracle this node did not configure
  is refused before the response flight.  No discovery, by the same
  design as the protocol module.
- **One direction dials.**  The lower oracle id dials the higher, so
  two honest nodes never race duplicate channels at each other.
  Dialling retries inside the window (a peer may simply start
  later); an inbound channel from a configured peer is accepted
  whichever side dialled, and a duplicate live channel is refused
  by ``GossipNode`` itself.
- **Budgets are per session, and exhaustion bans.**  Measured
  before this driver was built: ``GossipNode`` reset a peer's
  counters on re-handshake (6 spent frames came back as 0), so
  disconnect-and-reconnect would have made every flood budget
  infinite; the counters now survive channels, and this driver
  additionally bans a peer whose gossip or junk-frame budget trips
  -- no redial, no inbound handshake, for the rest of the session.
  A plain socket loss (EOF, truncation, a stalled framed read) is
  not a ban: the peer may reconnect, with its counters intact.
- **Bounded everything.**  One window bounds the whole exchange;
  ``io_timeout`` bounds each handshake flight and framed read or
  write; inbound handshake attempts and concurrently pending
  handshakes are capped, so a connection flood is refused work,
  not unbounded threads; and the inventory cadence is refused at
  construction if window over interval could spend a peer's frame
  budget on honest traffic.  Reads wait in ``select`` so an idle
  connection consumes no bytes and a timed-out framed read stays
  terminal, exactly as in ``round0_socket.py``.
- **Early stop is complete-and-quiet, never complete-alone.**  The
  window ends early only when a verified proposal from every pinned
  oracle is in hand *and* the inventory has not changed for the
  quiet interval, which must span several inventory rounds -- a
  second, equivocating record still in flight, and neighbours
  still owed records this node just learned, both get their rounds.
  Quiet is policy, not a proof that no later record exists: an
  equivocation that arrives after the burn is met by the burned
  root refusing a different set, and that window may be lost.
  Safety never depends on the quiet number; liveness does.
- **Acceptances converge in the same window, not after it.**  The
  caller may hand the driver a judge callback and an acceptance
  target: the first time the proposal set is complete and quiet,
  the callback runs once (under the lock, so the store it judges
  is the store that was quiet) -- ``round0_node.py`` burns its
  acceptance there and puts it in the store -- and the window then
  keeps exchanging until the target (a threshold of verified
  acceptances of the burned root) is in hand and quiet again, or
  the window ends.  One window, one set of connections, no second
  handshake round; without the callback the driver is exactly the
  proposal-only one it was.  A callback that refuses (a complete
  set with no coherent quorum) propagates: the session ends, it
  does not gossip on.
- **Durability is not a callback the caller may forget.**  The
  driver takes the node's own ``Round0Oracle`` -- whose burn store
  is already mandatory -- and no persistence hook at all: measured
  before this, a driver built without the optional ``persist``
  callback held three proposals and an equivocation proof, ran its
  window without an error, and restarted with one proposal and no
  proof, and a no-op callback was accepted just as silently.  A
  missing, foreign-session or other-oracle ``oracle`` is refused by
  name at construction; the store the node was seeded with is made
  durable before the listener binds, so nothing is ever announced
  that a crash could un-learn, and every verified change is
  persisted before quiet counts it or any frame carrying it is
  sent.  A write failure ends the window: the evidence stands in
  memory, unannounced, and the session refuses rather than gossip
  on in the belief that it was kept.  There is no volatile mode to
  opt into; a bare ``GossipNode`` remains the protocol's in-memory
  working set, but nothing drives it over a socket without the
  durable oracle beside it.
- **Nothing is judged here.**  The outcome names completeness, who
  is missing, who connected, who was banned and what failed; the
  caller decides what a complete or incomplete store means
  (``round0_node.py`` judges only a complete set, through the one
  ``judge_proposal_set`` path).

Concurrency is deliberately dull: one lock serialises every
``GossipNode`` operation together with the socket send of the frames
it produced, because channel sequence numbers must reach the wire in
the order they were minted; socket reads and handshake flights run
outside the lock, one reader thread per connection.  Frames are
small and sends are timeout-bounded, so a peer that stops reading
costs at most one ``io_timeout`` of the lock, once, and is dropped.

Honest limits.  Labelled local emulation over real sockets: loopback
TCP on one machine is not a live oracle network -- no NAT, no DNS,
no wide-area latency, loss or independent machines or clocks, and
the window, quiet and cap numbers are policy, not measurements of
any deployment.  Static configured addresses only; how operators
agree on them is deployment work nothing here answers.  A crash
still loses the frame in flight -- the peer re-gossips it next
window -- the node supervisor (``round0_node.run_supervised``) now
starts that next window itself after a crash, though a session
whose freshness has passed is not healed by remembering or
restarting it.  A
partition that never heals inside
the window still costs completeness, and gossip still cannot relay
evidence *into* a coordinator (its own-channel rule stands): a
coordinator that omits a proposal every oracle holds gets refusals,
not a shopped price, and recovery is the next pinned epoch.
Pure-Python crypto, not constant-time, not audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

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

import auth_transport as auth  # noqa: E402
import round0_gossip as gossip  # noqa: E402
import round0_socket as rs  # noqa: E402
import round0_transport as rt  # noqa: E402
import socket_transport as st  # noqa: E402

__all__ = [
    "GossipSocketError", "GossipOutcome", "SocketGossipNode",
    "MAX_HANDSHAKE_ATTEMPTS", "MAX_PENDING_HANDSHAKES",
    "MAX_INVENTORY_ROUNDS",
]

# Flood policy for one session window, stated as policy.  Six honest
# peers, some restarting, need a handful of handshakes; a flood gets
# refusals, not threads.
MAX_HANDSHAKE_ATTEMPTS = 64
MAX_PENDING_HANDSHAKES = 16
#: Inventories one window may send per peer.  Each can draw a records
#: frame and a request, so this keeps honest traffic (3x) inside
#: ``gossip.MAX_FRAMES_PER_PEER`` with room to spare.
MAX_INVENTORY_ROUNDS = 256


class GossipSocketError(RuntimeError):
    """The gossip socket driver was misconfigured; nothing ran."""


@dataclass(frozen=True)
class GossipOutcome:
    """What one window established, and what it did not."""

    complete: bool               # a verified proposal from 1..7
    missing: tuple               # oracle ids with no proposal in hand
    connected: tuple             # peer ids that ever established
    banned: tuple                # budget-exhausted, for the session
    errors: tuple                # recorded refusals and losses
    inventories_sent: int
    elapsed_seconds: float
    judged: bool = False         # the judge callback ran in-window
    acceptance_oracle_ids: tuple = ()  # verified acceptances in hand


class SocketGossipNode:
    """One ``GossipNode`` served and dialled over TCP for one window.

    The listener binds at construction, so ``address`` is concrete
    (port 0 included) before peers are configured; ``run`` takes the
    configured peer addresses and the window, once.
    """

    def __init__(self, node, listen_address, policy=None,
                 *, oracle, interval=0.25, quiet=2.0, judge=None,
                 acceptance_target=None, progress=None):
        if policy is None:
            policy = rs.SocketPolicy()
        # Required, keyword-only, and the real thing: an optional
        # callback measured as a silent hole (no callback, or a
        # no-op one, and verified evidence died with the process),
        # so the driver holds the node's own durable oracle and
        # persists through it itself.  No volatile escape exists.
        if not isinstance(oracle, rt.Round0Oracle):
            raise GossipSocketError(
                "oracle must be this node's Round0Oracle, whose "
                "mandatory burn store makes verified evidence "
                "durable; a driver without it would keep evidence "
                "in memory only, and that window is refused, not "
                "offered as a mode")
        if oracle.oracle_id != node.oracle_id \
                or oracle.session.session_id != node.session.session_id:
            raise GossipSocketError(
                "oracle and gossip node must be the same oracle in "
                "the same session; persisting one oracle's evidence "
                "beside another's burn, or into another session, "
                "would lose it exactly where a restart looks")
        self._oracle = oracle
        self._persist_error = None
        if (judge is None) != (acceptance_target is None) \
                or judge is not None and not (callable(judge)
                                              and callable(
                                                  acceptance_target)):
            raise GossipSocketError(
                "judge and acceptance_target come together or not "
                "at all: judging in-window with no target would "
                "stop before acceptances could arrive, and a target "
                "with no judge could never be met by this node")
        self._judge = judge
        self._acceptance_target = acceptance_target
        self._judged = False
        self._progress = progress   # main-thread checkpoint, or None
        for name, value in (("interval", interval), ("quiet", quiet)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) or value <= 0:
                raise GossipSocketError(f"{name} must be positive seconds")
        if quiet < 4 * interval:
            raise GossipSocketError(
                "quiet must span at least four inventory rounds; a "
                "shorter quiet would call a store settled before a "
                "record in flight or a neighbour's request could land")
        self.node = node
        self._policy = policy
        self._interval = float(interval)
        self._quiet = float(quiet)
        # The seeded store is durable before any socket exists: a
        # node handed records its oracle had not kept (or kept only
        # in a caller's memory) must not announce them in a first
        # inventory a crash could then un-learn, and a store that
        # cannot be written refuses construction, nothing bound.
        try:
            gossip.persist_node_store(oracle, node)
        except Exception as exc:    # noqa: BLE001 - re-raised named
            raise GossipSocketError(
                "the seeded gossip store could not be made durable "
                f"({type(exc).__name__}: {exc}); no window opens "
                "over evidence a crash would lose") from exc
        self._listener = st.listen(listen_address,
                                   timeout=policy.io_timeout)
        self._lock = threading.RLock()
        self._conns = {}            # peer_id -> (raw socket, connection)
        self._peers = {}
        self._connected = set()
        self._banned = set()
        self._errors = []
        self._attempts = 0
        self._cap_recorded = False
        self._pending = threading.Semaphore(MAX_PENDING_HANDSHAKES)
        self._stop = threading.Event()
        self._ran = False
        self._inventories = 0
        self._snapshot = ()
        self._last_change = None

    @property
    def address(self):
        return self._listener.address

    # --- bookkeeping, all under the lock unless named otherwise ------

    def _record(self, what):
        with self._lock:
            self._errors.append(what)

    def _note_change(self):
        inventory = tuple(self.node.inventory())
        if inventory != self._snapshot:
            self._snapshot = inventory
            if self._persist_error is None:
                # Durable before quiet starts counting, under the
                # lock, so the store persisted is the store that
                # changed: a crash mid-window loses at most the
                # frame in flight, never the evidence already
                # verified.  A failure is kept, not swallowed in a
                # reader thread -- the run loop ends the window with
                # it, because gossiping on in the belief that
                # evidence is durable is the silent version of the
                # hole this closes.
                try:
                    gossip.persist_node_store(self._oracle,
                                              self.node)
                except Exception as exc:    # noqa: BLE001 - re-raised
                    self._persist_error = exc
            self._last_change = time.monotonic()

    def _require_persisted(self):
        if self._persist_error is not None:
            raise GossipSocketError(
                "verified gossip evidence could not be made durable "
                f"({type(self._persist_error).__name__}: "
                f"{self._persist_error}); the window ends here rather "
                "than gossip on in the belief that it was kept") \
                from self._persist_error

    def _drop(self, peer_id, why, *, ban=False):
        entry = self._conns.pop(peer_id, None)
        self.node.drop_peer(peer_id)
        if ban:
            self._banned.add(peer_id)
        self._errors.append(f"oracle {peer_id}: {why}")
        if entry is not None:
            entry[1].close()

    def _send(self, peer_id, frames):
        entry = self._conns.get(peer_id)
        if entry is None:
            return
        try:
            for frame in frames:
                entry[1].send_frame(frame)
        except (st.SocketTransportError, OSError) as exc:
            self._drop(peer_id, f"socket send failed: {exc}")

    def _admit(self, sock, channel):
        peer = channel.peer_id
        with self._lock:
            if peer in self._banned or peer in self._conns \
                    or self._stop.is_set():
                self.node.drop_peer(peer)
                sock.close()
                return False
            conn = st.SocketConnection(
                sock, channel, timeout=self._policy.io_timeout,
                max_consecutive_rejected_frames=(
                    self._policy.max_rejected_frames))
            self._conns[peer] = (sock, conn)
            self._connected.add(peer)
        threading.Thread(target=self._reader, args=(peer, sock, conn),
                         daemon=True).start()
        return True

    # --- handshakes ----------------------------------------------------

    def _dial(self, peer_id, address):
        """Retry one higher peer until connected, banned or stopped."""
        while not self._stop.is_set():
            with self._lock:
                if peer_id in self._conns or peer_id in self._banned:
                    return
            try:
                # Socket first: a peer that is not up yet must cost a
                # refused connection, not a fresh ephemeral handshake
                # of pure-Python crypto every interval.
                sock = st.connect_socket(address,
                                         timeout=self._policy.io_timeout)
                with self._lock:
                    pending, hello = self.node.begin_handshake(peer_id)
                try:
                    st.write_framed(sock, hello,
                                    timeout=self._policy.io_timeout)
                    response = st.read_framed(
                        sock, timeout=self._policy.io_timeout)
                    with self._lock:
                        confirm = self.node.accept_response(pending,
                                                            response)
                    st.write_framed(sock, confirm,
                                    timeout=self._policy.io_timeout)
                    finished = st.read_framed(
                        sock, timeout=self._policy.io_timeout)
                    with self._lock:
                        channel = self.node.accept_finished(pending,
                                                            finished)
                except BaseException:
                    sock.close()
                    raise
            except Exception as exc:        # noqa: BLE001 - retried
                # A peer that is not up yet is the common case; the
                # reason is kept only when it is not a plain refusal
                # to connect, so the outcome stays readable.
                if "failed" not in str(exc):
                    self._record(f"dial oracle {peer_id}: "
                                 f"{type(exc).__name__}: {exc}")
                self._stop.wait(self._interval)
                continue
            if self._admit(sock, channel):
                # A plain socket loss inside the window is not a
                # ban, so it must not be the end of the link either:
                # measured under shared-CPU load, one timed-out
                # framed read left a path permanently cut because
                # the dialler had already returned.  Wait for the
                # connection to end, then dial again -- counters and
                # bans are session facts and survive, so this refunds
                # no budget.
                while not self._stop.is_set():
                    with self._lock:
                        if peer_id in self._banned:
                            return
                        if peer_id not in self._conns:
                            break
                    self._stop.wait(self._interval)
                continue
            self._stop.wait(self._interval)

    def _accept_one(self, sock):
        try:
            hello = st.read_framed(sock, timeout=self._policy.io_timeout)
            with self._lock:
                pending, response = self.node.accept_hello(hello)
                peer = pending.peer_id
                refused = peer not in self._peers or peer in self._banned
            if refused:
                self._record(
                    f"inbound oracle {peer} is not a configured, "
                    "unbanned peer; refused before the response flight")
                sock.close()
                return
            st.write_framed(sock, response,
                            timeout=self._policy.io_timeout)
            confirm = st.read_framed(sock,
                                     timeout=self._policy.io_timeout)
            with self._lock:
                channel, finished = self.node.finish_handshake(pending,
                                                               confirm)
            st.write_framed(sock, finished,
                            timeout=self._policy.io_timeout)
        except Exception as exc:            # noqa: BLE001 - recorded
            self._record(f"inbound handshake: "
                         f"{type(exc).__name__}: {exc}")
            sock.close()
            return
        finally:
            self._pending.release()
        self._admit(sock, channel)

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                sock = self._listener.accept_socket(timeout=0.2)
            except st.SocketTransportError:
                continue
            with self._lock:
                self._attempts += 1
                over = self._attempts > MAX_HANDSHAKE_ATTEMPTS
            if over or not self._pending.acquire(blocking=False):
                if not self._cap_recorded:   # a flood is one fact
                    self._cap_recorded = True
                    self._record("inbound connections refused: "
                                 "handshake attempt or pending cap "
                                 "for this session")
                sock.close()
                continue
            threading.Thread(target=self._accept_one, args=(sock,),
                             daemon=True).start()

    # --- the exchange ---------------------------------------------------

    def _reader(self, peer_id, sock, conn):
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([sock], [], [], 0.2)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                frame = conn.receive_frame()
            except (st.SocketTransportError, OSError,
                    auth.AuthTransportError, TypeError) as exc:
                # TypeError/AuthTransportError: the channel was
                # closed (keys dropped) by another thread while this
                # read was decrypting -- a lost connection, not a
                # crash of the window.
                with self._lock:
                    if self._conns.get(peer_id, (None, None))[1] is conn:
                        self._drop(peer_id, f"socket: {exc}")
                return
            with self._lock:
                if self._conns.get(peer_id, (None, None))[1] is not conn:
                    return
                channel = self.node.channel_for(peer_id)
                try:
                    replies = self.node.receive_frame(channel, frame)
                except auth.FrameRejected:
                    try:
                        conn.record_frame_rejected()
                    except st.SocketTransportError as exc:
                        self._drop(peer_id, f"junk budget: {exc}",
                                   ban=True)
                        return
                    continue
                except gossip.GossipError as exc:
                    if self.node.channel_for(peer_id) is None:
                        # A gossip budget tripped and closed the
                        # channel; the ban makes it a session fact.
                        self._drop(peer_id, f"budget: {exc}", ban=True)
                        return
                    self._errors.append(
                        f"oracle {peer_id}: refused frame: {exc}")
                    continue
                conn.record_frame_accepted()
                self._note_change()
                if self._persist_error is not None:
                    # Fail closed: evidence that could not be made
                    # durable is announced to no one, and the run
                    # loop ends the window with the failure.
                    return
                self._send(peer_id, replies)

    def run(self, peer_addresses, window):
        """One window; the outcome, with every socket closed after."""
        if self._ran:
            raise GossipSocketError(
                "this driver already ran its window; a session's "
                "budgets and bans are not reset by running again")
        self._ran = True
        if isinstance(window, bool) \
                or not isinstance(window, (int, float)) or window <= 0:
            raise GossipSocketError("window must be positive seconds")
        if window / self._interval > MAX_INVENTORY_ROUNDS:
            raise GossipSocketError(
                f"window/interval over {MAX_INVENTORY_ROUNDS} "
                "inventory rounds could spend a peer's frame budget "
                "on honest traffic; lengthen the interval")
        peers = dict(peer_addresses)
        for peer in peers:
            if isinstance(peer, bool) or not isinstance(peer, int) \
                    or peer not in range(1, 8) \
                    or peer == self.node.oracle_id:
                raise GossipSocketError(
                    f"configured peer {peer!r} is not another oracle "
                    "1..7; coordinators and strangers are not peers")
        self._peers = peers
        started = time.monotonic()
        with self._lock:
            # Records added between construction and here are a
            # change like any other, not part of a trusted starting
            # snapshot: durable before the first thread, or the
            # window refuses with nothing dialled and nothing
            # announced.
            self._snapshot = ()
            self._last_change = started
            self._note_change()
            try:
                self._require_persisted()
            except GossipSocketError:
                self.close()
                raise
            self._last_change = started
        threading.Thread(target=self._accept_loop, daemon=True).start()
        for peer, address in sorted(peers.items()):
            if peer > self.node.oracle_id:      # lower id dials
                threading.Thread(target=self._dial, args=(peer, address),
                                 daemon=True).start()
        deadline = started + window
        try:
            while True:
                with self._lock:
                    self._note_change()
                    self._require_persisted()
                    quiet = time.monotonic() - self._last_change \
                        >= self._quiet
                    if self._judge is not None and not self._judged \
                            and self.node.proposal_set_complete \
                            and quiet:
                        # Once, under the lock: the set judged is the
                        # set that was quiet, and the acceptance it
                        # burns enters the store before any reader
                        # can move it.  Pure-Python judging holds the
                        # lock for its seconds; socket buffers and
                        # the io timeout absorb that, and a refusal
                        # propagates out of the window.
                        self._judged = True
                        self._judge(self.node)
                        self._note_change()
                        self._require_persisted()
                        quiet = False
                    settled = quiet and (
                        self._acceptance_target(self.node)
                        if self._judged else
                        self._judge is None
                        and self.node.proposal_set_complete)
                    if not settled:
                        for peer in sorted(self._conns):
                            channel = self.node.channel_for(peer)
                            if channel is None or channel.closed:
                                # The socket died and closed the
                                # channel before its reader reached
                                # the lock; the connection is over,
                                # the peer is not banned for it.
                                self._drop(peer, "channel closed")
                                continue
                            try:
                                frame = self.node.inventory_frame(peer)
                            except (gossip.GossipError,
                                    auth.AuthTransportError,
                                    TypeError):
                                # Closed by its reader between the
                                # check and the mint (keys dropped
                                # mid-send, measured under load).
                                self._drop(peer, "channel closed")
                                continue
                            if self._progress is not None:
                                # One peer's send is bounded by the
                                # io timeout; six slow peers in a
                                # row must not sum into a false stall.
                                self._progress("gossip-window")
                            self._send(peer, [frame])
                            self._inventories += 1
                    self._require_persisted()
                if self._progress is not None:
                    # Once per window round, from the thread that
                    # owns the window and outside its lock: reader
                    # threads still moving cannot report progress
                    # for a stuck main thread.
                    self._progress("gossip-window")
                if settled or time.monotonic() >= deadline:
                    break
                self._stop.wait(min(self._interval,
                                    max(0.0, deadline - time.monotonic())))
        finally:
            self.close()
        with self._lock:
            return GossipOutcome(
                complete=self.node.proposal_set_complete,
                missing=self.node.missing_proposal_oracle_ids,
                connected=tuple(sorted(self._connected)),
                banned=tuple(sorted(self._banned)),
                errors=tuple(self._errors),
                inventories_sent=self._inventories,
                elapsed_seconds=time.monotonic() - started,
                judged=self._judged,
                acceptance_oracle_ids=tuple(sorted(
                    {r["oracle_id"] for r in self.node.acceptances})))

    def close(self):
        self._stop.set()
        self._listener.close()
        with self._lock:
            for peer in list(self._conns):
                entry = self._conns.pop(peer)
                self.node.drop_peer(peer)
                entry[1].close()

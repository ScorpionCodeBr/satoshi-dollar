"""Real TCP socket transport for the SATD authenticated channels.

``auth_transport.py`` builds the mutual-authentication handshake and
the sequenced encrypt-then-MAC channel, but moves its bytes over an
emulated in-memory relay. This module carries those exact handshake
flights and channel frames over a real TCP connection, so the byte
movement between machines -- framing, partial reads/writes, timeouts,
connection teardown -- is exercised instead of emulated:

- **Length-prefixed framing.** Every flight/frame travels as a
  4-byte big-endian length prefix followed by exactly that many
  payload bytes. The payload is one ``auth_transport`` handshake
  flight or one authenticated channel frame, byte for byte; this
  module adds no fields of its own and in particular no sender
  field -- sender identity remains ``channel.peer_id``, derived
  from the handshake against the pinned roster, never wire-claimed.
- **Strict frame size.** A length prefix of zero, or larger than
  ``MAX_WIRE_FRAME_BYTES`` (the largest frame an
  ``AuthenticatedChannel`` can produce: header + maximum plaintext
  + MAC), is refused from the prefix alone, before any body bytes
  are read or buffered, so a hostile prefix cannot make a receiver
  allocate or wait for unbounded data.
- **Exact reads and writes.** TCP is a byte stream: a frame may
  arrive split across segments or coalesced with the next one.
  Reads loop until exactly the framed bytes have arrived (never
  consuming bytes of the next frame), and writes loop until every
  byte is handed to the socket, however partial each ``send`` is.
- **Deadlines, fail-closed.** Connect, accept, and each framed read
  or write must complete within ``timeout`` seconds as a whole --
  the deadline covers the entire frame, so a slow-drip peer cannot
  hold a connection open by trickling bytes inside a per-``recv``
  timeout. EOF (clean or mid-frame), truncation, an oversized or
  zero length, a timeout, a reset, or any other socket error is
  terminal: the socket and the channel are closed and
  ``SocketTransportError`` is raised. There is no resynchronization
  scan and no plaintext or unauthenticated fallback of any kind;
  recovery is a fresh connection and a fresh handshake (for a
  ``connect``-created connection, ``reconnect()`` below).
- **Authentication failures keep ``auth_transport`` semantics.** A
  failed handshake closes the socket and establishes nothing. A
  channel frame that fails MAC or sequence verification (tampered,
  replayed, reordered, cross-session) raises ``FrameRejected``
  exactly as the in-memory channel does and leaves the connection
  and sequence state undisturbed -- the length prefix was consumed
  exactly, so the stream stays framed and an honest retransmission
  of the expected frame can still succeed -- the sender retains
  its last frame for exactly that (``resend_last_frame()``; see
  the honest limits below for how narrow that primitive is). A
  deployment that
  prefers to drop a connection on bad frames can opt in to a
  junk-frame budget: ``max_consecutive_rejected_frames`` (on
  ``connect``, ``listen``/``SocketListener.accept``, or a directly
  constructed ``SocketConnection``) caps how many consecutive
  rejected frames one connection tolerates; when the streak
  reaches the budget the socket and channel are closed and
  ``SocketTransportError`` is raised, chained from the
  ``FrameRejected`` that exhausted it. An accepted frame resets
  the streak -- an attacker without the session keys cannot
  produce an accepted frame, so in practice the streak counts
  junk since the last honest frame. The default is ``None``:
  unlimited rejected frames, connection undisturbed, exactly the
  behavior above; the policy stays the deployment's choice.
  Adapter callers who authenticate frames outside
  ``receive_message`` report each verdict with
  ``record_frame_rejected`` / ``record_frame_accepted`` so the
  same budget applies on the ``receive_frame`` path. A second,
  independent opt-in limit caps the rate instead of the streak:
  ``rejected_frame_rate_limit=(max_rejected_frames,
  window_seconds)`` (same places) records a monotonic timestamp
  for each rejected frame and closes the socket and channel --
  ``SocketTransportError``, chained from the ``FrameRejected`` on
  the ``receive_message`` path -- when the count inside the
  sliding window ``(now - window_seconds, now]`` reaches
  ``max_rejected_frames``. An accepted frame resets the
  consecutive streak but does not clear the window history, so
  junk interleaved with honest frames still trips the window
  limit; both limits may be set together and whichever trips
  first closes the connection. Its default is likewise ``None``
  (no window limit). Beyond the frame-size cap, the read
  deadline, and these two opt-in limits, there is no junk-frame
  rate limiting.
- **Opt-in TCP keepalive.** ``keepalive`` (on ``connect``,
  ``listen``/``SocketListener.accept``, or a directly constructed
  ``SocketConnection``) asks the kernel to probe an idle
  connection so a silently dead peer (crashed host, dropped NAT
  mapping) eventually surfaces as a socket error instead of an
  indefinitely open connection. ``None`` (the default) and
  ``False`` leave the socket exactly as the OS created it --
  keepalive off unless the OS default says otherwise, which on
  Linux it does not. ``True`` sets ``SO_KEEPALIVE`` with the
  operating system's own idle/interval/probe-count tuning. A
  tuple ``(idle_seconds, interval_seconds, probe_count)`` of
  positive integers additionally sets ``TCP_KEEPIDLE``,
  ``TCP_KEEPINTVL``, and ``TCP_KEEPCNT``; on a platform without
  those constants the tuple is refused during validation,
  before any socket is opened or handshake runs, rather than
  silently downgraded to ``True``. The listener value is a
  default inherited by ``accept`` (the listening socket itself
  is not configured); an explicit ``accept`` value overrides
  it, including ``False`` for off. Applying the options is
  fail-closed: if ``setsockopt`` fails, the socket and channel
  are closed and ``SocketTransportError`` is raised. The
  effective setting is readable as ``connection.keepalive``
  (``None``, ``True``, or the tuning tuple).
- **Manual reconnection.** A connection created by ``connect``
  remembers its dial target (address, endpoint, pinned
  ``peer_id``) and its effective options (timeout, junk-frame
  budget, junk-frame rate limit, keepalive). Once it is closed --
  by ``close()`` or by any terminal failure above -- the caller
  may invoke ``reconnect()`` to dial the same address again and
  run a fresh mutual handshake, returning a *new*
  ``SocketConnection``; the old object stays closed. The fresh
  handshake still pins the same ``peer_id`` (a different peer
  answering fails authentication as usual), uses fresh session
  keys and restarted sequences, and never reuses injected
  deterministic handshake material (``context_id`` /
  ``ephemeral_secret`` / ``aux_rand`` are not retained). Nothing
  carries over: the retained last frame, retransmission and
  junk-frame counters, rate-limit window history, and heartbeat
  buffer/counters/sequence all start empty, and nothing is
  automatically resent -- the application
  decides what to send on the new session, and whether a message
  sent just before the failure was delivered is ambiguous
  (at-most-once vs at-least-once is the application's problem).
  ``reconnect()`` on a still-open connection is refused and
  leaves it undisturbed; accepted and directly constructed
  connections have no dial target and refuse clearly. A failed
  reconnect (peer down, handshake failure) raises
  ``SocketTransportError``, leaves no half-open socket, keeps
  the old connection closed, and may simply be retried.
- **Opt-in bounded reconnect with backoff.**
  ``reconnect_with_backoff(...)`` (``max_attempts``,
  ``initial_delay_seconds``, ``max_delay_seconds``,
  ``backoff_multiplier``) on a closed ``connect``-created
  connection retries that same manual
  ``reconnect()`` -- each attempt a full fresh dial and fresh
  mutual handshake still pinning the same ``peer_id`` -- up to a
  caller-chosen bounded number of attempts, sleeping between
  attempts on a deterministic exponential schedule
  (``initial_delay_seconds``, multiplied by
  ``backoff_multiplier`` after each failure, capped at
  ``max_delay_seconds``; the first attempt runs immediately, with
  no preceding sleep, and there is no jitter). Parameters are
  strictly validated before any socket is touched, and a
  still-open connection or one with no dial target is refused
  undisturbed, exactly as ``reconnect()`` refuses. On success the
  new connection is returned; after the last attempt fails,
  ``SocketTransportError`` is raised chained from that last
  failure, the old object stays closed, and the whole helper may
  simply be called again. Retrying against an impersonator just
  fails the pinned handshake on every attempt (fail-closed);
  retrying never weakens authentication. This is a caller-driven
  helper only: it blocks the calling thread, spawns no
  background thread, never reconnects automatically on a
  send/receive failure, and adds no session resumption or
  replay -- the caller chooses the attempt bound and delays, and
  the no-replay / ambiguous-delivery terms of ``reconnect()``
  apply unchanged.
- **Manual application-level heartbeat.** ``ping()`` sends an
  authenticated heartbeat ping over the established channel and
  waits, under one overall deadline, for the matching pong,
  returning the elapsed seconds. Heartbeat plaintexts carry a
  reserved prefix that ``send_message`` refuses, so application
  plaintext can never be mistaken for one. A peer servicing
  ``receive_message()`` (or itself inside ``ping()``, so
  simultaneous pings cross and both complete) answers a ping
  with a pong automatically and keeps waiting; an unsolicited
  or stale pong is consumed silently, and a malformed heartbeat
  (reserved prefix, bad kind/length) is fail-closed. Authenticated
  application messages that arrive while ``ping()`` waits are
  buffered FIFO and returned by the next ``receive_message()``
  calls, in order, before any further network read; ``close()``
  drops the buffer. Heartbeat frames are authenticated accepted
  frames, so they reset the rejected-frame streak like any other
  accepted frame, and a ping becomes the retained last frame,
  like any other sent frame. This is a manual primitive only:
  no automatic or background heartbeat and no liveness
  guarantee -- the peer must be in ``receive_message()`` /
  ``ping()`` to pong, so a busy-but-alive peer can false-positive
  a timeout, and a failed ping closes the connection (the
  caller picks the timeout). ``ping()`` must only be used while
  the peer is servicing ``receive_message()`` / ``ping()``, never
  mid-adapter-round: the ``receive_frame()`` / ``send_frame()``
  adapter path is unfiltered, so an adapter would see the
  heartbeat plaintext and reject it as malformed protocol.
- **Opt-in bounded connection pool.** ``SocketConnectionPool``
  parks idle client ``SocketConnection`` objects keyed by their
  pinned ``peer_id`` (bounded per peer, with an optional idle
  expiry) so a caller can ``acquire(peer_id, factory)`` an
  already-established connection instead of paying a fresh
  handshake per use, and ``release(connection)`` it back for the
  next borrower. Checkout is exclusive -- one connection is never
  handed to two borrowers at once -- and the pool bookkeeping is
  thread-safe (the connections themselves remain not
  thread-safe). A connection that is closed, carries buffered
  heartbeat-era application messages, or has sat idle past the
  optional expiry is discarded (closed), never pooled or handed
  out, so buffered messages cannot leak to the next borrower;
  a ``factory`` result that is not an open ``SocketConnection``
  to the requested peer, or that carries buffered messages, is
  closed and refused. This is a caller-driven primitive only:
  no background thread, no health-check ping on checkout (the
  peer must be servicing ``receive_message()`` / ``ping()`` to
  pong, so checkout cannot prove liveness -- a stale idle
  connection may fail fail-closed on first use, and the caller
  releases/discards it and retries), no automatic reconnection
  or replacement, and no session resumption or replay. Borrowers
  of one pooled connection share one authenticated session:
  sequences, session keys, the retained last frame, and the
  counters carry over between borrowers, so pool only within
  one trust/application context.

API shape: ``listen(address)`` returns a ``SocketListener`` whose
``accept(endpoint)`` runs the responder side of the full mutual
handshake on the next connection; ``connect(address, endpoint,
peer_id)`` runs the initiator side. Both return a
``SocketConnection`` wrapping the established channel, with
``send_message`` / ``receive_message`` for plaintext (encrypted and
authenticated by the channel), ``ping`` for the manual heartbeat
above, ``reconnect`` / ``reconnect_with_backoff`` for the manual
reconnection above once closed, ``SocketConnectionPool`` for the
opt-in bounded pooling of idle client connections above,
``send_frame`` / ``receive_frame`` for callers that already hold
authenticated frames, and
``resend_last_frame`` for manual retransmission of the exact bytes
of the last frame sent -- the
``auth_transport`` adapters (signing, DKG, evidence, outcome) drive
their own handshakes and produce/consume channel frames, so they
compose by wrapping their established channel:
``SocketConnection(sock, adapter_channel)`` after exchanging the
handshake flights with ``write_framed`` / ``read_framed`` on a raw
socket from ``connect_socket`` / ``SocketListener.accept_socket``.
A ``SocketConnection`` is not thread-safe: one thread per
connection, or external locking.

Honest limits: this is loopback-proven prototype framing around a
custom, unaudited crypto composition -- not production transport.
There is no TLS or Noise and no certificate or identity
provisioning (a durable, rotated ``AuthEndpoint`` -- roster-state
store, monotonic anchor, adopted rotation certificates -- composes
directly, since this layer takes the endpoint object; provisioning
and revocation remain deployment work). Pooling is
the opt-in caller-driven ``SocketConnectionPool`` above only:
bounded idle connections per pinned ``peer_id`` with optional
idle expiry, exclusive checkout, and closed / buffered-message /
expired connections discarded rather than pooled -- no
background thread, no health-check ping on checkout (the peer
must service ``receive_message()`` / ``ping()`` for a ping, so
checkout cannot prove liveness and a stale idle connection may
fail fail-closed on first use for the caller to discard and
retry), no automatic reconnection or replacement, and no
session resumption or replay; borrowers of one pooled
connection share that one authenticated session (sequences,
session keys, retained last frame, and counters carry over), so
pool only within one trust/application context. Reconnection
is the manual primitives above
only: ``connect``-created connections only (accepted and
directly constructed connections cannot reconnect), caller-driven
-- ``reconnect()`` for a single attempt, or the opt-in bounded
``reconnect_with_backoff()`` retrying it with a deterministic
capped exponential delay schedule between attempts, blocking the
calling thread -- with no background thread, no automatic
reconnection on a send/receive failure, and no session
resumption or replay. A reconnect is a fresh TCP connection and
a fresh handshake with new keys and restarted sequences (against
an impersonator, every retry attempt just fails that pinned
handshake, fail-closed), nothing is resent automatically, and
delivery of anything sent before the failure stays ambiguous
for the application to resolve; callers choose the attempt bound
and delays, and an exhausted ``reconnect_with_backoff()`` leaves
the old connection closed and retryable. Keepalive is the opt-in above
only: off by
default, kernel probes only (a live kernel with a wedged peer
process still looks alive to keepalive), tuning
only where the platform exposes ``TCP_KEEPIDLE`` /
``TCP_KEEPINTVL`` / ``TCP_KEEPCNT``, and a dead peer is detected
only after idle + interval x probe_count, at which point the next
read/write fails closed as usual -- keepalive neither reconnects
nor replays anything. Heartbeat is the manual ``ping()``
primitive above only: no automatic or background heartbeat, no
liveness guarantee (the peer must be servicing
``receive_message()`` / ``ping()`` to pong, so a busy-but-alive
peer can false-positive a timeout), a failed ping closes the
connection, and it must not be used mid-adapter-round, where the
unfiltered adapter path would reject the heartbeat plaintext as
malformed protocol. Retransmission is a manual,
last-frame-only primitive: ``SocketConnection`` retains an
immutable copy of the last frame successfully handed to the
socket (via ``send_frame``, so ``send_message`` is covered) and
``resend_last_frame()`` writes those exact bytes again -- no
re-encryption, no channel sequence advance -- so a frame
tampered in transit and rejected by the peer can be resent byte
for byte instead of the next ``send_message`` advancing the
sequence past the peer's expected sequence. There is no
ACK/NACK protocol (the sender learns of a rejection only via an
application-level signal or a missing acknowledgement), no
automatic retransmission, and no multi-frame buffer: the resend
must happen before the next message is sent, and resending the
last frame cannot fill an earlier sequence gap. If the peer
already accepted the frame, a resend is a replay and the peer
rejects it undisturbed (sequence check). The retained bytes are
never exposed publicly (only ``has_last_frame`` and the
``last_frame_retransmissions`` counter), and ``close()`` drops
them. Junk-frame
limiting is the two opt-in limits above only (the
consecutive-rejected-frame budget and the sliding time-window
rate limit): both default to unlimited, and on the adapter
(``receive_frame``) path frames count toward either limit only
if the caller reports verdicts via ``record_frame_rejected`` /
``record_frame_accepted``. The signing, DKG (complaint-round
and verdict-digest broadcasts included), evidence, and outcome
adapters are all driven over loopback sockets in tests -- the
evidence commitment frame and the outcome partial frame each
additionally proven byte-flipped in transit through a proxy,
rejected fail-closed, and accepted on honest retransmission.
Production needs an audited transport with
reviewed key handling. Injected ephemeral secrets, context ids,
and signature aux randomness are deterministic test fixtures only.
Signet/test design only -- no mainnet keys, no real funds, no token.
"""

from __future__ import annotations

import math
import socket
import threading
import time
from collections import deque

import auth_transport
from auth_transport import (
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedChannel,
    FrameRejected,
)

__all__ = [
    "SocketTransportError",
    "SocketConnection",
    "SocketConnectionPool",
    "SocketListener",
    "listen",
    "connect",
    "connect_socket",
    "encode_frame",
    "write_framed",
    "read_framed",
    "LENGTH_PREFIX_BYTES",
    "MAX_WIRE_FRAME_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_RECONNECT_ATTEMPTS",
    "MAX_POOL_IDLE_PER_PEER",
]

#: Bytes in the big-endian length prefix preceding every payload.
LENGTH_PREFIX_BYTES = 4

#: Largest payload one framed unit may carry: the largest frame an
#: ``AuthenticatedChannel`` produces (17-byte header + maximum
#: plaintext + 32-byte MAC). Handshake flights are far smaller.
#: Anything larger is refused from the length prefix alone.
MAX_WIRE_FRAME_BYTES = 17 + auth_transport.MAX_PLAINTEXT_BYTES + 32

#: Default deadline, in seconds, for connect/accept and for each
#: framed read or write to complete as a whole.
DEFAULT_TIMEOUT_SECONDS = 10.0

#: Largest ``max_attempts`` ``reconnect_with_backoff`` accepts.
#: The helper is deliberately bounded: a caller that wants to
#: keep retrying past this calls it again, so no single call can
#: block its thread on an effectively unbounded retry loop.
MAX_RECONNECT_ATTEMPTS = 100

#: Largest ``max_idle_per_peer`` ``SocketConnectionPool`` accepts.
#: The pool is deliberately bounded: no single pool can park an
#: effectively unbounded number of idle connections per peer.
MAX_POOL_IDLE_PER_PEER = 64

_RECV_CHUNK_BYTES = 65_536

#: Reserved plaintext prefix for application-level heartbeat
#: frames: prefix + b"ping"/b"pong" + an 8-byte big-endian
#: per-connection sequence. ``send_message`` refuses plaintext
#: starting with this prefix, so application plaintext can never
#: be mistaken for a heartbeat. Not exported: callers use
#: ``SocketConnection.ping`` and never build these by hand.
_HEARTBEAT_PREFIX = b"\x00SATD-HEARTBEAT-v1\x00"
_HEARTBEAT_KINDS = (b"ping", b"pong")
_HEARTBEAT_PAYLOAD_BYTES = len(_HEARTBEAT_PREFIX) + 4 + 8


class SocketTransportError(AuthTransportError):
    """The socket layer failed; the connection is closed.

    EOF, truncation, an oversized or zero length prefix, a timeout,
    a reset, or use of a closed connection all land here. The
    failure is terminal for that connection: recovery is a fresh
    connection and a fresh handshake (``reconnect()`` on a closed
    ``connect``-created connection), never resynchronization.
    """


def _check_timeout(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise SocketTransportError("timeout must be a number of seconds")
    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise SocketTransportError("timeout must be positive and finite")
    return timeout


def _check_max_consecutive_rejected_frames(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SocketTransportError(
            "max_consecutive_rejected_frames must be None (unlimited) "
            "or a positive integer"
        )
    return value


def _check_rejected_frame_rate_limit(value):
    if value is None:
        return None
    if not isinstance(value, tuple) or len(value) != 2:
        raise SocketTransportError(
            "rejected_frame_rate_limit must be None (unlimited) or a "
            "(max_rejected_frames, window_seconds) pair"
        )
    max_rejected_frames, window_seconds = value
    if isinstance(max_rejected_frames, bool) \
            or not isinstance(max_rejected_frames, int) \
            or max_rejected_frames < 1:
        raise SocketTransportError(
            "rejected_frame_rate_limit max_rejected_frames must be a "
            "positive integer"
        )
    if isinstance(window_seconds, bool) \
            or not isinstance(window_seconds, (int, float)):
        raise SocketTransportError(
            "rejected_frame_rate_limit window_seconds must be a "
            "positive finite number of seconds"
        )
    try:
        window_seconds = float(window_seconds)
    except OverflowError:
        raise SocketTransportError(
            "rejected_frame_rate_limit window_seconds must be a "
            "positive finite number of seconds"
        ) from None
    if not math.isfinite(window_seconds) or window_seconds <= 0:
        raise SocketTransportError(
            "rejected_frame_rate_limit window_seconds must be a "
            "positive finite number of seconds"
        )
    return (max_rejected_frames, window_seconds)


#: ``TCP_*`` constants a tuned keepalive tuple needs; checked at
#: validation time so an unsupported platform refuses the tuple
#: before any socket is opened instead of silently ignoring the
#: tuning.
_KEEPALIVE_TUNING_CONSTANTS = (
    "TCP_KEEPIDLE",
    "TCP_KEEPINTVL",
    "TCP_KEEPCNT",
)


def _check_keepalive(value):
    """Normalize a ``keepalive`` option, or raise.

    ``None`` and ``False`` normalize to ``None`` (off; the socket
    is left exactly as the OS created it), ``True`` stays
    ``True`` (``SO_KEEPALIVE`` with OS-default tuning), and a
    tuple ``(idle_seconds, interval_seconds, probe_count)`` of
    positive integers stays a tuple (``SO_KEEPALIVE`` plus
    ``TCP_KEEPIDLE`` / ``TCP_KEEPINTVL`` / ``TCP_KEEPCNT``).
    Anything else -- including ``1``/``0``, lists, and dicts --
    is refused, as is a tuning tuple on a platform without the
    ``TCP_*`` constants or ``True`` without ``SO_KEEPALIVE``:
    unsupported keepalive is never silently downgraded.
    """
    if value is None or value is False:
        return None
    if value is True:
        if not hasattr(socket, "SO_KEEPALIVE"):
            raise SocketTransportError(
                "keepalive=True is unsupported on this platform: "
                "socket.SO_KEEPALIVE is unavailable"
            )
        return True
    if not isinstance(value, tuple) or len(value) != 3:
        raise SocketTransportError(
            "keepalive must be None or False (off), True "
            "(SO_KEEPALIVE with OS-default tuning), or an "
            "(idle_seconds, interval_seconds, probe_count) tuple"
        )
    for name, item in zip(
        ("idle_seconds", "interval_seconds", "probe_count"), value, strict=True
    ):
        if isinstance(item, bool) or not isinstance(item, int) \
                or item < 1:
            raise SocketTransportError(
                f"keepalive {name} must be a positive integer"
            )
    missing = [
        name for name in _KEEPALIVE_TUNING_CONSTANTS
        if not hasattr(socket, name)
    ]
    if not hasattr(socket, "SO_KEEPALIVE"):
        missing.insert(0, "SO_KEEPALIVE")
    if missing:
        raise SocketTransportError(
            "keepalive tuning is unsupported on this platform: "
            + ", ".join(f"socket.{name}" for name in missing)
            + " unavailable; use keepalive=True for OS-default "
            "tuning instead of silently ignoring the tuple"
        )
    return value


def _apply_keepalive(sock, keepalive):
    """Apply a normalized ``keepalive`` option to ``sock``.

    ``None`` touches nothing. Otherwise ``SO_KEEPALIVE`` is set,
    plus the ``TCP_KEEPIDLE`` / ``TCP_KEEPINTVL`` /
    ``TCP_KEEPCNT`` tuning for a tuple. A socket without
    ``setsockopt`` or any ``setsockopt`` failure raises
    ``SocketTransportError``; the caller closes the socket (and
    channel) fail-closed, so a partially applied configuration
    is never handed out as a live connection.
    """
    if keepalive is None:
        return
    setsockopt = getattr(sock, "setsockopt", None)
    if not callable(setsockopt):
        raise SocketTransportError(
            "keepalive requires a socket with setsockopt"
        )
    try:
        setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if isinstance(keepalive, tuple):
            idle_seconds, interval_seconds, probe_count = keepalive
            setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle_seconds
            )
            setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPINTVL,
                interval_seconds,
            )
            setsockopt(
                socket.IPPROTO_TCP, socket.TCP_KEEPCNT, probe_count
            )
    except (OSError, OverflowError) as exc:
        raise SocketTransportError(
            f"applying keepalive {keepalive!r} failed: {exc}"
        ) from exc


def _check_clock(clock):
    if not callable(clock):
        raise SocketTransportError("_clock must be callable")
    return clock


def _check_sleep(sleep):
    if not callable(sleep):
        raise SocketTransportError("_sleep must be callable")
    return sleep


def _check_finite_number(value, name, requirement):
    """Normalize ``value`` to a finite float, or raise.

    Bools and non-numbers are refused, as are NaN, infinities,
    and integers too large to represent as a float; ``requirement``
    completes the error message (``"<name> must be ..."``).
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SocketTransportError(f"{name} must be {requirement}")
    try:
        value = float(value)
    except OverflowError:
        raise SocketTransportError(
            f"{name} must be {requirement}"
        ) from None
    if not math.isfinite(value):
        raise SocketTransportError(f"{name} must be {requirement}")
    return value


def _check_reconnect_backoff(max_attempts, initial_delay_seconds,
                             max_delay_seconds, backoff_multiplier):
    """Validate ``reconnect_with_backoff`` parameters, or raise.

    Returns the normalized ``(max_attempts, initial_delay_seconds,
    max_delay_seconds, backoff_multiplier)`` with the delays and
    multiplier as floats. Everything is checked here, before any
    socket is touched: ``max_attempts`` is a positive integer no
    larger than ``MAX_RECONNECT_ATTEMPTS`` (the helper is bounded
    by design), both delays are finite and non-negative with
    ``initial_delay_seconds <= max_delay_seconds``, and
    ``backoff_multiplier`` is finite and at least 1 (a multiplier
    below 1 would shrink the delay after each failure, which is
    not backoff). Bools are refused everywhere.
    """
    if isinstance(max_attempts, bool) \
            or not isinstance(max_attempts, int) \
            or not 1 <= max_attempts <= MAX_RECONNECT_ATTEMPTS:
        raise SocketTransportError(
            "max_attempts must be a positive integer no larger "
            f"than {MAX_RECONNECT_ATTEMPTS}"
        )
    initial_delay_seconds = _check_finite_number(
        initial_delay_seconds, "initial_delay_seconds",
        "a finite non-negative number of seconds",
    )
    max_delay_seconds = _check_finite_number(
        max_delay_seconds, "max_delay_seconds",
        "a finite non-negative number of seconds",
    )
    if initial_delay_seconds < 0 or max_delay_seconds < 0:
        raise SocketTransportError(
            "initial_delay_seconds and max_delay_seconds must be "
            "finite non-negative numbers of seconds"
        )
    if initial_delay_seconds > max_delay_seconds:
        raise SocketTransportError(
            "initial_delay_seconds must not exceed max_delay_seconds"
        )
    backoff_multiplier = _check_finite_number(
        backoff_multiplier, "backoff_multiplier",
        "a finite number of at least 1",
    )
    if backoff_multiplier < 1:
        raise SocketTransportError(
            "backoff_multiplier must be a finite number of at least 1"
        )
    return (
        max_attempts,
        initial_delay_seconds,
        max_delay_seconds,
        backoff_multiplier,
    )



def _check_pool_max_idle_per_peer(value):
    """Validate a pool ``max_idle_per_peer``, or raise.

    A positive integer no larger than ``MAX_POOL_IDLE_PER_PEER``
    (the pool is bounded by design); bools are refused.
    """
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= MAX_POOL_IDLE_PER_PEER:
        raise SocketTransportError(
            "max_idle_per_peer must be a positive integer no "
            f"larger than {MAX_POOL_IDLE_PER_PEER}"
        )
    return value


def _check_pool_max_idle_seconds(value):
    """Normalize a pool ``max_idle_seconds``, or raise.

    ``None`` (the default) stays ``None``: idle connections do
    not expire. Otherwise a positive finite number of seconds,
    normalized to ``float``; bools are refused.
    """
    if value is None:
        return None
    value = _check_finite_number(
        value, "max_idle_seconds",
        "None (no expiry) or a positive finite number of seconds",
    )
    if value <= 0:
        raise SocketTransportError(
            "max_idle_seconds must be None (no expiry) or a "
            "positive finite number of seconds"
        )
    return value


def _check_pool_health_check_timeout(value):
    """Normalize a pool ``health_check_timeout``, or raise.

    ``None`` (the default) stays ``None``: checkout runs no
    health check. Otherwise a positive finite number of
    seconds, normalized to ``float``; bools are refused.
    """
    if value is None:
        return None
    value = _check_finite_number(
        value, "health_check_timeout",
        "None (no health check) or a positive finite number "
        "of seconds",
    )
    if value <= 0:
        raise SocketTransportError(
            "health_check_timeout must be None (no health "
            "check) or a positive finite number of seconds"
        )
    return value


def _check_pool_peer_id(peer_id):
    """Validate a pool ``peer_id``, or raise.

    The same identity space as the handshake: an integer in
    ``[0, 2^32 - 1]`` (bools refused), matching
    ``SocketConnection.peer_id``.
    """
    if isinstance(peer_id, bool) or not isinstance(peer_id, int) \
            or not 0 <= peer_id <= 0xFFFFFFFF:
        raise SocketTransportError(
            "peer_id must be an integer in [0, 2^32 - 1]"
        )
    return peer_id

def _check_address(address):
    if (
        not isinstance(address, tuple)
        or len(address) != 2
        or not isinstance(address[0], str)
        or not address[0]
        or isinstance(address[1], bool)
        or not isinstance(address[1], int)
        or not 0 <= address[1] <= 65_535
    ):
        raise SocketTransportError(
            "address must be a (host, port) tuple with port in 0..65535"
        )
    return address


def _check_reconnect_target(value):
    """Normalize a remembered dial target, or raise.

    ``None`` (accepted and directly constructed connections) stays
    ``None``: no dial target is known, so ``reconnect()`` refuses.
    Otherwise the value must be the ``(address, endpoint,
    peer_id)`` triple ``connect`` dialed, strictly validated so a
    malformed target is refused at construction, before any
    socket is touched, instead of at reconnect time.
    """
    if value is None:
        return None
    if not isinstance(value, tuple) or len(value) != 3:
        raise SocketTransportError(
            "_reconnect_target must be None or an "
            "(address, endpoint, peer_id) tuple"
        )
    address, endpoint, peer_id = value
    address = _check_address(address)
    if not isinstance(endpoint, AuthEndpoint):
        raise SocketTransportError(
            "_reconnect_target endpoint must be an AuthEndpoint"
        )
    if isinstance(peer_id, bool) or not isinstance(peer_id, int) \
            or not 0 <= peer_id <= 0xFFFFFFFF:
        raise SocketTransportError(
            "_reconnect_target peer_id must be an integer in "
            "[0, 2^32 - 1]"
        )
    return (address, endpoint, peer_id)


def _check_socket_like(sock, what="socket"):
    for method in ("send", "recv", "settimeout", "close"):
        if not callable(getattr(sock, method, None)):
            raise SocketTransportError(
                f"{what} must provide send/recv/settimeout/close"
            )
    return sock


def encode_frame(payload):
    """Length-prefix one handshake flight or channel frame payload.

    Refuses empty and oversized payloads, so a caller can never put
    a frame on the wire that the receiving side would refuse from
    its prefix alone.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise SocketTransportError("frame payload must be bytes")
    payload = bytes(payload)
    if not payload:
        raise SocketTransportError("frame payload must not be empty")
    if len(payload) > MAX_WIRE_FRAME_BYTES:
        raise SocketTransportError(
            f"frame payload exceeds {MAX_WIRE_FRAME_BYTES} bytes"
        )
    return len(payload).to_bytes(LENGTH_PREFIX_BYTES, "big") + payload


def _deadline(timeout):
    return time.monotonic() + timeout


def _remaining(deadline, what):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SocketTransportError(f"{what} timed out")
    return remaining


def _write_all(sock, data, deadline, what):
    """Hand every byte to the socket before the deadline, or raise."""
    view = memoryview(data)
    while view:
        sock.settimeout(_remaining(deadline, what))
        try:
            sent = sock.send(view)
        except (socket.timeout, TimeoutError) as exc:
            raise SocketTransportError(f"{what} timed out") from exc
        except OSError as exc:
            raise SocketTransportError(f"{what} failed: {exc}") from exc
        if sent <= 0:
            raise SocketTransportError(
                f"{what} failed: socket accepted no bytes (closed?)"
            )
        view = view[sent:]


def _read_exactly(sock, count, deadline, what):
    """Read exactly ``count`` bytes before the deadline, or raise.

    Never reads past ``count``, so coalesced frames stay buffered in
    the kernel for the next read; loops over partial segments.
    """
    chunks = []
    remaining = count
    while remaining:
        sock.settimeout(_remaining(deadline, what))
        try:
            chunk = sock.recv(min(remaining, _RECV_CHUNK_BYTES))
        except (socket.timeout, TimeoutError) as exc:
            raise SocketTransportError(f"{what} timed out") from exc
        except OSError as exc:
            raise SocketTransportError(f"{what} failed: {exc}") from exc
        if not chunk:
            if chunks:
                raise SocketTransportError(
                    f"{what} truncated: peer closed mid-frame "
                    f"({count - remaining} of {count} bytes received)"
                )
            raise SocketTransportError(
                f"{what} failed: peer closed the connection (EOF)"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_framed(sock, payload, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Write one length-prefixed payload to a raw socket.

    The whole frame must be handed to the socket within ``timeout``
    seconds. On failure ``SocketTransportError`` is raised; the
    caller owns closing the socket (``SocketConnection`` does).
    """
    _check_socket_like(sock)
    timeout = _check_timeout(timeout)
    _write_framed_before(sock, payload, _deadline(timeout))


def _write_framed_before(sock, payload, deadline):
    """``write_framed`` against an existing overall deadline."""
    _write_all(sock, encode_frame(payload), deadline, "framed write")


def _check_max_frame_bytes(value):
    """A caller cap no larger than the wire cap, or ``None``."""
    if value is None:
        return MAX_WIRE_FRAME_BYTES
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 1 <= value <= MAX_WIRE_FRAME_BYTES:
        raise SocketTransportError(
            f"max_frame_bytes must be an integer in "
            f"1..{MAX_WIRE_FRAME_BYTES}; a protocol whose frames are "
            "kilobytes must not buffer the wire maximum to learn so")
    return value


def read_framed(sock, timeout=DEFAULT_TIMEOUT_SECONDS,
                max_frame_bytes=None):
    """Read one length-prefixed payload from a raw socket.

    The whole frame -- prefix and body -- must arrive within
    ``timeout`` seconds. A zero or oversized length is refused from
    the prefix alone, without reading a body; ``max_frame_bytes``
    lets a protocol with small frames refuse from the prefix at its
    own cap, not the wire maximum. On failure
    ``SocketTransportError`` is raised; the caller owns closing the
    socket (``SocketConnection`` does).
    """
    _check_socket_like(sock)
    timeout = _check_timeout(timeout)
    return _read_framed_before(sock, _deadline(timeout),
                               _check_max_frame_bytes(max_frame_bytes))


def _read_framed_before(sock, deadline,
                        max_frame_bytes=MAX_WIRE_FRAME_BYTES):
    """``read_framed`` against an existing overall deadline."""
    prefix = _read_exactly(sock, LENGTH_PREFIX_BYTES, deadline,
                           "framed read")
    length = int.from_bytes(prefix, "big")
    if length == 0:
        raise SocketTransportError(
            "framed read failed: zero-length frame refused"
        )
    if length > max_frame_bytes:
        raise SocketTransportError(
            f"framed read failed: frame length {length} exceeds "
            f"{max_frame_bytes} bytes; body not read"
        )
    return _read_exactly(sock, length, deadline, "framed read")


def _close_quietly(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (OSError, AttributeError):
        pass
    try:
        sock.close()
    except OSError:
        pass


class SocketConnection:
    """One authenticated channel over one TCP connection.

    Constructed by ``connect`` / ``SocketListener.accept`` after the
    full mutual handshake, or directly around a channel an
    ``auth_transport`` adapter established over a raw socket. The
    peer identity is ``channel.peer_id`` from the handshake; nothing
    on the wire can assert a different sender. A ``connect``-created
    connection additionally remembers its dial target, so once
    closed it can ``reconnect()`` manually, or retry that attempt
    bounded with backoff via ``reconnect_with_backoff()`` (see
    those methods); accepted and directly constructed
    connections cannot. Not
    thread-safe: one thread per connection, or external locking.
    """

    def __init__(self, sock, channel, timeout=DEFAULT_TIMEOUT_SECONDS,
                 max_consecutive_rejected_frames=None,
                 rejected_frame_rate_limit=None,
                 keepalive=None,
                 _clock=time.monotonic,
                 _reconnect_target=None):
        max_consecutive_rejected_frames = \
            _check_max_consecutive_rejected_frames(
                max_consecutive_rejected_frames
            )
        rejected_frame_rate_limit = _check_rejected_frame_rate_limit(
            rejected_frame_rate_limit
        )
        keepalive = _check_keepalive(keepalive)
        _clock = _check_clock(_clock)
        _reconnect_target = _check_reconnect_target(_reconnect_target)
        _check_socket_like(sock)
        if not isinstance(channel, AuthenticatedChannel):
            raise SocketTransportError(
                "channel must be an auth_transport.AuthenticatedChannel"
            )
        if channel.closed:
            raise SocketTransportError("channel is already closed")
        if _reconnect_target is not None:
            # The remembered target must describe this very
            # connection: reconnecting must never silently dial a
            # different peer or act for a different local identity
            # than the handshake established.
            _address, endpoint, peer_id = _reconnect_target
            if peer_id != channel.peer_id \
                    or endpoint.participant_id != channel.local_id:
                raise SocketTransportError(
                    "_reconnect_target does not match the channel: "
                    "endpoint/peer_id must be the local/peer "
                    "identities the handshake established"
                )
        timeout = _check_timeout(timeout)
        # Apply keepalive only after every other argument has
        # validated, so a refused construction never mutates the
        # caller's socket; an apply failure is fail-closed (socket
        # and channel closed) rather than a live connection with a
        # partially applied configuration.
        try:
            _apply_keepalive(sock, keepalive)
        except SocketTransportError:
            channel.close()
            _close_quietly(sock)
            raise
        self._sock = sock
        self._channel = channel
        self._timeout = timeout
        self._keepalive = keepalive
        self._max_consecutive_rejected_frames = \
            max_consecutive_rejected_frames
        self._rejected_frame_streak = 0
        self._rejected_frame_rate_limit = rejected_frame_rate_limit
        # Timestamps of rejected frames inside the sliding window,
        # oldest first; only kept when a rate limit is configured,
        # pruned on every verdict, and bounded by the limit (the
        # verdict that reaches it closes the connection).
        self._rejected_frame_timestamps = []
        # Test seam: monotonic clock for the rate-limit window.
        # Production callers leave the default; tests inject a fake
        # clock so window expiry needs no sleeping.
        self._clock = _clock
        self._last_clock_reading = None
        # Immutable copy of the last frame successfully handed to
        # the socket, retained for manual retransmission via
        # resend_last_frame(); never exposed publicly, dropped by
        # close(). The counter counts successful resends only.
        self._last_frame = None
        self._last_frame_retransmissions = 0
        # Manual heartbeat state: the next ping sequence (starts
        # at 1, increments per ping, modulo 2^64), the read-only
        # counters, and the FIFO of authenticated application
        # messages that arrived while ping() waited for its pong
        # (returned by receive_message() before any network read;
        # dropped by close()). A reconnected connection is a new
        # object, so none of this carries over.
        self._heartbeat_next_sequence = 1
        self._heartbeat_pings_sent = 0
        self._heartbeat_pongs_sent = 0
        self._heartbeat_pongs_received = 0
        self._buffered_messages = deque()
        # Dial target remembered by connect() for manual
        # reconnect(): (address, endpoint, peer_id), or None for
        # accepted / directly constructed connections. The
        # effective options reconnect() reuses are read from this
        # connection at reconnect time (timeout may have been
        # adjusted via its setter); injected deterministic
        # handshake material is deliberately not retained.
        self._reconnect_target = _reconnect_target
        self._closed = False

    @property
    def channel(self):
        """The established channel (for adapter composition)."""
        return self._channel

    @property
    def local_id(self):
        return self._channel.local_id

    @property
    def peer_id(self):
        """Authenticated identity of the peer, from the handshake."""
        return self._channel.peer_id

    @property
    def transcript_hash(self):
        return self._channel.transcript_hash

    @property
    def closed(self):
        return self._closed

    @property
    def can_reconnect(self):
        """Whether a dial target is remembered for ``reconnect()``.

        ``True`` only for connections created by ``connect`` (or
        returned by ``reconnect`` itself); accepted and directly
        constructed connections have no known dial target or
        pinned peer to redial and are ``False``. This says
        nothing about the current state: ``reconnect()`` still
        refuses while the connection is open.
        """
        return self._reconnect_target is not None

    @property
    def max_consecutive_rejected_frames(self):
        """Opt-in junk-frame budget; ``None`` means unlimited."""
        return self._max_consecutive_rejected_frames

    @property
    def rejected_frame_streak(self):
        """Consecutive rejected frames since the last accepted one."""
        return self._rejected_frame_streak

    @property
    def rejected_frame_rate_limit(self):
        """Opt-in sliding-window junk limit; ``None`` is unlimited.

        When set, a ``(max_rejected_frames, window_seconds)`` pair
        with ``window_seconds`` normalized to ``float``.
        """
        return self._rejected_frame_rate_limit

    @property
    def rejected_frames_in_window(self):
        """Rejected frames inside the current sliding window.

        Expired timestamps are pruned before counting. Always 0
        when no ``rejected_frame_rate_limit`` is configured (no
        history is kept then).
        """
        if self._rejected_frame_rate_limit is None:
            return 0
        self._prune_rejected_frame_timestamps(self._now())
        return len(self._rejected_frame_timestamps)

    @property
    def keepalive(self):
        """Effective opt-in TCP keepalive setting.

        ``None`` means off (the socket was left exactly as the OS
        created it), ``True`` means ``SO_KEEPALIVE`` with
        OS-default tuning, and a tuple is the applied
        ``(idle_seconds, interval_seconds, probe_count)`` tuning.
        """
        return self._keepalive

    @property
    def has_last_frame(self):
        """Whether a last sent frame is retained for retransmission.

        ``True`` after the first successful ``send_frame`` /
        ``send_message`` and until ``close()`` drops the retained
        bytes. The retained frame bytes themselves are never
        exposed publicly.
        """
        return self._last_frame is not None

    @property
    def last_frame_retransmissions(self):
        """Successful ``resend_last_frame()`` calls on this connection.

        Counts only resends whose bytes were handed to the socket;
        the count may persist after ``close()`` (the retained frame
        bytes do not).
        """
        return self._last_frame_retransmissions

    @property
    def heartbeat_pings_sent(self):
        """Heartbeat pings successfully sent by ``ping()``."""
        return self._heartbeat_pings_sent

    @property
    def heartbeat_pongs_sent(self):
        """Heartbeat pongs sent automatically answering a ping."""
        return self._heartbeat_pongs_sent

    @property
    def heartbeat_pongs_received(self):
        """Matching pongs that completed a ``ping()``.

        Only the pong whose sequence matches the outstanding
        ping counts; unsolicited, stale, or non-matching pongs
        are consumed silently and do not count.
        """
        return self._heartbeat_pongs_received

    @property
    def buffered_message_count(self):
        """Application messages buffered while ``ping()`` waited.

        Authenticated application messages that arrived during a
        ``ping()`` are buffered FIFO for the next
        ``receive_message()`` calls; this counts them without
        consuming any. ``close()`` drops the buffer, so a closed
        connection reports 0. ``SocketConnectionPool`` uses this
        to refuse pooling a connection whose buffered messages
        would otherwise leak to the next borrower.
        """
        return len(self._buffered_messages)

    @property
    def timeout(self):
        """Deadline in seconds for each framed read/write."""
        return self._timeout

    @timeout.setter
    def timeout(self, timeout):
        self._timeout = _check_timeout(timeout)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    def close(self):
        """Close the socket and the channel; idempotent.

        Drops the retained last-frame bytes (``has_last_frame`` is
        ``False`` afterwards) and any application messages
        buffered while ``ping()`` waited; the retransmission and
        heartbeat counters may persist.
        """
        self._last_frame = None
        self._buffered_messages.clear()
        if self._closed:
            return
        self._closed = True
        self._channel.close()
        _close_quietly(self._sock)

    def _check_reconnectable(self):
        """Refuse reconnection without a dial target or while open.

        Shared by ``reconnect()`` and ``reconnect_with_backoff()``;
        either refusal leaves the connection undisturbed.
        """
        if self._reconnect_target is None:
            raise SocketTransportError(
                "cannot reconnect: this connection was accepted or "
                "directly constructed, so no dial target or pinned "
                "peer is known; only connect()-created connections "
                "can reconnect"
            )
        if not self._closed:
            raise SocketTransportError(
                "cannot reconnect: connection is still open; "
                "close it first"
            )

    def reconnect(self):
        """Manually reconnect to the same peer; return a new connection.

        Only for a closed connection created by ``connect`` (or
        returned by an earlier ``reconnect``): it dials the
        remembered address again and runs a fresh mutual
        handshake with the remembered endpoint, still pinning the
        same ``peer_id`` -- a different peer answering fails
        authentication as usual -- reusing this connection's
        effective options (current ``timeout``, junk-frame budget,
        junk-frame rate limit, keepalive). The returned
        ``SocketConnection`` is a new object with fresh session
        keys and restarted sequences; this connection stays
        closed. Injected deterministic handshake material
        (``context_id`` / ``ephemeral_secret`` / ``aux_rand``) is
        not retained or reused, and the endpoint is used as it
        currently stands (a roster rotation adopted between
        sessions applies to the fresh handshake).

        No replay: the retained last frame, retransmission and
        junk-frame counters, rate-limit window history, and
        heartbeat buffer/counters/sequence do not carry over --
        the new connection starts with an empty buffer, zeroed
        counters, and ping sequence 1 -- and nothing is
        automatically resent. The
        application decides what to send on the new session;
        whether a message sent just before the failure was
        delivered is ambiguous, so at-most-once vs at-least-once
        delivery is the application's problem. There is no
        automatic or background reconnection, and pooling only
        as the separate opt-in caller-driven
        ``SocketConnectionPool`` -- this is a manual primitive
        only; for bounded
        caller-driven retries of this same attempt with backoff
        between them, see ``reconnect_with_backoff()``.

        Raises ``SocketTransportError`` if this connection has no
        remembered dial target (accepted or directly constructed:
        no address or pinned peer is known to redial), if it is
        still open (refused undisturbed -- close it first), or if
        the reconnect attempt fails (peer down, framing, timeout,
        or handshake failure, chained as the cause): failure is
        fail-closed, leaves no half-open socket, keeps this
        connection closed, and ``reconnect()`` may simply be
        retried.
        """
        self._check_reconnectable()
        address, endpoint, peer_id = self._reconnect_target
        try:
            return connect(
                address, endpoint, peer_id, timeout=self._timeout,
                max_consecutive_rejected_frames=(
                    self._max_consecutive_rejected_frames
                ),
                rejected_frame_rate_limit=(
                    self._rejected_frame_rate_limit
                ),
                keepalive=self._keepalive,
                _clock=self._clock,
            )
        except SocketTransportError:
            raise
        except AuthTransportError as exc:
            # Handshake/authentication failure (including a
            # different peer answering): connect() has already
            # closed the fresh socket; surface it as the socket
            # layer's terminal error, chained, so a failed
            # reconnect is uniformly SocketTransportError.
            raise SocketTransportError(
                f"reconnect to peer {peer_id} at "
                f"{address[0]}:{address[1]} failed: {exc}"
            ) from exc

    def reconnect_with_backoff(self, max_attempts=5,
                               initial_delay_seconds=0.5,
                               max_delay_seconds=30.0,
                               backoff_multiplier=2.0,
                               _sleep=time.sleep):
        """Reconnect with bounded retries and backoff; return new.

        Opt-in, caller-driven retry loop around ``reconnect()``:
        up to ``max_attempts`` full reconnect attempts (each a
        fresh dial and fresh mutual handshake still pinning the
        same ``peer_id``, with this connection's effective
        options), sleeping between attempts on a deterministic
        exponential schedule -- ``initial_delay_seconds`` after
        the first failure, multiplied by ``backoff_multiplier``
        after each further failure, capped at
        ``max_delay_seconds``, with no jitter. The first attempt
        runs immediately, with no preceding sleep, and no sleep
        follows the last attempt. On success the new
        ``SocketConnection`` is returned, exactly as
        ``reconnect()`` returns it (fresh session keys, restarted
        sequences, nothing carried over or resent automatically,
        pre-failure delivery still ambiguous for the
        application); this connection stays closed either way.

        Parameters are strictly validated before any socket is
        touched: ``max_attempts`` must be a positive integer no
        larger than ``MAX_RECONNECT_ATTEMPTS`` (callers choose
        the bound; a caller wanting more retries calls again),
        both delays must be finite non-negative numbers with
        ``initial_delay_seconds <= max_delay_seconds``, and
        ``backoff_multiplier`` must be finite and at least 1;
        bools are refused everywhere. A still-open connection or
        one with no remembered dial target (accepted or directly
        constructed) is then refused undisturbed, exactly as
        ``reconnect()`` refuses, before any attempt or sleep.

        After the last attempt fails, ``SocketTransportError`` is
        raised chained from that last failure; the old object
        stays closed and the helper may simply be called again.
        Retrying against an impersonator just fails the pinned
        handshake on every attempt (fail-closed) -- retrying
        never weakens authentication, and each failed attempt
        leaves no half-open socket. Honest limits: this blocks
        the calling thread (sleeps included), spawns no
        background thread, and never reconnects automatically
        on a send/receive failure; there is no session
        resumption or replay, and pooling exists only as the
        separate opt-in caller-driven ``SocketConnectionPool``.

        ``_sleep`` is a private test seam (like ``_clock``):
        production callers leave the ``time.sleep`` default;
        tests inject a recording callable so the schedule is
        proven without actually waiting. An exception from
        ``_sleep`` propagates as-is, leaving this connection
        closed and retryable.
        """
        (max_attempts, initial_delay_seconds, max_delay_seconds,
         backoff_multiplier) = _check_reconnect_backoff(
            max_attempts, initial_delay_seconds, max_delay_seconds,
            backoff_multiplier,
        )
        _sleep = _check_sleep(_sleep)
        self._check_reconnectable()
        delay = initial_delay_seconds
        last_failure = None
        for attempt in range(1, max_attempts + 1):
            try:
                return self.reconnect()
            except SocketTransportError as exc:
                last_failure = exc
            if attempt == max_attempts:
                break
            _sleep(delay)
            # Cap after multiplying; a product overflowing to
            # infinity still caps to max_delay_seconds.
            delay = min(max_delay_seconds, delay * backoff_multiplier)
        raise SocketTransportError(
            f"reconnect_with_backoff: all {max_attempts} "
            "attempt(s) failed; connection stays closed and may "
            "be retried"
        ) from last_failure

    def _require_open(self):
        if self._closed:
            raise SocketTransportError("connection is closed")

    def send_frame(self, frame):
        """Send one already-authenticated channel frame.

        For adapter callers holding frames from
        ``AuthenticatedParticipant`` / ``AuthenticatedCoordinator``
        and their siblings. The receiving side accepts only frames
        that verify on its channel, so this is not a plaintext path.
        A locally invalid frame (empty, oversized, not bytes) raises
        before anything is sent and leaves the connection -- and
        the retained last frame -- untouched; a socket/framing
        failure closes the connection. On success an immutable
        copy of ``frame`` replaces the retained last frame, so
        ``resend_last_frame()`` can retransmit these exact bytes;
        only the most recent frame is retained (no multi-frame
        buffer).
        """
        self._require_open()
        self._send_frame_before(frame, _deadline(self._timeout))

    def send_frame_before(self, frame, deadline):
        """``send_frame`` against a caller's overall deadline.

        The sending twin of ``receive_frame_before``: a peer that
        stops reading near the end of a slot must not buy a further
        full I/O timeout past the slot end with the push that was
        meant to help it (``slot_deadlines.py``).  The whole frame
        is handed to the socket by ``deadline`` (a
        ``time.monotonic`` instant) or the connection closes with
        the transport error.
        """
        self._require_open()
        self._send_frame_before(frame, deadline)

    def _send_frame_before(self, frame, deadline):
        """``send_frame`` against an existing overall deadline.

        Same semantics: a locally invalid frame raises before
        anything is sent, leaving the connection and the retained
        last frame untouched; a socket/framing failure (including
        the deadline expiring) closes the connection; on success
        the frame becomes the retained last frame.
        """
        encode_frame(frame)  # local validation only; bytes discarded
        payload = bytes(frame)
        try:
            _write_framed_before(self._sock, payload, deadline)
        except SocketTransportError:
            self.close()
            raise
        self._last_frame = payload

    def resend_last_frame(self):
        """Retransmit the exact bytes of the last frame sent.

        Manual, last-frame-only retransmission: writes the frame
        retained by the most recent successful ``send_frame`` /
        ``send_message`` again, byte for byte -- no re-encryption
        and no channel sequence advance -- and leaves the
        retention unchanged, so it can be resent again. This is
        the recovery path when a frame was tampered in transit
        and rejected by the peer: the peer's expected sequence
        never advanced, so the exact bytes are still acceptable,
        whereas the next ``send_message`` would advance past it.
        Honest limits: there is no ACK/NACK protocol (the sender
        learns of a rejection only via an application-level signal
        or a missing acknowledgement), no automatic
        retransmission, and no multi-frame buffer -- resend before
        sending the next message; resending the last frame cannot
        fill an earlier sequence gap. If the peer already accepted
        the frame, the resend is a replay and the peer rejects it
        undisturbed (sequence check). Raises
        ``SocketTransportError`` if the connection is closed, or
        if no frame has been sent yet (that refusal leaves the
        connection open and undisturbed); a socket/framing failure
        closes the connection, as in ``send_frame``. On success
        ``last_frame_retransmissions`` increments by one.
        """
        self._require_open()
        if self._last_frame is None:
            raise SocketTransportError(
                "no frame retained for retransmission: nothing has "
                "been sent on this connection yet"
            )
        self._resend_last_frame_before(_deadline(self._timeout))

    def resend_last_frame_before(self, deadline):
        """``resend_last_frame`` against a caller's overall deadline.

        A phase that retransmits while waiting must not buy a full
        I/O timeout past its own deadline with the retransmission
        (``slot_deadlines.py``): the write finishes by ``deadline``
        (a ``time.monotonic`` instant) or the connection closes
        with the transport error, exactly as a timed-out send does.
        """
        self._require_open()
        if self._last_frame is None:
            raise SocketTransportError(
                "no frame retained for retransmission: nothing has "
                "been sent on this connection yet"
            )
        self._resend_last_frame_before(deadline)

    def _resend_last_frame_before(self, deadline):
        try:
            _write_framed_before(self._sock, self._last_frame, deadline)
        except SocketTransportError:
            self.close()
            raise
        self._last_frame_retransmissions += 1

    def receive_frame(self, max_frame_bytes=None):
        """Receive one channel frame, still encrypted+MACed.

        For adapter callers feeding ``receive_frame(channel, frame)``
        on their side. A socket/framing failure closes the
        connection; frame authentication is the adapter/channel's
        check on the returned bytes. No filtering happens here:
        a heartbeat frame from a peer ``ping()`` would surface as
        heartbeat plaintext on the adapter's channel and be
        rejected there as malformed protocol, so ``ping()`` must
        only be used while the peer is servicing
        ``receive_message()`` / ``ping()``, never mid-adapter-round.
        """
        self._require_open()
        return self._receive_frame_before(
            _deadline(self._timeout),
            _check_max_frame_bytes(max_frame_bytes))

    def receive_frame_before(self, deadline, max_frame_bytes=None):
        """``receive_frame`` against a caller's overall deadline.

        A frame that becomes readable at the end of a phase must
        not buy a further full I/O timeout past the phase deadline
        (``slot_deadlines.py``): the whole frame arrives by
        ``deadline`` (a ``time.monotonic`` instant) or the
        connection closes with the transport error.
        """
        self._require_open()
        return self._receive_frame_before(
            deadline, _check_max_frame_bytes(max_frame_bytes))

    def _receive_frame_before(self, deadline,
                              max_frame_bytes=MAX_WIRE_FRAME_BYTES):
        """``receive_frame`` against an existing overall deadline."""
        try:
            return _read_framed_before(self._sock, deadline,
                                       max_frame_bytes)
        except SocketTransportError:
            self.close()
            raise

    def send_message(self, plaintext):
        """Encrypt+MAC one plaintext on the channel and send it.

        A locally invalid plaintext (not bytes, or over the channel
        maximum) raises ``AuthTransportError`` before anything is
        sent and leaves the connection and sequence state untouched.
        Plaintext starting with the reserved heartbeat prefix is
        refused with ``SocketTransportError`` before the channel is
        touched, likewise leaving the connection, the sequence
        state, and the retained last frame undisturbed, so
        application plaintext can never be mistaken for a
        heartbeat. A socket/framing failure closes the connection.
        On success the encrypted frame becomes the retained last
        frame for ``resend_last_frame()``.
        """
        self._require_open()
        if isinstance(plaintext, (bytes, bytearray)) \
                and bytes(plaintext).startswith(_HEARTBEAT_PREFIX):
            raise SocketTransportError(
                "plaintext starts with the reserved heartbeat "
                "prefix; refusing to send it as an application "
                "message"
            )
        frame = self._channel.send(plaintext)
        self.send_frame(frame)

    def _now(self):
        """Current clock reading, clamped to never go backwards.

        The default clock is ``time.monotonic``; the clamp guards
        an injected clock (test seam) that steps backwards: the
        reading is held at the highest value seen so far, so a
        backwards step neither crashes nor resurrects timestamps
        already pruned as expired.
        """
        try:
            reading = float(self._clock())
        except (TypeError, ValueError, OverflowError):
            raise SocketTransportError(
                "_clock must return a finite number"
            ) from None
        if not math.isfinite(reading):
            raise SocketTransportError(
                "_clock must return a finite number"
            )
        if self._last_clock_reading is None \
                or reading > self._last_clock_reading:
            self._last_clock_reading = reading
        return self._last_clock_reading

    def _prune_rejected_frame_timestamps(self, now):
        """Drop timestamps at or before ``now - window_seconds``.

        The window is ``(now - window_seconds, now]``: a rejection
        exactly ``window_seconds`` old has expired.
        """
        _max_rejected, window_seconds = self._rejected_frame_rate_limit
        cutoff = now - window_seconds
        timestamps = self._rejected_frame_timestamps
        expired = 0
        while expired < len(timestamps) \
                and timestamps[expired] <= cutoff:
            expired += 1
        if expired:
            del timestamps[:expired]

    def record_frame_rejected(self):
        """Report one frame the caller rejected; return the streak.

        For adapter callers who authenticate frames outside
        ``receive_message`` (the ``receive_frame`` path): each
        rejected verdict increments the consecutive-rejected-frame
        streak and, when a ``rejected_frame_rate_limit`` is
        configured, records a timestamp in its sliding window.
        Without either limit the streak is observability only and
        never closes the connection. With a
        ``max_consecutive_rejected_frames`` budget and/or a
        ``rejected_frame_rate_limit``, the verdict that reaches
        either limit (whichever trips first; both may trip on the
        same verdict) closes the socket and channel and raises
        ``SocketTransportError`` instead of returning. Raises
        ``SocketTransportError`` if the connection is already
        closed. The return value is always the consecutive streak,
        never the in-window count (see
        ``rejected_frames_in_window``).
        """
        self._require_open()
        self._rejected_frame_streak += 1
        tripped = []
        budget = self._max_consecutive_rejected_frames
        if budget is not None and self._rejected_frame_streak >= budget:
            tripped.append(
                f"{self._rejected_frame_streak} consecutive rejected "
                f"frames reached the "
                f"max_consecutive_rejected_frames budget of {budget}"
            )
        if self._rejected_frame_rate_limit is not None:
            now = self._now()
            self._prune_rejected_frame_timestamps(now)
            self._rejected_frame_timestamps.append(now)
            max_rejected, window_seconds = \
                self._rejected_frame_rate_limit
            in_window = len(self._rejected_frame_timestamps)
            if in_window >= max_rejected:
                tripped.append(
                    f"{in_window} rejected frames within "
                    f"{window_seconds:g} seconds reached the "
                    f"rejected_frame_rate_limit of "
                    f"({max_rejected}, {window_seconds:g})"
                )
        if tripped:
            self.close()
            raise SocketTransportError(
                "junk-frame limit exhausted: " + "; ".join(tripped)
                + "; connection closed"
            )
        return self._rejected_frame_streak

    def record_frame_accepted(self):
        """Report one accepted frame; reset the streak and return 0.

        The adapter-path counterpart of ``record_frame_rejected``.
        Resetting the streak does not clear the rate-limit window
        history -- junk interleaved with honest frames still
        counts toward ``rejected_frame_rate_limit`` (expired
        timestamps are pruned, as on every verdict). Raises
        ``SocketTransportError`` if the connection is already
        closed.
        """
        self._require_open()
        self._rejected_frame_streak = 0
        if self._rejected_frame_rate_limit is not None:
            self._prune_rejected_frame_timestamps(self._now())
        return 0

    def _send_heartbeat(self, kind, sequence, deadline):
        """Send one heartbeat frame before ``deadline``.

        Goes through ``channel.send`` plus the ``send_frame``
        path, so the heartbeat is authenticated like any other
        frame and becomes the retained last frame. The matching
        counter increments only once the frame has been handed
        to the socket; a socket/framing failure closes the
        connection, as in ``send_frame``.
        """
        payload = _HEARTBEAT_PREFIX + kind \
            + sequence.to_bytes(8, "big")
        frame = self._channel.send(payload)
        self._send_frame_before(frame, deadline)
        if kind == b"ping":
            self._heartbeat_pings_sent += 1
        else:
            self._heartbeat_pongs_sent += 1

    def _parse_heartbeat(self, plaintext):
        """Classify one accepted plaintext.

        Returns ``None`` for an application message, or
        ``(kind, sequence)`` for a well-formed heartbeat. A
        plaintext carrying the reserved prefix but a bad kind or
        length is malformed heartbeat: fail-closed, the
        connection is closed and ``SocketTransportError`` raised
        -- an authenticated peer sending one is broken or
        hostile, and there is no safe resynchronization.
        """
        if not plaintext.startswith(_HEARTBEAT_PREFIX):
            return None
        kind = plaintext[len(_HEARTBEAT_PREFIX):
                         len(_HEARTBEAT_PREFIX) + 4]
        if len(plaintext) != _HEARTBEAT_PAYLOAD_BYTES \
                or kind not in _HEARTBEAT_KINDS:
            self.close()
            raise SocketTransportError(
                "malformed heartbeat frame (reserved prefix with "
                "bad kind or length); connection closed"
            )
        sequence = int.from_bytes(plaintext[-8:], "big")
        return kind, sequence

    def _receive_plaintext_before(self, deadline):
        """Receive and authenticate one frame before ``deadline``.

        Returns the plaintext (application or heartbeat). A
        rejected frame is reported via ``record_frame_rejected``
        (an exhausted junk-frame limit closes the connection and
        raises ``SocketTransportError`` chained from the
        ``FrameRejected``) and otherwise re-raised as
        ``FrameRejected`` with the connection undisturbed; an
        accepted frame -- heartbeat frames included, they are
        authenticated accepted frames -- resets the streak via
        ``record_frame_accepted``. A socket/framing failure
        closes the connection.
        """
        frame = self._receive_frame_before(deadline)
        try:
            plaintext = self._channel.receive(frame)
        except FrameRejected as rejected:
            try:
                self.record_frame_rejected()
            except SocketTransportError as exhausted:
                raise exhausted from rejected
            raise
        self.record_frame_accepted()
        return plaintext

    def ping(self, timeout=None):
        """Manual application-level heartbeat; return elapsed seconds.

        Sends an authenticated heartbeat ping (reserved prefix,
        per-connection sequence starting at 1 and incrementing
        per ping, modulo 2^64) and waits for the matching pong
        under one overall deadline covering the send and the
        wait: ``timeout`` seconds, or this connection's
        ``timeout`` when ``timeout`` is ``None``. An invalid
        explicit ``timeout`` raises before anything is sent,
        leaving the connection undisturbed; a closed connection
        raises. While waiting, authenticated application
        messages arriving before the pong are buffered FIFO and
        returned by the next ``receive_message()`` calls, in
        order, without network reads; a ping from the peer
        (simultaneous ping) is answered with a pong
        automatically and waiting continues; a pong with a
        non-matching sequence is consumed and ignored (it does
        not count toward ``heartbeat_pongs_received``, which
        counts only the matching pong completing a ping); a
        rejected frame is reported via ``record_frame_rejected``
        -- an exhausted junk-frame limit closes the connection
        and raises, chained -- and otherwise waiting continues
        until the deadline. A malformed heartbeat, a
        socket/framing failure, or deadline expiry (``heartbeat
        ping timed out``) closes the connection and raises
        ``SocketTransportError``. The ping becomes the retained
        last frame, like any other sent frame.

        Honest limits: manual primitive only -- no automatic or
        background heartbeat and no liveness guarantee. The peer
        must be servicing ``receive_message()`` / ``ping()`` to
        pong, so a busy-but-alive peer can false-positive a
        timeout, and a failed ping closes the connection; the
        caller picks the timeout. Only use ``ping()`` while the
        peer is in ``receive_message()`` / ``ping()``, never
        mid-adapter-round: the ``receive_frame()`` /
        ``send_frame()`` adapter path is unfiltered, so an
        adapter would see the heartbeat plaintext and reject it
        as malformed protocol. Still loopback-proven prototype
        framing, no TLS/Noise -- not production transport.
        """
        self._require_open()
        if timeout is None:
            timeout = self._timeout
        else:
            timeout = _check_timeout(timeout)
        start = time.monotonic()
        deadline = start + timeout
        sequence = self._heartbeat_next_sequence
        try:
            self._send_heartbeat(b"ping", sequence, deadline)
            self._heartbeat_next_sequence = \
                (sequence + 1) % (1 << 64)
            while True:
                if time.monotonic() >= deadline:
                    self.close()
                    raise SocketTransportError(
                        "heartbeat ping timed out; connection closed"
                    )
                try:
                    plaintext = self._receive_plaintext_before(
                        deadline
                    )
                except FrameRejected:
                    continue
                heartbeat = self._parse_heartbeat(plaintext)
                if heartbeat is None:
                    self._buffered_messages.append(plaintext)
                    continue
                kind, peer_sequence = heartbeat
                if kind == b"ping":
                    self._send_heartbeat(
                        b"pong", peer_sequence, deadline
                    )
                    continue
                if peer_sequence == sequence:
                    self._heartbeat_pongs_received += 1
                    return time.monotonic() - start
                # Non-matching pong: consumed, ignored, uncounted.
        except SocketTransportError as exc:
            if str(exc).endswith("timed out") \
                    and "heartbeat ping timed out" not in str(exc):
                raise SocketTransportError(
                    "heartbeat ping timed out; connection closed"
                ) from exc
            raise

    def receive_message(self):
        """Receive, verify, and decrypt one plaintext message.

        Application messages buffered while ``ping()`` waited
        for its pong are returned first, FIFO, without network
        reads. Otherwise frames are read under one overall
        deadline of this connection's ``timeout`` for the whole
        call (each frame gets only the remaining time): a
        heartbeat ping from the peer is answered with a pong
        automatically and waiting continues, an unsolicited or
        stale pong is consumed silently and waiting continues,
        and a malformed heartbeat closes the connection and
        raises ``SocketTransportError``. Heartbeat frames are
        authenticated accepted frames, so they reset the
        rejected-frame streak like any other accepted frame.

        A tampered/replayed/reordered frame raises ``FrameRejected``
        and leaves the connection and sequence state undisturbed, so
        an honest retransmission of the expected frame (sender
        side: ``resend_last_frame()``) can still
        succeed -- unless a ``max_consecutive_rejected_frames``
        budget or a ``rejected_frame_rate_limit`` sliding window
        was opted into and this rejection exhausts either, in
        which case the connection is closed and
        ``SocketTransportError`` is raised, chained from the
        ``FrameRejected``. An accepted frame resets the
        rejected-frame streak but not the window history. A
        socket/framing failure (EOF, truncation, oversized
        length, deadline expiry) closes the connection.
        """
        self._require_open()
        if self._buffered_messages:
            return self._buffered_messages.popleft()
        deadline = _deadline(self._timeout)
        while True:
            plaintext = self._receive_plaintext_before(deadline)
            heartbeat = self._parse_heartbeat(plaintext)
            if heartbeat is None:
                return plaintext
            kind, sequence = heartbeat
            if kind == b"ping":
                self._send_heartbeat(b"pong", sequence, deadline)
            # A pong here is unsolicited/stale: consume silently
            # and keep waiting under the same overall deadline.



class SocketConnectionPool:
    """Bounded pool of idle client connections, keyed by peer.

    Opt-in, caller-driven pooling for ``SocketConnection``
    objects: ``acquire(peer_id, factory)`` hands out an idle
    pooled connection to that pinned peer when one is usable,
    and otherwise calls ``factory()`` (which typically runs
    ``connect(...)``) for a fresh one; ``release(connection)``
    parks a checked-out connection idle for the next borrower,
    up to ``max_idle_per_peer`` idle connections per peer.
    Checkout is exclusive: a connection is never handed to two
    borrowers at once, and only a connection this pool currently
    has checked out may be released (a double release or a
    foreign connection is refused and disturbs nothing). The
    pool bookkeeping is thread-safe; the connections themselves
    remain not thread-safe, so one borrower thread per
    checked-out connection (or external locking), exactly as
    without a pool. ``factory`` is called without the pool lock
    held, so a slow handshake blocks only its own acquirer.

    A connection is pooled only while it is clean: on
    ``release`` -- and again on ``acquire``, for connections
    that went bad while parked -- a connection that is closed,
    carries buffered heartbeat-era application messages
    (``buffered_message_count``), has sat idle past
    ``max_idle_seconds`` (when set), or would exceed the idle
    cap for its peer is closed and discarded instead of pooled
    or handed out, so buffered messages never leak to the next
    borrower. A ``factory`` result that is not an open
    ``SocketConnection``, is pinned to a different ``peer_id``
    than requested, carries buffered messages, or is already
    tracked by this pool is closed (when it is a
    ``SocketConnection``) and refused with
    ``SocketTransportError``; an exception from ``factory``
    itself propagates as-is. The factory must return a fresh
    connection not pooled or checked out anywhere else -- the
    pool can only detect its own tracking.

    With ``health_check_timeout`` set, ``acquire`` additionally
    runs the manual heartbeat ``ping()`` -- outside the pool
    lock, under that timeout -- on each idle candidate before
    handing it out: a candidate whose ping fails, or that
    buffers an application message while pinging, is closed
    and discarded and the next idle candidate (or the
    factory) is tried, so a stale idle connection is replaced
    at checkout instead of failing on the borrower's first
    use. Factory-fresh connections are not pinged: the
    handshake just proved the peer live. Read-only counters
    track health checks run and failed.

    Honest limits: caller-driven primitive only -- no
    background thread, and the health check is opt-in and
    manual: the peer must be servicing ``receive_message()``
    / ``ping()`` to pong, so a busy-but-alive peer can
    false-positive a checkout timeout and have its healthy
    idle connection discarded and replaced; without
    ``health_check_timeout`` checkout proves no liveness and
    a stale idle connection may fail fail-closed on first
    use. No automatic reconnection or replacement of a
    checked-out connection, and no session resumption or
    replay. Borrowers of one pooled connection share that one
    authenticated session: session keys, sequences, the
    retained last frame, and the counters carry over between
    borrowers, so pool only within one trust/application
    context. Still loopback-proven prototype framing, no
    TLS/Noise -- not production transport.
    """

    def __init__(self, max_idle_per_peer=4, max_idle_seconds=None,
                 health_check_timeout=None,
                 _clock=time.monotonic):
        self._max_idle_per_peer = _check_pool_max_idle_per_peer(
            max_idle_per_peer
        )
        self._max_idle_seconds = _check_pool_max_idle_seconds(
            max_idle_seconds
        )
        self._health_check_timeout = \
            _check_pool_health_check_timeout(health_check_timeout)
        # Test seam: monotonic clock for idle expiry, like
        # SocketConnection's _clock. Production callers leave
        # the default; tests inject a fake clock so expiry
        # needs no sleeping. Only read when max_idle_seconds
        # is set.
        self._clock = _check_clock(_clock)
        self._last_clock_reading = None
        self._lock = threading.Lock()
        # peer_id -> [(parked_at, connection), ...], most
        # recently released last; acquire pops LIFO.
        self._idle = {}
        # id(connection) -> connection currently checked out.
        self._checked_out = {}
        self._closed = False
        self._created_count = 0
        self._reused_count = 0
        self._discarded_count = 0
        self._health_check_count = 0
        self._health_check_failure_count = 0

    @property
    def max_idle_per_peer(self):
        """Idle cap per peer (positive, bounded)."""
        return self._max_idle_per_peer

    @property
    def max_idle_seconds(self):
        """Idle expiry in seconds; ``None`` means no expiry."""
        return self._max_idle_seconds

    @property
    def health_check_timeout(self):
        """Checkout ping timeout; ``None`` means no check."""
        return self._health_check_timeout

    @property
    def closed(self):
        with self._lock:
            return self._closed

    @property
    def idle_count(self):
        """Connections currently parked idle, across all peers."""
        with self._lock:
            return sum(len(idle) for idle in self._idle.values())

    def idle_count_for(self, peer_id):
        """Connections currently parked idle for ``peer_id``."""
        peer_id = _check_pool_peer_id(peer_id)
        with self._lock:
            return len(self._idle.get(peer_id, ()))

    @property
    def checked_out_count(self):
        """Connections currently checked out to borrowers."""
        with self._lock:
            return len(self._checked_out)

    @property
    def created_count(self):
        """Factory-made connections handed out by ``acquire``."""
        with self._lock:
            return self._created_count

    @property
    def reused_count(self):
        """Idle pooled connections handed out by ``acquire``."""
        with self._lock:
            return self._reused_count

    @property
    def discarded_count(self):
        """Connections closed and discarded instead of pooled.

        Counts every discard: closed, buffered-message,
        expired, or over-cap connections on release/acquire,
        idle connections closed by ``close()``, a checked-out
        connection released after ``close()``, and a refused
        ``factory`` result. A connection already closed when
        discarded counts too -- it was still refused pooling.
        """
        with self._lock:
            return self._discarded_count

    @property
    def health_check_count(self):
        """Checkout health-check pings run on idle candidates."""
        with self._lock:
            return self._health_check_count

    @property
    def health_check_failure_count(self):
        """Idle candidates discarded by a failed health check.

        Counts both a ping that raised and a ping that
        succeeded while buffering an application message
        (which must never leak to the next borrower).
        """
        with self._lock:
            return self._health_check_failure_count

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    def _now(self):
        """Current clock reading, clamped to never go backwards.

        Same guard as ``SocketConnection._now``: a backwards
        step of an injected clock holds the highest reading
        seen, so it cannot resurrect an expired idle entry.
        Call only with the pool lock held.
        """
        try:
            reading = float(self._clock())
        except (TypeError, ValueError, OverflowError):
            raise SocketTransportError(
                "_clock must return a finite number"
            ) from None
        if not math.isfinite(reading):
            raise SocketTransportError(
                "_clock must return a finite number"
            )
        if self._last_clock_reading is None \
                or reading > self._last_clock_reading:
            self._last_clock_reading = reading
        return self._last_clock_reading

    @staticmethod
    def _close_discards(discards):
        """Close discarded connections, outside the pool lock.

        They are already removed from the pool's bookkeeping;
        a close failure must not strand the caller, so each
        close is best-effort (``SocketConnection.close`` is
        idempotent and quiet by construction).
        """
        for connection in discards:
            try:
                connection.close()
            except Exception:
                pass

    def acquire(self, peer_id, factory):
        """Check out a connection to ``peer_id``; return it.

        ``peer_id`` (an integer in ``[0, 2^32 - 1]``, the
        handshake identity space) and ``factory`` (callable)
        are validated before anything is touched. The most
        recently released idle connection for that peer is
        handed out first (LIFO); idle entries that are closed,
        carry buffered application messages, or have expired
        past ``max_idle_seconds`` are closed and discarded
        while looking. When no idle connection is usable,
        ``factory()`` is called -- without the pool lock held
        -- and must return a fresh open ``SocketConnection``
        pinned to ``peer_id`` with no buffered messages; any
        other result is closed (when it is a
        ``SocketConnection``) and refused with
        ``SocketTransportError``, and an exception from
        ``factory`` propagates as-is. The returned connection
        is exclusively the borrower's until ``release``. When
        the pool was built with ``health_check_timeout``, each
        idle candidate is pinged under that timeout (outside
        the pool lock) before handout and discarded on failure
        or on buffering an application message, trying the
        next idle candidate or the factory; without it, no
        health check runs and a stale connection may fail
        fail-closed on first use -- release it and acquire
        again. Raises
        ``SocketTransportError`` if the pool is closed,
        including when ``close()`` raced the ``factory`` call
        (the fresh connection is then closed, never leaked or
        pooled into a closed pool).
        """
        peer_id = _check_pool_peer_id(peer_id)
        if not callable(factory):
            raise SocketTransportError("factory must be callable")
        while True:
            discards = []
            chosen = None
            with self._lock:
                if self._closed:
                    raise SocketTransportError(
                        "connection pool is closed"
                    )
                idle = self._idle.get(peer_id)
                if idle:
                    now = self._now() \
                        if self._max_idle_seconds is not None \
                        else None
                    while idle:
                        parked_at, connection = idle.pop()
                        if connection.closed \
                                or connection.buffered_message_count \
                                or (now is not None
                                    and now - parked_at
                                    >= self._max_idle_seconds):
                            discards.append(connection)
                            self._discarded_count += 1
                            continue
                        chosen = connection
                        break
                    if not idle:
                        del self._idle[peer_id]
                if chosen is not None:
                    # Exclusive from here on, including while a
                    # health-check ping runs outside the lock.
                    self._checked_out[id(chosen)] = chosen
                    if self._health_check_timeout is None:
                        self._reused_count += 1
            self._close_discards(discards)
            if chosen is None:
                break
            if self._health_check_timeout is None:
                return chosen
            with self._lock:
                self._health_check_count += 1
            healthy = True
            try:
                chosen.ping(timeout=self._health_check_timeout)
            except SocketTransportError:
                healthy = False
            if healthy and chosen.buffered_message_count:
                healthy = False
            with self._lock:
                if healthy and not self._closed:
                    self._reused_count += 1
                    return chosen
                del self._checked_out[id(chosen)]
                self._discarded_count += 1
                if healthy:
                    problem = "connection pool is closed"
                else:
                    self._health_check_failure_count += 1
                    problem = None
            self._close_discards([chosen])
            if problem is not None:
                raise SocketTransportError(problem)
            # Unhealthy idle candidate discarded: try the next
            # idle candidate, or fall through to the factory.
        connection = factory()
        problem = None
        if not isinstance(connection, SocketConnection):
            problem = "factory must return a SocketConnection"
        elif connection.closed:
            problem = "factory returned a closed connection"
        elif connection.peer_id != peer_id:
            problem = (
                f"factory returned a connection to peer "
                f"{connection.peer_id}, not the requested peer "
                f"{peer_id}"
            )
        elif connection.buffered_message_count:
            problem = (
                "factory returned a connection with buffered "
                "application messages"
            )
        if problem is None:
            with self._lock:
                if self._closed:
                    problem = "connection pool is closed"
                elif id(connection) in self._checked_out or any(
                    connection is parked
                    for idle in self._idle.values()
                    for _parked_at, parked in idle
                ):
                    problem = (
                        "factory returned a connection this pool "
                        "already tracks"
                    )
                else:
                    self._checked_out[id(connection)] = connection
                    self._created_count += 1
                    return connection
        with self._lock:
            self._discarded_count += 1
        if isinstance(connection, SocketConnection):
            self._close_discards([connection])
        raise SocketTransportError(problem)

    def release(self, connection):
        """Return a checked-out connection to the pool.

        Only a connection this pool currently has checked out
        may be released; a double release, a foreign
        connection, or a non-``SocketConnection`` raises
        ``SocketTransportError`` and disturbs nothing. A clean
        connection (open, no buffered application messages) is
        parked idle for its peer, most-recent-first for the
        next ``acquire``. Otherwise -- the connection is
        closed, carries buffered messages, the pool is already
        closed, or the idle cap for its peer is reached -- it
        is closed (if open) and discarded instead of pooled,
        so buffered messages never reach the next borrower.
        """
        with self._lock:
            if not isinstance(connection, SocketConnection) \
                    or self._checked_out.get(id(connection)) \
                    is not connection:
                raise SocketTransportError(
                    "cannot release: connection is not checked "
                    "out from this pool"
                )
            # Read the clock before mutating anything, so a
            # broken injected clock refuses undisturbed.
            parked_at = self._now() \
                if self._max_idle_seconds is not None else None
            del self._checked_out[id(connection)]
            idle = self._idle.setdefault(connection.peer_id, [])
            if self._closed or connection.closed \
                    or connection.buffered_message_count \
                    or len(idle) >= self._max_idle_per_peer:
                if not idle:
                    del self._idle[connection.peer_id]
                self._discarded_count += 1
                discard = connection
            else:
                idle.append((parked_at, connection))
                discard = None
        if discard is not None:
            self._close_discards([discard])

    def close(self):
        """Close the pool and every idle connection; idempotent.

        Further ``acquire`` calls refuse, and a checked-out
        connection released after ``close()`` is closed and
        discarded instead of pooled. Checked-out connections
        are not forcibly closed: their borrowers keep using
        them and release (or close) them as usual.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
            discards = [
                connection
                for idle in self._idle.values()
                for _parked_at, connection in idle
            ]
            self._idle.clear()
            self._discarded_count += len(discards)
        self._close_discards(discards)


def connect_socket(address, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Open a raw TCP connection; no handshake is performed.

    For adapter-driven handshakes. Most callers want ``connect``,
    which also runs the mutual-authentication handshake and refuses
    to hand out a connection to an unauthenticated peer.
    """
    address = _check_address(address)
    timeout = _check_timeout(timeout)
    try:
        sock = socket.create_connection(address, timeout=timeout)
    except (socket.timeout, TimeoutError) as exc:
        raise SocketTransportError(
            f"connect to {address[0]}:{address[1]} timed out"
        ) from exc
    except OSError as exc:
        raise SocketTransportError(
            f"connect to {address[0]}:{address[1]} failed: {exc}"
        ) from exc
    sock.settimeout(timeout)
    return sock


def connect(address, endpoint, peer_id,
            timeout=DEFAULT_TIMEOUT_SECONDS,
            context_id=None, ephemeral_secret=None, aux_rand=None,
            max_consecutive_rejected_frames=None,
            rejected_frame_rate_limit=None,
            keepalive=None, _clock=time.monotonic):
    """Connect and run the initiator side of the mutual handshake.

    Returns a ``SocketConnection`` only after the responder has
    authenticated against the pinned roster key for ``peer_id`` and
    its finished frame has verified. Any failure -- connect,
    framing, timeout, or authentication -- closes the socket and
    raises; there is no unauthenticated fallback. ``context_id``,
    ``ephemeral_secret``, and ``aux_rand`` may be injected for
    deterministic tests only.
    ``max_consecutive_rejected_frames`` is the opt-in junk-frame
    budget and ``rejected_frame_rate_limit`` the opt-in
    sliding-window junk-frame rate limit for the returned
    connection (``None``, the default for both, is unlimited);
    ``keepalive`` is the opt-in TCP keepalive for the returned
    connection (``None``/``False`` off, ``True`` OS-default
    tuning, or an ``(idle_seconds, interval_seconds,
    probe_count)`` tuple). All three are validated before any
    socket is opened. ``_clock`` is a test seam for the
    rate-limit window (see ``SocketConnection``). The returned
    connection remembers ``address``, ``endpoint``, and
    ``peer_id`` (plus its effective options) so that, once
    closed, ``reconnect()`` can manually redial the same pinned
    peer with a fresh handshake; injected ``context_id`` /
    ``ephemeral_secret`` / ``aux_rand`` are not retained.
    """
    max_consecutive_rejected_frames = \
        _check_max_consecutive_rejected_frames(
            max_consecutive_rejected_frames
        )
    rejected_frame_rate_limit = _check_rejected_frame_rate_limit(
        rejected_frame_rate_limit
    )
    keepalive = _check_keepalive(keepalive)
    _clock = _check_clock(_clock)
    if not isinstance(endpoint, AuthEndpoint):
        raise SocketTransportError("endpoint must be an AuthEndpoint")
    timeout = _check_timeout(timeout)
    # Start the handshake before connecting so a locally refused
    # attempt (unpinned peer, self-handshake) opens no socket.
    handshake = endpoint.initiate(
        peer_id, context_id=context_id, ephemeral_secret=ephemeral_secret
    )
    sock = connect_socket(address, timeout=timeout)
    try:
        write_framed(sock, handshake.hello, timeout=timeout)
        response = read_framed(sock, timeout=timeout)
        confirm = handshake.accept_response(response, aux_rand=aux_rand)
        write_framed(sock, confirm, timeout=timeout)
        finished = read_framed(sock, timeout=timeout)
        channel = handshake.accept_finished(finished)
    except BaseException:
        _close_quietly(sock)
        raise
    return SocketConnection(
        sock, channel, timeout=timeout,
        max_consecutive_rejected_frames=max_consecutive_rejected_frames,
        rejected_frame_rate_limit=rejected_frame_rate_limit,
        keepalive=keepalive,
        _clock=_clock,
        _reconnect_target=(address, endpoint, peer_id),
    )


class SocketListener:
    """A listening TCP socket handing out authenticated connections.

    ``accept(endpoint)`` runs the responder side of the full mutual
    handshake on the next connection and returns a
    ``SocketConnection`` only after the initiator has authenticated
    against its pinned roster key; a failed attempt closes that
    connection and raises, and the listener stays open for the next
    attempt. ``accept_socket`` returns the raw connection for
    adapter-driven handshakes.
    """

    def __init__(self, sock, timeout=DEFAULT_TIMEOUT_SECONDS,
                 max_consecutive_rejected_frames=None,
                 rejected_frame_rate_limit=None,
                 keepalive=None,
                 _clock=time.monotonic):
        max_consecutive_rejected_frames = \
            _check_max_consecutive_rejected_frames(
                max_consecutive_rejected_frames
            )
        rejected_frame_rate_limit = _check_rejected_frame_rate_limit(
            rejected_frame_rate_limit
        )
        keepalive = _check_keepalive(keepalive)
        _clock = _check_clock(_clock)
        _check_socket_like(sock)
        self._sock = sock
        self._timeout = _check_timeout(timeout)
        self._max_consecutive_rejected_frames = \
            max_consecutive_rejected_frames
        self._rejected_frame_rate_limit = rejected_frame_rate_limit
        # Default keepalive for accepted connections; the
        # listening socket itself is not configured.
        self._keepalive = keepalive
        # Test seam, handed to each accepted connection.
        self._clock = _clock
        self._closed = False

    @property
    def address(self):
        """The bound (host, port); port is concrete after port 0."""
        return self._sock.getsockname()[:2]

    @property
    def closed(self):
        return self._closed

    @property
    def max_consecutive_rejected_frames(self):
        """Default junk-frame budget for accepted connections."""
        return self._max_consecutive_rejected_frames

    @property
    def rejected_frame_rate_limit(self):
        """Default sliding-window junk limit for accepted connections."""
        return self._rejected_frame_rate_limit

    @property
    def keepalive(self):
        """Default TCP keepalive for accepted connections.

        ``None`` is off, ``True`` is OS-default tuning, and a
        tuple is the ``(idle_seconds, interval_seconds,
        probe_count)`` tuning; see ``SocketConnection.keepalive``.
        """
        return self._keepalive

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    def close(self):
        """Stop listening; idempotent. Live connections are unaffected."""
        if self._closed:
            return
        self._closed = True
        _close_quietly(self._sock)

    def accept_socket(self, timeout=None):
        """Accept one raw TCP connection; no handshake is performed."""
        if self._closed:
            raise SocketTransportError("listener is closed")
        timeout = self._timeout if timeout is None else _check_timeout(timeout)
        self._sock.settimeout(timeout)
        try:
            sock, _peer_address = self._sock.accept()
        except (socket.timeout, TimeoutError) as exc:
            raise SocketTransportError("accept timed out") from exc
        except OSError as exc:
            raise SocketTransportError(f"accept failed: {exc}") from exc
        sock.settimeout(timeout)
        return sock

    def accept(self, endpoint, timeout=None,
               ephemeral_secret=None, aux_rand=None,
               max_consecutive_rejected_frames=None,
               rejected_frame_rate_limit=None,
               keepalive=None, _clock=None):
        """Accept one connection and run the responder handshake.

        The initiator identity is whatever the handshake proves
        against the pinned roster (``connection.peer_id``); a hello
        naming an unpinned initiator, a different roster, or another
        responder, and a confirm signed by a key not pinned for the
        claimed initiator, all close the connection and raise
        ``HandshakeError``. ``ephemeral_secret`` and ``aux_rand``
        may be injected for deterministic tests only.
        ``max_consecutive_rejected_frames`` is the opt-in junk-frame
        budget and ``rejected_frame_rate_limit`` the opt-in
        sliding-window junk-frame rate limit for the returned
        connection; ``None`` (the default for both) inherits the
        listener's value from ``listen`` -- so an explicit
        unlimited cannot override a listener budget or rate limit
        here; construct the ``SocketConnection`` directly for
        that. ``keepalive`` is the opt-in TCP keepalive for the
        returned connection; ``None`` (the default) likewise
        inherits the listener's value, and an explicit value
        overrides it -- including ``False``, which turns keepalive
        off for this connection even when the listener default
        enables it. All three are validated before the handshake
        begins. ``_clock`` is a test seam for the rate-limit
        window; ``None`` inherits the listener's clock.
        """
        max_consecutive_rejected_frames = \
            _check_max_consecutive_rejected_frames(
                max_consecutive_rejected_frames
            )
        if max_consecutive_rejected_frames is None:
            max_consecutive_rejected_frames = \
                self._max_consecutive_rejected_frames
        rejected_frame_rate_limit = _check_rejected_frame_rate_limit(
            rejected_frame_rate_limit
        )
        if rejected_frame_rate_limit is None:
            rejected_frame_rate_limit = self._rejected_frame_rate_limit
        # None inherits the listener default; an explicit value
        # (including False for off) overrides it. Validation runs
        # either way, before any socket is accepted.
        if keepalive is None:
            keepalive = self._keepalive
        else:
            keepalive = _check_keepalive(keepalive)
        _clock = self._clock if _clock is None else _check_clock(_clock)
        if not isinstance(endpoint, AuthEndpoint):
            raise SocketTransportError("endpoint must be an AuthEndpoint")
        timeout = self._timeout if timeout is None else _check_timeout(timeout)
        sock = self.accept_socket(timeout=timeout)
        channel = None
        try:
            hello = read_framed(sock, timeout=timeout)
            handshake = endpoint.respond(
                hello, ephemeral_secret=ephemeral_secret, aux_rand=aux_rand
            )
            write_framed(sock, handshake.response, timeout=timeout)
            confirm = read_framed(sock, timeout=timeout)
            channel, finished = handshake.accept_confirm(confirm)
            write_framed(sock, finished, timeout=timeout)
        except BaseException:
            if channel is not None:
                channel.close()
            _close_quietly(sock)
            raise
        return SocketConnection(
            sock, channel, timeout=timeout,
            max_consecutive_rejected_frames=max_consecutive_rejected_frames,
            rejected_frame_rate_limit=rejected_frame_rate_limit,
            keepalive=keepalive,
            _clock=_clock,
        )


def listen(address, backlog=16, timeout=DEFAULT_TIMEOUT_SECONDS,
           max_consecutive_rejected_frames=None,
           rejected_frame_rate_limit=None,
           keepalive=None, _clock=time.monotonic):
    """Bind and listen on ``address``; return a ``SocketListener``.

    Port 0 picks an ephemeral port, readable as ``listener.address``
    (the loopback tests use exactly that). ``timeout`` is the
    default deadline for accept and for each handshake flight and
    framed read/write on accepted connections.
    ``max_consecutive_rejected_frames`` is the default opt-in
    junk-frame budget and ``rejected_frame_rate_limit`` the
    default opt-in sliding-window junk-frame rate limit inherited
    by accepted connections (``None``, the default for both, is
    unlimited); ``keepalive`` is the default opt-in TCP keepalive
    inherited the same way (``None``/``False`` off, ``True``
    OS-default tuning, or an ``(idle_seconds, interval_seconds,
    probe_count)`` tuple; the listening socket itself is not
    configured). All three are validated before any socket is
    opened. ``_clock`` is a test seam for the rate-limit window,
    handed to each accepted connection.
    """
    max_consecutive_rejected_frames = \
        _check_max_consecutive_rejected_frames(
            max_consecutive_rejected_frames
        )
    rejected_frame_rate_limit = _check_rejected_frame_rate_limit(
        rejected_frame_rate_limit
    )
    keepalive = _check_keepalive(keepalive)
    _clock = _check_clock(_clock)
    address = _check_address(address)
    timeout = _check_timeout(timeout)
    if isinstance(backlog, bool) or not isinstance(backlog, int) \
            or backlog < 1:
        raise SocketTransportError("backlog must be a positive integer")
    try:
        sock = socket.create_server(address, backlog=backlog)
    except OSError as exc:
        raise SocketTransportError(
            f"listen on {address[0]}:{address[1]} failed: {exc}"
        ) from exc
    sock.settimeout(timeout)
    return SocketListener(
        sock, timeout=timeout,
        max_consecutive_rejected_frames=max_consecutive_rejected_frames,
        rejected_frame_rate_limit=rejected_frame_rate_limit,
        keepalive=keepalive,
        _clock=_clock,
    )

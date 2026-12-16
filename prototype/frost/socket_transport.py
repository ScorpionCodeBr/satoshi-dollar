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
  recovery is a fresh connection and a fresh handshake.
- **Authentication failures keep ``auth_transport`` semantics.** A
  failed handshake closes the socket and establishes nothing. A
  channel frame that fails MAC or sequence verification (tampered,
  replayed, reordered, cross-session) raises ``FrameRejected``
  exactly as the in-memory channel does and leaves the connection
  and sequence state undisturbed -- the length prefix was consumed
  exactly, so the stream stays framed and an honest retransmission
  of the expected frame can still succeed. A deployment that
  prefers to drop a connection on the first bad frame can close it
  in its ``FrameRejected`` handler; this layer does not decide
  that policy, and it applies no rate limiting to junk frames
  beyond the frame-size cap and the read deadline.

API shape: ``listen(address)`` returns a ``SocketListener`` whose
``accept(endpoint)`` runs the responder side of the full mutual
handshake on the next connection; ``connect(address, endpoint,
peer_id)`` runs the initiator side. Both return a
``SocketConnection`` wrapping the established channel, with
``send_message`` / ``receive_message`` for plaintext (encrypted and
authenticated by the channel) and ``send_frame`` / ``receive_frame``
for callers that already hold authenticated frames -- the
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
and revocation remain deployment work), no retransmission,
reconnection, keepalive, or connection pooling, no junk-frame
rate limiting. The signing, DKG (complaint-round and
verdict-digest broadcasts included), evidence, and outcome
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
import time

import auth_transport
from auth_transport import (
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedChannel,
)

__all__ = [
    "SocketTransportError",
    "SocketConnection",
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

_RECV_CHUNK_BYTES = 65_536


class SocketTransportError(AuthTransportError):
    """The socket layer failed; the connection is closed.

    EOF, truncation, an oversized or zero length prefix, a timeout,
    a reset, or use of a closed connection all land here. The
    failure is terminal for that connection: recovery is a fresh
    connection and a fresh handshake, never resynchronization.
    """


def _check_timeout(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise SocketTransportError("timeout must be a number of seconds")
    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise SocketTransportError("timeout must be positive and finite")
    return timeout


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
    _write_all(sock, encode_frame(payload), _deadline(timeout),
               "framed write")


def read_framed(sock, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Read one length-prefixed payload from a raw socket.

    The whole frame -- prefix and body -- must arrive within
    ``timeout`` seconds. A zero or oversized length is refused from
    the prefix alone, without reading a body. On failure
    ``SocketTransportError`` is raised; the caller owns closing the
    socket (``SocketConnection`` does).
    """
    _check_socket_like(sock)
    timeout = _check_timeout(timeout)
    deadline = _deadline(timeout)
    prefix = _read_exactly(sock, LENGTH_PREFIX_BYTES, deadline,
                           "framed read")
    length = int.from_bytes(prefix, "big")
    if length == 0:
        raise SocketTransportError(
            "framed read failed: zero-length frame refused"
        )
    if length > MAX_WIRE_FRAME_BYTES:
        raise SocketTransportError(
            f"framed read failed: frame length {length} exceeds "
            f"{MAX_WIRE_FRAME_BYTES} bytes; body not read"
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
    on the wire can assert a different sender. Not thread-safe: one
    thread per connection, or external locking.
    """

    def __init__(self, sock, channel, timeout=DEFAULT_TIMEOUT_SECONDS):
        _check_socket_like(sock)
        if not isinstance(channel, AuthenticatedChannel):
            raise SocketTransportError(
                "channel must be an auth_transport.AuthenticatedChannel"
            )
        if channel.closed:
            raise SocketTransportError("channel is already closed")
        self._sock = sock
        self._channel = channel
        self._timeout = _check_timeout(timeout)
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
        """Close the socket and the channel; idempotent."""
        if self._closed:
            return
        self._closed = True
        self._channel.close()
        _close_quietly(self._sock)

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
        before anything is sent and leaves the connection untouched;
        a socket/framing failure closes the connection.
        """
        self._require_open()
        encode_frame(frame)  # local validation only; bytes discarded
        try:
            write_framed(self._sock, frame, timeout=self._timeout)
        except SocketTransportError:
            self.close()
            raise

    def receive_frame(self):
        """Receive one channel frame, still encrypted+MACed.

        For adapter callers feeding ``receive_frame(channel, frame)``
        on their side. A socket/framing failure closes the
        connection; frame authentication is the adapter/channel's
        check on the returned bytes.
        """
        self._require_open()
        try:
            return read_framed(self._sock, timeout=self._timeout)
        except SocketTransportError:
            self.close()
            raise

    def send_message(self, plaintext):
        """Encrypt+MAC one plaintext on the channel and send it.

        A locally invalid plaintext (not bytes, or over the channel
        maximum) raises ``AuthTransportError`` before anything is
        sent and leaves the connection and sequence state untouched.
        A socket/framing failure closes the connection.
        """
        self._require_open()
        frame = self._channel.send(plaintext)
        self.send_frame(frame)

    def receive_message(self):
        """Receive, verify, and decrypt one plaintext message.

        A tampered/replayed/reordered frame raises ``FrameRejected``
        and leaves the connection and sequence state undisturbed, so
        an honest retransmission of the expected frame can still
        succeed. A socket/framing failure (EOF, truncation,
        oversized length, timeout) closes the connection.
        """
        frame = self.receive_frame()
        return self._channel.receive(frame)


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
            context_id=None, ephemeral_secret=None, aux_rand=None):
    """Connect and run the initiator side of the mutual handshake.

    Returns a ``SocketConnection`` only after the responder has
    authenticated against the pinned roster key for ``peer_id`` and
    its finished frame has verified. Any failure -- connect,
    framing, timeout, or authentication -- closes the socket and
    raises; there is no unauthenticated fallback. ``context_id``,
    ``ephemeral_secret``, and ``aux_rand`` may be injected for
    deterministic tests only.
    """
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
    return SocketConnection(sock, channel, timeout=timeout)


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

    def __init__(self, sock, timeout=DEFAULT_TIMEOUT_SECONDS):
        _check_socket_like(sock)
        self._sock = sock
        self._timeout = _check_timeout(timeout)
        self._closed = False

    @property
    def address(self):
        """The bound (host, port); port is concrete after port 0."""
        return self._sock.getsockname()[:2]

    @property
    def closed(self):
        return self._closed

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
               ephemeral_secret=None, aux_rand=None):
        """Accept one connection and run the responder handshake.

        The initiator identity is whatever the handshake proves
        against the pinned roster (``connection.peer_id``); a hello
        naming an unpinned initiator, a different roster, or another
        responder, and a confirm signed by a key not pinned for the
        claimed initiator, all close the connection and raise
        ``HandshakeError``. ``ephemeral_secret`` and ``aux_rand``
        may be injected for deterministic tests only.
        """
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
        return SocketConnection(sock, channel, timeout=timeout)


def listen(address, backlog=16, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Bind and listen on ``address``; return a ``SocketListener``.

    Port 0 picks an ephemeral port, readable as ``listener.address``
    (the loopback tests use exactly that). ``timeout`` is the
    default deadline for accept and for each handshake flight and
    framed read/write on accepted connections.
    """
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
    return SocketListener(sock, timeout=timeout)

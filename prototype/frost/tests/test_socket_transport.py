"""Tests for the TCP socket transport (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (signer ids bound to
transport identities) -- ``test_auth_transport.py`` proves the
handshake/channel over an emulated in-memory relay; this suite
proves the same flights and frames over real loopback TCP sockets
(127.0.0.1, ephemeral ports): length-prefixed framing, exact reads
over partial/coalesced segments, deadlines, fail-closed teardown,
impersonation/wrong-roster refusal, tamper/replay rejection through
a byte-flipping proxy, the manual last-frame retransmission
primitive (``resend_last_frame``), manual reconnection of a
closed ``connect``-created connection (``reconnect``) and its
opt-in bounded retry-with-backoff helper
(``reconnect_with_backoff``), the opt-in bounded
caller-driven connection pool (``SocketConnectionPool``), the
manual
application-level heartbeat ping/pong primitive (``ping``), the
opt-in
consecutive-rejected-frame
(junk-frame) budget and sliding time-window junk-frame rate
limit, the opt-in TCP keepalive, a full normal 5-of-7 signing
session, a
full normal 5-of-7 DKG session (complaint/reveal broadcasts and
all-participant verdict-digest agreement included), a full normal
5-of-7 attestation v2 evidence round, and a full normal 5-of-7
outcome announcement/signing round whose every wire message
travels over sockets. Deterministic
identity/ephemeral/context material is a test fixture only. The
pure-Python handshake is slow, so each test establishes as few
connections as the property allows.
"""

import hashlib
import itertools
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import attestation_v2  # noqa: E402
import auth_transport  # noqa: E402
import bip340  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
import outcome_v2  # noqa: E402
import socket_transport  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedCoordinator,
    AuthenticatedDkgCoordinator,
    AuthenticatedDkgParticipant,
    AuthenticatedEvidenceCoordinator,
    AuthenticatedEvidenceParticipant,
    AuthenticatedOutcomeCoordinator,
    AuthenticatedOutcomeParticipant,
    AuthenticatedParticipant,
    FrameRejected,
    HandshakeError,
    Roster,
    generate_identity,
)
from coordinator import SigningCoordinator, SigningParticipant  # noqa: E402
from dkg import DkgResult, run_dkg  # noqa: E402
from dkg_transport import (  # noqa: E402
    DkgCoordinator,
    DkgParticipantEndpoint,
    transport_pubkey_from_secret,
)
from frost import dealer_setup, threshold_sign  # noqa: E402
from socket_transport import (  # noqa: E402
    MAX_POOL_IDLE_PER_PEER,
    MAX_RECONNECT_ATTEMPTS,
    MAX_WIRE_FRAME_BYTES,
    SocketConnection,
    SocketConnectionPool,
    SocketTransportError,
    connect,
    connect_socket,
    encode_frame,
    listen,
    read_framed,
    write_framed,
)

AUX_ZERO = b"\x00" * 32
MESSAGE_HASH = hashlib.sha256(b"SATD socket transport test message").digest()
NORMAL_COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]
LOOPBACK = "127.0.0.1"
# Generous per-flight deadline: one pure-Python handshake flight
# takes over a second of curve arithmetic on a loaded machine.
HANDSHAKE_TIMEOUT = 15.0


def identity_secret(label):
    return hashlib.sha256(f"SATD socket test identity {label}".encode()).digest()


def in_thread(fn):
    box = {}

    def run():
        try:
            box["result"] = fn()
        except BaseException as exc:  # surfaced by join_thread
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


_SHARED_FIXTURE = None


def shared_fixture():
    """Identities/rosters built once for every test class.

    Identity generation is pure-Python curve arithmetic; rebuilding
    it per class would multiply the suite cost for no coverage.
    Nothing here is mutated by tests (endpoints are per-test).
    """
    global _SHARED_FIXTURE
    if _SHARED_FIXTURE is None:
        identities = {
            participant_id: generate_identity(
                participant_id, secret=identity_secret(participant_id)
            )
            for participant_id in range(8)  # coordinator 0, participants 1..7
        }
        attacker_signer = generate_identity(
            1, secret=identity_secret("attacker-signer")
        )
        _SHARED_FIXTURE = {
            "identities": identities,
            "attacker_signer": attacker_signer,
            "attacker_coordinator": generate_identity(
                0, secret=identity_secret("attacker-coordinator")
            ),
            "roster": Roster.from_identities(identities.values()),
            # A roster pinning a different key for signer 1: its
            # digest differs, so a peer holding it is on a different
            # roster.
            "alt_roster": Roster({
                participant_id: (
                    attacker_signer.pubkey
                    if participant_id == 1
                    else identity.pubkey
                )
                for participant_id, identity in identities.items()
            }),
        }
    return _SHARED_FIXTURE


class SocketFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name, value in shared_fixture().items():
            setattr(cls, name, value)

    def setUp(self):
        self._counter = 0
        self._cleanup = []

    def tearDown(self):
        for close in reversed(self._cleanup):
            close()

    def ephemeral_secret(self):
        self._counter += 1
        return 20_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD socket test context {self._counter}".encode()
        ).digest()

    def endpoint(self, participant_id, identity=None, roster=None):
        return AuthEndpoint(
            identity or self.identities[participant_id],
            roster or self.roster,
        )

    def join_thread(self, thread, box, timeout=30.0):
        thread.join(timeout)
        self.assertFalse(thread.is_alive(), "worker thread did not finish")
        return box

    def make_listener(self, timeout=HANDSHAKE_TIMEOUT,
                      max_consecutive_rejected_frames=None,
                      rejected_frame_rate_limit=None,
                      keepalive=None):
        listener = listen(
            (LOOPBACK, 0), timeout=timeout,
            max_consecutive_rejected_frames=(
                max_consecutive_rejected_frames
            ),
            rejected_frame_rate_limit=rejected_frame_rate_limit,
            keepalive=keepalive,
        )
        self._cleanup.append(listener.close)
        return listener

    def establish_pair(self, timeout=HANDSHAKE_TIMEOUT,
                       client_max_consecutive_rejected_frames=None,
                       server_max_consecutive_rejected_frames=None,
                       listener_max_consecutive_rejected_frames=None,
                       client_rejected_frame_rate_limit=None,
                       server_rejected_frame_rate_limit=None,
                       listener_rejected_frame_rate_limit=None,
                       client_keepalive=None,
                       server_keepalive=None,
                       listener_keepalive=None,
                       server_clock=None):
        """One established signer-1 <-> coordinator-0 socket pair."""
        listener = self.make_listener(
            timeout=timeout,
            max_consecutive_rejected_frames=(
                listener_max_consecutive_rejected_frames
            ),
            rejected_frame_rate_limit=(
                listener_rejected_frame_rate_limit
            ),
            keepalive=listener_keepalive,
        )
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener.accept(
            self.endpoint(0), timeout=timeout,
            ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
            max_consecutive_rejected_frames=(
                server_max_consecutive_rejected_frames
            ),
            rejected_frame_rate_limit=(
                server_rejected_frame_rate_limit
            ),
            keepalive=server_keepalive,
            _clock=server_clock,
        ))
        client = connect(
            listener.address, self.endpoint(1), 0, timeout=timeout,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(), aux_rand=AUX_ZERO,
            max_consecutive_rejected_frames=(
                client_max_consecutive_rejected_frames
            ),
            rejected_frame_rate_limit=(
                client_rejected_frame_rate_limit
            ),
            keepalive=client_keepalive,
        )
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        server = box["result"]
        self._cleanup.append(client.close)
        self._cleanup.append(server.close)
        return client, server


class RoundTripTests(SocketFixture):
    def test_handshake_and_encrypted_round_trip_over_loopback(self):
        client, server = self.establish_pair()
        # Sender identity is handshake-derived on both ends.
        self.assertEqual(client.local_id, 1)
        self.assertEqual(client.peer_id, 0)
        self.assertEqual(server.local_id, 0)
        self.assertEqual(server.peer_id, 1)
        self.assertEqual(client.transcript_hash, server.transcript_hash)
        self.assertFalse(client.closed)
        self.assertFalse(server.closed)

        client.send_message(b"")
        self.assertEqual(server.receive_message(), b"")
        server.send_message(b"round two")
        self.assertEqual(client.receive_message(), b"round two")

        # Larger than one TCP segment / recv chunk, both directions.
        large = bytes(range(256)) * 512  # 128 KiB
        client.send_message(large)
        self.assertEqual(server.receive_message(), large)
        server.send_message(large[::-1])
        self.assertEqual(client.receive_message(), large[::-1])

        # A locally invalid plaintext is refused before sending and
        # disturbs neither the connection nor the sequence state.
        sequence = client.channel.next_send_sequence
        with self.assertRaises(AuthTransportError):
            client.send_message(
                b"x" * (auth_transport.MAX_PLAINTEXT_BYTES + 1)
            )
        with self.assertRaises(AuthTransportError):
            client.send_message("not bytes")
        self.assertFalse(client.closed)
        self.assertEqual(client.channel.next_send_sequence, sequence)
        with self.assertRaises(SocketTransportError):
            client.send_frame(b"")
        self.assertFalse(client.closed)
        client.send_message(b"still open")
        self.assertEqual(server.receive_message(), b"still open")

        client.close()
        client.close()  # idempotent
        self.assertTrue(client.closed)
        with self.assertRaises(SocketTransportError):
            client.send_message(b"after close")
        with self.assertRaises(SocketTransportError):
            client.receive_message()
        # The peer sees EOF and fails closed too.
        with self.assertRaises(SocketTransportError):
            server.receive_message()
        self.assertTrue(server.closed)

    def test_timeouts_fail_closed(self):
        # Accept with no client, and a client that connects but
        # never sends a hello, both time out; the listener survives.
        listener = self.make_listener(timeout=0.3)
        with self.assertRaises(SocketTransportError):
            listener.accept(self.endpoint(0), timeout=0.3)
        raw = socket.create_connection(listener.address, timeout=2.0)
        self._cleanup.append(raw.close)
        started = time.monotonic()
        with self.assertRaises(SocketTransportError):
            listener.accept(self.endpoint(0), timeout=0.3)
        self.assertLess(time.monotonic() - started, 5.0)
        raw.close()

        # An established connection whose peer goes silent: the
        # receive deadline is terminal, not a poll.
        client, server = self.establish_pair()
        server.timeout = 0.3
        started = time.monotonic()
        with self.assertRaises(SocketTransportError):
            server.receive_message()
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(server.closed)
        with self.assertRaises(SocketTransportError):
            client.receive_message()
        self.assertTrue(client.closed)


class RefusalTests(SocketFixture):
    def attempt(self, server_endpoint, client_endpoint, client_peer=0):
        """Run one handshake attempt; return (server_box, client_error)."""
        listener = self.make_listener()
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener.accept(
            server_endpoint, timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
        ))
        client_error = None
        try:
            connection = connect(
                listener.address, client_endpoint, client_peer,
                timeout=HANDSHAKE_TIMEOUT,
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(), aux_rand=AUX_ZERO,
            )
            self._cleanup.append(connection.close)
        except BaseException as exc:  # asserted by the caller
            client_error = exc
        self.join_thread(thread, box)
        return box, client_error

    def test_impersonator_initiator_refused(self):
        # A valid key that is not pinned for signer 1: the responder
        # is genuine, so the impersonator can sign a confirm -- with
        # the wrong key for the claimed id. No channel is established
        # on either side and the client socket is closed under it.
        box, client_error = self.attempt(
            self.endpoint(0),
            self.endpoint(1, identity=self.attacker_signer),
        )
        self.assertIsInstance(box.get("error"), HandshakeError)
        self.assertIsInstance(client_error, SocketTransportError)

    def test_wrong_roster_refused(self):
        # The initiator pins different identity keys (different
        # roster digest): refused at the hello, before any signing.
        box, client_error = self.attempt(
            self.endpoint(0),
            self.endpoint(1, roster=self.alt_roster),
        )
        self.assertIsInstance(box.get("error"), HandshakeError)
        self.assertIsInstance(client_error, SocketTransportError)

    def test_forged_responder_refused(self):
        # The responder holds a key not pinned for coordinator 0:
        # the initiator refuses its response signature.
        box, client_error = self.attempt(
            self.endpoint(0, identity=self.attacker_coordinator),
            self.endpoint(1),
        )
        self.assertIsInstance(client_error, HandshakeError)
        self.assertIsInstance(box.get("error"), SocketTransportError)


class FramedProxy:
    """Framing-aware loopback proxy that can replay/tamper one frame.

    Counts client->server framed units (hello, confirm, then channel
    frames). ``replay_client_frame`` re-injects that unit verbatim
    right after forwarding it; ``tamper_client_frame`` flips one
    ciphertext byte of that unit in transit. Lengths never change,
    so the stream stays framed exactly as a network attacker who
    cannot forge a MAC would leave it.
    """

    def __init__(self, target_address, replay_client_frame=None,
                 tamper_client_frame=None, timeout=HANDSHAKE_TIMEOUT):
        self._target = target_address
        self._replay = replay_client_frame
        self._tamper = tamper_client_frame
        # Per-frame deadline for the forwarding threads. A session
        # driver that does pure-Python crypto between frames on
        # this connection (the DKG session) needs headroom well
        # past one handshake flight, or the proxy would close an
        # idle-but-honest connection mid-session.
        self._timeout = timeout
        self._listener = socket.create_server((LOOPBACK, 0))
        self.address = self._listener.getsockname()[:2]
        self._sockets = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._listener.close()
        for sock in self._sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def _serve(self):
        try:
            client, _ = self._listener.accept()
            server = socket.create_connection(
                self._target, timeout=self._timeout
            )
        except OSError:
            return
        self._sockets = [client, server]
        threads = [
            threading.Thread(
                target=self._forward, args=(client, server, True),
                daemon=True,
            ),
            threading.Thread(
                target=self._forward, args=(server, client, False),
                daemon=True,
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    def _forward(self, source, destination, is_client_direction):
        count = 0
        try:
            while True:
                payload = read_framed(source, timeout=self._timeout)
                count += 1
                forwarded = payload
                if is_client_direction and count == self._tamper:
                    mutated = bytearray(payload)
                    mutated[20] ^= 0x01  # inside the ciphertext
                    forwarded = bytes(mutated)
                write_framed(destination, forwarded,
                             timeout=self._timeout)
                if is_client_direction and count == self._replay:
                    write_framed(destination, payload,
                                 timeout=self._timeout)
        except (SocketTransportError, OSError):
            self.close()


class AdversarialProxyTests(SocketFixture):
    def test_tampered_and_replayed_frames_rejected_then_honest_accepted(self):
        listener = self.make_listener()
        # Client->server units: 1 hello, 2 confirm, 3 first message
        # (replayed), 4 second message (tampered), 5 retransmission.
        proxy = FramedProxy(
            listener.address, replay_client_frame=3, tamper_client_frame=4
        )
        self._cleanup.append(proxy.close)

        server_ephemeral = self.ephemeral_secret()

        def serve():
            server = listener.accept(
                self.endpoint(0), timeout=HANDSHAKE_TIMEOUT,
                ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
            )
            try:
                assert server.peer_id == 1
                assert server.receive_message() == b"first"
                server.send_message(b"ack-first")
                # The replayed copy of "first": sequence already used.
                try:
                    server.receive_message()
                except FrameRejected:
                    pass
                else:
                    raise AssertionError("replayed frame was accepted")
                # The tampered "second": MAC verification fails.
                try:
                    server.receive_message()
                except FrameRejected:
                    pass
                else:
                    raise AssertionError("tampered frame was accepted")
                # Neither rejection disturbed the channel: the honest
                # retransmission of the expected frame is accepted.
                assert server.receive_message() == b"second"
                server.send_message(b"ack-second")
                return server.peer_id
            finally:
                server.close()

        thread, box = in_thread(serve)
        client = connect(
            proxy.address, self.endpoint(1), 0, timeout=HANDSHAKE_TIMEOUT,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(), aux_rand=AUX_ZERO,
        )
        self._cleanup.append(client.close)
        client.send_message(b"first")
        self.assertEqual(client.receive_message(), b"ack-first")
        # Send the second frame by hand so the identical frame bytes
        # can be retransmitted after the proxy tampers the first copy.
        second_frame = client.channel.send(b"second")
        client.send_frame(second_frame)
        client.send_frame(second_frame)
        self.assertEqual(client.receive_message(), b"ack-second")
        client.close()
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], 1)


class FramingFailureTests(SocketFixture):
    def raw_attempt(self, send_bytes, close_after=True, timeout=5.0):
        """Feed raw bytes to an accepting endpoint; return its error."""
        listener = self.make_listener(timeout=timeout)
        thread, box = in_thread(lambda: listener.accept(
            self.endpoint(0), timeout=timeout, aux_rand=AUX_ZERO,
        ))
        raw = socket.create_connection(listener.address, timeout=2.0)
        self._cleanup.append(raw.close)
        if send_bytes:
            raw.sendall(send_bytes)
        if close_after:
            raw.close()
        started = time.monotonic()
        self.join_thread(thread, box)
        elapsed = time.monotonic() - started
        self.assertIn("error", box)
        return box["error"], elapsed

    def test_eof_and_truncation_fail_closed(self):
        error, _ = self.raw_attempt(b"")  # clean EOF, no hello
        self.assertIsInstance(error, SocketTransportError)
        error, _ = self.raw_attempt(b"\x00\x00")  # truncated prefix
        self.assertIsInstance(error, SocketTransportError)
        self.assertIn("truncated", str(error))
        # Prefix promises 10 bytes, body delivers 3, then EOF.
        error, _ = self.raw_attempt((10).to_bytes(4, "big") + b"abc")
        self.assertIsInstance(error, SocketTransportError)
        self.assertIn("truncated", str(error))

    def test_oversized_and_zero_length_refused_from_prefix(self):
        # The peer keeps the socket open and sends no body: refusal
        # must come from the prefix alone, well before the timeout.
        oversized = (MAX_WIRE_FRAME_BYTES + 1).to_bytes(4, "big")
        error, elapsed = self.raw_attempt(oversized, close_after=False)
        self.assertIsInstance(error, SocketTransportError)
        self.assertIn("exceeds", str(error))
        self.assertLess(elapsed, 2.0)
        error, elapsed = self.raw_attempt(
            (0).to_bytes(4, "big"), close_after=False
        )
        self.assertIsInstance(error, SocketTransportError)
        self.assertIn("zero-length", str(error))
        self.assertLess(elapsed, 2.0)


class FramingUnitTests(SocketFixture):
    def test_partial_and_coalesced_segments(self):
        left, right = socket.socketpair()
        self._cleanup.append(left.close)
        self._cleanup.append(right.close)
        payloads = [b"first frame", b"second", b"third frame here"]

        def writer():
            # First frame dribbled one byte at a time (partial
            # segments), then two frames coalesced into one write.
            for index in range(len(encode_frame(payloads[0]))):
                left.sendall(encode_frame(payloads[0])[index:index + 1])
            left.sendall(encode_frame(payloads[1])
                         + encode_frame(payloads[2]))

        thread, box = in_thread(writer)
        for payload in payloads:
            self.assertEqual(read_framed(right, timeout=5.0), payload)
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))

    def test_partial_writes_are_completed(self):
        class PartialSocket:
            def __init__(self):
                self.data = bytearray()
                self.send_calls = 0

            def send(self, view):
                self.send_calls += 1
                accepted = min(3, len(view))
                self.data += bytes(view[:accepted])
                return accepted

            def recv(self, count):  # pragma: no cover - unused
                raise AssertionError("recv must not be called")

            def settimeout(self, timeout):
                pass

            def close(self):
                pass

        fake = PartialSocket()
        write_framed(fake, b"a payload longer than three bytes", timeout=5.0)
        self.assertEqual(
            bytes(fake.data),
            encode_frame(b"a payload longer than three bytes"),
        )
        self.assertGreater(fake.send_calls, 1)

        class StuckSocket(PartialSocket):
            def send(self, view):
                return 0

        with self.assertRaises(SocketTransportError):
            write_framed(StuckSocket(), b"payload", timeout=5.0)

        class TimingOutSocket(PartialSocket):
            def send(self, view):
                raise socket.timeout("simulated")

        with self.assertRaises(SocketTransportError):
            write_framed(TimingOutSocket(), b"payload", timeout=5.0)

    def test_frame_size_limits_and_bad_arguments(self):
        self.assertEqual(
            len(encode_frame(b"x" * MAX_WIRE_FRAME_BYTES)),
            MAX_WIRE_FRAME_BYTES + 4,
        )
        with self.assertRaises(SocketTransportError):
            encode_frame(b"x" * (MAX_WIRE_FRAME_BYTES + 1))
        with self.assertRaises(SocketTransportError):
            encode_frame(b"")
        with self.assertRaises(SocketTransportError):
            encode_frame("not bytes")
        pair = socket.socketpair()
        self._cleanup.append(pair[0].close)
        self._cleanup.append(pair[1].close)
        for bad_timeout in (0, -1, float("nan"), float("inf"), "5", True):
            with self.assertRaises(SocketTransportError):
                listen((LOOPBACK, 0), timeout=bad_timeout)
            with self.assertRaises(SocketTransportError):
                read_framed(pair[0], timeout=bad_timeout)
        with self.assertRaises(SocketTransportError):
            listen(("127.0.0.1", 65_536))
        with self.assertRaises(SocketTransportError):
            listen((LOOPBACK, 0), backlog=0)
        with self.assertRaises(SocketTransportError):
            SocketConnection(object(), object())

    def test_connect_refused_and_unpinned_peer(self):
        listener = self.make_listener()
        address = listener.address
        listener.close()
        with self.assertRaises(SocketTransportError):
            connect_socket(address, timeout=2.0)
        # An unpinned peer is refused locally, before any socket opens.
        with self.assertRaises(AuthTransportError):
            connect(address, self.endpoint(1), 99, timeout=2.0)
        with self.assertRaises(AuthTransportError):
            connect(address, self.endpoint(1), 1, timeout=2.0)


class SigningSessionSocketTests(SocketFixture):
    def test_full_signing_session_over_sockets(self):
        """Normal 5-of-7 session, every flight/frame over TCP."""
        setup = dealer_setup(5, coefficients=NORMAL_COEFFICIENTS)
        selected = (1, 2, 3, 4, 5)
        session_id = hashlib.sha256(
            b"SATD socket signing session"
        ).digest()
        coordinator_side = AuthenticatedCoordinator(
            SigningCoordinator(
                "normal", setup.public, session_id, MESSAGE_HASH,
                selected, deadline=2_000.0, clock=lambda: 1_000.0,
            ),
            self.identities[0],
            self.roster,
        )
        participants = {}
        handshake_material = {}
        for signer_id in selected:
            nonce_pair = (
                11 * 1_000_003 + signer_id * 7_919 + 13,
                11 * 2_000_003 + signer_id * 104_729 + 19,
            )
            participants[signer_id] = AuthenticatedParticipant(
                SigningParticipant(
                    "normal", setup.public, session_id, MESSAGE_HASH,
                    selected,
                    setup.signer(signer_id, nonce_pair=nonce_pair),
                ),
                self.identities[signer_id],
                self.roster,
            )
            handshake_material[signer_id] = (
                self.context_id(), self.ephemeral_secret()
            )

        # Sequential coordinator handshakes while five signer threads
        # contend for the GIL: deadlines must cover the whole queue.
        timeout = 60.0
        listener = self.make_listener(timeout=timeout)

        def participant_run(participant):
            context_id, ephemeral = handshake_material[participant.signer_id]
            sock = connect_socket(listener.address, timeout=timeout)
            try:
                hello = participant.begin_handshake(
                    context_id=context_id, ephemeral_secret=ephemeral
                )
                write_framed(sock, hello, timeout=timeout)
                response = read_framed(sock, timeout=timeout)
                confirm = participant.accept_response(
                    response, aux_rand=AUX_ZERO
                )
                write_framed(sock, confirm, timeout=timeout)
                finished = read_framed(sock, timeout=timeout)
                participant.accept_finished(finished)
                connection = SocketConnection(
                    sock, participant.channel, timeout=timeout
                )
            except BaseException:
                sock.close()
                raise
            try:
                assert connection.peer_id == 0
                connection.send_frame(participant.commitment_frame())
                round2_frame = connection.receive_frame()
                connection.send_frame(
                    participant.receive_round2_frame(round2_frame)
                )
                result_frame = connection.receive_frame()
                wire = participant.receive_result_frame(result_frame)
                message = coordinator.decode_message(wire)
                assert message["type"] == "result"
                signature = bytes.fromhex(message["payload"]["signature"])
                assert bip340.schnorr_verify(
                    setup.public.group_pubkey, MESSAGE_HASH, signature
                )
                return participant.signer_id
            finally:
                connection.close()

        threads = {
            signer_id: in_thread(
                lambda p=participants[signer_id]: participant_run(p)
            )
            for signer_id in selected
        }
        connections = {}
        accepted_sockets = []
        try:
            for _ in selected:
                sock = listener.accept_socket(timeout=timeout)
                accepted_sockets.append(sock)
                hello = read_framed(sock, timeout=timeout)
                pending, response = coordinator_side.begin_handshake(
                    hello, ephemeral_secret=self.ephemeral_secret(),
                    aux_rand=AUX_ZERO,
                )
                write_framed(sock, response, timeout=timeout)
                confirm = read_framed(sock, timeout=timeout)
                channel, finished = coordinator_side.finish_handshake(
                    pending, confirm
                )
                write_framed(sock, finished, timeout=timeout)
                connections[channel.peer_id] = SocketConnection(
                    sock, channel, timeout=timeout
                )
            self.assertEqual(
                coordinator_side.connected_signer_ids, selected
            )

            round2_wire = None
            for signer_id in selected:
                connection = connections[signer_id]
                reply = coordinator_side.receive_frame(
                    connection.channel, connection.receive_frame()
                )
                if reply is not None:
                    round2_wire = reply
            self.assertIsNotNone(round2_wire)
            self.assertEqual(
                coordinator_side.coordinator.state, "collecting_partials"
            )
            for signer_id in selected:
                connections[signer_id].send_frame(
                    coordinator_side.frame_for(signer_id, round2_wire)
                )

            result_wire = None
            for signer_id in selected:
                connection = connections[signer_id]
                reply = coordinator_side.receive_frame(
                    connection.channel, connection.receive_frame()
                )
                if reply is not None:
                    result_wire = reply
            self.assertIsNotNone(result_wire)
            self.assertEqual(
                coordinator_side.coordinator.state, "complete"
            )
            for signer_id in selected:
                connections[signer_id].send_frame(
                    coordinator_side.frame_for(signer_id, result_wire)
                )
        finally:
            for connection in connections.values():
                connection.close()
            for sock in accepted_sockets:
                sock.close()
            listener.close()

        for signer_id in selected:
            thread, box = threads[signer_id]
            self.join_thread(thread, box, timeout=timeout)
            self.assertNotIn("error", box, repr(box.get("error")))
            self.assertEqual(box["result"], signer_id)


DKG_PARTICIPANT_IDS = tuple(range(1, 8))
# Per-participant small coefficient lists (fixtures, as in
# test_auth_dkg_transport.py) and small injected transport secrets;
# production material is full-size random scalars.
DKG_COEFFICIENTS = tuple(
    tuple(
        1_000_000 + participant_id * 101 + j * 10_007
        + participant_id * j * 131
        for j in range(5)
    )
    for participant_id in DKG_PARTICIPANT_IDS
)
DKG_TRANSPORT_SECRETS = {
    participant_id: 0x5EED_00 + participant_id * 7_919
    for participant_id in DKG_PARTICIPANT_IDS
}
DKG_TRANSPORT_PUBKEYS = {
    participant_id: transport_pubkey_from_secret(secret)
    for participant_id, secret in DKG_TRANSPORT_SECRETS.items()
}


class DkgSessionSocketTests(SocketFixture):
    """Full normal 5-of-7 DKG over loopback TCP sockets.

    Every handshake flight and wire message -- round 1 broadcasts,
    transcript, share submissions and sender-to-recipient share
    deliveries, a complaint/reveal broadcast pair, and the
    all-participant verdict-digest broadcasts gating finalization --
    travels over a real socket through the documented adapter
    composition: flights exchanged with ``write_framed`` /
    ``read_framed`` on raw sockets, then each adapter's established
    channel wrapped in a ``SocketConnection`` and driven with
    ``send_frame`` / ``receive_frame``. One thread drives both ends
    of each connection in turn (TCP buffering holds each flight
    until the driver reads it), so the session is deterministic and
    no handshake contends for the GIL. The complaint frame to
    participant 4 additionally crosses the byte-flipping
    ``FramedProxy``: tampered in transit it is rejected with the
    endpoint undisturbed, and the honest retransmission of the
    exact frame bytes is then accepted.
    """

    # Sequential driver: a read only ever waits for the flight the
    # driver itself just wrote, so this deadline is pure headroom
    # for a loaded machine, never a synchronization mechanism.
    TIMEOUT = 30.0

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.in_process = run_dkg(
            5, 7, coefficients_by_participant=DKG_COEFFICIENTS
        )

    def setUp(self):
        super().setUp()
        self.connections = {}  # (local_id, peer_id) -> SocketConnection

    def wrap(self, local_id, peer_id, sock, channel):
        connection = SocketConnection(sock, channel, timeout=self.TIMEOUT)
        self.assertEqual(connection.local_id, local_id)
        self.assertEqual(connection.peer_id, peer_id)
        self.connections[(local_id, peer_id)] = connection
        self._cleanup.append(connection.close)
        return connection

    def deliver(self, sender_id, recipient_id, frame):
        """Send one adapter frame over its socket; return it as read."""
        self.connections[(sender_id, recipient_id)].send_frame(frame)
        return self.connections[(recipient_id, sender_id)].receive_frame()

    def connect_to_coordinator(self, coordinator_side, participant,
                               listener):
        participant_id = participant.participant_id
        sock = connect_socket(listener.address, timeout=self.TIMEOUT)
        self._cleanup.append(sock.close)
        hello = participant.begin_handshake(
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        write_framed(sock, hello, timeout=self.TIMEOUT)
        accepted = listener.accept_socket(timeout=self.TIMEOUT)
        self._cleanup.append(accepted.close)
        pending, response = coordinator_side.begin_handshake(
            read_framed(accepted, timeout=self.TIMEOUT),
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        write_framed(accepted, response, timeout=self.TIMEOUT)
        confirm = participant.accept_response(
            read_framed(sock, timeout=self.TIMEOUT), aux_rand=AUX_ZERO
        )
        write_framed(sock, confirm, timeout=self.TIMEOUT)
        channel, finished = coordinator_side.finish_handshake(
            pending, read_framed(accepted, timeout=self.TIMEOUT)
        )
        write_framed(accepted, finished, timeout=self.TIMEOUT)
        participant.accept_finished(
            read_framed(sock, timeout=self.TIMEOUT)
        )
        self.wrap(participant_id, 0, sock, participant.channel)
        self.wrap(0, participant_id, accepted, channel)

    def connect_peers(self, initiator, responder, listener,
                      address=None):
        initiator_id = initiator.participant_id
        responder_id = responder.participant_id
        sock = connect_socket(address or listener.address,
                              timeout=self.TIMEOUT)
        self._cleanup.append(sock.close)
        hello = initiator.begin_peer_handshake(
            responder_id,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        write_framed(sock, hello, timeout=self.TIMEOUT)
        accepted = listener.accept_socket(timeout=self.TIMEOUT)
        self._cleanup.append(accepted.close)
        pending, response = responder.begin_peer_response(
            read_framed(accepted, timeout=self.TIMEOUT),
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        write_framed(accepted, response, timeout=self.TIMEOUT)
        confirm = initiator.accept_peer_response(
            responder_id,
            read_framed(sock, timeout=self.TIMEOUT),
            aux_rand=AUX_ZERO,
        )
        write_framed(sock, confirm, timeout=self.TIMEOUT)
        channel, finished = responder.finish_peer_handshake(
            pending, read_framed(accepted, timeout=self.TIMEOUT)
        )
        write_framed(accepted, finished, timeout=self.TIMEOUT)
        initiator.accept_peer_finished(
            responder_id, read_framed(sock, timeout=self.TIMEOUT)
        )
        self.wrap(initiator_id, responder_id, sock,
                  initiator.peer_channel_for(responder_id))
        self.wrap(responder_id, initiator_id, accepted, channel)

    def broadcast(self, coordinator_side, participants, sender_id,
                  frames, tampered_peer=None):
        """Deliver one broadcast's frames over their sockets.

        Coordinator copy on the coordinator channel, one copy per
        peer on that peer channel, never relayed. For
        ``tampered_peer`` the proxy flips a byte of the frame in
        transit: the receiver must reject it undisturbed and then
        accept the honest retransmission of the exact frame bytes.
        """
        frame = self.deliver(sender_id, 0, frames[0])
        self.assertTrue(coordinator_side.receive_frame(
            coordinator_side.channel_for(sender_id), frame
        ))
        for peer_id in DKG_PARTICIPANT_IDS:
            if peer_id == sender_id:
                continue
            peer = participants[peer_id]
            channel = peer.peer_channel_for(sender_id)
            frame = self.deliver(sender_id, peer_id, frames[peer_id])
            if peer_id == tampered_peer:
                with self.assertRaises(FrameRejected):
                    peer.receive_broadcast_frame(channel, frame)
                self.assertEqual(
                    peer.participant.pending_complaints, ()
                )
                frame = self.deliver(
                    sender_id, peer_id, frames[peer_id]
                )
            self.assertTrue(peer.receive_broadcast_frame(channel, frame))

    def test_full_dkg_session_over_sockets(self):
        session_id = hashlib.sha256(
            b"SATD socket DKG session"
        ).digest()
        coordinator_side = AuthenticatedDkgCoordinator(
            DkgCoordinator(
                "normal", session_id, DKG_TRANSPORT_PUBKEYS,
                deadline=2_000.0, clock=lambda: 1_000.0,
            ),
            self.identities[0],
            self.roster,
        )
        participants = {
            participant_id: AuthenticatedDkgParticipant(
                DkgParticipantEndpoint(
                    participant_id, "normal", session_id,
                    DKG_TRANSPORT_PUBKEYS,
                    DKG_TRANSPORT_SECRETS[participant_id],
                    coefficients=DKG_COEFFICIENTS[participant_id - 1],
                ),
                self.identities[participant_id],
                self.roster,
            )
            for participant_id in DKG_PARTICIPANT_IDS
        }

        # 7 participant->coordinator connections plus all 21 peer
        # connections, each a full mutual handshake over TCP. The
        # (4, 6) pair is initiated by participant 6 through the
        # byte-flipping proxy, which tampers its fourth
        # client->server unit: hello, confirm, share delivery to
        # participant 4, then the complaint broadcast to it.
        coordinator_listener = self.make_listener(timeout=self.TIMEOUT)
        listeners = {
            participant_id: self.make_listener(timeout=self.TIMEOUT)
            for participant_id in DKG_PARTICIPANT_IDS
        }
        proxy = FramedProxy(
            listeners[4].address, tamper_client_frame=4, timeout=180.0
        )
        self._cleanup.append(proxy.close)
        for participant_id in DKG_PARTICIPANT_IDS:
            self.connect_to_coordinator(
                coordinator_side, participants[participant_id],
                coordinator_listener,
            )
        for initiator_id, responder_id in itertools.combinations(
            DKG_PARTICIPANT_IDS, 2
        ):
            if (initiator_id, responder_id) == (4, 6):
                self.connect_peers(
                    participants[6], participants[4], listeners[4],
                    address=proxy.address,
                )
            else:
                self.connect_peers(
                    participants[initiator_id],
                    participants[responder_id],
                    listeners[responder_id],
                )
        self.assertEqual(
            coordinator_side.connected_participant_ids,
            DKG_PARTICIPANT_IDS,
        )
        for participant_id in DKG_PARTICIPANT_IDS:
            self.assertEqual(
                participants[participant_id].connected_peer_ids,
                tuple(p for p in DKG_PARTICIPANT_IDS
                      if p != participant_id),
            )

        # Round 1 broadcasts to the coordinator; transcript back.
        transcript_wire = None
        for participant_id in DKG_PARTICIPANT_IDS:
            frame = self.deliver(
                participant_id, 0,
                participants[participant_id].round1_frame(),
            )
            reply = coordinator_side.receive_frame(
                coordinator_side.channel_for(participant_id), frame
            )
            if participant_id == DKG_PARTICIPANT_IDS[-1]:
                transcript_wire = reply
            else:
                self.assertIsNone(reply)
        self.assertIsNotNone(transcript_wire)
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.state, "collecting_round2")
        for participant_id in DKG_PARTICIPANT_IDS:
            frame = self.deliver(
                0, participant_id,
                coordinator_side.frame_for(
                    participant_id, transcript_wire
                ),
            )
            self.assertTrue(
                participants[participant_id].receive_transcript_frame(
                    frame
                )
            )

        # Share submissions to the coordinator (hashes only there),
        # then share bytes sender-to-recipient over peer sockets,
        # own share by local loopback.
        for sender_id in DKG_PARTICIPANT_IDS:
            sender = participants[sender_id]
            ephemeral = {
                recipient_id: 0xE0_0000 + sender_id * 10_729
                + recipient_id * 7_919
                for recipient_id in DKG_PARTICIPANT_IDS
            }
            submissions = sender.share_submission_frames(ephemeral)
            for recipient_id in DKG_PARTICIPANT_IDS:
                frame = self.deliver(
                    sender_id, 0, submissions[recipient_id]
                )
                delivery = coordinator_side.receive_frame(
                    coordinator_side.channel_for(sender_id), frame
                )
                self.assertEqual(delivery.recipient_id, recipient_id)
            for recipient_id in DKG_PARTICIPANT_IDS:
                if recipient_id == sender_id:
                    self.assertTrue(sender.accept_own_share())
                    continue
                frame = self.deliver(
                    sender_id, recipient_id,
                    sender.share_delivery_frame(recipient_id),
                )
                recipient = participants[recipient_id]
                self.assertTrue(recipient.receive_share_frame(
                    recipient.peer_channel_for(sender_id), frame
                ))
        self.assertEqual(coordinator.state, "complete")
        self.assertEqual(len(coordinator.share_hashes), 49)

        # Participant 6 falsely complains about dealer 2; the
        # complaint broadcast crosses every peer socket (tampered
        # in transit to participant 4, rejected, retransmitted) and
        # dealer 2's reveal broadcast exposes it everywhere.
        self.broadcast(
            coordinator_side, participants, 6,
            participants[6].complaint_frames(2), tampered_peer=4,
        )
        self.assertEqual(coordinator.pending_complaints, ((2, 6),))
        self.broadcast(
            coordinator_side, participants, 2,
            participants[2].reveal_frames(6),
        )
        self.assertEqual(coordinator.false_complaints, ((2, 6),))
        for participant_id in DKG_PARTICIPANT_IDS:
            endpoint = participants[participant_id].participant
            self.assertEqual(endpoint.pending_complaints, ())
            self.assertEqual(endpoint.false_complaints, ((2, 6),))

        # All-participant verdict-digest agreement over sockets,
        # then every participant finalizes on the in-process result.
        for sender_id in DKG_PARTICIPANT_IDS:
            self.broadcast(
                coordinator_side, participants, sender_id,
                participants[sender_id].verdict_digest_frames(),
            )
        self.assertEqual(coordinator.missing_verdict_digests, ())
        self.assertEqual(len(set(coordinator.verdict_digests.values())), 1)
        finalized = {
            participant_id: participants[participant_id]
            .participant.finalize()
            for participant_id in DKG_PARTICIPANT_IDS
        }
        for participant_id in DKG_PARTICIPANT_IDS:
            share, public = finalized[participant_id]
            self.assertEqual(public, self.in_process.public)
            self.assertEqual(share, self.in_process.share(participant_id))

        # The resulting shares sign through the FROST path and the
        # aggregate is an ordinary BIP340 signature.
        setup = DkgResult(
            public=finalized[1][1],
            shares=tuple(
                finalized[participant_id][0]
                for participant_id in DKG_PARTICIPANT_IDS
            ),
        )
        selected = (1, 2, 3, 4, 5)
        signature = threshold_sign(
            setup, selected, MESSAGE_HASH,
            nonce_pairs={
                signer_id: (71 * 1_000_003 + signer_id * 7_919 + 11,
                            71 * 2_000_003 + signer_id * 104_729 + 17)
                for signer_id in selected
            },
        )
        self.assertTrue(bip340.schnorr_verify(
            finalized[1][1].group_pubkey, MESSAGE_HASH, signature
        ))


EVIDENCE_SELECTED = (1, 2, 3, 4, 5)
EVIDENCE_MATURITY = 1_796_000_000
EVIDENCE_END = EVIDENCE_MATURITY - 3600
EVIDENCE_NOW = EVIDENCE_END + 60
EVIDENCE_VAULT_ID = "cd" * 32
EVIDENCE_SOURCES = ["binance", "coinbase", "kraken", "bitstamp"]
OUTCOME_STEPS = (99, 100, 101)
OUTCOME_POLICY = dict(
    breaker_active=False,
    maturity_at=EVIDENCE_MATURITY,
    quorum_reached_within_24h=False,
    now=EVIDENCE_NOW,
)


def evidence_nonce_pairs(seed, signer_ids=EVIDENCE_SELECTED):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def outcome_nonce_pairs(seed):
    """Deterministic announced pairs, distinct per signer/step."""
    return {
        step: {
            signer_id: (
                500_000 + seed * 10_000_019 + step * 10_007
                + signer_id * 101,
                900_000 + seed * 20_000_033 + step * 20_011
                + signer_id * 103,
            )
            for signer_id in EVIDENCE_SELECTED
        }
        for step in OUTCOME_STEPS
    }


class EvidenceOutcomeSocketTests(SocketFixture):
    """Evidence and outcome adapters over loopback TCP sockets.

    Mirrors ``DkgSessionSocketTests``: one thread drives both ends
    of each connection in turn (TCP buffering holds each flight
    until the driver reads it), handshake flights travel via
    ``write_framed`` / ``read_framed`` on raw sockets, and each
    adapter's established channel is wrapped in a
    ``SocketConnection`` driven with ``send_frame`` /
    ``receive_frame``, so sender identity is the handshake-derived
    ``channel.peer_id`` on every frame. One signer's connection in
    each session additionally crosses the byte-flipping
    ``FramedProxy``: the tampered frame is rejected fail-closed
    with the session undisturbed, and the honest retransmission of
    the exact frame bytes is then accepted. Results must be
    byte-identical to the in-process signers for the same fields
    and nonce pairs and verify through the unchanged verifiers.
    """

    # Sequential driver, as in the DKG socket test: this deadline
    # is pure headroom for a loaded machine, never synchronization.
    TIMEOUT = 30.0

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Small deterministic coefficients, as in the evidence and
        # outcome relay suites; only the normal tier signs here,
        # the other tier keys exist so oracle_set_id pins a real
        # three-tier set.
        cls.setups = {
            "normal": frost.dealer_setup(
                5, coefficients=[101, 103, 107, 109, 113]
            ),
            "stress": frost.dealer_setup(
                6, coefficients=[124, 211, 223, 227, 229, 233]
            ),
            "fallback": frost.dealer_setup(
                4, coefficients=[201, 211, 223, 227]
            ),
        }
        cls.tier_pubkeys = {
            tier: setup.group_pubkey
            for tier, setup in cls.setups.items()
        }

    def setUp(self):
        super().setUp()
        self.connections = {}  # (local_id, peer_id) -> SocketConnection

    def wrap(self, local_id, peer_id, sock, channel):
        connection = SocketConnection(sock, channel, timeout=self.TIMEOUT)
        self.assertEqual(connection.local_id, local_id)
        self.assertEqual(connection.peer_id, peer_id)
        self.connections[(local_id, peer_id)] = connection
        self._cleanup.append(connection.close)
        return connection

    def deliver(self, sender_id, recipient_id, frame):
        """Send one adapter frame over its socket; return it as read."""
        self.connections[(sender_id, recipient_id)].send_frame(frame)
        return self.connections[(recipient_id, sender_id)].receive_frame()

    def connect_to_coordinator(self, coordinator_side, participant,
                               listener, address=None):
        signer_id = participant.signer_id
        sock = connect_socket(address or listener.address,
                              timeout=self.TIMEOUT)
        self._cleanup.append(sock.close)
        hello = participant.begin_handshake(
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        write_framed(sock, hello, timeout=self.TIMEOUT)
        accepted = listener.accept_socket(timeout=self.TIMEOUT)
        self._cleanup.append(accepted.close)
        pending, response = coordinator_side.begin_handshake(
            read_framed(accepted, timeout=self.TIMEOUT),
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        write_framed(accepted, response, timeout=self.TIMEOUT)
        confirm = participant.accept_response(
            read_framed(sock, timeout=self.TIMEOUT), aux_rand=AUX_ZERO
        )
        write_framed(sock, confirm, timeout=self.TIMEOUT)
        channel, finished = coordinator_side.finish_handshake(
            pending, read_framed(accepted, timeout=self.TIMEOUT)
        )
        write_framed(accepted, finished, timeout=self.TIMEOUT)
        participant.accept_finished(
            read_framed(sock, timeout=self.TIMEOUT)
        )
        # Sender identity on both ends is handshake-derived.
        self.assertEqual(channel.peer_id, signer_id)
        self.assertEqual(participant.channel.peer_id, 0)
        self.wrap(signer_id, 0, sock, participant.channel)
        self.wrap(0, signer_id, accepted, channel)

    def connect_all(self, coordinator_side, participants, listener,
                    proxied_signer=None, proxy=None):
        for signer_id in EVIDENCE_SELECTED:
            self.connect_to_coordinator(
                coordinator_side, participants[signer_id], listener,
                address=(proxy.address
                         if signer_id == proxied_signer else None),
            )
        self.assertEqual(
            coordinator_side.connected_signer_ids, EVIDENCE_SELECTED
        )
        for signer_id in EVIDENCE_SELECTED:
            self.assertEqual(
                coordinator_side.channel_for(signer_id).peer_id,
                signer_id,
            )

    def evidence_fields(self, price_cents, p0_cents):
        return dict(
            vault_id=EVIDENCE_VAULT_ID,
            attestation_type="settlement",
            price_usd_cents=price_cents,
            twap_window_seconds=3600,
            twap_start=EVIDENCE_END - 3600,
            twap_end=EVIDENCE_END,
            sources=list(reversed(EVIDENCE_SOURCES)),
            breaker_active=False,
            maturity_at=EVIDENCE_MATURITY,
            quorum_reached_within_24h=False,
            now=EVIDENCE_NOW,
            p0_cents=p0_cents,
        )

    def test_evidence_round_over_sockets(self):
        seed = 71
        price, p0 = 9_000_000, 12_000_000
        fields = self.evidence_fields(price, p0)
        session_id = hashlib.sha256(
            b"SATD socket evidence session"
        ).digest()
        pairs = evidence_nonce_pairs(seed)
        coordinator_side = AuthenticatedEvidenceCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=EVIDENCE_SELECTED,
            session_id=session_id,
            deadline=2_000.0,
            clock=lambda: 1_000.0,
            identity=self.identities[0],
            roster=self.roster,
            **fields,
        )
        participants = {
            signer_id: AuthenticatedEvidenceParticipant(
                tier="normal",
                public=self.setups["normal"].public,
                tier_pubkeys=self.tier_pubkeys,
                signer_ids=EVIDENCE_SELECTED,
                session_id=session_id,
                signer=self.setups["normal"].signer(
                    signer_id, nonce_pair=pairs[signer_id]
                ),
                identity=self.identities[signer_id],
                roster=self.roster,
                **fields,
            )
            for signer_id in EVIDENCE_SELECTED
        }

        # Signer 2 connects through the byte-flipping proxy, which
        # tampers its third client->server unit: hello, confirm,
        # then the commitment frame.
        listener = self.make_listener(timeout=self.TIMEOUT)
        proxy = FramedProxy(
            listener.address, tamper_client_frame=3, timeout=180.0
        )
        self._cleanup.append(proxy.close)
        self.connect_all(
            coordinator_side, participants, listener,
            proxied_signer=2, proxy=proxy,
        )
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        self.assertEqual(
            coordinator_side.missing_signers, EVIDENCE_SELECTED
        )
        unsigned = coordinator_side.unsigned_attestation
        for participant in participants.values():
            self.assertEqual(participant.unsigned_attestation, unsigned)
            self.assertEqual(
                participant.message_hash, coordinator_side.message_hash
            )

        round2_wire = None
        for signer_id in EVIDENCE_SELECTED:
            commitment_frame = participants[signer_id].commitment_frame()
            frame = self.deliver(signer_id, 0, commitment_frame)
            if signer_id == 2:
                # Byte-flipped in transit: rejected fail-closed,
                # session undisturbed, then the honest
                # retransmission of the exact frame bytes is
                # accepted on the same connection.
                with self.assertRaises(FrameRejected):
                    coordinator_side.receive_frame(
                        coordinator_side.channel_for(signer_id), frame
                    )
                self.assertEqual(
                    coordinator_side.missing_signers, (2, 3, 4, 5)
                )
                self.assertFalse(participants[2].has_signed)
                frame = self.deliver(signer_id, 0, commitment_frame)
            reply = coordinator_side.receive_frame(
                coordinator_side.channel_for(signer_id), frame
            )
            if reply is not None:
                round2_wire = reply
        self.assertIsNotNone(round2_wire)
        self.assertEqual(coordinator_side.state, "collecting_partials")

        result_wire = None
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                0, signer_id,
                coordinator_side.frame_for(signer_id, round2_wire),
            )
            partial_frame = participants[
                signer_id
            ].receive_round2_frame(frame)
            self.assertTrue(participants[signer_id].has_signed)
            frame = self.deliver(signer_id, 0, partial_frame)
            reply = coordinator_side.receive_frame(
                coordinator_side.channel_for(signer_id), frame
            )
            if reply is not None:
                result_wire = reply
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.state, "complete")
        self.assertEqual(coordinator_side.missing_signers, ())

        attestation = coordinator_side.attestation
        self.assertIsNotNone(attestation)
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                0, signer_id,
                coordinator_side.frame_for(signer_id, result_wire),
            )
            accepted = participants[signer_id].receive_result_frame(frame)
            self.assertEqual(accepted, attestation)

        # Byte-identical to the in-process collected-setup signer
        # for the same fields and nonce pairs, and accepted by the
        # unchanged verifier.
        in_process = attestation_v2.sign_attestation_v2(
            tier="normal",
            setup=self.setups["normal"],
            signer_ids=EVIDENCE_SELECTED,
            tier_pubkeys=self.tier_pubkeys,
            nonce_pairs=pairs,
            **fields,
        )
        self.assertEqual(attestation, in_process)
        verdict = attestation_v2.verify_attestation_v2(
            attestation,
            self.tier_pubkeys,
            breaker_active=False,
            maturity_at=EVIDENCE_MATURITY,
            quorum_reached_within_24h=False,
            now=EVIDENCE_NOW,
            expected_vault_id=EVIDENCE_VAULT_ID,
            p0_cents=p0,
        )
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_normal")

    def test_outcome_round_over_sockets(self):
        seed = 72
        p0 = 9_000_000  # step 100 grid price == P0
        session_id = hashlib.sha256(
            b"SATD socket outcome session"
        ).digest()
        pairs = outcome_nonce_pairs(seed)
        evidence = attestation_v2.sign_attestation_v2(
            tier="normal",
            setup=self.setups["normal"],
            signer_ids=EVIDENCE_SELECTED,
            tier_pubkeys=self.tier_pubkeys,
            nonce_pairs=evidence_nonce_pairs(73),
            **self.evidence_fields(p0, p0),
        )
        coordinator_side = AuthenticatedOutcomeCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=EVIDENCE_SELECTED,
            vault_id=EVIDENCE_VAULT_ID,
            p0_cents=p0,
            steps=OUTCOME_STEPS,
            session_id=session_id,
            identity=self.identities[0],
            roster=self.roster,
        )
        participants = {
            signer_id: AuthenticatedOutcomeParticipant(
                tier="normal",
                public=self.setups["normal"].public,
                tier_pubkeys=self.tier_pubkeys,
                signer_ids=EVIDENCE_SELECTED,
                vault_id=EVIDENCE_VAULT_ID,
                p0_cents=p0,
                steps=OUTCOME_STEPS,
                session_id=session_id,
                share=self.setups["normal"].share(signer_id),
                identity=self.identities[signer_id],
                roster=self.roster,
                nonce_pairs_by_step={
                    step: pairs[step][signer_id]
                    for step in OUTCOME_STEPS
                },
            )
            for signer_id in EVIDENCE_SELECTED
        }

        # Signer 5 connects through the byte-flipping proxy, which
        # tampers its fourth client->server unit: hello, confirm,
        # announcement commitments, then the outcome partial.
        listener = self.make_listener(timeout=self.TIMEOUT)
        proxy = FramedProxy(
            listener.address, tamper_client_frame=4, timeout=180.0
        )
        self._cleanup.append(proxy.close)
        self.connect_all(
            coordinator_side, participants, listener,
            proxied_signer=5, proxy=proxy,
        )
        self.assertEqual(
            coordinator_side.state,
            "collecting_announcement_commitments",
        )
        self.assertEqual(
            coordinator_side.missing_signers, EVIDENCE_SELECTED
        )

        announcement_wire = None
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                signer_id, 0,
                participants[signer_id]
                .announcement_commitments_frame(),
            )
            reply = coordinator_side.receive_frame(
                coordinator_side.channel_for(signer_id), frame
            )
            if reply is not None:
                announcement_wire = reply
        self.assertIsNotNone(announcement_wire)
        self.assertEqual(coordinator_side.state, "announced")
        announcement = coordinator_side.announcement
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                0, signer_id,
                coordinator_side.frame_for(signer_id, announcement_wire),
            )
            accepted = participants[
                signer_id
            ].receive_announcement_frame(frame)
            self.assertEqual(accepted, announcement)
            self.assertEqual(participants[signer_id].burned_steps, ())

        # Identical announcement to the in-process creator for the
        # same nonce pairs.
        state = outcome_v2.create_outcome_announcement(
            tier="normal",
            setup=self.setups["normal"],
            signer_ids=EVIDENCE_SELECTED,
            tier_pubkeys=self.tier_pubkeys,
            vault_id=EVIDENCE_VAULT_ID,
            p0_cents=p0,
            steps=list(OUTCOME_STEPS),
            nonce_pairs_by_step=pairs,
        )
        self.assertEqual(announcement, state.announcement.to_dict())
        self.assertEqual(
            coordinator_side.announcement_fingerprint,
            outcome_v2.outcome_announcement_fingerprint(announcement),
        )

        request_wire = coordinator_side.begin_signing(
            evidence=evidence, **OUTCOME_POLICY
        )
        self.assertIsNotNone(request_wire)
        result_wire = None
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                0, signer_id,
                coordinator_side.frame_for(signer_id, request_wire),
            )
            partial_frame = participants[
                signer_id
            ].receive_signing_request_frame(frame)
            self.assertEqual(
                participants[signer_id].burned_steps, (100,)
            )
            frame = self.deliver(signer_id, 0, partial_frame)
            if signer_id == 5:
                # Byte-flipped in transit: rejected fail-closed
                # with the coordinator undisturbed (signer 5's
                # step stays burned -- it signed honestly), then
                # the honest retransmission of the exact partial
                # frame bytes completes the round. No re-signing.
                with self.assertRaises(FrameRejected):
                    coordinator_side.receive_frame(
                        coordinator_side.channel_for(signer_id), frame
                    )
                self.assertEqual(coordinator_side.missing_signers, (5,))
                self.assertIsNone(coordinator_side.outcome)
                self.assertEqual(participants[5].burned_steps, (100,))
                frame = self.deliver(signer_id, 0, partial_frame)
            reply = coordinator_side.receive_frame(
                coordinator_side.channel_for(signer_id), frame
            )
            if reply is not None:
                result_wire = reply
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.state, "complete")
        outcome = coordinator_side.outcome
        self.assertIsNotNone(outcome)
        for signer_id in EVIDENCE_SELECTED:
            frame = self.deliver(
                0, signer_id,
                coordinator_side.frame_for(signer_id, result_wire),
            )
            accepted = participants[signer_id].receive_result_frame(frame)
            self.assertEqual(accepted, outcome)
            self.assertEqual(
                participants[signer_id].released_outcome, outcome
            )

        # Byte-identical to the in-process outcome signer for the
        # same announcement, evidence, and nonce pairs, and
        # accepted by the unchanged verifier.
        in_process = outcome_v2.sign_outcome_v2(
            state,
            setup=self.setups["normal"],
            signer_ids=EVIDENCE_SELECTED,
            evidence=evidence,
            tier_pubkeys=self.tier_pubkeys,
            **OUTCOME_POLICY,
        )
        self.assertEqual(outcome, in_process)
        self.assertEqual(outcome["cet_step"], 100)
        verdict = outcome_v2.verify_outcome_v2(
            announcement, outcome, evidence,
            self.tier_pubkeys, **OUTCOME_POLICY,
        )
        self.assertTrue(verdict.accepted, verdict)


class JunkFrameBudgetTests(SocketFixture):
    """Opt-in consecutive-rejected-frame budget (junk-frame cap)."""

    JUNK = b"j" * 64  # no valid magic/MAC: always FrameRejected

    def test_budget_enforced_over_loopback_via_receive_message(self):
        # Server budget 3, set as the listener default and inherited
        # by accept(); the client keeps the default (unlimited).
        client, server = self.establish_pair(
            listener_max_consecutive_rejected_frames=3,
        )
        self.assertEqual(server.max_consecutive_rejected_frames, 3)
        self.assertIsNone(client.max_consecutive_rejected_frames)
        self.assertEqual(server.rejected_frame_streak, 0)

        # Below the budget, rejections keep FrameRejected semantics:
        # connection and sequence state undisturbed.
        for expected_streak in (1, 2):
            client.send_frame(self.JUNK)
            with self.assertRaises(FrameRejected):
                server.receive_message()
            self.assertEqual(
                server.rejected_frame_streak, expected_streak
            )
            self.assertFalse(server.closed)

        # An accepted frame resets the streak.
        client.send_message(b"honest")
        self.assertEqual(server.receive_message(), b"honest")
        self.assertEqual(server.rejected_frame_streak, 0)
        self.assertFalse(server.closed)

        # Three consecutive junk frames exhaust the budget: the
        # first two are plain rejections, the third closes the
        # connection and raises SocketTransportError chained from
        # the FrameRejected that exhausted it.
        for expected_streak in (1, 2):
            client.send_frame(self.JUNK)
            with self.assertRaises(FrameRejected):
                server.receive_message()
            self.assertEqual(
                server.rejected_frame_streak, expected_streak
            )
            self.assertFalse(server.closed)
        client.send_frame(self.JUNK)
        with self.assertRaises(SocketTransportError) as caught:
            server.receive_message()
        self.assertIsInstance(caught.exception.__cause__, FrameRejected)
        self.assertIn(
            "max_consecutive_rejected_frames", str(caught.exception)
        )
        self.assertEqual(server.rejected_frame_streak, 3)
        self.assertTrue(server.closed)

        # The peer sees the teardown as EOF and fails closed too.
        with self.assertRaises(SocketTransportError):
            client.receive_message()
        self.assertTrue(client.closed)

    def test_budget_validation_and_adapter_verdict_reporting(self):
        # Invalid budgets are refused before any socket is opened
        # or any handshake begins: connect() needs no server here,
        # listen() binds nothing, accept() accepts nothing, and the
        # SocketConnection constructor validates before its other
        # arguments.
        for bad in (0, -1, True, 1.5, "3"):
            with self.assertRaises(SocketTransportError) as caught:
                connect(
                    (LOOPBACK, 0), self.endpoint(1), 0,
                    max_consecutive_rejected_frames=bad,
                )
            self.assertIn(
                "max_consecutive_rejected_frames",
                str(caught.exception),
            )
            with self.assertRaises(SocketTransportError):
                listen(
                    (LOOPBACK, 0),
                    max_consecutive_rejected_frames=bad,
                )
            with self.assertRaises(SocketTransportError):
                SocketConnection(
                    object(), object(),
                    max_consecutive_rejected_frames=bad,
                )
        listener = self.make_listener()
        with self.assertRaises(SocketTransportError):
            listener.accept(
                self.endpoint(0), max_consecutive_rejected_frames=0,
            )

        # Server budget 2 via accept(); client default unlimited.
        client, server = self.establish_pair(
            server_max_consecutive_rejected_frames=2,
        )
        self.assertEqual(server.max_consecutive_rejected_frames, 2)
        self.assertIsNone(client.max_consecutive_rejected_frames)

        # Default unlimited: verdict reporting still counts the
        # streak (observability) but never closes the connection.
        for expected_streak in range(1, 6):
            self.assertEqual(
                client.record_frame_rejected(), expected_streak
            )
            self.assertFalse(client.closed)
        self.assertEqual(client.record_frame_accepted(), 0)
        self.assertEqual(client.rejected_frame_streak, 0)
        self.assertFalse(client.closed)

        # Adapter path: frames arrive via receive_frame and the
        # caller reports each authentication verdict.
        client.send_frame(self.JUNK)
        self.assertEqual(server.receive_frame(), self.JUNK)
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertFalse(server.closed)

        honest = client.channel.send(b"honest")
        client.send_frame(honest)
        self.assertEqual(
            server.channel.receive(server.receive_frame()), b"honest"
        )
        self.assertEqual(server.record_frame_accepted(), 0)
        self.assertEqual(server.rejected_frame_streak, 0)
        self.assertFalse(server.closed)

        # The second consecutive rejected verdict reaches the
        # budget of 2: the connection closes and the report raises.
        client.send_frame(self.JUNK)
        self.assertEqual(server.receive_frame(), self.JUNK)
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertFalse(server.closed)
        client.send_frame(self.JUNK)
        self.assertEqual(server.receive_frame(), self.JUNK)
        with self.assertRaises(SocketTransportError) as caught:
            server.record_frame_rejected()
        self.assertIn(
            "max_consecutive_rejected_frames", str(caught.exception)
        )
        self.assertTrue(server.closed)

        # Verdict reporting on a closed connection is refused.
        with self.assertRaises(SocketTransportError):
            server.record_frame_rejected()
        with self.assertRaises(SocketTransportError):
            server.record_frame_accepted()


class JunkFrameRateLimitTests(SocketFixture):
    """Opt-in sliding time-window junk-frame rate limit."""

    JUNK = b"j" * 64  # no valid magic/MAC: always FrameRejected

    def test_rate_limit_validation_before_opening_sockets(self):
        # Malformed limits are refused before any socket is opened
        # or any handshake begins, mirroring the budget validation:
        # connect() needs no server here, listen() binds nothing,
        # accept() accepts nothing, and the SocketConnection
        # constructor validates before its other arguments.
        for bad in (3, "3,60", [3, 60], (3,), (3, 60, 1),
                    (0, 60), (-1, 60), (True, 60), (1.5, 60),
                    ("3", 60), (3, 0), (3, -1.0), (3, True),
                    (3, "60"), (3, float("inf")), (3, float("nan"))):
            with self.assertRaises(SocketTransportError) as caught:
                connect(
                    (LOOPBACK, 0), self.endpoint(1), 0,
                    rejected_frame_rate_limit=bad,
                )
            self.assertIn(
                "rejected_frame_rate_limit", str(caught.exception)
            )
            with self.assertRaises(SocketTransportError):
                listen(
                    (LOOPBACK, 0), rejected_frame_rate_limit=bad,
                )
            with self.assertRaises(SocketTransportError):
                SocketConnection(
                    object(), object(),
                    rejected_frame_rate_limit=bad,
                )
        listener = self.make_listener()
        self.assertIsNone(listener.rejected_frame_rate_limit)
        with self.assertRaises(SocketTransportError):
            listener.accept(
                self.endpoint(0), rejected_frame_rate_limit=(3, 0),
            )
        # The injected clock is validated just as early.
        with self.assertRaises(SocketTransportError):
            connect(
                (LOOPBACK, 0), self.endpoint(1), 0, _clock=object(),
            )
        with self.assertRaises(SocketTransportError):
            listen((LOOPBACK, 0), _clock=object())
        with self.assertRaises(SocketTransportError):
            listener.accept(self.endpoint(0), _clock=object())
        with self.assertRaises(SocketTransportError):
            SocketConnection(object(), object(), _clock=object())

    def test_window_trips_despite_interleaved_accepted_frames(self):
        # Window limit (3, 60s) set as the listener default and
        # inherited by accept(); a consecutive budget of 5 is also
        # set, so both limits are live. The client keeps the
        # defaults (both unlimited).
        client, server = self.establish_pair(
            server_max_consecutive_rejected_frames=5,
            listener_rejected_frame_rate_limit=(3, 60),
        )
        self.assertEqual(server.rejected_frame_rate_limit, (3, 60.0))
        self.assertIsNone(client.rejected_frame_rate_limit)
        self.assertEqual(server.rejected_frames_in_window, 0)

        # Junk interleaved with honest frames: each accepted frame
        # resets the consecutive streak (the budget of 5 is never
        # approached) but must not clear the window history.
        for expected_in_window in (1, 2):
            client.send_frame(self.JUNK)
            with self.assertRaises(FrameRejected):
                server.receive_message()
            self.assertEqual(server.rejected_frame_streak, 1)
            self.assertEqual(
                server.rejected_frames_in_window, expected_in_window
            )
            self.assertFalse(server.closed)
            client.send_message(b"honest")
            self.assertEqual(server.receive_message(), b"honest")
            self.assertEqual(server.rejected_frame_streak, 0)
            self.assertEqual(
                server.rejected_frames_in_window, expected_in_window
            )
            self.assertFalse(server.closed)

        # The third junk frame inside the window trips the rate
        # limit even though the streak is only 1: the connection
        # closes and SocketTransportError is chained from the
        # FrameRejected.
        client.send_frame(self.JUNK)
        with self.assertRaises(SocketTransportError) as caught:
            server.receive_message()
        self.assertIsInstance(caught.exception.__cause__, FrameRejected)
        self.assertIn(
            "rejected_frame_rate_limit", str(caught.exception)
        )
        self.assertEqual(server.rejected_frame_streak, 1)
        self.assertEqual(server.rejected_frames_in_window, 3)
        self.assertTrue(server.closed)

        # The peer sees the teardown as EOF and fails closed too.
        with self.assertRaises(SocketTransportError):
            client.receive_message()
        self.assertTrue(client.closed)

    def test_window_expiry_pruning_and_backwards_clock(self):
        # Fake clock injected on the server (accept() value
        # overriding the listener default): window expiry is
        # deterministic, with no sleeping. Limit: 3 rejected
        # frames per 10 seconds, adapter verdict path.
        now = [100.0]
        client, server = self.establish_pair(
            listener_rejected_frame_rate_limit=(9, 99),
            server_rejected_frame_rate_limit=(3, 10),
            server_clock=lambda: now[0],
        )
        self.assertEqual(server.rejected_frame_rate_limit, (3, 10.0))
        self.assertIsNone(client.rejected_frame_rate_limit)

        # Default unlimited: no history is kept, the in-window
        # count stays 0, and verdicts never close the connection.
        for expected_streak in range(1, 6):
            self.assertEqual(
                client.record_frame_rejected(), expected_streak
            )
            self.assertEqual(client.rejected_frames_in_window, 0)
            self.assertFalse(client.closed)
        self.assertEqual(client.record_frame_accepted(), 0)

        # t=100 and t=105: two in window, accepted verdict between
        # them resets the streak but not the window history; the
        # return value stays the streak.
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertEqual(server.rejected_frames_in_window, 1)
        self.assertEqual(server.record_frame_accepted(), 0)
        self.assertEqual(server.rejected_frames_in_window, 1)
        now[0] = 105.0
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertEqual(server.rejected_frames_in_window, 2)
        self.assertEqual(server.record_frame_accepted(), 0)

        # t=111: the t=100 rejection is older than the window and
        # pruned, so this verdict is 2 in window, not 3 -- spaced
        # beyond the window, rejections do not trip.
        now[0] = 111.0
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertEqual(server.rejected_frames_in_window, 2)
        self.assertFalse(server.closed)
        self.assertEqual(server.record_frame_accepted(), 0)

        # t=115: the t=105 rejection is exactly window_seconds
        # old; the window is (now - window, now], so it has
        # expired and is pruned.
        now[0] = 115.0
        self.assertEqual(server.record_frame_rejected(), 1)
        self.assertEqual(server.rejected_frames_in_window, 2)
        self.assertFalse(server.closed)
        self.assertEqual(server.record_frame_accepted(), 0)

        # A backwards clock step is clamped to the highest reading
        # seen: no crash, and pruned entries do not resurrect.
        now[0] = 0.0
        self.assertEqual(server.rejected_frames_in_window, 2)
        self.assertFalse(server.closed)

        # t=116: 111, 115, 116 are three inside the window -- the
        # limit trips on the adapter path and closes fail-closed.
        now[0] = 116.0
        with self.assertRaises(SocketTransportError) as caught:
            server.record_frame_rejected()
        self.assertIn(
            "rejected_frame_rate_limit", str(caught.exception)
        )
        self.assertEqual(server.rejected_frames_in_window, 3)
        self.assertTrue(server.closed)
        with self.assertRaises(SocketTransportError):
            server.record_frame_rejected()


class LastFrameRetransmissionTests(SocketFixture):
    """Manual last-frame retransmission (``resend_last_frame``).

    The primitive is deliberately narrow: last frame only, manual
    only, no ACK/NACK protocol and no multi-frame buffer. These
    tests prove the recovery it exists for -- a ``send_message``
    frame tampered in transit, rejected by the peer, then resent
    byte for byte by the sender without hand-holding the frame
    bytes -- plus its refusal/retention semantics.
    """

    def test_tampered_send_message_recovered_by_resend_last_frame(self):
        listener = self.make_listener()
        # Client->server units: 1 hello, 2 confirm, 3 first
        # message (tampered in transit), 4 its retransmission,
        # 5 replay of the accepted frame, 6 second message.
        proxy = FramedProxy(listener.address, tamper_client_frame=3)
        self._cleanup.append(proxy.close)
        server_ephemeral = self.ephemeral_secret()

        def serve():
            server = listener.accept(
                self.endpoint(0), timeout=HANDSHAKE_TIMEOUT,
                ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
            )
            try:
                assert server.peer_id == 1
                # The tampered first frame: MAC verification fails
                # and neither connection nor sequence state moves.
                expected = server.channel.next_receive_sequence
                try:
                    server.receive_message()
                except FrameRejected:
                    pass
                else:
                    raise AssertionError("tampered frame was accepted")
                assert not server.closed
                assert server.channel.next_receive_sequence == expected
                # The exact-byte retransmission is accepted and
                # delivers the original plaintext.
                assert server.receive_message() == b"first message"
                server.send_message(b"ack-first")
                # A further resend of the now-accepted frame is a
                # replay: rejected undisturbed (sequence check).
                try:
                    server.receive_message()
                except FrameRejected:
                    pass
                else:
                    raise AssertionError("replayed frame was accepted")
                assert not server.closed
                # The next honest message is still accepted.
                assert server.receive_message() == b"second"
                server.send_message(b"ack-second")
                return server.peer_id
            finally:
                server.close()

        thread, box = in_thread(serve)
        client = connect(
            proxy.address, self.endpoint(1), 0, timeout=HANDSHAKE_TIMEOUT,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(), aux_rand=AUX_ZERO,
        )
        self._cleanup.append(client.close)
        self.assertFalse(client.has_last_frame)
        self.assertEqual(client.last_frame_retransmissions, 0)

        # send_message alone: the frame bytes are retained by the
        # connection, not hand-held by the caller.
        client.send_message(b"first message")
        self.assertTrue(client.has_last_frame)
        sequence = client.channel.next_send_sequence
        client.resend_last_frame()
        self.assertEqual(client.last_frame_retransmissions, 1)
        self.assertTrue(client.has_last_frame)
        # No re-encryption, no channel sequence advance.
        self.assertEqual(client.channel.next_send_sequence, sequence)
        self.assertEqual(client.receive_message(), b"ack-first")

        # Retention is unchanged by a resend, so it can be resent
        # again -- now a replay, which the peer rejects undisturbed
        # before accepting the next honest message.
        client.resend_last_frame()
        self.assertEqual(client.last_frame_retransmissions, 2)
        self.assertEqual(client.channel.next_send_sequence, sequence)
        client.send_message(b"second")
        self.assertEqual(client.receive_message(), b"ack-second")
        client.close()
        self.assertFalse(client.has_last_frame)
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], 1)

    def test_resend_semantics_without_proxy(self):
        client, server = self.establish_pair()

        # Nothing sent yet: resend is refused and the connection
        # stays open and usable in both directions.
        self.assertFalse(client.has_last_frame)
        self.assertEqual(client.last_frame_retransmissions, 0)
        with self.assertRaises(SocketTransportError):
            client.resend_last_frame()
        self.assertFalse(client.closed)
        self.assertEqual(client.last_frame_retransmissions, 0)
        server.send_message(b"still usable")
        self.assertEqual(client.receive_message(), b"still usable")

        client.send_message(b"accepted once")
        self.assertTrue(client.has_last_frame)
        self.assertEqual(server.receive_message(), b"accepted once")

        # A locally invalid frame leaves the retention untouched:
        # the resend still replays the accepted frame, which the
        # peer rejects undisturbed, and the next message works.
        with self.assertRaises(SocketTransportError):
            client.send_frame(b"")
        self.assertFalse(client.closed)
        self.assertTrue(client.has_last_frame)
        client.resend_last_frame()
        self.assertEqual(client.last_frame_retransmissions, 1)
        with self.assertRaises(FrameRejected):
            server.receive_message()
        self.assertFalse(server.closed)
        client.send_message(b"next honest")
        self.assertEqual(server.receive_message(), b"next honest")

        # close() drops the retained bytes; resend then raises as
        # use of a closed connection. The counter may persist.
        client.close()
        self.assertTrue(client.closed)
        self.assertFalse(client.has_last_frame)
        self.assertEqual(client.last_frame_retransmissions, 1)
        with self.assertRaises(SocketTransportError):
            client.resend_last_frame()


@unittest.skipUnless(
    all(
        hasattr(socket, name)
        for name in (
            "SO_KEEPALIVE", "TCP_KEEPIDLE", "TCP_KEEPINTVL",
            "TCP_KEEPCNT",
        )
    ),
    "platform without TCP keepalive tuning constants",
)
class KeepaliveTests(SocketFixture):
    """Opt-in TCP keepalive on socket connections."""

    def sockopt(self, connection, level, name):
        # White-box: the effective setting is public
        # (connection.keepalive), but only getsockopt on the
        # underlying socket proves the kernel option was applied.
        return connection._sock.getsockopt(level, name)

    def assert_keepalive_off(self, connection):
        self.assertIsNone(connection.keepalive)
        self.assertEqual(
            self.sockopt(
                connection, socket.SOL_SOCKET, socket.SO_KEEPALIVE
            ),
            0,
        )

    def assert_keepalive_tuned(self, connection, tuning):
        idle, interval, count = tuning
        self.assertEqual(connection.keepalive, tuning)
        self.assertNotEqual(
            self.sockopt(
                connection, socket.SOL_SOCKET, socket.SO_KEEPALIVE
            ),
            0,
        )
        self.assertEqual(
            self.sockopt(
                connection, socket.IPPROTO_TCP, socket.TCP_KEEPIDLE
            ),
            idle,
        )
        self.assertEqual(
            self.sockopt(
                connection, socket.IPPROTO_TCP, socket.TCP_KEEPINTVL
            ),
            interval,
        )
        self.assertEqual(
            self.sockopt(
                connection, socket.IPPROTO_TCP, socket.TCP_KEEPCNT
            ),
            count,
        )

    def test_keepalive_validation_refused_before_socket_or_handshake(
        self,
    ):
        # Invalid values are refused before any socket is opened
        # or any handshake begins: connect() needs no server here,
        # listen() binds nothing, accept() accepts nothing, and
        # the SocketConnection constructor validates before its
        # other arguments. Note 0/1 are refused: only None/False,
        # True, or a tuning tuple are accepted.
        for bad in (
            0, 1, "yes", [30, 10, 3], {"idle_seconds": 30},
            (30, 10), (30, 10, 3, 4), (0, 10, 3), (30, -1, 3),
            (30, 10, True), (30.0, 10, 3), (30, 10, "3"),
        ):
            with self.assertRaises(SocketTransportError) as caught:
                connect(
                    (LOOPBACK, 0), self.endpoint(1), 0,
                    keepalive=bad,
                )
            self.assertIn("keepalive", str(caught.exception))
            with self.assertRaises(SocketTransportError):
                listen((LOOPBACK, 0), keepalive=bad)
            with self.assertRaises(SocketTransportError):
                SocketConnection(object(), object(), keepalive=bad)

        # A refused accept() consumes no connection and leaves the
        # listener usable: the next real client is still accepted,
        # inheriting the listener's tuned keepalive default, while
        # the client opts in with True (OS-default tuning).
        listener = self.make_listener(keepalive=(30, 10, 3))
        self.assertEqual(listener.keepalive, (30, 10, 3))
        with self.assertRaises(SocketTransportError):
            listener.accept(self.endpoint(0), keepalive=(30, 10))
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener.accept(
            self.endpoint(0), timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral,
        ))
        client = connect(
            listener.address, self.endpoint(1), 0,
            timeout=HANDSHAKE_TIMEOUT,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
            keepalive=True,
        )
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        server = box["result"]
        self._cleanup.append(client.close)
        self._cleanup.append(server.close)

        self.assert_keepalive_tuned(server, (30, 10, 3))
        self.assertIs(client.keepalive, True)
        self.assertNotEqual(
            self.sockopt(
                client, socket.SOL_SOCKET, socket.SO_KEEPALIVE
            ),
            0,
        )
        client.send_message(b"keepalive on")
        self.assertEqual(server.receive_message(), b"keepalive on")

    def test_keepalive_accept_override_and_client_tuning(self):
        # The listener default is tuned, but an explicit accept()
        # keepalive=False overrides it off for that connection;
        # the client tunes its own end independently.
        client, server = self.establish_pair(
            listener_keepalive=(45, 15, 2),
            server_keepalive=False,
            client_keepalive=(30, 10, 3),
        )
        self.assert_keepalive_off(server)
        self.assert_keepalive_tuned(client, (30, 10, 3))
        server.send_message(b"override off")
        self.assertEqual(client.receive_message(), b"override off")

    def in_memory_channel(self):
        """One established channel without sockets (direct wrap)."""
        initiator = self.endpoint(1).initiate(
            0, context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        responder = self.endpoint(0).respond(
            initiator.hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        responder_channel.close()
        return initiator_channel

    def test_keepalive_direct_construction_default_and_apply_failure(
        self,
    ):
        class FakeSocket:
            def __init__(self, fail_on=None):
                self.setsockopt_calls = []
                self.fail_on = fail_on
                self.closed = False

            def setsockopt(self, level, name, value):
                self.setsockopt_calls.append((level, name, value))
                if name == self.fail_on:
                    raise OSError("simulated setsockopt failure")

            def send(self, data):
                return len(data)

            def recv(self, count):
                return b""

            def settimeout(self, timeout):
                pass

            def shutdown(self, how):
                pass

            def close(self):
                self.closed = True

        # Default off: the socket is never touched.
        fake = FakeSocket()
        connection = SocketConnection(fake, self.in_memory_channel())
        self.assertIsNone(connection.keepalive)
        self.assertEqual(fake.setsockopt_calls, [])
        connection.close()
        self.assertTrue(fake.closed)

        # Tuned: SO_KEEPALIVE plus the three TCP_* options, in
        # order, with the exact values given.
        fake = FakeSocket()
        connection = SocketConnection(
            fake, self.in_memory_channel(), keepalive=(30, 10, 3)
        )
        self.assertEqual(connection.keepalive, (30, 10, 3))
        self.assertEqual(
            fake.setsockopt_calls,
            [
                (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
                (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30),
                (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10),
                (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3),
            ],
        )
        connection.close()

        # Apply failure is fail-closed: even though SO_KEEPALIVE
        # already succeeded, a failing tuning option closes both
        # the socket and the channel instead of handing out a
        # partially configured connection.
        fake = FakeSocket(fail_on=socket.TCP_KEEPIDLE)
        channel = self.in_memory_channel()
        with self.assertRaises(SocketTransportError) as caught:
            SocketConnection(fake, channel, keepalive=(30, 10, 3))
        self.assertIn("keepalive", str(caught.exception))
        self.assertTrue(fake.closed)
        self.assertTrue(channel.closed)

        # A socket-like object without setsockopt cannot honor an
        # opt-in: refused fail-closed, never silently ignored.
        class NoSetsockoptSocket(FakeSocket):
            setsockopt = None

        fake = NoSetsockoptSocket()
        channel = self.in_memory_channel()
        with self.assertRaises(SocketTransportError):
            SocketConnection(fake, channel, keepalive=True)
        self.assertTrue(fake.closed)
        self.assertTrue(channel.closed)


class ReconnectionTests(SocketFixture):
    """Manual reconnection of closed connect()-created connections."""

    def establish(self, listener, client_options=None):
        """One signer-1 <-> coordinator-0 pair on ``listener``."""
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener.accept(
            self.endpoint(0), timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral,
        ))
        client = connect(
            listener.address, self.endpoint(1), 0,
            timeout=HANDSHAKE_TIMEOUT, context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
            **(client_options or {}),
        )
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        server = box["result"]
        self._cleanup.append(client.close)
        self._cleanup.append(server.close)
        return client, server

    def reconnect_pair(self, listener, client, server_endpoint=None):
        """Accept on ``listener`` while ``client`` reconnects."""
        server_ephemeral = self.ephemeral_secret()
        endpoint = server_endpoint or self.endpoint(0)
        thread, box = in_thread(lambda: listener.accept(
            endpoint, timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral,
        ))
        new_client = client.reconnect()
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        new_server = box["result"]
        self._cleanup.append(new_client.close)
        self._cleanup.append(new_server.close)
        return new_client, new_server

    def in_memory_channel(self):
        """One established channel without sockets (direct wrap)."""
        initiator = self.endpoint(1).initiate(
            0, context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        responder = self.endpoint(0).respond(
            initiator.hello, ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        responder_channel.close()
        return initiator_channel

    def test_reconnect_after_peer_close_fresh_session_no_replay(self):
        listener = self.make_listener()
        client, server = self.establish(listener, client_options=dict(
            max_consecutive_rejected_frames=3,
            rejected_frame_rate_limit=(3, 60.0),
            keepalive=True,
        ))
        self.assertTrue(client.can_reconnect)
        self.assertFalse(server.can_reconnect)

        # Build up per-connection state that must not carry over:
        # a retained last frame, one retransmission (rejected by
        # the peer as a replay), and one junk frame on the client
        # (streak and rate-limit window both at 1).
        old_frame = client.channel.send(b"before failure")
        client.send_frame(old_frame)
        self.assertEqual(server.receive_message(), b"before failure")
        client.resend_last_frame()
        self.assertEqual(client.last_frame_retransmissions, 1)
        with self.assertRaises(FrameRejected):
            server.receive_message()
        server.send_frame(b"junk junk junk")
        with self.assertRaises(FrameRejected):
            client.receive_message()
        self.assertEqual(client.rejected_frame_streak, 1)
        self.assertEqual(client.rejected_frames_in_window, 1)
        self.assertTrue(client.has_last_frame)
        # An adjusted timeout is part of the effective options.
        client.timeout = 12.0
        old_transcript = client.transcript_hash

        # Peer vanishes: the next receive fails closed, and the
        # closed client can then manually reconnect on the same
        # listener address.
        server.close()
        with self.assertRaises(SocketTransportError):
            client.receive_message()
        self.assertTrue(client.closed)
        self.assertFalse(client.has_last_frame)

        new_client, new_server = self.reconnect_pair(listener, client)
        self.assertIsNot(new_client, client)
        self.assertTrue(client.closed)  # old object stays closed
        self.assertTrue(new_client.can_reconnect)
        self.assertEqual(new_client.local_id, 1)
        self.assertEqual(new_client.peer_id, 0)
        self.assertEqual(new_server.peer_id, 1)
        # Fresh handshake: new transcript, sequences restarted.
        self.assertNotEqual(new_client.transcript_hash, old_transcript)
        self.assertEqual(
            new_client.transcript_hash, new_server.transcript_hash
        )
        # Sequences restart exactly as on any fresh handshake
        # (the responder's finished frame consumes its send
        # sequence 0, hence 1/1 on that side).
        self.assertEqual(new_client.channel.next_send_sequence, 0)
        self.assertEqual(new_client.channel.next_receive_sequence, 1)
        self.assertEqual(new_server.channel.next_send_sequence, 1)
        self.assertEqual(new_server.channel.next_receive_sequence, 0)
        # No replay of retained state: counters and history empty,
        # nothing was resent automatically (the first frames on
        # the new session are the ones sent below).
        self.assertFalse(new_client.has_last_frame)
        self.assertEqual(new_client.last_frame_retransmissions, 0)
        self.assertEqual(new_client.rejected_frame_streak, 0)
        self.assertEqual(new_client.rejected_frames_in_window, 0)
        # Effective options carried over exactly.
        self.assertEqual(new_client.timeout, 12.0)
        self.assertEqual(new_client.max_consecutive_rejected_frames, 3)
        self.assertEqual(
            new_client.rejected_frame_rate_limit, (3, 60.0)
        )
        self.assertIs(new_client.keepalive, True)

        new_client.send_message(b"after reconnect")
        self.assertEqual(
            new_server.receive_message(), b"after reconnect"
        )
        new_server.send_message(b"welcome back")
        self.assertEqual(new_client.receive_message(), b"welcome back")

        # A frame from the old session replayed on the new one is
        # rejected undisturbed; the honest next message (sequence
        # state untouched by the replay) is still accepted.
        new_client.send_frame(old_frame)
        with self.assertRaises(FrameRejected):
            new_server.receive_message()
        new_client.send_message(b"honest next")
        self.assertEqual(new_server.receive_message(), b"honest next")

    def test_reconnect_refused_while_open_and_without_dial_target(self):
        client, server = self.establish_pair()
        self.assertTrue(client.can_reconnect)
        self.assertFalse(server.can_reconnect)

        # Still open: refused, connection undisturbed.
        with self.assertRaises(SocketTransportError) as caught:
            client.reconnect()
        self.assertIn("still open", str(caught.exception))
        self.assertFalse(client.closed)
        client.send_message(b"still open")
        self.assertEqual(server.receive_message(), b"still open")
        server.send_message(b"undisturbed")
        self.assertEqual(client.receive_message(), b"undisturbed")

        # Accepted connection: no dial target is known, refused
        # clearly even once closed.
        server.close()
        with self.assertRaises(SocketTransportError) as caught:
            server.reconnect()
        self.assertIn("accepted or directly constructed",
                      str(caught.exception))
        client.close()

        # Directly constructed connection: same refusal. A
        # malformed or channel-mismatched remembered target is
        # refused at construction, before the socket is touched,
        # leaving channel and socket usable.
        channel = self.in_memory_channel()
        sock, peer_sock = socket.socketpair()
        self._cleanup.append(sock.close)
        self._cleanup.append(peer_sock.close)
        for bad_target in (
            "dial", ((LOOPBACK, 0),), ((LOOPBACK, 0), object(), 0),
            ((LOOPBACK, 0), self.endpoint(1), True),
            ((LOOPBACK, 0), self.endpoint(1), -1),
            # Peer/endpoint do not match the established channel.
            ((LOOPBACK, 0), self.endpoint(1), 2),
            ((LOOPBACK, 0), self.endpoint(2), 0),
        ):
            with self.assertRaises(SocketTransportError):
                SocketConnection(
                    sock, channel, _reconnect_target=bad_target
                )
            self.assertFalse(channel.closed)
        direct = SocketConnection(sock, channel)
        self._cleanup.append(direct.close)
        self.assertFalse(direct.can_reconnect)
        direct.close()
        with self.assertRaises(SocketTransportError) as caught:
            direct.reconnect()
        self.assertIn("accepted or directly constructed",
                      str(caught.exception))

    def test_reconnect_to_dead_peer_fails_closed_and_retry_succeeds(self):
        listener = self.make_listener()
        address = listener.address
        client, server = self.establish(listener)
        client.send_message(b"before outage")
        self.assertEqual(server.receive_message(), b"before outage")

        # Peer and listener both go away: reconnect fails closed,
        # the old connection stays closed, and retrying is
        # possible (and fails the same way while still dead).
        client.close()
        server.close()
        listener.close()
        for _attempt in range(2):
            with self.assertRaises(SocketTransportError):
                client.reconnect()
            self.assertTrue(client.closed)

        # The peer returns on the same address: the same closed
        # connection now reconnects successfully.
        listener2 = listen(address, timeout=HANDSHAKE_TIMEOUT)
        self._cleanup.append(listener2.close)
        self.assertEqual(listener2.address, address)
        new_client, new_server = self.reconnect_pair(listener2, client)
        self.assertEqual(new_client.peer_id, 0)
        new_client.send_message(b"peer is back")
        self.assertEqual(new_server.receive_message(), b"peer is back")
        new_server.send_message(b"back indeed")
        self.assertEqual(new_client.receive_message(), b"back indeed")

    def test_reconnect_refuses_impersonator_then_retry_succeeds(self):
        listener = self.make_listener()
        client, server = self.establish(listener)
        client.send_message(b"genuine peer")
        self.assertEqual(server.receive_message(), b"genuine peer")
        client.close()
        server.close()

        # A different key answering for the pinned peer_id fails
        # the fresh handshake; the failure surfaces as
        # SocketTransportError chained from the HandshakeError,
        # and the old connection stays closed and retryable.
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener.accept(
            self.endpoint(0, identity=self.attacker_coordinator),
            timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral,
        ))
        with self.assertRaises(SocketTransportError) as caught:
            client.reconnect()
        self.assertIsInstance(caught.exception.__cause__, HandshakeError)
        self.join_thread(thread, box)
        self.assertIsInstance(box.get("error"), SocketTransportError)
        self.assertTrue(client.closed)

        # The genuine peer answers the retry: same pinned peer_id,
        # messages flow on the fresh session.
        new_client, new_server = self.reconnect_pair(listener, client)
        self.assertEqual(new_client.peer_id, 0)
        new_client.send_message(b"genuine again")
        self.assertEqual(new_server.receive_message(), b"genuine again")

    def test_reconnect_with_backoff_schedule_cap_exhaustion_retry(self):
        listener = self.make_listener()
        address = listener.address
        client, server = self.establish(listener)
        client.send_message(b"before outage")
        self.assertEqual(server.receive_message(), b"before outage")
        client.close()
        server.close()
        listener.close()

        # Dead peer: every attempt fails fast, the injected sleep
        # records the deterministic capped exponential schedule
        # (0.5, 1.0, then capped at 1.5; no sleep before the
        # first attempt or after the last), and exhaustion raises
        # chained from the last failure, old object still closed.
        sleeps = []
        with self.assertRaises(SocketTransportError) as caught:
            client.reconnect_with_backoff(
                max_attempts=5, initial_delay_seconds=0.5,
                max_delay_seconds=1.5, backoff_multiplier=2.0,
                _sleep=sleeps.append,
            )
        self.assertEqual(sleeps, [0.5, 1.0, 1.5, 1.5])
        self.assertIn("all 5 attempt(s) failed",
                      str(caught.exception))
        self.assertIsInstance(
            caught.exception.__cause__, SocketTransportError
        )
        self.assertTrue(client.closed)

        # The peer returns on the same address: the exhausted
        # connection is retryable, the first attempt succeeds
        # (defaults exercised), no sleep happens, and messages
        # flow on the fresh session to the same pinned peer.
        listener2 = listen(address, timeout=HANDSHAKE_TIMEOUT)
        self._cleanup.append(listener2.close)
        server_ephemeral = self.ephemeral_secret()
        thread, box = in_thread(lambda: listener2.accept(
            self.endpoint(0), timeout=HANDSHAKE_TIMEOUT,
            ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
        ))
        new_client = client.reconnect_with_backoff(
            _sleep=sleeps.append
        )
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        new_server = box["result"]
        self._cleanup.append(new_client.close)
        self._cleanup.append(new_server.close)
        self.assertEqual(sleeps, [0.5, 1.0, 1.5, 1.5])
        self.assertIsNot(new_client, client)
        self.assertTrue(client.closed)
        self.assertEqual(new_client.peer_id, 0)
        new_client.send_message(b"peer is back")
        self.assertEqual(new_server.receive_message(), b"peer is back")
        new_server.send_message(b"back indeed")
        self.assertEqual(new_client.receive_message(), b"back indeed")

    def test_reconnect_with_backoff_success_after_failures(self):
        # The schedule/retry logic isolated with a fake reconnect
        # (the real dial + fresh pinned handshake per attempt is
        # covered by the test above and the reconnect() tests).
        client, server = self.establish_pair()
        client.close()
        server.close()
        sentinel = object()
        attempts = []
        sleeps = []

        def flaky_reconnect():
            attempts.append(1)
            if len(attempts) < 3:
                raise SocketTransportError(
                    f"attempt {len(attempts)} failed"
                )
            return sentinel

        client.reconnect = flaky_reconnect
        result = client.reconnect_with_backoff(
            max_attempts=5, initial_delay_seconds=0.25,
            max_delay_seconds=10.0, backoff_multiplier=3.0,
            _sleep=sleeps.append,
        )
        self.assertIs(result, sentinel)
        self.assertEqual(len(attempts), 3)
        self.assertEqual(sleeps, [0.25, 0.75])
        self.assertTrue(client.closed)

        # Success on the first attempt: no sleep at all.
        attempts.clear()
        sleeps.clear()
        client.reconnect = lambda: sentinel
        self.assertIs(
            client.reconnect_with_backoff(_sleep=sleeps.append),
            sentinel,
        )
        self.assertEqual(sleeps, [])

        # Exhaustion chains the exact last failure; a constant
        # zero-delay schedule (multiplier applied to 0) still
        # sleeps between attempts only.
        failures = [
            SocketTransportError(f"failure {index}")
            for index in range(3)
        ]
        remaining = iter(failures)

        def always_fails():
            raise next(remaining)

        client.reconnect = always_fails
        with self.assertRaises(SocketTransportError) as caught:
            client.reconnect_with_backoff(
                max_attempts=3, initial_delay_seconds=0,
                max_delay_seconds=0, backoff_multiplier=2.0,
                _sleep=sleeps.append,
            )
        self.assertIs(caught.exception.__cause__, failures[-1])
        self.assertEqual(sleeps, [0.0, 0.0])
        self.assertTrue(client.closed)

    def test_reconnect_with_backoff_validation(self):
        client, server = self.establish_pair()
        client.close()
        server.close()
        attempts = []
        sleeps = []

        def forbidden_reconnect():
            attempts.append(1)
            raise AssertionError("reconnect attempted")

        client.reconnect = forbidden_reconnect
        nan = float("nan")
        inf = float("inf")
        bad_kwargs = [
            dict(max_attempts=value)
            for value in (
                0, -1, True, 2.0, "3", None,
                MAX_RECONNECT_ATTEMPTS + 1,
            )
        ] + [
            dict(initial_delay_seconds=value)
            for value in (
                -0.1, nan, inf, -inf, True, "0.5", None, 10 ** 400,
            )
        ] + [
            dict(max_delay_seconds=value)
            for value in (-1, nan, inf, False, "30", None)
        ] + [
            # Initial delay above the cap.
            dict(initial_delay_seconds=2.0, max_delay_seconds=1.0),
        ] + [
            dict(backoff_multiplier=value)
            for value in (0, 0.5, -2.0, nan, inf, True, "2", None)
        ] + [
            dict(_sleep=value) for value in (None, 42, "sleep")
        ]
        for kwargs in bad_kwargs:
            kwargs.setdefault("_sleep", sleeps.append)
            with self.assertRaises(SocketTransportError, msg=repr(kwargs)):
                client.reconnect_with_backoff(**kwargs)
        # Validation happens before any socket is touched: no
        # attempt, no sleep, old connection stays closed.
        self.assertEqual(attempts, [])
        self.assertEqual(sleeps, [])
        self.assertTrue(client.closed)

        # The bounds themselves are inclusive: the maximum
        # attempt count, zero delays, and a multiplier of 1 are
        # all accepted (first attempt succeeds via the fake).
        sentinel = object()
        client.reconnect = lambda: sentinel
        self.assertIs(
            client.reconnect_with_backoff(
                max_attempts=MAX_RECONNECT_ATTEMPTS,
                initial_delay_seconds=0, max_delay_seconds=0,
                backoff_multiplier=1, _sleep=sleeps.append,
            ),
            sentinel,
        )
        self.assertEqual(sleeps, [])

    def test_reconnect_with_backoff_refused_open_and_no_target(self):
        client, server = self.establish_pair()
        sleeps = []

        # Still open: refused undisturbed, no attempt or sleep;
        # invalid parameters are likewise refused undisturbed.
        with self.assertRaises(SocketTransportError) as caught:
            client.reconnect_with_backoff(_sleep=sleeps.append)
        self.assertIn("still open", str(caught.exception))
        with self.assertRaises(SocketTransportError):
            client.reconnect_with_backoff(
                max_attempts=0, _sleep=sleeps.append
            )
        self.assertEqual(sleeps, [])
        self.assertFalse(client.closed)
        client.send_message(b"still open")
        self.assertEqual(server.receive_message(), b"still open")
        server.send_message(b"undisturbed")
        self.assertEqual(client.receive_message(), b"undisturbed")

        # Accepted connection: no dial target is known, refused
        # clearly even once closed, without sleeping.
        server.close()
        with self.assertRaises(SocketTransportError) as caught:
            server.reconnect_with_backoff(_sleep=sleeps.append)
        self.assertIn("accepted or directly constructed",
                      str(caught.exception))
        self.assertEqual(sleeps, [])
        client.close()

        # Directly constructed connection: same refusal.
        channel = self.in_memory_channel()
        sock, peer_sock = socket.socketpair()
        self._cleanup.append(sock.close)
        self._cleanup.append(peer_sock.close)
        direct = SocketConnection(sock, channel)
        self._cleanup.append(direct.close)
        direct.close()
        with self.assertRaises(SocketTransportError) as caught:
            direct.reconnect_with_backoff(_sleep=sleeps.append)
        self.assertIn("accepted or directly constructed",
                      str(caught.exception))
        self.assertEqual(sleeps, [])


class HeartbeatTests(SocketFixture):
    """Manual application-level heartbeat ping/pong (``ping``)."""

    def test_ping_pong_round_trip_and_simultaneous_ping(self):
        client, server = self.establish_pair()

        # Server servicing receive_message() auto-pongs and keeps
        # waiting for the application message.
        thread, box = in_thread(server.receive_message)
        elapsed = client.ping()
        self.assertGreaterEqual(elapsed, 0.0)
        self.assertEqual(client.heartbeat_pings_sent, 1)
        self.assertEqual(client.heartbeat_pongs_received, 1)
        self.assertEqual(client.heartbeat_pongs_sent, 0)
        self.assertTrue(client.has_last_frame)
        client.send_message(b"after ping")
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], b"after ping")
        self.assertEqual(server.heartbeat_pongs_sent, 1)
        self.assertEqual(server.heartbeat_pings_sent, 0)

        # Simultaneous pings cross: each side auto-pongs the
        # other's ping while waiting for its own matching pong.
        thread, box = in_thread(
            lambda: server.ping(timeout=HANDSHAKE_TIMEOUT)
        )
        elapsed = client.ping(timeout=HANDSHAKE_TIMEOUT)
        self.assertGreaterEqual(elapsed, 0.0)
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertGreaterEqual(box["result"], 0.0)
        self.assertEqual(client.heartbeat_pings_sent, 2)
        self.assertEqual(client.heartbeat_pongs_sent, 1)
        self.assertEqual(client.heartbeat_pongs_received, 2)
        self.assertEqual(server.heartbeat_pings_sent, 1)
        self.assertEqual(server.heartbeat_pongs_sent, 2)
        self.assertEqual(server.heartbeat_pongs_received, 1)

        # Application traffic is undisturbed afterwards.
        server.send_message(b"still alive")
        self.assertEqual(client.receive_message(), b"still alive")

    def test_app_message_during_ping_buffered_fifo(self):
        client, server = self.establish_pair()

        # The server's application message is already in flight
        # when the client pings; the server then services
        # receive_message() so it auto-pongs.
        server.send_message(b"first")
        thread, box = in_thread(server.receive_message)
        elapsed = client.ping(timeout=HANDSHAKE_TIMEOUT)
        self.assertGreaterEqual(elapsed, 0.0)
        self.assertEqual(client.heartbeat_pongs_received, 1)

        # The message that arrived during the ping is returned
        # from the buffer, in order, before any network read.
        self.assertEqual(client.receive_message(), b"first")

        # A message sent after the ping is received normally.
        client.send_message(b"ack")
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], b"ack")
        server.send_message(b"second")
        self.assertEqual(client.receive_message(), b"second")

    def test_ping_validation_and_wedged_peer_timeout(self):
        client, server = self.establish_pair()

        # Invalid timeouts are refused before anything is sent,
        # leaving the connection open and undisturbed.
        for bad_timeout in (0, -1, "x", True):
            with self.assertRaises(SocketTransportError):
                client.ping(timeout=bad_timeout)
            self.assertFalse(client.closed)
        self.assertEqual(client.heartbeat_pings_sent, 0)
        self.assertFalse(client.has_last_frame)

        # A peer that accepted but never reads never pongs: the
        # ping times out under its overall deadline and the
        # connection is closed fail-closed.
        with self.assertRaises(SocketTransportError) as caught:
            client.ping(timeout=0.5)
        self.assertIn("heartbeat ping timed out",
                      str(caught.exception))
        self.assertTrue(client.closed)
        with self.assertRaises(SocketTransportError):
            client.ping(timeout=0.5)
        server.close()

    def test_reserved_prefix_refused_and_malformed_heartbeat(self):
        client, server = self.establish_pair()
        prefix = socket_transport._HEARTBEAT_PREFIX

        # Application plaintext may not use the reserved prefix;
        # the refusal leaves connection and sequence undisturbed.
        with self.assertRaises(SocketTransportError):
            client.send_message(prefix + b"hello")
        self.assertFalse(client.closed)
        self.assertFalse(client.has_last_frame)
        client.send_message(b"normal message")
        self.assertEqual(server.receive_message(), b"normal message")

        # A malformed heartbeat injected through the channel is
        # fail-closed on the receiving side.
        frame = server.channel.send(prefix + b"junk")
        server.send_frame(frame)
        with self.assertRaises(SocketTransportError) as caught:
            client.receive_message()
        self.assertIn("malformed heartbeat", str(caught.exception))
        self.assertTrue(client.closed)
        server.close()


class ConnectionPoolTests(SocketFixture):
    """Opt-in bounded SocketConnectionPool keyed by pinned peer."""

    def make_factory(self, listener, peer_id=0, client_id=1):
        """Factory dialing ``peer_id``; tracks calls and both ends."""
        state = {"calls": 0, "clients": [], "servers": []}

        def factory():
            state["calls"] += 1
            server_ephemeral = self.ephemeral_secret()
            thread, box = in_thread(lambda: listener.accept(
                self.endpoint(peer_id), timeout=HANDSHAKE_TIMEOUT,
                ephemeral_secret=server_ephemeral, aux_rand=AUX_ZERO,
            ))
            client = connect(
                listener.address, self.endpoint(client_id), peer_id,
                timeout=HANDSHAKE_TIMEOUT,
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(),
            )
            self.join_thread(thread, box)
            self.assertNotIn("error", box, repr(box.get("error")))
            server = box["result"]
            self._cleanup.append(client.close)
            self._cleanup.append(server.close)
            state["clients"].append(client)
            state["servers"].append(server)
            return client

        return factory, state

    def test_pool_reuse_same_connection_messages_still_flow(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        with SocketConnectionPool(max_idle_per_peer=2) as pool:
            first = pool.acquire(0, factory)
            self.assertEqual(state["calls"], 1)
            self.assertEqual(pool.created_count, 1)
            self.assertEqual(pool.reused_count, 0)
            self.assertEqual(pool.checked_out_count, 1)
            self.assertEqual(first.buffered_message_count, 0)
            first.send_message(b"first borrower")
            self.assertEqual(
                state["servers"][0].receive_message(), b"first borrower"
            )
            pool.release(first)
            self.assertEqual(pool.idle_count, 1)
            self.assertEqual(pool.idle_count_for(0), 1)
            self.assertEqual(pool.checked_out_count, 0)
            self.assertFalse(first.closed)

            # Same object, same session: the factory is not
            # called again and traffic flows to the same server.
            second = pool.acquire(0, factory)
            self.assertIs(second, first)
            self.assertEqual(state["calls"], 1)
            self.assertEqual(pool.reused_count, 1)
            second.send_message(b"second borrower")
            self.assertEqual(
                state["servers"][0].receive_message(),
                b"second borrower",
            )
            pool.release(second)
        # Context-manager exit closed the pool and its idle
        # connection.
        self.assertTrue(pool.closed)
        self.assertTrue(first.closed)
        self.assertEqual(pool.idle_count, 0)

    def test_pool_different_peer_distinct_and_wrong_peer_refused(self):
        listener = self.make_listener()
        factory0, state0 = self.make_factory(listener, peer_id=0)
        factory2, state2 = self.make_factory(listener, peer_id=2)
        pool = SocketConnectionPool()
        self._cleanup.append(pool.close)

        # A factory returning a connection to another peer is
        # closed and refused; nothing is pooled or checked out.
        with self.assertRaises(SocketTransportError):
            pool.acquire(0, factory2)
        self.assertEqual(state2["calls"], 1)
        self.assertTrue(state2["clients"][0].closed)
        self.assertEqual(pool.idle_count, 0)
        self.assertEqual(pool.checked_out_count, 0)
        self.assertEqual(pool.created_count, 0)
        self.assertEqual(pool.discarded_count, 1)

        to_zero = pool.acquire(0, factory0)
        pool.release(to_zero)
        # A different peer never reuses peer 0's idle connection.
        to_two = pool.acquire(2, factory2)
        self.assertIsNot(to_two, to_zero)
        self.assertEqual(to_two.peer_id, 2)
        self.assertEqual(state2["calls"], 2)
        to_two.send_message(b"for peer two")
        self.assertEqual(
            state2["servers"][1].receive_message(), b"for peer two"
        )
        pool.release(to_two)
        self.assertEqual(pool.idle_count, 2)
        self.assertEqual(pool.idle_count_for(0), 1)
        self.assertEqual(pool.idle_count_for(2), 1)

    def test_pool_idle_cap_enforced_excess_discarded(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool(max_idle_per_peer=1)
        self._cleanup.append(pool.close)

        first = pool.acquire(0, factory)
        second = pool.acquire(0, factory)
        self.assertIsNot(first, second)
        self.assertEqual(state["calls"], 2)
        pool.release(first)
        self.assertEqual(pool.idle_count_for(0), 1)
        # Over the cap: closed and discarded, not pooled.
        pool.release(second)
        self.assertTrue(second.closed)
        self.assertFalse(first.closed)
        self.assertEqual(pool.idle_count_for(0), 1)
        self.assertEqual(pool.discarded_count, 1)
        again = pool.acquire(0, factory)
        self.assertIs(again, first)
        self.assertEqual(state["calls"], 2)
        pool.release(again)

    def test_pool_closed_or_buffered_release_discarded_not_pooled(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool()
        self._cleanup.append(pool.close)

        closed = pool.acquire(0, factory)
        closed.close()
        pool.release(closed)
        self.assertEqual(pool.idle_count, 0)
        self.assertEqual(pool.discarded_count, 1)

        # Buffered heartbeat-era application messages must not
        # leak to the next borrower: release discards instead.
        buffered = pool.acquire(0, factory)
        self.assertEqual(state["calls"], 2)
        server = state["servers"][1]
        server.send_message(b"buffered for nobody")
        thread, box = in_thread(server.receive_message)
        buffered.ping(timeout=HANDSHAKE_TIMEOUT)
        self.assertEqual(buffered.buffered_message_count, 1)
        buffered.send_message(b"bye")
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], b"bye")
        pool.release(buffered)
        self.assertTrue(buffered.closed)
        self.assertEqual(buffered.buffered_message_count, 0)
        self.assertEqual(pool.idle_count, 0)
        self.assertEqual(pool.discarded_count, 2)

        fresh = pool.acquire(0, factory)
        self.assertEqual(state["calls"], 3)
        self.assertIsNot(fresh, buffered)
        self.assertEqual(fresh.buffered_message_count, 0)
        pool.release(fresh)

    def test_pool_double_foreign_release_and_close_semantics(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool()
        self._cleanup.append(pool.close)

        idle = pool.acquire(0, factory)
        checked_out = pool.acquire(0, factory)
        pool.release(idle)
        # Double release is refused and disturbs nothing.
        with self.assertRaises(SocketTransportError):
            pool.release(idle)
        self.assertEqual(pool.idle_count, 1)
        self.assertFalse(idle.closed)
        # A foreign connection is refused and left open/usable.
        foreign, foreign_server = self.establish_pair()
        with self.assertRaises(SocketTransportError):
            pool.release(foreign)
        with self.assertRaises(SocketTransportError):
            pool.release("not a connection")
        self.assertFalse(foreign.closed)
        foreign.send_message(b"still mine")
        self.assertEqual(
            foreign_server.receive_message(), b"still mine"
        )

        pool.close()
        pool.close()  # idempotent
        self.assertTrue(pool.closed)
        self.assertTrue(idle.closed)  # idle closed by close()
        self.assertFalse(checked_out.closed)  # not forcibly closed
        self.assertEqual(pool.idle_count, 0)
        calls = state["calls"]
        with self.assertRaises(SocketTransportError):
            pool.acquire(0, factory)
        self.assertEqual(state["calls"], calls)
        # Release after close closes the returned connection.
        pool.release(checked_out)
        self.assertTrue(checked_out.closed)
        self.assertEqual(pool.checked_out_count, 0)
        with self.assertRaises(SocketTransportError):
            pool.release(checked_out)

    def test_pool_validation_and_idle_expiry(self):
        for bad in (0, -1, True, 1.5, "2", MAX_POOL_IDLE_PER_PEER + 1):
            with self.assertRaises(SocketTransportError):
                SocketConnectionPool(max_idle_per_peer=bad)
        for bad in (0, -1, True, "x", float("inf"), float("nan")):
            with self.assertRaises(SocketTransportError):
                SocketConnectionPool(max_idle_seconds=bad)
        with self.assertRaises(SocketTransportError):
            SocketConnectionPool(_clock="not callable")
        self.assertEqual(
            SocketConnectionPool(
                max_idle_per_peer=MAX_POOL_IDLE_PER_PEER
            ).max_idle_per_peer,
            MAX_POOL_IDLE_PER_PEER,
        )

        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        now = [100.0]
        pool = SocketConnectionPool(
            max_idle_seconds=10, _clock=lambda: now[0]
        )
        self._cleanup.append(pool.close)
        self.assertEqual(pool.max_idle_seconds, 10.0)
        # Bad acquire arguments refuse before touching anything.
        for bad_peer in (True, -1, 2 ** 32, "0", 1.0, None):
            with self.assertRaises(SocketTransportError):
                pool.acquire(bad_peer, factory)
        with self.assertRaises(SocketTransportError):
            pool.acquire(0, "not callable")
        with self.assertRaises(SocketTransportError):
            pool.idle_count_for("0")
        self.assertEqual(state["calls"], 0)
        self.assertEqual(pool.idle_count, 0)

        first = pool.acquire(0, factory)
        pool.release(first)  # parked at t=100
        now[0] = 109.0  # inside the idle window: reused
        again = pool.acquire(0, factory)
        self.assertIs(again, first)
        self.assertEqual(state["calls"], 1)
        pool.release(again)  # parked at t=109
        now[0] = 119.0  # exactly max_idle_seconds later: expired
        fresh = pool.acquire(0, factory)
        self.assertIsNot(fresh, first)
        self.assertTrue(first.closed)
        self.assertEqual(state["calls"], 2)
        self.assertEqual(pool.discarded_count, 1)
        pool.release(fresh)


    def test_pool_health_check_healthy_idle_reused(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool(
            health_check_timeout=HANDSHAKE_TIMEOUT
        )
        self._cleanup.append(pool.close)
        self.assertEqual(
            pool.health_check_timeout, HANDSHAKE_TIMEOUT
        )
        first = pool.acquire(0, factory)
        # Factory-fresh connections are not pinged.
        self.assertEqual(pool.health_check_count, 0)
        pool.release(first)
        # The peer services receive_message(), so it pongs the
        # checkout ping and then receives the next message.
        thread, box = in_thread(state["servers"][0].receive_message)
        again = pool.acquire(0, factory)
        self.assertIs(again, first)
        self.assertEqual(state["calls"], 1)
        self.assertEqual(pool.health_check_count, 1)
        self.assertEqual(pool.health_check_failure_count, 0)
        self.assertEqual(pool.reused_count, 1)
        again.send_message(b"after health check")
        self.join_thread(thread, box)
        self.assertNotIn("error", box, repr(box.get("error")))
        self.assertEqual(box["result"], b"after health check")
        pool.release(again)

    def test_pool_health_check_stale_idle_replaced_by_factory(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool(health_check_timeout=5)
        self._cleanup.append(pool.close)
        stale = pool.acquire(0, factory)
        pool.release(stale)
        state["servers"][0].close()  # peer dies while idle
        fresh = pool.acquire(0, factory)
        self.assertIsNot(fresh, stale)
        self.assertTrue(stale.closed)
        self.assertEqual(state["calls"], 2)
        self.assertEqual(pool.health_check_count, 1)
        self.assertEqual(pool.health_check_failure_count, 1)
        self.assertEqual(pool.discarded_count, 1)
        self.assertEqual(pool.reused_count, 0)
        self.assertEqual(pool.created_count, 2)
        fresh.send_message(b"replacement works")
        self.assertEqual(
            state["servers"][1].receive_message(),
            b"replacement works",
        )
        pool.release(fresh)

    def test_pool_health_check_buffered_message_discarded(self):
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool(
            health_check_timeout=HANDSHAKE_TIMEOUT
        )
        self._cleanup.append(pool.close)
        first = pool.acquire(0, factory)
        pool.release(first)
        server = state["servers"][0]
        # An application message arriving during the checkout
        # ping would buffer on the idle connection; it must
        # not leak to the next borrower, so the candidate is
        # discarded even though the ping itself succeeds.
        server.send_message(b"for nobody")
        thread, box = in_thread(server.receive_message)
        fresh = pool.acquire(0, factory)
        self.assertIsNot(fresh, first)
        self.assertTrue(first.closed)
        self.assertEqual(pool.health_check_count, 1)
        self.assertEqual(pool.health_check_failure_count, 1)
        self.assertEqual(fresh.buffered_message_count, 0)
        fresh.send_message(b"clean borrower")
        # Discarding the candidate closed its socket, so the
        # old server's pending receive ends in error; the
        # fresh connection talks to the second server.
        self.join_thread(thread, box)
        self.assertIn("error", box)
        self.assertEqual(
            state["servers"][1].receive_message(), b"clean borrower"
        )
        pool.release(fresh)

    def test_pool_health_check_validation_and_default_off(self):
        for bad in (0, -1, True, "x", float("inf"), float("nan")):
            with self.assertRaises(SocketTransportError):
                SocketConnectionPool(health_check_timeout=bad)
        self.assertIsNone(SocketConnectionPool().health_check_timeout)
        # Default off: reuse needs no peer servicing, exactly
        # as before, and no health check is counted.
        listener = self.make_listener()
        factory, state = self.make_factory(listener)
        pool = SocketConnectionPool()
        self._cleanup.append(pool.close)
        first = pool.acquire(0, factory)
        pool.release(first)
        again = pool.acquire(0, factory)
        self.assertIs(again, first)
        self.assertEqual(pool.health_check_count, 0)
        self.assertEqual(pool.health_check_failure_count, 0)
        pool.release(again)

if __name__ == "__main__":
    unittest.main()

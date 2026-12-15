"""Tests for the authenticated transport (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (signer ids bound to
transport identities; the coordinator and DKG session layers take a
transport-authenticated sender id) -- this suite proves the transport
that establishes that id: pinned identity roster, mutual-authentication
handshake over an emulated adversarial relay (in-memory emulation, not
a network), sequenced encrypt-then-MAC frames, and a full normal
5-of-7 FROST signing session whose every wire message travels over
authenticated channels. Deterministic identity/ephemeral/context
material is a test fixture only.
"""

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import auth_transport  # noqa: E402
import bip340  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedChannel,
    AuthenticatedCoordinator,
    AuthenticatedParticipant,
    EmulatedRelay,
    FrameRejected,
    HandshakeError,
    Roster,
    generate_identity,
    roster_digest,
)
from coordinator import SigningCoordinator, SigningParticipant  # noqa: E402
from frost import NonceCommitment, dealer_setup  # noqa: E402

AUX_ZERO = b"\x00" * 32
MESSAGE_HASH = hashlib.sha256(b"SATD auth transport test message").digest()
NORMAL_COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]


def identity_secret(label):
    return hashlib.sha256(f"SATD auth test identity {label}".encode()).digest()


def make_identities():
    return {
        participant_id: generate_identity(
            participant_id, secret=identity_secret(participant_id)
        )
        for participant_id in range(8)  # coordinator 0, signers 1..7
    }


class AuthFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = make_identities()
        cls.roster = Roster.from_identities(cls.identities.values())

    def setUp(self):
        self._counter = 0

    def ephemeral_secret(self):
        self._counter += 1
        return 10_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD auth test context {self._counter}".encode()
        ).digest()

    def endpoint(self, participant_id, identity=None, roster=None):
        return AuthEndpoint(
            identity or self.identities[participant_id],
            roster or self.roster,
        )

    def start_handshake(self, initiator_id, responder_id,
                        initiator_endpoint=None, responder_endpoint=None):
        initiator = (initiator_endpoint or self.endpoint(initiator_id)).initiate(
            responder_id,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        responder = (responder_endpoint or self.endpoint(responder_id)).respond(
            initiator.hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        return initiator, responder

    def establish(self, initiator_id, responder_id, **kwargs):
        initiator, responder = self.start_handshake(
            initiator_id, responder_id, **kwargs
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        return initiator_channel, responder_channel


class RosterTests(AuthFixture):
    def test_roster_digest_binds_ids_and_keys(self):
        pubkeys = {i: self.identities[i].pubkey for i in range(8)}
        self.assertEqual(roster_digest(pubkeys), self.roster.digest)
        self.assertEqual(self.roster.participant_ids, tuple(range(8)))
        swapped = dict(pubkeys)
        swapped[1], swapped[2] = pubkeys[2], pubkeys[1]
        self.assertNotEqual(roster_digest(swapped), self.roster.digest)
        self.assertTrue(self.endpoint(1).identity_matches_roster())

    def test_roster_and_identity_validation_fails_closed(self):
        with self.assertRaises(AuthTransportError):
            Roster({1: self.identities[1].pubkey})  # fewer than two
        with self.assertRaises(AuthTransportError):
            Roster({1: self.identities[1].pubkey,
                    2: self.identities[1].pubkey})  # shared key
        with self.assertRaises(AuthTransportError):
            Roster({1: b"\xff" * 32, 2: self.identities[2].pubkey})
        with self.assertRaises(AuthTransportError):
            self.roster.pubkey_for(99)
        with self.assertRaises(AuthTransportError):
            generate_identity(1, secret=b"\x00" * 32)
        with self.assertRaises(AuthTransportError):
            generate_identity(1, secret=b"\x01" * 31)
        with self.assertRaises(AuthTransportError):
            self.endpoint(1).initiate(1)  # self-handshake
        with self.assertRaises(AuthTransportError):
            self.endpoint(1).initiate(99)  # unpinned peer


class HandshakeTests(AuthFixture):
    def test_honest_handshake_both_directions(self):
        signer_channel, coordinator_channel = self.establish(1, 0)
        self.assertEqual(signer_channel.peer_id, 0)
        self.assertEqual(coordinator_channel.peer_id, 1)
        self.assertEqual(
            signer_channel.transcript_hash,
            coordinator_channel.transcript_hash,
        )
        frame = signer_channel.send(b"commitment bytes")
        self.assertEqual(coordinator_channel.receive(frame), b"commitment bytes")
        frame = coordinator_channel.send(b"round2 bytes")
        self.assertEqual(signer_channel.receive(frame), b"round2 bytes")
        # The opposite initiation direction authenticates the same way.
        coord_channel, signer2_channel = self.establish(0, 2)
        self.assertEqual(coord_channel.peer_id, 2)
        self.assertEqual(signer2_channel.peer_id, 0)
        self.assertNotEqual(
            coord_channel.transcript_hash, signer_channel.transcript_hash
        )

    def test_impersonator_initiator_with_unpinned_key_fails(self):
        attacker_identity = generate_identity(
            1, secret=identity_secret("attacker")
        )
        attacker = self.endpoint(1, identity=attacker_identity)
        self.assertFalse(attacker.identity_matches_roster())
        initiator, responder = self.start_handshake(
            1, 0, initiator_endpoint=attacker
        )
        # The responder is genuine, so the attacker can verify it and
        # produce a confirm -- signed with the wrong key for id 1.
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        with self.assertRaises(HandshakeError):
            responder.accept_confirm(confirm)
        # Terminal: the same attempt cannot be retried.
        with self.assertRaises(HandshakeError):
            responder.accept_confirm(confirm)

    def test_impersonator_responder_with_unpinned_key_fails(self):
        attacker_identity = generate_identity(
            0, secret=identity_secret("fake coordinator")
        )
        fake_coordinator = self.endpoint(0, identity=attacker_identity)
        initiator = self.endpoint(1).initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        responder = fake_coordinator.respond(
            initiator.hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        with self.assertRaises(HandshakeError):
            initiator.accept_response(responder.response, aux_rand=AUX_ZERO)

    def test_valid_key_pinned_for_another_id_fails(self):
        # Signer 6's genuine identity secret, claimed as signer 1:
        # a valid key, but not the key pinned for id 1.
        borrowed = generate_identity(1, secret=identity_secret(6))
        initiator, responder = self.start_handshake(
            1, 0, initiator_endpoint=self.endpoint(1, identity=borrowed)
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        with self.assertRaises(HandshakeError):
            responder.accept_confirm(confirm)

    def test_wrong_roster_fails(self):
        # Attacker roster pinning the attacker's key under signer 1.
        attacker_identity = generate_identity(
            1, secret=identity_secret("attacker")
        )
        attacker_roster = Roster({
            0: self.identities[0].pubkey,
            1: attacker_identity.pubkey,
        })
        attacker = AuthEndpoint(attacker_identity, attacker_roster)
        self.assertTrue(attacker.identity_matches_roster())
        hello = attacker.initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        ).hello
        with self.assertRaises(HandshakeError):
            self.endpoint(0).respond(
                hello, ephemeral_secret=self.ephemeral_secret()
            )

    def test_unknown_initiator_and_wrong_responder_fail(self):
        stranger = AuthEndpoint(
            generate_identity(99, secret=identity_secret(99)), self.roster
        )
        hello = stranger.initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        ).hello
        with self.assertRaises(HandshakeError):
            self.endpoint(0).respond(
                hello, ephemeral_secret=self.ephemeral_secret()
            )
        # Hello addressed to signer 2 delivered to the coordinator.
        hello = self.endpoint(1).initiate(
            2,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        ).hello
        with self.assertRaises(HandshakeError):
            self.endpoint(0).respond(
                hello, ephemeral_secret=self.ephemeral_secret()
            )

    def test_tampered_response_and_confirm_fail(self):
        initiator, responder = self.start_handshake(1, 0)
        tampered = bytearray(responder.response)
        tampered[-1] ^= 0x01  # responder signature
        with self.assertRaises(HandshakeError):
            initiator.accept_response(bytes(tampered), aux_rand=AUX_ZERO)

        initiator, responder = self.start_handshake(1, 0)
        confirm = bytearray(
            initiator.accept_response(responder.response, aux_rand=AUX_ZERO)
        )
        confirm[10] ^= 0x01  # context id inside the confirm
        with self.assertRaises(HandshakeError):
            responder.accept_confirm(bytes(confirm))

    def test_replayed_flights_fail_in_fresh_handshake(self):
        initiator, responder = self.start_handshake(1, 0)
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder.accept_confirm(confirm)
        # Fresh attempt, same pair: the old confirm and the old
        # response are bound to the old context/ephemeral keys.
        initiator2, responder2 = self.start_handshake(1, 0)
        with self.assertRaises(HandshakeError):
            responder2.accept_confirm(confirm)
        initiator3 = self.endpoint(1).initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        with self.assertRaises(HandshakeError):
            initiator3.accept_response(responder.response, aux_rand=AUX_ZERO)

    def test_tampered_finished_frame_fails(self):
        initiator, responder = self.start_handshake(1, 0)
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        _channel, finished = responder.accept_confirm(confirm)
        tampered = bytearray(finished)
        tampered[20] ^= 0x01
        with self.assertRaises(HandshakeError):
            initiator.accept_finished(bytes(tampered))

    def test_malformed_flights_and_ephemeral_reuse_fail(self):
        hello = self.endpoint(1).initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        ).hello
        coordinator_endpoint = self.endpoint(0)
        for bad in (hello[:-1], hello + b"\x00", b"junk", 12345):
            with self.assertRaises(HandshakeError):
                coordinator_endpoint.respond(
                    bad, ephemeral_secret=self.ephemeral_secret()
                )
        endpoint = self.endpoint(1)
        secret = self.ephemeral_secret()
        endpoint.initiate(
            0, context_id=self.context_id(), ephemeral_secret=secret
        )
        with self.assertRaises(AuthTransportError):
            endpoint.initiate(
                0, context_id=self.context_id(), ephemeral_secret=secret
            )


def direct_channel_pair(label=b"direct", local_id=1, peer_id=0):
    """Channel pair with fixed keys, for frame-layer unit tests.

    Production channels come only from a handshake (tested above);
    constructing the frame layer directly isolates sequence/MAC
    behavior without paying for a handshake per frame test.
    """
    material = b"".join(
        hashlib.sha256(label + bytes([index])).digest() for index in range(4)
    )
    transcript = hashlib.sha256(b"transcript" + label).digest()
    roster = hashlib.sha256(b"roster" + label).digest()
    forward = (material[0:32], material[32:64])
    backward = (material[64:96], material[96:128])
    left = AuthenticatedChannel(
        local_id=local_id, peer_id=peer_id, roster_digest_value=roster,
        transcript_hash=transcript, send_keys=forward,
        receive_keys=backward,
    )
    right = AuthenticatedChannel(
        local_id=peer_id, peer_id=local_id, roster_digest_value=roster,
        transcript_hash=transcript, send_keys=backward,
        receive_keys=forward,
    )
    return left, right


class FrameTests(unittest.TestCase):
    def test_roundtrip_empty_large_and_sequences(self):
        left, right = direct_channel_pair()
        for payload in (b"", b"x", bytes(range(256)) * 20):
            frame = left.send(payload)
            self.assertNotIn(payload, frame) if len(payload) > 32 else None
            self.assertEqual(right.receive(frame), payload)
        self.assertEqual(left.next_send_sequence, 3)
        self.assertEqual(right.next_receive_sequence, 3)
        self.assertEqual(left.receive(right.send(b"reply")), b"reply")

    def test_tamper_rejected_and_channel_undisturbed(self):
        left, right = direct_channel_pair()
        frame = left.send(b"partial signature bytes")
        for offset in (5, 13, 17, len(frame) - 1):  # seq, len, ct, mac
            tampered = bytearray(frame)
            tampered[offset] ^= 0x01
            with self.assertRaises(FrameRejected):
                right.receive(bytes(tampered))
            self.assertEqual(right.next_receive_sequence, 0)
        # Honest retransmission of the expected frame still succeeds.
        self.assertEqual(right.receive(frame), b"partial signature bytes")

    def test_replay_and_duplication_rejected(self):
        left, right = direct_channel_pair()
        first = left.send(b"first")
        second = left.send(b"second")
        self.assertEqual(right.receive(first), b"first")
        with self.assertRaises(FrameRejected):
            right.receive(first)  # replay
        self.assertEqual(right.receive(second), b"second")
        with self.assertRaises(FrameRejected):
            right.receive(second)  # duplicate after acceptance

    def test_reorder_rejected_then_in_order_accepted(self):
        left, right = direct_channel_pair()
        first = left.send(b"first")
        second = left.send(b"second")
        with self.assertRaises(FrameRejected):
            right.receive(second)  # gap: sequence 1 before 0
        self.assertEqual(right.receive(first), b"first")
        self.assertEqual(right.receive(second), b"second")

    def test_truncation_trailing_and_bad_header_rejected(self):
        left, right = direct_channel_pair()
        frame = left.send(b"payload")
        bad_frames = [
            frame[:-1],
            frame + b"\x00",
            b"",
            b"SAT1",
            b"XXXX" + frame[4:],
            frame[:4] + b"\x02" + frame[5:],  # handshake type, not frame
        ]
        for bad in bad_frames:
            with self.assertRaises(FrameRejected):
                right.receive(bad)
        self.assertEqual(right.receive(frame), b"payload")

    def test_cross_session_and_cross_direction_injection_rejected(self):
        left, right = direct_channel_pair()
        other_left, _other_right = direct_channel_pair(label=b"other")
        foreign = other_left.send(b"foreign frame")  # same sequence 0
        with self.assertRaises(FrameRejected):
            right.receive(foreign)
        own = left.send(b"mine")
        with self.assertRaises(FrameRejected):
            left.receive(own)  # reflected into the opposite direction
        self.assertEqual(right.receive(own), b"mine")

    def test_oversize_and_closed_channel_refuse(self):
        left, right = direct_channel_pair()
        with self.assertRaises(AuthTransportError):
            left.send(b"x" * (auth_transport.MAX_PLAINTEXT_BYTES + 1))
        left.close()
        self.assertTrue(left.closed)
        with self.assertRaises(AuthTransportError):
            left.send(b"x")
        with self.assertRaises(AuthTransportError):
            left.receive(right.send(b"x"))

    def test_emulated_relay_drop_duplicate_tamper_hold(self):
        relay = EmulatedRelay()
        left, right = direct_channel_pair()
        first = left.send(b"first")
        second = left.send(b"second")
        # Hold the first frame: the second arrives first (reorder).
        relay.hold_next("a->b")
        self.assertEqual(relay.transmit("a->b", first), [])
        (delivered,) = relay.transmit("a->b", second)
        with self.assertRaises(FrameRejected):
            right.receive(delivered)
        (held,) = relay.release_held("a->b")
        self.assertEqual(right.receive(held), b"first")
        self.assertEqual(right.receive(delivered), b"second")
        # Duplicate delivery: second copy is a replay.
        third = left.send(b"third")
        relay.duplicate_next("a->b")
        deliveries = relay.transmit("a->b", third)
        self.assertEqual(right.receive(deliveries[0]), b"third")
        with self.assertRaises(FrameRejected):
            right.receive(deliveries[1])
        # Tamper and drop.
        fourth = left.send(b"fourth")
        relay.tamper_next("a->b", offset=20)
        (tampered,) = relay.transmit("a->b", fourth)
        with self.assertRaises(FrameRejected):
            right.receive(tampered)
        relay.drop_next("a->b")
        self.assertEqual(relay.transmit("a->b", fourth), [])
        self.assertEqual(right.receive(fourth), b"fourth")
        self.assertEqual(len(relay.history), 5)


class SigningSessionIntegrationTests(AuthFixture):
    """Full normal 5-of-7 session over authenticated channels."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.setup = dealer_setup(5, coefficients=NORMAL_COEFFICIENTS)

    def make_session(self, label):
        session_id = hashlib.sha256(
            f"SATD auth session {label}".encode()
        ).digest()
        selected = (1, 2, 3, 4, 5)
        signing_coordinator = SigningCoordinator(
            "normal", self.setup.public, session_id, MESSAGE_HASH,
            selected, deadline=2_000.0, clock=lambda: 1_000.0,
        )
        coordinator_side = AuthenticatedCoordinator(
            signing_coordinator, self.identities[0], self.roster
        )
        participants = {}
        for signer_id in selected:
            nonce_pair = (
                7 * 1_000_003 + signer_id * 7_919 + 11,
                7 * 2_000_003 + signer_id * 104_729 + 17,
            )
            participants[signer_id] = AuthenticatedParticipant(
                SigningParticipant(
                    "normal", self.setup.public, session_id, MESSAGE_HASH,
                    selected,
                    self.setup.signer(signer_id, nonce_pair=nonce_pair),
                ),
                self.identities[signer_id],
                self.roster,
            )
        return session_id, selected, coordinator_side, participants

    def connect(self, coordinator_side, participant, relay):
        signer_id = participant.signer_id
        to_coordinator = f"signer{signer_id}->coordinator"
        to_signer = f"coordinator->signer{signer_id}"
        (hello,) = relay.transmit(
            to_coordinator,
            participant.begin_handshake(
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(),
            ),
        )
        pending, response = coordinator_side.begin_handshake(
            hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        (response,) = relay.transmit(to_signer, response)
        (confirm,) = relay.transmit(
            to_coordinator,
            participant.accept_response(response, aux_rand=AUX_ZERO),
        )
        channel, finished = coordinator_side.finish_handshake(pending, confirm)
        (finished,) = relay.transmit(to_signer, finished)
        participant.accept_finished(finished)
        self.assertEqual(channel.peer_id, signer_id)
        self.assertEqual(participant.channel.peer_id, 0)
        return channel

    def connect_all(self, coordinator_side, participants, relay):
        return {
            signer_id: self.connect(coordinator_side, participant, relay)
            for signer_id, participant in participants.items()
        }

    def drive_commitments(self, coordinator_side, participants, channels,
                          relay):
        round2_wire = None
        for signer_id in sorted(participants):
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator",
                participants[signer_id].commitment_frame(),
            )
            reply = coordinator_side.receive_frame(channels[signer_id], frame)
            if reply is not None:
                round2_wire = reply
        self.assertIsNotNone(round2_wire)
        return round2_wire

    def broadcast(self, coordinator_side, participants, wire, relay):
        frames = {}
        for signer_id in sorted(participants):
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, wire),
            )
            frames[signer_id] = frame
        return frames

    def assert_result_verifies(self, participants, result_frames):
        for signer_id, participant in participants.items():
            wire = participant.receive_result_frame(result_frames[signer_id])
            message = coordinator.decode_message(wire)
            self.assertEqual(message["type"], "result")
            signature = bytes.fromhex(message["payload"]["signature"])
            self.assertTrue(
                bip340.schnorr_verify(
                    self.setup.public.group_pubkey, MESSAGE_HASH, signature
                )
            )

    def test_honest_session_over_authenticated_channels(self):
        _session, _selected, coordinator_side, participants = (
            self.make_session("honest")
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(
            coordinator_side.connected_signer_ids, (1, 2, 3, 4, 5)
        )
        round2_wire = self.drive_commitments(
            coordinator_side, participants, channels, relay
        )
        self.assertEqual(
            coordinator_side.coordinator.state, "collecting_partials"
        )
        round2_frames = self.broadcast(
            coordinator_side, participants, round2_wire, relay
        )
        result_wire = None
        for signer_id in sorted(participants):
            partial_frame = participants[signer_id].receive_round2_frame(
                round2_frames[signer_id]
            )
            (partial_frame,) = relay.transmit(
                f"signer{signer_id}->coordinator", partial_frame
            )
            reply = coordinator_side.receive_frame(
                channels[signer_id], partial_frame
            )
            if reply is not None:
                result_wire = reply
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.coordinator.state, "complete")
        result_frames = self.broadcast(
            coordinator_side, participants, result_wire, relay
        )
        self.assert_result_verifies(participants, result_frames)

    def test_attacker_and_relay_cannot_inject_or_replay(self):
        session_id, _selected, coordinator_side, participants = (
            self.make_session("attacked")
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        signing_coordinator = coordinator_side.coordinator

        # Attacker with its own unpinned key claiming signer 1: the
        # handshake fails at the confirm, no channel is registered,
        # and the session is undisturbed.
        attacker = AuthEndpoint(
            generate_identity(1, secret=identity_secret("attacker")),
            self.roster,
        )
        initiator = attacker.initiate(
            0,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        pending, response = coordinator_side.begin_handshake(
            initiator.hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(response, aux_rand=AUX_ZERO)
        with self.assertRaises(HandshakeError):
            coordinator_side.finish_handshake(pending, confirm)
        self.assertEqual(
            coordinator_side.connected_signer_ids, (1, 2, 3, 4, 5)
        )
        self.assertEqual(signing_coordinator.state, "collecting_commitments")
        self.assertEqual(signing_coordinator.missing_signers, (1, 2, 3, 4, 5))

        # A frame on a channel the coordinator never established is
        # attributed to nobody.
        foreign_left, _foreign_right = direct_channel_pair()
        with self.assertRaises(AuthTransportError):
            coordinator_side.receive_frame(
                foreign_left, foreign_left.send(b"junk")
            )

        # Signer 6 authenticates honestly as 6 but is not selected:
        # a commitment claiming signer 1 over 6's channel is rejected
        # because the sender id comes from the handshake (6), and a
        # commitment claiming 6 is rejected as not selected.
        signer6 = AuthenticatedParticipant(
            SigningParticipant(
                "normal", self.setup.public, session_id, MESSAGE_HASH,
                (1, 2, 3, 4, 6),
                self.setup.signer(6, nonce_pair=(123_457, 765_431)),
            ),
            self.identities[6],
            self.roster,
        )
        channel6 = self.connect(coordinator_side, signer6, relay)
        honest_commitment = self.setup.signer(
            6, nonce_pair=(222_227, 333_337)
        ).commitment()
        forged_wire = coordinator.encode_commitment(
            session_id, "normal", self.setup.public.group_pubkey,
            MESSAGE_HASH,
            NonceCommitment(
                signer_id=1,
                hiding=honest_commitment.hiding,
                binding=honest_commitment.binding,
            ),
        )
        with self.assertRaises(coordinator.MessageRejected):
            coordinator_side.receive_frame(
                channel6, signer6.channel.send(forged_wire)
            )
        self.assertEqual(signing_coordinator.state, "collecting_commitments")
        self.assertEqual(signing_coordinator.missing_signers, (1, 2, 3, 4, 5))

        # Honest commitments, then partials from signers 2..5.
        round2_wire = self.drive_commitments(
            coordinator_side, participants, channels, relay
        )
        round2_frames = self.broadcast(
            coordinator_side, participants, round2_wire, relay
        )
        partial_frames = {
            signer_id: participants[signer_id].receive_round2_frame(
                round2_frames[signer_id]
            )
            for signer_id in sorted(participants)
        }
        for signer_id in (2, 3, 4, 5):
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator", partial_frames[signer_id]
            )
            self.assertIsNone(
                coordinator_side.receive_frame(channels[signer_id], frame)
            )
        self.assertEqual(signing_coordinator.missing_signers, (1,))

        # Relay replays signer 2's partial frame: sequence rejection,
        # session undisturbed.
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[2], partial_frames[2])
        self.assertEqual(signing_coordinator.state, "collecting_partials")
        self.assertEqual(signing_coordinator.missing_signers, (1,))

        # Relay tampers signer 1's partial frame: MAC rejection
        # before the coordinator sees anything; the honest frame
        # then completes the session.
        relay.tamper_next("signer1->coordinator", offset=25)
        (tampered,) = relay.transmit(
            "signer1->coordinator", partial_frames[1]
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], tampered)
        self.assertEqual(signing_coordinator.state, "collecting_partials")
        self.assertEqual(signing_coordinator.missing_signers, (1,))
        (honest_frame,) = relay.transmit(
            "signer1->coordinator", partial_frames[1]
        )
        result_wire = coordinator_side.receive_frame(
            channels[1], honest_frame
        )
        self.assertIsNotNone(result_wire)
        self.assertEqual(signing_coordinator.state, "complete")
        result_frames = self.broadcast(
            coordinator_side, participants, result_wire, relay
        )
        self.assert_result_verifies(participants, result_frames)


if __name__ == "__main__":
    unittest.main()

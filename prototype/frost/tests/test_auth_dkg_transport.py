"""Tests for the DKG session layer over authenticated channels (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (separate DKG per tier,
signer ids bound to transport identities). ``test_dkg_transport.py``
drives the DKG over wire bytes with a caller-asserted authenticated
sender id, and ``test_auth_transport.py`` proves the authenticated
transport on a signing session; this suite wires the two together:
a full normal 5-of-7 DKG whose every message travels over
mutually authenticated channels through the emulated adversarial
relay (in-memory emulation, not a network), deriving the same
shares/public parameters as the in-process DKG and signing
BIP340-verifiably. Sender identity for every DKG message comes from
the handshake-derived channel peer id -- round 1 broadcasts and
share submissions on the participant-to-coordinator channel, share
bytes sender-to-recipient on peer channels, the transcript on the
coordinator channel, complaint/reveal and verdict-digest
broadcasts sender-to-every-peer with a coordinator copy, and a
participant's own share by local loopback -- never from a
caller-supplied or wire-claimed field. Finalization requires
all-participant verdict-digest agreement over the adjudication
transcript each endpoint judged.
Deterministic identity/coefficient/transport/ephemeral material is
a test fixture only.
"""

import hashlib
import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import dkg_transport  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedDkgCoordinator,
    AuthenticatedDkgParticipant,
    EmulatedRelay,
    FrameRejected,
    HandshakeError,
    Roster,
    generate_identity,
)
from dkg import DkgResult, run_dkg  # noqa: E402
from dkg_transport import (  # noqa: E402
    DkgCoordinator,
    DkgParticipantEndpoint,
    MessageRejected,
    SessionAborted,
    encode_complaint,
    encode_verdict_digest,
    transport_pubkey_from_secret,
)
from frost import threshold_sign  # noqa: E402

PARTICIPANT_IDS = tuple(range(1, 8))
NON_PARTICIPANT_ID = 8  # roster identity outside the DKG participant set
AUX_ZERO = b"\x00" * 32
MESSAGE_HASH = hashlib.sha256(b"SATD auth DKG transport test message").digest()


def small_coefficients(threshold, offset):
    """Per-participant small coefficient lists (fixtures, as in test_dkg)."""
    return tuple(
        tuple(
            offset + participant_id * 101 + j * 10_007 + participant_id * j * 131
            for j in range(threshold)
        )
        for participant_id in PARTICIPANT_IDS
    )


NORMAL_COEFFICIENTS = small_coefficients(5, 1_000_000)

# Small injected transport/ephemeral secrets keep the affine point
# arithmetic fast; production secrets are full-size random scalars.
TRANSPORT_SECRETS = {
    participant_id: 0x5EED_00 + participant_id * 7_919
    for participant_id in PARTICIPANT_IDS
}
TRANSPORT_PUBKEYS = {
    participant_id: transport_pubkey_from_secret(secret)
    for participant_id, secret in TRANSPORT_SECRETS.items()
}


def identity_secret(label):
    return hashlib.sha256(
        f"SATD auth DKG test identity {label}".encode()
    ).digest()


def ephemeral_secrets(sender_id):
    return {
        recipient_id: 0xE0_0000 + sender_id * 10_729 + recipient_id * 7_919
        for recipient_id in PARTICIPANT_IDS
    }


def nonce_pairs(seed, signer_ids):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


class AuthDkgFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Coordinator 0, DKG participants 1..7, and one authenticated
        # roster identity (8) that is not a DKG participant.
        cls.identities = {
            participant_id: generate_identity(
                participant_id, secret=identity_secret(participant_id)
            )
            for participant_id in range(9)
        }
        cls.roster = Roster.from_identities(cls.identities.values())
        cls.in_process = run_dkg(
            5, 7, coefficients_by_participant=NORMAL_COEFFICIENTS
        )

    def setUp(self):
        self._counter = 0

    def ephemeral_secret(self):
        self._counter += 1
        return 10_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD auth DKG test context {self._counter}".encode()
        ).digest()

    def make_session(self, label):
        session_id = hashlib.sha256(
            f"SATD auth DKG session {label}".encode()
        ).digest()
        coordinator_side = AuthenticatedDkgCoordinator(
            DkgCoordinator(
                "normal", session_id, TRANSPORT_PUBKEYS,
                deadline=2_000.0, clock=lambda: 1_000.0,
            ),
            self.identities[0],
            self.roster,
        )
        participants = {
            participant_id: AuthenticatedDkgParticipant(
                DkgParticipantEndpoint(
                    participant_id, "normal", session_id,
                    TRANSPORT_PUBKEYS, TRANSPORT_SECRETS[participant_id],
                    coefficients=NORMAL_COEFFICIENTS[participant_id - 1],
                ),
                self.identities[participant_id],
                self.roster,
            )
            for participant_id in PARTICIPANT_IDS
        }
        return session_id, coordinator_side, participants

    # -- handshake drivers over the relay -----------------------------------

    def connect_to_coordinator(self, coordinator_side, participant, relay):
        participant_id = participant.participant_id
        to_coordinator = f"participant{participant_id}->coordinator"
        to_participant = f"coordinator->participant{participant_id}"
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
        (response,) = relay.transmit(to_participant, response)
        (confirm,) = relay.transmit(
            to_coordinator,
            participant.accept_response(response, aux_rand=AUX_ZERO),
        )
        channel, finished = coordinator_side.finish_handshake(
            pending, confirm
        )
        (finished,) = relay.transmit(to_participant, finished)
        participant.accept_finished(finished)
        self.assertEqual(channel.peer_id, participant_id)
        self.assertEqual(participant.channel.peer_id, 0)
        return channel

    def connect_peers(self, initiator, responder, relay):
        initiator_id = initiator.participant_id
        responder_id = responder.participant_id
        to_responder = f"participant{initiator_id}->participant{responder_id}"
        to_initiator = f"participant{responder_id}->participant{initiator_id}"
        (hello,) = relay.transmit(
            to_responder,
            initiator.begin_peer_handshake(
                responder_id,
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(),
            ),
        )
        pending, response = responder.begin_peer_response(
            hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        (response,) = relay.transmit(to_initiator, response)
        (confirm,) = relay.transmit(
            to_responder,
            initiator.accept_peer_response(
                responder_id, response, aux_rand=AUX_ZERO
            ),
        )
        channel, finished = responder.finish_peer_handshake(pending, confirm)
        (finished,) = relay.transmit(to_initiator, finished)
        initiator.accept_peer_finished(responder_id, finished)
        self.assertEqual(channel.peer_id, initiator_id)
        self.assertEqual(
            initiator.peer_channel_for(responder_id).peer_id, responder_id
        )
        return channel

    def connect_all(self, coordinator_side, participants, relay):
        channels = {
            participant_id: self.connect_to_coordinator(
                coordinator_side, participants[participant_id], relay
            )
            for participant_id in PARTICIPANT_IDS
        }
        for initiator_id, responder_id in itertools.combinations(
            PARTICIPANT_IDS, 2
        ):
            self.connect_peers(
                participants[initiator_id],
                participants[responder_id],
                relay,
            )
        return channels

    # -- session drivers ------------------------------------------------------

    def drive_round1(self, coordinator_side, participants, channels, relay):
        transcript_wire = None
        for participant_id in PARTICIPANT_IDS:
            (frame,) = relay.transmit(
                f"participant{participant_id}->coordinator",
                participants[participant_id].round1_frame(),
            )
            reply = coordinator_side.receive_frame(
                channels[participant_id], frame
            )
            if participant_id == PARTICIPANT_IDS[-1]:
                transcript_wire = reply
            else:
                self.assertIsNone(reply)
        self.assertIsNotNone(transcript_wire)
        return transcript_wire

    def broadcast_transcript(
        self, coordinator_side, participants, transcript_wire, relay
    ):
        for participant_id in PARTICIPANT_IDS:
            (frame,) = relay.transmit(
                f"coordinator->participant{participant_id}",
                coordinator_side.frame_for(participant_id, transcript_wire),
            )
            self.assertTrue(
                participants[participant_id].receive_transcript_frame(frame)
            )

    def submit_shares(self, coordinator_side, participant, channel, relay):
        """Submit one sender's shares to the coordinator; return frames."""
        sender_id = participant.participant_id
        frames = participant.share_submission_frames(
            ephemeral_secrets(sender_id)
        )
        for recipient_id in PARTICIPANT_IDS:
            (frame,) = relay.transmit(
                f"participant{sender_id}->coordinator", frames[recipient_id]
            )
            delivery = coordinator_side.receive_frame(channel, frame)
            self.assertEqual(delivery.recipient_id, recipient_id)
        return frames

    def deliver_shares(self, participants, sender_id, relay):
        sender = participants[sender_id]
        for recipient_id in PARTICIPANT_IDS:
            if recipient_id == sender_id:
                self.assertTrue(sender.accept_own_share())
                continue
            (frame,) = relay.transmit(
                f"participant{sender_id}->participant{recipient_id}",
                sender.share_delivery_frame(recipient_id),
            )
            recipient = participants[recipient_id]
            self.assertTrue(
                recipient.receive_share_frame(
                    recipient.peer_channel_for(sender_id), frame
                )
            )

    def exchange_verdict_digests(
        self, coordinator_side, participants, channels, relay
    ):
        """Every verdict digest to every peer + coordinator copy."""
        for sender_id in PARTICIPANT_IDS:
            frames = participants[sender_id].verdict_digest_frames()
            self.assertEqual(
                sorted(frames),
                [0] + [p for p in PARTICIPANT_IDS if p != sender_id],
            )
            (frame,) = relay.transmit(
                f"participant{sender_id}->coordinator", frames[0]
            )
            self.assertTrue(
                coordinator_side.receive_frame(channels[sender_id], frame)
            )
            for peer_id in PARTICIPANT_IDS:
                if peer_id == sender_id:
                    continue
                (frame,) = relay.transmit(
                    f"participant{sender_id}->participant{peer_id}",
                    frames[peer_id],
                )
                self.assertTrue(
                    participants[peer_id].receive_broadcast_frame(
                        participants[peer_id].peer_channel_for(sender_id),
                        frame,
                    )
                )
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.missing_verdict_digests, ())
        self.assertEqual(len(set(coordinator.verdict_digests.values())), 1)

    def assert_finalized_matches_in_process(
        self, participants, coordinator_side, channels, relay
    ):
        self.exchange_verdict_digests(
            coordinator_side, participants, channels, relay
        )
        finalized = {
            participant_id: participants[participant_id].participant.finalize()
            for participant_id in PARTICIPANT_IDS
        }
        public = finalized[1][1]
        for participant_id in PARTICIPANT_IDS:
            share, derived = finalized[participant_id]
            self.assertEqual(derived, public)
            self.assertEqual(derived, self.in_process.public)
            self.assertEqual(share, self.in_process.share(participant_id))
        return finalized


class HappyPathTests(AuthDkgFixture):
    def test_normal_5_of_7_over_authenticated_channels(self):
        _session, coordinator_side, participants = self.make_session("honest")
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(
            coordinator_side.connected_participant_ids, PARTICIPANT_IDS
        )
        for participant_id in PARTICIPANT_IDS:
            self.assertEqual(
                participants[participant_id].connected_peer_ids,
                tuple(p for p in PARTICIPANT_IDS if p != participant_id),
            )

        transcript_wire = self.drive_round1(
            coordinator_side, participants, channels, relay
        )
        self.assertEqual(
            coordinator_side.coordinator.state, "collecting_round2"
        )
        self.broadcast_transcript(
            coordinator_side, participants, transcript_wire, relay
        )

        for sender_id in PARTICIPANT_IDS:
            self.submit_shares(
                coordinator_side,
                participants[sender_id],
                channels[sender_id],
                relay,
            )
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.state, "complete")
        self.assertEqual(coordinator.missing_participants, ())
        self.assertEqual(len(coordinator.share_hashes), 49)

        for sender_id in PARTICIPANT_IDS:
            self.deliver_shares(participants, sender_id, relay)

        finalized = self.assert_finalized_matches_in_process(
            participants, coordinator_side, channels, relay
        )
        # The resulting shares sign through the FROST path and the
        # aggregate is an ordinary BIP340 signature.
        setup = DkgResult(
            public=finalized[1][1],
            shares=tuple(
                finalized[participant_id][0]
                for participant_id in PARTICIPANT_IDS
            ),
        )
        signature = threshold_sign(
            setup, (1, 2, 3, 4, 5), MESSAGE_HASH,
            nonce_pairs=nonce_pairs(71, (1, 2, 3, 4, 5)),
        )
        self.assertTrue(
            bip340.schnorr_verify(
                finalized[1][1].group_pubkey, MESSAGE_HASH, signature
            )
        )


class AttackedSessionTests(AuthDkgFixture):
    def attempt_coordinator_handshake(self, coordinator_side, identity):
        """Drive an initiator identity against the DKG coordinator."""
        attacker = AuthEndpoint(identity, self.roster)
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
        return coordinator_side.finish_handshake(pending, confirm)

    def test_attackers_and_relay_cannot_disturb_the_dkg(self):
        _session, coordinator_side, participants = self.make_session("attacked")
        relay = EmulatedRelay()
        coordinator = coordinator_side.coordinator

        # Impersonator with its own unpinned key claiming participant
        # 1: the handshake fails at the confirm, nothing registers.
        with self.assertRaises(HandshakeError):
            self.attempt_coordinator_handshake(
                coordinator_side,
                generate_identity(1, secret=identity_secret("attacker")),
            )
        # Participant 6's genuine roster key claimed as participant 1:
        # a valid key, but not the key pinned for id 1.
        with self.assertRaises(HandshakeError):
            self.attempt_coordinator_handshake(
                coordinator_side,
                generate_identity(1, secret=identity_secret(6)),
            )
        self.assertEqual(coordinator_side.connected_participant_ids, ())
        self.assertEqual(coordinator.state, "collecting_round1")
        self.assertEqual(coordinator.missing_participants, PARTICIPANT_IDS)

        # Authenticated non-participant (roster id 8): authentication
        # succeeds, but the DKG adapters refuse it a channel -- to
        # the coordinator and to a participant -- so it cannot inject
        # DKG messages.
        with self.assertRaises(AuthTransportError):
            self.attempt_coordinator_handshake(
                coordinator_side, self.identities[NON_PARTICIPANT_ID]
            )
        self.assertEqual(coordinator_side.connected_participant_ids, ())
        outsider = AuthEndpoint(
            self.identities[NON_PARTICIPANT_ID], self.roster
        )
        initiator = outsider.initiate(
            1,
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        pending, response = participants[1].begin_peer_response(
            initiator.hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(response, aux_rand=AUX_ZERO)
        with self.assertRaises(AuthTransportError):
            participants[1].finish_peer_handshake(pending, confirm)
        self.assertEqual(participants[1].connected_peer_ids, ())
        # Local policy refuses peer channels to non-participants, the
        # coordinator, and itself before any handshake starts.
        for bad_peer in (NON_PARTICIPANT_ID, 0, 1):
            with self.assertRaises(AuthTransportError):
                participants[1].begin_peer_handshake(bad_peer)

        # Forged coordinator (unpinned key claiming id 0): participant
        # 1 refuses its response, no round 1 frame can be produced,
        # and the cleared attempt lets the honest handshake proceed.
        participant1 = participants[1]
        hello = participant1.begin_handshake(
            context_id=self.context_id(),
            ephemeral_secret=self.ephemeral_secret(),
        )
        fake_coordinator = AuthEndpoint(
            generate_identity(0, secret=identity_secret("fake coordinator")),
            self.roster,
        )
        fake_pending = fake_coordinator.respond(
            hello,
            ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        with self.assertRaises(HandshakeError):
            participant1.accept_response(
                fake_pending.response, aux_rand=AUX_ZERO
            )
        with self.assertRaises(AuthTransportError):
            participant1.round1_frame()

        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(
            coordinator_side.connected_participant_ids, PARTICIPANT_IDS
        )

        # Authenticated participant 6 sends participant 1's round 1
        # wire message over its own channel: the sender id comes from
        # the handshake (6), not the claimed sender_id (1), so the
        # coordinator rejects it with the session undisturbed.
        claimed = participants[6].channel.send(
            participants[1].participant.round1_wire()
        )
        (claimed,) = relay.transmit("participant6->coordinator", claimed)
        with self.assertRaises(MessageRejected):
            coordinator_side.receive_frame(channels[6], claimed)
        self.assertEqual(coordinator.state, "collecting_round1")
        self.assertEqual(coordinator.missing_participants, PARTICIPANT_IDS)

        # Round 1 through relay duplication, tamper, and drop.
        frame1 = participants[1].round1_frame()
        relay.duplicate_next("participant1->coordinator")
        deliveries = relay.transmit("participant1->coordinator", frame1)
        self.assertIsNone(
            coordinator_side.receive_frame(channels[1], deliveries[0])
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], deliveries[1])
        self.assertEqual(
            coordinator.missing_participants, (2, 3, 4, 5, 6, 7)
        )

        frame2 = participants[2].round1_frame()
        relay.tamper_next("participant2->coordinator", offset=25)
        (tampered,) = relay.transmit("participant2->coordinator", frame2)
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[2], tampered)
        self.assertEqual(
            coordinator.missing_participants, (2, 3, 4, 5, 6, 7)
        )
        (frame2,) = relay.transmit("participant2->coordinator", frame2)
        self.assertIsNone(coordinator_side.receive_frame(channels[2], frame2))

        frame3 = participants[3].round1_frame()
        relay.drop_next("participant3->coordinator")
        self.assertEqual(
            relay.transmit("participant3->coordinator", frame3), []
        )
        for participant_id in (4, 5, 6, 7):
            (frame,) = relay.transmit(
                f"participant{participant_id}->coordinator",
                participants[participant_id].round1_frame(),
            )
            self.assertIsNone(
                coordinator_side.receive_frame(
                    channels[participant_id], frame
                )
            )
        self.assertEqual(coordinator.missing_participants, (3,))
        self.assertEqual(coordinator.state, "collecting_round1")
        (frame3,) = relay.transmit("participant3->coordinator", frame3)
        transcript_wire = coordinator_side.receive_frame(channels[3], frame3)
        self.assertIsNotNone(transcript_wire)
        self.assertEqual(coordinator.state, "collecting_round2")

        # Transcript through relay tamper and hold.
        transcript_frame1 = coordinator_side.frame_for(1, transcript_wire)
        relay.tamper_next("coordinator->participant1", offset=25)
        (tampered,) = relay.transmit(
            "coordinator->participant1", transcript_frame1
        )
        with self.assertRaises(FrameRejected):
            participants[1].receive_transcript_frame(tampered)
        self.assertFalse(participants[1].participant.has_accepted_transcript)
        (transcript_frame1,) = relay.transmit(
            "coordinator->participant1", transcript_frame1
        )
        self.assertTrue(
            participants[1].receive_transcript_frame(transcript_frame1)
        )

        transcript_frame2 = coordinator_side.frame_for(2, transcript_wire)
        relay.hold_next("coordinator->participant2")
        self.assertEqual(
            relay.transmit("coordinator->participant2", transcript_frame2),
            [],
        )
        for participant_id in (3, 4, 5, 6, 7):
            (frame,) = relay.transmit(
                f"coordinator->participant{participant_id}",
                coordinator_side.frame_for(participant_id, transcript_wire),
            )
            self.assertTrue(
                participants[participant_id].receive_transcript_frame(frame)
            )
        self.assertFalse(participants[2].participant.has_accepted_transcript)
        (held,) = relay.release_held("coordinator->participant2")
        self.assertTrue(participants[2].receive_transcript_frame(held))

        # Authenticated participant 6 submits participant 1's share
        # wire message to the coordinator and delivers it directly to
        # participant 2: both reject it, because the authenticated
        # sender is 6, not the claimed sender_id 1.
        share_wire_1_to_2 = (
            participants[1].participant.produce_share_wires(
                ephemeral_secrets(1)
            )[2]
        )
        claimed = participants[6].channel.send(share_wire_1_to_2)
        (claimed,) = relay.transmit("participant6->coordinator", claimed)
        with self.assertRaises(MessageRejected):
            coordinator_side.receive_frame(channels[6], claimed)
        claimed = participants[6].peer_channel_for(2).send(share_wire_1_to_2)
        (claimed,) = relay.transmit("participant6->participant2", claimed)
        with self.assertRaises(MessageRejected):
            participants[2].receive_share_frame(
                participants[2].peer_channel_for(6), claimed
            )
        self.assertIn(
            1, participants[2].participant.missing_share_senders
        )
        self.assertEqual(len(coordinator.share_hashes), 0)

        # Share submissions through relay duplication, hold/reorder,
        # and drop; honest retransmission of the exact frame bytes
        # recovers each time.
        frames1 = participants[1].share_submission_frames(
            ephemeral_secrets(1)
        )
        relay.duplicate_next("participant1->coordinator")
        deliveries = relay.transmit(
            "participant1->coordinator", frames1[1]
        )
        delivery = coordinator_side.receive_frame(channels[1], deliveries[0])
        self.assertEqual(delivery.recipient_id, 1)
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], deliveries[1])
        for recipient_id in PARTICIPANT_IDS[1:]:
            (frame,) = relay.transmit(
                "participant1->coordinator", frames1[recipient_id]
            )
            coordinator_side.receive_frame(channels[1], frame)

        frames2 = participants[2].share_submission_frames(
            ephemeral_secrets(2)
        )
        relay.hold_next("participant2->coordinator")
        self.assertEqual(
            relay.transmit("participant2->coordinator", frames2[1]), []
        )
        (frame,) = relay.transmit(
            "participant2->coordinator", frames2[2]
        )
        with self.assertRaises(FrameRejected):
            # Sequence gap: frame for recipient 2 before recipient 1.
            coordinator_side.receive_frame(channels[2], frame)
        self.assertIn((2, 1), coordinator.missing_share_pairs)
        self.assertIn((2, 2), coordinator.missing_share_pairs)
        (held,) = relay.release_held("participant2->coordinator")
        coordinator_side.receive_frame(channels[2], held)
        (frame,) = relay.transmit(
            "participant2->coordinator", frames2[2]
        )
        coordinator_side.receive_frame(channels[2], frame)
        for recipient_id in PARTICIPANT_IDS[2:]:
            (frame,) = relay.transmit(
                "participant2->coordinator", frames2[recipient_id]
            )
            coordinator_side.receive_frame(channels[2], frame)

        frames3 = participants[3].share_submission_frames(
            ephemeral_secrets(3)
        )
        relay.drop_next("participant3->coordinator")
        self.assertEqual(
            relay.transmit("participant3->coordinator", frames3[1]), []
        )
        self.assertIn((3, 1), coordinator.missing_share_pairs)
        for recipient_id in PARTICIPANT_IDS:
            (frame,) = relay.transmit(
                "participant3->coordinator", frames3[recipient_id]
            )
            coordinator_side.receive_frame(channels[3], frame)

        last_frames = None
        for sender_id in (4, 5, 6, 7):
            last_frames = self.submit_shares(
                coordinator_side,
                participants[sender_id],
                channels[sender_id],
                relay,
            )
        self.assertEqual(coordinator.state, "complete")
        self.assertEqual(len(coordinator.share_hashes), 49)
        # Replay after completion fails at the frame layer and does
        # not disturb the completed session.
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[7], last_frames[7])
        self.assertEqual(coordinator.state, "complete")

        # Share delivery through relay tamper and duplication.
        delivery_frame = participants[1].share_delivery_frame(2)
        relay.tamper_next("participant1->participant2", offset=25)
        (tampered,) = relay.transmit(
            "participant1->participant2", delivery_frame
        )
        with self.assertRaises(FrameRejected):
            participants[2].receive_share_frame(
                participants[2].peer_channel_for(1), tampered
            )
        self.assertIn(
            1, participants[2].participant.missing_share_senders
        )
        (delivery_frame,) = relay.transmit(
            "participant1->participant2", delivery_frame
        )
        self.assertTrue(
            participants[2].receive_share_frame(
                participants[2].peer_channel_for(1), delivery_frame
            )
        )

        delivery_frame = participants[4].share_delivery_frame(5)
        relay.duplicate_next("participant4->participant5")
        deliveries = relay.transmit(
            "participant4->participant5", delivery_frame
        )
        self.assertTrue(
            participants[5].receive_share_frame(
                participants[5].peer_channel_for(4), deliveries[0]
            )
        )
        with self.assertRaises(FrameRejected):
            participants[5].receive_share_frame(
                participants[5].peer_channel_for(4), deliveries[1]
            )
        # The same share wire message in a fresh frame is an exact
        # duplicate at the DKG layer: idempotent, returns False.
        (frame,) = relay.transmit(
            "participant4->participant5",
            participants[4].share_delivery_frame(5),
        )
        self.assertFalse(
            participants[5].receive_share_frame(
                participants[5].peer_channel_for(4), frame
            )
        )

        # Every remaining share arrives honestly; note participant 6
        # already spent sequence numbers on the claimed-share frames,
        # which the channels account for transparently.
        for sender_id in PARTICIPANT_IDS:
            sender = participants[sender_id]
            for recipient_id in PARTICIPANT_IDS:
                if (sender_id, recipient_id) in ((1, 2), (4, 5)):
                    continue
                if recipient_id == sender_id:
                    self.assertTrue(sender.accept_own_share())
                    continue
                (frame,) = relay.transmit(
                    f"participant{sender_id}->participant{recipient_id}",
                    sender.share_delivery_frame(recipient_id),
                )
                recipient = participants[recipient_id]
                self.assertTrue(
                    recipient.receive_share_frame(
                        recipient.peer_channel_for(sender_id), frame
                    )
                )

        self.assert_finalized_matches_in_process(
            participants, coordinator_side, channels, relay
        )


class EquivocationAndValidationTests(AuthDkgFixture):
    def test_equivocating_round1_aborts_naming_participant(self):
        session_id, coordinator_side, participants = self.make_session(
            "equivocation"
        )
        relay = EmulatedRelay()
        channel = self.connect_to_coordinator(
            coordinator_side, participants[1], relay
        )
        (frame,) = relay.transmit(
            "participant1->coordinator", participants[1].round1_frame()
        )
        self.assertIsNone(coordinator_side.receive_frame(channel, frame))

        # A second, different round 1 commitment from the same
        # authenticated participant (fresh proof nonce, same
        # coefficients) is equivocation: identifiable abort naming
        # participant 1, exactly as in dkg_transport.py.
        conflicting_endpoint = DkgParticipantEndpoint(
            1, "normal", session_id, TRANSPORT_PUBKEYS,
            TRANSPORT_SECRETS[1], coefficients=NORMAL_COEFFICIENTS[0],
        )
        conflicting = participants[1].channel.send(
            conflicting_endpoint.round1_wire()
        )
        (conflicting,) = relay.transmit(
            "participant1->coordinator", conflicting
        )
        with self.assertRaises(SessionAborted) as caught:
            coordinator_side.receive_frame(channel, conflicting)
        self.assertEqual(caught.exception.participant_id, 1)
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.state, "aborted")
        self.assertEqual(coordinator.culprit_participant_id, 1)

    def test_adapter_constructor_validation_fails_closed(self):
        _session_id, coordinator_side, participants = self.make_session(
            "validation"
        )
        with self.assertRaises(AuthTransportError):
            AuthenticatedDkgCoordinator(
                coordinator_side.coordinator, self.identities[1], self.roster
            )
        with self.assertRaises(AuthTransportError):
            AuthenticatedDkgCoordinator(
                participants[1].participant, self.identities[0], self.roster
            )
        with self.assertRaises(AuthTransportError):
            AuthenticatedDkgParticipant(
                participants[1].participant, self.identities[2], self.roster
            )
        with self.assertRaises(AuthTransportError):
            AuthenticatedDkgParticipant(
                coordinator_side.coordinator, self.identities[1], self.roster
            )
        # A frame on a channel the adapters never established is
        # attributed to nobody.
        relay = EmulatedRelay()
        channel = self.connect_to_coordinator(
            coordinator_side, participants[1], relay
        )
        with self.assertRaises(AuthTransportError):
            coordinator_side.receive_frame(
                participants[1].channel, b"junk"
            )
        with self.assertRaises(AuthTransportError):
            participants[1].receive_share_frame(channel, b"junk")
        self.assertEqual(
            coordinator_side.coordinator.missing_participants,
            PARTICIPANT_IDS,
        )
        self.assertEqual(dkg_transport.STATE_COLLECTING_ROUND1,
                         coordinator_side.coordinator.state)


class ComplaintBroadcastTests(AuthDkgFixture):
    def test_false_complaint_broadcast_adjudicated_over_channels(self):
        _session, coordinator_side, participants = self.make_session(
            "complaint"
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        transcript_wire = self.drive_round1(
            coordinator_side, participants, channels, relay
        )
        self.broadcast_transcript(
            coordinator_side, participants, transcript_wire, relay
        )
        for sender_id in PARTICIPANT_IDS:
            self.submit_shares(
                coordinator_side,
                participants[sender_id],
                channels[sender_id],
                relay,
            )
            self.deliver_shares(participants, sender_id, relay)
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.state, "complete")
        # Participant 3 cannot frame a complaint claiming to be
        # participant 6: the receiving endpoint attributes the
        # broadcast to participant 3's handshake identity and
        # rejects the mismatch with its session undisturbed.
        forged = encode_complaint(
            participants[3].participant.session_id,
            "normal",
            participants[3].participant.participant_set_digest,
            participants[3].participant.commitments_digest,
            2,
            6,
        )
        frame = participants[3].peer_channel_for(4).send(forged)
        (frame,) = relay.transmit("participant3->participant4", frame)
        with self.assertRaises(MessageRejected):
            participants[4].receive_broadcast_frame(
                participants[4].peer_channel_for(3), frame
            )
        self.assertEqual(participants[4].participant.pending_complaints, ())
        # Participant 6 falsely complains about dealer 2; the
        # broadcast travels on its own peer channels with a
        # coordinator copy, and every endpoint adjudicates it.
        frames = participants[6].complaint_frames(2)
        self.assertEqual(sorted(frames), [0, 1, 2, 3, 4, 5, 7])
        (frame,) = relay.transmit("participant6->coordinator", frames[0])
        self.assertTrue(
            coordinator_side.receive_frame(channels[6], frame)
        )
        for peer_id in PARTICIPANT_IDS:
            if peer_id == 6:
                continue
            (frame,) = relay.transmit(
                f"participant6->participant{peer_id}", frames[peer_id]
            )
            self.assertTrue(
                participants[peer_id].receive_broadcast_frame(
                    participants[peer_id].peer_channel_for(6), frame
                )
            )
        self.assertEqual(coordinator.pending_complaints, ((2, 6),))
        # Dealer 2's reveal exposes the false complaint everywhere;
        # the complainant finalizes on the revealed share and every
        # participant derives the in-process result.
        frames = participants[2].reveal_frames(6)
        (frame,) = relay.transmit("participant2->coordinator", frames[0])
        self.assertTrue(
            coordinator_side.receive_frame(channels[2], frame)
        )
        for peer_id in PARTICIPANT_IDS:
            if peer_id == 2:
                continue
            (frame,) = relay.transmit(
                f"participant2->participant{peer_id}", frames[peer_id]
            )
            self.assertTrue(
                participants[peer_id].receive_broadcast_frame(
                    participants[peer_id].peer_channel_for(2), frame
                )
            )
        self.assertEqual(coordinator.false_complaints, ((2, 6),))
        for participant_id in PARTICIPANT_IDS:
            endpoint = participants[participant_id].participant
            self.assertEqual(endpoint.pending_complaints, ())
            self.assertEqual(endpoint.false_complaints, ((2, 6),))
        self.assert_finalized_matches_in_process(
            participants, coordinator_side, channels, relay
        )



class VerdictDigestBroadcastTests(AuthDkgFixture):
    def test_forged_digest_rejected_and_selective_delivery_blocks(self):
        _session, coordinator_side, participants = self.make_session(
            "verdict-digest"
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        transcript_wire = self.drive_round1(
            coordinator_side, participants, channels, relay
        )
        self.broadcast_transcript(
            coordinator_side, participants, transcript_wire, relay
        )
        for sender_id in PARTICIPANT_IDS:
            self.submit_shares(
                coordinator_side,
                participants[sender_id],
                channels[sender_id],
                relay,
            )
            self.deliver_shares(participants, sender_id, relay)
        coordinator = coordinator_side.coordinator
        self.assertEqual(coordinator.state, "complete")
        # Participant 3 cannot frame a verdict digest claiming to
        # be participant 6: attribution is the handshake identity,
        # and the receiving endpoint is undisturbed.
        forged = encode_verdict_digest(
            participants[3].participant.session_id,
            "normal",
            participants[3].participant.participant_set_digest,
            participants[3].participant.commitments_digest,
            hashlib.sha256(b"forged verdict").digest(),
            6,
        )
        frame = participants[3].peer_channel_for(4).send(forged)
        (frame,) = relay.transmit("participant3->participant4", frame)
        with self.assertRaises(MessageRejected):
            participants[4].receive_broadcast_frame(
                participants[4].peer_channel_for(3), frame
            )
        self.assertEqual(
            participants[4].participant.received_verdict_digests, {}
        )
        # Participant 6 falsely complains about dealer 2, but the
        # complaint and reveal broadcasts are selectively withheld
        # from observer 3: framed only to the selected peers, so
        # no sequence gap opens on the observer's channels (a
        # dropped frame would block that channel until exact
        # retransmission -- channel discipline, not adjudication).
        complaint_wire = participants[6].participant.complaint_wire(2)
        (frame,) = relay.transmit(
            "participant6->coordinator",
            participants[6].channel.send(complaint_wire),
        )
        self.assertTrue(
            coordinator_side.receive_frame(channels[6], frame)
        )
        for peer_id in PARTICIPANT_IDS:
            if peer_id in (3, 6):
                continue
            (frame,) = relay.transmit(
                f"participant6->participant{peer_id}",
                participants[6].peer_channel_for(peer_id).send(
                    complaint_wire
                ),
            )
            self.assertTrue(
                participants[peer_id].receive_broadcast_frame(
                    participants[peer_id].peer_channel_for(6), frame
                )
            )
        reveal_wire = participants[2].participant.reveal_wire(6)
        (frame,) = relay.transmit(
            "participant2->coordinator",
            participants[2].channel.send(reveal_wire),
        )
        self.assertTrue(
            coordinator_side.receive_frame(channels[2], frame)
        )
        for peer_id in PARTICIPANT_IDS:
            if peer_id in (2, 3):
                continue
            (frame,) = relay.transmit(
                f"participant2->participant{peer_id}",
                participants[2].peer_channel_for(peer_id).send(
                    reveal_wire
                ),
            )
            self.assertTrue(
                participants[peer_id].receive_broadcast_frame(
                    participants[peer_id].peer_channel_for(2), frame
                )
            )
        self.assertEqual(
            participants[3].participant.false_complaints, ()
        )
        # Verdict digests are exchanged honestly all-to-all; the
        # observer's digest differs because it judged a different
        # transcript, and nobody finalizes over the split.
        for sender_id in PARTICIPANT_IDS:
            frames = participants[sender_id].verdict_digest_frames()
            (frame,) = relay.transmit(
                f"participant{sender_id}->coordinator", frames[0]
            )
            self.assertTrue(
                coordinator_side.receive_frame(channels[sender_id], frame)
            )
            for peer_id in PARTICIPANT_IDS:
                if peer_id == sender_id:
                    continue
                (frame,) = relay.transmit(
                    f"participant{sender_id}->participant{peer_id}",
                    frames[peer_id],
                )
                self.assertTrue(
                    participants[peer_id].receive_broadcast_frame(
                        participants[peer_id].peer_channel_for(sender_id),
                        frame,
                    )
                )
        self.assertEqual(coordinator.missing_verdict_digests, ())
        self.assertEqual(len(set(coordinator.verdict_digests.values())), 2)
        for participant_id in (3, 6):
            endpoint = participants[participant_id].participant
            with self.assertRaises(SessionAborted) as caught:
                endpoint.finalize()
            self.assertIsNone(caught.exception.participant_id)
            self.assertTrue(endpoint.is_aborted)
            self.assertIn("disagrees", endpoint.failure_reason)

if __name__ == "__main__":
    unittest.main()

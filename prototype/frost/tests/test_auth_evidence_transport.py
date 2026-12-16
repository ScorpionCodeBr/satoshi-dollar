"""Tests for attestation v2 evidence signing over authenticated channels.

Spec mapping: DLC_ORACLE_SPEC.md sections 5.1/5.3 (tier keys pinned
by ``oracle_set_id``; canonical v2 price evidence) and the session
coordinator / authenticated transport of section 5.1.
``test_attestation_v2.py`` proves the in-process collected-setup
signer and the verifier; ``test_auth_transport.py`` proves the
transport on a generic signing session. This suite wires the
evidence signer itself over the channels: every selected signer
holds only its own share, independently prepares the exact unsigned
attestation, and sends its commitment and partial only on its own
handshake-authenticated channel, so sender identity comes from the
handshake (``channel.peer_id``), never from a wire-claimed signer id
and never from the coordinator vouching for a partial. The result
must be byte-identical to the in-process signer for the same fields
and nonce pairs and must verify through the unchanged
``verify_attestation_v2`` path. The relay is emulated in-memory
(emulation, not a network); deterministic identity/coefficient/
nonce/ephemeral material is a test fixture only.
"""

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import attestation_v2  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
from attestation_v2 import (  # noqa: E402
    AttestationV2Error,
    assemble_attestation_v2,
    prepare_attestation_v2,
    sign_attestation_v2,
    verify_attestation_v2,
)
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedEvidenceCoordinator,
    AuthenticatedEvidenceParticipant,
    EmulatedRelay,
    FrameRejected,
    HandshakeError,
    Roster,
    generate_identity,
)
from frost import NonceCommitment, PartialSignature  # noqa: E402

AUX_ZERO = b"\x00" * 32
MATURITY = 1_796_000_000
HOUR = 3600
END = MATURITY - HOUR
NOW = END + 60
VAULT_ID = "cd" * 32
PRICE = 9_000_000  # $90,000.00 in cents
P0 = 12_000_000
SOURCES = ["binance", "coinbase", "kraken", "bitstamp"]
SELECTED = (1, 2, 3, 4, 5)


def identity_secret(label):
    return hashlib.sha256(
        f"SATD auth evidence test identity {label}".encode()
    ).digest()


def nonce_pairs(seed, signer_ids):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


class EvidenceFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Coordinator 0, oracle signers 1..7, and one authenticated
        # roster identity (8) outside the oracle set.
        cls.identities = {
            participant_id: generate_identity(
                participant_id, secret=identity_secret(participant_id)
            )
            for participant_id in range(9)
        }
        cls.roster = Roster.from_identities(cls.identities.values())
        # Small deterministic coefficients, as in test_attestation_v2;
        # only the normal tier signs here, the other tier keys exist
        # so oracle_set_id pins a real three-tier set.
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
            tier: setup.group_pubkey for tier, setup in cls.setups.items()
        }

    def setUp(self):
        self._counter = 0

    def ephemeral_secret(self):
        self._counter += 1
        return 10_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD auth evidence test context {self._counter}".encode()
        ).digest()

    def fields(self, **overrides):
        fields = dict(
            vault_id=VAULT_ID,
            attestation_type="settlement",
            price_usd_cents=PRICE,
            twap_window_seconds=3600,
            twap_start=END - 3600,
            twap_end=END,
            sources=list(reversed(SOURCES)),  # preparation sorts them
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=NOW,
            p0_cents=P0,
        )
        fields.update(overrides)
        return fields

    def make_session(self, label, seed=41, selected=SELECTED,
                     coordinator_fields=None, participant_fields=None):
        session_id = hashlib.sha256(
            f"SATD auth evidence session {label}".encode()
        ).digest()
        pairs = nonce_pairs(seed, selected)
        coordinator_side = AuthenticatedEvidenceCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=selected,
            session_id=session_id,
            deadline=2_000.0,
            clock=lambda: 1_000.0,
            identity=self.identities[0],
            roster=self.roster,
            **self.fields(**(coordinator_fields or {})),
        )
        participants = {
            signer_id: AuthenticatedEvidenceParticipant(
                tier="normal",
                public=self.setups["normal"].public,
                tier_pubkeys=self.tier_pubkeys,
                signer_ids=selected,
                session_id=session_id,
                signer=self.setups["normal"].signer(
                    signer_id, nonce_pair=pairs[signer_id]
                ),
                identity=self.identities[signer_id],
                roster=self.roster,
                **self.fields(**(participant_fields or {})),
            )
            for signer_id in selected
        }
        return session_id, coordinator_side, participants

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
        channel, finished = coordinator_side.finish_handshake(
            pending, confirm
        )
        (finished,) = relay.transmit(to_signer, finished)
        participant.accept_finished(finished)
        self.assertEqual(channel.peer_id, signer_id)
        self.assertEqual(participant.channel.peer_id, 0)
        return channel

    def connect_all(self, coordinator_side, participants, relay):
        return {
            signer_id: self.connect(
                coordinator_side, participants[signer_id], relay
            )
            for signer_id in sorted(participants)
        }

    def attempt_coordinator_handshake(self, coordinator_side, identity):
        """Drive a raw initiator identity against the coordinator."""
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

    def verify(self, attestation):
        return verify_attestation_v2(
            attestation,
            self.tier_pubkeys,
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=NOW,
            expected_vault_id=VAULT_ID,
            p0_cents=P0,
        )


class HonestEvidenceSessionTests(EvidenceFixture):
    def test_evidence_round_over_channels_matches_in_process(self):
        seed = 41
        _session, coordinator_side, participants = self.make_session(
            "honest", seed=seed
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(coordinator_side.connected_signer_ids, SELECTED)
        self.assertEqual(coordinator_side.selected_signer_ids, SELECTED)
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        self.assertEqual(coordinator_side.missing_signers, SELECTED)
        self.assertIsNone(coordinator_side.attestation)

        # Every party prepared the identical unsigned attestation.
        unsigned = coordinator_side.unsigned_attestation
        self.assertNotIn("signature", unsigned)
        self.assertEqual(unsigned["sources"], sorted(SOURCES))
        for participant in participants.values():
            self.assertEqual(participant.unsigned_attestation, unsigned)
            self.assertEqual(
                participant.message_hash, coordinator_side.message_hash
            )
        self.assertEqual(
            unsigned,
            prepare_attestation_v2(
                tier="normal", signer_ids=SELECTED,
                tier_pubkeys=self.tier_pubkeys, **self.fields(),
            ),
        )

        round2_wire = None
        for signer_id in SELECTED:
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator",
                participants[signer_id].commitment_frame(),
            )
            reply = coordinator_side.receive_frame(channels[signer_id], frame)
            if reply is not None:
                round2_wire = reply
        self.assertIsNotNone(round2_wire)
        self.assertEqual(coordinator_side.state, "collecting_partials")

        result_wire = None
        for signer_id in SELECTED:
            (round2_frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, round2_wire),
            )
            partial_frame = participants[signer_id].receive_round2_frame(
                round2_frame
            )
            self.assertTrue(participants[signer_id].has_signed)
            (partial_frame,) = relay.transmit(
                f"signer{signer_id}->coordinator", partial_frame
            )
            reply = coordinator_side.receive_frame(
                channels[signer_id], partial_frame
            )
            if reply is not None:
                result_wire = reply
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.state, "complete")
        self.assertEqual(coordinator_side.missing_signers, ())

        attestation = coordinator_side.attestation
        self.assertIsNotNone(attestation)
        for signer_id in SELECTED:
            (result_frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, result_wire),
            )
            accepted = participants[signer_id].receive_result_frame(
                result_frame
            )
            self.assertEqual(accepted, attestation)
            self.assertEqual(participants[signer_id].attestation, attestation)

        # Same fields and nonce pairs through the in-process
        # collected-setup signer: byte-identical signed dict, and
        # the unchanged verifier accepts the distributed result.
        in_process = sign_attestation_v2(
            tier="normal",
            setup=self.setups["normal"],
            signer_ids=SELECTED,
            tier_pubkeys=self.tier_pubkeys,
            nonce_pairs=nonce_pairs(seed, SELECTED),
            **self.fields(),
        )
        self.assertEqual(attestation, in_process)
        self.assertEqual(
            attestation_v2.canonical_message_v2(attestation),
            attestation_v2.canonical_message_v2(in_process),
        )
        verdict = self.verify(attestation)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_normal")


class AttackedEvidenceSessionTests(EvidenceFixture):
    def test_attackers_and_relay_cannot_disturb_the_evidence_round(self):
        session_id, coordinator_side, participants = self.make_session(
            "attacked", seed=42
        )
        relay = EmulatedRelay()
        group_pubkey = self.setups["normal"].public.group_pubkey
        message_hash = coordinator_side.message_hash

        # Impersonator with its own unpinned key claiming signer 1,
        # and signer 6's genuine roster key claimed as signer 1:
        # both fail the handshake confirm, nothing registers.
        with self.assertRaises(HandshakeError):
            self.attempt_coordinator_handshake(
                coordinator_side,
                generate_identity(1, secret=identity_secret("attacker")),
            )
        with self.assertRaises(HandshakeError):
            self.attempt_coordinator_handshake(
                coordinator_side,
                generate_identity(1, secret=identity_secret(6)),
            )
        # Authenticated non-participants -- signer 6 (an oracle, but
        # not selected) and roster id 8 (not an oracle) -- are
        # refused registration, so they get no channel to inject on.
        for outsider_id in (6, 8):
            with self.assertRaises(AuthTransportError):
                self.attempt_coordinator_handshake(
                    coordinator_side, self.identities[outsider_id]
                )
        self.assertEqual(coordinator_side.connected_signer_ids, ())
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        self.assertEqual(coordinator_side.missing_signers, SELECTED)

        # Forged coordinator (unpinned key claiming id 0): signer 1
        # refuses its response, no commitment frame can be produced,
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
            participant1.commitment_frame()
        self.assertFalse(participant1.has_signed)

        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(coordinator_side.connected_signer_ids, SELECTED)

        # A frame on a channel the coordinator did not establish
        # (here the participant's own end of signer 1's channel) is
        # attributed to nobody.
        with self.assertRaises(AuthTransportError):
            coordinator_side.receive_frame(participant1.channel, b"junk")

        # Authenticated signer 2 sends a commitment claiming signer
        # 1 over its own channel: the sender id comes from the
        # handshake (2), not the claimed signer_id (1), so the
        # coordinator rejects it with the session undisturbed. The
        # coordinator likewise cannot fabricate signer 1's partial:
        # there is no channel on which it could arrive as signer 1.
        dummy_commitment = self.setups["normal"].signer(
            2, nonce_pair=(222_227, 333_337)
        ).commitment()
        claimed_wire = coordinator.encode_commitment(
            session_id, "normal", group_pubkey, message_hash,
            NonceCommitment(
                signer_id=1,
                hiding=dummy_commitment.hiding,
                binding=dummy_commitment.binding,
            ),
        )
        with self.assertRaises(coordinator.MessageRejected):
            coordinator_side.receive_frame(
                channels[2], participants[2].channel.send(claimed_wire)
            )
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        self.assertEqual(coordinator_side.missing_signers, SELECTED)

        # Commitments through relay duplication, hold/reorder,
        # tamper, and drop; honest retransmission of the exact
        # frame bytes recovers each time.
        relay.duplicate_next("signer1->coordinator")
        deliveries = relay.transmit(
            "signer1->coordinator", participants[1].commitment_frame()
        )
        self.assertIsNone(
            coordinator_side.receive_frame(channels[1], deliveries[0])
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], deliveries[1])
        self.assertEqual(coordinator_side.missing_signers, (2, 3, 4, 5))

        (frame2,) = relay.transmit(
            "signer2->coordinator", participants[2].commitment_frame()
        )
        self.assertIsNone(coordinator_side.receive_frame(channels[2], frame2))
        self.assertEqual(coordinator_side.missing_signers, (3, 4, 5))

        frame3 = participants[3].commitment_frame()
        relay.hold_next("signer3->coordinator")
        self.assertEqual(relay.transmit("signer3->coordinator", frame3), [])
        # A second frame (same commitment wire, next sequence)
        # arriving before the held one is reordering past the
        # expected sequence: fail closed, session undisturbed.
        frame3_second = participants[3].commitment_frame()
        (delivered_second,) = relay.transmit(
            "signer3->coordinator", frame3_second
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[3], delivered_second)
        self.assertEqual(coordinator_side.missing_signers, (3, 4, 5))
        (held3,) = relay.release_held("signer3->coordinator")
        self.assertIsNone(coordinator_side.receive_frame(channels[3], held3))
        # The second frame now arrives in sequence and is an exact
        # duplicate commitment: idempotent, still no round 2.
        self.assertIsNone(
            coordinator_side.receive_frame(channels[3], delivered_second)
        )
        self.assertEqual(coordinator_side.missing_signers, (4, 5))

        frame4 = participants[4].commitment_frame()
        relay.tamper_next("signer4->coordinator", offset=25)
        (tampered4,) = relay.transmit("signer4->coordinator", frame4)
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[4], tampered4)
        self.assertEqual(coordinator_side.missing_signers, (4, 5))
        (frame4,) = relay.transmit("signer4->coordinator", frame4)
        self.assertIsNone(coordinator_side.receive_frame(channels[4], frame4))
        self.assertEqual(coordinator_side.missing_signers, (5,))

        frame5 = participants[5].commitment_frame()
        relay.drop_next("signer5->coordinator")
        self.assertEqual(relay.transmit("signer5->coordinator", frame5), [])
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        (frame5,) = relay.transmit("signer5->coordinator", frame5)
        round2_wire = coordinator_side.receive_frame(channels[5], frame5)
        self.assertIsNotNone(round2_wire)
        self.assertEqual(coordinator_side.state, "collecting_partials")

        # Round-2 request through relay tamper (signer 1: refused
        # before signing, nonce pair unburned) and hold (signer 2).
        round2_frame1 = coordinator_side.frame_for(1, round2_wire)
        relay.tamper_next("coordinator->signer1", offset=25)
        (tampered_round2,) = relay.transmit(
            "coordinator->signer1", round2_frame1
        )
        with self.assertRaises(FrameRejected):
            participants[1].receive_round2_frame(tampered_round2)
        self.assertFalse(participants[1].has_signed)
        (round2_frame1,) = relay.transmit(
            "coordinator->signer1", round2_frame1
        )
        partial_frames = {
            1: participants[1].receive_round2_frame(round2_frame1)
        }
        round2_frame2 = coordinator_side.frame_for(2, round2_wire)
        relay.hold_next("coordinator->signer2")
        self.assertEqual(
            relay.transmit("coordinator->signer2", round2_frame2), []
        )
        for signer_id in (3, 4, 5):
            (round2_frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, round2_wire),
            )
            partial_frames[signer_id] = participants[
                signer_id
            ].receive_round2_frame(round2_frame)

        for signer_id in (1, 3, 4, 5):
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator", partial_frames[signer_id]
            )
            self.assertIsNone(
                coordinator_side.receive_frame(channels[signer_id], frame)
            )
        self.assertEqual(coordinator_side.missing_signers, (2,))

        # Relay replay of signer 1's partial frame: sequence
        # rejection, session undisturbed.
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], partial_frames[1])
        self.assertEqual(coordinator_side.missing_signers, (2,))

        # Authenticated signer 3 submits a partial claiming signer
        # 2: rejected because the authenticated sender is 3. The
        # coordinator cannot substitute signer 2's partial either:
        # the aggregate forms only from signer 2's own verified
        # partial on signer 2's channel.
        claimed_partial = coordinator.encode_partial(
            session_id, "normal", group_pubkey, message_hash,
            PartialSignature(signer_id=2, value=123_457),
        )
        with self.assertRaises(coordinator.MessageRejected):
            coordinator_side.receive_frame(
                channels[3], participants[3].channel.send(claimed_partial)
            )
        self.assertEqual(coordinator_side.state, "collecting_partials")
        self.assertEqual(coordinator_side.missing_signers, (2,))
        self.assertIsNone(coordinator_side.attestation)

        # Signer 2's held round-2 frame arrives; its partial frame
        # is tampered by the relay, then honestly retransmitted.
        (held_round2,) = relay.release_held("coordinator->signer2")
        partial_frame2 = participants[2].receive_round2_frame(held_round2)
        relay.tamper_next("signer2->coordinator", offset=25)
        (tampered_partial,) = relay.transmit(
            "signer2->coordinator", partial_frame2
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[2], tampered_partial)
        self.assertEqual(coordinator_side.missing_signers, (2,))
        (partial_frame2,) = relay.transmit(
            "signer2->coordinator", partial_frame2
        )
        result_wire = coordinator_side.receive_frame(
            channels[2], partial_frame2
        )
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.state, "complete")
        attestation = coordinator_side.attestation
        self.assertIsNotNone(attestation)

        # The coordinator cannot substitute the result either: a
        # result frame carrying a bogus signature is refused by
        # signer 1 and accepts nothing; the honest result then
        # arrives on the next sequence and is accepted.
        bogus_result = coordinator.encode_result(
            session_id, "normal", group_pubkey, message_hash,
            SELECTED, b"\x00" * 64,
        )
        with self.assertRaises(coordinator.MessageRejected):
            participants[1].receive_result_frame(
                coordinator_side.frame_for(1, bogus_result)
            )
        self.assertIsNone(participants[1].attestation)

        result_frames = {}
        for signer_id in SELECTED:
            (result_frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, result_wire),
            )
            result_frames[signer_id] = result_frame
            accepted = participants[signer_id].receive_result_frame(
                result_frame
            )
            self.assertEqual(accepted, attestation)

        # Replay of an accepted result frame fails at the frame
        # layer; the same result wire re-framed by the coordinator
        # is an exact retransmission and returns the same dict.
        with self.assertRaises(FrameRejected):
            participants[1].receive_result_frame(result_frames[1])
        self.assertEqual(
            participants[1].receive_result_frame(
                coordinator_side.frame_for(1, result_wire)
            ),
            attestation,
        )

        verdict = self.verify(attestation)
        self.assertTrue(verdict.accepted, verdict)
        tampered = {**attestation, "price_usd_cents": PRICE + 1}
        self.assertFalse(self.verify(tampered).accepted)


class MismatchedFieldsTests(EvidenceFixture):
    def test_coordinator_with_different_fields_collects_nothing(self):
        # The coordinator prepared a different price than every
        # participant: its session is bound to a different message
        # hash, so the participants' commitments (bound to the
        # hash they prepared) are rejected as misbound and no
        # participant ever signs the coordinator's evidence.
        _session, coordinator_side, participants = self.make_session(
            "mismatched",
            seed=43,
            coordinator_fields={"price_usd_cents": PRICE + 100},
        )
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertNotEqual(
            coordinator_side.message_hash, participants[1].message_hash
        )
        for signer_id in SELECTED:
            with self.assertRaises(coordinator.MessageRejected):
                coordinator_side.receive_frame(
                    channels[signer_id],
                    participants[signer_id].commitment_frame(),
                )
            self.assertFalse(participants[signer_id].has_signed)
        self.assertEqual(coordinator_side.state, "collecting_commitments")
        self.assertEqual(coordinator_side.missing_signers, SELECTED)
        self.assertIsNone(coordinator_side.attestation)


class ConstructorValidationTests(EvidenceFixture):
    def coordinator_kwargs(self, **overrides):
        kwargs = dict(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            session_id=b"\x01" * 32,
            deadline=2_000.0,
            clock=lambda: 1_000.0,
            identity=self.identities[0],
            roster=self.roster,
            **self.fields(),
        )
        kwargs.update(overrides)
        return kwargs

    def participant_kwargs(self, signer_id=1, **overrides):
        kwargs = dict(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            session_id=b"\x01" * 32,
            signer=self.setups["normal"].signer(
                signer_id, nonce_pair=(123_457, 765_431)
            ),
            identity=self.identities[signer_id],
            roster=self.roster,
            **self.fields(),
        )
        kwargs.update(overrides)
        return kwargs

    def test_coordinator_constructor_validation_fails_closed(self):
        cases = [
            # Identity id is not the coordinator id.
            ({"identity": self.identities[1]}, AuthTransportError),
            # Public parameters are another tier's key.
            ({"public": self.setups["stress"].public}, AuthTransportError),
            # Malformed session id.
            ({"session_id": b"\x01" * 31}, AuthTransportError),
            # Coordinator id inside the selected set.
            ({"coordinator_id": 1, "identity": self.identities[1]},
             AuthTransportError),
            # Roster does not pin a selected signer.
            ({"roster": Roster.from_identities(
                self.identities[i] for i in range(5))},
             AuthTransportError),
            # Below-threshold selected set (attestation refusal).
            ({"signer_ids": (1, 2, 3, 4)}, AttestationV2Error),
            # Normal tier under the breaker (policy refusal).
            ({"breaker_active": True}, AttestationV2Error),
            # Price outside its domain against P0.
            ({"price_usd_cents": 1}, AttestationV2Error),
        ]
        for overrides, error in cases:
            with self.subTest(overrides=sorted(overrides)):
                with self.assertRaises(error):
                    AuthenticatedEvidenceCoordinator(
                        **self.coordinator_kwargs(**overrides)
                    )

    def test_participant_constructor_validation_fails_closed(self):
        with self.assertRaises(AuthTransportError):
            # Identity id does not equal the signer id.
            AuthenticatedEvidenceParticipant(
                **self.participant_kwargs(identity=self.identities[2])
            )
        with self.assertRaises(AuthTransportError):
            # Signer 6 is not in the selected set.
            AuthenticatedEvidenceParticipant(
                **self.participant_kwargs(signer_id=6)
            )
        with self.assertRaises(AuthTransportError):
            # Public parameters are another tier's key.
            AuthenticatedEvidenceParticipant(
                **self.participant_kwargs(
                    public=self.setups["stress"].public
                )
            )
        with self.assertRaises(AttestationV2Error):
            # The participant refuses evidence policy would refuse.
            AuthenticatedEvidenceParticipant(
                **self.participant_kwargs(breaker_active=True)
            )
        participant = AuthenticatedEvidenceParticipant(
            **self.participant_kwargs()
        )
        with self.assertRaises(AuthTransportError):
            participant.commitment_frame()  # no channel yet
        self.assertFalse(participant.has_signed)

    def test_prepare_and_assemble_refusals(self):
        unsigned = prepare_attestation_v2(
            tier="normal", signer_ids=SELECTED,
            tier_pubkeys=self.tier_pubkeys, **self.fields(),
        )
        with self.assertRaises(AttestationV2Error):
            assemble_attestation_v2(unsigned, b"\x00" * 63)
        with self.assertRaises(AttestationV2Error):
            assemble_attestation_v2(
                {**unsigned, "signature": "00" * 64}, b"\x00" * 64
            )
        assembled = assemble_attestation_v2(unsigned, b"\x00" * 64)
        self.assertEqual(assembled["signature"], "00" * 64)
        self.assertNotIn("signature", unsigned)  # input not mutated


if __name__ == "__main__":
    unittest.main()

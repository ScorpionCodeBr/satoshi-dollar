"""Tests for threshold outcome signing over authenticated channels.

Spec mapping: DLC_ORACLE_SPEC.md sections 4.2/5.1/5.3/5.4 (CET
grid and adaptor points, designated announced signer set, price
evidence vs outcome attestation, conflicting outcomes).
``test_outcome_v2.py`` proves the in-process collected-setup
signer; ``test_auth_evidence_transport.py`` proves the evidence
adapter pattern this suite mirrors for outcomes. Here every
designated signer holds only its own share and its own per-step
nonce pairs, publishes only commitments, independently verifies
the price evidence before burning its step, and sends its partial
only on its own handshake-authenticated channel, so sender
identity comes from the handshake (``channel.peer_id``), never
from a wire-claimed signer id and never from the coordinator
vouching for a partial. The announcement and the outcome must be
byte-identical to the in-process path for the same nonce pairs,
evidence, and announcement, and the outcome must verify through
the unchanged ``verify_outcome_v2``. The relay is emulated
in-memory (emulation, not a network); deterministic identity /
coefficient / nonce / ephemeral material is a test fixture only.
"""

import copy
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import attestation_v2  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
import outcome_v2  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedOutcomeCoordinator,
    AuthenticatedOutcomeParticipant,
    EmulatedRelay,
    FrameRejected,
    HandshakeError,
    Roster,
    decode_outcome_message,
    encode_outcome_announcement,
    encode_outcome_announcement_commitments,
    encode_outcome_partial,
    encode_outcome_result,
    encode_outcome_signing_request,
    generate_identity,
)
from frost import PartialSignature  # noqa: E402
from outcome_v2 import (  # noqa: E402
    OutcomeV2Error,
    create_outcome_announcement,
    outcome_announcement_fingerprint,
    outcome_message_v2,
    outcome_nonce_commitment,
    sign_outcome_v2,
    verify_outcome_v2,
)

AUX_ZERO = b"\x00" * 32
MATURITY = 1_796_000_000
HOUR = 3600
END = MATURITY - HOUR
NOW = END + 60
VAULT_ID = "cd" * 32
P0 = 9_000_000  # $90,000.00 in cents; step 100 grid price == P0
SOURCES = ["binance", "coinbase", "kraken", "bitstamp"]
DESIGNATED = (1, 2, 3, 4, 5)
STEPS = (99, 100, 101)
POLICY = dict(
    breaker_active=False,
    maturity_at=MATURITY,
    quorum_reached_within_24h=False,
    now=NOW,
)


def identity_secret(label):
    return hashlib.sha256(
        f"SATD auth outcome test identity {label}".encode()
    ).digest()


def evidence_nonce_pairs(seed, signer_ids):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def outcome_nonce_pairs(seed, signer_ids=DESIGNATED, steps=STEPS):
    """Deterministic announced pairs, distinct per signer/step."""
    return {
        step: {
            signer_id: (
                500_000 + seed * 10_000_019 + step * 10_007 + signer_id * 101,
                900_000 + seed * 20_000_033 + step * 20_011 + signer_id * 103,
            )
            for signer_id in signer_ids
        }
        for step in steps
    }


def walk_objects(root):
    """Every object reachable from root's __dict__ graph (no cycles)."""
    seen = set()
    stack = [root]
    found = []
    while stack:
        value = stack.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        found.append(value)
        if isinstance(value, dict):
            stack.extend(value.keys())
            stack.extend(value.values())
        elif isinstance(value, (list, tuple, set, frozenset)):
            stack.extend(value)
        elif hasattr(value, "__dict__"):
            stack.extend(vars(value).values())
    return found


class OutcomeFixture(unittest.TestCase):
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
        cls.oracle_set_id = attestation_v2.tier_oracle_set_id(
            cls.tier_pubkeys
        )

        def evidence(tier, seed, signer_ids, price=P0,
                     attestation_type="settlement"):
            return attestation_v2.sign_attestation_v2(
                tier=tier,
                setup=cls.setups[tier],
                signer_ids=signer_ids,
                tier_pubkeys=cls.tier_pubkeys,
                vault_id=VAULT_ID,
                attestation_type=attestation_type,
                price_usd_cents=price,
                twap_window_seconds=3600,
                twap_start=END - 3600,
                twap_end=END,
                sources=SOURCES,
                nonce_pairs=evidence_nonce_pairs(seed, signer_ids),
                breaker_active=False,
                maturity_at=MATURITY,
                quorum_reached_within_24h=False,
                now=NOW,
                p0_cents=P0,
            )

        cls.evidence = evidence("normal", 11, DESIGNATED)
        cls.evidence_same_step = evidence(
            "normal", 24, DESIGNATED, price=9_010_000
        )
        cls.evidence_next_step = evidence(
            "normal", 25, DESIGNATED, price=9_045_000
        )
        cls.evidence_default = evidence(
            "normal", 26, DESIGNATED, price=4_000_000,
            attestation_type="default",
        )
        cls.evidence_stress = evidence(
            "stress", 12, (2, 3, 4, 5, 6, 7)
        )

    def setUp(self):
        self._counter = 0

    def ephemeral_secret(self):
        self._counter += 1
        return 20_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD auth outcome test context {self._counter}".encode()
        ).digest()

    def session_id(self, label):
        return hashlib.sha256(
            f"SATD auth outcome session {label}".encode()
        ).digest()

    def make_coordinator(self, label, announcement=None):
        return AuthenticatedOutcomeCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=DESIGNATED,
            vault_id=VAULT_ID,
            p0_cents=P0,
            steps=STEPS,
            session_id=self.session_id(label),
            identity=self.identities[0],
            roster=self.roster,
            announcement=announcement,
        )

    def make_participant(self, label, signer_id, seed,
                         burn_store_path=None,
                         burn_store_must_exist=False,
                         announcement=None):
        pairs = outcome_nonce_pairs(seed)
        return AuthenticatedOutcomeParticipant(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=DESIGNATED,
            vault_id=VAULT_ID,
            p0_cents=P0,
            steps=STEPS,
            session_id=self.session_id(label),
            share=self.setups["normal"].share(signer_id),
            identity=self.identities[signer_id],
            roster=self.roster,
            nonce_pairs_by_step={
                step: pairs[step][signer_id] for step in STEPS
            },
            burn_store_path=burn_store_path,
            burn_store_must_exist=burn_store_must_exist,
            announcement=announcement,
        )

    def make_session(self, label, seed, burn_paths=None):
        coordinator_side = self.make_coordinator(label)
        participants = {
            signer_id: self.make_participant(
                label, signer_id, seed,
                burn_store_path=(burn_paths or {}).get(signer_id),
            )
            for signer_id in DESIGNATED
        }
        return coordinator_side, participants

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

    def announce(self, coordinator_side, participants, relay, channels):
        announcement_wire = None
        for signer_id in DESIGNATED:
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator",
                participants[signer_id].announcement_commitments_frame(),
            )
            reply = coordinator_side.receive_frame(channels[signer_id], frame)
            if reply is not None:
                announcement_wire = reply
        self.assertIsNotNone(announcement_wire)
        self.assertEqual(coordinator_side.state, "announced")
        announcement = coordinator_side.announcement
        for signer_id in DESIGNATED:
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, announcement_wire),
            )
            accepted = participants[signer_id].receive_announcement_frame(
                frame
            )
            self.assertEqual(accepted, announcement)
        return announcement, announcement_wire

    def sign(self, coordinator_side, participants, relay, channels,
             evidence=None):
        request_wire = coordinator_side.begin_signing(
            evidence=evidence or self.evidence, **POLICY
        )
        self.assertIsNotNone(request_wire)
        result_wire = None
        for signer_id in DESIGNATED:
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, request_wire),
            )
            partial_frame = participants[
                signer_id
            ].receive_signing_request_frame(frame)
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
        outcome = coordinator_side.outcome
        for signer_id in DESIGNATED:
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, result_wire),
            )
            accepted = participants[signer_id].receive_result_frame(frame)
            self.assertEqual(accepted, outcome)
        return outcome, request_wire, result_wire

    def crafted_request_wire(self, label, coordinator_side, evidence,
                             step, price, policy=None):
        message = outcome_message_v2(
            oracle_set_id=self.oracle_set_id,
            tier="normal",
            vault_id=bytes.fromhex(VAULT_ID),
            p0_cents=P0,
            step=step,
        )
        return encode_outcome_signing_request(
            self.session_id(label),
            "normal",
            self.setups["normal"].public.group_pubkey,
            fingerprint=coordinator_side.announcement_fingerprint,
            signer_ids=DESIGNATED,
            evidence=evidence,
            cet_step=step,
            attested_price_cents=price,
            outcome_message=message,
            **(policy or POLICY),
        )

    def verify(self, announcement, outcome, evidence=None):
        return verify_outcome_v2(
            announcement, outcome, evidence or self.evidence,
            self.tier_pubkeys, **POLICY,
        )


class HonestOutcomeSessionTests(OutcomeFixture):
    def test_announcement_and_outcome_match_in_process(self):
        seed = 41
        coordinator_side, participants = self.make_session("honest", seed)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(coordinator_side.connected_signer_ids, DESIGNATED)
        self.assertEqual(coordinator_side.designated_signer_ids, DESIGNATED)
        self.assertEqual(
            coordinator_side.state,
            "collecting_announcement_commitments",
        )
        self.assertEqual(coordinator_side.missing_signers, DESIGNATED)
        self.assertIsNone(coordinator_side.announcement)
        self.assertIsNone(coordinator_side.outcome)

        # Structural secrecy: the coordinator holds no share and no
        # nonce pair; each participant holds exactly its own share
        # and its own pairs, and no other signer's pair values.
        pairs = outcome_nonce_pairs(seed)
        all_pair_values = {
            value
            for step in STEPS
            for signer_id in DESIGNATED
            for value in pairs[step][signer_id]
        }
        coordinator_objects = walk_objects(coordinator_side)
        self.assertFalse(any(
            isinstance(value, (frost.Share, frost.Signer,
                               frost.DealerSetup))
            for value in coordinator_objects
        ))
        coordinator_ints = {
            value for value in coordinator_objects
            if isinstance(value, int) and not isinstance(value, bool)
        }
        self.assertFalse(coordinator_ints & all_pair_values)
        for signer_id in DESIGNATED:
            objects = walk_objects(participants[signer_id])
            shares = [
                value for value in objects
                if isinstance(value, frost.Share)
            ]
            self.assertEqual([share.signer_id for share in shares],
                             [signer_id])
            own_values = {
                value for step in STEPS
                for value in pairs[step][signer_id]
            }
            ints = {
                value for value in objects
                if isinstance(value, int) and not isinstance(value, bool)
            }
            self.assertTrue(own_values <= ints)
            self.assertFalse(ints & (all_pair_values - own_values))

        announcement, _wire = self.announce(
            coordinator_side, participants, relay, channels
        )
        # Identical announcement to the in-process creator for the
        # same nonce pairs.
        state = create_outcome_announcement(
            tier="normal",
            setup=self.setups["normal"],
            signer_ids=DESIGNATED,
            tier_pubkeys=self.tier_pubkeys,
            vault_id=VAULT_ID,
            p0_cents=P0,
            steps=list(STEPS),
            nonce_pairs_by_step=pairs,
        )
        self.assertEqual(announcement, state.announcement.to_dict())
        self.assertEqual(
            coordinator_side.announcement_fingerprint,
            outcome_announcement_fingerprint(announcement),
        )
        for participant in participants.values():
            self.assertEqual(participant.announcement, announcement)
            self.assertEqual(participant.burned_steps, ())

        outcome, request_wire, _result_wire = self.sign(
            coordinator_side, participants, relay, channels
        )
        in_process = sign_outcome_v2(
            state,
            setup=self.setups["normal"],
            signer_ids=DESIGNATED,
            evidence=self.evidence,
            tier_pubkeys=self.tier_pubkeys,
            **POLICY,
        )
        self.assertEqual(outcome, in_process)
        self.assertEqual(
            json.dumps(outcome, sort_keys=True),
            json.dumps(in_process, sort_keys=True),
        )
        verdict = self.verify(announcement, outcome)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(outcome["cet_step"], 100)
        for participant in participants.values():
            self.assertEqual(participant.burned_steps, (100,))
            self.assertEqual(participant.released_outcome, outcome)

        # Identical re-request re-releases byte-identically without
        # re-signing, at both the coordinator and a participant.
        self.assertIsNone(coordinator_side.begin_signing(
            evidence=self.evidence, **POLICY
        ))
        self.assertEqual(coordinator_side.outcome, outcome)
        re_release_frame = participants[1].receive_signing_request_frame(
            coordinator_side.frame_for(1, request_wire)
        )
        result_wire = coordinator_side.receive_frame(
            channels[1], re_release_frame
        )
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.outcome, outcome)
        self.assertEqual(participants[1].burned_steps, (100,))

        # A conflicting outcome is refused at both sides.
        with self.assertRaises(OutcomeV2Error):
            coordinator_side.begin_signing(
                evidence=self.evidence_next_step, **POLICY
            )
        conflicting_wire = self.crafted_request_wire(
            "honest", coordinator_side, self.evidence_next_step,
            step=101, price=9_045_000,
        )
        with self.assertRaises(OutcomeV2Error):
            participants[1].receive_signing_request_frame(
                coordinator_side.frame_for(1, conflicting_wire)
            )
        self.assertEqual(participants[1].burned_steps, (100,))
        self.assertEqual(coordinator_side.outcome, outcome)


class AttackedOutcomeSessionTests(OutcomeFixture):
    def test_attackers_and_relay_cannot_disturb_the_outcome_round(self):
        coordinator_side, participants = self.make_session("attacked", 42)
        relay = EmulatedRelay()

        # Impersonators claiming signer 1 (unpinned key, and signer
        # 6's genuine roster key) fail the handshake; authenticated
        # non-designated peers (signer 6, roster id 8) are refused
        # registration. Nothing registers, nothing burns.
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
        for outsider_id in (6, 8):
            with self.assertRaises(AuthTransportError):
                self.attempt_coordinator_handshake(
                    coordinator_side, self.identities[outsider_id]
                )
        self.assertEqual(coordinator_side.connected_signer_ids, ())
        self.assertEqual(coordinator_side.missing_signers, DESIGNATED)

        # Forged coordinator: signer 1 refuses its response, no
        # commitment frame can be produced, nothing burns, and the
        # cleared attempt lets the honest handshake proceed.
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
            participant1.announcement_commitments_frame()
        self.assertEqual(participant1.burned_steps, ())

        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertEqual(coordinator_side.connected_signer_ids, DESIGNATED)

        # A frame on a channel the coordinator did not establish is
        # attributed to nobody.
        with self.assertRaises(AuthTransportError):
            coordinator_side.receive_frame(participant1.channel, b"junk")

        # Announcement commitments through relay duplication,
        # tamper, hold/reorder, and drop; honest retransmission of
        # the exact frame bytes recovers each time.
        relay.duplicate_next("signer1->coordinator")
        deliveries = relay.transmit(
            "signer1->coordinator",
            participants[1].announcement_commitments_frame(),
        )
        self.assertIsNone(
            coordinator_side.receive_frame(channels[1], deliveries[0])
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], deliveries[1])
        self.assertEqual(coordinator_side.missing_signers, (2, 3, 4, 5))

        frame2 = participants[2].announcement_commitments_frame()
        relay.tamper_next("signer2->coordinator", offset=25)
        (tampered2,) = relay.transmit("signer2->coordinator", frame2)
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[2], tampered2)
        self.assertEqual(coordinator_side.missing_signers, (2, 3, 4, 5))
        (frame2,) = relay.transmit("signer2->coordinator", frame2)
        self.assertIsNone(coordinator_side.receive_frame(channels[2], frame2))

        frame3 = participants[3].announcement_commitments_frame()
        relay.hold_next("signer3->coordinator")
        self.assertEqual(relay.transmit("signer3->coordinator", frame3), [])
        frame3_second = participants[3].announcement_commitments_frame()
        (delivered_second,) = relay.transmit(
            "signer3->coordinator", frame3_second
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[3], delivered_second)
        self.assertEqual(coordinator_side.missing_signers, (3, 4, 5))
        (held3,) = relay.release_held("signer3->coordinator")
        self.assertIsNone(coordinator_side.receive_frame(channels[3], held3))
        # The second frame now arrives in sequence: exact duplicate
        # commitments, idempotent.
        self.assertIsNone(
            coordinator_side.receive_frame(channels[3], delivered_second)
        )
        self.assertEqual(coordinator_side.missing_signers, (4, 5))

        frame4 = participants[4].announcement_commitments_frame()
        relay.drop_next("signer4->coordinator")
        self.assertEqual(relay.transmit("signer4->coordinator", frame4), [])
        (frame4,) = relay.transmit("signer4->coordinator", frame4)
        self.assertIsNone(coordinator_side.receive_frame(channels[4], frame4))

        (frame5,) = relay.transmit(
            "signer5->coordinator",
            participants[5].announcement_commitments_frame(),
        )
        announcement_wire = coordinator_side.receive_frame(channels[5], frame5)
        self.assertIsNotNone(announcement_wire)
        announcement = coordinator_side.announcement

        # Announcement broadcast: tampered frame refused at signer
        # 1 (nothing accepted), exact retransmission recovers.
        announcement_frame1 = coordinator_side.frame_for(1, announcement_wire)
        relay.tamper_next("coordinator->signer1", offset=25)
        (tampered_announcement,) = relay.transmit(
            "coordinator->signer1", announcement_frame1
        )
        with self.assertRaises(FrameRejected):
            participants[1].receive_announcement_frame(tampered_announcement)
        self.assertIsNone(participants[1].announcement)
        (announcement_frame1,) = relay.transmit(
            "coordinator->signer1", announcement_frame1
        )
        self.assertEqual(
            participants[1].receive_announcement_frame(announcement_frame1),
            announcement,
        )
        for signer_id in (2, 3, 4, 5):
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, announcement_wire),
            )
            self.assertEqual(
                participants[signer_id].receive_announcement_frame(frame),
                announcement,
            )

        request_wire = coordinator_side.begin_signing(
            evidence=self.evidence, **POLICY
        )
        self.assertEqual(coordinator_side.state, "collecting_partials")

        # Authenticated signer 3 submits a partial claiming signer
        # 2: rejected because the authenticated sender is 3. The
        # coordinator likewise cannot substitute signer 2's
        # partial: there is no channel it could arrive on as 2.
        message = outcome_message_v2(
            oracle_set_id=self.oracle_set_id, tier="normal",
            vault_id=bytes.fromhex(VAULT_ID), p0_cents=P0, step=100,
        )
        claimed_partial = encode_outcome_partial(
            self.session_id("attacked"), "normal",
            self.setups["normal"].public.group_pubkey,
            PartialSignature(signer_id=2, value=123_457),
            fingerprint=coordinator_side.announcement_fingerprint,
            cet_step=100, outcome_message=message,
        )
        with self.assertRaises(coordinator.MessageRejected):
            coordinator_side.receive_frame(
                channels[3], participants[3].channel.send(claimed_partial)
            )
        self.assertEqual(coordinator_side.missing_signers, DESIGNATED)
        self.assertIsNone(coordinator_side.outcome)

        # Signing request through relay tamper (signer 1: refused
        # before burning) and hold (signer 2).
        request_frame1 = coordinator_side.frame_for(1, request_wire)
        relay.tamper_next("coordinator->signer1", offset=25)
        (tampered_request,) = relay.transmit(
            "coordinator->signer1", request_frame1
        )
        with self.assertRaises(FrameRejected):
            participants[1].receive_signing_request_frame(tampered_request)
        self.assertEqual(participants[1].burned_steps, ())
        (request_frame1,) = relay.transmit(
            "coordinator->signer1", request_frame1
        )
        partial_frames = {
            1: participants[1].receive_signing_request_frame(request_frame1)
        }
        self.assertEqual(participants[1].burned_steps, (100,))

        request_frame2 = coordinator_side.frame_for(2, request_wire)
        relay.hold_next("coordinator->signer2")
        self.assertEqual(
            relay.transmit("coordinator->signer2", request_frame2), []
        )
        for signer_id in (3, 4, 5):
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, request_wire),
            )
            partial_frames[signer_id] = participants[
                signer_id
            ].receive_signing_request_frame(frame)

        # Partials through relay duplication, tamper, and drop.
        relay.duplicate_next("signer1->coordinator")
        deliveries = relay.transmit(
            "signer1->coordinator", partial_frames[1]
        )
        self.assertIsNone(
            coordinator_side.receive_frame(channels[1], deliveries[0])
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[1], deliveries[1])
        self.assertEqual(coordinator_side.missing_signers, (2, 3, 4, 5))

        (frame3,) = relay.transmit(
            "signer3->coordinator", partial_frames[3]
        )
        self.assertIsNone(coordinator_side.receive_frame(channels[3], frame3))

        relay.tamper_next("signer4->coordinator", offset=25)
        (tampered4,) = relay.transmit(
            "signer4->coordinator", partial_frames[4]
        )
        with self.assertRaises(FrameRejected):
            coordinator_side.receive_frame(channels[4], tampered4)
        self.assertEqual(coordinator_side.missing_signers, (2, 4, 5))
        (frame4,) = relay.transmit(
            "signer4->coordinator", partial_frames[4]
        )
        self.assertIsNone(coordinator_side.receive_frame(channels[4], frame4))

        relay.drop_next("signer5->coordinator")
        self.assertEqual(
            relay.transmit("signer5->coordinator", partial_frames[5]), []
        )
        (frame5,) = relay.transmit(
            "signer5->coordinator", partial_frames[5]
        )
        self.assertIsNone(coordinator_side.receive_frame(channels[5], frame5))
        self.assertEqual(coordinator_side.missing_signers, (2,))
        self.assertIsNone(coordinator_side.outcome)

        (held_request2,) = relay.release_held("coordinator->signer2")
        partial_frame2 = participants[2].receive_signing_request_frame(
            held_request2
        )
        (partial_frame2,) = relay.transmit(
            "signer2->coordinator", partial_frame2
        )
        result_wire = coordinator_side.receive_frame(
            channels[2], partial_frame2
        )
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.state, "complete")
        outcome = coordinator_side.outcome

        # The coordinator cannot substitute the result either: a
        # bogus-signature outcome is refused by signer 1 and
        # records nothing; the honest result then arrives.
        bogus_outcome = copy.deepcopy(outcome)
        bogus_outcome["signature"] = "00" * 64
        bogus_outcome["adaptation_secret"] = "00" * 32
        bogus_wire = encode_outcome_result(
            self.session_id("attacked"), "normal",
            self.setups["normal"].public.group_pubkey,
            fingerprint=coordinator_side.announcement_fingerprint,
            outcome=bogus_outcome,
        )
        with self.assertRaises(coordinator.MessageRejected):
            participants[1].receive_result_frame(
                coordinator_side.frame_for(1, bogus_wire)
            )
        self.assertIsNone(participants[1].released_outcome)

        for signer_id in DESIGNATED:
            (frame,) = relay.transmit(
                f"coordinator->signer{signer_id}",
                coordinator_side.frame_for(signer_id, result_wire),
            )
            self.assertEqual(
                participants[signer_id].receive_result_frame(frame),
                outcome,
            )
        verdict = self.verify(announcement, outcome)
        self.assertTrue(verdict.accepted, verdict)


class RefusalAndBurnTests(OutcomeFixture):
    def test_evidence_refusals_burn_nothing_then_burned_never_resigns(self):
        coordinator_side, participants = self.make_session("refusals", 43)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.announce(coordinator_side, participants, relay, channels)
        participant1 = participants[1]

        # A coordinator (or anyone holding its channel) sending
        # requests the honest begin_signing would refuse: default
        # evidence, wrong-tier evidence, stale policy state, and a
        # claimed step the evidence does not derive. The
        # participant verifies independently and burns nothing.
        bad_requests = [
            (self.crafted_request_wire(
                "refusals", coordinator_side, self.evidence_default,
                step=100, price=4_000_000), OutcomeV2Error),
            (self.crafted_request_wire(
                "refusals", coordinator_side, self.evidence_stress,
                step=100, price=P0), OutcomeV2Error),
            (self.crafted_request_wire(
                "refusals", coordinator_side, self.evidence,
                step=100, price=P0,
                policy={**POLICY, "now": END + HOUR}), OutcomeV2Error),
            (self.crafted_request_wire(
                "refusals", coordinator_side, self.evidence,
                step=101, price=P0), coordinator.MessageRejected),
        ]
        for wire, error in bad_requests:
            with self.assertRaises(error):
                participant1.receive_signing_request_frame(
                    coordinator_side.frame_for(1, wire)
                )
            self.assertEqual(participant1.burned_steps, ())

        # The coordinator's own gate refuses the same evidence
        # before any request exists.
        with self.assertRaises(OutcomeV2Error):
            coordinator_side.begin_signing(
                evidence=self.evidence_default, **POLICY
            )
        self.assertEqual(coordinator_side.state, "announced")

        # Honest request: signer 1 partials and burns step 100.
        request_wire = coordinator_side.begin_signing(
            evidence=self.evidence, **POLICY
        )
        partial_frame = participant1.receive_signing_request_frame(
            coordinator_side.frame_for(1, request_wire)
        )
        self.assertEqual(participant1.burned_steps, (100,))
        self.assertIsNone(
            coordinator_side.receive_frame(channels[1], partial_frame)
        )

        # Burned-but-unreleased: an identical re-request never
        # re-signs, a conflicting outcome is refused, and the
        # coordinator refuses to pivot once a partial is in.
        with self.assertRaises(OutcomeV2Error):
            participant1.receive_signing_request_frame(
                coordinator_side.frame_for(1, request_wire)
            )
        conflicting_wire = self.crafted_request_wire(
            "refusals", coordinator_side, self.evidence_next_step,
            step=101, price=9_045_000,
        )
        with self.assertRaises(OutcomeV2Error):
            participant1.receive_signing_request_frame(
                coordinator_side.frame_for(1, conflicting_wire)
            )
        same_step_wire = self.crafted_request_wire(
            "refusals", coordinator_side, self.evidence_same_step,
            step=100, price=9_010_000,
        )
        with self.assertRaises(OutcomeV2Error):
            participant1.receive_signing_request_frame(
                coordinator_side.frame_for(1, same_step_wire)
            )
        with self.assertRaises(OutcomeV2Error):
            coordinator_side.begin_signing(
                evidence=self.evidence_next_step, **POLICY
            )
        self.assertEqual(participant1.burned_steps, (100,))
        self.assertEqual(participants[2].burned_steps, ())
        self.assertIsNone(coordinator_side.outcome)
        self.assertEqual(coordinator_side.missing_signers, (2, 3, 4, 5))

    def test_invalid_partial_aborts_naming_signer(self):
        coordinator_side, participants = self.make_session("invalid", 44)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.announce(coordinator_side, participants, relay, channels)
        request_wire = coordinator_side.begin_signing(
            evidence=self.evidence, **POLICY
        )
        message = outcome_message_v2(
            oracle_set_id=self.oracle_set_id, tier="normal",
            vault_id=bytes.fromhex(VAULT_ID), p0_cents=P0, step=100,
        )
        # Signer 2 sends a well-formed but invalid partial claiming
        # itself: identifiable abort naming signer 2.
        invalid_partial = encode_outcome_partial(
            self.session_id("invalid"), "normal",
            self.setups["normal"].public.group_pubkey,
            PartialSignature(signer_id=2, value=123_457),
            fingerprint=coordinator_side.announcement_fingerprint,
            cet_step=100, outcome_message=message,
        )
        with self.assertRaises(coordinator.SessionAborted) as caught:
            coordinator_side.receive_frame(
                channels[2], participants[2].channel.send(invalid_partial)
            )
        self.assertEqual(caught.exception.signer_id, 2)
        self.assertEqual(coordinator_side.state, "aborted")
        self.assertEqual(coordinator_side.culprit_signer_id, 2)
        self.assertIsNone(coordinator_side.outcome)

        # The aborted session accepts nothing further, even an
        # honest partial (signer 1 burns producing it; recovery is
        # a fresh announcement, never this session).
        partial_frame = participants[1].receive_signing_request_frame(
            coordinator_side.frame_for(1, request_wire)
        )
        with self.assertRaises(coordinator.MessageRejected):
            coordinator_side.receive_frame(channels[1], partial_frame)
        self.assertIsNone(coordinator_side.outcome)

    def test_announcement_equivocation_and_substitution_refused(self):
        # Equivocating announcement commitments abort naming the
        # signer, before any announcement exists.
        coordinator_side, participants = self.make_session("equivocate", 45)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertIsNone(coordinator_side.receive_frame(
            channels[1], participants[1].announcement_commitments_frame()
        ))
        other_pairs = outcome_nonce_pairs(99)
        equivocating_wire = encode_outcome_announcement_commitments(
            self.session_id("equivocate"), "normal",
            self.setups["normal"].public.group_pubkey, 1,
            vault_id=VAULT_ID, p0_cents=P0, signer_ids=DESIGNATED,
            steps=STEPS,
            commitments={
                step: outcome_nonce_commitment(
                    1, other_pairs[step][1]
                )
                for step in STEPS
            },
        )
        with self.assertRaises(coordinator.SessionAborted) as caught:
            coordinator_side.receive_frame(
                channels[1],
                participants[1].channel.send(equivocating_wire),
            )
        self.assertEqual(caught.exception.signer_id, 1)
        self.assertEqual(coordinator_side.state, "aborted")
        self.assertIsNone(coordinator_side.announcement)

        # A substituted announcement (group nonce swapped between
        # steps, fingerprint recomputed over the tampered dict) is
        # refused by the participant; the honest one then accepts.
        coordinator_side, participants = self.make_session("substitute", 46)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        announcement_wire = None
        for signer_id in DESIGNATED:
            reply = coordinator_side.receive_frame(
                channels[signer_id],
                participants[signer_id].announcement_commitments_frame(),
            )
            if reply is not None:
                announcement_wire = reply
        announcement = coordinator_side.announcement
        tampered = copy.deepcopy(announcement)
        step100 = next(
            entry for entry in tampered["steps"]
            if entry["cet_step"] == 100
        )
        step101 = next(
            entry for entry in tampered["steps"]
            if entry["cet_step"] == 101
        )
        step100["group_nonce"] = step101["group_nonce"]
        tampered_wire = encode_outcome_announcement(
            self.session_id("substitute"), "normal",
            self.setups["normal"].public.group_pubkey,
            tampered, outcome_announcement_fingerprint(tampered),
        )
        with self.assertRaises(coordinator.MessageRejected):
            participants[1].receive_announcement_frame(
                coordinator_side.frame_for(1, tampered_wire)
            )
        self.assertIsNone(participants[1].announcement)
        self.assertEqual(participants[1].burned_steps, ())
        self.assertEqual(
            participants[1].receive_announcement_frame(
                coordinator_side.frame_for(1, announcement_wire)
            ),
            announcement,
        )

    def test_negated_nonce_commitments_rejected_not_aborted(self):
        # A negated nonce point (same x, flipped parity) is the same
        # scalar with a known sign.  The coordinator must reject the
        # submission identifiably at receive time -- within one
        # signer's steps and across signers -- instead of letting it
        # reach announcement derivation or, worse, an announcement.
        # test_frost_negated_nonce.py proves with an independent
        # secp256k1 oracle that flipping the parity prefix is exactly
        # (n - k)*G.  Rejection disturbs nothing: the honest
        # submission still accepts afterwards.
        def negated(encoded):
            return bytes([0x05 - encoded[0]]) + encoded[1:]

        coordinator_side, participants = self.make_session("negated", 47)
        relay = EmulatedRelay()
        channels = self.connect_all(coordinator_side, participants, relay)
        self.assertIsNone(coordinator_side.receive_frame(
            channels[1], participants[1].announcement_commitments_frame()
        ))
        pairs = outcome_nonce_pairs(47)
        honest = {
            step: outcome_nonce_commitment(2, pairs[step][2])
            for step in STEPS
        }
        signer1_hiding = outcome_nonce_commitment(
            1, pairs[STEPS[0]][1]).hiding

        def crafted(commitments):
            return participants[2].channel.send(
                encode_outcome_announcement_commitments(
                    self.session_id("negated"), "normal",
                    self.setups["normal"].public.group_pubkey, 2,
                    vault_id=VAULT_ID, p0_cents=P0,
                    signer_ids=DESIGNATED, steps=STEPS,
                    commitments=commitments))

        def with_hiding(step, hiding):
            changed = dict(honest)
            old = changed[step]
            changed[step] = frost.NonceCommitment(
                signer_id=2, hiding=hiding, binding=old.binding)
            return changed

        # Negated copy of signer 1's point, then of its own earlier
        # step: both rejected, session neither aborted nor announced.
        for bad in (negated(signer1_hiding),
                    negated(honest[STEPS[0]].hiding),
                    signer1_hiding):
            with self.assertRaises(coordinator.MessageRejected):
                coordinator_side.receive_frame(
                    channels[2], crafted(with_hiding(STEPS[1], bad)))
            self.assertNotEqual(coordinator_side.state, "aborted")
            self.assertIsNone(coordinator_side.announcement)
        self.assertIsNone(coordinator_side.receive_frame(
            channels[2], participants[2].announcement_commitments_frame()
        ))

    def test_durable_burn_store_per_participant_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            burn_path = os.path.join(directory, "signer1-burns.json")
            coordinator_side, participants = self.make_session(
                "durable", 47, burn_paths={1: burn_path}
            )
            relay = EmulatedRelay()
            channels = self.connect_all(
                coordinator_side, participants, relay
            )
            announcement, _wire = self.announce(
                coordinator_side, participants, relay, channels
            )
            outcome, _request, _result = self.sign(
                coordinator_side, participants, relay, channels
            )
            self.assertTrue(os.path.exists(burn_path))
            self.assertEqual(
                stat.S_IMODE(os.stat(burn_path).st_mode), 0o600
            )
            with open(burn_path, "rb") as handle:
                store_bytes = handle.read()
            pairs = outcome_nonce_pairs(47)
            for step in STEPS:
                for value in pairs[step][1]:
                    self.assertNotIn(str(value).encode(), store_bytes)

            # Restart: a fresh coordinator loading the public
            # announcement and a fresh signer 1 whose durable store
            # must exist. The identical request re-releases the
            # recorded outcome without re-signing and completes the
            # coordinator session on its own.
            coordinator2 = self.make_coordinator(
                "durable", announcement=announcement
            )
            participant1 = self.make_participant(
                "durable", 1, 47,
                burn_store_path=burn_path,
                burn_store_must_exist=True,
                announcement=announcement,
            )
            self.assertEqual(participant1.burned_steps, (100,))
            self.assertEqual(participant1.released_outcome, outcome)
            relay2 = EmulatedRelay()
            channel1 = self.connect(coordinator2, participant1, relay2)
            request_wire = coordinator2.begin_signing(
                evidence=self.evidence, **POLICY
            )
            re_release_frame = participant1.receive_signing_request_frame(
                coordinator2.frame_for(1, request_wire)
            )
            result_wire = coordinator2.receive_frame(
                channel1, re_release_frame
            )
            self.assertIsNotNone(result_wire)
            self.assertEqual(coordinator2.state, "complete")
            self.assertEqual(coordinator2.outcome, outcome)
            conflicting_wire = self.crafted_request_wire(
                "durable", coordinator2, self.evidence_next_step,
                step=101, price=9_045_000,
            )
            with self.assertRaises(OutcomeV2Error):
                participant1.receive_signing_request_frame(
                    coordinator2.frame_for(1, conflicting_wire)
                )

            # Burned-but-unreleased across restart: signer 1
            # partials, no result is recorded, and after restart
            # the identical request still never re-signs.
            burn_path2 = os.path.join(directory, "signer1-burns2.json")
            coordinator3, participants3 = self.make_session(
                "durable-burned", 48, burn_paths={1: burn_path2}
            )
            relay3 = EmulatedRelay()
            channels3 = self.connect_all(
                coordinator3, participants3, relay3
            )
            announcement3, _wire = self.announce(
                coordinator3, participants3, relay3, channels3
            )
            request3 = coordinator3.begin_signing(
                evidence=self.evidence, **POLICY
            )
            participants3[1].receive_signing_request_frame(
                coordinator3.frame_for(1, request3)
            )
            self.assertEqual(participants3[1].burned_steps, (100,))
            self.assertIsNone(participants3[1].released_outcome)

            coordinator4 = self.make_coordinator(
                "durable-burned", announcement=announcement3
            )
            participant1_restarted = self.make_participant(
                "durable-burned", 1, 48,
                burn_store_path=burn_path2,
                burn_store_must_exist=True,
                announcement=announcement3,
            )
            self.assertEqual(participant1_restarted.burned_steps, (100,))
            relay4 = EmulatedRelay()
            self.connect(coordinator4, participant1_restarted, relay4)
            request4 = coordinator4.begin_signing(
                evidence=self.evidence, **POLICY
            )
            with self.assertRaises(OutcomeV2Error):
                participant1_restarted.receive_signing_request_frame(
                    coordinator4.frame_for(1, request4)
                )
            self.assertIsNone(coordinator4.outcome)

    def test_constructor_validation_fails_closed(self):
        def coordinator_kwargs(**overrides):
            kwargs = dict(
                tier="normal",
                public=self.setups["normal"].public,
                tier_pubkeys=self.tier_pubkeys,
                signer_ids=DESIGNATED,
                vault_id=VAULT_ID,
                p0_cents=P0,
                steps=STEPS,
                session_id=self.session_id("ctor"),
                identity=self.identities[0],
                roster=self.roster,
            )
            kwargs.update(overrides)
            return kwargs

        coordinator_cases = [
            {"identity": self.identities[1]},
            {"public": self.setups["stress"].public},
            {"signer_ids": (1, 2, 3, 4)},       # below exact threshold
            {"signer_ids": (1, 2, 3, 4, 5, 6)},  # larger than threshold
            {"signer_ids": (1, 2, 3, 4, 4)},
            {"session_id": b"\x01" * 31},
            {"vault_id": "zz" * 32},
            {"p0_cents": True},
            {"steps": (100, 100)},
            {"steps": (301,)},
            {"roster": Roster.from_identities(
                self.identities[i] for i in range(5))},
        ]
        for overrides in coordinator_cases:
            with self.subTest(overrides=sorted(overrides)):
                with self.assertRaises(AuthTransportError):
                    AuthenticatedOutcomeCoordinator(
                        **coordinator_kwargs(**overrides)
                    )

        def participant_kwargs(signer_id=1, seed=49, **overrides):
            pairs = outcome_nonce_pairs(seed, DESIGNATED + (6,))
            kwargs = dict(
                tier="normal",
                public=self.setups["normal"].public,
                tier_pubkeys=self.tier_pubkeys,
                signer_ids=DESIGNATED,
                vault_id=VAULT_ID,
                p0_cents=P0,
                steps=STEPS,
                session_id=self.session_id("ctor"),
                share=self.setups["normal"].share(signer_id),
                identity=self.identities[signer_id],
                roster=self.roster,
                nonce_pairs_by_step={
                    step: pairs[step][signer_id] for step in STEPS
                },
            )
            kwargs.update(overrides)
            return kwargs

        with self.assertRaises(AuthTransportError):
            # Identity id does not equal the share's signer id.
            AuthenticatedOutcomeParticipant(
                **participant_kwargs(identity=self.identities[2])
            )
        with self.assertRaises(AuthTransportError):
            # Signer 6 is not designated.
            AuthenticatedOutcomeParticipant(
                **participant_kwargs(signer_id=6)
            )
        with self.assertRaises(AuthTransportError):
            # Another tier's share fails Feldman verification.
            AuthenticatedOutcomeParticipant(
                **participant_kwargs(
                    share=self.setups["stress"].share(1)
                )
            )
        pairs = outcome_nonce_pairs(49)
        with self.assertRaises(AuthTransportError):
            # Missing a step's pair.
            AuthenticatedOutcomeParticipant(
                **participant_kwargs(nonce_pairs_by_step={
                    step: pairs[step][1] for step in (99, 100)
                })
            )
        with self.assertRaises(AuthTransportError):
            # Reused nonce value across steps.
            AuthenticatedOutcomeParticipant(
                **participant_kwargs(nonce_pairs_by_step={
                    99: pairs[99][1],
                    100: pairs[99][1],
                    101: pairs[101][1],
                })
            )
        participant = AuthenticatedOutcomeParticipant(
            **participant_kwargs()
        )
        with self.assertRaises(AuthTransportError):
            participant.announcement_commitments_frame()  # no channel yet
        self.assertEqual(participant.burned_steps, ())

    def test_wire_codec_fails_closed(self):
        message = outcome_message_v2(
            oracle_set_id=self.oracle_set_id, tier="normal",
            vault_id=bytes.fromhex(VAULT_ID), p0_cents=P0, step=100,
        )
        wire = encode_outcome_partial(
            self.session_id("wire"), "normal",
            self.setups["normal"].public.group_pubkey,
            PartialSignature(signer_id=1, value=0xABCDEF),
            fingerprint="ab" * 32,
            cet_step=100, outcome_message=message,
        )
        decoded = decode_outcome_message(wire)
        self.assertEqual(decoded["type"], "outcome_partial")
        self.assertEqual(decoded["signer_id"], 1)

        def mutated(**changes):
            value = json.loads(wire)
            for key, item in changes.items():
                if item is ...:
                    value.pop(key, None)
                else:
                    value[key] = item
            return json.dumps(
                value, sort_keys=True, separators=(",", ":")
            ).encode()

        cases = [
            mutated(extra_field=1),                 # unknown field
            mutated(signer_id=...),                 # missing field
            mutated(signer_id=True),                # bool is not an int
            mutated(signer_id=8),                   # out of bounds
            mutated(tier="unknown"),
            mutated(session_id="AB" * 32),          # uppercase hex
            mutated(type="outcome_unknown"),
            wire.replace(b'"version":1', b'"version":1.0'),  # float
            wire.replace(b'"version":1', b'"version":1,"version":1'),
            wire + b" ",                            # trailing data
            b" " + wire,                            # non-canonical
            wire.replace(b'"value":"0000', b'"value":"ZZZZ'),
        ]
        payload = json.loads(wire)
        payload["payload"]["extra"] = 1
        cases.append(json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode())
        payload = json.loads(wire)
        payload["payload"]["cet_step"] = True
        cases.append(json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode())
        for index, case in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaises(coordinator.WireError):
                    decode_outcome_message(case)


if __name__ == "__main__":
    unittest.main()

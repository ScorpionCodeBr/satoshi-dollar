"""Tests for durable endpoint injection into the application adapters.

Post-v1.0 hardening slice: the signing, DKG, evidence, outcome, and
reshare adapters used to construct a fresh ``AuthEndpoint`` per
session, so a durable/rotated endpoint (roster-state store,
monotonic anchor, adopted rotation certificates, quarantine) could
not be used by a real session. These tests prove every adapter
accepts the caller's endpoint object itself (``adapter.endpoint is
endpoint``), refuses a non-endpoint, a participant-id mismatch, a
same-id/different-key mismatch, a split roster in either direction,
and a quarantined endpoint (fail-fast, before session preparation),
and that a full normal 5-of-7 signing session runs on endpoints
that adopted a rotation certificate between sessions -- with the
retired identity no longer able to join. Deterministic
identity/coefficient/nonce/ephemeral material is a test fixture
only.
"""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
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
    EmulatedRelay,
    HandshakeError,
    Roster,
    generate_identity,
)
from coordinator import SigningCoordinator, SigningParticipant  # noqa: E402
from dkg_transport import (  # noqa: E402
    DkgCoordinator,
    DkgParticipantEndpoint,
    transport_pubkey_from_secret,
)
from reshare_transport import (  # noqa: E402
    AuthenticatedReshareParticipant,
    ReshareTransportError,
)
from roster_anchor import RosterAnchor  # noqa: E402
from roster_rotation import (  # noqa: E402
    apply_rotation,
    chain_digest,
    create_rotation_certificate,
    encode_certificate,
)

AUX_ZERO = b"\x00" * 32
MESSAGE_HASH = hashlib.sha256(b"SATD adapter endpoint test message").digest()
SELECTED = (1, 2, 3, 4, 5)
MATURITY = 1_796_000_000
END = MATURITY - 3600
VAULT_ID = "cd" * 32
STEPS = (99, 100, 101)

TRANSPORT_SECRETS = {
    participant_id: 0x5EED_00 + participant_id * 7_919
    for participant_id in range(1, 8)
}
TRANSPORT_PUBKEYS = {
    participant_id: transport_pubkey_from_secret(secret)
    for participant_id, secret in TRANSPORT_SECRETS.items()
}


def identity(participant_id, generation=0):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            f"SATD adapter endpoint test identity {participant_id} "
            f"gen {generation}".encode()
        ).digest(),
    )


class AdapterEndpointFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Coordinator 0, oracle signers 1..7.
        cls.identities = {pid: identity(pid) for pid in range(8)}
        cls.roster = Roster.from_identities(cls.identities.values())
        # Small deterministic coefficients, as in the evidence and
        # outcome suites; only the normal tier signs here, the other
        # tier keys exist so oracle_set_id pins a real three-tier set.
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
        # Signer 1 rotates to a fresh identity key at epoch 1.
        cls.new_identity_1 = identity(1, generation=1)
        cls.certificate_1 = create_rotation_certificate(
            cls.roster, 0, cls.identities[1], cls.new_identity_1,
            aux_rand=AUX_ZERO,
        )
        cls.successor_roster, _epoch = apply_rotation(
            cls.roster, 0, cls.certificate_1
        )

    def setUp(self):
        self._counter = 0

    def ephemeral_secret(self):
        self._counter += 1
        return 30_000_019 + self._counter * 1_000_003

    def context_id(self):
        self._counter += 1
        return hashlib.sha256(
            f"SATD adapter endpoint test context {self._counter}".encode()
        ).digest()

    def session_id(self, label):
        return hashlib.sha256(
            f"SATD adapter endpoint session {label}".encode()
        ).digest()

    def endpoint(self, participant_id, identity_value=None, roster=None):
        return AuthEndpoint(
            identity_value or self.identities[participant_id],
            roster or self.roster,
        )

    def signing_coordinator(self, label, **kwargs):
        return AuthenticatedCoordinator(
            SigningCoordinator(
                "normal", self.setups["normal"].public,
                self.session_id(label), MESSAGE_HASH, SELECTED,
                deadline=2_000.0, clock=lambda: 1_000.0,
            ),
            kwargs.pop("identity", self.identities[0]),
            kwargs.pop("roster", self.roster),
            **kwargs,
        )

    def signing_participant(self, label, signer_id=1, seed=7, **kwargs):
        nonce_pair = (
            seed * 1_000_003 + signer_id * 7_919 + 11,
            seed * 2_000_003 + signer_id * 104_729 + 17,
        )
        return AuthenticatedParticipant(
            SigningParticipant(
                "normal", self.setups["normal"].public,
                self.session_id(label), MESSAGE_HASH, SELECTED,
                self.setups["normal"].signer(
                    signer_id, nonce_pair=nonce_pair
                ),
            ),
            kwargs.pop("identity", self.identities[signer_id]),
            kwargs.pop("roster", self.roster),
            **kwargs,
        )

    def evidence_fields(self):
        return dict(
            vault_id=VAULT_ID,
            attestation_type="settlement",
            price_usd_cents=9_000_000,
            twap_window_seconds=3600,
            twap_start=END - 3600,
            twap_end=END,
            sources=["binance", "coinbase", "kraken", "bitstamp"],
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=END + 60,
            p0_cents=12_000_000,
        )

    def evidence_coordinator(self, label, **kwargs):
        return AuthenticatedEvidenceCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            session_id=self.session_id(label),
            deadline=2_000.0,
            clock=lambda: 1_000.0,
            identity=kwargs.pop("identity", self.identities[0]),
            roster=kwargs.pop("roster", self.roster),
            **self.evidence_fields(),
            **kwargs,
        )

    def evidence_participant(self, label, signer_id=1, **kwargs):
        nonce_pair = (
            41 * 1_000_003 + signer_id * 7_919 + 11,
            41 * 2_000_003 + signer_id * 104_729 + 17,
        )
        return AuthenticatedEvidenceParticipant(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            session_id=self.session_id(label),
            signer=self.setups["normal"].signer(
                signer_id, nonce_pair=nonce_pair
            ),
            identity=kwargs.pop("identity", self.identities[signer_id]),
            roster=kwargs.pop("roster", self.roster),
            **self.evidence_fields(),
            **kwargs,
        )

    def outcome_coordinator(self, label, **kwargs):
        return AuthenticatedOutcomeCoordinator(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            vault_id=VAULT_ID,
            p0_cents=9_000_000,
            steps=STEPS,
            session_id=self.session_id(label),
            identity=kwargs.pop("identity", self.identities[0]),
            roster=kwargs.pop("roster", self.roster),
            **kwargs,
        )

    def outcome_participant(self, label, signer_id=1, **kwargs):
        return AuthenticatedOutcomeParticipant(
            tier="normal",
            public=self.setups["normal"].public,
            tier_pubkeys=self.tier_pubkeys,
            signer_ids=SELECTED,
            vault_id=VAULT_ID,
            p0_cents=9_000_000,
            steps=STEPS,
            session_id=self.session_id(label),
            share=self.setups["normal"].share(signer_id),
            identity=kwargs.pop("identity", self.identities[signer_id]),
            roster=kwargs.pop("roster", self.roster),
            nonce_pairs_by_step={
                step: (
                    500_000 + step * 10_007 + signer_id * 101,
                    900_000 + step * 20_011 + signer_id * 103,
                )
                for step in STEPS
            },
            **kwargs,
        )

    def reshare_participant(self, signer_id=1, **kwargs):
        return AuthenticatedReshareParticipant(
            self.setups["normal"].public, 1,
            self.setups["normal"].share(signer_id),
            kwargs.pop("identity", self.identities[signer_id]),
            kwargs.pop("roster", self.roster),
            **kwargs,
        )

    def quarantined_endpoint(self, participant_id):
        """Genesis endpoint whose anchor is already at epoch 1."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        anchor = RosterAnchor.create_for_genesis(
            os.path.join(tmp.name, "roster-anchor.json"), self.roster
        )
        anchor.observe(
            1, self.successor_roster.digest,
            chain_digest(
                self.roster.digest,
                (encode_certificate(self.certificate_1),),
            ),
            genesis_digest=self.roster.digest,
        )
        endpoint = AuthEndpoint(
            self.identities[participant_id], self.roster,
            roster_anchor=anchor,
        )
        self.assertTrue(endpoint.roster_recovery_required)
        return endpoint


class SuppliedEndpointTests(AdapterEndpointFixture):
    def test_signing_adapters_use_supplied_endpoint(self):
        coordinator_endpoint = self.endpoint(0)
        participant_endpoint = self.endpoint(1)
        coordinator_side = self.signing_coordinator(
            "supplied-signing", endpoint=coordinator_endpoint
        )
        participant = self.signing_participant(
            "supplied-signing", endpoint=participant_endpoint
        )
        self.assertIs(coordinator_side.endpoint, coordinator_endpoint)
        self.assertIs(participant.endpoint, participant_endpoint)

    def test_dkg_adapters_use_supplied_endpoint(self):
        session_id = self.session_id("supplied-dkg")
        coordinator_endpoint = self.endpoint(0)
        participant_endpoint = self.endpoint(1)
        coordinator_side = AuthenticatedDkgCoordinator(
            DkgCoordinator(
                "normal", session_id, TRANSPORT_PUBKEYS,
                deadline=2_000.0, clock=lambda: 1_000.0,
            ),
            self.identities[0], self.roster,
            endpoint=coordinator_endpoint,
        )
        participant = AuthenticatedDkgParticipant(
            DkgParticipantEndpoint(
                1, "normal", session_id, TRANSPORT_PUBKEYS,
                TRANSPORT_SECRETS[1],
                coefficients=tuple(
                    1_000_000 + 101 + j * 10_007 + j * 131
                    for j in range(5)
                ),
            ),
            self.identities[1], self.roster,
            endpoint=participant_endpoint,
        )
        self.assertIs(coordinator_side.endpoint, coordinator_endpoint)
        self.assertIs(participant.endpoint, participant_endpoint)

    def test_evidence_adapters_use_supplied_endpoint(self):
        coordinator_endpoint = self.endpoint(0)
        participant_endpoint = self.endpoint(1)
        coordinator_side = self.evidence_coordinator(
            "supplied-evidence", endpoint=coordinator_endpoint
        )
        participant = self.evidence_participant(
            "supplied-evidence", endpoint=participant_endpoint
        )
        self.assertIs(coordinator_side.endpoint, coordinator_endpoint)
        self.assertIs(participant.endpoint, participant_endpoint)

    def test_outcome_adapters_use_supplied_endpoint(self):
        coordinator_endpoint = self.endpoint(0)
        participant_endpoint = self.endpoint(1)
        coordinator_side = self.outcome_coordinator(
            "supplied-outcome", endpoint=coordinator_endpoint
        )
        participant = self.outcome_participant(
            "supplied-outcome", endpoint=participant_endpoint
        )
        self.assertIs(coordinator_side.endpoint, coordinator_endpoint)
        self.assertIs(participant.endpoint, participant_endpoint)

    def test_reshare_participant_uses_supplied_endpoint(self):
        endpoint = self.endpoint(1)
        participant = self.reshare_participant(endpoint=endpoint)
        self.assertIs(participant.endpoint, endpoint)

    def test_default_endpoint_is_fresh_each_time(self):
        first = self.signing_participant("default-endpoint")
        second = self.signing_participant("default-endpoint", seed=8)
        self.assertIsNot(first.endpoint, second.endpoint)
        for adapter in (first, second):
            self.assertEqual(adapter.endpoint.participant_id, 1)
            self.assertEqual(
                adapter.endpoint.identity_pubkey,
                self.identities[1].pubkey,
            )
            self.assertEqual(
                adapter.endpoint.roster.digest, self.roster.digest
            )
            self.assertFalse(adapter.endpoint.roster_recovery_required)


class RefusalTests(AdapterEndpointFixture):
    def test_non_endpoint_refused(self):
        with self.assertRaisesRegex(
            AuthTransportError, "endpoint must be an AuthEndpoint"
        ):
            self.signing_participant(
                "bad-endpoint", endpoint=b"not an endpoint"
            )
        with self.assertRaisesRegex(
            ReshareTransportError, "endpoint must be an AuthEndpoint"
        ):
            self.reshare_participant(endpoint=object())
        # Evidence: the endpoint refusal comes before session
        # preparation, so it wins even with the session fields as
        # supplied here.
        with self.assertRaisesRegex(
            AuthTransportError, "endpoint must be an AuthEndpoint"
        ):
            self.evidence_coordinator(
                "bad-endpoint", endpoint="endpoint?"
            )

    def test_participant_id_mismatch_refused(self):
        with self.assertRaisesRegex(
            AuthTransportError, "does not match identity participant"
        ):
            self.signing_participant(
                "id-mismatch", endpoint=self.endpoint(2)
            )
        with self.assertRaisesRegex(
            ReshareTransportError, "does not match identity participant"
        ):
            self.reshare_participant(endpoint=self.endpoint(2))

    def test_same_id_different_identity_key_refused(self):
        other = identity(1, generation=9)
        endpoint = AuthEndpoint(other, self.roster)
        with self.assertRaisesRegex(
            AuthTransportError, "identity key does not match"
        ):
            self.signing_participant("key-mismatch", endpoint=endpoint)
        # And the reverse: the adapter identity is the other key
        # while the endpoint holds the roster-pinned one.
        with self.assertRaisesRegex(
            AuthTransportError, "identity key does not match"
        ):
            self.signing_participant(
                "key-mismatch-reverse", identity=other,
                endpoint=self.endpoint(1),
            )

    def test_roster_digest_mismatch_refused_both_directions(self):
        # Endpoint pinned to the successor roster, adapter handed
        # the genesis roster.
        successor_endpoint = AuthEndpoint(
            self.identities[2], self.successor_roster, roster_epoch=1
        )
        with self.assertRaisesRegex(
            AuthTransportError, "split roster"
        ):
            self.signing_participant(
                "split-roster", signer_id=2, endpoint=successor_endpoint
            )
        # Endpoint pinned to genesis, adapter handed the successor.
        with self.assertRaisesRegex(
            AuthTransportError, "split roster"
        ):
            self.signing_participant(
                "split-roster-reverse", signer_id=2,
                roster=self.successor_roster, endpoint=self.endpoint(2),
            )
        with self.assertRaisesRegex(
            ReshareTransportError, "split roster"
        ):
            self.reshare_participant(
                signer_id=2, endpoint=successor_endpoint
            )

    def test_quarantined_endpoint_refused_signing_participant(self):
        with self.assertRaisesRegex(
            AuthTransportError, "quarantined"
        ):
            self.signing_participant(
                "quarantined", endpoint=self.quarantined_endpoint(1)
            )

    def test_quarantined_endpoint_refused_reshare(self):
        with self.assertRaisesRegex(
            ReshareTransportError, "quarantined"
        ):
            self.reshare_participant(
                endpoint=self.quarantined_endpoint(1)
            )

    def test_quarantined_endpoint_refused_outcome_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            burn_store_path = os.path.join(tmp, "burn-store.json")
            with self.assertRaisesRegex(
                AuthTransportError, "quarantined"
            ):
                self.outcome_participant(
                    "quarantined-outcome",
                    endpoint=self.quarantined_endpoint(1),
                    burn_store_path=burn_store_path,
                )
            # Refused before any burn-store side effect.
            self.assertFalse(os.path.exists(burn_store_path))
        with self.assertRaisesRegex(AuthTransportError, "quarantined"):
            self.evidence_coordinator(
                "quarantined-evidence",
                endpoint=self.quarantined_endpoint(0),
            )

    def test_garbage_identity_and_roster_refused(self):
        with self.assertRaisesRegex(
            AuthTransportError, "identity must be an Identity"
        ):
            self.signing_participant(
                "garbage-identity", identity="identity?",
                endpoint=self.endpoint(1),
            )
        with self.assertRaisesRegex(
            AuthTransportError, "roster must be a Roster"
        ):
            self.signing_participant(
                "garbage-roster", roster=None,
                endpoint=self.endpoint(1),
            )
        with self.assertRaisesRegex(
            ReshareTransportError, "identity must be an Identity"
        ):
            self.reshare_participant(identity=b"identity?")
        with self.assertRaisesRegex(
            AuthTransportError, "roster must be a Roster"
        ):
            self.evidence_coordinator(
                "garbage-roster-evidence", roster="roster?"
            )


class RotatedSessionTests(AdapterEndpointFixture):
    def connect(self, coordinator_side, participant, relay):
        signer_id = participant.signer_id
        (hello,) = relay.transmit(
            f"signer{signer_id}->coordinator",
            participant.begin_handshake(
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(),
            ),
        )
        pending, response = coordinator_side.begin_handshake(
            hello, ephemeral_secret=self.ephemeral_secret(),
            aux_rand=AUX_ZERO,
        )
        (response,) = relay.transmit(
            f"coordinator->signer{signer_id}", response
        )
        (confirm,) = relay.transmit(
            f"signer{signer_id}->coordinator",
            participant.accept_response(response, aux_rand=AUX_ZERO),
        )
        channel, finished = coordinator_side.finish_handshake(
            pending, confirm
        )
        (finished,) = relay.transmit(
            f"coordinator->signer{signer_id}", finished
        )
        participant.accept_finished(finished)
        self.assertEqual(channel.peer_id, signer_id)
        return channel

    def test_rotated_endpoints_run_full_signing_session(self):
        # Durable endpoints for the coordinator and every signer;
        # signer 1 self-rotates, everyone else adopts the same
        # certificate between sessions.
        endpoints = {pid: self.endpoint(pid) for pid in range(6)}
        for pid, endpoint in endpoints.items():
            if pid == 1:
                endpoint.apply_roster_rotation(
                    self.certificate_1,
                    new_identity=self.new_identity_1,
                )
            else:
                endpoint.apply_roster_rotation(self.certificate_1)
            self.assertEqual(endpoint.roster_epoch, 1)
            self.assertEqual(
                endpoint.roster.digest, self.successor_roster.digest
            )
        self.assertEqual(
            endpoints[1].identity_pubkey, self.new_identity_1.pubkey
        )

        label = "rotated-session"
        coordinator_side = self.signing_coordinator(
            label, roster=self.successor_roster,
            endpoint=endpoints[0],
        )
        participants = {
            signer_id: self.signing_participant(
                label, signer_id=signer_id,
                identity=(
                    self.new_identity_1 if signer_id == 1
                    else self.identities[signer_id]
                ),
                roster=self.successor_roster,
                endpoint=endpoints[signer_id],
            )
            for signer_id in SELECTED
        }
        for signer_id, participant in participants.items():
            self.assertIs(participant.endpoint, endpoints[signer_id])

        relay = EmulatedRelay()
        channels = {
            signer_id: self.connect(
                coordinator_side, participants[signer_id], relay
            )
            for signer_id in SELECTED
        }
        self.assertEqual(
            coordinator_side.connected_signer_ids, SELECTED
        )
        round2_wire = None
        for signer_id in SELECTED:
            (frame,) = relay.transmit(
                f"signer{signer_id}->coordinator",
                participants[signer_id].commitment_frame(),
            )
            reply = coordinator_side.receive_frame(
                channels[signer_id], frame
            )
            if reply is not None:
                round2_wire = reply
        self.assertIsNotNone(round2_wire)

        def broadcast(wire):
            frames = {}
            for signer_id in SELECTED:
                (frame,) = relay.transmit(
                    f"coordinator->signer{signer_id}",
                    coordinator_side.frame_for(signer_id, wire),
                )
                frames[signer_id] = frame
            return frames

        round2_frames = broadcast(round2_wire)
        result_wire = None
        for signer_id in SELECTED:
            (partial_frame,) = relay.transmit(
                f"signer{signer_id}->coordinator",
                participants[signer_id].receive_round2_frame(
                    round2_frames[signer_id]
                ),
            )
            reply = coordinator_side.receive_frame(
                channels[signer_id], partial_frame
            )
            if reply is not None:
                result_wire = reply
        self.assertIsNotNone(result_wire)
        self.assertEqual(coordinator_side.coordinator.state, "complete")
        result_frames = broadcast(result_wire)
        for signer_id in SELECTED:
            wire = participants[signer_id].receive_result_frame(
                result_frames[signer_id]
            )
            message = coordinator.decode_message(wire)
            self.assertEqual(message["type"], "result")
            signature = bytes.fromhex(message["payload"]["signature"])
            self.assertTrue(
                bip340.schnorr_verify(
                    self.setups["normal"].public.group_pubkey,
                    MESSAGE_HASH, signature,
                )
            )

        # The retired identity, on the genesis roster with a fresh
        # endpoint, can no longer join the rotated coordinator.
        retired = self.signing_participant("retired-identity", seed=9)
        with self.assertRaises(HandshakeError):
            hello = retired.begin_handshake(
                context_id=self.context_id(),
                ephemeral_secret=self.ephemeral_secret(),
            )
            pending, response = coordinator_side.begin_handshake(
                hello, ephemeral_secret=self.ephemeral_secret(),
                aux_rand=AUX_ZERO,
            )
            confirm = retired.accept_response(
                response, aux_rand=AUX_ZERO
            )
            coordinator_side.finish_handshake(pending, confirm)
        self.assertEqual(
            coordinator_side.connected_signer_ids, SELECTED
        )

    def test_endpoint_reused_sequentially_across_sessions(self):
        coordinator_endpoint = self.endpoint(0)
        participant_endpoint = self.endpoint(1)
        first_ephemeral = self.ephemeral_secret()
        for round_number, seed in enumerate((11, 12)):
            label = f"sequential-reuse-{round_number}"
            coordinator_side = self.signing_coordinator(
                label, endpoint=coordinator_endpoint
            )
            participant = self.signing_participant(
                label, seed=seed, endpoint=participant_endpoint
            )
            self.assertIs(
                coordinator_side.endpoint, coordinator_endpoint
            )
            self.assertIs(participant.endpoint, participant_endpoint)
            hello = participant.begin_handshake(
                context_id=self.context_id(),
                ephemeral_secret=(
                    first_ephemeral if round_number == 0
                    else self.ephemeral_secret()
                ),
            )
            pending, response = coordinator_side.begin_handshake(
                hello, ephemeral_secret=self.ephemeral_secret(),
                aux_rand=AUX_ZERO,
            )
            confirm = participant.accept_response(
                response, aux_rand=AUX_ZERO
            )
            channel, finished = coordinator_side.finish_handshake(
                pending, confirm
            )
            participant.accept_finished(finished)
            self.assertEqual(channel.peer_id, 1)
            self.assertEqual(participant.channel.peer_id, 0)
            channel.close()
            participant.channel.close()
            # Adapters dropped; the endpoints (and their identity)
            # carry on to the next session.
            del coordinator_side, participant, pending, channel
        self.assertEqual(participant_endpoint.participant_id, 1)
        self.assertEqual(
            participant_endpoint.identity_pubkey,
            self.identities[1].pubkey,
        )
        # Ephemeral-reuse tracking is the durable endpoint's: the
        # first session's ephemeral secret is still refused.
        participant = self.signing_participant(
            "sequential-reuse-replay", seed=13,
            endpoint=participant_endpoint,
        )
        with self.assertRaisesRegex(
            AuthTransportError, "ephemeral key reuse refused"
        ):
            participant.begin_handshake(
                context_id=self.context_id(),
                ephemeral_secret=first_ephemeral,
            )


if __name__ == "__main__":
    unittest.main()

"""Tests for the DKG transport/session layer (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (separate DKG per tier:
normal 5-of-7, stress 6-of-7, fallback 4-of-7, no party holding the
group secret). The DKG is driven only through wire bytes:
coordinator and participant endpoints are separate objects and every
hop is encoded/decoded, as an authenticated transport would carry
it. Round 2 shares must never appear in plaintext on the wire, the
coordinator must be unable to decrypt them, replay/misbound junk
must be rejected without disturbing the session, and authenticated
equivocation or an invalid round 1 must abort naming the
participant. Deterministic coefficients and small injected
transport/ephemeral secrets are test fixtures only (the pure-Python
affine curve arithmetic is slow); the default secure-randomness
path is exercised for transport keys and share encryption.
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import dkg_transport  # noqa: E402
import frost  # noqa: E402
from dkg import DkgAbortError, DkgResult, run_dkg  # noqa: E402
from dkg_transport import (  # noqa: E402
    DkgCoordinator,
    DkgParticipantEndpoint,
    DkgTransportError,
    MessageRejected,
    SessionAborted,
    WireError,
    decode_message,
    encode_complaint,
    encode_message,
    encode_reveal,
    encode_verdict_digest,
    encode_round1_transcript,
    generate_transport_keypair,
    participant_set_digest,
    transcript_digest,
    verdict_digest,
    transport_pubkey_from_secret,
)
from frost import threshold_sign  # noqa: E402

PARTICIPANT_IDS = tuple(range(1, 8))
MESSAGE_HASH = hashlib.sha256(b"SATD DKG transport test message").digest()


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
SET_DIGEST = participant_set_digest(TRANSPORT_PUBKEYS)


def session_id(label):
    return hashlib.sha256(f"SATD DKG transport session {label}".encode()).digest()


def ephemeral_secrets(sender_id):
    return {
        recipient_id: 0xE0_0000 + sender_id * 10_729 + recipient_id * 7_919
        for recipient_id in PARTICIPANT_IDS
    }


def share_value(coefficients, sender_id, recipient_id):
    """f_sender(recipient_id) from the injected fixture coefficients."""
    value = 0
    for coefficient in reversed(coefficients[sender_id - 1]):
        value = (value * recipient_id + coefficient) % frost._N
    return value


def nonce_pairs(seed, signer_ids):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


class FakeClock:
    def __init__(self, now=1_000.0):
        self.now = now

    def __call__(self):
        return self.now


def mutate_wire(wire, mutate):
    message = json.loads(json.dumps(decode_message(wire)))
    mutate(message)
    return encode_message(message)


def drive_dkg(tier, coefficients, label):
    """One full honest DKG driven only through wire bytes."""
    sid = session_id(label)
    clock = FakeClock()
    coordinator = DkgCoordinator(
        tier, sid, TRANSPORT_PUBKEYS, deadline=2_000.0, clock=clock
    )
    endpoints = {
        participant_id: DkgParticipantEndpoint(
            participant_id, tier, sid, TRANSPORT_PUBKEYS,
            TRANSPORT_SECRETS[participant_id],
            coefficients=coefficients[participant_id - 1],
        )
        for participant_id in PARTICIPANT_IDS
    }
    round1_wires = {
        participant_id: endpoints[participant_id].round1_wire()
        for participant_id in PARTICIPANT_IDS
    }
    round1_returns = {}
    transcript_wire = None
    for participant_id in PARTICIPANT_IDS:
        result = coordinator.receive_round1(
            participant_id, round1_wires[participant_id]
        )
        round1_returns[participant_id] = result
        if result is not None:
            transcript_wire = result
    transcript_returns = {
        participant_id: endpoints[participant_id].receive_transcript(
            transcript_wire
        )
        for participant_id in PARTICIPANT_IDS
    }
    share_wires = {
        sender_id: endpoints[sender_id].produce_share_wires(
            ephemeral_secrets(sender_id)
        )
        for sender_id in PARTICIPANT_IDS
    }
    deliveries = {}
    for sender_id in PARTICIPANT_IDS:
        for recipient_id in PARTICIPANT_IDS:
            deliveries[(sender_id, recipient_id)] = coordinator.receive_share(
                sender_id, share_wires[sender_id][recipient_id]
            )
    share_returns = {}
    for sender_id in PARTICIPANT_IDS:
        for recipient_id in PARTICIPANT_IDS:
            delivery = deliveries[(sender_id, recipient_id)]
            share_returns[(sender_id, recipient_id)] = endpoints[
                delivery.recipient_id
            ].receive_share(sender_id, delivery.wire)
    # Verdict-digest agreement: every participant broadcasts its
    # digest to every peer, with a coordinator copy, and only
    # then finalizes.
    verdict_wires = {
        participant_id: endpoints[participant_id].verdict_digest_wire()
        for participant_id in PARTICIPANT_IDS
    }
    verdict_returns = {}
    for sender_id in PARTICIPANT_IDS:
        verdict_returns[("coordinator", sender_id)] = (
            coordinator.receive_verdict_digest(
                sender_id, verdict_wires[sender_id]
            )
        )
        for recipient_id in PARTICIPANT_IDS:
            if recipient_id == sender_id:
                continue
            verdict_returns[(sender_id, recipient_id)] = endpoints[
                recipient_id
            ].receive_verdict_digest(sender_id, verdict_wires[sender_id])
    finalized = {
        participant_id: endpoints[participant_id].finalize()
        for participant_id in PARTICIPANT_IDS
    }
    return {
        "session_id": sid,
        "clock": clock,
        "coordinator": coordinator,
        "endpoints": endpoints,
        "round1_wires": round1_wires,
        "round1_returns": round1_returns,
        "transcript_wire": transcript_wire,
        "transcript_returns": transcript_returns,
        "share_wires": share_wires,
        "deliveries": deliveries,
        "share_returns": share_returns,
        "verdict_wires": verdict_wires,
        "verdict_returns": verdict_returns,
        "finalized": finalized,
    }


class DkgTransportFixture(unittest.TestCase):
    """One honest normal-tier DKG over wire bytes, shared by the tests.

    Negative tests build fresh coordinators/endpoints from the
    fixture wires (same session binding), so the expensive public
    proof verifications hit the memoized public arithmetic.
    """

    @classmethod
    def setUpClass(cls):
        cls.session = drive_dkg("normal", NORMAL_COEFFICIENTS, "fixture-normal")
        cls.in_process = run_dkg(
            5, 7, coefficients_by_participant=NORMAL_COEFFICIENTS
        )

    def fresh_coordinator(self, clock=None, deadline=2_000.0):
        return DkgCoordinator(
            "normal", self.session["session_id"], TRANSPORT_PUBKEYS,
            deadline=deadline, clock=clock or FakeClock(),
        )

    def fresh_endpoint(self, participant_id):
        return DkgParticipantEndpoint(
            participant_id, "normal", self.session["session_id"],
            TRANSPORT_PUBKEYS, TRANSPORT_SECRETS[participant_id],
            coefficients=NORMAL_COEFFICIENTS[participant_id - 1],
        )

    def drive_coordinator_to_round2(self, coordinator):
        transcript = None
        for participant_id in PARTICIPANT_IDS:
            result = coordinator.receive_round1(
                participant_id, self.session["round1_wires"][participant_id]
            )
            if result is not None:
                transcript = result
        return transcript

    def crafted_transcript_for(self, endpoint):
        """Honest transcript carrying this fresh endpoint's own round 1.

        The other entries are the fixture broadcasts (same injected
        coefficients, so the same commitments and shares); only the
        endpoint's own entry is replaced, because its proof nonce --
        and therefore its round 1 wire -- is fresh.
        """
        messages = []
        for participant_id in PARTICIPANT_IDS:
            if participant_id == endpoint.participant_id:
                wire = endpoint.round1_wire()
            else:
                wire = self.session["round1_wires"][participant_id]
            decoded = decode_message(wire)
            messages.append(
                dkg_transport._commitment_message_from_payload(
                    participant_id, decoded["payload"]
                )
            )
        return encode_round1_transcript(
            self.session["session_id"], "normal", SET_DIGEST, messages
        )

    def endpoint_with_transcript(self, participant_id):
        endpoint = self.fresh_endpoint(participant_id)
        endpoint.round1_wire()
        self.assertTrue(
            endpoint.receive_transcript(self.crafted_transcript_for(endpoint))
        )
        return endpoint

    def agree_verdict_digests(self, endpoint, skip=()):
        """Produce endpoint's digest; feed agreeing peer digests.

        The crafted peer wires carry this endpoint's own digest
        value, simulating peers who judged the same adjudication
        transcript (the full all-to-all exchange is drive_dkg).
        """
        own_wire = endpoint.verdict_digest_wire()
        for peer_id in PARTICIPANT_IDS:
            if peer_id == endpoint.participant_id or peer_id in skip:
                continue
            wire = encode_verdict_digest(
                self.session["session_id"], "normal", SET_DIGEST,
                endpoint.commitments_digest, endpoint.verdict_digest,
                peer_id,
            )
            self.assertTrue(endpoint.receive_verdict_digest(peer_id, wire))
        return own_wire


class HappyPathTests(DkgTransportFixture):
    def test_normal_5_of_7_over_wire_bytes_only(self):
        run = self.session
        coordinator = run["coordinator"]
        self.assertEqual(coordinator.state, "complete")
        self.assertEqual(coordinator.missing_participants, ())
        # Transcript only issued on the last round 1 broadcast.
        for participant_id in PARTICIPANT_IDS[:-1]:
            self.assertIsNone(run["round1_returns"][participant_id])
        self.assertEqual(
            run["round1_returns"][7], run["transcript_wire"]
        )
        transcript = decode_message(run["transcript_wire"])
        self.assertEqual(transcript["type"], "round1_transcript")
        self.assertEqual(transcript["tier"], "normal")
        self.assertEqual(transcript["threshold"], 5)
        self.assertEqual(transcript["participant_count"], 7)
        self.assertEqual(
            transcript["participant_set_digest"], SET_DIGEST.hex()
        )
        self.assertEqual(
            [e["participant_id"] for e in transcript["payload"]["entries"]],
            list(PARTICIPANT_IDS),
        )
        entries = [
            dkg_transport._commitment_message_from_payload(
                entry["participant_id"], entry
            )
            for entry in transcript["payload"]["entries"]
        ]
        self.assertEqual(
            transcript["payload"]["transcript_digest"],
            transcript_digest(
                run["session_id"], "normal", SET_DIGEST, entries
            ).hex(),
        )
        self.assertEqual(
            coordinator.transcript_digest.hex(),
            transcript["payload"]["transcript_digest"],
        )
        self.assertTrue(all(run["transcript_returns"].values()))
        self.assertTrue(all(run["share_returns"].values()))
        # Deliveries route to the addressed recipient; only the last
        # routed share completes the session.
        for (sender_id, recipient_id), delivery in run["deliveries"].items():
            self.assertEqual(delivery.recipient_id, recipient_id)
            self.assertEqual(
                delivery.wire, run["share_wires"][sender_id][recipient_id]
            )
            self.assertEqual(
                delivery.session_complete,
                (sender_id, recipient_id) == (7, 7),
            )
        # The coordinator retained only share wire hashes.
        self.assertEqual(len(coordinator.share_hashes), 49)
        for (sender_id, recipient_id), wire_hash in (
            coordinator.share_hashes.items()
        ):
            self.assertEqual(
                wire_hash,
                hashlib.sha256(
                    run["share_wires"][sender_id][recipient_id]
                ).digest(),
            )
        # Every participant derives identical public parameters and
        # the same share as the in-process DKG with the same
        # injected coefficients.
        public = run["finalized"][1][1]
        for participant_id in PARTICIPANT_IDS:
            share, derived = run["finalized"][participant_id]
            self.assertEqual(derived, public)
            self.assertEqual(derived, self.in_process.public)
            self.assertEqual(share, self.in_process.share(participant_id))
            self.assertTrue(run["endpoints"][participant_id].is_finalized)
        # The resulting shares sign through the FROST path and the
        # aggregate is an ordinary BIP340 signature.
        setup = DkgResult(
            public=public,
            shares=tuple(
                run["finalized"][participant_id][0]
                for participant_id in PARTICIPANT_IDS
            ),
        )
        signature = threshold_sign(
            setup, (1, 2, 3, 4, 5), MESSAGE_HASH,
            nonce_pairs=nonce_pairs(71, (1, 2, 3, 4, 5)),
        )
        self.assertTrue(
            bip340.schnorr_verify(public.group_pubkey, MESSAGE_HASH, signature)
        )

    def test_share_plaintext_and_transport_secrets_never_on_wire(self):
        for sender_id in PARTICIPANT_IDS:
            for recipient_id in PARTICIPANT_IDS:
                wire = self.session["share_wires"][sender_id][recipient_id]
                value = share_value(NORMAL_COEFFICIENTS, sender_id, recipient_id)
                self.assertNotIn(value.to_bytes(32, "big"), wire)
                self.assertNotIn(f"{value:064x}".encode(), wire)
                payload = decode_message(wire)["payload"]
                self.assertEqual(
                    set(payload), {"ephemeral_pubkey", "ciphertext", "mac"}
                )
        for participant_id in PARTICIPANT_IDS:
            secret = TRANSPORT_SECRETS[participant_id]
            for wire in (
                self.session["round1_wires"][participant_id],
                self.session["share_wires"][participant_id][participant_id],
            ):
                self.assertNotIn(secret.to_bytes(32, "big"), wire)
                self.assertNotIn(f"{secret:064x}".encode(), wire)
        # The coordinator's retained state holds no share plaintext.
        retained = repr(self.session["coordinator"].share_hashes)
        for sender_id in PARTICIPANT_IDS:
            value = share_value(NORMAL_COEFFICIENTS, sender_id, 1)
            self.assertNotIn(f"{value:064x}", retained)

    def test_default_random_transport_keys_and_share_encryption(self):
        secret_a, pubkey_a = generate_transport_keypair()
        secret_b, pubkey_b = generate_transport_keypair()
        self.assertNotEqual(secret_a, secret_b)
        self.assertEqual(transport_pubkey_from_secret(secret_a), pubkey_a)
        # A large, random-looking share value under a fresh ephemeral
        # secret (the production default path) round-trips and never
        # appears in plaintext; the wrong transport secret fails MAC.
        value = int.from_bytes(
            hashlib.sha256(b"SATD transport encryption fixture").digest(),
            "big",
        ) % (frost._N - 1) + 1
        import secrets as secrets_module

        wire = dkg_transport._encrypt_share_value(
            value,
            session_id=session_id("encryption"),
            tier="normal",
            set_digest=SET_DIGEST,
            sender_id=1,
            recipient_id=2,
            recipient_pubkey=pubkey_b,
            ephemeral_secret=secrets_module.randbelow(frost._N - 1) + 1,
        )
        self.assertNotIn(value.to_bytes(32, "big"), wire)
        self.assertNotIn(f"{value:064x}".encode(), wire)
        message = decode_message(wire)
        self.assertEqual(
            dkg_transport._decrypt_share_message(
                message, transport_secret=secret_b, recipient_pubkey=pubkey_b
            ),
            value,
        )
        with self.assertRaises(MessageRejected):
            dkg_transport._decrypt_share_message(
                message, transport_secret=secret_a, recipient_pubkey=pubkey_b
            )

    def test_exact_duplicates_idempotent_including_after_completion(self):
        coordinator = self.fresh_coordinator()
        transcript = self.drive_coordinator_to_round2(coordinator)
        self.assertEqual(transcript, self.session["transcript_wire"])
        # Exact duplicate round 1 after round 2 opens: same transcript.
        self.assertEqual(
            coordinator.receive_round1(1, self.session["round1_wires"][1]),
            transcript,
        )
        for sender_id in PARTICIPANT_IDS:
            for recipient_id in PARTICIPANT_IDS:
                coordinator.receive_share(
                    sender_id,
                    self.session["share_wires"][sender_id][recipient_id],
                )
        self.assertEqual(coordinator.state, "complete")
        duplicate = coordinator.receive_share(
            1, self.session["share_wires"][1][2]
        )
        self.assertTrue(duplicate.session_complete)
        self.assertEqual(duplicate.recipient_id, 2)
        # Conflicting duplicates after completion are rejected and
        # cannot un-route shares or change the completed state.
        conflicting_share = mutate_wire(
            self.session["share_wires"][1][2],
            lambda m: m["payload"].__setitem__(
                "ciphertext", "00" * 32
            ),
        )
        with self.assertRaises(MessageRejected):
            coordinator.receive_share(1, conflicting_share)
        rival_round1 = self.fresh_endpoint(1).round1_wire()
        with self.assertRaises(MessageRejected):
            coordinator.receive_round1(1, rival_round1)
        self.assertEqual(coordinator.state, "complete")

    def test_participant_set_digest_binds_ids_and_transport_keys(self):
        self.assertEqual(participant_set_digest(TRANSPORT_PUBKEYS), SET_DIGEST)
        altered = dict(TRANSPORT_PUBKEYS)
        altered[7] = transport_pubkey_from_secret(0x5EED_9999)
        self.assertNotEqual(participant_set_digest(altered), SET_DIGEST)
        with self.assertRaises(DkgTransportError):
            participant_set_digest({1: TRANSPORT_PUBKEYS[1]})


class CoordinatorRejectionTests(DkgTransportFixture):
    """Rejected junk must not disturb (or abort) the session."""

    def test_misbound_sender_and_early_junk_rejected_then_honest(self):
        coordinator = self.fresh_coordinator()
        honest = self.session["round1_wires"][1]
        cases = [
            # Replay from another session.
            (1, mutate_wire(
                honest,
                lambda m: m.__setitem__(
                    "session_id", session_id("elsewhere").hex()
                ),
            )),
            # Cross-tier relabel (threshold follows the tier).
            (1, mutate_wire(
                honest,
                lambda m: (m.__setitem__("tier", "fallback"),
                           m.__setitem__("threshold", 4)),
            )),
            # Different participant set / transport keys.
            (1, mutate_wire(
                honest,
                lambda m: m.__setitem__(
                    "participant_set_digest", "11" * 32
                ),
            )),
            # Claimed sender 1, transport-authenticated as participant 2.
            (2, honest),
            # Sender outside the participant set.
            (8, mutate_wire(honest, lambda m: m.__setitem__("sender_id", 8))),
        ]
        for authenticated_id, wire in cases:
            with self.assertRaises(MessageRejected):
                coordinator.receive_round1(authenticated_id, wire)
            self.assertEqual(coordinator.state, "collecting_round1")
            self.assertEqual(
                coordinator.missing_participants, PARTICIPANT_IDS
            )
        # A share before the transcript exists is early junk.
        with self.assertRaises(MessageRejected):
            coordinator.receive_share(1, self.session["share_wires"][1][2])
        # A transcript sent to the coordinator is not accepted input.
        with self.assertRaises(MessageRejected):
            coordinator.receive(1, self.session["transcript_wire"])
        self.assertEqual(coordinator.state, "collecting_round1")
        # The honest broadcast is still accepted afterwards.
        self.assertIsNone(coordinator.receive_round1(1, honest))
        self.assertEqual(
            coordinator.missing_participants, (2, 3, 4, 5, 6, 7)
        )

    def test_off_curve_ephemeral_share_rejected_then_honest(self):
        coordinator = self.fresh_coordinator()
        self.drive_coordinator_to_round2(coordinator)
        bad_x = next(x for x in range(1, 1000) if bip340._lift_x(x) is None)
        bad_wire = mutate_wire(
            self.session["share_wires"][1][2],
            lambda m: m["payload"].__setitem__(
                "ephemeral_pubkey",
                (b"\x02" + bad_x.to_bytes(32, "big")).hex(),
            ),
        )
        with self.assertRaises(MessageRejected):
            coordinator.receive_share(1, bad_wire)
        self.assertEqual(coordinator.state, "collecting_round2")
        self.assertIn((1, 2), coordinator.missing_share_pairs)
        delivery = coordinator.receive_share(
            1, self.session["share_wires"][1][2]
        )
        self.assertEqual(delivery.recipient_id, 2)
        self.assertNotIn((1, 2), coordinator.missing_share_pairs)
        # A share to a recipient outside the set is rejected too.
        with self.assertRaises(MessageRejected):
            coordinator.receive_share(
                1,
                mutate_wire(
                    self.session["share_wires"][1][2],
                    lambda m: m.__setitem__("recipient_id", 8),
                ),
            )
        self.assertEqual(coordinator.state, "collecting_round2")

    def test_constructor_validation(self):
        sid = self.session["session_id"]
        duplicate_keys = dict(TRANSPORT_PUBKEYS)
        duplicate_keys[7] = duplicate_keys[6]
        bad_x = next(x for x in range(1, 1000) if bip340._lift_x(x) is None)
        off_curve = dict(TRANSPORT_PUBKEYS)
        off_curve[7] = b"\x02" + bad_x.to_bytes(32, "big")
        missing = {k: v for k, v in TRANSPORT_PUBKEYS.items() if k != 7}
        for pubkeys in (duplicate_keys, off_curve, missing):
            with self.assertRaises(DkgTransportError):
                DkgCoordinator("normal", sid, pubkeys, deadline=2_000.0)
        with self.assertRaises(DkgTransportError):  # unknown tier
            DkgCoordinator("extreme", sid, TRANSPORT_PUBKEYS, deadline=2_000.0)
        with self.assertRaises(DkgTransportError):  # short session id
            DkgCoordinator(
                "normal", b"short", TRANSPORT_PUBKEYS, deadline=2_000.0
            )
        with self.assertRaises(DkgTransportError):  # secret/key mismatch
            DkgParticipantEndpoint(
                1, "normal", sid, TRANSPORT_PUBKEYS,
                TRANSPORT_SECRETS[2],
                coefficients=NORMAL_COEFFICIENTS[0],
            )
        with self.assertRaises(DkgTransportError):  # not a participant
            DkgParticipantEndpoint(
                8, "normal", sid, TRANSPORT_PUBKEYS,
                TRANSPORT_SECRETS[1],
                coefficients=NORMAL_COEFFICIENTS[0],
            )


class CoordinatorAbortTests(DkgTransportFixture):
    """Attributable misbehavior aborts, naming the participant."""

    def test_equivocating_round1_aborts_naming_participant(self):
        coordinator = self.fresh_coordinator()
        self.assertIsNone(
            coordinator.receive_round1(1, self.session["round1_wires"][1])
        )
        self.assertIsNone(
            coordinator.receive_round1(1, self.session["round1_wires"][1])
        )
        rival = self.fresh_endpoint(1).round1_wire()
        self.assertNotEqual(rival, self.session["round1_wires"][1])
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_round1(1, rival)
        self.assertEqual(caught.exception.participant_id, 1)
        self.assertEqual(coordinator.state, "aborted")
        self.assertEqual(coordinator.culprit_participant_id, 1)
        self.assertIsNone(coordinator.transcript_wire)
        with self.assertRaises(MessageRejected):
            coordinator.receive_round1(2, self.session["round1_wires"][2])

    def test_invalid_round1_aborts_naming_participant(self):
        # Invalid proof of knowledge (response tampered).
        coordinator = self.fresh_coordinator()
        decoded = decode_message(self.session["round1_wires"][2])
        response = int(decoded["payload"]["proof"]["response"], 16)
        bad_proof = mutate_wire(
            self.session["round1_wires"][2],
            lambda m: m["payload"]["proof"].__setitem__(
                "response", f"{response + 1:064x}"
            ),
        )
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_round1(2, bad_proof)
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertEqual(coordinator.state, "aborted")
        # Wrong commitment count for the tier threshold.
        coordinator = self.fresh_coordinator()
        short = mutate_wire(
            self.session["round1_wires"][3],
            lambda m: m["payload"].__setitem__(
                "commitments", m["payload"]["commitments"][:4]
            ),
        )
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_round1(3, short)
        self.assertEqual(caught.exception.participant_id, 3)
        self.assertEqual(coordinator.state, "aborted")
        # Off-curve commitment point.
        coordinator = self.fresh_coordinator()
        bad_x = next(x for x in range(1, 1000) if bip340._lift_x(x) is None)

        def break_commitment(message):
            message["payload"]["commitments"][1] = (
                b"\x02" + bad_x.to_bytes(32, "big")
            ).hex()

        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_round1(
                4, mutate_wire(self.session["round1_wires"][4], break_commitment)
            )
        self.assertEqual(caught.exception.participant_id, 4)
        self.assertEqual(coordinator.state, "aborted")

    def test_equivocating_share_aborts_naming_sender(self):
        coordinator = self.fresh_coordinator()
        self.drive_coordinator_to_round2(coordinator)
        honest = self.session["share_wires"][1][2]
        delivery = coordinator.receive_share(1, honest)
        self.assertFalse(delivery.session_complete)
        # Exact duplicate is idempotent...
        self.assertEqual(coordinator.receive_share(1, honest), delivery)
        # ...but a second, different ciphertext to the same recipient
        # from the authenticated sender aborts.
        conflicting = mutate_wire(
            honest,
            lambda m: m["payload"].__setitem__(
                "ciphertext",
                f"{int(m['payload']['ciphertext'], 16) ^ 1:064x}",
            ),
        )
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_share(1, conflicting)
        self.assertEqual(caught.exception.participant_id, 1)
        self.assertEqual(coordinator.state, "aborted")
        self.assertEqual(coordinator.culprit_participant_id, 1)


class DeadlineTests(DkgTransportFixture):
    def test_dropout_in_round1_expires_naming_missing(self):
        clock = FakeClock()
        coordinator = self.fresh_coordinator(clock=clock, deadline=1_060.0)
        for participant_id in PARTICIPANT_IDS[:-1]:
            coordinator.receive_round1(
                participant_id, self.session["round1_wires"][participant_id]
            )
        clock.now = 1_061.0
        with self.assertRaises(MessageRejected):
            coordinator.receive_round1(7, self.session["round1_wires"][7])
        self.assertEqual(coordinator.state, "expired")
        self.assertEqual(coordinator.missing_participants, (7,))
        self.assertIn("7", coordinator.failure_reason)
        self.assertIsNone(coordinator.transcript_wire)

    def test_dropout_in_round2_expires_naming_missing(self):
        clock = FakeClock()
        coordinator = self.fresh_coordinator(clock=clock, deadline=1_060.0)
        self.drive_coordinator_to_round2(coordinator)
        for recipient_id in PARTICIPANT_IDS:
            coordinator.receive_share(
                1, self.session["share_wires"][1][recipient_id]
            )
        coordinator.receive_share(2, self.session["share_wires"][2][1])
        clock.now = 2_000.0
        self.assertTrue(coordinator.check_expiry())
        self.assertEqual(coordinator.state, "expired")
        self.assertEqual(
            coordinator.missing_participants, (2, 3, 4, 5, 6, 7)
        )
        self.assertIn((2, 7), coordinator.missing_share_pairs)
        self.assertIn((7, 1), coordinator.missing_share_pairs)
        self.assertNotIn((1, 1), coordinator.missing_share_pairs)
        self.assertIn("round 2", coordinator.failure_reason)


class EndpointTests(DkgTransportFixture):
    def test_forged_transcript_refused_without_burn_then_honest(self):
        endpoint = self.fresh_endpoint(3)
        # Transcript before publishing round 1: refused.
        with self.assertRaises(MessageRejected):
            endpoint.receive_transcript(self.session["transcript_wire"])
        endpoint.round1_wire()
        crafted = self.crafted_transcript_for(endpoint)
        cases = [
            # Fixture transcript: own commitment substituted (fresh
            # proof nonce), so the own-commitment check refuses it.
            self.session["transcript_wire"],
            # Tampered transcript digest.
            mutate_wire(
                crafted,
                lambda m: m["payload"].__setitem__(
                    "transcript_digest", "00" * 32
                ),
            ),
            # Wrong session binding.
            mutate_wire(
                crafted,
                lambda m: m.__setitem__(
                    "session_id", session_id("elsewhere").hex()
                ),
            ),
        ]
        # An entry with an invalid proof of knowledge, digest
        # recomputed to match the forged entries.
        messages = []
        for participant_id in PARTICIPANT_IDS:
            wire = (
                endpoint.round1_wire()
                if participant_id == 3
                else self.session["round1_wires"][participant_id]
            )
            decoded = decode_message(wire)
            message = dkg_transport._commitment_message_from_payload(
                participant_id, decoded["payload"]
            )
            if participant_id == 4:
                from dataclasses import replace

                message = replace(
                    message,
                    proof=replace(
                        message.proof,
                        response=message.proof.response + 1,
                    ),
                )
            messages.append(message)
        cases.append(
            encode_round1_transcript(
                self.session["session_id"], "normal", SET_DIGEST, messages
            )
        )
        for wire in cases:
            with self.assertRaises(MessageRejected):
                endpoint.receive_transcript(wire)
            self.assertFalse(endpoint.has_accepted_transcript)
            self.assertFalse(endpoint.has_produced_shares)
        # The honest transcript is still accepted and shares are
        # produced only now.
        self.assertTrue(endpoint.receive_transcript(crafted))
        self.assertFalse(endpoint.receive_transcript(crafted))
        share_wires = endpoint.produce_share_wires(ephemeral_secrets(3))
        self.assertEqual(set(share_wires), set(PARTICIPANT_IDS))
        # A different second transcript is refused.
        with self.assertRaises(MessageRejected):
            endpoint.receive_transcript(self.session["transcript_wire"])

    def test_share_junk_rejected_then_honest_shares_finalize(self):
        endpoint = self.endpoint_with_transcript(2)
        honest = self.session["share_wires"][1][2]
        cases = [
            # Addressed to another recipient.
            (1, self.session["share_wires"][1][3], MessageRejected),
            # Transport-authenticated sender mismatch.
            (3, honest, MessageRejected),
            # Replay from another session.
            (1, mutate_wire(
                honest,
                lambda m: m.__setitem__(
                    "session_id", session_id("elsewhere").hex()
                ),
            ), MessageRejected),
            # Cross-tier relabel.
            (1, mutate_wire(
                honest,
                lambda m: (m.__setitem__("tier", "fallback"),
                           m.__setitem__("threshold", 4)),
            ), MessageRejected),
            # Tampered ciphertext / MAC.
            (1, mutate_wire(
                honest,
                lambda m: m["payload"].__setitem__(
                    "ciphertext",
                    f"{int(m['payload']['ciphertext'], 16) ^ 1:064x}",
                ),
            ), MessageRejected),
            (1, mutate_wire(
                honest,
                lambda m: m["payload"].__setitem__("mac", "00" * 32),
            ), MessageRejected),
            # Sender outside the participant set.
            (8, mutate_wire(
                honest, lambda m: m.__setitem__("sender_id", 8)
            ), MessageRejected),
        ]
        for authenticated_id, wire, error in cases:
            with self.assertRaises(error):
                endpoint.receive_share(authenticated_id, wire)
            self.assertEqual(
                endpoint.missing_share_senders, PARTICIPANT_IDS
            )
            self.assertFalse(endpoint.is_aborted)
        # A plaintext-looking share field is not in the schema at all.
        plaintext = json.loads(json.dumps(decode_message(honest)))
        plaintext["payload"]["value"] = f"{12345:064x}"
        with self.assertRaises(WireError):
            endpoint.receive_share(
                1,
                json.dumps(
                    plaintext, sort_keys=True, separators=(",", ":")
                ).encode(),
            )
        # Honest shares still arrive and finalize to the fixture share.
        for sender_id in PARTICIPANT_IDS:
            self.assertTrue(
                endpoint.receive_share(
                    sender_id, self.session["share_wires"][sender_id][2]
                )
            )
        self.assertFalse(endpoint.receive_share(1, honest))
        self.agree_verdict_digests(endpoint)
        share, public = endpoint.finalize()
        self.assertEqual(share, self.session["finalized"][2][0])
        self.assertEqual(public, self.session["finalized"][2][1])
        with self.assertRaises(MessageRejected):
            endpoint.finalize()

    def test_finalize_missing_shares_named_and_not_burned(self):
        endpoint = self.endpoint_with_transcript(4)
        for sender_id in PARTICIPANT_IDS[:-1]:
            endpoint.receive_share(
                sender_id, self.session["share_wires"][sender_id][4]
            )
        with self.assertRaises(MessageRejected) as caught:
            endpoint.finalize()
        self.assertIn("7", str(caught.exception))
        self.assertFalse(endpoint.is_finalized)
        endpoint.receive_share(7, self.session["share_wires"][7][4])
        self.agree_verdict_digests(endpoint)
        share, public = endpoint.finalize()
        self.assertEqual(share, self.session["finalized"][4][0])
        self.assertEqual(public, self.session["finalized"][4][1])

    def test_equivocating_mac_valid_share_aborts_endpoint(self):
        endpoint = self.endpoint_with_transcript(5)
        endpoint.receive_share(1, self.session["share_wires"][1][5])
        conflicting = dkg_transport._encrypt_share_value(
            999_983,
            session_id=self.session["session_id"],
            tier="normal",
            set_digest=SET_DIGEST,
            sender_id=1,
            recipient_id=5,
            recipient_pubkey=TRANSPORT_PUBKEYS[5],
            ephemeral_secret=0xE999_0001,
        )
        with self.assertRaises(SessionAborted) as caught:
            endpoint.receive_share(1, conflicting)
        self.assertEqual(caught.exception.participant_id, 1)
        self.assertTrue(endpoint.is_aborted)
        self.assertEqual(endpoint.culprit_participant_id, 1)
        with self.assertRaises(MessageRejected):
            endpoint.finalize()
        with self.assertRaises(MessageRejected):
            endpoint.produce_share_wires(ephemeral_secrets(5))

    def test_bad_feldman_share_blocks_verdict_digest_until_complaint(self):
        endpoint = self.endpoint_with_transcript(6)
        bad_share = dkg_transport._encrypt_share_value(
            999_979,
            session_id=self.session["session_id"],
            tier="normal",
            set_digest=SET_DIGEST,
            sender_id=2,
            recipient_id=6,
            recipient_pubkey=TRANSPORT_PUBKEYS[6],
            ephemeral_secret=0xE999_0002,
        )
        for sender_id in PARTICIPANT_IDS:
            wire = (
                bad_share
                if sender_id == 2
                else self.session["share_wires"][sender_id][6]
            )
            self.assertTrue(endpoint.receive_share(sender_id, wire))
        self.assertEqual(endpoint.invalid_share_senders, (2,))
        # A bad share is complained about, never digested over:
        # verdict-digest production and finalization both refuse
        # without burning or aborting the endpoint, so the
        # complaint round can still adjudicate dealer 2.
        with self.assertRaises(MessageRejected) as caught:
            endpoint.verdict_digest_wire()
        self.assertIn("2", str(caught.exception))
        with self.assertRaises(MessageRejected):
            endpoint.finalize()
        self.assertFalse(endpoint.is_finalized)
        self.assertFalse(endpoint.is_aborted)

    def test_share_production_gating_and_caching(self):
        endpoint = self.fresh_endpoint(7)
        with self.assertRaises(MessageRejected):
            endpoint.produce_share_wires(ephemeral_secrets(7))
        with self.assertRaises(MessageRejected):
            endpoint.receive_share(1, self.session["share_wires"][1][7])
        endpoint.round1_wire()
        endpoint.receive_transcript(self.crafted_transcript_for(endpoint))
        with self.assertRaises(DkgTransportError):
            endpoint.produce_share_wires({1: 12345})
        duplicate_ephemeral = ephemeral_secrets(7)
        duplicate_ephemeral[2] = duplicate_ephemeral[1]
        with self.assertRaises(DkgTransportError):
            endpoint.produce_share_wires(duplicate_ephemeral)
        self.assertFalse(endpoint.has_produced_shares)
        share_wires = endpoint.produce_share_wires(ephemeral_secrets(7))
        # Retransmission is byte-identical, even if different
        # ephemeral secrets are offered: re-encryption would look
        # like equivocation.
        self.assertEqual(
            endpoint.produce_share_wires(ephemeral_secrets(8)), share_wires
        )


class WireCodecTests(DkgTransportFixture):
    def test_canonical_roundtrip(self):
        for wire in (
            self.session["round1_wires"][1],
            self.session["transcript_wire"],
            self.session["share_wires"][1][2],
        ):
            self.assertEqual(encode_message(decode_message(wire)), wire)
            spaced = json.dumps(decode_message(wire), sort_keys=True).encode()
            with self.assertRaises(WireError):
                decode_message(spaced)

    def test_malformed_wire_bytes_fail_closed(self):
        wire = self.session["round1_wires"][1]
        honest = decode_message(wire)
        share = decode_message(self.session["share_wires"][1][2])
        transcript = decode_message(self.session["transcript_wire"])
        cases = {}
        unknown = dict(honest, surprise=1)
        cases["unknown field"] = json.dumps(
            unknown, sort_keys=True, separators=(",", ":")
        ).encode()
        missing = {k: v for k, v in honest.items() if k != "tier"}
        cases["missing field"] = json.dumps(
            missing, sort_keys=True, separators=(",", ":")
        ).encode()
        cases["duplicate key"] = b'{"version":1,' + wire[1:]
        cases["trailing data"] = wire + b"{}"
        cases["trailing space"] = wire + b" "
        cases["float version"] = wire.replace(b'"version":1', b'"version":1.0')
        cases["float threshold"] = wire.replace(
            b'"threshold":5', b'"threshold":5.0'
        )
        bad_hex = json.loads(json.dumps(honest))
        bad_hex["session_id"] = "zz" * 32
        cases["bad hex"] = json.dumps(
            bad_hex, sort_keys=True, separators=(",", ":")
        ).encode()
        upper = json.loads(json.dumps(honest))
        upper["session_id"] = "AB" * 32
        cases["uppercase hex"] = json.dumps(
            upper, sort_keys=True, separators=(",", ":")
        ).encode()
        wrong_threshold = json.loads(json.dumps(honest))
        wrong_threshold["threshold"] = 4
        cases["threshold/tier mismatch"] = json.dumps(
            wrong_threshold, sort_keys=True, separators=(",", ":")
        ).encode()
        wrong_count = json.loads(json.dumps(honest))
        wrong_count["participant_count"] = 6
        cases["participant count"] = json.dumps(
            wrong_count, sort_keys=True, separators=(",", ":")
        ).encode()
        plaintext = json.loads(json.dumps(share))
        plaintext["payload"]["value"] = "00" * 32
        cases["plaintext share field"] = json.dumps(
            plaintext, sort_keys=True, separators=(",", ":")
        ).encode()
        unsorted = json.loads(json.dumps(transcript))
        unsorted["payload"]["entries"] = list(
            reversed(unsorted["payload"]["entries"])
        )
        cases["unsorted transcript entries"] = json.dumps(
            unsorted, sort_keys=True, separators=(",", ":")
        ).encode()
        cases["not json"] = b"round1 please"
        cases["empty"] = b""
        coordinator = self.fresh_coordinator()
        for name, blob in cases.items():
            with self.assertRaises(WireError, msg=name):
                decode_message(blob)
            with self.assertRaises(WireError, msg=name):
                coordinator.receive_round1(1, blob)
            self.assertEqual(
                coordinator.state, "collecting_round1", msg=name
            )
            self.assertEqual(
                coordinator.missing_participants, PARTICIPANT_IDS, msg=name
            )


class ComplaintRoundTransportTests(DkgTransportFixture):
    """Complaint/reveal adjudication over wire bytes.

    Broadcasts are judged independently by the coordinator and by
    each endpoint against the round 1 commitments: a false
    complaint is exposed by the dealer's valid reveal and the
    complainant finalizes on the revealed share, an invalid or
    absent reveal aborts naming the dealer, reveal caps abort
    fail-closed naming nobody, and malformed/duplicate/self/
    unknown/late broadcasts are refused with the session
    undisturbed.
    """

    def coordinator_in_round2(self, clock=None):
        coordinator = self.fresh_coordinator(clock=clock)
        self.drive_coordinator_to_round2(coordinator)
        self.assertEqual(coordinator.state, "collecting_round2")
        return coordinator

    def crafted_complaint(self, coordinator, dealer_id, complainant_id):
        return encode_complaint(
            self.session["session_id"], "normal", SET_DIGEST,
            coordinator.commitments_digest, dealer_id, complainant_id,
        )

    def crafted_reveal(self, coordinator, dealer_id, complainant_id, value):
        return encode_reveal(
            self.session["session_id"], "normal", SET_DIGEST,
            coordinator.commitments_digest, dealer_id, complainant_id,
            value,
        )

    def deliver_shares(self, endpoint, substitutions=None, skip=()):
        substitutions = substitutions or {}
        for sender_id in PARTICIPANT_IDS:
            if sender_id in skip:
                continue
            wire = substitutions.get(
                sender_id,
                self.session["share_wires"][sender_id][
                    endpoint.participant_id
                ],
            )
            self.assertTrue(endpoint.receive_share(sender_id, wire))

    def bad_share_wire(self, sender_id, recipient_id, value):
        return dkg_transport._encrypt_share_value(
            value,
            session_id=self.session["session_id"],
            tier="normal",
            set_digest=SET_DIGEST,
            sender_id=sender_id,
            recipient_id=recipient_id,
            recipient_pubkey=TRANSPORT_PUBKEYS[recipient_id],
            ephemeral_secret=0xBAD_0000 + sender_id * 7_919 + recipient_id,
        )

    def test_false_complaint_over_wire_exposed_and_finalizes_identical(self):
        coordinator = self.coordinator_in_round2()
        # Complaints are also accepted after every share is routed.
        for sender_id in PARTICIPANT_IDS:
            for recipient_id in PARTICIPANT_IDS:
                coordinator.receive_share(
                    sender_id,
                    self.session["share_wires"][sender_id][recipient_id],
                )
        self.assertEqual(coordinator.state, "complete")
        complainant = self.endpoint_with_transcript(6)
        dealer = self.endpoint_with_transcript(2)
        observer = self.endpoint_with_transcript(3)
        # Same commitments, so the same digest the broadcasts bind.
        self.assertEqual(
            complainant.commitments_digest, coordinator.commitments_digest
        )
        self.deliver_shares(complainant)
        self.assertEqual(complainant.invalid_share_senders, ())
        # Participant 6 falsely claims dealer 2's share was bad.
        complaint = complainant.complaint_wire(2)
        self.assertEqual(complainant.complaint_wire(2), complaint)
        self.assertTrue(coordinator.receive_complaint(6, complaint))
        self.assertFalse(coordinator.receive_complaint(6, complaint))
        self.assertTrue(dealer.receive_complaint(6, complaint))
        self.assertTrue(observer.receive_complaint(6, complaint))
        self.assertEqual(coordinator.pending_complaints, ((2, 6),))
        # Finalization refuses while the reveal is outstanding,
        # without burning the endpoint.
        with self.assertRaises(MessageRejected):
            complainant.finalize()
        self.assertFalse(complainant.is_finalized)
        reveal = dealer.reveal_wire(6)
        self.assertEqual(dealer.reveal_wire(6), reveal)
        self.assertTrue(coordinator.receive_reveal(2, reveal))
        self.assertFalse(coordinator.receive_reveal(2, reveal))
        self.assertTrue(complainant.receive_reveal(2, reveal))
        self.assertTrue(observer.receive_reveal(2, reveal))
        for judge in (coordinator, complainant, dealer, observer):
            self.assertEqual(judge.pending_complaints, ())
            self.assertEqual(judge.false_complaints, ((2, 6),))
        self.agree_verdict_digests(complainant)
        share, public = complainant.finalize()
        self.assertEqual(share, self.session["finalized"][6][0])
        self.assertEqual(public, self.session["finalized"][6][1])
        # Late broadcasts after finalization are refused.
        with self.assertRaises(MessageRejected):
            complainant.receive_complaint(3, complaint)
        coordinator.close_complaint_round()
        self.assertTrue(coordinator.complaint_round_closed)
        late = self.crafted_complaint(coordinator, 3, 6)
        with self.assertRaises(MessageRejected):
            coordinator.receive_complaint(6, late)
        self.assertEqual(coordinator.state, "complete")

    def test_bad_share_complaint_reveal_substitutes_and_finalizes(self):
        complainant = self.endpoint_with_transcript(6)
        dealer = self.endpoint_with_transcript(2)
        self.deliver_shares(
            complainant,
            substitutions={2: self.bad_share_wire(2, 6, 999_979)},
        )
        self.assertEqual(complainant.invalid_share_senders, (2,))
        complaint = complainant.complaint_wire(2)
        self.assertTrue(dealer.receive_complaint(6, complaint))
        reveal = dealer.reveal_wire(6)
        self.assertTrue(complainant.receive_reveal(2, reveal))
        self.assertEqual(complainant.false_complaints, ((2, 6),))
        self.assertEqual(complainant.invalid_share_senders, ())
        # The honest private share arriving late matches the reveal
        # and is idempotent; finalization rechecks the revealed
        # share and derives the identical result.
        self.assertFalse(
            complainant.receive_share(
                2, self.session["share_wires"][2][6]
            )
        )
        self.agree_verdict_digests(complainant)
        share, public = complainant.finalize()
        self.assertEqual(share, self.session["finalized"][6][0])
        self.assertEqual(public, self.session["finalized"][6][1])

    def test_missing_share_reveal_fills_slot_private_equivocation_aborts(self):
        complainant = self.endpoint_with_transcript(6)
        dealer = self.endpoint_with_transcript(2)
        self.deliver_shares(complainant, skip=(2,))
        self.assertEqual(complainant.missing_share_senders, (2,))
        complaint = complainant.complaint_wire(2)
        self.assertTrue(dealer.receive_complaint(6, complaint))
        self.assertTrue(
            complainant.receive_reveal(2, dealer.reveal_wire(6))
        )
        self.assertEqual(complainant.missing_share_senders, ())
        self.assertFalse(
            complainant.receive_share(
                2, self.session["share_wires"][2][6]
            )
        )
        # A private share differing from the public reveal is
        # equivocation naming the dealer.
        with self.assertRaises(SessionAborted) as caught:
            complainant.receive_share(2, self.bad_share_wire(2, 6, 999_971))
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertTrue(complainant.is_aborted)
        self.assertEqual(complainant.culprit_participant_id, 2)

    def test_invalid_malformed_unsolicited_reveal_aborts_naming_dealer(self):
        honest_value = share_value(NORMAL_COEFFICIENTS, 2, 6)
        for value in (honest_value + 1, 0):
            coordinator = self.coordinator_in_round2()
            complaint = self.crafted_complaint(coordinator, 2, 6)
            self.assertTrue(coordinator.receive_complaint(6, complaint))
            reveal = self.crafted_reveal(coordinator, 2, 6, value)
            with self.assertRaises(SessionAborted) as caught:
                coordinator.receive_reveal(2, reveal)
            self.assertEqual(caught.exception.participant_id, 2)
            self.assertEqual(coordinator.state, "aborted")
            self.assertEqual(coordinator.culprit_participant_id, 2)
        # Unsolicited reveal at the coordinator aborts naming the
        # dealer; an honest endpoint refuses to even produce one.
        coordinator = self.coordinator_in_round2()
        reveal = self.crafted_reveal(coordinator, 2, 6, honest_value)
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_reveal(2, reveal)
        self.assertEqual(caught.exception.participant_id, 2)
        dealer = self.endpoint_with_transcript(2)
        with self.assertRaises(MessageRejected):
            dealer.reveal_wire(6)
        self.assertFalse(dealer.is_aborted)
        # Invalid reveal at the complainant endpoint aborts it.
        complainant = self.endpoint_with_transcript(6)
        complainant.complaint_wire(2)
        bad_reveal = encode_reveal(
            self.session["session_id"], "normal", SET_DIGEST,
            complainant.commitments_digest, 2, 6, honest_value + 1,
        )
        with self.assertRaises(SessionAborted) as caught:
            complainant.receive_reveal(2, bad_reveal)
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertTrue(complainant.is_aborted)

    def test_absent_reveal_close_and_deadline_abort_naming_dealer(self):
        complainant = self.endpoint_with_transcript(6)
        complainant.complaint_wire(2)
        with self.assertRaises(SessionAborted) as caught:
            complainant.close_complaint_round()
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertTrue(complainant.is_aborted)
        coordinator = self.coordinator_in_round2()
        complaint = self.crafted_complaint(coordinator, 2, 6)
        self.assertTrue(coordinator.receive_complaint(6, complaint))
        with self.assertRaises(SessionAborted) as caught:
            coordinator.close_complaint_round()
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertEqual(coordinator.state, "aborted")
        # Deadline with a pending complaint: absent reveal abort
        # naming the dealer, even though shares may be complete.
        clock = FakeClock()
        coordinator = self.coordinator_in_round2(clock=clock)
        complaint = self.crafted_complaint(coordinator, 2, 6)
        self.assertTrue(coordinator.receive_complaint(6, complaint))
        clock.now = 2_000.0
        self.assertEqual(coordinator.state, "aborted")
        self.assertEqual(coordinator.culprit_participant_id, 2)
        self.assertIn("absent reveal", coordinator.failure_reason)
        reveal = self.crafted_reveal(
            coordinator, 2, 6, share_value(NORMAL_COEFFICIENTS, 2, 6)
        )
        with self.assertRaises(MessageRejected):
            coordinator.receive_reveal(2, reveal)

    def test_reveal_caps_abort_fail_closed_over_wire(self):
        # Normal tier: dealer cap threshold-2 = 3, recipient cap
        # n-2 = 5, slots reserved at filing.
        coordinator = self.coordinator_in_round2()
        for complainant_id in (3, 4, 5):
            complaint = self.crafted_complaint(
                coordinator, 2, complainant_id
            )
            self.assertTrue(
                coordinator.receive_complaint(complainant_id, complaint)
            )
        complaint = self.crafted_complaint(coordinator, 2, 6)
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_complaint(6, complaint)
        self.assertIsNone(caught.exception.participant_id)
        self.assertEqual(coordinator.state, "aborted")
        self.assertIsNone(coordinator.culprit_participant_id)
        # Recipient cap at the endpoint: five complaints by
        # participant 6 file, the sixth aborts fail-closed.
        complainant = self.endpoint_with_transcript(6)
        for dealer_id in (1, 2, 3, 4, 5):
            complainant.complaint_wire(dealer_id)
        self.assertEqual(len(complainant.pending_complaints), 5)
        with self.assertRaises(SessionAborted) as caught:
            complainant.complaint_wire(7)
        self.assertIsNone(caught.exception.participant_id)
        self.assertTrue(complainant.is_aborted)
        self.assertIsNone(complainant.culprit_participant_id)

    def test_junk_complaints_refused_without_disturbing_session(self):
        coordinator = self.coordinator_in_round2()
        digest = coordinator.commitments_digest
        cases = [
            # Self-complaint.
            (2, self.crafted_complaint(coordinator, 2, 2)),
            # Unknown dealer.
            (6, self.crafted_complaint(coordinator, 9, 6)),
            # Unknown complainant (authenticated sender outside set).
            (9, self.crafted_complaint(coordinator, 2, 9)),
            # Authenticated sender does not match claimed complainant.
            (3, self.crafted_complaint(coordinator, 2, 6)),
            # Bound to a different commitments digest.
            (6, encode_complaint(
                self.session["session_id"], "normal", SET_DIGEST,
                hashlib.sha256(b"other transcript").digest(), 2, 6,
            )),
            # Bound to a different session.
            (6, encode_complaint(
                session_id("other"), "normal", SET_DIGEST, digest, 2, 6,
            )),
        ]
        for authenticated_id, wire in cases:
            with self.assertRaises(MessageRejected):
                coordinator.receive_complaint(authenticated_id, wire)
            self.assertEqual(coordinator.state, "collecting_round2")
            self.assertEqual(coordinator.pending_complaints, ())
        with self.assertRaises(WireError):
            coordinator.receive_complaint(6, b"complaint please")
        # Complaint before the transcript exists is refused, then
        # the honest complaint still lands on the live session.
        early = self.fresh_coordinator()
        with self.assertRaises(MessageRejected):
            early.receive_complaint(
                6, self.crafted_complaint(coordinator, 2, 6)
            )
        complaint = self.crafted_complaint(coordinator, 2, 6)
        self.assertTrue(coordinator.receive_complaint(6, complaint))
        self.assertFalse(coordinator.receive_complaint(6, complaint))
        self.assertEqual(coordinator.pending_complaints, ((2, 6),))
        # Equivocating second reveal after a valid one aborts
        # naming the dealer; the exact duplicate was idempotent.
        value = share_value(NORMAL_COEFFICIENTS, 2, 6)
        reveal = self.crafted_reveal(coordinator, 2, 6, value)
        self.assertTrue(coordinator.receive_reveal(2, reveal))
        self.assertFalse(coordinator.receive_reveal(2, reveal))
        equivocating = self.crafted_reveal(coordinator, 2, 6, value + 1)
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_reveal(2, equivocating)
        self.assertEqual(caught.exception.participant_id, 2)
        self.assertEqual(coordinator.state, "aborted")

    def test_complaint_reveal_codec_canonical(self):
        coordinator = self.coordinator_in_round2()
        complaint = self.crafted_complaint(coordinator, 2, 6)
        decoded = decode_message(complaint)
        self.assertEqual(decoded["type"], "complaint")
        self.assertEqual(decoded["sender_id"], 6)
        self.assertNotIn("revealed_share", decoded["payload"])
        self.assertEqual(encode_message(decoded), complaint)
        reveal = self.crafted_reveal(
            coordinator, 2, 6, share_value(NORMAL_COEFFICIENTS, 2, 6)
        )
        decoded = decode_message(reveal)
        self.assertEqual(decoded["type"], "reveal")
        self.assertEqual(decoded["sender_id"], 2)
        self.assertEqual(encode_message(decoded), reveal)
        spaced = json.dumps(decoded, sort_keys=True).encode()
        with self.assertRaises(WireError):
            decode_message(spaced)
        extra = json.loads(json.dumps(decoded))
        extra["payload"]["surprise"] = 1
        with self.assertRaises(WireError):
            decode_message(
                json.dumps(
                    extra, sort_keys=True, separators=(",", ":")
                ).encode()
            )



class VerdictDigestTransportTests(DkgTransportFixture):
    """All-participant verdict-digest agreement before finalize.

    Every participant broadcasts a digest binding the session,
    the round 1 commitments set, and the adjudication transcript
    it judged; finalization requires every digest equal to its
    own, so selective complaint/reveal delivery blocks everyone
    fail-closed instead of splitting verdicts. Missing digests
    refuse without burning, equivocating digests abort naming
    the sender, and malformed/unknown/self/late digests are
    refused with the session undisturbed.
    """

    def coordinator_in_round2(self):
        coordinator = self.fresh_coordinator()
        self.drive_coordinator_to_round2(coordinator)
        return coordinator

    def deliver_shares(self, endpoint):
        for sender_id in PARTICIPANT_IDS:
            self.assertTrue(
                endpoint.receive_share(
                    sender_id,
                    self.session["share_wires"][sender_id][
                        endpoint.participant_id
                    ],
                )
            )

    def crafted_digest(self, endpoint, sender_id, digest_value=None):
        return encode_verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            endpoint.commitments_digest,
            endpoint.verdict_digest
            if digest_value is None else digest_value,
            sender_id,
        )

    def test_honest_agreement_finalizes_byte_identical(self):
        # drive_dkg exchanged every digest all-to-all, with
        # coordinator copies, before finalizing.
        run = self.session
        coordinator = run["coordinator"]
        digests = {
            decode_message(wire)["payload"]["verdict_digest"]
            for wire in run["verdict_wires"].values()
        }
        self.assertEqual(len(digests), 1)
        self.assertTrue(all(run["verdict_returns"].values()))
        self.assertEqual(coordinator.missing_verdict_digests, ())
        self.assertEqual(
            set(coordinator.verdict_digests.values()),
            {bytes.fromhex(digests.pop())},
        )
        public = run["finalized"][1][1]
        for participant_id in PARTICIPANT_IDS:
            share, derived = run["finalized"][participant_id]
            self.assertEqual(derived, public)
            self.assertEqual(share, self.in_process.share(participant_id))
            endpoint = run["endpoints"][participant_id]
            self.assertEqual(
                endpoint.missing_verdict_digest_senders, ()
            )
            self.assertEqual(
                set(endpoint.received_verdict_digests.values()),
                {endpoint.verdict_digest},
            )

    def test_selective_delivery_divergent_digest_aborts_finalize(self):
        complainant = self.endpoint_with_transcript(6)
        dealer = self.endpoint_with_transcript(2)
        observer = self.endpoint_with_transcript(3)
        for endpoint in (complainant, dealer, observer):
            self.deliver_shares(endpoint)
        # The complaint and reveal reach complainant and dealer
        # only; the observer never sees either broadcast.
        complaint = complainant.complaint_wire(2)
        with self.assertRaises(MessageRejected):
            complainant.verdict_digest_wire()  # complaint pending
        self.assertTrue(dealer.receive_complaint(6, complaint))
        reveal = dealer.reveal_wire(6)
        self.assertTrue(complainant.receive_reveal(2, reveal))
        self.assertEqual(observer.false_complaints, ())
        observer_wire = observer.verdict_digest_wire()
        complainant_wire = complainant.verdict_digest_wire()
        self.assertNotEqual(
            decode_message(observer_wire)["payload"]["verdict_digest"],
            decode_message(complainant_wire)["payload"]["verdict_digest"],
        )
        # The observer cannot finalize over the complainant's
        # divergent digest: abort fail-closed, naming nobody --
        # selective delivery, not the complainant, split the views.
        self.agree_verdict_digests(observer, skip=(6,))
        self.assertTrue(
            observer.receive_verdict_digest(6, complainant_wire)
        )
        with self.assertRaises(SessionAborted) as caught:
            observer.finalize()
        self.assertIsNone(caught.exception.participant_id)
        self.assertTrue(observer.is_aborted)
        self.assertIsNone(observer.culprit_participant_id)
        self.assertIn("disagrees", observer.failure_reason)
        self.assertIn("6", observer.failure_reason)
        # Symmetrically the complainant cannot finalize over the
        # observer's digest either: nobody derives a share from a
        # split transcript.
        self.agree_verdict_digests(complainant, skip=(3,))
        self.assertTrue(
            complainant.receive_verdict_digest(3, observer_wire)
        )
        with self.assertRaises(SessionAborted) as caught:
            complainant.finalize()
        self.assertIsNone(caught.exception.participant_id)
        self.assertTrue(complainant.is_aborted)

    def test_missing_digest_blocks_then_arrives(self):
        endpoint = self.endpoint_with_transcript(4)
        with self.assertRaises(MessageRejected):
            endpoint.verdict_digest_wire()  # shares still missing
        self.deliver_shares(endpoint)
        # Own digest not yet produced: finalize refuses, unburned.
        with self.assertRaises(MessageRejected):
            endpoint.finalize()
        self.assertFalse(endpoint.is_finalized)
        self.agree_verdict_digests(endpoint, skip=(7,))
        self.assertEqual(endpoint.missing_verdict_digest_senders, (7,))
        with self.assertRaises(MessageRejected) as caught:
            endpoint.finalize()
        self.assertIn("7", str(caught.exception))
        self.assertFalse(endpoint.is_finalized)
        self.assertFalse(endpoint.is_aborted)
        # The withheld digest arriving unblocks finalization,
        # byte-identical to the fixture result.
        self.assertTrue(
            endpoint.receive_verdict_digest(
                7, self.crafted_digest(endpoint, 7)
            )
        )
        share, public = endpoint.finalize()
        self.assertEqual(share, self.session["finalized"][4][0])
        self.assertEqual(public, self.session["finalized"][4][1])

    def test_equivocating_digest_aborts_naming_sender(self):
        endpoint = self.endpoint_with_transcript(3)
        self.deliver_shares(endpoint)
        endpoint.verdict_digest_wire()
        honest = self.crafted_digest(endpoint, 5)
        self.assertTrue(endpoint.receive_verdict_digest(5, honest))
        # Exact retransmission is idempotent.
        self.assertFalse(endpoint.receive_verdict_digest(5, honest))
        equivocating = self.crafted_digest(
            endpoint, 5, hashlib.sha256(b"other transcript").digest()
        )
        with self.assertRaises(SessionAborted) as caught:
            endpoint.receive_verdict_digest(5, equivocating)
        self.assertEqual(caught.exception.participant_id, 5)
        self.assertTrue(endpoint.is_aborted)
        self.assertEqual(endpoint.culprit_participant_id, 5)
        # The coordinator copy adjudicates equivocation the same
        # way, as the session record.
        coordinator = self.coordinator_in_round2()
        copy_wire = encode_verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            coordinator.commitments_digest,
            hashlib.sha256(b"verdict").digest(), 5,
        )
        self.assertTrue(coordinator.receive_verdict_digest(5, copy_wire))
        self.assertFalse(coordinator.receive_verdict_digest(5, copy_wire))
        other = encode_verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            coordinator.commitments_digest,
            hashlib.sha256(b"other verdict").digest(), 5,
        )
        with self.assertRaises(SessionAborted) as caught:
            coordinator.receive_verdict_digest(5, other)
        self.assertEqual(caught.exception.participant_id, 5)
        self.assertEqual(coordinator.state, "aborted")
        self.assertEqual(coordinator.culprit_participant_id, 5)

    def test_junk_digests_refused_without_disturbing_session(self):
        endpoint = self.endpoint_with_transcript(4)
        self.deliver_shares(endpoint)
        own_wire = endpoint.verdict_digest_wire()
        digest = endpoint.verdict_digest
        cases = [
            # Unknown sender outside the participant set.
            (9, self.crafted_digest(endpoint, 9)),
            # Self digest: own digest is produced, never received.
            (4, own_wire),
            # Authenticated sender does not match claimed sender.
            (3, self.crafted_digest(endpoint, 5)),
            # Bound to a different commitments digest.
            (5, encode_verdict_digest(
                self.session["session_id"], "normal", SET_DIGEST,
                hashlib.sha256(b"other commitments").digest(),
                digest, 5,
            )),
            # Bound to a different session.
            (5, encode_verdict_digest(
                session_id("other"), "normal", SET_DIGEST,
                endpoint.commitments_digest, digest, 5,
            )),
        ]
        for authenticated_id, wire in cases:
            with self.assertRaises(MessageRejected):
                endpoint.receive_verdict_digest(authenticated_id, wire)
            self.assertEqual(endpoint.received_verdict_digests, {})
            self.assertFalse(endpoint.is_aborted)
        with self.assertRaises(WireError):
            endpoint.receive_verdict_digest(5, b"digest please")
        # Unsolicited/early: before the transcript is accepted.
        early = self.fresh_endpoint(4)
        with self.assertRaises(MessageRejected):
            early.receive_verdict_digest(
                5, self.crafted_digest(endpoint, 5)
            )
        # The honest digest still lands, agreement completes, and
        # a late digest after finalization is refused.
        self.agree_verdict_digests(endpoint)
        share, _public = endpoint.finalize()
        self.assertEqual(share, self.session["finalized"][4][0])
        with self.assertRaises(MessageRejected):
            endpoint.receive_verdict_digest(
                5, self.crafted_digest(endpoint, 5)
            )
        # Coordinator junk copies are refused the same way, and a
        # copy before the transcript exists is early.
        coordinator = self.coordinator_in_round2()
        with self.assertRaises(MessageRejected):
            coordinator.receive_verdict_digest(
                9,
                encode_verdict_digest(
                    self.session["session_id"], "normal", SET_DIGEST,
                    coordinator.commitments_digest, digest, 9,
                ),
            )
        self.assertEqual(coordinator.verdict_digests, {})
        self.assertEqual(
            coordinator.missing_verdict_digests, PARTICIPANT_IDS
        )

    def test_verdict_digest_codec_canonical_and_binding(self):
        endpoint = self.endpoint_with_transcript(1)
        self.deliver_shares(endpoint)
        wire = endpoint.verdict_digest_wire()
        self.assertEqual(endpoint.verdict_digest_wire(), wire)
        decoded = decode_message(wire)
        self.assertEqual(decoded["type"], "verdict_digest")
        self.assertEqual(decoded["sender_id"], 1)
        self.assertEqual(encode_message(decoded), wire)
        spaced = json.dumps(decoded, sort_keys=True).encode()
        with self.assertRaises(WireError):
            decode_message(spaced)
        extra = json.loads(json.dumps(decoded))
        extra["payload"]["surprise"] = 1
        with self.assertRaises(WireError):
            decode_message(
                json.dumps(
                    extra, sort_keys=True, separators=(",", ":")
                ).encode()
            )
        # The transport digest binds session, commitments set, and
        # adjudication transcript: changing any one changes it.
        base = verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            endpoint.commitments_digest,
            hashlib.sha256(b"adjudication").digest(),
        )
        self.assertNotEqual(base, verdict_digest(
            session_id("other"), "normal", SET_DIGEST,
            endpoint.commitments_digest,
            hashlib.sha256(b"adjudication").digest(),
        ))
        self.assertNotEqual(base, verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            hashlib.sha256(b"other commitments").digest(),
            hashlib.sha256(b"adjudication").digest(),
        ))
        self.assertNotEqual(base, verdict_digest(
            self.session["session_id"], "normal", SET_DIGEST,
            endpoint.commitments_digest,
            hashlib.sha256(b"other adjudication").digest(),
        ))

if __name__ == "__main__":
    unittest.main()

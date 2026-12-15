"""Tests for the transport-agnostic FROST coordinator (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (threshold tiers,
per-session fresh nonce pairs) and section 5.3 (signing over a
32-byte message hash). The coordinator is exercised only through
wire bytes: coordinator and participants are separate objects and
every hop is encoded/decoded, as an authenticated transport would
carry it. Deterministic coefficients/nonces are test fixtures only.
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import coordinator  # noqa: E402
import frost  # noqa: E402
from coordinator import (  # noqa: E402
    CoordinatorError,
    MessageRejected,
    SessionAborted,
    SigningCoordinator,
    SigningParticipant,
    WireError,
    commitment_list_digest,
    decode_message,
    encode_commitment,
    encode_message,
    encode_partial,
    encode_round2_request,
)
from frost import NonceCommitment, PartialSignature, dealer_setup  # noqa: E402

NORMAL_COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]
STRESS_COEFFICIENTS = NORMAL_COEFFICIENTS + [6_000_013]
MESSAGE_HASH = hashlib.sha256(b"SATD coordinator test message").digest()
OTHER_HASH = hashlib.sha256(b"SATD coordinator other message").digest()


def session_id(label):
    return hashlib.sha256(f"SATD coordinator session {label}".encode()).digest()


def nonce_pair(seed, signer_id):
    return (
        seed * 1_000_003 + signer_id * 7_919 + 11,
        seed * 2_000_003 + signer_id * 104_729 + 17,
    )


class FakeClock:
    def __init__(self, now=1_000.0):
        self.now = now

    def __call__(self):
        return self.now


class CoordinatorFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.normal = dealer_setup(5, coefficients=NORMAL_COEFFICIENTS)
        cls.stress = dealer_setup(6, coefficients=STRESS_COEFFICIENTS)

    def make_session(self, setup=None, tier="normal", selected=(1, 2, 3, 4, 5),
                     seed=1, label="session", clock=None, deadline=2_000.0,
                     message_hash=MESSAGE_HASH):
        setup = setup or self.normal
        clock = clock or FakeClock()
        coord = SigningCoordinator(
            tier, setup.public, session_id(label), message_hash,
            selected, deadline=deadline, clock=clock,
        )
        participants = {
            signer_id: SigningParticipant(
                tier, setup.public, session_id(label), message_hash,
                selected,
                setup.signer(signer_id, nonce_pair=nonce_pair(seed, signer_id)),
            )
            for signer_id in selected
        }
        return coord, participants

    def drive_commitments(self, coord, participants, order=None):
        round2 = None
        for signer_id in order or sorted(participants):
            result = coord.receive_commitment(
                signer_id, participants[signer_id].commitment_wire()
            )
            if result is not None:
                round2 = result
        return round2

    def drive_partials(self, coord, participants, round2, order=None):
        result = None
        for signer_id in order or sorted(participants):
            partial_wire = participants[signer_id].receive_round2(round2)
            outcome = coord.receive_partial(signer_id, partial_wire)
            if outcome is not None:
                result = outcome
        return result

    def assert_result_verifies(self, setup, result_wire):
        message = decode_message(result_wire)
        self.assertEqual(message["type"], "result")
        signature = bytes.fromhex(message["payload"]["signature"])
        self.assertTrue(
            bip340.schnorr_verify(setup.public.group_pubkey, MESSAGE_HASH, signature)
        )
        return message


class HappyPathTests(CoordinatorFixture):
    def test_normal_5_of_7_over_wire_bytes_only(self):
        coord, participants = self.make_session(seed=11, label="happy-normal")
        self.assertEqual(coord.state, "collecting_commitments")
        round2 = self.drive_commitments(coord, participants, order=(3, 1, 5, 2, 4))
        self.assertIsNotNone(round2)
        self.assertEqual(coord.state, "collecting_partials")
        # Round-2 request binds session/tier/group/message and digest.
        request = decode_message(round2)
        self.assertEqual(request["type"], "round2_request")
        self.assertEqual(request["tier"], "normal")
        self.assertEqual(
            request["payload"]["commitment_list_digest"],
            coord.commitment_digest.hex(),
        )
        commitments = [
            NonceCommitment(
                entry["signer_id"],
                bytes.fromhex(entry["hiding"]),
                bytes.fromhex(entry["binding"]),
            )
            for entry in request["payload"]["commitments"]
        ]
        self.assertEqual(
            commitment_list_digest(
                coord.session_id, "normal", coord.group_pubkey,
                MESSAGE_HASH, commitments,
            ),
            coord.commitment_digest,
        )
        # Exact duplicate commitment after round 2 is idempotent and
        # returns the same round-2 request.
        self.assertEqual(
            coord.receive_commitment(1, participants[1].commitment_wire()),
            round2,
        )
        # First partial twice: exact duplicate is idempotent.
        first_partial = participants[1].receive_round2(round2)
        self.assertIsNone(coord.receive_partial(1, first_partial))
        self.assertIsNone(coord.receive_partial(1, first_partial))
        result = None
        for signer_id in (2, 3, 4, 5):
            outcome = coord.receive_partial(
                signer_id, participants[signer_id].receive_round2(round2)
            )
            if outcome is not None:
                result = outcome
        self.assertEqual(coord.state, "complete")
        message = self.assert_result_verifies(self.normal, result)
        self.assertEqual(message["payload"]["signer_ids"], [1, 2, 3, 4, 5])
        self.assertEqual(coord.signature.hex(), message["payload"]["signature"])
        # Exact duplicate partial after completion returns the result.
        self.assertEqual(coord.receive_partial(1, first_partial), result)
        # Participant refuses a different second signing request, and
        # an exact round-2 retransmission returns the same partial.
        self.assertEqual(participants[1].receive_round2(round2), first_partial)

    def test_different_5_subset(self):
        selected = (3, 4, 5, 6, 7)
        coord, participants = self.make_session(
            selected=selected, seed=12, label="happy-subset"
        )
        round2 = self.drive_commitments(coord, participants)
        result = self.drive_partials(coord, participants, round2)
        self.assertEqual(coord.state, "complete")
        message = self.assert_result_verifies(self.normal, result)
        self.assertEqual(message["payload"]["signer_ids"], list(selected))

    def test_stress_6_of_7(self):
        selected = (1, 2, 3, 4, 5, 6)
        coord, participants = self.make_session(
            setup=self.stress, tier="stress", selected=selected,
            seed=13, label="happy-stress",
        )
        round2 = self.drive_commitments(coord, participants)
        result = self.drive_partials(coord, participants, round2)
        self.assertEqual(coord.state, "complete")
        message = self.assert_result_verifies(self.stress, result)
        self.assertEqual(message["tier"], "stress")
        self.assertEqual(message["payload"]["signer_ids"], list(selected))


class RejectionTests(CoordinatorFixture):
    """Rejected junk must not disturb (or abort) the session."""

    def test_replayed_commitment_and_partial_from_other_session(self):
        coord, participants = self.make_session(seed=21, label="replay-target")
        other_coord, other_participants = self.make_session(
            seed=22, label="replay-source"
        )
        replayed = other_participants[1].commitment_wire()
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(1, replayed)
        self.assertEqual(coord.state, "collecting_commitments")
        self.assertEqual(coord.missing_signers, (1, 2, 3, 4, 5))
        # Honest commitment still accepted afterwards.
        self.assertIsNone(
            coord.receive_commitment(1, participants[1].commitment_wire())
        )
        # A partial bound to the other session is rejected in round 2.
        round2 = self.drive_commitments(
            coord, {k: v for k, v in participants.items() if k != 1}
        )
        self.assertIsNotNone(round2)
        foreign_partial = encode_partial(
            session_id("replay-source"), "normal",
            self.normal.public.group_pubkey, MESSAGE_HASH,
            PartialSignature(2, 12345),
        )
        with self.assertRaises(MessageRejected):
            coord.receive_partial(2, foreign_partial)
        self.assertEqual(coord.state, "collecting_partials")
        self.assertEqual(other_coord.state, "collecting_commitments")

    def test_wrong_tier_group_and_message_rejected(self):
        coord, participants = self.make_session(seed=23, label="wrong-binding")
        honest = decode_message(participants[1].commitment_wire())
        for field, value in (
            ("tier", "fallback"),
            ("group_pubkey", "11" * 32),
            ("message_hash", OTHER_HASH.hex()),
            ("session_id", session_id("elsewhere").hex()),
        ):
            forged = dict(honest, **{field: value})
            with self.assertRaises(MessageRejected, msg=field):
                coord.receive_commitment(1, encode_message(forged))
            self.assertEqual(coord.state, "collecting_commitments")
            self.assertEqual(coord.missing_signers, (1, 2, 3, 4, 5))

    def test_sender_mismatch_and_non_selected_rejected(self):
        coord, participants = self.make_session(seed=24, label="sender-checks")
        # Claimed signer 1, transport-authenticated as signer 2.
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(2, participants[1].commitment_wire())
        # Signer 6 is in the group but not selected.
        outsider = self.normal.signer(6, nonce_pair=nonce_pair(24, 6))
        outsider_wire = encode_commitment(
            coord.session_id, "normal", coord.group_pubkey, MESSAGE_HASH,
            outsider.commitment(),
        )
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(6, outsider_wire)
        self.assertEqual(coord.state, "collecting_commitments")
        self.assertEqual(coord.missing_signers, (1, 2, 3, 4, 5))

    def test_partial_before_round2_rejected(self):
        coord, participants = self.make_session(seed=25, label="early-partial")
        early = encode_partial(
            coord.session_id, "normal", coord.group_pubkey, MESSAGE_HASH,
            PartialSignature(1, 999),
        )
        with self.assertRaises(MessageRejected):
            coord.receive_partial(1, early)
        self.assertEqual(coord.state, "collecting_commitments")
        # A result message sent to the coordinator is rejected: the
        # coordinator only accepts commitments and partials.
        result_shaped = {
            "version": 1, "type": "result",
            "session_id": coord.session_id.hex(), "tier": "normal",
            "group_pubkey": coord.group_pubkey.hex(),
            "message_hash": MESSAGE_HASH.hex(),
            "payload": {"signer_ids": [1, 2, 3, 4, 5],
                        "signature": "00" * 64},
        }
        with self.assertRaises(MessageRejected):
            coord.receive(1, encode_message(result_shaped))

    def test_off_curve_commitment_rejected_then_honest_accepted(self):
        coord, participants = self.make_session(seed=26, label="off-curve")
        bad_x = next(
            x for x in range(1, 1000)
            if bip340._lift_x(x) is None
        )
        honest = decode_message(participants[1].commitment_wire())
        bad = NonceCommitment(
            1, b"\x02" + bad_x.to_bytes(32, "big"),
            bytes.fromhex(honest["payload"]["binding"]),
        )
        bad_wire = encode_commitment(
            coord.session_id, "normal", coord.group_pubkey, MESSAGE_HASH, bad
        )
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(1, bad_wire)
        self.assertEqual(coord.state, "collecting_commitments")
        self.assertIsNone(
            coord.receive_commitment(1, participants[1].commitment_wire())
        )

    def test_constructor_validation(self):
        public = self.normal.public
        with self.assertRaises(CoordinatorError):  # below threshold
            SigningCoordinator("normal", public, session_id("x"),
                               MESSAGE_HASH, (1, 2, 3, 4), deadline=10)
        with self.assertRaises(CoordinatorError):  # tier/threshold mismatch
            SigningCoordinator("stress", public, session_id("x"),
                               MESSAGE_HASH, (1, 2, 3, 4, 5, 6), deadline=10)
        with self.assertRaises(CoordinatorError):  # duplicate selected
            SigningCoordinator("normal", public, session_id("x"),
                               MESSAGE_HASH, (1, 1, 2, 3, 4), deadline=10)
        with self.assertRaises(CoordinatorError):  # short session id
            SigningCoordinator("normal", public, b"short",
                               MESSAGE_HASH, (1, 2, 3, 4, 5), deadline=10)


class AbortTests(CoordinatorFixture):
    """Attributable misbehavior aborts, naming the signer."""

    def test_equivocating_commitment_aborts_naming_signer(self):
        coord, participants = self.make_session(seed=31, label="equiv-commit")
        self.assertIsNone(
            coord.receive_commitment(1, participants[1].commitment_wire())
        )
        # Exact duplicate is idempotent...
        self.assertIsNone(
            coord.receive_commitment(1, participants[1].commitment_wire())
        )
        # ...but a second, different commitment from signer 1 aborts.
        rival = self.normal.signer(1, nonce_pair=nonce_pair(99, 1))
        rival_wire = encode_commitment(
            coord.session_id, "normal", coord.group_pubkey, MESSAGE_HASH,
            rival.commitment(),
        )
        with self.assertRaises(SessionAborted) as caught:
            coord.receive_commitment(1, rival_wire)
        self.assertEqual(caught.exception.signer_id, 1)
        self.assertEqual(coord.state, "aborted")
        self.assertEqual(coord.culprit_signer_id, 1)
        self.assertIsNone(coord.signature)
        self.assertIsNone(coord.result_wire)
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(2, participants[2].commitment_wire())

    def test_invalid_partial_aborts_naming_signer(self):
        coord, participants = self.make_session(seed=32, label="invalid-partial")
        round2 = self.drive_commitments(coord, participants)
        honest = decode_message(participants[2].receive_round2(round2))
        tampered = json.loads(json.dumps(honest))
        value = int(tampered["payload"]["value"], 16)
        tampered["payload"]["value"] = f"{value ^ 1:064x}"
        with self.assertRaises(SessionAborted) as caught:
            coord.receive_partial(2, encode_message(tampered))
        self.assertEqual(caught.exception.signer_id, 2)
        self.assertEqual(coord.state, "aborted")
        self.assertIsNone(coord.signature)

    def test_equivocating_partial_aborts_naming_signer(self):
        coord, participants = self.make_session(seed=33, label="equiv-partial")
        round2 = self.drive_commitments(coord, participants)
        honest_wire = participants[3].receive_round2(round2)
        self.assertIsNone(coord.receive_partial(3, honest_wire))
        self.assertIsNone(coord.receive_partial(3, honest_wire))  # duplicate
        conflicting = encode_partial(
            coord.session_id, "normal", coord.group_pubkey, MESSAGE_HASH,
            PartialSignature(3, 424242),
        )
        with self.assertRaises(SessionAborted) as caught:
            coord.receive_partial(3, conflicting)
        self.assertEqual(caught.exception.signer_id, 3)
        self.assertEqual(coord.state, "aborted")
        self.assertIsNone(coord.result_wire)


class DeadlineTests(CoordinatorFixture):
    def test_dropout_past_deadline_expires_naming_missing(self):
        clock = FakeClock()
        coord, participants = self.make_session(
            seed=41, label="dropout-round1", clock=clock, deadline=1_060.0
        )
        for signer_id in (1, 2, 3, 4):
            coord.receive_commitment(
                signer_id, participants[signer_id].commitment_wire()
            )
        clock.now = 1_061.0
        with self.assertRaises(MessageRejected):
            coord.receive_commitment(5, participants[5].commitment_wire())
        self.assertEqual(coord.state, "expired")
        self.assertEqual(coord.missing_signers, (5,))
        self.assertIn("5", coord.failure_reason)
        self.assertIsNone(coord.signature)
        self.assertIsNone(coord.result_wire)

    def test_expiry_in_partial_round_names_missing_partials(self):
        clock = FakeClock()
        coord, participants = self.make_session(
            seed=42, label="dropout-round2", clock=clock, deadline=1_060.0
        )
        round2 = self.drive_commitments(coord, participants)
        self.assertIsNotNone(round2)
        clock.now = 2_000.0
        self.assertTrue(coord.check_expiry())
        self.assertEqual(coord.state, "expired")
        self.assertEqual(coord.missing_signers, (1, 2, 3, 4, 5))
        self.assertIn("partials", coord.failure_reason)


class ParticipantTests(CoordinatorFixture):
    def test_forged_round2_refused_without_nonce_burn_then_honest(self):
        coord, participants = self.make_session(seed=51, label="forged-round2")
        round2 = self.drive_commitments(coord, participants)
        participant = participants[1]
        honest = decode_message(round2)

        # Forgery 1: tampered digest.
        forged = json.loads(json.dumps(honest))
        forged["payload"]["commitment_list_digest"] = "00" * 32
        with self.assertRaises(MessageRejected):
            participant.receive_round2(encode_message(forged))
        self.assertFalse(participant.has_signed)

        # Forgery 2: own commitment swapped, digest recomputed to
        # match the forged list -- still refused on the own-commitment
        # check, before signing.
        entries = honest["payload"]["commitments"]
        swapped = [
            NonceCommitment(
                entry["signer_id"],
                bytes.fromhex(
                    entries[1]["hiding"] if entry["signer_id"] == 1
                    else entry["hiding"]
                ),
                bytes.fromhex(entry["binding"]),
            )
            for entry in entries
        ]
        digest = commitment_list_digest(
            coord.session_id, "normal", coord.group_pubkey,
            MESSAGE_HASH, swapped,
        )
        forged_wire = encode_round2_request(
            coord.session_id, "normal", coord.group_pubkey,
            MESSAGE_HASH, swapped, digest,
        )
        with self.assertRaises(MessageRejected):
            participant.receive_round2(forged_wire)
        self.assertFalse(participant.has_signed)

        # Forgery 3: honest list, wrong session binding.
        wrong_session = dict(honest, session_id=session_id("other").hex())
        with self.assertRaises(MessageRejected):
            participant.receive_round2(encode_message(wrong_session))
        self.assertFalse(participant.has_signed)

        # The honest request still signs: the nonce pair was not burned.
        partial_wire = participant.receive_round2(round2)
        self.assertTrue(participant.has_signed)
        self.assertIsNone(coord.receive_partial(1, partial_wire))
        # A different second request is refused (no second signing).
        with self.assertRaises(MessageRejected):
            participant.receive_round2(forged_wire)

    def test_round2_before_publishing_commitment_refused(self):
        coord, participants = self.make_session(seed=52, label="unpublished")
        round2 = self.drive_commitments(coord, participants)
        # A fresh endpoint for signer 1 that never published: the
        # round-2 list cannot be checked against a published
        # commitment, so it refuses without signing.
        unpublished = SigningParticipant(
            "normal", self.normal.public, coord.session_id, MESSAGE_HASH,
            (1, 2, 3, 4, 5),
            self.normal.signer(1, nonce_pair=nonce_pair(52, 1)),
        )
        with self.assertRaises(MessageRejected):
            unpublished.receive_round2(round2)
        self.assertFalse(unpublished.has_signed)


class WireCodecTests(CoordinatorFixture):
    def test_canonical_roundtrip(self):
        coord, participants = self.make_session(seed=61, label="codec")
        wire = participants[1].commitment_wire()
        self.assertEqual(encode_message(decode_message(wire)), wire)
        # Non-canonical spacing / key order is rejected.
        spaced = json.dumps(decode_message(wire), sort_keys=True).encode()
        with self.assertRaises(WireError):
            decode_message(spaced)

    def test_malformed_wire_bytes_fail_closed(self):
        coord, participants = self.make_session(seed=62, label="malformed")
        wire = participants[1].commitment_wire()
        honest = decode_message(wire)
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
        cases["float signer"] = wire.replace(b'"signer_id":1', b'"signer_id":1.5')
        bad_hex = json.loads(json.dumps(honest))
        bad_hex["session_id"] = "zz" * 32
        cases["bad hex"] = json.dumps(
            bad_hex, sort_keys=True, separators=(",", ":")
        ).encode()
        upper = json.loads(json.dumps(honest))
        upper["session_id"] = upper["session_id"].upper()
        if upper["session_id"] == honest["session_id"]:
            upper["session_id"] = "AB" * 32
        cases["uppercase hex"] = json.dumps(
            upper, sort_keys=True, separators=(",", ":")
        ).encode()
        cases["not json"] = b"commitment please"
        cases["empty"] = b""
        for name, blob in cases.items():
            with self.assertRaises(WireError, msg=name):
                decode_message(blob)
            # The coordinator rejects it too, session undisturbed.
            with self.assertRaises(WireError, msg=name):
                coord.receive_commitment(1, blob)
            self.assertEqual(coord.state, "collecting_commitments", msg=name)
            self.assertEqual(coord.missing_signers, (1, 2, 3, 4, 5), msg=name)


if __name__ == "__main__":
    unittest.main()

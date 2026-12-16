"""Tests for the SATD FROST distributed key generation (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (separate DKG per tier:
normal 5-of-7, stress 6-of-7, fallback 4-of-7, no party holding the
group secret). The DKG shares must sign through the existing FROST
path (frost.threshold_sign) producing BIP340-verifiable aggregates,
and any faulty contribution must abort naming its participant.

Most fixtures inject small deterministic coefficients: the
pure-Python affine curve arithmetic in bip340.py is slow, and the
math under test does not depend on scalar size. Seeded mode and the
default secure-randomness path are exercised at small n/t. Injected
values are test fixtures only.
"""

import hashlib
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import dkg  # noqa: E402
import frost  # noqa: E402
from dkg import (  # noqa: E402
    CommitmentMessage,
    ComplaintMessage,
    ComplaintSession,
    DkgAbortError,
    DkgParticipant,
    DkgResult,
    ProofOfKnowledge,
    RevealMessage,
    ShareMessage,
    generate_tier_dkgs,
    run_dkg,
)
from frost import FrostError, threshold_sign, verify_share  # noqa: E402

OUTCOME_MSG = hashlib.sha256(
    b"SATD outcome attestation test: DKG vault fixture, CET step 150"
).digest()


def msg(label):
    return hashlib.sha256(f"SATD DKG test: {label}".encode()).digest()


def nonce_pairs(seed, signer_ids):
    """Deterministic fixture nonce pairs, distinct per seed/session."""
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def small_coefficients(threshold, offset):
    """Per-participant small coefficient lists for a 7-participant DKG.

    Distinct constant terms per participant and per tier offset, so
    tier group keys differ. Values stay small for speed (see module
    docstring); they are fixtures, not key material.
    """
    return tuple(
        tuple(
            offset + participant_id * 101 + j * 10_007 + participant_id * j * 131
            for j in range(threshold)
        )
        for participant_id in range(1, 8)
    )


TIER_COEFFICIENTS = {
    "normal": small_coefficients(5, 1_000_000),
    "stress": small_coefficients(6, 2_000_000),
    "fallback": small_coefficients(4, 3_000_000),
}

TIER_SIGNERS = {
    "normal": (1, 2, 3, 4, 5),
    "stress": (2, 3, 4, 5, 6, 7),
    "fallback": (4, 5, 6, 7),
}


class TierDkgFixture(unittest.TestCase):
    """One honest DKG per tier plus one signing session per tier."""

    @classmethod
    def setUpClass(cls):
        cls.results = generate_tier_dkgs(coefficients_by_tier=TIER_COEFFICIENTS)
        cls.signatures = {}
        for seed, tier in enumerate(("normal", "stress", "fallback"), start=1):
            signer_ids = TIER_SIGNERS[tier]
            cls.signatures[tier] = threshold_sign(
                cls.results[tier],
                signer_ids,
                OUTCOME_MSG,
                nonce_pairs=nonce_pairs(seed, signer_ids),
            )


class TestHonestTierDkgs(TierDkgFixture):
    def test_each_tier_signs_and_verifies_as_bip340(self):
        for tier in ("normal", "stress", "fallback"):
            with self.subTest(tier=tier):
                result = self.results[tier]
                self.assertEqual(result.threshold, frost.TIER_THRESHOLDS[tier])
                self.assertEqual(len(result.group_pubkey), 32)
                # BIP340 even-y group point, like dealer_setup.
                self.assertEqual(result.public.commitments[0][0], 0x02)
                self.assertEqual(
                    result.public.commitments[0][1:], result.group_pubkey
                )
                self.assertTrue(
                    bip340.schnorr_verify(
                        result.group_pubkey, OUTCOME_MSG, self.signatures[tier]
                    )
                )
                self.assertFalse(
                    bip340.schnorr_verify(
                        result.group_pubkey, msg("other"), self.signatures[tier]
                    )
                )

    def test_three_distinct_tier_pubkeys_and_separation(self):
        pubkeys = {tier: r.group_pubkey for tier, r in self.results.items()}
        self.assertEqual(len(set(pubkeys.values())), 3)
        # A signature proves its tier by which key verifies it.
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["stress"], OUTCOME_MSG,
                                  self.signatures["normal"])
        )
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["fallback"], OUTCOME_MSG,
                                  self.signatures["normal"])
        )
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["normal"], OUTCOME_MSG,
                                  self.signatures["fallback"])
        )

    def test_shares_verify_against_commitments_and_verification_shares(self):
        result = self.results["normal"]
        for share in result.shares:
            self.assertTrue(verify_share(share, result.public.commitments))
            # Publicly derived verification share Y_i equals s_i*G.
            self.assertEqual(
                result.public.verification_share(share.signer_id),
                frost._encode_point(bip340._point_mul(share.value)),
            )

    def test_below_threshold_signing_refused(self):
        with self.assertRaises(FrostError):
            threshold_sign(self.results["normal"], (1, 2, 3, 4), msg("four"))
        with self.assertRaises(FrostError):
            threshold_sign(
                self.results["stress"], (1, 2, 3, 4, 5), msg("five")
            )


class TestThresholdSecrecy(TierDkgFixture):
    """t-1 DKG shares must not sign or reconstruct the group secret."""

    def test_t_minus_1_shares_do_not_reconstruct_group_key(self):
        result = self.results["fallback"]  # 4-of-7
        group_point = frost._decode_point(result.public.commitments[0], "C0")

        def interpolate(signer_ids):
            return sum(
                frost._lagrange_coefficient(i, signer_ids)
                * result.share(i).value
                for i in signer_ids
            ) % bip340._N

        # t shares interpolate to a scalar for the group point (the
        # shares are consistent); t-1 interpolate somewhere else.
        self.assertEqual(
            bip340._point_mul(interpolate((1, 2, 3, 4))), group_point
        )
        self.assertNotEqual(
            bip340._point_mul(interpolate((1, 2, 3))), group_point
        )

    def test_forged_aggregate_from_t_minus_1_partials_does_not_verify(self):
        # Bypass the API and do the session math by hand with only 3
        # of the 4 required fallback shares, as in test_frost.py.
        result = self.results["fallback"]
        signer_ids = (1, 2, 3)
        pairs = nonce_pairs(11, signer_ids)
        commitments = tuple(
            sorted(
                (
                    result.signer(i, nonce_pair=pairs[i]).commitment()
                    for i in signer_ids
                ),
                key=lambda c: c.signer_id,
            )
        )
        message = msg("forged three")
        group_nonce = None
        binding_factors = {}
        for commitment in commitments:
            rho = frost._binding_factor(
                result.public, message, commitments, commitment.signer_id
            )
            binding_factors[commitment.signer_id] = rho
            hiding = frost._decode_point(commitment.hiding, "hiding")
            binding = frost._decode_point(commitment.binding, "binding")
            group_nonce = bip340._point_add(
                group_nonce,
                bip340._point_add(hiding, bip340._point_mul(rho, binding)),
            )
        flip = 1 if group_nonce[1] % 2 == 0 else -1
        r_x = bip340._xonly_bytes(group_nonce)
        challenge = (
            bip340._int_from_bytes(
                bip340._tagged_hash(
                    "BIP0340/challenge", r_x + result.group_pubkey + message
                )
            )
            % bip340._N
        )
        total = 0
        for signer_id in signer_ids:
            hiding_nonce, binding_nonce = pairs[signer_id]
            lam = frost._lagrange_coefficient(signer_id, signer_ids)
            total = (
                total
                + flip * (hiding_nonce + binding_factors[signer_id] * binding_nonce)
                + challenge * lam * result.share(signer_id).value
            ) % bip340._N
        forged = r_x + bip340._bytes_from_int(total)
        self.assertFalse(
            bip340.schnorr_verify(result.group_pubkey, message, forged)
        )


class ManualTranscriptFixture(unittest.TestCase):
    """A 4-of-7 transcript built participant by participant.

    Abort tests finalize a fresh copy of participant 1 (finalize is
    single-use) against mutated copies of the transcript; the fresh
    participant's own commitment message replaces the fixture one so
    the own-message check passes and the mutation under test is what
    aborts.
    """

    threshold = 4
    participant_ids = tuple(range(1, 8))
    coefficients = small_coefficients(4, 4_000_000)

    @classmethod
    def setUpClass(cls):
        cls.participants = [
            DkgParticipant(pid, cls.threshold, cls.participant_ids,
                           coefficients=cls.coefficients[pid - 1])
            for pid in cls.participant_ids
        ]
        cls.commitment_messages = tuple(
            p.commitment_message() for p in cls.participants
        )
        cls.shares_to = {
            pid: tuple(p.share_message_for(pid) for p in cls.participants)
            for pid in cls.participant_ids
        }

    def fresh_recipient(self):
        recipient = DkgParticipant(
            1, self.threshold, self.participant_ids,
            coefficients=self.coefficients[0],
        )
        commitments = (recipient.commitment_message(),) + \
            self.commitment_messages[1:]
        shares = (recipient.share_message_for(1),) + self.shares_to[1][1:]
        return recipient, list(commitments), list(shares)

    def assert_aborts_naming(self, participant_id, recipient, commitments, shares):
        with self.assertRaises(DkgAbortError) as caught:
            recipient.finalize(commitments, shares)
        self.assertEqual(caught.exception.participant_id, participant_id)
        self.assertIn(str(participant_id), str(caught.exception))


class TestManualExchange(ManualTranscriptFixture):
    def test_participants_derive_identical_public_parameters(self):
        # Participants 1 and 2 finalize independently from the same
        # transcript; byte-identical public parameters are what make
        # the group key well-defined without a dealer or coordinator.
        share1, public1 = self.participants[0].finalize(
            self.commitment_messages, self.shares_to[1]
        )
        share2, public2 = self.participants[1].finalize(
            self.commitment_messages, self.shares_to[2]
        )
        self.assertEqual(public1, public2)
        self.assertTrue(verify_share(share1, public1.commitments))
        self.assertTrue(verify_share(share2, public1.commitments))
        self.assertNotEqual(share1.value, share2.value)


class TestIdentifiableAbort(ManualTranscriptFixture):
    def test_tampered_share_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        shares[1] = replace(shares[1], value=shares[1].value + 1)
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_tampered_commitment_names_sender(self):
        # Replace participant 3's C_1 with another valid point: its
        # proof of knowledge (over C_0) still passes, but its share
        # no longer matches its commitments.
        recipient, commitments, shares = self.fresh_recipient()
        bad = commitments[2]
        forged_c1 = frost._encode_point(bip340._point_mul(999_331))
        commitments[2] = replace(
            bad, commitments=(bad.commitments[0], forged_c1) + bad.commitments[2:]
        )
        self.assert_aborts_naming(3, recipient, commitments, shares)

    def test_tampered_constant_term_fails_proof_of_knowledge(self):
        # Replace participant 2's C_0: the proof of knowledge no
        # longer verifies against it (rogue-key attempt shape).
        recipient, commitments, shares = self.fresh_recipient()
        bad = commitments[1]
        forged_c0 = frost._encode_point(bip340._point_mul(888_221))
        commitments[1] = replace(
            bad, commitments=(forged_c0,) + bad.commitments[1:]
        )
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_bad_proof_response_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        bad = commitments[1]
        commitments[1] = replace(
            bad,
            proof=ProofOfKnowledge(
                nonce_commitment=bad.proof.nonce_commitment,
                response=(bad.proof.response + 1) % bip340._N,
            ),
        )
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_missing_commitment_names_participant(self):
        recipient, commitments, shares = self.fresh_recipient()
        commitments = [c for c in commitments if c.sender_id != 6]
        self.assert_aborts_naming(6, recipient, commitments, shares)

    def test_duplicate_commitment_names_participant(self):
        recipient, commitments, shares = self.fresh_recipient()
        commitments.append(commitments[1])
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_missing_share_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        shares = [s for s in shares if s.sender_id != 2]
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_duplicate_share_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        shares.append(shares[1])
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_misaddressed_share_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        shares[1] = replace(shares[1], recipient_id=5)
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_zero_share_value_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        shares[1] = replace(shares[1], value=0)
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_malformed_commitment_point_names_sender(self):
        recipient, commitments, shares = self.fresh_recipient()
        bad = commitments[1]
        off_curve_x = next(
            x for x in range(1, 100) if bip340._lift_x(x) is None
        )
        commitments[1] = replace(
            bad,
            commitments=(b"\x02" + off_curve_x.to_bytes(32, "big"),)
            + bad.commitments[1:],
        )
        self.assert_aborts_naming(2, recipient, commitments, shares)

    def test_substituted_own_commitment_refused(self):
        # The transcript carries someone else's contribution under
        # participant 1's id: finalize must refuse, not adopt a group
        # key it did not contribute to.
        recipient, commitments, shares = self.fresh_recipient()
        commitments[0] = self.commitment_messages[0]  # fixture's, not fresh
        with self.assertRaises(FrostError):
            recipient.finalize(commitments, shares)


class TestEvenYNormalization(unittest.TestCase):
    def test_odd_y_group_point_is_negated_consistently(self):
        # Constant terms summing to a scalar whose point has odd y:
        # finalization must negate shares and commitments together,
        # mirroring dealer_setup, and signing must still verify.
        coefficients = [[1001, 5001], [2002, 6002], [3003, 7003]]
        raw_sum = sum(c[0] for c in coefficients)
        while bip340._point_mul(raw_sum)[1] % 2 == 0:
            coefficients[0][0] += 1
            raw_sum += 1
        raw_point = bip340._point_mul(raw_sum)
        self.assertEqual(raw_point[1] % 2, 1)  # flip case really reached

        result = run_dkg(
            2, 3, coefficients_by_participant=[tuple(c) for c in coefficients]
        )
        self.assertEqual(result.public.commitments[0][0], 0x02)  # even y
        self.assertEqual(result.group_pubkey, bip340._xonly_bytes(raw_point))
        for share in result.shares:
            self.assertTrue(verify_share(share, result.public.commitments))
        message = msg("even-y")
        signature = threshold_sign(
            result, (1, 3), message, nonce_pairs=nonce_pairs(21, (1, 3))
        )
        self.assertTrue(
            bip340.schnorr_verify(result.group_pubkey, message, signature)
        )


class TestSeededAndRandomModes(unittest.TestCase):
    def test_seeded_dkg_is_deterministic(self):
        first = run_dkg(2, 3, seed=b"satd-dkg-test-seed")
        second = run_dkg(2, 3, seed=b"satd-dkg-test-seed")
        self.assertEqual(first.group_pubkey, second.group_pubkey)
        self.assertEqual(first.shares, second.shares)
        other = run_dkg(2, 3, seed=b"satd-dkg-other-seed")
        self.assertNotEqual(first.group_pubkey, other.group_pubkey)

    def test_default_randomness_dkg_signs(self):
        # No seed, no injected coefficients: secrets-module scalars.
        result = run_dkg(2, 3)
        message = msg("random dkg")
        signature = threshold_sign(result, (2, 3), message)
        self.assertTrue(
            bip340.schnorr_verify(result.group_pubkey, message, signature)
        )

    def test_seed_misuse_refused(self):
        with self.assertRaises(FrostError):
            run_dkg(2, 3, seed=b"")
        with self.assertRaises(FrostError):
            run_dkg(2, 3, seed="not bytes")
        with self.assertRaises(FrostError):
            run_dkg(2, 3, seed=b"x",
                    coefficients_by_participant=[(1, 2)] * 3)
        with self.assertRaises(FrostError):
            DkgParticipant(1, 2, (1, 2, 3), seed=b"x", coefficients=(1, 2))


class TestDegenerateInputs(unittest.TestCase):
    def test_participant_refusals(self):
        with self.assertRaises(FrostError):
            DkgParticipant(1, 4, tuple(range(1, 8)),
                           coefficients=(0, 2, 3, 4))  # zero constant term
        with self.assertRaises(FrostError):
            DkgParticipant(1, 4, tuple(range(1, 8)),
                           coefficients=(1, 0, 3, 4))  # zero coefficient
        with self.assertRaises(FrostError):
            DkgParticipant(1, 4, tuple(range(1, 8)),
                           coefficients=(1, 2, 3))  # wrong count
        with self.assertRaises(FrostError):
            DkgParticipant(8, 4, tuple(range(1, 8)))  # not in set
        with self.assertRaises(FrostError):
            DkgParticipant(1, 8, tuple(range(1, 8)))  # threshold > n
        with self.assertRaises(FrostError):
            DkgParticipant(1, 2, (1, 1, 2))  # duplicate ids
        with self.assertRaises(FrostError):
            DkgParticipant(1, 2, (0, 1, 2))  # id 0 is the secret point

    def test_run_dkg_refusals(self):
        with self.assertRaises(FrostError):
            run_dkg(0)
        with self.assertRaises(FrostError):
            run_dkg(8, 7)
        with self.assertRaises(FrostError):
            run_dkg(2, 3, coefficients_by_participant=[(1, 2)] * 2)

    def test_tier_dkg_guards(self):
        with self.assertRaises(FrostError):
            generate_tier_dkgs(coefficients_by_tier={"bogus": ()})
        # Group-key collision guard, unit-tested with stubbed runs:
        # three real DKGs just to reach the guard would cost minutes
        # of affine arithmetic and test nothing more.
        stub = mock.Mock(group_pubkey=b"\x01" * 32)
        with mock.patch.object(dkg, "run_dkg", return_value=stub):
            with self.assertRaises(FrostError):
                generate_tier_dkgs(seed=b"collision-fixture")


class ComplaintFixture(unittest.TestCase):
    """A small DKG transcript plus its complaint session.

    Default shape is 3-of-5 with small injected coefficients (see
    module docstring): dealer reveal cap t-2 = 1, recipient reveal
    cap n-2 = 3.
    """

    threshold = 3
    participant_ids = tuple(range(1, 6))

    def build(self, threshold=None, participant_ids=None):
        threshold = self.threshold if threshold is None else threshold
        participant_ids = (
            self.participant_ids if participant_ids is None else participant_ids
        )
        participants = [
            DkgParticipant(
                pid,
                threshold,
                participant_ids,
                coefficients=tuple(
                    10_000 * pid + 1_009 * j + 11 for j in range(threshold)
                ),
            )
            for pid in participant_ids
        ]
        commitments = tuple(p.commitment_message() for p in participants)
        session = ComplaintSession(threshold, participant_ids, commitments)
        return participants, commitments, session

    def assert_session_aborts_naming(self, participant_id, action):
        with self.assertRaises(DkgAbortError) as caught:
            action()
        self.assertEqual(caught.exception.participant_id, participant_id)


class TestComplaintAdjudication(ComplaintFixture):
    def test_false_complaint_exposed_by_valid_reveal(self):
        participants, _commitments, session = self.build()
        # Participant 2 received a valid share from dealer 1 but
        # claims it was bad: the dealer's reveal exposes the claim.
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        self.assertEqual(session.pending_complaints, ((1, 2),))
        revealed = session.reveal(participants[0].reveal_message_for(2))
        self.assertEqual(revealed, participants[0].share_message_for(2))
        self.assertEqual(session.false_complaints, ((1, 2),))
        self.assertEqual(session.pending_complaints, ())
        self.assertEqual(session.revealed_share(1, 2), revealed)
        session.close()
        self.assertTrue(session.is_closed)

    def test_adjudicated_dkg_finalizes_identical_and_signs(self):
        participants, commitments, session = self.build()
        shares_to = {
            pid: [p.share_message_for(pid) for p in participants]
            for pid in self.participant_ids
        }
        # Dealer 1's share to participant 2 arrives corrupted.
        honest_value = shares_to[2][0].value
        shares_to[2][0] = replace(shares_to[2][0], value=honest_value + 1)
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        revealed = session.reveal(participants[0].reveal_message_for(2))
        session.close()
        shares_to[2][0] = revealed
        shares, publics = [], []
        for participant in participants:
            share, public = participant.finalize(
                commitments, shares_to[participant.participant_id]
            )
            shares.append(share)
            publics.append(public)
        # Byte-identical public parameters for every participant,
        # including the complainant who finalized on the reveal.
        self.assertTrue(all(public == publics[0] for public in publics))
        result = DkgResult(public=publics[0], shares=tuple(shares))
        message = msg("adjudicated")
        signature = threshold_sign(
            result, (2, 3, 5), message, nonce_pairs=nonce_pairs(31, (2, 3, 5))
        )
        self.assertTrue(
            bip340.schnorr_verify(result.group_pubkey, message, signature)
        )

    def test_missing_share_complaint_resolved_by_reveal(self):
        participants, commitments, session = self.build()
        # Participant 3 never received dealer 1's share.
        received = [p.share_message_for(3) for p in participants[1:]]
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=3))
        revealed = session.reveal(participants[0].reveal_message_for(3))
        session.close()
        shares_to_other = [p.share_message_for(2) for p in participants]
        share, public = participants[2].finalize(
            commitments, [revealed] + received
        )
        _other_share, other_public = participants[1].finalize(
            commitments, shares_to_other
        )
        self.assertEqual(public, other_public)
        self.assertTrue(verify_share(share, public.commitments))

    def test_invalid_reveal_upholds_complaint_naming_dealer(self):
        participants, _commitments, session = self.build()
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        bad_reveal = replace(
            participants[0].reveal_message_for(2),
            value=participants[0].share_message_for(2).value + 1,
        )
        self.assert_session_aborts_naming(1, lambda: session.reveal(bad_reveal))
        self.assertTrue(session.is_aborted)
        # After the abort every operation re-raises naming the dealer.
        self.assert_session_aborts_naming(
            1,
            lambda: session.complain(
                ComplaintMessage(dealer_id=3, complainant_id=2)
            ),
        )
        self.assert_session_aborts_naming(1, session.close)

    def test_absent_reveal_at_close_names_dealer(self):
        _participants, _commitments, session = self.build()
        session.complain(ComplaintMessage(dealer_id=4, complainant_id=2))
        self.assert_session_aborts_naming(4, session.close)
        self.assertTrue(session.is_aborted)

    def test_malformed_reveal_names_dealer(self):
        for bad_value in (0, bip340._N, -1, True, "share"):
            with self.subTest(bad_value=bad_value):
                _participants, _commitments, session = self.build()
                session.complain(
                    ComplaintMessage(dealer_id=1, complainant_id=2)
                )
                self.assert_session_aborts_naming(
                    1,
                    lambda: session.reveal(
                        RevealMessage(
                            dealer_id=1, complainant_id=2, value=bad_value
                        )
                    ),
                )

    def test_dealer_reveal_cap_aborts_fail_closed(self):
        participants, _commitments, session = self.build()
        # t=3: cap t-2 = 1 reveal per dealer. The first complaint is
        # adjudicated; a second against the same dealer would put a
        # second public point on its degree-2 polynomial, which with
        # any participant's own share reconstructs it.
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        session.reveal(participants[0].reveal_message_for(2))
        with self.assertRaises(FrostError) as caught:
            session.complain(ComplaintMessage(dealer_id=1, complainant_id=3))
        self.assertIn("threshold-2", str(caught.exception))
        self.assertTrue(session.is_aborted)

    def test_pending_complaints_reserve_cap_slots(self):
        _participants, _commitments, session = self.build()
        # Cap slots are reserved at filing: two pending complaints
        # against one dealer at t=3 cannot both be adjudicated, so
        # the second filing already aborts instead of overshooting
        # the cap when both reveals land.
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        with self.assertRaises(FrostError):
            session.complain(ComplaintMessage(dealer_id=1, complainant_id=3))
        self.assertTrue(session.is_aborted)

    def test_threshold_two_any_complaint_aborts_cap_zero(self):
        _participants, _commitments, session = self.build(
            threshold=2, participant_ids=(1, 2, 3)
        )
        self.assertEqual(session.dealer_reveal_cap, 0)
        with self.assertRaises(FrostError):
            session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        self.assertTrue(session.is_aborted)

    def test_recipient_reveal_cap_aborts_fail_closed(self):
        participants, _commitments, session = self.build(
            threshold=3, participant_ids=(1, 2, 3, 4)
        )
        # n=4: cap n-2 = 2 reveals naming one recipient, so public
        # reveals can never sum to participant 2's final share.
        self.assertEqual(session.recipient_reveal_cap, 2)
        for dealer in (participants[0], participants[2]):
            session.complain(
                ComplaintMessage(
                    dealer_id=dealer.participant_id, complainant_id=2
                )
            )
            session.reveal(dealer.reveal_message_for(2))
        with self.assertRaises(FrostError) as caught:
            session.complain(ComplaintMessage(dealer_id=4, complainant_id=2))
        self.assertIn("n-2", str(caught.exception))
        self.assertTrue(session.is_aborted)

    def test_malformed_duplicate_and_late_complaints_refused(self):
        participants, _commitments, session = self.build()
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        refused = (
            # Duplicate of the pending complaint.
            ComplaintMessage(dealer_id=1, complainant_id=2),
            # Self-complaint.
            ComplaintMessage(dealer_id=2, complainant_id=2),
            # Unknown dealer / complainant.
            ComplaintMessage(dealer_id=99, complainant_id=2),
            ComplaintMessage(dealer_id=1, complainant_id=99),
            # Non-integer ids.
            ComplaintMessage(dealer_id="1", complainant_id=2),
            ComplaintMessage(dealer_id=1, complainant_id=True),
        )
        for message in refused:
            with self.subTest(message=message):
                with self.assertRaises(FrostError):
                    session.complain(message)
        with self.assertRaises(FrostError):
            session.complain("not a complaint")
        # None of the junk disturbed the session: the pending
        # complaint still adjudicates, its replay is refused, and
        # after close no new complaint is accepted.
        session.reveal(participants[0].reveal_message_for(2))
        with self.assertRaises(FrostError):
            session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        session.close()
        with self.assertRaises(FrostError):
            session.complain(ComplaintMessage(dealer_id=3, complainant_id=2))
        with self.assertRaises(FrostError):
            session.reveal(participants[2].reveal_message_for(2))

    def test_equivocating_and_unsolicited_reveals_name_dealer(self):
        participants, _commitments, session = self.build()
        session.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        reveal = participants[0].reveal_message_for(2)
        session.reveal(reveal)
        # Identical duplicate reveal: refused, session undisturbed,
        # cap not double-counted.
        with self.assertRaises(FrostError):
            session.reveal(reveal)
        self.assertFalse(session.is_aborted)
        # A second, different reveal for the same pair is dealer
        # equivocation and aborts naming the dealer.
        self.assert_session_aborts_naming(
            1, lambda: session.reveal(replace(reveal, value=reveal.value + 1))
        )
        # Unsolicited reveal (no pending complaint) in a fresh
        # session likewise aborts naming the dealer: shares are
        # never published outside adjudication.
        participants, _commitments, session = self.build()
        self.assert_session_aborts_naming(
            1, lambda: session.reveal(participants[0].reveal_message_for(2))
        )

    def test_reveal_after_finalize_refused(self):
        participants, commitments, _session = self.build()
        dealer = participants[0]
        with self.assertRaises(FrostError):
            dealer.reveal_message_for(99)
        dealer.finalize(
            commitments, [p.share_message_for(1) for p in participants]
        )
        # Finalization burned the polynomial: no reveal afterwards.
        with self.assertRaises(FrostError):
            dealer.reveal_message_for(2)

    def test_complaint_session_validates_transcript(self):
        participants, commitments, _session = self.build()
        # Missing commitment: abort naming the missing participant,
        # exactly as finalize does.
        with self.assertRaises(DkgAbortError) as caught:
            ComplaintSession(
                self.threshold, self.participant_ids, commitments[1:]
            )
        self.assertEqual(caught.exception.participant_id, 1)
        # Duplicate commitment: abort naming the duplicated sender.
        with self.assertRaises(DkgAbortError) as caught:
            ComplaintSession(
                self.threshold,
                self.participant_ids,
                commitments + (commitments[1],),
            )
        self.assertEqual(caught.exception.participant_id, 2)
        del participants


    def test_verdict_digest_binds_adjudication_transcript(self):
        participants, commitments, session = self.build()
        # Same broadcasts judged in different arrival order digest
        # identically; a session that never saw the complaints
        # digests differently, as does one still pending and one
        # aborted by a reveal cap.
        def adjudicated(order):
            judged = ComplaintSession(
                self.threshold, self.participant_ids, commitments
            )
            for dealer_id in order:
                judged.complain(
                    ComplaintMessage(
                        dealer_id=dealer_id, complainant_id=2
                    )
                )
                judged.reveal(
                    participants[dealer_id - 1].reveal_message_for(2)
                )
            judged.close()
            return judged

        forward = adjudicated((1, 3))
        reverse = adjudicated((3, 1))
        self.assertEqual(forward.filed_complaints, ((1, 2), (3, 2)))
        self.assertEqual(forward.verdict_digest(), reverse.verdict_digest())
        session.close()
        self.assertNotEqual(
            forward.verdict_digest(), session.verdict_digest()
        )
        pending = ComplaintSession(
            self.threshold, self.participant_ids, commitments
        )
        pending.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        self.assertNotEqual(
            pending.verdict_digest(), session.verdict_digest()
        )
        capped = ComplaintSession(
            self.threshold, self.participant_ids, commitments
        )
        capped.complain(ComplaintMessage(dealer_id=1, complainant_id=2))
        with self.assertRaises(FrostError):
            # Dealer cap is threshold-2 = 1: the second complaint
            # against dealer 1 aborts fail-closed.
            capped.complain(
                ComplaintMessage(dealer_id=1, complainant_id=3)
            )
        self.assertTrue(capped.is_aborted)
        self.assertEqual(
            capped.abort_outcome, ("dealer_reveal_cap", 1, 3, None)
        )
        self.assertNotEqual(
            capped.verdict_digest(), pending.verdict_digest()
        )
        self.assertNotEqual(
            capped.verdict_digest(), forward.verdict_digest()
        )

if __name__ == "__main__":
    unittest.main()

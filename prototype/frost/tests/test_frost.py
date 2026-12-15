"""Tests for the SATD FROST threshold Schnorr prototype (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (three tier group keys:
normal 5-of-7, stress 6-of-7, fallback 4-of-7), section 5.3
(attestation signing over a 32-byte SHA-256 hash; outcome attestation
scalar adapts a CET), section 4.2 (adaptor point T(m) = R + e(m)*P).

Most setups inject small deterministic coefficients and nonces: the
pure-Python affine curve arithmetic in bip340.py is slow, and the
math under test does not depend on scalar size. One test exercises
the default secure-randomness path at full scalar size, and one pins
a deterministic vector. Injected values are test fixtures only --
never reuse a nonce pair across sessions outside a fixture.
"""

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import frost  # noqa: E402
from frost import (  # noqa: E402
    FrostError,
    InvalidPartialError,
    NonceCommitment,
    PartialSignature,
    Share,
    Signer,
    aggregate,
    dealer_setup,
    generate_tier_setups,
    threshold_sign,
    tier_group_pubkeys,
    verify_partial,
    verify_share,
)

# Small deterministic polynomial for the shared 5-of-7 fixture.
COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]

OUTCOME_MSG = hashlib.sha256(
    b"SATD outcome attestation test: vault fixture, CET step 150"
).digest()


def nonce_pairs(seed, signer_ids):
    """Deterministic fixture nonce pairs, distinct per seed/session."""
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def msg(label):
    return hashlib.sha256(f"SATD FROST test: {label}".encode()).digest()


class FrostFixture(unittest.TestCase):
    """Shared 5-of-7 setup and one valid signing session.

    The shared session signs an outcome-shaped message hash, so the
    adaptor-relation test and the tamper tests reuse its partials
    instead of paying for fresh sessions.
    """

    @classmethod
    def setUpClass(cls):
        cls.setup = dealer_setup(5, coefficients=COEFFICIENTS)
        cls.signer_ids = (1, 2, 3, 4, 5)
        signers = [
            cls.setup.signer(i, nonce_pair=nonce_pairs(1, cls.signer_ids)[i])
            for i in cls.signer_ids
        ]
        cls.commitments = [s.commitment() for s in signers]
        cls.partials = [s.sign(OUTCOME_MSG, cls.commitments) for s in signers]
        cls.signature = aggregate(
            cls.setup.public, OUTCOME_MSG, cls.commitments, cls.partials
        )


class TestDealerSetup(FrostFixture):
    def test_shares_verify_against_commitments(self):
        for share in self.setup.shares:
            self.assertTrue(verify_share(share, self.setup.public.commitments))

    def test_group_pubkey_is_even_y_commitment_c0(self):
        public = self.setup.public
        self.assertEqual(len(public.group_pubkey), 32)
        self.assertEqual(public.commitments[0][1:], public.group_pubkey)
        self.assertEqual(public.commitments[0][0], 0x02)  # even y

    def test_tampered_share_fails_feldman_verification(self):
        share = self.setup.share(3)
        tampered = Share(share.signer_id, share.value + 1)
        self.assertFalse(verify_share(tampered, self.setup.public.commitments))
        with self.assertRaises(FrostError):
            Signer(self.setup.public, tampered)

    def test_degenerate_dealer_inputs_refused(self):
        with self.assertRaises(FrostError):
            dealer_setup(0)
        with self.assertRaises(FrostError):
            dealer_setup(8, 7)
        with self.assertRaises(FrostError):
            dealer_setup(5, coefficients=[1, 2, 3])  # wrong count
        with self.assertRaises(FrostError):
            dealer_setup(5, coefficients=[0, 2, 3, 4, 5])  # zero secret


class TestSigning(FrostFixture):
    def test_five_of_seven_aggregate_verifies_as_bip340(self):
        self.assertEqual(len(self.signature), 64)
        self.assertTrue(
            bip340.schnorr_verify(
                self.setup.group_pubkey, OUTCOME_MSG, self.signature
            )
        )
        # A different message does not verify under the same signature.
        self.assertFalse(
            bip340.schnorr_verify(
                self.setup.group_pubkey, msg("other"), self.signature
            )
        )

    def test_each_partial_verifies(self):
        for partial in self.partials:
            self.assertTrue(
                verify_partial(
                    self.setup.public, OUTCOME_MSG, self.commitments, partial
                )
            )

    def test_six_and_seven_signers_and_other_subset(self):
        for seed, signer_ids in (
            (2, (1, 2, 3, 4, 5, 6)),
            (3, (1, 2, 3, 4, 5, 6, 7)),
            (4, (3, 4, 5, 6, 7)),  # a different 5-subset
        ):
            with self.subTest(signer_ids=signer_ids):
                message = msg(f"subset {signer_ids}")
                signature = threshold_sign(
                    self.setup,
                    signer_ids,
                    message,
                    nonce_pairs=nonce_pairs(seed, signer_ids),
                )
                self.assertTrue(
                    bip340.schnorr_verify(
                        self.setup.group_pubkey, message, signature
                    )
                )

    def test_default_randomness_full_size_scalars(self):
        # No injected coefficients or nonces: secrets-module scalars.
        # 4-of-7 keeps the slow affine arithmetic bounded.
        setup = dealer_setup(4)
        message = msg("random")
        signature = threshold_sign(setup, (2, 4, 5, 7), message)
        self.assertTrue(
            bip340.schnorr_verify(setup.group_pubkey, message, signature)
        )

    def test_outcome_scalar_adapts_cet_like_phase_1(self):
        # s*G == R + e*P == T(m): the aggregate scalar is the discrete
        # log of the outcome adaptor point, exactly as in Phase 1.
        r_x, s = self.signature[:32], self.signature[32:]
        self.assertNotEqual(r_x, self.setup.group_pubkey)
        self.assertEqual(
            bip340.scalar_point_compressed(s),
            bip340.adaptor_point(self.setup.group_pubkey, r_x, OUTCOME_MSG),
        )


class TestThresholdEnforcement(FrostFixture):
    def test_four_signers_refused_by_api(self):
        with self.assertRaises(FrostError):
            threshold_sign(self.setup, (1, 2, 3, 4), msg("four"))
        with self.assertRaises(FrostError):
            aggregate(
                self.setup.public,
                OUTCOME_MSG,
                self.commitments[:4],
                self.partials[:4],
            )

    def test_forged_aggregate_from_four_partials_does_not_verify(self):
        # Bypass the API and do the session math by hand with only 4
        # of the 5 required shares: Lagrange interpolation over a
        # 4-subset of a degree-4 polynomial does not recover f(0), so
        # the forged aggregate must not verify under the group key.
        signer_ids = (1, 2, 3, 4)
        pairs = nonce_pairs(5, signer_ids)
        commitments = tuple(
            sorted(
                (
                    self.setup.signer(i, nonce_pair=pairs[i]).commitment()
                    for i in signer_ids
                ),
                key=lambda c: c.signer_id,
            )
        )
        message = msg("forged four")
        group_nonce = None
        binding_factors = {}
        for commitment in commitments:
            rho = frost._binding_factor(
                self.setup.public, message, commitments, commitment.signer_id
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
                    "BIP0340/challenge",
                    r_x + self.setup.group_pubkey + message,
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
                + challenge * lam * self.setup.share(signer_id).value
            ) % bip340._N
        forged = r_x + bip340._bytes_from_int(total)
        self.assertFalse(
            bip340.schnorr_verify(self.setup.group_pubkey, message, forged)
        )


class TestTierSeparation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Distinct constant terms: a_0 is the group secret, so tiers
        # sharing it would share a group key and be indistinguishable.
        cls.setups = generate_tier_setups(
            coefficients_by_tier={
                "normal": COEFFICIENTS,
                "stress": [7_000_001] + COEFFICIENTS[1:] + [6_000_013],
                "fallback": [8_000_001] + COEFFICIENTS[1:4],
            }
        )

    def test_three_distinct_tier_pubkeys(self):
        pubkeys = tier_group_pubkeys(self.setups)
        self.assertEqual(set(pubkeys), {"normal", "stress", "fallback"})
        self.assertEqual(len(set(pubkeys.values())), 3)
        for tier, threshold in (("normal", 5), ("stress", 6), ("fallback", 4)):
            self.assertEqual(self.setups[tier].threshold, threshold)
            self.assertEqual(pubkeys[tier], self.setups[tier].group_pubkey)

    def test_tiers_sharing_a_group_key_refused(self):
        # Same constant term in every polynomial = same group secret
        # = same group key for all tiers, whatever the thresholds.
        with self.assertRaises(FrostError):
            generate_tier_setups(
                coefficients_by_tier={
                    "normal": COEFFICIENTS,
                    "stress": COEFFICIENTS + [6_000_013],
                    "fallback": COEFFICIENTS[:4],
                }
            )

    def test_signature_verifies_only_under_its_tier_key(self):
        pubkeys = tier_group_pubkeys(self.setups)
        message = msg("tier separation")
        normal_ids = (1, 2, 3, 4, 5)
        normal_sig = threshold_sign(
            self.setups["normal"],
            normal_ids,
            message,
            nonce_pairs=nonce_pairs(6, normal_ids),
        )
        self.assertTrue(bip340.schnorr_verify(pubkeys["normal"], message, normal_sig))
        self.assertFalse(bip340.schnorr_verify(pubkeys["stress"], message, normal_sig))
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["fallback"], message, normal_sig)
        )

        fallback_ids = (4, 5, 6, 7)
        fallback_sig = threshold_sign(
            self.setups["fallback"],
            fallback_ids,
            message,
            nonce_pairs=nonce_pairs(7, fallback_ids),
        )
        self.assertTrue(
            bip340.schnorr_verify(pubkeys["fallback"], message, fallback_sig)
        )
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["normal"], message, fallback_sig)
        )
        self.assertFalse(
            bip340.schnorr_verify(pubkeys["stress"], message, fallback_sig)
        )

    def test_stress_tier_needs_six(self):
        message = msg("stress")
        with self.assertRaises(FrostError):
            threshold_sign(self.setups["stress"], (1, 2, 3, 4, 5), message)
        stress_ids = (2, 3, 4, 5, 6, 7)
        signature = threshold_sign(
            self.setups["stress"],
            stress_ids,
            message,
            nonce_pairs=nonce_pairs(8, stress_ids),
        )
        self.assertTrue(
            bip340.schnorr_verify(
                self.setups["stress"].group_pubkey, message, signature
            )
        )


class TestIdentifiableAbort(FrostFixture):
    def test_tampered_partial_names_the_bad_signer(self):
        partials = list(self.partials)
        bad = partials[2]
        partials[2] = PartialSignature(bad.signer_id, (bad.value + 1) % bip340._N)
        self.assertFalse(
            verify_partial(
                self.setup.public, OUTCOME_MSG, self.commitments, partials[2]
            )
        )
        with self.assertRaises(InvalidPartialError) as caught:
            aggregate(self.setup.public, OUTCOME_MSG, self.commitments, partials)
        self.assertEqual(caught.exception.signer_id, bad.signer_id)
        self.assertIn(str(bad.signer_id), str(caught.exception))

    def test_swapped_commitment_breaks_partial_verification(self):
        # Swap signer 1's and signer 2's hiding commitments after the
        # partials were produced: the session the aggregator derives
        # is not the session the signers signed in, so verification
        # of the affected partials fails and aggregation refuses.
        first, second = self.commitments[0], self.commitments[1]
        swapped = [
            NonceCommitment(first.signer_id, second.hiding, first.binding),
            NonceCommitment(second.signer_id, first.hiding, second.binding),
        ] + self.commitments[2:]
        self.assertFalse(
            verify_partial(
                self.setup.public, OUTCOME_MSG, swapped, self.partials[0]
            )
        )
        with self.assertRaises(InvalidPartialError):
            aggregate(self.setup.public, OUTCOME_MSG, swapped, self.partials)


class TestSafetyRails(FrostFixture):
    def test_nonce_pair_reuse_refused(self):
        signer_ids = (1, 2, 3, 4, 5)
        pairs = nonce_pairs(9, signer_ids)
        signers = [
            self.setup.signer(i, nonce_pair=pairs[i]) for i in signer_ids
        ]
        commitments = [s.commitment() for s in signers]
        message = msg("nonce reuse")
        signers[0].sign(message, commitments)
        with self.assertRaises(FrostError):
            signers[0].sign(msg("second outcome"), commitments)
        with self.assertRaises(FrostError):
            signers[0].commitment()

    def test_sign_before_commitment_refused(self):
        signer = self.setup.signer(1, nonce_pair=nonce_pairs(10, (1,))[1])
        with self.assertRaises(FrostError):
            signer.sign(OUTCOME_MSG, self.commitments)

    def test_duplicate_and_unknown_signer_ids_refused(self):
        with self.assertRaises(FrostError):
            threshold_sign(self.setup, (1, 2, 3, 4, 4), msg("dup"))
        with self.assertRaises(FrostError):
            self.setup.signer(8)
        duplicated = self.commitments + [self.commitments[0]]
        with self.assertRaises(FrostError):
            aggregate(
                self.setup.public, OUTCOME_MSG, duplicated, self.partials
            )
        unknown = [
            NonceCommitment(8, c.hiding, c.binding) if i == 0 else c
            for i, c in enumerate(self.commitments)
        ]
        with self.assertRaises(FrostError):
            aggregate(self.setup.public, OUTCOME_MSG, unknown, self.partials)

    def test_malformed_commitment_points_refused(self):
        good = self.commitments[0]
        # x-coordinate that is not on the curve.
        bad_x = next(
            x for x in range(1, 100) if bip340._lift_x(x) is None
        )
        malformed = [
            b"\x02" + bad_x.to_bytes(32, "big"),  # off-curve
            b"\x04" + good.hiding[1:],  # uncompressed prefix
            b"\x02" + bip340._P.to_bytes(32, "big"),  # x out of field
            good.hiding[:32],  # truncated
        ]
        for hiding in malformed:
            with self.subTest(hiding=hiding.hex()):
                commitments = [
                    NonceCommitment(good.signer_id, hiding, good.binding)
                ] + self.commitments[1:]
                with self.assertRaises(FrostError):
                    aggregate(
                        self.setup.public,
                        OUTCOME_MSG,
                        commitments,
                        self.partials,
                    )

    def test_message_must_be_32_bytes(self):
        for bad_msg in (b"", b"\x00" * 31, b"\x00" * 33, "not bytes"):
            with self.subTest(bad_msg=repr(bad_msg)[:20]):
                with self.assertRaises(FrostError):
                    threshold_sign(self.setup, (1, 2, 3, 4, 5), bad_msg)
                with self.assertRaises(FrostError):
                    aggregate(
                        self.setup.public,
                        bad_msg,
                        self.commitments,
                        self.partials,
                    )

    def test_partial_set_must_match_commitment_set(self):
        with self.assertRaises(FrostError):
            aggregate(
                self.setup.public,
                OUTCOME_MSG,
                self.commitments,
                self.partials[:-1] + [self.partials[0]],
            )


class TestDeterministicVector(unittest.TestCase):
    def test_pinned_vector(self):
        coefficients = [0x5A7D0001, 0x5A7D0002, 0x5A7D0003,
                        0x5A7D0004, 0x5A7D0005]
        setup = dealer_setup(5, coefficients=coefficients)
        self.assertEqual(
            setup.group_pubkey.hex(),
            "95c917ac795265ec7948c31eb6f33afc995abfc3895f64ada553c5d5bdb5aac9",
        )
        message = hashlib.sha256(
            b"SATD FROST deterministic test vector v1"
        ).digest()
        pairs = {i: (0xD0000000 + i, 0xE0000000 + i * 257) for i in range(1, 6)}
        signature = threshold_sign(setup, (1, 2, 3, 4, 5), message,
                                   nonce_pairs=pairs)
        self.assertEqual(
            signature.hex(),
            "a98ce50dcecf4057e3840f9371c0313d47e14c6f4bae809b3fbbbf57893db922"
            "1c59a012177b6013ac0f1bc0182eae3265f44177ac933c69c766263e9f5ae7d1",
        )
        self.assertTrue(
            bip340.schnorr_verify(setup.group_pubkey, message, signature)
        )


if __name__ == "__main__":
    unittest.main()

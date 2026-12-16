"""Tests for proactive FROST share resharing (post-v1.0 hardening).

Same participants, same threshold, same group key; only the shares
refresh. Deterministic small coefficients keep the pure-Python curve
arithmetic fast; one test uses the default secure-randomness path.
"""

import hashlib
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import frost  # noqa: E402
import reshare  # noqa: E402
from frost import DealerSetup, FrostError, Share, dealer_setup, threshold_sign, verify_share  # noqa: E402
from reshare import (  # noqa: E402
    ReshareAbortError,
    ReshareSession,
    make_contribution,
    reshare_session_id,
    verify_subshare,
)

COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]
MSG = hashlib.sha256(b"SATD reshare test message").digest()


def delta_coefficients(dealer_id, threshold=5):
    return [
        dealer_id * 100_003 + j * 10_007 + 13
        for j in range(threshold - 1)
    ]


def run_session(setup, epoch=1, dealers=None, bad_dealer=None):
    """Full honest session; optionally corrupt one dealer's subshares."""
    session = ReshareSession(setup.public, epoch)
    contributions = {}
    for dealer_id in dealers or setup.public.participant_ids:
        contribution = make_contribution(
            setup.public,
            dealer_id,
            epoch,
            coefficients=delta_coefficients(dealer_id, setup.threshold),
        )
        if dealer_id == bad_dealer:
            contribution = replace(
                contribution,
                subshares=tuple(
                    (i, (v + 1) % bip340._N)
                    for i, v in contribution.subshares
                ),
            )
        contributions[dealer_id] = contribution
        session.add_contribution(contribution)
    return session, contributions


def derive_all(session, setup, contributions):
    new_shares = []
    for share in setup.shares:
        received = {
            dealer_id: contributions[dealer_id].subshare_for(share.signer_id)
            for dealer_id in session.qualified
        }
        new_shares.append(session.derive_new_share(share, received))
    return tuple(new_shares)


class ReshareHappyPath(unittest.TestCase):
    def setUp(self):
        self.setup = dealer_setup(5, 7, coefficients=COEFFICIENTS)

    def test_same_group_key_new_shares_sign(self):
        session, contributions = run_session(self.setup)
        new_public = session.new_public()
        new_shares = derive_all(session, self.setup, contributions)
        self.assertEqual(new_public.group_pubkey, self.setup.group_pubkey)
        self.assertEqual(new_public.commitments[0], self.setup.public.commitments[0])
        self.assertNotEqual(new_public.commitments[1:], self.setup.public.commitments[1:])
        for old, new in zip(self.setup.shares, new_shares):
            self.assertNotEqual(old.value, new.value)
            self.assertTrue(verify_share(new, new_public.commitments))
            self.assertFalse(verify_share(old, new_public.commitments))
            self.assertEqual(
                new_public.verification_share(new.signer_id),
                frost._encode_point(bip340._point_mul(new.value)),
            )
        new_setup = DealerSetup(public=new_public, shares=new_shares)
        signature = threshold_sign(new_setup, [2, 3, 5, 6, 7], MSG)
        self.assertTrue(
            bip340.schnorr_verify(self.setup.group_pubkey, MSG, signature)
        )

    def test_new_share_matches_independent_delta_arithmetic(self):
        session, contributions = run_session(self.setup)
        share = self.setup.share(3)
        received = {
            d: contributions[d].subshare_for(3) for d in session.qualified
        }
        new = session.derive_new_share(share, received)
        expected = share.value
        for dealer_id in session.qualified:
            for j, b in enumerate(delta_coefficients(dealer_id), start=1):
                expected = (expected + b * 3**j) % bip340._N
        self.assertEqual(new.value, expected)

    def test_subset_of_dealers_at_threshold_qualifies(self):
        session, contributions = run_session(self.setup, dealers=[1, 2, 3, 4, 5])
        self.assertEqual(session.qualified, (1, 2, 3, 4, 5))
        new_shares = derive_all(session, self.setup, contributions)
        new_public = session.new_public()
        for new in new_shares:
            self.assertTrue(verify_share(new, new_public.commitments))

    def test_random_coefficients_path(self):
        setup = dealer_setup(2, 3)
        session = ReshareSession(setup.public, 7)
        contributions = {}
        for dealer_id in setup.public.participant_ids:
            contributions[dealer_id] = make_contribution(
                setup.public, dealer_id, 7
            )
            session.add_contribution(contributions[dealer_id])
        new_public = session.new_public()
        self.assertEqual(new_public.group_pubkey, setup.group_pubkey)
        for share in setup.shares:
            received = {
                d: contributions[d].subshare_for(share.signer_id)
                for d in session.qualified
            }
            new = session.derive_new_share(share, received)
            self.assertTrue(verify_share(new, new_public.commitments))

    def test_second_epoch_reshares_the_refreshed_sharing(self):
        session, contributions = run_session(self.setup, epoch=1)
        new_public = session.new_public()
        new_shares = derive_all(session, self.setup, contributions)
        refreshed = DealerSetup(public=new_public, shares=new_shares)
        session2, contributions2 = run_session(refreshed, epoch=2)
        final_public = session2.new_public()
        self.assertEqual(final_public.group_pubkey, self.setup.group_pubkey)
        for share in derive_all(session2, refreshed, contributions2):
            self.assertTrue(verify_share(share, final_public.commitments))


class ReshareComplaints(unittest.TestCase):
    def setUp(self):
        self.setup = dealer_setup(5, 7, coefficients=COEFFICIENTS)

    def test_bad_dealer_disqualified_and_excluded(self):
        session, contributions = run_session(self.setup, bad_dealer=4)
        bad = contributions[4].subshare_for(1)
        self.assertTrue(session.complain(4, 1, bad))
        self.assertEqual(session.disqualified, (4,))
        self.assertNotIn(4, session.qualified)
        new_public = session.new_public()
        for share in derive_all(session, self.setup, contributions):
            self.assertTrue(verify_share(share, new_public.commitments))

    def test_false_complaint_recorded_dealer_stays(self):
        session, contributions = run_session(self.setup)
        good = contributions[2].subshare_for(3)
        self.assertFalse(session.complain(2, 3, good))
        self.assertEqual(session.false_complaints, ((2, 3),))
        self.assertIn(2, session.qualified)

    def test_reveal_cap_aborts_before_delta_reconstruction(self):
        setup = dealer_setup(3, 5, coefficients=[11, 22, 33])
        session, contributions = run_session(setup, bad_dealer=1)
        # threshold-1 = 2 reveals would reconstruct dealer 1's delta.
        self.assertTrue(
            session.complain(1, 2, contributions[1].subshare_for(2))
        )
        with self.assertRaises(ReshareAbortError):
            session.complain(1, 3, contributions[1].subshare_for(3))
        with self.assertRaises(ReshareAbortError):
            session.new_public()

    def test_too_few_qualified_aborts(self):
        session, _ = run_session(self.setup, dealers=[1, 2, 3, 4])
        with self.assertRaises(ReshareAbortError):
            session.new_public()
        with self.assertRaises(ReshareAbortError):
            session.derive_new_share(self.setup.share(1), {})

    def test_derive_refuses_missing_or_invalid_subshare(self):
        session, contributions = run_session(self.setup, bad_dealer=6)
        share = self.setup.share(1)
        received = {
            d: contributions[d].subshare_for(1) for d in session.qualified
        }
        with self.assertRaises(FrostError):
            session.derive_new_share(share, received)  # 6 invalid
        session.complain(6, 1, contributions[6].subshare_for(1))
        received = {
            d: contributions[d].subshare_for(1) for d in session.qualified
        }
        del received[1]
        with self.assertRaises(FrostError):
            session.derive_new_share(share, received)  # 1 missing


class ReshareValidation(unittest.TestCase):
    def setUp(self):
        self.setup = dealer_setup(5, 7, coefficients=COEFFICIENTS)

    def test_replay_from_other_epoch_or_group_refused(self):
        session = ReshareSession(self.setup.public, 2)
        stale = make_contribution(
            self.setup.public, 1, 1, coefficients=delta_coefficients(1)
        )
        with self.assertRaises(FrostError):
            session.add_contribution(stale)
        other = dealer_setup(5, 7, coefficients=[9, 8, 7, 6, 5])
        foreign = make_contribution(
            other.public, 1, 2, coefficients=delta_coefficients(1)
        )
        with self.assertRaises(FrostError):
            session.add_contribution(foreign)
        self.assertNotEqual(
            reshare_session_id(self.setup.public, 1),
            reshare_session_id(self.setup.public, 2),
        )

    def test_duplicate_and_non_participant_dealer_refused(self):
        session, _ = run_session(self.setup, dealers=[1])
        again = make_contribution(
            self.setup.public, 1, 1, coefficients=delta_coefficients(1)
        )
        with self.assertRaises(FrostError):
            session.add_contribution(again)
        with self.assertRaises(FrostError):
            make_contribution(self.setup.public, 99, 1)

    def test_threshold_one_and_bad_epoch_refused(self):
        single = dealer_setup(1, 3, coefficients=[42])
        with self.assertRaises(FrostError):
            ReshareSession(single.public, 1)
        with self.assertRaises(FrostError):
            ReshareSession(self.setup.public, 0)
        with self.assertRaises(FrostError):
            make_contribution(self.setup.public, 1, -1)

    def test_zero_or_wrong_count_coefficients_refused(self):
        with self.assertRaises(FrostError):
            make_contribution(
                self.setup.public, 1, 1, coefficients=[1, 0, 3, 4]
            )
        with self.assertRaises(FrostError):
            make_contribution(self.setup.public, 1, 1, coefficients=[1, 2])

    def test_verify_subshare_rejects_tampering(self):
        contribution = make_contribution(
            self.setup.public, 1, 1, coefficients=delta_coefficients(1)
        )
        value = contribution.subshare_for(2)
        self.assertTrue(
            verify_subshare(self.setup.public, contribution, 2, value)
        )
        self.assertFalse(
            verify_subshare(self.setup.public, contribution, 2, value + 1)
        )
        self.assertFalse(
            verify_subshare(self.setup.public, contribution, 3, value)
        )
        self.assertFalse(
            verify_subshare(self.setup.public, contribution, 2, -1)
        )

    def test_old_share_must_verify_before_deriving(self):
        session, contributions = run_session(self.setup)
        forged = Share(1, self.setup.share(1).value + 1)
        received = {
            d: contributions[d].subshare_for(1) for d in session.qualified
        }
        with self.assertRaises(FrostError):
            session.derive_new_share(forged, received)


if __name__ == "__main__":
    unittest.main()

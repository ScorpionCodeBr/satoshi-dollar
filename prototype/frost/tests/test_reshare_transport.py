"""Tests for proactive resharing over authenticated channels.

Post-v1.0 hardening slice: ``reshare.py`` core wired over the
mutually authenticated peer channels of ``auth_transport.py``.
Subshares travel only dealer->recipient, complaints are broadcast
evidence, and derivation requires every participant's transcript
digest to agree, so equivocation or partial delivery fails closed
with the old sharing in force. Deterministic identity/coefficient/
ephemeral material is a test fixture only.
"""

import hashlib
import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import bip340  # noqa: E402
import reshare  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthTransportError,
    FrameRejected,
    Roster,
    generate_identity,
)
from frost import (  # noqa: E402
    DealerSetup,
    dealer_setup,
    threshold_sign,
    verify_share,
)
from reshare import ReshareAbortError  # noqa: E402
from reshare_transport import (  # noqa: E402
    AuthenticatedReshareParticipant,
    ReshareTransportError,
    encode_contribution_message,
)

COEFFICIENTS = [1_000_003, 2_000_003, 3_000_017, 4_000_037, 5_000_011]
MSG = hashlib.sha256(b"SATD reshare transport test message").digest()
OUTSIDER_ID = 8


def delta_coefficients(dealer_id, threshold=5):
    return [
        dealer_id * 100_003 + j * 10_007 + 13
        for j in range(threshold - 1)
    ]


def identity_secret(participant_id):
    return hashlib.sha256(
        f"SATD reshare transport test identity {participant_id}".encode()
    ).digest()


class ReshareTransportFixture(unittest.TestCase):
    threshold = 5
    count = 7

    def setUp(self):
        self.setup = dealer_setup(
            self.threshold, self.count,
            coefficients=COEFFICIENTS[: self.threshold],
        )
        self.ids = self.setup.public.participant_ids
        self.identities = {
            pid: generate_identity(pid, secret=identity_secret(pid))
            for pid in (*self.ids, OUTSIDER_ID)
        }
        self.roster = Roster.from_identities(self.identities.values())
        self.endpoints = {
            share.signer_id: AuthenticatedReshareParticipant(
                self.setup.public, 1, share,
                self.identities[share.signer_id], self.roster,
            )
            for share in self.setup.shares
        }
        self.connect_all()

    def connect_pair(self, low, high):
        hello = self.endpoints[low].begin_peer_handshake(
            high, ephemeral_secret=0xE0_0000 + low * 10_729 + high * 7_919
        )
        pending, response = self.endpoints[high].begin_peer_response(
            hello,
            ephemeral_secret=0xF0_0000 + high * 10_729 + low * 7_919,
        )
        confirm = self.endpoints[low].accept_peer_response(high, response)
        _, finished = self.endpoints[high].finish_peer_handshake(
            pending, confirm
        )
        self.endpoints[low].accept_peer_finished(high, finished)

    def connect_all(self):
        for low, high in itertools.combinations(self.ids, 2):
            self.connect_pair(low, high)

    def deliver(self, frames_by_sender):
        """frames_by_sender: {sender: {recipient: frame}}."""
        for sender, frames in frames_by_sender.items():
            for recipient, frame in frames.items():
                endpoint = self.endpoints[recipient]
                endpoint.receive_frame(
                    endpoint.peer_channel_for(sender), frame
                )

    def run_contributions(self, bad_dealer=None, bad_recipients=()):
        frames = {}
        for pid in self.ids:
            endpoint = self.endpoints[pid]
            endpoint.prepare_contribution(
                coefficients=delta_coefficients(pid, self.threshold)
            )
            produced = {}
            for recipient in self.ids:
                if recipient == pid:
                    continue
                if pid == bad_dealer and recipient in bad_recipients:
                    # Corrupted subshare under the dealer's real
                    # commitments, as its first frame on that channel:
                    # the Feldman check is what catches it.
                    contribution = reshare.make_contribution(
                        self.setup.public, pid, 1,
                        coefficients=delta_coefficients(
                            pid, self.threshold
                        ),
                    )
                    channel = endpoint.peer_channel_for(recipient)
                    produced[recipient] = channel.send(
                        encode_contribution_message(
                            endpoint.session_id,
                            pid,
                            recipient,
                            contribution.delta_commitments,
                            (contribution.subshare_for(recipient) + 1)
                            % bip340._N,
                        )
                    )
                else:
                    produced[recipient] = endpoint.contribution_frame(
                        recipient
                    )
            frames[pid] = produced
        self.deliver(frames)

    def run_complaints(self):
        for pid in self.ids:
            for recipient, complaint_frames in (
                self.endpoints[pid].complaint_frames().items()
            ):
                endpoint = self.endpoints[recipient]
                for frame in complaint_frames:
                    endpoint.receive_frame(
                        endpoint.peer_channel_for(pid), frame
                    )

    def run_transcripts(self):
        self.deliver({
            pid: self.endpoints[pid].transcript_frames() for pid in self.ids
        })

    def derive_all(self):
        return {pid: self.endpoints[pid].derive() for pid in self.ids}


class HappyPath(ReshareTransportFixture):
    def test_full_epoch_same_group_key_new_shares_sign(self):
        self.run_contributions()
        self.run_complaints()
        self.run_transcripts()
        derived = self.derive_all()
        new_publics = {pid: pub for pid, (_, pub) in derived.items()}
        first = new_publics[self.ids[0]]
        for public in new_publics.values():
            self.assertEqual(public, first)
        self.assertEqual(first.group_pubkey, self.setup.group_pubkey)
        self.assertNotEqual(
            first.commitments[1:], self.setup.public.commitments[1:]
        )
        new_shares = tuple(derived[pid][0] for pid in self.ids)
        for old, new in zip(self.setup.shares, new_shares):
            self.assertNotEqual(old.value, new.value)
            self.assertTrue(verify_share(new, first.commitments))
            self.assertFalse(verify_share(old, first.commitments))
        new_setup = DealerSetup(public=first, shares=new_shares)
        signature = threshold_sign(
            new_setup, list(self.ids[: self.threshold]), MSG
        )
        self.assertTrue(
            bip340.schnorr_verify(first.group_pubkey, MSG, signature)
        )

    def test_matches_in_process_core(self):
        session = reshare.ReshareSession(self.setup.public, 1)
        contributions = {}
        for pid in self.ids:
            contribution = reshare.make_contribution(
                self.setup.public, pid, 1,
                coefficients=delta_coefficients(pid, self.threshold),
            )
            contributions[pid] = contribution
            session.add_contribution(contribution)
        self.run_contributions()
        self.run_complaints()
        self.run_transcripts()
        derived = self.derive_all()
        self.assertEqual(derived[self.ids[0]][1], session.new_public())
        for share in self.setup.shares:
            expected = session.derive_new_share(
                share,
                {
                    dealer: contributions[dealer].subshare_for(
                        share.signer_id
                    )
                    for dealer in session.qualified
                },
            )
            self.assertEqual(derived[share.signer_id][0], expected)


class BadDealer(ReshareTransportFixture):
    def test_bad_subshare_complaint_disqualifies_and_epoch_derives(self):
        self.run_contributions(bad_dealer=3, bad_recipients=(5,))
        self.run_complaints()
        for endpoint in self.endpoints.values():
            self.assertEqual(endpoint.disqualified, (3,))
        self.run_transcripts()
        derived = self.derive_all()
        new_public = derived[self.ids[0]][1]
        self.assertEqual(new_public.group_pubkey, self.setup.group_pubkey)
        for pid in self.ids:
            self.assertTrue(
                verify_share(derived[pid][0], new_public.commitments)
            )


class Equivocation(ReshareTransportFixture):
    def test_equivocating_dealer_blocks_derivation_everywhere(self):
        frames = {}
        for pid in self.ids:
            endpoint = self.endpoints[pid]
            endpoint.prepare_contribution(
                coefficients=delta_coefficients(pid, self.threshold)
            )
            frames[pid] = {
                recipient: endpoint.contribution_frame(recipient)
                for recipient in self.ids
                if recipient != pid and not (pid == 2 and recipient == 6)
            }
        # Dealer 2 shows participant 6 different commitments (and a
        # subshare matching them) than everyone else, as its first
        # frame on that channel.
        alt = reshare.make_contribution(
            self.setup.public, 2, 1,
            coefficients=[c + 999_983
                          for c in delta_coefficients(2, self.threshold)],
        )
        channel = self.endpoints[2].peer_channel_for(6)
        frames[2][6] = channel.send(
            encode_contribution_message(
                self.endpoints[2].session_id, 2, 6,
                alt.delta_commitments, alt.subshare_for(6),
            )
        )
        self.deliver(frames)
        self.run_complaints()
        self.run_transcripts()
        for pid in self.ids:
            with self.assertRaises(ReshareAbortError):
                self.endpoints[pid].derive()


class Refusals(ReshareTransportFixture):
    def test_outsider_gets_no_peer_channel(self):
        with self.assertRaises(AuthTransportError):
            self.endpoints[1].begin_peer_handshake(OUTSIDER_ID)

    def test_contribution_claiming_another_dealer_refused(self):
        contribution = reshare.make_contribution(
            self.setup.public, 3, 1,
            coefficients=delta_coefficients(3, self.threshold),
        )
        # Participant 2 sends a contribution claiming dealer 3 on
        # its own authenticated channel to participant 1.
        channel = self.endpoints[2].peer_channel_for(1)
        frame = channel.send(
            encode_contribution_message(
                self.endpoints[2].session_id, 3, 1,
                contribution.delta_commitments,
                contribution.subshare_for(1),
            )
        )
        with self.assertRaises(ReshareTransportError):
            self.endpoints[1].receive_frame(
                self.endpoints[1].peer_channel_for(2), frame
            )

    def test_contribution_addressed_to_another_recipient_refused(self):
        contribution = reshare.make_contribution(
            self.setup.public, 2, 1,
            coefficients=delta_coefficients(2, self.threshold),
        )
        channel = self.endpoints[2].peer_channel_for(1)
        frame = channel.send(
            encode_contribution_message(
                self.endpoints[2].session_id, 2, 4,
                contribution.delta_commitments,
                contribution.subshare_for(4),
            )
        )
        with self.assertRaises(ReshareTransportError):
            self.endpoints[1].receive_frame(
                self.endpoints[1].peer_channel_for(2), frame
            )

    def test_wrong_session_refused(self):
        contribution = reshare.make_contribution(
            self.setup.public, 2, 2,
            coefficients=delta_coefficients(2, self.threshold),
        )
        channel = self.endpoints[2].peer_channel_for(1)
        frame = channel.send(
            encode_contribution_message(
                reshare.reshare_session_id(self.setup.public, 2), 2, 1,
                contribution.delta_commitments,
                contribution.subshare_for(1),
            )
        )
        with self.assertRaises(ReshareTransportError):
            self.endpoints[1].receive_frame(
                self.endpoints[1].peer_channel_for(2), frame
            )

    def test_frame_replay_refused_by_channel_sequence(self):
        frames = self.endpoints[2].contribution_frames(
            coefficients=delta_coefficients(2, self.threshold)
        )
        endpoint = self.endpoints[1]
        channel = endpoint.peer_channel_for(2)
        endpoint.receive_frame(channel, frames[1])
        with self.assertRaises(FrameRejected):
            endpoint.receive_frame(channel, frames[1])

    def test_transcript_refused_until_every_contribution_arrives(self):
        frames = {}
        for pid in self.ids:
            frames[pid] = self.endpoints[pid].contribution_frames(
                coefficients=delta_coefficients(pid, self.threshold)
            )
        # Withhold dealer 7's contribution to participant 1.
        del frames[7][1]
        self.deliver(frames)
        with self.assertRaises(ReshareTransportError):
            self.endpoints[1].transcript_frames()

    def test_derive_refused_without_all_digests(self):
        self.run_contributions()
        self.run_complaints()
        frames = {
            pid: self.endpoints[pid].transcript_frames() for pid in self.ids
        }
        del frames[7][1]
        self.deliver(frames)
        with self.assertRaises(ReshareAbortError):
            self.endpoints[1].derive()


class SmallThresholdRevealCap(ReshareTransportFixture):
    threshold = 2
    count = 3

    def test_any_complaint_aborts_at_threshold_two(self):
        self.run_contributions(bad_dealer=2, bad_recipients=(3,))
        # One revealed subshare of a linear delta reconstructs it:
        # the core aborts the complainant's session fail-closed, so
        # no transcript digest from it can ever let anyone derive.
        with self.assertRaises(ReshareAbortError):
            self.endpoints[3].complaint_frames()


if __name__ == "__main__":
    unittest.main()

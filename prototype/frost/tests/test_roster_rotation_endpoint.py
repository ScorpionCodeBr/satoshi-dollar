"""Tests for adopting roster rotation certificates in AuthEndpoint.

Post-v1.0 hardening slice: ``roster_rotation.py`` verifies a
certificate against a pinned roster; these tests prove a live
endpoint adopts the successor roster (and, for a self-rotation,
the successor identity) only between sessions, only at exactly
the next epoch, and that handshakes afterwards pin the successor:
the new key is accepted, the old key is refused like an
impostor's, and a peer still on the previous epoch cannot
handshake. Deterministic identity/ephemeral material is a test
fixture only.
"""

import dataclasses
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    HandshakeError,
    Roster,
    generate_identity,
)
from roster_rotation import (  # noqa: E402
    RosterRotationError,
    apply_rotation,
    create_rotation_certificate,
)

AUX_ZERO = bytes(32)
IDS = (0, 1, 2, 3)


def identity(participant_id, generation=0):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            f"SATD roster rotation endpoint test identity "
            f"{participant_id} gen {generation}".encode()
        ).digest(),
    )


class EndpointRotationFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = {pid: identity(pid) for pid in IDS}
        cls.genesis = Roster.from_identities(cls.identities.values())

    def setUp(self):
        self._counter = 0
        self.endpoints = {
            pid: AuthEndpoint(self.identities[pid], self.genesis)
            for pid in IDS
        }

    def _next(self):
        self._counter += 1
        return self._counter

    def certificate(self, roster, epoch, participant_id, generation=1,
                    old_identity=None):
        new_identity = identity(participant_id, generation)
        certificate = create_rotation_certificate(
            roster, epoch,
            old_identity or self.identities[participant_id],
            new_identity, aux_rand=AUX_ZERO,
        )
        return certificate, new_identity

    def state(self, endpoint):
        return (
            endpoint.roster_epoch,
            endpoint.roster.digest,
            endpoint.identity_matches_roster(),
        )

    def establish(self, initiator_endpoint, responder_endpoint):
        counter = self._next()
        initiator = initiator_endpoint.initiate(
            responder_endpoint.participant_id,
            context_id=hashlib.sha256(
                f"endpoint rotation context {counter}".encode()
            ).digest(),
            ephemeral_secret=1_000_003 + counter * 100_003,
        )
        responder = responder_endpoint.respond(
            initiator.hello,
            ephemeral_secret=2_000_003 + counter * 100_003,
            aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        return initiator_channel, responder_channel


class EndpointRotationTests(EndpointRotationFixture):
    def test_adopt_other_rotation_new_key_handshakes_old_refused(self):
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        peer = self.endpoints[1]
        self.assertEqual(peer.roster_epoch, 0)  # genesis default
        self.assertEqual(peer.apply_roster_rotation(certificate), 1)
        self.assertEqual(peer.roster_epoch, 1)
        self.assertEqual(peer.roster.pubkey_for(2), new_two.pubkey)
        # The rotating participant adopts the same certificate as a
        # self-rotation, supplying its new identity.
        self.endpoints[2].apply_roster_rotation(
            certificate, new_identity=new_two
        )
        initiator_channel, responder_channel = self.establish(
            self.endpoints[2], peer
        )
        frame = initiator_channel.send(b"rotated")
        self.assertEqual(responder_channel.receive(frame), b"rotated")
        initiator_channel.close()
        responder_channel.close()
        # The old key, even knowing the successor roster, is now an
        # impostor for participant 2 at the adopted peer.
        impostor = AuthEndpoint(self.identities[2], peer.roster)
        with self.assertRaises(HandshakeError):
            self.establish(impostor, peer)

    def test_self_rotation_with_new_identity_handshakes(self):
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        endpoint = self.endpoints[2]
        self.assertEqual(
            endpoint.apply_roster_rotation(
                certificate, new_identity=new_two
            ),
            1,
        )
        self.assertTrue(endpoint.identity_matches_roster())
        self.assertEqual(
            endpoint.roster.pubkey_for(2), new_two.pubkey
        )
        self.assertNotEqual(
            endpoint.roster.pubkey_for(2), self.identities[2].pubkey
        )
        self.endpoints[1].apply_roster_rotation(certificate)
        initiator_channel, responder_channel = self.establish(
            endpoint, self.endpoints[1]
        )
        frame = responder_channel.send(b"self-rotated")
        self.assertEqual(initiator_channel.receive(frame),
                         b"self-rotated")
        initiator_channel.close()
        responder_channel.close()

    def test_self_rotation_without_or_wrong_identity_refused(self):
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        endpoint = self.endpoints[2]
        before = self.state(endpoint)
        with self.assertRaises(AuthTransportError):  # none supplied
            endpoint.apply_roster_rotation(certificate)
        with self.assertRaises(AuthTransportError):  # wrong key
            endpoint.apply_roster_rotation(
                certificate, new_identity=identity(2, 7)
            )
        with self.assertRaises(AuthTransportError):  # wrong id
            endpoint.apply_roster_rotation(
                certificate, new_identity=identity(3, 1)
            )
        with self.assertRaises(AuthTransportError):  # not an Identity
            endpoint.apply_roster_rotation(
                certificate, new_identity=b"not an identity"
            )
        self.assertEqual(self.state(endpoint), before)
        # The refusals changed nothing: the correct adoption works.
        self.assertEqual(
            endpoint.apply_roster_rotation(
                certificate, new_identity=new_two
            ),
            1,
        )

    def test_other_rotation_with_identity_supplied_refused(self):
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        peer = self.endpoints[1]
        before = self.state(peer)
        with self.assertRaises(AuthTransportError):
            peer.apply_roster_rotation(
                certificate, new_identity=new_two
            )
        with self.assertRaises(AuthTransportError):
            peer.apply_roster_rotation(
                certificate, new_identity=self.identities[1]
            )
        self.assertEqual(self.state(peer), before)
        self.assertEqual(peer.apply_roster_rotation(certificate), 1)

    def test_gap_replay_forged_and_foreign_refused_no_change(self):
        first, new_two = self.certificate(self.genesis, 0, 2)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        second, _ = self.certificate(roster1, epoch1, 3)
        foreign_roster = Roster.from_identities(
            [identity(pid, 9) for pid in IDS]
        )
        foreign, _ = self.certificate(
            foreign_roster, 0, 2, generation=10,
            old_identity=identity(2, 9),
        )
        peer = self.endpoints[1]
        before = self.state(peer)
        with self.assertRaises(RosterRotationError):  # gap
            peer.apply_roster_rotation(second)
        with self.assertRaises(RosterRotationError):  # forged
            peer.apply_roster_rotation(
                dataclasses.replace(first, old_signature=bytes(64))
            )
        with self.assertRaises(RosterRotationError):  # forged new key
            peer.apply_roster_rotation(
                dataclasses.replace(first, new_signature=bytes(64))
            )
        with self.assertRaises(RosterRotationError):  # foreign roster
            peer.apply_roster_rotation(foreign)
        with self.assertRaises(RosterRotationError):  # not a certificate
            peer.apply_roster_rotation(b"certificate?")
        self.assertEqual(self.state(peer), before)
        self.assertEqual(peer.apply_roster_rotation(first), 1)
        adopted = self.state(peer)
        with self.assertRaises(RosterRotationError):  # replay
            peer.apply_roster_rotation(first)
        self.assertEqual(self.state(peer), adopted)
        self.assertEqual(peer.roster.pubkey_for(2), new_two.pubkey)

    def test_chain_of_two_rotations_adopted_in_order(self):
        first, _ = self.certificate(self.genesis, 0, 2)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        second, new_three = self.certificate(roster1, epoch1, 3)
        peer = self.endpoints[1]
        self.assertEqual(peer.apply_roster_rotation(first), 1)
        self.assertEqual(peer.apply_roster_rotation(second), 2)
        self.assertEqual(peer.roster_epoch, 2)
        # Participant 3 adopts the first as another's rotation and
        # the second as its own, then handshakes under the new key.
        endpoint_three = self.endpoints[3]
        endpoint_three.apply_roster_rotation(first)
        endpoint_three.apply_roster_rotation(
            second, new_identity=new_three
        )
        initiator_channel, responder_channel = self.establish(
            endpoint_three, peer
        )
        frame = initiator_channel.send(b"epoch two")
        self.assertEqual(responder_channel.receive(frame), b"epoch two")
        initiator_channel.close()
        responder_channel.close()

    def test_adoption_refused_during_handshake_and_open_channel(self):
        certificate, _ = self.certificate(self.genesis, 0, 2)
        peer = self.endpoints[1]
        before = self.state(peer)
        initiator = peer.initiate(
            2,
            context_id=hashlib.sha256(b"active session").digest(),
            ephemeral_secret=3_000_003,
        )
        with self.assertRaises(AuthTransportError):  # initiator side
            peer.apply_roster_rotation(certificate)
        responder = self.endpoints[2].respond(
            initiator.hello, ephemeral_secret=4_000_003,
            aux_rand=AUX_ZERO,
        )
        with self.assertRaises(AuthTransportError):  # responder side
            self.endpoints[2].apply_roster_rotation(
                certificate, new_identity=identity(2, 1)
            )
        self.assertEqual(self.state(peer), before)
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        with self.assertRaises(AuthTransportError):  # channel open
            peer.apply_roster_rotation(certificate)
        self.assertEqual(self.state(peer), before)
        initiator_channel.close()
        # Between sessions again: adoption succeeds.
        self.assertEqual(peer.apply_roster_rotation(certificate), 1)
        responder_channel.close()

    def test_failed_handshake_does_not_block_adoption(self):
        certificate, _ = self.certificate(self.genesis, 0, 2)
        peer = self.endpoints[1]
        initiator = peer.initiate(
            2,
            context_id=hashlib.sha256(b"failed session").digest(),
            ephemeral_secret=5_000_003,
        )
        with self.assertRaises(HandshakeError):
            initiator.accept_response(b"junk")
        self.assertEqual(peer.apply_roster_rotation(certificate), 1)

    def test_mixed_epoch_peers_cannot_handshake(self):
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        self.endpoints[2].apply_roster_rotation(
            certificate, new_identity=new_two
        )
        # Participant 3 still pins genesis: roster digests differ.
        with self.assertRaises(HandshakeError):
            self.establish(self.endpoints[2], self.endpoints[3])
        with self.assertRaises(HandshakeError):
            self.establish(self.endpoints[3], self.endpoints[2])

    def test_constructor_epoch_for_directly_pinned_successor(self):
        first, _ = self.certificate(self.genesis, 0, 2)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        second, _ = self.certificate(roster1, epoch1, 3)
        endpoint = AuthEndpoint(
            self.identities[1], roster1, roster_epoch=epoch1
        )
        self.assertEqual(endpoint.roster_epoch, 1)
        self.assertEqual(endpoint.apply_roster_rotation(second), 2)
        for bad_epoch in (-1, True, "1", 1 << 64):
            with self.assertRaises(AuthTransportError):
                AuthEndpoint(
                    self.identities[1], self.genesis,
                    roster_epoch=bad_epoch,
                )


if __name__ == "__main__":
    unittest.main()

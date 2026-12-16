"""Tests for identity-key rotation of the pinned roster.

Post-v1.0 hardening slice: a participant hands its id to a fresh
identity key with a certificate signed by both the old (pinned)
key and the new key, chained by epoch and predecessor roster
digest from a pinned genesis roster. Deterministic identity and
ephemeral material is a test fixture only.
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
    HandshakeError,
    Roster,
    generate_identity,
)
from roster_rotation import (  # noqa: E402
    GENESIS_EPOCH,
    RosterRotationError,
    apply_rotation,
    create_rotation_certificate,
    decode_certificate,
    encode_certificate,
    verify_chain,
)

AUX_ZERO = bytes(32)
IDS = (0, 1, 2, 3)


def identity(participant_id, generation=0):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            f"SATD roster rotation test identity {participant_id} "
            f"gen {generation}".encode()
        ).digest(),
    )


class RotationFixture(unittest.TestCase):
    def setUp(self):
        self.identities = {pid: identity(pid) for pid in IDS}
        self.genesis = Roster.from_identities(self.identities.values())

    def rotate(self, roster, epoch, participant_id, generation=1):
        new_identity = identity(participant_id, generation)
        certificate = create_rotation_certificate(
            roster, epoch, self.identities[participant_id],
            new_identity, aux_rand=AUX_ZERO,
        )
        return certificate, new_identity

    def establish(self, initiator_identity, responder_identity, roster):
        initiator = AuthEndpoint(initiator_identity, roster).initiate(
            responder_identity.participant_id,
            context_id=hashlib.sha256(b"rotation test context").digest(),
            ephemeral_secret=111_111,
        )
        responder = AuthEndpoint(responder_identity, roster).respond(
            initiator.hello, ephemeral_secret=222_222, aux_rand=AUX_ZERO,
        )
        confirm = initiator.accept_response(
            responder.response, aux_rand=AUX_ZERO
        )
        responder_channel, finished = responder.accept_confirm(confirm)
        initiator_channel = initiator.accept_finished(finished)
        return initiator_channel, responder_channel


class RotationTests(RotationFixture):
    def test_rotation_applies_and_changes_only_the_named_key(self):
        certificate, new_identity = self.rotate(self.genesis, 0, 2)
        successor, epoch = apply_rotation(self.genesis, 0, certificate)
        self.assertEqual(epoch, 1)
        self.assertEqual(successor.participant_ids, IDS)
        self.assertEqual(successor.pubkey_for(2), new_identity.pubkey)
        for pid in (0, 1, 3):
            self.assertEqual(
                successor.pubkey_for(pid), self.identities[pid].pubkey
            )
        self.assertNotEqual(successor.digest, self.genesis.digest)

    def test_new_key_handshakes_and_old_key_is_refused(self):
        certificate, new_identity = self.rotate(self.genesis, 0, 2)
        successor, _ = apply_rotation(self.genesis, 0, certificate)
        initiator_channel, responder_channel = self.establish(
            new_identity, self.identities[1], successor
        )
        frame = initiator_channel.send(b"rotated")
        self.assertEqual(responder_channel.receive(frame), b"rotated")
        # The old identity no longer matches the pin: its handshake
        # fails like an impersonator's.
        with self.assertRaises(HandshakeError):
            self.establish(self.identities[2], self.identities[1], successor)

    def test_chain_of_rotations_from_genesis(self):
        first, new_two = self.rotate(self.genesis, 0, 2)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        self.identities[2] = new_two
        second, _ = self.rotate(roster1, epoch1, 3)
        roster2, epoch2 = verify_chain(self.genesis, [first, second])
        self.assertEqual(epoch2, 2)
        direct, _ = apply_rotation(roster1, epoch1, second)
        self.assertEqual(roster2.digest, direct.digest)
        # Empty chain is the genesis roster itself.
        roster0, epoch0 = verify_chain(self.genesis, [])
        self.assertEqual((roster0.digest, epoch0),
                         (self.genesis.digest, GENESIS_EPOCH))

    def test_same_participant_can_rotate_twice(self):
        first, new_two = self.rotate(self.genesis, 0, 2, generation=1)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        second = create_rotation_certificate(
            roster1, epoch1, new_two, identity(2, 2), aux_rand=AUX_ZERO
        )
        roster2, epoch2 = verify_chain(self.genesis, [first, second])
        self.assertEqual(epoch2, 2)
        self.assertEqual(roster2.pubkey_for(2), identity(2, 2).pubkey)

    def test_replay_gap_and_reorder_are_refused(self):
        first, new_two = self.rotate(self.genesis, 0, 2)
        roster1, epoch1 = apply_rotation(self.genesis, 0, first)
        self.identities[2] = new_two
        second, _ = self.rotate(roster1, epoch1, 3)
        with self.assertRaises(RosterRotationError):  # replay
            apply_rotation(roster1, epoch1, first)
        with self.assertRaises(RosterRotationError):  # gap
            apply_rotation(self.genesis, 0, second)
        with self.assertRaises(RosterRotationError):  # reorder
            verify_chain(self.genesis, [second, first])
        with self.assertRaises(RosterRotationError):  # wrong epoch claim
            apply_rotation(self.genesis, 5, first)

    def test_certificate_for_another_roster_is_refused(self):
        other = Roster.from_identities(
            [identity(pid, 9) for pid in IDS]
        )
        certificate, _ = self.rotate(self.genesis, 0, 2)
        with self.assertRaises(RosterRotationError):
            apply_rotation(other, 0, certificate)

    def test_forged_and_reflected_signatures_are_refused(self):
        certificate, _ = self.rotate(self.genesis, 0, 2)
        forged_old = dataclasses.replace(
            certificate, old_signature=bytes(64)
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, forged_old)
        forged_new = dataclasses.replace(
            certificate, new_signature=bytes(64)
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, forged_new)
        # Role tags: neither signature verifies in the other's place.
        reflected = dataclasses.replace(
            certificate,
            old_signature=certificate.new_signature,
            new_signature=certificate.old_signature,
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, reflected)

    def test_tampered_fields_are_refused(self):
        certificate, _ = self.rotate(self.genesis, 0, 2)
        tampered = [
            dataclasses.replace(certificate, participant_id=3),
            dataclasses.replace(
                certificate, new_pubkey=identity(2, 7).pubkey
            ),
            dataclasses.replace(certificate, successor_digest=bytes(32)),
            dataclasses.replace(
                certificate, predecessor_digest=bytes(32)
            ),
        ]
        for bad in tampered:
            with self.assertRaises(RosterRotationError):
                apply_rotation(self.genesis, 0, bad)

    def test_successor_changing_another_key_is_refused(self):
        certificate, _ = self.rotate(self.genesis, 0, 2)
        entries = tuple(
            (pid, identity(3, 5).pubkey if pid == 3 else pubkey)
            for pid, pubkey in certificate.successor_entries
        )
        bad = dataclasses.replace(
            certificate,
            successor_entries=entries,
            successor_digest=Roster(dict(entries)).digest,
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, bad)

    def test_successor_changing_membership_is_refused(self):
        certificate, _ = self.rotate(self.genesis, 0, 2)
        dropped = certificate.successor_entries[:-1]
        bad = dataclasses.replace(
            certificate,
            successor_entries=dropped,
            successor_digest=Roster(dict(dropped)).digest,
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, bad)
        added = certificate.successor_entries + (
            (9, identity(9).pubkey),
        )
        bad = dataclasses.replace(
            certificate,
            successor_entries=added,
            successor_digest=Roster(dict(added)).digest,
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, bad)

    def test_new_key_aliasing_another_participant_is_refused(self):
        # Creation refuses it...
        with self.assertRaises(RosterRotationError):
            create_rotation_certificate(
                self.genesis, 0, self.identities[2],
                generate_identity(2, secret=self.identities[3].secret),
                aux_rand=AUX_ZERO,
            )
        # ...and so does applying a hand-built certificate.
        certificate, _ = self.rotate(self.genesis, 0, 2)
        entries = tuple(
            (pid, self.identities[3].pubkey if pid == 2 else pubkey)
            for pid, pubkey in certificate.successor_entries
        )
        bad = dataclasses.replace(
            certificate,
            new_pubkey=self.identities[3].pubkey,
            successor_entries=entries,
        )
        with self.assertRaises(RosterRotationError):
            apply_rotation(self.genesis, 0, bad)

    def test_creation_refuses_unpinned_old_key_and_id_change(self):
        with self.assertRaises(RosterRotationError):  # not the pin
            create_rotation_certificate(
                self.genesis, 0, identity(2, 4), identity(2, 5),
                aux_rand=AUX_ZERO,
            )
        with self.assertRaises(RosterRotationError):  # id change
            create_rotation_certificate(
                self.genesis, 0, self.identities[2], identity(3, 1),
                aux_rand=AUX_ZERO,
            )
        with self.assertRaises(RosterRotationError):  # same key
            create_rotation_certificate(
                self.genesis, 0, self.identities[2], self.identities[2],
                aux_rand=AUX_ZERO,
            )
        with self.assertRaises(RosterRotationError):  # not in roster
            create_rotation_certificate(
                self.genesis, 0, identity(9), identity(9, 1),
                aux_rand=AUX_ZERO,
            )

    def test_wire_round_trip_and_strict_decode(self):
        certificate, _ = self.rotate(self.genesis, 0, 2)
        wire = encode_certificate(certificate)
        decoded = decode_certificate(wire)
        self.assertEqual(decoded, certificate)
        successor, epoch = apply_rotation(self.genesis, 0, decoded)
        self.assertEqual(epoch, 1)
        self.assertEqual(
            successor.pubkey_for(2), certificate.new_pubkey
        )
        for bad in (wire[:-1], wire + b"\x00", b"XXXX" + wire[4:],
                    wire[:4] + bytes([99]) + wire[5:], b"", "text"):
            with self.assertRaises(RosterRotationError):
                decode_certificate(bad)

    def test_mixed_roster_epochs_cannot_handshake(self):
        certificate, new_identity = self.rotate(self.genesis, 0, 2)
        successor, _ = apply_rotation(self.genesis, 0, certificate)
        # Peer still pinning genesis, participant on successor:
        # roster digests differ, handshake refused.
        initiator = AuthEndpoint(new_identity, successor).initiate(
            1, context_id=hashlib.sha256(b"mixed epoch").digest(),
            ephemeral_secret=333_333,
        )
        with self.assertRaises(HandshakeError):
            AuthEndpoint(self.identities[1], self.genesis).respond(
                initiator.hello, ephemeral_secret=444_444,
                aux_rand=AUX_ZERO,
            )


if __name__ == "__main__":
    unittest.main()

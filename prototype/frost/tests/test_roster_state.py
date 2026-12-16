"""Tests for durable roster-rotation state (``roster_state.py``).

Post-v1.0 hardening slice: an endpoint that opts into the store
persists the genesis roster, the accepted certificate chain, and
the epoch atomically before an adoption takes effect in memory;
restore re-verifies the whole chain from genesis and refuses a
retired identity. These tests prove the round-trips, that
tampered files fail closed (never a silent genesis reset), that
a persistence failure leaves the old roster and old key in
force, and the symlink/mode/missing-file discipline mirrored
from the outcome burn store. Deterministic identity/ephemeral
material is a test fixture only.
"""

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import roster_state  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    HandshakeError,
    Roster,
    generate_identity,
)
from roster_rotation import (  # noqa: E402
    apply_rotation,
    create_rotation_certificate,
)
from roster_state import (  # noqa: E402
    RosterStateError,
    RosterStateStore,
    create_endpoint,
    restore_endpoint,
)

AUX_ZERO = bytes(32)
IDS = (0, 1, 2, 3)


def identity(participant_id, generation=0):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            f"SATD roster state test identity {participant_id} "
            f"gen {generation}".encode()
        ).digest(),
    )


class RosterStateFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = {pid: identity(pid) for pid in IDS}
        cls.genesis = Roster.from_identities(cls.identities.values())

    def setUp(self):
        self._counter = 0
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "roster-state.json")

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

    def establish(self, initiator_endpoint, responder_endpoint):
        counter = self._next()
        initiator = initiator_endpoint.initiate(
            responder_endpoint.participant_id,
            context_id=hashlib.sha256(
                f"roster state context {counter}".encode()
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

    def two_rotation_store(self):
        """Endpoint 1 with a store at epoch 2; return (endpoint, certs)."""
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        first, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(first)
        second, _ = self.certificate(endpoint.roster, 1, 3)
        endpoint.apply_roster_rotation(second)
        return endpoint, (first, second)

    def read_envelope(self, path=None):
        with open(path or self.path, "rb") as handle:
            return json.loads(handle.read().decode("ascii"))

    def write_envelope(self, envelope, path=None, recompute=True):
        if recompute:
            payload = envelope["payload"]
            envelope["sha256"] = hashlib.sha256(
                json.dumps(
                    {"generation": envelope["generation"],
                     "payload": payload},
                    sort_keys=True, separators=(",", ":"),
                ).encode("ascii")
            ).hexdigest()
        target = path or self.path
        with open(target, "w", encoding="ascii") as handle:
            json.dump(envelope, handle, sort_keys=True, indent=2)
            handle.write("\n")
        os.chmod(target, 0o600)


class RosterStateTests(RosterStateFixture):
    def test_genesis_round_trip_mode_and_genesis_pin(self):
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        self.assertEqual(endpoint.roster_epoch, 0)
        self.assertIsNotNone(endpoint.roster_store)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.path).st_mode), 0o600
        )
        restored = restore_endpoint(
            self.identities[1], self.path,
            expected_genesis_digest=self.genesis.digest,
        )
        self.assertEqual(restored.roster_epoch, 0)
        self.assertEqual(restored.roster.digest, self.genesis.digest)
        self.assertTrue(restored.identity_matches_roster())
        # A substituted genesis trust root refuses when pinned.
        with self.assertRaises(RosterStateError):
            restore_endpoint(
                self.identities[1], self.path,
                expected_genesis_digest=bytes(32),
            )

    def test_one_rotation_restore_new_key_handshakes_old_refused(self):
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        self.assertEqual(endpoint.apply_roster_rotation(certificate), 1)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.path).st_mode), 0o600
        )
        restored = restore_endpoint(self.identities[1], self.path)
        self.assertEqual(restored.roster_epoch, 1)
        self.assertEqual(restored.roster.pubkey_for(2), new_two.pubkey)
        self.assertEqual(
            restored.roster_store.certificates, (certificate,)
        )
        rotated_two = AuthEndpoint(
            new_two, restored.roster, roster_epoch=1
        )
        initiator_channel, responder_channel = self.establish(
            rotated_two, restored
        )
        frame = initiator_channel.send(b"durable rotation")
        self.assertEqual(
            responder_channel.receive(frame), b"durable rotation"
        )
        initiator_channel.close()
        responder_channel.close()
        # The retired key is an impostor at the restored endpoint.
        impostor = AuthEndpoint(
            self.identities[2], restored.roster, roster_epoch=1
        )
        with self.assertRaises(HandshakeError):
            self.establish(impostor, restored)

    def test_two_rotations_including_self_restore(self):
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        first, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(first)
        second, new_one = self.certificate(endpoint.roster, 1, 1)
        self.assertEqual(
            endpoint.apply_roster_rotation(
                second, new_identity=new_one
            ),
            2,
        )
        expected_roster, expected_epoch = apply_rotation(
            apply_rotation(self.genesis, 0, first)[0], 1, second
        )
        restored = restore_endpoint(new_one, self.path)
        self.assertEqual(restored.roster_epoch, expected_epoch)
        self.assertEqual(restored.roster.digest, expected_roster.digest)
        self.assertTrue(restored.identity_matches_roster())
        # The retired self identity cannot resurrect an endpoint.
        with self.assertRaises(RosterStateError):
            restore_endpoint(self.identities[1], self.path)

    def test_tampered_files_fail_closed(self):
        self.two_rotation_store()
        with open(self.path, "rb") as handle:
            pristine = handle.read()

        def fresh(name):
            target = os.path.join(self._tmp.name, name)
            with open(target, "wb") as handle:
                handle.write(pristine)
            os.chmod(target, 0o600)
            return target

        def flip_hex(text):
            # Change one hex digit to a different hex digit.
            return ("0" if text[0] != "0" else "1") + text[1:]

        cases = {}

        # Bit flip inside a certificate, checksum left stale.
        target = fresh("bitflip.json")
        envelope = self.read_envelope(target)
        cert = envelope["payload"]["certificates"][0]
        envelope["payload"]["certificates"][0] = (
            cert[:100] + flip_hex(cert[100:101]) + cert[101:]
        )
        self.write_envelope(envelope, target, recompute=False)
        cases["bit flip in certificate"] = target

        # Forged certificate with a recomputed checksum: the chain
        # signatures, not the checksum, must refuse it.
        target = fresh("forged.json")
        envelope = self.read_envelope(target)
        cert = envelope["payload"]["certificates"][1]
        envelope["payload"]["certificates"][1] = (
            cert[:-1] + flip_hex(cert[-1:])
        )
        self.write_envelope(envelope, target)
        cases["forged certificate, checksum recomputed"] = target

        # Truncated file.
        target = fresh("truncated.json")
        with open(target, "wb") as handle:
            handle.write(pristine[: len(pristine) // 2])
        os.chmod(target, 0o600)
        cases["truncated"] = target

        # Unknown fields, payload and envelope (checksum recomputed
        # for the payload case so only the field set can refuse).
        target = fresh("extra-payload.json")
        envelope = self.read_envelope(target)
        envelope["payload"]["extra"] = 1
        self.write_envelope(envelope, target)
        cases["extra payload field"] = target

        target = fresh("extra-envelope.json")
        envelope = self.read_envelope(target)
        envelope["extra"] = 1
        self.write_envelope(envelope, target, recompute=False)
        cases["extra envelope field"] = target

        # Duplicate JSON key in the raw text.
        target = fresh("duplicate.json")
        text = pristine.decode("ascii")
        self.assertIn('"epoch": 2', text)
        with open(target, "w", encoding="ascii") as handle:
            handle.write(
                text.replace('"epoch": 2', '"epoch": 2, "epoch": 2', 1)
            )
        os.chmod(target, 0o600)
        cases["duplicate key"] = target

        # Wrong type for epoch, checksum recomputed.
        target = fresh("wrong-type.json")
        envelope = self.read_envelope(target)
        envelope["payload"]["epoch"] = "2"
        self.write_envelope(envelope, target)
        cases["epoch wrong type"] = target

        # Reordered certificates, checksum recomputed.
        target = fresh("reordered.json")
        envelope = self.read_envelope(target)
        envelope["payload"]["certificates"].reverse()
        self.write_envelope(envelope, target)
        cases["reordered certificates"] = target

        # Genesis swapped for a foreign roster (digest and
        # checksum recomputed): the chain no longer verifies
        # from the pinned genesis.
        target = fresh("genesis-swapped.json")
        envelope = self.read_envelope(target)
        foreign = Roster.from_identities(
            [identity(pid, 9) for pid in IDS]
        )
        envelope["payload"]["genesis_entries"] = [
            [pid, foreign.pubkey_for(pid).hex()] for pid in IDS
        ]
        envelope["payload"]["genesis_digest"] = foreign.digest.hex()
        self.write_envelope(envelope, target)
        cases["genesis swapped"] = target

        for name, target in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(RosterStateError):
                    RosterStateStore.open(target)
                with self.assertRaises(RosterStateError):
                    restore_endpoint(self.identities[1], target)
        # The pristine store still restores: refusals reset nothing.
        restored = restore_endpoint(self.identities[1], self.path)
        self.assertEqual(restored.roster_epoch, 2)

    def test_oversized_and_wide_mode_refused(self):
        create_endpoint(self.identities[1], self.genesis, self.path)
        os.chmod(self.path, 0o644)
        with self.assertRaises(RosterStateError):
            RosterStateStore.open(self.path)
        os.chmod(self.path, 0o600)
        oversized = os.path.join(self._tmp.name, "oversized.json")
        with open(oversized, "wb") as handle:
            handle.write(b"x" * 1_000_001)
        os.chmod(oversized, 0o600)
        with self.assertRaises(RosterStateError):
            RosterStateStore.open(oversized)

    def test_persist_failure_leaves_memory_and_old_key_in_force(self):
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        with mock.patch.object(
            roster_state, "_write_state_file",
            side_effect=RosterStateError("injected persist failure"),
        ):
            with self.assertRaises(RosterStateError):
                endpoint.apply_roster_rotation(certificate)
        # Nothing changed in memory or on disk.
        self.assertEqual(endpoint.roster_epoch, 0)
        self.assertEqual(endpoint.roster.digest, self.genesis.digest)
        self.assertEqual(
            restore_endpoint(self.identities[1], self.path).roster_epoch,
            0,
        )
        # The old key still handshakes with the endpoint.
        old_two = AuthEndpoint(self.identities[2], self.genesis)
        initiator_channel, responder_channel = self.establish(
            old_two, endpoint
        )
        frame = initiator_channel.send(b"old roster in force")
        self.assertEqual(
            responder_channel.receive(frame), b"old roster in force"
        )
        initiator_channel.close()
        responder_channel.close()
        # The same adoption succeeds once persistence works again.
        self.assertEqual(endpoint.apply_roster_rotation(certificate), 1)
        self.assertEqual(endpoint.roster.pubkey_for(2), new_two.pubkey)

    def test_identity_mismatch_restore_refuses(self):
        create_endpoint(self.identities[1], self.genesis, self.path)
        with self.assertRaises(RosterStateError):  # wrong key, same id
            restore_endpoint(identity(1, 7), self.path)
        with self.assertRaises(RosterStateError):  # id not in roster
            restore_endpoint(identity(9), self.path)
        with self.assertRaises(AuthTransportError):
            AuthEndpoint.from_roster_store(
                identity(1, 7), RosterStateStore.open(self.path)
            )
        # A mismatched create_endpoint writes nothing.
        other_path = os.path.join(self._tmp.name, "never.json")
        with self.assertRaises(RosterStateError):
            create_endpoint(identity(1, 7), self.genesis, other_path)
        self.assertFalse(os.path.exists(other_path))

    def test_symlink_refused(self):
        create_endpoint(self.identities[1], self.genesis, self.path)
        link = os.path.join(self._tmp.name, "link.json")
        os.symlink(self.path, link)
        with self.assertRaises(RosterStateError):
            RosterStateStore.open(link)
        with self.assertRaises(RosterStateError):
            restore_endpoint(self.identities[1], link)
        dangling = os.path.join(self._tmp.name, "dangling.json")
        os.symlink(os.path.join(self._tmp.name, "absent.json"), dangling)
        with self.assertRaises(RosterStateError):
            RosterStateStore.create(dangling, self.genesis)
        # The real store is untouched.
        self.assertEqual(
            restore_endpoint(self.identities[1], self.path).roster_epoch,
            0,
        )

    def test_missing_restore_create_over_existing_and_vanished(self):
        with self.assertRaises(RosterStateError):
            restore_endpoint(self.identities[1], self.path)
        self.assertFalse(os.path.exists(self.path))
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        with self.assertRaises(RosterStateError):
            RosterStateStore.create(self.path, self.genesis)
        with self.assertRaises(RosterStateError):
            create_endpoint(self.identities[1], self.genesis, self.path)
        # A store that vanishes after opening refuses the next
        # append instead of recreating itself at genesis.
        certificate, _ = self.certificate(self.genesis, 0, 2)
        os.unlink(self.path)
        with self.assertRaises(RosterStateError):
            endpoint.apply_roster_rotation(certificate)
        self.assertEqual(endpoint.roster_epoch, 0)
        self.assertFalse(os.path.exists(self.path))

    def test_divergent_writer_refused(self):
        endpoint = create_endpoint(
            self.identities[1], self.genesis, self.path
        )
        stale = AuthEndpoint.from_roster_store(
            self.identities[1], RosterStateStore.open(self.path)
        )
        certificate, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(certificate)
        # The stale endpoint's store sees the disk moved and
        # refuses to overwrite it; its memory is unchanged.
        with self.assertRaises(RosterStateError):
            stale.apply_roster_rotation(certificate)
        self.assertEqual(stale.roster_epoch, 0)
        self.assertEqual(
            restore_endpoint(self.identities[1], self.path).roster_epoch,
            1,
        )

    def test_constructor_store_mismatch_refused(self):
        store = RosterStateStore.create(self.path, self.genesis)
        foreign = Roster.from_identities(
            [identity(pid, 9) for pid in IDS]
        )
        with self.assertRaises(AuthTransportError):  # wrong roster
            AuthEndpoint(
                self.identities[1], foreign, roster_store=store
            )
        with self.assertRaises(AuthTransportError):  # wrong epoch
            AuthEndpoint(
                self.identities[1], self.genesis, roster_epoch=1,
                roster_store=store,
            )
        with self.assertRaises(AuthTransportError):  # not a store
            AuthEndpoint(
                self.identities[1], self.genesis,
                roster_store=object(),
            )
        endpoint = AuthEndpoint(
            self.identities[1], self.genesis, roster_store=store
        )
        self.assertIs(endpoint.roster_store, store)

    def test_in_memory_endpoint_unchanged_without_store(self):
        endpoint = AuthEndpoint(self.identities[1], self.genesis)
        self.assertIsNone(endpoint.roster_store)
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        self.assertEqual(endpoint.apply_roster_rotation(certificate), 1)
        self.assertEqual(endpoint.roster.pubkey_for(2), new_two.pubkey)
        self.assertFalse(os.path.exists(self.path))


if __name__ == "__main__":
    unittest.main()

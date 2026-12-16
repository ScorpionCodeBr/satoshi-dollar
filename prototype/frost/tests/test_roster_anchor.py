"""Tests for the durable monotonic roster anchor (``roster_anchor.py``).

Post-v1.0 hardening slice: ``roster_state.py`` persists the
genesis roster and certificate chain, but rolling that one file
back to an older valid state revived the pre-rotation roster.
These tests prove the separate anchor file narrows that limit:
it records the highest epoch/roster/chain digest observed,
refuses rollback and same-epoch fork observations, makes
restore refuse a rolled-back or forked store, and lets a
quarantined rolled-back endpoint recover by importing the
self-verifying chain from an honest peer -- while corrupt,
missing, or tampered anchors fail closed and endpoints without
an anchor keep the previous behavior. Deterministic
identity/ephemeral material is a test fixture only.
"""

import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import roster_anchor  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    HandshakeError,
    Roster,
    generate_identity,
)
from roster_anchor import (  # noqa: E402
    ForkDetected,
    RollbackDetected,
    RosterAnchor,
    RosterAnchorError,
)
from roster_rotation import (  # noqa: E402
    RosterRotationError,
    apply_rotation,
    chain_digest,
    create_rotation_certificate,
    encode_certificate,
)
from roster_state import (  # noqa: E402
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
            f"SATD roster anchor test identity {participant_id} "
            f"gen {generation}".encode()
        ).digest(),
    )


class RosterAnchorFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = {pid: identity(pid) for pid in IDS}
        cls.genesis = Roster.from_identities(cls.identities.values())

    def setUp(self):
        self._counter = 0
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # State and anchor in separate directories, as an
        # operator would keep them in separate backup streams.
        self.state_dir = os.path.join(self._tmp.name, "state")
        self.anchor_dir = os.path.join(self._tmp.name, "anchor")
        os.mkdir(self.state_dir)
        os.mkdir(self.anchor_dir)
        # Durable state refuses a group/other-writable
        # non-sticky parent directory; a bare mkdir inherits
        # the umask (0770 under umask 0007), so pin the
        # recommended private mode explicitly.
        os.chmod(self.state_dir, 0o700)
        os.chmod(self.anchor_dir, 0o700)
        self.state_path = os.path.join(self.state_dir, "roster-state.json")
        self.anchor_path = os.path.join(
            self.anchor_dir, "roster-anchor.json"
        )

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

    def digests(self, certificates):
        """(epoch, roster_digest, chain_digest) for a genesis chain."""
        roster, epoch = self.genesis, 0
        for certificate in certificates:
            roster, epoch = apply_rotation(roster, epoch, certificate)
        return epoch, roster.digest, chain_digest(
            self.genesis.digest,
            tuple(
                encode_certificate(certificate)
                for certificate in certificates
            ),
        )

    def anchored_endpoint(self, participant_id=1):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        endpoint = create_endpoint(
            self.identities[participant_id], self.genesis,
            self.state_path, roster_anchor=anchor,
        )
        return endpoint, anchor

    def snapshot(self, path, name):
        target = os.path.join(self._tmp.name, name)
        shutil.copyfile(path, target)
        os.chmod(target, 0o600)
        return target

    def roll_back(self, snapshot_path, path):
        shutil.copyfile(snapshot_path, path)
        os.chmod(path, 0o600)

    def establish(self, initiator_endpoint, responder_endpoint):
        counter = self._next()
        initiator = initiator_endpoint.initiate(
            responder_endpoint.participant_id,
            context_id=hashlib.sha256(
                f"roster anchor context {counter}".encode()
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


class RosterAnchorTests(RosterAnchorFixture):
    def test_create_observe_check_happy_path_and_idempotent(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        self.assertEqual(anchor.epoch, 0)
        self.assertEqual(anchor.genesis_digest, self.genesis.digest)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.anchor_path).st_mode), 0o600
        )
        certificate, _ = self.certificate(self.genesis, 0, 2)
        epoch, roster_digest, chain = self.digests((certificate,))
        # Check passes above the mark (anchor stale) before observe.
        self.assertEqual(
            anchor.check(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            ),
            0,
        )
        self.assertEqual(
            anchor.observe(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            ),
            1,
        )
        self.assertEqual(anchor.roster_digest, roster_digest)
        self.assertEqual(anchor.chain_digest, chain)
        generation = anchor.generation
        # Same epoch and digests: idempotent, no rewrite.
        self.assertEqual(
            anchor.observe(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            ),
            1,
        )
        self.assertEqual(anchor.generation, generation)
        self.assertEqual(
            anchor.check(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            ),
            1,
        )
        reopened = RosterAnchor.open(
            self.anchor_path,
            expected_genesis_digest=self.genesis.digest,
        )
        self.assertEqual(reopened.epoch, 1)
        self.assertEqual(reopened.chain_digest, chain)

    def test_rollback_and_fork_observations_refused_no_change(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        certificate, _ = self.certificate(self.genesis, 0, 2)
        epoch, roster_digest, chain = self.digests((certificate,))
        anchor.observe(
            epoch, roster_digest, chain,
            genesis_digest=self.genesis.digest,
        )
        generation = anchor.generation
        genesis_epoch, genesis_digest, genesis_chain = self.digests(())
        with self.assertRaises(RollbackDetected):
            anchor.observe(
                genesis_epoch, genesis_digest, genesis_chain,
                genesis_digest=self.genesis.digest,
            )
        with self.assertRaises(RollbackDetected):
            anchor.check(
                genesis_epoch, genesis_digest, genesis_chain,
                genesis_digest=self.genesis.digest,
            )
        # Same epoch, different roster digest: fork evidence.
        fork_certificate, _ = self.certificate(self.genesis, 0, 3)
        _, fork_digest, fork_chain = self.digests((fork_certificate,))
        with self.assertRaises(ForkDetected):
            anchor.observe(
                epoch, fork_digest, fork_chain,
                genesis_digest=self.genesis.digest,
            )
        # Same epoch and roster, different chain digest: also fork.
        with self.assertRaises(ForkDetected):
            anchor.check(
                epoch, roster_digest, fork_chain,
                genesis_digest=self.genesis.digest,
            )
        self.assertEqual(anchor.epoch, 1)
        self.assertEqual(anchor.generation, generation)
        self.assertEqual(
            RosterAnchor.open(self.anchor_path).chain_digest, chain
        )

    def test_genesis_mismatch_refused(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        foreign = Roster.from_identities(
            [identity(pid, 9) for pid in IDS]
        )
        epoch, roster_digest, chain = self.digests(())
        with self.assertRaises(RosterAnchorError):
            anchor.observe(
                epoch, roster_digest, chain,
                genesis_digest=foreign.digest,
            )
        with self.assertRaises(RosterAnchorError):
            anchor.check(
                epoch, roster_digest, chain,
                genesis_digest=foreign.digest,
            )
        with self.assertRaises(RosterAnchorError):
            RosterAnchor.open(
                self.anchor_path,
                expected_genesis_digest=foreign.digest,
            )
        # An endpoint pinning another genesis refuses the anchor.
        with self.assertRaises(AuthTransportError):
            AuthEndpoint(
                identity(1, 9), foreign, roster_anchor=anchor
            )
        self.assertEqual(anchor.epoch, 0)

    def test_create_overwrite_missing_corrupt_tampered_fail_closed(self):
        RosterAnchor.create_for_genesis(self.anchor_path, self.genesis)
        with self.assertRaises(RosterAnchorError):
            RosterAnchor.create_for_genesis(
                self.anchor_path, self.genesis
            )
        missing = os.path.join(self.anchor_dir, "missing.json")
        with self.assertRaises(RosterAnchorError):
            RosterAnchor.open(missing)
        self.assertFalse(os.path.exists(missing))

        with open(self.anchor_path, "rb") as handle:
            pristine = handle.read()

        def fresh(name):
            target = os.path.join(self.anchor_dir, name)
            with open(target, "wb") as handle:
                handle.write(pristine)
            os.chmod(target, 0o600)
            return target

        cases = {}
        target = fresh("truncated.json")
        with open(target, "wb") as handle:
            handle.write(pristine[: len(pristine) // 2])
        os.chmod(target, 0o600)
        cases["truncated"] = target

        # Hand-edited epoch, checksum left stale.
        target = fresh("edited.json")
        envelope = json.loads(pristine.decode("ascii"))
        envelope["payload"]["epoch"] = 7
        with open(target, "w", encoding="ascii") as handle:
            json.dump(envelope, handle, sort_keys=True, indent=2)
        os.chmod(target, 0o600)
        cases["edited epoch, stale checksum"] = target

        # Extra payload field with a recomputed checksum: only
        # the exact field set can refuse it.
        target = fresh("extra.json")
        envelope = json.loads(pristine.decode("ascii"))
        envelope["payload"]["extra"] = 1
        envelope["sha256"] = hashlib.sha256(
            json.dumps(
                {"generation": envelope["generation"],
                 "payload": envelope["payload"]},
                sort_keys=True, separators=(",", ":"),
            ).encode("ascii")
        ).hexdigest()
        with open(target, "w", encoding="ascii") as handle:
            json.dump(envelope, handle, sort_keys=True, indent=2)
        os.chmod(target, 0o600)
        cases["extra payload field"] = target

        target = fresh("duplicate.json")
        text = pristine.decode("ascii")
        self.assertIn('"epoch": 0', text)
        with open(target, "w", encoding="ascii") as handle:
            handle.write(
                text.replace('"epoch": 0', '"epoch": 0, "epoch": 0', 1)
            )
        os.chmod(target, 0o600)
        cases["duplicate key"] = target

        target = fresh("wide.json")
        os.chmod(target, 0o644)
        cases["wide mode"] = target

        link = os.path.join(self.anchor_dir, "link.json")
        os.symlink(self.anchor_path, link)
        cases["symlink"] = link

        for name, target in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(RosterAnchorError):
                    RosterAnchor.open(target)
        # The pristine anchor still opens: refusals reset nothing.
        self.assertEqual(RosterAnchor.open(self.anchor_path).epoch, 0)

    def test_vanished_or_diverged_anchor_refused(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        certificate, _ = self.certificate(self.genesis, 0, 2)
        epoch, roster_digest, chain = self.digests((certificate,))
        # Another object advances the file; this stale object
        # refuses to judge or overwrite from memory.
        RosterAnchor.open(self.anchor_path).observe(
            epoch, roster_digest, chain,
            genesis_digest=self.genesis.digest,
        )
        with self.assertRaises(RosterAnchorError):
            anchor.check(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            )
        with self.assertRaises(RosterAnchorError):
            anchor.observe(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            )
        # A vanished anchor refuses and is not recreated.
        current = RosterAnchor.open(self.anchor_path)
        os.unlink(self.anchor_path)
        with self.assertRaises(RosterAnchorError):
            current.observe(
                epoch, roster_digest, chain,
                genesis_digest=self.genesis.digest,
            )
        self.assertFalse(os.path.exists(self.anchor_path))

    def test_endpoint_rotation_advances_anchor_stale_anchor_heals(self):
        endpoint, anchor = self.anchored_endpoint()
        stale_snapshot = self.snapshot(self.anchor_path, "anchor-0.json")
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        self.assertEqual(endpoint.apply_roster_rotation(certificate), 1)
        self.assertEqual(anchor.epoch, 1)
        self.assertEqual(endpoint.roster_anchor, anchor)
        self.assertFalse(endpoint.roster_recovery_required)
        restored = restore_endpoint(
            self.identities[1], self.state_path,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        self.assertEqual(restored.roster_epoch, 1)
        rotated_two = AuthEndpoint(new_two, restored.roster,
                                   roster_epoch=1)
        initiator_channel, responder_channel = self.establish(
            rotated_two, restored
        )
        frame = initiator_channel.send(b"anchored rotation")
        self.assertEqual(
            responder_channel.receive(frame), b"anchored rotation"
        )
        initiator_channel.close()
        responder_channel.close()
        impostor = AuthEndpoint(
            self.identities[2], restored.roster, roster_epoch=1
        )
        with self.assertRaises(HandshakeError):
            self.establish(impostor, restored)
        # An anchor restored from an older backup is stale, not
        # a rollback: restore heals it by observing the store.
        self.roll_back(stale_snapshot, self.anchor_path)
        stale_anchor = RosterAnchor.open(self.anchor_path)
        self.assertEqual(stale_anchor.epoch, 0)
        healed = restore_endpoint(
            self.identities[1], self.state_path,
            roster_anchor=stale_anchor,
        )
        self.assertEqual(healed.roster_epoch, 1)
        self.assertEqual(stale_anchor.epoch, 1)

    def test_restore_rolled_back_or_forked_store_refuses(self):
        endpoint, anchor = self.anchored_endpoint()
        genesis_snapshot = self.snapshot(self.state_path, "state-0.json")
        certificate, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(certificate)
        self.assertEqual(anchor.epoch, 1)
        # Roll the state file alone back to genesis: restore
        # refuses instead of reviving the pre-rotation roster.
        self.roll_back(genesis_snapshot, self.state_path)
        with self.assertRaises(RollbackDetected):
            restore_endpoint(
                self.identities[1], self.state_path,
                roster_anchor=RosterAnchor.open(self.anchor_path),
            )
        with self.assertRaises(RollbackDetected):
            AuthEndpoint.from_roster_store(
                self.identities[1],
                RosterStateStore.open(self.state_path),
                roster_anchor=RosterAnchor.open(self.anchor_path),
            )
        # A forked store at the anchored epoch refuses likewise.
        fork_path = os.path.join(self.state_dir, "fork-state.json")
        fork_endpoint = create_endpoint(
            self.identities[1], self.genesis, fork_path
        )
        fork_certificate, _ = self.certificate(self.genesis, 0, 3)
        fork_endpoint.apply_roster_rotation(fork_certificate)
        with self.assertRaises(ForkDetected):
            restore_endpoint(
                self.identities[1], fork_path,
                roster_anchor=RosterAnchor.open(self.anchor_path),
            )

    def test_create_endpoint_anchor_ahead_refuses_no_store(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        certificate, _ = self.certificate(self.genesis, 0, 2)
        epoch, roster_digest, chain = self.digests((certificate,))
        anchor.observe(
            epoch, roster_digest, chain,
            genesis_digest=self.genesis.digest,
        )
        with self.assertRaises(RollbackDetected):
            create_endpoint(
                self.identities[1], self.genesis, self.state_path,
                roster_anchor=anchor,
            )
        self.assertFalse(os.path.exists(self.state_path))

    def test_chain_import_recovers_rolled_back_endpoint(self):
        endpoint, anchor = self.anchored_endpoint()
        genesis_snapshot = self.snapshot(self.state_path, "state-0.json")
        first, new_two = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(first)
        second, _ = self.certificate(endpoint.roster, 1, 3)
        endpoint.apply_roster_rotation(second)
        self.assertEqual(anchor.epoch, 2)
        peer_chain = endpoint.export_roster_chain()
        self.assertEqual(len(peer_chain), 2)
        # Roll the state file back to genesis; the anchor stays.
        self.roll_back(genesis_snapshot, self.state_path)
        store = RosterStateStore.open(self.state_path)
        recovered = AuthEndpoint(
            self.identities[1], store.roster,
            roster_epoch=store.epoch, roster_store=store,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        # Quarantined: no handshakes, no single-cert adoption.
        self.assertTrue(recovered.roster_recovery_required)
        with self.assertRaises(AuthTransportError):
            recovered.initiate(2)
        with self.assertRaises(AuthTransportError):
            recovered.respond(b"junk")
        with self.assertRaises(AuthTransportError):
            recovered.apply_roster_rotation(first)
        # Import the honest peer's chain: recovered in one step.
        self.assertEqual(recovered.import_roster_chain(peer_chain), 2)
        self.assertFalse(recovered.roster_recovery_required)
        self.assertEqual(
            recovered.roster.pubkey_for(2), new_two.pubkey
        )
        # Persisted: a normal anchored restore now succeeds.
        restored = restore_endpoint(
            self.identities[1], self.state_path,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        self.assertEqual(restored.roster_epoch, 2)
        # New key handshakes; the retired key is refused.
        rotated_two = AuthEndpoint(new_two, recovered.roster,
                                   roster_epoch=2)
        initiator_channel, responder_channel = self.establish(
            rotated_two, recovered
        )
        frame = initiator_channel.send(b"recovered")
        self.assertEqual(responder_channel.receive(frame), b"recovered")
        initiator_channel.close()
        responder_channel.close()
        impostor = AuthEndpoint(
            self.identities[2], recovered.roster, roster_epoch=2
        )
        with self.assertRaises(HandshakeError):
            self.establish(impostor, recovered)

    def test_chain_import_recovers_self_rotation(self):
        endpoint, anchor = self.anchored_endpoint(participant_id=2)
        genesis_snapshot = self.snapshot(self.state_path, "state-0.json")
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(
            certificate, new_identity=new_two
        )
        peer_chain = endpoint.export_roster_chain()
        self.roll_back(genesis_snapshot, self.state_path)
        store = RosterStateStore.open(self.state_path)
        recovered = AuthEndpoint(
            self.identities[2], store.roster,
            roster_epoch=store.epoch, roster_store=store,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        self.assertTrue(recovered.roster_recovery_required)
        # Own pin changed in the chain: successor identity required.
        with self.assertRaises(AuthTransportError):
            recovered.import_roster_chain(peer_chain)
        self.assertEqual(recovered.roster_epoch, 0)
        self.assertTrue(recovered.roster_recovery_required)
        self.assertEqual(
            recovered.import_roster_chain(
                peer_chain, new_identity=new_two
            ),
            1,
        )
        self.assertTrue(recovered.identity_matches_roster())
        peer = AuthEndpoint(
            self.identities[1], recovered.roster, roster_epoch=1
        )
        initiator_channel, responder_channel = self.establish(
            recovered, peer
        )
        frame = initiator_channel.send(b"self recovered")
        self.assertEqual(
            responder_channel.receive(frame), b"self recovered"
        )
        initiator_channel.close()
        responder_channel.close()

    def test_partial_recovery_below_anchor_refused(self):
        endpoint, anchor = self.anchored_endpoint()
        genesis_snapshot = self.snapshot(self.state_path, "state-0.json")
        first, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(first)
        second, _ = self.certificate(endpoint.roster, 1, 3)
        endpoint.apply_roster_rotation(second)
        peer_chain = endpoint.export_roster_chain()
        self.roll_back(genesis_snapshot, self.state_path)
        store = RosterStateStore.open(self.state_path)
        recovered = AuthEndpoint(
            self.identities[1], store.roster,
            roster_epoch=store.epoch, roster_store=store,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        # Only the first certificate: still below the anchor, so
        # the whole import refuses and nothing is persisted.
        with self.assertRaises(RollbackDetected):
            recovered.import_roster_chain(peer_chain[:1])
        self.assertEqual(recovered.roster_epoch, 0)
        self.assertTrue(recovered.roster_recovery_required)
        self.assertEqual(
            RosterStateStore.open(self.state_path).epoch, 0
        )
        self.assertEqual(recovered.import_roster_chain(peer_chain), 2)

    def test_import_shorter_equal_forked_forged_refused_no_change(self):
        endpoint, anchor = self.anchored_endpoint()
        first, _ = self.certificate(self.genesis, 0, 2)
        endpoint.apply_roster_rotation(first)
        before = (endpoint.roster_epoch, endpoint.roster.digest)
        with self.assertRaises(AuthTransportError):  # shorter
            endpoint.import_roster_chain(())
        with self.assertRaises(AuthTransportError):  # equal
            endpoint.import_roster_chain(endpoint.export_roster_chain())
        # Forked longer chain: diverges at epoch 1.
        fork_first, _ = self.certificate(self.genesis, 0, 3)
        fork_roster, _ = apply_rotation(self.genesis, 0, fork_first)
        fork_second, _ = self.certificate(fork_roster, 1, 2)
        with self.assertRaises(AuthTransportError):
            endpoint.import_roster_chain((
                encode_certificate(fork_first),
                encode_certificate(fork_second),
            ))
        # Forged longer chain: valid prefix, flipped signature.
        second, _ = self.certificate(endpoint.roster, 1, 3)
        forged = bytearray(encode_certificate(second))
        forged[-1] ^= 1
        with self.assertRaises((AuthTransportError, RosterRotationError)):
            endpoint.import_roster_chain((
                encode_certificate(first), bytes(forged),
            ))
        with self.assertRaises(AuthTransportError):  # not wire bytes
            endpoint.import_roster_chain(b"chain?")
        self.assertEqual(
            (endpoint.roster_epoch, endpoint.roster.digest), before
        )
        self.assertEqual(anchor.epoch, 1)
        self.assertEqual(
            RosterStateStore.open(self.state_path).epoch, 1
        )
        # The honest longer chain still imports afterwards.
        self.assertEqual(
            endpoint.import_roster_chain((
                encode_certificate(first),
                encode_certificate(second),
            )),
            2,
        )
        self.assertEqual(anchor.epoch, 2)

    def test_import_during_open_channel_refused(self):
        endpoint, anchor = self.anchored_endpoint()
        peer = AuthEndpoint(self.identities[1], self.genesis)
        certificate, _ = self.certificate(self.genesis, 0, 2)
        peer.apply_roster_rotation(certificate)
        chain = peer.export_roster_chain()
        two = AuthEndpoint(self.identities[2], self.genesis)
        initiator_channel, responder_channel = self.establish(
            endpoint, two
        )
        with self.assertRaises(AuthTransportError):
            endpoint.import_roster_chain(chain)
        self.assertEqual(endpoint.roster_epoch, 0)
        initiator_channel.close()
        responder_channel.close()
        self.assertEqual(endpoint.import_roster_chain(chain), 1)
        self.assertEqual(anchor.epoch, 1)

    def test_anchor_observe_failure_ordering(self):
        endpoint, anchor = self.anchored_endpoint()
        certificate, _ = self.certificate(self.genesis, 0, 2)
        with mock.patch.object(
            roster_anchor, "_write_anchor_file",
            side_effect=RosterAnchorError("injected anchor failure"),
        ):
            with self.assertRaises(RosterAnchorError):
                endpoint.apply_roster_rotation(certificate)
        # Memory and anchor unchanged; the store persisted first
        # and is one epoch ahead (the documented ordering).
        self.assertEqual(endpoint.roster_epoch, 0)
        self.assertEqual(anchor.epoch, 0)
        self.assertEqual(
            RosterStateStore.open(self.state_path).epoch, 1
        )
        # Discard and restore: restore heals the stale anchor.
        restored = restore_endpoint(
            self.identities[1], self.state_path,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        self.assertEqual(restored.roster_epoch, 1)
        self.assertEqual(
            RosterAnchor.open(self.anchor_path).epoch, 1
        )
        # Without a store, an anchor failure changes nothing and
        # the same adoption may be retried.
        memory_anchor_path = os.path.join(
            self.anchor_dir, "memory-anchor.json"
        )
        memory_anchor = RosterAnchor.create_for_genesis(
            memory_anchor_path, self.genesis
        )
        memory_endpoint = AuthEndpoint(
            self.identities[1], self.genesis,
            roster_anchor=memory_anchor,
        )
        with mock.patch.object(
            memory_anchor, "observe",
            side_effect=RosterAnchorError("injected anchor failure"),
        ):
            with self.assertRaises(RosterAnchorError):
                memory_endpoint.apply_roster_rotation(certificate)
        self.assertEqual(memory_endpoint.roster_epoch, 0)
        self.assertEqual(memory_anchor.epoch, 0)
        self.assertEqual(
            memory_endpoint.apply_roster_rotation(certificate), 1
        )
        self.assertEqual(memory_anchor.epoch, 1)

    def test_no_anchor_unchanged_and_history_limits(self):
        endpoint = AuthEndpoint(self.identities[1], self.genesis)
        self.assertIsNone(endpoint.roster_anchor)
        self.assertFalse(endpoint.roster_recovery_required)
        self.assertEqual(endpoint.export_roster_chain(), ())
        peer = AuthEndpoint(self.identities[1], self.genesis)
        certificate, new_two = self.certificate(self.genesis, 0, 2)
        peer.apply_roster_rotation(certificate)
        self.assertEqual(
            endpoint.import_roster_chain(peer.export_roster_chain()), 1
        )
        self.assertEqual(endpoint.roster.pubkey_for(2), new_two.pubkey)
        # A directly pinned successor roster holds no history:
        # export/import and anchoring refuse rather than guess.
        direct = AuthEndpoint(
            self.identities[1], peer.roster, roster_epoch=1
        )
        with self.assertRaises(AuthTransportError):
            direct.export_roster_chain()
        with self.assertRaises(AuthTransportError):
            direct.import_roster_chain(peer.export_roster_chain())
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.genesis
        )
        with self.assertRaises(AuthTransportError):
            AuthEndpoint(
                self.identities[1], peer.roster, roster_epoch=1,
                roster_anchor=anchor,
            )
        with self.assertRaises(AuthTransportError):  # not an anchor
            AuthEndpoint(
                self.identities[1], self.genesis,
                roster_anchor=object(),
            )


if __name__ == "__main__":
    unittest.main()

"""Tests for cross-process ownership of durable endpoint state.

Post-v1.0 hardening slice: the one-live-adapter endpoint claim
is in-process, so two processes could each open the same
roster-state store / monotonic anchor files and operate one
durable identity concurrently. Opening or creating a store or
anchor now takes ownership of the file (``owner_lock.py``: a
non-blocking advisory flock on ``<state>.owner.lock``, held
for the object's lifetime), and a second process fails closed
before reading or writing anything. These tests prove that
with real subprocesses: refusal while an adapter is live and
while the endpoint merely sits between sessions, release by
endpoint/store/anchor ``close()``, by dropping the last owning
object, by process exit, and by crash (SIGKILL -- the kernel
drops the flock, so no stale lock survives), same-process
sharing until the last close, a forked child not inheriting
ownership, refused attempts leaving the durable files
byte-identical and the holder unaffected, and in-memory
endpoints creating no lock files at all. A second slice
covers filesystem aliasing/replacement resistance with real
filesystem operations: hard-linked state/anchor/lock files
refused under either name, a group/other-writable non-sticky
parent or ancestor directory refused (another local user
could replace the mode-0600 files, or rename the whole state
tree aside and substitute their own), a sticky writable
directory or ancestor allowed (only the owner may unlink
there), a parent or ancestor directory owned by neither the
process's effective user nor root refused even under safe
modes (its owner could rename the tree aside; the sticky bit
does not bind the directory owner), a foreign-owned
state/anchor/owner-lock/write-lock file refused explicitly
(a world-writable squatted lock name in a sticky directory
would otherwise defeat the exclusion or fail with a raw
``PermissionError`` at ``fchmod``), and refusals leaving
every file byte-identical. Deterministic
identity/coefficient/nonce material is a test fixture only.
"""

import gc
import hashlib
import os
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import frost  # noqa: E402
from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    AuthenticatedParticipant,
    Roster,
    generate_identity,
)
from coordinator import SigningParticipant  # noqa: E402
from owner_lock import OwnerLock, OwnerLockError  # noqa: E402
from roster_anchor import RosterAnchor, RosterAnchorError  # noqa: E402
from roster_rotation import create_rotation_certificate  # noqa: E402
from roster_state import (  # noqa: E402
    RosterStateError,
    RosterStateStore,
    create_endpoint,
    restore_endpoint,
)

FROST_DIR = str(Path(__file__).resolve().parents[1])
AUX_ZERO = b"\x00" * 32
MESSAGE_HASH = hashlib.sha256(b"SATD owner lock test message").digest()
SESSION_ID = hashlib.sha256(b"SATD owner lock test session").digest()
SELECTED = (1, 2, 3, 4, 5)

# The child process derives the same deterministic fixture
# identities as the parent, then attempts one operation and
# prints OK or REFUSED <error>. Modes: open-store, open-anchor,
# create-store, restore-adapter (restore the durable endpoint
# and claim it with a signing adapter), hold-store (open, print
# READY, wait for stdin EOF -- the crash-test holder).
CHILD_SCRIPT = r"""
import hashlib
import sys

sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[1] + "/../satd-oracle")

import frost
from auth_transport import AuthenticatedParticipant, Roster, generate_identity
from coordinator import SigningParticipant
from roster_anchor import RosterAnchor
from roster_state import RosterStateStore, restore_endpoint

mode, state_path, anchor_path = sys.argv[2], sys.argv[3], sys.argv[4]


def identity(participant_id):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            b"SATD owner lock test identity %d" % participant_id
        ).digest(),
    )


try:
    if mode == "open-store":
        store = RosterStateStore.open(state_path)
        print("OK epoch=%d" % store.epoch)
        store.close()
    elif mode == "open-anchor":
        anchor = RosterAnchor.open(anchor_path)
        print("OK epoch=%d" % anchor.epoch)
        anchor.close()
    elif mode == "create-store":
        roster = Roster.from_identities([identity(0), identity(1)])
        store = RosterStateStore.create(state_path, roster)
        print("OK epoch=%d" % store.epoch)
        store.close()
    elif mode == "restore-adapter":
        endpoint = restore_endpoint(
            identity(1), state_path,
            roster_anchor=RosterAnchor.open(anchor_path),
        )
        setup = frost.dealer_setup(
            5, coefficients=[101, 103, 107, 109, 113]
        )
        adapter = AuthenticatedParticipant(
            SigningParticipant(
                "normal", setup.public,
                hashlib.sha256(b"SATD owner lock test session").digest(),
                hashlib.sha256(b"SATD owner lock test message").digest(),
                (1, 2, 3, 4, 5),
                setup.signer(1, nonce_pair=(1_000_003, 2_000_003)),
            ),
            identity(1), endpoint.roster, endpoint=endpoint,
        )
        print("OK epoch=%d" % endpoint.roster_epoch)
        adapter.close()
        endpoint.close()
    elif mode == "hold-store":
        store = RosterStateStore.open(state_path)
        print("READY", flush=True)
        sys.stdin.read()
        store.close()
        print("DONE")
    else:
        print("REFUSED unknown mode %r" % mode)
except Exception as exc:  # report, never traceback, for assertions
    print("REFUSED %s: %s" % (type(exc).__name__, exc))
"""


def identity(participant_id, generation=0):
    return generate_identity(
        participant_id,
        secret=hashlib.sha256(
            b"SATD owner lock test identity %d" % participant_id
            if generation == 0
            else b"SATD owner lock test identity %d gen %d"
            % (participant_id, generation)
        ).digest(),
    )


class DurableOwnerLockFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = {pid: identity(pid) for pid in (0, 1)}
        cls.roster = Roster.from_identities(cls.identities.values())
        cls.setup = frost.dealer_setup(
            5, coefficients=[101, 103, 107, 109, 113]
        )

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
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

    def durable_endpoint(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        return create_endpoint(
            self.identities[1], self.roster, self.state_path,
            roster_anchor=anchor,
        )

    def adapter(self, endpoint):
        return AuthenticatedParticipant(
            SigningParticipant(
                "normal", self.setup.public, SESSION_ID, MESSAGE_HASH,
                SELECTED,
                self.setup.signer(1, nonce_pair=(3_000_003, 4_000_003)),
            ),
            self.identities[1], endpoint.roster, endpoint=endpoint,
        )

    def child(self, mode, state_path=None, anchor_path=None):
        proc = subprocess.run(
            [
                sys.executable, "-c", CHILD_SCRIPT, FROST_DIR, mode,
                state_path or self.state_path,
                anchor_path or self.anchor_path,
            ],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def assert_child_refused(self, mode, **kwargs):
        output = self.child(mode, **kwargs)
        self.assertTrue(
            output.startswith("REFUSED"), f"{mode}: {output}"
        )
        self.assertIn("another process already owns", output)
        return output

    def assert_child_ok(self, mode, **kwargs):
        output = self.child(mode, **kwargs)
        self.assertTrue(output.startswith("OK"), f"{mode}: {output}")
        return output

    @staticmethod
    def file_bytes(path):
        with open(path, "rb") as handle:
            return handle.read()


class CrossProcessRefusalTests(DurableOwnerLockFixture):
    def test_second_process_refused_while_adapter_live(self):
        endpoint = self.durable_endpoint()
        adapter = self.adapter(endpoint)
        state_before = self.file_bytes(self.state_path)
        anchor_before = self.file_bytes(self.anchor_path)
        for mode in (
            "open-store", "open-anchor", "create-store",
            "restore-adapter",
        ):
            self.assert_child_refused(mode)
        # Refused acquisition read and wrote nothing.
        self.assertEqual(self.file_bytes(self.state_path), state_before)
        self.assertEqual(self.file_bytes(self.anchor_path), anchor_before)
        for lock_path in (
            self.state_path + ".owner.lock",
            self.anchor_path + ".owner.lock",
        ):
            self.assertEqual(
                stat.S_IMODE(os.stat(lock_path).st_mode), 0o600
            )
        adapter.close()
        endpoint.close()

    def test_holder_unaffected_by_refused_attempts(self):
        endpoint = self.durable_endpoint()
        self.assert_child_refused("open-store")
        self.assert_child_refused("open-anchor")
        # The holder still adopts a rotation durably afterwards.
        certificate = create_rotation_certificate(
            self.roster, 0, self.identities[0], identity(0, generation=1),
            aux_rand=AUX_ZERO,
        )
        self.assertEqual(endpoint.apply_roster_rotation(certificate), 1)
        self.assert_child_refused("restore-adapter")
        endpoint.close()
        # After handover the child restores at the rotated epoch.
        self.assertIn("epoch=1", self.assert_child_ok("restore-adapter"))

    def test_adapter_close_keeps_ownership_endpoint_close_releases(self):
        endpoint = self.durable_endpoint()
        adapter = self.adapter(endpoint)
        adapter.close()
        # Between sessions the endpoint still owns the durable
        # identity; adapter close ends only the in-process claim.
        self.assert_child_refused("open-store")
        self.assert_child_refused("restore-adapter")
        endpoint.close()
        endpoint.close()  # idempotent
        self.assertTrue(endpoint.closed)
        self.assert_child_ok("restore-adapter")
        # The child's exit released ownership again.
        restored = restore_endpoint(
            self.identities[1], self.state_path,
            roster_anchor=RosterAnchor.open(self.anchor_path),
        )
        restored.close()

    def test_endpoint_close_refused_while_adapter_live(self):
        endpoint = self.durable_endpoint()
        adapter = self.adapter(endpoint)
        with self.assertRaisesRegex(
            AuthTransportError, "adapter session .* is live"
        ):
            endpoint.close()
        self.assertFalse(endpoint.closed)
        self.assert_child_refused("open-store")
        adapter.close()
        endpoint.close()
        self.assert_child_ok("open-store")

    def test_anchor_only_endpoint_owns_anchor(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        endpoint = AuthEndpoint(
            self.identities[1], self.roster, roster_anchor=anchor
        )
        self.assert_child_refused("open-anchor")
        endpoint.close()
        self.assert_child_ok("open-anchor")
        # A closed endpoint neither handshakes nor takes adapters.
        with self.assertRaisesRegex(AuthTransportError, "is closed"):
            endpoint.initiate(0)
        with self.assertRaisesRegex(AuthTransportError, "is closed"):
            self.adapter(endpoint)


class ReleaseTests(DurableOwnerLockFixture):
    def test_crash_releases_ownership_no_stale_lock(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        store.close()
        holder = subprocess.Popen(
            [
                sys.executable, "-c", CHILD_SCRIPT, FROST_DIR,
                "hold-store", self.state_path, self.anchor_path,
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "READY")
            self.assert_child_refused("open-store")
            holder.send_signal(signal.SIGKILL)
            holder.wait(timeout=30)
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=30)
            holder.stdin.close()
            holder.stdout.close()
        # The kernel dropped the flock with the crashed process:
        # no stale lock file blocks the next operator.
        self.assert_child_ok("open-store")
        reopened = RosterStateStore.open(self.state_path)
        reopened.close()

    def test_same_process_shares_until_last_close(self):
        first = RosterStateStore.create(self.state_path, self.roster)
        second = RosterStateStore.open(self.state_path)
        first.close()
        first.close()  # idempotent
        self.assertTrue(first.closed)
        # The second same-process object still owns the file.
        self.assert_child_refused("open-store")
        second.close()
        self.assert_child_ok("open-store")
        # Writes through a closed store refuse.
        with self.assertRaisesRegex(RosterStateError, "is closed"):
            second.append_certificates(())

    def test_dropping_last_owner_releases(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        self.assert_child_refused("open-store")
        del store
        gc.collect()
        self.assert_child_ok("open-store")

    @unittest.skipUnless(hasattr(os, "fork"), "POSIX fork required")
    def test_forked_child_does_not_inherit_ownership(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: report via pipe, never return
            try:
                os.close(read_fd)
                try:
                    RosterStateStore.open(self.state_path)
                    result = b"OK"
                except Exception as exc:  # noqa: BLE001 - test probe
                    result = ("REFUSED %s" % exc).encode()
                os.write(write_fd, result)
            finally:
                os._exit(0)
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as handle:
            result = handle.read().decode()
        os.waitpid(pid, 0)
        self.assertTrue(result.startswith("REFUSED"), result)
        self.assertIn("another process already owns", result)
        # The parent's ownership survived the child's attempt.
        self.assert_child_refused("open-store")
        store.close()
        self.assert_child_ok("open-store")


class ClosedAndRefusalShapeTests(DurableOwnerLockFixture):
    def test_closed_store_and_anchor_refuse_use_and_binding(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        store.close()
        with self.assertRaisesRegex(AuthTransportError, "is closed"):
            AuthEndpoint(
                self.identities[1], self.roster, roster_store=store
            )
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        anchor.close()
        anchor.close()  # idempotent
        self.assertTrue(anchor.closed)
        with self.assertRaisesRegex(RosterAnchorError, "is closed"):
            anchor.check(
                0, self.roster.digest, bytes(32),
                genesis_digest=self.roster.digest,
            )
        with self.assertRaisesRegex(AuthTransportError, "is closed"):
            AuthEndpoint(
                self.identities[1], self.roster, roster_anchor=anchor
            )

    def test_owner_lock_symlink_refused_nothing_created(self):
        target = os.path.join(self._tmp.name, "elsewhere")
        with open(target, "wb") as handle:
            handle.write(b"not a lock")
        os.symlink(target, self.state_path + ".owner.lock")
        with self.assertRaisesRegex(RosterStateError, "symlink"):
            RosterStateStore.create(self.state_path, self.roster)
        self.assertFalse(os.path.exists(self.state_path))
        os.symlink(target, self.anchor_path + ".owner.lock")
        with self.assertRaisesRegex(RosterAnchorError, "symlink"):
            RosterAnchor.create_for_genesis(
                self.anchor_path, self.roster
            )
        self.assertFalse(os.path.exists(self.anchor_path))

    def test_in_memory_endpoint_creates_no_lock_files(self):
        endpoint = AuthEndpoint(self.identities[1], self.roster)
        adapter = self.adapter(endpoint)
        adapter.close()
        endpoint.close()
        self.assertEqual(os.listdir(self.state_dir), [])
        self.assertEqual(os.listdir(self.anchor_dir), [])
        with self.assertRaisesRegex(AuthTransportError, "is closed"):
            endpoint.initiate(0)


class FilesystemAliasingTests(DurableOwnerLockFixture):
    """Hard-link aliasing and directory replacement resistance."""

    def make_dir(self, name, mode):
        path = os.path.join(self._tmp.name, name)
        os.mkdir(path)
        os.chmod(path, mode)
        return path

    def chown_to_other(self, path):
        # Hand ``path`` to a uid that is neither this process's
        # effective user nor root. Only a privileged process
        # can do that; where chown is not permitted the
        # ownership tests skip rather than fake the filesystem.
        other_uid = 65534 if os.geteuid() != 65534 else 65533
        try:
            os.chown(path, other_uid, -1)
        except (PermissionError, OSError) as exc:
            self.skipTest(
                f"cannot chown to another uid here: {exc}"
            )
        self.assertEqual(os.stat(path).st_uid, other_uid)
        return other_uid

    def test_hard_linked_state_refused_under_both_names(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        store.close()
        before = self.file_bytes(self.state_path)
        alias = os.path.join(self.state_dir, "alias.json")
        os.link(self.state_path, alias)
        for path in (self.state_path, alias):
            with self.assertRaisesRegex(
                RosterStateError, "hard links"
            ):
                RosterStateStore.open(path)
            with self.assertRaisesRegex(
                RosterStateError, "hard links"
            ):
                RosterStateStore.create(path, self.roster)
        self.assertEqual(self.file_bytes(self.state_path), before)
        self.assertEqual(self.file_bytes(alias), before)
        # Removing the alias restores the legitimate flow.
        os.unlink(alias)
        reopened = RosterStateStore.open(self.state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()

    def test_hard_linked_anchor_refused_under_both_names(self):
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        anchor.close()
        before = self.file_bytes(self.anchor_path)
        alias = os.path.join(self.anchor_dir, "alias.json")
        os.link(self.anchor_path, alias)
        for path in (self.anchor_path, alias):
            with self.assertRaisesRegex(
                RosterAnchorError, "hard links"
            ):
                RosterAnchor.open(path)
        self.assertEqual(self.file_bytes(self.anchor_path), before)
        self.assertEqual(self.file_bytes(alias), before)
        os.unlink(alias)
        reopened = RosterAnchor.open(self.anchor_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()

    def test_hard_link_added_while_open_refuses_second_open(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        before = self.file_bytes(self.state_path)
        alias = os.path.join(self.state_dir, "alias.json")
        os.link(self.state_path, alias)
        # Same-process sharing must not bypass the check.
        with self.assertRaisesRegex(RosterStateError, "hard links"):
            RosterStateStore.open(self.state_path)
        self.assertEqual(self.file_bytes(self.state_path), before)
        store.close()
        os.unlink(alias)
        reopened = RosterStateStore.open(self.state_path)
        reopened.close()

    def test_hard_linked_owner_lock_refused_nothing_created(self):
        planted = self.state_path + ".owner.lock"
        with open(planted, "wb") as handle:
            handle.write(b"")
        os.chmod(planted, 0o600)
        os.link(planted, os.path.join(self.state_dir, "lock-alias"))
        with self.assertRaisesRegex(RosterStateError, "hard links"):
            RosterStateStore.create(self.state_path, self.roster)
        self.assertFalse(os.path.exists(self.state_path))

    def test_hard_linked_write_lock_refused_nothing_created(self):
        planted = self.anchor_path + ".lock"
        with open(planted, "wb") as handle:
            handle.write(b"")
        os.chmod(planted, 0o600)
        os.link(planted, os.path.join(self.anchor_dir, "lock-alias"))
        with self.assertRaisesRegex(RosterAnchorError, "hard links"):
            RosterAnchor.create_for_genesis(
                self.anchor_path, self.roster
            )
        self.assertFalse(os.path.exists(self.anchor_path))

    def test_group_writable_non_sticky_dir_refuses_create(self):
        for mode in (0o770, 0o777):
            directory = self.make_dir(f"open-{mode:o}", mode)
            state_path = os.path.join(directory, "roster-state.json")
            with self.assertRaisesRegex(
                RosterStateError, "sticky"
            ):
                RosterStateStore.create(state_path, self.roster)
            # Refused before any state or lock file was created.
            self.assertEqual(os.listdir(directory), [])
            anchor_path = os.path.join(directory, "roster-anchor.json")
            with self.assertRaisesRegex(
                RosterAnchorError, "sticky"
            ):
                RosterAnchor.create_for_genesis(
                    anchor_path, self.roster
                )
            self.assertEqual(os.listdir(directory), [])

    def test_writable_non_sticky_dir_refuses_open_byte_identical(self):
        store = RosterStateStore.create(self.state_path, self.roster)
        store.close()
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        anchor.close()
        state_before = self.file_bytes(self.state_path)
        anchor_before = self.file_bytes(self.anchor_path)
        os.chmod(self.state_dir, 0o777)
        os.chmod(self.anchor_dir, 0o775)
        try:
            with self.assertRaisesRegex(
                RosterStateError, "sticky"
            ):
                RosterStateStore.open(self.state_path)
            with self.assertRaisesRegex(
                RosterAnchorError, "sticky"
            ):
                RosterAnchor.open(self.anchor_path)
        finally:
            os.chmod(self.state_dir, 0o700)
            os.chmod(self.anchor_dir, 0o700)
        self.assertEqual(
            self.file_bytes(self.state_path), state_before
        )
        self.assertEqual(
            self.file_bytes(self.anchor_path), anchor_before
        )
        reopened = RosterStateStore.open(self.state_path)
        reopened.close()

    def test_sticky_writable_dir_allowed(self):
        directory = self.make_dir("sticky", 0o1777)
        self.assertTrue(
            os.stat(directory).st_mode & stat.S_ISVTX
        )
        state_path = os.path.join(directory, "roster-state.json")
        store = RosterStateStore.create(state_path, self.roster)
        store.close()
        reopened = RosterStateStore.open(state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()
        anchor_path = os.path.join(directory, "roster-anchor.json")
        anchor = RosterAnchor.create_for_genesis(
            anchor_path, self.roster
        )
        anchor.close()
        reopened_anchor = RosterAnchor.open(anchor_path)
        self.assertEqual(reopened_anchor.epoch, 0)
        reopened_anchor.close()

    def test_writable_non_sticky_ancestor_refuses_create(self):
        # The state directory itself is private (0700), but a
        # group/other-writable non-sticky ancestor would let
        # another local user rename the whole tree aside and
        # substitute their own, so create refuses before any
        # state or lock file exists.
        for mode in (0o770, 0o777):
            ancestor = self.make_dir(f"ancestor-{mode:o}", mode)
            inner = os.path.join(ancestor, "private")
            os.mkdir(inner)
            os.chmod(inner, 0o700)
            state_path = os.path.join(inner, "roster-state.json")
            with self.assertRaisesRegex(
                RosterStateError, "ancestor directory"
            ):
                RosterStateStore.create(state_path, self.roster)
            self.assertEqual(os.listdir(inner), [])
            anchor_path = os.path.join(inner, "roster-anchor.json")
            with self.assertRaisesRegex(
                RosterAnchorError, "ancestor directory"
            ):
                RosterAnchor.create_for_genesis(
                    anchor_path, self.roster
                )
            self.assertEqual(os.listdir(inner), [])
            # Fixing the ancestor mode restores the flow.
            os.chmod(ancestor, 0o700)
            store = RosterStateStore.create(state_path, self.roster)
            store.close()

    def test_writable_non_sticky_ancestor_refuses_open(self):
        ancestor = self.make_dir("ancestor-open", 0o700)
        inner = os.path.join(ancestor, "private")
        os.mkdir(inner)
        os.chmod(inner, 0o700)
        state_path = os.path.join(inner, "roster-state.json")
        store = RosterStateStore.create(state_path, self.roster)
        store.close()
        before = self.file_bytes(state_path)
        os.chmod(ancestor, 0o777)
        try:
            with self.assertRaisesRegex(
                RosterStateError, "ancestor directory"
            ):
                RosterStateStore.open(state_path)
        finally:
            os.chmod(ancestor, 0o700)
        self.assertEqual(self.file_bytes(state_path), before)
        reopened = RosterStateStore.open(state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()

    def test_sticky_writable_ancestor_allowed(self):
        # A sticky ancestor (1777, like /tmp) only lets an
        # entry's owner rename/unlink it, so a private state
        # directory under one is allowed.
        ancestor = self.make_dir("ancestor-sticky", 0o1777)
        self.assertTrue(
            os.stat(ancestor).st_mode & stat.S_ISVTX
        )
        inner = os.path.join(ancestor, "private")
        os.mkdir(inner)
        os.chmod(inner, 0o700)
        state_path = os.path.join(inner, "roster-state.json")
        store = RosterStateStore.create(state_path, self.roster)
        store.close()
        reopened = RosterStateStore.open(state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()

    def test_other_owned_parent_dir_refuses_create(self):
        # Mode bits do not bind a directory's owner, who can
        # chmod it and rename entries in it, so a parent owned
        # by another user refuses even at mode 0755 (not
        # group/other-writable), before anything is created.
        directory = self.make_dir("other-owned", 0o755)
        self.chown_to_other(directory)
        state_path = os.path.join(directory, "roster-state.json")
        with self.assertRaisesRegex(
            RosterStateError, "owned by uid"
        ):
            RosterStateStore.create(state_path, self.roster)
        self.assertEqual(os.listdir(directory), [])
        anchor_path = os.path.join(directory, "roster-anchor.json")
        with self.assertRaisesRegex(
            RosterAnchorError, "owned by uid"
        ):
            RosterAnchor.create_for_genesis(anchor_path, self.roster)
        self.assertEqual(os.listdir(directory), [])
        # Restoring ownership to this user restores the flow.
        os.chown(directory, os.geteuid(), -1)
        os.chmod(directory, 0o700)
        store = RosterStateStore.create(state_path, self.roster)
        store.close()

    def test_other_owned_ancestor_refuses_create(self):
        # The state directory itself is private (0700) and ours,
        # but an ancestor owned by another user would let that
        # user rename the whole tree aside and substitute
        # their own, whatever the modes say.
        ancestor = self.make_dir("other-owned-ancestor", 0o755)
        inner = os.path.join(ancestor, "private")
        os.mkdir(inner)
        os.chmod(inner, 0o700)
        self.chown_to_other(ancestor)
        state_path = os.path.join(inner, "roster-state.json")
        with self.assertRaisesRegex(
            RosterStateError, "ancestor directory.*owned by uid"
        ):
            RosterStateStore.create(state_path, self.roster)
        self.assertEqual(os.listdir(inner), [])
        anchor_path = os.path.join(inner, "roster-anchor.json")
        with self.assertRaisesRegex(
            RosterAnchorError, "ancestor directory.*owned by uid"
        ):
            RosterAnchor.create_for_genesis(anchor_path, self.roster)
        self.assertEqual(os.listdir(inner), [])
        os.chown(ancestor, os.geteuid(), -1)
        store = RosterStateStore.create(state_path, self.roster)
        store.close()

    def test_other_owned_sticky_dir_refuses_open_byte_identical(self):
        # A sticky directory owned by this user (or root, like
        # /tmp) is allowed, but the sticky bit does not bind
        # the directory owner, so the same directory handed to
        # another user refuses on open, byte-identical.
        directory = self.make_dir("sticky-other-owned", 0o1777)
        state_path = os.path.join(directory, "roster-state.json")
        store = RosterStateStore.create(state_path, self.roster)
        store.close()
        before = self.file_bytes(state_path)
        self.chown_to_other(directory)
        try:
            with self.assertRaisesRegex(
                RosterStateError, "owned by uid"
            ):
                RosterStateStore.open(state_path)
        finally:
            os.chown(directory, os.geteuid(), -1)
        self.assertEqual(self.file_bytes(state_path), before)
        reopened = RosterStateStore.open(state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()

    def plant_foreign(self, path, data=b"squatted"):
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, 0o666)
        other_uid = self.chown_to_other(path)
        return other_uid

    def test_foreign_owned_owner_lock_squat_refused(self):
        # In a sticky shared directory another local user can
        # squat the owner-lock name world-writable: the lock
        # inode would be theirs to unlink/replace at will (the
        # sticky bit does not bind the file owner), and
        # fchmod to 0600 would fail with a raw PermissionError.
        # Acquisition must refuse with the package's
        # fail-closed error and create/change nothing.
        directory = self.make_dir("sticky-squat", 0o1777)
        state_path = os.path.join(directory, "roster-state.json")
        squat = state_path + ".owner.lock"
        other_uid = self.plant_foreign(squat)
        with self.assertRaisesRegex(OwnerLockError, "owned by uid"):
            OwnerLock(state_path, "roster state")
        with self.assertRaisesRegex(
            RosterStateError, "owned by uid"
        ):
            RosterStateStore.create(state_path, self.roster)
        self.assertFalse(os.path.exists(state_path))
        self.assertEqual(
            os.listdir(directory), ["roster-state.json.owner.lock"]
        )
        self.assertEqual(self.file_bytes(squat), b"squatted")
        self.assertEqual(
            stat.S_IMODE(os.stat(squat).st_mode), 0o666
        )
        self.assertEqual(os.stat(squat).st_uid, other_uid)
        anchor_path = os.path.join(directory, "roster-anchor.json")
        anchor_squat = anchor_path + ".owner.lock"
        self.plant_foreign(anchor_squat)
        with self.assertRaisesRegex(
            RosterAnchorError, "owned by uid"
        ):
            RosterAnchor.create_for_genesis(anchor_path, self.roster)
        self.assertFalse(os.path.exists(anchor_path))
        self.assertEqual(self.file_bytes(anchor_squat), b"squatted")
        # Clearing the squatted names restores the flow.
        os.unlink(squat)
        os.unlink(anchor_squat)
        store = RosterStateStore.create(state_path, self.roster)
        store.close()

    def test_foreign_owned_write_lock_refused(self):
        # Same squat on the short write-lock names: create
        # refuses before any state/anchor file exists (the
        # owner-lock file an attempt may create is the only
        # new file, as before), and a write lock chowned away
        # after opening refuses the next acquisition.
        state_squat = self.state_path + ".lock"
        other_uid = self.plant_foreign(state_squat)
        with self.assertRaisesRegex(
            RosterStateError, "owned by uid"
        ):
            RosterStateStore.create(self.state_path, self.roster)
        self.assertFalse(os.path.exists(self.state_path))
        self.assertEqual(self.file_bytes(state_squat), b"squatted")
        self.assertEqual(os.stat(state_squat).st_uid, other_uid)
        anchor_squat = self.anchor_path + ".lock"
        self.plant_foreign(anchor_squat)
        with self.assertRaisesRegex(
            RosterAnchorError, "owned by uid"
        ):
            RosterAnchor.create_for_genesis(
                self.anchor_path, self.roster
            )
        self.assertFalse(os.path.exists(self.anchor_path))
        self.assertEqual(self.file_bytes(anchor_squat), b"squatted")
        os.unlink(state_squat)
        os.unlink(anchor_squat)
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        self.chown_to_other(anchor_squat)
        try:
            with self.assertRaisesRegex(
                RosterAnchorError, "owned by uid"
            ):
                anchor.check(
                    0, anchor.roster_digest, anchor.chain_digest,
                    genesis_digest=self.roster.digest,
                )
        finally:
            os.chown(anchor_squat, os.geteuid(), -1)
        self.assertEqual(
            anchor.check(
                0, anchor.roster_digest, anchor.chain_digest,
                genesis_digest=self.roster.digest,
            ),
            0,
        )
        anchor.close()

    def test_foreign_owned_state_and_anchor_refused_on_open(self):
        # A state/anchor file owned by another uid was not
        # written by this user; open/create refuse explicitly
        # as foreign-owned (not only via mode/open failure),
        # byte-identical, and restoring ownership restores
        # the legitimate flow.
        store = RosterStateStore.create(self.state_path, self.roster)
        store.close()
        anchor = RosterAnchor.create_for_genesis(
            self.anchor_path, self.roster
        )
        anchor.close()
        state_before = self.file_bytes(self.state_path)
        anchor_before = self.file_bytes(self.anchor_path)
        self.chown_to_other(self.state_path)
        self.chown_to_other(self.anchor_path)
        try:
            with self.assertRaisesRegex(
                RosterStateError, "owned by uid"
            ):
                RosterStateStore.open(self.state_path)
            with self.assertRaisesRegex(
                RosterStateError, "owned by uid"
            ):
                RosterStateStore.create(
                    self.state_path, self.roster
                )
            with self.assertRaisesRegex(
                RosterAnchorError, "owned by uid"
            ):
                RosterAnchor.open(self.anchor_path)
        finally:
            os.chown(self.state_path, os.geteuid(), -1)
            os.chown(self.anchor_path, os.geteuid(), -1)
        self.assertEqual(
            self.file_bytes(self.state_path), state_before
        )
        self.assertEqual(
            self.file_bytes(self.anchor_path), anchor_before
        )
        reopened = RosterStateStore.open(self.state_path)
        self.assertEqual(reopened.epoch, 0)
        reopened.close()
        reopened_anchor = RosterAnchor.open(self.anchor_path)
        self.assertEqual(reopened_anchor.epoch, 0)
        reopened_anchor.close()

    def test_owner_lock_chowned_while_open_refuses_second_open(self):
        # Same-process sharing must not bypass the check: the
        # held owner-lock inode chowned to another uid refuses
        # a second open instead of silently sharing ownership
        # over a foreign-owned lock file.
        store = RosterStateStore.create(self.state_path, self.roster)
        lock_path = self.state_path + ".owner.lock"
        self.chown_to_other(lock_path)
        try:
            with self.assertRaisesRegex(
                RosterStateError, "owned by uid"
            ):
                RosterStateStore.open(self.state_path)
        finally:
            os.chown(lock_path, os.geteuid(), -1)
        self.assertEqual(store.epoch, 0)
        second = RosterStateStore.open(self.state_path)
        second.close()
        store.close()

    def test_private_0700_dir_still_works(self):
        os.chmod(self.state_dir, 0o700)
        os.chmod(self.anchor_dir, 0o700)
        endpoint = self.durable_endpoint()
        endpoint.close()
        store = RosterStateStore.open(self.state_path)
        self.assertEqual(store.epoch, 0)
        store.close()
        anchor = RosterAnchor.open(self.anchor_path)
        self.assertEqual(anchor.epoch, 0)
        anchor.close()


if __name__ == "__main__":
    unittest.main()

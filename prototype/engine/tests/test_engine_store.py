"""Tests for durable engine persistence (engine_store.py).

Vault records are built by driving the real Phase 1 ledger exactly
as test_vault_bridge.py does (bip340 keys from secrets 1/2/3,
offline-fixture funding, labelled as such) and synced through the
real bridge path inside ``EngineStore.transact`` -- never by poking
the engine directly, except where a test pins that bypassing the
bridge registry is rejected at the transact boundary.

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v

No network, no node, no funds: fixture funding only, never Signet.
"""

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_DIR = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(ENGINE_DIR))
sys.path.insert(0, ENGINE_DIR)
sys.path.insert(0, os.path.join(REPO, "prototype", "cli"))
sys.path.insert(0, os.path.join(REPO, "prototype", "satd-oracle"))

import bip340  # noqa: E402
import ledger as phase1  # noqa: E402
import engine_store  # noqa: E402
from engine_store import EngineStore, StoreError  # noqa: E402
from vault_bridge import account_for_pubkey  # noqa: E402

SECRET_1 = (1).to_bytes(32, "big")
SECRET_2 = (2).to_bytes(32, "big")
SECRET_3 = (3).to_bytes(32, "big")
USER_PK = bip340.compressed_pubkey(SECRET_1)
HP_PK = bip340.compressed_pubkey(SECRET_2)
ORACLE_PK = bip340.pubkey_from_secret(SECRET_3)
USER_ACCOUNT = account_for_pubkey(USER_PK.hex())
CREATED = 1_796_000_000
MINT = 1_000_000        # $10,000 in cents
P0 = 9_000_000          # $90,000 in cents

_fixture_counter = [0]


def active_vault(led, created_at=CREATED):
    """Propose + fixture-fund + activate one Phase 1 vault."""
    _fixture_counter[0] += 1
    n = _fixture_counter[0]
    vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK, mint_cents=MINT,
                        p0_cents=P0, created_at=created_at)
    led.fund(vault["vault_id"], user_txid=f"fixture-user-{n}",
             hp_txid=f"fixture-hp-{n}", user_confirmations=1,
             hp_confirmations=1, mode="offline-fixture",
             now=created_at)
    led.activate(vault["vault_id"], now=created_at)
    return led.status(vault["vault_id"])


def canonical_checksum(generation, payload):
    """The store's checksum definition, restated for tamper tests."""
    canonical = json.dumps(
        {"generation": generation, "payload": payload},
        sort_keys=True, separators=(",", ":"),
        ensure_ascii=True).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.path = os.path.join(self.dir, "engine-state.json")
        self.led = phase1.Ledger()
        self.record = active_vault(self.led)

    def open_store(self):
        store = EngineStore.open(self.path)
        self.addCleanup(store.close)
        return store

    def activate(self, store, record=None):
        record = self.record if record is None else record
        return store.transact(lambda bridge: bridge.sync_activation(record))

    def read_bytes(self, path=None):
        with open(path or self.path, "rb") as handle:
            return handle.read()

    def write_bytes(self, data, path=None):
        with open(path or self.path, "wb") as handle:
            handle.write(data)

    def assert_no_temp_litter(self):
        leftovers = [name for name in os.listdir(self.dir)
                     if ".tmp-" in name]
        self.assertEqual(leftovers, [])


class FreshAndRestartTest(StoreTestCase):
    def test_fresh_open_is_generation_zero_and_unpersisted(self):
        store = self.open_store()
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.bridge.ledger.satd_supply(), 0)
        self.assertEqual(store.bridge.registry, {})
        self.assertFalse(os.path.exists(self.path))
        self.assertTrue(os.path.exists(self.path + ".lock"))

    def test_activation_persists_and_restart_reloads_identically(self):
        store = self.open_store()
        result = self.activate(store)
        self.assertEqual(result["status"], "synced")
        self.assertTrue(result["offline_fixture"])
        self.assertEqual(store.generation, 1)
        self.assertTrue(os.path.exists(self.path))
        state_before = store.bridge.to_dict()
        store.close()

        reopened = self.open_store()
        self.assertEqual(reopened.generation, 1)
        self.assertEqual(reopened.bridge.to_dict(), state_before)
        engine = reopened.bridge.ledger
        # Mint fee 10 bps of 1,000,000 = 1,000; user holds the rest.
        self.assertEqual(engine.satd_balance(USER_ACCOUNT), 999_000)
        self.assertEqual(engine.satd_supply(), MINT)
        self.assertTrue(engine.audit())
        self.assert_no_temp_litter()

    def test_idempotent_resync_after_restart_does_not_rewrite(self):
        store = self.open_store()
        self.activate(store)
        store.close()

        reopened = self.open_store()
        bytes_before = self.read_bytes()
        inode_before = os.stat(self.path).st_ino
        result = self.activate(reopened)
        self.assertEqual(result["status"], "already_synced")
        self.assertEqual(reopened.generation, 1)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assertEqual(os.stat(self.path).st_ino, inode_before)

    def test_generation_monotonic_across_restarts(self):
        store = self.open_store()
        self.activate(store)
        self.assertEqual(store.generation, 1)
        store.close()

        store = self.open_store()
        store.transact(
            lambda bridge: bridge.ledger.record_breaker(True, "att-1"))
        self.assertEqual(store.generation, 2)
        store.close()

        store = self.open_store()
        self.assertEqual(store.generation, 2)
        # Read-only transact: no write, no generation bump.
        value = store.transact(
            lambda bridge: bridge.ledger.satd_supply())
        self.assertEqual(value, MINT)
        self.assertEqual(store.generation, 2)
        store.transact(
            lambda bridge: bridge.ledger.record_breaker(False, "att-2"))
        self.assertEqual(store.generation, 3)
        store.close()

        store = self.open_store()
        self.assertEqual(store.generation, 3)
        self.assertEqual(store.bridge.ledger.satd_supply(), MINT)
        self.assert_no_temp_litter()

    def test_missing_parent_and_directory_path_refused(self):
        with self.assertRaises(StoreError):
            EngineStore.open(
                os.path.join(self.dir, "no-such-dir", "state.json"))
        with self.assertRaises(StoreError):
            EngineStore.open(self.dir)

    def test_state_file_mode_0600(self):
        store = self.open_store()
        self.activate(store)
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)


class TransactRollbackTest(StoreTestCase):
    def test_fn_raising_rolls_back_memory_and_disk(self):
        store = self.open_store()
        self.activate(store)
        bytes_before = self.read_bytes()
        state_before = store.bridge.to_dict()
        second = active_vault(self.led, created_at=CREATED + 7200)

        def boom(bridge):
            bridge.sync_activation(second)
            raise RuntimeError("caller abort")

        with self.assertRaises(RuntimeError):
            store.transact(boom)
        self.assertEqual(store.generation, 1)
        self.assertEqual(store.bridge.to_dict(), state_before)
        self.assertEqual(store.bridge.ledger.satd_supply(), MINT)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assert_no_temp_litter()

    def test_fn_raising_on_fresh_store_persists_nothing(self):
        store = self.open_store()

        def boom(bridge):
            bridge.sync_activation(self.record)
            raise RuntimeError("caller abort")

        with self.assertRaises(RuntimeError):
            store.transact(boom)
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.bridge.ledger.satd_supply(), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_persist_failure_rolls_back_then_later_transact_succeeds(self):
        store = self.open_store()
        self.activate(store)
        bytes_before = self.read_bytes()
        state_before = store.bridge.to_dict()
        second = active_vault(self.led, created_at=CREATED + 7200)

        with mock.patch("os.replace",
                        side_effect=OSError("simulated rename failure")):
            with self.assertRaises(StoreError):
                store.transact(
                    lambda bridge: bridge.sync_activation(second))
        # Memory restored, disk still the previous generation.
        self.assertEqual(store.generation, 1)
        self.assertEqual(store.bridge.to_dict(), state_before)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assert_no_temp_litter()

        # The store is still usable; the retry persists as gen 2.
        result = store.transact(
            lambda bridge: bridge.sync_activation(second))
        self.assertEqual(result["status"], "synced")
        self.assertEqual(store.generation, 2)
        self.assertEqual(store.bridge.ledger.satd_supply(), 2 * MINT)
        self.assert_no_temp_litter()

    def test_direct_ledger_activation_bypassing_registry_rejected(self):
        store = self.open_store()

        def bypass(bridge):
            return bridge.ledger.activate_vault(
                "ab" * 32, "alice", "henry", MINT,
                lock_proof_id="lock-manual")

        with self.assertRaises(StoreError):
            store.transact(bypass)
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.bridge.ledger.satd_supply(), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_nested_transact_rejected_and_outer_rolled_back(self):
        store = self.open_store()

        def outer(bridge):
            bridge.sync_activation(self.record)
            return store.transact(lambda inner: None)

        with self.assertRaises(StoreError):
            store.transact(outer)
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.bridge.ledger.satd_supply(), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_closed_store_refuses_transact_and_bridge(self):
        store = self.open_store()
        self.activate(store)
        store.close()
        store.close()  # idempotent
        with self.assertRaises(StoreError):
            store.transact(lambda bridge: None)
        with self.assertRaises(StoreError):
            store.bridge
        self.assertEqual(store.generation, 1)


class FailClosedLoadTest(StoreTestCase):
    def _persisted_envelope(self):
        store = self.open_store()
        self.activate(store)
        store.close()
        return json.loads(self.read_bytes().decode("ascii"))

    def test_tampered_files_fail_closed_and_stay_untouched(self):
        envelope = self._persisted_envelope()
        good_bytes = self.read_bytes()

        def mutated(mutator, recompute=False):
            env = json.loads(json.dumps(envelope))
            mutator(env)
            if recompute:
                env["sha256"] = canonical_checksum(
                    env["generation"], env["payload"])
            return (json.dumps(env, sort_keys=True) + "\n").encode()

        cases = {
            "tampered payload, stale checksum": mutated(
                lambda env: env["payload"]["bridge"]["engine"]
                ["satd_balances"].__setitem__(USER_ACCOUNT, 1)),
            "tampered checksum": mutated(
                lambda env: env.__setitem__("sha256", "0" * 64)),
            "tampered generation, stale checksum": mutated(
                lambda env: env.__setitem__("generation", 99)),
            "wrong version": mutated(
                lambda env: env.__setitem__("version", 2)),  # pre-remediation format refuses
            "bool version": mutated(
                lambda env: env.__setitem__("version", True)),
            "wrong format": mutated(
                lambda env: env.__setitem__("format", "other-store")),
            "extra key": mutated(
                lambda env: env.__setitem__("extra", 1)),
            "missing key": mutated(
                lambda env: env.__delitem__("sha256")),
            "bool generation": mutated(
                lambda env: env.__setitem__("generation", True)),
            "zero generation": mutated(
                lambda env: env.__setitem__("generation", 0),
                recompute=True),
            "float balance, recomputed checksum": mutated(
                lambda env: env["payload"]["bridge"]["engine"]
                ["satd_balances"].__setitem__(
                    USER_ACCOUNT, 999000.0),
                recompute=True),
            # Checksum is not authentication: a forger can recompute
            # it, but the bridge event-log audit still rejects a
            # balance the log does not derive.
            "forged balance, recomputed checksum": mutated(
                lambda env: env["payload"]["bridge"]["engine"]
                ["satd_balances"].__setitem__(USER_ACCOUNT, 1),
                recompute=True),
            "truncated": good_bytes[:len(good_bytes) // 2],
            "empty": b"",
            "garbage": b"not json at all",
            "top-level list": b"[]\n",
            "duplicate keys": (
                b'{"format": "satd-engine-store",'
                b' "format": "satd-engine-store"}\n'),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.write_bytes(data)
                with self.assertRaises(StoreError):
                    EngineStore.open(self.path)
                # File untouched, and the lock was released: the
                # good state opens again afterwards.
                self.assertEqual(self.read_bytes(), data)
                self.write_bytes(good_bytes)
                store = self.open_store()
                self.assertEqual(store.generation, 1)
                self.assertEqual(
                    store.bridge.ledger.satd_balance(USER_ACCOUNT),
                    999_000)
                store.close()
        self.assert_no_temp_litter()


class StoreByteCeilingTest(StoreTestCase):
    def test_oversized_file_refused_by_size_before_parsing(self):
        # Sparse file past the real declared ceiling: refused by
        # size (the message names the ceiling, not a JSON error,
        # proving the judgment happens before any byte is read or
        # parsed), and left byte-identical.
        with open(self.path, "wb") as handle:
            handle.truncate(engine_store.MAX_STORE_BYTES + 1)
        with self.assertRaises(StoreError) as caught:
            EngineStore.open(self.path)
        self.assertIn("256000000", str(caught.exception))
        self.assertEqual(
            os.path.getsize(self.path),
            engine_store.MAX_STORE_BYTES + 1)
        self.assert_no_temp_litter()

    def test_valid_state_refused_when_past_a_lowered_ceiling(self):
        store = self.open_store()
        self.activate(store)
        store.close()
        good_bytes = self.read_bytes()
        with mock.patch.object(
                engine_store, "MAX_STORE_BYTES",
                len(good_bytes) - 1):
            with self.assertRaises(StoreError):
                EngineStore.open(self.path)
        self.assertEqual(self.read_bytes(), good_bytes)
        reopened = self.open_store()
        self.assertEqual(reopened.generation, 1)


class LockingAndSymlinkTest(StoreTestCase):
    def test_second_opener_fails_until_first_closes(self):
        store = self.open_store()
        self.activate(store)
        with self.assertRaises(StoreError):
            EngineStore.open(self.path)
        store.close()
        reopened = self.open_store()
        self.assertEqual(reopened.generation, 1)

    def test_second_opener_fails_even_before_first_persist(self):
        store = self.open_store()
        with self.assertRaises(StoreError):
            EngineStore.open(self.path)
        store.close()
        self.open_store()

    def test_context_manager_releases_lock(self):
        with EngineStore.open(self.path) as store:
            self.activate(store)
            self.assertEqual(store.generation, 1)
        with EngineStore.open(self.path) as store:
            self.assertEqual(store.generation, 1)

    def test_symlink_state_path_refused_on_load(self):
        store = self.open_store()
        self.activate(store)
        store.close()
        target_bytes = self.read_bytes()
        link = os.path.join(self.dir, "link.json")
        os.symlink(self.path, link)
        with self.assertRaises(StoreError):
            EngineStore.open(link)
        self.assertEqual(self.read_bytes(), target_bytes)

    def test_symlink_swapped_in_before_save_refused(self):
        store = self.open_store()
        victim = os.path.join(self.dir, "victim.txt")
        self.write_bytes(b"victim contents", path=victim)
        os.symlink(victim, self.path)
        with self.assertRaises(StoreError):
            self.activate(store)
        # Rolled back, victim untouched, symlink still in place.
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.bridge.ledger.satd_supply(), 0)
        self.assertEqual(self.read_bytes(victim), b"victim contents")
        self.assertTrue(os.path.islink(self.path))
        self.assert_no_temp_litter()
        # Removing the symlink lets the same transact succeed.
        os.unlink(self.path)
        result = self.activate(store)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(store.generation, 1)


class FilesystemResistanceTest(StoreTestCase):
    """Aliasing/replacement resistance, parity with frost stores.

    Real filesystem operations only: hard links, directory
    modes, and chown to another uid (skipping where chown is
    not permitted rather than faking the filesystem, the same
    pattern as the frost durable-store tests).
    """

    def make_dir(self, name, mode):
        path = os.path.join(self.dir, name)
        os.mkdir(path)
        os.chmod(path, mode)
        self.addCleanup(os.chmod, path, 0o700)
        return path

    def chown_to_other(self, path):
        other_uid = 65534 if os.geteuid() != 65534 else 65533
        try:
            os.chown(path, other_uid, -1)
        except (PermissionError, OSError) as exc:
            self.skipTest(
                f"cannot chown to another uid here: {exc}")
        self.assertEqual(os.stat(path).st_uid, other_uid)
        return other_uid

    def toggle_breaker(self, store, on):
        return store.transact(
            lambda bridge: bridge.ledger.record_breaker(
                on, "att-fs"))

    def test_hard_linked_state_refused_under_both_names(self):
        store = self.open_store()
        self.activate(store)
        store.close()
        before = self.read_bytes()
        alias = os.path.join(self.dir, "alias.json")
        os.link(self.path, alias)
        # An alias name carries a different .lock, so opening
        # through it could run a second writer over one ledger
        # and fork it at the first atomic-replace write; both
        # names refuse, byte-identical, and no alias lock is
        # created by the refused attempt.
        for path in (self.path, alias):
            with self.assertRaisesRegex(StoreError, "hard links"):
                EngineStore.open(path)
        self.assertFalse(os.path.exists(alias + ".lock"))
        self.assertEqual(self.read_bytes(), before)
        self.assertEqual(self.read_bytes(alias), before)
        # Removing the alias restores the legitimate flow.
        os.unlink(alias)
        reopened = self.open_store()
        self.assertEqual(reopened.generation, 1)

    def test_hard_link_added_mid_lifetime_refuses_save(self):
        store = self.open_store()
        self.activate(store)
        before = self.read_bytes()
        alias = os.path.join(self.dir, "alias.json")
        os.link(self.path, alias)
        with self.assertRaisesRegex(StoreError, "hard links"):
            self.toggle_breaker(store, True)
        # Rolled back: generation, memory, and both names'
        # bytes unchanged.
        self.assertEqual(store.generation, 1)
        self.assertEqual(self.read_bytes(), before)
        self.assertEqual(self.read_bytes(alias), before)
        self.assert_no_temp_litter()
        os.unlink(alias)
        self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 2)

    def test_hard_linked_lock_refused_and_mid_lifetime(self):
        planted = self.path + ".lock"
        with open(planted, "wb"):
            pass
        alias = os.path.join(self.dir, "lock-alias")
        os.link(planted, alias)
        with self.assertRaisesRegex(StoreError, "hard links"):
            EngineStore.open(self.path)
        # Nothing was created by the refused open.
        self.assertFalse(os.path.exists(self.path))
        os.unlink(alias)
        store = self.open_store()
        self.activate(store)
        before = self.read_bytes()
        # A hard link added to the held lock refuses the next
        # save instead of persisting under an aliased lock.
        os.link(planted, alias)
        with self.assertRaisesRegex(StoreError, "hard links"):
            self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 1)
        self.assertEqual(self.read_bytes(), before)
        os.unlink(alias)
        self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 2)

    def test_lock_replaced_or_unlinked_mid_lifetime_refuses_save(self):
        store = self.open_store()
        self.activate(store)
        before = self.read_bytes()
        lock = self.path + ".lock"
        moved = lock + ".moved"
        os.rename(lock, moved)
        with open(lock, "wb"):
            pass
        # The lock path now names a different inode than the
        # one held: a newcomer could lock the replacement and
        # open concurrently, so the save refuses.
        with self.assertRaisesRegex(StoreError, "no longer names"):
            self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 1)
        self.assertEqual(self.read_bytes(), before)
        os.unlink(lock)
        os.rename(moved, lock)
        self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 2)
        # Unlinking the held lock outright (st_nlink 0) refuses
        # the same way.
        before = self.read_bytes()
        os.unlink(lock)
        with self.assertRaisesRegex(StoreError, "hard links"):
            self.toggle_breaker(store, False)
        self.assertEqual(store.generation, 2)
        self.assertEqual(self.read_bytes(), before)

    def test_writable_non_sticky_parent_refuses_create(self):
        for mode in (0o770, 0o777):
            directory = self.make_dir(f"open-{mode:o}", mode)
            path = os.path.join(directory, "state.json")
            with self.assertRaisesRegex(StoreError, "sticky"):
                EngineStore.open(path)
            # Nothing created inside the unsafe directory.
            self.assertEqual(os.listdir(directory), [])

    def test_writable_non_sticky_ancestor_refuses_create(self):
        ancestor = self.make_dir("ancestor-open", 0o777)
        inner = os.path.join(ancestor, "private")
        os.mkdir(inner)
        os.chmod(inner, 0o700)
        path = os.path.join(inner, "state.json")
        with self.assertRaisesRegex(
                StoreError, "ancestor directory"):
            EngineStore.open(path)
        self.assertEqual(os.listdir(inner), [])
        # Fixing the ancestor mode restores the flow.
        os.chmod(ancestor, 0o700)
        with EngineStore.open(path) as store:
            self.activate(store)
            self.assertEqual(store.generation, 1)

    def test_parent_made_writable_after_create_refuses_save(self):
        store = self.open_store()
        self.activate(store)
        before = self.read_bytes()
        os.chmod(self.dir, 0o777)
        try:
            with self.assertRaisesRegex(StoreError, "sticky"):
                self.toggle_breaker(store, True)
        finally:
            os.chmod(self.dir, 0o700)
        self.assertEqual(store.generation, 1)
        self.assertEqual(self.read_bytes(), before)
        self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 2)

    def test_sticky_writable_parent_allowed(self):
        # A sticky directory (1777, like /tmp) only lets an
        # entry's owner unlink/rename it, so a store may live
        # there (the squatted-name case is refused separately
        # by the foreign-ownership check).
        directory = self.make_dir("sticky", 0o1777)
        path = os.path.join(directory, "state.json")
        with EngineStore.open(path) as store:
            self.activate(store)
            self.assertEqual(store.generation, 1)
        with EngineStore.open(path) as store:
            self.assertEqual(store.generation, 1)
            self.assertEqual(
                store.bridge.ledger.satd_supply(), MINT)

    def test_foreign_owned_lock_squat_refused(self):
        # In a sticky shared directory another local user can
        # squat the lock name world-writable: the lock inode
        # would be theirs to unlink/replace at will (the sticky
        # bit does not bind the file owner), defeating
        # single-writer exclusion. Open must refuse with
        # StoreError and create/change nothing.
        directory = self.make_dir("sticky-squat", 0o1777)
        path = os.path.join(directory, "state.json")
        squat = path + ".lock"
        with open(squat, "wb") as handle:
            handle.write(b"squatted")
        os.chmod(squat, 0o666)
        other_uid = self.chown_to_other(squat)
        with self.assertRaisesRegex(StoreError, "owned by uid"):
            EngineStore.open(path)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(directory), ["state.json.lock"])
        self.assertEqual(self.read_bytes(squat), b"squatted")
        self.assertEqual(stat.S_IMODE(os.stat(squat).st_mode), 0o666)
        self.assertEqual(os.stat(squat).st_uid, other_uid)
        # Clearing the squatted name restores the flow.
        os.unlink(squat)
        with EngineStore.open(path) as store:
            self.activate(store)
            self.assertEqual(store.generation, 1)

    def test_foreign_owned_state_and_lock_refused(self):
        # A state/lock file owned by another uid was not
        # written by this user; open and save refuse explicitly
        # as foreign-owned (not only via mode/open failure),
        # byte-identical, and restoring ownership restores the
        # legitimate flow.
        store = self.open_store()
        self.activate(store)
        before = self.read_bytes()
        self.chown_to_other(self.path)
        try:
            with self.assertRaisesRegex(
                    StoreError, "owned by uid"):
                self.toggle_breaker(store, True)
            self.assertEqual(store.generation, 1)
            self.assertEqual(self.read_bytes(), before)
        finally:
            os.chown(self.path, os.geteuid(), -1)
        self.toggle_breaker(store, True)
        self.assertEqual(store.generation, 2)
        store.close()
        before = self.read_bytes()
        self.chown_to_other(self.path)
        try:
            with self.assertRaisesRegex(
                    StoreError, "owned by uid"):
                EngineStore.open(self.path)
        finally:
            os.chown(self.path, os.geteuid(), -1)
        self.assertEqual(self.read_bytes(), before)
        lock = self.path + ".lock"
        self.chown_to_other(lock)
        try:
            with self.assertRaisesRegex(
                    StoreError, "owned by uid"):
                EngineStore.open(self.path)
        finally:
            os.chown(lock, os.geteuid(), -1)
        self.assertEqual(self.read_bytes(), before)
        reopened = self.open_store()
        self.assertEqual(reopened.generation, 2)


if __name__ == "__main__":
    unittest.main()

"""Tests for signed-intent nonce persistence in engine_store.py.

The store envelope (version 6) carries bridge state and
signed-intent nonce state in one payload under one checksum,
written by one atomic rename. These tests pin that a submitted
intent persists its ledger change and nonce increment together,
that replay after a restart fails, that rejections write nothing,
that version 1 files (which never persisted nonces) are refused
rather than silently migrated, and that tampered nonce state fails
closed -- with one honestly pinned limit: a forger who recomputes
both checksum and ledger fingerprint can still lower a nonce,
because a checksum is not authentication.

Vault records are built by driving the real Phase 1 ledger exactly
as test_engine_store.py does (bip340 keys from secrets 1/2/3,
offline-fixture funding, labelled as such) and synced through the
real bridge path inside ``EngineStore.transact``. The Phase 1 user
key (secret 1) is also the signed-intent account: the bridge names
accounts ``"pk:" + compressed pubkey hex``, which is exactly
``signed_intents.account_for_secret``.

Standard library only. Run from the repo root:
    python3 -m unittest discover -s prototype/engine/tests -v

No network, no node, no funds: fixture funding only, never Signet.
Test keys only.
"""

import hashlib
import json
import os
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
from engine_store import EngineStore, StoreError  # noqa: E402
from signed_intents import (  # noqa: E402
    IntentError,
    account_for_secret,
    build_intent,
    sign_intent,
)
from token_ledger import FORCE_EXIT_WINDOW_SECONDS  # noqa: E402
from vault_bridge import account_for_pubkey  # noqa: E402

SECRET_1 = (1).to_bytes(32, "big")
SECRET_2 = (2).to_bytes(32, "big")
SECRET_3 = (3).to_bytes(32, "big")
USER_PK = bip340.compressed_pubkey(SECRET_1)
HP_PK = bip340.compressed_pubkey(SECRET_2)
ORACLE_PK = bip340.pubkey_from_secret(SECRET_3)
USER_ACCOUNT = account_for_pubkey(USER_PK.hex())
THIRD_ACCOUNT = account_for_secret(SECRET_3)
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


def signed_transfer(store, amount_cents=5_000, nonce=None,
                    to_account=THIRD_ACCOUNT):
    if nonce is None:
        nonce = store.intents.next_nonce(USER_ACCOUNT)
    intent = build_intent(USER_ACCOUNT, nonce, "transfer_satd", {
        "from_account": USER_ACCOUNT, "to_account": to_account,
        "amount_cents": amount_cents})
    return intent, sign_intent(SECRET_1, intent)


class StoreIntentsTestCase(unittest.TestCase):
    def setUp(self):
        # The bridge account naming and the signed-intent account
        # naming must agree, or no intent could ever spend.
        self.assertEqual(USER_ACCOUNT, account_for_secret(SECRET_1))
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
        return store.transact(
            lambda bridge: bridge.sync_activation(record))

    def read_bytes(self, path=None):
        with open(path or self.path, "rb") as handle:
            return handle.read()

    def write_bytes(self, data, path=None):
        with open(path or self.path, "wb") as handle:
            handle.write(data)

    def envelope(self):
        return json.loads(self.read_bytes().decode("ascii"))

    def assert_no_temp_litter(self):
        leftovers = [name for name in os.listdir(self.dir)
                     if ".tmp-" in name]
        self.assertEqual(leftovers, [])


class SubmitPersistsAtomicallyTest(StoreIntentsTestCase):
    def test_fresh_store_intents_empty_and_unpersisted(self):
        store = self.open_store()
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 0)
        self.assertIs(store.intents.ledger, store.bridge.ledger)
        self.assertFalse(os.path.exists(self.path))
        # A rejected intent on a fresh store persists nothing: the
        # user has no balance yet, so the ledger rejects it.
        intent, sig = signed_transfer(store)
        with self.assertRaises(IntentError):
            store.submit_intent(intent, sig)
        self.assertEqual(store.generation, 0)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_submit_persists_ledger_and_nonce_and_survives_reopen(self):
        store = self.open_store()
        self.activate(store)
        self.assertEqual(store.generation, 1)
        intent, sig = signed_transfer(store, 5_000)
        result = store.submit_intent(intent, sig)
        self.assertEqual(result["nonce"], 0)
        self.assertEqual(store.generation, 2)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        self.assertEqual(
            store.bridge.ledger.satd_balance(THIRD_ACCOUNT), 5_000)
        # One envelope, version 6 (issuance state machine),
        # both payload parts together.
        envelope = self.envelope()
        self.assertEqual(set(envelope), {"format", "version",
                                         "generation", "payload",
                                         "sha256"})
        self.assertEqual(envelope["version"], 6)
        self.assertEqual(envelope["generation"], 2)
        self.assertEqual(set(envelope["payload"]),
                         {"bridge", "signed_intents"})
        self.assertEqual(
            envelope["payload"]["signed_intents"]["nonces"],
            {USER_ACCOUNT: 1})
        state_before = store.bridge.to_dict()
        store.close()

        reopened = self.open_store()
        self.assertEqual(reopened.generation, 2)
        self.assertEqual(reopened.bridge.to_dict(), state_before)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 1)
        self.assertIs(reopened.intents.ledger,
                      reopened.bridge.ledger)
        engine = reopened.bridge.ledger
        self.assertEqual(engine.satd_balance(THIRD_ACCOUNT), 5_000)
        self.assertEqual(engine.satd_balance(USER_ACCOUNT),
                         999_000 - 5_000)
        self.assertTrue(engine.audit())
        self.assert_no_temp_litter()

    def test_replay_after_reopen_rejected_and_writes_nothing(self):
        store = self.open_store()
        self.activate(store)
        intent, sig = signed_transfer(store, 5_000)
        store.submit_intent(intent, sig)
        store.close()

        reopened = self.open_store()
        bytes_before = self.read_bytes()
        inode_before = os.stat(self.path).st_ino
        with self.assertRaises(IntentError):
            reopened.submit_intent(intent, sig)
        self.assertEqual(reopened.generation, 2)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 1)
        self.assertEqual(
            reopened.bridge.ledger.satd_balance(THIRD_ACCOUNT), 5_000)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assertEqual(os.stat(self.path).st_ino, inode_before)
        # The next genuine intent still works after the replay try.
        intent2, sig2 = signed_transfer(reopened, 7_000)
        reopened.submit_intent(intent2, sig2)
        self.assertEqual(reopened.generation, 3)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 2)
        self.assertEqual(
            reopened.bridge.ledger.satd_balance(THIRD_ACCOUNT), 12_000)

    def test_rejected_intents_consume_no_nonce_and_write_nothing(self):
        store = self.open_store()
        self.activate(store)
        good_intent, good_sig = signed_transfer(store, 5_000)
        tampered = build_intent(USER_ACCOUNT, 0, "transfer_satd", {
            "from_account": USER_ACCOUNT, "to_account": THIRD_ACCOUNT,
            "amount_cents": 999_000})
        future_intent, future_sig = signed_transfer(
            store, 5_000, nonce=1)
        broke_intent, broke_sig = signed_transfer(store, 999_001)
        cases = {
            "bad signature (tampered amount)": (tampered, good_sig),
            "future nonce": (future_intent, future_sig),
            "insufficient balance": (broke_intent, broke_sig),
            "malformed signature": (good_intent, "00" * 63),
        }
        bytes_before = self.read_bytes()
        inode_before = os.stat(self.path).st_ino
        state_before = store.bridge.to_dict()
        for name, (intent, sig) in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(IntentError):
                    store.submit_intent(intent, sig)
                self.assertEqual(store.generation, 1)
                self.assertEqual(
                    store.intents.next_nonce(USER_ACCOUNT), 0)
                self.assertEqual(store.bridge.to_dict(), state_before)
                self.assertEqual(self.read_bytes(), bytes_before)
                self.assertEqual(os.stat(self.path).st_ino,
                                 inode_before)
        # The untouched genuine intent still succeeds afterwards.
        store.submit_intent(good_intent, good_sig)
        self.assertEqual(store.generation, 2)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        self.assert_no_temp_litter()


class SubmissionPathsTest(StoreIntentsTestCase):
    def test_direct_submit_and_restore_nonces_refused(self):
        store = self.open_store()
        self.activate(store)
        intent, sig = signed_transfer(store, 5_000)
        # Direct submit would move money and consume the nonce
        # without persisting either; refused outside transact.
        with self.assertRaises(IntentError):
            store.intents.submit(intent, sig)
        # Resetting nonces on a store-backed engine is refused
        # everywhere, including inside transact.
        saved = store.intents.to_dict()
        with self.assertRaises(IntentError):
            store.intents.restore_nonces(saved)
        with self.assertRaises(IntentError):
            store.transact(
                lambda bridge: store.intents.restore_nonces(saved))
        self.assertEqual(store.generation, 1)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 0)
        self.assertEqual(
            store.bridge.ledger.satd_balance(THIRD_ACCOUNT), 0)
        # The supported path works.
        store.submit_intent(intent, sig)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)

    def test_submit_inside_transact_persists_with_outer(self):
        store = self.open_store()
        self.activate(store)
        intent, sig = signed_transfer(store, 5_000)

        def via_intents(bridge):
            return store.intents.submit(intent, sig)

        result = store.transact(via_intents)
        self.assertEqual(result["nonce"], 0)
        # One generation for the whole transaction, not two.
        self.assertEqual(store.generation, 2)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        store.close()

        reopened = self.open_store()
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 1)
        with self.assertRaises(IntentError):
            reopened.submit_intent(intent, sig)
        # Nested submit_intent inside transact joins the outer
        # transaction instead of failing as a nested transact.
        intent2, sig2 = signed_transfer(reopened, 6_000)
        reopened.transact(
            lambda bridge: reopened.submit_intent(intent2, sig2))
        self.assertEqual(reopened.generation, 3)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 2)

    def test_transact_exception_rolls_back_nonce_and_ledger(self):
        store = self.open_store()
        self.activate(store)
        bytes_before = self.read_bytes()
        state_before = store.bridge.to_dict()
        intent, sig = signed_transfer(store, 5_000)

        def boom(bridge):
            store.intents.submit(intent, sig)
            raise RuntimeError("caller abort")

        with self.assertRaises(RuntimeError):
            store.transact(boom)
        self.assertEqual(store.generation, 1)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 0)
        self.assertEqual(store.bridge.to_dict(), state_before)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assertIs(store.intents.ledger, store.bridge.ledger)
        # The intent was not consumed: it succeeds on retry.
        store.submit_intent(intent, sig)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        self.assert_no_temp_litter()

    def test_persist_failure_rolls_back_nonce_and_ledger(self):
        store = self.open_store()
        self.activate(store)
        bytes_before = self.read_bytes()
        state_before = store.bridge.to_dict()
        intent, sig = signed_transfer(store, 5_000)
        with mock.patch("os.replace",
                        side_effect=OSError("simulated rename failure")):
            with self.assertRaises(StoreError):
                store.submit_intent(intent, sig)
        self.assertEqual(store.generation, 1)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 0)
        self.assertEqual(store.bridge.to_dict(), state_before)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assertIs(store.intents.ledger, store.bridge.ledger)
        self.assert_no_temp_litter()
        # Retry of the same signed intent persists as generation 2.
        store.submit_intent(intent, sig)
        self.assertEqual(store.generation, 2)
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        store.close()
        reopened = self.open_store()
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 1)
        with self.assertRaises(IntentError):
            reopened.submit_intent(intent, sig)

    def test_noop_transact_writes_nothing_and_intents_stay_bound(self):
        store = self.open_store()
        self.activate(store)
        intent, sig = signed_transfer(store, 5_000)
        store.submit_intent(intent, sig)
        retained_intents = store.intents
        retained_bridge = store.bridge
        bytes_before = self.read_bytes()
        inode_before = os.stat(self.path).st_ino
        value = store.transact(
            lambda bridge: bridge.ledger.satd_supply())
        self.assertEqual(value, MINT)
        self.assertEqual(store.generation, 2)
        self.assertEqual(self.read_bytes(), bytes_before)
        self.assertEqual(os.stat(self.path).st_ino, inode_before)
        # The retained intents reference is the store's one object,
        # rebound to the swapped bridge ledger -- never detached.
        self.assertIs(retained_intents, store.intents)
        self.assertIs(retained_intents.ledger, store.bridge.ledger)
        self.assertEqual(retained_intents.next_nonce(USER_ACCOUNT), 1)
        # The retained bridge, by contrast, detached at the swap.
        self.assertIsNot(retained_bridge, store.bridge)

    def test_nonce_only_change_persists(self):
        # White-box: no public operation changes only nonces (a
        # successful submit always moves the ledger too), so poke
        # the private map inside transact to pin that the snapshot
        # comparison and the persisted payload cover nonce state
        # even when the bridge is untouched.
        store = self.open_store()
        self.activate(store)
        store.transact(
            lambda bridge: store.intents._nonces.__setitem__(
                USER_ACCOUNT, 5))
        self.assertEqual(store.generation, 2)
        self.assertEqual(
            self.envelope()["payload"]["signed_intents"]["nonces"],
            {USER_ACCOUNT: 5})
        store.close()
        reopened = self.open_store()
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 5)
        intent, sig = signed_transfer(reopened, 5_000, nonce=5)
        reopened.submit_intent(intent, sig)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 6)


class FailClosedNonceLoadTest(StoreIntentsTestCase):
    def _persisted_with_two_intents(self):
        """Generation 3 on disk: activation + two transfers."""
        store = self.open_store()
        self.activate(store)
        first, first_sig = signed_transfer(store, 5_000)
        store.submit_intent(first, first_sig)
        envelope_gen2 = self.envelope()
        second, second_sig = signed_transfer(store, 6_000)
        store.submit_intent(second, second_sig)
        store.close()
        return envelope_gen2, (first, first_sig), (second, second_sig)

    def test_v1_envelope_refused_not_migrated(self):
        store = self.open_store()
        self.activate(store)
        bridge_payload = store.bridge.to_dict()
        store.close()
        # A genuine v1 file: payload is the bridge alone, checksum
        # correct for that payload. It never persisted nonces, so
        # loading it would reset replay protection; refused.
        v1 = {"format": "satd-engine-store", "version": 1,
              "generation": 1, "payload": bridge_payload,
              "sha256": canonical_checksum(1, bridge_payload)}
        data = (json.dumps(v1, sort_keys=True) + "\n").encode()
        self.write_bytes(data)
        with self.assertRaises(StoreError) as ctx:
            EngineStore.open(self.path)
        self.assertIn("version 1", str(ctx.exception))
        self.assertIn("nonce", str(ctx.exception))
        self.assertIn("replay", str(ctx.exception))
        self.assertEqual(self.read_bytes(), data)

    def test_tampered_nonce_payloads_fail_closed(self):
        envelope_gen2, _, _ = self._persisted_with_two_intents()
        envelope = self.envelope()
        good_bytes = self.read_bytes()
        self.assertEqual(
            envelope["payload"]["signed_intents"]["nonces"],
            {USER_ACCOUNT: 2})

        def mutated(mutator, recompute=False):
            env = json.loads(json.dumps(envelope))
            mutator(env)
            if recompute:
                env["sha256"] = canonical_checksum(
                    env["generation"], env["payload"])
            return (json.dumps(env, sort_keys=True) + "\n").encode()

        def nonces(env):
            return env["payload"]["signed_intents"]["nonces"]

        cases = {
            "lowered nonce, stale checksum": mutated(
                lambda env: nonces(env).__setitem__(USER_ACCOUNT, 1)),
            # Pairing the generation-2 nonce state (bound to the
            # generation-2 ledger) with the generation-3 bridge,
            # checksum recomputed: the fingerprint mismatch is
            # caught even though the checksum verifies.
            "older nonce state, recomputed checksum": mutated(
                lambda env: env["payload"].__setitem__(
                    "signed_intents",
                    envelope_gen2["payload"]["signed_intents"]),
                recompute=True),
            "tampered fingerprint, recomputed checksum": mutated(
                lambda env: env["payload"]["signed_intents"]
                .__setitem__("ledger_fingerprint", "0" * 64),
                recompute=True),
            "zero nonce entry, recomputed checksum": mutated(
                lambda env: nonces(env).__setitem__(USER_ACCOUNT, 0),
                recompute=True),
            "bool nonce, recomputed checksum": mutated(
                lambda env: nonces(env).__setitem__(USER_ACCOUNT, True),
                recompute=True),
            "float nonce, recomputed checksum": mutated(
                lambda env: nonces(env).__setitem__(USER_ACCOUNT, 2.0),
                recompute=True),
            "negative nonce, recomputed checksum": mutated(
                lambda env: nonces(env).__setitem__(USER_ACCOUNT, -1),
                recompute=True),
            "bare-name nonce account, recomputed checksum": mutated(
                lambda env: env["payload"]["signed_intents"]
                .__setitem__("nonces", {"alice": 2}),
                recompute=True),
            "extra payload key, recomputed checksum": mutated(
                lambda env: env["payload"].__setitem__("extra", {}),
                recompute=True),
            "missing signed_intents, recomputed checksum": mutated(
                lambda env: env["payload"].__delitem__(
                    "signed_intents"),
                recompute=True),
            "missing bridge, recomputed checksum": mutated(
                lambda env: env["payload"].__delitem__("bridge"),
                recompute=True),
            "extra signed_intents key, recomputed checksum": mutated(
                lambda env: env["payload"]["signed_intents"]
                .__setitem__("extra", 1),
                recompute=True),
            "wrong signed_intents format, recomputed checksum":
                mutated(
                    lambda env: env["payload"]["signed_intents"]
                    .__setitem__("format", "other"),
                    recompute=True),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.write_bytes(data)
                with self.assertRaises(StoreError):
                    EngineStore.open(self.path)
                self.assertEqual(self.read_bytes(), data)
                self.write_bytes(good_bytes)
                store = self.open_store()
                self.assertEqual(store.generation, 3)
                self.assertEqual(
                    store.intents.next_nonce(USER_ACCOUNT), 2)
                store.close()
        self.assert_no_temp_litter()

    def test_known_limit_recomputed_forgery_lowers_nonce(self):
        # Honest limit, pinned: the checksum is not authentication.
        # A forger with write access who lowers a nonce AND
        # recomputes the checksum (the fingerprint still matches,
        # because the ledger is untouched) produces a file this
        # store cannot distinguish from a genuine one, and the
        # spent intent replays. Signed state or an external anchor
        # is what would close this; neither exists in the emulation.
        _, _, (second, second_sig) = self._persisted_with_two_intents()
        env = self.envelope()
        env["payload"]["signed_intents"]["nonces"][USER_ACCOUNT] = 1
        env["sha256"] = canonical_checksum(
            env["generation"], env["payload"])
        self.write_bytes(
            (json.dumps(env, sort_keys=True) + "\n").encode())
        store = self.open_store()
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 1)
        store.submit_intent(second, second_sig)  # replay succeeds
        self.assertEqual(store.intents.next_nonce(USER_ACCOUNT), 2)


class SignedForceExitThroughStoreTest(StoreIntentsTestCase):
    def test_force_exit_across_restart(self):
        store = self.open_store()
        # Two vaults: activation issues M - mint_fee per vault, and
        # executing a forced exit burns the full remaining gross M,
        # so the user needs SATD from a second vault to cover the
        # mint-fee gap (the bridge never fabricates it).
        self.activate(store)
        second = active_vault(self.led, created_at=CREATED + 7200)
        self.activate(store, second)
        vault_id = self.record["vault_id"]
        requested_at = CREATED + 86_400
        request = build_intent(
            USER_ACCOUNT, store.intents.next_nonce(USER_ACCOUNT),
            "request_force_exit",
            {"vault_id": vault_id, "requester": USER_ACCOUNT,
             "requested_at": requested_at})
        result = store.submit_intent(
            request, sign_intent(SECRET_1, request))
        self.assertEqual(result["deadline"],
                         requested_at + FORCE_EXIT_WINDOW_SECONDS)
        generation_after_request = store.generation
        store.close()

        # Restart inside the window: request and nonce both survive.
        reopened = self.open_store()
        self.assertEqual(reopened.generation, generation_after_request)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 1)
        execute = build_intent(
            USER_ACCOUNT, reopened.intents.next_nonce(USER_ACCOUNT),
            "execute_force_exit",
            {"vault_id": vault_id, "requester": USER_ACCOUNT,
             "executed_at": requested_at + FORCE_EXIT_WINDOW_SECONDS})
        execute_sig = sign_intent(SECRET_1, execute)
        result = reopened.submit_intent(execute, execute_sig)
        self.assertEqual(result["nonce"], 1)
        self.assertEqual(reopened.intents.next_nonce(USER_ACCOUNT), 2)
        engine = reopened.bridge.ledger
        self.assertEqual(engine.vault_record(vault_id)["state"],
                         "CLOSED")
        self.assertTrue(engine.audit())
        reopened.close()

        # After another restart the executed intent cannot replay.
        again = self.open_store()
        self.assertEqual(again.intents.next_nonce(USER_ACCOUNT), 2)
        with self.assertRaises(IntentError):
            again.submit_intent(execute, execute_sig)
        self.assertTrue(again.bridge.ledger.audit())
        self.assert_no_temp_litter()


if __name__ == "__main__":
    unittest.main()

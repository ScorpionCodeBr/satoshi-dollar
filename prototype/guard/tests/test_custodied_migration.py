"""Migration inside custodied decision memory, adversarially.

The residue ``vault_migration.py`` named: the drain was an
in-memory ledger, and wiring it into custodied decision memory --
where a retiring key's service boundary has already passed -- was
not done.  Tested here: the successor guard burns each quorum-signed
act as an immutable, witnessed decision and signs none of it
itself; a restart re-proves the whole drain and refuses replays
with the same memory; a stale process meets its slot taken; the
retired key records nothing and signs no retirement; below quorum,
a tampered inventory, the wrong epoch and a giant list are refused
by name and the refusals burned, burning no slot.

Not claimed, and not tested as if it were: the successor bundle's
buffered verification, roll amounts re-derived from an attested
price, transaction bytes or sighashes.  Who chooses a successor and
recovery below quorum stay the author's open decisions -- below
quorum below is a refusal, with no flag to pass instead.  Labelled
test keys, emulation only; no wall-clock assertions, SPEED.md
carries the measurements.
"""

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402  (puts satd-oracle on the path)
import bip340  # noqa: E402
import custodied_migration as cm  # noqa: E402
import emulation  # noqa: E402
import guard_set_rotation as gsr  # noqa: E402
import head_custody as hc  # noqa: E402
import vault_migration as vm  # noqa: E402

WORLD = emulation.TestWorld()
GENESIS = [k.hex() for k in WORLD.guard_xonly]
NEW1 = (4242).to_bytes(32, "big")     # labelled test keys only
WITNESS = (777).to_bytes(32, "big")
CREATED = emulation.CREATED
MATURITY = CREATED + gp.MATURITY_SECONDS
SATS = 2_000_000


def _secret(n):
    return n.to_bytes(32, "big")


def _txid(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _guards(digest, seats=(1, 2, 3, 4, 5), secrets=None):
    pool = {**WORLD.guard_secrets, **(secrets or {})}
    return [{"guard_id": i,
             "signature": bip340.schnorr_sign(pool[i], digest).hex()}
            for i in sorted(seats)]


class _World(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.custody = self.root / "off-disk" / "custody.json"
        self.guards2 = (bip340.pubkey_from_secret(NEW1),) \
            + WORLD.guard_xonly[1:]

    def tearDown(self):
        self._tmp.cleanup()

    def refused(self, fragment, call, *args, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            call(*args, **kwargs)
        self.assertIn(fragment, str(caught.exception))

    def custodian(self, key=None):
        return hc.HeadCustodian(
            self.custody, 1, key or WORLD.guard_xonly[0], WITNESS,
            guard_set=WORLD.guard_xonly)

    def node(self, custodian=None, secret=None, guards=None, path=None):
        return gp.GuardNode(
            1, secret or WORLD.guard_secrets[1], path or self.path,
            guard_xonly=guards or WORLD.guard_xonly,
            tier_pubkeys=WORLD.tier_pubkeys,
            chain_observer_xonly=WORLD.chain_observer,
            burn_observer_xonly=WORLD.burn_observer,
            head_custodian=custodian)

    def successor(self, custodian):
        return self.node(custodian, secret=NEW1, guards=self.guards2)

    def rotated(self):
        """Guard 1 enrolled, rotated at generation 0, succeeded."""
        custodian = self.custodian()
        old = self.node(custodian)
        old.enroll_head_custody(now=CREATED - 100)
        new = list(GENESIS)
        new[0] = bip340.pubkey_from_secret(NEW1).hex()
        custodian.rotate_guard_set(gsr.build_rotation(
            GENESIS, new, {1: 0}, epoch=1, at=CREATED - 90,
            authorizer_secrets={i: WORLD.guard_secrets[i]
                                for i in (2, 3, 4, 5, 6)},
            successor_secrets={1: NEW1}), now=CREATED - 90)
        return custodian, old, self.successor(custodian)

    def coin(self, ledger, kind="vault", *, label="a", sats=SATS,
             user=41, hp=42):
        user_pk = bip340.compressed_pubkey(_secret(user)).hex()
        hp_pk = bip340.compressed_pubkey(_secret(hp)).hex()
        fallback = None if kind == "vault" else (
            MATURITY + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        return {"kind": kind, "epoch": 0, "vault_id": _txid(f"v-{label}"),
                "txid": _txid(f"tx-{label}"), "vout": 0, "sats": sats,
                "user_pubkey": user_pk, "hp_pubkey": hp_pk,
                "maturity": MATURITY, "fallback_locktime": fallback,
                "script": vm.coin_script(ledger.sets[0], kind, user_pk,
                                         hp_pk, fallback)}

    def inventory(self, ledger, coins, *, epoch=0, seats=(1, 2, 3, 4, 5),
                  at=CREATED):
        body = {"format": "satd-guard-vault-migration-inventory",
                "version": 1, "epoch": epoch,
                "chain_head": ledger.chain_head, "at": at, "coins": coins}
        return {**body, "signatures": _guards(
            vm.inventory_digest(body), seats)}


class Drain(_World):
    def test_drain_burned_witnessed_reproved_and_never_replayed(self):
        custodian, _, node = self.rotated()
        memory = cm.CustodiedMigration(node)
        ledger = memory.ledger
        vault = self.coin(ledger)
        escrow = self.coin(ledger, "holder_escrow", label="e",
                           sats=800_000, user=43, hp=44)
        inventory = self.inventory(ledger, [vault, escrow])
        generation = custodian.latest_statement()["generation"]
        receipt = memory.record_inventory(inventory, now=CREATED)
        self.assertEqual(receipt["sequence"], 0)
        # Released only witnessed: exactly one generation on, the
        # head the successor's service key signed -- the only thing
        # it signed, the act itself being five old guards'.
        self.assertEqual(custodian.latest_statement()["generation"],
                         generation + 1)
        self.assertEqual(custodian.latest_statement()["guard_xonly"],
                         bip340.pubkey_from_secret(NEW1).hex())

        body = memory.prepare({
            "kind": "roll_vault", "at": MATURITY,
            "coin": f"{vault['txid']}:0",
            "successor": {"vault_id": _txid("v-roll"),
                          "txid": _txid("roll"), "vout": 0,
                          "sats": SATS - 5_000 - 400_000 - 100_000},
            "hp_leg_escrow": {"txid": _txid("roll"), "vout": 1,
                              "sats": 400_000},
            "topup_sats": 0, "change_sats": 100_000, "fee_sats": 5_000})
        signatures = {
            "guards": _guards(vm.event_digest(body)),
            "user": bip340.schnorr_sign(
                _secret(41), vm.event_digest(body)).hex(),
            "hp": bip340.schnorr_sign(
                _secret(42), vm.event_digest(body)).hex()}
        # A quorum can sign early; memory does not burn it early.
        self.refused("clock past this guard's own", memory.record_event,
                     body, signatures, now=MATURITY - 1)
        memory.record_event(body, signatures, now=MATURITY)
        # The identical act again: spent by name, never re-applied.
        self.refused("already stands spent", memory.record_event,
                     body, signatures, now=MATURITY)

        sweep = memory.prepare({
            "kind": "migrate_escrow", "at": MATURITY + 86_400,
            "coin": f"{escrow['txid']}:0",
            "successor": {"txid": _txid("sweep"), "vout": 0},
            "topup_sats": 3_000, "fee_sats": 3_000})
        memory.record_event(
            sweep, {"guards": _guards(vm.event_digest(sweep))},
            now=MATURITY + 86_400)
        retire = memory.prepare({"kind": "retire_epoch",
                                 "at": MATURITY + 2 * 86_400, "epoch": 0})
        # The retired seat's old key signs no retirement.
        self.refused("does not verify under the epoch 1 set",
                     memory.record_event, retire,
                     {"guards": _guards(vm.event_digest(retire))},
                     now=MATURITY + 2 * 86_400)
        memory.record_event(
            retire, {"guards": _guards(vm.event_digest(retire),
                                       secrets={1: NEW1})},
            now=MATURITY + 2 * 86_400)
        account = memory.account()
        self.assertTrue(account["conserved"])
        self.assertEqual(account["retired_epochs"], [0])
        self.assertNotIn(0, account["epochs"])

        # Independent oracle over the burned slots: content digest
        # and receipt chain recomputed by hand, no module helpers.
        decisions = node.snapshot()["decisions"]
        slots = [decisions[f"satd-migration-slot:v1:"
                           f"{ledger.chain_head}:{i}"] for i in range(4)]
        self.assertEqual([s["kind"] for s in slots],
                         ["inventory", "roll_vault", "migrate_escrow",
                          "retire_epoch"])
        for i, slot in enumerate(slots):
            self.assertEqual(slot["content_digest"], hashlib.sha256(
                b"SATD-GUARD-MIGRATION-MEMORY-ACT-v1\x00" + json.dumps(
                    {"chain_head": ledger.chain_head, "kind": slot["kind"],
                     "payload": slot["payload"]}, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest())
            self.assertEqual(slot["prev"], ledger.chain_head if i == 0
                             else slots[i - 1]["receipt_digest"])

        # Restart whole, fresh objects: the drain re-proved, the
        # account identical, an old inventory a named replay, and
        # the refusals still in the ledger they were burned into.
        reopened_custody = self.custodian(
            key=bip340.pubkey_from_secret(NEW1))
        again = cm.CustodiedMigration(self.successor(reopened_custody))
        self.assertEqual(again.account(), account)
        self.refused("already stands inventoried", again.record_inventory,
                     inventory, now=MATURITY + 3 * 86_400)
        refusals = again.node.snapshot()["refusals"]
        self.assertTrue(any(r["reason"] == "migration_refused"
                            and r["act"] == "migration_roll_vault"
                            for r in refusals))


class Boundary(_World):
    def test_no_custody_no_rotation_and_the_retired_key(self):
        self.refused("uncustodied migration memory",
                     cm.CustodiedMigration,
                     self.node(path=self.root / "plain.json"))
        custodian = self.custodian()
        old = self.node(custodian)
        self.refused("never enrolled", cm.CustodiedMigration, old)
        old.enroll_head_custody(now=CREATED - 100)
        self.refused("no rotation", cm.CustodiedMigration, old)
        # Rotate under the old process: its key records nothing new,
        # and the store does not advance for it.
        new = list(GENESIS)
        new[0] = bip340.pubkey_from_secret(NEW1).hex()
        custodian.rotate_guard_set(gsr.build_rotation(
            GENESIS, new, {1: 0}, epoch=1, at=CREATED - 90,
            authorizer_secrets={i: WORLD.guard_secrets[i]
                                for i in (2, 3, 4, 5, 6)},
            successor_secrets={1: NEW1}), now=CREATED - 90)
        generation = custodian.latest_statement()["generation"]
        self.refused("retired key records nothing new",
                     cm.CustodiedMigration, old)
        self.assertEqual(custodian.latest_statement()["generation"],
                         generation)


class Hostile(_World):
    def test_below_quorum_tampered_wrong_epoch_giant_and_birth(self):
        _, _, node = self.rotated()
        memory = cm.CustodiedMigration(node)
        ledger = memory.ledger
        coin = self.coin(ledger)
        honest = self.inventory(ledger, [coin])
        # Four old guards, however honest: the author's decision,
        # refused by name, no flag in the call to pass instead.
        self.refused("below the threshold", memory.record_inventory,
                     self.inventory(ledger, [coin], seats=(1, 2, 3, 4)),
                     now=CREATED)
        # One satoshi edited after five signatures: nobody signed it.
        tampered = copy.deepcopy(honest)
        tampered["coins"][0]["sats"] += 1
        self.refused("does not verify", memory.record_inventory,
                     tampered, now=CREATED)
        # The current epoch inventoried as if it were old; a forked
        # chain head; a list past the ceiling, by its count.
        self.refused("not an old epoch", memory.record_inventory,
                     self.inventory(ledger, [], epoch=1), now=CREATED)
        forked = {**honest, "chain_head": "00" * 32}
        self.refused("another rotation chain", memory.record_inventory,
                     forked, now=CREATED)
        giant = {**honest, "coins": [{}] * (vm.MAX_COINS_PER_INVENTORY + 1)}
        self.refused("before any script is derived",
                     memory.record_inventory, giant, now=CREATED)
        self.refused("unsigned assertions are not burned",
                     memory.record_birth, coin, now=CREATED)
        # No slot burned by any of it: the honest act takes zero,
        # and the refusals stand counted in the witnessed ledger.
        self.assertEqual(memory.account()["receipts"], 0)
        self.assertEqual(memory.record_inventory(
            honest, now=CREATED)["sequence"], 0)
        summary = node.snapshot()["refusal_summary"]
        self.assertGreaterEqual(summary["total"], 5)

    def test_stale_process_meets_its_slot_taken_and_halts(self):
        custodian, _, node = self.rotated()
        first = cm.CustodiedMigration(node)
        stale = cm.CustodiedMigration(self.successor(custodian))
        first.record_inventory(
            self.inventory(first.ledger, [self.coin(first.ledger)]),
            now=CREATED)
        # Yesterday's ledger validates a different inventory whole;
        # under the lock its slot stands taken and the burned act wins.
        other = self.inventory(
            stale.ledger,
            [self.coin(stale.ledger, label="b", user=43, hp=44)])
        self.refused("already stands taken", stale.record_inventory,
                     other, now=CREATED)
        self.refused("halted", stale.record_inventory, other, now=CREATED)
        # Reopened, it sees the burned drain, not its own.
        again = cm.CustodiedMigration(self.successor(custodian))
        self.assertEqual(again.account(), first.account())

    def test_gap_and_edited_store_refused_whole(self):
        custodian, _, node = self.rotated()
        memory = cm.CustodiedMigration(node)
        # A buggy or hostile writer plants slot 1 with no slot 0,
        # through the store itself so every pin agrees.
        def plant(store):
            store["decisions"][
                f"satd-migration-slot:v1:{memory.ledger.chain_head}:1"
            ] = {"act": "migration_memory"}
            return None, True
        node._witnessed_transact(plant, CREATED)
        self.refused("gap in its sequence", cm.CustodiedMigration,
                     self.successor(custodian))

    def test_restart_mid_drain_and_a_disk_edit(self):
        custodian, _, node = self.rotated()
        memory = cm.CustodiedMigration(node)
        coin = self.coin(memory.ledger, "holder_escrow", label="e",
                         sats=800_000)
        memory.record_inventory(self.inventory(memory.ledger, [coin]),
                                now=CREATED)
        # Mid-drain restart: the sweep continues from burned state.
        again = cm.CustodiedMigration(self.successor(custodian))
        sweep = again.prepare({
            "kind": "migrate_escrow", "at": MATURITY,
            "coin": f"{coin['txid']}:0",
            "successor": {"txid": _txid("sweep"), "vout": 0},
            "topup_sats": 3_000, "fee_sats": 3_000})
        again.record_event(sweep,
                           {"guards": _guards(vm.event_digest(sweep))},
                           now=MATURITY)
        self.assertEqual(again.account()["receipts"], 2)
        # One byte of a burned decision edited on disk: the pins
        # refuse it before any ledger is rebuilt from it.
        store = self.path.with_name(self.path.name + ".store")
        target = next(p for p in (store / "decisions").iterdir()
                      if b"migration-slot" in p.read_bytes())
        raw = bytearray(target.read_bytes())
        raw[len(raw) // 2] ^= 1
        target.write_bytes(bytes(raw))
        with self.assertRaises(gp.GuardError):
            cm.CustodiedMigration(self.successor(custodian))


if __name__ == "__main__":
    unittest.main()

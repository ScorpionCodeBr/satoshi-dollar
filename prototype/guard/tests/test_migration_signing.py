"""A guard signing a migration sighash under decision memory.

The acts are the buffered fixtures ``test_migration_sighash`` built
(successor bundle verified whole, exact bytes re-derived), the
stores are real guard stores on disk, and the oracles are not this
module: signatures are judged by ``assemble_migration_witness`` /
``verify_migration_witness`` (BIP-341-vector-pinned sighashes, the
tracker parser) and by BIP-340 verification under the epoch keys.

Attacked: a second conflicting migration of one coin (another
top-up, one satoshi more), the same after restart and from a stale
second process, one top-up funding two migrations, a guarded coin
declared as a key-path top-up, a successor key in an old seat, a
caller-supplied sighash, mutated bytes, a bent chain head, and a
decision file corrupted or grown past its ceiling -- each refused,
nothing signed.  The identical transaction re-releases the one
burned signature, never a second.

Not claimed: a witnessed path for a replaced guard (the nodes here
are uncustodied retained keys, the residue the module names),
transport, key custody, script execution or relay.  Labelled test
keys, emulation only; no wall-clock assertions, SPEED.md carries
the measurements.
"""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import guard_policy as gp  # noqa: E402
import bip340  # noqa: E402
import buffered_migration as bm  # noqa: E402
import migration_sighash as ms  # noqa: E402
import migration_signing as msign  # noqa: E402
import test_buffered_migration as tb  # noqa: E402
import test_migration_sighash as tsighash  # noqa: E402

NOW = tb.MATURITY + tb.DAY


class _Signing(tsighash._Acts):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def node(self, seat, *, secret=None, guards=None, name=None):
        """A retained old guard: its own store, no custodian (named)."""
        return gp.GuardNode(
            seat, secret or tb.WORLD.guard_secrets[seat],
            self.root / (name or f"guard-{seat}.json"),
            guard_xonly=guards or tb.WORLD.guard_xonly,
            tier_pubkeys=tb.WORLD.tier_pubkeys,
            chain_observer_xonly=tb.WORLD.chain_observer,
            burn_observer_xonly=tb.WORLD.burn_observer)

    def sweep_with(self, label, sats=3_000, vout=0, script=None):
        return bm.escrow_sweep_body(
            self.ledger, f"{self.escrow['txid']}:0",
            {"txid": tb._txid(label), "vout": vout, "sats": sats,
             "script": script or tb.FUND_SCRIPT.hex()}, at=NOW)

    def sign(self, node, body):
        return msign.sign_migration_coin(node, self.ledger, body,
                                         now=NOW)


class Honest(_Signing):
    def test_five_guard_acts_make_the_witness_the_oracle_accepts(self):
        seats = [self.sign(self.node(i), self.roll) for i in (1, 2, 3, 4, 5)]
        for entry in seats:
            self.assertFalse(entry["reissued"])
            self.assertEqual(entry["coin_sighash"],
                             self.plan["coin_sighash"])
            self.assertTrue(bip340.schnorr_verify(
                tb.WORLD.guard_xonly[entry["guard_id"] - 1],
                bytes.fromhex(self.plan["coin_sighash"]),
                bytes.fromhex(entry["signature"])))
        honest = self.roll_signatures()
        honest["guards"] = [{"guard_id": e["guard_id"],
                             "signature": e["signature"]} for e in seats]
        witnessed, summary = ms.assemble_migration_witness(
            self.ledger, self.roll, honest)
        self.assertEqual(summary["guard_signatures"], 5)
        self.assertEqual(ms.verify_migration_witness(
            self.ledger, self.roll, witnessed)["guard_signatures"], 5)
        # Restart: the identical transaction re-releases the one
        # burned signature, byte for byte, never a second signing.
        again = self.sign(self.node(1), self.roll)
        self.assertTrue(again["reissued"])
        self.assertEqual(again["signature"], seats[0]["signature"])

    def test_escrow_sweep_act_and_burned_memory_shape(self):
        node = self.node(2)
        entry = self.sign(node, self.sweep)
        self.assertTrue(bip340.schnorr_verify(
            tb.WORLD.guard_xonly[1],
            bytes.fromhex(self.sweep_plan["coin_sighash"]),
            bytes.fromhex(entry["signature"])))
        decisions = node.snapshot()["decisions"]
        keys = sorted(k for k in decisions
                      if k.startswith("satd-migration-input:v1:"))
        self.assertEqual(len(keys), 2)       # the coin and its top-up
        burned = decisions[keys[0]]
        self.assertEqual(burned["tx_hex"], self.sweep["tx_hex"])
        self.assertEqual([p["sats"] for p in burned["prevouts"]],
                         [800_000, 3_000])
        self.assertEqual(burned["signature"], entry["signature"])


class Hostile(_Signing):
    def test_equivocation_refused_restart_stale_process_one_satoshi(self):
        node = self.node(1)
        self.sign(node, self.sweep)
        # Another top-up, and one satoshi more fee: both are
        # ledger-valid migrations of the same coin, both conflict.
        other = self.sweep_with("other-topup")
        self.assertNotEqual(other["tx_hex"], self.sweep["tx_hex"])
        # One satoshi more top-up is the sharper attack: the
        # transaction bytes are byte-identical (a prevout amount
        # lives only in the sighash), so memory keyed or judged by
        # txid alone would sign the second sighash.  The identity
        # here carries every prevout and the sighash itself.
        shaved = self.sweep_with("fee-topup", sats=3_001)
        self.assertEqual(shaved["tx_hex"], self.sweep["tx_hex"])
        self.assertNotEqual(
            ms.migration_signing_plan(self.ledger, shaved)["coin_sighash"],
            self.sweep_plan["coin_sighash"])
        for body in (other, shaved):
            self.refused("already stands burned under another "
                         "migration", self.sign, node, body)
        # Restart amnesia is not a thing the store has; a stale
        # second process over the same store meets the same wall.
        self.refused("already stands burned", self.sign, self.node(1),
                     self.sweep_with("other-topup"))
        stale = self.node(1)
        self.refused("already stands burned", self.sign, stale,
                     self.sweep_with("fee-topup", sats=3_001))
        # The refusals were burned, and the honest signature is
        # still the only one memory holds.
        again = self.sign(self.node(1), self.sweep)
        self.assertTrue(again["reissued"])
        refusals = self.node(1).snapshot()["refusals"]
        self.assertTrue(any(r["reason"] == "equivocation_refused"
                            for r in refusals))

    def test_one_topup_funds_no_second_migration(self):
        node = self.node(3)
        self.sign(node, self.roll)           # burns mig-topup:1 too
        body = bm.escrow_sweep_body(
            self.ledger, f"{self.escrow['txid']}:0",
            {"txid": tb._txid("mig-topup"), "vout": 1, "sats": 3_000,
             "script": tb.FUND_SCRIPT.hex()}, at=NOW)
        self.refused("already stands burned under another migration",
                     self.sign, node, body)

    def test_guarded_coin_as_topup_and_wrong_keys_and_callers(self):
        # The ledger allows it; the act refuses to burn a coin
        # behind a NUMS script nobody can key-path sign.
        vault = self.ledger.coins[self.roll["coin"]]
        body = bm.escrow_sweep_body(
            self.ledger, f"{self.escrow['txid']}:0",
            {"txid": vault["txid"], "vout": vault["vout"],
             "sats": 3_000, "script": vault["script"]}, at=NOW)
        self.refused("inventoried guarded coin", self.sign,
                     self.node(1), body)
        # The refusal burned no slot: the honest sweep still signs.
        self.sign(self.node(1), self.sweep)
        # A successor key in the old seat signs no old leaf.
        successor = self.node(1, secret=tb.NEW1, guards=tb.GUARDS2,
                              name="successor.json")
        self.refused("is not seat 1 of the epoch 0 set", self.sign,
                     successor, self.sweep)
        # No caller sighash, no mutated bytes, no bent chain, no
        # policy-only event, no clock from the future.
        node = self.node(4)
        self.refused("", self.sign, node,
                     {**self.sweep, "coin_sighash": "00" * 32})
        bent = copy.deepcopy(self.sweep)
        raw = bytearray(bytes.fromhex(bent["tx_hex"]))
        raw[-10] ^= 1
        bent["tx_hex"] = raw.hex()
        self.refused("", self.sign, node, bent)
        self.refused("", self.sign, node,
                     {**self.sweep, "chain_head": "00" * 32})
        self.refused("exact-bytes acts", self.sign, node,
                     {"kind": "retire_epoch"})
        self.refused("past this guard's own",
                     msign.sign_migration_coin, node, self.ledger,
                     self.sweep, now=NOW - 1)
        self.assertFalse(self.sign(node, self.sweep)["reissued"])

    def test_corrupt_or_oversized_memory_refuses_never_signs(self):
        for seat, mangle in ((5, "corrupt"), (6, "oversized")):
            node = self.node(seat)
            self.sign(node, self.sweep)
            store = self.root / f"guard-{seat}.json.store"
            files = sorted((store / "decisions").iterdir())
            self.assertTrue(files)
            if mangle == "corrupt":
                raw = bytearray(files[0].read_bytes())
                raw[len(raw) // 2] ^= 1
                files[0].write_bytes(bytes(raw))
            else:
                files[0].write_bytes(b" " * (gp.MAX_STATE_BYTES + 1))
            with self.assertRaises(gp.GuardError):
                self.sign(self.node(seat), self.sweep_with("other-topup"))


if __name__ == "__main__":
    unittest.main()

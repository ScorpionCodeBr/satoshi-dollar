"""Vault migration at a guard-set rotation: mechanism, adversarially.

The residue ``guard_set_rotation.py`` named: vault scripts pin the
old 5-of-7, rotating service keys moves no coins, and the old keys'
on-chain tail was designed nowhere.  What the scripts allow decides
the shape tested here -- a vault leaf is five guards *and* both
parties, so vaults drain at the natural roll or in settlement,
never by guard fiat; an escrow leaf is five guards, so escrows are
swept, on the party's original fallback clock.

Who chooses a successor, and recovery below quorum, are the
author's open decisions: below quorum is refused by name below,
with no flag to pass instead.  Labelled test keys, emulation only;
no wall-clock assertions, SPEED.md carries the measurements.  The
enumeration drives the verified-apply core directly, labelled as
such: every signature path is exercised with real BIP 340 in the
other tests, and re-signing hundreds of enumerated acts in pure
Python would measure the signer, not the state machine.
"""

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402  (puts satd-oracle on the path)
import bip340  # noqa: E402
import emulation  # noqa: E402
import guard_set_rotation as gsr  # noqa: E402
import taproot_scripts  # noqa: E402
import vault_migration as vm  # noqa: E402

WORLD = emulation.TestWorld()
GENESIS = [k.hex() for k in WORLD.guard_xonly]
NEW = {i: (4200 + i).to_bytes(32, "big") for i in range(1, 8)}
CREATED = emulation.CREATED
MATURITY = CREATED + gp.MATURITY_SECONDS
FALLBACK = MATURITY + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS
SATS = 2_000_000


def _secret(n):
    return n.to_bytes(32, "big")


def _certificate(changed=(1,)):
    new = list(GENESIS)
    for i in changed:
        new[i - 1] = bip340.pubkey_from_secret(NEW[i]).hex()
    return gsr.build_rotation(
        GENESIS, new, {i: 1 for i in changed}, epoch=1, at=CREATED,
        authorizer_secrets={i: WORLD.guard_secrets[i]
                            for i in (2, 3, 4, 5, 6)},
        successor_secrets={i: NEW[i] for i in changed})


_BASE = None


def _ledger(changed=(1,)):
    global _BASE
    if changed == (1,) and _BASE is not None:
        return copy.deepcopy(_BASE)
    ledger = vm.MigrationLedger(
        GENESIS, [_certificate(changed)],
        chain_observer_xonly=WORLD.chain_observer)
    if changed == (1,):
        _BASE = copy.deepcopy(ledger)
    return ledger


def _txid(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _coin(ledger, kind="vault", *, epoch=0, label="a", sats=SATS,
          user=41, hp=42, maturity=MATURITY, vout=0, vault=None):
    user_pk = bip340.compressed_pubkey(_secret(user)).hex()
    hp_pk = bip340.compressed_pubkey(_secret(hp)).hex()
    fallback = None if kind == "vault" else (
        maturity + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
    return {"kind": kind, "epoch": epoch,
            "vault_id": vault or _txid(f"vault-{label}"),
            "txid": _txid(f"tx-{label}"), "vout": vout, "sats": sats,
            "user_pubkey": user_pk, "hp_pubkey": hp_pk,
            "maturity": maturity, "fallback_locktime": fallback,
            "script": vm.coin_script(ledger.sets[epoch], kind, user_pk,
                                     hp_pk, fallback)}


def _guards(digest, seats=(1, 2, 3, 4, 5), secrets=None):
    pool = {**WORLD.guard_secrets, **(secrets or {})}
    return [{"guard_id": i,
             "signature": bip340.schnorr_sign(pool[i], digest).hex()}
            for i in sorted(seats)]


def _inventory(ledger, coins, *, epoch=0, seats=(1, 2, 3, 4, 5),
               secrets=None, at=CREATED):
    body = {"format": "satd-guard-vault-migration-inventory",
            "version": 1, "epoch": epoch,
            "chain_head": ledger.chain_head, "at": at, "coins": coins}
    return {**body, "signatures": _guards(
        vm.inventory_digest(body), seats, secrets)}


def _sign(secret, body):
    return bip340.schnorr_sign(secret, vm.event_digest(body)).hex()


def _roll(ledger, coin, *, at=MATURITY, label="roll", fee=5_000,
          topup=0, escrow_sats=400_000, change=100_000):
    successor = coin["sats"] + topup - fee - escrow_sats - change
    return ledger.prepare({
        "kind": "roll_vault", "at": at,
        "coin": f"{coin['txid']}:{coin['vout']}",
        "successor": {"vault_id": _txid(f"vault-{label}"),
                      "txid": _txid(label), "vout": 0,
                      "sats": successor},
        "hp_leg_escrow": ({"txid": _txid(label), "vout": 1,
                           "sats": escrow_sats} if escrow_sats else None),
        "topup_sats": topup, "change_sats": change, "fee_sats": fee})


def _settle(ledger, coin, *, at=MATURITY, label="settle", fee=4_000,
            holder=1_100_000, hp_leg=500_000):
    return ledger.prepare({
        "kind": "settle_vault", "at": at,
        "coin": f"{coin['txid']}:{coin['vout']}",
        "holder_escrow": {"txid": _txid(label), "vout": 0,
                          "sats": holder},
        "hp_leg_escrow": ({"txid": _txid(label), "vout": 1,
                           "sats": hp_leg} if hp_leg else None),
        "exit_sats": coin["sats"] - fee - holder - hp_leg,
        "fee_sats": fee})


class _Refusals(unittest.TestCase):
    def refused(self, fragment, call, *args, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            call(*args, **kwargs)
        self.assertIn(fragment, str(caught.exception))


class Drain(_Refusals):
    def test_vaults_drain_escrows_sweep_keys_retire_at_zero(self):
        ledger = _ledger()
        vault_a = _coin(ledger, label="a")
        vault_b = _coin(ledger, label="b", user=43, hp=44)
        ledger.attest_inventory(_inventory(ledger, [vault_a, vault_b]))
        # A birth during the overlap is the current set's, or refused.
        self.refused("born under the current set", ledger.record_birth,
                     _coin(ledger, label="old-birth", user=45, hp=46))
        ledger.record_birth(_coin(ledger, epoch=1, label="new",
                                  user=45, hp=46,
                                  maturity=CREATED + 86_400
                                  + gp.MATURITY_SECONDS))
        # Retirement while old coins live: never at nearly.
        self.refused("still live", ledger.prepare,
                     {"kind": "retire_epoch", "at": CREATED, "epoch": 0})

        # Vault A rolls at maturity: five old guards and both
        # parties, the leaf itself.  Successor and HP-leg escrow are
        # born under the current set; the escrow keeps the old
        # fallback clock.
        body = _roll(ledger, vault_a)
        self.refused("the hedge provider did not sign", ledger.apply,
                     body, {"guards": _guards(vm.event_digest(body)),
                            "user": _sign(_secret(41), body),
                            "hp": _sign(_secret(41), body)})
        ledger.apply(body, {"guards": _guards(vm.event_digest(body)),
                            "user": _sign(_secret(41), body),
                            "hp": _sign(_secret(42), body)})
        successor = ledger.coins[f"{_txid('roll')}:0"]
        hp_escrow = ledger.coins[f"{_txid('roll')}:1"]
        self.assertEqual((successor["epoch"], hp_escrow["epoch"]), (1, 1))
        self.assertEqual(hp_escrow["fallback_locktime"], FALLBACK)
        self.assertEqual(successor["maturity"],
                         MATURITY + gp.MATURITY_SECONDS)
        # Independent oracle: the successor script straight from
        # taproot_scripts under the current set, and it is not the
        # old set's script for the same parties.
        keys = tuple(bytes.fromhex(k) for k in ledger.sets[1])
        self.assertEqual(successor["script"], taproot_scripts.vault_script(
            keys, bytes.fromhex(vault_a["user_pubkey"]),
            bytes.fromhex(vault_a["hp_pubkey"])).hex())
        self.assertNotEqual(successor["script"], vault_a["script"])

        # Vault B's parties will not roll: settlement, pre-signed
        # bytes, honestly creates old-set escrows -- the one place
        # the overlap grows.
        body = _settle(ledger, vault_b)
        self.refused("chain observer did not sign", ledger.apply, body,
                     {"observer": _sign(_secret(99), body)})
        ledger.apply(body, {"observer": _sign(WORLD.chain_secret, body)})
        account = ledger.account()
        self.assertEqual(account["epochs"][0],
                         {"coins": 2, "sats": 1_600_000, "vaults": 0,
                          "escrows": 2})
        self.assertTrue(account["conserved"])

        # The holder escrow is swept whole: fee is the top-up, the
        # satoshis and the fallback clock preserved exactly.
        holder = ledger.coins[f"{_txid('settle')}:0"]
        body = ledger.prepare({
            "kind": "migrate_escrow", "at": MATURITY + 86_400,
            "coin": f"{_txid('settle')}:0",
            "successor": {"txid": _txid("sweep"), "vout": 0},
            "topup_sats": 3_000, "fee_sats": 3_000})
        ledger.apply(body, {"guards": _guards(vm.event_digest(body))})
        swept = ledger.coins[f"{_txid('sweep')}:0"]
        self.assertEqual((swept["sats"], swept["epoch"],
                          swept["fallback_locktime"]),
                         (holder["sats"], 1, FALLBACK))
        # The HP leg is distributed instead; then zero is zero.
        body = ledger.prepare({
            "kind": "distribute_escrow", "at": MATURITY + 86_400,
            "coin": f"{_txid('settle')}:1", "paid_sats": 498_000,
            "topup_sats": 0, "fee_sats": 2_000})
        ledger.apply(body, {"guards": _guards(vm.event_digest(body))})
        body = ledger.prepare({"kind": "retire_epoch",
                               "at": MATURITY + 2 * 86_400, "epoch": 0})
        # The retired seat's old key signs no retirement: current
        # guards only, seat 1 being its successor now.
        self.refused("does not verify under the epoch 1 set",
                     ledger.apply, body,
                     {"guards": _guards(vm.event_digest(body))})
        ledger.apply(body, {"guards": _guards(
            vm.event_digest(body), secrets={1: NEW[1]})})
        account = ledger.account()
        self.assertTrue(account["conserved"])
        self.assertEqual(account["retired_epochs"], [0])
        self.assertNotIn(0, account["epochs"])
        # Receipt chain, recomputed by hand from the receipts.
        prev = ledger.chain_head
        for sequence, receipt in enumerate(ledger.receipts):
            self.assertEqual((receipt["sequence"], receipt["prev"]),
                             (sequence, prev))
            unsigned = {k: v for k, v in receipt.items() if k != "digest"}
            self.assertEqual(receipt["digest"], hashlib.sha256(
                json.dumps(unsigned, sort_keys=True,
                           separators=(",", ":")).encode()).hexdigest())
            prev = receipt["digest"]
        self.refused("already stands retired", ledger.prepare,
                     {"kind": "retire_epoch", "at": MATURITY, "epoch": 0})

    def test_below_quorum_stale_keys_and_more_than_two_changed_seats(self):
        ledger = _ledger()
        escrow = _coin(ledger, "holder_escrow", label="e")
        # Four old guards inventory nothing, however honest.
        self.refused("below quorum", ledger.attest_inventory,
                     _inventory(ledger, [escrow], seats=(1, 2, 3, 4)))
        # Five entries, one seat twice, is four guards.
        doubled = _inventory(ledger, [escrow])
        doubled["signatures"][4] = dict(doubled["signatures"][0])
        self.refused("malformed guard signatures",
                     ledger.attest_inventory, doubled)
        # The successor key of seat 1 is not an old guard.
        self.refused("does not verify under the epoch 0 set",
                     ledger.attest_inventory,
                     _inventory(ledger, [escrow], secrets={1: NEW[1]}))
        ledger.attest_inventory(_inventory(ledger, [escrow]))
        self.refused("already stands inventoried",
                     ledger.attest_inventory,
                     _inventory(ledger, []))
        body = ledger.prepare({
            "kind": "migrate_escrow", "at": MATURITY,
            "coin": f"{escrow['txid']}:0",
            "successor": {"txid": _txid("s"), "vout": 0},
            "topup_sats": 1_000, "fee_sats": 1_000})
        self.refused("below quorum", ledger.apply, body,
                     {"guards": _guards(vm.event_digest(body),
                                        seats=(2, 3, 4, 5))})
        self.assertFalse(hasattr(ledger, "force"))
        self.assertNotIn("override", json.dumps(
            [n for n in dir(vm.MigrationLedger)]))

        # Three seats changed: the unchanged four are below the old
        # threshold, so the old coins spend only through retained
        # retiring keys -- proved at the inventory, or refused.
        ledger = _ledger(changed=(1, 2, 3))
        escrow = _coin(ledger, "holder_escrow", label="e3")
        self.refused("below quorum", ledger.attest_inventory,
                     _inventory(ledger, [escrow], seats=(4, 5, 6, 7)))
        ledger.attest_inventory(_inventory(ledger, [escrow],
                                           seats=(1, 4, 5, 6, 7)))
        body = ledger.prepare({
            "kind": "migrate_escrow", "at": MATURITY,
            "coin": f"{escrow['txid']}:0",
            "successor": {"txid": _txid("s3"), "vout": 0},
            "topup_sats": 1_000, "fee_sats": 1_000})
        ledger.apply(body, {"guards": _guards(vm.event_digest(body),
                                              seats=(1, 4, 5, 6, 7))})
        self.assertTrue(ledger.account()["conserved"])


class ClocksAndAccounting(_Refusals):
    def _stocked(self):
        ledger = _ledger()
        vault = _coin(ledger, label="v")
        escrow = _coin(ledger, "holder_escrow", label="x",
                       user=43, hp=44)
        ledger.attest_inventory(_inventory(ledger, [vault, escrow]))
        return ledger, vault, escrow

    def test_clocks_conservation_and_double_spends(self):
        ledger, vault, escrow = self._stocked()
        out = f"{vault['txid']}:0"
        # Early re-lock and the refund era are both refused by name.
        self.refused("603 pre-signed", _roll, ledger, vault,
                     at=MATURITY - 1)
        self.refused("refund era", _roll, ledger, vault,
                     at=MATURITY + 7 * 86_400)
        self.refused("not live yet", _settle, ledger, vault,
                     at=MATURITY - 1)
        # One satoshi minted in a roll; a fee past the live cap; a
        # settlement fee past the pre-signed cap.
        body = _roll(ledger, vault)
        minted = copy.deepcopy(body)
        minted["change_sats"] += 1
        self.refused("do not conserve", ledger.prepare, minted)
        self.refused("theft channel", _roll, ledger, vault, fee=20_001)
        self.refused("theft channel", _settle, ledger, vault, fee=5_001)
        # An escrow migration that shaves the holders for the fee.
        self.refused("never shaved", ledger.prepare, {
            "kind": "migrate_escrow", "at": MATURITY,
            "coin": f"{escrow['txid']}:0",
            "successor": {"txid": _txid("shave"), "vout": 0},
            "topup_sats": 0, "fee_sats": 1_000})
        # Inside the fallback margin the guard leaf waits; before
        # the locktime the party waits; at it, the party alone --
        # and the wrong party is refused.
        margin = FALLBACK - gp.DISTRIBUTION_MARGIN_SECONDS
        self.refused("fallback margin", ledger.prepare, {
            "kind": "migrate_escrow", "at": margin,
            "coin": f"{escrow['txid']}:0",
            "successor": {"txid": _txid("late"), "vout": 0},
            "topup_sats": 1_000, "fee_sats": 1_000})
        self.refused("not live yet", ledger.prepare, {
            "kind": "claim_fallback", "at": FALLBACK - 1,
            "coin": f"{escrow['txid']}:0",
            "paid_sats": SATS - 1_000, "fee_sats": 1_000})
        body = ledger.prepare({
            "kind": "claim_fallback", "at": FALLBACK,
            "coin": f"{escrow['txid']}:0",
            "paid_sats": SATS - 50_000, "fee_sats": 50_000})
        self.refused("original party did not sign", ledger.apply, body,
                     {"party": _sign(_secret(44), body)})
        ledger.apply(body, {"party": _sign(_secret(43), body)})
        # Spent is spent: a second act on one coin, and an outpoint
        # reused as a successor, are both named.
        self.refused("already stands spent", ledger.prepare, body)
        body = _roll(ledger, vault)
        reused = copy.deepcopy(body)
        reused["successor"]["txid"] = escrow["txid"]
        reused["hp_leg_escrow"] = None
        reused["change_sats"] += 400_000
        self.refused("created once, ever", ledger.prepare, reused)
        unlisted = copy.deepcopy(body)
        unlisted["coin"] = f"{_txid('ghost')}:0"
        self.refused("no attested inventory", ledger.prepare, unlisted)
        stale = copy.deepcopy(body)
        stale["chain_head"] = _txid("another-chain")
        self.refused("another rotation chain", ledger.prepare, stale)
        self.assertEqual(out, f"{vault['txid']}:0")
        self.assertTrue(ledger.account()["conserved"])

    def test_hostile_shapes_refused_before_the_work(self):
        ledger = _ledger()
        escrow = _coin(ledger, "holder_escrow", label="h")
        huge = _inventory(ledger, [escrow])
        huge["coins"] = [escrow] * (vm.MAX_COINS_PER_INVENTORY + 1)
        self.refused("by its count", ledger.attest_inventory, huge)
        many = _inventory(ledger, [escrow])
        many["signatures"] = many["signatures"] * 2_000
        self.refused("malformed guard signatures",
                     ledger.attest_inventory, many)
        # A million-bit integer is a named refusal, not a crash; a
        # declared script of another set is never believed; a ghost
        # second coin of one vault and kind is refused.
        bad = _inventory(ledger, [escrow])
        bad["coins"] = [dict(escrow, sats=10 ** 5000)]
        self.refused("malformed coin", ledger.attest_inventory, bad)
        wrong = dict(escrow, script=_coin(
            ledger, "holder_escrow", epoch=1, label="h")["script"])
        self.refused("not the re-derived", ledger.attest_inventory,
                     _inventory(ledger, [wrong]))
        ghost = dict(escrow, txid=_txid("ghost-tx"))
        self.refused("counts a ghost", ledger.attest_inventory,
                     _inventory(ledger, [escrow, ghost]))
        self.refused("never attested", ledger.prepare,
                     {"kind": "retire_epoch", "at": CREATED, "epoch": 0})
        self.refused("not an old epoch", ledger.attest_inventory,
                     _inventory(ledger, [], epoch=1))


class Enumeration(unittest.TestCase):
    """Every drain order of a small fleet, invariants recomputed.

    The verified-apply core, labelled (signatures are the other
    tests' real BIP 340): a vault rolls or settles, each old escrow
    migrates, distributes or is claimed at the fallback, in every
    order the clocks allow.  At every node the account is checked
    against the receipts alone -- initial + top-ups == live +
    exited + fees -- and no outpoint stands live and spent, or
    neither, once created.
    """

    def test_all_drain_orders_conserve_and_retire(self):
        ledger = _ledger()
        vault = _coin(ledger, label="ev")
        escrow = _coin(ledger, "hp_leg_escrow", label="ex",
                       user=43, hp=44, sats=700_000)
        ledger.attest_inventory(_inventory(ledger, [vault, escrow]))
        initial = ledger.account()["initial_sats"]
        nodes = terminals = 0

        def actions(state, path):
            for outpoint, coin in sorted(state.coins.items()):
                if coin["epoch"] != 0:
                    continue
                label = f"{path}|{outpoint[:8]}"
                if coin["kind"] == "vault":
                    yield _roll(state, coin, label=label + "r")
                    yield _settle(state, coin, label=label + "s",
                                  hp_leg=0, holder=1_500_000)
                else:
                    fee = 1_000
                    yield state.prepare({
                        "kind": "migrate_escrow", "at": MATURITY,
                        "coin": outpoint,
                        "successor": {"txid": _txid(label + "m"),
                                      "vout": 0},
                        "topup_sats": fee, "fee_sats": fee})
                    yield state.prepare({
                        "kind": "distribute_escrow", "at": MATURITY,
                        "coin": outpoint,
                        "paid_sats": coin["sats"] - fee,
                        "topup_sats": 0, "fee_sats": fee})
                    yield state.prepare({
                        "kind": "claim_fallback",
                        "at": coin["fallback_locktime"],
                        "coin": outpoint,
                        "paid_sats": coin["sats"] - fee,
                        "fee_sats": fee})

        def walk(state, path):
            nonlocal nodes, terminals
            nodes += 1
            account = state.account()
            self.assertTrue(account["conserved"])
            self.assertFalse(set(state.coins) & set(state.spent))
            created = {o for r in state.receipts
                       for o in r["body"].get("created", [])}
            self.assertTrue(created <= set(state.coins) | set(state.spent))
            # The identity from the receipts alone, not the ledger's
            # own totals: an oracle that read the totals would be
            # the producer grading itself.
            bodies = [r["body"] for r in state.receipts]
            self.assertEqual(
                initial + sum(b.get("topup_sats", 0) for b in bodies),
                account["live_sats"]
                + sum(b.get("exited_sats", 0) for b in bodies)
                + sum(b.get("fee_sats", 0) for b in bodies))
            old = [c for c in state.coins.values() if c["epoch"] == 0]
            if not old:
                terminals += 1
                body = state.prepare({"kind": "retire_epoch",
                                      "at": FALLBACK, "epoch": 0})
                state._apply_verified(body, *state._validate(body), {})
                self.assertEqual(state.account()["retired_epochs"], [0])
                return
            for index, body in enumerate(actions(state, path)):
                branch = copy.deepcopy(state)
                branch._apply_verified(body, *branch._validate(body), {})
                walk(branch, f"{path}.{index}")

        walk(ledger, "0")
        # A real enumeration, not a path: both vault exits, three
        # escrow exits, every order.
        self.assertGreater(terminals, 20)
        self.assertGreater(nodes, terminals)


if __name__ == "__main__":
    unittest.main()

"""Buffered successor bundle and exact migration bytes, adversarially.

The residue ``custodied_migration.py`` named: the successor bundle's
buffered verification, roll amounts re-derived from an attested
price, and transaction bytes.  Tested here: a current-set buffered
guard verifies the successor whole (setup, 21 x 603 bundle, 603 CET
bytes spending output 0 of the exact roll), five old guards and both
parties sign a body whose bytes the ledger re-derives and re-parses,
the drain is burned into custodied memory and re-proved on restart,
and tamper, splice, replay, below-quorum, retired-key and oversize
shapes are each refused by name.  Transaction bytes are read back
with the funding verifier's parser, which imports nothing from the
guard.

Not claimed: sighashes, witnesses, regtest (no Bitcoin node in this
environment), cryptographic adaptor verification (bundle bytes are
labelled synthetic, structural completeness and CET bytes real), or
that coins moved on any chain.  Labelled test keys, emulation only;
no wall-clock assertions, SPEED.md carries the measurements.
"""

import copy
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent, _HERE.parent.parent / "coverage",
           _HERE.parent.parent / "funding"):
    sys.path.insert(0, str(_p))

import guard_policy as gp  # noqa: E402  (puts satd-oracle on the path)
import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import buffered_guard as bg  # noqa: E402
import buffered_migration as bm  # noqa: E402
import custodied_migration as cm  # noqa: E402
import emulation  # noqa: E402
import guard_set_rotation as gsr  # noqa: E402
import head_custody as hc  # noqa: E402
import taproot_scripts  # noqa: E402
import vault_migration as vm  # noqa: E402
import verify_funding as vf  # noqa: E402

WORLD = emulation.TestWorld()
GENESIS = [k.hex() for k in WORLD.guard_xonly]
NEW1 = (4242).to_bytes(32, "big")     # labelled test keys only
WITNESS = (777).to_bytes(32, "big")
GUARDS2 = (bip340.pubkey_from_secret(NEW1),) + WORLD.guard_xonly[1:]
CREATED, DAY = emulation.CREATED, 86_400
MATURITY = CREATED + gp.MATURITY_SECONDS
P0, MINT, FEE, PRICE = 9_000_000, 1_000_000, 1_000, 9_900_000
BUFFER, TOTAL = 6_393, 22_228_615     # the Rust fixture, asserted there
FUNDING = hashlib.sha256(b"old-buffered-funding").hexdigest()
FUND_SCRIPT = taproot_scripts.p2tr_script(
    bip340.pubkey_from_secret((40).to_bytes(32, "big")))


def _secret(n):
    return n.to_bytes(32, "big")


def _txid(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _guards(digest, seats=(1, 2, 3, 4, 5), secrets=None):
    pool = {**WORLD.guard_secrets, **(secrets or {})}
    return [{"guard_id": i,
             "signature": bip340.schnorr_sign(pool[i], digest).hex()}
            for i in sorted(seats)]


OLD_TERMS = gp.derive_terms(
    bip340.compressed_pubkey(_secret(41)),
    bip340.compressed_pubkey(_secret(42)), P0, MINT, CREATED)


def setup_request(guards=GUARDS2, *, p0=PRICE, created=MATURITY):
    """An honest successor setup under the set named."""
    user = bip340.compressed_pubkey(_secret(41))
    hp = bip340.compressed_pubkey(_secret(42))
    terms = gp.derive_terms(user, hp, p0, MINT, created)
    buffer = bc.stability_buffer_sats(terms["collateral_sats"], 300, 7)
    fallback = terms["maturity"] + 180 * DAY
    message = bg.p0_message_buffered(
        bg.rust_guard_set_id(guards, WORLD.tier_pubkeys["normal"]),
        terms, buffer, created)
    return {
        "terms": terms, "buffer_sats": buffer,
        "scripts": {
            "vault": taproot_scripts.vault_script(guards, user, hp).hex(),
            "holder_escrow": taproot_scripts.escrow_script(
                guards, user, fallback).hex(),
            "hp_leg_escrow": taproot_scripts.escrow_script(
                guards, hp, fallback).hex(),
            "hp_fee": taproot_scripts.hp_payout_script(hp).hex(),
            "fund": FUND_SCRIPT.hex()},
        "cet_fee_sats": FEE, "refund_updates": 7,
        "escrow_fallback_locktime": fallback,
        "entry_attestation": WORLD.attestation(
            terms["vault_id"], "entry", p0, created),
        "buffered_p0": {
            "p0_cents": p0, "window_end": created,
            "signature": bip340.schnorr_sign(
                WORLD.tier_secrets["normal"], message).hex()}}


def cet_txs(setup, txid):
    terms, s = setup["terms"], setup["scripts"]
    return [(c.outcome_index, c.raw) for c in bc.expected_cets(
        bc.BufferedTerms(terms["p0_cents"], terms["mint_cents"],
                         setup["buffer_sats"]),
        bc.SettlementScripts(bytes.fromhex(s["holder_escrow"]),
                             bytes.fromhex(s["hp_leg_escrow"]),
                             bytes.fromhex(s["hp_fee"]),
                             bytes.fromhex(s["fund"])),
        setup["cet_fee_sats"], txid, 0)]


def roll_request(*, hp_escrow_guards=GUARDS2, steal=0, cet_txid=None,
                 change=500_000):
    """The keeper's honest roll; attacks move one thing at a time."""
    setup = setup_request()
    shares = bg.roll_shares(OLD_TERMS, BUFFER, PRICE)
    new_total = 2 * setup["terms"]["collateral_sats"] + setup["buffer_sats"]
    paid = {k: (0 if 0 < shares[k] <= 330 else shares[k])
            for k in ("hp_leg_sats", "hp_fee_sats", "fund_sats")}
    needed = new_total + sum(paid.values()) + FEE - TOTAL
    hp = bip340.compressed_pubkey(_secret(42))
    topups = [{"txid": _txid("mig-topup"), "vout": 1,
               "sats": needed + change,
               "script": setup["scripts"]["hp_fee"]}]
    outputs = [(new_total, bytes.fromhex(setup["scripts"]["vault"])),
               (paid["hp_leg_sats"], taproot_scripts.escrow_script(
                   hp_escrow_guards, hp, MATURITY + 180 * DAY)),
               (paid["hp_fee_sats"],
                bytes.fromhex(setup["scripts"]["hp_fee"])),
               (paid["fund_sats"] - steal, FUND_SCRIPT),
               (change + steal,
                bytes.fromhex(setup["scripts"]["hp_fee"]))]
    raw, txid = bg.roll_transaction(
        [(FUNDING, 0), (topups[0]["txid"], 1)], outputs)
    return {"coin": f"{FUNDING}:0", "old_terms": dict(OLD_TERMS),
            "price_attestation": WORLD.price_attestation(
                OLD_TERMS["vault_id"], PRICE, MATURITY),
            "new_setup": setup,
            "new_bundle_entries": WORLD.bundle_entries(
                setup["terms"]["vault_id"]),
            "new_cet_txs": cet_txs(setup, cet_txid or txid),
            "topups": topups, "fee_sats": FEE, "roll_tx_hex": raw.hex()}


class _World(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.custody = self.root / "off-disk" / "custody.json"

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

    def node(self, custodian, secret, guards):
        return bg.BufferedGuardNode(
            1, secret, self.path, guard_xonly=guards,
            tier_pubkeys=WORLD.tier_pubkeys,
            chain_observer_xonly=WORLD.chain_observer,
            burn_observer_xonly=WORLD.burn_observer,
            head_custodian=custodian, fund_script=FUND_SCRIPT)

    def rotated(self):
        custodian = self.custodian()
        old = self.node(custodian, WORLD.guard_secrets[1],
                        WORLD.guard_xonly)
        old.enroll_head_custody(now=CREATED - 100)
        new = list(GENESIS)
        new[0] = bip340.pubkey_from_secret(NEW1).hex()
        custodian.rotate_guard_set(gsr.build_rotation(
            GENESIS, new, {1: 0}, epoch=1, at=CREATED - 90,
            authorizer_secrets={i: WORLD.guard_secrets[i]
                                for i in (2, 3, 4, 5, 6)},
            successor_secrets={1: NEW1}), now=CREATED - 90)
        return custodian, self.node(custodian, NEW1, GUARDS2)

    def stocked(self):
        """Custodied memory holding the old vault and one escrow."""
        custodian, node = self.rotated()
        memory = cm.CustodiedMigration(node)
        ledger = memory.ledger
        user = bip340.compressed_pubkey(_secret(41)).hex()
        hp = bip340.compressed_pubkey(_secret(42)).hex()
        vault = {"kind": "vault", "epoch": 0,
                 "vault_id": OLD_TERMS["vault_id"], "txid": FUNDING,
                 "vout": 0, "sats": TOTAL, "user_pubkey": user,
                 "hp_pubkey": hp, "maturity": MATURITY,
                 "fallback_locktime": None,
                 "script": vm.coin_script(ledger.sets[0], "vault",
                                          user, hp, None)}
        fallback = MATURITY + 180 * DAY
        escrow = {"kind": "holder_escrow", "epoch": 0,
                  "vault_id": _txid("v-escrow"), "txid": _txid("escrow"),
                  "vout": 0, "sats": 800_000,
                  "user_pubkey": bip340.compressed_pubkey(
                      _secret(43)).hex(),
                  "hp_pubkey": bip340.compressed_pubkey(
                      _secret(44)).hex(),
                  "maturity": MATURITY, "fallback_locktime": fallback,
                  "script": None}
        escrow["script"] = vm.coin_script(
            ledger.sets[0], "holder_escrow", escrow["user_pubkey"],
            escrow["hp_pubkey"], fallback)
        body = {"format": "satd-guard-vault-migration-inventory",
                "version": 1, "epoch": 0,
                "chain_head": ledger.chain_head, "at": CREATED,
                "coins": [vault, escrow]}
        memory.record_inventory(
            {**body, "signatures": _guards(vm.inventory_digest(body))},
            now=CREATED)
        return custodian, node, memory, escrow


class Drain(_World):
    def test_bundle_verified_bytes_burned_reproved_never_replayed(self):
        custodian, node, memory, escrow = self.stocked()
        request = roll_request()
        body, summary = bm.verify_buffered_migration_roll(
            node, memory.ledger, request, now=MATURITY)
        self.assertEqual(summary["entries"], 21 * 603)
        self.assertEqual(summary["cet_outcomes"], 603)
        self.assertEqual(summary["distinct_cet_transactions"], 602)
        self.assertEqual(body["attested_price_cents"], PRICE)
        # Independent oracle: the funding parser reads the bytes;
        # the successor is output 0 under the current set, the old
        # HP leg the current set's escrow (never the old script),
        # and every satoshi conserves against the declared inputs.
        tx = vf.parse_tx(bytes.fromhex(body["tx_hex"]))
        self.assertEqual([(i["txid"], i["vout"]) for i in tx["inputs"]],
                         [(FUNDING, 0), (_txid("mig-topup"), 1)])
        self.assertEqual(tx["outputs"][0][1].hex(),
                         request["new_setup"]["scripts"]["vault"])
        self.assertNotEqual(
            tx["outputs"][1][1],
            taproot_scripts.escrow_script(
                WORLD.guard_xonly,
                bip340.compressed_pubkey(_secret(42)),
                MATURITY + 180 * DAY))
        self.assertEqual(TOTAL + body["topup_sats"],
                         sum(v for v, _ in tx["outputs"]) + FEE)
        self.assertEqual(body["successor"]["txid"], summary["txid"])

        signatures = {"guards": _guards(vm.event_digest(body)),
                      "user": bip340.schnorr_sign(
                          _secret(41), vm.event_digest(body)).hex(),
                      "hp": bip340.schnorr_sign(
                          _secret(42), vm.event_digest(body)).hex()}
        # Below quorum and a successor key in the old leaf: refused
        # by name, no flag, the slot unburned.
        self.refused("below the threshold", memory.record_event, body,
                     {**signatures,
                      "guards": _guards(vm.event_digest(body),
                                        seats=(1, 2, 3, 4))},
                     now=MATURITY)
        self.refused("does not verify under the epoch 0 set",
                     memory.record_event, body,
                     {**signatures,
                      "guards": _guards(vm.event_digest(body),
                                        secrets={1: NEW1})},
                     now=MATURITY)
        memory.record_event(body, signatures, now=MATURITY)
        self.refused("already stands spent", memory.record_event,
                     body, signatures, now=MATURITY)

        # The escrow sweep as exact bytes: one output, satoshis
        # preserved, the fee its top-up exactly.
        sweep = bm.escrow_sweep_body(
            memory.ledger, f"{escrow['txid']}:0",
            {"txid": _txid("fee-topup"), "vout": 0, "sats": 3_000,
             "script": FUND_SCRIPT.hex()}, at=MATURITY + DAY)
        tx = vf.parse_tx(bytes.fromhex(sweep["tx_hex"]))
        self.assertEqual([v for v, _ in tx["outputs"]], [800_000])
        self.assertEqual(
            tx["outputs"][0][1].hex(),
            vm.coin_script(memory.ledger.sets[1], "holder_escrow",
                           escrow["user_pubkey"], escrow["hp_pubkey"],
                           escrow["fallback_locktime"]))
        memory.record_event(
            sweep, {"guards": _guards(vm.event_digest(sweep))},
            now=MATURITY + DAY)
        retire = memory.prepare({"kind": "retire_epoch",
                                 "at": MATURITY + 2 * DAY, "epoch": 0})
        self.refused("does not verify under the epoch 1 set",
                     memory.record_event, retire,
                     {"guards": _guards(vm.event_digest(retire))},
                     now=MATURITY + 2 * DAY)
        memory.record_event(
            retire, {"guards": _guards(vm.event_digest(retire),
                                       secrets={1: NEW1})},
            now=MATURITY + 2 * DAY)
        account = memory.account()
        self.assertTrue(account["conserved"])
        self.assertEqual(account["retired_epochs"], [0])

        # Restart whole: quorum, clocks, conservation and the exact
        # bytes re-proved from the store; the roll a named replay.
        again = cm.CustodiedMigration(self.node(
            self.custodian(key=bip340.pubkey_from_secret(NEW1)),
            NEW1, GUARDS2))
        self.assertEqual(again.account(), account)
        self.refused("already stands spent", again.record_event,
                     body, signatures, now=MATURITY + 3 * DAY)


class Hostile(_World):
    def test_tamper_splice_oversize_and_unbound_terms(self):
        _, node, memory, escrow = self.stocked()
        ledger = memory.ledger
        honest = roll_request()

        # Counts and sizes before any derivation or cryptography.
        for mutate in (
                lambda r: r.update(new_bundle_entries=
                                   r["new_bundle_entries"] * 2),
                lambda r: r.update(new_cet_txs=r["new_cet_txs"] * 2),
                lambda r: r.update(roll_tx_hex="00" * 4_097),
                lambda r: r.update(topups=r["topups"] * 17)):
            request = copy.deepcopy(honest)
            mutate(request)
            self.refused("oversize_request",
                         bm.verify_buffered_migration_roll,
                         node, ledger, request, now=MATURITY)

        # Terms that are not the coin: another P0 is another id.
        request = copy.deepcopy(honest)
        request["old_terms"] = gp.derive_terms(
            bip340.compressed_pubkey(_secret(41)),
            bip340.compressed_pubkey(_secret(42)),
            P0 + 100, MINT, CREATED)
        self.refused("old_terms_not_the_coin",
                     bm.verify_buffered_migration_roll,
                     node, ledger, request, now=MATURITY)

        # One satoshi of fund to the change, and the old HP leg
        # under the old set: different transactions, by name.
        self.refused("roll_transaction_mismatch",
                     bm.verify_buffered_migration_roll, node, ledger,
                     roll_request(steal=1), now=MATURITY)
        self.refused("roll_transaction_mismatch",
                     bm.verify_buffered_migration_roll, node, ledger,
                     roll_request(hp_escrow_guards=WORLD.guard_xonly),
                     now=MATURITY)

        # A bundle whose CETs spend another funding, and one CET
        # spliced from that other bundle into the honest list.
        self.refused("bundle_refused", bm.verify_buffered_migration_roll,
                     node, ledger, roll_request(cet_txid=_txid("other")),
                     now=MATURITY)
        request = copy.deepcopy(honest)
        other = cet_txs(request["new_setup"], _txid("other"))
        request["new_cet_txs"][300] = other[300]
        self.refused("bundle_refused", bm.verify_buffered_migration_roll,
                     node, ledger, request, now=MATURITY)

        # The ledger alone, no verifier in front of it: a signed
        # body whose bytes were tampered after verification, a
        # trailing byte, and an oversize transaction are refused
        # before any signature is checked.
        body, _ = bm.verify_buffered_migration_roll(
            node, ledger, honest, now=MATURITY)
        for tx_hex, fragment in (
                (body["tx_hex"][:-2] + "ff", "locktime 0"),
                (body["tx_hex"] + "00", "trailing bytes"),
                ("00" * 4_097, "by its size")):
            self.refused(fragment, ledger.prepare,
                         {**body, "tx_hex": tx_hex})
        # Amounts edited to match a theft still meet the bytes.
        self.refused("different transaction", ledger.prepare,
                     {**body, "fund_sats": body["fund_sats"] - 1,
                      "change_sats": body["change_sats"] + 1})

        # Sweep shapes: the coin as its own fee top-up, dust fee.
        self.refused("repeats an outpoint", bm.escrow_sweep_body,
                     ledger, f"{escrow['txid']}:0",
                     {"txid": escrow["txid"], "vout": 0, "sats": 3_000,
                      "script": FUND_SCRIPT.hex()}, at=MATURITY + DAY)
        self.refused("malformed top-up", bm.escrow_sweep_body,
                     ledger, f"{escrow['txid']}:0",
                     {"txid": _txid("dust"), "vout": 0, "sats": 330,
                      "script": FUND_SCRIPT.hex()}, at=MATURITY + DAY)


if __name__ == "__main__":
    unittest.main()

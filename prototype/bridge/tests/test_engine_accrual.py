"""The adopted accrual release wired into the exit store.

Round 52 (2026-12-24): until here the verdict book lived in no
store and no engine caller could build a claim without typing the
fields the claim exists to keep untyped.  ``WiredAccrualEngine``
reads the claim from the engine's own books -- the ledger's recovery
record, the vault record, the birth registry, the booked escrow
entry -- and persists the book in the same atomic store as births
and exits (version 4; version 5 since round 53 added the custody
log that executes a verdict's payout, below).

The oracle is the book layer's own canonical numbers, stated by hand
in test_accrual_verdict.py and not re-derived here: three accrued
days on a 100,000-cent mint freeze 24 cents (20 hedge provider, 4
fund), and the adopted rule pays them from the hedge-provider output
at the entry price -- 200 and 40 satoshis, fee zero, the rest change.
What these tests pin is the wiring: that the engine path reaches
exactly those numbers from its own books alone, closes once,
survives a restart by re-verification, and refuses a store whose
book the engine books cannot explain.  Round 54 adds the
destination binding: the release pays the hedge provider of
record's own key -- the key the vault record carries -- and a
store whose book names another provider or pays another key
refuses to load.  Round 55 binds the fund destination the same
way: it must be the fund leg commitment the CET terms derive for
that vault, and a store whose book pays the fund's share anywhere
else refuses to load.  Round 56 binds the change destination the
same way again: the change is the remainder of the debtor's own
coin, so it must be the hedge provider of record's own key, and a
store whose book pays the change anywhere else refuses to load.
Round 57 removes the caller's destinations entirely: the release
derives all three, supplying one is a call error that books
nothing, and the load cross-checks above remain the guard on a
stored book.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cet_terms import fund_leg_commitment  # noqa: E402
from chains import L1Chain  # noqa: E402
from engine_accrual import VERSION, WiredAccrualEngine  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import BASE, HP, vault_id  # noqa: E402

# Round 54: the hp destination is the hedge provider of record's
# own key (HP in the wiring world), not a free commitment.
# Round 55: the fund destination is the fund leg commitment the
# CET terms derive for the minted vault (vault_id(1) in this
# world), not a free commitment either.
# Round 56: the change destination is that same key -- the change
# is the remainder of the debtor's own coin.
# Round 57: the release takes no destinations at all; DESTS is
# now only the expected derived set, asserted against the booked
# verdict, and the supplied-destination shape in the TypeError
# tests, never a release input.
DESTS = {"hp": HP, "fund": fund_leg_commitment(vault_id(1)),
         "change": HP}
VERDICT_AT = 1_700_100_000


class AccrualWorld(ExitWorld):
    def __init__(self, path=None, bonds=None):
        # ExitWorld's __init__ with the accrual engine swapped in:
        # same pinned bonds, same operator clock, same emulated L1.
        from test_engine_wiring import BOND_UNITS, config
        self.cfg = config()
        self._pin_bonds(BOND_UNITS if bonds is None else bonds)
        self.now = None
        self.l1 = L1Chain()
        self.l1.add_block(timestamp=BASE)
        self.system = WiredAccrualEngine(path=path,
                                         clock=self.operator_clock,
                                         **self.cfg)
        self.nonces = {}

    def minted_accrued_and_settled(self, days=3):
        """Birth, direct-ledger accrual, wired escrow settlement.

        The wired path never accrues itself (engine_exits states it
        plainly); a direct engine caller booking accrual before the
        settlement is the case whose frozen claims the recovery
        record carries, exact and unresolved."""
        self.mint()
        vault = vault_id(1)
        if days:
            self.system._ledger.accrue_stability_fee(vault, days)
            self.system._save()
        out, record, _tx = self.settle()
        return vault, out, record


class WiredAccrualTests(unittest.TestCase):
    def test_release_is_derived_from_the_engine_books_alone(self):
        w = AccrualWorld()
        vault, out, _record = w.minted_accrued_and_settled()
        recovery = w.system.vault_record(
            vault)["stability_buffer_recovery"]
        self.assertEqual(
            (recovery["accrued_fees_cents"],
             recovery["unresolved_accrued_claims_cents"]),
            (24, {"hp_claimable_cents": 20, "fund_claim_cents": 4}))
        entry = w.system.release_frozen_accrual(vault, VERDICT_AT)
        verdict = entry["verdict"]
        self.assertEqual(verdict["payouts_sats"],
                         {"hp": 200, "fund": 40})
        self.assertEqual((verdict["fee_sats"], verdict["seq"]), (0, 0))
        self.assertEqual(verdict["genesis_fingerprint"],
                         w.system.genesis_fingerprint)
        escrow = next(e for e in out_log(w) if e["kind"] == "escrow")
        self.assertEqual(entry["claim"]["recovery_outpoint"],
                         escrow["outpoint"])
        self.assertEqual(entry["claim"]["hp_output_sats"],
                         recovery["hp_output_sats"])
        self.assertEqual(verdict["source_coins"], [{
            "outpoint": escrow["outpoint"][:-1] + "1",
            "sats": recovery["hp_output_sats"]}])
        self.assertEqual(verdict["change_sats"],
                         recovery["hp_output_sats"] - 240)
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 0, "fund": 0})
        # The engine sequence is untouched: births and exits only.
        self.assertEqual(w.system.state()["accrual"],
                         {"entries": 1, "closed_vaults": [vault]})

    def test_release_closes_once_and_refusals_leave_no_trace(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        w.system.release_frozen_accrual(vault, VERDICT_AT)
        with self.assertRaises(WiringRefused):   # closes once
            w.system.release_frozen_accrual(vault, VERDICT_AT + 1)
        self.assertEqual(len(w.system.accrual_state()["entries"]), 1)

    def test_unsettled_and_unfrozen_vaults_refuse(self):
        w = AccrualWorld()
        w.mint()
        with self.assertRaises(WiringRefused):   # never settled
            w.system.release_frozen_accrual(vault_id(1),
                                            VERDICT_AT)
        w2 = AccrualWorld()
        w2.minted_accrued_and_settled(days=0)    # settled, none frozen
        with self.assertRaises(WiringRefused):
            w2.system.release_frozen_accrual(vault_id(1),
                                             VERDICT_AT)
        self.assertEqual(w2.system.accrual_state()["entries"], [])

    def test_restart_reverifies_and_keeps_the_release_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            again = AccrualWorld(path=path)
            self.assertEqual(len(again.system.accrual_state()
                                 ["entries"]), 1)
            with self.assertRaises(WiringRefused):
                again.system.release_frozen_accrual(vault, VERDICT_AT + 1)

    def test_a_book_the_engine_books_cannot_explain_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            # Hand-edit the stored claim's recovery outpoint, then
            # re-seal the envelope: the checksum passes, the book
            # re-verifies on its own terms (a claim is self-hashed),
            # and only the cross-check against the escrow entry can
            # refuse it -- that refusal is the wiring's own.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            claim = envelope["state"]["accrual"]["entries"][0]["claim"]
            claim["recovery_outpoint"] = "ff" * 32 + ":0"
            body = {k: v for k, v in claim.items() if k != "claim_id"}
            claim["claim_id"] = hashlib.sha256(
                b"satd-frozen-accrual-claim-v1\x00"
                + canonical(body)).hexdigest()
            envelope["state"]["accrual"]["entries"][0]["verdict"][
                "source_coins"] = [{
                    "outpoint": "ff" * 32 + ":1",
                    "sats": claim["hp_output_sats"]}]
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_version_3_store_loads_with_an_empty_book(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            w.minted_accrued_and_settled()
            # Downgrade the sealed envelope to the version-3 shape:
            # no accrual key, version 3, checksum re-sealed.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            del envelope["state"]["accrual"]
            envelope["version"] = 3
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            again = AccrualWorld(path=path)
            self.assertEqual(again.system.accrual_state()["entries"],
                             [])
            entry = again.system.release_frozen_accrual(
                vault_id(1), VERDICT_AT)
            self.assertEqual(entry["verdict"]["payouts_sats"],
                             {"hp": 200, "fund": 40})

    def test_store_version_is_5(self):
        self.assertEqual(VERSION, 5)

    def test_release_derives_the_hp_destination_and_takes_none(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        record_hp = w.system.vault_record(vault)["hp_of_record"]
        self.assertEqual(record_hp, "xonly:" + DESTS["hp"])
        # Round 57: a caller cannot name a stranger at all -- the
        # door takes no destinations, so supplying one is a plain
        # call error and books nothing.
        with self.assertRaises(TypeError):
            w.system.release_frozen_accrual(
                vault, {**DESTS, "hp": "22" * 32}, VERDICT_AT)
        self.assertEqual(w.system.accrual_state()["entries"], [])
        entry = w.system.release_frozen_accrual(vault, VERDICT_AT)
        self.assertEqual(entry["verdict"]["destinations"]["hp"],
                         DESTS["hp"])

    def test_a_book_paying_another_key_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            # Redirect the verdict's hp destination and re-seal:
            # the checksum passes, the book re-verifies on its own
            # terms (destinations are well-formed hex), and only
            # the cross-check against the vault record's key can
            # refuse it.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            envelope["state"]["accrual"]["entries"][0]["verdict"][
                "destinations"]["hp"] = "22" * 32
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_a_book_naming_another_hp_of_record_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            # Rename the claim's hedge provider (and pay that
            # provider's key, so the destination binding alone
            # would pass), re-hash the claim, re-point the verdict
            # and re-seal: only the cross-check against the
            # ledger's vault record can refuse it.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            entry = envelope["state"]["accrual"]["entries"][0]
            entry["claim"]["hp_of_record"] = "xonly:" + "22" * 32
            body = {k: v for k, v in entry["claim"].items()
                    if k != "claim_id"}
            entry["claim"]["claim_id"] = hashlib.sha256(
                b"satd-frozen-accrual-claim-v1\x00"
                + canonical(body)).hexdigest()
            entry["verdict"]["claim_id"] = entry["claim"]["claim_id"]
            entry["verdict"]["destinations"]["hp"] = "22" * 32
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_release_derives_the_fund_destination_and_takes_none(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        self.assertEqual(DESTS["fund"], fund_leg_commitment(vault))
        # Round 57: neither a stranger nor another vault's fund
        # commitment can be supplied -- the door takes no
        # destinations, and the derived one is this vault's own.
        other = fund_leg_commitment(vault_id(2))
        self.assertNotEqual(other, fund_leg_commitment(vault))
        for supplied in ("33" * 32, other):
            with self.assertRaises(TypeError):
                w.system.release_frozen_accrual(
                    vault, {**DESTS, "fund": supplied}, VERDICT_AT)
        self.assertEqual(w.system.accrual_state()["entries"], [])
        entry = w.system.release_frozen_accrual(vault, VERDICT_AT)
        self.assertEqual(entry["verdict"]["destinations"]["fund"],
                         fund_leg_commitment(vault))

    def test_a_book_paying_another_fund_destination_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            # Redirect the verdict's fund destination and re-seal:
            # the checksum passes, the book re-verifies on its own
            # terms (destinations are well-formed hex), and only
            # the cross-check against the CET terms' fund leg
            # commitment for this vault can refuse it.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            envelope["state"]["accrual"]["entries"][0]["verdict"][
                "destinations"]["fund"] = "33" * 32
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_release_derives_the_change_destination_and_takes_none(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        # Round 57: a stranger key, and the fund's own commitment,
        # both used to be refused as change destinations (the
        # change is the debtor's remainder, so neither may receive
        # it); now neither can be supplied at all, and the derived
        # change destination is the hp of record's own key.
        for supplied in ("44" * 32, fund_leg_commitment(vault)):
            with self.assertRaises(TypeError):
                w.system.release_frozen_accrual(
                    vault, {**DESTS, "change": supplied}, VERDICT_AT)
        self.assertEqual(w.system.accrual_state()["entries"], [])
        entry = w.system.release_frozen_accrual(vault, VERDICT_AT)
        self.assertEqual(entry["verdict"]["destinations"]["change"],
                         DESTS["hp"])

    def test_a_book_paying_another_change_destination_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            # Redirect the verdict's change destination and re-seal:
            # the checksum passes, the book re-verifies on its own
            # terms (destinations are well-formed hex), and only
            # the cross-check against the hedge provider of
            # record's own key can refuse it.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            envelope["state"]["accrual"]["entries"][0]["verdict"][
                "destinations"]["change"] = "44" * 32
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)


class WiredCustodyTests(unittest.TestCase):
    """Round 53: custody of the released coin, executed once.

    The oracle is the verdict's own canonical numbers (200/40,
    fee zero, the rest change, to the verdict's own destinations):
    the execution must be exactly that, derived from the booked
    verdict alone, and a store whose custody entry the verdict
    cannot explain must refuse to load."""

    def test_execution_is_the_verdicts_own_outputs(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        w.system.release_frozen_accrual(vault, VERDICT_AT)
        entry = w.system.execute_accrual_payout(vault, VERDICT_AT + 10)
        source = w.system.vault_record(
            vault)["stability_buffer_recovery"]["hp_output_sats"]
        self.assertEqual(entry["outputs"], [
            {"kind": "hp", "destination": DESTS["hp"], "sats": 200},
            {"kind": "fund", "destination": DESTS["fund"], "sats": 40},
            {"kind": "change", "destination": DESTS["change"],
             "sats": source - 240}])
        self.assertEqual(entry["fee_sats"], 0)
        self.assertEqual(
            sum(o["sats"] for o in entry["outputs"]) + entry["fee_sats"],
            sum(c["sats"] for c in entry["source_coins"]))
        self.assertEqual(entry["source_coins"][0]["sats"], source)
        self.assertEqual(w.system.state()["custody"],
                         {"executions": 1, "executed_vaults": [vault]})

    def test_execution_closes_once_and_refusals_leave_no_trace(self):
        w = AccrualWorld()
        vault, _out, _r = w.minted_accrued_and_settled()
        with self.assertRaises(WiringRefused):   # no verdict yet
            w.system.execute_accrual_payout(vault, VERDICT_AT)
        w.system.release_frozen_accrual(vault, VERDICT_AT)
        with self.assertRaises(WiringRefused):   # before the verdict
            w.system.execute_accrual_payout(vault, VERDICT_AT - 1)
        self.assertEqual(w.system.custody_state()["entries"], [])
        w.system.execute_accrual_payout(vault, VERDICT_AT)
        with self.assertRaises(WiringRefused):   # executes once
            w.system.execute_accrual_payout(vault, VERDICT_AT + 1)
        self.assertEqual(len(w.system.custody_state()["entries"]), 1)

    def test_restart_rederives_and_keeps_the_execution_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            w.system.execute_accrual_payout(vault, VERDICT_AT + 5)
            again = AccrualWorld(path=path)
            self.assertEqual(
                len(again.system.custody_state()["entries"]), 1)
            with self.assertRaises(WiringRefused):
                again.system.execute_accrual_payout(vault,
                                                    VERDICT_AT + 6)

    def test_a_custody_entry_the_verdict_cannot_explain_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            w.system.execute_accrual_payout(vault, VERDICT_AT)
            # Move one satoshi from change to the fund output and
            # re-seal: the checksum passes, and only the re-derivation
            # against the verdict can refuse it.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            outputs = envelope["state"]["custody"]["entries"][0][
                "outputs"]
            outputs[1]["sats"] += 1
            outputs[2]["sats"] -= 1
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_custody_without_its_verdict_book_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            w.system.execute_accrual_payout(vault, VERDICT_AT)
            # Drop the verdict book and re-seal: the checksum passes,
            # and only the orphan check keeps the execution from
            # vanishing so the same coin could execute twice.
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            del envelope["state"]["accrual"]
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                AccrualWorld(path=path)

    def test_version_4_store_loads_with_an_empty_custody_log(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, VERDICT_AT)
            import hashlib
            import json
            from chains import canonical
            with open(path, encoding="utf-8") as fh:
                envelope = json.load(fh)
            del envelope["state"]["custody"]
            envelope["version"] = 4
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(envelope, fh)
            again = AccrualWorld(path=path)
            self.assertEqual(again.system.custody_state()["entries"],
                             [])
            entry = again.system.execute_accrual_payout(
                vault, VERDICT_AT)
            self.assertEqual(entry["outputs"][0]["sats"], 200)


def out_log(world):
    return world.system.exit_state()["log"]


if __name__ == "__main__":
    unittest.main()

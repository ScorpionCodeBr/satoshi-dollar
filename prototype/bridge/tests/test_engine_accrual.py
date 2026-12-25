"""The adopted accrual release wired into the exit store.

Round 52 (2026-12-24): until here the verdict book lived in no
store and no engine caller could build a claim without typing the
fields the claim exists to keep untyped.  ``WiredAccrualEngine``
reads the claim from the engine's own books -- the ledger's recovery
record, the vault record, the birth registry, the booked escrow
entry -- and persists the book in the same atomic store as births
and exits (version 4).

The oracle is the book layer's own canonical numbers, stated by hand
in test_accrual_verdict.py and not re-derived here: three accrued
days on a 100,000-cent mint freeze 24 cents (20 hedge provider, 4
fund), and the adopted rule pays them from the hedge-provider output
at the entry price -- 200 and 40 satoshis, fee zero, the rest change.
What these tests pin is the wiring: that the engine path reaches
exactly those numbers from its own books alone, closes once,
survives a restart by re-verification, and refuses a store whose
book the engine books cannot explain.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chains import L1Chain  # noqa: E402
from engine_accrual import VERSION, WiredAccrualEngine  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import BASE, vault_id  # noqa: E402

DESTS = {"hp": "22" * 32, "fund": "33" * 32, "change": "44" * 32}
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
        entry = w.system.release_frozen_accrual(vault, DESTS,
                                                VERDICT_AT)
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
        w.system.release_frozen_accrual(vault, DESTS, VERDICT_AT)
        with self.assertRaises(WiringRefused):   # closes once
            w.system.release_frozen_accrual(vault, DESTS, VERDICT_AT + 1)
        self.assertEqual(len(w.system.accrual_state()["entries"]), 1)

    def test_unsettled_and_unfrozen_vaults_refuse(self):
        w = AccrualWorld()
        w.mint()
        with self.assertRaises(WiringRefused):   # never settled
            w.system.release_frozen_accrual(vault_id(1), DESTS,
                                            VERDICT_AT)
        w2 = AccrualWorld()
        w2.minted_accrued_and_settled(days=0)    # settled, none frozen
        with self.assertRaises(WiringRefused):
            w2.system.release_frozen_accrual(vault_id(1), DESTS,
                                             VERDICT_AT)
        self.assertEqual(w2.system.accrual_state()["entries"], [])

    def test_restart_reverifies_and_keeps_the_release_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, DESTS, VERDICT_AT)
            again = AccrualWorld(path=path)
            self.assertEqual(len(again.system.accrual_state()
                                 ["entries"]), 1)
            with self.assertRaises(WiringRefused):
                again.system.release_frozen_accrual(vault, DESTS,
                                                    VERDICT_AT + 1)

    def test_a_book_the_engine_books_cannot_explain_refuses_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            w = AccrualWorld(path=path)
            vault, _out, _r = w.minted_accrued_and_settled()
            w.system.release_frozen_accrual(vault, DESTS, VERDICT_AT)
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
                vault_id(1), DESTS, VERDICT_AT)
            self.assertEqual(entry["verdict"]["payouts_sats"],
                             {"hp": 200, "fund": 40})

    def test_store_version_is_4(self):
        self.assertEqual(VERSION, 4)


def out_log(world):
    return world.system.exit_state()["log"]


if __name__ == "__main__":
    unittest.main()

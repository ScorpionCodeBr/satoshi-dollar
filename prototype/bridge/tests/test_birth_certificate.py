"""The bridge caller pins a key, signs, and registers at birth.

Measured before this slice (2026-12-18, the world below): a genuine
wired mint booked 100,000 cents with ``birth_proof`` None on a ledger
whose regime said ``required: False`` -- this caller pinned no key and
signed nothing, so the engine's certificate gate, which the funding
minter already satisfies, was simply never declared here -- and the
vault stood unregistered until somebody chose to register it, with
only an attested halt between its lock and a stealing coalition.

Expected numbers are stated from the design's arithmetic (exposure,
the 1.5 margin) and the verifier id is re-derived through the signed
intents key code, never read back from the certificate that claims
it.  Labelled emulation throughout: the verifier secret lives in this
process, the authorized set is judge-signed rather than presigned
here, and no L2 is chosen (BIRTH_CERTIFICATE_DECISION.md).
"""

import copy
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import engine_wiring  # noqa: E402,F401  (sets the engine path)
import signed_intents  # noqa: E402
import verified_bonds  # noqa: E402
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
from test_engine_wiring import (  # noqa: E402
    JUDGE_SECRETS, MINT, PRICE, World, buffer_for, ceil_div, config,
    exposure_for, secret)

EXPOSURE = exposure_for(MINT, buffer_for(), PRICE)
COVERAGE = ceil_div(EXPOSURE * 15_000, 10_000)
VERIFIER = signed_intents.account_for_secret(secret(61))


class GenesisPinTests(unittest.TestCase):

    def test_no_key_no_system_and_no_shared_key(self):
        cfg = config()
        del cfg["birth_verifier_secret"]
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**cfg)
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**{**config(),
                                 "birth_verifier_secret": b"\x00" * 32})
        # A judge verifying its own consents is refused by key, not
        # by name: the x-coordinate is the pinned judge's.
        with self.assertRaises(WiringRefused) as caught:
            WiredBridgeEngine(**{**config(), "birth_verifier_secret":
                                 JUDGE_SECRETS["j1"]})
        self.assertIn("also a judge", str(caught.exception))
        system = WiredBridgeEngine(**config())
        regime = system.state()["birth_proof"]
        self.assertTrue(regime["required"])
        self.assertEqual(regime["verifiers"], [VERIFIER])
        self.assertEqual(regime["min_confirmations"], 6)
        self.assertEqual(len(regime["ledger_id"]), 64)


class HonestBirthTests(unittest.TestCase):

    def test_mint_and_roll_born_signed_and_registered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)
            record, tx = w.prepare()
            signed_height = record["theft_registration"]["terms"][
                "l1_tip_height"]
            # Blocks arriving after the judges signed do not brick
            # the birth: the signed tip is an ancestor, the lock
            # buried there and live at the birth tip.
            for _ in range(2):
                w.l1.add_block(timestamp=w._next_ts())
            out = w.system.mint(record, w.l1.blocks, w.proof(tx))
            cert = out["birth_proof"]
            self.assertEqual(cert["kind"], "mint")
            self.assertEqual(cert["verifier"], VERIFIER)
            self.assertEqual(cert["outpoint"], record["outpoint"])
            self.assertEqual(cert["collateral_sats"], EXPOSURE)
            self.assertEqual(cert["confirmations"], 8)
            self.assertEqual(cert["terms_hash"], record["terms_hash"])
            self.assertEqual(cert["coverage"]["coverage_sats"], COVERAGE)
            self.assertIsNotNone(cert["verified_bonds"])
            terms = out["theft_registration"]
            self.assertEqual(terms["coverage_sats"], COVERAGE)
            self.assertEqual(terms["l1_tip_height"], signed_height)
            self.assertEqual(terms["threshold"], 2)
            self.assertEqual(
                sum(terms["beneficiaries_bps"].values()), 10_000)
            # The direct ledger door, for this ledger: an opaque
            # string births nothing now that the regime is declared.
            # In-process access is not a security boundary; what is
            # proved is the engine's refusal, whoever calls it.
            with self.assertRaises(Exception):
                w.system._ledger.activate_vault(
                    "ee" * 32, "xonly:" + "11" * 32,
                    "xonly:" + "22" * 32, MINT, "ff" * 32 + ":0")
            self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
            # Replay of the applied record consumes nothing twice.
            with self.assertRaises(WiringRefused):
                w.system.mint(record, w.l1.blocks, w.proof(tx))
            successor, rtx = w.prepare(
                kind="roll", vault=2, old=1, seq=2,
                spend=record["outpoint"])
            rolled = w.system.roll(successor, w.l1.blocks, w.proof(rtx))
            self.assertEqual(rolled["birth_proof"]["kind"], "roll")
            self.assertEqual(rolled["birth_proof"]["verifier"], VERIFIER)
            self.assertEqual(rolled["birth_proof"]["mint_fee_bps"], 0)
            self.assertEqual(
                rolled["theft_registration"]["vault_id"],
                successor["vault_id"])
            # Restart under the pinned key resumes both books; under
            # another key the store is refused, never re-pinned.
            w.system = WiredBridgeEngine(path=path,
                                         clock=w.operator_clock, **w.cfg)
            state = w.system.state()
            self.assertEqual(state["satd_supply_cents"], MINT)
            self.assertEqual(set(state["registry"]),
                             {record["vault_id"],
                              successor["vault_id"]})
            with self.assertRaises(WiringRefused):
                WiredBridgeEngine(
                    path=path, clock=w.operator_clock,
                    **{**w.cfg, "birth_verifier_secret": secret(62)})


class AdversarialBirthTests(unittest.TestCase):

    def test_unregistered_forged_or_wrong_key_births_nothing(self):
        w = World()
        record, tx = w.prepare()

        def refused(mutate, cheap=False):
            bad = copy.deepcopy(record)
            mutate(bad)
            start = time.time()
            with self.assertRaises(WiringRefused):
                w.system.mint(bad, w.l1.blocks, w.proof(tx))
            if cheap:
                # Refused by shape or length, before any chain work:
                # seconds of whole-chain validation would mean the
                # ceiling sits behind the expensive path.
                self.assertLess(time.time() - start, 2.0)
            self.assertEqual(w.system.state()["satd_supply_cents"], 0)
            self.assertEqual(w.system.next_seq, 1)

        # Absent, old-version and hostile shapes, all cheap.
        refused(lambda r: r.update(theft_registration=None), cheap=True)
        refused(lambda r: r.update(version=3), cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            authorized_txids=[]), cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            authorized_txids=["aa" * 32] * 100_001), cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            authorized_txids=["aa" * 32, "aa" * 32]), cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            coverage_sats=10 ** 200_000), cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            beneficiaries_bps={f"k{i}": 1 for i in range(10_000)}),
            cheap=True)
        refused(lambda r: r["theft_registration"]["signatures"].pop("j3"),
                cheap=True)
        refused(lambda r: r["theft_registration"]["terms"].update(
            vault_id="ff" * 32), cheap=True)
        # Past shape, against the verified chain and charge: a
        # coverage the lock does not derive, a fork's signed tip,
        # and one forged judge signature over the honest terms.
        refused(lambda r: r["theft_registration"]["terms"].update(
            coverage_sats=COVERAGE + 1))
        refused(lambda r: r["theft_registration"]["terms"].update(
            l1_tip_hash="ff" * 32))
        refused(lambda r: r["theft_registration"]["signatures"].update(
            j3=verified_bonds.sign_theft_registration(
                secret(99), r["theft_registration"]["terms"])))
        # The swapped verifier key: genesis pinned one key, the
        # process signs with another, and the engine -- the
        # independent verifier -- refuses the certificate whole.
        w.system._birth_verifier_secret = secret(62)
        try:
            with self.assertRaises(WiringRefused) as caught:
                w.system.mint(record, w.l1.blocks, w.proof(tx))
            self.assertIn("not pinned", str(caught.exception))
        finally:
            w.system._birth_verifier_secret = secret(61)
        self.assertEqual(w.system.state()["satd_supply_cents"], 0)
        # Nothing was burned by any refusal above.
        out = w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(out["theft_registration"]["coverage_sats"],
                         COVERAGE)
        # Duplicate registration after birth: refused, not
        # renegotiated.
        with self.assertRaises(WiringRefused):
            w.system.register_theft_vault(
                record["theft_registration"]["terms"],
                record["theft_registration"]["signatures"], w.l1.blocks)


if __name__ == "__main__":
    unittest.main()

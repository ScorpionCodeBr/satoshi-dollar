"""The authorized set is presigned CETs, re-derived, or no birth.

Measured before this slice (2026-12-18): the honest test world
itself was born on ``authorized_txids = ["aa" * 32]`` -- every judge
signed a bare txid, and nothing anywhere showed it was a
transaction, spent this lock, or paid anybody the terms promise.
The signatures were real; the set they filtered was a claim.

The oracle is independent of the producer where numbers matter: the
expected settlement at the entry price is stated from the design's
arithmetic below and the leg commitments are re-hashed here, never
read from ``cet_terms``.  Attack transactions may be built with the
producer's own helper -- an attacker can run the honest code too --
but no assertion asks it for the answer.  Labelled emulation: inputs
are unsigned, so this is the committed judge-signed set, not an
adaptor signature.  Grid completeness closed after this file
(GRID_COMPLETENESS_DECISION.md, test_grid_completeness.py); the
worlds here carry the whole 603-outcome grid and these attacks
still have to fail on the re-derivation, not on the count.
Test keys only.
"""

import copy
import hashlib
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import engine_wiring  # noqa: E402,F401  (sets the engine path)
import signed_intents  # noqa: E402
import verified_bonds  # noqa: E402
from bridge import escrow_commitment  # noqa: E402
from chains import canonical, decode_tx, encode_tx, item_id  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_wiring import (  # noqa: E402
    JUDGE_SECRETS, MINT, PRICE, World, buffer_for, exposure_for, secret)

EXPOSURE = exposure_for(MINT, buffer_for(), PRICE)      # 2,000,580


def leg_commitment(tag, vault):
    return hashlib.sha256(tag + canonical({"vault_id": vault})).hexdigest()


def resign_terms(record):
    """Every shard judge signs the mutated terms: the refusal below
    must then be the re-derivation's, never a stale signature's."""
    terms = record["theft_registration"]["terms"]
    record["theft_registration"]["signatures"] = {
        j: verified_bonds.sign_theft_registration(JUDGE_SECRETS[j], terms)
        for j in ("j1", "j2", "j3")}


class HonestPresignedTests(unittest.TestCase):

    def test_born_on_rederived_cets_and_a_cet_is_not_a_theft(self):
        w = World()
        out, record, _ = w.mint()
        bundle = record["theft_registration"]
        self.assertEqual(
            out["theft_registration"]["authorized_txids"],
            sorted({item_id(bytes.fromhex(e["tx"]))
                    for e in bundle["presigned"]}))
        # The entry-price CET, from the arithmetic alone: exposure
        # 2,000,580, fee 212, holder floor(M/P1) = 1,000,000, buffer
        # 580 of which 20% (116) to the fund, the hedge provider's
        # 999,788 leg and 464 fee as one output.  Conservation exact.
        # Outcome 101 is the entry price: 10,000 bps is core step
        # 100 of 50 bps from 5,000, plus the tail-low index.
        entry = bundle["presigned"][101]
        self.assertEqual(entry["outcome"], 101)
        tx = decode_tx(bytes.fromhex(entry["tx"]))
        vault = record["vault_id"]
        txid, vout = record["outpoint"].rsplit(":", 1)
        self.assertEqual(tx["kind"], "escrow")
        self.assertEqual(tx["inputs"], [[txid, int(vout)]])
        self.assertEqual(tx["data"], {})
        self.assertEqual(tx["outputs"], [
            {"sats": 1_000_000, "script": "satd-escrow-v2",
             "commitment": escrow_commitment(vault, MINT)},
            {"sats": 1_000_252, "script": "satd-hp-leg-v2",
             "commitment": leg_commitment(
                 b"satd-wired-hp-leg-v1\x00", vault)},
            {"sats": 116, "script": "satd-fund-leg-v2",
             "commitment": leg_commitment(
                 b"satd-wired-fund-leg-v1\x00", vault)}])
        self.assertEqual(sum(o["sats"] for o in tx["outputs"]) + 212,
                         EXPOSURE)
        # The CET lands, buried, witness-signed by a threshold, and
        # presented as a theft: the set the judges signed at birth is
        # what refuses it, bonds untouched.
        raw = bytes.fromhex(entry["tx"])
        w.l1.add_block([raw], timestamp=w._next_ts())
        for _ in range(5):
            w.l1.add_block(timestamp=w._next_ts())
        now = w.l1.blocks[-1]["header"]["timestamp"]
        with self.assertRaises(WiringRefused) as caught:
            w.system.present_theft_proof(
                vault, item_id(raw),
                {j: verified_bonds.sign_theft_spend(
                    JUDGE_SECRETS[j], raw.hex()) for j in ("j1", "j2")},
                w.l1.blocks, w.tribunal_blocks(),
                signed_intents.account_for_secret(secret(53)),
                PRICE, PRICE, now)
        self.assertIn("authorized set", str(caught.exception))
        self.assertEqual(w.system.state()["issuance"]["state"], "NORMAL")


class AdversarialPresignedTests(unittest.TestCase):

    def test_bare_moved_replayed_or_hostile_sets_birth_nothing(self):
        w = World()
        record, tx = w.prepare()

        def refused(mutate, needle=None):
            bad = copy.deepcopy(record)
            mutate(bad)
            start = time.time()
            with self.assertRaises(WiringRefused) as caught:
                w.system.mint(bad, w.l1.blocks, w.proof(tx))
            # Every refusal here is shape or re-derivation, before
            # any chain is hashed: seconds would mean the ceiling
            # sits behind the expensive path.
            self.assertLess(time.time() - start, 2.0)
            if needle:
                self.assertIn(needle, str(caught.exception))
            self.assertEqual(w.system.state()["satd_supply_cents"], 0)
            self.assertEqual(w.system.next_seq, 1)

        bundle = lambda r: r["theft_registration"]  # noqa: E731

        # The measured defect, judges and all: every judge re-signs
        # terms naming a bare txid in place of one true CET.
        def bare(r):
            txids = bundle(r)["terms"]["authorized_txids"]
            bundle(r)["terms"]["authorized_txids"] = sorted(
                ["aa" * 32] + txids[1:])
            resign_terms(r)
        refused(bare, "not exactly")

        # One satoshi moved from the holder, terms re-signed over
        # the moved transaction's own txid.
        def moved(r):
            e = bundle(r)["presigned"][101]
            decoded = decode_tx(bytes.fromhex(e["tx"]))
            decoded["outputs"][0]["sats"] -= 1
            decoded["outputs"][1]["sats"] += 1
            raw = encode_tx(decoded["kind"],
                            [tuple(i) for i in decoded["inputs"]],
                            decoded["outputs"])
            bundle(r)["terms"]["authorized_txids"] = sorted(
                {item_id(raw)} | {item_id(bytes.fromhex(x["tx"]))
                                  for x in bundle(r)["presigned"]
                                  if x is not e})
            e["tx"] = raw.hex()
            resign_terms(r)
        refused(moved, "not the CET")

        # Replay: another vault's CET over another lock, and this
        # vault's neighbouring CET under the entry outcome.
        def replay(r):
            other = dict(r, vault_id="ff" * 32,
                         outpoint="ee" * 32 + ":0")
            bundle(r)["presigned"][101]["tx"] = \
                w.system.birth_presigned_set(other)[101]["tx"]
        refused(replay, "not the CET")
        refused(lambda r: bundle(r)["presigned"][101].update(
            tx=bundle(r)["presigned"][102]["tx"]), "not the CET")

        # A tail carried twice displaces the outcome it replaced.
        refused(lambda r: bundle(r)["presigned"].__setitem__(
            1, dict(bundle(r)["presigned"][0])), "twice")

        # Shape and hostile cost, by bound and length: the old
        # records, no set, a set past the grid, a 200,000-digit
        # outcome, a payload transaction, unsorted and duplicate
        # outcomes, a missing judge and an unpinned fourth signer.
        refused(lambda r: r.update(version=4), "version 6")
        refused(lambda r: r.update(version=5), "version 6")
        refused(lambda r: bundle(r).pop("presigned"))
        refused(lambda r: bundle(r).update(
            presigned=bundle(r)["presigned"] * 10_000), "extra")
        refused(lambda r: bundle(r)["presigned"][0].update(
            outcome=10 ** 200_000), "off the")
        refused(lambda r: bundle(r)["presigned"][0].update(
            tx="ab" * 100_000), "bounded")
        refused(lambda r: bundle(r)["presigned"].reverse(),
                "index order")
        refused(lambda r: bundle(r)["presigned"][1].update(
            outcome=0), "twice")
        refused(lambda r: bundle(r)["signatures"].pop("j3"),
                "every judge")
        refused(lambda r: bundle(r)["signatures"].update(
            j9=bundle(r)["signatures"]["j1"]), "every judge")
        refused(lambda r: bundle(r)["presigned"][0].update(tx="zz" * 10),
                "not the CET")

        # Nothing was burned by any refusal above.
        out = w.system.mint(record, w.l1.blocks, w.proof(tx))
        # 603 outcomes, tail-high clamping to the 8.0x
        # transaction: 602 distinct, the guarded vault's count.
        self.assertEqual(len(out["theft_registration"]
                             ["authorized_txids"]), 602)


if __name__ == "__main__":
    unittest.main()

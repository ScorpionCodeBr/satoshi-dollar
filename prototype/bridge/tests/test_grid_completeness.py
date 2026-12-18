"""The presigned set is the whole grid these terms declare, or no birth.

Measured before this slice (2026-12-18): a birth carrying one true
CET at the entry price, every judge's signature over its one txid,
was accepted whole -- version 5 re-derived every CET presented and
demanded no grid, so 602 outcomes had no presigned settlement and
an unbooked legitimate exit at any of them was indistinguishable
from a theft.  A true set and an insufficient grid; this file is
the second half (GRID_COMPLETENESS_DECISION.md).

The oracle never asks the producer for the answer.  The grid
constants are parsed out of the guarded vault's Rust sources, the
603 outcomes are enumerated here from those constants, prices are
pinned as literals at an odd entry price, and the canonical
vault's splits are stated from the arithmetic (exposure 2,000,580,
fee 212, buffer 580).  Attack grids may be built with the
producer's helper -- an attacker can run the honest code too.
Labelled emulation: inputs are unsigned, no adaptor signature, the
continuous settlement path unchanged.  Test keys only.
"""

import copy
import os
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import cet_terms  # noqa: E402
import engine_wiring  # noqa: E402,F401  (sets the engine path)
from chains import decode_tx, item_id  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_wiring import MINT, PRICE, World  # noqa: E402
from test_presigned_set import resign_terms  # noqa: E402

_RUST = os.path.join(os.path.dirname(__file__), "..", "..",
                     "satd-vault", "src")
VAULT, LOCK = "aa" * 32, "bb" * 32 + ":0"
TOTAL = 2_000_580        # ceil((2*100,000 + 58) * 1e8 / 10,000,000)


def rust_constant(filename, name):
    with open(os.path.join(_RUST, filename)) as fh:
        match = re.search(rf"pub const {name}: \w+ = ([\d_]+);",
                          fh.read())
    assert match, (filename, name)
    return int(match.group(1).replace("_", ""))


def expected_outcomes():
    """The grid, enumerated here from the Rust constants alone."""
    low = rust_constant("terms.rs", "RANGE_MIN_BPS")
    step = rust_constant("cet.rs", "CET_STEP_BPS")
    core = rust_constant("cet.rs", "CET_COUNT")
    high = rust_constant("guarded.rs", "RANGE_V2_MAX_BPS")
    upper = rust_constant("guarded.rs", "UPPER_STEP_BPS")
    grid = [low + k * step for k in range(core)]
    bps = grid[-1] + upper
    while bps <= high:
        grid.append(bps)
        bps += upper
    return ([(0, "tail_low", low)]
            + [(i + 1, "grid", b) for i, b in enumerate(grid)]
            + [(len(grid) + 1, "tail_high", high)])


class GridTermsTests(unittest.TestCase):

    def test_the_grid_is_the_guarded_vaults_constant_for_constant(self):
        self.assertEqual(cet_terms.OUTCOME_V2_COUNT,
                         rust_constant("guarded.rs", "OUTCOME_V2_COUNT"))
        outcomes = cet_terms.grid_outcomes(PRICE)
        self.assertEqual(
            [(o["index"], o["kind"], o["price_bps"]) for o in outcomes],
            expected_outcomes())
        # Counted by hand: 301 core (0.5x-2.0x at 50 bps), 300 upper
        # (2.02x-8.0x at 200 bps), two tails.  No gap, no overlap.
        bps = [o["price_bps"] for o in outcomes[1:-1]]
        self.assertEqual((len(outcomes), len(bps)), (603, 601))
        self.assertEqual(bps[:3] + bps[299:303] + bps[-1:],
                         [5_000, 5_050, 5_100, 19_950, 20_000, 20_200,
                          20_400, 80_000])
        self.assertEqual(bps, sorted(set(bps)))
        # Prices pinned as literals at an odd entry price, the
        # guarded vault's rounding (P0*bps + 5000) // 10000: a
        # floor or a ceiling here would name another price.
        odd = cet_terms.grid_outcomes(10_000_001)
        self.assertEqual(
            {o["price_bps"]: o["price_cents"] for o in odd
             if o["price_bps"] in (5_050, 20_200, 80_000)},
            {5_050: 5_050_001, 20_200: 20_200_002, 80_000: 80_000_008})

    def test_canonical_splits_tails_and_conservation(self):
        built = cet_terms.presigned_grid_txs(VAULT, MINT, PRICE,
                                             TOTAL, LOCK)
        self.assertEqual(len(built), 603)
        sats = lambda i: [o["sats"] for o in  # noqa: E731
                          decode_tx(built[i][1])["outputs"]]
        # From the arithmetic alone.  Tail-low: the holder takes the
        # whole net 2,000,580 - 212, buffer subordinated, one
        # output.  Floor step: holder 2,000,000, of the 368 left
        # after the fee the buffer pays 73 fund (20% floored) and
        # 295 hedge provider -- the declared 368-satoshi
        # discontinuity at the floor, measured, not smuggled.
        self.assertEqual(sats(0), [2_000_368])
        self.assertEqual(sats(1), [2_000_000, 295, 73])
        self.assertEqual(sats(101), [1_000_000, 1_000_252, 116])
        # 8.0x: holder floor(100,000*1e8/80,000,000) = 125,000,
        # buffer 580 whole (116 fund), the rest the hedge provider.
        self.assertEqual(sats(601), [125_000, 1_875_252, 116])
        self.assertEqual(built[602][1], built[601][1])   # the clamp
        self.assertEqual(len({tx for _, tx in built}), 602)
        for _, raw in built:
            tx = decode_tx(raw)
            self.assertEqual(tx["inputs"], [["bb" * 32, 0]])
            self.assertEqual(sum(o["sats"] for o in tx["outputs"]) + 212,
                             TOTAL)
            self.assertGreaterEqual(tx["outputs"][0]["sats"], 1)

    def test_small_vault_coincides_and_impossible_terms_refuse(self):
        # A small vault's adjacent upper steps derive one
        # transaction: outcomes stay 603, distinct honestly fewer,
        # and completeness is over outcomes, never a txid count a
        # small vault could not reach.
        built = cet_terms.presigned_grid_txs(VAULT, 200, PRICE, 4_010,
                                             LOCK)
        self.assertEqual(len(built), 603)
        self.assertLess(len({tx for _, tx in built}), 602)
        # A buffer dwarfing the mint: the 8.0x holder share is zero
        # satoshis, no CET the chain could carry exists, refused by
        # name instead of presigning a zero output.
        with self.assertRaises(cet_terms.CetRefused) as caught:
            cet_terms.presigned_grid_txs(VAULT, 1, 100_000_000,
                                         100_000, LOCK)
        self.assertIn("zero satoshis", str(caught.exception))
        # Past the ceiling, and a 200,000-digit entry price: by
        # bound, before any arithmetic worth timing.
        start = time.time()
        for price in (10 ** 12 // 8 + 1, 10 ** 200_000, 0, -1, True):
            with self.assertRaises(cet_terms.CetRefused):
                cet_terms.grid_outcomes(price)
        self.assertLess(time.time() - start, 1.0)


class GridBirthTests(unittest.TestCase):

    def test_insufficient_or_foreign_grids_birth_nothing(self):
        w = World()
        record, tx = w.prepare()
        bundle = lambda r: r["theft_registration"]  # noqa: E731

        def refused(mutate, needle):
            bad = copy.deepcopy(record)
            mutate(bad)
            start = time.time()
            with self.assertRaises(WiringRefused) as caught:
                w.system.mint(bad, w.l1.blocks, w.proof(tx))
            self.assertLess(time.time() - start, 2.0)
            self.assertIn(needle, str(caught.exception))
            self.assertEqual(w.system.state()["satd_supply_cents"], 0)
            self.assertEqual(w.system.next_seq, 1)

        def subset(indices):
            def mutate(r):
                keep = [bundle(r)["presigned"][i] for i in indices]
                bundle(r)["presigned"] = keep
                bundle(r)["terms"]["authorized_txids"] = sorted(
                    {item_id(bytes.fromhex(e["tx"])) for e in keep})
                resign_terms(r)
            return mutate

        # The measured regression, judges and all: the one true CET
        # version 5 accepted, and the three-outcome test set.
        refused(subset([101]), "incomplete")
        refused(subset([1, 101, 301]), "incomplete")
        # Each absence by name, terms re-signed so no stale
        # signature does the refusing: both tails, one core step,
        # the whole upper band, the core-only grid of the old shape.
        refused(subset(list(range(1, 603))), "tail-low")
        refused(subset(list(range(602))), "tail-high")
        refused(subset([i for i in range(603) if i != 150]),
                "grid outcome 150")
        refused(subset(list(range(302)) + [602]), "grid outcome 302")
        refused(subset(list(range(302))), "incomplete")
        refused(subset([]), "1 to 603")
        # Extra, off-grid and duplicate.
        refused(lambda r: bundle(r)["presigned"].append(
            dict(bundle(r)["presigned"][0])), "extra")
        refused(lambda r: bundle(r)["presigned"][602].update(
            outcome=603), "off the")
        refused(lambda r: bundle(r)["presigned"][300].update(
            outcome=299), "twice")
        # Whole grids, somebody else's: another entry price's and
        # another vault's, each internally true.
        for foreign in (dict(record, price_cents_per_btc=PRICE * 2),
                        dict(record, vault_id="ff" * 32)):
            grid = w.system.birth_presigned_set(foreign)
            refused(lambda r, g=grid: bundle(r).update(presigned=g),
                    "not the CET")
        # A bare txid beside the whole true grid, re-signed; and a
        # signed set past the grid's own ceiling, by length.
        def bare_beside(r):
            bundle(r)["terms"]["authorized_txids"] = sorted(
                bundle(r)["terms"]["authorized_txids"] + ["aa" * 32])
            resign_terms(r)
        refused(bare_beside, "not exactly")
        refused(lambda r: bundle(r)["terms"].update(
            authorized_txids=sorted(
                bundle(r)["terms"]["authorized_txids"]
                + ["aa" * 32, "ab" * 32])), "1 to 603")
        # Hostile shape stays a length check: 100,000 entries.
        refused(lambda r: bundle(r).update(
            presigned=bundle(r)["presigned"][:1] * 100_000), "extra")
        # An entry price with no grid, 200,000 digits and all:
        # refused by bound before the terms hash formats it.
        refused(lambda r: r.update(
            price_cents_per_btc=10 ** 200_000), "no presigned grid")

        # Nothing was burned; the honest grid births, and the two
        # other doors demand the same whole grid.
        out = w.system.mint(record, w.l1.blocks, w.proof(tx))
        vault = record["vault_id"]
        self.assertEqual(len(out["theft_registration"]
                             ["authorized_txids"]), 602)
        terms = copy.deepcopy(record["theft_registration"]["terms"])
        terms["authorized_txids"] = terms["authorized_txids"][:1]
        with self.assertRaises(WiringRefused) as caught:
            w.system.register_theft_vault(
                terms, record["theft_registration"]["signatures"],
                w.l1.blocks)
        self.assertIn("whole 603-outcome", str(caught.exception))
        with self.assertRaises(WiringRefused):
            w.system.register_theft_vault(
                dict(terms, vault_id="ff" * 32), {}, w.l1.blocks)
        # A store edited down to one true CET does not resume: the
        # loader choke point re-derives the grid from the stored
        # terms (the registration is poked directly because a
        # signed store cannot be edited into this shape honestly).
        registrations = w.system._ledger._coverage.theft_registrations
        whole = registrations[vault]["authorized_txids"]
        registrations[vault]["authorized_txids"] = whole[:1]
        try:
            with self.assertRaises(WiringRefused) as caught:
                w.system._check_bond_certificates()
            self.assertIn("whole", str(caught.exception))
        finally:
            registrations[vault]["authorized_txids"] = whole
        w.system._check_bond_certificates()   # the whole grid resumes


class HostileOutpoint(unittest.TestCase):
    def test_giant_or_unlandable_vout_is_refused_by_name(self):
        # Integration adversarial pass, 2026-12-18: a 5,000-digit
        # vout reached int() and crashed with a plain ValueError
        # past every CetRefused handler; decode_tx also accepts no
        # vout past 10,000 and no non-hex txid.
        for bad in ("bb" * 32 + ":" + "9" * 5000,
                    "bb" * 32 + ":10001",
                    "zz" * 32 + ":0",
                    "bb" * 32 + ":\u0661"):
            with self.assertRaises(cet_terms.CetRefused):
                cet_terms.presigned_grid_txs(
                    VAULT, MINT, PRICE, TOTAL, bad)
        whole = cet_terms.presigned_grid_txs(
            VAULT, MINT, PRICE, TOTAL, LOCK)
        self.assertEqual(len(whole), 603)


if __name__ == "__main__":
    unittest.main()

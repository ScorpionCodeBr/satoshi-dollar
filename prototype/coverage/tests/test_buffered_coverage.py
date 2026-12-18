"""Buffered whole-bundle verifier tests.

Oracle discipline: the form's source is the Rust
(``satd-vault/src/buffered.rs``), so the constants and the published
payout vectors are PARSED OUT OF THAT FILE here and this module is
locked to them -- a test that recomputed the Python formula would
prove only that the formula equals itself.  Where the Rust publishes
no vector, the checks are independent properties read back from the
submitted bytes with the funding verifier's own parser
(``verify_funding.parse_tx``, which imports nothing from here):
exact conservation, dust, script order, monotonicity, tail
behaviour, distinctness by enumeration.  Adaptor points and
signatures are labelled hash doubles; cryptographic verification is
Rust's, still item 2, and nothing here claims it.
"""
import hashlib, re, sys, unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "funding"))
import buffered_coverage as bc, combined_coverage as cc, verify_funding as vf

RUST = HERE.parent.parent / "satd-vault" / "src"
BUFFERED = (RUST / "buffered.rs").read_text()
GUARDED = (RUST / "guarded.rs").read_text()
TERMS = (RUST / "terms.rs").read_text()

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

P2TR = lambda s: b"\x51\x20" + H(s)
SCRIPTS = bc.SettlementScripts(P2TR("holder-escrow"), P2TR("hp-leg-escrow"),
                               P2TR("hp-fee"), P2TR("fund"))
FUNDING = H("funding-tx").hex()
FEE = 1_000  # the Rust tests' FEE
CANONICAL = bc.BufferedTerms(p0_cents=9_000_000, mint_cents=1_000_000,
                             buffer_sats=6_393)
CETS = bc.expected_cets(CANONICAL, SCRIPTS, FEE, FUNDING, 0)
PAIRS = tuple((c.outcome_index, c.raw) for c in CETS)

GUARDS = (1, 2, 3, 4, 5)
def _entry(subset, idx):
    point = b"\x02" + H("point", subset, idx)
    sig = lambda g: (H("guard", g, subset, idx, point)
                     + H("x", g, subset, idx) + H("y", g))[:65]
    return cc.BundleEntry(tuple(subset), idx, point, GUARDS,
                          tuple(sig(g) for g in GUARDS))
ENTRIES = tuple(_entry(s, i) for s, i in cc.expected_entries())

def rust_vectors():
    block = re.search(r"PYTHON_VECTORS[^=]*=\s*\[(.*?)\];", BUFFERED, re.S)
    return [tuple(int(n.replace("_", "")) for n in row.split(","))
            for row in re.findall(r"\(([\d_, ]+)\)", block.group(1))]

class RustOracle(unittest.TestCase):
    def test_constants_pinned_to_rust(self):
        self.assertIn("FUND_SHARE_STABILITY_BPS: u64 = 2_000", BUFFERED)
        self.assertIn("MIN_BUFFER_PAID_FOR_FUND_SATS: u64 = 1_655", BUFFERED)
        self.assertIn("ANCHOR_SATS: u64 = 240", GUARDED)
        self.assertIn("P2TR_DUST_SATS: u64 = 330", TERMS)
        self.assertIn("Sequence(0xFFFF_FFFE)", GUARDED)
        self.assertIn("(terms.p0_cents as u128 * bps as u128 + 5_000) / 10_000",
                      GUARDED)
        self.assertEqual((bc.FUND_SHARE_STABILITY_BPS,
                          bc.MIN_BUFFER_PAID_FOR_FUND_SATS, bc.ANCHOR_SATS,
                          bc.P2TR_DUST_SATS, bc.CET_SEQUENCE),
                         (2_000, 1_655, 240, 330, 0xFFFF_FFFE))
    def test_canonical_terms_are_the_rust_fixture(self):
        # guarded.rs fixture: P0 9,000,000, mint 1,000,000; buffered.rs
        # canonical(): buffer 6,393 at 3%/yr 7 days, total 22,228,615.
        self.assertIn("VaultTerms::new(u, h, 9_000_000, 1_000_000", GUARDED)
        self.assertIn("assert_eq!(buffer, 6_393)", BUFFERED)
        self.assertIn("assert_eq!(bt.total_sats(), 22_228_615)", BUFFERED)
        self.assertEqual(bc.stability_buffer_sats(11_111_111, 300, 7), 6_393)
        self.assertEqual((CANONICAL.collateral_sats, CANONICAL.total_sats),
                         (11_111_111, 22_228_615))
        self.assertIsNone(bc.stability_buffer_sats(0, 300, 7))
        self.assertIsNone(bc.stability_buffer_sats(11_111_111, 300, 0))
        self.assertEqual(bc.stability_buffer_sats(11_111_111, 0, 7), 0)
    def test_published_payout_vectors_bit_for_bit(self):
        vectors = rust_vectors()
        self.assertEqual(len(vectors), 6)  # the Rust table, parsed whole
        for price, holder, leg, fee, fund, short in vectors:
            p = bc.payout_at_price(CANONICAL, price, FEE + bc.ANCHOR_SATS)
            self.assertEqual((p.holder_sats, p.hp_leg_sats, p.hp_fee_sats,
                              p.fund_sats, p.shortfall_sats, p.dust_folded_sats),
                             (holder, leg, fee, fund, short, 0), f"price {price}")
    def test_tail_discontinuity_shapes_and_602(self):
        self.assertIn("tail.holder_sats - floor.holder_sats, 5_153", BUFFERED)
        self.assertIn("[(2, 1), (4, 1), (5, 601)]", BUFFERED)
        self.assertIn("assert_eq!(txids.len(), 602)", BUFFERED)
        tail, floor = CETS[0].payout, CETS[1].payout
        self.assertEqual((tail.holder_sats, tail.hp_leg_sats,
                          tail.hp_fee_sats, tail.fund_sats),
                         (22_227_375, 0, 0, 0))
        self.assertEqual(tail.holder_sats - floor.holder_sats, 5_153)
        self.assertEqual(floor.hp_fee_sats + floor.fund_sats, 5_153)
        shapes = {}
        for c in CETS: shapes[len(c.outputs)] = shapes.get(len(c.outputs), 0) + 1
        self.assertEqual(shapes, {2: 1, 4: 1, 5: 601})
        self.assertEqual(len({c.raw for c in CETS}), 602)
        self.assertEqual(len({c.txid_hex for c in CETS}), 602)
        # Only tail-high repeats a grid transaction; tail-low does not.
        self.assertEqual(CETS[602].raw, CETS[601].raw)
        self.assertNotEqual(CETS[0].raw, CETS[1].raw)
    def test_dust_and_minimum_vault_vectors(self):
        self.assertIn("(11_111_211, 0, 0, 100)",
                      re.sub(r"\s+", " ", BUFFERED))
        t100 = replace(CANONICAL, buffer_sats=100)
        p = bc.payout_at_price(t100, 9_000_000, FEE + bc.ANCHOR_SATS)
        self.assertEqual((p.holder_sats, p.hp_fee_sats, p.fund_sats,
                          p.dust_folded_sats), (11_111_211, 0, 0, 100))
        for buffer, fund in ((1_654, 0), (1_655, 331)):
            p = bc.payout_at_price(replace(CANONICAL, buffer_sats=buffer),
                                   9_000_000, FEE + bc.ANCHOR_SATS)
            self.assertEqual(p.fund_sats, fund, f"buffer {buffer}")
        self.assertIn("assert_eq!(c, 2_874_810)", BUFFERED)
        c = 1
        while bc.stability_buffer_sats(c, 300, 7) < 1_655: c += 1_000
        while bc.stability_buffer_sats(c - 1, 300, 7) >= 1_655: c -= 1
        self.assertEqual(c, 2_874_810)
        # Zero buffer settles holder + HP leg + anchor, as in Rust --
        # and the buffered bundle verifier still refuses the label.
        zero = bc.expected_cets(replace(CANONICAL, buffer_sats=0),
                                SCRIPTS, FEE, FUNDING, 0)
        peg = zero[cc.outcome_for_price(9_000_000, 9_900_000).index]
        self.assertEqual(len(peg.outputs), 3)
        with self.assertRaisesRegex(bc.BufferedBundleError, "unbuffered"):
            bc.verify_buffered_cets(replace(CANONICAL, buffer_sats=0), SCRIPTS,
                                    FEE, FUNDING, 0,
                                    tuple((c.outcome_index, c.raw) for c in zero))

class PropertiesFromTheBytes(unittest.TestCase):
    def test_all_603_conserve_in_submitted_bytes(self):
        # Independent parser; the payout formula is not consulted.
        for index, raw in PAIRS:
            tx = vf.parse_tx(raw)
            self.assertEqual((tx["version"], tx["locktime"]), (2, 0))
            self.assertEqual([(i["txid"], i["vout"], i["script_sig"],
                               i["sequence"]) for i in tx["inputs"]],
                             [(FUNDING, 0, b"", 0xFFFF_FFFE)])
            self.assertEqual(sum(v for v, _ in tx["outputs"]) + FEE,
                             CANONICAL.total_sats, f"outcome {index}")
            self.assertEqual(tx["outputs"][0][1], SCRIPTS.holder_escrow)
            self.assertEqual(tx["outputs"][-1], (240, bytes.fromhex("51024e73")))
            self.assertTrue(all(v > 330 for v, _ in tx["outputs"][:-1]))
            scripts = [s for _, s in tx["outputs"][:-1]]
            self.assertEqual(scripts, [s for s in SCRIPTS.ordered()
                                       if s in scripts])  # Rust order
    def test_monotonicity_and_tails(self):
        holder = [c.payout.holder_sats for c in CETS]
        grid = holder[1:602]
        self.assertTrue(all(a > b for a, b in zip(grid, grid[1:])),
                        "holder strictly falls as the grid price rises")
        self.assertGreater(holder[0], grid[0])       # declared discontinuity
        self.assertEqual(holder[602], grid[-1])      # 8.0x clamp
    def test_dust_sweep_near_the_floor_conserves(self):
        found, price = False, 4_500_000
        while price < 4_600_000:
            p = bc.payout_at_price(CANONICAL, price, FEE + bc.ANCHOR_SATS)
            self.assertEqual(p.holder_sats + p.hp_leg_sats + p.hp_fee_sats
                             + p.fund_sats + FEE + bc.ANCHOR_SATS,
                             CANONICAL.total_sats)
            found = found or p.dust_folded_sats > 0
            price += 137
        self.assertTrue(found, "the sweep must cross a dust HP leg")
    def test_other_terms_verify_whole_and_dust_is_reported(self):
        for p0, mint, rate, days, fee in ((12_345_600, 5_000_000, 450, 7, 500),
                                          (6_700_000, 250_000, 300, 14, 438)):
            buf = bc.stability_buffer_sats(mint * 10**8 // p0, rate, days)
            t = bc.BufferedTerms(p0, mint, buf)
            pairs = tuple((c.outcome_index, c.raw)
                          for c in bc.expected_cets(t, SCRIPTS, fee, FUNDING, 0))
            s = bc.verify_buffered_cets(t, SCRIPTS, fee, FUNDING, 0, pairs)
            self.assertEqual((s["cet_outcomes"], s["distinct_cet_transactions"],
                              s["vault_sats"]), (603, 602, t.total_sats))
        # A 5,000-sat fee leaves the floor fund share dust (230 sats):
        # folded to the holder and reported, bundle still 602.
        pairs = tuple((c.outcome_index, c.raw) for c in
                      bc.expected_cets(CANONICAL, SCRIPTS, 5_000, FUNDING, 0))
        s = bc.verify_buffered_cets(CANONICAL, SCRIPTS, 5_000, FUNDING, 0, pairs)
        self.assertEqual(s["dust_folded_sats_total"], 230)
        self.assertEqual(len(vf.parse_tx(pairs[1][1])["outputs"]), 3)

class WholeBundleAndAttacks(unittest.TestCase):
    def test_whole_bundle_summary(self):
        s = bc.verify_buffered_bundle(ENTRIES, CANONICAL, SCRIPTS, FEE,
                                      FUNDING, 0, PAIRS)
        self.assertEqual((s["entries"], s["subsets"], s["outcomes"],
                          s["guard_signatures"], s["cet_outcomes"],
                          s["distinct_cet_transactions"], s["vault_sats"]),
                         (12_663, 21, 603, 63_315, 603, 602, 22_228_615))
        self.assertEqual(s["output_shapes"], {2: 1, 4: 1, 5: 601})
        self.assertEqual(len(s["cet_txids_hex"]), 602)
        self.assertEqual(s["cet_txid_by_outcome"][602],
                         s["cet_txid_by_outcome"][601])
    def refuse_cets(self, pairs, **kw):
        args = dict(terms=CANONICAL, scripts=SCRIPTS, fee=FEE,
                    txid=FUNDING, vout=0); args.update(kw)
        with self.assertRaises(bc.BufferedBundleError):
            bc.verify_buffered_cets(args["terms"], args["scripts"], args["fee"],
                                    args["txid"], args["vout"], pairs)
    def test_missing_duplicate_off_grid_swapped(self):
        self.refuse_cets(PAIRS[1:])                       # no tail-low
        self.refuse_cets(PAIRS[:-1])                      # no tail-high
        self.refuse_cets(PAIRS[:300] + PAIRS[301:])       # one grid step
        self.refuse_cets(PAIRS + PAIRS[:1])               # duplicate index
        self.refuse_cets(PAIRS + ((603, PAIRS[0][1]),))   # off the grid
        self.refuse_cets(PAIRS + ((-1, PAIRS[0][1]),))
        swapped = list(PAIRS)
        swapped[100] = (100, PAIRS[101][1]); swapped[101] = (101, PAIRS[100][1])
        self.refuse_cets(tuple(swapped))                  # right set, wrong map
        # The unbuffered habit: tail-low replaced by the floor step.
        self.refuse_cets(((0, PAIRS[1][1]),) + PAIRS[1:])
    def test_one_satoshi_tampering(self):
        raw = bytearray(PAIRS[300][1])
        at = 4 + 1 + 41 + 1  # first output value
        raw[at] ^= 1
        self.refuse_cets(PAIRS[:300] + ((300, bytes(raw)),) + PAIRS[301:])
        # Conserving theft: one satoshi holder -> HP leg.  Rebuilt by
        # hand from the parsed bytes, not through the module.
        tx = vf.parse_tx(PAIRS[300][1])
        outs = list(tx["outputs"])
        outs[0] = (outs[0][0] - 1, outs[0][1])
        outs[1] = (outs[1][0] + 1, outs[1][1])
        b = bytearray((2).to_bytes(4, "little") + b"\x01"
                      + bytes.fromhex(FUNDING)[::-1] + (0).to_bytes(4, "little")
                      + b"\x00" + (0xFFFF_FFFE).to_bytes(4, "little")
                      + bytes([len(outs)]))
        for v, s in outs:
            b += v.to_bytes(8, "little") + bytes([len(s)]) + s
        b += (0).to_bytes(4, "little")
        self.assertEqual(sum(v for v, _ in outs) + FEE, CANONICAL.total_sats)
        self.refuse_cets(PAIRS[:300] + ((300, bytes(b)),) + PAIRS[301:])
        # Fund script quietly swapped for an attacker script, same values.
        outs = list(tx["outputs"]); outs[3] = (outs[3][0], P2TR("attacker"))
        b2 = bytearray(b[:4 + 1 + 41 + 1])
        for v, s in outs:
            b2 += v.to_bytes(8, "little") + bytes([len(s)]) + s
        b2 += (0).to_bytes(4, "little")
        self.refuse_cets(PAIRS[:300] + ((300, bytes(b2)),) + PAIRS[301:])
        self.refuse_cets(PAIRS[:300] + ((300, PAIRS[300][1] + b"\x00"),)
                         + PAIRS[301:])                   # trailing
        self.refuse_cets(PAIRS[:300] + ((300, PAIRS[300][1][:-1]),)
                         + PAIRS[301:])                   # truncated
    def test_wrong_terms_fee_outpoint_and_collapse_gate(self):
        self.refuse_cets(PAIRS, fee=FEE + 1)
        self.refuse_cets(PAIRS, txid=H("other-funding").hex())
        self.refuse_cets(PAIRS, vout=1)
        self.refuse_cets(PAIRS, terms=replace(CANONICAL, buffer_sats=6_394))
        # Fee eats the buffer: floor collapses into tail-low, 601.
        fat = tuple((c.outcome_index, c.raw) for c in
                    bc.expected_cets(CANONICAL, SCRIPTS, 100_000, FUNDING, 0))
        with self.assertRaisesRegex(bc.BufferedBundleError, "601 distinct"):
            bc.verify_buffered_cets(CANONICAL, SCRIPTS, 100_000, FUNDING, 0, fat)
        # One-sat buffer folds to dust everywhere: also not 602.
        tiny_t = replace(CANONICAL, buffer_sats=1)
        tiny = tuple((c.outcome_index, c.raw) for c in
                     bc.expected_cets(tiny_t, SCRIPTS, FEE, FUNDING, 0))
        with self.assertRaisesRegex(bc.BufferedBundleError, "distinct"):
            bc.verify_buffered_cets(tiny_t, SCRIPTS, FEE, FUNDING, 0, tiny)
        with self.assertRaises(bc.BufferedBundleError):
            bc.SettlementScripts(SCRIPTS.holder_escrow, SCRIPTS.hp_leg_escrow,
                                 SCRIPTS.hp_fee, SCRIPTS.hp_fee)  # fund == HP fee
        with self.assertRaises(bc.BufferedBundleError):
            bc.SettlementScripts(SCRIPTS.holder_escrow, SCRIPTS.hp_leg_escrow,
                                 SCRIPTS.hp_fee, b"\x6a")
        with self.assertRaises(bc.BufferedBundleError):
            bc.BufferedTerms(9_000_000, 100, 6_393)       # dust grid
        with self.assertRaises(bc.BufferedBundleError):
            bc.BufferedTerms(9_000_000, 1_000_000, 2**63)  # past supply
    def test_adaptor_side_still_refused_whole(self):
        for entries in (tuple(e for e in ENTRIES if e.subset != ENTRIES[0].subset),
                        tuple(e for e in ENTRIES if e.outcome_index != 0),
                        tuple(e for e in ENTRIES if e.outcome_index != 602),
                        ENTRIES + ENTRIES[:1]):
            with self.assertRaises(cc.CoverageBundleError):
                bc.verify_buffered_bundle(entries, CANONICAL, SCRIPTS, FEE,
                                          FUNDING, 0, PAIRS)

if __name__ == "__main__": unittest.main()

"""Transaction-format parity: agreements pinned, divergences named.

Every honest vector's bytes come from importing the real producer
(or, for Rust, from the bytes its vector example printed, read from
their existing pin).  Agreement tests fail if any parser drifts.
Divergence tests assert the *current* behaviour under its defect
name from TX_FORMAT.md (D1..D11): fixing a defect breaks its test
on purpose, and the fix is finished by updating the test and the
table in the same round -- never by deleting the evidence.  Round
2026-12-18w did exactly that for D1/D2/D3/D4/D5/D7/D8/D11 and the
crash refusals; the residues those fixes did not reach (the
frozen-form parsers, D6/D9/D10) stay asserted under their names.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import oracle as o  # noqa: E402

VECTORS = o.vectors()
MUTATIONS = o.mutations()
REF = o.PARSERS["reference"]
BP = o.PARSERS["regtest.btc_proof.parse_tx"]
CT = o.PARSERS["funding.confirmation_tracking.parse_tx_any"]
VF = o.PARSERS["funding.verify_funding.parse_tx"]
GC = o.PARSERS["coverage.guard_crypto._parse_tx"]
BC = o.PARSERS["coverage.buffered_coverage._parse_outputs"]
WITNESSED = ("cpfp_child_witnessed", "cet_witnessed")


def comparable(shape):
    return (shape["version"], shape["inputs"], shape["outputs"],
            shape["locktime"])


class Agreements(unittest.TestCase):
    def test_every_legacy_vector_parses_identically_everywhere(self):
        # Funding, CET, refund, roll, CPFP child and all four
        # Rust-printed CETs: six parsers, one field-for-field shape.
        for name, (raw, _producer) in VECTORS.items():
            if name in WITNESSED:
                continue
            want = comparable(REF(raw))
            for parser_name, parser in o.PARSERS.items():
                self.assertEqual(comparable(parser(raw)), want,
                                 f"{name} via {parser_name}")

    def test_witnessed_vectors_agree_where_witness_is_read(self):
        for name in WITNESSED:
            raw = VECTORS[name][0]
            want = REF(raw)
            for parser in (BP, CT):
                got = parser(raw)
                self.assertEqual(comparable(got), comparable(want), name)
                self.assertTrue(got["segwit"])
                self.assertEqual(got["txid"], want["txid"], name)
            # The frozen-form parsers refuse witnessed bytes rather
            # than misreading them -- for these shapes (see D6 for
            # the crafted shape one of them does misread).
            for parser_name in o.LEGACY_ONLY:
                status, _ = o.verdict(o.PARSERS[parser_name], raw)
                self.assertEqual(status, "refused",
                                 f"{name} via {parser_name}")

    def test_txid_is_one_number_across_producers_and_parsers(self):
        _terms, plan = o.make_plan()
        raw = VECTORS["funding"][0]
        self.assertEqual(REF(raw)["txid"], plan.txid_hex)
        self.assertEqual(BP(raw)["txid"], plan.txid_hex)
        self.assertEqual(CT(raw)["txid"], plan.txid_hex)
        self.assertEqual(o.ct.txid_of(VECTORS["cpfp_child_witnessed"][0]),
                         REF(VECTORS["cpfp_child"][0])["txid"])
        # The pre-broadcast CLI parser agrees on a witnessed CET.
        cet = VECTORS["cet_witnessed"][0]
        self.assertEqual(o.cli._raw_tx_txid(cet.hex()), REF(cet)["txid"])
        # Roll producer's own txid is the reference txid.
        roll, txid = o.bg.roll_transaction(
            [(plan.txid_hex, 0)], [(2_000_000, o._p2tr("successor")),
                                   (240, bytes.fromhex("51024e73"))], 0)
        self.assertEqual((roll, txid), (VECTORS["roll"][0],
                                        REF(roll)["txid"]))

    def test_rust_bytes_are_the_same_wire_format(self):
        rust = {k: v for k, v in VECTORS.items() if k.startswith("rust_")}
        self.assertGreaterEqual(len(rust), 4)
        for name, (raw, _p) in rust.items():
            t = o.parse_reference(raw)
            self.assertEqual(t["version"], 2, name)
            self.assertFalse(t["segwit"], name)
            self.assertEqual(len(t["inputs"]), 1, name)
            self.assertEqual(t["outputs"][-1],
                             (240, bytes.fromhex("51024e73")), name)
            self.assertEqual(t["stripped"], raw, name)

    def test_trailing_bytes_refused_by_every_parser(self):
        for name, parser in o.PARSERS.items():
            status, _ = o.verdict(parser, MUTATIONS["trailing_bytes"])
            self.assertEqual(status, "refused", name)
        with self.assertRaises(Exception):
            o.cli._raw_tx_txid((VECTORS["cet_witnessed"][0] + b"\x00").hex())

    def test_varint_encoders_agree_inside_their_ranges(self):
        encoders = (o.fv._varint, o.bc._varint, o.ct._varint,
                    o.bp._put_varint, o.bg._varint, o.gc._compact)
        for n in (0, 1, 252, 253, 65_535, 65_536, 1_000_000, 2 ** 32 - 1):
            self.assertEqual(len({e(n) for e in encoders}), 1, n)
        # Only four of the six can write the 8-byte form (D10).
        for e in encoders[:4]:
            self.assertEqual(e(2 ** 32), b"\xff" + (2 ** 32).to_bytes(
                8, "little"))

    def test_bridge_format_is_canonical_json_not_wire(self):
        raw = o.bridge_vector()
        self.assertEqual(o.chains.decode_tx(raw)["kind"], "lock")
        # Duplicate keys, reordered keys and wire bytes all refuse:
        # the emulation has exactly one encoding, just not Bitcoin's.
        dup = (b'{"data":{},"data":{"x":1},"inputs":[],"kind":"lock",'
               b'"outputs":[{"commitment":null,"sats":1,'
               b'"script":"vault"}],"v":1}')
        for bad in (dup, VECTORS["funding"][0]):
            with self.assertRaises(o.chains.ChainError):
                o.chains.decode_tx(bad)
        with self.assertRaises(o.TxFormatError):
            o.parse_reference(raw)

    def test_solidity_source_states_the_strict_rules(self):
        # Source pin, labelled as one: no EVM runs in this suite, so
        # this proves the clauses exist, not that they execute.  The
        # contract's own tests are the execution evidence.
        sol = (o.PROTO / "judges" / "contracts" / "src"
               / "BitcoinSPV.sol").read_text()
        for clause in ('require(raw[pos + 1] == 0x01, "bad segwit flag")',
                       '"non-canonical varint"',
                       'require(pos == raw.length, "trailing bytes after tx")',
                       'require(nIn > 0 && nIn <= raw.length',
                       'require(nOut > 0 && nOut <= raw.length'):
            self.assertIn(clause, sol)


class Divergences(unittest.TestCase):
    """Current behaviour, named.  See TX_FORMAT.md for severity."""


    def test_d1_noncanonical_refused_at_the_owners_bc_reader_residue(self):
        # Fixed 2026-12-18w at the owner: btc_proof refuses long-form
        # varints, so stripped_tx re-encoding is the identity on
        # parsed bytes and no txid is reassigned.  Residue, named:
        # buffered_coverage's reader alone still accepts the long
        # form; exact-byte equality downstream saves its verifier,
        # and that is not the same as a canonical reader.
        raw = MUTATIONS["non_canonical_varint"]
        for parser in (REF, BP, CT, VF, GC):
            self.assertEqual(o.verdict(parser, raw)[0], "refused")
        self.assertEqual(o.verdict(BC, raw)[0], "ok")  # reader alone
        self.assertEqual(BP(VECTORS["funding"][0])["txid"],
                         REF(VECTORS["funding"][0])["txid"])


    def test_d2_cpfp_verifier_refuses_noncanonical_child_end_to_end(self):
        # Fixed 2026-12-18w: the inline reader is canonical, so bent
        # bytes no longer verify as the one honest child.
        _terms, plan = o.make_plan()
        coin = o.fc.BumperInput(o._h("txformat bumper").hex(), 2,
                                200_000, o._p2wpkh("bumper"))
        child = o.fc.build_anchor_cpfp(plan, (coin,), o._p2wpkh("back"),
                                       50_000)
        bent = child.raw[:4] + b"\xfd\x02\x00" + child.raw[5:]
        with self.assertRaisesRegex(o.fv.FundingError, "non-canonical"):
            o.fc.verify_anchor_cpfp(plan, bent, (coin,),
                                    o._p2wpkh("back"), 50_000)
        summary = o.fc.verify_anchor_cpfp(plan, child.raw, (coin,),
                                          o._p2wpkh("back"), 50_000)
        self.assertEqual(summary["child_txid_hex"], child.txid_hex)
        self.assertEqual(o.verdict(REF, bent)[0], "refused")


    def test_d3_segwit_flag_is_exactly_one_everywhere_it_is_read(self):
        # Fixed 2026-12-18w: btc_proof joins tracker, CLI and
        # Solidity in requiring flag exactly 1.
        for parser in (REF, BP, CT):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["segwit_flag_2"])[0],
                "refused")


    def test_d4_anchor_child_broadcasts_only_when_declared(self):
        # Settled by layering 2026-12-18w: the P2A anchor input is
        # empty by design and the bytes do not show the previous
        # output, so signature material is caller policy for exactly
        # one declared, exactly-empty input.  Undeclared still
        # refuses as an unsigned draft; declared names the same txid
        # as the reference.  The declaration is not proof the coin
        # is an anchor -- the node judges that.
        raw = VECTORS["cpfp_child_witnessed"][0]
        self.assertEqual(REF(raw)["txid"], CT(raw)["txid"])
        with self.assertRaises(Exception) as caught:
            o.cli._raw_tx_txid(raw.hex())
        self.assertIn("no signature material", str(caught.exception))
        self.assertEqual(o.cli._raw_tx_txid(raw.hex(), anchor_input=0),
                         REF(raw)["txid"])


    def test_d5_empty_and_outputless_frozen_parser_residue(self):
        # btc_proof and the tracker refuse both shapes since
        # 2026-12-18w.  Residue, named: the frozen-form parsers
        # (verify_funding, guard_crypto, buffered_coverage) still
        # accept outputless bytes, and two of them the empty
        # transaction; their callers re-check, the parsers do not
        # say so.
        for parser in (REF, BP, CT, GC):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["empty_transaction"])[0],
                "refused")
        for parser in (VF, BC):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["empty_transaction"])[0],
                "ok")
        for parser in (REF, BP, CT):
            self.assertEqual(o.verdict(parser, MUTATIONS["no_outputs"])[0],
                             "refused")
        for parser in (VF, GC, BC):
            self.assertEqual(o.verdict(parser, MUTATIONS["no_outputs"])[0],
                             "ok")

    def test_d6_verify_funding_misreads_marker_as_zero_inputs(self):
        crafted = ((2).to_bytes(4, "little") + b"\x00\x01"
                   + (5_000).to_bytes(8, "little") + b"\x00" + bytes(4))
        status, shape = o.verdict(VF, crafted)
        self.assertEqual(status, "ok")
        self.assertEqual(shape["inputs"], ())
        self.assertEqual(shape["outputs"], ((5_000, b""),))
        self.assertEqual(o.verdict(REF, crafted)[0], "refused")
        self.assertEqual(o.verdict(GC, crafted)[0], "refused")


    def test_d7_signed_version_residue_over_supply_value_refused(self):
        # Value half settled 2026-12-18w where chain evidence is
        # read: btc_proof and the tracker refuse the all-ones value
        # as outside the money supply instead of reporting -1 versus
        # 2^64-1; the frozen-form parsers still accept it (D8
        # residue).  Version stays signed in btc_proof (-1) against
        # unsigned elsewhere: caller policy, still a named wart.
        self.assertEqual(BP(MUTATIONS["version_all_ones"])["version"], -1)
        self.assertEqual(CT(MUTATIONS["version_all_ones"])["version"],
                         2 ** 32 - 1)
        for parser in (BP, CT):
            self.assertEqual(o.verdict(parser,
                                       MUTATIONS["value_all_ones"])[0],
                             "refused")
        for parser in (VF, GC, BC):
            self.assertEqual(o.verdict(parser,
                                       MUTATIONS["value_all_ones"])[0],
                             "ok")


    def test_d8_consensus_shape_at_chain_parsers_frozen_residue(self):
        # Since 2026-12-18w the chain-evidence parsers (btc_proof,
        # tracker) own the consensus shape with the CLI: duplicate
        # outpoints, superfluous witness (BIP 144) and over-supply
        # values refused.  Coinbase shape and version stay caller
        # policy on purpose (the tribunal needs coinbases; version
        # is relay policy), refused only by the CLI gate.  Residue,
        # named: the frozen-form parsers still accept duplicates
        # and over-supply values.
        for name in ("duplicate_inputs", "value_over_supply",
                     "superfluous_witness"):
            for parser in (BP, CT):
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "refused", name)
        for name in ("duplicate_inputs", "value_over_supply"):
            for parser in (VF, GC, BC):
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "ok", name)
        for name in ("coinbase", "version_zero"):
            for parser_name, parser in o.PARSERS.items():
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "ok", f"{name} via {parser_name}")
        self.assertTrue(o.parse_reference(
            MUTATIONS["duplicate_inputs"])["duplicate_inputs"])
        self.assertTrue(o.parse_reference(
            MUTATIONS["superfluous_witness"])["superfluous_witness"])
        self.assertTrue(o.parse_reference(MUTATIONS["coinbase"])["coinbase"])
        for name in ("duplicate_inputs", "superfluous_witness",
                     "coinbase", "version_zero"):
            with self.assertRaises(Exception, msg=name):
                o.cli._raw_tx_txid(MUTATIONS[name].hex())

    def test_d9_witness_commitment_length_python_vs_solidity(self):
        script = bytes.fromhex("6a24aa21a9ed") + o._h("txformat w") + b"\x00"
        coinbase = {"outputs": [{"value_sats": 0, "script_pubkey": script}]}
        # 39 bytes: Bitcoin and the Solidity reader (>= 38) see a
        # commitment; btc_proof (== 38) sees none.
        self.assertIsNone(o.bp.witness_commitment(coinbase))
        sol = (o.PROTO / "judges" / "contracts" / "src"
               / "BitcoinSPV.sol").read_text()
        self.assertIn("s.length >= 38", sol)

    def test_d10_size_caps_and_encoder_ranges_disagree(self):
        raw = MUTATIONS["oversize_150k"]
        for parser_name, parser in o.PARSERS.items():
            self.assertEqual(o.verdict(parser, raw)[0], "ok", parser_name)
        with self.assertRaises(Exception):       # CLI: 100,000-byte cap
            o.cli._raw_tx_txid(raw.hex())
        self.assertEqual(o.ct.MAX_RAW_TX_BYTES, 4_000_000)
        with self.assertRaises(Exception):       # tracker: block weight
            o.ct.parse_tx_any(raw + b"\x6a" * 4_000_000)
        for encoder in (o.bg._varint, o.gc._compact):
            with self.assertRaises(OverflowError):
                encoder(2 ** 32)


    def test_d11_stored_order_unchanged_boundary_guarded_by_name(self):
        raw = o.bridge_vector()
        # Stored order deliberately unchanged (bridge
        # ID_ORDER_DECISION.md, 2026-12-18w): ids sit inside hashed
        # inputs, judge-signed sets, nullifiers and checkpoints, so
        # a flip breaks every existing chain and signature while
        # canonical JSON still names no Bitcoin transaction.  What
        # changed is the boundary: typed, labelled ids, and a
        # display-order copy refused by name instead of the silent
        # None measured before.
        self.assertEqual(o.chains.item_id(raw), o.dsha256(raw).hex())
        self.assertNotEqual(o.chains.item_id(raw),
                            o.dsha256(raw)[::-1].hex())
        stored = o.chains.BridgeItemId(o.chains.item_id(raw))
        self.assertEqual(o.chains.require_bridge_item(raw, stored),
                         stored)
        display = stored.to_display_order()
        self.assertEqual(display.hex, o.dsha256(raw)[::-1].hex())
        self.assertEqual(display.to_bridge_item_id(), stored)
        with self.assertRaisesRegex(o.chains.ChainError, "display-order"):
            o.chains.require_bridge_item(raw, display)
        with self.assertRaisesRegex(o.chains.ChainError,
                                    "byte order mismatch"):
            o.chains.require_bridge_item(
                raw, o.chains.BridgeItemId(display.hex))
        with self.assertRaises(o.chains.ChainError):  # bare string
            o.chains.require_bridge_item(raw, stored.hex)


    def test_btc_proof_refusals_are_named_value_errors(self):
        # D1's sibling, fixed 2026-12-18w: hostile bytes raise named
        # ValueErrors (counts bounded by the bytes present before
        # any loop), never struct/overflow crashes a caller catching
        # ValueError would miss.
        for name in ("truncated_script", "giant_input_count",
                     "giant_script_length", "giant_witness_count"):
            status, why = o.verdict(BP, MUTATIONS[name])
            self.assertEqual(status, "refused", name)
            self.assertEqual(why.split(":")[0], "ValueError", (name, why))

    def test_witness_assembler_trusts_its_input(self):
        # assemble_child_witness splices by offset: anchor-only
        # garbage comes back unchanged, unparsed.
        garbage = b"\x02\x00\x00\x00\x01garbagegarbage"
        self.assertEqual(o.fc.assemble_child_witness(garbage, []), garbage)


class HostileCost(unittest.TestCase):
    def test_giant_claims_refuse_fast_and_bounded(self):
        # A count or length claim must cost microseconds, never an
        # allocation sized by the claim.  Bounds are generous (the
        # measured numbers in TX_FORMAT.md are ~0.02 ms) so a shared
        # machine cannot flake this; an unbounded parser would not
        # finish at all.
        for name in ("giant_input_count", "giant_output_count",
                     "giant_script_length", "giant_witness_count"):
            for parser_name, parser in o.PARSERS.items():
                self.assertLess(o.timed(parser, MUTATIONS[name], 20),
                                50, f"{name} via {parser_name}")
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "refused", f"{name} via {parser_name}")

    def test_main_paths_are_fast(self):
        for name in ("funding", "cet_witnessed"):
            for parser_name, parser in o.PARSERS.items():
                self.assertLess(o.timed(parser, VECTORS[name][0], 20),
                                50, f"{name} via {parser_name}")


if __name__ == "__main__":
    unittest.main()

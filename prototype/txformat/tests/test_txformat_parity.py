"""Transaction-format parity: agreements pinned, divergences named.

Every honest vector's bytes come from importing the real producer
(or, for Rust, from the bytes its vector example printed, read from
their existing pin).  Agreement tests fail if any parser drifts.
Divergence tests assert the *current* divergent behaviour under its
defect name from TX_FORMAT.md (D1..D11): fixing a defect breaks its
test on purpose, and the fix is finished by updating the test and
the table in the same round -- never by deleting the evidence.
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

    def test_d1_btc_proof_accepts_noncanonical_and_reassigns_txid(self):
        raw = MUTATIONS["non_canonical_varint"]
        for parser in (REF, CT, VF, GC):
            self.assertEqual(o.verdict(parser, raw)[0], "refused")
        got = BP(raw)
        # Accepted -- and its txid is the *canonical* transaction's,
        # because stripped_tx re-encodes instead of slicing.  Two
        # serializations, one txid, in the theft tribunal's reader.
        self.assertEqual(got["txid"], REF(VECTORS["funding"][0])["txid"])
        self.assertNotEqual(got["txid"], o.dsha256(raw)[::-1].hex())
        self.assertEqual(o.verdict(BC, raw)[0], "ok")  # reader alone

    def test_d2_cpfp_verifier_blesses_noncanonical_child_end_to_end(self):
        _terms, plan = o.make_plan()
        coin = o.fc.BumperInput(o._h("txformat bumper").hex(), 2,
                                200_000, o._p2wpkh("bumper"))
        child = o.fc.build_anchor_cpfp(plan, (coin,), o._p2wpkh("back"),
                                       50_000)
        bent = child.raw[:4] + b"\xfd\x02\x00" + child.raw[5:]
        summary = o.fc.verify_anchor_cpfp(plan, bent, (coin,),
                                          o._p2wpkh("back"), 50_000)
        # Verified as the one honest child, under a txid no node
        # would ever relay these bytes with.
        self.assertNotEqual(summary["child_txid_hex"], child.txid_hex)
        self.assertEqual(o.verdict(REF, bent)[0], "refused")

    def test_d3_btc_proof_accepts_any_nonzero_segwit_flag(self):
        self.assertEqual(o.verdict(BP, MUTATIONS["segwit_flag_2"])[0],
                         "ok")
        for parser in (REF, CT):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["segwit_flag_2"])[0],
                "refused")

    def test_d4_cli_refuses_the_anchor_child_it_should_broadcast(self):
        # The anchor input is anyone-can-spend: empty scriptSig,
        # empty stack, by design.  The pre-broadcast parser reads
        # that as an unsigned draft, so the CPFP path and the CLI
        # broadcast path cannot be used together today.
        raw = VECTORS["cpfp_child_witnessed"][0]
        self.assertEqual(REF(raw)["txid"], CT(raw)["txid"])
        with self.assertRaises(Exception) as caught:
            o.cli._raw_tx_txid(raw.hex())
        self.assertIn("no signature material", str(caught.exception))

    def test_d5_empty_and_outputless_transactions(self):
        self.assertEqual(o.verdict(BP, MUTATIONS["empty_transaction"])[0],
                         "ok")
        self.assertEqual(o.verdict(VF, MUTATIONS["empty_transaction"])[0],
                         "ok")
        for parser in (REF, CT, GC):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["empty_transaction"])[0],
                "refused")
        for parser in (BP, VF, GC, BC):
            self.assertEqual(o.verdict(parser, MUTATIONS["no_outputs"])[0],
                             "ok")
        self.assertEqual(o.verdict(CT, MUTATIONS["no_outputs"])[0],
                         "refused")

    def test_d6_verify_funding_misreads_marker_as_zero_inputs(self):
        crafted = ((2).to_bytes(4, "little") + b"\x00\x01"
                   + (5_000).to_bytes(8, "little") + b"\x00" + bytes(4))
        status, shape = o.verdict(VF, crafted)
        self.assertEqual(status, "ok")
        self.assertEqual(shape["inputs"], ())
        self.assertEqual(shape["outputs"], ((5_000, b""),))
        self.assertEqual(o.verdict(REF, crafted)[0], "refused")
        self.assertEqual(o.verdict(GC, crafted)[0], "refused")

    def test_d7_signed_versus_unsigned_version_and_value(self):
        self.assertEqual(BP(MUTATIONS["version_all_ones"])["version"], -1)
        self.assertEqual(CT(MUTATIONS["version_all_ones"])["version"],
                         2 ** 32 - 1)
        self.assertEqual(BP(MUTATIONS["value_all_ones"])["outputs"][0][0],
                         -1)
        self.assertEqual(CT(MUTATIONS["value_all_ones"])["outputs"][0][0],
                         2 ** 64 - 1)

    def test_d8_consensus_shape_checks_live_in_one_parser_only(self):
        # Duplicate outpoints, superfluous witness, coinbase shape,
        # over-supply value, version zero: the CLI refuses them,
        # every wire parser accepts them, and only some callers
        # re-check.  The reference flags them so the gap is visible.
        for name in ("duplicate_inputs", "coinbase", "value_over_supply",
                     "version_zero"):
            for parser_name, parser in o.PARSERS.items():
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "ok", f"{name} via {parser_name}")
        self.assertTrue(o.parse_reference(
            MUTATIONS["duplicate_inputs"])["duplicate_inputs"])
        self.assertTrue(o.parse_reference(
            MUTATIONS["superfluous_witness"])["superfluous_witness"])
        self.assertTrue(o.parse_reference(MUTATIONS["coinbase"])["coinbase"])
        self.assertEqual(o.verdict(CT, MUTATIONS["superfluous_witness"])[0],
                         "ok")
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

    def test_d11_bridge_txid_is_not_display_order(self):
        raw = o.bridge_vector()
        # Same double-SHA256, opposite byte order from every Bitcoin
        # txid in the repository: one name, two conventions.
        self.assertEqual(o.chains.item_id(raw), o.dsha256(raw).hex())
        self.assertNotEqual(o.chains.item_id(raw),
                            o.dsha256(raw)[::-1].hex())

    def test_btc_proof_refusals_are_crashes_not_named_errors(self):
        # D1's sibling: hostile bytes raise struct.error /
        # OverflowError / IndexError, which no caller catching
        # ValueError will hold.
        kinds = set()
        for name in ("truncated_script", "giant_input_count",
                     "giant_script_length", "giant_witness_count"):
            status, why = o.verdict(BP, MUTATIONS[name])
            self.assertEqual(status, "refused", name)
            kinds.add(why.split(":")[0])
        self.assertTrue(kinds <= {"error", "OverflowError", "IndexError"},
                        kinds)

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

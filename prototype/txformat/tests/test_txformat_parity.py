"""Transaction-format parity: agreements pinned, divergences named.

Every honest vector's bytes come from importing the real producer
(or, for Rust, from the bytes its vector example printed, read from
their existing pin).  Agreement tests fail if any parser drifts.
Divergence tests assert the *current* behaviour under its defect
name from TX_FORMAT.md (D1..D11): fixing a defect breaks its test
on purpose, and the fix is finished by updating the test and the
table in the same round -- never by deleting the evidence.  Round
2026-12-18w did exactly that for D1/D2/D3/D4/D5/D7/D8/D11 and the
crash refusals; round 2026-12-18x closed what w left named (the
frozen-form residues, D6/D9/D10, the offset witness splice).  Round
2026-12-18y closed D7's signed version (the unsigned readers were
the wart), the rehearsal splices and the tracker's discarded
witness.  What stays: the bridge-to-wire decision (D11).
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
        # All six write the 8-byte form since 2026-12-18x (D10).
        for e in encoders:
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


    def test_d1_noncanonical_refused_at_every_owner(self):
        # Fixed 2026-12-18w at btc_proof, and the last loose reader
        # (buffered_coverage) closed 2026-12-18x: every parser now
        # refuses the long form by name, in both bent widths, instead
        # of exact-byte equality downstream saving one verifier.
        for name in ("non_canonical_varint",
                     "non_canonical_varint_8byte"):
            for parser_name, parser in o.PARSERS.items():
                status, why = o.verdict(parser, MUTATIONS[name])
                self.assertEqual(status, "refused", (name, parser_name))
                self.assertIn("non-canonical", why, (name, parser_name))
        raw = MUTATIONS["non_canonical_varint"]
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


    def test_d5_empty_and_outputless_refused_everywhere(self):
        # Chain half 2026-12-18w, frozen residue closed 2026-12-18x:
        # no parser accepts the empty or the outputless transaction,
        # and the parsers say so themselves instead of their callers
        # re-checking.
        for name in ("empty_transaction", "no_outputs"):
            for parser_name, parser in o.PARSERS.items():
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "refused", (name, parser_name))

    def test_d6_marker_refused_by_name_not_misread(self):
        # Closed 2026-12-18x.  The crafted shape (marker, flag read
        # as an output count) used to come back from verify_funding
        # as a plausible zero-input transaction paying 5,000 sats;
        # every frozen-form parser now refuses the marker by name.
        crafted = ((2).to_bytes(4, "little") + b"\x00\x01"
                   + (5_000).to_bytes(8, "little") + b"\x00" + bytes(4))
        for parser in (VF, GC, BC):
            status, why = o.verdict(parser, crafted)
            self.assertEqual(status, "refused")
            self.assertIn("witness marker", why)
        self.assertEqual(o.verdict(REF, crafted)[0], "refused")

    def test_d7_version_is_signed_int32_everywhere(self):
        # Closed 2026-12-18y, and btc_proof was not the wart: the
        # version is a signed int32 in Bitcoin's own serialization
        # (nVersion; the CLI already read it signed), so the
        # unsigned readers moved, never the consensus truth.  The
        # consequence is not cosmetic -- all-ones unsigned is
        # 2^32-1, which passes a >= 2 BIP 68 gate that -1 fails.
        # Boundaries, every importable parser, one number.
        base = VECTORS["cet"][0]
        for want in (-1, -(2 ** 31), 2 ** 31 - 1, 0, 1, 2, 3):
            raw = want.to_bytes(4, "little", signed=True) + base[4:]
            for name, parser in o.PARSERS.items():
                self.assertEqual(parser(raw)["version"], want,
                                 f"{want} via {name}")
            # Re-serialization is the identity, txid unmoved: the
            # tracker strip used to be the place a signed parse
            # would have crashed on an unsigned to_bytes.
            self.assertEqual(o.ct.strip_witness(raw), raw)
            self.assertEqual(o.ct.txid_of(raw),
                             o.parse_reference(raw)["txid"])
            self.assertEqual(o.bp.stripped_tx(o.bp.parse_tx(raw)), raw)
        self.assertLess(
            CT(MUTATIONS["version_all_ones"])["version"], 2)
        # Caller policy unchanged: the CLI gate still refuses -1 by
        # name, the frozen child still refuses anything but 2 --
        # now naming -1, not 4294967295.
        with self.assertRaisesRegex(Exception, "version -1"):
            o.cli._raw_tx_txid(MUTATIONS["version_all_ones"].hex())
        bent = b"\xff\xff\xff\xff" + VECTORS["cpfp_child"][0][4:]
        with self.assertRaisesRegex(o.fv.FundingError, "version -1"):
            o.fc.assemble_child_witness(bent, [(b"\x11" * 64,)])
        # Value half, unchanged: outside the money supply everywhere.
        for parser in (BP, CT, VF, GC, BC):
            self.assertEqual(o.verdict(parser,
                                       MUTATIONS["value_all_ones"])[0],
                             "refused")

    def test_tracker_keeps_the_witness_it_parsed(self):
        # Closed 2026-12-18y: the tracker walked the stacks for
        # shape and threw them away, so its parse could not tell two
        # witness variants of one txid apart.  Now one stack per
        # input, identical to the reference and to btc_proof.
        for name in WITNESSED + ("funding", "cet"):
            raw = VECTORS[name][0]
            want = o.parse_reference(raw)["witness"]
            self.assertEqual(o.ct.parse_tx_any(raw)["witness"], want, name)
            self.assertEqual(o.bp.parse_tx(raw)["witness"], want, name)
        # Variants: same txid, different stacks, visible in the parse.
        raw = VECTORS["cet_witnessed"][0]
        other = raw[:-5] + bytes([raw[-5] ^ 1]) + raw[-4:]
        self.assertEqual(o.ct.txid_of(raw), o.ct.txid_of(other))
        self.assertNotEqual(o.ct.parse_tx_any(raw)["witness"],
                            o.ct.parse_tx_any(other)["witness"])
        # Kept is not verified, pinned as the honest limit: garbage
        # in a stack still parses (no verdict reads the stacks; a
        # mined txid was judged by consensus, and the txid merkle
        # tree does not commit to the witness presented), while
        # shape refusals stay: superfluous, trailing, truncated.
        self.assertTrue(o.ct.parse_tx_any(other)["witness"][0])
        for bad in (MUTATIONS["superfluous_witness"], raw + b"\x00",
                    raw[:-1], MUTATIONS["giant_witness_count"]):
            with self.assertRaises(o.ct.TrackingError):
                o.ct.parse_tx_any(bad)

    def test_rehearsal_splices_parse_before_they_splice(self):
        # Closed 2026-12-18y: both regtest rehearsals spliced by
        # offset, so a two-input transaction got one stack, trailing
        # or already-witnessed bytes were witnessed as honest, and a
        # witness item past 65,535 bytes crashed a two-byte varint.
        import importlib
        sys.path.insert(0, str(HERE.parent.parent / "regtest"))
        sig = b"\x11" * 64
        for mod_name in ("rehearse_funding_builder",
                         "rehearse_subset_tail"):
            m = importlib.import_module(mod_name)
            raw = VECTORS["cet"][0]
            signed = m.witness_tx(raw, {1: sig, 2: sig}, sig, sig)
            # Honest bytes byte-identical to the old offset splice,
            # recomputed here independently; txid unmoved.
            stack = [sig, sig] + [b""] * 5 + [sig, sig] \
                + [m.LEAF, m.CONTROL]
            varint = lambda n: (bytes([n]) if n < 0xFD  # noqa: E731
                                else b"\xfd" + n.to_bytes(2, "little"))
            wit = varint(len(stack)) + b"".join(
                varint(len(x)) + x for x in stack)
            self.assertEqual(signed, raw[:4] + b"\x00\x01"
                             + raw[4:-4] + wit + raw[-4:], mod_name)
            t = o.parse_reference(signed)
            self.assertEqual(t["witness"], [stack], mod_name)
            self.assertEqual(t["txid"], o.parse_reference(raw)["txid"])
            scripted = (raw[:41] + b"\x01\x51" + raw[42:]
                        if raw[41] == 0 else None)
            for bad in (VECTORS["funding"][0],        # two inputs
                        raw + b"\x00",                # trailing
                        VECTORS["cet_witnessed"][0],  # second marker
                        b"\xff\xff\xff\xff" + raw[4:],   # version -1
                        b"\x02\x00\x00\x00\x01garbage",
                        MUTATIONS["non_canonical_varint"],
                        *([scripted] if scripted else [])):
                with self.assertRaises(ValueError, msg=mod_name):
                    m.witness_tx(bad, {1: sig}, sig, sig)
            with self.assertRaises(ValueError):
                m.witness_tx(raw, {1: sig}, 64, sig)   # item not bytes
            # Past the old two-byte varint: encodes, reads back exact.
            big = m.witness_tx(raw, {}, b"\x22" * 70_000, sig)
            self.assertEqual(o.parse_reference(big)["witness"][0][1],
                             b"\x22" * 70_000, mod_name)


    def test_d8_consensus_shape_at_every_parser(self):
        # Chain parsers since 2026-12-18w, frozen-form parsers since
        # 2026-12-18x: duplicate outpoints and over-supply values --
        # per output and summed, the summed shape added this round --
        # refused everywhere; superfluous witness where witness is
        # read.  Coinbase shape and version stay caller policy on
        # purpose (the tribunal needs coinbases; version is relay
        # policy), refused only by the CLI gate: layering, not the
        # CLI copied everywhere.
        for name in ("duplicate_inputs", "value_over_supply",
                     "outputs_sum_over_supply"):
            for parser in (BP, CT, VF, GC, BC):
                self.assertEqual(o.verdict(parser, MUTATIONS[name])[0],
                                 "refused", name)
        for parser in (BP, CT):
            self.assertEqual(
                o.verdict(parser, MUTATIONS["superfluous_witness"])[0],
                "refused")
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

    def test_d9_witness_commitment_is_38_or_more_everywhere(self):
        # Closed 2026-12-18x: trailing bytes past the commitment do
        # not unmake it, as Bitcoin and the Solidity reader have it,
        # and the commitment is exactly bytes 6..38 -- never the
        # longer tail.  Highest matching index still wins; 37 bytes
        # and a bent prefix are still no commitment.
        want = o._h("txformat w")
        def coinbase(*scripts):
            return {"outputs": [{"value_sats": 0, "script_pubkey": x}
                                for x in scripts]}
        head = bytes.fromhex("6a24aa21a9ed")
        self.assertEqual(o.bp.witness_commitment(
            coinbase(head + want + b"\x00\x01\x02")), want)  # 41 bytes
        self.assertEqual(o.bp.witness_commitment(coinbase(head + want)),
                         want)
        self.assertEqual(o.bp.witness_commitment(coinbase(
            head + o._h("first"), head + want + b"tail")), want)
        self.assertIsNone(o.bp.witness_commitment(
            coinbase(head + want[:31])))                    # 37 bytes
        self.assertIsNone(o.bp.witness_commitment(
            coinbase(b"\x6a\x24" + bytes(36))))
        sol = (o.PROTO / "judges" / "contracts" / "src"
               / "BitcoinSPV.sol").read_text()
        self.assertIn("s.length >= 38", sol)

    def test_d10_declared_caps_by_layer_and_full_encoders(self):
        # Closed 2026-12-18x, by layer and with the numbers in
        # TX_FORMAT.md: frozen-form parsers and the CPFP reader carry
        # the CLI gate's 100,000-byte Phase 1 cap (witness form is
        # never shorter, so nothing broadcastable is refused; the
        # largest fixed honest shape is 236 bytes), chain evidence
        # keeps the 4,000,000-byte block-weight bound (a theft
        # transaction owes the design no shape), and the reference
        # oracle stays uncapped on purpose -- it is the yardstick,
        # not a production reader.  Solidity is gas-bounded and Rust
        # never deserializes; both stated, neither capped here.
        raw = MUTATIONS["oversize_150k"]               # 150,064 bytes
        for parser in (VF, GC, BC):
            status, why = o.verdict(parser, raw)
            self.assertEqual(status, "refused")
            self.assertIn("100000", why.replace(",", ""))
        for parser in (REF, BP, CT):
            self.assertEqual(o.verdict(parser, raw)[0], "ok")
        with self.assertRaises(Exception):       # CLI: same cap
            o.cli._raw_tx_txid(raw.hex())
        self.assertEqual(o.vf.MAX_RAW_TX_BYTES, 100_000)
        self.assertEqual(o.gc.MAX_RAW_TX_BYTES, 100_000)
        self.assertEqual(o.bc.MAX_RAW_TX_BYTES, 100_000)
        self.assertEqual(o.fc.MAX_RAW_TX_BYTES, 100_000)
        self.assertEqual(o.ct.MAX_RAW_TX_BYTES, 4_000_000)
        self.assertEqual(o.bp.MAX_BLOCK_BYTES, 4_000_000)
        # Just inside each cap still parses; just past refuses
        # unparsed.  A script is the cheapest honest way to size a
        # transaction exactly.
        def sized(total):
            fixed = (2).to_bytes(4, "little") + b"\x01" + o._h("x") \
                + bytes(4) + b"\x00" + b"\xff" * 4 + b"\x01" \
                + (1_000).to_bytes(8, "little") + b"\xfe"
            script = total - len(fixed) - 4 - 4
            return (fixed + script.to_bytes(4, "little")
                    + b"\x6a" * script + bytes(4))
        self.assertEqual(len(sized(100_000)), 100_000)
        for parser in (VF, GC, BC):
            self.assertEqual(o.verdict(parser, sized(100_000))[0], "ok")
            self.assertEqual(o.verdict(parser, sized(100_001))[0],
                             "refused")
        self.assertEqual(o.verdict(BP, sized(4_000_001))[0], "refused")
        self.assertEqual(o.verdict(CT, sized(4_000_001))[0], "refused")
        with self.assertRaisesRegex(ValueError, "block weight"):
            o.bp.parse_block(bytes(4_000_001))
        # The CPFP verifier's inline reader is bounded too, before
        # any parse work (its exact-equality checks already owned
        # duplicates, outputs and values).
        _terms, plan = o.make_plan()
        with self.assertRaisesRegex(o.fv.FundingError, "Phase 1 cap"):
            o.fc.verify_anchor_cpfp(plan, raw, (), o._p2wpkh("back"),
                                    1_000)
        for encoder in (o.bg._varint, o.gc._compact):
            self.assertEqual(encoder(2 ** 32),
                             b"\xff" + (2 ** 32).to_bytes(8, "little"))
            self.assertEqual(encoder(2 ** 64 - 1),
                             b"\xff" + b"\xff" * 8)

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

    def test_witness_assembler_parses_before_it_splices(self):
        # Closed 2026-12-18x: the offset splice trusted raw[4], so
        # anchor-only garbage came back unchanged and a 253+-input
        # child refused on a count byte it could not read.  Now the
        # strict frozen-form reader decides first.
        garbage = b"\x02\x00\x00\x00\x01garbagegarbage"
        with self.assertRaisesRegex(o.fv.FundingError, "do not parse"):
            o.fc.assemble_child_witness(garbage, [])
        child = VECTORS["cpfp_child"][0]
        for bad, stacks in (
                (child + b"\x00", [(b"\x11" * 64,)]),       # trailing
                (MUTATIONS["duplicate_inputs"], [(b"\x11" * 64,)]),
                (child, [()]),                        # unsigned bumper
                (child, [(64,)]),                     # item not bytes
                (child, [(b"\x11" * 100_000,)])):    # past the cap
            with self.assertRaises(o.fv.FundingError):
                o.fc.assemble_child_witness(bad, stacks)
        # Honest bytes are byte-identical to the old splice, and the
        # txid does not move.
        signed = o.fc.assemble_child_witness(
            child, [(b"\x30" * 70, b"\x02" + o._h("txformat k"))])
        self.assertEqual(signed, VECTORS["cpfp_child_witnessed"][0])
        self.assertEqual(REF(signed)["txid"], REF(child)["txid"])

    def test_witness_assembler_reads_a_wide_child(self):
        # 254 inputs: the count is a 0xFD varint the old raw[4]
        # splice refused outright.  Parsed, it assembles and the
        # reference reads every stack back.
        inputs = b"".join(o._h("wide", i) + bytes(4) + b"\x00"
                          + (0xFFFFFFFD).to_bytes(4, "little")
                          for i in range(254))
        raw = ((2).to_bytes(4, "little") + b"\xfd"
               + (254).to_bytes(2, "little") + inputs + b"\x01"
               + (1_000).to_bytes(8, "little") + b"\x00" + bytes(4))
        signed = o.fc.assemble_child_witness(
            raw, [(b"\x11" * 64,)] * 253)
        t = o.parse_reference(signed)
        self.assertEqual(len(t["inputs"]), 254)
        self.assertEqual(t["witness"][0], [])
        self.assertTrue(all(w == [b"\x11" * 64]
                            for w in t["witness"][1:]))
        self.assertEqual(t["txid"], o.parse_reference(raw)["txid"])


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

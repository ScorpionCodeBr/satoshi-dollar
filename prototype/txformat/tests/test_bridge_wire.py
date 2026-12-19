"""Bridge-to-wire correspondence: checked pairs, never synthesized wire.

Round 2026-12-18z (BRIDGE_WIRE_DECISION.md, DECISIONS 6).  The
honest bytes come from the real producers through the oracle's
vectors, and every expectation -- satoshis, scriptPubKeys,
sequences, the refund's locktime -- is taken from producer terms,
never from parsing the wire under check.  The one parse used as
evidence is the regtest reader, a different parser from the one
the adapter reads with, so the round trip is not the adapter
agreeing with itself.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import bridge_wire as bw  # noqa: E402
import chains  # noqa: E402
import oracle as o  # noqa: E402

TERMS, PLAN = o.make_plan()
VECTORS = o.vectors()
ANCHOR = o.fv.ANCHOR_SCRIPT
FINAL = o.fv.FINAL_SEQUENCE
SPEND = o.fv.REFUND_SEQUENCE
TAGS = ("satd-guarded-vault-v2", "change", "change", "satd-anchor")
SCRIPTS = (TERMS.vault_script, PLAN.user_change_script,
           PLAN.hp_change_script, ANCHOR)
FUNDING_POLICY = bw.WirePolicy(2, (FINAL, FINAL), 0)


def coin_item(height, sats=20_000_000):
    return chains.encode_tx(
        "coinbase", [], [{"sats": sats, "script": "miner",
                          "commitment": None}], {"height": height})


def seeded():
    """A registry whose only trust is the two external coins."""
    reg = bw.Correspondence()
    coins = []
    for height, inp in enumerate(PLAN.inputs, 1):
        coin = chains.bridge_item_id(coin_item(height))
        reg.seed_external(coin, bw.WireTxId(inp.txid_hex))
        coins.append(coin)
    return reg, coins


def funding_book(coins, sats=None, tags=TAGS):
    values = sats or [v for v, _s in PLAN.outputs]
    return chains.encode_tx(
        "lock", [(c.hex, i.vout) for c, i in zip(coins, PLAN.inputs)],
        [{"sats": v, "script": t, "commitment": None}
         for v, t in zip(values, tags)])


def wire(inputs, outputs, version=2, locktime=0, sequences=None):
    """A test-only legacy builder; the adapter has no encoder."""
    sequences = sequences or [FINAL] * len(inputs)
    raw = version.to_bytes(4, "little", signed=True)
    raw += bytes([len(inputs)])
    for (txid, vout), seq in zip(inputs, sequences):
        raw += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        raw += b"\x00" + seq.to_bytes(4, "little")
    raw += bytes([len(outputs)])
    for value, script in outputs:
        raw += value.to_bytes(8, "little")
        raw += bytes([len(script)]) + script
    return raw + locktime.to_bytes(4, "little")


class HonestPairs(unittest.TestCase):
    def test_funding_then_cet_chain_and_the_witness_changes_nothing(self):
        reg, coins = seeded()
        pair = reg.verify_and_register(
            funding_book(coins), PLAN.raw, output_scripts=SCRIPTS,
            policy=FUNDING_POLICY)
        self.assertEqual(pair.wire_txid.hex, PLAN.txid_hex)
        self.assertEqual(pair.total_sats,
                         sum(v for v, _s in PLAN.outputs))
        self.assertEqual((pair.inputs, pair.outputs, pair.segwit),
                         (2, 4, False))
        cet_book = chains.encode_tx("escrow", [(pair.bridge_id.hex, 0)], [
            {"sats": 1_000_000, "script": "satd-escrow-v2",
             "commitment": "22" * 32},
            {"sats": 500_000, "script": "satd-hp-leg-v2",
             "commitment": "33" * 32},
            {"sats": 240, "script": "satd-anchor", "commitment": None}])
        scripts = (o._p2tr("a"), o._p2tr("b"), ANCHOR)
        policy = bw.WirePolicy(2, (SPEND,), 0)
        frozen = reg.verify_and_register(
            cet_book, VECTORS["cet"][0], output_scripts=scripts,
            policy=policy)
        witnessed = reg.verify_and_register(
            cet_book, VECTORS["cet_witnessed"][0],
            output_scripts=scripts, policy=policy)
        # Same pair, same txid: the witness is read, never judged.
        self.assertEqual(frozen.wire_txid, witnessed.wire_txid)
        self.assertEqual(frozen.bridge_id, witnessed.bridge_id)
        self.assertTrue(witnessed.segwit)
        # The CPFP child too: it spends the funding anchor (vout 3,
        # a book output like any other) and one seeded bumper coin,
        # at its own sequence; 200,000 + 240 anchor - 50,000 fee.
        bumper = chains.bridge_item_id(coin_item(3, 200_000))
        reg.seed_external(bumper,
                          bw.WireTxId(o._h("txformat bumper").hex()))
        child = chains.encode_tx(
            "spend", [(pair.bridge_id.hex, 3), (bumper.hex, 2)],
            [{"sats": 150_240, "script": "change",
              "commitment": None}])
        got = reg.verify_and_register(
            child, VECTORS["cpfp_child"][0],
            output_scripts=(o._p2wpkh("back"),),
            policy=bw.WirePolicy(2, (0xFFFFFFFD,) * 2, 0))
        self.assertEqual((got.inputs, got.total_sats), (2, 150_240))
        self.assertEqual(len(reg), 6)

    def test_derived_book_agrees_with_a_different_parser(self):
        reg, coins = seeded()
        raw = reg.derive_bridge_item(
            PLAN.raw, kind="lock",
            output_books=[bw.OutputBook(t) for t in TAGS],
            policy=FUNDING_POLICY)
        book = chains.decode_tx(raw)
        chain = o.bp.parse_tx(PLAN.raw)      # regtest reader, not ours
        self.assertEqual([x["sats"] for x in book["outputs"]],
                         [x["value_sats"] for x in chain["outputs"]])
        self.assertEqual([v for _t, v in book["inputs"]],
                         [i["vout"] for i in chain["inputs"]])
        self.assertEqual([t for t, _v in book["inputs"]],
                         [c.hex for c in coins])
        # And the derived book is the book the terms describe.
        self.assertEqual(raw, funding_book(coins))
        self.assertEqual(len(reg), 2)        # deriving registers nothing

    def test_the_refunds_clock_is_part_of_the_pair(self):
        reg, coins = seeded()
        reg.verify_and_register(funding_book(coins), PLAN.raw,
                                output_scripts=SCRIPTS,
                                policy=FUNDING_POLICY)
        books = [bw.OutputBook(t) for t in
                 ("escrow", "hp", "hp-fee", "fund", "satd-anchor")]
        raw = VECTORS["initial_refund"][0]
        with self.assertRaisesRegex(bw.BridgeWireError, "locktime"):
            reg.derive_bridge_item(
                raw, kind="escrow", output_books=books,
                policy=bw.WirePolicy(2, (SPEND,), 0))
        derived = reg.derive_bridge_item(
            raw, kind="escrow", output_books=books,
            policy=bw.WirePolicy(
                2, (SPEND,), o.fv.initial_refund_locktime(TERMS)))
        self.assertEqual(len(chains.decode_tx(derived)["outputs"]), 5)

    def test_the_adapter_contains_no_wire_encoder(self):
        source = (HERE.parent / "bridge_wire.py").read_text()
        self.assertNotIn("to_bytes", source)


class Refusals(unittest.TestCase):
    def setUp(self):
        self.reg, self.coins = seeded()
        self.book = funding_book(self.coins)

    def refused(self, pattern, book=None, raw=None, scripts=SCRIPTS,
                policy=FUNDING_POLICY, reg=None):
        reg = self.reg if reg is None else reg
        before = len(reg)
        with self.assertRaisesRegex(bw.BridgeWireError, pattern):
            reg.verify_and_register(
                self.book if book is None else book,
                PLAN.raw if raw is None else raw,
                output_scripts=scripts, policy=policy)
        self.assertEqual(len(reg), before,
                         "a refused pair leaves the registry as it was")

    def test_one_satoshi_a_swapped_script_and_a_dropped_anchor(self):
        values = [v for v, _s in PLAN.outputs]
        self.refused("output 0 carries",
                     book=funding_book(self.coins,
                                       [values[0] - 1] + values[1:]))
        self.refused("scriptPubKey",
                     scripts=(SCRIPTS[1], SCRIPTS[0]) + SCRIPTS[2:])
        self.refused("anchor or a change",
                     book=funding_book(self.coins, values[:3],
                                       TAGS[:3]),
                     scripts=SCRIPTS[:3])

    def test_parents_must_be_registered_and_the_right_way_round(self):
        self.refused("not registered", reg=bw.Correspondence())
        flipped = bw.Correspondence()
        for coin, inp in zip(self.coins, PLAN.inputs):
            flipped.seed_external(coin, bw.WireTxId(
                bytes.fromhex(inp.txid_hex)[::-1].hex()))
        self.refused("byte order mismatch", reg=flipped)
        book = chains.encode_tx(
            "lock", [(self.coins[0].hex, 1),
                     (self.coins[1].hex, PLAN.inputs[1].vout)],
            chains.decode_tx(self.book)["outputs"])
        self.refused("spends vout 0, the book says 1", book=book)

    def test_declared_policy_and_signed_version(self):
        self.refused("sequence",
                     policy=bw.WirePolicy(2, (SPEND, FINAL), 0))
        self.refused("version -1",
                     raw=b"\xff\xff\xff\xff" + PLAN.raw[4:])
        self.refused("version 0", raw=bytes(4) + PLAN.raw[4:])
        for version in (-1, 0, 4, 2 ** 32 - 1, True, "2"):
            with self.assertRaises(bw.BridgeWireError):
                bw.WirePolicy(version, (FINAL,), 0)

    def test_hostile_wire_shapes(self):
        mutations = o.mutations()
        for name, pattern in (
                ("non_canonical_varint", "non-canonical"),
                ("trailing_bytes", "trailing"),
                ("superfluous_witness", "superfluous witness"),
                ("duplicate_inputs", "same outpoint twice"),
                ("coinbase", "coinbase has no bridge book"),
                ("outputs_sum_over_supply", "money supply"),
                ("giant_input_count", "impossible"),
                ("segwit_flag_2", "flag")):
            with self.subTest(name=name):
                self.refused(pattern, raw=mutations[name])
        parent = PLAN.inputs[0].txid_hex
        self.refused("zero satoshis", raw=wire(
            [(parent, 0)], [(0, b"\x6a\x20" + bytes(32))]),
            policy=bw.WirePolicy(2, (FINAL,), 0))
        self.refused("past the bridge's 10000", raw=wire(
            [(parent, 10_001)], [(500, ANCHOR)]),
            policy=bw.WirePolicy(2, (FINAL,), 0))
        scripted = bytearray(wire([(parent, 0)], [(500, ANCHOR)]))
        scripted[5 + 36] = 1
        scripted[5 + 37:5 + 37] = b"\x51"
        self.refused("scriptSig", raw=bytes(scripted),
                     policy=bw.WirePolicy(2, (FINAL,), 0))

    def test_caps_refuse_before_parsing_on_both_sides(self):
        self.refused("past the declared 100000-byte frozen-form",
                     raw=PLAN.raw + bytes(100_000))
        self.refused("past the declared 100000-byte ceiling",
                     book=self.book + b" " * 100_000)

    def test_book_shapes_with_no_wire_home(self):
        self.refused("coinbase has no wire", book=coin_item(9),
                     scripts=(ANCHOR,))
        bonded = chains.encode_tx(
            "lock", [(self.coins[0].hex, 0)],
            [{"sats": 500, "script": "bond", "commitment": None}],
            {"terms": {"units": 500}, "signature": "ab" * 32})
        self.refused("data object, which has no wire home",
                     book=bonded, scripts=(ANCHOR,))
        rich = chains.encode_tx("spend", [(self.coins[0].hex, 0)], [
            {"sats": chains.MAX_SATS, "script": "a",
             "commitment": None},
            {"sats": 1, "script": "b", "commitment": None}])
        self.refused("summed past the money supply", book=rich,
                     scripts=(ANCHOR, ANCHOR))
        self.refused("not canonical",
                     book=self.book.replace(b'"kind":"lock"',
                                            b'"kind": "lock"'))

    def test_the_registry_is_a_bijection(self):
        parent = PLAN.inputs[0].txid_hex
        book = chains.encode_tx("spend", [(self.coins[0].hex, 0)],
                                [{"sats": 500, "script": "out",
                                  "commitment": None}])
        first = wire([(parent, 0)], [(500, ANCHOR)])
        later = wire([(parent, 0)], [(500, ANCHOR)], locktime=1)
        self.reg.verify_and_register(
            book, first, output_scripts=(ANCHOR,),
            policy=bw.WirePolicy(2, (FINAL,), 0))
        self.refused("different wire transaction", book=book,
                     raw=later, scripts=(ANCHOR,),
                     policy=bw.WirePolicy(2, (FINAL,), 1))
        relabelled = chains.encode_tx(
            "spend", [(self.coins[0].hex, 0)],
            [{"sats": 500, "script": "other", "commitment": None}])
        self.refused("different bridge item", book=relabelled,
                     raw=first, scripts=(ANCHOR,),
                     policy=bw.WirePolicy(2, (FINAL,), 0))
        with self.assertRaisesRegex(bw.BridgeWireError, "bare strings"):
            self.reg.seed_external(self.coins[0].hex, parent)

    def test_todays_bridge_cet_and_wire_settlement_do_not_correspond(self):
        # The named remainder, pinned as a refusal: at the same
        # terms the bridge CET is three outputs (escrow, combined
        # hedge-provider leg and fee, fund; fee 212, no anchor) and
        # the wire settlement is five (separate fee leg, 240-satoshi
        # anchor last).  The adapter must not ignore the anchor to
        # make them meet; aligning the shapes is its own round.
        import cet_terms
        pair = self.reg.verify_and_register(
            self.book, PLAN.raw, output_scripts=SCRIPTS,
            policy=FUNDING_POLICY)
        cet = cet_terms.cet_tx(
            "vault-1", TERMS.mint_cents, TERMS.p0_cents,
            PLAN.outputs[0][0], TERMS.p0_cents,
            f"{pair.bridge_id.hex}:0")
        self.assertEqual(len(chains.decode_tx(cet)["outputs"]), 3)
        self.refused("book has 3 outputs, wire 5", book=cet,
                     raw=VECTORS["initial_refund"][0],
                     scripts=(ANCHOR,) * 3,
                     policy=bw.WirePolicy(
                         2, (SPEND,),
                         o.fv.initial_refund_locktime(TERMS)))


class BridgeDoor(unittest.TestCase):
    """decode_tx defects measured 2026-12-18z, fixed at the owner."""

    def test_bool_version_non_json_constants_depth_and_ceiling(self):
        _reg, coins = seeded()
        raw = funding_book(coins)
        cases = {
            "v true": raw.replace(b'"v":1', b'"v":true'),
            "NaN": raw.replace(b'"data":{}', b'"data":{"x":NaN}'),
            "Infinity": raw.replace(b'"data":{}',
                                    b'"data":{"x":Infinity}'),
            "5,000 deep": raw.replace(
                b'"data":{}',
                b'"data":{"x":' + b"[" * 5_000 + b"]" * 5_000 + b"}"),
            "20,000 deep": raw.replace(
                b'"data":{}',
                b'"data":{"x":' + b"[" * 20_000 + b"]" * 20_000 + b"}"),
            "oversize": chains.encode_tx(
                "spend", [("11" * 32, 0)],
                [{"sats": 5, "script": "a", "commitment": None}],
                {"x": "y" * 200_000}),
        }
        for name, blob in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(chains.ChainError):
                    chains.decode_tx(blob)
        self.assertEqual(chains.decode_tx(raw)["v"], 1)
        # A bond lock's honest data still decodes: the door narrowed
        # to the declared ceilings, not to this adapter's scope.
        bonded = chains.encode_tx(
            "lock", [("11" * 32, 0)],
            [{"sats": 5, "script": "bond", "commitment": None}],
            {"terms": {"units": 5}, "signature": "ab" * 32})
        self.assertEqual(chains.decode_tx(bonded)["data"]["terms"],
                         {"units": 5})


if __name__ == "__main__":
    unittest.main()

"""Stuck-funding CPFP: the anchor child, built and attacked.

The frozen funding transaction cannot be fee-bumped in place: any
replacement has a different txid and orphans every pre-signed CET and
refund.  The only bump path is a child spending the P2A anchor.  These
tests pin that child and refuse its neighbours; Bitcoin Core's verdict
on the same bytes (mempool, pinning, full-RBF) is
``prototype/regtest/rehearse_funding_cpfp.py``, not this file.
"""
import hashlib, sys, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
for _d in ("coverage", "satd-oracle", "frost", "guard"):
    sys.path.insert(0, str(HERE.parent.parent / _d))
import buffered_coverage as bc
import funding_cpfp as fc
import funding_v2 as fv
import bip340, outcome_v2 as ec, taproot_scripts as ts

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

P2TR = lambda s: b"\x51\x20" + H(s)
P2WPKH = lambda s: b"\x00\x14" + H(s)[:20]
_N, _G = bip340._N, bip340._G
def _pub(name):
    s = int.from_bytes(H("cpfp-test", name), "big") % (_N - 1) + 1
    x, y = ec._jac_mul(s, _G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

USER, HP = _pub("user"), _pub("hp")
GUARDS = tuple(_pub(f"guard-{i}")[1:] for i in range(1, 8))
SCRIPTS = bc.SettlementScripts(P2TR("a"), P2TR("b"), P2TR("c"), P2TR("d"))

def make_plan(fee=300, extra_user=500_000, extra_hp=400_000):
    t = fv.VaultTermsV2(
        vault_id=H(USER, HP, *(v.to_bytes(8, "big") for v in
                               (9_000_000, 1_000_000, 1_700_000_000))),
        user_pubkey=USER, hp_pubkey=HP,
        p0_cents=9_000_000, mint_cents=1_000_000, created_at=1_700_000_000,
        vault_script=ts.vault_script(GUARDS, USER, HP), buffer_sats=6_393,
        settlement_scripts=SCRIPTS, cet_fee_sats=1_000, guard_xonly=GUARDS)
    c = t.collateral_sats
    ins = [fv.FundingInput(H("user-coin").hex(), 0, c + extra_user, "user",
                           P2WPKH("u")),
           fv.FundingInput(H("hp-coin").hex(), 1, c + extra_hp, "hp",
                           P2WPKH("h"))]
    return fv.FundingPlan(t, tuple(ins), fee, P2WPKH("uc"), P2WPKH("hc"))

COIN = fc.BumperInput(H("bumper-coin").hex(), 2, 200_000, P2WPKH("bumper"))

class Child(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan()
        self.child = fc.build_anchor_cpfp(self.plan, (COIN,),
                                          P2WPKH("back"), 50_000)

    def test_child_spends_anchor_and_bumper_coin_only(self):
        s = fc.verify_anchor_cpfp(self.plan, self.child.raw, (COIN,),
                                  P2WPKH("back"), 50_000)
        self.assertEqual(s["anchor_outpoint"], (self.plan.txid_hex, 3))
        self.assertEqual(s["child_fee_sats"], 50_000)
        self.assertEqual(s["outputs"], ((150_240, P2WPKH("back")),))
        self.assertEqual(s["parent_txid_hex"], self.plan.txid_hex)
        # Vault output is not an input, and the parent bytes are untouched.
        self.assertNotIn((self.plan.txid_hex, 0), s["inputs"])
        self.assertEqual(self.plan.outputs[0][0], 22_228_615)

    def test_child_signals_rbf_parent_stays_final(self):
        # The child may be re-bumped freely; its txid commits nothing.
        s = fc.verify_anchor_cpfp(self.plan, self.child.raw, (COIN,),
                                  P2WPKH("back"), 50_000)
        self.assertEqual(s["sequences"], (0xFFFFFFFD, 0xFFFFFFFD))
        self.assertEqual(s["version"], 2)  # a v3 child cannot have a v2 parent

    def test_anchor_alone_buys_almost_nothing(self):
        # 240 sats is the whole anchor: exact-fee child, OP_RETURN out.
        only = fc.build_anchor_cpfp(self.plan, (), P2WPKH("back"), 240)
        s = fc.verify_anchor_cpfp(self.plan, only.raw, (), P2WPKH("back"), 240)
        self.assertEqual(s["outputs"], ((0, b"\x6a\x04SATD"),))
        self.assertEqual(len(only.raw), 66)  # bare OP_RETURN: 61, tx-size-small
        with self.assertRaises(fv.FundingError):   # 241 does not exist
            fc.build_anchor_cpfp(self.plan, (), P2WPKH("back"), 241)
        with self.assertRaises(fv.FundingError):   # dust change refused
            fc.build_anchor_cpfp(self.plan, (), P2WPKH("back"), 100)

    def test_required_child_fee_is_ceiled_and_honest_at_zero(self):
        # 264 + 150 vB at 50 sat/vB = 20,700; parent already paid 300.
        self.assertEqual(fc.required_child_fee_sats(
            parent_fee_sats=300, parent_vsize=264, child_vsize=150,
            target_milli_sat_per_vb=50_000), 20_400)
        self.assertEqual(fc.required_child_fee_sats(   # ceiling, not floor
            parent_fee_sats=0, parent_vsize=1, child_vsize=0,
            target_milli_sat_per_vb=1), 1)
        self.assertEqual(fc.required_child_fee_sats(   # already there
            parent_fee_sats=99_999, parent_vsize=264, child_vsize=150,
            target_milli_sat_per_vb=1_000), 0)

    def test_vsize_estimate_covers_the_witness(self):
        # Non-witness bytes alone understate a P2WPKH bumper; the
        # estimate adds marker, empty anchor stack and a full witness.
        self.assertGreater(self.child.vsize_estimate, len(self.child.raw))
        with self.assertRaises(fv.FundingError):   # P2WSH: unknown, not guessed
            fc.build_anchor_cpfp(
                self.plan,
                (fc.BumperInput(H("wsh").hex(), 0, 200_000,
                                b"\x00\x20" + H("wsh")),),
                P2WPKH("back"), 1_000).vsize_estimate

    def test_witness_assembly_anchor_empty(self):
        sig, pub = b"\x30" * 71, b"\x02" * 33
        signed = fc.assemble_child_witness(self.child.raw, ((sig, pub),))
        self.assertEqual(signed[4:6], b"\x00\x01")
        self.assertTrue(signed.endswith(self.child.raw[-4:]))
        self.assertIn(b"\x00\x02\x47" + sig + b"\x21" + pub, signed)
        with self.assertRaises(fv.FundingError):
            fc.assemble_child_witness(self.child.raw, ())
        only = fc.build_anchor_cpfp(self.plan, (), P2WPKH("back"), 240)
        self.assertEqual(fc.assemble_child_witness(only.raw, ()), only.raw)

class Refusals(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan()

    def test_replacement_is_refused_and_changes_the_txid(self):
        # The same funding transaction at a higher fee: a different
        # txid, so every pre-signed CET/refund points at nothing.
        bumped = make_plan(fee=50_000)
        self.assertNotEqual(bumped.txid_hex, self.plan.txid_hex)
        with self.assertRaisesRegex(fv.FundingError, "replacement|orphan"):
            fc.verify_anchor_cpfp(self.plan, bumped.raw, (COIN,),
                                  P2WPKH("back"), 50_000)

    def test_vault_output_can_never_be_the_bump_input(self):
        vault = fc.BumperInput(self.plan.txid_hex, 0, 22_228_615,
                               bytes(self.plan.terms.vault_script))
        with self.assertRaisesRegex(fv.FundingError, "vault"):
            fc.build_anchor_cpfp(self.plan, (vault,), P2WPKH("back"), 1_000)

    def test_anchor_twice_and_funding_inputs_refused(self):
        anchor = fc.BumperInput(self.plan.txid_hex, 3, 240, P2WPKH("x"))
        with self.assertRaises(fv.FundingError):
            fc.build_anchor_cpfp(self.plan, (anchor,), P2WPKH("back"), 1)
        spent = fc.BumperInput(self.plan.inputs[0].txid_hex,
                               self.plan.inputs[0].vout, 200_000, P2WPKH("u"))
        with self.assertRaises(fv.FundingError):
            fc.build_anchor_cpfp(self.plan, (spent,), P2WPKH("back"), 1_000)

    def test_tampered_child_bytes_refused(self):
        child = fc.build_anchor_cpfp(self.plan, (COIN,), P2WPKH("back"), 50_000)
        for raw in (child.raw[:-5] + bytes([child.raw[-5] ^ 1]) + child.raw[-4:],
                    child.raw + b"\x00",
                    (3).to_bytes(4, "little") + child.raw[4:]):
            with self.assertRaises(fv.FundingError):
                fc.verify_anchor_cpfp(self.plan, raw, (COIN,),
                                      P2WPKH("back"), 50_000)

    def test_legacy_and_dust_and_short_refused(self):
        with self.assertRaises(fv.FundingError):
            fc.BumperInput(H("l").hex(), 0, 200_000, b"\x76\xa9\x14" + bytes(20)
                           + b"\x88\xac")
        with self.assertRaises(fv.FundingError):   # change 240: dust
            fc.build_anchor_cpfp(self.plan, (COIN,), P2WPKH("back"), 200_000)
        with self.assertRaises(fv.FundingError):   # fee above the coins
            fc.build_anchor_cpfp(self.plan, (COIN,), P2WPKH("back"), 200_241)

    def test_noncanonical_child_refused_end_to_end(self):
        # TX_FORMAT.md D2: the inline reader accepted long-form
        # varints and the verifier compared fields, not bytes, so
        # bent bytes verified as the one honest child under a txid
        # no node would relay them with.  Every varint position.
        child = fc.build_anchor_cpfp(self.plan, (COIN,), P2WPKH("back"), 50_000)
        raw = child.raw
        n_out = 4 + 1 + 2 * 41            # two empty-scriptSig inputs
        bent = (
            raw[:4] + b"\xfd\x02\x00" + raw[5:],              # input count
            raw[:4] + b"\xff" + (2).to_bytes(8, "little") + raw[5:],
            raw[:41] + b"\xfd\x00\x00" + raw[42:],            # scriptSig length
            raw[:n_out] + b"\xfd" + raw[n_out:n_out + 1] + b"\x00"
            + raw[n_out + 1:],                                # output count
            raw[:n_out + 9] + b"\xfd" + raw[n_out + 9:n_out + 10] + b"\x00"
            + raw[n_out + 10:],                               # script length
        )
        for bad in bent:
            with self.assertRaisesRegex(fv.FundingError, "non-canonical"):
                fc.verify_anchor_cpfp(self.plan, bad, (COIN,),
                                      P2WPKH("back"), 50_000)
        # The honest bytes still verify, under their own txid.
        s = fc.verify_anchor_cpfp(self.plan, raw, (COIN,),
                                  P2WPKH("back"), 50_000)
        self.assertEqual(s["child_txid_hex"], child.txid_hex)

    def test_zero_change_child_of_a_bumper_is_exact(self):
        child = fc.build_anchor_cpfp(self.plan, (COIN,), P2WPKH("back"), 200_240)
        s = fc.verify_anchor_cpfp(self.plan, child.raw, (COIN,),
                                  P2WPKH("back"), 200_240)
        self.assertEqual(s["outputs"], ((0, b"\x6a\x04SATD"),))

if __name__ == "__main__":
    unittest.main()

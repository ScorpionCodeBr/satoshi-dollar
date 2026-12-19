"""Migration sighashes and witnesses, adversarially.

Oracles, never the code grading itself: the key-path sighash and the
control blocks are pinned to the BIP-341 wallet test vectors (the
nine-input ``keyPathSpending`` transaction, its ``SIGHASH_DEFAULT``
input with the published sighash and witness, and the one-leaf and
two-leaf control blocks; bip-0341/wallet-test-vectors.json, read
2026-12-18), the tapscript sighash is the Rust-vector-locked
``coverage/guard_crypto`` one imported, the witnessed bytes are read
back with the chain tracker's parser, and the acts themselves are
the buffered migration fixtures -- successor bundle verified whole,
exact bytes re-derived by the ledger -- not transactions invented
here.

Not claimed: script execution, sigop budget, relay or a node verdict
(regtest is the named next round; a node is present in this
environment, ``~/.local/bin/bitcoind``), chain-verified prevouts, or
a guard act that produces these signatures.  Labelled test keys,
emulation only; no wall-clock assertions, SPEED.md carries the
measurements.
"""

import copy
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "coverage",
           _HERE.parent.parent / "funding"):
    sys.path.insert(0, str(_p))

import guard_policy as gp  # noqa: E402
import bip340  # noqa: E402
import buffered_migration as bm  # noqa: E402
import confirmation_tracking as ct  # noqa: E402
import guard_crypto as gc  # noqa: E402
import migration_sighash as ms  # noqa: E402
import test_buffered_migration as tb  # noqa: E402
import vault_migration as vm  # noqa: E402

# BIP-341 wallet test vectors, keyPathSpending[0] (see docstring).
BIP_TX = bytes.fromhex(
    "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b5596311"
    "5f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def"
    "61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228"
    "c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff068"
    "9180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b010000"
    "0000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee"
    "1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe"
    "3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70"
    "a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b"
    "8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf00000000"
    "00ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058a"
    "a1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22"
    "ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8"
    "532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d")
BIP_PREVOUTS = [
    (420000000, "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"),
    (462000000, "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"),
    (294000000, "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"),
    (504000000, "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e"),
    (630000000, "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605"),
    (378000000, "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc"),
    (672000000, "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831"),
    (546000000, "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5"),
    (588000000, "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220"),
]


def _tweaked(secret):
    """The key-path-only tweaked secret of a labelled test key."""
    internal = bip340.pubkey_from_secret(secret)
    point = bip340._lift_x(int.from_bytes(internal, "big"))
    d = int.from_bytes(secret, "big")
    # lift_x is even-y; the secret must name that point, not its twin.
    if bip340._point_mul(d)[1] % 2:
        d = bip340._N - d
    assert bip340._point_mul(d) == point
    tweak = int.from_bytes(
        bip340._tagged_hash("TapTweak", internal), "big")
    return ((d + tweak) % bip340._N).to_bytes(32, "big")


class Bip341Vectors(unittest.TestCase):
    def test_keypath_sighash_is_the_published_one(self):
        prevouts = [(v, bytes.fromhex(s)) for v, s in BIP_PREVOUTS]
        sighash = ms.keypath_sighash(BIP_TX, prevouts, 4)
        self.assertEqual(
            sighash.hex(),
            "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef")
        # And the published witness verifies over it, under the spent
        # output key -- the vector judging the code, end to end.
        self.assertTrue(bip340.schnorr_verify(
            prevouts[4][1][2:], sighash, bytes.fromhex(
                "b4010dd48a617db09926f729e79c33ae0b4e94b79f04a1ae93ede6315"
                "eb3669de185a17d2b0ac9ee09fd4c64b678a0b61a0a86fa888a273c8511"
                "be83bfd6810f")))
        # One satoshi, one script, one input over: another sighash.
        for changed in (
                [(v + 1, s) if i == 0 else (v, s)
                 for i, (v, s) in enumerate(prevouts)],
                [(v, prevouts[0][1]) if i == 4 else (v, s)
                 for i, (v, s) in enumerate(prevouts)]):
            self.assertNotEqual(ms.keypath_sighash(BIP_TX, changed, 4),
                                sighash)
        self.assertNotEqual(ms.keypath_sighash(BIP_TX, prevouts, 3),
                            sighash)

    def test_control_blocks_are_the_published_ones(self):
        internal = bytes.fromhex(
            "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")
        leaf = bytes.fromhex(
            "20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac")
        control = ms._control_block(internal, (leaf,), 0)
        self.assertEqual(control.hex(), "c1" + internal.hex())
        self.assertTrue(ms._check_control_block(control, leaf, bytes.fromhex(
            "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3")))
        internal = bytes.fromhex(
            "f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8")
        leaves = (bytes.fromhex(
            "2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac"),
            bytes.fromhex("07546170726f6f74"))
        script = bytes.fromhex(
            "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220")
        for index, sibling in (
                (0, "2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb"),
                (1, "64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89")):
            control = ms._control_block(internal, leaves, index)
            self.assertEqual(control.hex(),
                             "c1" + internal.hex() + sibling)
            self.assertTrue(
                ms._check_control_block(control, leaves[index], script))
        # Parity flipped, sibling bent, leaf extended: refused.
        good = ms._control_block(internal, leaves, 0)
        for control, leaf in ((bytes([good[0] ^ 1]) + good[1:], leaves[0]),
                              (good[:-1] + bytes([good[-1] ^ 1]), leaves[0]),
                              (good, leaves[0] + b"\x51")):
            with self.assertRaises(gp.GuardError):
                ms._check_control_block(control, leaf, script)


_ACTS = {}


class _Acts(unittest.TestCase):
    """The buffered fixtures, built once: roll and escrow sweep."""

    @classmethod
    def setUpClass(cls):
        if _ACTS:      # one bundle verification for both classes
            [setattr(cls, k, v) for k, v in _ACTS.items()]; return
        cls.world = tb._World()
        cls.world.setUp()
        _, node, memory, escrow = cls.world.stocked()
        cls.ledger, cls.escrow = memory.ledger, escrow
        cls.roll, _ = bm.verify_buffered_migration_roll(
            node, cls.ledger, tb.roll_request(), now=tb.MATURITY)
        cls.sweep = bm.escrow_sweep_body(
            cls.ledger, f"{escrow['txid']}:0",
            {"txid": tb._txid("fee-topup"), "vout": 0, "sats": 3_000,
             "script": tb.FUND_SCRIPT.hex()}, at=tb.MATURITY + tb.DAY)
        cls.plan = ms.migration_signing_plan(cls.ledger, cls.roll)
        cls.sweep_plan = ms.migration_signing_plan(cls.ledger, cls.sweep)
        _ACTS.update({k: getattr(cls, k) for k in
                      ("world", "ledger", "escrow", "roll", "sweep",
                       "plan", "sweep_plan")})


    def refused(self, fragment, call, *args, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            call(*args, **kwargs)
        self.assertIn(fragment, str(caught.exception))

    def guards(self, sighash, seats=(1, 2, 3, 4, 5), secrets=None):
        pool = {**tb.WORLD.guard_secrets, **(secrets or {})}
        return [{"guard_id": i, "signature": bip340.schnorr_sign(
            pool[i], bytes.fromhex(sighash), b"\x00" * 32).hex()}
            for i in seats]

    def roll_signatures(self, seats=(1, 2, 3, 4, 5)):
        sighash = bytes.fromhex(self.plan["coin_sighash"])
        return {
            "guards": self.guards(self.plan["coin_sighash"], seats),
            "user": bip340.schnorr_sign(
                tb._secret(41), sighash, b"\x00" * 32).hex(),
            "hp": bip340.schnorr_sign(
                tb._secret(42), sighash, b"\x00" * 32).hex(),
            # The top-up is the HP payout coin: key-path only, so the
            # tweaked secret signs, never the internal one.
            "topups": [bip340.schnorr_sign(
                _tweaked(tb._secret(42)),
                bytes.fromhex(self.plan["topups"][0]["keypath_sighash"]),
                b"\x00" * 32).hex()]}

    def sweep_signatures(self, seats=(2, 3, 5, 6, 7)):
        return {"guards": self.guards(self.sweep_plan["coin_sighash"],
                                      seats),
                "topups": [bip340.schnorr_sign(
                    tb._secret(40), bytes.fromhex(
                        self.sweep_plan["topups"][0]["keypath_sighash"]),
                    b"\x00" * 32).hex()]}


class Honest(_Acts):
    def test_roll_plan_witness_and_readback(self):
        plan = self.plan
        self.assertFalse(plan["prevouts_chain_verified"])
        self.assertEqual(len(plan["topups"]), 1)
        self.assertNotEqual(plan["coin_sighash"],
                            plan["topups"][0]["keypath_sighash"])
        self.assertNotEqual(plan["coin_sighash"],
                            vm.event_digest(self.roll).hex())
        witnessed, summary = ms.assemble_migration_witness(
            self.ledger, self.roll, self.roll_signatures())
        self.assertEqual((summary["inputs"], summary["guard_signatures"],
                          summary["topup_signatures"]), (2, 5, 1))
        self.assertFalse(summary["script_executed"])
        self.assertGreater(summary["vsize"], summary["tx_bytes"] // 2)
        self.assertEqual(summary["fee_milli_sat_per_vbyte"],
                         self.roll["fee_sats"] * 1000 // summary["vsize"])
        # Independent readback: the tracker parser, stack in leaf order
        # [HP, user, G7..G1, leaf, control], absent guards empty.
        tx = ct.parse_tx_any(witnessed)
        self.assertEqual(ct.strip_witness(witnessed),
                         bytes.fromhex(self.roll["tx_hex"]))
        stack = tx["witness"][0]
        self.assertEqual([len(i) for i in stack[:9]],
                         [64, 64, 0, 0, 64, 64, 64, 64, 64])
        self.assertEqual(stack[9].hex(), plan["leaf"])
        self.assertEqual(stack[10].hex(), plan["control_block"])
        self.assertEqual(len(stack[10]), 33)      # one leaf, no path
        self.assertEqual([len(i) for i in tx["witness"][1]], [64])
        verdict = ms.verify_migration_witness(
            self.ledger, self.roll, witnessed)
        self.assertEqual(verdict["guard_signatures"], 5)
        # Any five, not the designated five; seven also stands.
        for seats in ((2, 3, 5, 6, 7), (1, 2, 3, 4, 5, 6, 7)):
            witnessed, summary = ms.assemble_migration_witness(
                self.ledger, self.roll, self.roll_signatures(seats))
            self.assertEqual(summary["guard_signatures"], len(seats))
            ms.verify_migration_witness(self.ledger, self.roll, witnessed)

    def test_escrow_sweep_guard_leaf_with_fallback_sibling(self):
        plan = self.sweep_plan
        self.assertEqual(len(bytes.fromhex(plan["control_block"])), 65)
        witnessed, summary = ms.assemble_migration_witness(
            self.ledger, self.sweep, self.sweep_signatures())
        self.assertEqual(summary["guard_signatures"], 5)
        stack = ct.parse_tx_any(witnessed)["witness"][0]
        self.assertEqual(len(stack), 9)           # no parties in this leaf
        self.assertEqual([len(i) for i in stack[:7]],
                         [64, 64, 64, 0, 64, 64, 0])   # G7..G1, 4 and 1 out
        self.assertEqual(ms.verify_migration_witness(
            self.ledger, self.sweep, witnessed)["guard_signatures"], 5)


class Hostile(_Acts):
    def test_wrong_message_wrong_key_below_quorum_unsigned_money(self):
        honest = self.roll_signatures()
        # The policy quorum is not the spend: event-digest signatures,
        # a current-set key in an old seat, four guards, a seat twice.
        digest = vm.event_digest(self.roll).hex()
        self.refused("does not verify over the coin sighash",
                     ms.assemble_migration_witness, self.ledger, self.roll,
                     {**honest, "guards": self.guards(digest)})
        self.refused("epoch 0 set", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     {**honest, "guards": self.guards(
                         self.plan["coin_sighash"], secrets={1: tb.NEW1})})
        self.refused("below the 5", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     self.roll_signatures((1, 2, 3, 4)))
        self.refused("repeated guard seat", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     {**honest, "guards": honest["guards"]
                      + honest["guards"][:1]})
        self.refused("at most the seven", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     {**honest, "guards": honest["guards"] * 2})
        # A party missing or swapped, the money unsigned, the wrong
        # owner, the internal instead of the tweaked key, 65 bytes.
        self.refused("exactly", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     {k: v for k, v in honest.items() if k != "user"})
        self.refused("user signature does not verify",
                     ms.assemble_migration_witness, self.ledger, self.roll,
                     {**honest, "user": honest["hp"]})
        self.refused("do not sign the money", ms.assemble_migration_witness,
                     self.ledger, self.roll, {**honest, "topups": []})
        topup_hash = bytes.fromhex(
            self.plan["topups"][0]["keypath_sighash"])
        for secret in (tb._secret(41), tb._secret(42)):
            self.refused("top-up 1 signature does not verify",
                         ms.assemble_migration_witness, self.ledger,
                         self.roll, {**honest, "topups": [
                             bip340.schnorr_sign(secret, topup_hash).hex()]})
        self.refused("65-byte form", ms.assemble_migration_witness,
                     self.ledger, self.roll,
                     {**honest, "topups": [honest["topups"][0] + "01"]})
        # Escrow: parties are extra signers, by name.
        self.refused("exactly", ms.assemble_migration_witness,
                     self.ledger, self.sweep,
                     {**self.sweep_signatures(), "user": honest["user"]})

    def test_misstated_topup_and_tampered_bytes_change_everything(self):
        c = ms._context(self.ledger, self.roll)
        # One satoshi of top-up mis-stated: the coin sighash moves too,
        # which is exactly how a policy quorum dies on chain.
        bent = [c["prevouts"][0],
                (c["prevouts"][1][0] + 1, c["prevouts"][1][1])]
        self.assertNotEqual(gc.tapscript_sighash(c["raw"], bent, 0,
                                                 c["leaf"]),
                            c["coin_sighash"])
        self.assertNotEqual(ms.keypath_sighash(c["raw"], bent, 1),
                            c["topup_sighashes"][0])
        for raw, prevouts, leaf in (
                (c["raw"][:-4] + (1).to_bytes(4, "little"),
                 c["prevouts"], c["leaf"]),
                (c["raw"], [(c["prevouts"][0][0] + 1, c["prevouts"][0][1])]
                 + c["prevouts"][1:], c["leaf"]),
                (c["raw"], c["prevouts"], c["leaf"] + b"\x51")):
            self.assertNotEqual(gc.tapscript_sighash(raw, prevouts, 0, leaf),
                                c["coin_sighash"])
        # Signatures honestly made over the mis-stated sighash refuse.
        wrong = gc.tapscript_sighash(c["raw"], bent, 0, c["leaf"]).hex()
        self.refused("does not verify over the coin sighash",
                     ms.assemble_migration_witness, self.ledger, self.roll,
                     {**self.roll_signatures(),
                      "guards": self.guards(wrong)})
        # A bent body never reaches a sighash: the ledger judges first.
        body = copy.deepcopy(self.roll)
        body["tx_hex"] = body["tx_hex"][:-2] + "01"
        with self.assertRaises(gp.GuardError):
            ms.migration_signing_plan(self.ledger, body)
        self.refused("exact-bytes acts", ms.migration_signing_plan,
                     self.ledger, {"kind": "roll_vault"})

    def test_garbage_witness_variants_of_the_right_txid(self):
        witnessed, _ = ms.assemble_migration_witness(
            self.ledger, self.roll, self.roll_signatures())
        tx = ct.parse_tx_any(witnessed)

        def rebuild(stacks):
            raw = bytes.fromhex(self.roll["tx_hex"])
            witness = b"".join(
                gc._compact(len(s)) + b"".join(
                    gc._compact(len(i)) + i for i in s) for s in stacks)
            return raw[:4] + b"\x00\x01" + raw[4:-4] + witness + raw[-4:]

        stacks = [list(s) for s in tx["witness"]]
        variants = []
        bent = copy.deepcopy(stacks); bent[0][2] = b"\x11" * 64
        variants.append(("non-empty signature", bent))   # empty seat filled
        bent = copy.deepcopy(stacks)
        bent[0][4], bent[0][5] = bent[0][5], bent[0][4]
        variants.append(("in its seat", bent))            # seats swapped
        bent = copy.deepcopy(stacks); bent[0][4] = b""
        variants.append(("below the 5", bent))
        bent = copy.deepcopy(stacks); bent[0][-2] += b"\x51"
        variants.append(("not the re-derived one", bent))
        bent = copy.deepcopy(stacks); bent[0].append(b"\x50\x00")
        variants.append(("another spend", bent))          # annex
        bent = copy.deepcopy(stacks); bent[1] = [b"\x22" * 64]
        variants.append(("top-up 1 stack", bent))
        bent = copy.deepcopy(stacks); bent[0][0], bent[0][1] = \
            bent[0][1], bent[0][0]
        variants.append(("hp slot", bent))
        for fragment, bent in variants:
            self.refused(fragment, ms.verify_migration_witness,
                         self.ledger, self.roll, rebuild(bent))
        # The right witness on bent bytes, the bare bytes, and a blob.
        raw = bytes.fromhex(self.roll["tx_hex"])
        at = len(raw) - 5 + 2     # last output byte, past the marker
        self.refused("do not strip", ms.verify_migration_witness,
                     self.ledger, self.roll,
                     witnessed[:at] + bytes([witnessed[at] ^ 1])
                     + witnessed[at + 1:])
        self.refused("do not strip", ms.verify_migration_witness,
                     self.ledger, self.roll,
                     bytes.fromhex(self.roll["tx_hex"]))
        self.refused("by its size", ms.verify_migration_witness,
                     self.ledger, self.roll, b"\x00" * 1_000_000)

    def test_spent_coin_signs_nothing_twice(self):
        ledger = copy.deepcopy(self.ledger)
        digest = vm.event_digest(self.roll)
        ledger.apply(self.roll, {
            "guards": tb._guards(digest),
            "user": bip340.schnorr_sign(tb._secret(41), digest).hex(),
            "hp": bip340.schnorr_sign(tb._secret(42), digest).hex()})
        self.refused("already stands spent", ms.migration_signing_plan,
                     ledger, self.roll)


if __name__ == "__main__":
    unittest.main()

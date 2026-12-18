"""The external fee input: a pool instructed dry, still payable.

Before this slice (measured 2026-12-18, EXTERNAL_FEE_INPUT_DECISION.md)
the fee may only come from pool satoshis no instruction has claimed,
so the end of an honest pool was a wall: coins of 190,000 and 10,000,
instructions of 99,900 and 99,700, 400 un-claimed; the first payout
at a pool fee of exactly 400 left one coin of 99,700 against the
second instruction of 99,700 and zero un-instructed satoshis.  The
guards then executed honestly beside a 5,000-satoshi earmarked fee
coin -- the holder exact, a 500-satoshi fee, 4,500 back to the payer,
six confirmations -- and no record could book it: version 3 did not
exist and version 1 refused the foreign input, on purpose, until a
design said whose coin it was and what it may claim back.

The design closed here: one fee coin, last, under its own script and
the payer's x-only key read off the canonical chain; each side
conserves alone to the satoshi (the pool's fee zero, never shared or
topped up; the coin its capped positive fee plus change that is
absent or above dust, back to the coin's own key); the payer's change
is not booked and not required unspent; the fee outpoint is a
nullifier in the log.  Expected satoshis are stated from the design's
arithmetic or re-derived from the raw transaction and the UTXO set,
never read back from the producer's formula.

Consent, later the same day (the residue version 3 named: "consent
is an earmark, not a signature").  Measured before: a stranger's
10,000-satoshi earmarked coin, a presenter holding no key and signing
nothing, a fee of 1,000 -- the whole pinned cap -- booked whole, 9,000
back to a commitment nobody had proved they owned.  Version 4 carries
the coin key's BIP 340 consent over the genesis, the coin, the
parents, the executed instructions, the escrow change, the fee
ceiling and the change destination; version 3 is refused outright.
The honest signature below is also verified by hand -- the canonical
body stated in the test, BIP 340 imported directly -- so the check is
not the producer's digest agreeing with itself, and the replay
re-proves every entry from the log alone.
"""

import hashlib
import importlib.util
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import test_escrow_multicoin as mc  # noqa: E402
from bridge import pubkey_from_secret  # noqa: E402
from chains import (L1Chain, canonical, decode_tx, encode_tx,  # noqa: E402
                    item_id)
from engine_exits import (FEE_COIN_SCRIPT, HP_LEG_SCRIPT,  # noqa: E402
                          WiringRefused, replay_exit_log,
                          sign_fee_consent)
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_wiring import STEP, secret  # noqa: E402

# BIP 340 directly, for the by-hand oracle: the one curve
# implementation in the repository, reached the way the modules do.
_spec = importlib.util.spec_from_file_location(
    "satd_bip340_tests",
    os.path.join(os.path.dirname(__file__), "..", "..", "satd-oracle",
                 "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

_inputs = mc._inputs
PAYER_SECRET = secret(41)
PAYER = pubkey_from_secret(PAYER_SECRET).hex()
ATTACKER_SECRET = secret(42)
ATTACKER = pubkey_from_secret(ATTACKER_SECRET).hex()


class ExternalFeeTests(mc.PayoutWorld):
    """190,000 + 10,000 coins; 99,900 and 99,700 instructed, 400 free."""

    @classmethod
    def setUpClass(cls):
        cls.base = ExitWorld()
        cls.base.mint(vault=1, seq=1)
        cls.base.mint(vault=2, seq=2)
        _, r1, _ = cls.base.settle(vault=1, sats=190_000)
        _, r2, _ = cls.base.settle(vault=2, sats=10_000)
        cls.big_coin = r1["outpoint"]
        cls.coins = sorted([r1["outpoint"], r2["outpoint"]])
        cls.first = cls.base.burn([{"cents": 100_000}])["payouts"][0]
        cls.second = cls.base.burn([{"cents": 99_800}])["payouts"][0]
        assert (cls.first["sats"], cls.second["sats"]) == (99_900, 99_700)
        assert cls.base.system.exit_state()["pool_sats"] == 400

    # -- helpers ----------------------------------------------------------

    def fee_coin(self, w, sats, payer=PAYER, script=FEE_COIN_SCRIPT,
                 commitment="default"):
        tx = encode_tx("coinbase", [], [{
            "sats": sats, "script": script,
            "commitment": payer
            if commitment == "default" else commitment}],
            {"height": w.l1.tip_height + 1})
        w.l1.add_block([tx], timestamp=w.l1.blocks[-1]["header"]
                       ["timestamp"] + STEP)
        return f"{item_id(tx)}:0"

    def fee_out(self, sats, payer=PAYER):
        return {"sats": sats, "script": FEE_COIN_SCRIPT,
                "commitment": payer}

    def chain_sats(self, w, outpoint):
        """One output's satoshis, read off the raw blocks here."""
        txid, vout = outpoint.rsplit(":", 1)
        for block in w.l1.blocks:
            for raw_hex in block["items"]:
                raw = bytes.fromhex(raw_hex)
                if item_id(raw) == txid:
                    return decode_tx(raw)["outputs"][int(vout)]["sats"]
        raise AssertionError(f"{outpoint} is not on the chain")

    def consent(self, w, parents, coin, executed=None, max_fee=1_000,
                secret_key=PAYER_SECRET, payer=PAYER, coin_sats=None,
                escrow_change=None, fingerprint=None):
        """The payer signing the payout they mean to pay for: both
        instructions unless told otherwise, the escrow change the
        pool's own arithmetic leaves, a ceiling at the pinned cap
        unless the test is about the ceiling."""
        executed = [self.first, self.second] \
            if executed is None else executed
        booked = [{"outpoint": o, "sats": self.chain_sats(w, o)}
                  for o in parents]
        if escrow_change is None:
            escrow_change = sum(q["sats"] for q in booked) \
                - sum(q["sats"] for q in executed)
        return sign_fee_consent(
            secret_key, fingerprint or w.system.genesis_fingerprint,
            coin, self.chain_sats(w, coin) if coin_sats is None
            else coin_sats, payer, booked, executed, escrow_change,
            max_fee)

    def record4(self, w, parents, fee_outpoint, executed=None,
                consent=None, **kw):
        return {"version": 4, "kind": "escrow_change",
                "seq": w.system.next_seq,
                "parent_outpoints": list(parents),
                "fee_outpoint": fee_outpoint,
                "fee_consent": consent if consent is not None else
                self.consent(w, parents, fee_outpoint,
                             executed=executed, **kw)}

    def both_tx(self, fee_outpoint, escrow_change=400, fee_change=9_500,
                outputs=None, inputs=None):
        qs = sorted([self.first, self.second],
                    key=lambda q: q["nullifier"])
        if outputs is None:
            outputs = [self.payout_out(q) for q in qs]
            if escrow_change:
                outputs.append(self.change_out(self.coins,
                                               escrow_change))
            if fee_change:
                outputs.append(self.fee_out(fee_change))
        return encode_tx("spend",
                         _inputs(*(inputs or self.coins + [fee_outpoint])),
                         outputs)

    def book4(self, w, tx, parents, fee_outpoint, executed=None, **kw):
        return self.rebook(w, tx, record=self.record4(
            w, parents, fee_outpoint, executed=executed, **kw))

    # -- the honest paths ---------------------------------------------------

    def test_pool_instructed_to_the_last_satoshi_pays_exact(self):
        w = self.world()
        tx = self.tx(self.coins, [self.first], 400, 200_000)
        self.confirm(w, tx)
        parent = [self.rebook(w, tx)["change_outpoint"]]
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        coin = self.fee_coin(w, 5_000)
        tx2 = encode_tx("spend", _inputs(parent[0], coin),
                        [self.payout_out(self.second),
                         self.fee_out(4_500)])
        self.confirm(w, tx2)
        # The measured defect: no pool-only record can book the
        # honest execution, because the pool has no fee to give.
        self.refused_whole(w, tx2, 0, "pool-only shape", parents=parent)
        record = self.record4(w, parent, coin,
                              executed=[self.second])
        out = self.rebook(w, tx2, record=record)
        # Independent oracle: the raw transaction and the UTXO set.
        raw = decode_tx(tx2)
        self.assertEqual([o["sats"] for o in raw["outputs"]],
                         [99_700, 4_500])
        self.assertEqual(99_700 + 5_000
                         - sum(o["sats"] for o in raw["outputs"]), 500)
        self.assertEqual(out["fee_sats"], 0)       # the pool's fee
        self.assertEqual(out["external_fee"],
                         {"outpoint": coin, "sats": 5_000,
                          "commitment": PAYER,
                          "fee_sats": 500,
                          "change_outpoint": f"{item_id(tx2)}:1",
                          "change_sats": 4_500,
                          "consent": {"genesis_fingerprint":
                                      w.system.genesis_fingerprint,
                                      **record["fee_consent"]}})
        utxos = L1Chain.utxo_set(w.l1.blocks)
        self.assertEqual(utxos[(item_id(tx2), 1)], self.fee_out(4_500))
        state = w.system.exit_state()
        self.assertEqual((state["pool_sats"],
                          state["escrow_outpoints"]), (0, []))
        derived = replay_exit_log(state["log"], state["locks"])
        self.assertEqual(derived, {k: state[k] for k in derived})
        # The same execution again, signature and all: the parents
        # and the fee coin are nullifiers, so a consent pays once.
        with self.assertRaises(WiringRefused):
            self.book4(w, tx2, parent, coin, executed=[self.second])

    def test_multicoin_fee_above_the_unclaimed_and_change_reused(self):
        # A fee of 1,000 against 400 un-claimed: from the pool it
        # would short a holder by 600; from the payer it shorts
        # nobody, and the 400 stay pooled to the satoshi.
        w = self.world()
        coin = self.fee_coin(w, 10_000)
        tx = self.both_tx(coin, fee_change=9_000)
        self.confirm(w, tx)
        out = self.book4(w, tx, self.coins, coin)
        self.assertEqual((out["change_sats"], out["fee_sats"],
                          out["external_fee"]["fee_sats"]),
                         (400, 0, 1_000))
        self.assertEqual(out["change_outpoint"], f"{item_id(tx)}:2")
        self.assertEqual(out["external_fee"]["change_outpoint"],
                         f"{item_id(tx)}:3")
        self.assertEqual(w.system.exit_state()["pool_sats"], 400)

        # The payer's change is an ordinary fee coin under the same
        # key: it pays for the next payout, and only the spent coin
        # is spent -- but under a fresh consent, never the spent
        # coin's, which named another coin and another instruction.
        w = self.world()
        coin = self.fee_coin(w, 10_000)
        tx = encode_tx("spend", _inputs(*(self.coins + [coin])),
                       [self.payout_out(self.first),
                        self.change_out(self.coins, 100_100),
                        self.fee_out(9_500)])
        self.confirm(w, tx)
        first_record = self.record4(w, self.coins, coin,
                                    executed=[self.first])
        out = self.rebook(w, tx, record=first_record)
        parent, again = [out["change_outpoint"]], \
            out["external_fee"]["change_outpoint"]
        tx2 = encode_tx("spend", _inputs(parent[0], again),
                        [self.payout_out(self.second),
                         self.change_out(parent, 400),
                         self.fee_out(9_000)])
        self.confirm(w, tx2)
        self.refused_whole(
            w, tx2, 400, "the spent coin's consent, reused",
            record=self.record4(w, parent, again,
                                consent=first_record["fee_consent"]))
        out2 = self.book4(w, tx2, parent, again,
                          executed=[self.second])
        self.assertEqual(out2["external_fee"]["sats"], 9_500)
        self.assertEqual(w.system.exit_state()["pool_sats"], 400)
        derived = replay_exit_log(w.system.exit_state()["log"],
                                  w.system.exit_state()["locks"])
        self.assertEqual(derived["pool_sats"], 400)

    def test_whole_coin_dust_boundary_and_child_spending_the_change(self):
        # Spent to the satoshi, and change exactly at the dust floor.
        for sats, change in ((500, 0), (1_046, 546)):
            w = self.world()
            coin = self.fee_coin(w, sats)
            tx = self.both_tx(coin, fee_change=change)
            self.confirm(w, tx)
            out = self.book4(w, tx, self.coins, coin)
            self.assertEqual(out["external_fee"]["fee_sats"], 500)
            self.assertEqual(bool(out["external_fee"]["change_outpoint"]),
                             bool(change))
        # A child spends the payer's fee change before anyone books
        # the payout -- the accounting half of child-pays-for-parent:
        # the change is not booked, so its absence bricks nothing.
        w = self.world()
        coin = self.fee_coin(w, 10_000)
        tx = self.both_tx(coin)
        self.confirm(w, tx)
        child = encode_tx("spend", _inputs(f"{item_id(tx)}:3"),
                          [{"sats": 7_000, "script": "elsewhere",
                            "commitment": None}])
        self.confirm(w, child, blocks=1)
        self.assertNotIn((item_id(tx), 3), L1Chain.utxo_set(w.l1.blocks))
        self.assertEqual(self.book4(w, tx, self.coins, coin)
                         ["change_sats"], 400)

    # -- hostile ------------------------------------------------------------

    def test_fee_never_leaks_donates_or_exceeds_the_policy(self):
        # (fee coin satoshis, escrow change, fee change); every
        # transaction is valid on the chain and refused by the books.
        cases = {
            "fee one over the cap": (10_000, 400, 8_999),
            "fee coin pays nothing": (10_000, 400, 10_000),
            "dust fee change": (1_000, 400, 500),
            # A mixed fee: 100 of the holders' satoshis to miners,
            # masked by an external coin beside them.
            "mixed fee": (10_000, 300, 9_600),
            # Principal donated into the escrow change, called a fee.
            "donation into change": (10_000, 500, 9_400),
            # A coin too small for a 500 fee, dipping into the pool
            # for the other 100.
            "insufficient coin": (400, 300, 0),
            # One satoshi of the pool, either way.
            "pool one short": (10_000, 399, 9_500),
            "pool one over": (10_000, 401, 9_499),
        }
        for name, (sats, escrow, change) in cases.items():
            w = self.world()
            coin = self.fee_coin(w, sats)
            tx = self.both_tx(coin, escrow_change=escrow,
                              fee_change=change)
            self.confirm(w, tx)
            state = self.refused_whole(
                w, tx, 400, name,
                record=self.record4(w, self.coins, coin))
            self.assertEqual(state["escrow_outpoints"], self.coins, name)

    def test_only_a_signed_for_stranger_and_its_own_change(self):
        qs = sorted([self.first, self.second],
                    key=lambda q: q["nullifier"])
        paid = [self.payout_out(q) for q in qs]
        change = self.change_out(self.coins, 400)

        def case(name, build):
            w = self.world()
            tx, record = build(w)
            self.confirm(w, tx)
            self.refused_whole(w, tx, 400, name, record=record)

        def outputs_case(outputs, sats=10_000):
            def build(w):
                coin = self.fee_coin(w, sats)
                return (self.both_tx(coin, outputs=outputs),
                        self.record4(w, self.coins, coin))
            return build

        # The payer's remainder to another payer, to a foreign
        # script, twice, out of place; a holder one satoshi short;
        # a consolidation that pays nobody, fee coin and all.
        case("change to another payer", outputs_case(
            paid + [change, self.fee_out(9_500, payer=ATTACKER)]))
        case("change to a stranger", outputs_case(
            paid + [change, {"sats": 9_500, "script": "elsewhere",
                             "commitment": None}]))
        case("two fee changes", outputs_case(
            paid + [change, self.fee_out(4_000), self.fee_out(5_500)]))
        case("fee change before escrow change", outputs_case(
            paid + [self.fee_out(9_500), change]))
        case("holder short", outputs_case(
            [self.payout_out(qs[0], sats=qs[0]["sats"] - 1),
             self.payout_out(qs[1]), self.change_out(self.coins, 401),
             self.fee_out(9_500)]))
        case("consolidation", outputs_case(
            [self.change_out(self.coins, 200_000), self.fee_out(9_500)]))

        def unearmarked(w):
            coin = self.fee_coin(w, 10_000, script="miner",
                                 commitment=None)
            return (self.both_tx(coin), self.record4(w, self.coins, coin))
        case("uncommitted stranger", unearmarked)

        def hedge_leg(w):
            # The hedge provider's own leg, swept in as "external".
            (txid, vout), _ = next(
                (k, v) for k, v in L1Chain.utxo_set(w.l1.blocks).items()
                if v["script"] == HP_LEG_SCRIPT)
            coin = f"{txid}:{vout}"
            return (self.both_tx(coin), self.record4(w, self.coins, coin))
        case("hedge-provider leg", hedge_leg)

        def pooled(w):
            other = next(c for c in self.coins if c != self.big_coin)
            tx = encode_tx("spend", _inputs(self.big_coin, other),
                           [self.payout_out(self.first),
                            self.change_out([self.big_coin], 90_100),
                            self.fee_out(9_500)])
            return tx, self.record4(w, [self.big_coin], other,
                                    executed=[self.first])
        case("pooled coin as the fee", pooled)

        def second_coin(w):
            coin, extra = self.fee_coin(w, 10_000), self.fee_coin(w, 10_000)
            return (self.both_tx(coin, inputs=self.coins + [coin, extra]),
                    self.record4(w, self.coins, coin))
        case("a second fee coin unnamed", second_coin)

        def fee_first(w):
            coin = self.fee_coin(w, 10_000)
            return (self.both_tx(coin, inputs=[coin] + self.coins),
                    self.record4(w, self.coins, coin))
        case("fee coin not last", fee_first)

        def duplicated(w):
            coin = self.fee_coin(w, 10_000)
            return (self.both_tx(coin, inputs=self.coins + [coin, coin]),
                    self.record4(w, self.coins, coin))
        case("fee coin twice", duplicated)

        # Shapes refuse before any chain is read: the fee coin named
        # as a parent, no fee coin in the version 4 shape, no pooled
        # coins, a fee script output riding a pool-only record.
        w = self.world()
        dummy = {"max_fee_sats": 1_000, "sig": "00" * 64}
        for record in (self.record4(w, self.coins, self.coins[0]),
                       {"version": 4, "kind": "escrow_change",
                        "seq": w.system.next_seq,
                        "parent_outpoints": self.coins},
                       {"version": 4, "kind": "escrow_change",
                        "seq": w.system.next_seq, "parent_outpoints": [],
                        "fee_outpoint": "ab" * 32 + ":0",
                        "fee_consent": dummy}):
            self.refused_whole(w, None, 400, "shape", record=record)
        coin = self.fee_coin(w, 10_000)
        tx = encode_tx("spend", _inputs(*self.coins),
                       paid + [self.fee_out(400)])
        self.confirm(w, tx)
        self.refused_whole(w, tx, 400, "fee change with no fee coin")

    def test_consent_is_a_signature_not_an_earmark(self):
        # The measured defect, as a record: the payer's 10,000 coin
        # beside an honest payout at a 500 fee, and every consent
        # that is not the coin key's signature over this payout.
        # Refusals consume no sequence and move no book, so one
        # confirmed transaction faces them all, and the honest
        # consent then books it -- fee exactly at the signed ceiling.
        w = self.world()
        coin, other = self.fee_coin(w, 10_000), self.fee_coin(w, 10_000)
        tx = self.both_tx(coin)
        self.confirm(w, tx)
        honest = self.consent(w, self.coins, coin, max_fee=500)
        flipped = honest["sig"][:-1] + \
            ("0" if honest["sig"][-1] != "0" else "1")
        malleated = honest["sig"][:64] + \
            f"{_bip340._N - int(honest['sig'][64:], 16):064x}"

        def rec(consent):
            return self.record4(w, self.coins, coin, consent=consent)

        bad = {
            # Version 3 itself: the earmark that booked a stranger's
            # coin at the whole cap is not a shape any more.
            "version 3": {"version": 3, "kind": "escrow_change",
                          "seq": w.system.next_seq,
                          "parent_outpoints": self.coins,
                          "fee_outpoint": coin},
            "no consent": {"version": 4, "kind": "escrow_change",
                           "seq": w.system.next_seq,
                           "parent_outpoints": self.coins,
                           "fee_outpoint": coin},
            "extra consent field": rec({**honest, "note": "trust me"}),
            "extra record field": {**rec(honest), "note": "trust me"},
            "ceiling of zero": rec({**honest, "max_fee_sats": 0}),
            "ceiling over the cap": rec({**honest,
                                         "max_fee_sats": 1_001}),
            "ceiling a bool": rec({**honest, "max_fee_sats": True}),
            "signature short": rec({**honest, "sig": honest["sig"][:126]}),
            "signature uppercase": rec({**honest, "sig": "AB" * 64}),
            # The presenter signs with their own key over the right
            # body; the coin is not theirs.
            "another key": rec(self.consent(
                w, self.coins, coin, max_fee=500,
                secret_key=ATTACKER_SECRET)),
            "one nibble moved": rec({**honest, "sig": flipped}),
            # A real signature, one satoshi of ceiling short: inside
            # the pinned cap, outside the payer's money.
            "fee above the ceiling": rec(self.consent(
                w, self.coins, coin, max_fee=499)),
            # Real signatures for other payouts, replayed here.
            "another instruction set": rec(self.consent(
                w, self.coins, coin, executed=[self.first])),
            "another coin set": rec(self.consent(
                w, [self.big_coin], coin, executed=[self.first])),
            "another fee coin": rec(self.consent(w, self.coins, other)),
            "another system": rec(self.consent(
                w, self.coins, coin, fingerprint="00" * 32)),
            "another escrow change": rec(self.consent(
                w, self.coins, coin, escrow_change=401)),
            "the coin at other satoshis": rec(self.consent(
                w, self.coins, coin, coin_sats=9_999)),
            "change signed to another key": rec(self.consent(
                w, self.coins, coin, payer=ATTACKER)),
            "a holder redirected": rec(self.consent(
                w, self.coins, coin,
                executed=[{**q, "destination": "elsewhere"}
                          for q in (self.first, self.second)])),
            # The ECDSA malleation, s for n - s: BIP 340 has one
            # signature per message and key here, not two.
            "malleated": rec({**honest, "sig": malleated}),
        }
        for name, record in bad.items():
            state = self.refused_whole(w, tx, 400, name, record=record)
            self.assertEqual(state["escrow_outpoints"], self.coins, name)

        out = self.rebook(w, tx, record=rec(honest))
        self.assertEqual((out["external_fee"]["fee_sats"],
                          out["external_fee"]["consent"]["max_fee_sats"],
                          out["change_sats"]), (500, 500, 400))
        # By-hand oracle: the canonical body stated from the design,
        # satoshis stated, BIP 340 direct -- not the producer's
        # digest agreeing with itself.
        body = {"genesis_fingerprint": w.system.genesis_fingerprint,
                "fee_outpoint": coin, "fee_coin_sats": 10_000,
                "payer": PAYER,
                "parents": [{"outpoint": o,
                             "sats": 190_000 if o == self.big_coin
                             else 10_000} for o in self.coins],
                "executed": [{"nullifier": q["nullifier"],
                              "destination": q["destination"],
                              "sats": q["sats"]}
                             for q in sorted(
                                 [self.first, self.second],
                                 key=lambda q: q["nullifier"])],
                "escrow_change_sats": 400, "max_fee_sats": 500,
                "change_commitment": PAYER}
        digest = hashlib.sha256(
            b"satd-wired-fee-consent-v1\x00" + canonical(body)).digest()
        self.assertTrue(_bip340.schnorr_verify(
            bytes.fromhex(PAYER), digest, bytes.fromhex(honest["sig"])))
        self.assertFalse(_bip340.schnorr_verify(
            bytes.fromhex(ATTACKER), digest,
            bytes.fromhex(honest["sig"])))
        # The replay re-proves it from the log, pinned to this
        # genesis; the same log in another system is refused.
        state = w.system.exit_state()
        self.assertEqual(replay_exit_log(
            state["log"], state["locks"],
            w.system.genesis_fingerprint)["pool_sats"], 400)
        with self.assertRaises(WiringRefused):
            replay_exit_log(state["log"], state["locks"], "00" * 32)

        # A version 1 coin -- the hash-of-an-id earmark, even wearing
        # the payer's key as its commitment -- is not a fee coin now.
        w = self.world()
        coin = self.fee_coin(w, 10_000, script="satd-fee-coin-v1")
        tx = self.both_tx(coin)
        self.confirm(w, tx)
        self.refused_whole(w, tx, 400, "version 1 fee coin",
                           record=self.record4(w, self.coins, coin))


GENESIS = "11" * 32


class ReplayTests(unittest.TestCase):
    """The log alone: 1,500 pooled, 700 + 700 instructed, 100 free."""

    def consent(self, coin="f:0", sats=5_000, parents=None,
                executed=None, change=800, max_fee=1_000,
                secret_key=PAYER_SECRET, payer=PAYER,
                fingerprint=GENESIS):
        return {"genesis_fingerprint": fingerprint,
                **sign_fee_consent(
                    secret_key, fingerprint, coin, sats, payer,
                    parents or [{"outpoint": "a:0", "sats": 1_000},
                                {"outpoint": "b:0", "sats": 500}],
                    executed or [{"nullifier": "n1:0",
                                  "destination": "d", "sats": 700}],
                    change, max_fee)}

    def log(self, external="default", fee=0, change=800, then=None):
        if external == "default":
            external = {"outpoint": "f:0", "sats": 5_000,
                        "commitment": PAYER, "fee_sats": 500,
                        "change_outpoint": "c:2", "change_sats": 4_500,
                        "consent": self.consent()}
        def payout(n):
            return {"nullifier": f"{n}:0", "account": n, "nonce": 0,
                    "cents": 700, "fee_cents": 0, "net_cents": 700,
                    "sats": 700, "destination": "d"}
        entry = {"seq": 4, "kind": "escrow_change",
                 "parents": [{"outpoint": "a:0", "sats": 1_000},
                             {"outpoint": "b:0", "sats": 500}],
                 "executed": [{"nullifier": "n1:0", "destination": "d",
                               "sats": 700}],
                 "change_outpoint": "c:1", "change_sats": change,
                 "fee_sats": fee}
        if external is not None:
            entry["external_fee"] = external
        return [
            {"seq": 1, "kind": "escrow", "vault_id": "v1",
             "outpoint": "a:0", "sats": 1_000, "obligation_cents": 1_000},
            {"seq": 2, "kind": "escrow", "vault_id": "v2",
             "outpoint": "b:0", "sats": 500, "obligation_cents": 500},
            {"seq": 3, "kind": "burn",
             "payouts": [payout("n1"), payout("n2")]},
            entry] + (then or [])

    def test_external_fee_reproves_and_tampering_refuses(self):
        books = replay_exit_log(self.log(), {})
        self.assertEqual((books["pool_sats"], books["escrow_outpoints"]),
                         (100, ["c:1"]))
        base = self.log()[3]["external_fee"]
        bad = [
            self.log(fee=1, change=799),          # a mixed fee of 1
            self.log(external={**base, "fee_sats": 1_001,
                               "change_sats": 3_999}),
            self.log(external={**base, "fee_sats": 0,
                               "change_sats": 5_000}),
            self.log(external={**base, "sats": 1_000,
                               "change_sats": 500}),   # dust change
            self.log(external={**base, "sats": 5_001}),  # from air
            self.log(external={**base, "outpoint": "a:0"}),  # the pool's
            self.log(external={**base, "change_outpoint": "c:1"}),
            self.log(external={**base, "change_outpoint": None}),
            self.log(external={**base, "commitment": "payer"}),
            self.log(external={k: v for k, v in base.items()
                               if k != "sats"}),
            # The unsigned entry version 3 wrote: keeping it
            # readable would keep the omission loophole.
            self.log(external={k: v for k, v in base.items()
                               if k != "consent"}),
        ]
        for log in bad:
            with self.assertRaises(WiringRefused):
                replay_exit_log(log, {})

    def test_a_hand_edited_store_has_no_signature(self):
        base = self.log()[3]["external_fee"]
        consent = base["consent"]
        flipped = consent["sig"][:-1] + \
            ("0" if consent["sig"][-1] != "0" else "1")
        # Each entry conserves and is inside every policy; only the
        # consent is wrong, so only the consent can refuse it.
        bad = {
            "one nibble moved": {**base, "consent":
                                 {**consent, "sig": flipped}},
            "extra consent field": {**base, "consent":
                                    {**consent, "note": "trust me"}},
            "ceiling over the cap": {**base, "consent":
                                     {**consent, "max_fee_sats": 1_001}},
            "another key": {**base, "consent": self.consent(
                secret_key=ATTACKER_SECRET)},
            # Signed, one satoshi of ceiling short of the 500 fee.
            "fee above the ceiling": {**base, "consent":
                                      self.consent(max_fee=499)},
            "the coin handed to another key": {**base,
                                               "commitment": ATTACKER},
            "another fee coin signed": {**base, "consent":
                                        self.consent(coin="g:0")},
            # A commitment that is not a curve point signs nothing.
            "no such key": {**base, "commitment": "ff" * 32},
        }
        for name, external in bad.items():
            with self.assertRaises(WiringRefused, msg=name):
                replay_exit_log(self.log(external=external), {})
        # An instruction of the same satoshis and destination swapped
        # under the signature: the books alone would never notice.
        log = self.log()
        log[3]["executed"] = [{"nullifier": "n2:0", "destination": "d",
                               "sats": 700}]
        with self.assertRaises(WiringRefused):
            replay_exit_log(log, {})
        # Pinned to its genesis it replays; in another system, no.
        self.assertEqual(replay_exit_log(self.log(), {}, GENESIS)
                         ["pool_sats"], 100)
        with self.assertRaises(WiringRefused):
            replay_exit_log(self.log(), {}, "00" * 32)
        # A fee raised inside the signed ceiling is inside what the
        # payer authorised, and the replay -- which never saw the
        # chain -- says so honestly: the chain truth was the
        # producer's check, the ceiling is the log's.
        raised = {**base, "fee_sats": 1_000, "change_sats": 4_000}
        self.assertEqual(replay_exit_log(self.log(external=raised), {})
                         ["pool_sats"], 100)

    def test_fee_coin_is_a_nullifier_and_its_change_is_not(self):
        def second(coin, sats):
            return {"seq": 5, "kind": "escrow_change",
                     "parent_outpoint": "c:1", "parent_sats": 800,
                     "executed": [{"nullifier": "n2:0",
                                   "destination": "d", "sats": 700}],
                     "change_outpoint": "d:1", "change_sats": 100,
                     "fee_sats": 0,
                     "external_fee": {
                         "outpoint": coin, "sats": sats,
                         "commitment": PAYER, "fee_sats": 500,
                         "change_outpoint": "d:2",
                         "change_sats": sats - 500,
                         "consent": self.consent(
                             coin=coin, sats=sats,
                             parents=[{"outpoint": "c:1", "sats": 800}],
                             executed=[{"nullifier": "n2:0",
                                        "destination": "d",
                                        "sats": 700}],
                             change=100)}}
        # The change pays again; the spent coin never does.
        books = replay_exit_log(self.log(then=[second("c:2", 4_500)]), {})
        self.assertEqual((books["pool_sats"], books["escrow_outpoints"]),
                         (100, ["d:1"]))
        with self.assertRaises(WiringRefused):
            replay_exit_log(self.log(then=[second("f:0", 5_000)]), {})
        # The change pays again only as booked: a hand-edited store
        # cannot inflate the 4,500-satoshi change coin between
        # payouts, nor hand it to another payer's commitment.
        with self.assertRaises(WiringRefused):
            replay_exit_log(self.log(then=[second("c:2", 9_999)]), {})
        stolen = second("c:2", 4_500)
        stolen["external_fee"]["commitment"] = ATTACKER
        with self.assertRaises(WiringRefused):
            replay_exit_log(self.log(then=[stolen]), {})


if __name__ == "__main__":
    unittest.main()

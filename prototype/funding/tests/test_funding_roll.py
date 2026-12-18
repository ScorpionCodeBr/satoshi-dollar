"""Funding-side rolls: the successor live and signed, or nothing.

Labelled emulation, test keys only.  Measured 2026-12-18 before this
wiring (``roll_tracking.py`` carries it whole): a genuinely confirmed
six-confirmation maturity roll was refused outright by a declared
ledger because no funding caller could re-derive or sign it, and on
an undeclared ledger an invented lock string with no chain at all
booked an ``ACTIVE`` successor.  These tests book that same roll
through the real trackers, the real frozen plans and the real
``TokenLedger`` -- no engine or guard code edited, no certificate
typed by hand on the honest path -- and pin the neighbours: no live,
no signature (counted, not inferred); a rival spend of the
predecessor, a revoked top-up, a reorg, stale evidence, a swapped
successor, a mint certificate replayed as a roll, a non-zero fee,
a reused outpoint, a provoked refusal leaking nothing.  The oracle
is hand arithmetic plus this file's own transaction serializer and
the birth-certificate file's own secp256k1 check, never the code
under test agreeing with itself.

Hand arithmetic, canonical: old lock 22,228,615 sats (C 11,111,111,
buffer 6,393) at 9,000,000; a maturity roll at 9,900,000 locks
C2 10,101,010 a side, buffer2 5,812, successor 20,207,832; the old
vault splits holder 10,101,010 / HP leg 12,121,212 / HP fee 5,115 /
fund 1,278, so at a 2,000-sat fee the top-up must bring exactly
10,108,822 and 10,608,822 leaves 500,000 change.  Coverage at the
roll price: exposure ceil(2,000,576 x 10^8 / 9,900,000) =
20,207,839 (the lock, by 7 sats), coverage 30,311,759, threshold-2
charge 15,155,880, beside the predecessor's standing 16,671,468.
"""
import copy, inspect, sys, unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "engine"))
import test_confirmation_tracking as t
import test_funding_birth_certificate as bc_test
import birth_proof as bp
import confirmation_tracking as ct
import funding_v2 as fv
import mint_wiring as mw
import roll_tracking as rt
from token_ledger import TokenLedger, TokenLedgerError

CREATED = t.CREATED
AT = CREATED + 3600
ROLL_AT = CREATED + 604_800          # maturity, to the second
OBS = ROLL_AT + 3600
P1 = 9_900_000
VERIFIER = bc_test.VERIFIER
USER_PK, HP_PK = bc_test.USER_PK, bc_test.HP_PK
TOPUP = t.H("topup").hex()


def terms(p0=P1, created=ROLL_AT, hp=None, user=None, mint=1_000_000,
          scripts=None, cet_fee=1_000):
    hp, user = hp or t.HP, user or t.USER
    return fv.VaultTermsV2(
        vault_id=t.H(user, hp, *(v.to_bytes(8, "big")
                                 for v in (p0, mint, created))),
        user_pubkey=user, hp_pubkey=hp, p0_cents=p0, mint_cents=mint,
        created_at=created,
        vault_script=t.ts.vault_script(t.GUARDS, user, hp),
        buffer_sats=fv.policy_buffer_sats(mint * 100_000_000 // p0),
        settlement_scripts=scripts or t.SCRIPTS, cet_fee_sats=cet_fee,
        guard_xonly=t.GUARDS)


def own_roll_bytes(inputs, outputs):
    """This file's serializer: v2, sequence fffffffe, locktime 0."""
    b = (2).to_bytes(4, "little") + bytes([len(inputs)])
    for txid, vout in inputs:
        b += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
        b += b"\x00" + (0xFFFFFFFE).to_bytes(4, "little")
    b += bytes([len(outputs)])
    for value, script in outputs:
        b += value.to_bytes(8, "little") + bytes([len(script)]) + script
    return b + (0).to_bytes(4, "little")


class Base(unittest.TestCase):
    def setUp(self):
        self.plan = t.make_plan()
        self.old = self.plan.terms
        self.new = terms()
        self.roll = self.make_roll()
        self.ledger = self.declared()
        self.minter = mw.LiveMinter(self.ledger, verifier_secret=VERIFIER)
        self.signatures = mock.patch.object(
            bp, "sign_birth_proof", wraps=bp.sign_birth_proof).start()
        self.addCleanup(mock.patch.stopall)
        self.minted = self.mint()

    @staticmethod
    def declared():
        ledger = TokenLedger()
        ledger.declare_birth_proof_regime(
            [bp.verifier_for_secret(VERIFIER)], attestation_id="genesis",
            min_confirmations=6)
        return ledger

    def make_roll(self, new=None, old=None, topups=None, fee=2_000,
                  old_txid=None):
        return rt.RollPlan(
            old or self.old, new or self.new,
            old_txid or self.plan.txid_hex, 0,
            topups if topups is not None else
            (rt.RollTopUp(TOPUP, 1, 10_608_822, t.P2TR("funder")),), fee)

    def mint_chain(self):
        return t.FakeChain().add().add([self.plan.txid_hex]).add(n=5)

    def mint(self, ledger=None, minter=None, **kw):
        kw.setdefault("user_account", USER_PK)
        kw.setdefault("hp_account", HP_PK)
        return (minter or self.minter).mint(
            ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY),
            self.mint_chain().evidence([self.plan.raw]),
            observed_at=AT, **kw)

    def chain_with(self, txids=(), confs=6, at=ROLL_AT, salt="main",
                   base=None):
        c = t.FakeChain(salt=salt,
                        specs=(base or self.mint_chain()).specs)
        c.add(list(txids), time=at + 600)
        for i in range(2, confs + 1):
            c.add(time=at + 600 * i)
        return c

    def tracker(self, plan=None, policy=None):
        return rt.RollTracker(plan or self.roll, t.CHECKPOINT,
                              policy or t.POLICY)

    def do_roll(self, chain=None, raws=None, pool=(), at=OBS,
                tracker=None, minter=None, **kw):
        chain = self.chain_with([self.roll.txid_hex]) \
            if chain is None else chain
        raws = [self.roll.raw] if raws is None else raws
        return (minter or self.minter).roll(
            tracker or self.tracker(),
            chain.evidence(raws) if isinstance(chain, t.FakeChain) else chain,
            ct.MempoolEvidence(tuple(pool)), observed_at=at, **kw)

    def refused(self, *args, **kw):
        with self.assertRaises(mw.MintRefused) as caught:
            self.do_roll(*args, **kw)
        self.assertEqual(
            self.ledger.vault_record(self.old.vault_id.hex())["state"],
            "ACTIVE")
        return str(caught.exception)


class OneSignedRoll(Base):
    def test_the_frozen_roll_by_hand_and_by_own_bytes(self):
        s = self.old.settlement_scripts
        outputs = [(20_207_832, bytes(self.new.vault_script)),
                   (12_121_212, bytes(s.hp_leg_escrow)),
                   (5_115, bytes(s.hp_fee)), (1_278, bytes(s.fund)),
                   (500_000, bytes(s.hp_fee))]
        self.assertEqual(list(self.roll.outputs), outputs)
        self.assertEqual(self.roll.amounts, {
            "holder_sats": 10_101_010, "new_vault_sats": 20_207_832,
            "new_buffer_sats": 5_812, "hp_leg_sats": 12_121_212,
            "hp_fee_sats": 5_115, "fund_sats": 1_278,
            "dust_to_change_sats": 0, "topup_needed_sats": 10_108_822,
            "topup_sats": 10_608_822, "change_sats": 500_000,
            "fee_sats": 2_000})
        self.assertEqual(22_228_615 + 10_608_822,
                         sum(v for v, _ in outputs) + 2_000)
        own = own_roll_bytes([(self.plan.txid_hex, 0), (TOPUP, 1)], outputs)
        self.assertEqual(self.roll.raw, own)
        self.assertEqual(self.roll.txid_hex, t.txid(own))

    def test_live_roll_books_under_the_declared_regime(self):
        booked = self.do_roll()
        cert = booked["birth_certificate"]
        self.assertEqual(self.signatures.call_count, 2)   # mint, then roll
        self.assertEqual(
            {k: cert[k] for k in cert if k not in ("verifier", "signature")},
            {"version": 4, "domain": "satd-engine-birth-proof-v4",
             "ledger_id": self.ledger.birth_proof_state()["ledger_id"],
             "mint_fee_bps": 0, "kind": "roll",
             "vault_id": self.new.vault_id.hex(),
             "old_vault_id": self.old.vault_id.hex(),
             "user": USER_PK, "hp_of_record": HP_PK,
             "mint_cents": 1_000_000,
             "outpoint": f"{self.roll.txid_hex}:0",
             "collateral_sats": 20_207_832,
             "terms_hash": self.new.terms_hash.hex(),
             "stability_bps_annual": 300, "stability_cycle_days": 7,
             "stability_buffer_cents": 576, "confirmations": 6,
             "verified_at": OBS, "oracle_set_id": None, "oracle_epoch": 0,
             "coverage": None, "verified_bonds": None})
        self.assertTrue(bc_test.signature_verifies(cert))
        self.assertFalse(bc_test.signature_verifies(
            {**cert, "mint_fee_bps": 10}))
        self.assertEqual(booked["fee_charged_cents"], 0)
        self.assertEqual(booked["new_vault"]["state"], "ACTIVE")
        self.assertEqual(booked["new_vault"]["birth_proof"]["kind"], "roll")
        self.assertEqual(booked["live_roll"]["old_outpoint"],
                         f"{self.plan.txid_hex}:0")
        self.assertEqual(booked["live_roll"]["roll_price_cents"], P1)
        self.assertEqual(
            self.ledger.vault_record(self.old.vault_id.hex())["state"],
            "ROLLED")
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)
        self.assertEqual(self.ledger.satd_balance(USER_PK), 999_000)
        self.assertEqual(self.ledger.bull2_balance(
            self.new.vault_id.hex(), HP_PK), 1_000_000)
        self.assertNotIn(VERIFIER.hex(), repr(booked))
        self.assertTrue(self.ledger.audit())
        restored = TokenLedger.from_dict(self.ledger.to_dict())
        self.assertEqual(restored.vault_record(
            self.new.vault_id.hex())["state"], "ACTIVE")
        # The same roll again: the predecessor is spent in the books,
        # and no second signature is made for it.
        with self.assertRaisesRegex(mw.MintRefused, "ROLLED"):
            self.do_roll()
        self.assertEqual(self.signatures.call_count, 2)

    def test_a_new_hedge_provider_books_and_a_label_does_not(self):
        hp2 = t._pub("hp2")
        scripts = t.bc.SettlementScripts(t.P2TR("a"), t.P2TR("b"),
                                         t.P2TR("c2"), t.P2TR("d"))
        new = terms(hp=hp2, scripts=scripts)
        plan = self.make_roll(new=new)
        chain = self.chain_with([plan.txid_hex])
        self.assertIn("does not name", self.refused(
            chain, [plan.raw], tracker=self.tracker(plan),
            hp_account="hp-b"))
        # The old HP by default is not the successor's key either.
        self.assertIn("does not name", self.refused(
            chain, [plan.raw], tracker=self.tracker(plan)))
        booked = self.do_roll(chain, [plan.raw], tracker=self.tracker(plan),
                              hp_account="pk:" + hp2.hex())
        self.assertEqual(booked["birth_certificate"]["hp_of_record"],
                         "pk:" + hp2.hex())
        self.assertEqual(self.ledger.bull2_balance(
            new.vault_id.hex(), "pk:" + hp2.hex()), 1_000_000)
        self.assertTrue(self.ledger.audit())

    def test_dust_share_stays_in_the_change(self):
        # 4,498,900: holder 22,227,655, buffer paid 960, fund 192
        # (dust), HP fee 768, HP leg 0 -- the buffer doing its job
        # just below the floor, dust reported, never an output.
        new = terms(p0=4_498_900)
        plan = self.make_roll(new=new, topups=(
            rt.RollTopUp(TOPUP, 1, 30_000_000, t.P2TR("funder")),))
        amounts = plan.amounts
        self.assertEqual((amounts["hp_leg_sats"], amounts["hp_fee_sats"],
                          amounts["fund_sats"],
                          amounts["dust_to_change_sats"]), (0, 768, 0, 192))
        self.assertEqual(len(plan.outputs), 3)
        self.assertEqual(22_228_615 + 30_000_000,
                         sum(v for v, _ in plan.outputs) + 2_000)


class PlanRefusals(Base):
    def test_every_bad_roll_is_refused_at_construction(self):
        big = (rt.RollTopUp(TOPUP, 1, 40_000_000, t.P2TR("f")),)
        cases = {
            "short holder": lambda: self.make_roll(
                new=terms(p0=4_000_000), topups=big),
            "past 8x": lambda: self.make_roll(
                new=terms(p0=72_000_001), topups=big),
            "changed mint": lambda: self.make_roll(
                new=terms(mint=2_000_000), topups=big),
            "another user": lambda: self.make_roll(
                new=terms(user=t._pub("user2")), topups=big),
            "not after": lambda: self.make_roll(
                new=terms(created=CREATED), topups=big),
            "underfunded": lambda: self.make_roll(topups=(
                rt.RollTopUp(TOPUP, 1, 10_108_821, t.P2TR("f")),)),
            "dust change": lambda: self.make_roll(topups=(
                rt.RollTopUp(TOPUP, 1, 10_108_822 + 330, t.P2TR("f")),)),
            "fee cap": lambda: self.make_roll(fee=222_287, topups=big),
            "vault as topup": lambda: self.make_roll(topups=(
                rt.RollTopUp(self.plan.txid_hex, 0, 40_000_000,
                             t.P2TR("f")),)),
            "repeated topup": lambda: self.make_roll(topups=big + big),
            "no topup": lambda: self.make_roll(topups=()),
            "17 topups": lambda: self.make_roll(topups=tuple(
                rt.RollTopUp(t.H("c", i).hex(), 0, 1_000_000, t.P2TR("f"))
                for i in range(17))),
            "non-P2TR topup": lambda: rt.RollTopUp(
                TOPUP, 1, 40_000_000, t.P2WPKH("f")),
            "dust topup": lambda: rt.RollTopUp(TOPUP, 1, 330, t.P2TR("f")),
        }
        for name, build in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(rt.RollRefused):
                    build()
        # Exactly at the lines, the roll exists: 8.0x, the fee cap,
        # the exact top-up with no change.
        self.make_roll(new=terms(p0=72_000_000), topups=big)
        self.make_roll(fee=222_286, topups=big)
        exact = self.make_roll(topups=(
            rt.RollTopUp(TOPUP, 1, 10_108_822, t.P2TR("f")),))
        self.assertEqual(exact.amounts["change_sats"], 0)


class NoLiveNoSignature(Base):
    def test_every_not_live_or_stale_neighbour_signs_nothing(self):
        settlement = t.raw_tx([(self.plan.txid_hex, 0)], value=22_000_000)
        revoke = t.raw_tx([(TOPUP, 1)], value=10_000_000)
        spender = t.raw_tx([(self.roll.txid_hex, 0)], value=20_000_000)
        empty = self.chain_with(())
        self.assertIn("broadcast_unseen", self.refused(empty, []))
        self.assertIn("in_mempool",
                      self.refused(empty, [], pool=[self.roll.raw]))
        self.assertIn("conflict_in_mempool", self.refused(
            empty, [], pool=[settlement]))
        self.assertIn("conflict_in_mempool", self.refused(
            empty, [], pool=[self.roll.raw, revoke]))
        self.assertIn("5 of 6", self.refused(
            self.chain_with([self.roll.txid_hex], confs=5),
            [self.roll.raw], at=ROLL_AT + 3000))
        self.assertIn("successor_spend_pending", self.refused(
            pool=[spender]))
        spent = self.chain_with([self.roll.txid_hex])
        spent.add([t.txid(spender)], time=ROLL_AT + 4200)
        self.assertIn("successor_spent", self.refused(
            spent, [self.roll.raw, spender], at=ROLL_AT + 4200))
        self.assertIn("bytes were not presented", self.refused(raws=[]))
        self.assertIn("expired_unconfirmed", self.refused(
            empty, [], at=ROLL_AT + 21_601))
        late = self.chain_with([self.roll.txid_hex], at=ROLL_AT + 21_001)
        self.assertIn("confirmed_too_late", self.refused(
            late, [self.roll.raw], at=ROLL_AT + 21_001 + 3600))
        self.assertIn("7201 seconds old",
                      self.refused(at=OBS + 7201))
        self.assertIn("in the future", self.refused(at=OBS - 7201))
        self.assertEqual(self.signatures.call_count, 1)   # the mint only
        # And the honest evidence still books after every refusal.
        self.assertEqual(self.do_roll()["new_vault"]["state"], "ACTIVE")

    def test_a_conflict_to_depth_is_terminal(self):
        settlement = t.raw_tx([(self.plan.txid_hex, 0)], value=22_000_000)
        tracker = self.tracker()
        self.assertIn("aborted_conflict", self.refused(
            self.chain_with([t.txid(settlement)]), [settlement],
            tracker=tracker))
        # A deeper reorg showing the roll does not resurrect it.
        self.assertIn("terminal", self.refused(tracker=tracker))
        self.assertEqual(tracker.alarms[-1]["alarm"],
                         "resurrection_refused")
        self.assertEqual(self.signatures.call_count, 1)

    def test_no_cached_live_survives_a_reorg_or_replay(self):
        tracker = self.tracker()
        verdict = tracker.observe(
            self.chain_with([self.roll.txid_hex]).evidence([self.roll.raw]),
            observed_at=OBS)
        self.assertEqual(verdict["state"], "live")
        fork = self.chain_with((), salt="fork")
        self.assertIn("reorged_out", self.refused(
            fork, [], tracker=tracker))
        # The formerly live tip, replayed, is refused as evidence.
        self.assertIn("superseded", self.refused(tracker=tracker))
        self.assertEqual(self.signatures.call_count, 1)

    def test_a_swapped_successor_is_a_conflict_not_this_roll(self):
        other = self.make_roll(new=terms(p0=10_800_000), topups=(
            rt.RollTopUp(TOPUP, 1, 20_000_000, t.P2TR("f")),))
        self.assertIn("aborted_conflict", self.refused(
            self.chain_with([other.txid_hex]), [other.raw]))
        # Forged whole: the roll and a rival spend in one chain.
        settlement = t.raw_tx([(self.plan.txid_hex, 0)], value=22_000_000)
        c = self.chain_with([self.roll.txid_hex, t.txid(settlement)])
        self.assertIn("forged", self.refused(
            c, [self.roll.raw, settlement]))
        self.assertEqual(self.signatures.call_count, 1)


class PreEvidenceAndEngine(Base):
    def test_predecessor_and_policy_refusals_poison_no_tracker(self):
        # Another lock than the ledger's, and terms the signed birth
        # never committed to (same vault id, another CET fee).
        wrong = self.make_roll(old_txid=t.H("elsewhere").hex())
        self.assertIn("some other lock",
                      self.refused(tracker=self.tracker(wrong)))
        edited = self.make_roll(old=terms(p0=9_000_000, created=CREATED,
                                          cet_fee=2_000))
        self.assertIn("signed birth",
                      self.refused(tracker=self.tracker(edited)))
        weak = ct.TrackingPolicy(expected_bits=ct.REGTEST_BITS,
                                 required_confirmations=5)
        self.assertIn("weaker than the mint floor",
                      self.refused(tracker=self.tracker(policy=weak)))
        self.assertIn("maturity", self.refused(at=self.new.maturity))
        with self.assertRaisesRegex(mw.MintRefused, "RollTracker"):
            self.minter.roll(
                ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY),
                self.mint_chain().evidence([]), observed_at=OBS)
        self.assertNotIn("mint_fee_bps",
                         inspect.signature(mw.LiveMinter.roll).parameters)
        self.assertNotIn("user_account",
                         inspect.signature(mw.LiveMinter.roll).parameters)
        self.assertEqual(self.signatures.call_count, 1)
        self.assertEqual(self.do_roll()["new_vault"]["state"], "ACTIVE")

    def test_a_predecessor_the_books_do_not_hold(self):
        ledger = self.declared()
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
        with self.assertRaisesRegex(mw.MintRefused, "no vault"):
            self.do_roll(minter=minter)

    def test_mint_certificate_replay_and_a_nonzero_fee_die(self):
        mint_cert = self.minted["birth_certificate"]
        with self.assertRaises(TokenLedgerError):
            self.ledger.roll_vault(
                self.old.vault_id.hex(), self.new.vault_id.hex(),
                f"{self.roll.txid_hex}:0", lock_proof=dict(mint_cert))
        # Even the pinned key signing a 500 bps roll fee books nothing:
        # the engine binds zero, and this caller cannot express another.
        cert = bp.sign_birth_proof(VERIFIER, bp.build_birth_proof(
            ledger_id=self.ledger.birth_proof_state()["ledger_id"],
            mint_fee_bps=500, kind="roll",
            vault_id=self.new.vault_id.hex(),
            old_vault_id=self.old.vault_id.hex(), user=USER_PK,
            hp_of_record=HP_PK, mint_cents=1_000_000,
            outpoint=f"{self.roll.txid_hex}:0",
            collateral_sats=20_207_832,
            terms_hash=self.new.terms_hash.hex(),
            stability_bps_annual=300, stability_cycle_days=7,
            stability_buffer_cents=576, confirmations=6, verified_at=OBS,
            oracle_set_id=None, oracle_epoch=0, coverage=None,
            verified_bonds=None))
        with self.assertRaisesRegex(TokenLedgerError, "mint_fee_bps"):
            self.ledger.roll_vault(
                self.old.vault_id.hex(), self.new.vault_id.hex(),
                f"{self.roll.txid_hex}:0", stability_buffer_cents=576,
                lock_proof=cert)
        self.assertEqual(self.ledger.vault_record(
            self.old.vault_id.hex())["state"], "ACTIVE")

    def test_a_provoked_refusal_leaks_no_certificate_anywhere(self):
        try:
            self.do_roll(oracle_set_id="never-declared")
            self.fail("undeclared oracle set booked")
        except TokenLedgerError as caught:
            exc = caught
        seen = []
        while exc is not None:
            tb = exc.__traceback__
            while tb is not None:
                seen.append(repr(tb.tb_frame.f_locals))
                tb = tb.tb_next
            exc = exc.__context__ or exc.__cause__
        self.assertTrue(seen)
        self.assertNotIn("signature", " ".join(seen))
        self.assertNotIn(VERIFIER.hex(), " ".join(seen))
        booked = self.do_roll(at=OBS + 60)
        self.assertEqual(booked["birth_certificate"]["verified_at"],
                         OBS + 60)
        self.assertEqual(self.signatures.call_count, 3)

    def test_opaque_roll_is_live_or_nothing_and_one_outpoint(self):
        ledger = TokenLedger()
        minter = mw.LiveMinter(ledger)
        self.mint(minter=minter, user_account="user-a", hp_account="hp-a")
        # The successor outpoint, already spent on another birth.
        ledger.activate_vault("squatter", "user-a", "hp-a", 100_000,
                              f"{self.roll.txid_hex}:0")
        with self.assertRaisesRegex(mw.MintRefused, "already birthed"):
            self.do_roll(minter=minter)
        ledger2 = TokenLedger()
        minter2 = mw.LiveMinter(ledger2)
        self.mint(minter=minter2, user_account="user-a", hp_account="hp-a")
        with self.assertRaisesRegex(mw.MintRefused, "broadcast_unseen"):
            self.do_roll(self.chain_with(()), [], minter=minter2)
        booked = self.do_roll(minter=minter2)
        self.assertNotIn("birth_certificate", booked)
        self.assertEqual(booked["new_vault"]["state"], "ACTIVE")
        self.assertEqual(ledger2.satd_supply(), 1_000_000)


class CoveredRoll(Base):
    def covered_ledger(self, verified=False):
        ledger = self.declared()
        ledger.declare_oracle_set("set-a", "g", 1)
        return ledger

    @staticmethod
    def offered(price, at, name):
        return {"shard_id": "s1", "price_cents_per_btc": price,
                "price_attested_at": at, "attested_now": at,
                "liability_end": at + 14 * 86_400, "attestation_id": name}

    def test_attested_coverage_beside_the_predecessor(self):
        ledger = self.covered_ledger()
        ledger.require_stake_coverage("g")
        ledger.register_coverage_shard(
            "s1", {"j1": 40_000_000, "j2": 40_000_000}, 2, "g")
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
        self.mint(minter=minter, oracle_set_id="set-a",
                  coverage=self.offered(9_000_000, AT, "a1"))
        # A ten-times price prices the successor lock smaller than
        # itself; tribunal evidence in the attested regime is
        # decoration.  Neither books.
        with self.assertRaises(TokenLedgerError):
            self.do_roll(minter=minter, oracle_set_id="set-a",
                         coverage=self.offered(99_000_000, OBS, "a2"))
        with self.assertRaises(TokenLedgerError):
            self.do_roll(minter=minter, oracle_set_id="set-a",
                         coverage=self.offered(P1, OBS, "a2"),
                         bond_evidence={"tribunal_blocks": [],
                                        "bond_price_cents": 1,
                                        "bond_price_attested_at": OBS})
        booked = self.do_roll(minter=minter, oracle_set_id="set-a",
                              coverage=self.offered(P1, OBS, "a2"))
        cert = booked["birth_certificate"]
        self.assertEqual(cert["oracle_set_id"], "set-a")
        self.assertEqual(cert["coverage"]["exposure_sats"], 20_207_839)
        self.assertEqual(cert["coverage"]["charge_sats"], 15_155_880)
        self.assertIsNone(cert["verified_bonds"])
        self.assertTrue(bc_test.signature_verifies(cert))
        self.assertTrue(ledger.audit())

    def test_verified_bonds_rederived_at_the_roll(self):
        import signed_intents, verified_bonds as vb
        chains, judges = vb._chains, ["j1", "j2"]
        secrets = {j: bytes([21 + i]) * 32 for i, j in enumerate(judges)}
        keys = {j: signed_intents.account_for_secret(secrets[j])
                for j in judges}
        units = 250_000_000     # 50,000,000 sats at 9M, 45,454,545 at 9.9M
        chain, ts = vb.TribunalChain(), AT - 3000

        def add(items=(), when=None):
            nonlocal ts
            ts = ts + 300 if when is None else when
            return chain.add_block(list(items), timestamp=ts)

        tx = chains.encode_tx(
            "coinbase", [], [{"sats": units, "script": "miner",
                              "commitment": None} for _ in judges],
            {"height": chain.tip_height + 1})
        add([tx])
        locks = []
        for v, judge in enumerate(judges):
            locks.append(chain.lock_bond(
                secrets[judge], [(chains.item_id(tx), v)], units,
                {"contract_id": "tribunal-1", "shard_id": "s1",
                 "judge": judge, "judge_key": keys[judge],
                 "liability_until": OBS + 60 * 86_400}))
        add(locks)
        for _ in range(vb.MIN_CONFIRMATIONS - 1):
            add()
        ledger = self.covered_ledger()
        ledger.require_verified_stake_coverage("tribunal-1", "g")
        ledger.register_verified_coverage_shard(
            "s1", 2, keys, copy.deepcopy(chain.blocks), AT, 9_000_000,
            1_800_000, AT, "g")
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)

        def evidence(at):
            return {"tribunal_blocks": copy.deepcopy(chain.blocks),
                    "bond_price_cents": 1_800_000,
                    "bond_price_attested_at": at}

        self.mint(minter=minter, oracle_set_id="set-a",
                  coverage=self.offered(9_000_000, AT, "a1"),
                  bond_evidence=evidence(AT))
        add(when=OBS)           # a fresh tribunal tip at the roll
        before = self.signatures.call_count
        with self.assertRaises(TokenLedgerError):
            self.do_roll(minter=minter, oracle_set_id="set-a",
                         coverage=self.offered(P1, OBS, "a2"))
        self.assertEqual(self.signatures.call_count, before)
        booked = self.do_roll(minter=minter, oracle_set_id="set-a",
                              coverage=self.offered(P1, OBS, "a2"),
                              bond_evidence=evidence(OBS))
        cert = booked["birth_certificate"]
        self.assertEqual(cert["coverage"]["charge_sats"], 15_155_880)
        self.assertEqual(cert["verified_bonds"]["bonds_sats"],
                         {"j1": 45_454_545, "j2": 45_454_545})
        self.assertEqual(cert["verified_bonds"]["units"],
                         {"j1": units, "j2": units})
        self.assertTrue(bc_test.signature_verifies(cert))
        self.assertTrue(ledger.audit())


class RollEvidenceCaps(Base):
    def test_the_roll_tracker_refuses_a_dump_whole(self):
        tracker = self.tracker()
        dump = [t.raw_tx([(t.H("junk", i).hex(), 0)]) for i in range(129)]
        with self.assertRaisesRegex(ct.TrackingError,
                                    "nothing here truncates"):
            tracker.observe(self.mint_chain().evidence(),
                            ct.MempoolEvidence(tuple(dump)),
                            observed_at=OBS)
        self.assertEqual(tracker.history, [])
        # At the cap, the ordinary verdict, unchanged.
        v = tracker.observe(self.chain_with([self.roll.txid_hex])
                            .evidence([self.roll.raw]),
                            ct.MempoolEvidence(tuple(dump[:128])),
                            observed_at=OBS)
        self.assertEqual(v["state"], "live")


if __name__ == "__main__":
    unittest.main()

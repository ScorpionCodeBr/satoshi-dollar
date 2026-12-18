"""The funding half of the birth-proof regime, end to end.

Labelled emulation, test keys only.  Measured 2026-12-18 before this
wiring: a ledger that had declared the engine's birth-proof regime at
genesis refused the funding minter's genuinely live six-confirmation
canonical vault outright ("an opaque lock_proof_id births nothing",
supply 0), because no funding caller produced a certificate at all.
These tests book that same vault through the real tracker, the real
frozen plan and the real ``TokenLedger`` -- no engine code edited, no
certificate typed by hand on the honest path -- and pin the refusals
around it: no live, no signature (counted, not inferred); mismatched
regimes, keys, depths and accounts refused whole; tampered, replayed
and other-outpoint certificates refused by the engine's own
re-derivation.  The signature oracle below is this file's own
secp256k1 arithmetic over the canonical digest, not the engine's
verifier agreeing with itself.  The seam this file once pinned --
no ledger identity, a copy accepted by a second ledger pinning the
same key -- closed with format v2 (2026-12-18): that test now proves
the refusal, and the resolved mint fee is signed too.
"""
import hashlib, inspect, json, sys, threading, time, unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "engine"))
import test_confirmation_tracking as t
import birth_proof as bp
import confirmation_tracking as ct
import mint_wiring as mw
from token_ledger import TokenLedger, TokenLedgerError

CREATED = t.CREATED
AT = CREATED + 3600
VERIFIER = bytes(range(1, 33))            # test key only, never a real one
STRANGER = bytes(range(101, 133))         # test key only
USER_PK = "pk:" + t.USER.hex()
HP_PK = "pk:" + t.HP.hex()

# -- independent secp256k1 oracle (no engine or funding code) -------------
_P = 2 ** 256 - 2 ** 32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None or b is None:
        return b or a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    lam = ((3 * a[0] ** 2) * pow(2 * a[1], -1, _P) if a == b
           else (b[1] - a[1]) * pow(b[0] - a[0], -1, _P)) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return (x, (lam * (a[0] - x) - a[1]) % _P)


def _mul(k, point=_G):
    out = None
    while k:
        if k & 1:
            out = _add(out, point)
        point, k = _add(point, point), k >> 1
    return out


def signature_verifies(cert):
    body = {k: v for k, v in cert.items() if k != "signature"}
    z = int.from_bytes(hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()).digest(),
        "big")
    pub = cert["verifier"][3:]
    x = int(pub[2:], 16)
    y = pow((pow(x, 3, _P) + 7) % _P, (_P + 1) // 4, _P)
    if (y % 2 == 1) != (pub[:2] == "03"):
        y = _P - y
    sig = bytes.fromhex(cert["signature"])
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    w = pow(s, -1, _N)
    point = _add(_mul(z * w % _N), _mul(r * w % _N, (x, y)))
    return point is not None and point[0] % _N == r and s <= _N // 2


class Signing(t.Base):
    def setUp(self):
        super().setUp()
        self.ledger = self.declared()
        self.minter = mw.LiveMinter(self.ledger, verifier_secret=VERIFIER)
        real = bp.sign_birth_proof
        self.signatures = mock.patch.object(
            bp, "sign_birth_proof", wraps=real).start()
        self.addCleanup(mock.patch.stopall)

    @staticmethod
    def declared(secret=VERIFIER, min_confirmations=6):
        ledger = TokenLedger()
        ledger.declare_birth_proof_regime(
            [bp.verifier_for_secret(secret)], attestation_id="genesis",
            min_confirmations=min_confirmations)
        return ledger

    def mint(self, chain, raws=(), pool=(), at=AT, tracker=None,
             minter=None, **kw):
        kw.setdefault("user_account", USER_PK)
        kw.setdefault("hp_account", HP_PK)
        return (minter or self.minter).mint(
            tracker or self.t,
            chain.evidence(raws) if isinstance(chain, t.FakeChain) else chain,
            ct.MempoolEvidence(tuple(pool)), observed_at=at, **kw)

    def refused(self, *args, **kw):
        before = self.ledger.satd_supply()
        with self.assertRaises(mw.MintRefused) as caught:
            self.mint(*args, **kw)
        self.assertEqual(self.ledger.satd_supply(), before)
        return str(caught.exception)


class OneSignedBirth(Signing):
    def test_live_funding_books_under_the_declared_regime(self):
        booked = self.mint(self.funded_chain(6), [self.plan.raw])
        cert, terms = booked["birth_certificate"], self.plan.terms
        self.assertEqual(self.signatures.call_count, 1)
        # Exactly the resolved birth, field by field, by hand.
        self.assertEqual(
            {k: cert[k] for k in cert if k not in ("verifier", "signature")},
            {"version": 4, "domain": "satd-engine-birth-proof-v4",
             "ledger_id": self.ledger.birth_proof_state()["ledger_id"],
             "mint_fee_bps": 10,
             "kind": "mint", "vault_id": terms.vault_id.hex(),
             "old_vault_id": None, "user": USER_PK, "hp_of_record": HP_PK,
             "mint_cents": 1_000_000,
             "outpoint": f"{self.plan.txid_hex}:0",
             "collateral_sats": 22_228_615,   # the whole vault UTXO
             "terms_hash": terms.terms_hash.hex(),
             "stability_bps_annual": 300, "stability_cycle_days": 7,
             "stability_buffer_cents": 576,   # ceil(1e6*300*7/(10^4*365))
             "confirmations": 6, "verified_at": AT,
             "oracle_set_id": None, "oracle_epoch": 0,
             "coverage": None, "verified_bonds": None})
        self.assertEqual(cert["verifier"], bp.verifier_for_secret(VERIFIER))
        self.assertTrue(signature_verifies(cert))
        self.assertFalse(signature_verifies({**cert, "mint_cents": 9_999_999}))
        # The engine booked what was signed, and says so in its record.
        self.assertEqual(booked["state"], "ACTIVE")
        self.assertEqual(booked["stability_buffer_initial_cents"], 576)
        self.assertEqual(booked["birth_proof"]["collateral_sats"], 22_228_615)
        self.assertEqual(booked["birth_proof"]["verifier"], cert["verifier"])
        self.assertEqual(booked["live_funding"]["vault_sats"], 22_228_615)
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)
        self.assertEqual(self.ledger.satd_balance(USER_PK), 999_000)
        self.assertNotIn(VERIFIER.hex(), repr(booked))
        self.assertTrue(self.ledger.audit())     # replay re-verifies it
        restored = TokenLedger.from_dict(self.ledger.to_dict())
        self.assertEqual(restored.satd_supply(), 1_000_000)
        self.assertTrue(restored.birth_proof_state()["required"])

    def test_the_bridge_xonly_convention_books_too(self):
        booked = self.mint(self.funded_chain(6), [self.plan.raw],
                           user_account="xonly:" + t.USER[1:].hex(),
                           hp_account="xonly:" + t.HP[1:].hex())
        self.assertEqual(booked["birth_certificate"]["user"],
                         "xonly:" + t.USER[1:].hex())
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)

    def test_a_second_vault_signs_its_own_numbers(self):
        self.mint(self.funded_chain(6), [self.plan.raw])
        other = t.make_plan(mint=2_000_000, coin="other")
        tracker = ct.FundingTracker(other, t.CHECKPOINT, t.POLICY)
        c = t.FakeChain().add().add([other.txid_hex]).add(n=5)
        booked = self.mint(c, [other.raw], tracker=tracker)
        cert = booked["birth_certificate"]
        self.assertEqual(cert["mint_cents"], 2_000_000)
        self.assertEqual(cert["stability_buffer_cents"], 1_151)
        self.assertEqual(cert["collateral_sats"], other.terms.vault_sats)
        self.assertEqual(cert["outpoint"], f"{other.txid_hex}:0")
        self.assertTrue(signature_verifies(cert))
        self.assertEqual(self.ledger.satd_supply(), 3_000_000)
        self.assertTrue(self.ledger.audit())

    def test_one_outpoint_one_birth_and_no_second_signature(self):
        self.mint(self.funded_chain(6), [self.plan.raw])
        fresh = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        self.assertIn("already birthed", self.refused(
            self.funded_chain(6), [self.plan.raw], tracker=fresh))
        self.assertEqual(self.signatures.call_count, 1)


class NoLiveNoSignature(Signing):
    def test_every_not_live_or_stale_neighbour_signs_nothing(self):
        empty = t.FakeChain().add()
        self.assertIn("broadcast_unseen", self.refused(empty))
        self.assertIn("in_mempool",
                      self.refused(empty, pool=[self.plan.raw]))
        self.assertIn("5 of 6",
                      self.refused(self.funded_chain(5), [self.plan.raw]))
        self.assertIn("vault_spend_pending", self.refused(
            self.funded_chain(6), [self.plan.raw], pool=[self.spender]))
        # Old evidence, genuinely live headers and all: the engine has
        # no clock, so old is stopped here, before any signature.
        tracker = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        self.assertIn("7201 seconds old", self.refused(
            self.funded_chain(6), [self.plan.raw], tracker=tracker,
            at=CREATED + 4200 + 7201))
        self.assertEqual(self.signatures.call_count, 0)
        self.assertEqual(self.ledger.satd_supply(), 0)

    def test_declared_depth_over_the_live_depth_signs_nothing(self):
        ledger = self.declared(min_confirmations=8)
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
        with self.assertRaisesRegex(mw.MintRefused, "under the 8"):
            self.mint(self.funded_chain(6), [self.plan.raw], minter=minter)
        self.assertEqual(self.signatures.call_count, 0)
        booked = self.mint(self.funded_chain(8), [self.plan.raw],
                           minter=minter, at=CREATED + 5400)
        self.assertEqual(booked["birth_certificate"]["confirmations"], 8)
        self.assertEqual(ledger.satd_supply(), 1_000_000)

    def test_a_ledger_refusal_hands_out_no_certificate(self):
        # Format v2 signs the fee and v3 derives coverage before
        # signing, so both die unsigned; the post-signing ledger
        # refusal is provoked with an oracle set nobody declared.
        with self.assertRaises(mw.MintRefused):
            self.mint(self.funded_chain(6), [self.plan.raw],
                      mint_fee_bps=10_000)
        self.assertEqual(self.signatures.call_count, 0)
        with self.assertRaises(TokenLedgerError):
            self.mint(self.funded_chain(6), [self.plan.raw],
                      coverage={"shard_id": "s1"})
        self.assertEqual(self.signatures.call_count, 0)
        with self.assertRaises(TokenLedgerError) as caught:
            self.mint(self.funded_chain(6), [self.plan.raw],
                      oracle_set_id="never-declared")
        self.assertNotIn("signature", repr(caught.exception.args))
        self.assertEqual(self.ledger.satd_supply(), 0)
        # The retry re-observes and re-signs at its own instant; the
        # certificate that books is not the refused attempt's.
        booked = self.mint(self.funded_chain(6), [self.plan.raw], at=AT + 60)
        self.assertEqual(booked["birth_certificate"]["verified_at"], AT + 60)
        self.assertEqual(self.signatures.call_count, 2)


class RegimeKeyAndAccounts(Signing):
    def test_both_regime_mismatches_refuse_by_name(self):
        unsigned = mw.LiveMinter(self.ledger)
        self.assertIn("holds no verifier key", self.refused(
            self.funded_chain(6), [self.plan.raw], minter=unsigned))
        opaque = TokenLedger()
        signing = mw.LiveMinter(opaque, verifier_secret=VERIFIER)
        with self.assertRaisesRegex(mw.MintRefused, "never declared"):
            self.mint(self.funded_chain(6), [self.plan.raw], minter=signing)
        self.assertEqual(opaque.satd_supply(), 0)
        self.assertEqual(self.signatures.call_count, 0)

    def test_a_key_genesis_did_not_pin_signs_nothing(self):
        stranger = mw.LiveMinter(self.ledger, verifier_secret=STRANGER)
        self.assertIn("not pinned", self.refused(
            self.funded_chain(6), [self.plan.raw], minter=stranger))
        self.assertEqual(self.signatures.call_count, 0)

    def test_the_key_is_pinned_at_construction_only(self):
        self.assertNotIn("verifier_secret",
                         inspect.signature(mw.LiveMinter.mint).parameters)
        self.assertEqual(self.minter.verifier_id,
                         bp.verifier_for_secret(VERIFIER))
        for bad in (b"short", bytes(32), "pk:typed", 7):
            with self.assertRaises(mw.MintRefused):
                mw.LiveMinter(self.ledger, verifier_secret=bad)
        # Declared after the minter was built still governs it.
        ledger = TokenLedger()
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
        ledger.declare_birth_proof_regime(
            [bp.verifier_for_secret(VERIFIER)], attestation_id="genesis")
        booked = self.mint(self.funded_chain(6), [self.plan.raw],
                           minter=minter)
        self.assertEqual(booked["mint_cents"], 1_000_000)

    def test_accounts_must_name_the_terms_keys(self):
        for kw in ({"user_account": "user-a"},
                   {"hp_account": "hp-a"},
                   {"user_account": HP_PK, "hp_account": USER_PK},
                   {"user_account": "pk:" + "02" + "11" * 32}):
            with self.subTest(**kw):
                self.assertIn("does not name", self.refused(
                    self.funded_chain(6), [self.plan.raw], **kw))
        self.assertEqual(self.signatures.call_count, 0)


class TheEngineRefusesTheRest(Signing):
    def setUp(self):
        super().setUp()
        self.booked = self.mint(self.funded_chain(6), [self.plan.raw])
        self.cert = self.booked["birth_certificate"]
        self.args = (self.cert["vault_id"], USER_PK, HP_PK, 1_000_000,
                     self.cert["outpoint"])

    def test_replay_here_dies_on_the_nullifier_whatever_the_name(self):
        with self.assertRaisesRegex(TokenLedgerError, "already birthed"):
            self.ledger.activate_vault(
                "renamed", USER_PK, HP_PK, 1_000_000, self.cert["outpoint"],
                lock_proof={**self.cert, "vault_id": "renamed"})
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)

    def test_tampered_and_other_outpoint_refused_whole(self):
        cases = {
            "inflated after signing": ({**self.cert, "mint_cents": 9_999_999},
                                       self.args),
            "thinner collateral": ({**self.cert, "collateral_sats": 1},
                                   self.args),
            "deeper than verified": ({**self.cert, "confirmations": 99},
                                     self.args),
            "another terms hash": ({**self.cert, "terms_hash": "ef" * 32},
                                   self.args),
            "booked against another outpoint": (
                self.cert, self.args[:4] + ("cd" * 32 + ":0",)),
            "certificate renamed to another vault": (
                self.cert, ("v9",) + self.args[1:]),
        }
        for name, (cert, args) in cases.items():
            with self.subTest(name=name):
                ledger = self.declared()
                with self.assertRaises(TokenLedgerError):
                    ledger.activate_vault(*args, lock_proof=cert)
                self.assertEqual(ledger.satd_supply(), 0)

    def test_a_copy_is_refused_by_a_second_ledger(self):
        # Changed 2026-12-18, not weakened: this test pinned the seam
        # (the copy minted a second 1,000,000 on a ledger pinning the
        # same key) so the engine round binding a genesis identity
        # would have to change it here.  Format v2 is that round; the
        # same copy, same key, independently declared ledger, now
        # refuses whole, and an unsigned fee refuses on this one.
        other = self.declared()
        with self.assertRaisesRegex(TokenLedgerError, "another"):
            other.activate_vault(*self.args, lock_proof=dict(self.cert))
        self.assertEqual(other.satd_supply(), 0)
        self.assertEqual(self.cert["ledger_id"],
                         self.ledger.birth_proof_state()["ledger_id"])



class CoveredOracleBirth(Signing):
    def test_live_funding_books_covered_under_the_pinned_set(self):
        # V3 end to end: the frozen lock holds 22,228,615 sats; at
        # the terms' own 9,000,000 cents/BTC the gate derives
        # exposure 22,228,623 (hand arithmetic), which reaches the
        # lock by 8 sats -- a ten-times price would not, whoever
        # signed it (engine test_birth_coverage_oracle.py).
        ledger = self.declared()
        ledger.declare_oracle_set("set-a", "g", 1)
        ledger.require_stake_coverage("g")
        ledger.register_coverage_shard(
            "s1", {"j1": 40_000_000, "j2": 40_000_000}, 2, "g")
        minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
        offered = {"shard_id": "s1", "price_cents_per_btc": 9_000_000,
                   "price_attested_at": AT, "attested_now": AT,
                   "liability_end": AT + 14 * 86_400,
                   "attestation_id": "a1"}
        with self.assertRaises(TokenLedgerError):
            self.mint(self.funded_chain(6), [self.plan.raw],
                      minter=minter, oracle_set_id="set-a",
                      coverage={**offered,
                                "price_cents_per_btc": 90_000_000})
        self.assertEqual(ledger.satd_supply(), 0)
        booked = self.mint(self.funded_chain(6), [self.plan.raw],
                           minter=minter, oracle_set_id="set-a",
                           coverage=offered)
        cert = booked["birth_certificate"]
        self.assertEqual(cert["oracle_set_id"], "set-a")
        self.assertEqual(cert["coverage"]["exposure_sats"], 22_228_623)
        self.assertEqual(cert["coverage"]["charge_sats"], 16_671_468)
        self.assertEqual(cert["coverage"]["judges"], ["j1", "j2"])
        self.assertTrue(signature_verifies(cert))
        self.assertFalse(signature_verifies(
            {**cert, "coverage": {**cert["coverage"],
                                  "shard_id": "s9"}}))
        self.assertEqual(ledger.satd_supply(), 1_000_000)
        self.assertTrue(ledger.audit())


class AdversarialEdges(Signing):
    def test_a_provoked_refusal_leaks_no_certificate_anywhere(self):
        # The traceback is the leak a local does not close: walk the
        # whole chain, contexts included, for a signed dict.
        try:
            # An oracle set nobody declared: refused by the ledger
            # after the certificate is signed.  (Fee and coverage
            # decoration no longer reach the ledger at all -- v2/v3
            # kill both before signing.)
            self.mint(self.funded_chain(6), [self.plan.raw],
                      oracle_set_id="never-declared")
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

    def test_a_malformed_regime_is_refused_not_read_loosely(self):
        pinned = bp.verifier_for_secret(VERIFIER)
        shapes = [None, "required", {"required": "yes"},
                  {"required": True},
                  {"required": True, "verifiers": pinned,
                   "min_confirmations": 6},          # substring trap
                  {"required": True, "verifiers": [pinned],
                   "min_confirmations": 1},          # lowered floor
                  {"required": True, "verifiers": [pinned],
                   "min_confirmations": True},
                  {"required": True, "verifiers": [],
                   "min_confirmations": 6},
                  {"required": True, "verifiers": [pinned],
                   "min_confirmations": 6, "ledger_id": "this-ledger"}]
        for shape in shapes:
            with self.subTest(shape=repr(shape)[:60]):
                ledger = type("Lookalike", (), {
                    "activate_vault": lambda *a, **k: {},
                    "vault_ids": lambda self: [],
                    "vault_record": lambda self, v: {},
                    "birth_proof_state": lambda self, s=shape: s})()
                minter = mw.LiveMinter(ledger, verifier_secret=VERIFIER)
                with self.assertRaises(mw.MintRefused):
                    self.mint(self.funded_chain(6), [self.plan.raw],
                              minter=minter)
        self.assertEqual(self.signatures.call_count, 0)

    def test_pre_evidence_refusals_poison_no_tracker(self):
        # A terminal double-spend chain presented with a bad account
        # is never observed, so the honest chain still books after.
        c = t.FakeChain().add().add([t.txid(self.conflict)]).add(n=5)
        self.assertIn("does not name", self.refused(
            c, [self.conflict], user_account="user-a"))
        booked = self.mint(self.funded_chain(6), [self.plan.raw])
        self.assertEqual(booked["mint_cents"], 1_000_000)

    def test_two_threads_one_outpoint_one_birth_one_signature(self):
        chain = self.funded_chain(6).evidence([self.plan.raw])
        trackers = [ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
                    for _ in range(2)]
        out = []

        def go(tracker):
            try:
                out.append(("booked", self.mint(chain, tracker=tracker)))
            except Exception as exc:                # noqa: BLE001
                out.append(("refused", str(exc)))

        threads = [threading.Thread(target=go, args=(tr,))
                   for tr in trackers]
        for th in threads:
            th.start()
        for th in threads:
            th.join(60)
        self.assertEqual(sorted(k for k, _ in out), ["booked", "refused"])
        self.assertIn("already birthed",
                      [v for k, v in out if k == "refused"][0])
        self.assertEqual(self.signatures.call_count, 1)
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)
        self.assertTrue(self.ledger.audit())

class ThePolicyTightensOnly(Signing):
    """2026-12-18, measured before: ``MintPolicy`` was caller-built and
    checked only >= 1, so the published floors were one constructor
    argument from gone -- a seven-day tip age signed a genuine
    certificate over a tip 255,000 seconds old (1,000,000 cents
    ACTIVE), and ``min_confirmations=1`` booked the same supply on
    one confirmation.  Stricter stays legal; looser refuses whole."""

    def test_every_loosened_bound_refuses_at_construction(self):
        for kw in ({"max_tip_age_seconds": 7201},
                   {"max_tip_future_seconds": 7201},
                   {"min_confirmations": 5},
                   {"min_confirmations": 10 ** 9 + 1},
                   {"max_funding_window_seconds": 6 * 3600 + 1},
                   {"max_tip_age_seconds": True},
                   {"min_confirmations": "6"}):
            with self.assertRaises(mw.MintRefused, msg=repr(kw)):
                mw.MintPolicy(**kw)
        # The published figures themselves, and stricter, stand.
        self.assertEqual(mw.MintPolicy(), mw.MintPolicy(
            max_tip_age_seconds=7200, max_tip_future_seconds=7200,
            min_confirmations=6, max_funding_window_seconds=6 * 3600))
        mw.MintPolicy(max_tip_age_seconds=1, min_confirmations=144)

    def test_the_three_day_old_tip_signs_nothing_now(self):
        with self.assertRaises(mw.MintRefused):
            mw.LiveMinter(self.ledger,
                          mw.MintPolicy(max_tip_age_seconds=7 * 86400),
                          verifier_secret=VERIFIER)
        self.assertIn("255000 seconds old", self.refused(
            self.funded_chain(6), [self.plan.raw],
            at=CREATED + 3 * 86400))
        self.assertEqual(self.signatures.call_count, 0)
        self.assertEqual(self.ledger.satd_supply(), 0)

    def test_one_confirmation_books_nothing_signed_or_opaque(self):
        weak = ct.FundingTracker(self.plan, t.CHECKPOINT, ct.TrackingPolicy(
            ct.REGTEST_BITS, required_confirmations=1,
            confirm_within_seconds=7 * 86400))
        self.assertIn("weaker than the mint floor", self.refused(
            self.funded_chain(1), [self.plan.raw], tracker=weak))
        opaque = mw.LiveMinter(TokenLedger())
        with self.assertRaises(mw.MintRefused):
            self.mint(self.funded_chain(1), [self.plan.raw],
                      tracker=weak, minter=opaque)
        self.assertEqual(self.signatures.call_count, 0)

    def test_a_stricter_policy_still_books_and_bites(self):
        # Tip at CREATED+4200, mint at CREATED+3600: 600 s of future.
        tight = mw.LiveMinter(self.ledger, mw.MintPolicy(
            max_tip_future_seconds=600), verifier_secret=VERIFIER)
        booked = self.mint(self.funded_chain(6), [self.plan.raw],
                           minter=tight)
        self.assertTrue(signature_verifies(booked["birth_certificate"]))
        other = self.declared()
        tighter = mw.LiveMinter(other, mw.MintPolicy(
            max_tip_future_seconds=599), verifier_secret=VERIFIER)
        fresh = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        with self.assertRaises(mw.MintRefused):
            self.mint(self.funded_chain(6), [self.plan.raw],
                      tracker=fresh, minter=tighter)
        self.assertEqual(other.satd_supply(), 0)
        self.assertEqual(self.signatures.call_count, 1)

    def test_hostile_integers_refuse_fast_and_by_name(self):
        huge = 10 ** 200_000
        start = time.perf_counter()
        for kw in ({"max_tip_age_seconds": huge},
                   {"min_confirmations": huge},
                   {"max_funding_window_seconds": huge}):
            with self.assertRaises(mw.MintRefused):
                mw.MintPolicy(**kw)
        # A tracker window with 200,000 digits: this refusal, not
        # Python's integer-formatting error, and no formatting cost.
        weak = ct.FundingTracker(self.plan, t.CHECKPOINT, ct.TrackingPolicy(
            ct.REGTEST_BITS, confirm_within_seconds=huge))
        self.assertIn("weaker than the mint floor", self.refused(
            self.funded_chain(6), [self.plan.raw], tracker=weak))
        self.assertLess(time.perf_counter() - start, 1.0)
        self.assertEqual(self.signatures.call_count, 0)

if __name__ == "__main__":
    unittest.main()

"""Breaker-at-time evidence and the 6-of-7 tier, adversarial first.

Before this slice (reproduced 2026-12-18): a settlement at half the
entry price booked under the normal 5-of-7 tier, because the record
carried no tier and no evidence of the breaker state at the time --
the booking rule in ``threshold_policy`` had nothing to judge.  The
omission was the loophole: a crash record simply did not mention
the breaker.

Now every priced record carries the signed reference hour before its
window and the state is re-derived.  The oracle here is independent:
the expected state is stated from the two prices by the design's own
arithmetic (strict ``> 20%``, cross-multiplied), boundary cents
included, never by calling the verifier for the answer.  Evidence is
built with the consensus module because that is what honest oracles
run; the verifier under test holds no keys and builds nothing.

Named, not hidden: the 900-second window is refused here on purpose.
Its trigger is ``delta_intra`` spot endpoints nobody signs today,
and gating it on breaker evidence would change the policy silently
(``breaker_evidence.py``).  Test numbers, 8-bit emulation, no L2 or
wrapped-BTC direction chosen, no real money, no mainnet, no token.
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import breaker_evidence  # noqa: E402
from breaker_evidence import BreakerEvidenceRefused  # noqa: E402
from chains import item_id  # noqa: E402
from engine_exits import WiredExitsEngine  # noqa: E402
from engine_wiring import WiringRefused, terms_hash_for  # noqa: E402
from test_engine_exits import ExitWorld  # noqa: E402
from test_engine_live_redeem import LiveWorld, oracle_split  # noqa: E402
from test_engine_wiring import (BASE, MINT, PRICE, SOURCES, World,  # noqa: E402
                                exposure_for, buffer_for,
                                reference_evidence, vault_id)

HALF = PRICE // 2


def expected_active(reference, current):
    """Section 5.4, stated here: strict >20%, no producer call."""
    return abs(current - reference) * 5 > reference


class VerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World()
        cls.end = BASE + 10_800
        cls.evidence = reference_evidence(
            cls.w.system.oracle_set_id, vault_id(1), cls.end, PRICE)

    def verify(self, evidence=None, current=PRICE, vault=1, end=None,
               set_id=None):
        return breaker_evidence.verify_breaker_evidence(
            self.evidence if evidence is None else evidence,
            oracle_set_id=set_id or self.w.system.oracle_set_id,
            vault_id=vault_id(vault), twap_end=end or self.end,
            current_price_cents=current,
            identity_pubkeys=self.w.cfg["oracle_identity_pubkeys"])

    def test_boundary_is_strict_to_the_cent_both_ways(self):
        for current in (PRICE, 8_000_000, 7_999_999, 12_000_000,
                        12_000_001, HALF, PRICE * 2):
            state = self.verify(current=current)
            self.assertEqual(state["active"],
                             expected_active(PRICE, current), current)
            self.assertEqual(state["reference_price_cents_per_btc"], PRICE)
            self.assertEqual((state["reference_start"],
                              state["reference_end"]),
                             (self.end - 7200, self.end - 3600))
        # Exactly +/-20% is calm; one cent past it is the breaker.
        self.assertFalse(expected_active(PRICE, 8_000_000))
        self.assertTrue(expected_active(PRICE, 7_999_999))

    def test_replay_across_vault_time_and_roster_refused(self):
        with self.assertRaises(BreakerEvidenceRefused):   # other vault
            self.verify(vault=2)
        with self.assertRaises(BreakerEvidenceRefused):   # an hour later
            self.verify(end=self.end + 3600)
        with self.assertRaises(BreakerEvidenceRefused):   # a minute later
            self.verify(end=self.end + 60)
        with self.assertRaises(BreakerEvidenceRefused):   # other roster
            self.verify(set_id="ab" * 32)

    def test_subquorum_forged_and_stated_state_refused(self):
        four = {"proposals": self.evidence["proposals"][:4],
                "acceptances": self.evidence["acceptances"][:4]}
        with self.assertRaises(BreakerEvidenceRefused):
            self.verify(evidence=four)
        no_cert = {"proposals": self.evidence["proposals"],
                   "acceptances": self.evidence["acceptances"][:4]}
        with self.assertRaises(BreakerEvidenceRefused):
            self.verify(evidence=no_cert)
        forged = copy.deepcopy(self.evidence)
        sig = forged["proposals"][0]["signature"]
        forged["proposals"][0]["signature"] = (
            ("0" if sig[0] != "0" else "1") + sig[1:])
        forged["proposals"] = forged["proposals"][:5]
        with self.assertRaises(BreakerEvidenceRefused):
            self.verify(evidence=forged)
        for bad in ({"active": True},                       # a stated state
                    {**self.evidence, "active": True},
                    {"proposals": self.evidence["proposals"]},
                    {"proposals": [], "acceptances": []},
                    "breaker:test", 20):
            with self.assertRaises(BreakerEvidenceRefused):
                self.verify(evidence=bad)
        with self.assertRaises(BreakerEvidenceRefused):
            breaker_evidence.evidence_digest(None)

    def test_thin_sources_and_forged_signer_refused(self):
        thin = reference_evidence(
            self.w.system.oracle_set_id, vault_id(1), self.end, PRICE,
            sources=SOURCES[:2])
        with self.assertRaises(BreakerEvidenceRefused):
            self.verify(evidence=thin)
        forged = reference_evidence(
            self.w.system.oracle_set_id, vault_id(1), self.end, PRICE,
            forged=(5,))
        with self.assertRaises(BreakerEvidenceRefused):
            self.verify(evidence=forged)


class BirthTierTests(unittest.TestCase):
    def test_mint_refused_by_the_prices_themselves(self):
        w = World()
        w.mint(vault=1, seq=1)
        # The attested boolean was never touched.  The reference hour
        # at PRICE against a half-price entry is the breaker, and a
        # mint under it does not happen; no sequence is consumed.
        record, tx = w.prepare(vault=2, seq=2,
                               prices={i: HALF for i in range(1, 6)},
                               reference_price=PRICE)
        self.assertTrue(expected_active(PRICE, HALF))
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 2)
        # Exactly -20% is not the breaker, at the record level too.
        record, tx = w.prepare(vault=3, seq=2,
                               prices={i: 8_000_000 for i in range(1, 6)},
                               reference_price=PRICE)
        out = w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual((out["tier"], out["breaker"]["active"]),
                         ("normal", False))

    def test_version1_omission_and_swapped_evidence_refused(self):
        w = World()
        record, tx = w.prepare(vault=1, seq=1)
        for mutate in (
                lambda r: r.update(version=1),
                lambda r: r.pop("breaker_reference"),
                lambda r: r.pop("tier"),
                lambda r: r.update(tier="fallback",
                                   terms_hash=terms_hash_for(
                                       {**r, "tier": "fallback"})),
                lambda r: r.update(tier=["stress"],
                                   terms_hash=terms_hash_for(
                                       {**r, "tier": ["stress"]})),
                lambda r: r.update(tier="stress",
                                   terms_hash=terms_hash_for(
                                       {**r, "tier": "stress"}))):
            bad = copy.deepcopy(record)
            mutate(bad)
            with self.assertRaises(WiringRefused):
                w.system.mint(bad, w.l1.blocks, w.proof(tx))
        # Evidence swapped after funding: first the digest, then --
        # with digest and terms recomputed and judges re-signed --
        # the L1 lock commitment itself, which committed to the
        # evidence that existed when the lock was funded.
        other = reference_evidence(w.system.oracle_set_id, vault_id(1),
                                   record["twap_end"], HALF)
        bad = copy.deepcopy(record)
        bad["breaker_reference"] = other
        with self.assertRaises(WiringRefused):            # digest
            w.system.mint(bad, w.l1.blocks, w.proof(tx))
        bad["breaker_root"] = breaker_evidence.evidence_digest(other)
        bad["terms_hash"] = terms_hash_for(bad)
        w.resign(bad)
        with self.assertRaises(WiringRefused):            # the lock
            w.system.mint(bad, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 1)
        w.system.mint(record, w.l1.blocks, w.proof(tx))   # honest, whole

    def test_crash_roll_books_only_at_six_of_seven(self):
        w = World()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2)
        half5 = {i: HALF for i in range(1, 6)}
        old = w.system.state()["registry"][vault_id(1)]
        record, tx = w.prepare(kind="roll", vault=3, old=1, seq=3,
                               prices=half5, reference_price=PRICE,
                               spend=old["outpoint"])
        with self.assertRaises(WiringRefused):            # 5-of-7 crash
            w.system.roll(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 3)
        old = w.system.state()["registry"][vault_id(2)]
        record, tx = w.prepare(
            kind="roll", vault=4, old=2, seq=3, tier="stress",
            prices={i: HALF for i in range(1, 7)}, reference_price=PRICE,
            spend=old["outpoint"])
        out = w.system.roll(record, w.l1.blocks, w.proof(tx))
        self.assertEqual((out["tier"], out["oracle_ids"],
                          out["breaker"]["active"],
                          out["breaker"]["reference_price_cents_per_btc"]),
                         ("stress", [1, 2, 3, 4, 5, 6], True, PRICE))
        self.assertEqual(out["collateral_sats"],
                         exposure_for(MINT, buffer_for(), HALF))
        birth = w.system.state()["registry"][vault_id(4)]
        self.assertEqual((birth["tier"], birth["breaker_active"]),
                         ("stress", True))


class SettlementTierTests(unittest.TestCase):
    def test_crash_escrow_refused_at_five_booked_at_six(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = ExitWorld(path=path)
            w.mint(vault=1, seq=1)
            w.mint(vault=2, seq=2)
            record, tx = w.prepare_escrow(vault=1, price=HALF,
                                          reference_price=PRICE)
            proof = w.l1.proof_for(item_id(tx))
            seq = w.system.next_seq
            # The reproduced defect, now refused: -50% at 5-of-7.
            with self.assertRaises(WiringRefused):
                w.system.fund_escrow(record, w.l1.blocks, proof)
            # A 900-second window, a fallback tier and another vault's
            # reference hour are refusals, not alternative prices.
            bad = copy.deepcopy(record)
            bad["twap_start"] = bad["twap_end"] - 900
            with self.assertRaises(WiringRefused):
                w.system.fund_escrow(bad, w.l1.blocks, proof)
            bad = copy.deepcopy(record)
            bad["tier"] = "fallback"
            with self.assertRaises(WiringRefused):
                w.system.fund_escrow(bad, w.l1.blocks, proof)
            bad = copy.deepcopy(record)
            bad["breaker_reference"] = reference_evidence(
                w.system.oracle_set_id, vault_id(2), record["twap_end"],
                HALF)
            bad["breaker_root"] = breaker_evidence.evidence_digest(
                bad["breaker_reference"])
            with self.assertRaises(WiringRefused):        # replayed calm
                w.system.fund_escrow(bad, w.l1.blocks, proof)
            self.assertEqual(w.system.next_seq, seq)

            # A sixth oracle signs the same window -- the closes are
            # history -- and the same L1 settlement books at 6-of-7.
            session, result, proposals, acceptances = \
                w.settlement_evidence(vault_id(1), record["twap_end"],
                                      HALF, tier="stress")
            record.update(tier="stress", session_id=session,
                          evidence_root=result.evidence_root,
                          proposals=proposals, acceptances=acceptances)
            five = copy.deepcopy(record)
            five["proposals"] = proposals[:5]
            five["acceptances"] = acceptances[:5]
            with self.assertRaises(WiringRefused):        # stress in name
                w.system.fund_escrow(five, w.l1.blocks, proof)
            out = w.system.fund_escrow(record, w.l1.blocks, proof)
            self.assertEqual((out["tier"], out["breaker_active"],
                              out["oracle_ids"], out["sats"]),
                             ("stress", True, [1, 2, 3, 4, 5, 6],
                              2_000_000))

            # Calm hour, stress tier: not on offer, however strong.
            record, tx = w.prepare_escrow(vault=2, tier="stress")
            with self.assertRaises(WiringRefused):
                w.system.fund_escrow(record, w.l1.blocks,
                                     w.l1.proof_for(item_id(tx)))
            state = w.system.state()
            w.system = WiredExitsEngine(path=path, clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.state(), state)     # restart, same
            self.assertEqual(state["exits"]["log"][-1]["tier"], "stress")

    def test_compelled_crash_settlement_exact_at_six(self):
        w = LiveWorld()
        w.mint(vault=1, seq=1)
        settlement, tx = w.prepare_settlement(1, price=HALF,
                                              reference_price=PRICE)
        with self.assertRaises(WiringRefused):            # FIFO at five
            w.redeem_live([(settlement, tx)], cents=50_000)
        session, result, proposals, acceptances = \
            w.settlement_evidence(vault_id(1), settlement["twap_end"],
                                  HALF, tier="stress")
        settlement.update(tier="stress", session_id=session,
                          evidence_root=result.evidence_root,
                          proposals=proposals, acceptances=acceptances)
        out, _ = w.redeem_live([(settlement, tx)], cents=50_000)
        booked = out["settlements"][0]
        self.assertEqual((booked["tier"], booked["breaker_active"],
                          booked["sats"]),
                         ("stress", True, oracle_split(HALF)["holder"]))


if __name__ == "__main__":
    unittest.main()

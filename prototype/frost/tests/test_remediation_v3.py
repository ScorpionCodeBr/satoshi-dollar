"""Audit remediation 2026-12-17: Round 0, v3, burns, subset coverage.

B-07/AUD-02 (price consensus), B-08/AUD-03 (designated subsets),
B-09/AUD-04 (no fallback), B-03 (entry price), B-21/AUD-07 (durable
burns), AUD-08 (maturity window, stress freshness).
"""

import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import attestation_v3 as v3          # noqa: E402
import bip340                        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import frost                         # noqa: E402
import price_consensus as pc         # noqa: E402
import subset_coverage as sc         # noqa: E402
import threshold_policy as policy    # noqa: E402

VAULT = "cd" * 32
SOURCES = ["coinbase", "kraken", "bitstamp"]
END = 1_796_000_400          # minute-aligned
START = END - 900
SECRETS = {i: (10_000 + i * 137).to_bytes(32, "big") for i in range(1, 8)}
PUBKEYS = {i: bip340.pubkey_from_secret(s) for i, s in SECRETS.items()}


def closes(price, start=START, end=END):
    return {ts: price for ts in range(start, end, 60)}


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setups = {
            "normal": frost.dealer_setup(5, coefficients=[101, 103, 107, 109, 113]),
            "stress": frost.dealer_setup(6, coefficients=[124, 211, 223, 227, 229, 233]),
        }
        cls.tier_pubkeys = {t: s.group_pubkey for t, s in cls.setups.items()}
        cls.set_id = v3.tier_oracle_set_id_v3(cls.tier_pubkeys).hex()
        cls.session = pc.session_id_for(
            oracle_set_id=cls.set_id, vault_id=VAULT,
            attestation_type="maturity", tier="normal",
            twap_start=START, twap_end=END)
        # Seven honest TWAPs disagreeing in cents, inside 10 bps.
        cls.prices = {1: 8_999_100, 2: 8_999_800, 3: 9_000_000,
                      4: 9_000_250, 5: 9_000_900, 6: 9_001_400,
                      7: 9_002_000}
        cls.proposals = {i: cls.propose(i, p) for i, p in cls.prices.items()}

    @classmethod
    def propose(cls, oracle_id, price, session=None, start=START, end=END):
        return pc.make_proposal(
            identity_secret=SECRETS[oracle_id], oracle_id=oracle_id,
            session_id=session or cls.session,
            closes_cents=closes(price, start, end), sources=SOURCES,
            twap_start=start, twap_end=end)

    def select(self, proposals, threshold=5):
        return pc.select_consensus(
            proposals, session_id=self.session, twap_start=START,
            twap_end=END, identity_pubkeys=PUBKEYS, threshold=threshold)


class TestCandleGrid(unittest.TestCase):
    def test_aligned_window_is_last_closed_minute(self):
        self.assertEqual(pc.aligned_window(END + 37, 900), (START, END))
        self.assertEqual(pc.aligned_window(END, 3600), (END - 3600, END))

    def test_gap_extra_and_misaligned_candles_refuse(self):
        good = closes(9_000_000)
        for bad in ({k: v for k, v in good.items() if k != START},
                    {**good, END: 9_000_000},
                    {**good, START + 30: 9_000_000}):
            with self.assertRaises(pc.ConsensusRefusal):
                pc.twap_cents_from_closes(bad, START, END)

    def test_grid_refusal_detail_is_bounded(self):
        # Round 74 (2026-12-31): a peer-supplied candle map with a flood
        # of extra keys made the refusal format every offender -- a
        # 1,000,000-key map produced a ~10 MB message.  The refusal code
        # and the rejection are unchanged; the detail is bounded.
        good = closes(9_000_000)
        hostile = {**good, **{END + 60 * (i + 1): 1
                               for i in range(100_000)}}
        with self.assertRaises(pc.ConsensusRefusal) as ctx:
            pc.twap_cents_from_closes(hostile, START, END)
        self.assertEqual(ctx.exception.reason, "candle_grid_mismatch")
        self.assertLess(len(str(ctx.exception)), 500)
        self.assertIn("100000 total", str(ctx.exception))

    def test_grid_refusal_detail_exact_for_small_sets(self):
        good = closes(9_000_000)
        bad = {k: v for k, v in good.items() if k != START}
        with self.assertRaises(pc.ConsensusRefusal) as ctx:
            pc.twap_cents_from_closes(bad, START, END)
        self.assertIn(str(START), str(ctx.exception))

    def test_mean_rounds_half_up_in_cents(self):
        rows = closes(100)
        rows[START] = 100 + 7          # mean 100 + 7/15 -> 100
        self.assertEqual(pc.twap_cents_from_closes(rows, START, END), 100)
        rows[START] = 100 + 8          # 100.533 -> 101
        self.assertEqual(pc.twap_cents_from_closes(rows, START, END), 101)
        two = {START: 100, START + 60: 101}
        self.assertEqual(pc.twap_cents_from_closes(two, START, START + 120), 101)


class TestRound0(Fixture):
    def test_seven_divergent_twaps_one_deterministic_price(self):
        result = self.select(list(self.proposals.values()))
        self.assertEqual(result.price_usd_cents, 9_000_250)   # lower median
        self.assertEqual(result.oracle_ids, tuple(range(1, 8)))
        again = self.select(list(reversed(self.proposals.values())))
        self.assertEqual(again.evidence_root, result.evidence_root)
        # Even-sized quorum: lower median is a proposed price, not a mean.
        six = self.select([self.proposals[i] for i in range(1, 7)])
        self.assertEqual(six.price_usd_cents, 9_000_000)

    def test_outlier_neither_vetoes_nor_moves_the_price(self):
        proposals = [self.proposals[i] for i in range(1, 7)]
        proposals.append(self.propose(7, 9_180_000))          # +2%
        result = self.select(proposals)
        self.assertEqual(result.price_usd_cents, 9_000_000)
        self.assertEqual(result.excluded_oracle_ids, (7,))

    def test_no_coherent_quorum_fails_closed(self):
        proposals = [self.proposals[i] for i in (1, 2, 3, 4)]
        proposals += [self.propose(i, 9_400_000 + i) for i in (5, 6, 7)]
        with self.assertRaises(pc.ConsensusRefusal) as caught:
            self.select(proposals)
        self.assertEqual(caught.exception.reason, "no_coherent_quorum")

    def test_no_quorum_and_forged_proposals_dropped(self):
        forged = dict(self.proposals[5], price_usd_cents=1)
        with self.assertRaises(pc.ConsensusRefusal) as caught:
            self.select([self.proposals[i] for i in (1, 2, 3, 4)] + [forged])
        self.assertEqual(caught.exception.reason, "no_quorum")

    def test_equivocation_excludes_and_proves(self):
        second = self.propose(7, 9_001_000)
        result = self.select(list(self.proposals.values()) + [second])
        self.assertNotIn(7, result.oracle_ids)
        self.assertEqual(len(result.equivocations), 1)
        self.assertTrue(pc.verify_equivocation_proof(
            result.equivocations[0], twap_start=START, twap_end=END,
            identity_pubkeys=PUBKEYS))

    def test_samples_hash_binds_candles(self):
        a = pc.samples_hash(closes(9_000_000), START, END, SOURCES)
        rows = closes(9_000_000)
        rows[START] += 1
        self.assertNotEqual(a, pc.samples_hash(rows, START, END, SOURCES))

    def test_quorum_certificate_and_double_acceptance(self):
        result = self.select(list(self.proposals.values()))
        acceptances = [pc.make_acceptance(
            identity_secret=SECRETS[i], oracle_id=i, result=result)
            for i in range(1, 6)]
        self.assertEqual(pc.verify_quorum_certificate(
            acceptances, result=result, identity_pubkeys=PUBKEYS,
            threshold=5), (1, 2, 3, 4, 5))
        with self.assertRaises(pc.ConsensusRefusal):
            pc.verify_quorum_certificate(
                acceptances[:4], result=result, identity_pubkeys=PUBKEYS,
                threshold=5)
        other = self.select([self.proposals[i] for i in range(1, 7)])
        double = pc.make_acceptance(identity_secret=SECRETS[1],
                                    oracle_id=1, result=other)
        with self.assertRaises(pc.ConsensusRefusal) as caught:
            pc.verify_quorum_certificate(
                acceptances + [double], result=result,
                identity_pubkeys=PUBKEYS, threshold=5)
        self.assertEqual(caught.exception.reason, "double_acceptance")


class TestBurnStore(unittest.TestCase):
    def test_single_acceptance_survives_restart_and_rollback_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, anchor = f"{tmp}/burn.json", f"{tmp}/elsewhere/anchor.json"
            store = burns.EvidenceBurnStore(path, 1, anchor_path=anchor)
            store.burn_acceptance("s" * 64, "a" * 64, 100)
            stale = Path(path).read_bytes()
            store.burn_outcome(VAULT, "normal", 100, "a" * 64)
            reopened = burns.EvidenceBurnStore(path, 1, anchor_path=anchor)
            with self.assertRaises(burns.BurnRefusal):
                reopened.burn_acceptance("s" * 64, "b" * 64, 101)
            self.assertFalse(reopened.burn_acceptance("s" * 64, "a" * 64, 100))
            # One outcome per vault/tier, whichever subset grid asks.
            with self.assertRaises(burns.BurnRefusal):
                reopened.burn_outcome(VAULT, "normal", 101, "a" * 64)
            reopened.burn_nonce_commitment(b"commitment")
            with self.assertRaises(burns.BurnRefusal):
                reopened.burn_nonce_commitment(b"commitment")
            Path(path).write_bytes(stale)          # valid but old
            with self.assertRaises(burns.BurnStoreError):
                burns.EvidenceBurnStore(path, 1, anchor_path=anchor)

    def test_oversized_store_refused_by_size_before_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(f"{tmp}/burn.json")
            with open(path, "wb") as f:
                f.seek(burns.MAX_STORE_BYTES + 1 - 1)
                f.write(b"\0")
            with self.assertRaises(burns.BurnStoreError) as caught:
                burns.EvidenceBurnStore(path, 1)
            self.assertIn("ceiling", str(caught.exception))
            self.assertEqual(path.stat().st_size,
                             burns.MAX_STORE_BYTES + 1)  # untouched

    def test_valid_store_refused_under_reduced_ceiling_then_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/burn.json"
            store = burns.EvidenceBurnStore(path, 1)
            store.burn_acceptance("s" * 64, "a" * 64, 100)
            real = burns.MAX_STORE_BYTES
            burns.MAX_STORE_BYTES = 10
            try:
                with self.assertRaises(burns.BurnStoreError):
                    burns.EvidenceBurnStore(path, 1)
            finally:
                burns.MAX_STORE_BYTES = real
            reopened = burns.EvidenceBurnStore(path, 1)
            self.assertFalse(
                reopened.burn_acceptance("s" * 64, "a" * 64, 100))

    def test_missing_store_does_not_silently_unburn(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(burns.BurnStoreError):
                burns.EvidenceBurnStore(f"{tmp}/gone.json", 1,
                                        create_if_absent=False)


class TestV3(Fixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.result = pc.select_consensus(
            list(cls.proposals.values()), session_id=cls.session,
            twap_start=START, twap_end=END, identity_pubkeys=PUBKEYS,
            threshold=5)
        cls.acceptances = [pc.make_acceptance(
            identity_secret=SECRETS[i], oracle_id=i, result=cls.result)
            for i in range(1, 6)]
        cls.attestation = v3.sign_attestation_v3(
            tier="normal", setup=cls.setups["normal"],
            signer_ids=(1, 2, 3, 4, 5), tier_pubkeys=cls.tier_pubkeys,
            vault_id=VAULT, attestation_type="maturity",
            consensus=cls.result, acceptances=cls.acceptances,
            identity_pubkeys=PUBKEYS, breaker_active=False, now=END + 60,
            nonce_pairs={i: (1000 + i * 17, 5000 + i * 29)
                         for i in range(1, 6)})

    def test_maturity_stress_window_signs_and_verifies_with_root(self):
        self.assertEqual(self.attestation["twap_window_seconds"], 900)
        self.assertEqual(self.attestation["evidence_root"],
                         self.result.evidence_root)
        verdict = v3.verify_attestation_v3(
            self.attestation, tier_pubkeys=self.tier_pubkeys,
            breaker_active=False, now=END + 180, expected_vault_id=VAULT)
        self.assertTrue(verdict.accepted, verdict)
        stale = v3.verify_attestation_v3(
            self.attestation, tier_pubkeys=self.tier_pubkeys,
            breaker_active=False, now=END + 181)
        self.assertEqual(stale.reason, "stale_attestation")

    def test_tampered_root_breaks_signature(self):
        bad = dict(self.attestation, evidence_root="00" * 32)
        verdict = v3.verify_attestation_v3(
            bad, tier_pubkeys=self.tier_pubkeys, breaker_active=False,
            now=END + 60)
        self.assertFalse(verdict.accepted)

    def test_no_fallback_key_or_tier_and_ddos_never_downgrades(self):
        with self.assertRaises(v3.AttestationV3Error):
            v3.tier_oracle_set_id_v3({**self.tier_pubkeys,
                                      "fallback": self.tier_pubkeys["normal"]})
        verdict = policy.validate_attestation_v3(
            dict(self.attestation, threshold_tier="fallback"),
            breaker_active=False, now=END + 60)
        self.assertEqual(verdict.reason, "fallback_tier_does_not_exist_in_v3")
        # Three oracles offline for a month: still no 4-of-7 state.
        for now, state in ((END + 3600, "quorum_wait"),
                           (END + 48 * 3600, "dispute_window"),
                           (END + 30 * 24 * 3600, "refund_only")):
            self.assertEqual(policy.no_quorum_path(
                END, now, quorum_signed=False)[0], state)

    def test_signing_without_quorum_certificate_refuses(self):
        with self.assertRaises(pc.ConsensusRefusal):
            v3.sign_attestation_v3(
                tier="normal", setup=self.setups["normal"],
                signer_ids=(1, 2, 3, 4, 5), tier_pubkeys=self.tier_pubkeys,
                vault_id=VAULT, attestation_type="maturity",
                consensus=self.result, acceptances=self.acceptances[:4],
                identity_pubkeys=PUBKEYS, breaker_active=False, now=END + 60)

    def test_entry_price_inflated_self_oracle_and_stale(self):
        start, end = END - 3600, END
        session = pc.session_id_for(
            oracle_set_id=self.set_id, vault_id=VAULT,
            attestation_type="entry", tier="normal",
            twap_start=start, twap_end=end)
        proposals = [self.propose(i, 9_000_000 + (i - 3) * 100,
                                  session=session, start=start, end=end)
                     for i in range(1, 6)]
        result = pc.select_consensus(
            proposals, session_id=session, twap_start=start, twap_end=end,
            identity_pubkeys=PUBKEYS, threshold=5)
        acceptances = [pc.make_acceptance(identity_secret=SECRETS[i],
                                          oracle_id=i, result=result)
                       for i in range(1, 6)]
        entry = v3.sign_attestation_v3(
            tier="normal", setup=self.setups["normal"],
            signer_ids=(1, 2, 3, 4, 5), tier_pubkeys=self.tier_pubkeys,
            vault_id=VAULT, attestation_type="entry", consensus=result,
            acceptances=acceptances, identity_pubkeys=PUBKEYS,
            breaker_active=False, now=END + 60,
            nonce_pairs={i: (9000 + i * 31, 20000 + i * 37)
                         for i in range(1, 6)})
        p0 = result.price_usd_cents
        self.assertTrue(v3.verify_entry_price(
            entry, tier_pubkeys=self.tier_pubkeys, vault_id=VAULT,
            p0_cents=p0, funding_at=END + 60).accepted)
        inflated = v3.verify_entry_price(
            entry, tier_pubkeys=self.tier_pubkeys, vault_id=VAULT,
            p0_cents=p0 * 10, funding_at=END + 60)
        self.assertEqual(inflated.reason, "p0_outside_attested_band")
        own_set = {"normal": self.tier_pubkeys["stress"],
                   "stress": self.tier_pubkeys["normal"]}
        self.assertEqual(v3.verify_entry_price(
            entry, tier_pubkeys=own_set, vault_id=VAULT, p0_cents=p0,
            funding_at=END + 60).reason, "oracle_set_not_pinned")
        self.assertEqual(v3.verify_entry_price(
            entry, tier_pubkeys=self.tier_pubkeys, vault_id=VAULT,
            p0_cents=p0, funding_at=END + 601).reason, "stale_attestation")


class TestSubsetCoverage(unittest.TestCase):
    def test_full_coverage_is_necessary_and_sufficient(self):
        normal = sc.full_coverage(7, 5)
        self.assertEqual(len(normal), 21)
        self.assertTrue(sc.tolerates(normal, 7, 5, 2))
        # Remove any one grid and exactly its complement failure wins.
        for subset in normal:
            rest = tuple(s for s in normal if s != subset)
            self.assertEqual(
                sc.counterexample(rest, 7, 5, 2),
                tuple(i for i in range(1, 8) if i not in subset))
        self.assertEqual(len(sc.full_coverage(7, 6)), 7)
        self.assertTrue(sc.tolerates(sc.full_coverage(7, 6), 7, 6, 1))

    def test_one_failure_minimum_and_impossible_stress(self):
        cover = sc.minimum_coverage(7, 5, 1)
        self.assertEqual(len(cover), 4)
        self.assertTrue(sc.tolerates(cover, 7, 5, 1))
        self.assertFalse(sc.tolerates(cover, 7, 5, 2))
        with self.assertRaises(sc.CoverageError):
            sc.minimum_coverage(7, 6, 2)     # 5 live cannot sign 6-of-7

    def test_costs(self):
        plan = sc.v3_coverage_plan()
        self.assertEqual(plan["full_cets_per_vault"], 8428)
        self.assertEqual(plan["full"]["normal"].cets, 6321)
        self.assertEqual(plan["full"]["stress"].cets, 2107)
        self.assertEqual(plan["one_failure"]["normal"].cets, 1204)
        self.assertEqual(plan["designated_v2"]["normal"].cets, 301)
        self.assertFalse(sc.reannouncement_allowed(
            funded=True, announcement_published=True)[0])
        self.assertTrue(sc.reannouncement_allowed(
            funded=False, announcement_published=True)[0])


    def test_a_signer_who_does_not_exist_tolerates_nothing(self):
        # (1,2,3,4,99) is disjoint from failure sets a real grid dies
        # on; unvalidated, this module called that tolerance.
        for bad in ([(1, 2, 3, 4, 99)], [(1, 2, 3, 4, 0)],
                    [(1, 2, 3, 4, True)], [(1, 2, 3, 4, 4)]):
            with self.assertRaises(sc.CoverageError):
                sc.tolerates(bad, 7, 5, 1)
        with self.assertRaises(sc.CoverageError):
            sc.coverage_cost(7, 5, 1, steps=0)
        with self.assertRaises(sc.CoverageError):
            sc.coverage_cost(7, 5, 1, subsets=[(1, 2, 3, 4, 99)])

    def test_guarded_tailed_plan_by_independent_arithmetic(self):
        plan = sc.guarded_tailed_plan()
        full = plan["full_both_tiers"]
        self.assertEqual(full["grids"], 21 + 7)
        self.assertEqual(full["signed_outcomes"], 28 * 603)
        self.assertEqual(full["guard_adaptor_signatures"], 28 * 603 * 7)
        self.assertEqual(full["oracle_nonce_pairs"], (21 * 5 + 7 * 6) * 603)
        # 601 distinct transactions: the tails pay the grid ends.
        self.assertEqual(full["party_plain_signatures"], 2 * 601)
        self.assertEqual(plan["full_normal_only"]["signed_outcomes"],
                         21 * 603)
        self.assertEqual(plan["one_failure_both_tiers"]["grids"], 4 + 7)
        # The decision the numbers exist for, stated as a ratio: full
        # both tiers is fourteen designated setups, before funding.
        self.assertEqual(full["signed_outcomes"],
                         14 * plan["designated_both_tiers"]
                         ["signed_outcomes"])

if __name__ == "__main__":
    unittest.main()

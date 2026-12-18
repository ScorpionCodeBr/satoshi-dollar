"""``delta_intra`` endpoint evidence, adversarial first.

The endpoints are the opening of two signed ``samples_hash``
commitments, aggregated as the lower median of paired per-oracle
ratios over exactly the quorum-certificate intersection
(``endpoint_evidence.py``, ``ENDPOINT_900S_DECISION.md``).  The
oracle here is independent: expected states are stated from the
boundary closes by the design's own strict ``> 20%`` arithmetic,
expected medians and spreads as exact rationals, and the numbers
the council decision rests on -- the 8.349% boundary option, the
641 bps shopping spread, the three-oracle intersection, the
one-cent close at zero TWAP deviation -- are recomputed here, not
read back from the module that cites them.

Evidence is built with the consensus module because that is what
honest oracles run; the verifier under test holds no keys.  Test
numbers, labelled emulation, no L2 or wrapped-BTC direction chosen,
no real money, no mainnet, no token.  The 900-second window is
indicated here and wired nowhere.
"""

import copy
import os
import sys
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import breaker_evidence  # noqa: E402
import endpoint_evidence  # noqa: E402
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402
from bridge import pubkey_from_secret  # noqa: E402
from endpoint_evidence import EndpointEvidenceRefused  # noqa: E402

END = 1_700_011_200                    # minute-aligned
PRICE = 10_000_000                     # cents, a test number
CURRENT_TWAP = 9_000_000
SET_ID = "cd" * 32
VAULT = f"{1:064x}"
SOURCES = sorted(threshold_policy.KNOWN_SOURCES)[:3]
SECRETS = {i: bytes(31) + bytes([10 + i]) for i in range(1, 8)}
PUBKEYS = {i: pubkey_from_secret(s) for i, s in SECRETS.items()}


def expected_fires(start, end):
    """Section 3, stated here: strict >20%, no producer call."""
    return abs(end - start) * 5 > start


def hour_closes(twap, last):
    """Sixty closes averaging exactly ``twap``, ending at ``last``.

    The compensation is the point of several tests: the signed TWAP
    constrains the mean, and the boundary close not at all."""
    base, extra = divmod(60 * twap - last, 59)
    return [base + 1] * extra + [base] * (59 - extra) + [last]


def _hour(session, start, end, closes_by_id, threshold, sources=SOURCES):
    proposals = [price_consensus.make_proposal(
        identity_secret=SECRETS[i], oracle_id=i, session_id=session,
        closes_cents=dict(zip(range(start, end, 60), closes)),
        sources=sources, twap_start=start, twap_end=end)
        for i, closes in sorted(closes_by_id.items())]
    try:
        result = price_consensus.select_consensus(
            proposals, session_id=session, twap_start=start,
            twap_end=end, identity_pubkeys=PUBKEYS, threshold=threshold)
    except ValueError:
        return {"proposals": proposals, "acceptances": []}
    return {"proposals": proposals, "acceptances": [
        price_consensus.make_acceptance(
            identity_secret=SECRETS[i], oracle_id=i, result=result)
        for i in sorted(closes_by_id)]}


def build(ends=None, starts=None, current_ids=(1, 2, 3, 4, 5),
          reference_ids=(1, 2, 3, 4, 5), attestation_type="settlement",
          tier="normal", vault=VAULT, end=END, sources=SOURCES):
    """Two signed hours plus their closes, as honest oracles leave
    them.  Every TWAP is identical across oracles unless a test says
    otherwise, so only the boundary closes differ."""
    ends = ends or {}
    starts = starts or {}
    threshold = 6 if tier == "stress" else 5
    cur_closes = {i: hour_closes(CURRENT_TWAP, ends.get(i, 9_500_000))
                  for i in current_ids}
    ref_closes = {i: hour_closes(PRICE, starts.get(i, PRICE))
                  for i in reference_ids}
    current = _hour(price_consensus.session_id_for(
        oracle_set_id=SET_ID, vault_id=vault,
        attestation_type=attestation_type, tier=tier,
        twap_start=end - 3600, twap_end=end),
        end - 3600, end, cur_closes, threshold, sources)
    reference = _hour(
        breaker_evidence.reference_session_id(SET_ID, vault, end),
        end - 7200, end - 3600, ref_closes, 5, sources)
    paired = sorted(set(current_ids) & set(reference_ids))
    evidence = {
        "current_closes": {str(i): cur_closes[i] for i in paired},
        "reference_closes": {str(i): ref_closes[i] for i in paired}}
    return evidence, current, reference


def verify(bundle, **overrides):
    evidence, current, reference = bundle
    kwargs = dict(current=current, reference=reference,
                  oracle_set_id=SET_ID, vault_id=VAULT, twap_end=END,
                  attestation_type="settlement", tier="normal",
                  identity_pubkeys=PUBKEYS)
    kwargs.update(overrides)
    return endpoint_evidence.verify_endpoint_evidence(evidence, **kwargs)


class BoundaryTests(unittest.TestCase):
    def test_boundary_is_strict_to_the_cent_both_ways(self):
        for end_close in (9_500_000, 8_000_000, 7_999_999, 12_000_000,
                          12_000_001, 7_000_000, 15_000_000):
            bundle = build(ends={i: end_close for i in range(1, 6)})
            state = verify(bundle)
            self.assertEqual(state["fires"],
                             expected_fires(PRICE, end_close), end_close)
            self.assertEqual(state["median_ratio"],
                             Fraction(end_close, PRICE))
            self.assertEqual(state["spread_bps"], 0)
            self.assertEqual(state["indicated_window_seconds"],
                             900 if state["fires"] else 3600)
            # Indicated is never wired, crash or calm.
            self.assertFalse(state["wired"])
            self.assertFalse(endpoint_evidence.STRESS_WINDOW_WIRED)
            self.assertEqual(
                (state["current_price_cents_per_btc"],
                 state["reference_price_cents_per_btc"]),
                (CURRENT_TWAP, PRICE))

    def test_types_and_tier_that_do_not_exist_refused(self):
        bundle = build()
        for overrides in ({"attestation_type": "entry"},
                          {"attestation_type": "default"},
                          {"attestation_type": None},
                          {"tier": "fallback"}, {"tier": 6},
                          {"twap_end": END + 30}, {"twap_end": 3600},
                          {"max_spread_bps": -1},
                          {"max_spread_bps": True}):
            with self.assertRaises(EndpointEvidenceRefused):
                verify(bundle, **overrides)

    def test_roll_check_and_stress_tier_verify_on_their_sessions(self):
        bundle = build(attestation_type="roll_check", tier="stress",
                       current_ids=(1, 2, 3, 4, 5, 6),
                       ends={i: 7_000_000 for i in range(1, 7)})
        state = verify(bundle, attestation_type="roll_check",
                       tier="stress")
        self.assertTrue(state["fires"])
        self.assertEqual(state["paired_oracle_ids"], [1, 2, 3, 4, 5])


class AdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = build(ends={i: 7_000_000 for i in range(1, 6)})

    def test_forged_moved_or_stated_endpoints_refused(self):
        def mutated(fn):
            bundle = copy.deepcopy(self.bundle)
            fn(bundle[0])
            return bundle
        cases = [
            # One cent on the boundary close, after signing.
            lambda e: e["current_closes"]["1"].__setitem__(-1, 7_000_001),
            # One cent in the middle: the hash covers the hour.
            lambda e: e["reference_closes"]["2"].__setitem__(
                10, e["reference_closes"]["2"][10] + 1),
            # A calm hour's closes under a crash signature.
            lambda e: e["current_closes"].__setitem__(
                "1", hour_closes(CURRENT_TWAP, 9_500_000)),
            # Gap, extra minute, bool, zero, float.
            lambda e: e["current_closes"]["1"].pop(),
            lambda e: e["current_closes"]["1"].append(PRICE),
            lambda e: e["current_closes"]["1"].__setitem__(0, True),
            lambda e: e["current_closes"]["1"].__setitem__(0, 0),
            lambda e: e["current_closes"]["1"].__setitem__(0, 1.5),
            # Omission shops the median; an extra was selected by
            # no quorum.  Both refuse even with five left standing
            # in one hour.
            lambda e: e["current_closes"].pop("5"),
            lambda e: e["reference_closes"].pop("1"),
            lambda e: e["current_closes"].__setitem__(
                "6", hour_closes(CURRENT_TWAP, 7_000_000)),
            lambda e: e.update(ratio="7/10"),          # stated state
            lambda e: e.pop("reference_closes"),
        ]
        for fn in cases:
            with self.assertRaises(EndpointEvidenceRefused):
                verify(mutated(fn))
        for bad in ({"fires": True}, "endpoints:test", 20, None):
            with self.assertRaises(EndpointEvidenceRefused):
                endpoint_evidence.evidence_digest(bad)

    def test_replay_across_vault_time_type_tier_and_roster(self):
        for overrides in ({"vault_id": f"{2:064x}"},
                          {"twap_end": END + 3600},
                          {"twap_end": END + 60},
                          {"attestation_type": "roll_check"},
                          {"attestation_type": "maturity"},
                          {"tier": "stress"},        # the wrong tier
                          {"oracle_set_id": "ab" * 32}):
            with self.assertRaises(EndpointEvidenceRefused):
                verify(self.bundle, **overrides)

    def test_subquorum_uncertified_and_forged_signer_refused(self):
        evidence, current, reference = copy.deepcopy(self.bundle)
        four = {"proposals": current["proposals"][:4],
                "acceptances": current["acceptances"][:4]}
        with self.assertRaises(EndpointEvidenceRefused):
            verify((evidence, four, reference))
        no_cert = {"proposals": current["proposals"], "acceptances": []}
        with self.assertRaises(EndpointEvidenceRefused):
            verify((evidence, no_cert, reference))
        forged = copy.deepcopy(current)
        sig = forged["proposals"][0]["signature"]
        forged["proposals"][0]["signature"] = (
            ("0" if sig[0] != "0" else "1") + sig[1:])
        with self.assertRaises(EndpointEvidenceRefused):
            verify((evidence, forged, reference))
        thin = build(sources=SOURCES[:2])
        with self.assertRaises(EndpointEvidenceRefused):
            verify(thin)

    def test_two_byzantine_endpoints_cannot_leave_the_honest_range(self):
        # Calm honest hour, two boundary closes at one cent and at
        # ten times the price -- both at exactly the quorum TWAP.
        bundle = build(ends={1: 1, 2: 100_000_000, 3: 9_500_000,
                             4: 9_600_000, 5: 9_700_000})
        state = verify(bundle)
        self.assertFalse(state["fires"])
        self.assertEqual(state["median_ratio"], Fraction(96, 100))
        # The one-cent close opened a real signed commitment whose
        # TWAP is the quorum price to the cent: the 10 bps band
        # bounds no endpoint.  This is decision number one.
        closes = bundle[0]["current_closes"]["1"]
        self.assertEqual((sum(closes), closes[-1]),
                         (60 * CURRENT_TWAP, 1))
        # Crash honest hour, two oracles reporting no move at all.
        bundle = build(ends={1: 10_000_000, 2: 10_000_000,
                             3: 7_000_000, 4: 7_100_000, 5: 7_200_000})
        state = verify(bundle)
        self.assertTrue(state["fires"])
        self.assertEqual(state["median_ratio"], Fraction(72, 100))

    def test_spread_bound_enforced_only_when_supplied(self):
        bundle = build(ends={1: 7_800_000, 2: 7_900_000, 3: 7_950_000,
                             4: 8_000_000, 5: 8_100_000})
        state = verify(bundle)                  # no default invented
        self.assertEqual(state["spread_bps"],
                         (Fraction(81, 78) - 1) * 10_000)
        self.assertTrue(state["fires"])
        with self.assertRaises(EndpointEvidenceRefused):
            verify(bundle, max_spread_bps=100)
        self.assertTrue(verify(bundle, max_spread_bps=400)["fires"])


class DecisionNumberTests(unittest.TestCase):
    """The three numbers the unwired decision rests on, recomputed."""

    def test_boundary_window_choice_is_worth_8_point_349_percent(self):
        # Linear -20% hour on the candle grid: the close of minute t
        # is 100 - 20t/60, t = 1..60.  Exact rationals, no floats.
        closes = [Fraction(100) - Fraction(20 * t, 60)
                  for t in range(1, 61)]
        hour = sum(closes) / 60
        quarter = sum(closes[-15:]) / 15
        self.assertEqual((hour, quarter),
                         (Fraction(539, 6), Fraction(247, 3)))
        self.assertEqual((hour - quarter) / hour, Fraction(45, 539))
        self.assertAlmostEqual(float(Fraction(45, 539) * 100), 8.349,
                               places=3)
        # One close inside the 10 bps TWAP band: 60 * 10 bps = 6%.
        self.assertEqual(60 * Fraction(10, 10_000), Fraction(6, 100))

    def test_coordinator_subset_before_certificates_flips_the_window(self):
        # Seven honest ratios around the line.  Gathered whole, the
        # median is exactly -20% and nothing fires; gathered as the
        # five lowest before any certificate burned, the same honest
        # closes indicate the shortened window.  The verifier refuses
        # omission after the fact and cannot see this choice -- which
        # is why an unmeasured dispersion keeps the tier unwired.
        ends = {1: 7_800_000, 2: 7_900_000, 3: 7_950_000,
                 4: 8_000_000, 5: 8_100_000, 6: 8_200_000,
                 7: 8_300_000}
        whole = verify(build(ends=ends, current_ids=tuple(range(1, 8)),
                             reference_ids=tuple(range(1, 8))))
        self.assertFalse(whole["fires"])
        self.assertEqual(whole["median_ratio"], Fraction(4, 5))
        self.assertEqual(whole["spread_bps"], Fraction(25_000, 39))
        subset = verify(build(ends=ends))
        self.assertTrue(subset["fires"])
        self.assertEqual(subset["median_ratio"], Fraction(795, 1000))

    def test_honest_quorums_do_not_guarantee_five_paired_oracles(self):
        # 5-of-7 and 5-of-7 sharing three; 6-of-7 and 5-of-7 sharing
        # four.  Both are ordinary honest quorums, and both refuse
        # rather than indicate a window on a median two Byzantine
        # oracles can place.
        self.assertEqual((5 + 5 - 7, 6 + 5 - 7), (3, 4))
        with self.assertRaises(EndpointEvidenceRefused):
            verify(build(current_ids=(1, 2, 3, 4, 5),
                         reference_ids=(3, 4, 5, 6, 7)))
        with self.assertRaises(EndpointEvidenceRefused):
            verify(build(current_ids=(1, 2, 3, 4, 5, 6), tier="stress",
                         reference_ids=(3, 4, 5, 6, 7)), tier="stress")


if __name__ == "__main__":
    unittest.main()

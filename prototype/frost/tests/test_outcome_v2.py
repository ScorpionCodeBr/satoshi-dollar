"""Tests for SATD threshold outcome attestation v2 (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 4.2 (CET grid, outcome
adaptor point T(m) = R + e*P, one outcome per nonce), section 5.1
(three tier keys, per-outcome FROST sessions, designated signer set
per announcement), section 5.3 (price evidence vs outcome
attestation, nearest step, default unlocks no CET), section 5.4
(conflicting outcomes, stress booking rule), section 5.5 (fallback
settlement only at maturity + 72h, CET locktime).

Fixtures mirror test_attestation_v2.py: dealer setups for
normal/stress, a real DKG for fallback, small deterministic
coefficients/nonces (test material only). Signed price evidence is
built once in setUpClass; outcome signing sessions are the expensive
part (affine partial verification in frost.py), so happy-path
outcomes are signed once per tier plus the grid boundaries and the
tie, and refusal tests all refuse before any partial is produced.
Announcement derivation is Jacobian public arithmetic, so fresh
announcement states per test are cheap; the full 301-step grid is
announced once to prove the API supports it.
"""

import copy
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import attestation_v2  # noqa: E402
import bip340  # noqa: E402
import dkg  # noqa: E402
import frost  # noqa: E402
import oracle  # noqa: E402  (Phase 1 grid math, cross-checked)
import outcome_v2  # noqa: E402
from outcome_v2 import (  # noqa: E402
    OutcomeV2Error,
    adaptor_point_v2,
    cet_grid_price_cents,
    create_outcome_announcement,
    nearest_cet_step,
    outcome_announcement_from_dict,
    outcome_message_v2,
    sign_outcome_v2,
    verify_outcome_v2,
)

MATURITY = 1_796_000_000
HOUR = 3600
VAULT_ID = "cd" * 32
OTHER_VAULT_ID = "ef" * 32
P0 = 9_000_000  # $90,000.00 in cents; step 100 grid price == P0
SOURCES = ["binance", "coinbase", "kraken", "bitstamp"]

END = MATURITY - HOUR
NOW = END + 60
FALLBACK_NOW = MATURITY + 72 * HOUR + 120

TIER_SIGNERS = {
    "normal": (1, 2, 3, 4, 5),
    "stress": (2, 3, 4, 5, 6, 7),
    "fallback": (4, 5, 6, 7),
}
# Announced subset in most tests: boundaries, the P0 step and its
# neighbours, and a mid step. The full grid is announced separately.
STEPS = (0, 99, 100, 101, 150, 300)


def evidence_nonce_pairs(seed, signer_ids):
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def outcome_nonce_pairs(signer_ids, steps=STEPS, seed=0):
    """Deterministic announced pairs, distinct per signer/step."""
    return {
        step: {
            signer_id: (
                500_000 + seed * 10_000_019 + step * 10_007 + signer_id * 101,
                900_000 + seed * 20_000_033 + step * 20_011 + signer_id * 103,
            )
            for signer_id in signer_ids
        }
        for step in steps
    }


def fallback_dkg_coefficients():
    return tuple(
        tuple(
            1000 + participant_id * 101 + j * 10_007
            + participant_id * j * 131
            for j in range(4)
        )
        for participant_id in range(1, 8)
    )


# Built once for the whole module: setUpClass runs per subclass, and
# rebuilding the DKG/evidence/outcome sessions per class would
# multiply the suite's runtime. Shared states are only read (plus
# identical re-release, which mutates nothing); tests that sign use
# fresh states from make_state.
_FIXTURE_CACHE = {}


class OutcomeFixture(unittest.TestCase):
    """Tier setups, signed evidence, and one outcome per tier."""

    @classmethod
    def setUpClass(cls):
        if _FIXTURE_CACHE:
            for name, value in _FIXTURE_CACHE.items():
                setattr(cls, name, value)
            return
        cls.setups = {
            "normal": frost.dealer_setup(
                5, coefficients=[101, 103, 107, 109, 113]
            ),
            "stress": frost.dealer_setup(
                6, coefficients=[124, 211, 223, 227, 229, 233]
            ),
            "fallback": dkg.run_dkg(
                4, coefficients_by_participant=fallback_dkg_coefficients()
            ),
        }
        cls.tier_pubkeys = {
            tier: setup.group_pubkey for tier, setup in cls.setups.items()
        }
        cls.oracle_set_id = attestation_v2.tier_oracle_set_id(
            cls.tier_pubkeys
        )

        def evidence(tier, seed, price=P0, attestation_type="settlement",
                     now=NOW):
            end = now - 60
            return attestation_v2.sign_attestation_v2(
                tier=tier,
                setup=cls.setups[tier],
                signer_ids=TIER_SIGNERS[tier],
                tier_pubkeys=cls.tier_pubkeys,
                vault_id=VAULT_ID,
                attestation_type=attestation_type,
                price_usd_cents=price,
                twap_window_seconds=3600,
                twap_start=end - 3600,
                twap_end=end,
                sources=SOURCES,
                nonce_pairs=evidence_nonce_pairs(seed, TIER_SIGNERS[tier]),
                breaker_active=False,
                maturity_at=MATURITY,
                quorum_reached_within_24h=False,
                now=now,
                p0_cents=P0,
            )

        cls.evidence = {
            "normal": evidence("normal", 11),
            "stress": evidence("stress", 12),
            "fallback": evidence("fallback", 13, now=FALLBACK_NOW),
        }
        # Normal-tier evidence at other prices: grid boundaries, the
        # exact tie above step 100, a same-step different price, the
        # next step's grid price, and a default below the floor.
        cls.evidence_floor = evidence("normal", 21, price=P0 // 2)
        cls.evidence_cap = evidence("normal", 22, price=2 * P0)
        cls.evidence_tie = evidence("normal", 23, price=9_022_500)
        cls.evidence_same_step = evidence("normal", 24, price=9_010_000)
        cls.evidence_next_step = evidence("normal", 25, price=9_045_000)
        cls.evidence_default = evidence(
            "normal", 26, price=4_000_000, attestation_type="default"
        )

        # One released outcome per tier (the expensive sessions).
        cls.states = {}
        cls.outcomes = {}
        for tier in ("normal", "stress", "fallback"):
            state = cls.make_state(tier)
            cls.states[tier] = state
            cls.outcomes[tier] = sign_outcome_v2(
                state,
                **cls.sign_kwargs(tier, cls.evidence[tier]),
            )
        for name in (
            "setups", "tier_pubkeys", "oracle_set_id", "evidence",
            "evidence_floor", "evidence_cap", "evidence_tie",
            "evidence_same_step", "evidence_next_step",
            "evidence_default", "states", "outcomes",
        ):
            _FIXTURE_CACHE[name] = getattr(cls, name)

    @classmethod
    def make_state(cls, tier, steps=STEPS, seed=0, **overrides):
        fields = dict(
            tier=tier,
            setup=cls.setups[tier],
            signer_ids=TIER_SIGNERS[tier],
            tier_pubkeys=cls.tier_pubkeys,
            vault_id=VAULT_ID,
            p0_cents=P0,
            steps=list(steps),
            nonce_pairs_by_step=outcome_nonce_pairs(
                TIER_SIGNERS[tier], steps, seed=seed
            ),
        )
        fields.update(overrides)
        return create_outcome_announcement(**fields)

    @classmethod
    def sign_kwargs(cls, tier, evidence, **overrides):
        fields = dict(
            setup=cls.setups[tier],
            signer_ids=TIER_SIGNERS[tier],
            evidence=evidence,
            tier_pubkeys=cls.tier_pubkeys,
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=FALLBACK_NOW if tier == "fallback" else NOW,
        )
        fields.update(overrides)
        return fields

    @classmethod
    def verify_kwargs(cls, tier, **overrides):
        fields = dict(
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=FALLBACK_NOW if tier == "fallback" else NOW,
        )
        fields.update(overrides)
        return fields


class TestGridMath(unittest.TestCase):
    """Grid/nearest-step math is Phase 1's, byte for byte."""

    def test_matches_phase1_oracle(self):
        for p0 in (9_000_000, 9_000_001, 123_457, 100):
            for step in (0, 1, 99, 100, 101, 299, 300):
                self.assertEqual(
                    cet_grid_price_cents(p0, step),
                    oracle.cet_grid_price_cents(p0, step),
                    (p0, step),
                )
            floor = oracle.cet_grid_price_cents(p0, 0)
            cap = oracle.cet_grid_price_cents(p0, 300)
            prices = [floor - 1, floor, floor + 1, p0, cap - 1, cap,
                      cap + 1]
            prices += [
                oracle.cet_grid_price_cents(p0, step) + delta
                for step in (0, 100, 300) for delta in (-1, 0, 1)
            ]
            for price in prices:
                self.assertEqual(
                    nearest_cet_step(price, p0),
                    oracle.nearest_cet_step(price, p0),
                    (p0, price),
                )

    def test_boundaries_and_tie(self):
        self.assertEqual(nearest_cet_step(P0 // 2, P0), 0)
        self.assertEqual(nearest_cet_step(2 * P0, P0), 300)
        self.assertIsNone(nearest_cet_step(P0 // 2 - 1, P0))
        self.assertIsNone(nearest_cet_step(2 * P0 + 1, P0))
        # AUD-12 remediated: direct selection in cents.  The old
        # double rounding fired step 101 at $90,220.50, 0.5 bp of P0
        # below the $90,225.00 midpoint between steps 100 and 101.
        # Now the midpoint itself ties to the even step (100), one
        # cent past it is 101, and the next midpoint (101/102,
        # $90,675.00) ties the other way, to 102.
        self.assertEqual(nearest_cet_step(9_022_050, P0), 100)
        self.assertEqual(nearest_cet_step(9_022_499, P0), 100)
        self.assertEqual(nearest_cet_step(9_022_500, P0), 100)
        self.assertEqual(nearest_cet_step(9_022_501, P0), 101)
        self.assertEqual(nearest_cet_step(9_067_500, P0), 102)
        self.assertEqual(nearest_cet_step(9_067_499, P0), 101)
        self.assertEqual(cet_grid_price_cents(P0, 0), 4_500_000)
        self.assertEqual(cet_grid_price_cents(P0, 100), P0)
        self.assertEqual(cet_grid_price_cents(P0, 300), 18_000_000)

    def test_outcome_message_v2_binds_tier_set_vault_p0(self):
        base = dict(
            oracle_set_id=b"\x01" * 32, tier="normal",
            vault_id=b"\x02" * 32, p0_cents=P0, step=100,
        )
        message = outcome_message_v2(**base)
        # Exact preimage is pinned.
        expected = hashlib.sha256(
            b"SATD-DLC-OUTCOME-v2\x00" + b"\x01" * 32 + b"normal\x00"
            + b"\x02" * 32 + P0.to_bytes(8, "big")
            + (100).to_bytes(4, "big") + (10000).to_bytes(4, "big")
        ).digest()
        self.assertEqual(message, expected)
        for change in (
            dict(tier="stress"), dict(tier="fallback"),
            dict(oracle_set_id=b"\x03" * 32),
            dict(vault_id=b"\x04" * 32),
            dict(p0_cents=P0 + 1), dict(step=101),
        ):
            self.assertNotEqual(
                outcome_message_v2(**{**base, **change}), message, change
            )
        # Phase 1 bytes for the same vault/step are a different
        # message: v2 is domain-separated from v1 by construction.
        self.assertNotEqual(
            message, oracle.outcome_message(b"\x02" * 32, 100)
        )


class TestJacobianPublicArithmetic(OutcomeFixture):
    """The Jacobian helpers agree with bip340.py affine arithmetic."""

    def test_scalar_mul_matches_bip340(self):
        points = [bip340._G, bip340._lift_x(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798)]
        for scalar in (1, 2, 3, 12345, 2**255 + 12345, bip340._N - 1):
            for point in points:
                self.assertEqual(
                    outcome_v2._jac_mul(scalar, point),
                    bip340._point_mul(scalar, point),
                    scalar,
                )

    def test_adaptor_point_matches_bip340(self):
        announcement = self.states["normal"].announcement
        entry = announcement.step_announcement(100)
        message = bytes.fromhex(self.outcomes["normal"]["outcome_message"])
        self.assertEqual(
            adaptor_point_v2(
                self.tier_pubkeys["normal"],
                bytes.fromhex(entry.group_nonce),
                message,
            ).hex(),
            bip340.adaptor_point(
                self.tier_pubkeys["normal"],
                bytes.fromhex(entry.group_nonce),
                message,
            ).hex(),
        )
        self.assertEqual(entry.adaptor_point,
                         self.outcomes["normal"]["adaptor_point"])

    def test_announced_group_nonce_matches_frost_session(self):
        # R_m derived at announcement (Jacobian) equals the group
        # nonce frost's own session derivation produces at signing.
        announcement = self.states["normal"].announcement
        entry = announcement.step_announcement(100)
        message = bytes.fromhex(self.outcomes["normal"]["outcome_message"])
        session = frost._session_context(
            self.setups["normal"].public, message, entry.commitments()
        )
        self.assertEqual(session.group_nonce_x.hex(), entry.group_nonce)


class TestAnnouncement(OutcomeFixture):
    def test_announcement_shape_and_round_trip(self):
        announcement = self.states["normal"].announcement
        self.assertEqual(announcement.oracle_set_id,
                         self.oracle_set_id.hex())
        self.assertEqual(announcement.threshold_tier, "normal")
        self.assertEqual(announcement.signer_ids, TIER_SIGNERS["normal"])
        self.assertEqual(
            [entry.cet_step for entry in announcement.steps], list(STEPS)
        )
        record = announcement.to_dict()
        self.assertEqual(
            outcome_announcement_from_dict(copy.deepcopy(record)),
            announcement,
        )
        # No secret material in the public announcement or repr.
        self.assertNotIn("500101", repr(self.states["normal"]))

    def test_announcement_deterministic_and_key_bound(self):
        first = self.make_state("normal").announcement.to_dict()
        again = self.make_state("normal").announcement.to_dict()
        self.assertEqual(first, again)
        # Different nonce material changes R_m and T(m).
        other_nonces = self.make_state("normal", seed=1).announcement
        self.assertNotEqual(
            other_nonces.step_announcement(100).group_nonce,
            first["steps"][2]["group_nonce"],
        )
        # A different tier (different key and designated set) with
        # the same vault/P0 announces different R_m/T(m) and message.
        stress = self.states["stress"].announcement
        self.assertNotEqual(
            stress.step_announcement(100).group_nonce,
            first["steps"][2]["group_nonce"],
        )
        self.assertNotEqual(
            stress.step_announcement(100).adaptor_point,
            first["steps"][2]["adaptor_point"],
        )
        # Same tier, different group key: binding factors commit to
        # the key, so R_m changes even with identical nonce pairs.
        other_setup = frost.dealer_setup(
            5, coefficients=[201, 103, 107, 109, 113]
        )
        other_pubkeys = dict(self.tier_pubkeys)
        other_pubkeys["normal"] = other_setup.group_pubkey
        other_key = create_outcome_announcement(
            tier="normal", setup=other_setup,
            signer_ids=TIER_SIGNERS["normal"],
            tier_pubkeys=other_pubkeys, vault_id=VAULT_ID, p0_cents=P0,
            steps=list(STEPS),
            nonce_pairs_by_step=outcome_nonce_pairs(TIER_SIGNERS["normal"]),
        ).announcement
        self.assertNotEqual(
            other_key.step_announcement(100).group_nonce,
            first["steps"][2]["group_nonce"],
        )

    def test_full_grid_announcement(self):
        # The API announces the full 301-step grid for a tier.
        state = self.make_state("fallback", steps=tuple(range(301)))
        announcement = state.announcement
        self.assertEqual(len(announcement.steps), 301)
        self.assertEqual(announcement.steps[0].cet_step, 0)
        self.assertEqual(announcement.steps[-1].cet_step, 300)
        nonces = {entry.group_nonce for entry in announcement.steps}
        self.assertEqual(len(nonces), 301)
        parsed = outcome_announcement_from_dict(announcement.to_dict())
        self.assertEqual(parsed, announcement)

    def test_announcement_refusals(self):
        def refuse(**overrides):
            with self.assertRaises(OutcomeV2Error):
                self.make_state("normal", **overrides)

        # Designated set must be exactly the threshold.
        refuse(signer_ids=(1, 2, 3, 4))          # below threshold
        refuse(signer_ids=(1, 2, 3, 4, 5, 6))    # above threshold
        refuse(signer_ids=(1, 2, 3, 4, 4))       # duplicate
        refuse(signer_ids=(1, 2, 3, 4, 8))       # not in setup
        refuse(signer_ids=(1, 2, 3, 4, True))    # bool is not an id
        refuse(vault_id="zz" * 32)
        refuse(p0_cents=0)
        refuse(p0_cents=True)
        refuse(steps=[100, 100])
        refuse(steps=[301])
        refuse(steps=[])
        # Another tier's setup cannot announce this tier.
        refuse(setup=self.setups["stress"])
        # Reused nonce value across steps, and hiding == binding.
        pairs = outcome_nonce_pairs(TIER_SIGNERS["normal"])
        pairs[101][1] = pairs[100][1]
        refuse(nonce_pairs_by_step=pairs)
        pairs = outcome_nonce_pairs(TIER_SIGNERS["normal"])
        pairs[100][1] = (777, 777)
        refuse(nonce_pairs_by_step=pairs)
        # Injected pairs must cover exactly the announced steps/set.
        pairs = outcome_nonce_pairs(TIER_SIGNERS["normal"])
        del pairs[300]
        refuse(nonce_pairs_by_step=pairs)

    def test_announcement_dict_tampering_refused(self):
        record = self.states["normal"].announcement.to_dict()

        def refuse(mutate):
            bad = copy.deepcopy(record)
            mutate(bad)
            with self.assertRaises(OutcomeV2Error):
                outcome_announcement_from_dict(bad)

        refuse(lambda r: r.update(extra=1))
        refuse(lambda r: r.update(version=1))
        refuse(lambda r: r.update(threshold_tier="stress"))
        refuse(lambda r: r.update(p0_usd_cents=P0 + 1))
        refuse(lambda r: r["steps"].reverse())
        refuse(lambda r: r["steps"][0].update(price_bps=5001))
        refuse(lambda r: r["steps"][0].update(group_nonce="zz" * 32))
        # A commitment point repeated at another step (nonce reuse).
        refuse(lambda r: r["steps"][1]["nonce_commitments"][0].update(
            hiding=r["steps"][0]["nonce_commitments"][0]["hiding"]))


class TestSignAndVerify(OutcomeFixture):
    def test_each_tier_outcome_adapts_its_cet(self):
        for tier in ("normal", "stress", "fallback"):
            outcome = self.outcomes[tier]
            announcement = self.states[tier].announcement
            entry = announcement.step_announcement(100)
            self.assertEqual(outcome["cet_step"], 100, tier)
            self.assertEqual(outcome["threshold_tier"], tier)
            self.assertEqual(outcome["group_nonce"], entry.group_nonce)
            self.assertEqual(outcome["adaptor_point"], entry.adaptor_point)
            signature = bytes.fromhex(outcome["signature"])
            message = bytes.fromhex(outcome["outcome_message"])
            # Independent checks with the Phase 1 affine code: the
            # aggregate is a BIP340 signature under the tier key and
            # its scalar is the discrete log of T(m).
            self.assertTrue(
                bip340.schnorr_verify(
                    self.tier_pubkeys[tier], message, signature
                ),
                tier,
            )
            self.assertEqual(
                bip340.scalar_point_compressed(signature[32:]).hex(),
                entry.adaptor_point,
                tier,
            )
            self.assertEqual(
                outcome["adaptation_secret"], signature[32:].hex()
            )
            verdict = verify_outcome_v2(
                announcement.to_dict(), outcome, self.evidence[tier],
                self.tier_pubkeys, **self.verify_kwargs(tier),
            )
            self.assertTrue(verdict.accepted, (tier, verdict))
            self.assertEqual(verdict.cet_step, 100)

    def test_fallback_locktime_recorded(self):
        outcome = self.outcomes["fallback"]
        self.assertEqual(outcome["cet_locktime"], MATURITY + 72 * HOUR)
        self.assertIsNone(self.outcomes["normal"]["cet_locktime"])
        self.assertIsNone(self.outcomes["stress"]["cet_locktime"])
        # A shifted maturity makes the recorded locktime wrong.
        verdict = verify_outcome_v2(
            self.states["fallback"].announcement, outcome,
            self.evidence["fallback"], self.tier_pubkeys,
            **self.verify_kwargs("fallback", maturity_at=MATURITY + HOUR),
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "cet_locktime_mismatch")

    def test_stress_outcome_books_under_breaker(self):
        verdict = verify_outcome_v2(
            self.states["stress"].announcement, self.outcomes["stress"],
            self.evidence["stress"], self.tier_pubkeys,
            **self.verify_kwargs("stress", breaker_active=True),
        )
        self.assertTrue(verdict.accepted, verdict)
        # Normal evidence under the breaker cannot produce an outcome.
        state = self.make_state("normal", seed=2)
        with self.assertRaises(OutcomeV2Error):
            sign_outcome_v2(
                state,
                **self.sign_kwargs(
                    "normal", self.evidence["normal"], breaker_active=True
                ),
            )
        self.assertEqual(state.burned_steps, ())

    def test_boundary_and_tie_outcomes(self):
        for evidence, step in (
            (self.evidence_floor, 0),
            (self.evidence_cap, 300),
            (self.evidence_tie, 100),   # exact midpoint -> even step (AUD-12)
        ):
            state = self.make_state("normal", seed=step + 3)
            outcome = sign_outcome_v2(
                state, **self.sign_kwargs("normal", evidence)
            )
            self.assertEqual(outcome["cet_step"], step)
            signature = bytes.fromhex(outcome["signature"])
            self.assertEqual(
                bip340.scalar_point_compressed(signature[32:]).hex(),
                outcome["adaptor_point"],
            )
            verdict = verify_outcome_v2(
                state.announcement, outcome, evidence,
                self.tier_pubkeys, **self.verify_kwargs("normal"),
            )
            self.assertTrue(verdict.accepted, verdict)


class TestBurnRules(OutcomeFixture):
    def test_identical_re_release_and_conflicting_refused(self):
        state = self.states["normal"]
        self.assertEqual(state.burned_steps, (100,))
        # Identical re-release: byte-identical, no re-signing.
        again = sign_outcome_v2(
            state, **self.sign_kwargs("normal", self.evidence["normal"])
        )
        self.assertEqual(again, self.outcomes["normal"])
        self.assertEqual(state.burned_steps, (100,))
        # A different step, and the same step at a different price,
        # are conflicting second outcomes: refused.
        for evidence in (self.evidence_next_step, self.evidence_same_step):
            with self.assertRaises(OutcomeV2Error):
                sign_outcome_v2(
                    state, **self.sign_kwargs("normal", evidence)
                )
        # Other steps' nonce pairs were not consumed by the release.
        self.assertEqual(state.burned_steps, (100,))
        self.assertEqual(
            state.released_outcome["signature"],
            self.outcomes["normal"]["signature"],
        )

    def test_refusals_do_not_burn(self):
        state = self.make_state("normal", seed=7)
        # Injected nonce pairs that do not match the announcement.
        wrong_pairs = {
            signer_id: (111_000 + signer_id, 222_000 + signer_id)
            for signer_id in TIER_SIGNERS["normal"]
        }
        with self.assertRaises(OutcomeV2Error):
            sign_outcome_v2(
                state,
                **self.sign_kwargs(
                    "normal", self.evidence["normal"],
                    nonce_pairs=wrong_pairs,
                ),
            )
        self.assertEqual(state.burned_steps, ())
        self.assertIsNone(state.released_outcome)


class TestSignRefusals(OutcomeFixture):
    def refuse_sign(self, tier, evidence, state=None, **overrides):
        state = state if state is not None else self.make_state(tier, seed=9)
        with self.assertRaises(OutcomeV2Error):
            sign_outcome_v2(
                state, **self.sign_kwargs(tier, evidence, **overrides)
            )
        self.assertEqual(state.burned_steps, ())
        return state

    def test_wrong_tier_evidence_refused(self):
        # Stress announcement, normal evidence (and vice versa).
        self.refuse_sign("stress", self.evidence["normal"])
        self.refuse_sign("normal", self.evidence["stress"])
        self.refuse_sign("fallback", self.evidence["normal"])

    def test_unverified_evidence_refused(self):
        tampered = dict(self.evidence["normal"], price_usd_cents=P0 + 1)
        self.refuse_sign("normal", tampered)
        forged = dict(self.evidence["normal"], signature="00" * 64)
        self.refuse_sign("normal", forged)
        self.refuse_sign("normal", {"threshold_tier": "normal"})
        self.refuse_sign("normal", None)
        # Stale evidence (freshness judged at the caller's now).
        self.refuse_sign(
            "normal", self.evidence["normal"], now=NOW + 3600
        )

    def test_default_evidence_refused(self):
        self.refuse_sign("normal", self.evidence_default)

    def test_wrong_vault_p0_oracle_set_refused(self):
        # Announcement for another vault: evidence is for VAULT_ID.
        other_vault = self.make_state(
            "normal", seed=10, vault_id=OTHER_VAULT_ID
        )
        self.refuse_sign(
            "normal", self.evidence["normal"], state=other_vault
        )
        # Announcement P0 whose floor is above the attested price.
        other_p0 = self.make_state("normal", seed=11, p0_cents=20_000_000)
        self.refuse_sign("normal", self.evidence["normal"], state=other_p0)
        # Pinned keys of another oracle set.
        other_setup = frost.dealer_setup(
            5, coefficients=[201, 103, 107, 109, 113]
        )
        other_pubkeys = dict(self.tier_pubkeys)
        other_pubkeys["normal"] = other_setup.group_pubkey
        self.refuse_sign(
            "normal", self.evidence["normal"], tier_pubkeys=other_pubkeys
        )

    def test_signer_set_refusals(self):
        evidence = self.evidence["normal"]
        self.refuse_sign("normal", evidence, signer_ids=(1, 2, 3, 4))
        self.refuse_sign("normal", evidence, signer_ids=(1, 2, 3, 4, 6))
        self.refuse_sign("normal", evidence, signer_ids=(1, 2, 3, 4, 8))
        self.refuse_sign("normal", evidence, signer_ids=(1, 2, 3, 4, 5, 6))
        self.refuse_sign("normal", evidence, signer_ids=(1, 2, 3, 4, 4))
        # Another tier's setup cannot sign this tier's outcome.
        self.refuse_sign(
            "normal", evidence, setup=self.setups["stress"]
        )

    def test_unannounced_step_refused(self):
        # Announce only step 100; evidence at step 101 has no CET
        # adaptor-signed under an announced point.
        state = self.make_state("normal", steps=(100,), seed=12)
        self.refuse_sign(
            "normal", self.evidence_next_step, state=state
        )

    def test_fallback_before_open_refused(self):
        # Fallback evidence judged before maturity + 72h: policy
        # refuses, so no outcome is signed (locktime semantics).
        state = self.make_state("fallback", seed=13)
        with self.assertRaises(OutcomeV2Error):
            sign_outcome_v2(
                state,
                **self.sign_kwargs(
                    "fallback", self.evidence["fallback"], now=NOW
                ),
            )
        self.assertEqual(state.burned_steps, ())


class TestVerifyRefusals(OutcomeFixture):
    def verify(self, tier="normal", announcement=None, outcome=None,
               evidence=None, **overrides):
        return verify_outcome_v2(
            announcement if announcement is not None
            else self.states[tier].announcement,
            outcome if outcome is not None else self.outcomes[tier],
            evidence if evidence is not None else self.evidence[tier],
            self.tier_pubkeys,
            **self.verify_kwargs(tier, **overrides),
        )

    def test_relabelled_tier_refused(self):
        # Normal outcome relabelled stress, judged against the
        # stress announcement/evidence.
        relabelled = dict(
            self.outcomes["normal"], threshold_tier="stress"
        )
        verdict = verify_outcome_v2(
            self.states["stress"].announcement, relabelled,
            self.evidence["stress"], self.tier_pubkeys,
            **self.verify_kwargs("stress"),
        )
        self.assertFalse(verdict.accepted)
        # Normal outcome with stress evidence against its own
        # announcement: evidence tier mismatch.
        verdict = self.verify(evidence=self.evidence["stress"])
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "evidence_tier_mismatch")

    def test_tampered_outcome_refused(self):
        outcome = self.outcomes["normal"]
        signature = bytes.fromhex(outcome["signature"])
        cases = {
            "vault_id_mismatch": dict(vault_id=OTHER_VAULT_ID),
            "p0_mismatch": dict(p0_usd_cents=P0 + 1),
            "oracle_set_id_mismatch": dict(oracle_set_id="ab" * 32),
            "tier_mismatch": dict(threshold_tier="fallback"),
            "signer_set_mismatch": dict(signer_ids=[1, 2, 3, 4, 6]),
            "price_mismatch": dict(attested_price_usd_cents=P0 + 1),
            "step_not_nearest": dict(
                cet_step=101, price_bps=10050,
                grid_price_usd_cents=9_045_000,
            ),
            "outcome_message_mismatch": dict(
                outcome_message="00" * 32
            ),
            "group_nonce_mismatch": dict(group_nonce="11" * 32),
            "adaptor_point_mismatch": dict(
                adaptor_point=self.outcomes["stress"]["adaptor_point"]
            ),
            "adaptation_secret_mismatch": dict(
                adaptation_secret="22" * 32
            ),
            # Tampered scalar: R still announced, s no longer adapts.
            "signature_does_not_verify_under_tier_key": dict(
                signature=(
                    signature[:32]
                    + bytes([signature[32] ^ 1]) + signature[33:]
                ).hex(),
                adaptation_secret=(
                    bytes([signature[32] ^ 1]) + signature[33:]
                ).hex(),
            ),
            # Tampered R: not the announced group nonce.
            "signature_r_mismatch": dict(
                signature=("33" * 32) + outcome["signature"][64:]
            ),
        }
        for reason, change in cases.items():
            verdict = self.verify(outcome={**outcome, **change})
            self.assertFalse(verdict.accepted, reason)
            self.assertEqual(verdict.reason, reason, change)

    def test_tampered_announcement_refused(self):
        record = self.states["normal"].announcement.to_dict()
        outcome = self.outcomes["normal"]
        # Announced R_m replaced by another step's R: does not
        # derive from step 100's commitments.
        bad = copy.deepcopy(record)
        bad["steps"][2]["group_nonce"] = bad["steps"][3]["group_nonce"]
        verdict = self.verify(announcement=bad)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "announced_group_nonce_mismatch"
        )
        # Commitments swapped between two signers at step 100.
        bad = copy.deepcopy(record)
        commitments = bad["steps"][2]["nonce_commitments"]
        commitments[0]["hiding"], commitments[1]["hiding"] = (
            commitments[1]["hiding"], commitments[0]["hiding"],
        )
        verdict = self.verify(announcement=bad)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "announced_group_nonce_mismatch"
        )
        # Announcement for another vault / oracle set.
        bad = copy.deepcopy(record)
        bad["vault_id"] = OTHER_VAULT_ID
        verdict = self.verify(announcement=bad)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "vault_id_mismatch")
        self.assertEqual(outcome["vault_id"], VAULT_ID)

    def test_default_evidence_and_malformed_inputs(self):
        verdict = self.verify(evidence=self.evidence_default)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "default_has_no_cet_step")
        for announcement, outcome, evidence in (
            (None, self.outcomes["normal"], self.evidence["normal"]),
            (self.states["normal"].announcement, None,
             self.evidence["normal"]),
            (self.states["normal"].announcement,
             self.outcomes["normal"], None),
            ({1: "x", "y": 2}, self.outcomes["normal"],
             self.evidence["normal"]),
            (self.states["normal"].announcement,
             {1: "x", "y": 2}, self.evidence["normal"]),
        ):
            verdict = verify_outcome_v2(
                announcement, outcome, evidence, self.tier_pubkeys,
                **self.verify_kwargs("normal"),
            )
            self.assertFalse(verdict.accepted, (announcement, outcome))


if __name__ == "__main__":
    unittest.main()

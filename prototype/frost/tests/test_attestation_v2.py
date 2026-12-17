"""Tests for SATD attestation v2 signing/verification (Phase 2).

Spec mapping: DLC_ORACLE_SPEC.md section 5.1 (three tier keys pinned
by the oracle_set_id commitment; the tier is proven by which key
verifies), section 5.3 (v2 format, canonical JSON, signature over the
SHA-256 of the message without the signature field, price domains),
section 5.4 (breaker requires the stress tier to book), section 5.5
(fallback 4-of-7 at maturity + 72h, settlement only), and
DECISIONS.md section 3 (900-second window for settlement/roll_check
only). Phase 1 v1 is unchanged and not exercised here.

Fixtures mix the two setup paths on purpose: normal and stress come
from the trusted dealer (``frost.dealer_setup``), fallback from a
real DKG run (``dkg.run_dkg``), so the signer is proven against both
setup shapes. Coefficients and nonce pairs are small and
deterministic (the pure-Python affine arithmetic is slow, and the
constant terms are chosen with even-y group points so the even-y
negation does not inflate every share to a full-size scalar); they
are test fixtures only, never key material. Even so, each threshold
signing session costs seconds of full-scalar partial verification,
so signed fixtures are built once in ``setUpClass`` and reused;
refusal tests all refuse before any partial is produced.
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
from attestation_v2 import (  # noqa: E402
    AttestationV2Error,
    attestation_message_hash_v2,
    canonical_message_v2,
    sign_attestation_v2,
    tier_oracle_set_id,
    vault_floor_cents,
    verify_attestation_v2,
)

MATURITY = 1_796_000_000
HOUR = 3600
VAULT_ID = "cd" * 32
PRICE = 9_000_000  # $90,000.00 in cents
SOURCES = ["binance", "coinbase", "kraken", "bitstamp"]

# Fresh normal/stress window ending an hour before maturity.
END = MATURITY - HOUR
NOW = END + 60
# Fallback window: fresh just after maturity + 72h (section 5.5).
FALLBACK_NOW = MATURITY + 72 * HOUR + 120
FALLBACK_END = FALLBACK_NOW - 60
# Fresh fallback-shaped window long before the fallback opens.
EARLY_END = MATURITY + HOUR
EARLY_NOW = EARLY_END + 60

TIER_SIGNERS = {
    "normal": (1, 2, 3, 4, 5),
    "stress": (2, 3, 4, 5, 6, 7),
    "fallback": (4, 5, 6, 7),
}


def nonce_pairs(seed, signer_ids):
    """Deterministic fixture nonce pairs, distinct per seed/session."""
    return {
        signer_id: (seed * 1_000_003 + signer_id * 7_919 + 11,
                    seed * 2_000_003 + signer_id * 104_729 + 17)
        for signer_id in signer_ids
    }


def fallback_dkg_coefficients():
    """Per-participant small polynomials for the fallback DKG.

    The constant terms sum to a secret whose group point has even y,
    so finalization does not negate every share to full size.
    """
    return tuple(
        tuple(
            1000 + participant_id * 101 + j * 10_007
            + participant_id * j * 131
            for j in range(4)
        )
        for participant_id in range(1, 8)
    )


class AttestationFixture(unittest.TestCase):
    """Tier setups (dealer normal/stress, DKG fallback) + signed v2s."""

    @classmethod
    def setUpClass(cls):
        cls.setups = {
            # Even-y constant terms (101, 124): see module docstring.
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
        cls.oracle_set_id = tier_oracle_set_id(cls.tier_pubkeys).hex()

        def sign(tier, seed, **overrides):
            fields = dict(
                tier=tier,
                setup=cls.setups[tier],
                signer_ids=TIER_SIGNERS[tier],
                tier_pubkeys=cls.tier_pubkeys,
                vault_id=VAULT_ID,
                attestation_type="settlement",
                price_usd_cents=PRICE,
                twap_window_seconds=3600,
                twap_start=END - 3600,
                twap_end=END,
                sources=list(reversed(SOURCES)),  # signer sorts them
                nonce_pairs=nonce_pairs(seed, TIER_SIGNERS[tier]),
                breaker_active=False,
                maturity_at=MATURITY,
                quorum_reached_within_24h=False,
                now=NOW,
            )
            fields.update(overrides)
            return sign_attestation_v2(**fields)

        cls.normal = sign("normal", 1)
        cls.stress = sign("stress", 2, breaker_active=True)
        cls.fallback = sign(
            "fallback", 3,
            twap_start=FALLBACK_END - 3600, twap_end=FALLBACK_END,
            now=FALLBACK_NOW,
        )
        cls.stress_window = sign(
            "normal", 4,
            attestation_type="roll_check",
            twap_window_seconds=900, twap_start=END - 900,
        )
        cls.default = sign(
            "normal", 5,
            attestation_type="default", price_usd_cents=4_500_000,
        )
        # Signed without state inputs, so the verifier's fallback
        # timing gate is what refuses it (the signer refuses it too
        # when state is supplied; see TestSignRefusals).
        cls.fallback_early = sign(
            "fallback", 6,
            twap_start=EARLY_END - 3600, twap_end=EARLY_END,
            breaker_active=None, maturity_at=None,
            quorum_reached_within_24h=None, now=None,
        )
        # A stress-labelled message signed by the normal tier key,
        # built by hand because sign_attestation_v2 refuses to
        # produce it: the signature is valid under the normal key,
        # and the verifier must still reject the stress claim.
        unsigned = {
            "version": 2,
            "oracle_set_id": cls.oracle_set_id,
            "vault_id": VAULT_ID,
            "attestation_type": "settlement",
            "threshold_tier": "stress",
            "price_usd_cents": PRICE,
            "twap_window_seconds": 3600,
            "twap_start": END - 3600,
            "twap_end": END,
            "sources": SOURCES,
        }
        signature = frost.threshold_sign(
            cls.setups["normal"],
            TIER_SIGNERS["normal"],
            attestation_message_hash_v2(unsigned),
            nonce_pairs=nonce_pairs(7, TIER_SIGNERS["normal"]),
        )
        cls.stress_labelled_normal_signed = {
            **unsigned, "signature": signature.hex()
        }

    def verify(self, attestation, now=NOW, **state):
        fields = dict(
            breaker_active=False,
            maturity_at=MATURITY,
            quorum_reached_within_24h=False,
            now=now,
        )
        fields.update(state)
        return verify_attestation_v2(
            attestation, self.tier_pubkeys, **fields
        )

    def sign_kwargs(self, tier="normal", **overrides):
        """Valid sign_attestation_v2 arguments, for refusal tests."""
        signer_ids = TIER_SIGNERS.get(tier, TIER_SIGNERS["normal"])
        fields = dict(
            tier=tier,
            setup=self.setups.get(tier, self.setups["normal"]),
            signer_ids=signer_ids,
            tier_pubkeys=self.tier_pubkeys,
            vault_id=VAULT_ID,
            attestation_type="settlement",
            price_usd_cents=PRICE,
            twap_window_seconds=3600,
            twap_start=END - 3600,
            twap_end=END,
            sources=SOURCES,
            nonce_pairs=nonce_pairs(99, signer_ids),
        )
        fields.update(overrides)
        return fields


class TestOracleSetId(AttestationFixture):
    def test_deterministic_and_order_independent(self):
        shuffled = dict(reversed(list(self.tier_pubkeys.items())))
        self.assertEqual(
            tier_oracle_set_id(shuffled), tier_oracle_set_id(self.tier_pubkeys)
        )
        self.assertEqual(len(tier_oracle_set_id(self.tier_pubkeys)), 32)

    def test_exact_preimage_is_pinned(self):
        # The construction other implementations must reproduce
        # byte for byte (spec section 5.1).
        preimage = b"SATD-ORACLE-SET/v2\x00"
        for tier, threshold in (("normal", 5), ("stress", 6),
                                ("fallback", 4)):
            preimage += (
                tier.encode() + b"\x00" + bytes((threshold, 7))
                + self.tier_pubkeys[tier]
            )
        self.assertEqual(
            tier_oracle_set_id(self.tier_pubkeys),
            hashlib.sha256(preimage).digest(),
        )

    def test_swapping_tier_keys_changes_id(self):
        swapped = dict(self.tier_pubkeys)
        swapped["normal"], swapped["stress"] = (
            swapped["stress"], swapped["normal"]
        )
        self.assertNotEqual(
            tier_oracle_set_id(swapped), tier_oracle_set_id(self.tier_pubkeys)
        )

    def test_duplicate_missing_extra_and_malformed_refused(self):
        duplicate = dict(self.tier_pubkeys)
        duplicate["stress"] = duplicate["normal"]
        missing = {k: v for k, v in self.tier_pubkeys.items()
                   if k != "fallback"}
        extra = {**self.tier_pubkeys, "emergency": self.tier_pubkeys["normal"]}
        bad_keys = [
            self.tier_pubkeys["normal"][:31],          # wrong length
            bytearray(self.tier_pubkeys["normal"]),    # not bytes
            self.tier_pubkeys["normal"].hex(),         # hex, not bytes
            (5).to_bytes(32, "big"),                   # off-curve x
            b"\xff" * 32,                              # x >= field prime
            None,
        ]
        for bad in (duplicate, missing, extra):
            with self.assertRaises(AttestationV2Error):
                tier_oracle_set_id(bad)
        for bad_key in bad_keys:
            with self.subTest(bad_key=repr(bad_key)[:40]):
                with self.assertRaises(AttestationV2Error):
                    tier_oracle_set_id(
                        {**self.tier_pubkeys, "normal": bad_key}
                    )
        with self.assertRaises(AttestationV2Error):
            tier_oracle_set_id([self.tier_pubkeys["normal"]] * 3)


class TestCanonicalMessage(AttestationFixture):
    def test_exact_canonical_bytes_and_hash(self):
        attestation = {
            "version": 2,
            "threshold_tier": "normal",
            "sources": ["binance", "coinbase", "kraken"],
            "signature": "ef" * 64,
        }
        expected = (
            b'{"sources":["binance","coinbase","kraken"],'
            b'"threshold_tier":"normal","version":2}'
        )
        self.assertEqual(canonical_message_v2(attestation), expected)
        self.assertEqual(
            attestation_message_hash_v2(attestation),
            hashlib.sha256(expected).digest(),
        )
        # The signature field never enters its own message.
        unsigned = {k: v for k, v in attestation.items() if k != "signature"}
        self.assertEqual(
            canonical_message_v2(unsigned), canonical_message_v2(attestation)
        )

    def test_malformed_canonical_input_refused(self):
        for bad in (None, [], "attestation", {1: "x"}, {"a": object()}):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(AttestationV2Error):
                    canonical_message_v2(bad)


class TestEndToEnd(AttestationFixture):
    def test_fixture_mixes_dealer_and_dkg_setups(self):
        self.assertIsInstance(self.setups["normal"], frost.DealerSetup)
        self.assertIsInstance(self.setups["stress"], frost.DealerSetup)
        self.assertIsInstance(self.setups["fallback"], dkg.DkgResult)

    def test_signed_shape(self):
        for attestation, tier in ((self.normal, "normal"),
                                  (self.stress, "stress"),
                                  (self.fallback, "fallback")):
            with self.subTest(tier=tier):
                self.assertEqual(
                    set(attestation),
                    {"version", "oracle_set_id", "vault_id",
                     "attestation_type", "threshold_tier",
                     "price_usd_cents", "twap_window_seconds",
                     "twap_start", "twap_end", "sources", "signature"},
                )
                self.assertNotIn("signer_count", attestation)
                self.assertNotIn("fallback", attestation)
                self.assertEqual(attestation["version"], 2)
                self.assertEqual(attestation["threshold_tier"], tier)
                self.assertEqual(
                    attestation["oracle_set_id"], self.oracle_set_id
                )
                self.assertEqual(attestation["sources"], sorted(SOURCES))
                self.assertEqual(len(attestation["signature"]), 128)

    def test_each_tier_signs_and_verifies(self):
        verdict = self.verify(self.normal, expected_vault_id=VAULT_ID)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_normal")
        self.assertEqual(verdict.tier, "normal")
        self.assertEqual(verdict.required_threshold, 5)
        self.assertEqual(verdict.cet_grid_tier, "normal")

        verdict = self.verify(self.stress, breaker_active=True)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_stress")
        self.assertEqual(verdict.required_threshold, 6)
        self.assertEqual(verdict.cet_grid_tier, "stress")
        # Stronger than required without a breaker: never stranded.
        self.assertTrue(self.verify(self.stress).accepted)

        verdict = self.verify(self.fallback, now=FALLBACK_NOW)
        self.assertTrue(verdict.accepted, verdict)
        self.assertEqual(verdict.reason, "accepted_fallback")
        self.assertEqual(verdict.required_threshold, 4)
        self.assertEqual(verdict.cet_grid_tier, "fallback")

    def test_900_second_roll_check_verifies(self):
        self.assertEqual(self.stress_window["twap_window_seconds"], 900)
        verdict = self.verify(self.stress_window)
        self.assertTrue(verdict.accepted, verdict)

    def test_default_verifies_and_unlocks_no_cet_grid(self):
        verdict = self.verify(self.default)
        self.assertTrue(verdict.accepted, verdict)
        self.assertIsNone(verdict.cet_grid_tier)


class TestTamperAndTierProof(AttestationFixture):
    def test_tampered_price_rejects(self):
        tampered = {**self.normal, "price_usd_cents": PRICE + 1}
        verdict = self.verify(tampered)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "signature_does_not_verify_under_tier_key"
        )

    def test_tampered_vault_rejects(self):
        tampered = {**self.normal, "vault_id": "ab" * 32}
        verdict = self.verify(tampered, expected_vault_id=VAULT_ID)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "vault_id_mismatch")
        # Without an expected vault the signature itself refuses it.
        verdict = self.verify(tampered)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "signature_does_not_verify_under_tier_key"
        )

    def test_tampered_oracle_set_id_rejects(self):
        claimed = self.normal["oracle_set_id"]
        flipped = ("0" if claimed[0] != "0" else "1") + claimed[1:]
        verdict = self.verify({**self.normal, "oracle_set_id": flipped})
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "oracle_set_id_mismatch")

    def test_wrong_pinned_key_set_rejects(self):
        # Same keys, stress/fallback pins swapped: the commitment no
        # longer matches, before any signature check.
        swapped = dict(self.tier_pubkeys)
        swapped["stress"], swapped["fallback"] = (
            swapped["fallback"], swapped["stress"]
        )
        verdict = verify_attestation_v2(
            self.normal, swapped,
            breaker_active=False, maturity_at=MATURITY,
            quorum_reached_within_24h=False, now=NOW,
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "oracle_set_id_mismatch")

    def test_normal_signature_relabelled_stress_rejects(self):
        # The signature is genuinely valid under the normal key for
        # the original message; relabelling the tier does not make
        # it a stress attestation.
        self.assertTrue(
            bip340.schnorr_verify(
                self.tier_pubkeys["normal"],
                attestation_message_hash_v2(self.normal),
                bytes.fromhex(self.normal["signature"]),
            )
        )
        relabelled = {**self.normal, "threshold_tier": "stress"}
        verdict = self.verify(relabelled)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "signature_does_not_verify_under_tier_key"
        )

    def test_stress_label_signed_by_normal_key_rejects(self):
        # Stronger: here the signed message itself claims stress and
        # the signature verifies under the normal key over exactly
        # that message. Only the stress key may prove stress.
        attestation = self.stress_labelled_normal_signed
        message_hash = attestation_message_hash_v2(attestation)
        signature = bytes.fromhex(attestation["signature"])
        self.assertTrue(
            bip340.schnorr_verify(
                self.tier_pubkeys["normal"], message_hash, signature
            )
        )
        self.assertFalse(
            bip340.schnorr_verify(
                self.tier_pubkeys["stress"], message_hash, signature
            )
        )
        verdict = self.verify(attestation, breaker_active=True)
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "signature_does_not_verify_under_tier_key"
        )

    def test_breaker_rejects_normal_tier(self):
        verdict = self.verify(self.normal, breaker_active=True)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "normal_tier_rejected_under_breaker")
        self.assertEqual(verdict.required_threshold, 6)

    def test_fallback_early_and_after_quorum_reject(self):
        verdict = self.verify(self.fallback_early, now=EARLY_NOW)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "fallback_not_yet_open")

        verdict = self.verify(
            self.fallback, now=FALLBACK_NOW, quorum_reached_within_24h=True
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "fallback_never_opens_quorum_reached"
        )

    def test_fallback_wrong_type_rejects_at_verify(self):
        for attestation_type, reason in (
            ("roll_check", "fallback_settlement_only"),
            ("maturity", "fallback_settlement_only"),
            ("default", "default_never_fallback_tier"),
        ):
            with self.subTest(attestation_type=attestation_type):
                verdict = self.verify(
                    {**self.fallback, "attestation_type": attestation_type},
                    now=FALLBACK_NOW,
                )
                self.assertFalse(verdict.accepted)
                self.assertEqual(verdict.reason, reason)

    def test_900_window_wrong_type_rejects_at_verify(self):
        verdict = self.verify(
            {**self.stress_window, "attestation_type": "default"}  # maturity is allowed since AUD-08
        )
        self.assertFalse(verdict.accepted)
        self.assertEqual(
            verdict.reason, "stress_window_not_allowed_for_type"
        )


class TestSignRefusals(AttestationFixture):
    """Every refusal happens before signing; none of these sign."""

    def assert_refused(self, **overrides):
        tier = overrides.pop("tier", "normal")
        with self.assertRaises(AttestationV2Error):
            sign_attestation_v2(**self.sign_kwargs(tier, **overrides))

    def test_unknown_tier_and_type(self):
        self.assert_refused(tier="emergency", setup=self.setups["normal"])
        self.assert_refused(attestation_type="mint")

    def test_setup_threshold_mismatch(self):
        # Stress setup (6-of-7) cannot sign a normal-tier label.
        self.assert_refused(setup=self.setups["stress"])
        # Normal setup cannot sign a stress-tier label either.
        self.assert_refused(
            tier="stress", setup=self.setups["normal"],
            signer_ids=TIER_SIGNERS["stress"],
            nonce_pairs=nonce_pairs(98, TIER_SIGNERS["stress"]),
        )

    def test_setup_pubkey_mismatch(self):
        swapped = dict(self.tier_pubkeys)
        swapped["normal"], swapped["stress"] = (
            swapped["stress"], swapped["normal"]
        )
        self.assert_refused(tier_pubkeys=swapped)

    def test_below_threshold_and_bad_signer_sets(self):
        self.assert_refused(signer_ids=(1, 2, 3, 4))       # 4 < 5
        self.assert_refused(
            tier="stress", signer_ids=(1, 2, 3, 4, 5),    # 5 < 6
            nonce_pairs=nonce_pairs(97, (1, 2, 3, 4, 5)),
        )
        self.assert_refused(
            tier="fallback", signer_ids=(1, 2, 3),        # 3 < 4
            nonce_pairs=nonce_pairs(96, (1, 2, 3)),
        )
        self.assert_refused(signer_ids=(1, 2, 3, 4, 4))    # duplicate
        self.assert_refused(signer_ids=(1, 2, 3, 4, 8))    # unknown id
        self.assert_refused(signer_ids=(1, 2, 3, 4, True))  # bool id
        self.assert_refused(signer_ids="12345")

    def test_bad_fields(self):
        self.assert_refused(vault_id="xyz")
        self.assert_refused(vault_id="cd" * 31)
        self.assert_refused(price_usd_cents=0)
        self.assert_refused(price_usd_cents=-1)
        self.assert_refused(price_usd_cents=True)
        self.assert_refused(twap_window_seconds=1800,
                            twap_start=END - 1800)
        self.assert_refused(twap_window_seconds=True)
        self.assert_refused(twap_start=END - 3599)         # span mismatch
        self.assert_refused(twap_start=-3600, twap_end=0)

    def test_window_and_fallback_type_rules(self):
        # maturity + 900s is accepted since the AUD-08 remediation
        # (keeper policy tests); only default stays at 3600.
        self.assert_refused(attestation_type="default",
                            twap_window_seconds=900, twap_start=END - 900)
        self.assert_refused(tier="fallback",
                            attestation_type="roll_check")
        self.assert_refused(tier="fallback", attestation_type="default")
        self.assert_refused(tier="fallback", attestation_type="maturity")
        self.assert_refused(tier="fallback", twap_window_seconds=900,
                            twap_start=END - 900)

    def test_sources_rules(self):
        self.assert_refused(sources=["binance", "coinbase"])
        self.assert_refused(
            sources=["binance", "binance", "coinbase", "kraken"]
        )
        self.assert_refused(
            sources=["binance", "coinbase", "kraken", "example"]
        )
        self.assert_refused(sources="binance")

    def test_state_policy_refusals_when_state_supplied(self):
        state = dict(maturity_at=MATURITY, quorum_reached_within_24h=False,
                     now=NOW)
        # Normal tier under the breaker.
        self.assert_refused(breaker_active=True, **state)
        # Fallback before it opens, and after a quorum signed.
        self.assert_refused(
            tier="fallback", breaker_active=False,
            twap_start=EARLY_END - 3600, twap_end=EARLY_END,
            maturity_at=MATURITY, quorum_reached_within_24h=False,
            now=EARLY_NOW,
        )
        self.assert_refused(
            tier="fallback", breaker_active=False,
            twap_start=FALLBACK_END - 3600, twap_end=FALLBACK_END,
            maturity_at=MATURITY, quorum_reached_within_24h=True,
            now=FALLBACK_NOW,
        )
        # Stale window.
        self.assert_refused(breaker_active=False, maturity_at=MATURITY,
                            quorum_reached_within_24h=False,
                            now=END + 601)
        # Partial state is a caller bug, not a skipped check.
        self.assert_refused(breaker_active=True)

    def test_price_domain_refusals_when_p0_supplied(self):
        # Odd-cent P0: floor is 4,500,001, so 4,500,000 has no CET.
        self.assert_refused(price_usd_cents=4_500_000, p0_cents=9_000_001)
        self.assert_refused(attestation_type="default",
                            price_usd_cents=4_500_001, p0_cents=9_000_001)
        self.assert_refused(price_usd_cents=PRICE + 2, p0_cents=4_500_000)
        self.assert_refused(p0_cents=0)
        self.assert_refused(p0_cents=True)

    def test_injected_nonce_reuse_refused(self):
        pairs = nonce_pairs(95, TIER_SIGNERS["normal"])
        pairs[2] = pairs[1]  # same pair, two signers
        self.assert_refused(nonce_pairs=pairs)
        pairs = nonce_pairs(95, TIER_SIGNERS["normal"])
        pairs[1] = (pairs[1][0], pairs[1][0])  # hiding == binding
        self.assert_refused(nonce_pairs=pairs)
        self.assert_refused(nonce_pairs={8: (11, 13)})


class TestVerifyMalformed(AttestationFixture):
    """Malformed attestations fail closed; they never raise."""

    def test_non_dict_and_mixed_keys(self):
        for bad in (None, [], "attestation", 42, {1: "x", "y": "z"}):
            with self.subTest(bad=repr(bad)[:30]):
                verdict = self.verify(bad)
                self.assertFalse(verdict.accepted)
                self.assertEqual(verdict.reason, "malformed_attestation")

    def test_untrusted_and_removed_fields(self):
        verdict = self.verify({**self.normal, "signer_count": 5})
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "signer_count_not_trusted")

        verdict = self.verify({**self.normal, "fallback": False})
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "fallback_field_removed_in_v2")

        verdict = self.verify({**self.normal, "comment": "hi"})
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "unknown_field")

    def test_bad_hex_missing_and_unhashable(self):
        cases = [
            ({**self.normal, "signature": "zz" * 64},
             "malformed_signature"),
            ({**self.normal, "signature": "ef" * 32},
             "malformed_signature"),
            ({**self.normal, "oracle_set_id": "ab"},
             "malformed_oracle_set_id"),
            ({**self.normal, "sources": [["binance"], "coinbase",
                                         "kraken"]},
             "malformed_sources"),
            ({**self.normal, "price_usd_cents": True}, "malformed_price"),
            ({k: v for k, v in self.normal.items() if k != "sources"},
             "missing_field"),
            ({**self.normal, "version": 1}, "unsupported_version"),
        ]
        for attestation, reason in cases:
            with self.subTest(reason=reason):
                verdict = self.verify(attestation)
                self.assertFalse(verdict.accepted)
                self.assertEqual(verdict.reason, reason)

    def test_malformed_caller_inputs_raise(self):
        # Pinned keys / expected vault / P0 come from the vault
        # terms, not the attestation: caller bugs raise loudly
        # instead of rejecting every attestation in silence.
        with self.assertRaises(AttestationV2Error):
            verify_attestation_v2(
                self.normal, {"normal": self.tier_pubkeys["normal"]},
                breaker_active=False, maturity_at=MATURITY,
                quorum_reached_within_24h=False, now=NOW,
            )
        with self.assertRaises(AttestationV2Error):
            self.verify(self.normal, expected_vault_id="xyz")
        with self.assertRaises(AttestationV2Error):
            self.verify(self.normal, p0_cents=-1)

    def test_input_dict_is_not_mutated(self):
        attestation = copy.deepcopy(self.normal)
        snapshot = copy.deepcopy(attestation)
        self.verify(attestation)
        self.assertEqual(attestation, snapshot)


class TestPriceDomain(AttestationFixture):
    def test_odd_p0_floor_cent(self):
        self.assertEqual(vault_floor_cents(9_000_001), 4_500_001)
        self.assertEqual(vault_floor_cents(9_000_000), 4_500_000)
        # Default at 4,500,000 is strictly below the odd-P0 floor.
        verdict = self.verify(self.default, p0_cents=9_000_001)
        self.assertTrue(verdict.accepted, verdict)
        # At P0 one cent lower the same price is the floor itself,
        # which belongs to settlement, never to default.
        verdict = self.verify(self.default, p0_cents=8_999_999)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "default_price_not_below_floor")

    def test_settlement_floor_and_cap_boundaries(self):
        # Normal attestation price 9,000,000 is exactly the floor
        # of the odd P0 17,999,999: accepted, a CET settles there.
        verdict = self.verify(self.normal, p0_cents=17_999_999)
        self.assertTrue(verdict.accepted, verdict)
        # One cent more of P0 and the same price is below the floor.
        verdict = self.verify(self.normal, p0_cents=18_000_001)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "price_below_vault_floor")
        # Exactly the 2*P0 cap is inside the domain; above is not.
        verdict = self.verify(self.normal, p0_cents=4_500_000)
        self.assertTrue(verdict.accepted, verdict)
        verdict = self.verify(self.normal, p0_cents=4_499_999)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.reason, "price_above_vault_cap")


if __name__ == "__main__":
    unittest.main()

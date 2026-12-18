"""Negated nonce reuse: reuse checks must key on x, not the point.

Regression suite for the hidden flaw named in the 2026-12-18 fifth
parallel round: the frost v2 nonce-reuse check compared whole encoded
points, so a negated nonce point (same x, flipped parity -- the same
nonce scalar with a known sign) passed it.  Known-relation nonce reuse
across sessions is exactly the material share-leak equations are built
from, so every reuse check in the frost/oracle nonce area now keys on
the x-coordinate (public points) or on the canonical scalar
``min(k, n - k)`` (secret values, whose points share that x).

Independent oracle: this file carries its own secp256k1 arithmetic
(field, curve, generator, double-and-add, compressed encoding) and
derives ``k*G`` and ``(n - k)*G`` itself.  No frost/bip340 helper is
trusted to say what a negation is; the production commitment for ``k``
must first match the oracle byte for byte, and only then is the
oracle's negated encoding fed to the gates.

Adversarial shape, per gate where it applies: negated across steps,
negated across signers, negated inside one hiding/binding pair, exact
duplicate (still refused), same x with the other y (that IS the
negation -- a compressed point has exactly two y values per x, proved
by the oracle), and malformed encodings (bad prefix, x >= p, off-curve
x, wrong length) refused as malformed, never crashing the x key.
Deterministic coefficients/nonces are test material only; nothing is
signed under a reused nonce here, every bad case must refuse first.
"""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import attestation_v2  # noqa: E402
import frost  # noqa: E402
import outcome_v2  # noqa: E402
import threshold_policy  # noqa: E402
from outcome_v2 import OutcomeV2Error  # noqa: E402

# --- Independent secp256k1 oracle (SEC 2 parameters, own code) ---

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] ** 2 * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def _mul(k, point=G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _encode(point):
    return bytes([0x02 | (point[1] & 1)]) + point[0].to_bytes(32, "big")


def oracle_point(k):
    return _encode(_mul(k % N))


def oracle_negated(k):
    """(n - k)*G, derived by the oracle, not by flipping a prefix."""
    return _encode(_mul((N - k) % N))


SIGNERS = (1, 2, 3, 4, 5)
STEPS = (100, 101)
VAULT_ID = "cd" * 32
P0 = 9_000_000


def pairs():
    return {
        step: {
            signer: (
                500_000 + step * 10_007 + signer * 101,
                900_000 + step * 20_011 + signer * 103,
            )
            for signer in SIGNERS
        }
        for step in STEPS
    }


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setups = {
            "normal": frost.dealer_setup(
                5, coefficients=[101, 103, 107, 109, 113]),
            "stress": frost.dealer_setup(
                6, coefficients=[124, 211, 223, 227, 229, 233]),
            "fallback": frost.dealer_setup(
                4, coefficients=[201, 211, 223, 227]),
        }
        cls.tier_pubkeys = {
            tier: setup.group_pubkey for tier, setup in cls.setups.items()
        }

    def commitments(self):
        source = pairs()
        return {
            step: {
                signer: outcome_v2.outcome_nonce_commitment(
                    signer, source[step][signer])
                for signer in SIGNERS
            }
            for step in STEPS
        }

    def build(self, commitments):
        return outcome_v2.build_outcome_announcement(
            tier="normal", public=self.setups["normal"].public,
            signer_ids=SIGNERS, tier_pubkeys=self.tier_pubkeys,
            vault_id=VAULT_ID, p0_cents=P0,
            commitments_by_step=commitments)

    def replace(self, commitments, step, signer, *, hiding=None,
                binding=None):
        old = commitments[step][signer]
        commitments[step][signer] = frost.NonceCommitment(
            signer_id=signer,
            hiding=old.hiding if hiding is None else hiding,
            binding=old.binding if binding is None else binding)
        return commitments


class TestOracle(Fixture):
    def test_negation_is_same_x_other_y_and_production_matches(self):
        k = pairs()[100][1][0]
        produced = outcome_v2.outcome_nonce_commitment(
            1, pairs()[100][1]).hiding
        self.assertEqual(produced, oracle_point(k))
        negated = oracle_negated(k)
        self.assertNotEqual(negated, produced)
        self.assertEqual(negated[1:], produced[1:])  # same x
        self.assertEqual({negated[0], produced[0]}, {0x02, 0x03})
        # The two y values for this x are exactly y and p - y: "same x,
        # different y" and "negated point" are the same attack, and no
        # third encoding of the x exists to slip past an x key.
        point, other = _mul(k), _mul(N - k)
        self.assertEqual(other, (point[0], P - point[1]))
        self.assertNotEqual(point[1], 0)


class TestBuildGate(Fixture):
    def test_honest_announcement_still_builds(self):
        announcement = self.build(self.commitments())
        self.assertEqual(
            tuple(e.cet_step for e in announcement.steps), STEPS)

    def test_negated_across_steps_refused(self):
        commitments = self.commitments()
        self.replace(commitments, 101, 1,
                     hiding=oracle_negated(pairs()[100][1][0]))
        with self.assertRaisesRegex(OutcomeV2Error, "x-coordinate"):
            self.build(commitments)

    def test_negated_across_signers_refused(self):
        commitments = self.commitments()
        self.replace(commitments, 100, 2,
                     binding=oracle_negated(pairs()[100][1][0]))
        with self.assertRaisesRegex(OutcomeV2Error, "x-coordinate"):
            self.build(commitments)

    def test_negated_inside_one_pair_refused(self):
        commitments = self.commitments()
        self.replace(commitments, 100, 3,
                     binding=oracle_negated(pairs()[100][3][0]))
        with self.assertRaisesRegex(OutcomeV2Error, "x-coordinate"):
            self.build(commitments)

    def test_exact_duplicate_still_refused(self):
        commitments = self.commitments()
        self.replace(commitments, 101, 1,
                     hiding=commitments[100][1].hiding)
        with self.assertRaises(OutcomeV2Error):
            self.build(commitments)

    def test_malformed_encodings_refused_not_crashed(self):
        good = self.commitments()[100][1].hiding
        off_curve_x = next(
            x for x in range(1, 1000)
            if pow((pow(x, 3, P) + 7) % P, (P - 1) // 2, P) == P - 1)
        bad_encodings = (
            b"\x04" + good[1:],                       # uncompressed tag
            b"\x00" + good[1:],                       # infinity tag
            b"\x02" + P.to_bytes(32, "big"),          # x >= p
            b"\x02" + off_curve_x.to_bytes(32, "big"),
            good[1:],                                 # 32 bytes, x-only
            good + b"\x00",                           # 34 bytes
            b"\x03" + (2**256 - 1).to_bytes(32, "big"),
        )
        for bad in bad_encodings:
            with self.subTest(bad=bad.hex()):
                commitments = self.commitments()
                self.replace(commitments, 101, 1, hiding=bad)
                with self.assertRaises(OutcomeV2Error):
                    self.build(commitments)


class TestDictGate(Fixture):
    def record(self):
        return self.build(self.commitments()).to_dict()

    def test_negated_point_in_dict_refused(self):
        record = self.record()
        record["steps"][1]["nonce_commitments"][0]["hiding"] = (
            oracle_negated(pairs()[100][1][0]).hex())
        with self.assertRaisesRegex(OutcomeV2Error, "x-coordinate"):
            outcome_v2.outcome_announcement_from_dict(record)

    def test_negated_uppercase_hex_refused(self):
        # Hex case must not become a second identity for one x.
        record = self.record()
        record["steps"][1]["nonce_commitments"][0]["hiding"] = (
            oracle_negated(pairs()[100][1][0]).hex().upper())
        with self.assertRaises(OutcomeV2Error):
            outcome_v2.outcome_announcement_from_dict(record)

    def test_honest_dict_round_trips(self):
        record = self.record()
        parsed = outcome_v2.outcome_announcement_from_dict(
            copy.deepcopy(record))
        self.assertEqual(parsed.to_dict(), record)


class TestScalarGates(Fixture):
    def test_negated_scalar_inside_pair_refused(self):
        k = pairs()[100][1][0]
        with self.assertRaises(OutcomeV2Error):
            outcome_v2.outcome_nonce_commitment(1, (k, N - k))
        with self.assertRaises(OutcomeV2Error):
            outcome_v2.outcome_nonce_commitment(1, (k, k))

    def test_negated_scalar_across_steps_refused_at_creation(self):
        source = pairs()
        source[101][1] = (N - source[100][1][0], source[101][1][1])
        with self.assertRaises(OutcomeV2Error):
            outcome_v2.create_outcome_announcement(
                tier="normal", setup=self.setups["normal"],
                signer_ids=SIGNERS, tier_pubkeys=self.tier_pubkeys,
                vault_id=VAULT_ID, p0_cents=P0, steps=list(STEPS),
                nonce_pairs_by_step=source)

    def test_attestation_injected_negated_nonce_refused(self):
        def sign(nonce_pairs):
            return attestation_v2.sign_attestation_v2(
                tier="normal", setup=self.setups["normal"],
                signer_ids=SIGNERS, tier_pubkeys=self.tier_pubkeys,
                vault_id=VAULT_ID, attestation_type="settlement",
                price_usd_cents=P0, twap_window_seconds=3600,
                twap_start=1_795_996_340, twap_end=1_795_999_940,
                sources=sorted(threshold_policy.KNOWN_SOURCES), nonce_pairs=nonce_pairs)

        base = {s: (700_000 + s * 101, 800_000 + s * 103) for s in SIGNERS}
        across = dict(base)
        across[2] = (N - base[1][0], base[2][1])
        with self.assertRaisesRegex(
                    attestation_v2.AttestationV2Error, "nonce"):
            sign(across)
        inside = dict(base)
        inside[1] = (base[1][0], N - base[1][0])
        with self.assertRaisesRegex(
                    attestation_v2.AttestationV2Error, "nonce"):
            sign(inside)


if __name__ == "__main__":
    unittest.main()

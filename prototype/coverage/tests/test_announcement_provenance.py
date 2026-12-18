"""Announcement provenance tests (item 2, the pin guard_crypto required).

Oracle discipline: the re-derived point is graded by real ``frost``
signing sessions -- a different code path (``_session_context``,
partials, aggregation, BIP-340 check inside ``aggregate``) -- whose
scalar must land exactly on the derived point, and by a guard
adaptor signature adapted with that scalar.  The fixture group is
trusted-dealer, labelled; no distributed DKG is claimed anywhere.

The whole honest gate (12,663 derivations, minutes in stdlib
Python) is ``measure_announcement_provenance.py`` beside the module,
run and reported like ``measure_guard_crypto.py``; here every
refusal runs on the whole real announcement set, because the gate
orders cheap refusals before derivation -- which is itself part of
what is being proved.  The one derivation-stage refusal (off-curve
commitment) sits in the first canonical entry.
"""
import sys, unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _announcement_fixture as fx  # noqa: E402
from _announcement_fixture import (  # noqa: E402
    ANNOUNCEMENTS, COMMITMENTS, DEADLINE, EARLIEST, H, N, NOW, PINS,
    SET_ID, VAULT, ap, bip340, cc, ec, frost, replaced, sign)

import guard_crypto as gc  # noqa: E402
import party_signatures  # noqa: E402

A, B = cc.signer_subsets()[0], cc.signer_subsets()[-1]
NON_DESIGNATED = (2, 4, 5, 6, 7)


def compressed(point):
    return (b"\x02" if point[1] % 2 == 0 else b"\x03") \
        + point[0].to_bytes(32, "big")


def derive(subset, index):
    return ap.derive_adaptor_point(
        fx.NORMAL.public, vault_id=VAULT, set_id=SET_ID, subset=subset,
        outcome=cc.outcomes()[index], pairs_by_operator=fx.pairs_for(
            subset, index))


class FixtureAndShape(unittest.TestCase):
    def test_counts_are_the_committed_set(self):
        self.assertEqual(len(cc.expected_entries()), 12_663)
        for op in cc.OPERATORS:
            self.assertEqual(len(ap.canonical_entries_for(op)), 9_045)
            self.assertEqual(len(COMMITMENTS[op]), 9_045)
        self.assertEqual(sum(len(c) for c in COMMITMENTS.values()), 63_315)

    def test_batch_points_are_plain_scalar_multiplication(self):
        for subset, index, op in ((A, 0, 1), (A, 602, 5), (B, 151, 7)):
            pair = fx.pairs_for(subset, index)[op]
            hiding, binding = fx.NONCE_SCALARS[(subset, index, op)]
            self.assertEqual(pair.hiding,
                             compressed(ec._jac_mul(hiding, bip340._G)))
            self.assertEqual(pair.binding,
                             compressed(ec._jac_mul(binding, bip340._G)))

    def test_statement_binds_every_field(self):
        base = dict(vault_id=VAULT, set_id=SET_ID, epoch=3, p0_cents=fx.P0,
                    operator_id=1, announced_at=NOW, pair_count=9_045,
                    digest=H("digest"))
        seen = {ap.announcement_statement(**base)}
        for field, value in (("vault_id", H("other")), ("set_id", H("s")),
                             ("epoch", 4), ("p0_cents", fx.P0 + 1),
                             ("operator_id", 2), ("announced_at", NOW + 1),
                             ("pair_count", 9_044), ("digest", H("d2"))):
            changed = ap.announcement_statement(**{**base, field: value})
            self.assertNotIn(changed, seen, field)
            seen.add(changed)

    def test_producer_refuses_to_sign_a_partial_list(self):
        with self.assertRaises(ap.AnnouncementProvenanceError):
            sign(1, commitments=COMMITMENTS[1][:-1])


class FrostOracle(unittest.TestCase):
    """Real FROST sessions land exactly on the re-derived points."""

    def session(self, subset, index):
        outcome = cc.outcomes()[index]
        message = cc.outcome_message_v3(vault_id=VAULT, set_id=SET_ID,
                                        subset=subset, outcome=outcome)
        signature = frost.threshold_sign(
            fx.NORMAL, subset, message,
            nonce_pairs={op: fx.NONCE_SCALARS[(subset, index, op)]
                         for op in subset})
        return message, signature

    def test_scalar_lands_on_derived_point(self):
        for subset, index in ((A, 0), (A, 151), (B, 602),
                              (NON_DESIGNATED, 151),
                              (NON_DESIGNATED, 602)):
            nonce_x, point = derive(subset, index)
            message, signature = self.session(subset, index)
            self.assertEqual(signature[:32], nonce_x, (subset, index))
            scalar = int.from_bytes(signature[32:], "big")
            self.assertEqual(compressed(ec._jac_mul(scalar, bip340._G)),
                             point, (subset, index))
            self.assertTrue(bip340.schnorr_verify(
                fx.NORMAL.group_pubkey, message, signature))

    def test_another_subset_or_outcome_is_another_point(self):
        points = {derive(s, i)[1] for s, i in
                  ((A, 151), (B, 151), (NON_DESIGNATED, 151), (A, 152),
                   (A, 0), (A, 602))}
        self.assertEqual(len(points), 6)

    def test_guard_adaptor_adapts_with_the_frost_scalar(self):
        # Test-only musig2 solo adaptor signer (attacks/evidence
        # shape only; the equation itself is Rust-locked in
        # test_guard_crypto.py).  The point is the derived one and
        # the scalar is the real FROST aggregate's.
        _, point = derive(NON_DESIGNATED, 151)
        _, frost_sig = self.session(NON_DESIGNATED, 151)
        secret = fx.scalar("guard", 1)
        pub = ec._jac_mul(secret, bip340._G)
        d = secret if pub[1] % 2 == 0 else N - secret
        sighash = H("cet-sighash")
        k = fx.scalar("guard-nonce")
        nonce = ec._jac_mul(k, bip340._G)
        adapted = ec._jac_to_affine(ec._jac_add_affine(
            ec._jac_from_affine(nonce), gc._decode_compressed(point, "T")))
        if adapted[1] % 2:
            k = N - k
        e = int.from_bytes(bip340._tagged_hash(
            "BIP0340/challenge", adapted[0].to_bytes(32, "big")
            + pub[0].to_bytes(32, "big") + sighash), "big") % N
        signature = compressed(nonce) + ((k + e * d) % N).to_bytes(32, "big")
        xonly = pub[0].to_bytes(32, "big")
        self.assertTrue(gc.verify_guard_adaptor(xonly, signature, sighash,
                                                point))
        plain = gc.adapt_guard_signature(signature, frost_sig[32:])
        self.assertTrue(party_signatures.verify_plain_signature(
            xonly, sighash, plain))
        # The neighbouring outcome's scalar completes nothing here.
        _, other = self.session(NON_DESIGNATED, 152)
        with self.assertRaises(party_signatures.PartySignatureError):
            party_signatures.verify_plain_signature(
                xonly, sighash, gc.adapt_guard_signature(signature,
                                                         other[32:]))


class GateRefusals(unittest.TestCase):
    def refuse(self, announcements=ANNOUNCEMENTS, pins=PINS, now=NOW,
               needle=None):
        with self.assertRaises(ap.AnnouncementProvenanceError) as caught:
            ap.verify_announcements(announcements, pins, now=now)
        if needle:
            self.assertIn(needle, str(caught.exception))

    def test_substituted_commitment_breaks_the_signature(self):
        # A coordinator swaps in a commitment whose scalar it knows.
        pairs = list(COMMITMENTS[1])
        rogue = compressed(ec._jac_mul(fx.scalar("rogue"), bip340._G))
        pairs[100] = replace(pairs[100], hiding=rogue)
        self.refuse(replaced(1, replace(ANNOUNCEMENTS[0],
                                        commitments=tuple(pairs))),
                    needle="identity signature")

    def test_unpinned_and_wrong_operator_keys(self):
        self.refuse(replaced(1, sign(1, secret=H("attacker-identity"))),
                    needle="identity signature")
        self.refuse(replaced(1, sign(1, secret=fx.IDENTITY_SECRETS[2])),
                    needle="identity signature")
        rotated = dict(fx.IDENTITY)
        rotated[1] = bip340.pubkey_from_secret(H("rotated-identity"))
        self.refuse(pins=replace(PINS, identity_xonly=rotated),
                    needle="identity signature")

    def test_replay_across_vault_epoch_p0_and_set(self):
        self.refuse(pins=replace(PINS, vault_id=H("another-vault")),
                    needle="identity signature")
        self.refuse(pins=replace(PINS, epoch=fx.EPOCH + 1),
                    needle="identity signature")
        self.refuse(pins=replace(PINS, p0_cents=fx.P0 * 10),
                    needle="identity signature")
        foreign = dict(fx.TIER_KEYS)
        foreign["stress"] = bip340.pubkey_from_secret(H("foreign-stress"))
        self.refuse(pins=replace(PINS, tier_pubkeys=foreign),
                    needle="identity signature")

    def test_stress_or_fallback_key_announces_nothing(self):
        self.refuse(pins=replace(PINS, group_public=fx.STRESS.public),
                    needle="normal 5-of-7")
        with_fallback = {**fx.TIER_KEYS, "fallback": fx.TIER_KEYS["normal"]}
        self.refuse(pins=replace(PINS, tier_pubkeys=with_fallback))

    def test_missing_duplicate_partial_and_reordered(self):
        self.refuse(ANNOUNCEMENTS[:-1], needle="seven pinned")
        self.refuse(ANNOUNCEMENTS + ANNOUNCEMENTS[:1], needle="duplicates")
        self.refuse(replaced(1, replace(ANNOUNCEMENTS[0],
                                        commitments=COMMITMENTS[1][:-1])),
                    needle="exactly 9045")
        pairs = list(COMMITMENTS[1])
        pairs[0], pairs[1] = pairs[1], pairs[0]
        self.refuse(replaced(1, replace(ANNOUNCEMENTS[0],
                                        commitments=tuple(pairs))),
                    needle="canonical sequence")
        # One operator's whole list presented as another's.
        self.refuse(replaced(2, replace(ANNOUNCEMENTS[1],
                                        commitments=COMMITMENTS[1])))

    def test_window_late_backdated_future_stale(self):
        self.refuse(replaced(1, sign(1, at=DEADLINE + 1)), now=DEADLINE + 2,
                    needle="after the deadline")
        self.refuse(replaced(1, sign(1, at=EARLIEST - 1)),
                    needle="backdated")
        self.refuse(replaced(1, sign(1, at=NOW + 1)), needle="future")
        self.refuse(now=fx.announced_at(1) + PINS.max_age_seconds + 1,
                    needle="stale")
        # The claimed time is signed: editing it after the fact is a
        # signature failure, not a window judgement.
        self.refuse(replaced(1, replace(ANNOUNCEMENTS[0],
                                        announced_at=NOW)),
                    needle="identity signature")

    def test_nonce_reuse_exact_negated_and_self(self):
        # Signed by the operator itself, so only the reuse check sees it.
        first = COMMITMENTS[1][0]
        negated = bytes([5 - first.hiding[0]]) + first.hiding[1:]
        for label, mutate in (
                ("exact", lambda p: replace(p, hiding=first.hiding)),
                ("negated", lambda p: replace(p, hiding=negated)),
                ("self", lambda p: replace(p, binding=p.hiding))):
            pairs = list(COMMITMENTS[1])
            pairs[500] = mutate(pairs[500])
            self.refuse(replaced(1, sign(1, commitments=tuple(pairs))),
                        needle="x-coordinate reused")
        # Across operators too: operator 2 copies operator 1's point.
        pairs = list(COMMITMENTS[2])
        pairs[0] = replace(pairs[0], hiding=first.hiding)
        self.refuse(replaced(2, sign(2, commitments=tuple(pairs))),
                    needle="x-coordinate reused")

    def test_off_curve_commitment_refused_at_derivation(self):
        x = 1
        while bip340._lift_x(x) is not None:
            x += 1
        pairs = list(COMMITMENTS[1])
        pairs[0] = replace(pairs[0], hiding=b"\x02" + x.to_bytes(32, "big"))
        self.refuse(replaced(1, sign(1, commitments=tuple(pairs))))

    def test_malformed_signature_and_pins(self):
        self.refuse(replaced(1, replace(ANNOUNCEMENTS[0],
                                        signature=b"\x00" * 63)))
        self.refuse(pins=replace(PINS, max_age_seconds=0))
        self.refuse(pins=replace(PINS, announcement_deadline=EARLIEST - 1))
        self.refuse(pins=replace(PINS, identity_xonly={
            **fx.IDENTITY, 2: fx.IDENTITY[1]}), needle="distinct")

    def test_funding_hook_is_never_built_from_bad_announcements(self):
        pairs = list(COMMITMENTS[1])
        pairs[0] = replace(pairs[0], hiding=compressed(
            ec._jac_mul(fx.scalar("rogue"), bip340._G)))
        bad = replaced(1, replace(ANNOUNCEMENTS[0],
                                  commitments=tuple(pairs)))
        with self.assertRaises(ap.AnnouncementProvenanceError):
            ap.provenance_buffered_funding_verifier(
                bad, PINS, None, None, 1_000, H("funding").hex(), 0,
                now=NOW, guard_xonly=(), user_pubkey=b"", hp_pubkey=b"")


if __name__ == "__main__":
    unittest.main()

"""Party (U+HP) CET signature tests (gap items 2/4, party half).

Oracle discipline, as in ``test_guard_crypto.py``: the equation is
locked to bytes the Rust printed -- its sighashes and adapted plain
signatures over both CET forms, and Rust ``sign_plain`` user/HP
signatures over the same fixture -- and to the official BIP-340 test
vector 0.  The test-only signer below (locked once to the repo's
BIP-340 signer) builds the honest whole set and the attacks; a
Python signer grading a Python verifier would prove only shared
bugs, so it is never the evidence for the equation.

Scale, stated: the whole party set is 602 distinct transactions x 2
signatures and is verified whole here, no sampling.  The 12,663-entry
guard bundle is not re-verified honest in this file (that is
``measure_guard_crypto.py``, minutes on a shared CPU); the
composition is proved by refusing a party-less bundle before the
guard equations and by reaching -- and failing -- the real guard
gate with honest parties beside garbage guards.
"""
import sys, unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent))
import test_guard_crypto as tg
from test_guard_crypto import (ANNOUNCED, CETS, FEE, FUNDING, GUARD_KEYS,
                               H, HP, LEAF, PAIRS, SCRIPTS, SIGHASHES,
                               TERMS, USER, VAULT, V, hx)
import buffered_coverage as bc, combined_coverage as cc
import guard_crypto as gc, party_signatures as ps
import bip340, outcome_v2 as ec

N, P, G = bip340._N, bip340._P, bip340._G

# Rust sign_plain over the guard_crypto_vector fixture, printed
# 2026-12-18 from the Rust itself (same secrets, terms, outpoint and
# fee; user seed [41;32], HP seed [42;32]), with the distinct counts
# and shared outcomes enumerated over all 603 outcomes per form.
# The printer was a throwaway crate against satd-vault, not committed
# (this round owned prototype/coverage only); the recipe above is
# exact, and folding it into guard_crypto_vector.rs is the
# integrator's one-file follow-up.  Sighashes for 0/151/602 buffered
# and 151 unbuffered match that committed vector byte for byte.
RUST_PARTY = {
    ('unbuffered', 0): (
        '62b3a1849a2fc9ef30aac636cd76055895145e8e659fc6e1b2db1eb4e77e562f',
        '356490856fbc3d1ce10accfa7d7809da6f58d90e1a1fe02d1445ee1d9bdf3cb6',
        '01aaed16779abac03ebb986b81a4eb53a5c3ecc6ffefd32f78ec26ef8bf07d3eb0342bd230beec2130b071580c189b6d2314d60269c5cd8eebb122e0144302c8',
        'ce2efbfdf3211b8554e5eba88fb827898b4b8a470dabf3affcd0325d1c7cfa59623d5a7074084eba39d15124d578a5abbe3ae96d88352018d09fa0a257ab1490',
    ),
    ('unbuffered', 1): (
        '62b3a1849a2fc9ef30aac636cd76055895145e8e659fc6e1b2db1eb4e77e562f',
        '356490856fbc3d1ce10accfa7d7809da6f58d90e1a1fe02d1445ee1d9bdf3cb6',
        '01aaed16779abac03ebb986b81a4eb53a5c3ecc6ffefd32f78ec26ef8bf07d3eb0342bd230beec2130b071580c189b6d2314d60269c5cd8eebb122e0144302c8',
        'ce2efbfdf3211b8554e5eba88fb827898b4b8a470dabf3affcd0325d1c7cfa59623d5a7074084eba39d15124d578a5abbe3ae96d88352018d09fa0a257ab1490',
    ),
    ('unbuffered', 151): (
        'a61c7d7289ceb92024f410dfc0fde6b739db3568b956f18c6479e8ed3a007a26',
        '6a81ed9cec4fb05dddf577eafe5fafb0b660cffafe780bbe4d74afa2d24cf666',
        '710e0109dff41e0400da3050bd37a186a4719f19f7ef411fec44a561797f2774e01144f62572cd17360dcda410f2a5a9c7df69badc22ce82927b90c534a1b09d',
        'a0ea7b18a14064d6741db4f6248ffc90ff2ca5da8f74f2e0cee8c34864399e5688d7dd0ff4dda4d387b46c1f8711a96e26c59722a2bd4f6b7363871515fd2ca3',
    ),
    ('unbuffered', 601): (
        'fa466ff975692db39752b68465047d5d2a871c48912fe77fcb0e95f9d38ae164',
        'da2ff5e5541f8cb467b5fac9e5e7289368d160ccbeafc3dc401e37791d962f28',
        'd822a2fb1a51938d09efe4413df548acb30ce6081088e681cebfcfb9e1242d284a08a03cad6bd5ef0de498c0bb5d53ce128478a9f93617ca6333c68901d7f426',
        '67c35a3e7c58914d3ac2c3e7265915affa7d72d4d7eb3c1c2c32f641a4b372303537b821d05cbb7d880de43e5905218404645e30ed88f4ef733e0e63420a45cc',
    ),
    ('unbuffered', 602): (
        'fa466ff975692db39752b68465047d5d2a871c48912fe77fcb0e95f9d38ae164',
        'da2ff5e5541f8cb467b5fac9e5e7289368d160ccbeafc3dc401e37791d962f28',
        'd822a2fb1a51938d09efe4413df548acb30ce6081088e681cebfcfb9e1242d284a08a03cad6bd5ef0de498c0bb5d53ce128478a9f93617ca6333c68901d7f426',
        '67c35a3e7c58914d3ac2c3e7265915affa7d72d4d7eb3c1c2c32f641a4b372303537b821d05cbb7d880de43e5905218404645e30ed88f4ef733e0e63420a45cc',
    ),
    ('buffered', 0): (
        '88fe36eb86de1a35a0f9200f742447dd1c02dfafc031057b2077ac1c7014c10d',
        'eb28c26d896b0941163921378cdae37de6f8b19e842c0d625cf8cd17521ccb24',
        '101d0a3254bf72e081a189db514d3353c25d6e6b423fff386e104f83dff4cee8f624a929a47ca3f96f83abd8a2307f3dcfb51fdf6109106144ace1985f9e594d',
        '3c426b407843508d865008ccf30fc4d38466620f5f91665b0b1ad1af04a6e18ca117cdb55e70801eeded9e524341b634e411edebae60afbf27886afdb95b0a2c',
    ),
    ('buffered', 1): (
        'a6219b544eebb8d1c4c87a5a710fe27b2f96d683e48c107ff45558526b31b5f1',
        'bdad8f231bf4c98bb4a51d05ea2e84cc56afd61ac3377114150576ca8fc67cd3',
        'd89617d546d3eff77f1b69abd8e7a6aeafe8fd3d8b34a5e37ecc05a95020cadede60384d4b98a9f71f387792e31d1385953e9db8ebc8675dcf6cc5e917d517d1',
        '80903639fee486e8593a1ea04ad64ad2c882b58042aa3b8b8d3b8c8ce0b437b47d9d7eaa4114748b6aed509fd005ba64a78e191a4255eb6235b0d2844752feb8',
    ),
    ('buffered', 151): (
        'dd77fff484d20d26c22e1031f74d2c969793fa0f2ba058d75c3c86b0827b032a',
        'e0cc022286ed9b656f395b35d51d4479d4d72857d287b360a11261363c6b6204',
        '851fe968232b485c717c05550540acf914954b1d5756eddaa69d9662251d93cc21c0c3c815ddec78d3ecec3e4c4c28b2182de58b922e5054b7438950918a40ba',
        'd4b4fc38f4e5dac8a7406c42e4d93c79ca3abe1d0b1c1574076ab26f93857b3a4804b2d46d5d1d840658fb342b4e4eb77d144915887fe72586a7d4db4aa8eb71',
    ),
    ('buffered', 601): (
        'b20522d1d31da6995a1a72a99ebf25774484fcdd882ab6208b98b5f2966de216',
        '7d37d5d2d99ab4b5718962e998328ff34fed1702fc2ebb4ade5a0fee2e0b4060',
        '32c04bb02feb1afa903fd1d6523195e237110d3b9c5589d7e187b1e6a8e51c0bdde884c3ad279f271142933c512592ef565fc0e6bcda055c89463c65c8afe400',
        'c5578d5d7f42cca1315c41e66655c282fe4420a72797712b8cadf3527d6841d18ce71a654c852c368e93ebe4f2b55fadf53bb625a2d2edd32ad9fdeb7f529a88',
    ),
    ('buffered', 602): (
        'b20522d1d31da6995a1a72a99ebf25774484fcdd882ab6208b98b5f2966de216',
        '7d37d5d2d99ab4b5718962e998328ff34fed1702fc2ebb4ade5a0fee2e0b4060',
        '32c04bb02feb1afa903fd1d6523195e237110d3b9c5589d7e187b1e6a8e51c0bdde884c3ad279f271142933c512592ef565fc0e6bcda055c89463c65c8afe400',
        'c5578d5d7f42cca1315c41e66655c282fe4420a72797712b8cadf3527d6841d18ce71a654c852c368e93ebe4f2b55fadf53bb625a2d2edd32ad9fdeb7f529a88',
    ),
}
RUST_COUNTS = {"buffered": (602, ((601, 602),)),
               "unbuffered": (601, ((0, 1), (601, 602)))}


# --- test-only BIP-340 signer (Jacobian; locked to bip340.py below)
def signer(secret):
    d = int.from_bytes(secret, "big")
    point = ec._jac_mul(d, G)
    pub = point[0].to_bytes(32, "big")
    if point[1] % 2:
        d = N - d

    def sign(msg, nonce_k=None):
        if nonce_k is None:
            t = int.from_bytes(bip340._tagged_hash(
                "BIP0340/aux", bytes(32)), "big") ^ d
            nonce_k = int.from_bytes(bip340._tagged_hash(
                "BIP0340/nonce",
                t.to_bytes(32, "big") + pub + msg), "big") % N
        r_point = ec._jac_mul(nonce_k, G)
        k = nonce_k if r_point[1] % 2 == 0 else N - nonce_k
        r = r_point[0].to_bytes(32, "big")
        e = int.from_bytes(bip340._tagged_hash(
            "BIP0340/challenge", r + pub + msg), "big") % N
        return r + ((k + e * d) % N).to_bytes(32, "big")
    return sign

SIGN = {"user": signer(H("user-secret")), "hp": signer(H("hp-secret"))}
BY_TXID = {}
for cet in CETS:
    BY_TXID.setdefault(cet.txid_hex, []).append(cet.outcome_index)
CONTEXT = ps.party_context_digest("buffered", PAIRS, TERMS.total_sats,
                                  VAULT, LEAF)
HONEST = ps.PartySignatureBundle("buffered", CONTEXT, tuple(
    ps.PartyCetSignatures(txid, SIGN["user"](SIGHASHES[outcomes[0]]),
                          SIGN["hp"](SIGHASHES[outcomes[0]]))
    for txid, outcomes in BY_TXID.items()))
ENTRIES = {e.txid_hex: e for e in HONEST.signatures}
FIRST = sorted(ENTRIES)[0]        # verification order: attacks fail fast
OTHER = sorted(ENTRIES)[1]

def mutated(txid, **changes):
    return replace(HONEST, signatures=tuple(
        replace(e, **changes) if e.txid_hex == txid else e
        for e in HONEST.signatures))

def verify(bundle=HONEST, cet_txs=PAIRS, **kw):
    args = dict(prevout_sats=TERMS.total_sats, vault_script=VAULT,
                leaf=LEAF, user_pubkey=USER, hp_pubkey=HP)
    args.update(kw)
    return ps.verify_party_signatures(bundle, cet_txs, **args)

def verify_buffered(bundle=HONEST, cet_txs=PAIRS, funding=FUNDING, **kw):
    args = dict(guard_xonly=GUARD_KEYS, user_pubkey=USER, hp_pubkey=HP,
                vault_script=VAULT)
    args.update(kw)
    return ps.verify_buffered_party_signatures(
        bundle, TERMS, SCRIPTS, FEE, funding, 0, cet_txs, **args)


class IndependentOracle(unittest.TestCase):
    def test_bip340_official_vector_0(self):
        key = bytes.fromhex("f9308a019258c31049344f85f89d5229b531c8458"
                            "36f99b08601f113bce036f9")
        sig = bytes.fromhex("e907831f80848d1069a5371b402410364bdf1c5f8"
                            "307b0084c55f1ce2dca821525f66a4a85ea8b71e4"
                            "82a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")
        self.assertTrue(ps.verify_plain_signature(key, bytes(32), sig))
        with self.assertRaises(ps.PartySignatureError):
            ps.verify_plain_signature(key, bytes(32),
                                      sig[:63] + bytes([sig[63] ^ 1]))

    def test_test_signer_is_the_repo_bip340_signer(self):
        self.assertEqual(SIGN["user"](SIGHASHES[151]),
                         bip340.schnorr_sign(H("user-secret"),
                                             SIGHASHES[151], bytes(32)))

    def test_rust_plain_signatures_over_rust_sighashes_both_forms(self):
        # Adapted guard signatures the Rust printed: plain BIP-340
        # over the real tapscript sighash, the exact object a party
        # signature is, in both forms including both tails.
        for tag in ("unbuffered_151", "buffered_0", "buffered_151",
                    "buffered_602"):
            sighash = gc.tapscript_sighash(
                hx(f"{tag}_raw"),
                [(int(V[f"{tag}_prevout_sats"]), hx("vault_script"))],
                0, hx("leaf"))
            self.assertEqual(sighash, hx(f"{tag}_sighash"), tag)
            for i in (1, 5):
                self.assertTrue(ps.verify_plain_signature(
                    hx(f"guard_xonly_{i}"), sighash,
                    hx(f"{tag}_adapted_sig_{i}")), (tag, i))
        # Same outcome, other form: the sighash separates them.
        with self.assertRaises(ps.PartySignatureError):
            ps.verify_plain_signature(hx("guard_xonly_1"),
                                      hx("buffered_151_sighash"),
                                      hx("unbuffered_151_adapted_sig_1"))

    def test_rust_sign_plain_parties_and_counts(self):
        keys = {"user": hx("user_pubkey")[1:], "hp": hx("hp_pubkey")[1:]}
        for (form, index), (txid, sighash, user_sig, hp_sig) \
                in RUST_PARTY.items():
            for name, sig in (("user", user_sig), ("hp", hp_sig)):
                self.assertTrue(ps.verify_plain_signature(
                    keys[name], bytes.fromhex(sighash),
                    bytes.fromhex(sig)), (form, index, name))
            # The parties are not interchangeable.
            with self.assertRaises(ps.PartySignatureError):
                ps.verify_plain_signature(keys["user"],
                                          bytes.fromhex(sighash),
                                          bytes.fromhex(hp_sig))
        # Counts enumerated by the Rust over all 603 outcomes, and
        # the tails that are one transaction share txid and sighash.
        self.assertEqual(RUST_COUNTS,
                         {"buffered": (602, ((601, 602),)),
                          "unbuffered": (601, ((0, 1), (601, 602)))})
        self.assertEqual(ps.DISTINCT_CETS_BY_FORM,
                         {"buffered": 602, "unbuffered": 601})
        self.assertEqual(ps.SHARED_OUTCOMES_BY_FORM,
                         {"buffered": ((601, 602),),
                          "unbuffered": ((0, 1), (601, 602))})
        self.assertEqual(RUST_PARTY[("buffered", 601)][:2],
                         RUST_PARTY[("buffered", 602)][:2])
        self.assertNotEqual(RUST_PARTY[("buffered", 0)][0],
                            RUST_PARTY[("buffered", 1)][0])
        self.assertEqual(RUST_PARTY[("unbuffered", 0)][:2],
                         RUST_PARTY[("unbuffered", 1)][:2])
        for form, index in (("buffered", 0), ("buffered", 151),
                            ("buffered", 602), ("unbuffered", 151)):
            self.assertEqual(RUST_PARTY[(form, index)][1],
                             V[f"{form}_{index}_sighash"])
        # A Rust party signature from the other form does not cross.
        with self.assertRaises(ps.PartySignatureError):
            ps.verify_plain_signature(
                keys["user"],
                bytes.fromhex(RUST_PARTY[("buffered", 151)][1]),
                bytes.fromhex(RUST_PARTY[("unbuffered", 151)][2]))

    def test_plain_signature_refusals(self):
        key, sh = USER[1:], SIGHASHES[151]
        sig = SIGN["user"](sh)
        for bad in (b"", sig[:63], sig + b"\x01", sig + b"\x02",  # NONE
                    sig + b"\x03",                                  # SINGLE
                    P.to_bytes(32, "big") + sig[32:],               # r >= p
                    sig[:32] + N.to_bytes(32, "big"),               # s >= n
                    H("garbage") + H("more")):
            with self.assertRaises(ps.PartySignatureError):
                ps.verify_plain_signature(key, sh, bad)
        with self.assertRaises(ps.PartySignatureError):
            ps.verify_plain_signature(HP[1:], sh, sig)       # wrong key
        with self.assertRaises(ps.PartySignatureError):
            ps.verify_plain_signature(key, SIGHASHES[152], sig)


class WholeSet(unittest.TestCase):
    def test_honest_buffered_set_whole(self):
        self.assertEqual(len(BY_TXID), 602)
        summary = verify_buffered()
        self.assertEqual(summary["party_distinct_cet_transactions"], 602)
        self.assertEqual(summary["party_signatures_verified"], 1_204)
        self.assertEqual(summary["party_shared_outcomes"], ((601, 602),))
        self.assertEqual(summary["party_txid_by_outcome"][601],
                         summary["party_txid_by_outcome"][602])
        self.assertNotEqual(summary["party_txid_by_outcome"][0],
                            summary["party_txid_by_outcome"][1])
        self.assertEqual(summary["distinct_cet_transactions"], 602)

    def test_unbuffered_pattern_601(self):
        # No Python builder makes Rust unbuffered bytes (named limit;
        # the Rust bytes, counts and party signatures are the vector
        # above).  A set with the unbuffered collision pattern --
        # tail-low paying the floor step -- exercises the generic
        # verifier's 601 path with signatures that really verify.
        pairs = tuple((i, CETS[1].raw if i == 0 else raw)
                      for i, raw in PAIRS)
        bundle = ps.PartySignatureBundle(
            "unbuffered",
            ps.party_context_digest("unbuffered", pairs,
                                    TERMS.total_sats, VAULT, LEAF),
            tuple(e for e in HONEST.signatures
                  if e.txid_hex != CETS[0].txid_hex))
        summary = verify(bundle, pairs)
        self.assertEqual(summary["party_distinct_cet_transactions"], 601)
        self.assertEqual(summary["party_signatures_verified"], 1_202)
        self.assertEqual(summary["party_shared_outcomes"],
                         ((0, 1), (601, 602)))
        # The buffered set under the unbuffered label, context
        # recomputed to match, is still 602 transactions: refused.
        mislabelled = replace(HONEST, form="unbuffered", context_digest=
                               ps.party_context_digest(
                                   "unbuffered", PAIRS, TERMS.total_sats,
                                   VAULT, LEAF))
        with self.assertRaisesRegex(ps.PartySignatureError, "602 distinct"):
            verify(mislabelled)

    def test_wire_form_round_trip_and_digest(self):
        raw = ps.encode_party_signatures(HONEST)
        self.assertEqual(len(raw), len(ps._MAGIC) + 37 + 602 * 160)
        decoded = ps.decode_party_signatures(raw)
        self.assertEqual({e.txid_hex: e for e in decoded.signatures},
                         ENTRIES)
        self.assertEqual(ps.encode_party_signatures(decoded), raw)
        shuffled = replace(HONEST, signatures=HONEST.signatures[::-1])
        self.assertEqual(ps.party_signatures_digest(shuffled),
                         ps.party_signatures_digest(HONEST))
        head = len(ps._MAGIC) + 37
        swapped = (raw[:head] + raw[head + 160:head + 320]
                   + raw[head:head + 160] + raw[head + 320:])
        for bad in (raw + b"\x00", raw[:-1], swapped, b"",
                    raw[:len(ps._MAGIC)] + b"\x09" + raw[len(ps._MAGIC) + 1:],
                    raw[:head - 4] + (601).to_bytes(4, "big") + raw[head:]):
            with self.assertRaises(ps.PartySignatureError):
                ps.decode_party_signatures(bad)
        with self.assertRaises(ps.PartySignatureError):
            ps.encode_party_signatures(
                replace(HONEST, signatures=HONEST.signatures[:-1]))


class Attacks(unittest.TestCase):
    def refuse(self, bundle, pattern=None):
        with self.assertRaisesRegex(ps.PartySignatureError,
                                    pattern or "."):
            verify(bundle)

    def test_absent_missing_extra_duplicate(self):
        self.refuse(None, "no party signatures")
        self.refuse(replace(HONEST, signatures=()), "602 missing")
        for outcome in (0, 151, 602):     # tail-low, grid, shared tail
            txid = CETS[outcome].txid_hex
            self.refuse(replace(HONEST, signatures=tuple(
                e for e in HONEST.signatures if e.txid_hex != txid)),
                "1 missing")
        extra = ps.PartyCetSignatures(
            H("not a cet").hex(), SIGN["user"](H("other sighash")),
            SIGN["hp"](H("other sighash")))
        self.refuse(replace(HONEST,
                            signatures=HONEST.signatures + (extra,)),
                    "1 extra")
        self.refuse(replace(HONEST, signatures=HONEST.signatures
                            + HONEST.signatures[:1]), "duplicate")
        self.refuse(mutated(FIRST, txid_hex=FIRST.upper()), "lowercase")

    def test_swapped_tampered_wrong_key(self):
        first, other = ENTRIES[FIRST], ENTRIES[OTHER]
        both = replace(HONEST, signatures=tuple(
            replace(e, user_signature=other.user_signature)
            if e.txid_hex == FIRST else
            replace(e, user_signature=first.user_signature)
            if e.txid_hex == OTHER else e for e in HONEST.signatures))
        self.refuse(both, "does not verify")            # between CETs
        self.refuse(mutated(FIRST, user_signature=first.hp_signature,
                            hp_signature=first.user_signature),
                    "does not verify")                  # between parties
        sig = first.user_signature
        self.refuse(mutated(FIRST, user_signature=
                            sig[:63] + bytes([sig[63] ^ 1])),
                    "does not verify")
        sighash = SIGHASHES[BY_TXID[FIRST][0]]
        self.refuse(mutated(FIRST, user_signature=
                            signer(H("attacker"))(sighash)),
                    "does not verify")                  # wrong key
        self.refuse(mutated(FIRST, user_signature=
                            signer(tg.SECRETS[1].to_bytes(32, "big"))(sighash)),
                    "does not verify")                  # a guard is no party
        for bad in (b"", sig[:63], sig + b"\x02"):
            self.refuse(mutated(FIRST, hp_signature=bad), "64-byte")

    def test_valid_nonce_reuse_is_refused_before_funding(self):
        k = int.from_bytes(H("reused nonce"), "big") % (N - 1) + 1
        sigs = {}
        for txid in (FIRST, OTHER):
            sigs[txid] = SIGN["user"](SIGHASHES[BY_TXID[txid][0]],
                                      nonce_k=k)
            # Each equation is honestly valid; only the pair is fatal.
            self.assertTrue(ps.verify_plain_signature(
                USER[1:], SIGHASHES[BY_TXID[txid][0]], sigs[txid]))
        bundle = replace(HONEST, signatures=tuple(
            replace(e, user_signature=sigs[e.txid_hex])
            if e.txid_hex in sigs else e for e in HONEST.signatures))
        self.refuse(bundle, "nonce reused")
        with self.assertRaises(ps.PartySignatureError):
            ps.encode_party_signatures(bundle)

    def test_splice_and_tamper_after_signing(self):
        # Another vault's CETs (same terms, other funding outpoint):
        # the context names the splice before any equation.
        other = tuple((c.outcome_index, c.raw) for c in bc.expected_cets(
            TERMS, SCRIPTS, FEE, H("other funding").hex(), 0))
        with self.assertRaisesRegex(ps.PartySignatureError, "another CET set"):
            verify(HONEST, other)
        with self.assertRaisesRegex(ps.PartySignatureError, "another CET set"):
            verify(HONEST, PAIRS, prevout_sats=TERMS.total_sats - 1)
        # One output byte moved after signing, context recomputed by
        # the attacker and the entry renamed to the new txid: the
        # equation itself is what refuses it.
        theft = bytearray(CETS[151].raw); theft[-20] ^= 1
        pairs = tuple((i, bytes(theft) if i == 151 else raw)
                      for i, raw in PAIRS)
        bundle = ps.PartySignatureBundle(
            "buffered",
            ps.party_context_digest("buffered", pairs, TERMS.total_sats,
                                    VAULT, LEAF),
            tuple(replace(e, txid_hex=ps._txid(bytes(theft)))
                  if e.txid_hex == CETS[151].txid_hex else e
                  for e in HONEST.signatures))
        with self.assertRaisesRegex(ps.PartySignatureError,
                                    "does not verify"):
            verify(bundle, pairs)
        # And the buffered wrapper refuses the tampered bytes as form.
        with self.assertRaises(bc.BufferedBundleError):
            verify_buffered(bundle, pairs)

    def test_keys_and_leaf(self):
        negated = bytes([5 - USER[0]]) + USER[1:]   # same x, other parity
        with self.assertRaisesRegex(ps.PartySignatureError, "x-coordinate"):
            verify(HONEST, PAIRS, hp_pubkey=negated)
        with self.assertRaisesRegex(ps.PartySignatureError, "leaf does not"):
            verify(HONEST, PAIRS, user_pubkey=HP, hp_pubkey=USER)
        with self.assertRaisesRegex(ps.PartySignatureError, "compressed"):
            verify(HONEST, PAIRS, user_pubkey=b"\x02" + bytes(32))
        with self.assertRaisesRegex(ps.PartySignatureError, "guard key"):
            verify_buffered(HONEST, user_pubkey=b"\x02" + GUARD_KEYS[0])
        with self.assertRaisesRegex(ps.PartySignatureError, "guarded leaf"):
            verify_buffered(HONEST, vault_script=b"\x51\x20" + H("else"))
        with self.assertRaisesRegex(ps.PartySignatureError, "unbuffered"):
            verify_buffered(replace(HONEST, form="unbuffered"))


class RegressionAndComposition(unittest.TestCase):
    def shape_bundle(self):
        return [cc.BundleEntry(s, i, ANNOUNCED[(s, i)], tg.GUARDS,
                               (b"g" * 65,) * 5)
                for s, i in cc.expected_entries()]

    def test_old_path_accepted_no_parties_new_gate_refuses(self):
        entries = self.shape_bundle()
        # Exactly the defect: the pre-existing buffered bundle
        # verifier is satisfied by a bundle in which the parties
        # signed nothing, because the format had nowhere to put them.
        summary = bc.verify_buffered_bundle(
            entries, TERMS, SCRIPTS, FEE, FUNDING, 0, PAIRS)
        self.assertEqual(summary["entries"], 12_663)
        for party in (None, replace(HONEST, signatures=())):
            with self.assertRaises(ps.PartySignatureError):
                ps.verify_buffered_bundle_with_parties(
                    entries, party, TERMS, SCRIPTS, FEE, FUNDING, 0,
                    PAIRS, guard_xonly=GUARD_KEYS, user_pubkey=USER,
                    hp_pubkey=HP, announced_points=ANNOUNCED,
                    vault_script=VAULT)

    def test_honest_parties_still_face_the_real_guard_gate(self):
        # Composition weakens nothing: past the parties, garbage
        # guard signatures fail guard_crypto's equation, by its error.
        with self.assertRaises(gc.GuardCryptoError):
            ps.verify_buffered_bundle_with_parties(
                self.shape_bundle(), HONEST, TERMS, SCRIPTS, FEE,
                FUNDING, 0, PAIRS, guard_xonly=GUARD_KEYS,
                user_pubkey=USER, hp_pubkey=HP,
                announced_points=ANNOUNCED, vault_script=VAULT)


if __name__ == "__main__":
    unittest.main()

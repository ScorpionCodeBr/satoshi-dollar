"""Funding v2 tests: happy path measured, then attacked.

The injected verifiers are LABELLED TEST DOUBLES: signatures here are
hash tags, and the checkers recompute tags.  That proves the session
gates reject missing, swapped and forged blobs and fail closed with
no verifier at all.  It proves nothing about Schnorr; real guard
adaptor verification is Rust's, still gap item 2.  The buffered
party (U+HP) and initial-refund signatures below are REAL BIP-340
signatures over the real BIP-342 sighashes (test-only Jacobian
signer; the equation itself is locked to Rust bytes in
coverage/tests/test_party_signatures.py, never to this signer).
"""
import hashlib, json, re, sys, tempfile, unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "coverage"))
for _d in ("satd-oracle", "frost", "guard"):
    sys.path.insert(0, str(HERE.parent.parent / _d))
import buffered_coverage as bc, combined_coverage as cc
import funding_v2 as fv, verify_funding as vf
import guard_crypto as gc, party_signatures as ps
import bip340, outcome_v2 as ec, taproot_scripts as ts

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def tag(*parts, n=65):  # test-only signature double
    return (H(*parts) + H(b"x", *parts) + H(b"y", *parts))[:n]

P2TR = lambda s: b"\x51\x20" + H(s)
SCRIPTS = bc.SettlementScripts(P2TR("holder-escrow"), P2TR("hp-leg-escrow"),
                               P2TR("hp-fee"), P2TR("fund"))
# Real keys for the buffered form: the party hook re-derives the
# guarded leaf and vault script from the pinned keys, so hash-shaped
# fake keys can no longer fund a buffered vault -- that is the point.
_N, _G = bip340._N, bip340._G
def _secret(name):
    return int.from_bytes(H("funding-test-secret", name), "big") % (_N - 1) + 1
def _pub(secret):
    x, y = ec._jac_mul(secret, _G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")
def _signer(secret):
    point = ec._jac_mul(secret, _G)
    pub, d = point[0].to_bytes(32, "big"), secret if point[1] % 2 == 0 else _N - secret
    def sign(msg):
        t = int.from_bytes(bip340._tagged_hash("BIP0340/aux", bytes(32)), "big") ^ d
        k = int.from_bytes(bip340._tagged_hash(
            "BIP0340/nonce", t.to_bytes(32, "big") + pub + msg), "big") % _N
        r_point = ec._jac_mul(k, _G)
        k = k if r_point[1] % 2 == 0 else _N - k
        r = r_point[0].to_bytes(32, "big")
        e = int.from_bytes(bip340._tagged_hash(
            "BIP0340/challenge", r + pub + msg), "big") % _N
        return r + ((k + e * d) % _N).to_bytes(32, "big")
    return sign
GUARD_SECRETS = tuple(_secret(f"guard-{i}") for i in range(1, 8))
GUARD_XONLY = tuple(_pub(s)[1:] for s in GUARD_SECRETS)
PARTY_SECRETS = {"user": _secret("user"), "hp": _secret("hp")}
REAL_USER, REAL_HP = _pub(PARTY_SECRETS["user"]), _pub(PARTY_SECRETS["hp"])
REAL_VAULT = ts.vault_script(GUARD_XONLY, REAL_USER, REAL_HP)
REAL_LEAF = ts.guarded_leaf(GUARD_XONLY, REAL_USER, REAL_HP)
SIGN = {k: _signer(v) for k, v in PARTY_SECRETS.items()}
GUARD_SIGN = tuple(_signer(s) for s in GUARD_SECRETS)

def policy_buffer(p0_cents, mint_cents):
    # The council amount, restated in the test (ceiling, 300 bps/yr,
    # 7 days) so the harness never grades the builder with the
    # builder's own function; the canonical 6,393 is pinned below.
    c = mint_cents * 100_000_000 // p0_cents
    return -(-(c * 300 * 7) // (10_000 * 365))
def make_terms(**kw):
    # Buffered by construction: since UNBUFFERED_DECISION.md that is
    # the only fundable form, so the default terms are the real one
    # (policy buffer, settlement scripts, pinned guard keys, the
    # guarded leaf itself) and attacks mutate it by name.
    base = dict(user_pubkey=REAL_USER, hp_pubkey=REAL_HP, p0_cents=9_000_000,
                mint_cents=1_000_000, created_at=1_700_000_000,
                vault_script=REAL_VAULT, settlement_scripts=SCRIPTS,
                cet_fee_sats=1_000, guard_xonly=GUARD_XONLY)
    base.update(kw)
    base.setdefault("buffer_sats",
                    policy_buffer(base["p0_cents"], base["mint_cents"]))
    vid = kw.get("vault_id") or H(base["user_pubkey"], base["hp_pubkey"],
        *(base[k].to_bytes(8, "big") for k in ("p0_cents","mint_cents","created_at")))
    base["vault_id"] = vid
    return fv.VaultTermsV2(**base)

C = make_terms().collateral_sats  # 11,111,111, Rust's canonical vector
def make_plan(fee=2_001, terms=None, extra_user=500_000, extra_hp=400_000):
    t = terms or make_terms(); c = t.collateral_sats
    ins = [fv.FundingInput(H("hp-coin").hex(), 1, c + extra_hp, "hp", P2TR("hp-in")),
           fv.FundingInput(H("user-coin").hex(), 0, c + extra_user, "user", P2TR("u-in"))]
    return fv.FundingPlan(t, tuple(ins), fee, P2TR("u-change"), P2TR("hp-change"))

GUARDS = (1, 2, 3, 4, 5)
def entry(subset, idx):
    point = b"\x02" + H("point", subset, idx)
    return cc.BundleEntry(tuple(subset), idx, point, GUARDS,
        tuple(tag("guard", g, subset, idx, point) for g in GUARDS))

ENTRIES = tuple(entry(s, i) for s, i in cc.expected_entries())
def envelope(plan, **kw):
    # The honest whole bundle (CET bytes, real party signatures, the
    # signed initial refund; signing is cached per frozen txid), so a
    # mutated attack below fails at the gate it names, not at an
    # earlier missing piece.  There is no txid-only envelope to build.
    return buffered_envelope(plan, signed=True, **kw)

def guard_ok(e, env):
    return all(s == tag("guard", g, tuple(e.subset), e.outcome_index, bytes(e.adaptor_point))
               for g, s in zip(e.guard_ids, e.guard_signatures))
def terms_ok(owner, th, sig): return sig == tag("terms", owner, th, n=64)
def sigs(plan): return {o: tag("terms", o, plan.terms.terms_hash, n=64) for o in ("user","hp")}
def session(plan=None, registry=None, **kw):
    kw.setdefault("guard_signature_verifier", guard_ok)
    kw.setdefault("terms_signature_verifier", terms_ok)
    return fv.FundingSession(plan or make_plan(), registry or fv.ReplayRegistry(), **kw)

class HappyPath(unittest.TestCase):
    def test_canonical_collateral_matches_rust_vector(self):
        self.assertEqual(C, 11_111_111)
    def test_whole_order_and_measured_shape(self):
        s = session(); plan = s.plan
        summary = s.verify_bundle(envelope(plan), sigs(plan))
        self.assertEqual((summary["entries"], summary["subsets"], summary["outcomes"]),
                         (12_663, 21, 603))
        # The only form there is: contents, parties and refund whole.
        self.assertEqual(summary["party_signatures"], "verified_whole")
        self.assertEqual(summary["refund_contents"],
                         "re_derived_initial_refund")
        receipt = s.publish(lambda d, e: {"digest": d, "where": "emulated"})
        self.assertIs(s.publish(lambda d, e: self.fail("second publish")), receipt)
        out = s.fund(lambda raw: plan.txid_hex)
        self.assertEqual(s.state, "funded")
        self.assertEqual(out["vault_sats"], 2 * C + 6_393)
        chk = out["independent_check"]
        self.assertEqual((chk["inputs"], chk["outputs"], chk["fee_sats"]), (2, 4, 2_001))
        # vault vout 0, anchor last, odd satoshi to the user
        tx = vf.parse_tx(plan.raw)
        self.assertEqual(tx["outputs"][0], (2 * C + 6_393, bytes(plan.terms.vault_script)))
        self.assertEqual(tx["outputs"][-1], (240, bytes.fromhex("51024e73")))
        self.assertEqual(plan.extra_shares, (1_121, 1_120))
    def test_input_listing_order_cannot_change_bytes(self):
        a = make_plan()
        b = fv.FundingPlan(a.terms, tuple(reversed(a.inputs)), a.fee_sats,
                           a.user_change_script, a.hp_change_script)
        self.assertEqual(a.raw, b.raw)
    def test_exact_change_omitted_not_dust(self):
        fee = 2_000; extra = fee + 240
        p = make_plan(fee=fee, extra_user=6_393 + extra - extra//2, extra_hp=extra//2)
        self.assertEqual(len(p.outputs), 2)  # vault + anchor
        vf.verify_funding_tx(p.raw, p.declaration())

class OrderAndReplay(unittest.TestCase):
    def test_fund_before_publish_and_before_verify_refused(self):
        s = session()
        with self.assertRaises(fv.FundingError): s.fund(lambda r: s.plan.txid_hex)
        with self.assertRaises(fv.FundingError): s.publish(lambda d,e: {"digest": d})
        s.verify_bundle(envelope(s.plan), sigs(s.plan))
        with self.assertRaisesRegex(fv.FundingError, "published"):
            s.fund(lambda r: s.plan.txid_hex)
    def test_receipt_for_other_bundle_refused(self):
        s = session(); s.verify_bundle(envelope(s.plan), sigs(s.plan))
        with self.assertRaises(fv.FundingError):
            s.publish(lambda d,e: {"digest": H("other").hex()})
        self.assertEqual(s.state, "bundle_verified")
    def test_replay_refused_across_sessions_and_on_disk(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "registry.json"
            s = session(registry=fv.ReplayRegistry(path))
            s.verify_bundle(envelope(s.plan), sigs(s.plan))
            s.publish(lambda dg,e: {"digest": dg}); s.fund(lambda r: s.plan.txid_hex)
            s2 = session(registry=fv.ReplayRegistry(path))  # fresh process shape
            s2.verify_bundle(envelope(s2.plan), sigs(s2.plan))
            s2.publish(lambda dg,e: {"digest": dg})
            with self.assertRaisesRegex(fv.FundingError, "replay"):
                s2.fund(lambda r: s2.plan.txid_hex)
    def test_registry_over_ceiling_refused_by_size(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "registry.json"
            with open(path, "wb") as f:      # sparse, over the ceiling
                f.seek(fv.ReplayRegistry.MAX_REGISTRY_BYTES + 1)
                f.write(b"x")
            with self.assertRaisesRegex(fv.FundingError, "ceiling"):
                fv.ReplayRegistry(path)
            self.assertEqual(
                path.stat().st_size,
                fv.ReplayRegistry.MAX_REGISTRY_BYTES + 2)
    def test_registry_malformed_or_wrong_shape_is_funding_error(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.json"; bad.write_text("{not json")
            with self.assertRaises(fv.FundingError):
                fv.ReplayRegistry(bad)
            lst = Path(d) / "list.json"; lst.write_text('["a", "b"]')
            with self.assertRaises(fv.FundingError):
                fv.ReplayRegistry(lst)
            num = Path(d) / "num.json"; num.write_text('{"v": 7}')
            with self.assertRaises(fv.FundingError):
                fv.ReplayRegistry(num)
    def test_registry_deeply_nested_is_funding_error_not_recursion(self):
        with tempfile.TemporaryDirectory() as d:
            deep = Path(d) / "deep.json"
            deep.write_bytes(b"[" * 50_000 + b"]" * 50_000)
            with self.assertRaisesRegex(fv.FundingError, "nested too deeply"):
                fv.ReplayRegistry(deep)
    def test_registry_valid_file_still_loads(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "registry.json"
            path.write_text(json.dumps({"ab" * 32: "cd" * 32}))
            r = fv.ReplayRegistry(path)
            with self.assertRaisesRegex(fv.FundingError, "already claimed"):
                r.claim("ab" * 32, "ef" * 32)
    def test_unknown_broadcast_never_blind_retries(self):
        s = session(); s.verify_bundle(envelope(s.plan), sigs(s.plan))
        s.publish(lambda d,e: {"digest": d})
        with self.assertRaisesRegex(fv.FundingError, "unknown"):
            s.fund(lambda r: (_ for _ in ()).throw(ConnectionError("down")))
        self.assertEqual(s.state, "funding_uncertain")
        with self.assertRaises(fv.FundingError): s.fund(lambda r: s.plan.txid_hex)
    def test_no_crypto_verifier_fails_closed(self):
        s = fv.FundingSession(make_plan(), fv.ReplayRegistry())
        with self.assertRaisesRegex(fv.FundingError, "item 2"):
            s.verify_bundle(envelope(s.plan), sigs(s.plan))

class BundleAttacks(unittest.TestCase):
    def refuse(self, env, signatures=None):
        s = session()
        with self.assertRaises((fv.FundingError, cc.CoverageBundleError)):
            s.verify_bundle(env, signatures if signatures is not None else sigs(s.plan))
        self.assertEqual(s.state, "frozen")
    def test_missing_subset_missing_tail_duplicate(self):
        p = make_plan()
        self.refuse(envelope(p, entries=tuple(e for e in ENTRIES if e.subset != ENTRIES[0].subset)))
        self.refuse(envelope(p, entries=tuple(e for e in ENTRIES if e.outcome_index != 0)))
        self.refuse(envelope(p, entries=tuple(e for e in ENTRIES if e.outcome_index != 602)))
        self.refuse(envelope(p, entries=ENTRIES + ENTRIES[:1]))
    def test_swapped_terms_outpoint_vault(self):
        p = make_plan()
        self.refuse(envelope(p, terms_hash=make_terms(mint_cents=2_000_000).terms_hash))
        self.refuse(envelope(p, funding_txid_hex=make_plan(fee=2_002).txid_hex))  # fee moved 1 sat
        self.refuse(envelope(p, funding_vout=1))
        self.refuse(envelope(p, vault_id=H("other-vault")))
    def test_forged_guard_and_party_signatures(self):
        p = make_plan()
        bad = replace(ENTRIES[5000], guard_signatures=(tag("forged"),) + ENTRIES[5000].guard_signatures[1:])
        self.refuse(envelope(p, entries=ENTRIES[:5000] + (bad,) + ENTRIES[5001:]))
        self.refuse(envelope(p), {"user": tag("terms","user",p.terms.terms_hash,n=64)})
        swapped = {"user": tag("terms","hp",p.terms.terms_hash,n=64),
                   "hp": tag("terms","user",p.terms.terms_hash,n=64)}
        self.refuse(envelope(p), swapped)
    def test_cet_and_refund_sets(self):
        p = make_plan(); env = envelope(p); cets = env.cet_txids_hex
        self.assertEqual(len(cets), 602)
        self.refuse(replace(env, cet_txids_hex=cets[:601]))
        self.refuse(replace(env, cet_txids_hex=cets[:601] + cets[:1]))
        # 601 garbage txids -- the whole of the old unbuffered check --
        # beside honest bytes fund nothing.
        self.refuse(replace(env, cet_txids_hex=tuple(
            H("cet", k).hex() for k in range(601))))
        self.refuse(replace(env, cet_txs=()))
        self.refuse(replace(env, refund_txids_hex=()))
        self.refuse(replace(env, refund_txids_hex=(cets[0],)))

class BuilderAndIndependentVerifier(unittest.TestCase):
    def test_builder_refusals(self):
        # Terms without committed scripts/guards are refused: no CET
        # output and no leaf could be checked against them.
        with self.assertRaisesRegex(fv.FundingError, "settlement"):
            make_terms(settlement_scripts=None)
        with self.assertRaisesRegex(fv.FundingError, "guard keys"):
            make_terms(guard_xonly=())
        with self.assertRaises(fv.FundingError): make_terms(vault_id=H("edited"))
        with self.assertRaises(fv.FundingError): make_terms(mint_cents=100)  # dust grid
        with self.assertRaises(fv.FundingError): make_plan(extra_user=0)     # short
        with self.assertRaisesRegex(fv.FundingError, "dust"):
            make_plan(fee=2_000, extra_user=6_393 + 1_120 + 330)
        with self.assertRaisesRegex(fv.FundingError, "SegWit"):
            fv.FundingInput(H("c").hex(), 0, 10**7, "user", b"\x76\xa9\x14" + H("x")[:20] + b"\x88\xac")
        p = make_plan()
        with self.assertRaisesRegex(fv.FundingError, "twice"):
            fv.FundingPlan(p.terms, p.inputs + p.inputs[:1], p.fee_sats,
                           p.user_change_script, p.hp_change_script)
        with self.assertRaisesRegex(fv.FundingError, "joint"):
            fv.FundingPlan(p.terms, tuple(i for i in p.inputs if i.owner=="user"),
                           p.fee_sats, p.user_change_script, p.hp_change_script)
    def test_independent_verifier_catches_byte_tampering(self):
        p = make_plan(); raw, d = p.raw, p.declaration()
        vf.verify_funding_tx(raw, d)
        cases = []
        b = bytearray(raw); b[-20] ^= 1; cases.append(bytes(b))          # anchor/value byte
        cases.append(raw + b"\x00")                                       # trailing
        cases.append(raw[:-1])                                            # truncated
        b = bytearray(raw); b[4+1+32+4+1] = 0xFD; cases.append(bytes(b)) # RBF sequence
        b = bytearray(raw); b[-1] = 1; cases.append(bytes(b))             # locktime
        for c in cases:
            with self.assertRaises(vf.FundingTxError): vf.verify_funding_tx(c, d)
        for key, val in (("fee_sats", p.fee_sats+1), ("mint_cents", 1_000_001),
                         ("vault_script", P2TR("attacker").hex()),
                         ("user_change_script", P2TR("attacker").hex())):
            with self.assertRaises(vf.FundingTxError):
                vf.verify_funding_tx(raw, {**d, key: val})

class MigrationAndConstants(unittest.TestCase):
    def test_funded_v1_never_retrofitted(self):
        t = make_terms()
        with self.assertRaisesRegex(fv.FundingError, "roll"):
            fv.migration_gate(v1_funded=True, v1_vault_id=H("v1"), at_roll=False,
                              attested_price_cents=9_000_000, new_terms=t)
        with self.assertRaises(fv.FundingError):
            fv.migration_gate(v1_funded=True, v1_vault_id=t.vault_id, at_roll=True,
                              attested_price_cents=9_000_000, new_terms=t)
        ok = fv.migration_gate(v1_funded=True, v1_vault_id=H("v1"), at_roll=True,
                               attested_price_cents=9_000_000, new_terms=t)
        self.assertEqual(ok["path"], "roll")
    def test_constants_pinned_to_rust(self):
        root = HERE.parent.parent / "satd-vault" / "src"
        guarded, terms = (root/"guarded.rs").read_text(), (root/"terms.rs").read_text()
        self.assertIn("ANCHOR_SATS: u64 = 240", guarded)
        self.assertIn("P2TR_DUST_SATS: u64 = 330", terms)
        self.assertIn("MATURITY_SECONDS: u64 = 604_800", terms)
        self.assertEqual((fv.ANCHOR_SATS, vf.ANCHOR_SATS, fv.MIN_COLLATERAL_V2_SATS,
                          vf.MIN_COLLATERAL_SATS), (240, 240, 2648, 2648))
        # The unbuffered 601 is a coverage fact, not a funding form.
        self.assertEqual(len(cc.grid_bps()), 601)
        self.assertFalse(hasattr(fv, "DISTINCT_CETS"))

def buffered_terms(**kw):
    base = dict(buffer_sats=6_393, settlement_scripts=SCRIPTS, cet_fee_sats=1_000,
                user_pubkey=REAL_USER, hp_pubkey=REAL_HP,
                vault_script=REAL_VAULT, guard_xonly=GUARD_XONLY)
    base.update(kw); return make_terms(**base)
def buffered_envelope(plan, signed=False, **kw):
    # CET bytes from buffered_coverage: the FORM is locked to the Rust
    # vectors in coverage/tests; what is tested here is the wiring --
    # terms, amounts, order, and that tampering is refused.  Unsigned
    # by default so form attacks fail at the form gate without paying
    # for 1,204 signatures; the honest path passes signed=True.
    t = plan.terms
    cets = bc.expected_cets(bc.BufferedTerms(t.p0_cents, t.mint_cents,
                                             t.buffer_sats),
                            t.settlement_scripts, t.cet_fee_sats,
                            plan.txid_hex, 0)
    base = dict(cet_txs=tuple((c.outcome_index, c.raw) for c in cets),
                cet_txids_hex=tuple(sorted({c.txid_hex for c in cets})))
    if signed:
        base.update(_signed_parts(plan, cets, base["cet_txs"]))
    whole = dict(vault_id=plan.terms.vault_id,
                 terms_hash=plan.terms.terms_hash,
                 funding_txid_hex=plan.txid_hex, funding_vout=0,
                 entries=ENTRIES,
                 refund_txids_hex=(H("refund").hex(),))
    whole.update(base); whole.update(kw)
    return fv.BundleEnvelope(**whole)

_SIGNED = {}
def _signed_parts(plan, cets, cet_txs):
    key = (plan.txid_hex, plan.terms.terms_hash)
    if key in _SIGNED: return dict(_SIGNED[key])
    t = plan.terms
    sighashes = gc.sighashes_for_cets(cet_txs, t.vault_sats,
                                      t.vault_script, REAL_LEAF)
    by_txid = {}
    for c in cets: by_txid.setdefault(c.txid_hex, c.outcome_index)
    party = ps.PartySignatureBundle(
        "buffered",
        ps.party_context_digest("buffered", cet_txs, t.vault_sats,
                                t.vault_script, REAL_LEAF),
        tuple(ps.PartyCetSignatures(txid, SIGN["user"](sighashes[i]),
                                    SIGN["hp"](sighashes[i]))
              for txid, i in by_txid.items()))
    raw = fv.expected_initial_refund(t, plan.txid_hex, 0)
    sighash = gc.tapscript_sighash(raw, [(t.vault_sats, t.vault_script)],
                                   0, REAL_LEAF)
    refund = fv.InitialRefund(raw, SIGN["user"](sighash), SIGN["hp"](sighash),
                              tuple(g(sighash) for g in GUARD_SIGN))
    parts = {"party_signatures": party, "initial_refund": refund,
             "refund_txids_hex": (hashlib.sha256(
                 hashlib.sha256(raw).digest()).digest()[::-1].hex(),)}
    _SIGNED[key] = parts
    return dict(parts)

class Buffered(unittest.TestCase):
    def test_terms_gate(self):
        with self.assertRaisesRegex(fv.FundingError, "pre-signed CET"):
            buffered_terms(cet_fee_sats=0)
        with self.assertRaisesRegex(fv.FundingError, "policy buffer"):
            buffered_terms(buffer_sats=2**63)          # past the supply
        t = buffered_terms()
        self.assertEqual(t.vault_sats, 22_228_615)     # Rust canonical total
        # Scripts and CET fee are inside what both parties sign.
        self.assertNotEqual(t.terms_hash, buffered_terms(cet_fee_sats=1_001).terms_hash)
        other = bc.SettlementScripts(SCRIPTS.holder_escrow, SCRIPTS.hp_leg_escrow,
                                     SCRIPTS.hp_fee, P2TR("other-fund"))
        self.assertNotEqual(t.terms_hash,
                            buffered_terms(settlement_scripts=other).terms_hash)
        self.assertEqual(t.terms_hash, make_terms().terms_hash)  # one form
        # The seven guard keys are committed too, and mandatory.
        other_guards = (_pub(_secret("guard-8"))[1:],) + GUARD_XONLY[1:]
        self.assertNotEqual(t.terms_hash,
                            buffered_terms(guard_xonly=other_guards).terms_hash)
        with self.assertRaisesRegex(fv.FundingError, "guard"):
            buffered_terms(guard_xonly=GUARD_XONLY[:6])
        with self.assertRaisesRegex(fv.FundingError, "guard"):
            buffered_terms(guard_xonly=GUARD_XONLY[:6] + GUARD_XONLY[:1])
    def test_whole_order_buffered(self):
        plan = make_plan(terms=buffered_terms())
        tx = vf.parse_tx(plan.raw)
        self.assertEqual(tx["outputs"][0][0], 22_228_615)   # 2C + buffer, one UTXO
        # Issuer pre-funds the buffer: user change alone shrinks by it.
        self.assertEqual(tx["outputs"][1][0], 500_000 - 1_121 - 6_393)
        self.assertEqual(tx["outputs"][2][0], 400_000 - 1_120)
        s = session(plan)
        env = buffered_envelope(plan, signed=True)
        summary = s.verify_bundle(env, sigs(plan))
        self.assertEqual((summary["entries"], summary["cet_outcomes"],
                          summary["distinct_cet_transactions"],
                          summary["cet_transactions"], summary["vault_sats"]),
                         (12_663, 603, 602, 602, 22_228_615))
        self.assertEqual(summary["output_shapes"], {2: 1, 4: 1, 5: 601})
        # The parties and the initial refund, whole and real: 602
        # distinct CETs x 2, plus 7 guards + U + HP on the refund.
        self.assertEqual((summary["party_signatures_verified"],
                          summary["party_distinct_cet_transactions"],
                          summary["refund_signatures_verified"],
                          summary["refunds"]), (1_204, 602, 9, 1))
        self.assertEqual(summary["party_signatures_digest"],
                         ps.party_signatures_digest(env.party_signatures).hex())
        # Refund oracle, not the builder grading itself: amounts are
        # the Rust buffered.rs peg vector (9_000_000, 11_111_111,
        # 11_109_871, 5_115, 1_278) at fee+anchor 1,240, read back
        # from the submitted bytes by the independent parser.
        rust = (HERE.parent.parent / "satd-vault" / "src" /
                "buffered.rs").read_text()
        self.assertIn("(9_000_000, 11_111_111, 11_109_871, 5_115, 1_278, 0)", rust)
        refund = vf.parse_tx(env.initial_refund.raw)
        self.assertEqual([v for v, _ in refund["outputs"]],
                         [11_111_111, 11_109_871, 5_115, 1_278, 240])
        self.assertEqual([sc for _, sc in refund["outputs"]],
                         list(SCRIPTS.ordered()) + [bytes.fromhex("51024e73")])
        self.assertEqual(sum(v for v, _ in refund["outputs"]) + 1_000,
                         22_228_615)
        # Slot 0 unlocks last: maturity + 7d + 7 daily updates.
        self.assertEqual(refund["locktime"],
                         plan.terms.maturity + 14 * 86_400)
        self.assertEqual(summary["refund_locktime"], refund["locktime"])
        self.assertEqual(refund["inputs"], [{"txid": plan.txid_hex, "vout": 0,
                         "script_sig": b"", "sequence": 0xFFFFFFFE}])
        # The published digest commits the party set and the refund.
        one = env.party_signatures.signatures[0]
        flipped = replace(env.party_signatures, signatures=(
            replace(one, user_signature=one.user_signature[:63] +
                    bytes([one.user_signature[63] ^ 1])),)
            + env.party_signatures.signatures[1:])
        self.assertNotEqual(env.digest, replace(env, party_signatures=flipped).digest)
        self.assertNotEqual(env.digest, replace(env, initial_refund=replace(
            env.initial_refund, user_signature=H("x") + H("y"))).digest)
        s.publish(lambda d, e: {"digest": d})
        out = s.fund(lambda raw: plan.txid_hex)
        self.assertEqual(out["vault_sats"], 22_228_615)
        self.assertEqual(out["independent_check"]["buffer_sats"], 6_393)
        # The published digest commits the CET bytes, not just txids.
        tampered = list(env.cet_txs); raw = bytearray(tampered[9][1]); raw[-6] ^= 1
        tampered[9] = (9, bytes(raw))
        self.assertNotEqual(env.digest,
                            replace(env, cet_txs=tuple(tampered)).digest)
        # Independent verifier: a satoshi of declared buffer is a refusal.
        d = plan.declaration()
        with self.assertRaises(vf.FundingTxError):
            vf.verify_funding_tx(plan.raw, {**d, "buffer_sats": 6_394})
        with self.assertRaises(vf.FundingTxError):
            vf.verify_funding_tx(plan.raw, {**d, "buffer_sats": 0})
    def test_buffered_attacks_refused_before_funding(self):
        plan = make_plan(terms=buffered_terms()); env = buffered_envelope(plan)
        def refuse(e, pattern=None):
            s = session(plan)
            with self.assertRaisesRegex(fv.FundingError, pattern or "."):
                s.verify_bundle(e, sigs(plan))
            self.assertEqual(s.state, "frozen")
        refuse(replace(env, cet_txs=()), "not txids alone")
        raw = bytearray(env.cet_txs[300][1]); raw[4 + 1 + 41 + 1] ^= 1  # 1 sat
        refuse(replace(env, cet_txs=env.cet_txs[:300] + ((300, bytes(raw)),)
                       + env.cet_txs[301:]))
        refuse(replace(env, cet_txs=env.cet_txs[1:]), "missing")  # no tail-low
        # Verified transactions beside a different named set (601 garbage).
        refuse(replace(env, cet_txids_hex=tuple(H("cet", k).hex()
                                                for k in range(601))),
               "not the 602")
        # And a txid-only envelope -- the old unbuffered whole -- is
        # refused before any contents check could be skipped.
        refuse(replace(env, cet_txs=(), party_signatures=None,
                       initial_refund=None), "not txids alone")
    def test_collapsed_form_is_refused_not_funded_smaller(self):
        # A 100,000-sat pre-signed CET fee eats the 6,393-sat buffer:
        # floor collapses into tail-low, 601 distinct.  Refused by name.
        plan = make_plan(terms=buffered_terms(cet_fee_sats=100_000))
        s = session(plan)
        with self.assertRaisesRegex(fv.FundingError, "601 distinct"):
            s.verify_bundle(buffered_envelope(plan), sigs(plan))
        self.assertEqual(s.state, "frozen")
    def test_user_inputs_must_cover_the_buffer(self):
        with self.assertRaisesRegex(fv.FundingError, "buffer 6393"):
            make_plan(terms=buffered_terms(), extra_user=1_121 + 6_392)

class PartyAndRefundHook(unittest.TestCase):
    """Items 2/4 remainder: no buffered funding without U+HP + refund.

    Before this hook the honest buffered envelope below funded with
    ``party_signatures=None`` and a garbage refund txid (the defect:
    the leaf needs both parties on every CET, so that vault settles
    nothing).  Attacks that reach the Schnorr equations mutate the
    first sorted txid, the verifier's stated order, so they fail fast.
    """
    def setUp(self):
        self.plan = make_plan(terms=buffered_terms())
        self.env = buffered_envelope(self.plan, signed=True)
    def refuse(self, env, pattern):
        s = session(self.plan)
        with self.assertRaisesRegex(fv.FundingError, pattern):
            s.verify_bundle(env, sigs(self.plan))
        self.assertEqual(s.state, "frozen")   # nothing published, nothing funded
    def test_party_less_and_refund_less_buffered_bundles_refused(self):
        self.refuse(replace(self.env, party_signatures=None), "party")
        self.refuse(replace(self.env, initial_refund=None), "refund")
        # A garbage refund txid beside honest bytes, and a second
        # refund at funding (updates are live acts, not setup), too.
        self.refuse(replace(self.env, refund_txids_hex=(H("refund").hex(),)),
                    "refund txid")
        self.refuse(replace(self.env, refund_txids_hex=
                            self.env.refund_txids_hex + (H("more").hex(),)),
                    "exactly one")
    def test_party_set_missing_spliced_or_forged(self):
        party = self.env.party_signatures
        self.refuse(replace(self.env, party_signatures=replace(
            party, signatures=party.signatures[1:])), "missing")
        self.refuse(replace(self.env, party_signatures=replace(
            party, context_digest=H("another-vault"))), "another CET set")
        first = min(e.txid_hex for e in party.signatures)
        forged = tuple(replace(e, user_signature=e.hp_signature)
                       if e.txid_hex == first else e
                       for e in party.signatures)
        self.refuse(replace(self.env, party_signatures=replace(
            party, signatures=forged)), "user")
    def test_vault_script_not_the_pinned_leaf_refused(self):
        # Same terms shape, another guard set committed: the funded
        # script is not that leaf's output, whatever the CETs say.
        plan = make_plan(terms=buffered_terms(
            guard_xonly=(_pub(_secret("guard-8"))[1:],) + GUARD_XONLY[1:]))
        # Signed for the real leaf; binding it to this plan must fail
        # at the leaf pin, before any equation is believed.
        env = replace(buffered_envelope(plan),
                      party_signatures=self.env.party_signatures,
                      initial_refund=self.env.initial_refund,
                      refund_txids_hex=self.env.refund_txids_hex)
        s = session(plan)
        with self.assertRaisesRegex(fv.FundingError, "guarded leaf"):
            s.verify_bundle(env, sigs(plan))
        self.assertEqual(s.state, "frozen")
    def test_refund_contents_re_derived_not_txid_trusted(self):
        raw = self.env.initial_refund.raw
        cases = []
        b = bytearray(raw); b[4 + 1 + 41 + 1] ^= 1; cases.append(bytes(b))  # 1 sat
        b = bytearray(raw)                                                    # earlier
        b[-4:] = (self.plan.terms.maturity + 7 * 86_400).to_bytes(4, "little")
        cases.append(bytes(b))
        b = bytearray(raw); b[-5] ^= 1; cases.append(bytes(b))               # anchor
        cases.append(raw + b"\x00")                                           # trailing
        # A CET wearing the refund label (locktime 0, peg split alike).
        cases.append(dict(self.env.cet_txs)[151])
        for bad in cases:
            txid = hashlib.sha256(hashlib.sha256(bad).digest()).digest()[::-1].hex()
            self.refuse(replace(
                self.env, refund_txids_hex=(txid,),
                initial_refund=replace(self.env.initial_refund, raw=bad)),
                "refund")
    def test_refund_signatures_whole_and_nonce_disjoint(self):
        refund = self.env.initial_refund
        self.refuse(replace(self.env, initial_refund=replace(
            refund, guard_signatures=refund.guard_signatures[:6])), "seven")
        bad = bytearray(refund.guard_signatures[3]); bad[63] ^= 1
        self.refuse(replace(self.env, initial_refund=replace(
            refund, guard_signatures=refund.guard_signatures[:3]
            + (bytes(bad),) + refund.guard_signatures[4:])), "guard 4")
        # The user's refund nonce reused from a CET would publish the
        # user's secret; refused by name before the equation.
        cet_sig = self.env.party_signatures.signatures[0].user_signature
        self.refuse(replace(self.env, initial_refund=replace(
            refund, user_signature=cet_sig)), "nonce")
        # A guard's refund nonce taken from its CET adaptor nonce, too.
        adaptor = self.env.entries[0].guard_signatures[0]  # guard 1, 65 bytes
        self.refuse(replace(self.env, initial_refund=replace(
            refund, guard_signatures=(adaptor[1:33] + H("s"),)
            + refund.guard_signatures[1:])), "nonce")
    def test_refund_schedule_pinned_to_policy_and_rust(self):
        policy = (HERE.parent.parent / "guard" / "guard_policy.py").read_text()
        self.assertIn("REFUND_UPDATES = 7", policy)
        guarded = (HERE.parent.parent / "satd-vault" / "src" /
                   "guarded.rs").read_text()
        self.assertIn("maturity + 7 * day + (updates - i) as u64 * day", guarded)
        self.assertEqual(fv.REFUND_UPDATES, 7)
        self.assertEqual(fv.initial_refund_locktime(self.plan.terms),
                         self.plan.terms.maturity + 14 * 86_400)


class UnbufferedRefused(unittest.TestCase):
    """The council gate (UNBUFFERED_DECISION.md), attacked.

    Reproduced before the fix, canonical terms: 601 garbage CET
    txids and a garbage refund txid reached state ``funded`` at
    22,222,222 sats, and buffered terms carrying 1,653 of the
    6,393 policy sats (the smallest buffer that still settles in
    602 distinct transactions at a 1,000-sat CET fee) or 100,000
    were accepted whole.  Every one of those is now a terms refusal,
    and the independent verifier refuses the same declarations by
    its own arithmetic.
    """
    def test_zero_shrunken_and_inflated_buffers_refused(self):
        self.assertEqual(policy_buffer(9_000_000, 1_000_000), 6_393)
        for bad in (0, 1, 330, 1_652, 1_653, 6_392, 6_394, 100_000):
            with self.assertRaisesRegex(fv.FundingError, "policy buffer 6393"):
                make_terms(buffer_sats=bad)
        with self.assertRaises(fv.FundingError):
            make_terms(buffer_sats=True)      # a bool is not a buffer
        with self.assertRaises(fv.FundingError):
            make_terms(buffer_sats=-6_393)
        # The default field value cannot smuggle the old form in:
        # terms built with no buffer named are refused, not zeroed.
        with self.assertRaisesRegex(fv.FundingError, "policy buffer"):
            fv.VaultTermsV2(make_terms().vault_id, REAL_USER, REAL_HP,
                            9_000_000, 1_000_000, 1_700_000_000, REAL_VAULT)
    def test_the_amount_follows_collateral_not_a_constant(self):
        # Double the notional and a different price: the restated
        # ceiling arithmetic is the oracle, one satoshi either side
        # is refused, and the canonical 6,393 buys nothing here.
        for p0, mint in ((9_000_000, 2_000_000), (6_123_456, 777_777),
                         (15_000_000, 5_000_000)):
            want = policy_buffer(p0, mint)
            t = make_terms(p0_cents=p0, mint_cents=mint)
            self.assertEqual((t.buffer_sats, fv.policy_buffer_sats(
                t.collateral_sats)), (want, want))
            for bad in (0, want - 1, want + 1, 6_393):
                if bad != want:
                    with self.assertRaisesRegex(fv.FundingError,
                                                "policy buffer"):
                        make_terms(p0_cents=p0, mint_cents=mint,
                                   buffer_sats=bad)
    def test_shrunken_buffer_really_would_have_settled(self):
        # Why exact, not "above zero": at 1,653 sats the buffered
        # form itself is admissible (602 distinct), so a nonzero
        # check would have funded a 25.9%-of-policy buffer.  The
        # coverage form still enumerates it; funding refuses it.
        cets = bc.expected_cets(bc.BufferedTerms(9_000_000, 1_000_000,
                                                 1_653),
                                SCRIPTS, 1_000, H("funding").hex(), 0)
        self.assertEqual(len({c.txid_hex for c in cets}), 602)
        cets = bc.expected_cets(bc.BufferedTerms(9_000_000, 1_000_000,
                                                 1_652),
                                SCRIPTS, 1_000, H("funding").hex(), 0)
        self.assertEqual(len({c.txid_hex for c in cets}), 601)
    def test_independent_verifier_refuses_the_same_downgrades(self):
        p = make_plan(); d = p.declaration()
        vf.verify_funding_tx(p.raw, d)
        for bad in (0, 1_653, 6_392, 6_394, 100_000):
            with self.assertRaisesRegex(vf.FundingTxError,
                                        "policy buffer 6393"):
                vf.verify_funding_tx(p.raw, {**d, "buffer_sats": bad})
        del d["buffer_sats"]      # a declaration that omits it, too
        with self.assertRaisesRegex(vf.FundingTxError, "policy buffer"):
            vf.verify_funding_tx(p.raw, d)
    def test_rate_pinned_to_guard_and_engine(self):
        root = HERE.parent.parent
        guard = (root / "guard" / "buffered_guard.py").read_text()
        engine = (root / "engine" / "token_ledger.py").read_text()
        self.assertIn("STABILITY_FEE_BPS_ANNUAL = 300", guard)
        self.assertIn("STABILITY_FEE_BPS_ANNUAL = 300", engine)
        self.assertIn("BUFFER_DAYS = gp.MATURITY_SECONDS // 86_400", guard)
        self.assertEqual((fv.STABILITY_FEE_BPS_ANNUAL, fv.BUFFER_DAYS,
                          vf.STABILITY_FEE_BPS_ANNUAL, vf.BUFFER_DAYS),
                         (300, 7, 300, 7))
        # The guard signs only the exact amount and the engine refuses
        # an underfunded cycle: the two facts the decision rests on,
        # so a silent policy change there fails here first.
        self.assertIn("cannot guard-sign a zero, shrunken or inflated",
                      guard)
        self.assertIn("underfunds the cycle", engine)


if __name__ == "__main__": unittest.main()

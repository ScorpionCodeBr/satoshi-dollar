"""Funding v2 tests: happy path measured, then attacked.

The injected verifiers are LABELLED TEST DOUBLES: signatures here are
hash tags, and the checkers recompute tags.  That proves the session
gates reject missing, swapped and forged blobs and fail closed with
no verifier at all.  It proves nothing about Schnorr; real guard
adaptor verification is Rust's, still gap item 2.
"""
import hashlib, re, sys, tempfile, unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "coverage"))
import buffered_coverage as bc, combined_coverage as cc
import funding_v2 as fv, verify_funding as vf

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def tag(*parts, n=65):  # test-only signature double
    return (H(*parts) + H(b"x", *parts) + H(b"y", *parts))[:n]

USER, HP = b"\x02" + H("user"), b"\x03" + H("hp")
def make_terms(**kw):
    base = dict(user_pubkey=USER, hp_pubkey=HP, p0_cents=9_000_000,
                mint_cents=1_000_000, created_at=1_700_000_000,
                vault_script=b"\x51\x20" + H("guarded-leaf"))
    base.update(kw)
    vid = kw.get("vault_id") or H(base["user_pubkey"], base["hp_pubkey"],
        *(base[k].to_bytes(8, "big") for k in ("p0_cents","mint_cents","created_at")))
    base["vault_id"] = vid
    return fv.VaultTermsV2(**base)

C = make_terms().collateral_sats  # 11,111,111, Rust's canonical vector
P2TR = lambda s: b"\x51\x20" + H(s)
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
    base = dict(vault_id=plan.terms.vault_id, terms_hash=plan.terms.terms_hash,
        funding_txid_hex=plan.txid_hex, funding_vout=0, entries=ENTRIES,
        cet_txids_hex=tuple(H("cet", k).hex() for k in range(601)),
        refund_txids_hex=(H("refund").hex(),))
    base.update(kw); return fv.BundleEnvelope(**base)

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
        receipt = s.publish(lambda d, e: {"digest": d, "where": "emulated"})
        self.assertIs(s.publish(lambda d, e: self.fail("second publish")), receipt)
        out = s.fund(lambda raw: plan.txid_hex)
        self.assertEqual(s.state, "funded")
        self.assertEqual(out["vault_sats"], 2 * C)
        chk = out["independent_check"]
        self.assertEqual((chk["inputs"], chk["outputs"], chk["fee_sats"]), (2, 4, 2_001))
        # vault vout 0, anchor last, odd satoshi to the user
        tx = vf.parse_tx(plan.raw)
        self.assertEqual(tx["outputs"][0], (2 * C, bytes(plan.terms.vault_script)))
        self.assertEqual(tx["outputs"][-1], (240, bytes.fromhex("51024e73")))
        self.assertEqual(plan.extra_shares, (1_121, 1_120))
    def test_input_listing_order_cannot_change_bytes(self):
        a = make_plan()
        b = fv.FundingPlan(a.terms, tuple(reversed(a.inputs)), a.fee_sats,
                           a.user_change_script, a.hp_change_script)
        self.assertEqual(a.raw, b.raw)
    def test_exact_change_omitted_not_dust(self):
        fee = 2_000; extra = fee + 240
        p = make_plan(fee=fee, extra_user=extra - extra//2, extra_hp=extra//2)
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
        p = make_plan(); cets = tuple(H("cet",k).hex() for k in range(601))
        self.refuse(envelope(p, cet_txids_hex=cets[:600]))
        self.refuse(envelope(p, cet_txids_hex=cets[:600] + cets[:1]))
        self.refuse(envelope(p, refund_txids_hex=()))
        self.refuse(envelope(p, refund_txids_hex=(cets[0],)))

class BuilderAndIndependentVerifier(unittest.TestCase):
    def test_builder_refusals(self):
        # A buffer without committed scripts/fee is refused; the wired
        # form is the Buffered class below (the old blanket refusal is
        # gone because the whole-bundle verifier now exists).
        with self.assertRaisesRegex(fv.FundingError, "settlement"):
            make_terms(buffer_sats=6_393)
        with self.assertRaises(fv.FundingError): make_terms(vault_id=H("edited"))
        with self.assertRaises(fv.FundingError): make_terms(mint_cents=100)  # dust grid
        with self.assertRaises(fv.FundingError): make_plan(extra_user=0)     # short
        with self.assertRaisesRegex(fv.FundingError, "dust"):
            make_plan(fee=2_000, extra_user=1_120 + 330)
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
        self.assertEqual(len(cc.grid_bps()), fv.DISTINCT_CETS)

SCRIPTS = bc.SettlementScripts(P2TR("holder-escrow"), P2TR("hp-leg-escrow"),
                               P2TR("hp-fee"), P2TR("fund"))
def buffered_terms(**kw):
    base = dict(buffer_sats=6_393, settlement_scripts=SCRIPTS, cet_fee_sats=1_000)
    base.update(kw); return make_terms(**base)
def buffered_envelope(plan, **kw):
    # CET bytes from buffered_coverage: the FORM is locked to the Rust
    # vectors in coverage/tests; what is tested here is the wiring --
    # terms, amounts, order, and that tampering is refused.
    t = plan.terms
    cets = bc.expected_cets(bc.BufferedTerms(t.p0_cents, t.mint_cents,
                                             t.buffer_sats),
                            t.settlement_scripts, t.cet_fee_sats,
                            plan.txid_hex, 0)
    base = dict(cet_txs=tuple((c.outcome_index, c.raw) for c in cets),
                cet_txids_hex=tuple(sorted({c.txid_hex for c in cets})))
    base.update(kw); return envelope(plan, **base)

class Buffered(unittest.TestCase):
    def test_terms_gate(self):
        with self.assertRaisesRegex(fv.FundingError, "pre-signed CET"):
            buffered_terms(cet_fee_sats=0)
        with self.assertRaisesRegex(fv.FundingError, "without a buffer"):
            make_terms(settlement_scripts=SCRIPTS, cet_fee_sats=1_000)
        with self.assertRaises(fv.FundingError):
            buffered_terms(buffer_sats=2**63)          # past the supply
        t = buffered_terms()
        self.assertEqual(t.vault_sats, 22_228_615)     # Rust canonical total
        # Scripts and CET fee are inside what both parties sign.
        self.assertNotEqual(t.terms_hash, buffered_terms(cet_fee_sats=1_001).terms_hash)
        other = bc.SettlementScripts(SCRIPTS.holder_escrow, SCRIPTS.hp_leg_escrow,
                                     SCRIPTS.hp_fee, P2TR("other-fund"))
        self.assertNotEqual(t.terms_hash,
                            buffered_terms(settlement_scripts=other).terms_hash)
        self.assertNotEqual(t.terms_hash, make_terms().terms_hash)
    def test_whole_order_buffered(self):
        plan = make_plan(terms=buffered_terms())
        tx = vf.parse_tx(plan.raw)
        self.assertEqual(tx["outputs"][0][0], 22_228_615)   # 2C + buffer, one UTXO
        # Issuer pre-funds the buffer: user change alone shrinks by it.
        self.assertEqual(tx["outputs"][1][0], 500_000 - 1_121 - 6_393)
        self.assertEqual(tx["outputs"][2][0], 400_000 - 1_120)
        s = session(plan)
        env = buffered_envelope(plan)
        summary = s.verify_bundle(env, sigs(plan))
        self.assertEqual((summary["entries"], summary["cet_outcomes"],
                          summary["distinct_cet_transactions"],
                          summary["cet_transactions"], summary["vault_sats"]),
                         (12_663, 603, 602, 602, 22_228_615))
        self.assertEqual(summary["output_shapes"], {2: 1, 4: 1, 5: 601})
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
        # Unchecked contents must not ride the unbuffered label.
        plain = make_plan(); s = session(plain)
        with self.assertRaisesRegex(fv.FundingError, "unbuffered"):
            s.verify_bundle(envelope(plain, cet_txs=env.cet_txs), sigs(plain))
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

if __name__ == "__main__": unittest.main()

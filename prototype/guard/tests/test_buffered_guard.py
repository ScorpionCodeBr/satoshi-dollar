"""Buffered guard policy tests: every refusal is an executed attack.

Oracle discipline: the buffered form is ``coverage/buffered_coverage``
(imported -- its own tests lock it to the Rust vectors) and the Rust
source itself, whose domains, field order and published roll vectors
are parsed or asserted here.  No test recomputes a payout formula and
compares the guard with it; where the guard reimplements one split
(the roll's raw shares, because dust stays in the change instead of
folding to the holder) it is locked to the Rust roll vectors and to
the imported form wherever no dust folds.  Transaction bytes are
read back with the funding verifier's parser, which imports nothing
from the guard.  Keeper-side builders below construct honest
requests; attacks mutate them the way a colluding pair or a diverting
keeper would.  Bundle adaptor signatures are labelled synthetic bytes
(structural completeness and the 603 CET bytes are real); the 12,663
signature cryptographic bundle is ``coverage/guard_crypto.py``'s
measured run and is deliberately not re-run here.

Run: python3 -m unittest prototype.guard.tests.test_buffered_guard
or discover -s prototype/guard/tests.  Pure-Python BIP 340: slow.
"""

import copy
import hashlib
import re
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent, _HERE.parent.parent / "coverage",
           _HERE.parent.parent / "funding",
           _HERE.parent.parent / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import buffered_guard as bg  # noqa: E402
import emulation  # noqa: E402
import guard_policy as gp  # noqa: E402
import taproot_scripts  # noqa: E402
import verify_funding as vf  # noqa: E402

ROOT = _HERE.parent.parent.parent
BUFFERED_RS = (ROOT / "prototype/satd-vault/src/buffered.rs").read_text()
GUARDED_RS = (ROOT / "prototype/satd-vault/src/guarded.rs").read_text()

CREATED = emulation.CREATED
DAY = 86_400
MATURITY = CREATED + 7 * DAY
P0, MINT, FEE = 9_000_000, 1_000_000, 1_000     # the Rust fixture and fee
C = MINT * 10**8 // P0                          # 11,111,111
BUFFER = 6_393                                  # asserted in buffered.rs
TOTAL = 22_228_615                              # asserted in buffered.rs
FUNDING = hashlib.sha256(b"buffered-funding").hexdigest()
WORLD = emulation.TestWorld()
SET_ID = bg.rust_guard_set_id(WORLD.guard_xonly, WORLD.tier_pubkeys["normal"])
FUND_SCRIPT = taproot_scripts.p2tr_script(
    bip340.pubkey_from_secret((40).to_bytes(32, "big")))


def _secret(n):
    return n.to_bytes(32, "big")


def make_guard(tmp, guard_id=1, fund_script=FUND_SCRIPT):
    return bg.BufferedGuardNode(
        guard_id, WORLD.guard_secrets[guard_id],
        Path(tmp) / f"guard-{guard_id}.json",
        guard_xonly=WORLD.guard_xonly, tier_pubkeys=WORLD.tier_pubkeys,
        chain_observer_xonly=WORLD.chain_observer,
        burn_observer_xonly=WORLD.burn_observer, fund_script=fund_script)


def setup_request(*, user=41, hp=42, p0=P0, mint=MINT, created=CREATED,
                  fee=FEE, signed_buffer=None, p0_secret=None,
                  entry_price=None):
    user_pk = bip340.compressed_pubkey(_secret(user))
    hp_pk = bip340.compressed_pubkey(_secret(hp))
    terms = gp.derive_terms(user_pk, hp_pk, p0, mint, created)
    buffer = bc.stability_buffer_sats(terms["collateral_sats"], 300, 7)
    fallback = terms["maturity"] + 180 * DAY
    message = bg.p0_message_buffered(
        SET_ID, terms, buffer if signed_buffer is None else signed_buffer,
        created)
    return {
        "terms": terms, "buffer_sats": buffer,
        "scripts": {
            "vault": taproot_scripts.vault_script(
                WORLD.guard_xonly, user_pk, hp_pk).hex(),
            "holder_escrow": taproot_scripts.escrow_script(
                WORLD.guard_xonly, user_pk, fallback).hex(),
            "hp_leg_escrow": taproot_scripts.escrow_script(
                WORLD.guard_xonly, hp_pk, fallback).hex(),
            "hp_fee": taproot_scripts.hp_payout_script(hp_pk).hex(),
            "fund": FUND_SCRIPT.hex()},
        "cet_fee_sats": fee, "refund_updates": 7,
        "escrow_fallback_locktime": fallback,
        "entry_attestation": WORLD.attestation(
            terms["vault_id"], "entry",
            p0 if entry_price is None else entry_price, created),
        "buffered_p0": {
            "p0_cents": p0, "window_end": created,
            "signature": bip340.schnorr_sign(
                p0_secret or WORLD.tier_secrets["normal"], message).hex()},
    }


def cet_txs(setup, txid=FUNDING, vout=0):
    terms, s = setup["terms"], setup["scripts"]
    cets = bc.expected_cets(
        bc.BufferedTerms(terms["p0_cents"], terms["mint_cents"],
                         setup["buffer_sats"]),
        bc.SettlementScripts(bytes.fromhex(s["holder_escrow"]),
                             bytes.fromhex(s["hp_leg_escrow"]),
                             bytes.fromhex(s["hp_fee"]),
                             bytes.fromhex(s["fund"])),
        setup["cet_fee_sats"], txid, vout)
    return [(c.outcome_index, c.raw) for c in cets]


def bundle_request(setup, txid=FUNDING, vout=0):
    return {"vault_id": setup["terms"]["vault_id"],
            "entries": WORLD.bundle_entries(setup["terms"]["vault_id"]),
            "cet_txs": cet_txs(setup, txid, vout),
            "funding_txid": txid, "funding_vout": vout}


SETUP = setup_request()
VAULT = SETUP["terms"]["vault_id"]
BUNDLE = bundle_request(SETUP)


def funded_guard(tmp, guard_id=1):
    guard = make_guard(tmp, guard_id)
    assert guard.buffered_setup_terms(SETUP, now=CREATED + 60)["signed"]
    assert guard.buffered_setup_bundle(BUNDLE, now=CREATED + 120)["signed"]
    return guard


def refund_request(slot, price, now, *, fee=FEE, outputs=None):
    clamped = min(price, (P0 * 80_000 + 5_000) // 10_000)
    payout = bc.payout_at_price(bc.BufferedTerms(P0, MINT, BUFFER),
                                clamped, fee + bc.ANCHOR_SATS)
    return {"vault_id": VAULT, "slot": slot,
            "attestation": WORLD.price_attestation(VAULT, price, now),
            "fee_sats": fee,
            "outputs": outputs if outputs is not None else {
                "holder_escrow_sats": payout.holder_sats,
                "hp_leg_escrow_sats": payout.hp_leg_sats,
                "hp_fee_sats": payout.hp_fee_sats,
                "fund_sats": payout.fund_sats, "anchor_sats": 240,
                "dust_folded_sats": payout.dust_folded_sats,
                "shortfall_sats": payout.shortfall_sats},
            "locktime": gp.refund_schedule(MATURITY)[slot]}


def roll_request(price, now, *, fee=FEE, change=500_000, user=43, hp=44,
                 topup_sats=None, mutate_tx=None, new_p0=None,
                 cet_txid=None, entries=None, setup_kwargs=None):
    """Honest keeper roll; attacks pass one mutation at a time."""
    new_setup = setup_request(user=user, hp=hp, p0=new_p0 or price,
                              created=now // 60 * 60,
                              **(setup_kwargs or {}))
    new = new_setup["terms"]
    shares = bg.roll_shares(SETUP["terms"], BUFFER, price)
    paid, dust = {}, 0
    for name in ("hp_leg_sats", "hp_fee_sats", "fund_sats"):
        value = shares[name]
        if 0 < value <= 330:
            dust += value
            value = 0
        paid[name] = value
    new_total = 2 * new["collateral_sats"] + new_setup["buffer_sats"]
    needed = new_total + sum(paid.values()) + fee - TOTAL
    total_topup = needed + change if topup_sats is None else topup_sats
    script = new_setup["scripts"]["hp_fee"]
    topups = [{"txid": hashlib.sha256(b"topup-1").hexdigest(), "vout": 1,
               "sats": total_topup // 2, "script": script},
              {"txid": hashlib.sha256(b"topup-2").hexdigest(), "vout": 0,
               "sats": total_topup - total_topup // 2, "script": script}]
    outputs = [(new_total, bytes.fromhex(new_setup["scripts"]["vault"]))]
    for name, key in (("hp_leg_sats", "hp_leg_escrow"),
                      ("hp_fee_sats", "hp_fee"), ("fund_sats", "fund")):
        if paid[name]:
            outputs.append((paid[name],
                            bytes.fromhex(SETUP["scripts"][key])))
    actual_change = total_topup - needed
    if actual_change > 0:
        outputs.append((actual_change, bytes.fromhex(script)))
    if mutate_tx:
        outputs = mutate_tx(outputs, new_setup)
    inputs = [(FUNDING, 0)] + [(t["txid"], t["vout"]) for t in topups]
    raw, txid = bg.roll_transaction(inputs, outputs)
    return {"old_vault_id": VAULT,
            "price_attestation": WORLD.price_attestation(VAULT, price, now),
            "new_setup": new_setup,
            "new_bundle_entries": entries if entries is not None
            else WORLD.bundle_entries(new["vault_id"]),
            "new_cet_txs": cet_txs(new_setup, cet_txid or txid, 0),
            "topups": topups, "fee_sats": fee, "roll_tx_hex": raw.hex()}


class RustOracle(unittest.TestCase):
    def test_messages_and_constants_pinned_to_rust(self):
        for domain in ("SATD-P0-ATTESTATION-v2-BUFFERED",
                       "SATD-DLC-OUTCOME-v2-BUFFERED"):
            self.assertIn(f'b"{domain}"', BUFFERED_RS)
        self.assertIn('b"SATD-GUARD-SET-v2"', GUARDED_RS)
        self.assertIn("P0_MAX_AGE_SECONDS: u64 = 600", GUARDED_RS)
        # Field order in the Rust bodies, not just the domains.
        p0 = BUFFERED_RS.split("SATD-P0-ATTESTATION-v2-BUFFERED")[1] \
            .split("}")[0]
        order = [p0.index(t) for t in (
            "set.set_id()", "user_pubkey", "hp_pubkey", "mint_cents",
            "p0_cents", "buffer_sats", "FUND_SHARE_STABILITY_BPS",
            "window_end", "created_at")]
        self.assertEqual(order, sorted(order))
        out = BUFFERED_RS.split("SATD-DLC-OUTCOME-v2-BUFFERED")[1] \
            .split("finalize")[0]
        order = [out.index(t) for t in (
            "vault_id", "set.set_id()", "buffer_sats", "o.index",
            "o.kind", "o.price_bps")]
        self.assertEqual(order, sorted(order))
        self.assertIn("assert_eq!(buffer, 6_393)", BUFFERED_RS)
        self.assertIn("assert_eq!(bt.total_sats(), 22_228_615)", BUFFERED_RS)
        for path in ("prototype/engine/token_ledger.py",
                     "prototype/cli/ledger.py"):
            self.assertIn("STABILITY_FEE_BPS_ANNUAL = 300",
                          (ROOT / path).read_text())
        self.assertEqual((bg.STABILITY_FEE_BPS_ANNUAL, bg.BUFFER_DAYS,
                          bg.P0_MAX_AGE_SECONDS), (300, 7, 600))

    def test_roll_shares_locked_to_rust_vectors_and_oracle(self):
        flat = re.sub(r"\s+", " ", BUFFERED_RS)
        self.assertIn("(12_121_212, 5_115, 1_278, 20_207_832)", flat)
        self.assertIn("(0, 1_164, 0, 290)", flat)
        up = bg.roll_shares(SETUP["terms"], BUFFER, 9_900_000)
        self.assertEqual((up["hp_leg_sats"], up["hp_fee_sats"],
                          up["fund_sats"], up["holder_sats"]),
                         (12_121_212, 5_115, 1_278, 10_101_010))
        c2 = 10_101_010
        self.assertEqual(2 * c2 + bc.stability_buffer_sats(c2, 300, 7),
                         20_207_832)
        low = bg.roll_shares(SETUP["terms"], BUFFER, 4_499_000)
        # Raw: the 290-sat fund share is the dust Rust reports in change.
        self.assertEqual((low["hp_leg_sats"], low["hp_fee_sats"],
                          low["fund_sats"], low["shortfall_sats"]),
                         (0, 1_164, 290, 0))
        bt = bc.BufferedTerms(P0, MINT, BUFFER)
        for price in range(4_600_000, 72_000_001, 913_771):
            shares = bg.roll_shares(SETUP["terms"], BUFFER, price)
            payout = bc.payout_at_price(bt, price, 0)
            if payout.dust_folded_sats == 0:
                self.assertEqual(
                    (shares["holder_sats"], shares["hp_leg_sats"],
                     shares["hp_fee_sats"], shares["fund_sats"]),
                    (payout.holder_sats, payout.hp_leg_sats,
                     payout.hp_fee_sats, payout.fund_sats), price)
            self.assertEqual(sum(shares[k] for k in shares
                                 if k != "shortfall_sats"), TOTAL)

    def test_outcome_message_moves_with_the_buffer(self):
        import combined_coverage as cc
        outcome = cc.outcomes()[300]
        self.assertNotEqual(
            bg.outcome_message_buffered(SET_ID, VAULT, BUFFER, outcome),
            bg.outcome_message_buffered(SET_ID, VAULT, BUFFER - 1, outcome))


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.guard = make_guard(self.tmp)

    def refuse(self, request, reason):
        result = self.guard.buffered_setup_terms(request, now=CREATED + 60)
        self.assertFalse(result["signed"], result)
        self.assertEqual(result["reason"], reason, result)

    def test_honest_setup_signs_the_buffered_form(self):
        result = self.guard.buffered_setup_terms(SETUP, now=CREATED + 60)
        self.assertTrue(result["signed"], result)
        body = result["statement"]["body"]
        self.assertEqual((body["buffer_sats"], body["total_sats"],
                          body["distinct_cet_transactions"]),
                         (BUFFER, TOTAL, 602))
        self.assertTrue(bip340.schnorr_verify(
            WORLD.guard_xonly[0], gp.statement_digest(result["statement"]),
            bytes.fromhex(result["signature"])))
        # Replay and a second form under one vault id are both refused.
        self.refuse(SETUP, "vault_already_approved")

    def test_buffer_is_policy_not_a_request_parameter(self):
        for buffer in (0, BUFFER - 1, BUFFER + 1, 10 * BUFFER):
            request = copy.deepcopy(SETUP)
            request["buffer_sats"] = buffer
            self.refuse(request, "buffer_out_of_policy")

    def test_buffer_must_be_inside_the_oracle_signature(self):
        # Signed over another buffer; signed by the wrong tier key;
        # a window that is not the v3 entry's.  None replays.
        self.refuse(setup_request(signed_buffer=BUFFER - 1),
                    "buffered_p0_refused")
        self.refuse(setup_request(p0_secret=WORLD.tier_secrets["stress"]),
                    "buffered_p0_refused")
        request = copy.deepcopy(SETUP)
        request["buffered_p0"]["window_end"] = CREATED - 60
        self.refuse(request, "buffered_p0_refused")
        self.refuse(setup_request(entry_price=P0 + 1), "entry_price_refused")

    def test_escrows_and_fund_are_not_requester_addresses(self):
        pair = SETUP["scripts"]["hp_fee"]
        for key in ("holder_escrow", "hp_leg_escrow", "fund", "vault"):
            request = copy.deepcopy(SETUP)
            request["scripts"][key] = pair
            self.refuse(request, "scripts_do_not_rederive")

    def test_fee_that_eats_the_buffer_is_refused_at_setup(self):
        # 8,760 sats is 20 sats/vB at 438 vB and far under the 25 bps
        # cap -- and it collapses the floor into tail-low.  The anchor
        # and CPFP are the fee-market path, not a fat pre-signed fee.
        self.refuse(setup_request(fee=8_760), "buffered_form_inadmissible")
        self.refuse(setup_request(fee=TOTAL // 100), "fee_out_of_policy")

    def test_guards_pinning_different_funds_diverge(self):
        other = make_guard(tempfile.mkdtemp(), fund_script=taproot_scripts
                           .p2tr_script(bip340.pubkey_from_secret(
                               _secret(41))))
        self.assertNotEqual(other.policy_set_id, self.guard.policy_set_id)
        result = other.buffered_setup_terms(SETUP, now=CREATED + 60)
        self.assertEqual(result["reason"], "scripts_do_not_rederive")


class Bundle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.guard = make_guard(self.tmp)
        assert self.guard.buffered_setup_terms(
            SETUP, now=CREATED + 60)["signed"]

    def test_attacks_refused_then_the_whole_bundle_signs(self):
        guard = self.guard
        # One satoshi of fund share moved to the HP fee in one CET,
        # conservation intact.
        cets = list(BUNDLE["cet_txs"])
        index, raw = cets[300]
        parsed = vf.parse_tx(raw)
        outputs = list(parsed["outputs"])
        outputs[2] = (outputs[2][0] + 1, outputs[2][1])
        outputs[3] = (outputs[3][0] - 1, outputs[3][1])
        diverted, _ = bg.roll_transaction([(FUNDING, 0)], outputs)
        cets[300] = (index, diverted)
        for request in (
                {**BUNDLE, "cet_txs": cets},                  # buffer diverted
                {**BUNDLE, "cet_txs": BUNDLE["cet_txs"][1:]},  # no tail-low
                {**BUNDLE, "cet_txs": cet_txs(
                    SETUP, hashlib.sha256(b"elsewhere").hexdigest())},
                {**BUNDLE, "entries": BUNDLE["entries"][:-603]},
                {**BUNDLE, "entries": BUNDLE["entries"][:-1]}):
            result = guard.buffered_setup_bundle(request, now=CREATED + 120)
            self.assertEqual(result["reason"], "bundle_refused", result)
        result = guard.buffered_setup_bundle(BUNDLE, now=CREATED + 120)
        self.assertTrue(result["signed"], result)
        body = result["statement"]["body"]
        self.assertEqual((body["cet_outcomes"],
                          body["distinct_cet_transactions"],
                          body["vault_sats"], body["entries"],
                          body["output_shapes"]),
                         (603, 602, TOTAL, 12_663,
                          {"2": 1, "4": 1, "5": 601}))

    def test_funding_outpoint_funds_one_vault(self):
        assert self.guard.buffered_setup_bundle(
            BUNDLE, now=CREATED + 120)["signed"]
        other = setup_request(user=45, hp=46)
        assert self.guard.buffered_setup_terms(
            other, now=CREATED + 180)["signed"]
        result = self.guard.buffered_setup_bundle(
            bundle_request(other), now=CREATED + 240)   # same outpoint
        self.assertEqual(result["reason"], "bundle_refused")
        self.assertIn("already funds", result["detail"])


class Refund(unittest.TestCase):
    def test_exact_slots_and_the_clamp_only_above(self):
        guard = funded_guard(tempfile.mkdtemp())
        # A future slot today, and one satoshi better for the HP fee.
        result = guard.buffered_refund_update(
            refund_request(1, 9_873_211, CREATED + 3600),
            now=CREATED + 3600)
        self.assertEqual(result["reason"], "refund_slot_not_due")
        honest = refund_request(1, 9_873_211, CREATED + DAY)
        stolen = copy.deepcopy(honest)
        stolen["outputs"]["hp_fee_sats"] += 1
        stolen["outputs"]["fund_sats"] -= 1
        self.assertEqual(guard.buffered_refund_update(
            stolen, now=CREATED + DAY)["reason"], "refund_split_mismatch")
        tampered = copy.deepcopy(honest)
        tampered["attestation"]["price_usd_cents"] += 1
        self.assertEqual(guard.buffered_refund_update(
            tampered, now=CREATED + DAY)["reason"], "attestation_refused")
        self.assertTrue(guard.buffered_refund_update(
            honest, now=CREATED + DAY)["signed"])
        # Below the floor the exact price stands: the buffer is
        # subordinated, not paid out by a clamp up to 0.5x.
        crash = refund_request(2, 4_499_500, CREATED + 2 * DAY)
        floor = bc.payout_at_price(bc.BufferedTerms(P0, MINT, BUFFER),
                                   4_500_000, FEE + 240)
        self.assertGreater(crash["outputs"]["holder_escrow_sats"],
                           floor.holder_sats)
        self.assertTrue(guard.buffered_refund_update(
            crash, now=CREATED + 2 * DAY)["signed"])
        # At 16x only the 8.0x clamp signs; the exact split is refused.
        exact = bc.payout_at_price(bc.BufferedTerms(P0, MINT, BUFFER),
                                   16 * P0, FEE + 240)
        request = refund_request(3, 16 * P0, CREATED + 3 * DAY)
        request["outputs"]["holder_escrow_sats"] = exact.holder_sats
        self.assertEqual(guard.buffered_refund_update(
            request, now=CREATED + 3 * DAY)["reason"],
            "refund_split_mismatch")
        self.assertTrue(guard.buffered_refund_update(
            refund_request(3, 16 * P0, CREATED + 3 * DAY),
            now=CREATED + 3 * DAY)["signed"])


class Roll(unittest.TestCase):
    PRICE = 9_873_211          # attested to the cent, no scenario constant

    def test_attacks_refused_then_the_multi_input_roll_signs(self):
        guard = funded_guard(tempfile.mkdtemp())
        now = MATURITY
        honest = roll_request(self.PRICE, now)
        attacks = []
        # The successor's buffer moved to the change.
        def steal_buffer(outputs, new_setup):
            buffer = new_setup["buffer_sats"]
            outputs[0] = (outputs[0][0] - buffer, outputs[0][1])
            outputs[-1] = (outputs[-1][0] + buffer, outputs[-1][1])
            return outputs
        attacks.append((roll_request(self.PRICE, now,
                                     mutate_tx=steal_buffer),
                        "roll_transaction_mismatch"))
        # Change to the fund instead of the funder of record.
        def change_to_fund(outputs, _new):
            outputs[-1] = (outputs[-1][0], FUND_SCRIPT)
            return outputs
        attacks.append((roll_request(self.PRICE, now,
                                     mutate_tx=change_to_fund),
                        "roll_transaction_mismatch"))
        # Successor CETs built for another funding than this roll.
        attacks.append((roll_request(
            self.PRICE, now,
            cet_txid=hashlib.sha256(b"not-the-roll").hexdigest()),
            "bundle_refused"))
        # Successor without its whole bundle, and without the buffer
        # inside its entry signature.
        attacks.append((roll_request(
            self.PRICE, now,
            entries=WORLD.bundle_entries(
                honest["new_setup"]["terms"]["vault_id"])[:-603]),
            "bundle_refused"))
        attacks.append((roll_request(
            self.PRICE, now, setup_kwargs={"signed_buffer": 1}),
            "buffered_p0_refused"))
        # A scenario-constant successor price, not the attested one.
        attacks.append((roll_request(self.PRICE, now, new_p0=9_900_000),
                        "roll_entry_not_attested"))
        # One satoshi underfunded; dust change; a fat fee.
        needed = sum(t["sats"] for t in honest["topups"]) - 500_000
        attacks.append((roll_request(self.PRICE, now,
                                     topup_sats=needed - 1),
                        "topup_underfunds_roll"))
        attacks.append((roll_request(self.PRICE, now,
                                     topup_sats=needed + 330), "dust_change"))
        attacks.append((roll_request(self.PRICE, now, fee=TOTAL // 50),
                        "fee_out_of_policy"))
        for request, reason in attacks:
            result = guard.buffered_cooperative_roll(request, now=now)
            self.assertEqual(result["reason"], reason, result)
        # Repeated top-up, the vault as its own top-up, tampered price.
        repeated = copy.deepcopy(honest)
        repeated["topups"][1]["txid"] = repeated["topups"][0]["txid"]
        repeated["topups"][1]["vout"] = repeated["topups"][0]["vout"]
        itself = copy.deepcopy(honest)
        itself["topups"][0].update(txid=FUNDING, vout=0)
        tampered = copy.deepcopy(honest)
        tampered["price_attestation"]["price_usd_cents"] += 1
        # Adversarial bounds: a crash is not a refusal.  A vout past
        # u32, sats past the money supply, a non-P2TR and a dust
        # top-up are all refused by name.
        huge_vout = copy.deepcopy(honest)
        huge_vout["topups"][0]["vout"] = 2**32
        huge_sats = copy.deepcopy(honest)
        huge_sats["topups"][0]["sats"] = 2**70
        not_p2tr = copy.deepcopy(honest)
        not_p2tr["topups"][0]["script"] = "0014" + "00" * 32
        dust_topup = copy.deepcopy(honest)
        dust_topup["topups"][0]["sats"] = 330
        for request, reason in ((repeated, "topup_repeats_outpoint"),
                                (itself, "topup_repeats_outpoint"),
                                (huge_vout, "malformed_request"),
                                (huge_sats, "malformed_request"),
                                (not_p2tr, "bad_topup_input"),
                                (dust_topup, "bad_topup_input"),
                                (tampered, "attestation_refused")):
            self.assertEqual(guard.buffered_cooperative_roll(
                request, now=now)["reason"], reason)
        result = guard.buffered_cooperative_roll(honest, now=now)
        self.assertTrue(result["signed"], result)
        body = result["statement"]["body"]
        self.assertEqual(body["attested_price_cents"], self.PRICE)
        # Amounts judged against the imported form and the bytes.
        payout = bc.payout_at_price(bc.BufferedTerms(P0, MINT, BUFFER),
                                    self.PRICE, 0)
        self.assertEqual(payout.dust_folded_sats, 0)
        amounts = body["amounts"]
        self.assertEqual((amounts["hp_leg_sats"], amounts["hp_fee_sats"],
                          amounts["fund_sats"], amounts["change_sats"]),
                         (payout.hp_leg_sats, payout.hp_fee_sats,
                          payout.fund_sats, 500_000))
        tx = vf.parse_tx(bytes.fromhex(body["roll_tx_hex"]))
        self.assertEqual(len(tx["inputs"]), 3)
        self.assertEqual(tx["inputs"][0]["txid"], FUNDING)
        self.assertEqual(sum(v for v, _ in tx["outputs"]) + FEE,
                         TOTAL + amounts["topup_sats"])
        self.assertEqual(tx["outputs"][0][0], amounts["new_vault_sats"])
        self.assertEqual(amounts["new_vault_sats"],
                         2 * payout.holder_sats + amounts["new_buffer_sats"])
        record = guard.snapshot()["vaults"][body["new_vault_id"]]
        self.assertEqual(record["funding"],
                         {"txid": body["roll_txid"], "vout": 0})
        self.assertIsNotNone(record["bundle_digest"])
        # Spent is spent, across a restart too.
        again = guard.buffered_cooperative_roll(honest, now=now)
        self.assertEqual(again["reason"], "vault_already_spent")

    def test_not_due_short_and_above_the_clamp(self):
        guard = funded_guard(tempfile.mkdtemp())
        early = roll_request(self.PRICE, CREATED + DAY)
        self.assertEqual(guard.buffered_cooperative_roll(
            early, now=CREATED + DAY)["reason"], "roll_not_due")
        crash = roll_request(3_600_000, MATURITY)
        self.assertEqual(guard.buffered_cooperative_roll(
            crash, now=MATURITY)["reason"], "holder_short")
        moon = roll_request(16 * P0, MATURITY)
        self.assertEqual(guard.buffered_cooperative_roll(
            moon, now=MATURITY)["reason"], "roll_outside_committed_range")

    def test_below_the_floor_the_buffer_closes_the_roll(self):
        # The Rust 0.4999x vector, live: holder owed past 2C, the
        # buffer covers it, the 290-sat dust fund share stays in the
        # change and is reported, the fee is still exact.
        guard = funded_guard(tempfile.mkdtemp())
        result = guard.buffered_cooperative_roll(
            roll_request(4_499_000, MATURITY), now=MATURITY)
        self.assertTrue(result["signed"], result)
        amounts = result["statement"]["body"]["amounts"]
        self.assertEqual((amounts["hp_leg_sats"], amounts["hp_fee_sats"],
                          amounts["fund_sats"],
                          amounts["dust_to_change_sats"]),
                         (0, 1_164, 0, 290))
        tx = vf.parse_tx(bytes.fromhex(
            result["statement"]["body"]["roll_tx_hex"]))
        self.assertEqual(sum(v for v, _ in tx["outputs"]) + FEE,
                         TOTAL + amounts["topup_sats"])


class FormsAndThreshold(unittest.TestCase):
    def test_no_act_runs_on_the_other_form(self):
        tmp = tempfile.mkdtemp()
        guard = funded_guard(tmp)
        result = guard.refund_update(
            {"vault_id": VAULT, "slot": 1, "attestation": {},
             "fee_sats": FEE, "outputs": {}, "locktime": 0},
            now=CREATED + DAY)
        # Retired at the guard (2026-12-18): this used to be a form
        # mismatch, and the line below it asserted the policy node
        # *signed* an unbuffered setup -- the downgrade itself, in a
        # test.  Now the act is refused before the vault is read, and
        # the only unbuffered vault that can be in this state is one
        # approved before the retirement, which the buffered acts
        # still refuse as a mismatch.
        self.assertEqual(result["reason"], "unbuffered_form_retired")
        plain = WORLD.setup_request(user=47, hp=48)
        refused = guard.setup_terms(plain, now=CREATED + 60)
        self.assertFalse(refused["signed"])
        self.assertEqual(refused["reason"], "unbuffered_form_retired")
        legacy = WORLD.guard(1, Path(tmp) / "guard-1.json")
        assert legacy.setup_terms(plain, now=CREATED + 60)["signed"]
        result = guard.buffered_refund_update(
            {**refund_request(1, P0, CREATED + DAY),
             "vault_id": plain["terms"]["vault_id"]}, now=CREATED + DAY)
        self.assertEqual(result["reason"], "vault_form_mismatch")

    def test_five_of_seven_over_one_statement(self):
        tmp = tempfile.mkdtemp()
        request = roll_request(9_873_211, MATURITY)
        signed = []
        for guard_id in range(1, 8):
            guard = funded_guard(tmp, guard_id)
            if guard_id <= 5:      # two guards offline still completes
                result = guard.buffered_cooperative_roll(request,
                                                         now=MATURITY)
                self.assertTrue(result["signed"], result)
                signed.append(result)
        statements = {gp.statement_digest(r["statement"]) for r in signed}
        self.assertEqual(len(statements), 1)
        for result in signed:
            self.assertTrue(bip340.schnorr_verify(
                WORLD.guard_xonly[result["guard_id"] - 1],
                gp.statement_digest(result["statement"]),
                bytes.fromhex(result["signature"])))


if __name__ == "__main__":
    unittest.main()

"""Buffered escrow tests: both legs, BULL2 evidence, executed attacks.

Oracle discipline: escrow amounts and txids are read back from the
committed CET bytes with the funding verifier's parser, not from a
payout formula; the keeper-side builder below computes pools with
``fractions.Fraction`` and splits them with the bridge's
``allocate_pro_rata``, which imports nothing from the guard, so the
guard matching the builder is two implementations agreeing; BULL2
supply and the redeem fee are parsed out of the engine source.
Evidence helpers from the guard are used only to sign what the
observer signs -- the format is the thing under test, and attacks
mutate vault, leg, amount, nonce, observer and timing around it.

Run: python3 -m unittest discover -s prototype/guard/tests
Pure-Python BIP 340: slow.
"""

import copy
import hashlib
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "bridge",
           _HERE.parent.parent / "coverage",
           _HERE.parent.parent / "funding",
           _HERE.parent.parent / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import bridge as bridge_mod  # noqa: E402
import buffered_guard as bg  # noqa: E402
import guard_policy as gp  # noqa: E402
import taproot_scripts  # noqa: E402
import test_buffered_guard as fx  # noqa: E402

ROOT = _HERE.parent.parent.parent
WORLD, SETUP, VAULT = fx.WORLD, fx.SETUP, fx.VAULT
CREATED, DAY, MATURITY, MINT = fx.CREATED, fx.DAY, fx.MATURITY, fx.MINT
FALLBACK = SETUP["escrow_fallback_locktime"]
NOW = MATURITY + DAY


def _account(n):
    return bip340.pubkey_from_secret(n.to_bytes(32, "big")).hex()


def _destination(n):
    return taproot_scripts.p2tr_script(
        bip340.pubkey_from_secret(n.to_bytes(32, "big"))).hex()


def cet_facts(index, bundle=fx.BUNDLE, setup=SETUP):
    """Txid and escrow amounts read from the committed bytes."""
    raw = dict(bundle["cet_txs"])[index]
    tx = fx.vf.parse_tx(raw)
    amounts = {s.hex(): v for v, s in tx["outputs"]}
    return {
        "txid": hashlib.sha256(hashlib.sha256(raw).digest())
        .digest()[::-1].hex(),
        "holder": amounts.get(setup["scripts"]["holder_escrow"], 0),
        "hp_leg": amounts.get(setup["scripts"]["hp_leg_escrow"], 0),
        "outputs": tx["outputs"]}


def settlement(vault_id, source, txid, holder, hp_leg, obligation, *,
               confirmations=6, secret=None):
    fields = {"vault_id": vault_id, "source": source, "txid": txid,
              "confirmations": confirmations,
              "holder_escrow_sats": holder, "hp_leg_escrow_sats": hp_leg,
              "obligation_cents": obligation}
    return {**fields, "signature": bip340.schnorr_sign(
        secret or WORLD.chain_secret,
        bg.buffered_settlement_evidence_digest(fields)).hex()}


def cet_settlement(index=300, obligation=MINT, **kwargs):
    facts = cet_facts(index)
    return settlement(VAULT, {"kind": "cet", "outcome_index": index},
                      kwargs.pop("txid", facts["txid"]),
                      kwargs.pop("holder", facts["holder"]),
                      kwargs.pop("hp_leg", facts["hp_leg"]),
                      obligation, **kwargs), facts


def burn(guard, vault_id, leg, account, nonce, amount, *, destination=70,
         secret=None, signed_leg=None, signed_vault=None):
    """One observer-signed burn; attacks sign another leg or vault."""
    record = guard.snapshot()["vaults"][signed_vault or vault_id]
    escrow = record["escrow"]
    state = escrow["legs"][signed_leg or leg]
    fields = bg.buffered_burn_evidence_fields(
        leg=signed_leg or leg, vault_id=signed_vault or vault_id,
        settlement_txid=escrow["txid"],
        escrow_vout=state["outpoint"]["vout"],
        escrow_script=state["script"], account=_account(account),
        nonce=nonce, amount=amount,
        destination_script=_destination(destination))
    return {"account": _account(account), "nonce": nonce,
            "destination_script": _destination(destination),
            bg.ESCROW_LEGS[leg]["amount_field"]: amount,
            "signature": bip340.schnorr_sign(
                secret or WORLD.burn_secret,
                bg.buffered_burn_evidence_digest(fields)).hex()}


def distribution(guard, vault_id, leg, burns, *, fee=5_080):
    """Keeper request, arithmetic independent of the guard's.

    Pool by exact fractions over the leg as settled; split by the
    bridge allocator.  The closing dust fold is the one policy rule
    restated here, because a keeper must know it to build at all.
    """
    state = guard.snapshot()["vaults"][vault_id]["escrow"]["legs"][leg]
    field = bg.ESCROW_LEGS[leg]["amount_field"]
    fee_bps = 10 if leg == "holder" else 0
    gross = sum(b[field] for b in burns)
    entitled = int(Fraction(
        state["total_sats"] * (state["gross_burned"] + gross)
        * (10_000 - fee_bps), state["denominator"] * 10_000))
    pool = entitled - state["paid_sats"]
    change = state["current_sats"] - pool
    if gross == state["remaining_gross"] and 0 < change <= 330:
        pool, change = pool + change, 0
    claims = [(f"{b['account']}:{b['nonce']}", b[field]) for b in burns]
    shares = bridge_mod.allocate_pro_rata(pool, gross, claims) \
        if pool > 0 else {n: 0 for n, _ in claims}
    scripts = {f"{b['account']}:{b['nonce']}": b["destination_script"]
               for b in burns}
    return {"vault_id": vault_id, "leg": leg, "burns": list(burns),
            "outputs": [{"nullifier": n, "script": scripts[n],
                         "sats": shares[n]} for n in sorted(shares)],
            "change_sats": change, "fee_sats": fee,
            "fee_input_sats": fee}


class PureRules(unittest.TestCase):
    def test_bull2_supply_and_fee_pinned_to_the_engine(self):
        engine = (ROOT / "prototype/engine/token_ledger.py").read_text()
        self.assertIn('"bull2_issued_units": mint_cents', engine)
        self.assertIn("REDEEM_FEE_BPS = 10", engine)
        self.assertEqual(bg.ESCROW_LEGS["holder"]["fee_bps"], 10)
        self.assertEqual(bg.ESCROW_LEGS["hp_leg"]["fee_bps"], 0)

    def test_splitting_a_burn_dodges_no_fee_and_no_rounding(self):
        # A per-burn floored cents fee at 10 bps: 999 cents pay 0,
        # so a million cents in 999-cent pieces pay nothing -- the
        # dodge the engine and the unbuffered guard closed by
        # ceiling in cents, executed in test_guard_policy.  The
        # cumulative rational here needs neither rounding: it
        # charges the same satoshis however the burns are grouped,
        # to the closing satoshi.
        self.assertEqual(999 * 10 // 10_000, 0)
        escrow, obligation = 5_569_479, 1_000_000
        whole = bg.cumulative_entitlement(escrow, obligation,
                                          obligation, 10)
        self.assertEqual((whole, escrow - whole), (5_563_909, 5_570))
        paid, cumulative = 0, 0
        while cumulative < obligation:
            piece = min(999, obligation - cumulative)
            cumulative += piece
            pool = bg.cumulative_entitlement(
                escrow, obligation, cumulative, 10) - paid
            self.assertGreaterEqual(pool, 0)
            paid += pool
        self.assertEqual(paid, whole)
        # First is never an advantage: every partial pool is at or
        # below the exact fraction, the remainder stays behind.
        for gross in (1, 999, 333_333, 999_999):
            exact = Fraction(escrow * gross * 9_990, obligation * 10_000)
            got = bg.cumulative_entitlement(escrow, obligation, gross, 10)
            self.assertLessEqual(got, exact)
            self.assertLess(exact - got, 1)
        # No fee at the full denominator is the escrow itself.
        self.assertEqual(bg.cumulative_entitlement(
            16_651_503, obligation, obligation, 0), 16_651_503)

    def test_largest_remainder_matches_the_bridge_allocator(self):
        cases = [
            (100, [("a:0", 1), ("b:0", 1), ("c:0", 1)]),
            (16_651_503, [("a:0", 333_333), ("b:0", 333_333),
                          ("c:0", 333_334)]),
            (5_558, [("z:9", 999)]),
            (1_000_003, [(f"{c}:{i}", w) for i, (c, w) in enumerate(
                zip("abcdefg", (7, 11, 13, 17, 19, 23, 29)))]),
            (330, [("a:0", 1), ("b:0", 2)]),
        ]
        for pool, claims in cases:
            got = bg.largest_remainder(pool, claims)
            oracle = bridge_mod.allocate_pro_rata(
                pool, sum(w for _, w in claims), claims)
            self.assertEqual(got, oracle)
            self.assertEqual(sum(got.values()), pool)
            # Presentation order pays nobody.
            self.assertEqual(bg.largest_remainder(pool, claims[::-1]), got)


class CetBothLegs(unittest.TestCase):
    def test_observation_attacks_then_both_legs_close_exact(self):
        tmp = tempfile.mkdtemp()
        guard = fx.funded_guard(tmp)
        honest, facts = cet_settlement(300)
        # No observed settlement, no distribution -- either leg.
        for leg in ("holder", "hp_leg"):
            result = guard.buffered_escrow_distribution(
                {"vault_id": VAULT, "leg": leg, "burns": [],
                 "outputs": [], "change_sats": 0, "fee_sats": 1,
                 "fee_input_sats": 1}, now=NOW)
            self.assertEqual(result["reason"], "escrow_not_funded")
        other = cet_facts(301)
        attacks = [
            (cet_settlement(300, secret=WORLD.burn_secret)[0],
             "evidence_not_from_pinned_observer"),
            (cet_settlement(300, txid=other["txid"])[0],
             "settlement_txid_mismatch"),
            (cet_settlement(300, holder=facts["holder"] + 1)[0],
             "escrow_amount_mismatch"),
            (cet_settlement(300, hp_leg=facts["hp_leg"] - 1)[0],
             "escrow_amount_mismatch"),
            (cet_settlement(300, confirmations=5)[0],
             "settlement_unconfirmed"),
            (cet_settlement(300, obligation=MINT + 1)[0],
             "obligation_out_of_range"),
            (cet_settlement(300, obligation=0)[0],
             "obligation_out_of_range"),
        ]
        for evidence, reason in attacks:
            result = guard.observe_buffered_settlement(evidence, now=NOW)
            self.assertFalse(result["accepted"], result)
            self.assertEqual(result["reason"], reason, result)
        result = guard.observe_buffered_settlement(honest, now=NOW)
        self.assertTrue(result["accepted"], result)
        self.assertEqual((result["holder_escrow_sats"],
                          result["hp_leg_escrow_sats"],
                          result["bull2_units"]),
                         (facts["holder"], facts["hp_leg"], MINT))
        self.assertEqual(guard.observe_buffered_settlement(
            honest, now=NOW)["reason"], "settlement_already_observed")
        # Spent is spent: no refund slot signs over a settled vault.
        self.assertEqual(guard.buffered_refund_update(
            fx.refund_request(1, fx.P0, CREATED + DAY),
            now=CREATED + DAY)["reason"], "vault_already_spent")

        # -- BULL2 leg: attacks first, while everything remains.
        def refuse(request, reason, now=NOW):
            result = guard.buffered_escrow_distribution(request, now=now)
            self.assertFalse(result["signed"], result)
            self.assertEqual(result["reason"], reason, result)
            return result

        bull = [burn(guard, VAULT, "hp_leg", 60, 0, 333_333, destination=70),
                burn(guard, VAULT, "hp_leg", 61, 0, 333_333, destination=71),
                burn(guard, VAULT, "hp_leg", 62, 0, 100_000, destination=72)]
        honest_bull = distribution(guard, VAULT, "hp_leg", bull)
        # One satoshi moved between holders; fee out of the escrow;
        # an unpinned observer; units above the series; dust; the
        # CLTV margin; a duplicate nonce inside one batch.
        moved = copy.deepcopy(honest_bull)
        moved["outputs"][0]["sats"] += 1
        moved["outputs"][1]["sats"] -= 1
        refuse(moved, "distribution_outputs_mismatch")
        refuse({**honest_bull, "fee_input_sats": 0}, "fee_not_external")
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 63, 0, 100_000,
                 secret=WORLD.chain_secret)]),
            "burn_evidence_not_from_pinned_observer")
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 63, 0, MINT + 1)]),
            "burns_exceed_remaining")
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 63, 0, 19)]), "dust_payout")
        # Leaving a 317-sat change behind for a 19-unit tail holder:
        # refused, never folded into this batch.
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 63, 0, MINT - 19)]),
            "dust_change")
        refuse(honest_bull, "inside_fallback_margin",
               now=FALLBACK - 7 * DAY)
        duplicate = distribution(guard, VAULT, "hp_leg", [bull[0]])
        duplicate["burns"] = [bull[0], bull[0]]
        refuse(duplicate, "burn_evidence_reused")
        # Leg swapped: BULL2 evidence presented to the holder leg,
        # and holder evidence to the HP leg.  Domains differ and the
        # guard rebuilds every field from its own state.
        swapped = burn(guard, VAULT, "holder", 64, 0, 100_000,
                       signed_leg="hp_leg")
        refuse(distribution(guard, VAULT, "holder", [swapped]),
               "burn_evidence_not_from_pinned_observer")
        swapped = burn(guard, VAULT, "hp_leg", 64, 0, 100_000,
                       signed_leg="holder")
        refuse(distribution(guard, VAULT, "hp_leg", [swapped]),
               "burn_evidence_not_from_pinned_observer")
        # Amount or destination edited after signing.
        edited = copy.deepcopy(bull[0])
        edited["units"] += 1
        refuse(distribution(guard, VAULT, "hp_leg", [edited]),
               "burn_evidence_not_from_pinned_observer")
        edited = copy.deepcopy(bull[0])
        edited["destination_script"] = _destination(79)
        refuse(distribution(guard, VAULT, "hp_leg", [edited]),
               "burn_evidence_not_from_pinned_observer")

        first = guard.buffered_escrow_distribution(honest_bull, now=NOW)
        self.assertTrue(first["signed"], first)
        body = first["statement"]["body"]
        self.assertTrue(bip340.schnorr_verify(
            WORLD.guard_xonly[0], gp.statement_digest(first["statement"]),
            bytes.fromhex(first["signature"])))
        self.assertEqual(body["settlement_escrow_outpoint"],
                         {"txid": facts["txid"], "vout": 1})
        # The same nonce again -- same leg, the other leg, and after
        # a restart.  One nonce, one payout, anywhere.
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 60, 0, 1_000)]),
            "burn_evidence_reused")
        refuse(distribution(guard, VAULT, "holder", [
            burn(guard, VAULT, "holder", 60, 0, 1_000)]),
            "burn_evidence_reused")
        guard = fx.make_guard(tmp)          # same durable state
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 61, 0, 1_000)]),
            "burn_evidence_reused")
        # The tail closes the leg to the satoshi.
        tail = distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 63, 0, 233_334, destination=73)])
        last = guard.buffered_escrow_distribution(tail, now=NOW + DAY)
        self.assertTrue(last["signed"], last)
        paid = (sum(o["sats"] for o in honest_bull["outputs"])
                + sum(o["sats"] for o in tail["outputs"]))
        self.assertEqual(paid, facts["hp_leg"])     # sum == escrow
        self.assertEqual(last["statement"]["body"]["change_sats"], 0)
        self.assertEqual(last["statement"]["body"]["residual_sats"], 0)
        refuse(distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 65, 0, 1)]),
            "burns_exceed_remaining")

        # -- Holder leg: a 999-cent burn still pays the fee, then the
        # obligation closes and the residual is the fee, named.
        small = distribution(guard, VAULT, "holder", [
            burn(guard, VAULT, "holder", 66, 0, 999, destination=74)])
        self.assertEqual(small["outputs"][0]["sats"], 5_558)
        self.assertLess(5_558, facts["holder"] * 999 // MINT)   # 5,563
        self.assertTrue(guard.buffered_escrow_distribution(
            small, now=NOW)["signed"])
        rest = distribution(guard, VAULT, "holder", [
            burn(guard, VAULT, "holder", 67, 0, 500_000, destination=75),
            burn(guard, VAULT, "holder", 68, 0, 499_001, destination=76)])
        closed = guard.buffered_escrow_distribution(rest, now=NOW + DAY)
        self.assertTrue(closed["signed"], closed)
        body = closed["statement"]["body"]
        paid = (sum(o["sats"] for o in small["outputs"])
                + sum(o["sats"] for o in rest["outputs"]))
        self.assertEqual(body["residual_sats"], 5_570)
        self.assertEqual(paid + body["residual_sats"], facts["holder"])
        self.assertIn("redeem fee", body["residual"])
        self.assertEqual(body["settlement_escrow_outpoint"],
                         {"txid": facts["txid"], "vout": 0})

        # -- A second vault in the same memory: a spent nonce does
        # not pay again under another vault's correctly signed burn.
        other_setup = fx.setup_request(user=45, hp=46)
        other_id = other_setup["terms"]["vault_id"]
        assert guard.buffered_setup_terms(other_setup,
                                          now=CREATED + 60)["signed"]
        other_bundle = fx.bundle_request(
            other_setup, txid=hashlib.sha256(b"other-funding").hexdigest())
        assert guard.buffered_setup_bundle(other_bundle,
                                           now=CREATED + 120)["signed"]
        other_facts = cet_facts(300, other_bundle, other_setup)
        assert guard.observe_buffered_settlement(settlement(
            other_id, {"kind": "cet", "outcome_index": 300},
            other_facts["txid"], other_facts["holder"],
            other_facts["hp_leg"], MINT), now=NOW)["accepted"]
        refuse(distribution(guard, other_id, "hp_leg", [
            burn(guard, other_id, "hp_leg", 60, 0, 100_000)]),
            "burn_evidence_reused")
        # Evidence signed for the first vault, presented to the second.
        refuse(distribution(guard, other_id, "hp_leg", [
            burn(guard, other_id, "hp_leg", 69, 0, 100_000,
                 signed_vault=VAULT)]),
            "burn_evidence_not_from_pinned_observer")
        honest_other = distribution(guard, other_id, "hp_leg", [
            burn(guard, other_id, "hp_leg", 60, 1, 100_000)])
        self.assertTrue(guard.buffered_escrow_distribution(
            honest_other, now=NOW)["signed"])


class RefundTailAndRoll(unittest.TestCase):
    def test_refund_settlement_rederived_whole(self):
        guard = fx.funded_guard(tempfile.mkdtemp())
        request = fx.refund_request(1, 9_873_211, CREATED + DAY)
        assert guard.buffered_refund_update(request,
                                            now=CREATED + DAY)["signed"]
        outputs, scripts = request["outputs"], SETUP["scripts"]
        shaped = [(outputs["holder_escrow_sats"], scripts["holder_escrow"]),
                  (outputs["hp_leg_escrow_sats"], scripts["hp_leg_escrow"]),
                  (outputs["hp_fee_sats"], scripts["hp_fee"]),
                  (outputs["fund_sats"], scripts["fund"])]
        raw, txid = bg.roll_transaction(
            [(fx.FUNDING, 0)],
            [(v, bytes.fromhex(s)) for v, s in shaped if v]
            + [(240, bytes.fromhex("51024e73"))],
            locktime=request["locktime"])
        parsed = fx.vf.parse_tx(raw)        # read back, not trusted
        self.assertEqual(parsed["locktime"], request["locktime"])
        self.assertEqual(parsed["inputs"][0]["txid"], fx.FUNDING)
        self.assertEqual(sum(v for v, _ in parsed["outputs"]) + fx.FEE,
                         fx.TOTAL)
        evidence = settlement(
            VAULT, {"kind": "refund", "slot": 1}, txid,
            outputs["holder_escrow_sats"], outputs["hp_leg_escrow_sats"],
            MINT)
        self.assertEqual(guard.observe_buffered_settlement(
            evidence, now=request["locktime"] - 1)["reason"],
            "refund_before_locktime")
        unsigned = settlement(
            VAULT, {"kind": "refund", "slot": 5}, txid,
            outputs["holder_escrow_sats"], outputs["hp_leg_escrow_sats"],
            MINT)
        self.assertEqual(guard.observe_buffered_settlement(
            unsigned, now=request["locktime"])["reason"],
            "refund_never_signed")
        result = guard.observe_buffered_settlement(
            evidence, now=request["locktime"])
        self.assertTrue(result["accepted"], result)
        whole = distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 60, 0, 400_000),
            burn(guard, VAULT, "hp_leg", 61, 0, 600_000, destination=71)])
        self.assertTrue(guard.buffered_escrow_distribution(
            whole, now=request["locktime"])["signed"])
        self.assertEqual(sum(o["sats"] for o in whole["outputs"]),
                         outputs["hp_leg_escrow_sats"])

    def test_tail_low_has_no_hp_leg_to_pay(self):
        guard = fx.funded_guard(tempfile.mkdtemp())
        evidence, facts = cet_settlement(0)     # tail-low: holder all
        self.assertEqual(facts["hp_leg"], 0)
        self.assertTrue(guard.observe_buffered_settlement(
            evidence, now=NOW)["accepted"])
        result = guard.buffered_escrow_distribution(
            {"vault_id": VAULT, "leg": "hp_leg", "burns": [],
             "outputs": [], "change_sats": 0, "fee_sats": 1,
             "fee_input_sats": 1}, now=NOW)
        self.assertEqual(result["reason"], "escrow_leg_not_funded")
        whole = distribution(guard, VAULT, "holder", [
            burn(guard, VAULT, "holder", 60, 0, MINT)])
        closed = guard.buffered_escrow_distribution(whole, now=NOW)
        self.assertTrue(closed["signed"], closed)
        body = closed["statement"]["body"]
        self.assertEqual(whole["outputs"][0]["sats"]
                         + body["residual_sats"], facts["holder"])

    def test_closing_dust_residual_folds_instead_of_stranding(self):
        # A $2,000 vault at the 8.0x clamp: holder escrow 278,032
        # sats, redeem-fee residual 279 -- dust.  Refusing a dust
        # change here would strand the closing batch itself, so the
        # residual folds to the claimants and the leg closes exact.
        guard = fx.make_guard(tempfile.mkdtemp())
        setup = fx.setup_request(user=47, hp=48, mint=200_000, fee=200)
        vault_id = setup["terms"]["vault_id"]
        assert guard.buffered_setup_terms(setup, now=CREATED + 60)["signed"]
        bundle = fx.bundle_request(
            setup, txid=hashlib.sha256(b"small-funding").hexdigest())
        assert guard.buffered_setup_bundle(bundle,
                                           now=CREATED + 120)["signed"]
        facts = cet_facts(602, bundle, setup)
        self.assertEqual(facts["holder"], 278_032)
        assert guard.observe_buffered_settlement(settlement(
            vault_id, {"kind": "cet", "outcome_index": 602},
            facts["txid"], facts["holder"], facts["hp_leg"], 200_000),
            now=NOW)["accepted"]
        whole = distribution(guard, vault_id, "holder", [
            burn(guard, vault_id, "holder", 60, 0, 120_000),
            burn(guard, vault_id, "holder", 61, 0, 80_000,
                 destination=71)])
        closed = guard.buffered_escrow_distribution(whole, now=NOW)
        self.assertTrue(closed["signed"], closed)
        body = closed["statement"]["body"]
        self.assertEqual((body["dust_folded_sats"], body["change_sats"],
                          body["residual_sats"]), (279, 0, 0))
        self.assertEqual(sum(o["sats"] for o in whole["outputs"]),
                         facts["holder"])

    def test_roll_hp_leg_is_an_escrow_too(self):
        guard = fx.funded_guard(tempfile.mkdtemp())
        rolled = guard.buffered_cooperative_roll(
            fx.roll_request(9_873_211, MATURITY), now=MATURITY)
        self.assertTrue(rolled["signed"], rolled)
        body = rolled["statement"]["body"]
        hp_leg = body["amounts"]["hp_leg_sats"]
        # A CET observation of a rolled vault, an obligation on a
        # roll, and another transaction are all refused by name.
        cet, _ = cet_settlement(300)
        self.assertEqual(guard.observe_buffered_settlement(
            cet, now=NOW)["reason"], "vault_already_spent")
        for evidence, reason in (
                (settlement(VAULT, {"kind": "roll"}, body["roll_txid"],
                            0, hp_leg, MINT), "obligation_out_of_range"),
                (settlement(VAULT, {"kind": "roll"},
                            hashlib.sha256(b"elsewhere").hexdigest(),
                            0, hp_leg, 0), "settlement_txid_mismatch"),
                (settlement(VAULT, {"kind": "roll"}, body["roll_txid"],
                            1, hp_leg, 0), "escrow_amount_mismatch")):
            self.assertEqual(guard.observe_buffered_settlement(
                evidence, now=NOW)["reason"], reason)
        result = guard.observe_buffered_settlement(settlement(
            VAULT, {"kind": "roll"}, body["roll_txid"], 0, hp_leg, 0),
            now=NOW)
        self.assertTrue(result["accepted"], result)
        # The holder money is inside the successor, not an escrow.
        self.assertEqual(guard.buffered_escrow_distribution(
            {"vault_id": VAULT, "leg": "holder", "burns": [],
             "outputs": [], "change_sats": 0, "fee_sats": 1,
             "fee_input_sats": 1}, now=NOW)["reason"],
            "escrow_leg_not_funded")
        whole = distribution(guard, VAULT, "hp_leg", [
            burn(guard, VAULT, "hp_leg", 60, 0, 700_000),
            burn(guard, VAULT, "hp_leg", 61, 0, 300_000, destination=71)])
        closed = guard.buffered_escrow_distribution(whole, now=NOW)
        self.assertTrue(closed["signed"], closed)
        self.assertEqual(sum(o["sats"] for o in whole["outputs"]), hp_leg)
        self.assertEqual(
            closed["statement"]["body"]["settlement_escrow_outpoint"],
            {"txid": body["roll_txid"], "vout": 1})
        # The successor is untouched by the old series' escrow.
        successor = guard.snapshot()["vaults"][body["new_vault_id"]]
        self.assertIsNone(successor["escrow"])


if __name__ == "__main__":
    unittest.main()

"""Guard policy tests: every refusal is an executed attack.

The oracle is the specification and independent arithmetic written
out in the test (canonical vault: $10,000 mint at $90,000, so
C = 1,000,000 * 10^8 // 9,000,000 = 11,111,111 sats a side), never
the guard's own helper compared with itself.  Honest requests come
from the keeper-side builders in ``emulation.py``; attacks mutate
them the way a colluding pair, a diverting keeper or a fake burn
would.

Run: python3 -m unittest discover -s prototype/guard/tests -v
Pure-Python BIP 340 makes this suite slow by design: signatures are
real, not mocked.
"""

import copy
import dataclasses
import re
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import emulation  # noqa: E402
import guard_policy  # noqa: E402
import taproot_scripts  # noqa: E402

CREATED = emulation.CREATED
DAY = 86_400
C = 1_000_000 * 10**8 // 9_000_000          # 11,111,111
TOTAL = 2 * C                               # 22,222,222
FEE = 7_040
ANCHOR = 240

WORLD = emulation.TestWorld()
SETUP = WORLD.setup_request()
VAULT = SETUP["terms"]["vault_id"]
BUNDLE = WORLD.bundle_entries(VAULT)
_TMP = Path(tempfile.mkdtemp(prefix="satd-guard-tests-"))


def fresh_guard(name):
    return WORLD.guard(1, _TMP / name / "guard-1.json")


def _base_state():
    """One guard with the canonical vault approved whole, built once."""
    path = _TMP / "base" / "guard-1.json"
    if not path.exists():
        guard = WORLD.guard(1, path)
        assert guard.setup_terms(SETUP, now=CREATED)["signed"]
        assert guard.setup_bundle(
            {"vault_id": VAULT, "entries": BUNDLE},
            now=CREATED + 3600)["signed"]
    return path


def cloned_guard(name):
    """A copy of the approved base state, so attacks cannot leak.

    Test technique only, through the backup tool itself: a hand
    copy of manifest and store is now refused for the watermark it
    lacks, and a real guard restored fresh is the operator's word,
    named as a limit (SPEED.md).  Each clone is a fresh disk.
    """
    path = _TMP / name / "guard-1.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = _TMP / name / "backup"
    guard_policy.backup_guard_state(_base_state(), 1, backup)
    guard_policy.restore_guard_state(backup, path, 1)
    return WORLD.guard(1, path), path


class TestScripts(unittest.TestCase):
    def test_rust_constants_have_not_drifted(self):
        root = _HERE.parents[1] / "satd-vault" / "src"
        guarded = (root / "guarded.rs").read_text()
        terms = (root / "terms.rs").read_text()
        def const(text, name):
            return int(re.search(
                rf"pub const {name}: \w+ = ([\d_]+);", text).group(1)
                .replace("_", ""))
        self.assertEqual(const(guarded, "ANCHOR_SATS"),
                         guard_policy.ANCHOR_SATS)
        self.assertEqual(const(guarded, "GUARD_THRESHOLD"),
                         guard_policy.GUARD_THRESHOLD)
        self.assertEqual(const(terms, "P2TR_DUST_SATS"),
                         guard_policy.P2TR_DUST_SATS)
        self.assertEqual(const(terms, "MATURITY_SECONDS"),
                         guard_policy.MATURITY_SECONDS)
        self.assertIn("8 * (P2TR_DUST_SATS + 1)", guarded)
        self.assertEqual(guard_policy.MIN_COLLATERAL_V2_SATS, 8 * 331)

    def test_leaf_is_five_of_seven_then_both_parties(self):
        leaf = taproot_scripts.guarded_leaf(
            WORLD.guard_xonly, bytes.fromhex(SETUP["terms"]["user_pubkey"]),
            bytes.fromhex(SETUP["terms"]["hp_pubkey"]))
        # 7 x (push32 + opcode), OP_5, >=, VERIFY, then two parties.
        self.assertEqual(len(leaf), 7 * 34 + 3 + 2 * 34)
        self.assertEqual(leaf[0], 0x20)
        self.assertEqual(leaf[1:33], WORLD.guard_xonly[0])
        self.assertEqual(leaf[33], 0xAC)            # CHECKSIG
        self.assertEqual(leaf[67], 0xBA)            # CHECKSIGADD
        self.assertEqual(leaf[7 * 34:7 * 34 + 3],
                         bytes([0x55, 0xA2, 0x69]))  # 5 >= VERIFY
        self.assertEqual(leaf[-1], 0xAC)

    def test_escrow_fallback_is_a_unix_cltv_and_binds_the_script(self):
        user = bytes.fromhex(SETUP["terms"]["user_pubkey"])
        fallback = SETUP["escrow_fallback_locktime"]
        _guard_leaf, cltv_leaf = taproot_scripts.escrow_leaves(
            WORLD.guard_xonly, user, fallback)
        self.assertIn(0xB1, cltv_leaf)              # OP_CLTV
        other = taproot_scripts.escrow_script(
            WORLD.guard_xonly, user, fallback + DAY)
        self.assertNotEqual(other.hex(), SETUP["scripts"]["escrow"])
        with self.assertRaises(taproot_scripts.ScriptError):
            taproot_scripts.escrow_leaves(WORLD.guard_xonly, user, 900_000)

    def test_scripts_are_distinct_p2tr_and_guard_set_bound(self):
        scripts = SETUP["scripts"]
        self.assertEqual(len(set(scripts.values())), 3)
        for script in scripts.values():
            self.assertTrue(script.startswith("5120"))
            self.assertEqual(len(bytes.fromhex(script)), 34)
        swapped = (WORLD.guard_xonly[1], WORLD.guard_xonly[0],
                   *WORLD.guard_xonly[2:])
        self.assertNotEqual(
            taproot_scripts.vault_script(
                swapped, bytes.fromhex(SETUP["terms"]["user_pubkey"]),
                bytes.fromhex(SETUP["terms"]["hp_pubkey"])).hex(),
            scripts["vault"])


class TestSetup(unittest.TestCase):
    def test_honest_setup_signs_the_rederived_terms(self):
        result = fresh_guard("honest").setup_terms(SETUP, now=CREATED)
        self.assertTrue(result["signed"], result)
        body = result["statement"]["body"]
        self.assertEqual(body["terms"]["collateral_sats"], 11_111_111)
        self.assertEqual(body["refund_schedule"][0],
                         CREATED + 7 * DAY + 14 * DAY)
        self.assertEqual(body["refund_schedule"][-1],
                         CREATED + 7 * DAY + 7 * DAY)
        self.assertEqual(body["escrow_fallback_locktime"],
                         CREATED + 7 * DAY + 180 * DAY)

    def test_inflated_p0_has_no_attestation(self):
        # Ten times the price, a tenth of the collateral, full mint:
        # the pinned set attested the real price, so this dies here.
        request = WORLD.setup_request(p0_cents=90_000_000,
                                      entry_price=9_000_000)
        result = fresh_guard("inflated").setup_terms(request, now=CREATED)
        self.assertEqual(result["reason"], "entry_price_refused")

    def test_self_made_oracle_is_not_the_pinned_set(self):
        request = copy.deepcopy(SETUP)
        request["entry_attestation"] = WORLD.attestation(
            VAULT, "entry", 9_000_000, CREATED,
            secret=(99).to_bytes(32, "big"))
        result = fresh_guard("selfmade").setup_terms(request, now=CREATED)
        self.assertEqual(result["reason"], "entry_price_refused")

    def test_escrow_that_is_really_the_hp_is_refused(self):
        request = copy.deepcopy(SETUP)
        request["scripts"]["escrow"] = request["scripts"]["hp"]
        result = fresh_guard("escrowswap").setup_terms(request, now=CREATED)
        self.assertEqual(result["reason"], "scripts_do_not_rederive")

    def test_lied_collateral_and_fee_theft_and_chosen_fallback(self):
        lied = copy.deepcopy(SETUP)
        lied["terms"]["collateral_sats"] += 1
        self.assertEqual(
            fresh_guard("lied").setup_terms(lied, now=CREATED)["reason"],
            "terms_do_not_rederive")
        fee = copy.deepcopy(SETUP)
        fee["cet_fee_sats"] = TOTAL // 10       # 10% to a colluding miner
        self.assertEqual(
            fresh_guard("fee").setup_terms(fee, now=CREATED)["reason"],
            "fee_out_of_policy")
        fallback = copy.deepcopy(SETUP)
        fallback["escrow_fallback_locktime"] = CREATED + 14 * DAY
        self.assertEqual(
            fresh_guard("fallback").setup_terms(fallback,
                                                now=CREATED)["reason"],
            "fallback_out_of_policy")

    def test_breaker_pauses_entry_and_second_setup_is_refused(self):
        self.assertEqual(
            fresh_guard("breaker").setup_terms(
                SETUP, now=CREATED, breaker_active=True)["reason"],
            "entry_price_refused")
        guard = fresh_guard("twice")
        self.assertTrue(guard.setup_terms(SETUP, now=CREATED)["signed"])
        other_fee = WORLD.setup_request(cet_fee_sats=8_000)
        self.assertEqual(
            guard.setup_terms(other_fee, now=CREATED)["reason"],
            "vault_already_approved")

    def test_bundle_whole_or_nothing(self):
        guard = fresh_guard("bundle")
        self.assertTrue(guard.setup_terms(SETUP, now=CREATED)["signed"])
        missing_tail = guard.setup_bundle(
            {"vault_id": VAULT, "entries": BUNDLE[:-1]}, now=CREATED + 60)
        self.assertEqual(missing_tail["reason"], "bundle_refused")
        reused = list(BUNDLE)
        reused[0] = dataclasses.replace(
            reused[0],
            guard_signatures=(BUNDLE[1].guard_signatures[0],
                              *BUNDLE[0].guard_signatures[1:]))
        self.assertEqual(
            guard.setup_bundle({"vault_id": VAULT, "entries": reused},
                               now=CREATED + 60)["reason"],
            "bundle_refused")
        honest = guard.setup_bundle(
            {"vault_id": VAULT, "entries": BUNDLE}, now=CREATED + 60)
        self.assertTrue(honest["signed"], honest)
        body = honest["statement"]["body"]
        self.assertEqual((body["entries"], body["subsets"],
                          body["outcomes"], body["guard_signatures"]),
                         (21 * 603, 21, 603, 21 * 603 * 5))
        self.assertIn("not done", body["cryptographic_adaptor_verification"])


class TestRefund(unittest.TestCase):
    def test_crash_refund_pays_the_escrow_everything(self):
        guard, _ = cloned_guard("refund-crash")
        request = WORLD.refund_request(SETUP, 1, 3_600_000, CREATED + DAY)
        result = guard.refund_update(request, now=CREATED + DAY)
        self.assertTrue(result["signed"], result)
        outputs = result["statement"]["body"]["outputs"]
        # 0.40x clamps to the 0.5x floor: escrow gets 2C minus fee and
        # anchor, HP zero -- never the static 50/50.
        self.assertEqual(outputs["escrow_sats"], TOTAL - FEE - ANCHOR)
        self.assertEqual(outputs["hp_sats"], 0)

    def test_future_slot_cannot_be_burned_today(self):
        guard, _ = cloned_guard("refund-early")
        request = WORLD.refund_request(SETUP, 1, 11_700_000, CREATED + 3600)
        self.assertEqual(
            guard.refund_update(request, now=CREATED + 3600)["reason"],
            "refund_slot_not_due")
        out_of_order = WORLD.refund_request(SETUP, 2, 9_000_000,
                                            CREATED + 2 * DAY)
        self.assertEqual(
            guard.refund_update(out_of_order,
                                now=CREATED + 2 * DAY)["reason"],
            "refund_slot_out_of_order")

    def test_one_satoshi_better_for_the_hp_is_refused(self):
        guard, _ = cloned_guard("refund-improved")
        request = WORLD.refund_request(SETUP, 1, 7_200_000, CREATED + DAY)
        request["outputs"]["hp_sats"] += 1
        request["outputs"]["escrow_sats"] -= 1
        self.assertEqual(
            guard.refund_update(request, now=CREATED + DAY)["reason"],
            "refund_split_mismatch")

    def test_unclamped_tail_refund_is_refused_clamped_signs(self):
        guard, _ = cloned_guard("refund-tail")
        now = CREATED + DAY
        request = WORLD.refund_request(SETUP, 1, 144_000_000, now)
        # At 16x the raw builder split pays the escrow 694,444; the
        # committed tail-high CET pays 1,388,888.  Guards sign only
        # the clamp, so the HP cannot prefer the refund to the CET.
        unclamped = dict(request)
        user = 1_000_000 * 10**8 // 144_000_000
        unclamped["outputs"] = {
            "escrow_sats": user, "anchor_sats": ANCHOR,
            "hp_sats": TOTAL - user - FEE - ANCHOR,
            "effective_fee_sats": FEE}
        self.assertEqual(
            guard.refund_update(unclamped, now=now)["reason"],
            "refund_split_mismatch")
        honest = guard.refund_update(request, now=now)
        self.assertTrue(honest["signed"], honest)
        self.assertEqual(
            honest["statement"]["body"]["outputs"]["escrow_sats"],
            1_000_000 * 10**8 // 72_000_000)

    def test_stale_wrong_vault_and_breaker_attestations(self):
        guard, _ = cloned_guard("refund-att")
        now = CREATED + DAY
        stale = WORLD.refund_request(SETUP, 1, 7_200_000, now)
        stale["attestation"] = WORLD.price_attestation(
            VAULT, 7_200_000, now - 7200)
        self.assertEqual(guard.refund_update(stale, now=now)["reason"],
                         "attestation_refused")
        wrong = WORLD.refund_request(SETUP, 1, 7_200_000, now)
        wrong["attestation"] = WORLD.price_attestation(
            "ab" * 32, 7_200_000, now)
        self.assertEqual(guard.refund_update(wrong, now=now)["reason"],
                         "attestation_refused")
        honest = WORLD.refund_request(SETUP, 1, 7_200_000, now)
        self.assertEqual(
            guard.refund_update(honest, now=now,
                                breaker_active=True)["reason"],
            "attestation_refused")

    def test_restart_does_not_re_sign_a_slot(self):
        guard, path = cloned_guard("refund-restart")
        now = CREATED + DAY
        request = WORLD.refund_request(SETUP, 1, 7_200_000, now)
        self.assertTrue(guard.refund_update(request, now=now)["signed"])
        restarted = WORLD.guard(1, path)
        replay = restarted.refund_update(request, now=now)
        self.assertFalse(replay["signed"])
        self.assertEqual(replay["reason"], "refund_slot_out_of_order")
        self.assertTrue(restarted.snapshot()["refusals"])


class TestRoll(unittest.TestCase):
    NOW = CREATED + 2 * DAY

    @classmethod
    def setUpClass(cls):
        cls.up = WORLD.roll_request(SETUP, 11_700_000, cls.NOW)

    def test_roll_up_amounts_are_the_attested_split_forward(self):
        guard, _ = cloned_guard("roll-up")
        result = guard.cooperative_roll(self.up, now=self.NOW)
        self.assertTrue(result["signed"], result)
        amounts = result["statement"]["body"]["amounts"]
        c2 = 1_000_000 * 10**8 // 11_700_000
        self.assertEqual(c2, 8_547_008)   # the guarded-vault doc's number
        self.assertEqual(amounts["new_vault_sats"], 2 * c2)
        hp_leg = TOTAL - c2
        self.assertEqual(amounts["hp_change_sats"],
                         hp_leg - c2 - amounts["fee_sats"])
        self.assertEqual(amounts["topup_sats"], 0)
        self.assertEqual(amounts["new_vault_sats"]
                         + amounts["hp_change_sats"] + amounts["fee_sats"],
                         TOTAL)
        # The old vault is spent: a second roll is refused.
        self.assertEqual(
            guard.cooperative_roll(self.up, now=self.NOW)["reason"],
            "vault_already_spent")

    def test_roll_down_tops_up_exactly(self):
        guard, _ = cloned_guard("roll-down")
        request = WORLD.roll_request(SETUP, 6_300_000, self.NOW,
                                     user=45, hp=46)
        result = guard.cooperative_roll(request, now=self.NOW)
        self.assertTrue(result["signed"], result)
        amounts = result["statement"]["body"]["amounts"]
        c2 = 1_000_000 * 10**8 // 6_300_000
        self.assertEqual(amounts["new_vault_sats"], 2 * c2)
        self.assertEqual(amounts["hp_change_sats"], 0)
        self.assertEqual(TOTAL + amounts["topup_sats"],
                         2 * c2 + amounts["fee_sats"])

    def test_diverted_change_and_destination_are_refused(self):
        guard, _ = cloned_guard("roll-divert")
        diverted = dict(self.up)
        diverted["hp_change_sats"] += 100_000
        self.assertEqual(
            guard.cooperative_roll(diverted, now=self.NOW)["reason"],
            "roll_amounts_mismatch")
        elsewhere = dict(self.up)
        elsewhere["hp_change_script"] = SETUP["scripts"]["escrow"]
        self.assertEqual(
            guard.cooperative_roll(elsewhere, now=self.NOW)["reason"],
            "roll_amounts_mismatch")

    def test_undue_below_floor_and_changed_mint(self):
        guard, _ = cloned_guard("roll-gates")
        undue = dict(self.up)
        undue["price_attestation"] = WORLD.price_attestation(
            VAULT, 9_900_000, self.NOW)
        self.assertEqual(
            guard.cooperative_roll(undue, now=self.NOW)["reason"],
            "roll_not_due")
        floor = dict(self.up)
        floor["price_attestation"] = WORLD.price_attestation(
            VAULT, 4_000_000, self.NOW)
        self.assertEqual(
            guard.cooperative_roll(floor, now=self.NOW)["reason"],
            "roll_outside_committed_range")
        minted = dict(self.up)
        minted["new_setup"] = WORLD.setup_request(
            user=43, hp=44, p0_cents=11_700_000, mint_cents=1_100_000,
            created_at=self.NOW)
        self.assertEqual(
            guard.cooperative_roll(minted, now=self.NOW)["reason"],
            "roll_changes_mint")

    def test_successor_bundle_must_verify_whole(self):
        guard, _ = cloned_guard("roll-bundle")
        partial = dict(self.up)
        partial["new_bundle_entries"] = self.up["new_bundle_entries"][:-603]
        self.assertEqual(
            guard.cooperative_roll(partial, now=self.NOW)["reason"],
            "bundle_refused")


class TestEscrow(unittest.TestCase):
    # Outcome 61 is the 0.8x grid step: escrow 13,888,888 sats.
    ESCROW = 1_000_000 * 10**8 // 7_200_000
    NOW = CREATED + 10 * DAY

    def settled(self, name):
        guard, path = cloned_guard(name)
        evidence = WORLD.settlement_evidence(SETUP, outcome_index=61)
        self.assertEqual(evidence["escrow_sats"], self.ESCROW)
        self.assertTrue(guard.observe_settlement(
            evidence, now=self.NOW)["accepted"])
        return guard, path

    def distribution(self, burns, current=None):
        return WORLD.distribution_request(
            VAULT, burns, total_sats=self.ESCROW,
            obligation_cents=1_000_000,
            current_sats=self.ESCROW if current is None else current)

    def test_observation_must_be_the_committed_amount(self):
        guard, _ = cloned_guard("escrow-observe")
        wrong = WORLD.settlement_evidence(
            SETUP, outcome_index=61, escrow_sats=self.ESCROW + 1)
        self.assertEqual(guard.observe_settlement(wrong, now=self.NOW)
                         ["reason"], "escrow_amount_mismatch")
        stranger = WORLD.settlement_evidence(
            SETUP, outcome_index=61, secret=(99).to_bytes(32, "big"))
        self.assertEqual(guard.observe_settlement(stranger, now=self.NOW)
                         ["reason"], "evidence_not_from_pinned_observer")
        unconfirmed = WORLD.settlement_evidence(
            SETUP, outcome_index=61, confirmations=2)
        self.assertEqual(guard.observe_settlement(unconfirmed, now=self.NOW)
                         ["reason"], "settlement_unconfirmed")

    def test_distribution_is_pro_rata_and_single_use_across_restart(self):
        guard, path = self.settled("escrow-honest")
        burns = [WORLD.burn(VAULT, "a", 400_000, holder=51),
                 WORLD.burn(VAULT, "b", 300_000, holder=52)]
        request = self.distribution(burns)
        result = guard.escrow_distribution(request, now=self.NOW)
        self.assertTrue(result["signed"], result)
        by_id = {o["burn_id"]: o["sats"]
                 for o in result["statement"]["body"]["outputs"]}
        for burn, gross in ((burns[0], 400_000), (burns[1], 300_000)):
            # The engine's redeem fee, rounded up in cents (independent
            # arithmetic: ceil(gross * 10 / 10_000)).  These grosses are
            # multiples of 1,000 cents, where ceiling and the old floor
            # agree to the cent, so this case alone could never see the
            # slicing dodge the next test executes.
            claim = gross - (-(-gross * 10 // 10_000))
            self.assertEqual(by_id[burn["burn_id"]],
                             claim * self.ESCROW // 1_000_000)
        restarted = WORLD.guard(1, path)
        again = self.distribution(
            [burns[0]], current=request["change_sats"])
        self.assertEqual(
            restarted.escrow_distribution(again, now=self.NOW)["reason"],
            "burn_evidence_reused")

    def test_slicing_into_999_cent_burns_dodges_no_fee(self):
        # The burn is the holder's to slice, and nothing here stops
        # it: gross_cents need only be positive, the evidence binds
        # no account or nonce (a burn_id and a script, observer-
        # signed), one batch takes 64 burns and batches repeat until
        # the obligation is gone, and a 999-cent payout on this
        # escrow is 13,861 sats, nowhere near dust.  So the fee rule
        # itself has to be slice-proof.  Floored in cents it was not:
        # 999 * 10 // 10_000 is 0, and 9,990 cents in ten 999-cent
        # burns paid 138,740 sats against 138,624 whole -- the whole
        # 9-cent fee dodged, plus rounding.  The engine's rule,
        # ceiling in cents, is superadditive, and the per-burn payout
        # floor in sats can only shave a sliced total further, so no
        # slicing pays more than the whole.
        whole_guard, _ = self.settled("escrow-slice-whole")
        whole = whole_guard.escrow_distribution(
            self.distribution([WORLD.burn(VAULT, "whole", 9_990,
                                          holder=51)]),
            now=self.NOW)
        self.assertTrue(whole["signed"], whole)
        whole_sats = whole["statement"]["body"]["outputs"][0]["sats"]

        # Same holder script, ten burns, one batch: no aggregation
        # rule is being leaned on, because there is none.
        guard, _ = self.settled("escrow-slice-pieces")
        pieces = [WORLD.burn(VAULT, f"piece-{i}", 999, holder=51)
                  for i in range(10)]
        request = self.distribution(pieces)
        sliced = guard.escrow_distribution(request, now=self.NOW)
        self.assertTrue(sliced["signed"], sliced)
        sliced_sats = sum(o["sats"] for o in
                          sliced["statement"]["body"]["outputs"])
        self.assertLessEqual(sliced_sats, whole_sats)
        # Exact, independent arithmetic: ceil(9_990 * 10 / 10_000) is
        # a 10-cent fee whole; each 999-cent piece pays 1 cent, the
        # same 10 cents in total, and loses one satoshi to the ten
        # payout floors.  The overcharge against exact 10 bps is
        # under a cent a burn, and it stays in the escrow residual.
        self.assertEqual(whole_sats, 9_980 * self.ESCROW // 1_000_000)
        self.assertEqual(whole_sats, 138_611)
        self.assertEqual(sliced_sats,
                         10 * (998 * self.ESCROW // 1_000_000))
        self.assertEqual(sliced_sats, 138_610)
        # Conservation is untouched: payouts plus change are the
        # escrow, to the satoshi, either way.
        self.assertEqual(sliced_sats + request["change_sats"],
                         self.ESCROW)

        # The guard itself, not just the keeper builder: a request
        # paying a 999-cent burn fee-free -- what the floored fee
        # signed -- is refused by name.
        fee_free = self.distribution(
            [WORLD.burn(VAULT, "fee-free", 999, holder=51)],
            current=request["change_sats"])
        fee_free["outputs"][0]["sats"] = 999 * self.ESCROW // 1_000_000
        fee_free["change_sats"] = (request["change_sats"]
                                   - fee_free["outputs"][0]["sats"])
        self.assertEqual(fee_free["outputs"][0]["sats"], 13_874)
        refused = guard.escrow_distribution(fee_free, now=self.NOW)
        self.assertFalse(refused["signed"], refused)
        self.assertEqual(refused["reason"],
                         "distribution_outputs_mismatch")

    def test_redeem_fee_ceiling_at_the_dust_edge(self):
        # Ceiling needs no separate minimum: a positive burn pays at
        # least 1 cent, so a 1-cent burn's claim is 0 (the engine's
        # stated dust price) and a 24-cent burn claims 23 cents,
        # 319 sats here -- dust, refused, where the floored fee
        # signed 333.  25 cents claims 24 and relays.  Nothing is
        # stranded by the 1-cent refusal: the claim is zero, not
        # money held back; a holder with more to burn accumulates.
        guard, _ = self.settled("escrow-fee-dust")
        for label, gross in (("one-cent", 1), ("twenty-four", 24)):
            result = guard.escrow_distribution(
                self.distribution([WORLD.burn(VAULT, label, gross,
                                              holder=51)]),
                now=self.NOW)
            self.assertFalse(result["signed"], result)
            self.assertEqual(result["reason"], "dust_payout")
        result = guard.escrow_distribution(
            self.distribution([WORLD.burn(VAULT, "twenty-five", 25,
                                          holder=51)]),
            now=self.NOW)
        self.assertTrue(result["signed"], result)
        self.assertEqual(result["statement"]["body"]["outputs"][0]["sats"],
                         24 * self.ESCROW // 1_000_000)
        self.assertEqual(result["statement"]["body"]["outputs"][0]["sats"],
                         333)

    def test_order_cannot_improve_a_payout(self):
        payouts = []
        for name, order in (("escrow-order-1", (0, 1)),
                            ("escrow-order-2", (1, 0))):
            guard, _ = self.settled(name)
            burns = [WORLD.burn(VAULT, "x", 500_000, holder=53),
                     WORLD.burn(VAULT, "y", 500_000, holder=54)]
            current, seen = self.ESCROW, {}
            for i in order:
                request = self.distribution([burns[i]], current=current)
                result = guard.escrow_distribution(request, now=self.NOW)
                self.assertTrue(result["signed"], result)
                seen[i] = result["statement"]["body"]["outputs"][0]["sats"]
                current = request["change_sats"]
            payouts.append(seen)
            # The fee share and rounding stay behind, named residual.
            self.assertGreater(current, 0)
        self.assertEqual(payouts[0], payouts[1])

    def test_fake_burn_inflated_output_and_fee_from_escrow(self):
        guard, _ = self.settled("escrow-attacks")
        fake = WORLD.burn(VAULT, "fake", 100_000,
                          secret=(99).to_bytes(32, "big"))
        self.assertEqual(
            guard.escrow_distribution(self.distribution([fake]),
                                      now=self.NOW)["reason"],
            "burn_evidence_not_from_pinned_observer")
        burn = WORLD.burn(VAULT, "c", 100_000, holder=55)
        inflated = self.distribution([burn])
        inflated["outputs"][0]["sats"] += 1
        inflated["change_sats"] -= 1
        self.assertEqual(
            guard.escrow_distribution(inflated, now=self.NOW)["reason"],
            "distribution_outputs_mismatch")
        fee_inside = self.distribution([burn])
        fee_inside["fee_input_sats"] = 0
        self.assertEqual(
            guard.escrow_distribution(fee_inside, now=self.NOW)["reason"],
            "fee_not_external")
        too_much = WORLD.burn(VAULT, "d", 1_000_001, holder=56)
        self.assertEqual(
            guard.escrow_distribution(self.distribution([too_much]),
                                      now=self.NOW)["reason"],
            "burns_exceed_obligation")

    def test_fallback_margin_and_unfunded_escrow(self):
        guard, _ = cloned_guard("escrow-unfunded")
        burn = WORLD.burn(VAULT, "e", 100_000, holder=57)
        self.assertEqual(
            guard.escrow_distribution(self.distribution([burn]),
                                      now=self.NOW)["reason"],
            "escrow_not_funded")
        guard, _ = self.settled("escrow-margin")
        late = SETUP["escrow_fallback_locktime"] - 6 * DAY
        self.assertEqual(
            guard.escrow_distribution(self.distribution([burn]),
                                      now=late)["reason"],
            "inside_fallback_margin")


class TestThresholdEmulation(unittest.TestCase):
    def test_five_of_seven_offline_and_attacks(self):
        emu = emulation.GuardEmulation(WORLD, _TMP / "emu")
        terms = emu.collect("setup_terms", SETUP, now=CREATED)
        self.assertTrue(terms["approved"], terms["refusals"])
        self.assertEqual(len(terms["signatures"]), 7)
        bundle = emu.collect("setup_bundle",
                             {"vault_id": VAULT, "entries": BUNDLE},
                             now=CREATED + 3600)
        self.assertTrue(bundle["approved"], bundle["refusals"])

        # The pair's theft shapes, put to every honest guard: a refund
        # one satoshi better for the HP, and a roll diverting change.
        now = CREATED + DAY
        improved = WORLD.refund_request(SETUP, 1, 7_200_000, now)
        improved["outputs"]["hp_sats"] += 1
        improved["outputs"]["escrow_sats"] -= 1
        refused = emu.collect("refund_update", improved, now=now)
        self.assertFalse(refused["approved"])
        self.assertEqual([r["reason"] for r in refused["refusals"]],
                         ["refund_split_mismatch"] * 7)

        diverted = WORLD.roll_request(SETUP, 11_700_000, CREATED + 2 * DAY)
        diverted["hp_change_sats"] += 100_000
        refused = emu.collect("cooperative_roll", diverted,
                              now=CREATED + 2 * DAY)
        self.assertFalse(refused["approved"])
        self.assertEqual([r["reason"] for r in refused["refusals"]],
                         ["roll_amounts_mismatch"] * 7)

        honest = emu.collect(
            "refund_update",
            WORLD.refund_request(SETUP, 1, 7_200_000, now), now=now)
        self.assertTrue(honest["approved"], honest["refusals"])

        # Two offline still reaches five; three offline does not sign.
        two_down = emu.collect(
            "refund_update",
            WORLD.refund_request(SETUP, 2, 7_500_000, CREATED + 2 * DAY),
            now=CREATED + 2 * DAY, online=range(1, 6))
        self.assertTrue(two_down["approved"], two_down["refusals"])
        self.assertEqual(len(two_down["signatures"]), 5)
        three_down = emu.collect(
            "refund_update",
            WORLD.refund_request(SETUP, 3, 7_500_000, CREATED + 3 * DAY),
            now=CREATED + 3 * DAY, online=range(1, 5))
        self.assertFalse(three_down["approved"])
        self.assertEqual(len(three_down["signatures"]), 4)

        # Settlement and escrow: fake burn refused by all, honest
        # distribution approved with two down, restart re-pays nothing.
        settle_now = CREATED + 10 * DAY
        evidence = WORLD.settlement_evidence(SETUP, outcome_index=61)
        self.assertTrue(all(r["accepted"] for r in
                            emu.observe(evidence, now=settle_now)))
        escrow_sats = evidence["escrow_sats"]
        fake = WORLD.burn(VAULT, "emu-fake", 100_000,
                          secret=(99).to_bytes(32, "big"))
        refused = emu.collect(
            "escrow_distribution",
            WORLD.distribution_request(
                VAULT, [fake], total_sats=escrow_sats,
                obligation_cents=1_000_000, current_sats=escrow_sats),
            now=settle_now)
        self.assertFalse(refused["approved"])
        self.assertEqual(len(refused["refusals"]), 7)
        burn = WORLD.burn(VAULT, "emu-a", 400_000, holder=58)
        request = WORLD.distribution_request(
            VAULT, [burn], total_sats=escrow_sats,
            obligation_cents=1_000_000, current_sats=escrow_sats)
        paid = emu.collect("escrow_distribution", request, now=settle_now,
                           online=range(1, 6))
        self.assertTrue(paid["approved"], paid["refusals"])
        emu.restart(1)
        again = emu.nodes[1].escrow_distribution(
            WORLD.distribution_request(
                VAULT, [burn], total_sats=escrow_sats,
                obligation_cents=1_000_000,
                current_sats=request["change_sats"]),
            now=settle_now)
        self.assertEqual(again["reason"], "burn_evidence_reused")


if __name__ == "__main__":
    unittest.main()

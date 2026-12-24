"""Frozen accrual: the numbers first, then a rule-agnostic verdict.

FROZEN_ACCRUAL_VERDICT.md.  The oracle is the canonical vault stated
by hand -- mint 100,000 cents, entry 10,000,000 cents per bitcoin,
lock 2,000,580 satoshis, a 580-satoshi buffer sized at 58 entry
cents, three accrued days freezing 20 hedge-provider and 4 fund
cents -- settled by the real engine recovery door, and the presigned
waterfall's own published splits.  Every policy below is a test
policy stated whole in the test: the module has no default, because
who bears an unsegregated spend is the author's economic decision,
and these tests must not smuggle one in either.  What they pin is
what each candidate pays whom, and that a verdict under any of them
conserves, closes once and survives a restart only by re-verifying.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import accrual_verdict as av  # noqa: E402
from accrual_verdict import VerdictRefused  # noqa: E402
from token_ledger import TokenLedger  # noqa: E402

MINT, P0, TOTAL = 100_000, 10_000_000, 2_000_580
GENESIS = "11" * 32
SECRETS = {f"judge{i}": bytes([i + 1]) * 32 for i in range(3)}
JUDGES = {j: av._bip340.pubkey_from_secret(s).hex()
          for j, s in SECRETS.items()}


def claim(escrow=1_000_000, hp=1_000_368, price=P0, days=3,
          vault="v1", txid="ab" * 32):
    """One real engine recovery, frozen, then read as a claim."""
    ledger = TokenLedger()
    ledger.activate_vault(vault, "alice", "henry", MINT, "lock",
                          mint_fee_bps=0)
    if days:
        ledger.accrue_stability_fee(vault, days)
    observation = {"buffer_sats": 580, "total_sats": TOTAL,
                   "holder_escrow_sats": escrow, "hp_output_sats": hp,
                   "network_fee_sats": TOTAL - escrow - hp,
                   "price_cents_per_btc": price}
    ledger.record_l1_settlement_without_roll(
        vault, min(MINT, escrow * price // 10 ** 8),
        hp * price // 10 ** 8, f"{txid}:0",
        buffer_recovery=observation)
    record = ledger.vault_record(vault)["stability_buffer_recovery"]
    return av.frozen_claim(record, vault, "henry", MINT, MINT, P0,
                           f"{txid}:0")


def policy(**over):
    stated = {"rule_id": "test-policy", "price_rule": "entry",
              "source": "hp_output", "cap": "none",
              "shortage": "pro_rata", "holder_senior": True,
              "max_fee_sats": 1_000, "max_price_age_seconds": None,
              "authority": {"kind": "deterministic"}}
    stated.update(over)
    return stated


def verdict(c, pol=None, coins=None, fee=32, seq=0, release=None,
            at=1_000_000):
    pol = pol or policy()
    if coins is None:
        coins = ([{"outpoint": c["recovery_outpoint"][:-1] + "1",
                   "sats": c["hp_output_sats"]}]
                 if pol["source"] == "hp_output" else [])
    source = sum(q["sats"] for q in coins)
    quote = av.quote_release(c, pol, source, fee, release, at)
    return {"version": 1, "seq": seq, "genesis_fingerprint": GENESIS,
            "claim_id": c["claim_id"], "policy": pol,
            "release_price": release, "verdict_at": at,
            "source_coins": coins, "payouts_sats": quote["payouts_sats"],
            "destinations": {"hp": "22" * 32, "fund": "33" * 32,
                             "change": "44" * 32},
            "fee_sats": fee,
            "change_sats": source - fee
            - sum(quote["payouts_sats"].values())}


class TheNumbersTests(unittest.TestCase):
    def test_the_frozen_claim_exactly(self):
        c = claim()
        self.assertEqual((c["hp_cents"], c["fund_cents"],
                          c["entry_buffer_cents"], c["buffer_sats"],
                          c["accrued_days"]), (20, 4, 58, 580, 3))
        self.assertEqual(av.holder_shortfall_sats(c), 0)
        self.assertEqual(av.waterfall_room_sats(c), 580)

    def test_a_cents_price_pays_better_in_a_crash_than_presigned(self):
        # Half price: the waterfall has 368 satoshis of room for the
        # WHOLE cycle's buffer; three days' cents at the recovery
        # price want 480, and a whole cycle's 57 cents want 1,140 --
        # twice the buffer that ever existed.  Quarter price: the
        # waterfall pays the buffer nothing, the cents want 960.
        half = claim(2_000_000, 368, P0 // 2)
        quarter = claim(2_000_368, 0, P0 // 4)
        double = claim(500_000, 1_500_368, 2 * P0)
        self.assertEqual([av.waterfall_room_sats(c)
                          for c in (half, quarter, double)],
                         [368, 0, 580])
        for c, cents_par in ((half, 480), (quarter, 960),
                             (double, 120)):
            q = av.quote_release(c, policy(price_rule="recovery",
                                           source="reserve"),
                                 10 ** 6, 0)
            self.assertEqual(sum(q["desired_sats"].values()), cents_par)
            # The entry price and the buffer's own fraction never
            # move: 200 + 40, the satoshis actually pre-funded.
            for rule in ("entry", "buffer_fraction"):
                q = av.quote_release(c, policy(price_rule=rule,
                                               source="reserve"),
                                     10 ** 6, 0)
                self.assertEqual(q["desired_sats"],
                                 {"hp": 200, "fund": 40})
        whole = claim(2_000_000, 368, P0 // 2, days=7)
        q = av.quote_release(whole, policy(price_rule="recovery",
                                           source="reserve"), 10 ** 6, 0)
        self.assertEqual((whole["hp_cents"], whole["fund_cents"]),
                         (46, 11))
        self.assertEqual(sum(q["desired_sats"].values()), 1_140)

    def test_a_release_price_is_a_timing_option(self):
        c = claim()
        pol = policy(price_rule="release", source="reserve",
                     max_price_age_seconds=3_600)
        cheap = av.quote_release(
            c, pol, 10 ** 6, 0,
            {"price_cents_per_btc": P0 // 2, "attested_at": 999_000},
            1_000_000)
        dear = av.quote_release(
            c, pol, 10 ** 6, 0,
            {"price_cents_per_btc": 2 * P0, "attested_at": 999_000},
            1_000_000)
        # Same claim, same coins: waiting for the cheap attestation
        # quadruples the satoshis.  Whoever chooses the day chooses
        # the amount, which no entry-priced rule allows.
        self.assertEqual((sum(cheap["desired_sats"].values()),
                          sum(dear["desired_sats"].values())), (480, 120))
        for attested in (1_000_001, 1_000_000 - 3_601):  # future, stale
            with self.assertRaises(VerdictRefused):
                av.quote_release(
                    c, pol, 10 ** 6, 0,
                    {"price_cents_per_btc": P0,
                     "attested_at": attested}, 1_000_000)

    def test_seniority_shortage_and_caps_in_satoshis(self):
        # Holders short 100,000, a 100,100 hedge-provider coin: a
        # senior policy leaves 100 satoshis for accrual, split
        # pro-rata 83/17; a non-senior one pays the whole 240 ahead
        # of the short holders.  The reserve is not a restoration.
        short = claim(900_000, 100_100)
        self.assertEqual(av.holder_shortfall_sats(short), 100_000)
        q = av.quote_release(short, policy(), 100_100, 0)
        self.assertEqual((q["holder_reserve_sats"], q["payouts_sats"]),
                         (100_000, {"hp": 83, "fund": 17}))
        q = av.quote_release(short, policy(holder_senior=False),
                             100_100, 0)
        self.assertEqual(q["payouts_sats"], {"hp": 200, "fund": 40})
        # The wired escrow door refuses an escrow above par, so a
        # senior escrow source has no excess to pay from, ever.
        q = av.quote_release(claim(), policy(source="escrow_pool"),
                             1_000_000, 0)
        self.assertEqual(q["payouts_sats"], {"hp": 0, "fund": 0})
        # One compelled vault's 116-satoshi fund coin against a 240
        # claim: pro-rata, hedge first, fund first, or refused.
        for shortage, paid in (("pro_rata", {"hp": 97, "fund": 19}),
                               ("hp_first", {"hp": 116, "fund": 0}),
                               ("fund_first", {"hp": 76, "fund": 40})):
            q = av.quote_release(claim(), policy(source="reserve",
                                                 shortage=shortage),
                                 116, 0)
            self.assertEqual(q["payouts_sats"], paid)
        with self.assertRaises(VerdictRefused):
            av.quote_release(claim(), policy(source="reserve",
                                             shortage="refuse"), 116, 0)
        # A waterfall cap trims the crash's cents-par 480 to the 368
        # the presigned path had room for, whole cycle and all.
        q = av.quote_release(claim(2_000_000, 368, P0 // 2),
                             policy(price_rule="recovery",
                                    source="reserve",
                                    cap="waterfall_room"), 10 ** 6, 0)
        self.assertEqual((q["cap_sats"], q["payouts_sats"]),
                         (368, {"hp": 307, "fund": 61}))

    def test_nothing_frozen_and_presigned_refuse(self):
        with self.assertRaises(VerdictRefused):
            claim(days=0)
        with self.assertRaises(VerdictRefused):
            av.frozen_claim({"attribution": "presigned"}, "v1", "h",
                            MINT, MINT, P0, "ab" * 32 + ":0")


class TheVerdictTests(unittest.TestCase):
    def test_a_deterministic_release_conserves_and_closes_once(self):
        c, book = claim(), av.AccrualVerdictBook()
        entry = book.apply(c, verdict(c), {})
        v = entry["verdict"]
        self.assertEqual(v["payouts_sats"], {"hp": 200, "fund": 40})
        self.assertEqual(1_000_368, 240 + v["fee_sats"]
                         + v["change_sats"])
        with self.assertRaises(VerdictRefused):      # double release
            book.apply(c, verdict(c, seq=1), {})
        # Another vault may not spend the closed verdict's coin.
        other = claim(vault="v2", txid="cd" * 32)
        pol = policy(source="reserve")
        reused = verdict(other, pol, seq=1, coins=[
            {"outpoint": "ab" * 32 + ":1", "sats": 10_000}])
        with self.assertRaises(VerdictRefused):
            book.apply(other, reused, {})

    def test_write_off_is_a_policy_not_silence(self):
        c = claim(1_000_000, 0)          # the fee took everything else
        book = av.AccrualVerdictBook()
        entry = book.apply(c, verdict(c, policy(source="write_off"),
                                      fee=0), {})
        self.assertEqual(entry["verdict"]["payouts_sats"],
                         {"hp": 0, "fund": 0})
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 200, "fund": 40})
        with self.assertRaises(VerdictRefused):
            # No hedge-provider output, no hedge-provider source.
            av.AccrualVerdictBook().apply(
                c, verdict(c, coins=[{"outpoint": "ab" * 32 + ":1",
                                      "sats": 500}]), {})

    def test_a_judge_threshold_signs_the_whole_body(self):
        c = claim()
        pol = policy(authority={"kind": "judge_threshold",
                                "threshold": 2, "judges": JUDGES})
        v = verdict(c, pol)
        sigs = {j: av.sign_verdict(SECRETS[j], v)
                for j in ("judge0", "judge2")}
        av.AccrualVerdictBook().apply(c, v, sigs)
        moved = copy.deepcopy(v)
        moved["destinations"]["hp"] = "55" * 32   # redirected after
        cases = [(v, {"judge0": sigs["judge0"]}),          # below 2
                 (v, {**sigs, "stranger": sigs["judge0"]}),
                 (moved, sigs),
                 (v, {j: av.sign_verdict(b"\x09" * 32, v)
                      for j in sigs})]                      # wrong keys
        for body, given in cases:
            with self.assertRaises(VerdictRefused):
                av.AccrualVerdictBook().apply(c, body, given)
        with self.assertRaises(VerdictRefused):
            # A signature beside a deterministic policy.
            av.AccrualVerdictBook().apply(c, verdict(c), sigs)

    def test_divergent_and_hostile_refused_whole(self):
        c = claim()
        good = verdict(c)
        cases = []
        for mutate in (
                lambda v: v.update(payouts_sats={"hp": 201, "fund": 40}),
                lambda v: v.update(change_sats=v["change_sats"] - 1),
                lambda v: v.update(fee_sats=1_001),
                lambda v: v.update(seq=1),                 # a gap
                lambda v: v.update(claim_id="00" * 32),    # another claim
                lambda v: v.update(genesis_fingerprint="zz" * 32),
                lambda v: v["source_coins"][0].update(sats=1_000_367),
                lambda v: v["source_coins"][0].update(
                    outpoint="ab" * 32 + ":2"),
                lambda v: v["policy"].pop("source"),       # no default
                lambda v: v["policy"].update(source="miners"),
                lambda v: v.update(extra=1),
                lambda v: v.update(source_coins=v["source_coins"] * 65),
                lambda v: v.update(fee_sats=10 ** 200_000),
                lambda v: v.update(release_price={
                    "price_cents_per_btc": P0, "attested_at": 1})):
            v = copy.deepcopy(good)
            mutate(v)
            cases.append(v)
        for v in cases:
            book = av.AccrualVerdictBook()
            with self.assertRaises(VerdictRefused):
                book.apply(c, v, {})
            self.assertEqual(len(book), 0)
        # Another recovery's verdict over this claim, and a claim
        # with one cent hand-edited past its id.
        other = claim(vault="v2", txid="cd" * 32)
        with self.assertRaises(VerdictRefused):
            av.AccrualVerdictBook().apply(c, verdict(other), {})
        edited = {**c, "hp_cents": 21}
        with self.assertRaises(VerdictRefused):
            av.AccrualVerdictBook().apply(edited, good, {})
        # Two judges, one key, is not a threshold.
        with self.assertRaises(VerdictRefused):
            av.quote_release(c, policy(authority={
                "kind": "judge_threshold", "threshold": 2,
                "judges": {"a": JUDGES["judge0"],
                           "b": JUDGES["judge0"]}}), 10 ** 6, 0)

    def test_restart_reverifies_and_a_hand_edit_fails_there(self):
        c, book = claim(), av.AccrualVerdictBook()
        pol = policy(authority={"kind": "judge_threshold",
                                "threshold": 2, "judges": JUDGES})
        v = verdict(c, pol)
        book.apply(c, v, {j: av.sign_verdict(SECRETS[j], v)
                          for j in ("judge0", "judge1")})
        second = claim(vault="v2", txid="cd" * 32)
        book.apply(second, verdict(second, policy(source="write_off"),
                                   fee=0, seq=1), {})
        again = av.AccrualVerdictBook.from_dict(
            copy.deepcopy(book.to_dict()))
        self.assertEqual(len(again), 2)
        with self.assertRaises(VerdictRefused):   # replayed entry
            again.apply(c, verdict(c, seq=2), {})
        for mutate in (
                lambda s: s["entries"][0]["verdict"].update(
                    change_sats=s["entries"][0]["verdict"]
                    ["change_sats"] + 1),
                lambda s: s["entries"][0]["claim"].update(hp_cents=21),
                lambda s: s["entries"].append(s["entries"][0]),
                lambda s: s.update(entries=s["entries"] * 60_000)):
            store = copy.deepcopy(book.to_dict())
            mutate(store)
            with self.assertRaises(VerdictRefused):
                av.AccrualVerdictBook.from_dict(store)


class AdoptedPolicyTests(unittest.TestCase):
    """The author's adopted rule (2026-12-19, DECISIONS.md section 7).

    The generic mechanism above still has no default and these tests
    do not give it one: the adopted rule is a policy stated whole by
    an explicit function, pinned field by field, and what it pays is
    pinned against the same hand-stated canonical vault."""

    def test_the_adopted_policy_exactly(self):
        self.assertEqual(av.adopted_policy(), {
            "rule_id": av.ADOPTED_RULE_ID, "price_rule": "entry",
            "source": "hp_output", "cap": "waterfall_room",
            "shortage": "pro_rata", "holder_senior": True,
            "max_fee_sats": 0, "max_price_age_seconds": None,
            "authority": {"kind": "deterministic"}})
        self.assertEqual(av.adopted_writeoff_policy()["source"],
                         "write_off")
        # The reserve is rejected by name: it is not a branch.
        self.assertNotIn(av.adopted_policy()["source"],
                         ("reserve", "escrow_pool", "bonds"))

    def test_canonical_claim_pays_200_40_fee_free(self):
        c, book = claim(), av.AccrualVerdictBook()
        pol = av.adopted_policy_for(c)
        self.assertEqual(pol, av.adopted_policy())
        entry = book.apply(c, verdict(c, pol, fee=0), {})
        v = entry["verdict"]
        self.assertEqual(v["payouts_sats"], {"hp": 200, "fund": 40})
        self.assertEqual(v["change_sats"], 1_000_368 - 240)
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 0, "fund": 0})
        with self.assertRaises(VerdictRefused):
            # The adopted layer pays no network fee at all.
            av.quote_release(c, pol, c["hp_output_sats"], 1)

    def test_crash_pays_entry_price_never_better_than_presigned(self):
        # Half price: cents-par would want 480; the adopted rule
        # pays the entry-price 240 out of the 368-satoshi coin,
        # capped by the waterfall room, change 128 back.
        c = claim(2_000_000, 368, P0 // 2)
        q = av.quote_release(c, av.adopted_policy_for(c), 368, 0)
        self.assertEqual((q["desired_sats"], q["cap_sats"],
                          q["payouts_sats"]),
                         ({"hp": 200, "fund": 40}, 368,
                          {"hp": 200, "fund": 40}))
        # At every price the adopted payouts stay inside the room
        # the presigned waterfall had -- a buyer of the hedge-
        # provider output inherits at most this, known at entry.
        for price in (P0 // 4, P0 // 2, P0, 2 * P0, 10 * P0):
            c = claim(1_000_000, 1_000_368, price)
            q = av.quote_release(c, av.adopted_policy(), 1_000_368, 0)
            self.assertLessEqual(sum(q["payouts_sats"].values()),
                                 av.waterfall_room_sats(c))

    def test_holders_first_then_pro_rata_residue_written_off(self):
        # Holders short 100,000 beside a 100,100 coin: the reserve
        # is booked first, 100 satoshis remain, split pro-rata
        # 83/17, and the other 140 are named unpaid -- written off,
        # not owed by the reserve, the pool or the bonds.
        c = claim(900_000, 100_100)
        q = av.quote_release(c, av.adopted_policy_for(c), 100_100, 0)
        self.assertEqual(q["holder_reserve_sats"], 100_000)
        self.assertEqual(q["payouts_sats"], {"hp": 83, "fund": 17})
        self.assertEqual(q["unpaid_sats"], {"hp": 117, "fund": 23})

    def test_coin_gone_closes_as_write_off_naming_every_satoshi(self):
        c = claim(2_000_368, 0, P0 // 4)   # the fee took the coin
        pol = av.adopted_policy_for(c)
        self.assertEqual(pol, av.adopted_writeoff_policy())
        book = av.AccrualVerdictBook()
        entry = book.apply(c, verdict(c, pol, fee=0), {})
        self.assertEqual(entry["verdict"]["payouts_sats"],
                         {"hp": 0, "fund": 0})
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 200, "fund": 40})
        with self.assertRaises(VerdictRefused):
            # The hp branch over a recovery that paid no hp coin.
            av.AccrualVerdictBook().apply(
                c, verdict(c, av.adopted_policy(), fee=0), {})


class AdoptedReleaseWiringTests(unittest.TestCase):
    """The adopted release wired into the book's own sequence.

    Round 51 (2026-12-24): until here the adopted policy existed but
    no caller built its verdict -- the book was only ever fed
    hand-built verdicts in tests.  ``release_adopted`` derives every
    field a presenter could otherwise type (branch, coin, payouts,
    fee, change, sequence) from the claim and the adopted policy;
    the caller names only genesis, destinations and the instant.
    Wiring into the exit store and the engine books is still a
    named remainder, not claimed here."""

    DESTS = {"hp": "22" * 32, "fund": "33" * 32, "change": "44" * 32}

    def test_canonical_release_is_derived_whole_and_closes_once(self):
        c, book = claim(), av.AccrualVerdictBook()
        entry = av.release_adopted(book, c, GENESIS, self.DESTS,
                                   1_000_000)
        v = entry["verdict"]
        self.assertEqual(v["policy"], av.adopted_policy())
        self.assertEqual(v["source_coins"], [
            {"outpoint": "ab" * 32 + ":1", "sats": 1_000_368}])
        self.assertEqual(v["payouts_sats"], {"hp": 200, "fund": 40})
        self.assertEqual((v["fee_sats"], v["change_sats"], v["seq"]),
                         (0, 1_000_368 - 240, 0))
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 0, "fund": 0})
        with self.assertRaises(VerdictRefused):      # closes once
            av.release_adopted(book, c, GENESIS, self.DESTS, 1_000_001)
        self.assertEqual(len(book), 1)

    def test_sequence_is_the_books_own_and_restart_reverifies(self):
        book = av.AccrualVerdictBook()
        first = claim()
        second = claim(vault="v2", txid="cd" * 32)
        av.release_adopted(book, first, GENESIS, self.DESTS, 1_000_000)
        entry = av.release_adopted(book, second, GENESIS, self.DESTS,
                                   1_000_100)
        self.assertEqual(entry["verdict"]["seq"], 1)
        again = av.AccrualVerdictBook.from_dict(
            copy.deepcopy(book.to_dict()))
        self.assertEqual(len(again), 2)
        store = copy.deepcopy(book.to_dict())
        store["entries"][0]["verdict"]["payouts_sats"]["hp"] = 201
        with self.assertRaises(VerdictRefused):
            av.AccrualVerdictBook.from_dict(store)

    def test_holders_first_and_write_off_branches_run_wired(self):
        short = claim(900_000, 100_100)
        book = av.AccrualVerdictBook()
        entry = av.release_adopted(book, short, GENESIS, self.DESTS,
                                   1_000_000)
        self.assertEqual(entry["verdict"]["payouts_sats"],
                         {"hp": 83, "fund": 17})
        self.assertEqual(entry["quote"]["holder_reserve_sats"],
                         100_000)
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 117, "fund": 23})
        gone = claim(2_000_368, 0, P0 // 4)
        book = av.AccrualVerdictBook()
        entry = av.release_adopted(book, gone, GENESIS, self.DESTS,
                                   1_000_000)
        v = entry["verdict"]
        self.assertEqual(v["policy"], av.adopted_writeoff_policy())
        self.assertEqual((v["source_coins"], v["payouts_sats"],
                          v["change_sats"]),
                         ([], {"hp": 0, "fund": 0}, 0))
        self.assertEqual(entry["quote"]["unpaid_sats"],
                         {"hp": 200, "fund": 40})

    def test_a_second_genesis_or_bad_destination_refuses(self):
        c, book = claim(), av.AccrualVerdictBook()
        av.release_adopted(book, c, GENESIS, self.DESTS, 1_000_000)
        other = claim(vault="v2", txid="cd" * 32)
        with self.assertRaises(VerdictRefused):      # another system
            av.release_adopted(book, other, "99" * 32, self.DESTS,
                               1_000_100)
        with self.assertRaises(VerdictRefused):      # unnamed change
            av.release_adopted(av.AccrualVerdictBook(), c, GENESIS,
                               {"hp": "22" * 32, "fund": "33" * 32},
                               1_000_000)
        self.assertEqual(len(book), 1)


if __name__ == "__main__":
    unittest.main()

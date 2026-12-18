"""Live-vault FIFO redeem tests, adversarial first.

Before this slice the wired path paid only from funded escrow: a
holder whose vaults never settled had no exit, and the settlement
split was bounded, not re-derived, so a presenter chose the legs
inside the bound.  Every refusal below is one of those holes offered
back: a younger vault before an older one, an extra vault, one
satoshi moved between legs, a raised fee, a swapped tag, a fourth
output, a claim the pool already covers, a replayed nonce.

The oracle is independent: the split is recomputed here from the
design's waterfall stated in the whitepaper arithmetic (holder first
at floor(M/P1), buffer subordinated, a fifth of the paid buffer to
the fund, fixed 212-satoshi fee), never by calling the producer for
the expected legs of a transaction; payouts are checked against
exact rational pro-rata by the exits suite's own oracle.
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bridge import ESCROW_SCRIPT, escrow_commitment  # noqa: E402
from chains import canonical, encode_tx, item_id  # noqa: E402
from engine_exits import (FUND_LEG_SCRIPT, HP_LEG_SCRIPT,  # noqa: E402
                          WiredExitsEngine, cet_split_sats,
                          fund_leg_commitment, hp_leg_commitment)
import breaker_evidence  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import USER2, ExitWorld, check_pool, fee_for  # noqa: E402
from test_engine_wiring import (MINT, PRICE, STEP, USER, buffer_for,  # noqa: E402
                                exposure_for, vault_id)

TOTAL = exposure_for(MINT, buffer_for(), PRICE)      # 2,000,580 sats


def oracle_split(price, mint=MINT, p0=PRICE, total=TOTAL):
    """The waterfall, stated here: no producer call."""
    per_side = mint * 100_000_000 // p0
    buffer_sats = total - 2 * per_side
    net = total - 212
    holder = min(mint * 100_000_000 // price, net)
    paid = min(buffer_sats, net - holder)
    fund = paid // 5                                  # 20%, floored
    return {"holder": holder, "hp": net - holder - fund,
            "fund": fund, "fee": 212, "buffer": buffer_sats}


def oracle_outputs(vault, price):
    leg = oracle_split(price)
    outputs = [{"sats": leg["holder"], "script": ESCROW_SCRIPT,
                "commitment": escrow_commitment(vault, MINT)}]
    if leg["hp"]:
        outputs.append({"sats": leg["hp"], "script": HP_LEG_SCRIPT,
                        "commitment": hp_leg_commitment(vault)})
    if leg["fund"]:
        outputs.append({"sats": leg["fund"], "script": FUND_LEG_SCRIPT,
                        "commitment": fund_leg_commitment(vault)})
    return outputs


class LiveWorld(ExitWorld):
    def prepare_settlement(self, vault=1, price=PRICE, mutate=None,
                           tier="normal", reference_price=None,
                           reference=None, signers=None):
        vault = vault_id(vault) if isinstance(vault, int) else vault
        birth = self.system.state()["registry"][vault]
        ts = self.l1.blocks[-1]["header"]["timestamp"] + STEP
        session, result, proposals, acceptances = \
            self.settlement_evidence(vault, ts, price, tier=tier,
                                     signers=signers)
        if reference is None:
            reference = self.settlement_reference(
                vault, ts, price if reference_price is None
                else reference_price)
        outputs = oracle_outputs(vault, price)
        if mutate:
            outputs = mutate(copy.deepcopy(outputs))
        txid, vout = birth["outpoint"].rsplit(":", 1)
        tx = encode_tx("escrow", [(txid, int(vout))], outputs)
        self.l1.add_block([tx], timestamp=ts)
        for _ in range(5):
            self.l1.add_block(
                timestamp=self.l1.blocks[-1]["header"]["timestamp"] + STEP)
        return ({"vault_id": vault, "outpoint": f"{item_id(tx)}:0",
                 "price_cents_per_btc": price, "session_id": session,
                 "evidence_root": result.evidence_root,
                 "twap_start": ts - 3600, "twap_end": ts,
                 "proposals": proposals, "acceptances": acceptances,
                 "tier": tier, "breaker_reference": reference,
                 "breaker_root":
                     breaker_evidence.evidence_digest(reference)}, tx)

    def redeem_live(self, settlements, who=USER, cents=50_000, seq=None,
                    nonce=None, claim=None):
        seq = self.system.next_seq if seq is None else seq
        claim = claim or self.claim("live_redeem", seq, who=who,
                                    cents=cents, nonce=nonce)
        record = {"version": 2, "kind": "live_redeem", "seq": seq,
                   "claim": claim,
                   "settlements": [x for x, _ in settlements]}
        out = self.system.redeem_live(
            record, self.l1.blocks,
            [self.l1.proof_for(item_id(tx)) for _, tx in settlements])
        self.nonces[claim["account"]] = claim["nonce"] + 1
        return out, record


class SplitOracleTests(unittest.TestCase):
    def test_split_matches_the_waterfall_at_every_price(self):
        self.assertEqual(TOTAL, 2_000_580)
        self.assertEqual(oracle_split(PRICE),
                         {"holder": 1_000_000, "hp": 1_000_252,
                          "fund": 116, "fee": 212, "buffer": 580})
        for price in (PRICE // 10, PRICE * 2 // 5, PRICE // 2, PRICE,
                      PRICE * 3 // 2, PRICE * 2, PRICE * 8, PRICE * 40,
                      9_876_543, 3_333_333):
            split = cet_split_sats(MINT, PRICE, TOTAL, price)
            want = oracle_split(price)
            self.assertEqual(split["holder_escrow_sats"], want["holder"])
            self.assertEqual(split["hp_leg_sats"] + split["hp_fee_sats"],
                             want["hp"])
            self.assertEqual(split["fund_fee_sats"], want["fund"])
            self.assertEqual(want["holder"] + want["hp"] + want["fund"]
                             + want["fee"], TOTAL)   # exact, tails too
            self.assertLessEqual(want["holder"],
                                 MINT * 100_000_000 // price)
        # Low tail: buffer pays the holder first, nobody else is paid.
        low = cet_split_sats(MINT, PRICE, TOTAL, PRICE * 2 // 5)
        self.assertEqual((low["tail"], low["hp_leg_sats"],
                          low["fund_fee_sats"]), ("low", 0, 0))
        self.assertGreater(low["shortfall_sats"], 0)


class FifoTests(unittest.TestCase):
    def two_vaults(self):
        w = LiveWorld()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2)
        return w

    def test_claim_spanning_two_vaults_settles_oldest_first_exactly(self):
        w = self.two_vaults()
        settlements = [w.prepare_settlement(1), w.prepare_settlement(2)]
        out, _ = w.redeem_live(settlements, cents=150_000)
        self.assertEqual([x["vault_id"] for x in out["settlements"]],
                         [vault_id(1), vault_id(2)])
        self.assertEqual(out["shortfall_cents"], 150_000)
        for x in out["settlements"]:
            self.assertEqual(x["sats"], 1_000_000)
            self.assertEqual(x["global_loss_added_cents"], 0)
            self.assertEqual(w.system.vault_record(x["vault_id"])["state"],
                             "CLOSED")
        check_pool(self, 2_000_000, 2 * MINT, out["payouts"])
        self.assertEqual(out["payouts"][0]["sats"]
                         + out["pool_sats_remaining"], 2_000_000)
        # What the claim did not consume stays for the holders behind it.
        self.assertEqual(out["pool_claim_cents_remaining"],
                         2 * MINT - (150_000 - fee_for(150_000)))
        self.assertEqual(w.system.next_seq, 4)       # one sequence
        rest = w.burn([{"who": USER, "cents": 40_000}])
        self.assertGreater(rest["payouts"][0]["sats"], 0)

    def test_queue_jump_extra_and_reversed_vaults_refused_whole(self):
        w = self.two_vaults()
        younger = w.prepare_settlement(2)
        with self.assertRaises(WiringRefused):       # vault 2 first
            w.redeem_live([younger], cents=50_000)
        self.assertEqual(w.system.next_seq, 3)       # nothing burned
        self.assertEqual(w.system.exit_state()["pool_sats"], 0)
        oldest = w.prepare_settlement(1)
        with self.assertRaises(WiringRefused):       # extra vault
            w.redeem_live([oldest, younger], cents=50_000)
        with self.assertRaises(WiringRefused):       # reversed head
            w.redeem_live([younger, oldest], cents=150_000)
        with self.assertRaises(WiringRefused):       # same vault twice
            w.redeem_live([oldest, oldest], cents=150_000)
        out, _ = w.redeem_live([oldest, younger], cents=150_000)
        self.assertEqual(len(out["settlements"]), 2)  # honest still works

    def test_pool_first_reservation_respected_and_no_griefing(self):
        w = LiveWorld()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2, recipient=USER2)
        w.settle(vault=1)                            # 100,000 obligation
        locked, _ = w.lock_exit(cents=60_000)        # 40,000 unreserved
        settlement = w.prepare_settlement(2)
        with self.assertRaises(WiringRefused):       # pool covers it
            w.redeem_live([settlement], who=USER2, cents=40_000)
        out, _ = w.redeem_live([settlement], who=USER2, cents=50_000)
        self.assertEqual(out["shortfall_cents"], 10_000)
        exits = w.system.exit_state()
        self.assertEqual(exits["reserved_cents"], 60_000)
        self.assertEqual(exits["locks"][locked["lock_id"]]["state"],
                         "locked")
        # The locked holder's money is still there, in full.
        self.assertGreaterEqual(
            w.system.state()["exits"]["pool_claim_cents"], 60_000)


class LyingSplitTests(unittest.TestCase):
    def refused(self, mutate):
        w = LiveWorld()
        w.mint()
        settlement = w.prepare_settlement(1, mutate=mutate)
        with self.assertRaises(WiringRefused):
            w.redeem_live([settlement], cents=50_000)
        self.assertEqual(w.system.next_seq, 2)
        self.assertEqual(w.system.satd_balance(f"xonly:{USER}"),
                         MINT - fee_for(MINT))
        self.assertEqual(w.system.vault_record(vault_id(1))["state"],
                         "ACTIVE")

    def test_one_satoshi_fee_tag_and_fourth_output(self):
        def steal(out):                              # holder +1, hp -1
            out[0]["sats"] += 1
            out[1]["sats"] -= 1
            return out

        def raise_fee(out):                          # presenter pockets it
            out[1]["sats"] -= 1_000
            return out

        def swap_tag(out):
            out[2]["script"] = HP_LEG_SCRIPT
            return out

        def fourth(out):
            out[1]["sats"] -= 500
            return out + [{"sats": 500, "script": "elsewhere",
                           "commitment": None}]

        def drop_fund(out):
            out[1]["sats"] += out[2]["sats"]
            return out[:2]

        for mutate in (steal, raise_fee, swap_tag, fourth, drop_fund):
            self.refused(mutate)

    def test_low_tail_settles_at_the_real_loss(self):
        w = LiveWorld()
        w.mint()
        price = PRICE * 2 // 5                       # 0.4x entry
        out, _ = w.redeem_live([w.prepare_settlement(1, price=price)],
                               cents=50_000)
        leg = oracle_split(price)
        self.assertEqual(out["settlements"][0]["sats"], leg["holder"])
        self.assertEqual(leg["holder"], TOTAL - 212)  # everything left
        self.assertEqual(out["settlements"][0]["holder_leg_cents"],
                         leg["holder"] * price // 100_000_000)
        self.assertGreater(out["settlements"][0]
                           ["global_loss_added_cents"], 0)
        check_pool(self, leg["holder"], MINT, out["payouts"])


class AsymmetryAndReplayTests(unittest.TestCase):
    def test_live_redeem_open_under_breaker_failed_set_and_halt(self):
        w = LiveWorld()
        w.mint()
        w.system.record_breaker(True, "breaker:test")
        self.assertGreater(w.redeem_live(
            [w.prepare_settlement(1)], cents=50_000)[0]
            ["payouts"][0]["sats"], 0)
        w2 = LiveWorld()
        w2.mint()
        settlement = w2.prepare_settlement(1)        # settled, then failed
        w2.system.record_oracle_set_failed("failed:test", 2)
        self.assertGreater(w2.redeem_live([settlement], cents=50_000)[0]
                           ["payouts"][0]["sats"], 0)
        w3 = LiveWorld()
        w3.mint(vault=1, seq=1)
        w3.mint(vault=2, seq=2, recipient=USER2)
        w3.system.record_adjudicated_theft(vault_id(2), "verdict:test",
                                           "cd" * 32, 2)
        self.assertGreater(w3.redeem_live(
            [w3.prepare_settlement(1)], cents=50_000)[0]
            ["payouts"][0]["sats"], 0)

    def test_replay_double_redeem_restart_and_edited_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = LiveWorld(path=path)
            w.mint(vault=1, seq=1)
            w.mint(vault=2, seq=2)
            first = w.prepare_settlement(1)
            out, _ = w.redeem_live([first], cents=50_000)
            second = w.prepare_settlement(2)
            with self.assertRaises(WiringRefused):   # same nonce again
                w.redeem_live([second], cents=60_000, nonce=0)
            with self.assertRaises(WiringRefused):   # above the balance
                w.redeem_live([second], cents=10 ** 9)
            w.system = WiredExitsEngine(path=path, clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.next_seq, 4)
            self.assertEqual(w.system.exit_state()["pool_sats"],
                             out["pool_sats_remaining"])
            with self.assertRaises(WiringRefused):   # nullifier survived
                w.redeem_live([second], cents=60_000, nonce=0)
            # The settled vault can never be compelled or booked again.
            with self.assertRaises(WiringRefused):
                w.redeem_live([first], cents=60_000)
            out2, _ = w.redeem_live([second], cents=60_000)
            self.assertEqual(out2["settlements"][0]["vault_id"], vault_id(2))
            with open(path) as fh:
                envelope = json.load(fh)
            self.assertEqual(envelope["version"], 3)
            envelope["state"]["exits"]["log"][0]["settlements"][0][
                "split"]["fund_fee_sats"] += 1       # one edited satoshi
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "wb") as fh:
                fh.write(canonical(envelope))
            with self.assertRaises(WiringRefused):
                WiredExitsEngine(path=path, **w.cfg)


if __name__ == "__main__":
    unittest.main()

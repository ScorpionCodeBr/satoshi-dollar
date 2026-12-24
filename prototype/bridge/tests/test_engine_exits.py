"""Wired exit tests, adversarial first.

Before this slice a holder in the mandatory path could be born and
could not leave: the engine's escrow took cent legs and a proof id a
caller typed, and the Phase 1 bridge paid from balances the wired
path keeps empty.  Every refusal below is one of those exits, or a
neighbour of it, offered to the wired path: typed legs, an escrow
beside a live lock, another account's burn, a burn above the balance
or into a locked holder's reservation, a replayed nonce, a
re-included settlement, a forced exit a block early.

The oracle is independent of the producer where numbers matter:
pro-rata shares are checked against exact ``Fraction`` arithmetic
(within one satoshi, summing to the floored pool, never the
producer's formula), fees and legs are stated from the design's
arithmetic, and conservation is summed from what went in and what
came out.  Round 0 evidence is built with the consensus module
because that is what honest oracles run; assertions never call it
for the answer.
"""

import copy
import json
import os
import sys
import tempfile
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bridge import (ESCROW_SCRIPT, FORCED_EXIT_WINDOW_BLOCKS,  # noqa: E402
                    escrow_commitment, exit_request_commitment,
                    pubkey_from_secret)
from chains import L1Chain, encode_tx, item_id  # noqa: E402
import engine_exits  # noqa: E402
from engine_exits import (HP_LEG_SCRIPT, WiredExitsEngine,  # noqa: E402
                          exit_anchor_commitment, hp_leg_commitment,
                          sign_claim)
import breaker_evidence  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
import price_consensus  # noqa: E402  (path set by engine_wiring)
from test_engine_wiring import (BASE, BOND_UNITS, MINT, ORACLE_SECRETS, PRICE,  # noqa: E402
                                SOURCES, STEP, USER, World, buffer_for,
                                ceil_div, config, exposure_for, secret,
                                vault_id)

USER2 = pubkey_from_secret(secret(33)).hex()
SECRETS = {USER: secret(31), USER2: secret(33)}


def fee_for(cents):
    return -(-cents * 10 // 10_000)      # 10 bps redeem fee, ceiled:
    # splitting a redeem into 999-cent pieces never dodges it


class ExitWorld(World):
    def __init__(self, path=None, bonds=BOND_UNITS):
        self.cfg = config()
        self._pin_bonds(bonds)
        self.now = None
        self.l1 = L1Chain()
        self.l1.add_block(timestamp=BASE)
        self.system = WiredExitsEngine(path=path,
                                       clock=self.operator_clock,
                                       **self.cfg)
        self.nonces = {}

    # -- settlement evidence and escrow --
    def settlement_evidence(self, vault, end, price=PRICE,
                            tier="normal", signers=None):
        start = end - 3600
        need = 6 if tier == "stress" else 5
        signers = signers or tuple(range(1, need + 1))
        session = price_consensus.session_id_for(
            oracle_set_id=self.system.oracle_set_id, vault_id=vault,
            attestation_type="settlement", tier=tier,
            twap_start=start, twap_end=end)
        proposals = [price_consensus.make_proposal(
            identity_secret=ORACLE_SECRETS[i], oracle_id=i,
            session_id=session,
            closes_cents={t: price for t in range(start, end, 60)},
            sources=SOURCES, twap_start=start, twap_end=end)
            for i in signers]
        result = price_consensus.select_consensus(
            proposals, session_id=session, twap_start=start, twap_end=end,
            identity_pubkeys=self.cfg["oracle_identity_pubkeys"],
            threshold=need)
        acceptances = [price_consensus.make_acceptance(
            identity_secret=ORACLE_SECRETS[i], oracle_id=i, result=result)
            for i in signers]
        return session, result, proposals, acceptances

    def settlement_reference(self, vault, end, price):
        # The reference hour under the roster that prices the
        # settlement; rotation overrides this to the birth roster.
        return self.breaker_reference(vault, end, price)

    def prepare_escrow(self, vault=1, seq=None, price=PRICE, sats=None,
                       obligation=MINT, end_offset=0, spend=None,
                       extra_input=False, hp=True, confirm=5, chain=None,
                       tier="normal", reference_price=None,
                       reference=None, signers=None):
        chain = chain or self.l1
        vault = vault_id(vault) if isinstance(vault, int) else vault
        birth = self.system.state()["registry"][vault]
        if sats is None:                  # par at the settlement price
            sats = ceil_div(obligation * 100_000_000, price)
        ts = chain.blocks[-1]["header"]["timestamp"] + STEP
        if extra_input:
            coin = encode_tx("coinbase", [], [{"sats": 5000,
                                               "script": "miner",
                                               "commitment": None}],
                             {"height": chain.tip_height + 1})
            chain.add_block([coin], timestamp=ts)
            ts += STEP
        end = ts + end_offset
        session, result, proposals, acceptances = \
            self.settlement_evidence(vault, end, price, tier=tier,
                                     signers=signers)
        if reference is None:
            reference = self.settlement_reference(
                vault, end, price if reference_price is None
                else reference_price)
        source = spend or birth["outpoint"]
        inputs = [tuple([source.rsplit(":", 1)[0],
                         int(source.rsplit(":", 1)[1])])]
        if extra_input:
            inputs.append((item_id(coin), 0))
        outputs = [{"sats": sats, "script": ESCROW_SCRIPT,
                    "commitment": escrow_commitment(vault, obligation)}]
        rest = birth["collateral_sats"] - sats
        if hp and rest > 1000:
            outputs.append({"sats": rest - 1000, "script": HP_LEG_SCRIPT,
                            "commitment": hp_leg_commitment(vault)})
        tx = encode_tx("escrow", inputs, outputs)
        chain.add_block([tx], timestamp=ts)
        for _ in range(confirm):
            chain.add_block(
                timestamp=chain.blocks[-1]["header"]["timestamp"] + STEP)
        record = {"version": 2, "kind": "escrow",
                  "seq": seq if seq is not None else self.system.next_seq,
                  "vault_id": vault, "obligation_cents": obligation,
                  "outpoint": f"{item_id(tx)}:0",
                  "price_cents_per_btc": price, "session_id": session,
                  "evidence_root": result.evidence_root,
                  "twap_start": end - 3600, "twap_end": end,
                  "proposals": proposals, "acceptances": acceptances,
                  "tier": tier, "breaker_reference": reference,
                  "breaker_root":
                      breaker_evidence.evidence_digest(reference)}
        return record, tx

    def settle(self, **kw):
        record, tx = self.prepare_escrow(**kw)
        return self.system.fund_escrow(
            record, self.l1.blocks, self.l1.proof_for(item_id(tx))), record, tx

    def minted_and_settled(self, **kw):
        self.mint()
        return self.settle(**kw)

    # -- holder records --
    def claim(self, kind, seq, who=USER, cents=10_000, dest="l1-a",
              nonce=None, key=None, **extra):
        nonce = self.nonces.get(who, 0) if nonce is None else nonce
        body = {"account": who, "nonce": nonce, "cents": cents,
                "destination": dest, **extra}
        return sign_claim(key or SECRETS[who], kind, seq, body)

    def burn(self, claims, seq=None):
        seq = self.system.next_seq if seq is None else seq
        signed = [self.claim("burn", seq, **c) if "sig" not in c else c
                  for c in claims]
        out = self.system.burn(
            {"version": 1, "kind": "burn", "seq": seq, "claims": signed},
            self.l1.blocks)
        for c in signed:
            self.nonces[c["account"]] = c["nonce"] + 1
        return out

    def lock_exit(self, who=USER, cents=10_000, dest="l1-a", seq=None):
        seq = self.system.next_seq if seq is None else seq
        tip = self.l1.blocks[-1]["header"]
        body = self.claim("exit_lock", seq, who=who, cents=cents, dest=dest,
                          l1_tip_height=tip["height"],
                          l1_tip_hash=L1Chain.header_hash(tip))
        record = {"version": 1, "kind": "exit_lock", "seq": seq, **body}
        out = self.system.lock_exit(record, self.l1.blocks)
        self.nonces[who] = body["nonce"] + 1
        return out, record

    def l1_tx(self, kind, commitment, script="exit"):
        ts = self._next_ts()
        coin = encode_tx("coinbase", [], [{"sats": 1000, "script": "miner",
                                           "commitment": None}],
                         {"height": self.l1.tip_height + 1})
        self.l1.add_block([coin], timestamp=ts)
        tx = encode_tx(kind, [(item_id(coin), 0)],
                       [{"sats": 1000, "script": script,
                         "commitment": commitment}])
        self.l1.add_block([tx], timestamp=ts + STEP)
        return tx

    def anchor_and_request(self, lock_id):
        anchor = self.l1_tx("anchor", exit_anchor_commitment(lock_id),
                            "anchor")
        request = self.l1_tx("exit_request",
                             exit_request_commitment(lock_id))
        return anchor, request

    def execute(self, lock_id, anchor, request, seq=None):
        seq = self.system.next_seq if seq is None else seq
        return self.system.execute_forced_exit(
            {"version": 1, "kind": "forced_exit", "seq": seq,
             "lock_id": lock_id}, self.l1.blocks,
            self.l1.proof_for(item_id(anchor)),
            self.l1.proof_for(item_id(request)))


def check_pool(case, before_sats, before_claims, payouts):
    """Independent oracle: floored pool, each share within one satoshi
    of the exact rational share of that pool, exact conservation."""
    total_net = sum(p["net_cents"] for p in payouts)
    pool = before_sats * total_net // before_claims
    case.assertEqual(sum(p["sats"] for p in payouts), pool)
    for p in payouts:
        exact = Fraction(pool * p["net_cents"], total_net)
        case.assertLessEqual(abs(Fraction(p["sats"]) - exact), 1)
        case.assertEqual(p["fee_cents"], fee_for(p["cents"]))
        case.assertEqual(p["net_cents"], p["cents"] - p["fee_cents"])
    return pool


class EscrowTests(unittest.TestCase):
    def test_settlement_books_verified_sats_and_closes_the_vault(self):
        w = ExitWorld()
        out, _, _ = w.minted_and_settled()
        collateral = exposure_for(MINT, buffer_for(), PRICE)
        self.assertEqual(out["sats"], ceil_div(MINT * 100_000_000, PRICE))
        self.assertEqual(out["sats"] + out["hp_leg_sats"]
                         + out["l1_fee_sats"], collateral)
        self.assertEqual(out["l1_fee_sats"], 1000)
        self.assertEqual(out["holder_leg_cents"], MINT)   # par, capped
        self.assertEqual(out["global_loss_added_cents"], 0)
        self.assertEqual(w.system.vault_record(vault_id(1))["state"],
                         "CLOSED")
        exits = w.system.exit_state()
        self.assertEqual(exits["pool_sats"], out["sats"])
        self.assertEqual(exits["pool_claim_cents"], MINT)
        self.assertEqual(w.system.next_seq, 3)            # one sequence

    def test_crash_settlement_books_the_real_loss(self):
        # Price halved, escrow is 80% of par in sats: the cent leg is
        # floored at the re-derived price and the shortfall is loss,
        # not a typed number and not hidden.
        w = ExitWorld()
        w.mint()
        half = PRICE // 2
        par = ceil_div(MINT * 100_000_000, half)
        sats = par * 4 // 5
        out, _, _ = w.settle(price=half, sats=sats)
        self.assertEqual(out["holder_leg_cents"],
                         sats * half // 100_000_000)
        self.assertEqual(out["global_loss_added_cents"],
                         MINT - sats * half // 100_000_000)
        self.assertGreater(out["global_loss_added_cents"], 0)

    def test_typed_inflated_or_beside_the_lock_escrows_refused(self):
        w = ExitWorld()
        w.mint()
        record, tx = w.prepare_escrow(sats=ceil_div(
            MINT * 100_000_000, PRICE) + 1)               # one sat over par
        with self.assertRaises(WiringRefused):
            w.system.fund_escrow(record, w.l1.blocks,
                                 w.l1.proof_for(item_id(tx)))
        self.assertEqual(w.system.next_seq, 2)            # nothing burned
        w2 = ExitWorld()
        w2.mint()
        record, tx = w2.prepare_escrow(extra_input=True)
        with self.assertRaises(WiringRefused):
            w2.system.fund_escrow(record, w2.l1.blocks,
                                  w2.l1.proof_for(item_id(tx)))
        w3 = ExitWorld()
        w3.mint()
        record, tx = w3.prepare_escrow(obligation=MINT - 1)
        with self.assertRaises(WiringRefused):
            w3.system.fund_escrow(record, w3.l1.blocks,
                                  w3.l1.proof_for(item_id(tx)))
        w4 = ExitWorld()
        w4.mint()
        record, tx = w4.prepare_escrow()
        record["price_cents_per_btc"] = 999_999_999       # typed price
        with self.assertRaises(WiringRefused):
            w4.system.fund_escrow(record, w4.l1.blocks,
                                  w4.l1.proof_for(item_id(tx)))
        w5 = ExitWorld()
        w5.mint()
        record, tx = w5.prepare_escrow(end_offset=-660)   # stale at settle
        with self.assertRaises(WiringRefused):
            w5.system.fund_escrow(record, w5.l1.blocks,
                                  w5.l1.proof_for(item_id(tx)))

    def test_booking_long_after_settlement_still_works(self):
        # Fresh at settlement, not at presentation: liveness.
        w = ExitWorld()
        w.mint()
        record, tx = w.prepare_escrow()
        w.l1.mine(200)
        out = w.system.fund_escrow(record, w.l1.blocks,
                                   w.l1.proof_for(item_id(tx)))
        self.assertEqual(out["obligation_cents"], MINT)

    def test_replay_and_reorg_reinclusion_book_nothing_twice(self):
        w = ExitWorld()
        w.mint()
        record, tx = w.prepare_escrow()
        escrow_height = w.l1.tip_height - 5
        w.system.fund_escrow(record, w.l1.blocks,
                             w.l1.proof_for(item_id(tx)))
        again = copy.deepcopy(record)
        again["seq"] = w.system.next_seq
        with self.assertRaises(WiringRefused):
            w.system.fund_escrow(again, w.l1.blocks,
                                 w.l1.proof_for(item_id(tx)))
        # Deep reorg: same settlement transaction, new history, more
        # work.  Bitcoin's finality limit is real; a second booking is
        # still refused by the permanent nullifiers.
        fork = w.l1.fork_at(escrow_height)
        fork.add_block([tx], timestamp=(
            fork.blocks[-1]["header"]["timestamp"] + STEP))
        fork.mine(12)
        with self.assertRaises(WiringRefused):
            w.system.fund_escrow(again, fork.blocks,
                                 fork.proof_for(item_id(tx)))
        self.assertEqual(w.system.exit_state()["pool_claim_cents"], MINT)


class BurnTests(unittest.TestCase):
    def two_holders(self):
        w = ExitWorld()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2, recipient=USER2)
        w.settle(vault=1, sats=900_001)                   # awkward pool
        return w

    def test_batch_conserves_exactly_and_order_pays_nobody(self):
        results = []
        for order in (0, 1):
            w = self.two_holders()
            before = w.system.exit_state()
            claims = [{"who": USER, "cents": 30_001, "dest": "l1-a"},
                      {"who": USER2, "cents": 17_777, "dest": "l1-b"}]
            if order:
                claims.reverse()
            out = w.burn(claims)
            check_pool(self, before["pool_sats"],
                       before["pool_claim_cents"], out["payouts"])
            self.assertEqual(
                sum(p["sats"] for p in out["payouts"])
                + out["pool_sats_remaining"], before["pool_sats"])
            self.assertEqual(
                sum(p["net_cents"] for p in out["payouts"])
                + out["pool_claim_cents_remaining"],
                before["pool_claim_cents"])
            results.append({p["account"]: p["sats"]
                            for p in out["payouts"]})
            # Engine balances really fell, by the gross signed cents.
            self.assertEqual(w.system.satd_balance(f"xonly:{USER}"),
                             MINT - fee_for(MINT) - 30_001)
        self.assertEqual(results[0], results[1])

    def test_no_first_come_advantage(self):
        # Leaving first, alone, never pays more per net cent than the
        # same claim inside a batch, and the remainder stays pooled.
        w = self.two_holders()
        solo = w.burn([{"who": USER, "cents": 30_001}])["payouts"][0]
        w2 = self.two_holders()
        batch = w2.burn([{"who": USER, "cents": 30_001},
                         {"who": USER2, "cents": 17_777, "dest": "l1-b"}])
        inside = [p for p in batch["payouts"] if p["account"] == USER][0]
        self.assertLessEqual(solo["sats"], inside["sats"] + 1)
        self.assertGreaterEqual(w.system.exit_state()["pool_sats"], 0)

    def test_another_account_over_balance_and_replay_refused(self):
        w = ExitWorld()
        w.minted_and_settled()
        seq = w.system.next_seq
        forged = w.claim("burn", seq, who=USER, key=secret(99))
        with self.assertRaises(WiringRefused):
            w.system.burn({"version": 1, "kind": "burn", "seq": seq,
                           "claims": [forged]}, w.l1.blocks)
        with self.assertRaises(WiringRefused):            # above balance
            w.burn([{"who": USER, "cents": MINT}])
        self.assertEqual(w.system.next_seq, seq)          # nothing burned
        out = w.burn([{"who": USER, "cents": 10_000}])
        self.assertEqual(out["payouts"][0]["cents"], 10_000)
        # Same nonce, different claim, fresh sequence: paid once.
        seq = w.system.next_seq
        replay = w.claim("burn", seq, who=USER, cents=5_000, nonce=0,
                         dest="l1-elsewhere")
        with self.assertRaises(WiringRefused):
            w.system.burn({"version": 1, "kind": "burn", "seq": seq,
                           "claims": [replay]}, w.l1.blocks)
        with self.assertRaises(WiringRefused):            # skipped nonce
            w.burn([{"who": USER, "cents": 5_000, "nonce": 7}])

    def test_burn_before_escrow_and_against_spent_escrow_refused(self):
        w = ExitWorld()
        w.mint()
        with self.assertRaises(WiringRefused):
            w.burn([{"who": USER, "cents": 10_000}])
        _, _, tx = w.settle()
        spend = encode_tx("spend", [(item_id(tx), 0)],
                          [{"sats": 1000, "script": "elsewhere",
                            "commitment": None}])
        w.l1.add_block([spend], timestamp=w._next_ts())
        with self.assertRaises(WiringRefused):
            w.burn([{"who": USER, "cents": 10_000}])
        self.assertEqual(w.system.satd_balance(f"xonly:{USER}"),
                         MINT - fee_for(MINT))


class ForcedExitTests(unittest.TestCase):
    def test_reservation_window_and_single_payout(self):
        w = ExitWorld()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2, recipient=USER2)
        w.settle(vault=1, sats=900_001)
        locked, _ = w.lock_exit(cents=60_000)
        self.assertEqual(w.system.satd_balance(f"xonly:{USER}"),
                         MINT - fee_for(MINT) - 60_000)
        with self.assertRaises(WiringRefused):   # into the reservation
            w.burn([{"who": USER2, "cents": 40_001, "dest": "l1-b"}])
        w.burn([{"who": USER2, "cents": 40_000, "dest": "l1-b"}])
        anchor, request = w.anchor_and_request(locked["lock_id"])
        with self.assertRaises(WiringRefused):   # window not elapsed
            w.execute(locked["lock_id"], anchor, request)
        request_height = w.l1.proof_for(item_id(request))["height"]
        w.l1.mine(FORCED_EXIT_WINDOW_BLOCKS
                  - (w.l1.tip_height - request_height) - 1)
        with self.assertRaises(WiringRefused):   # one block short
            w.execute(locked["lock_id"], anchor, request)
        before = w.system.exit_state()
        w.l1.mine(1)
        out = w.execute(locked["lock_id"], anchor, request)
        check_pool(self, before["pool_sats"], before["pool_claim_cents"],
                   [out["payout"]])
        self.assertEqual(out["waited_blocks"], FORCED_EXIT_WINDOW_BLOCKS)
        self.assertEqual(w.system.exit_state()["reserved_cents"], 0)
        with self.assertRaises(WiringRefused):   # never twice
            w.execute(locked["lock_id"], anchor, request)
        # Conservation over the whole life: paid + pooled = escrowed,
        # and the pooled residual is the fee accounts' claim cents.
        exits = w.system.exit_state()
        paid = sum(p["sats"] for e in exits["log"]
                   for p in e.get("payouts", []))
        self.assertEqual(paid + exits["pool_sats"], 900_001)
        self.assertEqual(exits["pool_claim_cents"],
                         fee_for(40_000) + fee_for(60_000))

    def test_clock_before_the_lock_or_for_another_lock_refused(self):
        w = ExitWorld()
        w.minted_and_settled()
        # A request mined before the lock binds its tip cannot be the
        # lock's clock, even committing to the right id afterwards is
        # impossible -- so the attack here is another lock's request.
        first, _ = w.lock_exit(cents=10_000)
        anchor, request = w.anchor_and_request(first["lock_id"])
        second, _ = w.lock_exit(cents=10_000)
        w.l1.mine(FORCED_EXIT_WINDOW_BLOCKS)
        with self.assertRaises(WiringRefused):
            w.execute(second["lock_id"], anchor, request)
        out = w.execute(first["lock_id"], anchor, request)
        self.assertEqual(out["payout"]["cents"], 10_000)


class AsymmetryTests(unittest.TestCase):
    def test_exits_open_under_breaker_failed_set_and_terminal_halt(self):
        # Breaker: escrow books and burns while mint is stopped.
        w = ExitWorld()
        w.mint()
        w.system.record_breaker(True, "breaker:test")
        w.settle()
        w.burn([{"who": USER, "cents": 10_000}])
        # Failed set: no price is needed to leave a funded pool.
        w2 = ExitWorld()
        w2.minted_and_settled()
        w2.system.record_oracle_set_failed("failed:test", 2)
        locked, _ = w2.lock_exit(cents=10_000)
        w2.burn([{"who": USER, "cents": 10_000}])
        anchor, request = w2.anchor_and_request(locked["lock_id"])
        w2.l1.mine(FORCED_EXIT_WINDOW_BLOCKS)
        self.assertEqual(w2.execute(locked["lock_id"], anchor,
                                    request)["payout"]["cents"], 10_000)
        # Terminal theft halt: births dead forever, money not trapped.
        w3 = ExitWorld()
        w3.mint(vault=1, seq=1)
        w3.mint(vault=2, seq=2, recipient=USER2)
        w3.system.record_adjudicated_theft(vault_id(2), "verdict:test",
                                           "cd" * 32, 2)
        record, tx = w3.prepare(vault=3, seq=3)
        with self.assertRaises(WiringRefused):
            w3.system.mint(record, w3.l1.blocks, w3.proof(tx))
        w3.settle(vault=1)
        out = w3.burn([{"who": USER, "cents": 50_000}])
        self.assertGreater(out["payouts"][0]["sats"], 0)


class PersistenceTests(unittest.TestCase):
    def test_restart_keeps_nullifiers_reservation_and_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = ExitWorld(path=path)
            w.minted_and_settled()
            w.burn([{"who": USER, "cents": 10_000}])
            locked, _ = w.lock_exit(cents=20_000)
            seq = w.system.next_seq
            w.system = WiredExitsEngine(path=path, clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.next_seq, seq)
            self.assertEqual(w.system.exit_state()["reserved_cents"], 20_000)
            replay = w.claim("burn", seq, who=USER, cents=1_000, nonce=0)
            with self.assertRaises(WiringRefused):   # double spend, after
                w.system.burn({"version": 1, "kind": "burn", "seq": seq,
                               "claims": [replay]}, w.l1.blocks)
            anchor, request = w.anchor_and_request(locked["lock_id"])
            w.l1.mine(FORCED_EXIT_WINDOW_BLOCKS)
            self.assertEqual(w.execute(locked["lock_id"], anchor,
                                       request)["payout"]["cents"], 20_000)
            # A hand-edited pool does not re-derive from the log.
            with open(path) as fh:
                envelope = json.load(fh)
            envelope["state"]["exits"]["pool_sats"] += 1
            import hashlib
            from chains import canonical
            envelope["checksum"] = hashlib.sha256(
                canonical(envelope["state"])).hexdigest()
            with open(path, "wb") as fh:
                fh.write(canonical(envelope))
            with self.assertRaises(WiringRefused):
                WiredExitsEngine(path=path, **w.cfg)

    def test_version_1_births_only_store_gains_empty_exit_books(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)                 # the parent, version 1
            w.mint()
            system = WiredExitsEngine(path=path, clock=w.operator_clock, **w.cfg)
            self.assertEqual(system.next_seq, 2)
            self.assertEqual(system.exit_state()["pool_sats"], 0)
            self.assertEqual(system.state()["satd_supply_cents"], MINT)


class ReplayScaleTests(unittest.TestCase):
    """The replay is linear in the log, and exact at scale.

    Every load and booking replays the whole exit log, so the
    membership books inside the replay are sets: with list scans a
    4,000-entry log cost ~272 ms of CPU per replay, growing with the
    square of the log (measured 2026-12-24); as sets the same log
    costs ~5 ms and grows linearly.  No wall-clock assertion here --
    shared machines lie -- the pin is that a large log replays to
    the exact books an independent sum derives, and that a repeated
    outpoint or vault anywhere in it is still refused by name."""

    def test_two_thousand_escrows_replay_exact_and_duplicates_refused(self):
        n = 2_000
        log = [{"kind": "escrow", "outpoint": f"{i:064x}:0",
                "vault_id": f"vault-{i}", "sats": 1_000 + i,
                "obligation_cents": 500 + i} for i in range(n)]
        books, coins, outstanding, _, _ = \
            engine_exits._replay_exit_log(log, {})
        self.assertEqual(books["pool_sats"],
                         sum(1_000 + i for i in range(n)))
        self.assertEqual(books["pool_claim_cents"],
                         sum(500 + i for i in range(n)))
        self.assertEqual(len(books["escrow_outpoints"]), n)
        self.assertEqual(len(books["settled_vaults"]), n)
        self.assertEqual(outstanding, {})
        self.assertEqual(len(coins), n)
        dup_outpoint = log + [dict(log[7], vault_id="vault-other")]
        with self.assertRaises(WiringRefused):
            engine_exits._replay_exit_log(dup_outpoint, {})
        dup_vault = log + [dict(log[7], outpoint=f"{n:064x}:0")]
        with self.assertRaises(WiringRefused):
            engine_exits._replay_exit_log(dup_vault, {})


if __name__ == "__main__":
    unittest.main()

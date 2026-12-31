"""Bridge emulation tests, including the adversarial pass.

The oracle here is independent of the producer: conservation is
checked by summing what went in and what came out, pro-rata shares
against exact ``Fraction`` arithmetic and brute enumeration of small
cases, and chain rules by building the attack and watching it fail.
No test recomputes an expected value with the function under test.
"""

import copy
import os
import random
import sys
import tempfile
import unittest
from fractions import Fraction
from itertools import product

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bridge import (ESCROW_SCRIPT, FORCED_EXIT_WINDOW_BLOCKS,  # noqa: E402
                    ISSUANCE_FINALITY, L1_CONFIRMATIONS, VAULT_SCRIPT,
                    Bridge, BridgeError, allocate_pro_rata,
                    anchor_commitment, decode_record, escrow_commitment,
                    exit_request_commitment, lock_commitment,
                    pubkey_from_secret, sign_record)
from chains import (ChainError, IssuanceChain, L1Chain, encode_tx,  # noqa: E402
                    item_id)

SECRETS = {n: bytes([0] * 31 + [i + 1]) for i, n in
           enumerate(("alice", "bob", "carol", "mallory"))}
ACCT = {n: pubkey_from_secret(s).hex() for n, s in SECRETS.items()}
TERMS = "ab" * 32


class World:
    def __init__(self, path=None):
        self.bridge = Bridge(path=path)
        self.l1 = L1Chain()
        self.nonces = {}

    def _coins(self, sats):
        return (self.l1.coinbase(sats), 0)

    def lock(self, vault="vault-1", cents=100_000, who="alice",
             collateral=200_000_000, confirm=True, chain=None):
        chain = chain or self.l1
        source = (chain.coinbase(collateral), 0)
        tx = encode_tx("lock", [source], [{
            "sats": collateral, "script": VAULT_SCRIPT,
            "commitment": lock_commitment(vault, cents, ACCT[who],
                                          TERMS, collateral)}])
        chain.add_block([tx])
        if confirm:
            chain.mine(L1_CONFIRMATIONS - 1)
        return tx

    def mint(self, tx, vault="vault-1", cents=100_000, who="alice",
             chain=None, **kw):
        chain = chain or self.l1
        return self.bridge.mint(chain.blocks, chain.proof_for(item_id(tx)),
                                0, vault, cents, ACCT[who], TERMS, **kw)

    def minted(self, **kw):
        tx = self.lock(**kw)
        self.mint(tx, vault=kw.get("vault", "vault-1"),
                  cents=kw.get("cents", 100_000), who=kw.get("who", "alice"))
        return tx

    def settle(self, lock_tx, vault="vault-1", obligation=100_000,
               sats=150_000_000):
        tx = encode_tx("escrow", [(item_id(lock_tx), 0)], [{
            "sats": sats, "script": ESCROW_SCRIPT,
            "commitment": escrow_commitment(vault, obligation)}])
        self.l1.add_block([tx])
        self.l1.mine(L1_CONFIRMATIONS - 1)
        return self.bridge.fund_escrow(
            self.l1.blocks, self.l1.proof_for(item_id(tx)), 0, vault,
            obligation)

    def record(self, kind, who, cents, **extra):
        nonce = self.nonces.get(who, 0)
        self.nonces[who] = nonce + 1
        return sign_record(SECRETS[who], {"kind": kind, "account": ACCT[who],
                                          "nonce": nonce, "cents": cents,
                                          **extra})

    def include(self, raw, finalise=True):
        rid = self.bridge.submit_record(raw)
        if finalise:
            self.bridge.mine_issuance(ISSUANCE_FINALITY - 1)
        return rid

    def proof(self, rid):
        return self.bridge.issuance.proof_for(rid)

    def anchor(self):
        header = self.bridge.issuance.blocks[-1]["header"]
        tx = encode_tx("anchor", [self._coins(1000)], [{
            "sats": 1000, "script": "anchor",
            "commitment": anchor_commitment(
                IssuanceChain.header_hash(header))}])
        self.l1.add_block([tx])
        return tx

    def request(self, lock_id):
        tx = encode_tx("exit_request", [self._coins(1000)], [{
            "sats": 1000, "script": "exit",
            "commitment": exit_request_commitment(lock_id)}])
        self.l1.add_block([tx])
        return tx


class MintTests(unittest.TestCase):
    def test_honest_mint_credits_exactly_the_committed_cents(self):
        w = World()
        result = w.mint(w.lock())
        self.assertEqual(result["confirmations"], L1_CONFIRMATIONS)
        self.assertEqual(w.bridge.balances(), {ACCT["alice"]: 100_000})

    def test_inflated_claim_and_swapped_recipient_break_commitment(self):
        w = World()
        tx = w.lock()
        with self.assertRaises(BridgeError):
            w.mint(tx, cents=100_001)
        with self.assertRaises(BridgeError):
            w.mint(tx, who="mallory")
        self.assertEqual(w.bridge.balances(), {})

    def test_insufficient_confirmations_refused_then_accepted(self):
        w = World()
        tx = w.lock(confirm=False)
        w.l1.mine(L1_CONFIRMATIONS - 2)
        with self.assertRaises(ChainError):
            w.mint(tx)
        w.l1.mine(1)
        w.mint(tx)

    def test_forged_branch_and_tampered_item_refused(self):
        w = World()
        tx = w.lock()
        proof = w.l1.proof_for(item_id(tx))
        forged = dict(proof, branch=[["00" * 32, True]])
        with self.assertRaises(ChainError):
            w.bridge.mint(w.l1.blocks, forged, 0, "vault-1", 100_000,
                          ACCT["alice"], TERMS)
        tampered = dict(proof, item=encode_tx(
            "lock", [("11" * 32, 0)],
            [{"sats": 1, "script": VAULT_SCRIPT,
              "commitment": "22" * 32}]).hex())
        with self.assertRaises(ChainError):
            w.bridge.mint(w.l1.blocks, tampered, 0, "vault-1", 100_000,
                          ACCT["alice"], TERMS)

    def test_replay_same_outpoint_and_second_funding_same_vault(self):
        w = World()
        tx = w.minted()
        with self.assertRaises(BridgeError):       # replay
            w.mint(tx)
        other = w.lock()                            # different coins, same vault
        with self.assertRaises(BridgeError):
            w.mint(other)
        self.assertEqual(w.bridge.balances()[ACCT["alice"]], 100_000)

    def test_spent_lock_output_cannot_mint(self):
        w = World()
        tx = w.lock()
        spend = encode_tx("spend", [(item_id(tx), 0)],
                          [{"sats": 200_000_000, "script": "mallory",
                            "commitment": None}])
        w.l1.add_block([spend])
        with self.assertRaises(BridgeError):
            w.mint(tx)

    def test_shallow_reorg_removing_unconfirmed_lock_kills_proof(self):
        w = World()
        tx = w.lock(confirm=False)
        fork = w.l1.fork_at(w.l1.tip_height)        # lock block dropped
        fork.mine(3)
        self.assertTrue(w.l1.adopt_if_more_work(fork.blocks))
        self.assertIsNone(w.l1.proof_for(item_id(tx)))

    def test_deep_reorg_reinclusion_still_cannot_mint_twice(self):
        """Bitcoin finality limit, honestly: a reorg deeper than the
        confirmation depth can un-back a mint. What must never happen
        is the re-included lock minting a second time."""
        w = World()
        tx = w.minted()
        lock_height = w.l1.proof_for(item_id(tx))["height"]
        fork = w.l1.fork_at(lock_height)
        fork.add_block([tx])                        # same tx, new history
        fork.mine(L1_CONFIRMATIONS + 2)
        self.assertTrue(w.l1.adopt_if_more_work(fork.blocks))
        with self.assertRaises(BridgeError):
            w.mint(tx)
        self.assertEqual(w.bridge.balances()[ACCT["alice"]], 100_000)

    def test_same_work_fork_never_flips_and_double_spend_chain_invalid(self):
        w = World()
        w.lock()
        fork = w.l1.fork_at(w.l1.tip_height)
        fork.mine(1)
        self.assertFalse(w.l1.adopt_if_more_work(fork.blocks))
        bad = L1Chain()
        coin = bad.coinbase(1000)
        for script in ("a", "b"):                   # same coins twice
            bad.add_block([encode_tx("spend", [(coin, 0)],
                                     [{"sats": 1000, "script": script,
                                       "commitment": None}])])
        with self.assertRaises(ChainError):
            bad.validate()

    def test_coinbase_inflation_and_lowered_difficulty_refused(self):
        bad = L1Chain()
        bad.add_block([encode_tx("coinbase", [], [{
            "sats": 21_000_000 * 100_000_000, "script": "mallory",
            "commitment": None}], {"height": 1})])
        with self.assertRaises(ChainError):
            bad.validate()
        w = World()
        tx = w.lock()
        blocks = copy.deepcopy(w.l1.blocks)
        blocks[-1]["header"]["bits"] = 1
        with self.assertRaises(ChainError):
            w.bridge.mint(blocks, w.l1.proof_for(item_id(tx)), 0, "vault-1",
                          100_000, ACCT["alice"], TERMS)


    def test_privately_mined_fork_with_invented_coins_cannot_mint(self):
        w = World()
        w.minted()
        w.l1.mine(10)
        w.bridge._canonical_l1(w.l1.blocks)
        fake = L1Chain()                            # same genesis, less work
        tx = w.lock(vault="fake", who="mallory", chain=fake)
        with self.assertRaises(BridgeError):
            w.bridge.mint(fake.blocks, fake.proof_for(item_id(tx)), 0,
                          "fake", 100_000, ACCT["mallory"], TERMS)


class BurnAndEscrowTests(unittest.TestCase):
    def settled_world(self, sats=150_000_000):
        w = World()
        tx = w.minted()
        w.include(w.record("transfer", "alice", 40_000, to=ACCT["bob"]))
        w.settle(tx, sats=sats)
        return w

    def test_secondary_holder_burn_pays_pro_rata_and_conserves(self):
        w = self.settled_world(sats=100_000_001)
        a = w.include(w.record("burn", "alice", 60_000, destination="l1-a"))
        b = w.include(w.record("burn", "bob", 40_000, destination="l1-b"))
        out = w.bridge.distribute_against_burns(
            w.bridge.issuance.blocks, [w.proof(a), w.proof(b)])
        self.assertEqual(sum(o["sats"] for o in out) + w.bridge.escrow_sats,
                         100_000_001)
        self.assertEqual(w.bridge.obligation_cents, 0)
        for o in out:  # within one satoshi of the exact rational share
            exact = Fraction(100_000_001 * o["cents"], 100_000)
            self.assertLess(abs(Fraction(o["sats"]) - exact), 1)

    def test_double_payout_and_batch_duplicate_refused(self):
        w = self.settled_world()
        a = w.include(w.record("burn", "alice", 10_000, destination="l1-a"))
        with self.assertRaises(BridgeError):
            w.bridge.distribute_against_burns(
                w.bridge.issuance.blocks, [w.proof(a), w.proof(a)])
        w.bridge.distribute_against_burns(w.bridge.issuance.blocks,
                                           [w.proof(a)])
        with self.assertRaises(BridgeError):
            w.bridge.distribute_against_burns(w.bridge.issuance.blocks,
                                               [w.proof(a)])

    def test_same_nonce_two_forks_paid_once(self):
        """Nullifier is (account, nonce): signing two burns with one
        nonce on two forks must not pay twice."""
        w = self.settled_world()
        base = copy.deepcopy(w.bridge.issuance.blocks)
        raw_a = w.record("burn", "alice", 10_000, destination="l1-a")
        a = w.include(raw_a)
        w.bridge.distribute_against_burns(w.bridge.issuance.blocks,
                                           [w.proof(a)])
        fork = IssuanceChain(blocks=base)
        raw_b = sign_record(SECRETS["alice"], {
            "kind": "burn", "account": ACCT["alice"],
            "nonce": w.nonces["alice"] - 1, "cents": 10_000,
            "destination": "l1-mallory"})
        fork.add_block([raw_b])
        fork.mine(ISSUANCE_FINALITY - 1)
        with self.assertRaises(BridgeError):
            w.bridge.distribute_against_burns(
                fork.blocks, [fork.proof_for(item_id(raw_b))])

    def test_forged_issuance_chain_with_real_work_drains_nothing(self):
        w = self.settled_world()
        fake = IssuanceChain()
        from chains import canonical
        fake.add_block([canonical({"kind": "mint", "vault_id": "fake",
                                   "outpoint": "x:0",
                                   "recipient": ACCT["mallory"],
                                   "cents": 100_000})])
        raw = sign_record(SECRETS["mallory"], {
            "kind": "burn", "account": ACCT["mallory"], "nonce": 0,
            "cents": 100_000, "destination": "l1-mallory"})
        fake.add_block([raw])
        fake.mine(ISSUANCE_FINALITY)
        with self.assertRaises(BridgeError):
            w.bridge.distribute_against_burns(
                fake.blocks, [fake.proof_for(item_id(raw))])
        self.assertEqual(w.bridge.escrow_sats, 150_000_000)

    def test_unsigned_and_unfunded_burns_never_enter(self):
        w = self.settled_world()
        forged = sign_record(SECRETS["mallory"], {
            "kind": "burn", "account": ACCT["alice"], "nonce": 1,
            "cents": 1, "destination": "l1-mallory"})
        with self.assertRaises(BridgeError):
            w.bridge.submit_record(forged)
        with self.assertRaises(BridgeError):       # bob has 40,000
            w.bridge.submit_record(w.record("burn", "bob", 40_001,
                                            destination="l1-b"))

    def test_unfinalised_burn_refused_and_escrow_booked_once(self):
        w = World()
        tx = w.minted()
        w.settle(tx)
        again = encode_tx("escrow", [(w.l1.coinbase(1000), 0)], [{
            "sats": 1000, "script": ESCROW_SCRIPT,
            "commitment": escrow_commitment("vault-1", 100_000)}])
        w.l1.add_block([again]); w.l1.mine(L1_CONFIRMATIONS - 1)
        with self.assertRaises(BridgeError):       # vault already settled
            w.bridge.fund_escrow(w.l1.blocks, w.l1.proof_for(item_id(again)),
                                 0, "vault-1", 100_000)
        a = w.include(w.record("burn", "alice", 1, destination="l1-a"),
                      finalise=False)
        with self.assertRaises(ChainError):
            w.bridge.distribute_against_burns(w.bridge.issuance.blocks,
                                               [w.proof(a)])

    def test_escrow_amount_comes_from_output_not_presenter(self):
        w = World()
        tx = w.minted()
        escrow = encode_tx("escrow", [(item_id(tx), 0)], [{
            "sats": 7, "script": ESCROW_SCRIPT,
            "commitment": escrow_commitment("vault-1", 100_000)}])
        w.l1.add_block([escrow])
        w.l1.mine(L1_CONFIRMATIONS - 1)
        got = w.bridge.fund_escrow(w.l1.blocks,
                                   w.l1.proof_for(item_id(escrow)), 0,
                                   "vault-1", 100_000)
        self.assertEqual(got["sats"], 7)


class AllocationOracleTests(unittest.TestCase):
    def test_enumerated_small_cases_conserve_and_stay_within_one_sat(self):
        for escrow, obligation in product(range(0, 60, 7), (1, 3, 10, 33)):
            for cuts in ((1,), (1, 2), (3, 3, 4), (1, 1, 1, 1)):
                if sum(cuts) > obligation:
                    continue
                claims = [(f"n{i}", c) for i, c in enumerate(cuts)]
                shares = allocate_pro_rata(escrow, obligation, claims)
                pool = Fraction(escrow * sum(cuts), obligation)
                self.assertEqual(sum(shares.values()), int(pool))
                self.assertLessEqual(sum(shares.values()), escrow)
                for (n, c) in claims:
                    exact = Fraction(int(pool) * c, sum(cuts))
                    self.assertLess(abs(Fraction(shares[n]) - exact), 1)

    def test_random_batches_and_no_first_come_advantage(self):
        rng = random.Random(20261217)
        for _ in range(300):
            obligation = rng.randrange(1, 10 ** 7)
            escrow = rng.randrange(0, 10 ** 10)
            first = rng.randrange(1, obligation + 1)
            share = allocate_pro_rata(escrow, obligation,
                                      [("a", first)])["a"]
            # Redeeming first can never beat the exact rational share,
            # and those who wait keep at least their exact ratio.
            self.assertLessEqual(Fraction(share),
                                 Fraction(escrow * first, obligation))
            if first < obligation:
                self.assertGreaterEqual(
                    Fraction(escrow - share, obligation - first),
                    Fraction(escrow, obligation))
        claims = [("b", 3), ("a", 3), ("c", 3)]
        self.assertEqual(allocate_pro_rata(100, 9, claims),
                         allocate_pro_rata(100, 9, list(reversed(claims))))


class ForcedExitTests(unittest.TestCase):
    def exit_world(self):
        w = World()
        tx = w.minted()
        w.settle(tx, sats=90_000_000)
        lock_id = w.include(w.record("exit_lock", "alice", 30_000,
                                     destination="l1-a"))
        return w, lock_id

    def test_window_enforced_then_pays_once(self):
        w, lock_id = self.exit_world()
        anchor, request = w.anchor(), w.request(lock_id)
        args = (w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
                w.l1.proof_for(item_id(anchor)),
                w.l1.proof_for(item_id(request)))
        with self.assertRaises(BridgeError):       # window not elapsed
            w.bridge.execute_forced_exit(*args)
        w.l1.mine(FORCED_EXIT_WINDOW_BLOCKS - 1)
        with self.assertRaises(BridgeError):       # one block short
            w.bridge.execute_forced_exit(
                w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
                w.l1.proof_for(item_id(anchor)),
                w.l1.proof_for(item_id(request)))
        w.l1.mine(1)
        out = w.bridge.execute_forced_exit(
            w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
            w.l1.proof_for(item_id(anchor)),
            w.l1.proof_for(item_id(request)))
        self.assertEqual(out["sats"] + w.bridge.escrow_sats, 90_000_000)
        self.assertEqual(out["sats"], 27_000_000)  # 30% of the escrow
        with self.assertRaises(BridgeError):       # never twice
            w.bridge.execute_forced_exit(
                w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
                w.l1.proof_for(item_id(anchor)),
                w.l1.proof_for(item_id(request)))

    def test_request_anchored_before_lock_existed_is_refused(self):
        """The pre-anchoring attack: write the lock record, anchor the
        request, let the window run, lock only afterwards."""
        w = World()
        tx = w.minted()
        w.settle(tx)
        raw = w.record("exit_lock", "alice", 10_000, destination="l1-a")
        request = w.request(item_id(raw))          # before any lock
        w.l1.mine(3)
        lock_id = w.include(raw)
        anchor = w.anchor()                        # anchor after request
        with self.assertRaises(BridgeError):
            w.bridge.execute_forced_exit(
                w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
                w.l1.proof_for(item_id(anchor)),
                w.l1.proof_for(item_id(request)))

    def test_request_for_another_lock_starts_no_clock(self):
        w, lock_id = self.exit_world()
        anchor = w.anchor()
        request = w.request("00" * 32)
        w.l1.mine(3)
        with self.assertRaises(BridgeError):
            w.bridge.execute_forced_exit(
                w.bridge.issuance.blocks, w.proof(lock_id), w.l1.blocks,
                w.l1.proof_for(item_id(anchor)),
                w.l1.proof_for(item_id(request)))


class PersistenceTests(unittest.TestCase):
    def test_restart_keeps_nullifiers_and_tampered_state_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bridge.json")
            w = World(path=path)
            tx = w.minted()
            w.bridge = Bridge(path=path)           # restart before settle
            with self.assertRaises(BridgeError):   # mint nullifier kept
                w.mint(tx)
            w.settle(tx)
            a = w.include(w.record("burn", "alice", 10_000,
                                   destination="l1-a"))
            w.bridge.distribute_against_burns(w.bridge.issuance.blocks,
                                               [w.proof(a)])
            escrow = w.bridge.escrow_sats
            w.bridge = Bridge(path=path)           # restart
            self.assertEqual(w.bridge.escrow_sats, escrow)
            with self.assertRaises(BridgeError):   # payout replay
                w.bridge.distribute_against_burns(
                    w.bridge.issuance.blocks, [w.proof(a)])
            with open(path, "rb") as fh:
                data = fh.read()
            with open(path, "wb") as fh:
                fh.write(data.replace(str(escrow).encode(),
                                      str(escrow + 1).encode(), 1))
            with self.assertRaises(BridgeError):
                Bridge(path=path)


class DecodeRecordHostileTests(unittest.TestCase):
    def test_deeply_nested_record_is_a_named_refusal_not_recursion(self):
        # Regression (round 58): a 50k-deep nested payload made
        # json.loads raise RecursionError, which escaped decode_record
        # raw -- callers catching BridgeError (the named refusal every
        # other malformed record gets) crashed on third-party bytes.
        payload = b"[" * 50_000 + b"]" * 50_000
        with self.assertRaises(BridgeError):
            decode_record(payload)


if __name__ == "__main__":
    unittest.main()

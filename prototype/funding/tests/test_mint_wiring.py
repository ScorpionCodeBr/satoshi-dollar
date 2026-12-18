"""Mint wiring: every not-live neighbour refused, one live birth booked.

Labelled emulation.  The chain, headers and bytes are
``test_confirmation_tracking``'s independent builders (its own merkle
tree and nonce search, no tracker code), the ledger is the engine's
real ``TokenLedger``, and the oracle here re-derives fees, balances,
header times and the vault output by hand.  The claim: supply moves
only for a funding re-derived live at the mint instant, fresh, inside
its seven days, once per outpoint -- and every refusal leaves supply
at exactly what it was.
"""
import inspect, sys, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "engine"))
import test_confirmation_tracking as t
import confirmation_tracking as ct
import mint_wiring as mw
from token_ledger import TokenLedger, TokenLedgerError

CREATED = t.CREATED
AT = CREATED + 3600          # tip of the 6-conf chain is CREATED+4200


class Wired(t.Base):
    def setUp(self):
        super().setUp()
        self.ledger = TokenLedger()
        self.minter = mw.LiveMinter(self.ledger)

    def mint(self, chain, raws=(), pool=(), at=AT, tracker=None,
             minter=None, **kw):
        kw.setdefault("user_account", "user-a")
        kw.setdefault("hp_account", "hp-a")
        return (minter or self.minter).mint(
            tracker or self.t,
            chain.evidence(raws) if isinstance(chain, t.FakeChain) else chain,
            ct.MempoolEvidence(tuple(pool)), observed_at=at, **kw)

    def refused(self, *args, **kw):
        before = self.ledger.satd_supply()
        with self.assertRaises(mw.MintRefused) as caught:
            self.mint(*args, **kw)
        self.assertEqual(self.ledger.satd_supply(), before,
                         "a refused mint moved supply")
        return str(caught.exception)


class NotLiveNeverMints(Wired):
    def test_broadcast_only_and_mempool_states(self):
        empty = t.FakeChain().add()
        self.assertIn("broadcast_unseen", self.refused(empty))
        self.assertIn("in_mempool",
                      self.refused(empty, pool=[self.plan.raw]))
        self.t.register_cpfp_child(self.child.raw)
        self.assertIn("in_mempool_cpfp", self.refused(
            empty, pool=[self.plan.raw, self.child.raw]))
        self.assertIn("anchor_pinned", self.refused(
            empty, pool=[self.plan.raw, self.pin.raw]))

    def test_five_of_six_is_not_a_birth(self):
        why = self.refused(self.funded_chain(5), [self.plan.raw])
        self.assertIn("5 of 6", why)

    def test_double_spend_mempool_confirming_and_terminal(self):
        empty = t.FakeChain().add()
        self.assertIn("double_spend_in_mempool",
                      self.refused(empty, pool=[self.conflict]))
        c = t.FakeChain().add().add([t.txid(self.conflict)]).add(n=2)
        self.assertIn("conflict_confirming", self.refused(c, [self.conflict]))
        c = t.FakeChain().add().add([t.txid(self.conflict)]).add(n=5)
        self.assertIn("aborted_double_spend", self.refused(c, [self.conflict]))
        # Terminal means terminal at the minter too: the funding
        # transaction itself, ten deep on a heavier fork, births nothing.
        self.assertIn("aborted_double_spend", self.refused(
            self.funded_chain(10, salt="resurrection"), [self.plan.raw],
            at=CREATED + 6600))

    def test_reorg_demotes_a_formerly_live_vault_and_replay_is_refused(self):
        main = self.funded_chain(8)
        self.assertEqual(self.see(main, [self.plan.raw])["state"], "live")
        fork = main.fork(keep=1, salt="heavier").add(n=10)
        # No cached live: the mint re-observes, and the reorg is what
        # it finds.
        self.assertIn("reorged_out",
                      self.refused(fork, [], pool=[self.plan.raw],
                                   at=CREATED + 6600))
        # Nor may the superseded live chain be replayed at the minter.
        self.assertIn("superseded",
                      self.refused(main, [self.plan.raw], at=CREATED + 6600))

    def test_expired_option_and_too_late_confirmation(self):
        self.assertIn("expired_unconfirmed", self.refused(
            t.FakeChain().add(), pool=[self.plan.raw],
            at=CREATED + 6 * 3600 + 1))
        late = CREATED + 6 * 3600 + 1
        c = t.FakeChain().add().add([self.plan.txid_hex], time=late).add(n=9)
        tracker = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        self.assertIn("confirmed_too_late", self.refused(
            c, [self.plan.raw], at=late + 3600, tracker=tracker))

    def test_vault_spent_or_leaving(self):
        self.assertIn("vault_spend_pending", self.refused(
            self.funded_chain(6), [self.plan.raw], pool=[self.spender]))
        tracker = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        c = self.funded_chain(6).add([t.txid(self.spender)])
        self.assertIn("vault_spent", self.refused(
            c, [self.plan.raw, self.spender], at=CREATED + 4800,
            tracker=tracker))

    def test_another_vaults_live_funding_births_nothing_here(self):
        other = t.make_plan(mint=2_000_000, coin="other")
        c = t.FakeChain().add().add([other.txid_hex]).add(n=9)
        self.assertIn("broadcast_unseen",
                      self.refused(c, [other.raw], at=CREATED + 6600))

    def test_a_weak_tracker_the_caller_built_is_refused(self):
        shallow = ct.FundingTracker(self.plan, t.CHECKPOINT, ct.TrackingPolicy(
            expected_bits=ct.REGTEST_BITS, required_confirmations=1))
        self.assertIn("weaker than the mint floor", self.refused(
            self.funded_chain(1), [self.plan.raw], tracker=shallow))
        patient = ct.FundingTracker(self.plan, t.CHECKPOINT, ct.TrackingPolicy(
            expected_bits=ct.REGTEST_BITS,
            confirm_within_seconds=7 * 86400))
        self.assertIn("weaker than the mint floor", self.refused(
            self.funded_chain(6), [self.plan.raw], tracker=patient))
        # Stricter than the floor mints: eight deep, three-hour window.
        strict = ct.FundingTracker(self.plan, t.CHECKPOINT, ct.TrackingPolicy(
            expected_bits=ct.REGTEST_BITS, required_confirmations=8,
            confirm_within_seconds=3 * 3600))
        booked = self.mint(self.funded_chain(8), [self.plan.raw],
                           at=CREATED + 5400, tracker=strict)
        self.assertEqual(booked["live_funding"]["confirmations"], 8)

    def test_a_claim_is_not_a_tracker(self):
        for claim in ({"state": "live", "confirmations": 99}, "live", 6):
            with self.assertRaisesRegex(mw.MintRefused, "claims do not mint"):
                self.minter.mint(claim, ct.ChainEvidence(),
                                 observed_at=AT, user_account="u",
                                 hp_account="h")
        self.assertEqual(self.ledger.satd_supply(), 0)


class FreshnessAndMaturity(Wired):
    def test_stale_live_headers_are_refused_at_the_boundary(self):
        # Tip header time is CREATED+4200; two hours of age passes the
        # policy, one second more is a node behind or replayed at.
        self.assertIn("7201 seconds old", self.refused(
            self.funded_chain(6), [self.plan.raw],
            at=CREATED + 4200 + 7201))
        booked = self.mint(self.funded_chain(6), [self.plan.raw],
                           at=CREATED + 4200 + 7200)
        self.assertEqual(booked["live_funding"]["confirmations"], 6)

    def test_thirty_day_old_evidence_the_tracker_called_live(self):
        # The measured pre-wiring flaw, pinned: the tracker alone says
        # live thirty days on; the minter refuses before evidence,
        # because the vault matured twenty-three days earlier.
        v = self.see(self.funded_chain(6), [self.plan.raw],
                     at=CREATED + 30 * 86400)
        self.assertEqual(v["state"], "live")
        tracker = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        self.assertIn("maturity", self.refused(
            self.funded_chain(6), [self.plan.raw],
            at=CREATED + 30 * 86400, tracker=tracker))

    def test_tip_from_the_future_past_consensus_slack(self):
        self.assertIn("future", self.refused(
            self.funded_chain(6), [self.plan.raw],
            at=CREATED + 4200 - 7201))

    def test_policy_refuses_a_zero_window(self):
        with self.assertRaises(mw.MintRefused):
            mw.MintPolicy(max_tip_age_seconds=0)


class OneLiveBirth(Wired):
    def test_oracle_rederives_the_birth_and_the_certificate(self):
        chain = self.funded_chain(6)
        evidence = chain.evidence([self.plan.raw])
        booked = self.mint(evidence)
        cert = booked["live_funding"]
        # Supply and fees by hand: 1,000,000 cents, 10 bps mint fee,
        # 50% fund, the sink 60/40 keeper/oracle.
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)
        self.assertEqual(self.ledger.satd_balance("user-a"), 999_000)
        self.assertEqual(
            self.ledger.satd_balance("system:insurance-fund"), 500)
        self.assertEqual(self.ledger.satd_balance("system:keeper-pool"), 300)
        self.assertEqual(self.ledger.satd_balance("system:oracle-pool"), 200)
        self.assertEqual(self.ledger.bull2_balance(
            self.plan.terms.vault_id.hex(), "hp-a"), 1_000_000)
        self.assertEqual(booked["state"], "ACTIVE")
        self.assertEqual(booked["lock_proof_id"],
                         f"{self.plan.txid_hex}:0")
        self.assertEqual(booked["stability_buffer_initial_cents"], 576)
        # The certificate against the raw headers and bytes, not
        # against the tracker's summary of them.
        tip = evidence.blocks[-1]
        self.assertEqual(cert["tip_hash"], t.dsha(tip.header)[::-1].hex())
        self.assertEqual(cert["tip_time"],
                         int.from_bytes(tip.header[68:72], "little"))
        heights = [800_001 + i for i, b in enumerate(evidence.blocks)
                   if self.plan.txid_hex in b.txids]
        self.assertEqual(cert["block_height"], heights[0])
        self.assertEqual(cert["confirmations"],
                         cert["tip_height"] - heights[0] + 1)
        for block in evidence.blocks:
            self.assertEqual(block.header[36:68],
                             t.merkle_recursive(block.txids))
        raw = self.plan.raw
        at = 4 + 1 + 2 * 41 + 1        # vout 0 value, byte offset by hand
        self.assertEqual(int.from_bytes(raw[at:at + 8], "little"),
                         cert["vault_sats"])
        self.assertEqual(cert["vault_sats"], 22_228_615)
        self.assertEqual(cert["buffer_sats"], 6_393)
        self.assertEqual(cert["txid"], t.dsha(raw)[::-1].hex())
        self.assertEqual(cert["terms_hash"],
                         self.plan.terms.terms_hash.hex())
        self.ledger.audit()            # the event log replays the birth

    def test_one_outpoint_one_birth_across_minters_and_names(self):
        self.mint(self.funded_chain(6), [self.plan.raw])
        fresh = ct.FundingTracker(self.plan, t.CHECKPOINT, t.POLICY)
        other_minter = mw.LiveMinter(self.ledger)
        self.assertIn("already birthed", self.refused(
            self.funded_chain(6), [self.plan.raw], tracker=fresh,
            minter=other_minter))
        self.assertEqual(self.ledger.satd_supply(), 1_000_000)

    def test_a_direct_booking_of_the_outpoint_blocks_the_minter(self):
        # The measured double-mint, half closed and stated: a vault
        # booked directly under another name but this outpoint is
        # seen by the ledger scan.  A different spelling of the proof
        # is the named engine-regime seam, not claimed here.
        self.ledger.activate_vault(
            "booked-directly", "user-a", "hp-a", 1_000_000,
            f"{self.plan.txid_hex}:0")
        self.assertIn("already birthed",
                      self.refused(self.funded_chain(6), [self.plan.raw]))

    def test_ledger_refusal_burns_nothing_and_retry_books(self):
        with self.assertRaises(TokenLedgerError):
            self.mint(self.funded_chain(6), [self.plan.raw],
                      user_account="system:insurance-fund")
        self.assertEqual(self.ledger.satd_supply(), 0)
        booked = self.mint(self.funded_chain(6), [self.plan.raw])
        self.assertEqual(booked["mint_cents"], 1_000_000)

    def test_coverage_regime_still_gates_a_live_vault(self):
        self.ledger.require_stake_coverage("genesis-attestation")
        with self.assertRaisesRegex(TokenLedgerError, "coverage"):
            self.mint(self.funded_chain(6), [self.plan.raw])
        self.assertEqual(self.ledger.satd_supply(), 0)

    def test_nothing_about_the_vault_is_a_caller_parameter(self):
        params = set(inspect.signature(mw.LiveMinter.mint).parameters)
        self.assertTrue(params.isdisjoint(
            {"vault_id", "mint_cents", "lock_proof_id", "vault_sats",
             "stability_buffer_cents", "confirmations", "verdict"}))

    def test_two_live_vaults_two_births(self):
        self.mint(self.funded_chain(6), [self.plan.raw])
        other = t.make_plan(mint=2_000_000, coin="other")
        tracker = ct.FundingTracker(other, t.CHECKPOINT, t.POLICY)
        c = t.FakeChain().add().add([other.txid_hex]).add(n=5)
        self.mint(c, [other.raw], tracker=tracker,
                  user_account="user-b", hp_account="hp-b")
        self.assertEqual(self.ledger.satd_supply(), 3_000_000)
        self.ledger.audit()


if __name__ == "__main__":
    unittest.main()

"""Durable Round 0 oracle restart (labelled local emulation).

The named limit this closes: the epoch, the signed proposal and the
FROST participant were in memory only, so an oracle process that
restarted mid-session was not resumed -- only the burn store still
refused it a second root.  Concretely, before this slice a restarted
honest oracle could (1) sign a second, different proposal and
equivocate against itself, (2) speak to a replaced coordinator
again, (3) move the signer set after a FROST participant existed,
and (4) mint a second participant -- including under the identical
caller-injected nonce pair, because ``burn_nonce_commitment`` was
never wired into this path.

A restart here is a fresh ``Round0Oracle`` (and a fresh burn-store
object) over the same durable files, in one process, over in-memory
channels plus one socket-driver check.  That proves the state
machine, not a live network, a real process supervisor, or a disk
that survives what the checksum cannot see.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle", _HERE.parent):
    sys.path.insert(0, str(_p))

import auth_transport as auth        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
from test_round0_transport import (   # noqa: E402
    Fixture, NOW, PRICES, SOURCES, closes)

SUCCESSION = rt.CoordinatorSuccession((0, 100))


class DeeplyNestedBurnStoreTests(unittest.TestCase):
    """Round 62 (2026-12-31): deeply nested store/anchor refuse by name."""

    def test_deeply_nested_store_refuses_by_name_not_recursion(self):
        deep = b"[" * 16000 + b"]" * 16000
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "burn.json"
            path.write_bytes(deep)
            with self.assertRaises(burns.BurnStoreError):
                burns.EvidenceBurnStore(path, 1)

    def test_deeply_nested_anchor_refuses_by_name_not_recursion(self):
        deep = b"[" * 16000 + b"]" * 16000
        with tempfile.TemporaryDirectory() as td:
            store = burns.EvidenceBurnStore(Path(td) / "burn.json", 1,
                                            anchor_path=Path(td) / "a.json")
            del store
            (Path(td) / "a.json").write_bytes(deep)
            with self.assertRaises(burns.BurnStoreError):
                burns.EvidenceBurnStore(Path(td) / "burn.json", 1,
                                        anchor_path=Path(td) / "a.json")


class RestartFixture(Fixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.identities = dict(cls.identities)
        cls.identities[100] = auth.generate_identity(
            100, secret=(50_000 + 100 * 977).to_bytes(32, "big"))
        cls.roster = auth.Roster.from_identities(cls.identities.values())

    def store(self, oracle_id):
        return burns.EvidenceBurnStore(
            Path(self._tmp.name) / f"burn-{oracle_id}.json", oracle_id,
            anchor_path=Path(self._tmp.name) / f"anchor-{oracle_id}.json")

    def oracle(self, oracle_id, session=None, succession=None):
        return rt.Round0Oracle(
            session or self.session, self.identities[oracle_id],
            self.roster, self.store(oracle_id), succession=succession)


class TestRestartBeforeConsensus(RestartFixture):
    def test_proposal_and_epoch_survive_no_self_equivocation(self):
        coord = rt.Round0Coordinator(
            self.session, self.identities[100], self.roster,
            succession=SUCCESSION)
        one = self.oracle(1, succession=SUCCESSION)
        # Epoch 1 directly: the primary was already replaced.
        pending, response = coord.begin_handshake(
            one.begin_handshake(epoch=1))
        channel, finished = coord.finish_handshake(
            pending, one.accept_response(response))
        one.accept_finished(finished)
        coord.receive_proposal_frame(
            channel, one.proposal_frame(closes(PRICES[1]), SOURCES))
        signed = one.proposal
        del one                                    # the crash

        back = self.oracle(1, succession=SUCCESSION)
        self.assertEqual(back.epoch, 1)
        self.assertEqual(back.proposal, signed)
        # A revised candle after the restart must not become a second
        # signed proposal: that is equivocation evidence against an
        # honest oracle, and exclusion from its own session.
        with self.assertRaises(rt.Round0TransportError):
            back.proposal_frame(closes(PRICES[1] + 5_000), SOURCES)
        # The replaced primary is still never spoken to again.
        with self.assertRaises(rt.Round0TransportError):
            back.begin_handshake(epoch=0)

    def test_two_live_copies_cannot_diverge(self):
        # Both copies constructed before either proposes (a supervisor
        # that started the oracle twice); the store, not memory, is
        # what refuses the second different proposal.
        coord = self.coordinator()
        first, second = self.oracle(1), self.oracle(1)
        self.connect(coord, first)
        first.proposal_frame(closes(PRICES[1]), SOURCES)
        other_coord = self.coordinator()
        self.connect(other_coord, second)
        with self.assertRaises(burns.BurnRefusal):
            second.proposal_frame(closes(PRICES[1] + 5_000), SOURCES)
        self.assertIsNone(second.proposal)

    def test_tampered_and_truncated_state_refused(self):
        coord = self.coordinator()
        one = self.oracle(1)
        self.connect(coord, one)
        one.proposal_frame(closes(PRICES[1]), SOURCES)
        del one
        path = Path(self._tmp.name) / "burn-1.json"
        honest = path.read_bytes()

        # Truncated: the checksum envelope refuses at open.
        path.write_bytes(honest[:len(honest) // 2])
        with self.assertRaises(burns.BurnStoreError):
            self.store(1)

        # Tampered with the unkeyed checksum AND the anchor recomputed
        # (an attacker holding both files): restore re-verifies the
        # signed records against the pinned keys, so a moved price
        # still refuses instead of being trusted from disk.
        record = json.loads(honest)
        state = record["payload"]["round0_sessions"][
            self.session.session_id]
        state["proposal"]["price_usd_cents"] += 5_000
        body = {k: v for k, v in record.items() if k != "sha256"}
        record["sha256"] = hashlib.sha256(json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        path.write_text(json.dumps(
            record, sort_keys=True, separators=(",", ":")))
        (Path(self._tmp.name) / "anchor-1.json").write_text(json.dumps(
            {"generation": record["generation"],
             "sha256": record["sha256"], "signer_id": 1},
            sort_keys=True, separators=(",", ":")))
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(1)

    def test_socket_driver_resumes_at_the_restored_epoch(self):
        one = self.oracle(1, succession=SUCCESSION)
        one.begin_handshake(epoch=1)               # epoch attempted
        del one
        back = self.oracle(1, succession=SUCCESSION)
        driver = rs.ReplacingRound0Oracle(
            back, self.identities[1], self.roster,
            rs.SocketPolicy(io_timeout=2.0, phase_deadline=2.0,
                            retry_wait=0.1))
        dead = rs.EpochAddresses(("127.0.0.1", 1))  # nothing listens
        with self.assertRaises(rs.Round0SocketError):
            driver.run((dead, dead), closes_cents=closes(PRICES[1]),
                       sources=SOURCES, breaker_active=False, now=NOW)
        # Epoch 0 was never replayed; only the restored epoch ran.
        self.assertEqual([epoch for epoch, _ in driver.failures], [1])
        # And one driver object still owns one run.
        with self.assertRaises(rs.Round0SocketError):
            driver.run((dead, dead), closes_cents=closes(PRICES[1]),
                       sources=SOURCES, breaker_active=False, now=NOW)


class TestRestartAcrossAcceptanceAndSigning(RestartFixture):
    def _drive(self, oracles, *, first):
        """Fresh coordinator; identical proposals; acceptances."""
        coord = self.coordinator()
        channels, set_frames = {}, {}
        for i, oracle in oracles.items():
            oracle.abandon_channel()
            channels[i] = self.connect(coord, oracle)
            frame = (oracle.proposal_frame(closes(PRICES[i]), SOURCES)
                     if first else oracle.identical_proposal_frame())
            coord.receive_proposal_frame(channels[i], frame)
        for i, oracle in oracles.items():
            set_frames[i] = coord.proposal_set_frame(i)
            coord.receive_acceptance_frame(
                channels[i],
                oracle.receive_proposal_set_frame(set_frames[i]))
        return coord, channels, set_frames

    def test_resume_after_acceptance_and_fail_closed_after_mint(self):
        ids = range(1, 7)                          # 6 of 7, t = 5
        oracles = {i: self.oracle(i) for i in ids}
        coord, _, set_frames = self._drive(oracles, first=True)
        selected = [1, 2, 3, 4, 5]
        offer = coord.signing_offer(selected, breaker_active=False,
                                    now=NOW)
        oracles[1].receive_signing_offer_frame(
            coord.signing_offer_frame(1, offer),
            breaker_active=False, now=NOW)
        public = self.setups["normal"].public
        fixed_pair = (12_345, 67_890)
        participant = oracles[1].signing_participant(
            public, self.setups["normal"].signer(1,
                                                 nonce_pair=fixed_pair))
        participant.commitment_wire()
        # The nonce commitment is durably burned before the
        # participant is handed out -- it never was on this path.
        snapshot = self.store(1).snapshot()
        self.assertEqual(
            len(snapshot["payload"]["nonce_commitments"]), 1)
        acceptance_1 = oracles[1].acceptance
        root_1 = oracles[1].consensus.evidence_root
        old_set_frame = set_frames[1]
        # Oracle 1 crashes after minting; oracle 2 after accepting,
        # before any offer or participant.
        oracles[1] = self.oracle(1)
        oracles[2] = self.oracle(2)
        self.assertEqual(oracles[1].acceptance, acceptance_1)
        self.assertEqual(oracles[1].consensus.evidence_root, root_1)

        coord = self.coordinator()
        channels = {}
        for i, oracle in oracles.items():
            oracle.abandon_channel()
            channels[i] = self.connect(coord, oracle)
            coord.receive_proposal_frame(
                channels[i], oracle.identical_proposal_frame())
        # Replay of the pre-crash set frame on the fresh channel:
        # fresh keys and sequences refuse it, undisturbed.
        with self.assertRaises(auth.FrameRejected):
            oracles[1].receive_proposal_set_frame(old_set_frame)
        for i, oracle in oracles.items():
            coord.receive_acceptance_frame(
                channels[i], oracle.receive_proposal_set_frame(
                    coord.proposal_set_frame(i)))
        self.assertEqual(oracles[1].acceptance, acceptance_1)

        # The signer set froze when the participant was minted, and
        # the restart does not unfreeze it.
        moved = coord.signing_offer([1, 2, 3, 4, 6],
                                    breaker_active=False, now=NOW)
        with self.assertRaises(rt.Round0TransportError):
            oracles[1].receive_signing_offer_frame(
                coord.signing_offer_frame(1, moved),
                breaker_active=False, now=NOW)
        offer = coord.signing_offer(selected, breaker_active=False,
                                    now=NOW)
        oracles[1].receive_signing_offer_frame(
            coord.signing_offer_frame(1, offer),
            breaker_active=False, now=NOW)
        # Nonce secrets are never persisted, so a participant minted
        # before the crash is not re-minted after it -- not with a
        # fresh pair, and not with the identical injected pair.
        for pair in (None, fixed_pair):
            with self.assertRaises(rt.Round0TransportError):
                oracles[1].signing_participant(
                    public,
                    self.setups["normal"].signer(1, nonce_pair=pair))
        # Oracle 2 crashed before minting: it resumes and signs.
        oracles[2].receive_signing_offer_frame(
            coord.signing_offer_frame(2, offer),
            breaker_active=False, now=NOW)
        resumed = oracles[2].signing_participant(
            public, self.setups["normal"].signer(2))
        self.assertTrue(resumed.commitment_wire())
        # No equivocation was manufactured by either restart.
        self.assertEqual(pc.select_consensus(
            list(coord.proposals), session_id=self.session.session_id,
            twap_start=self.session.twap_start,
            twap_end=self.session.twap_end,
            identity_pubkeys=self.identity_pubkeys,
            threshold=5).equivocations, ())


class TestStoreMigration(unittest.TestCase):
    def test_v1_store_opens_and_gains_round0_namespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "burn.json"
            body = {"format": "satd-evidence-burn-store", "version": 1,
                    "signer_id": 1, "generation": 1,
                    "payload": {"acceptances": {"s" * 64: {
                                    "evidence_root": "a" * 64,
                                    "price_usd_cents": 100}},
                                "nonce_commitments": {}, "outcomes": {}}}
            digest = hashlib.sha256(json.dumps(
                body, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            path.write_text(json.dumps(
                {**body, "sha256": digest}, sort_keys=True,
                separators=(",", ":")))
            store = burns.EvidenceBurnStore(path, 1)
            self.assertFalse(store.burn_acceptance("s" * 64, "a" * 64,
                                                   100))
            store.save_round0_session("s" * 64, {"epoch": 0})
            reopened = burns.EvidenceBurnStore(path, 1)
            self.assertEqual(reopened.round0_session("s" * 64),
                             {"epoch": 0})
            with self.assertRaises(burns.BurnRefusal):
                reopened.burn_acceptance("s" * 64, "b" * 64, 101)


if __name__ == "__main__":
    unittest.main()

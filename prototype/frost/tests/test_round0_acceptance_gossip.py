"""Acceptances converged by gossip, not edited by a coordinator.

Labelled local emulation: real loopback TCP for the convergence
check, in-memory authenticated channels for the coordinator
attacks -- no NAT, DNS, wide-area latency or independent machines.
Signatures are checked here with bip340 directly and the root is
recomputed from the signed records, never taken on gossip's word.

Measured before this slice (2026-12-18 probe): a coordinator hiding
oracle 7's rival-root acceptance got its signing offer accepted,
and one presenting 4 of 7 existing acceptances left an oracle
unable to tell a quorum existed (``no_quorum_certificate: 4
acceptances of this root, need 5``).  Both attacks are replayed
below against nodes that learned the records from peers.
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340                        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_gossip as gossip       # noqa: E402
import round0_gossip_socket as rgs   # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
from test_round0_gossip import independent_root      # noqa: E402
from test_round0_gossip_socket import GossipSocketFixture  # noqa: E402
from test_round0_transport import (                   # noqa: E402
    END, NOW, PRICES, SOURCES, START, closes)


def signature_ok(record, pubkey):
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    digest = hashlib.sha256(
        b"SATD-ROUND0-v3\x00" + json.dumps(
            unsigned, sort_keys=True,
            separators=(",", ":")).encode()).digest()
    return bip340.schnorr_verify(pubkey, digest,
                                 bytes.fromhex(record["signature"]))


class TestAcceptanceGossip(GossipSocketFixture):
    def rival_acceptance(self, oracle_id, consensus):
        rival = pc.ConsensusResult(
            session_id=self.session.session_id,
            price_usd_cents=consensus.price_usd_cents + 1,
            evidence_root="ab" * 32, proposals=(), oracle_ids=(),
            twap_start=START, twap_end=END, sources=tuple(SOURCES))
        return pc.make_acceptance(
            identity_secret=self.identities[oracle_id].secret,
            oracle_id=oracle_id, result=rival)

    def test_acceptances_converge_over_real_sockets(self):
        # Five oracles on a path, every proposal already in hand:
        # each judges in-window once quiet, and the window runs on
        # until a threshold of acceptances of the burned root is
        # in hand -- no coordinator exists in this check at all.
        oracles = {i: self.oracle(i) for i in range(1, 6)}
        records = {i: oracles[i].sign_proposal(closes(PRICES[i]),
                                                SOURCES)
                   for i in oracles}
        records.update({i: self.signed(i) for i in (6, 7)})
        drivers = {}
        for i, oracle in oracles.items():
            for record in records.values():
                self.nodes[i].add_proposal(record)

            def judge(store, oracle=oracle):
                if oracle.acceptance is None:
                    oracle.judge_proposal_set(list(store.proposals))
                store.add_acceptance(oracle.acceptance)

            def target(store, oracle=oracle):
                burned = oracle.consensus
                return burned is not None and len(store.acceptors_of(
                    burned.evidence_root,
                    burned.price_usd_cents)) >= 5

            # Generous windows: pure-Python crypto on a shared CPU
            # measured 26 CPU seconds spread over 261 wall seconds.
            drivers[i] = rgs.SocketGossipNode(
                self.nodes[i], ("127.0.0.1", 0),
                rs.SocketPolicy(io_timeout=60.0, phase_deadline=300.0,
                                retry_wait=2.0, max_retransmissions=3,
                                max_rejected_frames=8),
                interval=1.0, quiet=5.0, judge=judge,
                acceptance_target=target, oracle=oracle)
            self._closers.append(drivers[i].close)
        outcomes = self.run_drivers(
            drivers, [(i, i + 1) for i in range(1, 5)], window=240.0)
        root = independent_root(self.session.session_id,
                                records.values())
        for i, outcome in outcomes.items():
            self.assertTrue(outcome.complete, (i, outcome))
            self.assertTrue(outcome.judged, (i, outcome))
            self.assertEqual(outcome.acceptance_oracle_ids,
                             (1, 2, 3, 4, 5), (i, outcome))
            self.assertLess(outcome.elapsed_seconds, 240.0)
            held = self.nodes[i].acceptances
            self.assertEqual([r["oracle_id"] for r in held],
                             [1, 2, 3, 4, 5])
            for record in held:
                self.assertEqual(record["evidence_root"], root)
                self.assertEqual(record["price_usd_cents"],
                                 sorted(PRICES.values())[3])
                self.assertTrue(signature_ok(
                    record,
                    self.identity_pubkeys[record["oracle_id"]]))
            # What the window learned persists beside the burn.
            oracles[i].note_peer_acceptances(held)
            self.assertEqual(len(oracles[i].peer_acceptances), 5)

    def test_hidden_double_refused_and_suppression_healed(self):
        coord, oracles, channels = self.round0()
        self.accept_all(coord, oracles, channels)
        consensus = coord.consensus()
        clean = list(coord.acceptances)
        double = self.rival_acceptance(7, consensus)
        offer = coord.signing_offer([1, 2, 3, 4, 5],
                                    breaker_active=False, now=NOW)
        # Oracle 1 learned the rival record from a peer; the offer
        # hides it, exactly as the measured attack did, and is now
        # refused against the union.
        oracles[1].note_peer_acceptances(clean + [double])
        with self.assertRaises(pc.ConsensusRefusal) as caught:
            oracles[1].receive_signing_offer_frame(
                coord.signing_offer_frame(1, offer),
                breaker_active=False, now=NOW)
        self.assertIn("double_acceptance", str(caught.exception))
        # Oracle 2 holds all seven; an offer presenting only four
        # -- below threshold on its own -- is judged on the union
        # and accepted, at the burned price.
        oracles[2].note_peer_acceptances(clean)
        suppressed = dict(offer, acceptances=[
            r for r in clean if r["oracle_id"] in (2, 3, 4, 5)])
        unsigned, selected = oracles[2].receive_signing_offer_frame(
            coord.signing_offer_frame(2, suppressed),
            breaker_active=False, now=NOW)
        self.assertEqual(selected, (1, 2, 3, 4, 5))
        self.assertEqual(unsigned["price_usd_cents"],
                         sorted(PRICES.values())[3])
        self.assertEqual(unsigned["evidence_root"],
                         consensus.evidence_root)
        # Forged, off-session and oversized batches keep nothing;
        # a replayed batch is idempotent; evidence survives restart.
        forged = dict(clean[0], price_usd_cents=1)
        other = self.make_session(vault_id="ef" * 32)
        off = pc.make_acceptance(
            identity_secret=self.identities[3].secret, oracle_id=3,
            result=pc.ConsensusResult(
                session_id=other.session_id, price_usd_cents=1,
                evidence_root="cd" * 32, proposals=(), oracle_ids=(),
                twap_start=START, twap_end=END, sources=tuple(SOURCES)))
        for batch in ([forged], [off], clean * 3):
            with self.assertRaises(rt.Round0TransportError):
                oracles[3].note_peer_acceptances(batch)
            self.assertEqual(oracles[3].peer_acceptances, ())
        oracles[3].note_peer_acceptances(clean)
        self.assertEqual(oracles[3].note_peer_acceptances(clean),
                         oracles[3].peer_acceptances)
        restarted = rt.Round0Oracle(
            self.session, self.identities[3], self.roster,
            burns.EvidenceBurnStore(
                Path(self._tmp.name) / "burn-3.json", 3,
                anchor_path=Path(self._tmp.name) / "anchor-3.json",
                create_if_absent=False))
        self.assertEqual(restarted.peer_acceptances,
                         oracles[3].peer_acceptances)
        self.assertEqual(len(restarted.peer_acceptances), 7)

    def test_forged_acceptances_rationed_and_counters_survive(self):
        # The round-10 counter defect stays closed for acceptances:
        # invalid records spend the sender's budget, never enter
        # the store, and reconnecting refunds nothing.
        a, b = self.nodes[1], self.nodes[2]
        records = [self.signed(i) for i in range(1, 8)]
        consensus = self.session.consensus_from(records)
        good = pc.make_acceptance(
            identity_secret=self.identities[7].secret, oracle_id=7,
            result=consensus)
        forged = [dict(good, price_usd_cents=good["price_usd_cents"]
                       + n) for n in range(1, 5)]

        def connect():
            pending, hello = a.begin_handshake(2)
            theirs, response = b.accept_hello(hello)
            _c, finished = b.finish_handshake(
                theirs, a.accept_response(pending, response))
            a.accept_finished(pending, finished)

        connect()
        frame = b.channel_for(1).send(gossip.encode_gossip_message({
            "wire": gossip.WIRE_TAG, "version": 1, "type": "records",
            "session_id": self.session.session_id,
            "proposals": [], "acceptances": forged}))
        self.assertEqual(a.receive_frame(a.channel_for(2), frame), [])
        self.assertEqual(a.acceptances, ())
        spent = a.peer_counters(2)
        self.assertEqual(spent["invalid_records"], 4)
        a.drop_peer(2)
        b.drop_peer(1)
        connect()
        self.assertEqual(a.peer_counters(2), spent)

    def test_judge_without_target_is_refused(self):
        with self.assertRaises(rgs.GossipSocketError):
            self.driver(1, judge=lambda store: None)
        with self.assertRaises(rgs.GossipSocketError):
            self.driver(2, acceptance_target=lambda store: True)


if __name__ == "__main__":
    unittest.main()

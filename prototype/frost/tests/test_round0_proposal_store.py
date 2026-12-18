"""The gossip proposal store is durable, not per-session memory.

Labelled local emulation: in-memory authenticated channels plus the
socket driver's change hook, one machine, no NAT, DNS or independent
machines.  Measured before this slice (2026-12-18 probe): a node
holding all seven proposals plus oracle 7's equivocating second
record restarted, by the node seeding of the day, with exactly one
proposal -- its own -- missing (2, 3, 4, 5, 6, 7) and the
equivocation proof gone, because acceptances learned from peers
were persisted beside the burn and proposals were not.  A set
complete but never quiet was the same hole from the other side:
judged after the window, its acceptance reaching no peer, and a
restart unable to re-serve the set it had burned from.
"""

import hashlib
import json
import sys
import threading
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parent, _HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_gossip as gossip       # noqa: E402
import round0_gossip_socket as rgs   # noqa: E402
import round0_transport as rt        # noqa: E402
from test_round0_gossip import (     # noqa: E402
    Fixture, PRICES, SOURCES, closes, independent_root)


def canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


class ProposalStore(Fixture):
    def seeded(self, oracle):
        return gossip.node_for_oracle(
            self.session, self.identities[oracle.oracle_id],
            self.roster, oracle)

    def complete_node(self, oracle, records=None):
        node = self.seeded(oracle)
        for i in range(1, 8):
            if i != oracle.oracle_id:
                node.add_proposal((records or {}).get(i)
                                  or self.signed(i))
        return node

    def rewrite_disk(self, oracle_id, mutate):
        """Edit the store and fix its unkeyed checksum and anchor.

        The checksum was never the defence; re-verification under
        the pinned keys on restore is, so the test removes the
        checksum from the attacker's way on purpose.
        """
        path = Path(self._tmp.name) / f"burn-{oracle_id}.json"
        record = json.loads(path.read_bytes())
        mutate(record["payload"]["round0_sessions"]
               [self.session.session_id])
        body = {k: v for k, v in record.items() if k != "sha256"}
        record["sha256"] = hashlib.sha256(canonical(body)).hexdigest()
        path.write_bytes(canonical(record))
        (Path(self._tmp.name) / f"anchor-{oracle_id}.json").write_bytes(
            canonical({"generation": record["generation"],
                       "sha256": record["sha256"],
                       "signer_id": oracle_id}))

    def test_restart_re_serves_the_complete_set_and_the_proof(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        node = self.complete_node(oracle)
        node.add_proposal(self.signed(7, price=PRICES[7] + 5000))
        self.assertEqual(len(node.proposals), 8)
        gossip.persist_node_store(oracle, node)

        restarted = self.oracle(1)      # same files, new process shape
        node = self.seeded(restarted)
        self.assertTrue(node.proposal_set_complete)
        self.assertEqual(len(node.proposals), 8)
        self.assertEqual([p.oracle_id
                          for p in node.equivocation_proofs()], [7])
        # Re-served, not merely remembered: a peer holding only its
        # own record converges from the restarted node alone, proof
        # included, with 7 itself silent.
        peer = self.nodes[2]
        peer.add_proposal(next(r for r in node.proposals
                               if r["oracle_id"] == 2))
        self.connect(node, peer)
        self.sync(peer, node)
        self.assertTrue(peer.proposal_set_complete)
        self.assertEqual(peer.inventory(), node.inventory())
        self.assertEqual([p.oracle_id
                          for p in peer.equivocation_proofs()], [7])

    def test_complete_but_never_quiet_re_announces_after_restart(self):
        # The named residue: judged after the window, so the burned
        # acceptance reached no peer in that run.  After a restart
        # the set and the acceptance are in the first inventory, and
        # a peer that never saw oracle 7 judges the identical root.
        two = self.oracle(2)
        records = {2: two.sign_proposal(closes(PRICES[2]), SOURCES)}
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        node = self.complete_node(oracle, records)
        gossip.persist_node_store(oracle, node)
        oracle.judge_proposal_set(list(node.proposals))   # after window
        root = independent_root(self.session.session_id,
                                self.session.consensus_from(
                                    list(node.proposals)).proposals)
        self.assertEqual(oracle.consensus.evidence_root, root)

        restarted = self.oracle(1)
        node = self.seeded(restarted)
        self.assertTrue(node.proposal_set_complete)
        self.assertEqual([r["oracle_id"] for r in node.acceptances], [1])
        peer = self.seeded(two)
        self.assertEqual(peer.missing_proposal_oracle_ids,
                         (1, 3, 4, 5, 6, 7))
        self.connect(node, peer)
        self.sync(peer, node)
        self.assertTrue(peer.proposal_set_complete)
        two.judge_proposal_set(list(peer.proposals))
        self.assertEqual(two.consensus.evidence_root, root)
        self.assertEqual([r["evidence_root"] for r in peer.acceptances],
                         [root])

    def test_window_persists_each_change_and_failure_is_not_silent(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        node = self.seeded(oracle)
        driver = rgs.SocketGossipNode(
            node, ("127.0.0.1", 0), interval=0.05, quiet=0.2,
            persist=lambda store: gossip.persist_node_store(oracle,
                                                            store))
        self.addCleanup(driver.close)
        driver._snapshot = tuple(node.inventory())
        node.add_proposal(self.signed(7))
        driver._note_change()      # what a reader does under the lock
        self.assertEqual(
            [r["oracle_id"] for r in self.oracle(1).peer_proposals],
            [1, 7])

        # A store that cannot be written ends the window loudly; the
        # node never gossips on believing evidence is durable.
        def broken(store):
            raise OSError("disk gone")
        driver2 = rgs.SocketGossipNode(
            self.nodes[3], ("127.0.0.1", 0), interval=0.05, quiet=0.2,
            persist=broken)
        self.addCleanup(driver2.close)
        record = self.signed(7)

        def reader_shape():
            with driver2._lock:    # exactly a reader's critical part
                self.nodes[3].add_proposal(record)
                driver2._note_change()
        threading.Timer(0.2, reader_shape).start()
        with self.assertRaises(rgs.GossipSocketError):
            driver2.run({}, 30.0)

    def test_tampered_disk_refuses_even_with_the_checksum_fixed(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        oracle.note_peer_proposals([self.signed(7)])

        def flip(state):
            state["peer_proposals"][0]["price_usd_cents"] += 250
        self.rewrite_disk(1, flip)
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(1)

    def test_off_session_and_over_bounded_disk_refuse(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        oracle.note_peer_proposals([self.signed(7)])
        other = self.make_session(twap_start=self.session.twap_start - 3600,
                                  twap_end=self.session.twap_end - 3600)
        foreign = self.signed(7, session=other)
        self.rewrite_disk(1, lambda s: s.update(
            peer_proposals=[foreign]))
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(1)

        two = self.oracle(2)
        two.sign_proposal(closes(PRICES[2]), SOURCES)
        three = [self.signed(7, price=PRICES[7] + n)
                 for n in (0, 5000, 9000)]
        two.note_peer_proposals(three[:2])
        self.rewrite_disk(2, lambda s: s.update(peer_proposals=three))
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(2)     # three claims are storage, not evidence

    def test_batches_are_whole_capped_and_never_shrink(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        forged = dict(self.signed(6), price_usd_cents=1)
        with self.assertRaises(rt.Round0TransportError):
            oracle.note_peer_proposals([self.signed(7), forged])
        self.assertEqual(oracle.peer_proposals, ())   # no half batch
        claims = [self.signed(7, price=PRICES[7] + n)
                  for n in (0, 5000, 9000)]
        oracle.note_peer_proposals(claims[:2])
        held = oracle.note_peer_proposals([claims[2]])
        self.assertEqual(len(held), 2)     # a third displaces nothing
        self.assertEqual({r["price_usd_cents"] for r in held},
                         {PRICES[7], PRICES[7] + 5000})
        store = burns.EvidenceBurnStore(
            Path(self._tmp.name) / "burn-1.json", 1,
            anchor_path=Path(self._tmp.name) / "anchor-1.json")
        with self.assertRaises(burns.BurnRefusal):
            store.save_round0_session(self.session.session_id,
                                      {"peer_proposals": claims[:1]})

    def test_resignature_converges_on_disk_too(self):
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        a, b = self.signed(3), self.signed(3)
        oracle.note_peer_proposals([max(a, b, key=lambda r: r["signature"])])
        oracle.note_peer_proposals([min(a, b, key=lambda r: r["signature"])])
        held = self.oracle(1).peer_proposals
        self.assertEqual(len(held), 1)
        self.assertEqual(held[0]["signature"],
                         min(a["signature"], b["signature"]))

    def test_an_oversize_proposal_is_invalid_everywhere(self):
        # Sources were unbounded: a signed record could be as large
        # as the wire and then live in a durable store forever.  An
        # honest proposal measured 472 canonical bytes.
        big = pc.make_proposal(
            identity_secret=self.identities[7].secret,
            oracle_id=7, session_id=self.session.session_id,
            closes_cents=closes(PRICES[7]),
            sources=[SOURCES[0], "s" * (pc.MAX_PROPOSAL_BYTES + 1)],
            twap_start=self.session.twap_start,
            twap_end=self.session.twap_end)
        self.assertGreater(len(canonical(big)), pc.MAX_PROPOSAL_BYTES)
        self.assertFalse(pc.verify_proposal(
            big, session_id=self.session.session_id,
            twap_start=self.session.twap_start,
            twap_end=self.session.twap_end,
            identity_pubkeys=self.identity_pubkeys))
        with self.assertRaises(gossip.GossipError):
            self.nodes[1].add_proposal(big)
        oracle = self.oracle(1)
        oracle.sign_proposal(closes(PRICES[1]), SOURCES)
        with self.assertRaises(rt.Round0TransportError):
            oracle.note_peer_proposals([big])
        self.assertLess(len(canonical(self.signed(7))),
                        pc.MAX_PROPOSAL_BYTES // 4)


if __name__ == "__main__":
    unittest.main()

"""Authenticated peer gossip for Round 0 (labelled emulation).

One process plays every oracle over in-memory authenticated
channels.  The convergence checks do not ask gossip whether gossip
worked: the judged price is the test's own median of the prices it
signed, the evidence root is recomputed from the signed records
with hashlib/json here, and equivocation proofs are checked with
the offline verifier against the pinned keys.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
for _p in (_HERE.parents[1], _HERE.parents[2] / "keeper",
           _HERE.parents[2] / "satd-oracle"):
    sys.path.insert(0, str(_p))

import auth_transport as auth        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import frost                         # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_gossip as gossip       # noqa: E402
import round0_transport as rt        # noqa: E402
import threshold_policy as policy    # noqa: E402

VAULT = "cd" * 32
SOURCES = sorted(policy.KNOWN_SOURCES)[:3]
END = 1_796_000_400
START = END - 900
PRICES = {1: 8_999_100, 2: 8_999_800, 3: 9_000_000, 4: 9_000_250,
          5: 9_000_900, 6: 9_001_400, 7: 9_002_000}


def closes(price):
    return {ts: price for ts in range(START, END, 60)}


def independent_root(session_id, proposals):
    ordered = sorted(proposals, key=lambda p: p["oracle_id"])
    h = hashlib.sha256(b"SATD-EVIDENCE-v3\x00")
    h.update(bytes.fromhex(session_id))
    h.update(len(ordered).to_bytes(4, "big"))
    for p in ordered:
        blob = json.dumps(p, sort_keys=True,
                          separators=(",", ":")).encode()
        h.update(len(blob).to_bytes(4, "big"))
        h.update(blob)
    return h.hexdigest()


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if getattr(Fixture, "setups", None) is not None:
            return          # dealer setup is the slow part; share it
        Fixture.setups = cls.setups = {
            "normal": frost.dealer_setup(
                5, coefficients=[101, 103, 107, 109, 113]),
            "stress": frost.dealer_setup(
                6, coefficients=[124, 211, 223, 227, 229, 233]),
        }
        Fixture.tier_pubkeys = cls.tier_pubkeys = {t: s.group_pubkey
                            for t, s in Fixture.setups.items()}
        Fixture.identities = cls.identities = {
            i: auth.generate_identity(
                i, secret=(20_000 + i * 977).to_bytes(32, "big"))
            for i in range(8)}
        Fixture.roster = cls.roster = auth.Roster.from_identities(Fixture.identities.values())
        Fixture.identity_pubkeys = cls.identity_pubkeys = {i: Fixture.identities[i].pubkey
                                for i in range(1, 8)}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.session = self.make_session()
        self.nodes = {i: gossip.GossipNode(self.session,
                                           self.identities[i], self.roster)
                      for i in range(1, 8)}

    def make_session(self, **over):
        fields = dict(tier="normal", tier_pubkeys=self.tier_pubkeys,
                      vault_id=VAULT, attestation_type="maturity",
                      twap_start=START, twap_end=END,
                      identity_pubkeys=self.identity_pubkeys)
        fields.update(over)
        return rt.Round0Session(**fields)

    def oracle(self, oracle_id):
        store = burns.EvidenceBurnStore(
            Path(self._tmp.name) / f"burn-{oracle_id}.json", oracle_id,
            anchor_path=Path(self._tmp.name) / f"anchor-{oracle_id}.json")
        return rt.Round0Oracle(self.session, self.identities[oracle_id],
                               self.roster, store)

    def signed(self, oracle_id, price=None, session=None):
        session = session or self.session
        return pc.make_proposal(
            identity_secret=self.identities[oracle_id].secret,
            oracle_id=oracle_id, session_id=session.session_id,
            closes_cents={ts: price or PRICES[oracle_id]
                          for ts in range(session.twap_start,
                                          session.twap_end, 60)},
            sources=SOURCES, twap_start=session.twap_start,
            twap_end=session.twap_end)

    def connect(self, a, b):
        pending, hello = a.begin_handshake(b.oracle_id)
        theirs, response = b.accept_hello(hello)
        _channel, finished = b.finish_handshake(
            theirs, a.accept_response(pending, response))
        a.accept_finished(pending, finished)

    def deliver(self, sender, receiver, frame):
        """One frame, then replies back and forth until quiescent."""
        queue = [(sender, receiver, frame)]
        while queue:
            src, dst, current = queue.pop(0)
            for reply in dst.receive_frame(
                    dst.channel_for(src.oracle_id), current):
                queue.append((dst, src, reply))

    def sync(self, a, b):
        self.deliver(a, b, a.inventory_frame(b.oracle_id))

    def sync_all(self, links, rounds=8):
        for _ in range(rounds):
            before = {i: n.inventory() for i, n in self.nodes.items()}
            for x, y in links:
                self.sync(self.nodes[x], self.nodes[y])
            if before == {i: n.inventory()
                          for i, n in self.nodes.items()}:
                return
        self.fail("gossip did not quiesce")


class Convergence(Fixture):
    def test_path_without_any_coordinator_converges_and_judges(self):
        # A bare path 1-2-...-7: oracle 1 and 7 never share a
        # channel, no coordinator exists in this test at all, and
        # every proposal is signed and durably committed channel-free.
        oracles = {i: self.oracle(i) for i in range(1, 8)}
        for i, oracle in oracles.items():
            self.nodes[i].add_proposal(
                oracle.sign_proposal(closes(PRICES[i]), SOURCES))
        links = [(i, i + 1) for i in range(1, 7)]
        for x, y in links:
            self.connect(self.nodes[x], self.nodes[y])
        self.sync_all(links)
        inventories = {tuple(n.inventory()) for n in self.nodes.values()}
        self.assertEqual(len(inventories), 1)
        for node in self.nodes.values():
            self.assertTrue(node.proposal_set_complete)
            self.assertEqual(node.missing_proposal_oracle_ids, ())
        roots = set()
        for i, oracle in oracles.items():
            acceptance = oracle.judge_proposal_set(
                list(self.nodes[i].proposals))
            self.nodes[i].add_acceptance(acceptance)
            roots.add(oracle.consensus.evidence_root)
            self.assertEqual(oracle.consensus.oracle_ids,
                             tuple(range(1, 8)))
            self.assertEqual(oracle.consensus.price_usd_cents,
                             sorted(PRICES.values())[3])
        self.assertEqual(roots, {independent_root(
            self.session.session_id, self.nodes[1].proposals)})
        # Acceptances gossip the same path; the quorum certificate
        # verifies at an endpoint that collected nothing itself.
        self.sync_all(links)
        acceptors = pc.verify_quorum_certificate(
            list(self.nodes[7].acceptances),
            result=oracles[7].consensus,
            identity_pubkeys=self.identity_pubkeys, threshold=5)
        self.assertEqual(acceptors, tuple(range(1, 8)))

    def test_coordinator_omission_is_visible_and_healed(self):
        # The measured hole: 1..6 alone judge to another root and a
        # price 250 cents lower, with nothing saying 7 exists.
        records = {i: self.signed(i) for i in range(1, 8)}
        for i in range(1, 7):
            self.nodes[1].add_proposal(records[i])
        self.nodes[7].add_proposal(records[7])
        self.assertEqual(self.nodes[1].missing_proposal_oracle_ids, (7,))
        partial = self.session.consensus_from(list(self.nodes[1].proposals))
        self.assertEqual(partial.price_usd_cents, 9_000_000)
        self.connect(self.nodes[1], self.nodes[7])
        self.sync(self.nodes[1], self.nodes[7])
        self.assertTrue(self.nodes[1].proposal_set_complete)
        full = self.session.consensus_from(list(self.nodes[1].proposals))
        self.assertEqual(full.price_usd_cents, 9_000_250)
        self.assertNotEqual(full.evidence_root, partial.evidence_root)
        self.assertEqual(full.evidence_root, independent_root(
            self.session.session_id, records.values()))

    def test_node_that_missed_everything_converges_by_inventory(self):
        for i in range(1, 8):
            self.nodes[2].add_proposal(self.signed(i))
        self.connect(self.nodes[1], self.nodes[2])   # 1 was offline
        self.sync(self.nodes[1], self.nodes[2])      # one exchange
        self.assertEqual(self.nodes[1].inventory(),
                         self.nodes[2].inventory())
        self.assertTrue(self.nodes[1].proposal_set_complete)

    def test_equivocation_reaches_oracles_shown_only_one_version(self):
        honest = {i: self.signed(i) for i in range(1, 7)}
        first, second = self.signed(7), self.signed(7, 9_003_000)
        for node in (self.nodes[1], self.nodes[2]):
            for record in honest.values():
                node.add_proposal(record)
        self.nodes[1].add_proposal(first)
        self.nodes[2].add_proposal(second)
        self.assertEqual(self.nodes[1].equivocation_proofs(), ())
        self.connect(self.nodes[1], self.nodes[2])
        self.sync(self.nodes[1], self.nodes[2])
        for node in (self.nodes[1], self.nodes[2]):
            (proof,) = node.equivocation_proofs()
            self.assertEqual(proof.oracle_id, 7)
            self.assertTrue(pc.verify_equivocation_proof(
                proof, twap_start=START, twap_end=END,
                identity_pubkeys=self.identity_pubkeys))
            result = self.session.consensus_from(list(node.proposals))
            self.assertNotIn(7, result.oracle_ids)
        # A third version is capped: two are already complete evidence.
        self.assertFalse(self.nodes[1].add_proposal(
            self.signed(7, 9_004_000)))
        self.assertEqual(len(self.nodes[1].equivocation_proofs()), 1)

    def test_resignatures_converge_on_identical_bytes(self):
        a, b = self.signed(3), self.signed(3)   # same claim, fresh aux
        self.assertNotEqual(a["signature"], b["signature"])
        self.nodes[1].add_proposal(a)
        self.nodes[2].add_proposal(b)
        self.connect(self.nodes[1], self.nodes[2])
        self.sync(self.nodes[1], self.nodes[2])
        self.sync(self.nodes[2], self.nodes[1])
        self.assertEqual(self.nodes[1].proposals, self.nodes[2].proposals)
        self.assertEqual(self.nodes[1].proposals[0]["signature"],
                         min(a["signature"], b["signature"]))
        self.assertEqual(self.nodes[1].equivocation_proofs(), ())

    def test_double_acceptance_is_derived_not_believed(self):
        records = [self.signed(i) for i in range(1, 8)]
        full = self.session.consensus_from(records)
        partial = self.session.consensus_from(records[:6])
        for result in (full, partial):
            self.nodes[2].add_acceptance(pc.make_acceptance(
                identity_secret=self.identities[7].secret, oracle_id=7,
                result=result))
        self.connect(self.nodes[1], self.nodes[2])
        self.sync(self.nodes[1], self.nodes[2])
        self.assertEqual(self.nodes[1].double_acceptance_oracle_ids(), (7,))
        with self.assertRaises(pc.ConsensusRefusal):
            pc.verify_quorum_certificate(
                list(self.nodes[1].acceptances), result=full,
                identity_pubkeys=self.identity_pubkeys, threshold=1)

    def test_judging_gossip_keeps_the_burned_root(self):
        oracle = self.oracle(1)
        self.nodes[1].add_proposal(
            oracle.sign_proposal(closes(PRICES[1]), SOURCES))
        for i in range(2, 8):
            self.nodes[1].add_proposal(self.signed(i))
        oracle.judge_proposal_set(list(self.nodes[1].proposals))
        # A later, different view (7 dropped) moves nothing.
        with self.assertRaises(rt.Round0TransportError):
            oracle.judge_proposal_set(
                [p for p in self.nodes[1].proposals
                 if p["oracle_id"] != 7])
        self.assertEqual(oracle.consensus.price_usd_cents, 9_000_250)


class Refusals(Fixture):
    def test_only_pinned_oracles_get_channels(self):
        with self.assertRaises(gossip.GossipError):
            gossip.GossipNode(self.session, self.identities[0], self.roster)
        with self.assertRaises(gossip.GossipError):
            self.nodes[1].begin_handshake(0)
        # The pinned coordinator itself, handshaking honestly:
        coordinator = auth.AuthEndpoint(self.identities[0], self.roster)
        with self.assertRaises(gossip.GossipError):
            self.nodes[1].accept_hello(coordinator.initiate(1).hello)
        # An unpinned stranger claiming oracle 2's id with its own key:
        stranger = auth.AuthEndpoint(
            auth.generate_identity(2, secret=(99).to_bytes(32, "big")),
            self.roster)
        pending = stranger.initiate(1)
        theirs, response = self.nodes[1].accept_hello(pending.hello)
        with self.assertRaises(auth.AuthTransportError):
            self.nodes[1].finish_handshake(
                theirs, pending.accept_response(response))
        self.assertEqual(self.nodes[1].peers, ())

    def test_forged_and_off_session_records_never_enter_or_forward(self):
        self.connect(self.nodes[1], self.nodes[2])
        self.connect(self.nodes[1], self.nodes[3])
        forged = dict(self.signed(4), price_usd_cents=1)
        old = self.make_session(twap_start=START - 900, twap_end=START)
        stale = self.signed(5, session=old)
        channel = self.nodes[2].channel_for(1)
        frame = channel.send(gossip.encode_gossip_message({
            "wire": gossip.WIRE_TAG, "version": 1, "type": "records",
            "session_id": self.session.session_id,
            "proposals": [forged, stale], "acceptances": []}))
        self.assertEqual(self.nodes[1].receive_frame(
            self.nodes[1].channel_for(2), frame), [])
        self.assertEqual(self.nodes[1].proposals, ())
        self.assertEqual(
            self.nodes[1].peer_counters(2)["invalid_records"], 2)
        self.sync(self.nodes[3], self.nodes[1])   # nothing to forward
        self.assertEqual(self.nodes[3].proposals, ())

    def test_replay_and_foreign_channel_and_stale_envelope(self):
        self.connect(self.nodes[1], self.nodes[2])
        self.nodes[2].add_proposal(self.signed(2))
        frame = self.nodes[2].records_frame(1)
        self.nodes[1].receive_frame(self.nodes[1].channel_for(2), frame)
        with self.assertRaises(auth.FrameRejected):
            self.nodes[1].receive_frame(self.nodes[1].channel_for(2), frame)
        with self.assertRaises(gossip.GossipError):
            self.nodes[3].receive_frame(self.nodes[1].channel_for(2), frame)
        stale = self.nodes[2].channel_for(1).send(
            gossip.encode_gossip_message({
                "wire": gossip.WIRE_TAG, "version": 1, "type": "inventory",
                "session_id": "ab" * 32, "record_ids": []}))
        with self.assertRaises(gossip.GossipError):
            self.nodes[1].receive_frame(self.nodes[1].channel_for(2), stale)

    def test_flood_budgets_close_only_the_flooding_peer(self):
        self.connect(self.nodes[1], self.nodes[2])
        self.connect(self.nodes[1], self.nodes[3])
        junk = {"oracle_id": 4}      # fails verification at the shape
        for _ in range(gossip.MAX_INVALID_RECORDS_PER_PEER):
            frame = self.nodes[2].channel_for(1).send(
                gossip.encode_gossip_message({
                    "wire": gossip.WIRE_TAG, "version": 1, "type": "records",
                    "session_id": self.session.session_id,
                    "proposals": [junk], "acceptances": []}))
            self.nodes[1].receive_frame(self.nodes[1].channel_for(2), frame)
        frame = self.nodes[2].channel_for(1).send(
            gossip.encode_gossip_message({
                "wire": gossip.WIRE_TAG, "version": 1, "type": "records",
                "session_id": self.session.session_id,
                "proposals": [junk], "acceptances": []}))
        with self.assertRaises(gossip.GossipError):
            self.nodes[1].receive_frame(self.nodes[1].channel_for(2), frame)
        self.assertEqual(self.nodes[1].peers, (3,))   # 2 closed, 3 fine
        self.nodes[3].add_proposal(self.signed(3))
        self.sync(self.nodes[1], self.nodes[3])
        self.assertEqual(len(self.nodes[1].proposals), 1)

    def test_wire_caps_and_exactness(self):
        base = {"wire": gossip.WIRE_TAG, "version": 1, "type": "inventory",
                "session_id": self.session.session_id}
        with self.assertRaises(gossip.GossipError):   # 29 > whole store
            gossip.encode_gossip_message({**base, "record_ids": [
                f"{i:064x}" for i in range(gossip.MAX_RECORDS + 1)]})
        with self.assertRaises(gossip.GossipError):   # unsorted/duplicate
            gossip.encode_gossip_message(
                {**base, "record_ids": ["ab" * 32, "ab" * 32]})
        with self.assertRaises(gossip.GossipError):   # epoch claim field
            gossip.encode_gossip_message(
                {**base, "record_ids": [], "epoch": 0})
        with self.assertRaises(gossip.GossipError):
            gossip.decode_gossip_message(b"x" * (gossip.MAX_WIRE_BYTES + 1))
        with self.assertRaises(gossip.GossipError):   # non-canonical
            gossip.decode_gossip_message(json.dumps(
                {**base, "record_ids": []}).encode())

    def test_deeply_nested_wire_refused_by_name(self):
        # Regression 2026-12-31: nested arrays inside the wire cap
        # escaped decode as a raw RecursionError, not the named
        # GossipError refusal every caller is told to expect.
        depth = gossip.MAX_WIRE_BYTES // 2 - 10
        payload = b"[" * depth + b"]" * depth
        with self.assertRaises(gossip.GossipError):
            gossip.decode_gossip_message(payload)


if __name__ == "__main__":
    unittest.main()

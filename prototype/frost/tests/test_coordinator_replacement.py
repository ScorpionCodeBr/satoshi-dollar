"""Coordinator replacement over real loopback TCP (labelled emulation).

Pinned standbys, monotonic epochs, identical signed records re-framed
on fresh channels: a coordinator killed mid-phase, silenced, serving
a regression view, replaying another epoch's bytes, impersonating a
standby, splitting the views, or asking for a second FROST partial
under one nonce pair.  Real sockets on 127.0.0.1 with ephemeral
ports, roles in threads of one process -- not a live oracle network,
no discovery, no NAT, no wide-area latency, and who would run a
standby is not answered here.

Deadlines are deliberately enormous where pure-Python crypto on a
shared, loaded CPU decides the pace, and short only for the one
epoch whose silence is the thing being measured; death is a closed
socket (EOF at once), never a sleep raced against load.  The
end-to-end checks are independent of the producer: signed bytes
recomputed with hashlib/json, the tier signature verified with
bip340, median and evidence root recomputed from the signed
proposals.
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

import attestation_v3 as v3          # noqa: E402
import auth_transport as auth        # noqa: E402
import bip340                        # noqa: E402
import coordinator as signing        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
from test_round0_socket import SocketFixture  # noqa: E402
from test_round0_transport import (   # noqa: E402
    NOW, PRICES, SOURCES, VAULT, closes, envelope)

# Crypto-paced phases get headroom no shared CPU should eat; the
# retransmission wait is long, so honest resends stay rare and the
# junk budget is spent only on attacks.
GENEROUS = rs.SocketPolicy(io_timeout=600.0, phase_deadline=900.0,
                           retry_wait=20.0, max_retransmissions=3,
                           max_rejected_frames=8)
SUCCESSION = rt.CoordinatorSuccession((0, 100, 101))
ALL = tuple(range(1, 8))
SELECTED = [1, 2, 3, 4, 5]


class ReplacementFixture(SocketFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.identities = dict(cls.identities)
        for i in (100, 101, 102):       # two standbys, one unlisted
            cls.identities[i] = auth.generate_identity(
                i, secret=(50_000 + i * 977).to_bytes(32, "big"))
        cls.roster = auth.Roster.from_identities(cls.identities.values())

    def oracle(self, oracle_id, succession=SUCCESSION):
        store = burns.EvidenceBurnStore(
            Path(self._tmp.name) / f"burn-{oracle_id}.json", oracle_id,
            anchor_path=Path(self._tmp.name) / f"anchor-{oracle_id}.json")
        return rt.Round0Oracle(self.session, self.identities[oracle_id],
                               self.roster, store, succession=succession)

    def epoch(self, epoch, identity=None, roster=None, signing=True):
        """One epoch's Round 0 server plus its signing listener."""
        server = rs.SocketRound0Coordinator(
            rt.Round0Coordinator(
                self.session,
                identity or self.identities[SUCCESSION.id_at(epoch)],
                roster or self.roster, succession=SUCCESSION),
            self.listener(), GENEROUS)
        self._closers.append(server.close)
        sign_listener = self.listener() if signing else None
        return {"server": server, "signing_listener": sign_listener,
                "addresses": rs.EpochAddresses(
                    server.address,
                    sign_listener.address if sign_listener else None)}

    def dead_address(self):
        listener = self.listener()
        address = listener.address
        listener.close()
        return rs.EpochAddresses(address)

    def spawn_clients(self, ids, epochs, got, policies=None):
        clients = {i: rs.ReplacingRound0Oracle(
            self.oracle(i), self.identities[i], self.roster, GENEROUS)
            for i in ids}

        def run(i):
            got[i] = clients[i].run(
                epochs, closes_cents=closes(PRICES[i]), sources=SOURCES,
                breaker_active=False, now=NOW,
                public=self.setups["normal"].public,
                signer=self.setups["normal"].signer(i), policies=policies)

        return clients, [self.spawn(i, lambda i=i: run(i)) for i in ids]

    def send_set(self, server, oracle_id, proposals):
        server.connections[oracle_id].conn.send_frame(
            server.coordinator.channel_for(oracle_id).send(
                rt.encode_round0_message(envelope(
                    self.session, "proposal_set",
                    proposals=list(proposals)))))

    def serve_round0(self, ctx, ids=ALL, sets=None):
        server = ctx["server"]
        self.assertEqual(server.accept_oracles(len(ids)), tuple(ids))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), list(ids),
                         outcome.dropped)
        if sets is None:
            server.send_proposal_sets(ids)
        else:
            for i in ids:
                self.send_set(server, i, sets(i, server.coordinator))
        return server.collect_acceptances(ids)

    def serve_signing(self, ctx, epoch, offer, selected=SELECTED):
        public = self.setups["normal"].public
        sign_server = rs.SocketSigningCoordinator(
            auth.AuthenticatedCoordinator(
                rt.signing_coordinator(self.session, offer, public,
                                       deadline=2_000.0,
                                       clock=lambda: 1_000.0),
                self.identities[SUCCESSION.id_at(epoch)], self.roster),
            ctx["signing_listener"], GENEROUS)
        self._closers.append(sign_server.close)
        self.assertEqual(sign_server.accept_signers(len(selected)),
                         tuple(selected))
        round2 = sign_server.collect_commitments(selected)
        sign_server.send_round2(round2, selected)
        result = sign_server.collect_partials(selected)
        signature = signing.decode_message(result)["payload"]["signature"]
        return sign_server, round2, signature

    def serve_honest_epoch(self, ctx, epoch, ids=ALL, selected=SELECTED):
        accepted = self.serve_round0(ctx, ids)
        self.assertEqual(sorted(accepted.delivered), list(ids),
                         accepted.dropped)
        server = ctx["server"]
        offer = server.coordinator.signing_offer(
            list(selected), breaker_active=False, now=NOW)
        server.send_offer(offer, list(ids))     # every acceptor
        _, round2, signature = self.serve_signing(ctx, epoch, offer,
                                                  selected)
        attestation = {**offer["unsigned"], "signature": signature}
        server.send_result(attestation, list(ids),
                           breaker_active=False, now=NOW)
        return offer, round2, attestation

    def check_attestation(self, attestation, proposals):
        unsigned = {k: v for k, v in attestation.items()
                    if k != "signature"}
        digest = hashlib.sha256(json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")).encode()
        ).digest()
        self.assertTrue(bip340.schnorr_verify(
            self.tier_pubkeys["normal"], digest,
            bytes.fromhex(attestation["signature"])))
        self.assertEqual(attestation["price_usd_cents"],
                         sorted(PRICES.values())[(7 - 1) // 2])
        self.assertEqual(attestation["evidence_root"],
                         pc.evidence_root_for(self.session.session_id,
                                              list(proposals)))
        self.assertTrue(v3.verify_attestation_v3(
            attestation, tier_pubkeys=self.tier_pubkeys,
            breaker_active=False, now=NOW,
            expected_vault_id=VAULT).accepted)


class TestSuccessionRule(ReplacementFixture):
    def test_pinned_order_and_no_epoch_to_forge(self):
        self.assertEqual(rt.CoordinatorSuccession().coordinator_ids, (0,))
        self.assertEqual(len(SUCCESSION), 3)
        self.assertEqual(SUCCESSION.epoch_of(101), 2)
        for bad in ((0, 1), (100, 101), (0, 100, 100),
                    (0,) + tuple(range(100, 108)), (), (0, True)):
            with self.assertRaises(rt.Round0TransportError, msg=bad):
                rt.CoordinatorSuccession(bad)
        with self.assertRaises(rt.Round0TransportError):
            SUCCESSION.id_at(3)
        with self.assertRaises(rt.Round0TransportError):
            SUCCESSION.epoch_of(102)
        # A pinned but unlisted identity cannot even be constructed
        # as a coordinator, and a standby nobody pinned is refused.
        with self.assertRaises(rt.Round0TransportError):
            rt.Round0Coordinator(self.session, self.identities[102],
                                 self.roster, succession=SUCCESSION)
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(1, rt.CoordinatorSuccession((0, 103)))
        # The epoch is not a wire field: claiming one is refused by
        # the exact-field rule before anything is judged.
        forged = dict(envelope(self.session, "proposal_set", proposals=[]),
                      epoch=2)
        with self.assertRaises(rt.Round0TransportError):
            rt.decode_round0_message(json.dumps(
                forged, sort_keys=True, separators=(",", ":")).encode())
        standby = rt.Round0Coordinator(self.session, self.identities[100],
                                        self.roster, succession=SUCCESSION)
        self.assertEqual((standby.epoch, standby.coordinator_id), (1, 100))


class TestReplacementEndToEnd(ReplacementFixture):
    def test_killed_then_malicious_then_honest(self):
        epochs = [self.epoch(e) for e in range(3)]
        got = {}
        clients, threads = self.spawn_clients(
            ALL, [e["addresses"] for e in epochs], got)

        # Epoch 0 dies after the acceptances are burned, before any
        # offer: the hardest Round 0 moment to lose a coordinator.
        accepted = self.serve_round0(epochs[0])
        self.assertEqual(sorted(accepted.delivered), list(ALL))
        first_proposals = epochs[0]["server"].coordinator.proposals
        first_acceptances = epochs[0]["server"].coordinator.acceptances
        epochs[0]["server"].close()

        # Epoch 1 is malicious: it relays a set without oracle 7,
        # which recomputes to another root for 1..6 and excludes 7.
        def regression(i, coord):
            return [p for p in coord.proposals if p["oracle_id"] != 7]

        accepted = self.serve_round0(epochs[1], sets=regression)
        self.assertEqual(accepted.delivered, {}, accepted.dropped)
        self.assertEqual(epochs[1]["server"].coordinator.proposals,
                         first_proposals)   # identical records
        epochs[1]["server"].close()

        # Epoch 2, honest, finishes the same session for everyone.
        _, _, attestation = self.serve_honest_epoch(epochs[2], 2)
        self.join_all(threads, timeout=1800)
        self.assertEqual(self.errors, {})
        self.assertEqual(got, {i: attestation for i in ALL})
        self.assertEqual(epochs[2]["server"].coordinator.proposals,
                         first_proposals)
        self.assertEqual(epochs[2]["server"].coordinator.acceptances,
                         first_acceptances)  # burned once, never re-signed
        self.check_attestation(attestation, first_proposals)
        for i in ALL:
            self.assertEqual([e for e, _ in clients[i].failures], [0, 1])
            self.assertEqual(clients[i].oracle.epoch, 2)
        self.assertIn("different root", clients[1].failures[1][1])
        self.assertIn("silent exclusion", clients[7].failures[1][1])

        # The replaced primary comes back: refused before any socket.
        clients[1].oracle.abandon_channel()
        with self.assertRaises(rt.Round0TransportError) as caught:
            rs.SocketRound0Oracle(clients[1].oracle, GENEROUS).connect(
                epochs[0]["addresses"].round0, epoch=0)
        self.assertIn("monotonic", str(caught.exception))

    def test_killed_after_partials_same_signature(self):
        epochs = [self.epoch(e) for e in range(2)]
        got = {}
        clients, threads = self.spawn_clients(
            ALL, [e["addresses"] for e in epochs], got)

        accepted = self.serve_round0(epochs[0])
        self.assertEqual(sorted(accepted.delivered), list(ALL))
        server = epochs[0]["server"]
        offer = server.coordinator.signing_offer(
            SELECTED, breaker_active=False, now=NOW)
        server.send_offer(offer, list(ALL))
        sign_server, round2_0, signature_0 = self.serve_signing(
            epochs[0], 0, offer)
        # Every partial is signed and aggregated; the result never
        # leaves.  Both phase groups die here.
        sign_server.close()
        server.close()

        _, round2_1, attestation = self.serve_honest_epoch(epochs[1], 1)
        self.join_all(threads, timeout=1800)
        self.assertEqual(self.errors, {})
        self.assertEqual(got, {i: attestation for i in ALL})
        # The same participant, commitment, round-2 list and partial
        # in both epochs: the replacement aggregated the identical
        # signature, it did not collect a second signing.
        self.assertEqual(round2_1, round2_0)
        self.assertEqual(attestation["signature"], signature_0)
        self.check_attestation(
            attestation, epochs[1]["server"].coordinator.proposals)
        for i in ALL:
            self.assertEqual([e for e, _ in clients[i].failures], [0])


class TestReplacementAdversarial(ReplacementFixture):
    def test_split_brain_fails_closed(self):
        epochs = [self.epoch(0, signing=False), self.epoch(1, signing=False)]
        got = {}
        clients, threads = self.spawn_clients(
            ALL, [e["addresses"] for e in epochs] + [self.dead_address()],
            got)

        # One coordinator, two views: 4, 5, 6 never see oracle 7.
        def split(i, coord):
            if i in (4, 5, 6):
                return [p for p in coord.proposals if p["oracle_id"] != 7]
            return list(coord.proposals)

        accepted = self.serve_round0(epochs[0], sets=split)
        self.assertEqual(sorted(accepted.delivered), list(ALL))
        roots = {}
        for a in epochs[0]["server"].coordinator.acceptances:
            roots.setdefault(a["evidence_root"], []).append(a["oracle_id"])
        self.assertEqual(sorted(sorted(v) for v in roots.values()),
                         [[1, 2, 3, 7], [4, 5, 6]])
        epochs[0]["server"].close()

        # The honest standby cannot un-burn anyone: 4, 5, 6 refuse
        # the full view, four acceptances make no certificate, and
        # the window honestly produces nothing.
        accepted = self.serve_round0(epochs[1])
        self.assertEqual(sorted(accepted.delivered), [1, 2, 3, 7],
                         accepted.dropped)
        with self.assertRaises(pc.ConsensusRefusal):
            epochs[1]["server"].coordinator.signing_offer(
                SELECTED, breaker_active=False, now=NOW)
        epochs[1]["server"].close()

        self.join_all(threads, timeout=1800)
        self.assertEqual(got, {})
        for i in ALL:
            self.assertIsInstance(self.errors[i], rs.Round0SocketError)
            self.assertIn("every pinned coordinator epoch failed",
                          str(self.errors[i]))
            self.assertEqual([e for e, _ in clients[i].failures],
                             [0, 1, 2])
        self.assertIn("different root", clients[4].failures[1][1])

    def test_silent_primary_and_impostor_standby(self):
        # I/O small too: a wait spans phases, grace and broadcast
        # (slot_deadlines.oracle_wait_seconds), so a 600-second I/O
        # timeout would price silence at twenty minutes, honestly.
        silent = rs.SocketPolicy(io_timeout=5.0, phase_deadline=15.0,
                                 retry_wait=3.0, max_retransmissions=2,
                                 max_rejected_frames=8)
        impostor = auth.generate_identity(
            100, secret=(99_000).to_bytes(32, "big"))
        fake_roster = auth.Roster.from_identities(
            [impostor if i == 100 else self.identities[i]
             for i in self.identities])
        epochs = [self.epoch(0, signing=False),
                  self.epoch(1, identity=impostor, roster=fake_roster,
                             signing=False),
                  self.epoch(2, signing=False)]
        got = {}
        clients, threads = self.spawn_clients(
            (1,), [e["addresses"] for e in epochs], got,
            policies=(silent, GENEROUS, GENEROUS))

        server = epochs[0]["server"]
        self.assertEqual(server.accept_oracles(1), (1,))
        self.assertEqual(sorted(server.collect_proposals().delivered), [1])
        # Silence.  The phase deadline, not a sleep here, advances
        # the oracle; the impostor holding the wrong key for id 100
        # cannot handshake, so that epoch establishes nobody.
        # A failed handshake frees its slot now, so the phase runs
        # to its wire deadline instead of ending on the junk: name
        # a deadline the silent epoch's wait fits inside, not the
        # generous policy's quarter hour.
        self.assertEqual(
            epochs[1]["server"].accept_oracles(1, deadline=180.0), ())
        server2 = epochs[2]["server"]
        self.assertEqual(server2.accept_oracles(1), (1,))
        self.assertEqual(sorted(server2.collect_proposals().delivered), [1])
        self.assertEqual(server2.coordinator.proposals,
                         server.coordinator.proposals)
        server2.close()     # killed before the set; order exhausted

        self.join_all(threads, timeout=1800)
        self.assertEqual(got, {})
        self.assertIsInstance(self.errors[1], rs.Round0SocketError)
        reasons = [r for _, r in clients[1].failures]
        self.assertEqual([e for e, _ in clients[1].failures], [0, 1, 2])
        self.assertIn("phase deadline", reasons[0])

    def test_unlisted_identity_and_replayed_epoch_bytes(self):
        # Epoch 0's address is answered by pinned-but-unlisted 102,
        # speaking for itself: the hello is addressed to id 0, so no
        # channel exists.  Epoch 1 then replays epoch 1's own earlier
        # set bytes in epoch 2's place -- see below.
        unlisted = rs.SocketRound0Coordinator(
            rt.Round0Coordinator(
                self.session, self.identities[102], self.roster,
                succession=rt.CoordinatorSuccession((0, 102))),
            self.listener(), GENEROUS)
        self._closers.append(unlisted.close)
        epochs = [self.epoch(1, signing=False), self.epoch(2, signing=False)]
        got = {}
        clients, threads = self.spawn_clients(
            (1,), [rs.EpochAddresses(unlisted.address)]
            + [e["addresses"] for e in epochs], got)
        self.assertEqual(unlisted.accept_oracles(1, deadline=30.0), ())

        # Epoch 1: a one-proposal set makes no quorum, so the oracle
        # advances with nothing burned.  Keep the exact wire bytes.
        server = epochs[0]["server"]
        self.assertEqual(server.accept_oracles(1), (1,))
        self.assertEqual(sorted(server.collect_proposals().delivered), [1])
        captured = server.coordinator.proposal_set_frame(1)
        server.connections[1].conn.send_frame(captured)

        # Epoch 2 replays those bytes verbatim on the fresh channel:
        # another channel's keys and sequence, refused at the MAC
        # before any record is judged.
        server2 = epochs[1]["server"]
        self.assertEqual(server2.accept_oracles(1), (1,))
        self.assertEqual(sorted(server2.collect_proposals().delivered), [1])
        self.assertEqual(server2.coordinator.proposals,
                         server.coordinator.proposals)
        server2.connections[1].conn.send_frame(captured)

        self.join_all(threads, timeout=1800)
        self.assertEqual(got, {})
        reasons = [r for _, r in clients[1].failures]
        self.assertEqual([e for e, _ in clients[1].failures], [0, 1, 2])
        self.assertIn("ConsensusRefusal", reasons[1])
        self.assertIn("FrameRejected", reasons[2])
        self.assertIsNone(clients[1].oracle.acceptance)

    def test_replacement_cannot_collect_a_second_partial(self):
        public = self.setups["normal"].public
        session_id = bytes.fromhex(self.session.session_id)
        message = hashlib.sha256(b"replacement round2").digest()

        def participant(i):
            return signing.SigningParticipant(
                "normal", public, session_id, message, tuple(SELECTED),
                self.setups["normal"].signer(i))

        def coordinator():
            return signing.SigningCoordinator(
                "normal", public, session_id, message, tuple(SELECTED),
                deadline=2_000.0, clock=lambda: 1_000.0)

        participants = {i: participant(i) for i in SELECTED}
        first = coordinator()
        round2 = None
        for i in SELECTED:
            round2 = first.receive(i, participants[i].commitment_wire()) \
                or round2
        participants[1].receive_round2(round2)     # signed, epoch 0

        # The standby substitutes a fresh commitment for signer 5,
        # so its round-2 list is a different signing session.
        second = coordinator()
        for i in (2, 3, 4):
            second.receive(i, participants[i].commitment_wire())
        second.receive(5, participant(5).commitment_wire())
        sign_server = rs.SocketSigningCoordinator(
            auth.AuthenticatedCoordinator(second, self.identities[100],
                                          self.roster),
            self.listener(), GENEROUS)
        self._closers.append(sign_server.close)
        client = rs.SocketSigningParticipant(
            auth.AuthenticatedParticipant(
                participants[1], self.identities[1], self.roster,
                coordinator_id=100), GENEROUS)
        self._closers.append(client.close)
        thread = self.spawn(1, lambda: (client.connect(sign_server.address),
                                        client.commit(),
                                        client.answer_round2()))
        self.assertEqual(sign_server.accept_signers(1), (1,))
        forged = sign_server.collect_commitments([1])
        self.assertNotEqual(forged, round2)
        sign_server.send_round2(forged, [1])
        self.join_all([thread], timeout=1800)
        self.assertIsInstance(self.errors[1], signing.MessageRejected)
        self.assertIn("already signed", str(self.errors[1]))


if __name__ == "__main__":
    unittest.main()

"""Round 0 / v3 over real loopback TCP (labelled local emulation).

Real sockets on 127.0.0.1 with ephemeral ports, roles in threads of
one process -- not a live oracle network, no discovery, no
wide-area latency.  The end-to-end check is independent of the
producer: signed bytes recomputed with hashlib/json, tier signature
verified with bip340, median and evidence root recomputed from the
signed proposals.  Adversarial peers go through a framing-aware
proxy that tampers, duplicates or truncates real wire bytes, or
speak the wrong protocol on their own authenticated channel.

Deadlines are generous where pure-Python crypto under a shared CPU
decides the pace, and short only where silence itself is the thing
being measured; no fixed ports, no long sleeps.
"""

import hashlib
import json
import socket
import sys
import threading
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
import price_consensus as pc         # noqa: E402
import round0_socket as rs           # noqa: E402
import round0_transport as rt        # noqa: E402
import socket_transport as st        # noqa: E402
from test_round0_transport import (   # noqa: E402
    NOW, PRICES, SOURCES, VAULT, Fixture, closes, envelope)

LOOPBACK = "127.0.0.1"
# Crypto-paced phases get headroom; retry_wait is short so a tampered
# frame is retransmitted promptly (spurious honest resends are part
# of the policy and must be harmless, which the e2e also proves).
POLICY = rs.SocketPolicy(io_timeout=30.0, phase_deadline=240.0,
                         retry_wait=1.5, max_retransmissions=6,
                         max_rejected_frames=12)


class WireProxy:
    """Framing-aware loopback proxy attacking one framed unit.

    Counts units per direction (client: hello, confirm, proposal,
    acceptance...; server: response, finished, set, offer...).
    ``tamper`` flips one ciphertext byte, ``duplicate`` re-injects
    the unit verbatim, ``truncate`` forwards half the framed bytes
    and closes -- what a network attacker without the keys can do.
    """

    def __init__(self, target, *, tamper_client=None, tamper_server=None,
                 duplicate_client=None, truncate_client=None):
        self._target = target
        self._attacks = {True: (tamper_client, duplicate_client,
                                truncate_client),
                         False: (tamper_server, None, None)}
        self._listener = socket.create_server((LOOPBACK, 0))
        self.address = self._listener.getsockname()[:2]
        self._sockets = []
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self):
        self._listener.close()
        for sock in self._sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def _serve(self):
        try:
            client, _ = self._listener.accept()
            server = socket.create_connection(self._target, timeout=30)
        except OSError:
            return
        self._sockets = [client, server]
        for source, dest, is_client in ((client, server, True),
                                        (server, client, False)):
            threading.Thread(target=self._forward,
                             args=(source, dest, is_client),
                             daemon=True).start()

    def _forward(self, source, dest, is_client):
        tamper, duplicate, truncate = self._attacks[is_client]
        count = 0
        try:
            while True:
                payload = st.read_framed(source, timeout=180)
                count += 1
                if count == truncate:
                    framed = st.encode_frame(payload)
                    dest.sendall(framed[:len(framed) // 2])
                    self.close()
                    return
                if count == tamper:
                    mutated = bytearray(payload)
                    mutated[20] ^= 0x01
                    payload = bytes(mutated)
                st.write_framed(dest, payload, timeout=30)
                if count == duplicate:
                    st.write_framed(dest, payload, timeout=30)
        except (st.SocketTransportError, OSError):
            self.close()


class SocketFixture(Fixture):
    def setUp(self):
        super().setUp()
        self._closers = []
        self.addCleanup(lambda: [c() for c in self._closers])
        self.errors = {}

    def listener(self):
        listener = st.listen((LOOPBACK, 0), timeout=30)
        self._closers.append(listener.close)
        return listener

    def socket_coordinator(self, policy=POLICY):
        server = rs.SocketRound0Coordinator(
            self.coordinator(), self.listener(), policy)
        self._closers.append(server.close)
        return server

    def spawn(self, key, fn):
        def run():
            try:
                fn()
            except BaseException as exc:    # noqa: BLE001 - asserted
                self.errors[key] = exc
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread

    def join_all(self, threads, timeout=300):
        for thread in threads:
            thread.join(timeout)
            self.assertFalse(thread.is_alive(), "a role hung")

    def oracle_client(self, oracle_id, policy=POLICY):
        client = rs.SocketRound0Oracle(self.oracle(oracle_id), policy)
        self._closers.append(client.close)
        return client

    def honest_oracle(self, client, address, *, offer=True,
                      result=False, got=None):
        def run():
            client.connect(address)
            client.propose(closes(PRICES[client.oracle.oracle_id]),
                           SOURCES)
            client.judge_set_and_accept()
            if offer:
                unsigned, selected = client.receive_offer(
                    breaker_active=False, now=NOW)
                if got is not None:
                    got[client.oracle.oracle_id] = (unsigned, selected)
            if result:
                got[("result", client.oracle.oracle_id)] = \
                    client.receive_result(breaker_active=False, now=NOW)
        return run

    def run_round0(self, server, clients, addresses, *, selected,
                   proposal_deadline=None, extra=(), got=None,
                   offer_ids=None):
        """Honest clients in threads; coordinator here.  Returns
        (proposal outcome, offer, threads)."""
        got = {} if got is None else got
        threads = [self.spawn(i, self.honest_oracle(
            c, addresses[i], offer=i in (offer_ids or selected),
            got=got)) for i, c in clients.items()]
        threads += list(extra)
        accepted = server.accept_oracles(
            len(clients) + len(extra))
        outcome = server.collect_proposals(deadline=proposal_deadline)
        live = sorted(outcome.delivered)
        server.send_proposal_sets(live)
        accepted_outcome = server.collect_acceptances(live)
        self.assertEqual(sorted(accepted_outcome.delivered), live,
                         accepted_outcome.dropped)
        offer = server.coordinator.signing_offer(
            list(selected), breaker_active=False, now=NOW)
        server.send_offer(offer, list(selected))
        return outcome, offer, threads, accepted


class TestSocketEndToEnd(SocketFixture):
    def test_v3_session_over_real_tcp_with_duplicate_frame(self):
        server = self.socket_coordinator()
        clients = {i: self.oracle_client(i) for i in range(1, 8)}
        proxy = WireProxy(server.address, duplicate_client=3)
        self._closers.append(proxy.close)
        addresses = {i: proxy.address if i == 2 else server.address
                     for i in clients}
        selected = [1, 2, 3, 4, 5]
        got = {}
        # Selected oracles also wait for the result, so drive them
        # with result=True through a custom spawn.
        threads = [self.spawn(i, self.honest_oracle(
            c, addresses[i], offer=i in selected,
            result=i in selected, got=got))
            for i, c in clients.items()]
        self.assertEqual(server.accept_oracles(7), tuple(range(1, 8)))
        outcome = server.collect_proposals()
        self.assertEqual(sorted(outcome.delivered), list(range(1, 8)),
                         outcome.dropped)
        server.send_proposal_sets(range(1, 8))
        # Oracle 2's duplicated proposal frame is still in its
        # stream: rejected as a replay, acceptance accepted after.
        acc = server.collect_acceptances(range(1, 8))
        self.assertEqual(sorted(acc.delivered), list(range(1, 8)),
                         acc.dropped)
        offer = server.coordinator.signing_offer(
            selected, breaker_active=False, now=NOW)
        server.send_offer(offer, selected)

        # Distributed FROST signing over its own real connections.
        public = self.setups["normal"].public
        sign_server = rs.SocketSigningCoordinator(
            auth.AuthenticatedCoordinator(
                rt.signing_coordinator(self.session, offer, public,
                                       deadline=2_000.0,
                                       clock=lambda: 1_000.0),
                self.identities[0], self.roster),
            self.listener(), POLICY)
        self._closers.append(sign_server.close)

        def signer(i):
            def run():
                # The offer must be verified before a participant
                # can exist; wait for the oracle thread to record it.
                while i not in got and i not in self.errors:
                    threading.Event().wait(0.05)
                participant = rs.SocketSigningParticipant(
                    auth.AuthenticatedParticipant(
                        clients[i].oracle.signing_participant(
                            public, self.setups["normal"].signer(i)),
                        self.identities[i], self.roster), POLICY)
                self._closers.append(participant.close)
                participant.connect(sign_server.address)
                participant.commit()
                participant.answer_round2()
            return run

        sign_threads = [self.spawn(("sign", i), signer(i))
                        for i in selected]
        self.assertEqual(sign_server.accept_signers(5), tuple(selected))
        round2 = sign_server.collect_commitments(selected)
        sign_server.send_round2(round2, selected)
        result_wire = sign_server.collect_partials(selected)
        signature = signing.decode_message(result_wire)["payload"]["signature"]
        attestation = {**offer["unsigned"], "signature": signature}
        server.send_result(attestation, selected,
                           breaker_active=False, now=NOW)
        self.join_all(threads + sign_threads)
        self.assertEqual(self.errors, {})
        for i in selected:
            self.assertEqual(got[("result", i)], attestation)
            self.assertEqual(got[i][0], offer["unsigned"])

        # Independent oracle: bytes, signature, median, root.
        unsigned = {k: v for k, v in attestation.items()
                    if k != "signature"}
        digest = hashlib.sha256(json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")).encode()
        ).digest()
        self.assertTrue(bip340.schnorr_verify(
            self.tier_pubkeys["normal"], digest,
            bytes.fromhex(signature)))
        self.assertEqual(attestation["price_usd_cents"],
                         sorted(PRICES.values())[(7 - 1) // 2])
        self.assertEqual(attestation["evidence_root"], pc.evidence_root_for(
            self.session.session_id, list(server.coordinator.proposals)))
        self.assertTrue(v3.verify_attestation_v3(
            attestation, tier_pubkeys=self.tier_pubkeys,
            breaker_active=False, now=NOW,
            expected_vault_id=VAULT).accepted)


class TestSocketPolicy(SocketFixture):
    def test_silent_and_disconnecting_peers_do_not_stall_the_quorum(self):
        server = self.socket_coordinator()
        clients = {i: self.oracle_client(i) for i in range(1, 6)}
        silent = self.oracle_client(6)
        gone = self.oracle_client(7)
        extra = [
            self.spawn(6, lambda: silent.connect(server.address)),
            self.spawn(7, lambda: (gone.connect(server.address),
                                   gone.close())),
        ]
        got = {}
        outcome, offer, threads, _ = self.run_round0(
            server, clients, {i: server.address for i in clients},
            selected=[1, 2, 3, 4, 5], proposal_deadline=15.0,
            extra=extra, got=got)
        self.join_all(threads)
        self.assertEqual(self.errors, {})
        self.assertEqual(sorted(outcome.delivered), [1, 2, 3, 4, 5])
        self.assertIn("silent", outcome.dropped[6])
        self.assertIn("socket", outcome.dropped[7])
        # Silence lowered nothing: five acceptances, threshold five.
        self.assertEqual(len(server.coordinator.acceptances), 5)
        for i in range(1, 6):
            self.assertEqual(got[i][0], offer["unsigned"])

    def test_tampered_proposal_recovered_by_exact_retransmission(self):
        server = self.socket_coordinator()
        clients = {i: self.oracle_client(i) for i in range(1, 6)}
        proxy = WireProxy(server.address, tamper_client=3)
        self._closers.append(proxy.close)
        addresses = {i: proxy.address if i == 1 else server.address
                     for i in clients}
        got = {}
        outcome, offer, threads, _ = self.run_round0(
            server, clients, addresses, selected=[1, 2, 3, 4, 5],
            got=got)
        self.join_all(threads)
        self.assertEqual(self.errors, {})
        self.assertEqual(sorted(outcome.delivered), [1, 2, 3, 4, 5],
                         outcome.dropped)
        self.assertGreaterEqual(clients[1].retransmissions, 1)
        # Burn-first intact: exactly one acceptance per oracle, and
        # the offer every oracle re-derived field for field.
        self.assertEqual(
            sorted(a["oracle_id"]
                   for a in server.coordinator.acceptances),
            [1, 2, 3, 4, 5])
        for i in range(1, 6):
            self.assertEqual(got[i][0], offer["unsigned"])

    def test_silent_coordinator_ends_session_without_resigning(self):
        # The wait spans accept, collect, grace and broadcast, so
        # the I/O timeout is in the silence it measures: 26 s here.
        policy = rs.SocketPolicy(io_timeout=10.0, phase_deadline=3.0,
                                 retry_wait=0.3, max_retransmissions=2,
                                 max_rejected_frames=8)
        server = self.socket_coordinator(policy)
        client = self.oracle_client(1, policy)
        thread = self.spawn(1, lambda: (
            client.connect(server.address),
            client.propose(closes(PRICES[1]), SOURCES),
            client.judge_set_and_accept()))
        self.assertEqual(server.accept_oracles(1, deadline=90.0), (1,))
        outcome = server.collect_proposals(deadline=90.0)
        self.assertEqual(sorted(outcome.delivered), [1])
        self.join_all([thread], timeout=60)     # bounded, never hangs
        self.assertIsInstance(self.errors[1], rs.Round0SocketError)
        self.assertEqual(client.retransmissions, 2)
        self.assertEqual(len(server.coordinator.proposals), 1)


class TestSocketAdversarial(SocketFixture):
    def test_cross_session_downgrade_and_truncation_refused(self):
        server = self.socket_coordinator()
        honest = self.oracle_client(1)
        other_session = self.make_session(vault_id="ef" * 32)
        threads = [self.spawn(1, lambda: (
            honest.connect(server.address),
            honest.propose(closes(PRICES[1]), SOURCES)))]

        def wrong_protocol(oracle_id, message):
            def run():
                client = self.oracle_client(oracle_id)
                client.connect(server.address)
                client.connection.conn.send_frame(
                    client.connection.channel.send(
                        json.dumps(message, sort_keys=True,
                                   separators=(",", ":")).encode()))
            return run

        cross = envelope(other_session, "proposal",
                         proposal=self.signed_proposal(
                             2, PRICES[2], session=other_session))
        downgrade = dict(envelope(
            self.session, "proposal",
            proposal=self.signed_proposal(3, PRICES[3])), version=2)
        threads.append(self.spawn(2, wrong_protocol(2, cross)))
        threads.append(self.spawn(3, wrong_protocol(3, downgrade)))
        truncated = self.oracle_client(4)
        proxy = WireProxy(server.address, truncate_client=3)
        self._closers.append(proxy.close)
        threads.append(self.spawn(4, lambda: (
            truncated.connect(proxy.address),
            truncated.propose(closes(PRICES[4]), SOURCES))))
        self.assertEqual(server.accept_oracles(4), (1, 2, 3, 4))
        outcome = server.collect_proposals(deadline=60.0)
        self.join_all(threads)
        self.assertEqual(sorted(outcome.delivered), [1])
        self.assertIn("another session", outcome.dropped[2])
        self.assertIn("downgrade", outcome.dropped[3])
        self.assertIn("socket", outcome.dropped[4])
        self.assertEqual(len(server.coordinator.proposals), 1)

    def test_tampered_proposal_set_refused_by_the_oracle(self):
        server = self.socket_coordinator()
        client = self.oracle_client(1)
        proxy = WireProxy(server.address, tamper_server=3)
        self._closers.append(proxy.close)
        thread = self.spawn(1, lambda: (
            client.connect(proxy.address),
            client.propose(closes(PRICES[1]), SOURCES),
            client.judge_set_and_accept()))
        self.assertEqual(server.accept_oracles(1), (1,))
        self.assertEqual(sorted(server.collect_proposals().delivered), [1])
        server.send_proposal_sets([1])
        self.join_all([thread], timeout=60)
        # Refused at the channel, never judged, nothing burned into
        # an acceptance the coordinator could collect.
        self.assertIsInstance(self.errors[1], auth.FrameRejected)
        self.assertEqual(server.coordinator.acceptances, ())

    def test_policy_refuses_nonsense(self):
        with self.assertRaises(rs.Round0SocketError):
            rs.SocketPolicy(retry_wait=0)
        with self.assertRaises(rs.Round0SocketError):
            rs.SocketPolicy(max_retransmissions=8, max_rejected_frames=8)


if __name__ == "__main__":
    unittest.main()

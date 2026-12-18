"""Round 0 / v3 over the authenticated transport (labelled emulation).

One process plays every role over in-memory channels.  The
end-to-end test's final check is independent of the producer: the
test recomputes the signed bytes with hashlib/json itself and
verifies the tier signature with bip340, and recomputes the median
and evidence root from the signed proposals -- it does not ask the
transport whether the transport worked.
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

import attestation_v3 as v3          # noqa: E402
import auth_transport as auth        # noqa: E402
import bip340                        # noqa: E402
import coordinator as signing        # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import frost                         # noqa: E402
import price_consensus as pc         # noqa: E402
import round0_transport as rt        # noqa: E402
import threshold_policy as policy    # noqa: E402

VAULT = "cd" * 32
SOURCES = sorted(policy.KNOWN_SOURCES)[:3]
END = 1_796_000_400
START = END - 900
NOW = END + 60
PRICES = {1: 8_999_100, 2: 8_999_800, 3: 9_000_000, 4: 9_000_250,
          5: 9_000_900, 6: 9_001_400, 7: 9_002_000}


def closes(price):
    return {ts: price for ts in range(START, END, 60)}


def envelope(session, kind, **fields):
    return {"wire": rt.WIRE_TAG, "version": 3, "type": kind,
            "session_id": session.session_id, **fields}


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setups = {
            "normal": frost.dealer_setup(
                5, coefficients=[101, 103, 107, 109, 113]),
            "stress": frost.dealer_setup(
                6, coefficients=[124, 211, 223, 227, 229, 233]),
        }
        cls.tier_pubkeys = {t: s.group_pubkey
                            for t, s in cls.setups.items()}
        cls.identities = {
            i: auth.generate_identity(
                i, secret=(20_000 + i * 977).to_bytes(32, "big"))
            for i in range(8)}
        cls.roster = auth.Roster.from_identities(cls.identities.values())
        cls.identity_pubkeys = {i: cls.identities[i].pubkey
                                for i in range(1, 8)}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.session = self.make_session()

    def make_session(self, **over):
        fields = dict(tier="normal", tier_pubkeys=self.tier_pubkeys,
                      vault_id=VAULT, attestation_type="maturity",
                      twap_start=START, twap_end=END,
                      identity_pubkeys=self.identity_pubkeys)
        fields.update(over)
        return rt.Round0Session(**fields)

    def coordinator(self, session=None):
        return rt.Round0Coordinator(session or self.session,
                                    self.identities[0], self.roster)

    def oracle(self, oracle_id, session=None, burn=True):
        store = burns.EvidenceBurnStore(
            Path(self._tmp.name) / f"burn-{oracle_id}.json", oracle_id,
            anchor_path=Path(self._tmp.name) / f"anchor-{oracle_id}.json",
        ) if burn else None
        return rt.Round0Oracle(session or self.session,
                               self.identities[oracle_id], self.roster,
                               store)

    def connect(self, coord, oracle):
        pending, response = coord.begin_handshake(oracle.begin_handshake())
        channel, finished = coord.finish_handshake(
            pending, oracle.accept_response(response))
        oracle.accept_finished(finished)
        self.assertEqual(channel.peer_id, oracle.oracle_id)
        return channel

    def propose_all(self, coord, oracles, channels):
        for i, oracle in oracles.items():
            coord.receive_proposal_frame(
                channels[i], oracle.proposal_frame(closes(PRICES[i]),
                                                   SOURCES))

    def accept_all(self, coord, oracles, channels):
        for i, oracle in oracles.items():
            coord.receive_acceptance_frame(
                channels[i], oracle.receive_proposal_set_frame(
                    coord.proposal_set_frame(i)))

    def round0(self, ids=range(1, 8)):
        coord = self.coordinator()
        oracles = {i: self.oracle(i) for i in ids}
        channels = {i: self.connect(coord, o) for i, o in oracles.items()}
        self.propose_all(coord, oracles, channels)
        return coord, oracles, channels

    def signed_proposal(self, oracle_id, price, session=None):
        session = session or self.session
        return pc.make_proposal(
            identity_secret=self.identities[oracle_id].secret,
            oracle_id=oracle_id, session_id=session.session_id,
            closes_cents=closes(price), sources=SOURCES,
            twap_start=START, twap_end=END)


class TestEndToEnd(Fixture):
    def test_v3_round_trip_over_authenticated_channels(self):
        coord, oracles, channels = self.round0()
        self.accept_all(coord, oracles, channels)
        selected = [1, 2, 3, 4, 5]
        offer = coord.signing_offer(selected, breaker_active=False, now=NOW)
        for i in selected:
            unsigned, chosen = oracles[i].receive_signing_offer_frame(
                coord.signing_offer_frame(i, offer),
                breaker_active=False, now=NOW)
            self.assertEqual(chosen, tuple(selected))
            self.assertEqual(unsigned["version"], 3)

        # Distributed FROST signing on its own authenticated channels.
        public = self.setups["normal"].public
        signing_coord = auth.AuthenticatedCoordinator(
            rt.signing_coordinator(self.session, offer, public,
                                   deadline=2_000.0, clock=lambda: 1_000.0),
            self.identities[0], self.roster)
        participants, sign_channels = {}, {}
        for i in selected:
            participant = auth.AuthenticatedParticipant(
                oracles[i].signing_participant(
                    public, self.setups["normal"].signer(i)),
                self.identities[i], self.roster)
            pending, response = signing_coord.begin_handshake(
                participant.begin_handshake())
            channel, finished = signing_coord.finish_handshake(
                pending, participant.accept_response(response))
            participant.accept_finished(finished)
            participants[i], sign_channels[i] = participant, channel
        round2 = None
        for i in selected:
            reply = signing_coord.receive_frame(
                sign_channels[i], participants[i].commitment_frame())
            round2 = reply or round2
        result_wire = None
        for i in selected:
            reply = signing_coord.receive_frame(
                sign_channels[i], participants[i].receive_round2_frame(
                    signing_coord.frame_for(i, round2)))
            result_wire = reply or result_wire
        signature = signing.decode_message(result_wire)["payload"]["signature"]
        attestation = {**offer["unsigned"], "signature": signature}

        for i in selected:
            got = oracles[i].receive_attestation_result_frame(
                coord.attestation_result_frame(
                    i, attestation, breaker_active=False, now=NOW),
                breaker_active=False, now=NOW)
            self.assertEqual(got, attestation)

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
            self.session.session_id, list(coord.proposals)))
        self.assertTrue(v3.verify_attestation_v3(
            attestation, tier_pubkeys=self.tier_pubkeys,
            breaker_active=False, now=NOW,
            expected_vault_id=VAULT).accepted)


class TestAdversarial(Fixture):
    def test_forged_tampered_and_wrong_sender_proposals_refused(self):
        coord = self.coordinator()
        one, two = self.oracle(1), self.oracle(2)
        ch1, ch2 = self.connect(coord, one), self.connect(coord, two)
        honest = self.signed_proposal(1, PRICES[1])
        forged = dict(honest, price_usd_cents=1)
        with self.assertRaises(rt.Round0TransportError):
            coord.receive_proposal_frame(ch1, one.channel.send(
                rt.encode_round0_message(envelope(
                    self.session, "proposal", proposal=forged))))
        # A genuinely signed proposal, on the wrong oracle's channel.
        with self.assertRaises(rt.Round0TransportError):
            coord.receive_proposal_frame(ch2, two.channel.send(
                rt.encode_round0_message(envelope(
                    self.session, "proposal", proposal=honest))))
        # Frame bytes tampered after authentication: MAC refuses.
        frame = bytearray(one.proposal_frame(closes(PRICES[1]), SOURCES))
        frame[-1] ^= 1
        with self.assertRaises(auth.FrameRejected):
            coord.receive_proposal_frame(ch1, bytes(frame))
        self.assertEqual(coord.proposals, ())

    def test_replay_and_cross_session_refused(self):
        coord = self.coordinator()
        one = self.oracle(1)
        channel = self.connect(coord, one)
        frame = one.proposal_frame(closes(PRICES[1]), SOURCES)
        coord.receive_proposal_frame(channel, frame)
        with self.assertRaises(auth.FrameRejected):
            coord.receive_proposal_frame(channel, frame)   # sequence replay
        other = self.make_session(vault_id="ef" * 32)
        foreign = self.signed_proposal(1, PRICES[1], session=other)
        with self.assertRaises(rt.Round0TransportError):
            coord.receive_proposal_frame(channel, one.channel.send(
                rt.encode_round0_message(envelope(
                    other, "proposal", proposal=foreign))))

    def test_downgrade_is_refused_not_negotiated(self):
        with self.assertRaises(rt.Round0TransportError):
            self.make_session(tier="fallback")
        good = envelope(self.session, "proposal", proposal={})
        for bad in (dict(good, version=2),
                    dict(good, wire="SATD-AUTH/evidence-v2"),
                    dict(good, type="evidence_signing_request"),
                    dict(good, extra=1)):
            with self.assertRaises(rt.Round0TransportError):
                rt.decode_round0_message(json.dumps(
                    bad, sort_keys=True, separators=(",", ":")).encode())
        # Non-canonical, duplicated and float wire all refuse.
        wire = rt.encode_round0_message(good)
        for bad in (wire.replace(b'"version":3', b'"version": 3'),
                    wire.replace(b'"version":3',
                                 b'"version":3,"version":3'),
                    wire.replace(b'"version":3', b'"version":3.0')):
            with self.assertRaises(rt.Round0TransportError):
                rt.decode_round0_message(bad)

    def test_coordinator_omitting_the_receiver_is_refused(self):
        coord, oracles, _channels = self.round0()
        others = [p for p in coord.proposals if p["oracle_id"] != 1]
        frame = coord.channel_for(1).send(rt.encode_round0_message(
            envelope(self.session, "proposal_set", proposals=others)))
        with self.assertRaises(rt.Round0TransportError):
            oracles[1].receive_proposal_set_frame(frame)

    def test_equivocation_kept_as_evidence_and_excluded(self):
        coord, oracles, channels = self.round0()
        second = self.signed_proposal(7, PRICES[7] + 5_000)
        coord.receive_proposal_frame(channels[7], oracles[7].channel.send(
            rt.encode_round0_message(envelope(
                self.session, "proposal", proposal=second))))
        consensus = coord.consensus()
        self.assertNotIn(7, consensus.oracle_ids)
        self.assertEqual(len(consensus.equivocations), 1)
        self.assertTrue(pc.verify_equivocation_proof(
            consensus.equivocations[0], twap_start=START, twap_end=END,
            identity_pubkeys=self.identity_pubkeys))

    def test_tampered_offer_and_unaccepted_signer_collect_nothing(self):
        coord, oracles, channels = self.round0()
        self.accept_all(coord, oracles, channels)
        offer = coord.signing_offer([1, 2, 3, 4, 5],
                                    breaker_active=False, now=NOW)
        tampered = json.loads(json.dumps(offer))
        tampered["unsigned"]["price_usd_cents"] += 1
        with self.assertRaises(rt.Round0TransportError):
            oracles[1].receive_signing_offer_frame(
                coord.channel_for(1).send(
                    rt.encode_round0_message(tampered)),
                breaker_active=False, now=NOW)
        with self.assertRaises(rt.Round0TransportError):
            oracles[1].signing_participant(
                self.setups["normal"].public,
                self.setups["normal"].signer(1))
        # Below threshold, and a signer outside the certificate.
        with self.assertRaises(rt.Round0TransportError):
            coord.signing_offer([1, 2, 3, 4], breaker_active=False, now=NOW)
        shrunk = json.loads(json.dumps(offer))
        shrunk["acceptances"] = [a for a in shrunk["acceptances"]
                                 if a["oracle_id"] != 5]
        with self.assertRaises(rt.Round0TransportError):
            oracles[2].receive_signing_offer_frame(
                coord.channel_for(2).send(rt.encode_round0_message(shrunk)),
                breaker_active=False, now=NOW)

    def test_double_acceptance_refuses_the_certificate(self):
        coord, oracles, channels = self.round0()
        self.accept_all(coord, oracles, channels)
        consensus = coord.consensus()
        rival = pc.ConsensusResult(
            session_id=self.session.session_id,
            price_usd_cents=consensus.price_usd_cents + 1,
            evidence_root="ab" * 32, proposals=(), oracle_ids=(),
            twap_start=START, twap_end=END, sources=tuple(SOURCES))
        second = pc.make_acceptance(
            identity_secret=self.identities[1].secret, oracle_id=1,
            result=rival)          # no burn store: a Byzantine oracle
        coord.receive_acceptance_frame(channels[1], oracles[1].channel.send(
            rt.encode_round0_message(envelope(
                self.session, "acceptance", acceptance=second))))
        with self.assertRaises(pc.ConsensusRefusal):
            coord.signing_offer([1, 2, 3, 4, 5],
                                breaker_active=False, now=NOW)

    def test_burn_store_mandatory_and_roster_must_be_one(self):
        with self.assertRaises(rt.Round0TransportError):
            self.oracle(1, burn=False)
        pins = dict(self.identity_pubkeys)
        pins[1] = self.identity_pubkeys[2]
        with self.assertRaises(rt.Round0TransportError):
            self.coordinator(session=self.make_session(
                identity_pubkeys=pins))


if __name__ == "__main__":
    unittest.main()

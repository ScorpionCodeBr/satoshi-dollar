"""Hostile-frame ceiling, memo partitions, gossip priced (emulation).

The residue ``SLOT_BUDGET.md`` named: one in-flight hostile frame
could hold the driver lock for its own verifications (14 forged
records measured 2.27 CPU seconds, 28 about 4.2), a memo evicted by
a flood made the judgment pay BIP340 again, and gossip's pinned
window sat outside the 60-second reserve.  Reproduced before the
fix, on a shared contended machine: 10 valid-but-capped records
cost 10 verifications and 1.58 CPU seconds while spending no budget
at all, and eight forged signatures evicted an honest positive from
a capacity-8 memo.

Seams, labelled: the channel is a pass-through (authentication is
tested where it lives) and, in the scheduling tests only,
``bip340.schnorr_verify`` answers from the set of real honest
signatures so a count of verifications is a number, not a contended
machine.  One test keeps real BIP340 end to end.  No venue, no wide
area, no funds.
"""

import sys
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import round0_socket as rs  # noqa: E402
import slot_deadlines as sd  # noqa: E402
import window_agreement as wa  # noqa: E402
import window_agreement_transport as wat  # noqa: E402
import test_window_agreement_transport as t  # noqa: E402


@contextmanager
def fake_bip340(honest_signatures, lock=None):
    """Count verifications; only real honest signatures answer True."""
    calls, locked = [], []
    real = bip340.schnorr_verify

    def verify(pubkey, digest, signature):
        calls.append(bytes(signature).hex())
        if lock is not None:
            locked.append(lock.locked())
        return bytes(signature).hex() in honest_signatures

    bip340.schnorr_verify = verify
    try:
        yield calls, locked
    finally:
        bip340.schnorr_verify = real


class PassThrough:
    peer_id = 2
    closed = False

    def receive(self, frame):
        return frame

    def close(self):
        self.closed = True


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agreement = wa.agreement_id_for(
            oracle_set_id=t.SET_ID, vault_id=t.VAULT, twap_end=t.END)
        cls.honest = {i: cls.observe(i, t.FLAT) for i in range(1, 8)}

    @classmethod
    def observe(cls, oracle, cents):
        return wa.make_observation(
            identity_secret=t.IDENTITIES[oracle].secret,
            oracle_id=oracle, agreement_id=cls.agreement,
            closes_cents=t.closes(cents), twap_end=t.END)

    def node(self):
        node = wat.WindowAgreementNode(
            t.IDENTITIES[1], t.ROSTER, oracle_set_id=t.SET_ID,
            vault_id=t.VAULT, twap_end=t.END, identity_pubkeys=t.PUBKEYS)
        node._channels[2] = PassThrough()
        node._budgets[2] = {"frames": 0, "malformed": 0,
                            "invalid_records": 0,
                            "unproductive_verifications": 0, "stored": 0}
        return node

    def frame(self, node, observations=(), acceptances=()):
        return wat.encode_records_message({
            "wire": wat.WIRE_TAG, "version": 1, "type": "records",
            "agreement_id": node.agreement_id,
            "observations": list(observations),
            "acceptances": list(acceptances)})

    @staticmethod
    def forged(record, n):
        # A distinct, well-formed, never-valid signature.
        return dict(record, hour_end_cents=record["hour_end_cents"] - n,
                    signature=f"{n:02x}" * 64)

    def signatures(self, *records):
        return {r["signature"] for r in records}


class LockHoldAndCeiling(Fixture):
    def test_zero_verifications_under_the_lock(self):
        node = self.node()
        forged = [self.forged(self.honest[i], n)
                  for n in (1, 2) for i in range(1, 8)]
        lock = threading.Lock()
        with fake_bip340(set(), lock=lock) as (calls, locked):
            node.handle_frame(2, self.frame(node, forged), lock=lock)
        self.assertEqual(len(calls), 14)     # all verified, none skipped
        self.assertEqual(locked, [False] * 14)   # was: whole frame held
        self.assertEqual(wat.MAX_VERIFICATIONS_PER_FRAME, 28)
        self.assertEqual(wat.VERIFICATIONS_PER_CHUNK, 7)
        self.assertEqual(node.peer_counters(2)
                         ["unproductive_verifications"], 14)

    def test_capped_and_larger_signature_cost_no_verification(self):
        node = self.node()
        held = [self.honest[2], self.observe(2, 7_000_000)]
        flood = [self.observe(2, 6_000_000 + k * 1000) for k in range(6)]
        larger = dict(held[0], signature="ff" * 64)
        known = self.signatures(*held, *flood)
        with fake_bip340(known) as (calls, _):
            node.handle_frame(2, self.frame(node, held))
            calls.clear()
            for _ in range(3):               # repeatable for the slot
                self.assertFalse(node.handle_frame(
                    2, self.frame(node, flood + [larger])))
        self.assertEqual(calls, [])          # was 10 of 10, 1.58 CPU s
        counters = node.peer_counters(2)
        self.assertEqual((counters["stored"],
                          counters["unproductive_verifications"]), (2, 0))

    def test_forged_first_still_lets_the_honest_quorum_decide(self):
        node = self.node()
        honest = [self.honest[i] for i in range(1, 7)]
        # Every forged record first, claiming the honest oracles.
        forged = [self.forged(self.honest[i], i) for i in range(2, 7)]
        with fake_bip340(self.signatures(*honest)):
            self.assertTrue(node.handle_frame(
                2, self.frame(node, forged + honest[1:] + [honest[0]])))
            decided = wa.decide_window(
                node.records("observations"), oracle_set_id=t.SET_ID,
                vault_id=t.VAULT, twap_end=t.END,
                identity_pubkeys=t.PUBKEYS)
            expected = wa.decide_window(
                honest, oracle_set_id=t.SET_ID, vault_id=t.VAULT,
                twap_end=t.END, identity_pubkeys=t.PUBKEYS)
        self.assertEqual(decided.decision_root, expected.decision_root)
        self.assertEqual(sorted(r["oracle_id"] for r in
                                node.records("observations")),
                         list(range(1, 7)))

    def test_budget_judged_at_frame_end_honest_already_stored(self):
        node = self.node()
        node._budgets[2].update(invalid_records=30,
                                unproductive_verifications=30)
        honest = [self.honest[i] for i in range(2, 7)]
        forged = [self.forged(self.honest[i], i) for i in range(2, 7)]
        with fake_bip340(self.signatures(*honest)):
            with self.assertRaises(wat.WindowTransportError) as caught:
                node.handle_frame(2, self.frame(node, forged + honest))
        # Was: _spend raised mid-frame and the honest tail was lost.
        self.assertEqual(caught.exception.reason,
                         "invalid_budget_exhausted")
        self.assertTrue(caught.exception.store_changed)
        self.assertEqual(sorted(r["oracle_id"] for r in
                                node.records("observations")),
                         list(range(2, 7)))
        self.assertNotIn(2, node.peers)      # dropped, counters kept
        self.assertEqual(node.peer_counters(2)["invalid_records"], 35)
        # Exact per-peer bound: budget plus one frame.
        self.assertEqual(
            wat.MAX_UNPRODUCTIVE_VERIFICATIONS_PER_PEER
            + wat.MAX_VERIFICATIONS_PER_FRAME, 60)

    def test_real_bip340_honest_frame_equivalence(self):
        node, direct = self.node(), self.node()
        records = [self.honest[2], self.honest[3]]
        self.assertTrue(node.handle_frame(2, self.frame(node, records)))
        for record in records:
            self.assertEqual(direct._add("observations", record),
                             "stored")
        self.assertEqual(node.records("observations"),
                         direct.records("observations"))
        self.assertFalse(node.handle_frame(2, self.frame(node, records)))


class MemoPartitions(unittest.TestCase):
    def test_forged_flood_cannot_evict_an_honest_positive(self):
        real = bip340.schnorr_verify
        calls = []
        bip340.schnorr_verify = lambda p, d, s: (
            calls.append(s), s[0] < 128)[1]
        self.addCleanup(setattr, bip340, "schnorr_verify", real)
        memo = wa.VerifiedSignatures(capacity=8)
        honest = (b"a" * 32, b"d" * 32, b"\x01" + b"h" * 63)
        self.assertTrue(memo.verify(*honest))
        for k in range(64):                  # forged, every pubkey
            self.assertFalse(memo.verify(
                bytes([k % 7]) * 32, bytes([k]) * 32,
                b"\xff" + bytes([k]) * 63))
        for k in range(32):                  # one key's positive flood
            memo.verify(b"b" * 32, bytes([k]) * 32,
                        b"\x02" + bytes([k]) * 63)
        calls.clear()
        self.assertTrue(memo.verify(*honest))
        self.assertEqual(calls, [])          # was evicted by eight

    def test_exact_bounds_at_the_default_capacity(self):
        real = bip340.schnorr_verify
        bip340.schnorr_verify = lambda p, d, s: s[0] < 128
        self.addCleanup(setattr, bip340, "schnorr_verify", real)
        memo = wa.VerifiedSignatures()
        for k in range(200):
            memo.verify(b"a" * 32, k.to_bytes(32, "big"),
                        b"\x01" + k.to_bytes(63, "big"))
            memo.verify(b"a" * 32, k.to_bytes(32, "big"),
                        b"\xff" + k.to_bytes(63, "big"))
        # One pubkey: 32 positives + 16 refusals, however much it sends.
        self.assertEqual(len(memo), 48)


class GossipPriced(unittest.TestCase):
    def test_zero_slack_and_the_phase_a_window_costs(self):
        policy = rs.SocketPolicy()
        a = sd.deadline_arithmetic()
        self.assertEqual(a["gossip_slack_at_derived_defaults_s"], 0.0)
        self.assertAlmostEqual(a["phase_with_14s_gossip_s"],
                               sd.phase_for_gossip(14.0))
        self.assertEqual(sd.gossip_seconds_that_fit(policy), 0.0)
        self.assertEqual(sd.policy_fits_reserve(policy), (True, 60.0))
        self.assertEqual(
            sd.policy_fits_reserve(policy, gossip_seconds=10.0),
            (False, 70.0))
        self.assertEqual(
            sd.policy_fits_reserve(policy, reserve=70.0,
                                   gossip_seconds=10.0), (True, 70.0))
        # By hand: skew once, collect and handshake graces counted,
        # commitments' at the I/O timeout only at the derived phase.
        floors = 1.833 + 1.138 * 1.5 + 2.1225 + 2 * 2.772 * 1.5
        for gossip, phase in (
                (0.0, (47.0 - floors) / 7.25),
                (7.0, (40.0 - floors - 0.603 * 1.5) / 7),
                (14.0, (33.0 - floors - 0.603 * 1.5) / 7),
                (28.0, (19.0 - floors - 0.603 * 1.5) / 7)):
            self.assertAlmostEqual(sd.phase_for_gossip(gossip), phase)
            # Independent check: that phase, run, spends the 60.
            fits, spent = sd.policy_fits_reserve(
                rs.SocketPolicy(io_timeout=phase / 4,
                                phase_deadline=phase,
                                retry_wait=phase / 4),
                gossip_seconds=gossip)
            self.assertAlmostEqual(spent, 60.0)
        for bad in (49.0, 60.0, -1.0, float("nan"), float("inf"),
                    True, "10"):
            with self.assertRaises(ValueError):
                sd.phase_for_gossip(bad)
        with self.assertRaises(ValueError):
            sd.policy_fits_reserve(policy, gossip_seconds=-1.0)


if __name__ == "__main__":
    unittest.main()

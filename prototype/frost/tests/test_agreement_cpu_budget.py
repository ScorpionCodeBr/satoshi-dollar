"""The agreement judgment's CPU, charged to the slot (emulation).

The residue ``SLOT_BUDGET.md`` named: the driver checked the clock
after deciding and certifying, so a judgment begun at the slot end
ran past the 60-second half by its whole length -- about 4.4 CPU
seconds at the store cap, every record verified at ingest and again
in the judgment, on every store change.  The oracle here is a count
of real ``bip340.schnorr_verify`` calls plus the unmemoised
judgment's own outputs: same decision root, same certificate, same
refusals, or the memo is a different protocol.  No venue, no wide
area, no funds; the driver tests use a fake node at the driver's own
seam so a slow judgment is a number, not a contended machine.
"""

import sys
import tempfile
import time
import types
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
import window_agreement_socket as was  # noqa: E402
from test_window_agreement import (  # noqa: E402
    END, PUBKEYS, SET_ID, VAULT, accept_all, boundary_grids,
    decide, observe)


@contextmanager
def counting_verifications():
    calls = []
    real = bip340.schnorr_verify

    def counted(pubkey, digest, signature):
        calls.append((bytes(pubkey), bytes(digest), bytes(signature)))
        return real(pubkey, digest, signature)

    bip340.schnorr_verify = counted
    try:
        yield calls
    finally:
        bip340.schnorr_verify = real


class MemoEquivalence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.obs = [observe(i, g) for i, g in boundary_grids().items()]
        cls.decision = decide(cls.obs)
        cls.acc = accept_all(cls.decision)

    def test_judgment_after_ingest_verifies_nothing_again(self):
        memo = wa.VerifiedSignatures()
        for record in self.obs:
            self.assertTrue(wa.verify_observation(
                record, agreement_id=record["agreement_id"],
                twap_end=END, identity_pubkeys=PUBKEYS, verified=memo))
        for record in self.acc:
            self.assertTrue(wa.verify_window_acceptance(
                record, agreement_id=self.decision.agreement_id,
                identity_pubkeys=PUBKEYS, verified=memo))
        with counting_verifications() as calls:
            started = time.process_time()
            for _ in range(5):       # every store change, as driven
                decision = wa.decide_window(
                    self.obs, oracle_set_id=SET_ID, vault_id=VAULT,
                    twap_end=END, identity_pubkeys=PUBKEYS,
                    verified=memo)
                cert = wa.verify_window_certificate(
                    self.acc, decision=decision,
                    identity_pubkeys=PUBKEYS, verified=memo)
            cpu = time.process_time() - started
        self.assertEqual(calls, [])
        self.assertEqual(decision.decision_root,
                         self.decision.decision_root)
        self.assertEqual(decision.median_inputs,
                         self.decision.median_inputs)
        self.assertEqual(cert, tuple(range(1, 8)))
        # Shape, not a stopwatch record: five judgments that used to
        # cost about ten CPU seconds are structure and arithmetic.
        self.assertLess(cpu, 0.5)

    def test_tampering_is_another_key_and_verified_in_full(self):
        memo = wa.VerifiedSignatures()
        record = self.obs[0]
        self.assertTrue(wa.verify_observation(
            record, agreement_id=record["agreement_id"], twap_end=END,
            identity_pubkeys=PUBKEYS, verified=memo))
        tampered = []
        for field, value in (("hour_end_cents", 1),
                             ("series_hash", "00" * 32),
                             ("signature", "11" * 64)):
            bad = dict(record)
            bad[field] = value
            tampered.append(bad)
        swapped = dict(PUBKEYS)
        swapped[1], swapped[2] = PUBKEYS[2], PUBKEYS[1]
        with counting_verifications() as calls:
            for bad in tampered:
                self.assertFalse(wa.verify_observation(
                    bad, agreement_id=record["agreement_id"],
                    twap_end=END, identity_pubkeys=PUBKEYS,
                    verified=memo))
            self.assertFalse(wa.verify_observation(
                record, agreement_id=record["agreement_id"],
                twap_end=END, identity_pubkeys=swapped, verified=memo))
        self.assertEqual(len(calls), 4)   # none answered by the memo
        # Structure still runs before the memo: another slot is
        # refused without a verification at all.
        with counting_verifications() as calls:
            self.assertFalse(wa.verify_observation(
                record, agreement_id=record["agreement_id"],
                twap_end=END + 3600, identity_pubkeys=PUBKEYS,
                verified=memo))
        self.assertEqual(calls, [])

    def test_forged_copy_of_a_signature_does_not_eat_the_honest(self):
        # The defect the memo replaced: dedup by (oracle, signature)
        # made a forged record carrying an honest oracle's copied
        # signature, presented first, turn the honest record into a
        # retransmission -- exactly five honest observations were
        # refused as no quorum, and order decided it.
        honest = self.obs[:5]
        forged = dict(honest[0])
        forged["hour_end_cents"] = 1
        expected = decide(honest).decision_root
        for records in ([forged] + honest, honest + [forged],
                        [forged] * 10 + honest):
            self.assertEqual(decide(records).decision_root, expected)

    def test_certificate_retransmissions_are_one_verification(self):
        with counting_verifications() as calls:
            with self.assertRaises(wa.AgreementRefusal) as caught:
                wa.verify_window_certificate(
                    [self.acc[0]] * 28, decision=self.decision,
                    identity_pubkeys=PUBKEYS)
        self.assertEqual(caught.exception.reason,
                         "no_window_certificate")
        self.assertEqual(len(calls), 1)   # was 28, about 4.3 CPU s

    def test_memo_is_bounded_and_eviction_only_costs_time(self):
        for bad in (0, -1, 4097, True, "256"):
            with self.assertRaises(wa.AgreementRefusal):
                wa.VerifiedSignatures(bad)
        memo = wa.VerifiedSignatures(capacity=2)
        for record in self.obs[:3]:
            wa.verify_observation(
                record, agreement_id=record["agreement_id"],
                twap_end=END, identity_pubkeys=PUBKEYS, verified=memo)
        self.assertEqual(len(memo), 2)
        with counting_verifications() as calls:
            self.assertTrue(wa.verify_observation(
                self.obs[0], agreement_id=self.obs[0]["agreement_id"],
                twap_end=END, identity_pubkeys=PUBKEYS, verified=memo))
        self.assertEqual(len(calls), 1)   # forgotten, verified again


class FakeNode:
    """The driver's seam: a judgment whose length the test owns."""

    oracle_id = 1
    agreement_id = "ab" * 32

    def __init__(self, judgment_delay=0.0):
        self.delay = judgment_delay
        self.decision = types.SimpleNamespace(
            vault_id=VAULT, twap_end=END, window_seconds=900,
            breaker_active=False, tier="normal",
            decision_root="cd" * 32, median_inputs=(1, 2, 3, 4, 5))

    def records(self, kind):
        return [{"oracle_id": 1}] if kind == "observations" else []

    def decide_and_accept(self):
        time.sleep(self.delay)
        return self.decision

    def certificate(self):
        return (1, 2, 3, 4, 5)

    def drop_peer(self, peer_id):
        pass


class DriverDeadline(unittest.TestCase):
    def driver(self, node, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        kw.setdefault("quiet", 60.0)    # never settled early
        kw.setdefault("interval", 0.01)
        return was.WindowAgreementSocketDriver(
            node, ("127.0.0.1", 0),
            result_path=Path(tmp.name) / "agreement.json", **kw)

    def test_outcome_after_the_allowance_is_refused_by_name(self):
        outcome = self.driver(FakeNode(judgment_delay=0.6)).run(
            {}, observation_seconds=0.05, acceptance_seconds=0.05,
            judgment_seconds=0.05)
        self.assertEqual((outcome.status, outcome.reason,
                          outcome.certificate),
                         ("refused", "judgment_overran_slot", ()))

    def test_judgment_inside_the_allowance_agrees(self):
        outcome = self.driver(FakeNode()).run(
            {}, observation_seconds=0.05, acceptance_seconds=0.05,
            judgment_seconds=5.0)
        self.assertEqual((outcome.status, outcome.certificate),
                         ("agreed", (1, 2, 3, 4, 5)))

    def test_pushes_never_buy_time_past_the_slot_end(self):
        driver = self.driver(FakeNode(), io_timeout=30.0)
        sent = []
        conn = types.SimpleNamespace(
            send_frame=lambda frame: sent.append(("unbounded", frame)),
            send_frame_before=lambda frame, deadline:
                sent.append((deadline, frame)),
            close=lambda: None)
        driver.node.records_frame = lambda peer: b"frame"
        driver._conns[2] = (None, conn)
        driver._network_end = time.monotonic() + 0.2
        driver._push(2)
        self.assertEqual(len(sent), 1)
        self.assertLessEqual(sent[0][0], driver._network_end)
        driver._sent_version.clear()
        driver._network_end = time.monotonic() - 1.0
        driver._push(2)
        self.assertEqual(len(sent), 1)   # network half over, no push
        driver.close()

    def test_deadline_numbers_are_checked(self):
        for bad in (0, -1, float("nan"), float("inf"), True):
            driver = self.driver(FakeNode())
            with self.assertRaises(was.AgreementSocketError):
                driver.run({}, observation_seconds=0.05,
                           acceptance_seconds=0.05, judgment_seconds=bad)
            driver.close()


class SecondEpoch(unittest.TestCase):
    def test_priced_not_hoped_for(self):
        a = sd.deadline_arithmetic()
        self.assertEqual(
            (a["agreement_judgment_allowance_s"],
             a["before_start_worst_case_s"],
             a["two_epochs_worst_case_s"],
             a["phase_for_two_epochs_s"]),
            (2.0, 60.0, 107.0, a["phase_for_two_epochs_s"]))
        # Graces do not halve with the phase: by hand, skew once,
        # every collect and handshake grace at its floor.
        self.assertAlmostEqual(
            a["phase_for_two_epochs_s"],
            (23.5 - (1.833 + 1.138 * 1.5 + 0.603 * 1.5 + 2.1225
                     + 2 * 2.772 * 1.5)) / 7)
        policy = rs.SocketPolicy()
        self.assertEqual(sd.policy_fits_reserve(policy), (True, 60.0))
        # Zero slack: any failed epoch plus a worst-case epoch is
        # over the stress reserve; an early start is what buys it.
        self.assertEqual(sd.policy_fits_reserve(policy, epochs=2),
                         (False, 107.0))
        self.assertEqual(
            sd.policy_fits_reserve(policy, reserve=107.0, epochs=2),
            (True, 107.0))
        self.assertAlmostEqual(sd.phase_for_epochs(1),
                               sd.DERIVED_PHASE_DEADLINE_SECONDS)
        for bad in (0, -1, 17, True, 1.5, "2"):
            with self.assertRaises(ValueError):
                sd.phase_for_epochs(bad)
            with self.assertRaises(ValueError):
                sd.policy_fits_reserve(policy, epochs=bad)


if __name__ == "__main__":
    unittest.main()

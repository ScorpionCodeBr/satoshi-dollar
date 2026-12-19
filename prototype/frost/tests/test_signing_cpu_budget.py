"""FROST signing CPU charged to the reserve, and its hostile bounds.

The accounting oracle is hand arithmetic from the published
primitives -- Round 0's cited maximum, the certificate's, the
sampled signing maxima, the derived phase the graces left and the
derived grace -- not the module's own sums restated.  The hostile half runs
one real stress session and counts real ``frost.verify_partial``
calls: a flood that could re-spend the allowance would show up as
verifications, not as a timing claim on a contended machine.  No
socket, no funds; the dealer setup is the test prototype's.
"""

import hashlib
import json
import sys
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import coordinator as co  # noqa: E402
import frost  # noqa: E402
import signing_budget as sb  # noqa: E402
import slot_deadlines as sd  # noqa: E402


class PublishedNumbers(unittest.TestCase):
    def test_measured_and_cited_constants_are_locked(self):
        self.assertEqual(sb.ROUND0_CPU_MAX_SECONDS, 3.32)
        self.assertEqual(sb.CERTIFICATE_CPU_MAX_SECONDS, 1.12)
        self.assertEqual(sb.ORACLE_SIGNING_CPU[7]["max"], 1.049)
        self.assertEqual(sb.ORACLE_SIGNING_CPU[6]["max"], 0.912)
        self.assertEqual(sb.COORDINATOR_SIGNING_CPU[7]["partials_max"],
                         2.564)
        self.assertEqual(
            sb.COORDINATOR_SIGNING_CPU[7]["last_partial_max"], 1.000)
        self.assertEqual(co.MAX_WIRE_SIGNERS, 7)

    def test_an_unmeasured_size_is_refused_not_extrapolated(self):
        for size in (5, 8, 0, True, "7"):
            with self.assertRaises(ValueError):
                sb.reserve_cpu_accounting(size)
            with self.assertRaises(ValueError):
                sb.coordinator_phase_accounting(size)


class ReserveAccounting(unittest.TestCase):
    def test_worst_oracle_terms_by_hand(self):
        # 3.32 Round 0 + 1.12 second certificate + 1.049 signing.
        got = sb.reserve_cpu_accounting(7)
        self.assertAlmostEqual(got["measured_total_cpu_s"], 5.489)
        self.assertEqual(got["reserve_cpu_allowance_s"], 11.0)
        self.assertEqual(got["reserve_cpu_allowance_s"],
                         sd.RESERVE_CPU_ALLOWANCE_SECONDS)
        self.assertTrue(got["measured_terms_fit"])
        self.assertAlmostEqual(got["unmeasured_remainder_s"], 5.511)
        self.assertAlmostEqual(
            got["cpu_slowdown_that_spends_allowance"], 11.0 / 5.489)

    def test_threshold_size_by_hand(self):
        got = sb.reserve_cpu_accounting(6)
        self.assertAlmostEqual(got["measured_total_cpu_s"],
                               3.32 + 1.12 + 0.912)
        self.assertAlmostEqual(got["unmeasured_remainder_s"],
                               11.0 - 5.352)

    def test_coordinator_bounds_by_hand(self):
        # Derived phase about 4.555 s; seven partials 1.415 CPU s after the
        # deadline-tail fix (2.564 before), grace derived from that
        # CPU with half again as headroom: 2.1225 s, not one I/O
        # timeout.  The pre-fix bound by hand: 2.564 - 1.75 = 0.814 s
        # a common arrival had to precede the deadline by.
        self.assertAlmostEqual(2.564 - 1.75, 0.814)
        got = sb.coordinator_phase_accounting(7)
        self.assertAlmostEqual(got["phase_deadline_s"],
                               (47.0 - 1.833 - 1.138 * 1.5 - 2.1225 - 2 * 2.772 * 1.5) / 7.25)
        self.assertAlmostEqual(got["collect_join_grace_s"], 1.415 * 1.5)
        self.assertTrue(got["partials_fit_phase_from_its_start"])
        self.assertTrue(got["last_partial_alone_fits_grace"])
        self.assertTrue(got["all_partials_at_deadline_fit_grace"])
        self.assertEqual(
            got["common_arrival_must_precede_deadline_s"], 0.0)
        # An honest oracle's round 2 is a seventh of its phase at
        # most -- a ninth before the handshake tails and skew were
        # counted; the phase shrank, the CPU did not.
        self.assertLess(got["oracle_round2_cpu_max_s"],
                        got["phase_deadline_s"] / 7)


@contextmanager
def counting_partial_verifications():
    calls = []
    real = frost.verify_partial

    def counted(public, msg, commitments, partial):
        calls.append(partial.signer_id)
        return real(public, msg, commitments, partial)

    frost.verify_partial = counted
    try:
        yield calls
    finally:
        frost.verify_partial = real


class HostileSigningTraffic(unittest.TestCase):
    """One real session; verifications counted, never timed."""

    @classmethod
    def setUpClass(cls):
        cls.setup = frost.dealer_setup(
            6, coefficients=[1_000_003, 2_000_003, 3_000_017,
                             4_000_009, 5_000_011, 6_000_013])
        cls.selected = (1, 2, 3, 4, 5, 6)
        cls.sid = hashlib.sha256(b"signing budget hostile").digest()
        cls.msg = hashlib.sha256(b"signing budget message").digest()

    def _session(self):
        public, sel = self.setup.public, self.selected
        parts = {i: co.SigningParticipant(
            "stress", public, self.sid, self.msg, sel,
            frost.Signer(public, self.setup.share(i))) for i in sel}
        coord = co.SigningCoordinator(
            "stress", public, self.sid, self.msg, sel,
            deadline=time.monotonic() + 1e6)
        round2 = None
        for i in sel:
            round2 = coord.receive_commitment(
                i, parts[i].commitment_wire()) or round2
        return coord, parts, round2

    def test_honest_session_verification_count_is_exact(self):
        coord, parts, round2 = self._session()
        partials = {i: parts[i].receive_round2(round2)
                    for i in self.selected}
        with counting_partial_verifications() as calls:
            for i in self.selected:
                coord.receive_partial(i, partials[i])
            # Six on receipt, six again inside aggregate: the double
            # verification the budget prices, not a surprise.
            self.assertEqual(len(calls), 12)
            # Exact duplicates after completion: state answers, no
            # verification is re-spent however often they arrive.
            for _ in range(20):
                for i in self.selected:
                    self.assertIsNotNone(
                        coord.receive_partial(i, partials[i]))
            self.assertEqual(len(calls), 12)

    def test_one_invalid_partial_aborts_and_the_flood_verifies_nothing(self):
        coord, parts, round2 = self._session()
        partials = {i: parts[i].receive_round2(round2)
                    for i in self.selected}
        forged = co.encode_partial(
            self.sid, "stress", self.setup.public.group_pubkey,
            self.msg, frost.PartialSignature(signer_id=2, value=42))
        with counting_partial_verifications() as calls:
            coord.receive_partial(1, partials[1])
            with self.assertRaises(co.SessionAborted):
                coord.receive_partial(2, forged)
            self.assertEqual(len(calls), 2)   # honest + the culprit
            for _ in range(20):
                for i in self.selected[2:]:
                    with self.assertRaises(co.MessageRejected):
                        coord.receive_partial(i, partials[i])
            self.assertEqual(len(calls), 2)

    def test_participant_signs_once_and_refuses_another_list_cheaply(self):
        coord, parts, round2 = self._session()
        partial = parts[1].receive_round2(round2)
        # The identical request, any number of epochs: identical
        # bytes back.  A different one: refused before any crypto
        # (the signer would refuse a second use anyway; the byte
        # comparison refuses it first).
        for _ in range(20):
            self.assertEqual(parts[1].receive_round2(round2), partial)
        other = json.loads(round2)
        other["payload"]["commitment_list_digest"] = "00" * 32
        wire = json.dumps(other, sort_keys=True,
                          separators=(",", ":")).encode()
        with counting_partial_verifications() as calls:
            for _ in range(20):
                with self.assertRaises(co.MessageRejected):
                    parts[1].receive_round2(wire)
            self.assertEqual(calls, [])

    def test_wire_lists_capped_at_the_oracle_set(self):
        def round2_wire(count):
            message = {
                "version": co.WIRE_VERSION, "type": "round2_request",
                "session_id": "aa" * 32, "tier": "stress",
                "group_pubkey": "bb" * 32, "message_hash": "cc" * 32,
                "payload": {
                    "commitments": [
                        {"signer_id": i + 1, "hiding": "02" + "11" * 32,
                         "binding": "02" + "22" * 32}
                        for i in range(count)],
                    "commitment_list_digest": "dd" * 32}}
            return json.dumps(message, sort_keys=True,
                              separators=(",", ":")).encode()

        self.assertEqual(
            len(co.decode_message(round2_wire(7))["payload"]
                ["commitments"]), 7)
        for count in (8, 4000):
            with self.assertRaises(co.WireError):
                co.decode_message(round2_wire(count))

    def test_over_digit_limit_integer_is_the_promised_refusal(self):
        wire = b'{"signer_id":' + b"9" * 100_000 + b"}"
        with self.assertRaises(co.WireError):
            co.decode_message(wire)


if __name__ == "__main__":
    unittest.main()

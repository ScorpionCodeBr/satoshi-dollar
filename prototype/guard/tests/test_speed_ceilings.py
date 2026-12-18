"""Hostile-cost ceilings for the guard: counted before the work.

Each case failed before the ceiling (crash, megabyte refusal detail
burned into durable state, or unbounded read/scan) and refuses by
name after it; honest inputs keep their exact earlier results.
Numbers: ../SPEED.md.  No wall-clock assertions -- shared machines
make those flaky; the bounded detail and the named refusal are the
contract.
"""

import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402  (puts coverage on the path)
import combined_coverage  # noqa: E402


class Ceilings(unittest.TestCase):
    def refused(self, fn):
        with self.assertRaises(gp._Refuse) as caught:
            fn()
        return caught.exception

    def test_exact_keys_never_enumerates_the_caller(self):
        huge = {f"k{i}": 1 for i in range(300_000)}
        refusal = self.refused(lambda: gp._exact_keys(huge, {"a"}, "req"))
        self.assertEqual(refusal.reason, "malformed_request")
        # Was 3,188,928 bytes, burned into durable refusals.
        self.assertLess(len(refusal.detail), 200)
        # Mixed-type keys crashed with TypeError from sorted().
        self.assertEqual(self.refused(
            lambda: gp._exact_keys({1: 1, "x": 2}, {"a"}, "req")).reason,
            "malformed_request")
        gp._exact_keys({"a": 1, "b": 2}, {"a", "b"}, "req")  # honest

    def test_hex_length_before_decoding(self):
        self.assertEqual(self.refused(
            lambda: gp._hex({"k": "ab" * 5_000_000}, "k", 33)).reason,
            "malformed_request")
        self.assertEqual(self.refused(
            lambda: gp._hex({"k": "ab" * 65}, "k")).reason,
            "malformed_request")
        self.assertEqual(gp._hex({"k": "ab" * 33}, "k", 33), b"\xab" * 33)
        self.assertEqual(gp._hex({"k": "ab" * 64}, "k"), b"\xab" * 64)
        self.assertEqual(self.refused(
            lambda: gp._hex({"k": "AB" * 33}, "k", 33)).reason,
            "malformed_request")  # lowercase rule unchanged

    def test_integer_magnitude_ceiling(self):
        # 10**5000 in a fee crashed formatting the refusal detail.
        self.assertEqual(self.refused(
            lambda: gp._int({"f": 10 ** 5000}, "f")).reason,
            "malformed_request")
        self.assertEqual(gp._int({"f": 2 ** 70}, "f"), 2 ** 70)
        self.assertEqual(gp._int({"f": -5}, "f"), -5)

    def test_bundle_counted_before_scanning(self):
        self.assertEqual(21 * 603,
                         len(combined_coverage.expected_entries()))
        entries = [object()] * (21 * 603 + 1)
        self.assertEqual(self.refused(lambda: gp.GuardNode._verify_bundle(
            None, {"vaults": {}}, "00" * 32, entries)).reason,
            "bundle_refused")
        # At the count the original shape check still judges.
        self.assertEqual(self.refused(lambda: gp.GuardNode._verify_bundle(
            None, {"vaults": {}}, "00" * 32, [object()])).reason,
            "malformed_request")

    def test_state_ceiling_deep_json_and_no_unreadable_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state = gp._State(path, 1)
            self.assertEqual(state.snapshot()["generation"], 0)
            deep = Path(directory) / "deep.json"
            deep.write_bytes(b"[" * 100_000 + b"]" * 100_000)
            with self.assertRaises(gp.GuardError):  # was RecursionError
                gp._State(deep, 1)
            big = Path(directory) / "big.json"
            big.write_bytes(b"x" * (gp.MAX_STATE_BYTES + 1))
            with self.assertRaises(gp.GuardError) as caught:
                gp._State(big, 1)
            self.assertIn("exceeds", str(caught.exception))
            old = path.read_bytes()
            # Per-vault store: the same ceiling now binds each file,
            # judged before the journal, so a refused act moves no
            # byte of the last readable memory.
            def oversized(payload):
                payload["vaults"]["ab" * 32] = {
                    "blob": "x" * gp.MAX_STATE_BYTES}
                return None, True
            with self.assertRaises(gp.GuardError):
                state.transact(oversized)
            self.assertEqual(path.read_bytes(), old)  # memory intact
            self.assertEqual(state.snapshot()["vaults"], {})

    def test_honest_terms_unchanged(self):
        terms = gp.derive_terms(b"\x02" + bytes(32),
                                b"\x03" + b"\x01" * 32,
                                9_000_000, 1_000_000, 1_800_000_000)
        self.assertEqual(terms["collateral_sats"], 11_111_111)


if __name__ == "__main__":
    unittest.main()

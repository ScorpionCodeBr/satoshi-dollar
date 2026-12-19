"""The consensus memo cut, and the burn store's disk term.

``SLOT_BUDGET.md`` named the cut not taken: memoising the consensus
records' signature answers as the window agreement does.  The oracle
here is a count of real ``bip340.schnorr_verify`` calls plus the
unmemoised judgment's own outputs -- same root, same acceptors, same
refusals, or the memo is a different protocol.  Hostile shapes are
the ones a memo invites: a mutated signature or message riding a
cached honest answer, an invalid answer cached as valid, a flood of
distinct invalid signatures growing the memo without limit or
evicting the honest positives.  The disk test asserts the harness's
shape and the store's growth, never a timing: the measured numbers
and the machine they were measured on are in ``SLOT_BUDGET.md``.
No socket, no venue, no funds; keys are test integers.
"""

import hashlib
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import price_consensus as pc  # noqa: E402
import signature_memo  # noqa: E402
import slot_budget as sb  # noqa: E402
import window_agreement as wa  # noqa: E402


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


class ConsensusMemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = sb._round0_records()
        cls.proposals = list(cls.s["proposals"].values())
        cls.acceptances = list(cls.s["acceptances"])

    def judge(self, proposals=None, verified=None):
        s = self.s
        return pc.select_consensus(
            self.proposals if proposals is None else proposals,
            session_id=s["session"], twap_start=s["start"],
            twap_end=s["end"], identity_pubkeys=s["pubkeys"],
            threshold=s["threshold"], verified=verified)

    def certify(self, result, acceptances=None, verified=None):
        return pc.verify_quorum_certificate(
            self.acceptances if acceptances is None else acceptances,
            result=result, identity_pubkeys=self.s["pubkeys"],
            threshold=self.s["threshold"], verified=verified)

    def ingest(self, memo):
        s = self.s
        for r in self.proposals:
            self.assertTrue(pc.verify_proposal(
                r, session_id=s["session"], twap_start=s["start"],
                twap_end=s["end"], identity_pubkeys=s["pubkeys"],
                verified=memo))
        for r in self.acceptances:
            self.assertTrue(pc.verify_acceptance(
                r, session_id=s["session"],
                identity_pubkeys=s["pubkeys"], verified=memo))

    def test_offer_after_ingest_verifies_nothing_and_agrees(self):
        plain = self.judge()
        plain_acceptors = self.certify(plain)
        memo = pc.VerifiedSignatures()
        self.ingest(memo)
        with counting_verifications() as calls:
            result = self.judge(verified=memo)
            acceptors = self.certify(result, verified=memo)
            again = self.certify(result, verified=memo)  # unsigned fields'
        self.assertEqual(len(calls), 0)   # was 21 verifications
        self.assertEqual(result, plain)
        self.assertEqual(acceptors, plain_acceptors)
        self.assertEqual(again, plain_acceptors)
        # The same refusal, memo or not: four acceptances are no
        # certificate however their signatures were answered.
        for verified in (None, memo):
            with self.assertRaises(pc.ConsensusRefusal) as caught:
                self.certify(result, self.acceptances[:4],
                             verified=verified)
            self.assertEqual(caught.exception.reason,
                             "no_quorum_certificate")

    def test_a_mutation_is_another_key_and_never_cached_valid(self):
        s = self.s
        memo = pc.VerifiedSignatures()
        honest = self.proposals[0]
        self.assertTrue(pc.verify_proposal(
            honest, session_id=s["session"], twap_start=s["start"],
            twap_end=s["end"], identity_pubkeys=s["pubkeys"],
            verified=memo))
        flipped = ("0" if honest["signature"][0] != "0" else "1") \
            + honest["signature"][1:]
        mutations = [
            dict(honest, signature=flipped),                  # signature
            dict(honest, price_usd_cents=
                 honest["price_usd_cents"] + 1),              # message
            dict(honest, samples_hash="00" * 32),             # message
        ]
        for record in mutations:
            with counting_verifications() as calls:
                self.assertFalse(pc.verify_proposal(
                    record, session_id=s["session"],
                    twap_start=s["start"], twap_end=s["end"],
                    identity_pubkeys=s["pubkeys"], verified=memo))
            self.assertEqual(len(calls), 1)   # verified in full
            with counting_verifications() as calls:
                self.assertFalse(pc.verify_proposal(
                    record, session_id=s["session"],
                    twap_start=s["start"], twap_end=s["end"],
                    identity_pubkeys=s["pubkeys"], verified=memo))
            self.assertEqual(len(calls), 0)   # refusal remembered, still no
        # Another key is another key: the honest record under a
        # roster that pins oracle 2's key for oracle 1 refuses.
        swapped = {**s["pubkeys"], 1: s["pubkeys"][2]}
        with counting_verifications() as calls:
            self.assertFalse(pc.verify_proposal(
                honest, session_id=s["session"], twap_start=s["start"],
                twap_end=s["end"], identity_pubkeys=swapped,
                verified=memo))
        self.assertEqual(len(calls), 1)
        # And the honest answer survived all of it, unrepaid.
        with counting_verifications() as calls:
            self.assertTrue(pc.verify_proposal(
                honest, session_id=s["session"], twap_start=s["start"],
                twap_end=s["end"], identity_pubkeys=s["pubkeys"],
                verified=memo))
        self.assertEqual(len(calls), 0)

    def test_invalid_flood_is_bounded_and_evicts_no_positive(self):
        s = self.s
        memo = pc.VerifiedSignatures()        # default 256
        self.ingest(memo)
        # 2,000 distinct invalid signatures across the roster keys.
        # ``s`` past the curve order refuses before the point
        # arithmetic, so the flood is cheap to run and still every
        # answer is the real verifier's.
        for k in range(2000):
            pubkey = s["pubkeys"][k % 7 + 1]
            digest = hashlib.sha256(f"flood-{k}".encode()).digest()
            self.assertFalse(memo.verify(pubkey, digest, b"\xff" * 64))
        # Positives 14, refusals at most 16 a pubkey for seven keys.
        self.assertLessEqual(len(memo), 14 + 7 * 16)
        with counting_verifications() as calls:
            result = self.judge(verified=memo)
            self.certify(result, verified=memo)
        self.assertEqual(len(calls), 0)   # forged records evict nobody

    def test_eviction_only_costs_time_and_capacity_is_bounded(self):
        for bad in (0, -1, 4097, True, "256"):
            with self.assertRaises(signature_memo.MemoCapacityError):
                pc.VerifiedSignatures(bad)
            with self.assertRaises(wa.AgreementRefusal):
                wa.VerifiedSignatures(bad)    # its own refusal type kept
        self.assertTrue(issubclass(wa.VerifiedSignatures,
                                   signature_memo.VerifiedSignatures))
        s = self.s
        memo = pc.VerifiedSignatures(capacity=8)   # one positive a key
        self.assertTrue(pc.verify_proposal(
            self.proposals[0], session_id=s["session"],
            twap_start=s["start"], twap_end=s["end"],
            identity_pubkeys=s["pubkeys"], verified=memo))
        self.assertTrue(pc.verify_acceptance(
            self.acceptances[0], session_id=s["session"],
            identity_pubkeys=s["pubkeys"], verified=memo))
        with counting_verifications() as calls:
            self.assertTrue(pc.verify_proposal(
                self.proposals[0], session_id=s["session"],
                twap_start=s["start"], twap_end=s["end"],
                identity_pubkeys=s["pubkeys"], verified=memo))
        self.assertEqual(len(calls), 1)   # forgotten, verified again, true


class BurnStoreDiskTerm(unittest.TestCase):
    def test_epoch_writes_and_unpruned_growth(self):
        if not hasattr(ConsensusMemo, "s"):
            ConsensusMemo.setUpClass()
        with tempfile.TemporaryDirectory() as home:
            out = sb.measure_memo_and_burn_store(
                home, history_sessions=(0, 50), shared=ConsensusMemo.s)
        self.assertTrue(out["same_root_and_acceptors"])
        self.assertTrue(out["ingest_all_verified"])
        self.assertEqual(out["memo_entries"], 14)
        fresh, aged = out["burn_store"][0], out["burn_store"][50]
        self.assertEqual(sorted(fresh["writes"]), [
            "acceptance_burn", "epoch", "judged_set", "minted",
            "nonce_burn", "proposal", "unsigned"])
        # Every write rewrites the whole store and nothing prunes it:
        # fifty finished sessions are already an order of magnitude
        # more bytes under every fsync of the next epoch.
        self.assertGreater(aged["store_bytes"], 10 * fresh["store_bytes"])
        self.assertGreater(aged["epoch_cpu_s"], 0)


if __name__ == "__main__":
    unittest.main()

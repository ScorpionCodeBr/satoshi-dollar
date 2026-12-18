"""Window/tier agreement before proposing (labelled emulation).

No live fetch and no socket: series are injected candle grids and
records are dicts.  The oracle here is independent arithmetic --
medians, triggers and quorum counts recomputed in the test from the
raw closes, never by calling the module's own decision twice.
"""

import sys
import tempfile
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent, _HERE.parent.parent / "keeper",
           _HERE.parent.parent / "satd-oracle"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import evidence_burn_store as burn  # noqa: E402
import scheduled_node as sn  # noqa: E402
import session_scheduler as sch  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement as wa  # noqa: E402

VAULT = "ab" * 32
SET_ID = "cd" * 32
SECRETS = {i: (20_000 + i * 271).to_bytes(32, "big") for i in range(1, 8)}
PUBKEYS = {i: bip340.pubkey_from_secret(s) for i, s in SECRETS.items()}
SLOT = sch.next_session(VAULT, 1_796_000_000)
END = SLOT.twap_end
FLAT = 10_000_000            # $100,000 in cents


def closes(end_cents=FLAT, hour_cents=9_500_000, previous=FLAT, end=END):
    grid = {t: previous for t in range(end - 7200, end - 3600, 60)}
    grid.update({t: hour_cents for t in range(end - 3600, end, 60)})
    grid[end - 60] = end_cents
    return grid


def own_window(grid, end=END):
    """Independent trigger arithmetic, not the module's."""
    start, final = grid[end - 3660], grid[end - 60]
    return 900 if abs(final - start) * 5 > start else 3600


def observe(oracle_id, grid, end=END, vault=VAULT):
    return wa.make_observation(
        identity_secret=SECRETS[oracle_id], oracle_id=oracle_id,
        agreement_id=wa.agreement_id_for(
            oracle_set_id=SET_ID, vault_id=vault, twap_end=end),
        closes_cents=grid, twap_end=end)


def boundary_grids():
    # Three honest nodes saw -19.9%, four saw -20.1%: a revised final
    # candle, nothing more.
    return {i: closes(8_010_000 if i <= 3 else 7_990_000)
            for i in range(1, 8)}


def decide(records, end=END):
    return wa.decide_window(records, oracle_set_id=SET_ID, vault_id=VAULT,
                            twap_end=end, identity_pubkeys=PUBKEYS)


def accept_all(decision, ids=None):
    by_id = {r["oracle_id"]: r for r in decision.observations}
    return [wa.make_window_acceptance(
                identity_secret=SECRETS[i], oracle_id=i, decision=decision,
                own_observation=by_id[i])
            for i in (ids or sorted(by_id))]


def fetch_of(grid):
    venues = sorted(tp.KNOWN_SOURCES)[:3]
    samples = [(t + 60, c / 100) for t, c in sorted(grid.items())]
    evidence = [{"ts": t + 60, "kept": venues} for t in sorted(grid)]
    return lambda minutes: (samples, evidence)


class BoundaryCase(unittest.TestCase):
    def test_split_without_agreement_quorum_with_it(self):
        grids = boundary_grids()
        windows = [own_window(g) for g in grids.values()]
        # Before: 3 in one session, 4 in the other; neither is 5.
        self.assertEqual((windows.count(3600), windows.count(900)), (3, 4))
        jobs = [sn.build_roll_check_job(SLOT, clock=lambda: END + 90,
                                        fetch=fetch_of(grids[i]))
                for i in (1, 7)]
        self.assertEqual([j["twap_end"] - j["twap_start"] for j in jobs],
                         [3600, 900])
        # After: one decision, median checked independently.
        decision = decide([observe(i, g) for i, g in grids.items()])
        ends = sorted(g[END - 60] for g in grids.values())
        self.assertEqual(decision.median_inputs[1], ends[3])
        self.assertEqual((decision.window_seconds, decision.breaker_active,
                          decision.tier), (900, False, "normal"))
        cert = wa.verify_window_certificate(
            accept_all(decision), decision=decision, identity_pubkeys=PUBKEYS)
        self.assertEqual(cert, tuple(range(1, 8)))
        # The node whose own data said 3600 now builds the agreed job,
        # with its own closes, inside the stress start deadline.
        job = sn.build_roll_check_job(SLOT, clock=lambda: END + 90,
                                      fetch=fetch_of(grids[1]),
                                      agreed=decision)
        self.assertEqual((job["twap_start"], job["tier"]), (END - 900, "normal"))
        self.assertEqual(job["closes_cents"][str(END - 60)], 8_010_000)

    def test_late_agreement_is_silence_never_the_long_window(self):
        grids = boundary_grids()
        decision = decide([observe(i, g) for i, g in grids.items()])
        with self.assertRaises(sn.JobRefusal):
            sn.build_roll_check_job(SLOT, clock=lambda: END + 121,
                                    fetch=fetch_of(grids[1]), agreed=decision)

    def test_band_edge_exactly_19_percent_concedes_less_does_not(self):
        for end_cents, concedes in ((8_100_000, True), (8_101_000, False)):
            grids = {i: closes(7_990_000) for i in range(1, 8)}
            grids[1] = closes(end_cents)
            decision = decide([observe(i, g) for i, g in grids.items()])
            self.assertEqual(decision.window_seconds, 900)
            own = decision.observations[0]
            if concedes:
                wa.make_window_acceptance(
                    identity_secret=SECRETS[1], oracle_id=1,
                    decision=decision, own_observation=own)
            else:
                with self.assertRaises(wa.AgreementRefusal):
                    wa.make_window_acceptance(
                        identity_secret=SECRETS[1], oracle_id=1,
                        decision=decision, own_observation=own)

    def test_breaker_tier_certificate_needs_six(self):
        grids = {i: closes(7_500_000, hour_cents=7_500_000)
                 for i in range(1, 8)}   # -25% hour over hour
        decision = decide([observe(i, g) for i, g in grids.items()])
        self.assertEqual((decision.breaker_active, decision.tier),
                         (True, "stress"))
        with self.assertRaises(wa.AgreementRefusal):
            wa.verify_window_certificate(
                accept_all(decision, range(1, 6)), decision=decision,
                identity_pubkeys=PUBKEYS)
        self.assertEqual(len(wa.verify_window_certificate(
            accept_all(decision, range(1, 7)), decision=decision,
            identity_pubkeys=PUBKEYS)), 6)


class AdversarialCase(unittest.TestCase):
    def test_two_forged_extremes_cannot_move_median_outside_honest(self):
        for honest_ids in (range(1, 6), range(1, 4)):
            records = [observe(i, closes()) for i in honest_ids]
            records += [observe(i, closes(1_000_000, hour_cents=1_000_000))
                        for i in (6, 7)] if len(records) == 5 else \
                       [observe(i, closes(1_000_000, hour_cents=1_000_000))
                        for i in (6, 7)]
            decision = decide(records)
            self.assertEqual((decision.window_seconds,
                              decision.breaker_active), (3600, False))

    def test_crash_node_never_concedes_long_window_and_vice_versa(self):
        grids = {i: closes() for i in range(1, 8)}
        grids[1] = closes(7_000_000)                 # own -30%
        decision = decide([observe(i, g) for i, g in grids.items()])
        with self.assertRaises(wa.AgreementRefusal):
            accept_all(decision, [1])
        grids = {i: closes(7_000_000) for i in range(1, 8)}
        grids[1] = closes()                          # own flat
        decision = decide([observe(i, g) for i, g in grids.items()])
        self.assertEqual(decision.window_seconds, 900)
        with self.assertRaises(wa.AgreementRefusal):
            accept_all(decision, [1])

    def test_forged_tampered_unpinned_and_replayed_records_are_nothing(self):
        grids = boundary_grids()
        records = [observe(i, g) for i, g in grids.items()]
        tampered = dict(records[0], hour_end_cents=1)
        unpinned = wa.make_observation(
            identity_secret=(999_999).to_bytes(32, "big"), oracle_id=1,
            agreement_id=records[0]["agreement_id"],
            closes_cents=grids[1], twap_end=END)
        for bad in (tampered, unpinned):
            self.assertFalse(wa.verify_observation(
                bad, agreement_id=records[0]["agreement_id"], twap_end=END,
                identity_pubkeys=PUBKEYS))
        # Replay: last slot's honest records, and another vault's.
        old = [observe(i, closes(end=END - 600), end=END - 600)
               for i in range(1, 8)]
        other = [observe(i, g, vault="ef" * 32) for i, g in grids.items()]
        for replayed in (old, other):
            with self.assertRaises(wa.AgreementRefusal):
                decide(replayed)
        decision = decide(records)
        acceptance = accept_all(decision, [1])[0]
        for bad in (dict(acceptance, window_seconds=3600),
                    dict(acceptance, tier="stress"),
                    dict(acceptance, window_seconds=1800)):
            self.assertFalse(wa.verify_window_acceptance(
                bad, agreement_id=decision.agreement_id,
                identity_pubkeys=PUBKEYS))

    def test_fake_quorums_duplicates_and_equivocation(self):
        grids = boundary_grids()
        records = [observe(i, g) for i, g in grids.items()]
        with self.assertRaises(wa.AgreementRefusal):
            decide(records[:4])
        with self.assertRaises(wa.AgreementRefusal):
            decide([records[0]] * 7)          # one oracle, seven copies
        decision = decide(records + [observe(1, closes())])
        self.assertEqual([e[0] for e in decision.equivocations], [1])
        self.assertEqual(len(decision.observations), 6)
        with self.assertRaises(wa.AgreementRefusal):
            wa.verify_window_certificate(
                accept_all(decision, range(2, 6)), decision=decision,
                identity_pubkeys=PUBKEYS)     # four acceptances

    def test_double_acceptance_and_durable_burn(self):
        grids = boundary_grids()
        records = [observe(i, g) for i, g in grids.items()]
        first, second = decide(records), decide(records[:5])
        self.assertNotEqual(first.decision_root, second.decision_root)
        with self.assertRaises(wa.AgreementRefusal):
            wa.verify_window_certificate(
                accept_all(first) + accept_all(second, [1]),
                decision=first, identity_pubkeys=PUBKEYS)
        store = burn.EvidenceBurnStore(
            Path(tempfile.mkdtemp()) / "burn.json", 1)
        own = first.observations[0]
        for _ in range(2):                    # identical is idempotent
            wa.make_window_acceptance(
                identity_secret=SECRETS[1], oracle_id=1, decision=first,
                own_observation=own, burn_store=store)
        with self.assertRaises(burn.BurnRefusal):
            wa.make_window_acceptance(
                identity_secret=SECRETS[1], oracle_id=1, decision=second,
                own_observation=second.observations[0], burn_store=store)

    def test_agreed_job_must_name_this_slot(self):
        grids = boundary_grids()
        decision = decide([observe(i, g) for i, g in grids.items()])
        other = sch.slot_ending_at(VAULT, END + 600)
        with self.assertRaises(sn.JobRefusal):
            sn.build_roll_check_job(other, clock=lambda: END + 690,
                                    fetch=fetch_of(grids[1]), agreed=decision)

    def test_hostile_cost_is_bounded_before_verification(self):
        grids = boundary_grids()
        records = [observe(i, g) for i, g in grids.items()]
        started = time.perf_counter()
        with self.assertRaises(wa.AgreementRefusal):
            decide(records * 1000)            # refused by length
        huge = dict(records[0], hour_end_cents=10 ** 100_000)
        giant = dict(records[0], signature="ab" * 1_000_000)
        boolean = dict(records[0], hour_end_cents=True)
        for bad in (huge, giant, boolean, "not a record", None):
            self.assertFalse(wa.verify_observation(
                bad, agreement_id=records[0]["agreement_id"], twap_end=END,
                identity_pubkeys=PUBKEYS))
        self.assertLess(time.perf_counter() - started, 1.0)


if __name__ == "__main__":
    unittest.main()

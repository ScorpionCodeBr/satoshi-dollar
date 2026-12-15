"""Tests for durable outcome v2 burns (opt-in burn store).

Covers the restart/concurrency contract of
``create_outcome_announcement(burn_store_path=...)`` /
``restore_outcome_v2_state``: the nonce burn is fsynced before any
partial exists, the release record is fsynced before the outcome
is returned, a restart re-releases byte-identically without nonce
pairs and refuses conflicting outcomes and re-signing a burned
step, corrupt/tampered/foreign stores fail closed, and racing
signers cannot both produce partials. Fixtures (tier setups,
signed evidence, deterministic nonce pairs) come from
test_outcome_v2.py; every store lives in a tempfile directory.
Deterministic test keys only; no real funds, no mainnet.
"""

import copy
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "keeper"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "satd-oracle"))

import frost  # noqa: E402
import outcome_v2  # noqa: E402
from outcome_v2 import (  # noqa: E402
    OutcomeV2Error,
    outcome_announcement_fingerprint,
    restore_outcome_v2_state,
    sign_outcome_v2,
)
from test_outcome_v2 import (  # noqa: E402
    STEPS,
    TIER_SIGNERS,
    OutcomeFixture,
    outcome_nonce_pairs,
)


class DurableOutcomeFixture(OutcomeFixture):
    """Outcome fixture plus a per-test temp burn store path."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store_path = os.path.join(self._tmp.name, "burns.json")

    def make_durable_state(self, seed, **overrides):
        overrides.setdefault("burn_store_path", self.store_path)
        return self.make_state("normal", seed=seed, **overrides)

    def restore(self, announcement, **overrides):
        overrides.setdefault("burn_store_path", self.store_path)
        overrides.setdefault("tier_pubkeys", self.tier_pubkeys)
        return restore_outcome_v2_state(announcement, **overrides)

    def sign(self, state, evidence=None, **overrides):
        return sign_outcome_v2(
            state,
            **self.sign_kwargs(
                "normal",
                evidence if evidence is not None
                else self.evidence["normal"],
                **overrides,
            ),
        )

    def read_envelope(self, path=None):
        with open(path or self.store_path, "rb") as handle:
            return json.loads(handle.read().decode("ascii"))

    def write_envelope(self, envelope, path=None):
        # Rewriting in place keeps the 0600 mode the store wrote.
        with open(path or self.store_path, "wb") as handle:
            handle.write(
                (json.dumps(envelope, sort_keys=True, indent=2) + "\n")
                .encode("ascii")
            )

    def forge_checksum(self, envelope):
        """Recompute the checksum like a file-rewriting attacker."""
        envelope["sha256"] = outcome_v2._burn_store_checksum(
            envelope["generation"], envelope["payload"]
        )
        return envelope


class TestDurableBurnAndRelease(DurableOutcomeFixture):
    def test_release_persists_and_re_releases_without_pairs(self):
        state = self.make_durable_state(seed=101)
        self.assertEqual(state.burn_store_path, self.store_path)
        self.assertEqual(state.burn_store_generation, 1)
        # Initial store: mode 0600, empty burns, bound fingerprint.
        self.assertEqual(
            stat.S_IMODE(os.stat(self.store_path).st_mode), 0o600
        )
        self.assertEqual(
            stat.S_IMODE(os.stat(self.store_path + ".lock").st_mode),
            0o600,
        )
        envelope = self.read_envelope()
        self.assertEqual(envelope["format"],
                         outcome_v2.BURN_STORE_FORMAT)
        self.assertEqual(envelope["payload"]["burned_steps"], [])
        self.assertIsNone(envelope["payload"]["released_outcome"])
        self.assertEqual(
            envelope["payload"]["announcement_fingerprint"],
            outcome_announcement_fingerprint(state.announcement),
        )

        outcome = self.sign(state)
        self.assertEqual(outcome["cet_step"], 100)
        # Generation 2 was the nonce burn, 3 the release record.
        self.assertEqual(state.burn_store_generation, 3)
        envelope = self.read_envelope()
        self.assertEqual(envelope["generation"], 3)
        self.assertEqual(envelope["payload"]["burned_steps"], [100])
        self.assertEqual(
            envelope["payload"]["released_outcome"], outcome
        )

        # Simulated restart: fresh state from the public
        # announcement dict and the store, no nonce pairs at all.
        restored = self.restore(state.announcement.to_dict())
        self.assertEqual(restored.burned_steps, (100,))
        self.assertEqual(restored.released_outcome, outcome)
        again = self.sign(restored)
        self.assertEqual(again, outcome)
        self.assertEqual(
            json.dumps(again, sort_keys=True),
            json.dumps(outcome, sort_keys=True),
        )
        # Conflicting outcomes refuse after restart: another step,
        # and the same step at a different attested price.
        for evidence in (self.evidence_next_step,
                         self.evidence_same_step):
            with self.assertRaises(OutcomeV2Error):
                self.sign(restored, evidence)
        self.assertEqual(restored.burned_steps, (100,))

        # Re-announcing the identical deterministic announcement
        # against its store reloads the burns instead of resetting.
        reannounced = self.make_durable_state(seed=101)
        self.assertEqual(reannounced.burned_steps, (100,))
        self.assertEqual(self.sign(reannounced), outcome)

    def test_burned_step_stays_burned_other_step_still_signs(self):
        state = self.make_durable_state(seed=102)
        announcement = state.announcement.to_dict()
        # Failure between burn and release: aggregation raises
        # after the burn is durable. The step strands burned.
        with mock.patch.object(
            frost, "aggregate", side_effect=RuntimeError("crash")
        ):
            with self.assertRaises(RuntimeError):
                self.sign(state)
        envelope = self.read_envelope()
        self.assertEqual(envelope["payload"]["burned_steps"], [100])
        self.assertIsNone(envelope["payload"]["released_outcome"])

        # Restart with the pairs re-supplied: the burned step
        # refuses forever, an unburned step still signs.
        restored = self.restore(
            announcement,
            nonce_pairs_by_step=outcome_nonce_pairs(
                TIER_SIGNERS["normal"], STEPS, seed=102
            ),
        )
        self.assertEqual(restored.burned_steps, (100,))
        self.assertIsNone(restored.released_outcome)
        with self.assertRaises(OutcomeV2Error) as caught:
            self.sign(restored)
        self.assertIn("already burned", str(caught.exception))
        outcome = self.sign(restored, self.evidence_next_step)
        self.assertEqual(outcome["cet_step"], 101)
        self.assertEqual(restored.burned_steps, (100, 101))
        # And now the release burn refuses the first step's price.
        with self.assertRaises(OutcomeV2Error):
            self.sign(restored)

    def test_no_secret_material_in_store_file(self):
        state = self.make_durable_state(seed=103)
        outcome = self.sign(state)
        with open(self.store_path, "rb") as handle:
            raw = handle.read()
        pairs = outcome_nonce_pairs(
            TIER_SIGNERS["normal"], STEPS, seed=103
        )
        secrets_to_hide = [
            value
            for step_pairs in pairs.values()
            for pair in step_pairs.values()
            for value in pair
        ]
        secrets_to_hide += [
            share.value for share in self.setups["normal"].shares
        ]
        for value in secrets_to_hide:
            self.assertNotIn(
                value.to_bytes(32, "big").hex().encode("ascii"), raw
            )
            self.assertNotIn(str(value).encode("ascii"), raw)
        # The released outcome (public once released) is recorded.
        self.assertIn(outcome["signature"].encode("ascii"), raw)

    def test_in_memory_path_unchanged(self):
        state = self.make_state("normal", seed=104)
        self.assertIsNone(state.burn_store_path)
        self.assertIsNone(state.burn_store_generation)
        self.assertFalse(os.path.exists(self.store_path))


class TestDurableStoreRefusals(DurableOutcomeFixture):
    def signed_store(self, seed=105):
        state = self.make_durable_state(seed=seed)
        outcome = self.sign(state)
        return state, outcome

    def test_corrupt_truncated_and_tampered_store_refused(self):
        state, _ = self.signed_store()
        announcement = state.announcement.to_dict()
        with open(self.store_path, "rb") as handle:
            honest = handle.read()

        def refuse(raw):
            with open(self.store_path, "wb") as handle:
                handle.write(raw)
            with self.assertRaises(OutcomeV2Error):
                self.restore(announcement)

        refuse(honest[: len(honest) // 2])          # truncated
        refuse(b"not json at all")                  # garbage
        refuse(b"")                                 # empty
        # Hand-edited un-burn without recomputing the checksum:
        # clearing the burned step and the release refuses.
        envelope = json.loads(honest.decode("ascii"))
        envelope["payload"]["burned_steps"] = []
        envelope["payload"]["released_outcome"] = None
        refuse(
            (json.dumps(envelope, sort_keys=True) + "\n")
            .encode("ascii")
        )
        # Unknown version / format refuse.
        envelope = json.loads(honest.decode("ascii"))
        envelope["version"] = 99
        refuse(
            (json.dumps(envelope, sort_keys=True) + "\n")
            .encode("ascii")
        )
        envelope = json.loads(honest.decode("ascii"))
        envelope["format"] = "something-else"
        refuse(
            (json.dumps(envelope, sort_keys=True) + "\n")
            .encode("ascii")
        )
        # The honest bytes still load (refusals never rewrite).
        with open(self.store_path, "wb") as handle:
            handle.write(honest)
        self.assertEqual(
            self.restore(announcement).burned_steps, (100,)
        )

    def test_recomputed_checksum_semantic_tamper_refused(self):
        # The checksum is not authentication: an attacker who can
        # rewrite the file can recompute it. What still refuses is
        # semantic validation of the payload against the
        # announcement. (A fully consistent rollback is the honest
        # undetectable limit; see the module docstring.)
        state, outcome = self.signed_store(seed=106)
        announcement = state.announcement.to_dict()
        honest = self.read_envelope()

        def refuse(mutate):
            envelope = copy.deepcopy(honest)
            mutate(envelope["payload"])
            self.write_envelope(self.forge_checksum(envelope))
            with self.assertRaises(OutcomeV2Error):
                self.restore(announcement)

        # Release without its nonce burn.
        refuse(lambda p: p.update(burned_steps=[]))
        # Malformed burned sets: duplicate, unannounced step.
        refuse(lambda p: p.update(burned_steps=[100, 100]))
        refuse(lambda p: p.update(burned_steps=[7, 100]))
        refuse(lambda p: p.update(burned_steps=["100"]))
        # Tampered released scalar: s*G is no longer T(m).
        def tamper_scalar(payload):
            signature = payload["released_outcome"]["signature"]
            flipped = signature[:64] + (
                "0" if signature[64] != "0" else "1"
            ) + signature[65:]
            payload["released_outcome"]["signature"] = flipped
            payload["released_outcome"]["adaptation_secret"] = (
                flipped[64:]
            )
        refuse(tamper_scalar)
        # Released outcome relabelled to another vault.
        refuse(lambda p: p["released_outcome"].update(
            vault_id="ef" * 32))
        # Fingerprint of another announcement.
        refuse(lambda p: p.update(
            announcement_fingerprint="ab" * 32))
        self.write_envelope(honest)
        self.assertEqual(
            self.restore(announcement).released_outcome, outcome
        )

    def test_announcement_mismatch_missing_and_symlink_refused(self):
        state = self.make_durable_state(seed=107)
        announcement = state.announcement.to_dict()
        # A different announcement (fresh nonce material) cannot
        # restore from, or re-announce over, this store.
        other = self.make_state("normal", seed=108)
        with self.assertRaises(OutcomeV2Error):
            self.restore(other.announcement.to_dict())
        with self.assertRaises(OutcomeV2Error):
            self.make_state(
                "normal", seed=108, burn_store_path=self.store_path
            )
        # Missing store: restore refuses, never starts empty.
        missing = os.path.join(self._tmp.name, "missing.json")
        with self.assertRaises(OutcomeV2Error):
            self.restore(announcement, burn_store_path=missing)
        self.assertFalse(os.path.exists(missing))
        # Missing parent directory refuses at announcement time.
        with self.assertRaises(OutcomeV2Error):
            self.make_state(
                "normal", seed=109,
                burn_store_path=os.path.join(
                    self._tmp.name, "nope", "burns.json"
                ),
            )
        # Symlink at the store path is never followed.
        link = os.path.join(self._tmp.name, "link.json")
        os.symlink(self.store_path, link)
        with self.assertRaises(OutcomeV2Error):
            self.restore(announcement, burn_store_path=link)
        # Group/other-readable store refuses on load.
        os.chmod(self.store_path, 0o644)
        try:
            with self.assertRaises(OutcomeV2Error):
                self.restore(announcement)
        finally:
            os.chmod(self.store_path, 0o600)
        self.assertEqual(self.restore(announcement).burned_steps, ())

    def test_restore_without_or_with_wrong_pairs_cannot_sign(self):
        state = self.make_durable_state(seed=110)
        announcement = state.announcement.to_dict()
        # No pairs re-supplied: fresh signing refuses cleanly and
        # burns nothing.
        restored = self.restore(announcement)
        with self.assertRaises(OutcomeV2Error) as caught:
            self.sign(restored)
        self.assertIn("does not hold nonce pairs",
                      str(caught.exception))
        self.assertEqual(restored.burned_steps, ())
        self.assertEqual(
            self.read_envelope()["payload"]["burned_steps"], []
        )
        # Wrong pairs refuse on the commitment check, no burn.
        wrong = self.restore(
            announcement,
            nonce_pairs_by_step=outcome_nonce_pairs(
                TIER_SIGNERS["normal"], STEPS, seed=999
            ),
        )
        with self.assertRaises(OutcomeV2Error):
            self.sign(wrong)
        self.assertEqual(wrong.burned_steps, ())
        # Pairs for an unannounced step refuse at restore.
        with self.assertRaises(OutcomeV2Error):
            self.restore(
                announcement,
                nonce_pairs_by_step={
                    7: outcome_nonce_pairs(
                        TIER_SIGNERS["normal"], (7,), seed=110
                    )[7]
                },
            )


class TestDurablePersistFailures(DurableOutcomeFixture):
    def test_burn_persist_failure_produces_no_partials(self):
        state = self.make_durable_state(seed=111)
        aggregate_calls = []
        real_aggregate = frost.aggregate

        def counting_aggregate(*args, **kwargs):
            aggregate_calls.append(1)
            return real_aggregate(*args, **kwargs)

        with mock.patch.object(
            outcome_v2.os, "replace",
            side_effect=OSError("disk full"),
        ), mock.patch.object(
            frost, "aggregate", counting_aggregate
        ):
            with self.assertRaises(OutcomeV2Error):
                self.sign(state)
        # No partials were aggregated, the burn stands in memory,
        # and the disk still shows nothing burned.
        self.assertEqual(aggregate_calls, [])
        self.assertEqual(state.burned_steps, (100,))
        self.assertEqual(
            self.read_envelope()["payload"]["burned_steps"], []
        )
        # Retry never signs under the burned pairs: the sync heals
        # the burn to disk, then the burned-step refusal fires.
        with self.assertRaises(OutcomeV2Error) as caught:
            self.sign(state)
        self.assertIn("already burned", str(caught.exception))
        self.assertEqual(
            self.read_envelope()["payload"]["burned_steps"], [100]
        )

    def test_release_persist_failure_heals_on_re_request(self):
        state = self.make_durable_state(seed=112)
        real_replace = os.replace
        calls = []

        def flaky_replace(src, dst):
            calls.append(1)
            if len(calls) == 2:  # burn write ok, release write fails
                raise OSError("disk full")
            return real_replace(src, dst)

        with mock.patch.object(
            outcome_v2.os, "replace", flaky_replace
        ):
            with self.assertRaises(OutcomeV2Error):
                self.sign(state)
        # The outcome was not handed out; disk has the burn only.
        envelope = self.read_envelope()
        self.assertEqual(envelope["payload"]["burned_steps"], [100])
        self.assertIsNone(envelope["payload"]["released_outcome"])
        # Identical re-request heals the store and re-releases the
        # recorded outcome without re-signing.
        outcome = self.sign(state)
        self.assertEqual(outcome["cet_step"], 100)
        envelope = self.read_envelope()
        self.assertEqual(
            envelope["payload"]["released_outcome"], outcome
        )
        restored = self.restore(state.announcement.to_dict())
        self.assertEqual(self.sign(restored), outcome)

    def test_rollback_healed_by_live_state_memory(self):
        state = self.make_durable_state(seed=113)
        with open(self.store_path, "rb") as handle:
            initial = handle.read()
        outcome = self.sign(state)
        # Roll the file back to the pre-signing generation. A
        # fresh process could not tell (honest limit), but this
        # live state merges monotonically: a conflicting outcome
        # still refuses and the file is healed under the lock.
        with open(self.store_path, "wb") as handle:
            handle.write(initial)
        with self.assertRaises(OutcomeV2Error):
            self.sign(state, self.evidence_next_step)
        envelope = self.read_envelope()
        self.assertEqual(envelope["payload"]["burned_steps"], [100])
        self.assertEqual(
            envelope["payload"]["released_outcome"], outcome
        )
        self.assertEqual(self.sign(state), outcome)


class TestDurableConcurrency(DurableOutcomeFixture):
    def race(self, states_and_evidence):
        """Sign concurrently from a barrier; collect (ok, value)."""
        barrier = threading.Barrier(len(states_and_evidence))
        results = [None] * len(states_and_evidence)

        def run(index, state, evidence):
            barrier.wait()
            try:
                results[index] = (True, self.sign(state, evidence))
            except OutcomeV2Error as exc:
                results[index] = (False, str(exc))

        threads = [
            threading.Thread(target=run, args=(index, state, evidence))
            for index, (state, evidence) in enumerate(
                states_and_evidence
            )
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return results

    def test_concurrent_conflicting_signers_exactly_one_wins(self):
        first = self.make_durable_state(seed=114)
        second = self.restore(
            first.announcement.to_dict(),
            nonce_pairs_by_step=outcome_nonce_pairs(
                TIER_SIGNERS["normal"], STEPS, seed=114
            ),
        )
        results = self.race([
            (first, self.evidence["normal"]),
            (second, self.evidence_next_step),
        ])
        winners = [value for ok, value in results if ok]
        losers = [value for ok, value in results if not ok]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(len(losers), 1, results)
        # The store records exactly the winner's outcome.
        envelope = self.read_envelope()
        self.assertEqual(
            envelope["payload"]["released_outcome"], winners[0]
        )
        self.assertEqual(
            envelope["payload"]["burned_steps"],
            [winners[0]["cet_step"]],
        )

    def test_concurrent_identical_signers_sign_once(self):
        first = self.make_durable_state(seed=115)
        second = self.restore(
            first.announcement.to_dict(),
            nonce_pairs_by_step=outcome_nonce_pairs(
                TIER_SIGNERS["normal"], STEPS, seed=115
            ),
        )
        aggregate_calls = []
        real_aggregate = frost.aggregate
        lock = threading.Lock()

        def counting_aggregate(*args, **kwargs):
            with lock:
                aggregate_calls.append(1)
            return real_aggregate(*args, **kwargs)

        with mock.patch.object(
            frost, "aggregate", counting_aggregate
        ):
            results = self.race([
                (first, self.evidence["normal"]),
                (second, self.evidence["normal"]),
            ])
        # Both callers get the identical outcome, but only one
        # signing session ever produced partials; the other waited
        # on the lock and re-released the recorded outcome.
        self.assertTrue(all(ok for ok, _ in results), results)
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(len(aggregate_calls), 1)


if __name__ == "__main__":
    unittest.main()

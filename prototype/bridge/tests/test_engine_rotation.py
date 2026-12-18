"""Roster rotation tests, adversarial first.

Before this slice a failed oracle set stopped births in the wired
path forever, and the engine's rotation transitions took attested
heights and an attestation id a caller typed -- an admin switch if
forwarded as-is.  Every refusal below is one of those holes offered
back: four signatures, a forged fifth, a successor nobody holds, a
retired or judge key riding into the new set, a certificate for
another epoch or another system, a timelock a block short, a second
pending rotation, a cancelled certificate re-presented, a birth in a
retired or pending roster, an old vault priced by the new roster.

The oracle is independent where numbers matter: pool payouts go
through the exits suite's exact-rational check, the books are summed
across the switch from what went in, and heights are read from the
chain the test mined, never from the producer's arithmetic.
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bridge import pubkey_from_secret  # noqa: E402
from chains import L1Chain, canonical  # noqa: E402
from engine_exits import WiredExitsEngine  # noqa: E402
from engine_rotation import (QUORUM_CONTINUITY, WiredRotationEngine,  # noqa: E402
                             cancel_digest, certificate_digest,
                             sign_rotation)
from engine_wiring import WiringRefused  # noqa: E402
import price_consensus  # noqa: E402  (path set by engine_wiring)
from test_engine_exits import USER2, check_pool, fee_for  # noqa: E402
from test_engine_live_redeem import LiveWorld  # noqa: E402
from test_engine_wiring import (BASE, MINT, ORACLE_SECRETS, PRICE,  # noqa: E402
                                SOURCES, STEP, USER, config,
                                reference_evidence, secret, vault_id)

TIMELOCK = 1008
AUDIT_NOTE = hashlib.sha256(b"fresh audit note, test only").hexdigest()


def roster(identity_base, tier_base):
    return {"secrets": {i: secret(identity_base + i) for i in range(1, 8)},
            "tier": {"normal": pubkey_from_secret(secret(tier_base)).hex(),
                     "stress": pubkey_from_secret(
                         secret(tier_base + 1)).hex()},
            "identity": {str(i): pubkey_from_secret(
                secret(identity_base + i)).hex() for i in range(1, 8)}}


GENESIS = {"secrets": ORACLE_SECRETS}
SECOND = roster(50, 61)
THIRD = roster(70, 81)


class RotationWorld(LiveWorld):
    def __init__(self, path=None, rule=QUORUM_CONTINUITY):
        self.cfg = config()
        self._pin_bonds()
        self.now = None
        self.l1 = L1Chain()
        self.l1.add_block(timestamp=BASE)
        self.system = WiredRotationEngine(path=path, rotation_rule=rule,
                                          clock=self.operator_clock,
                                          **self.cfg)
        self.nonces = {}
        self.rosters = {self.system.oracle_set_id: GENESIS}
        self.genesis_set = self.system.oracle_set_id
        self.evidence_set = None    # adversarial override, tests only

    # -- evidence under a named roster, not always the current one --
    def _evidence(self, set_id, attestation_type, vault, end,
                  prices=None, sources=SOURCES, forged=(),
                  acceptors=None, tier="normal"):
        start = end - 3600
        need = 6 if tier == "stress" else 5
        acceptors = acceptors or tuple(range(1, need + 1))
        secrets = self.rosters[set_id]["secrets"]
        session = price_consensus.session_id_for(
            oracle_set_id=set_id, vault_id=vault,
            attestation_type=attestation_type, tier=tier,
            twap_start=start, twap_end=end)
        prices = prices or {i: PRICE for i in range(1, need + 1)}
        proposals = [price_consensus.make_proposal(
            identity_secret=secret(90 + i) if i in forged else secrets[i],
            oracle_id=i, session_id=session,
            closes_cents={t: p for t in range(start, end, 60)},
            sources=sources, twap_start=start, twap_end=end)
            for i, p in prices.items()]
        keys = {i: pubkey_from_secret(secrets[i]) for i in secrets}
        try:
            result = price_consensus.select_consensus(
                proposals, session_id=session, twap_start=start,
                twap_end=end, identity_pubkeys=keys, threshold=need)
        except ValueError:
            return session, None, proposals, []
        return session, result, proposals, [
            price_consensus.make_acceptance(
                identity_secret=secrets[i], oracle_id=i, result=result)
            for i in acceptors]

    def evidence(self, kind, vault, end, prices=None, sources=SOURCES,
                 forged=(), acceptors=None, tier="normal"):
        return self._evidence(
            self.evidence_set or self.system.oracle_set_id,
            "entry" if kind == "mint" else "roll_check", vault, end,
            prices, sources, forged, acceptors, tier=tier)

    def breaker_reference(self, vault, end, price, set_id=None):
        set_id = set_id or self.evidence_set or self.system.oracle_set_id
        return reference_evidence(
            set_id, vault, end, price,
            secrets=self.rosters[set_id]["secrets"])

    def settlement_reference(self, vault, end, price):
        return self.breaker_reference(
            vault, end, price,
            set_id=self.system.vault_record(vault)["oracle_set_id"])

    def settlement_evidence(self, vault, end, price=PRICE, set_id=None,
                            tier="normal", signers=None):
        # Default: the vault's birth roster, as its exits are bound.
        set_id = set_id or self.system.vault_record(vault)["oracle_set_id"]
        need = 6 if tier == "stress" else 5
        signers = signers or tuple(range(1, need + 1))
        return self._evidence(
            set_id, "settlement", vault, end,
            prices={i: price for i in signers},
            acceptors=signers, tier=tier)

    # -- rotation records --
    def mine(self, blocks):
        for _ in range(blocks):
            self.l1.add_block(timestamp=self._next_ts())

    @property
    def tip(self):
        return self.l1.blocks[-1]["header"]["height"]

    def certificate(self, new=SECOND, effective=None, continuity=(1, 2, 3, 4, 5),
                    acceptors=range(1, 8), seq=None, mutate=None,
                    signers=None):
        state = self.system.rotation_state()
        record = {
            "version": 1, "kind": "rotation_announce",
            "seq": self.system.next_seq if seq is None else seq,
            "genesis_fingerprint": self.system.genesis_fingerprint,
            "from_oracle_set_id": self.system.oracle_set_id,
            "epoch": state["epoch"],
            "new_tier_pubkeys": dict(new["tier"]),
            "new_oracle_identity_pubkeys": dict(new["identity"]),
            "audit_note_id": AUDIT_NOTE,
            "effective_block": self.tip + TIMELOCK
            if effective is None else effective}
        if mutate:
            mutate(record)
        digest = certificate_digest(record)
        outgoing = signers or self.rosters[self.system.oracle_set_id]
        record["continuity_signatures"] = {
            str(i): sign_rotation(outgoing["secrets"][i], digest)
            for i in continuity}
        record["successor_acceptances"] = {
            str(i): sign_rotation(new["secrets"][i], digest)
            for i in acceptors}
        return record

    def announce(self, new=SECOND, **kw):
        record = self.certificate(new, **kw)
        out = self.system.announce_rotation(record, self.l1.blocks)
        self.rosters[out["new_oracle_set_id"]] = new
        return out, record

    def activate(self, set_id=None, seq=None):
        pending = self.system.rotation_state()["pending_rotation"]
        return self.system.activate_rotation(
            {"version": 1, "kind": "rotation_activate",
             "seq": self.system.next_seq if seq is None else seq,
             "new_oracle_set_id": set_id or pending["new_oracle_set_id"]},
            self.l1.blocks)

    def cancel(self, certificate, set_id, continuity=(1, 2, 3, 4, 5)):
        state = self.system.rotation_state()
        digest = cancel_digest(
            self.system.genesis_fingerprint, self.system.oracle_set_id,
            state["epoch"], set_id,
            certificate_digest(certificate).hex())
        secrets = self.rosters[self.system.oracle_set_id]["secrets"]
        return self.system.cancel_rotation(
            {"version": 1, "kind": "rotation_cancel",
             "seq": self.system.next_seq, "new_oracle_set_id": set_id,
             "continuity_signatures": {
                 str(i): sign_rotation(secrets[i], digest)
                 for i in continuity}}, self.l1.blocks)

    def rotate(self, new=SECOND):
        out, record = self.announce(new)
        self.mine(record["effective_block"] - self.tip)
        return self.activate(), record

    def mint_under(self, set_id, **kw):
        """A whole birth record of another roster, evidence included."""
        self.evidence_set = set_id
        try:
            record, tx = self.prepare(set_id=set_id,
                                      seq=self.system.next_seq, **kw)
        finally:
            self.evidence_set = None
        return record, tx

    def fail_set(self):
        seq = self.system.state()["issuance"]["next_event_seq"]
        return self.system.record_oracle_set_failed("failed:test", seq)


class RuleAndCertificateTests(unittest.TestCase):
    def test_no_pinned_rule_rotates_nothing(self):
        w = RotationWorld(rule=None)
        with self.assertRaises(WiringRefused):
            w.announce()
        with self.assertRaises(WiringRefused):
            RotationWorld(rule="the_presenter_decides")

    def test_certificate_attacks_refused_whole(self):
        w = RotationWorld()
        w.mint()

        def refused(record):
            seq = w.system.next_seq
            with self.assertRaises(WiringRefused):
                w.system.announce_rotation(record, w.l1.blocks)
            self.assertEqual(w.system.next_seq, seq)     # nothing burned
            self.assertIsNone(
                w.system.rotation_state()["pending_rotation"])

        refused(w.certificate(continuity=(1, 2, 3, 4)))  # four of seven
        refused(w.certificate(signers=SECOND))           # wrong roster
        refused(w.certificate(acceptors=range(1, 7)))    # nobody holds 7
        refused(w.certificate(effective=w.tip + TIMELOCK - 1))
        refused(w.certificate(mutate=lambda r: r.update(epoch=1)))
        refused(w.certificate(mutate=lambda r: r.update(
            genesis_fingerprint="00" * 32)))
        refused(w.certificate(mutate=lambda r: r.update(
            audit_note_id="trust me")))
        refused(w.certificate(mutate=lambda r:
                              r["new_oracle_identity_pubkeys"].pop("7")))
        old_key = pubkey_from_secret(ORACLE_SECRETS[1]).hex()
        refused(w.certificate(mutate=lambda r: r[
            "new_oracle_identity_pubkeys"].update({"1": old_key})))
        judge_key = pubkey_from_secret(secret(21)).hex()
        refused(w.certificate(mutate=lambda r: r[
            "new_oracle_identity_pubkeys"].update({"1": judge_key})))
        refused(w.certificate(mutate=lambda r: r[
            "new_oracle_identity_pubkeys"].update(
                {"2": r["new_oracle_identity_pubkeys"]["1"]})))
        # One signature over a different effective block is no signature.
        record = w.certificate()
        record["effective_block"] += 1
        refused(record)
        out, _ = w.announce()                             # honest still works
        with self.assertRaises(WiringRefused):            # second pending
            w.system.announce_rotation(w.certificate(THIRD), w.l1.blocks)
        with self.assertRaises(WiringRefused):            # wrong set rides it
            w.activate(set_id="ab" * 32)
        self.assertEqual(out["announced_block"], w.tip)

    def test_cancel_burns_the_certificate_not_the_roster(self):
        w = RotationWorld()
        w.mint()
        out, record = w.announce()
        with self.assertRaises(WiringRefused):            # four cannot cancel
            w.cancel(record, out["new_oracle_set_id"], continuity=(1, 2, 3, 4))
        w.cancel(record, out["new_oracle_set_id"])
        replay = dict(record, seq=w.system.next_seq)
        with self.assertRaises(WiringRefused):            # burned digest
            w.system.announce_rotation(replay, w.l1.blocks)
        # The same roster under fresh signatures and a later block: fine.
        out2, record2 = w.announce(effective=w.tip + TIMELOCK + 5)
        self.assertEqual(out2["new_oracle_set_id"], out["new_oracle_set_id"])
        w.mine(record2["effective_block"] - w.tip)
        with self.assertRaises(WiringRefused):            # too late to cancel
            w.cancel(record2, out2["new_oracle_set_id"])
        w.activate()
        self.assertEqual(w.system.rotation_state()["epoch"], 1)
        with self.assertRaises(WiringRefused):            # replay after use
            w.system.announce_rotation(
                dict(record2, seq=w.system.next_seq), w.l1.blocks)


class FailedSetTests(unittest.TestCase):
    def test_failed_set_births_never_again_successor_does(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        w.fail_set()
        record, tx = w.mint_under(w.genesis_set, vault=2)
        with self.assertRaises(WiringRefused):            # failed: no birth
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        out, certificate = w.announce()
        new_set = out["new_oracle_set_id"]
        record, tx = w.mint_under(new_set, vault=2)
        with self.assertRaises(WiringRefused):            # pending issues nil
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        record, tx = w.mint_under(w.genesis_set, vault=3)
        with self.assertRaises(WiringRefused):            # failed, all timelock
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w.mine(certificate["effective_block"] - w.tip - 1)
        with self.assertRaises(WiringRefused):            # a block early
            w.activate()
        w.mine(1)
        switched = w.activate()
        self.assertEqual((switched["epoch"], switched["block_height"]),
                         (1, certificate["effective_block"]))
        self.assertEqual(w.system.state()["issuance"]["state"], "NORMAL")
        w.mint(vault=4, seq=w.system.next_seq)            # successor births
        self.assertEqual(w.system.vault_record(vault_id(4))["oracle_set_id"],
                         new_set)
        self.assertEqual(w.system.vault_record(vault_id(1))["oracle_set_id"],
                         w.genesis_set)
        record, tx = w.mint_under(w.genesis_set, vault=5)
        with self.assertRaises(WiringRefused):            # retired, for good
            w.system.mint(record, w.l1.blocks, w.proof(tx))

    def test_healthy_set_issues_until_the_switch(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        out, certificate = w.announce()
        w.mint(vault=2, seq=w.system.next_seq)            # notice, not pause
        record, tx = w.mint_under(out["new_oracle_set_id"], vault=3)
        with self.assertRaises(WiringRefused):            # never two at once
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w.mine(certificate["effective_block"] - w.tip)
        w.activate()
        w.mint(vault=3, seq=w.system.next_seq)

    def test_theft_halt_drops_the_pending_rotation(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        w.settle(vault=1)
        out, certificate = w.announce()
        seq = w.system.state()["issuance"]["next_event_seq"]
        w.system.record_adjudicated_theft(vault_id(1), "verdict:test",
                                          "cd" * 32, seq)
        w.mine(certificate["effective_block"] - w.tip)
        with self.assertRaises(WiringRefused):            # dropped, not paused
            w.activate(set_id=out["new_oracle_set_id"])
        with self.assertRaises(WiringRefused):            # no new transition
            w.system.announce_rotation(w.certificate(THIRD), w.l1.blocks)
        # Exits never waited on any of it.
        self.assertGreater(
            w.burn([{"who": USER, "cents": 10_000}])["payouts"][0]["sats"], 0)


class BooksSurviveTests(unittest.TestCase):
    def test_escrow_reservation_nullifiers_and_forced_exit_cross(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2, recipient=USER2)
        w.settle(vault=1)                                 # 1,000,000 sats in
        paid = w.burn([{"who": USER2, "cents": 10_000}])
        locked, _ = w.lock_exit(cents=60_000)
        anchor, request = w.anchor_and_request(locked["lock_id"])
        before = w.system.state()
        w.fail_set()
        out, certificate = w.announce()
        w.mine(certificate["effective_block"] - w.tip)
        w.activate()
        after = w.system.state()
        # Rotation moved nothing but the roster pointer and the sequence.
        self.assertEqual(after["satd_supply_cents"],
                         before["satd_supply_cents"])
        self.assertEqual(after["exits"], before["exits"])
        self.assertEqual(after["registry"], before["registry"])
        self.assertEqual(after["stake_coverage"], before["stake_coverage"])
        self.assertEqual(w.system.satd_balance(f"xonly:{USER2}"),
                         MINT - fee_for(MINT) - 10_000)
        with self.assertRaises(WiringRefused):            # nullifier survived
            w.burn([{"who": USER2, "cents": 10_000, "nonce": 0}])
        # The lock reserved under the dead set pays under the new one,
        # its window counted in the same blocks the timelock was.
        exits = w.system.exit_state()
        self.assertEqual(exits["reserved_cents"], 60_000)
        result = w.execute(locked["lock_id"], anchor, request)
        check_pool(self, exits["pool_sats"], exits["pool_claim_cents"],
                   [result["payout"]])
        self.assertEqual(paid["payouts"][0]["sats"]
                         + result["payout"]["sats"]
                         + w.system.exit_state()["pool_sats"],
                         1_000_000)                       # one pool, exact
        with self.assertRaises(WiringRefused):            # never twice
            w.execute(locked["lock_id"], anchor, request)

    def test_old_vault_prices_under_its_birth_roster_only(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        w.fail_set()
        w.rotate()
        w.mint(vault=2, seq=w.system.next_seq, recipient=USER2)
        settlement, tx = w.prepare_settlement(1)         # birth-roster proof
        wrong = dict(settlement)
        session, result, proposals, acceptances = w.settlement_evidence(
            vault_id(1), settlement["twap_end"],
            set_id=w.system.oracle_set_id)                # current roster
        wrong.update(session_id=session,
                     evidence_root=result.evidence_root,
                     proposals=proposals, acceptances=acceptances)
        seq = w.system.next_seq
        with self.assertRaises(WiringRefused):            # wrong set's price
            w.redeem_live([(wrong, tx)], cents=50_000)
        self.assertEqual(w.system.next_seq, seq)
        # Rotation in the middle of the story, FIFO unmoved: the oldest
        # vault is still the head, settled at its own roster's price.
        out, _ = w.redeem_live([(settlement, tx)], cents=50_000)
        self.assertEqual(out["settlements"][0]["vault_id"], vault_id(1))
        self.assertEqual(out["settlements"][0]["sats"], 1_000_000)
        check_pool(self, 1_000_000, MINT, out["payouts"])


class TwiceAndPersistenceTests(unittest.TestCase):
    def test_double_rotation_retires_in_order(self):
        w = RotationWorld()
        w.mint(vault=1, seq=1)
        first, _ = w.rotate(SECOND)
        second_set = first["new_oracle_set_id"]
        w.mint(vault=2, seq=w.system.next_seq)
        w.rotate(THIRD)                                   # SECOND signs it
        state = w.system.rotation_state()
        self.assertEqual(state["epoch"], 2)
        self.assertEqual(state["retired_oracle_set_ids"],
                         [w.genesis_set, second_set])
        self.assertEqual(len(state["rosters"]), 3)
        w.mint(vault=3, seq=w.system.next_seq)
        for retired, vault in ((w.genesis_set, 4), (second_set, 5)):
            record, tx = w.mint_under(retired, vault=vault)
            with self.assertRaises(WiringRefused):
                w.system.mint(record, w.l1.blocks, w.proof(tx))
        # Vault 1 still exits at the genesis roster's price, two
        # rotations later.
        out, _, _ = w.settle(vault=1)
        self.assertEqual(out["sats"], 1_000_000)

    def test_restart_edited_log_and_version_3_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = RotationWorld(path=path)
            w.mint(vault=1, seq=1)
            w.settle(vault=1)
            w.rotate()
            new_set = w.system.oracle_set_id
            w.system = WiredRotationEngine(
                path=path, rotation_rule=QUORUM_CONTINUITY,
                clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.oracle_set_id, new_set)
            self.assertEqual(w.system.rotation_state()["epoch"], 1)
            w.mint(vault=2, seq=w.system.next_seq)        # still the new set
            with self.assertRaises(WiringRefused):        # rule pin changed
                WiredRotationEngine(path=path, rotation_rule=None, **w.cfg)
            with open(path) as fh:
                envelope = json.load(fh)
            self.assertEqual(envelope["version"], 4)
            for edit in (
                    lambda s: s["rotation"]["log"][0].update(
                        announced_block=s["rotation"]["log"][0]
                        ["announced_block"] + 1),         # timelock shrunk
                    lambda s: s["rotation"]["rosters"][new_set][
                        "oracle_identity_pubkeys"].update(
                            {"1": "11" * 32}),            # a swapped key
                    lambda s: s["rotation"]["log"].pop()):  # switch erased
                broken = copy.deepcopy(envelope)
                edit(broken["state"])
                broken["checksum"] = hashlib.sha256(
                    canonical(broken["state"])).hexdigest()
                with open(path, "wb") as fh:
                    fh.write(canonical(broken))
                with self.assertRaises(WiringRefused):
                    WiredRotationEngine(path=path,
                                        rotation_rule=QUORUM_CONTINUITY,
                                        **w.cfg)
            # A version 3 store is one genesis roster, and loads as one.
            old_path = os.path.join(tmp, "v3.json")
            old = RotationWorld()
            old.system = WiredExitsEngine(path=old_path, clock=old.operator_clock, **old.cfg)
            old.mint(vault=1, seq=1)
            old.system = WiredRotationEngine(
                path=old_path, rotation_rule=QUORUM_CONTINUITY,
                clock=old.operator_clock, **old.cfg)
            self.assertEqual(old.system.rotation_state()["epoch"], 0)
            old.rotate()
            old.mint(vault=2, seq=old.system.next_seq)


if __name__ == "__main__":
    unittest.main()

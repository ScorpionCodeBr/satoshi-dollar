"""Guard-set rotation: mechanism only, adversarially.

Before this slice (reproduced 2026-12-18): rotating a guard's own
key was designed nowhere, and the gap was not abstract -- a
successor key opened the identical store and signed the identical
act and body a second time, because the statement digest folds in
the policy set id and the set had moved.  Now a successor set
stands only as a threshold-signed certificate over the exact
current set, the head witness applies it at the exact generation
it last saw and chains the rotation receipt between the head
receipts, and the decision memory is bridged across epochs.

Who chooses a successor, and recovery below quorum, are the
author's open decisions: the tests below prove below-quorum is
refused by name, not recovered.  Labelled test keys only; no
wall-clock assertions, SPEED.md carries the measurements.
"""

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import guard_policy as gp  # noqa: E402  (puts satd-oracle on the path)
import bip340  # noqa: E402
import emulation  # noqa: E402
import head_custody as hc  # noqa: E402
import guard_set_rotation as gsr  # noqa: E402

WORLD = emulation.TestWorld()
WITNESS = (777).to_bytes(32, "big")
NEW1 = (4242).to_bytes(32, "big")     # labelled test keys only
NEW1B = (4243).to_bytes(32, "big")
NEW2 = (4244).to_bytes(32, "big")
GENESIS = [k.hex() for k in WORLD.guard_xonly]


def _set_with(guard_id, secret, base=GENESIS):
    keys = list(base)
    keys[guard_id - 1] = bip340.pubkey_from_secret(secret).hex()
    return keys


def _certificate(boundary=1, *, epoch=1, current=GENESIS, new=None,
                 authorizers=(2, 3, 4, 5, 6), secrets=None,
                 successors=None, boundaries=None, at=200):
    """Guard 1 replaced by the other five: the lost-key shape."""
    pool = {**WORLD.guard_secrets, **(secrets or {})}
    return gsr.build_rotation(
        current, new or _set_with(1, NEW1, current),
        {1: boundary} if boundaries is None else boundaries,
        epoch=epoch, at=at,
        authorizer_secrets={i: pool[i] for i in authorizers},
        successor_secrets={1: NEW1} if successors is None else successors)


class _Refusals(unittest.TestCase):
    def refused(self, fragment, call, *args, **kwargs):
        with self.assertRaises(gp.GuardError) as caught:
            call(*args, **kwargs)
        self.assertIn(fragment, str(caught.exception))


class Chain(_Refusals):
    def test_threshold_certificate_and_the_exact_line(self):
        certificate = _certificate(boundary=3)
        sets = gsr.verify_rotation_chain(GENESIS, [certificate])
        self.assertEqual(len(sets), 2)
        self.assertEqual(sets[1][0],
                         bip340.pubkey_from_secret(NEW1).hex())
        self.assertEqual(sets[1][1:], GENESIS[1:])
        # Every generation exactly one owner: boundary the retiring
        # key's, boundary + 1 the successor's, no overlap, no gap.
        owners = [gsr.guard_key_at_generation(
            sets, [certificate], 1, g) for g in range(7)]
        self.assertEqual(owners, [GENESIS[0]] * 4 + [sets[1][0]] * 3)
        self.assertEqual(gsr.guard_key_at_generation(
            sets, [certificate], 2, 99), GENESIS[1])
        # Independent oracle: one authorization straight under
        # BIP 340, the digest rebuilt from the body by hand.
        body = {k: v for k, v in certificate.items()
                if k not in ("authorizations", "possessions")}
        digest = hashlib.sha256(
            b"SATD-GUARD-SET-ROTATION-v1\x00" + json.dumps(
                body, sort_keys=True,
                separators=(",", ":")).encode()).digest()
        entry = certificate["authorizations"][0]
        self.assertTrue(bip340.schnorr_verify(
            WORLD.guard_xonly[entry["guard_id"] - 1], digest,
            bytes.fromhex(entry["signature"])))
        # A second epoch, another seat, chains from the first.
        second = _certificate(
            epoch=2, current=sets[1], new=_set_with(2, NEW2, sets[1]),
            boundaries={2: 5}, successors={2: NEW2},
            authorizers=(1, 3, 4, 5, 6), secrets={1: NEW1})
        self.assertEqual(len(gsr.verify_rotation_chain(
            GENESIS, [certificate, second])), 3)

    def test_below_quorum_and_forged_threshold_refused_by_name(self):
        # Four current guards, however honest, install nobody:
        # recovery below quorum is the author's open decision.
        self.refused("below quorum", gsr.verify_rotation_chain,
                     GENESIS, [_certificate(authorizers=(2, 3, 4, 5))])
        # Five entries, one guard twice, is four guards.
        doubled = _certificate()
        doubled["authorizations"][4] = dict(
            doubled["authorizations"][0])
        self.refused("malformed authorizations",
                     gsr.verify_rotation_chain, GENESIS, [doubled])
        # Guard 2's secret wearing guard 3's seat.
        forged = _certificate(secrets={3: WORLD.guard_secrets[2]})
        self.refused("does not verify under the current set",
                     gsr.verify_rotation_chain, GENESIS, [forged])
        # A successor nobody proved they hold; a proof by another key.
        self.refused("exactly the changed guards",
                     gsr.verify_rotation_chain, GENESIS,
                     [_certificate(successors={})])
        self.refused("did not prove possession",
                     gsr.verify_rotation_chain, GENESIS,
                     [_certificate(successors={1: NEW1B})])
        # Edited after signing: the threshold signed another body.
        edited = _certificate()
        edited["boundaries"] = {"1": 999}
        self.refused("does not verify", gsr.verify_rotation_chain,
                     GENESIS, [edited])

    def test_replay_fork_rollback_gap_and_recycling(self):
        certificate = _certificate(boundary=3)
        rival = _certificate(boundary=3, new=_set_with(1, NEW1B),
                             successors={1: NEW1B})
        self.refused("replay, a fork or a rollback",
                     gsr.verify_rotation_chain, GENESIS,
                     [certificate, certificate])
        self.refused("replay, a fork or a rollback",
                     gsr.verify_rotation_chain, GENESIS,
                     [certificate, rival])
        self.refused("over a gap", gsr.verify_rotation_chain,
                     GENESIS, [_certificate(epoch=2)])
        # Right epoch, wrong set retired: a forked history.
        sets = gsr.verify_rotation_chain(GENESIS, [certificate])
        stale = _certificate(epoch=2, boundary=4)
        self.refused("not the current one", gsr.verify_rotation_chain,
                     GENESIS, [certificate, stale])
        # Back to the genesis key, duly signed by five: still a
        # rollback, refused because a changed key must be fresh.
        back = _certificate(
            epoch=2, current=sets[1], new=GENESIS, boundaries={1: 4},
            successors={1: WORLD.guard_secrets[1]},
            authorizers=(2, 3, 4, 5, 6))
        self.refused("already stood in an earlier set",
                     gsr.verify_rotation_chain, GENESIS,
                     [certificate, back])
        # A boundary handed back behind the earlier line.
        behind = _certificate(
            epoch=2, current=sets[1], new=_set_with(1, NEW1B, sets[1]),
            boundaries={1: 2}, successors={1: NEW1B})
        self.refused("never handed back", gsr.verify_rotation_chain,
                     GENESIS, [certificate, behind])
        self.refused("changes no key", gsr.verify_rotation_chain,
                     GENESIS, [_certificate(new=GENESIS, boundaries={},
                                            successors={})])
        self.refused("exactly the changed", gsr.verify_rotation_chain,
                     GENESIS, [_certificate(boundaries={})])

    def test_hostile_counts_refused_before_cryptography(self):
        certificate = _certificate()
        self.refused("at most 32", gsr.verify_rotation_chain, GENESIS,
                     [certificate] * 33)
        bloated = copy.deepcopy(certificate)
        bloated["authorizations"] = bloated["authorizations"] * 200
        self.refused("malformed authorizations",
                     gsr.verify_rotation_chain, GENESIS, [bloated])
        huge = copy.deepcopy(certificate)
        huge["boundaries"] = {"1": 10 ** 5000}
        self.refused("whole generation", gsr.verify_rotation_chain,
                     GENESIS, [huge])
        seated = copy.deepcopy(certificate)
        seated["new_set"] = GENESIS[:6] + [GENESIS[0]]
        self.refused("seven distinct", gsr.verify_rotation_chain,
                     GENESIS, [seated])
        self.assertEqual(gsr.MAX_SET_EPOCHS, 32)

    def test_statement_epochs_never_counted_together(self):
        certificate = _certificate()
        sets = gsr.verify_rotation_chain(GENESIS, [certificate])
        statement = {"act": "probe", "policy_set_id": "aa" * 32,
                     "body": {"probe": "x"}}
        old = bip340.schnorr_sign(
            WORLD.guard_secrets[1], gp.statement_digest(statement)).hex()
        # Historical verification stands; a new act at a retired
        # epoch, or the successor signing early, does not.
        gsr.verify_guard_signature(sets, 0, 1, statement, old,
                                   policy_set_id="aa" * 32)
        self.refused("retired set signs nothing new",
                     gsr.verify_guard_signature, sets, 0, 1, statement,
                     old, policy_set_id="aa" * 32, current_epoch=1)
        early = bip340.schnorr_sign(
            NEW1, gp.statement_digest(statement)).hex()
        self.refused("does not verify", gsr.verify_guard_signature,
                     sets, 0, 1, statement, early,
                     policy_set_id="aa" * 32)
        self.refused("another policy set id",
                     gsr.verify_guard_signature, sets, 1, 1, statement,
                     early, policy_set_id="bb" * 32)


class Custodied(_Refusals):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.path = self.root / "guard-1.json"
        self.custody = self.root / "off-disk" / "custody.json"

    def tearDown(self):
        self._tmp.cleanup()

    def custodian(self, guard_xonly=None, pinned=True):
        return hc.HeadCustodian(
            self.custody, 1, guard_xonly or WORLD.guard_xonly[0],
            WITNESS, guard_set=WORLD.guard_xonly if pinned else None)

    def node(self, custodian, secret=None, guards=None):
        return gp.GuardNode(
            1, secret or WORLD.guard_secrets[1], self.path,
            guard_xonly=guards or WORLD.guard_xonly,
            tier_pubkeys=WORLD.tier_pubkeys,
            chain_observer_xonly=WORLD.chain_observer,
            burn_observer_xonly=WORLD.burn_observer,
            head_custodian=custodian)

    def act(self, node, name, now):
        return node._run(name, now, lambda p: (
            {"probe": name}, lambda p: None))

    def test_rotation_at_the_witnessed_line_whole(self):
        custodian = self.custodian()
        node = self.node(custodian)
        node.enroll_head_custody(now=100)
        self.assertTrue(self.act(node, "probe_x", 101)["signed"])
        old_receipt = custodian.latest_receipt()
        self.assertEqual(custodian.latest_statement()["generation"], 1)
        # The successor cannot sign before the line moves: custody
        # witnesses another key, refused at construction.
        guards2 = (bip340.pubkey_from_secret(NEW1),) \
            + WORLD.guard_xonly[1:]
        self.refused("witnesses another guard", self.node, custodian,
                     secret=NEW1, guards=guards2)
        # Boundaries beside the witnessed head, both sides.
        self.refused("ahead of the witnessed head",
                     custodian.rotate_guard_set, _certificate(2), now=110)
        self.refused("behind the witnessed head",
                     custodian.rotate_guard_set, _certificate(0), now=110)
        certificate = _certificate(1)
        receipt = custodian.rotate_guard_set(certificate, now=111)
        self.assertEqual(custodian.set_epoch, 1)
        # Standalone: the receipt against the certificate and the
        # genesis witness key, and its place in the chain by hand.
        hc.verify_rotation_receipt(
            receipt, certificate,
            bip340.pubkey_from_secret(WITNESS).hex(), [])
        self.assertEqual(receipt["prev_chain_digest"], hashlib.sha256(
            gp._canonical(old_receipt)).hexdigest())
        self.assertTrue(bip340.schnorr_verify(
            bip340.pubkey_from_secret(WITNESS),
            gp._digest("SATD-GUARD-SET-ROTATION-RECEIPT-v1",
                       {k: v for k, v in receipt.items()
                        if k != "signature"}),
            bytes.fromhex(receipt["signature"])))
        self.refused("already applied", custodian.rotate_guard_set,
                     certificate, now=112)
        self.refused("replay, a fork or a rollback",
                     custodian.rotate_guard_set,
                     _certificate(1, new=_set_with(1, NEW1B),
                                  successors={1: NEW1B}), now=112)
        # The retiring process signs nothing new and does not even
        # advance the store its successor inherits.
        self.refused("retired key signs nothing new",
                     self.act, node, "probe_y", 113)
        # The successor opens the inherited store against the old
        # key's boundary head, and the reproduced double-signing is
        # now a named replay: same act, same body, earlier set.
        successor = self.node(custodian, secret=NEW1, guards=guards2)
        self.assertEqual(successor.external_head["guard_xonly"],
                         GENESIS[0])
        again = self.act(successor, "probe_x", 114)
        self.assertFalse(again["signed"])
        self.assertEqual(again["reason"], "replay_refused")
        # A fresh act signs, witnessed at boundary + 2 (the refusal
        # burned one generation), its receipt chained over the
        # rotation receipt, never beside it.
        fresh = self.act(successor, "probe_y", 115)
        self.assertTrue(fresh["signed"])
        self.assertTrue(bip340.schnorr_verify(
            bip340.pubkey_from_secret(NEW1),
            gp.statement_digest(fresh["statement"]),
            bytes.fromhex(fresh["signature"])))
        self.assertEqual(custodian.latest_receipt()["sequence"],
                         old_receipt["sequence"] + 2)
        self.assertNotEqual(custodian.latest_receipt()[
            "prev_receipt_digest"], hashlib.sha256(
                gp._canonical(old_receipt)).hexdigest())
        self.assertEqual(custodian.latest_statement()["guard_xonly"],
                         bip340.pubkey_from_secret(NEW1).hex())
        # Reopen whole from disk: chain, receipts and tip verified,
        # the old key no longer adopts the custody file.
        reopened = self.custodian(
            guard_xonly=bip340.pubkey_from_secret(NEW1))
        self.assertEqual(reopened.set_epoch, 1)
        self.assertEqual(reopened.guard_set_history()[-1], guards2)
        self.refused("another set epoch", self.custodian)

    def test_first_successor_head_stands_on_the_rotation_receipt(self):
        custodian = self.custodian()
        node = self.node(custodian)
        node.enroll_head_custody(now=100)
        receipt = custodian.rotate_guard_set(_certificate(0), now=101)
        guards2 = (bip340.pubkey_from_secret(NEW1),) \
            + WORLD.guard_xonly[1:]
        successor = self.node(custodian, secret=NEW1, guards=guards2)
        self.assertTrue(self.act(successor, "probe_x", 102)["signed"])
        self.assertEqual(
            custodian.latest_receipt()["prev_receipt_digest"],
            hashlib.sha256(gp._canonical(receipt)).hexdigest())
        self.assertEqual(custodian.latest_statement()["generation"], 1)

    def test_unpinned_unenrolled_and_edited_custody_refused(self):
        plain = self.custodian(pinned=False)
        self.refused("no genesis set pinned", plain.rotate_guard_set,
                     _certificate(0), now=100)
        self.custody.unlink()
        custodian = self.custodian()
        self.refused("never enrolled", custodian.rotate_guard_set,
                     _certificate(0), now=100)
        node = self.node(custodian)
        node.enroll_head_custody(now=100)
        custodian.rotate_guard_set(_certificate(0), now=101)
        # The custody file edited to drop the rotation: chain tip
        # and receipts no longer meet, refused whole at load.
        state = json.loads(self.custody.read_bytes())
        state["set_rotations"], state["set_rotation_receipts"] = [], []
        self.custody.write_bytes(gp._canonical(state))
        self.refused("chain tip does not meet", self.custodian)


if __name__ == "__main__":
    unittest.main()

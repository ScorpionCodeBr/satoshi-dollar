"""The unbuffered form retired at the guard: reachability, attacked.

Reproduced before the gate (2026-12-18): ``BufferedGuardNode``
inherits ``guard_policy.GuardNode``, so the policy guard carried all
six unbuffered acts as public methods, and the honest unbuffered
setup -- canonical 11,111,111 sats a side, no buffer field at all --
came back ``signed``, its BIP 340 signature verifying under the
pinned guard key, the unbuffered vault in durable state.  The funding
council had refused that form partly because "the guards will not
sign" it; at the guard, that was not yet true.

Now: every unbuffered act is refused by name at the signing
chokepoint (settlement intake at its own door), before the request
is read, on the policy node and on the bare base, over fresh state
and over a state file that approved an unbuffered vault before the
retirement, and flipping the legacy flag on a live instance reopens
nothing.  The historical proof still signs on
``LegacyUnbufferedGuardNode`` by that name, and no code outside the
labelled emulation constructs one.  Light on purpose: no bundle is
verified here; the buffered form's own tests prove it still signs.

Test keys only: no mainnet, no real funds, no token.
"""

import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent, _HERE.parent.parent / "coverage",
           _HERE.parent.parent / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_guard as bg  # noqa: E402
import emulation  # noqa: E402
import guard_policy as gp  # noqa: E402
import taproot_scripts  # noqa: E402

CREATED = emulation.CREATED
WORLD = emulation.TestWorld()
SETUP = WORLD.setup_request()          # the honest unbuffered setup
VAULT = SETUP["terms"]["vault_id"]
FUND_SCRIPT = taproot_scripts.p2tr_script(
    bip340.pubkey_from_secret((40).to_bytes(32, "big")))
RETIRED = "unbuffered_form_retired"


def _node(cls, path, **extra):
    return cls(1, WORLD.guard_secrets[1], path,
               guard_xonly=WORLD.guard_xonly,
               tier_pubkeys=WORLD.tier_pubkeys,
               chain_observer_xonly=WORLD.chain_observer,
               burn_observer_xonly=WORLD.burn_observer, **extra)


def policy_node(path):
    return _node(bg.BufferedGuardNode, path, fund_script=FUND_SCRIPT)


def every_unbuffered_act(node):
    """All six acts, empty requests: the gate fires before any read."""
    return {
        "setup_terms": node.setup_terms({}, now=CREATED),
        "setup_bundle": node.setup_bundle({}, now=CREATED),
        "refund_update": node.refund_update({}, now=CREATED),
        "cooperative_roll": node.cooperative_roll({}, now=CREATED),
        "escrow_distribution": node.escrow_distribution({}, now=CREATED),
        "observe_settlement": node.observe_settlement({}, now=CREATED),
    }


class RetiredAtTheGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="satd-retired-"))

    def test_the_reproduced_signature_no_longer_exists(self):
        # The exact request that came back signed before the gate.
        self.assertEqual(SETUP["terms"]["collateral_sats"], 11_111_111)
        self.assertNotIn("buffer_sats", SETUP)
        node = policy_node(self.tmp / "g.json")
        result = node.setup_terms(SETUP, now=CREATED)
        self.assertFalse(result["signed"])
        self.assertEqual(result["reason"], RETIRED)
        self.assertNotIn("signature", result)
        state = node.snapshot()
        self.assertEqual(state["vaults"], {})
        self.assertEqual(state["decisions"], {})
        self.assertEqual([r["reason"] for r in state["refusals"]],
                         [RETIRED])    # burned durably, like any refusal

    def test_all_six_acts_refused_on_policy_and_bare_base(self):
        self.assertEqual(gp.UNBUFFERED_ACTS, {
            "setup_terms", "setup_bundle", "refund_update",
            "cooperative_roll", "escrow_distribution",
            "observe_settlement"})
        for name, node in (("policy", policy_node(self.tmp / "p.json")),
                           ("base", _node(gp.GuardNode,
                                          self.tmp / "b.json"))):
            results = every_unbuffered_act(node)
            self.assertEqual(set(results), set(gp.UNBUFFERED_ACTS), name)
            for act, result in results.items():
                self.assertEqual(result["reason"], RETIRED, (name, act))
                self.assertFalse(result.get("signed", False), (name, act))
                self.assertFalse(result.get("accepted", False), (name, act))
            self.assertEqual(node.snapshot()["decisions"], {}, name)

    def test_pre_retirement_state_cannot_be_walked_forward(self):
        # A vault approved before the retirement, in the same file the
        # policy node then opens: no later act of either form runs.
        path = self.tmp / "old.json"
        legacy = _node(gp.LegacyUnbufferedGuardNode, path)
        signed = legacy.setup_terms(SETUP, now=CREATED)
        self.assertTrue(signed["signed"])          # the proof is intact
        self.assertTrue(bip340.schnorr_verify(
            WORLD.guard_xonly[0], gp.statement_digest(signed["statement"]),
            bytes.fromhex(signed["signature"])))
        node = policy_node(path)
        self.assertIn(VAULT, node.snapshot()["vaults"])
        for act, result in every_unbuffered_act(node).items():
            self.assertEqual(result["reason"], RETIRED, act)
        # And the buffered acts will not adopt it either: form mismatch,
        # not a conversion path.
        adopted = node.buffered_setup_bundle(
            {"vault_id": VAULT, "entries": [], "cet_txs": [],
             "funding_txid": "00" * 32, "funding_vout": 0}, now=CREATED)
        self.assertFalse(adopted["signed"])
        self.assertEqual(adopted["reason"], "vault_form_mismatch")
        self.assertEqual(len(node.snapshot()["decisions"]), 1)  # legacy's

    def test_flipping_the_flag_on_a_live_instance_reopens_nothing(self):
        node = policy_node(self.tmp / "f.json")
        node._legacy_unbuffered_proof = True
        result = node.setup_terms(SETUP, now=CREATED)
        self.assertFalse(result["signed"])
        self.assertEqual(result["reason"], RETIRED)
        self.assertIs(type(node)._legacy_unbuffered_proof, False)
        self.assertIs(gp.GuardNode._legacy_unbuffered_proof, False)

    def test_only_the_labelled_emulation_constructs_the_legacy_node(self):
        root = _HERE.parent.parent
        builders = sorted(
            str(p.relative_to(root)) for p in root.rglob("*.py")
            if "__pycache__" not in p.parts
            and "LegacyUnbufferedGuardNode(" in p.read_text()
            and "class LegacyUnbufferedGuardNode(" not in p.read_text())
        self.assertEqual(builders, ["guard/emulation.py"])


if __name__ == "__main__":
    unittest.main()

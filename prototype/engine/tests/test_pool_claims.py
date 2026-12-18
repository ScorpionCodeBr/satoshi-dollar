"""Pool claims: who a sentence pays, how much, and only once.

Measured 2026-12-18 before this existed: a seized vault recorded a
166,714,675-unit compensation pool, 3,334,293 units of bounty owed
to a bare name and 163,380,392 in reserve, no beneficiary was pinned
anywhere and no claim door existed at all -- the sentence accounted
for every unit and paid nobody.

The shape is the contract's (``TheftTribunal.sol``), not a new one:
beneficiaries and basis-point shares fixed at registration inside
the terms every judge signs, compensation pro-rata from the total
fixed at sentence time and floored, dust to the mutual reserve when
the last beneficiary has claimed, the bounty pulled by the
presenter.  A claim carries no amount, so the oracle below is the
only arithmetic in the room: shares restated with ``Fraction`` from
the sentence record, and conservation re-derived from the whole
state -- everything ever seized is a paid balance, a bounty still
owed, an unclaimed pool or the reserve, to the unit.  Labelled
emulation, engine accounting only, test keys.
"""
import copy
import inspect
import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import signed_intents  # noqa: E402
import verified_bonds as vb  # noqa: E402
from stake_coverage import CoverageRefused  # noqa: E402
from test_bond_seizure import (  # noqa: E402
    BEN_KEYS, BEN_NAMES, BEN_SECRETS, BENEFICIARIES, BOUNTY,
    COVERAGE_UNITS, JUDGES, PRESENTER, PRESENTER_SECRET, RESERVE,
    SECRETS, SEIZED, SHARES, World, chains)
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

CONTRACT = "tribunal-1"
STRANGER_SECRET = bytes([99]) * 32
STRANGER = signed_intents.account_for_secret(STRANGER_SECRET)


def share_of(total, name):
    """The independent oracle: one signed share, floored."""
    return int(Fraction(total * SHARES[name], 10_000))


def assert_conserved(case, ledger):
    """Every seized unit is somewhere named, re-derived whole."""
    state = ledger.stake_coverage_state()["verified"]
    seized = sum(r["seized_units"] for r in state["seizures"].values())
    case.assertEqual(
        seized,
        sum(state["tribunal_balances_units"].values())
        + sum(state["bounty_owed_units"].values())
        + sum(state["compensation_pools_units"].values())
        + state["reserve_units"])
    # Paid balances are exactly the recorded claims, nobody else's.
    paid = {}
    for claims in (state["compensation_claims"],
                   state["bounty_claims"]):
        for by_key in claims.values():
            for key, units in by_key.items():
                paid[key] = paid.get(key, 0) + units
    case.assertEqual({k: v for k, v in paid.items() if v},
                     state["tribunal_balances_units"])
    return state


def claim(w, vault_id, name, txid):
    return w.led.claim_tribunal_compensation(
        vault_id, BEN_KEYS[name],
        vb.sign_pool_claim(BEN_SECRETS[name], CONTRACT, "compensation",
                           vault_id, txid))


def bounty(w, vault_id, txid):
    return w.led.claim_tribunal_bounty(
        vault_id, PRESENTER,
        vb.sign_pool_claim(PRESENTER_SECRET, CONTRACT, "bounty",
                           vault_id, txid))


class Sentenced(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fresh = World()
        w = copy.deepcopy(cls.fresh)
        w.register("v1")
        w.register("v2")
        theft = w.spend("v1", "thieves")
        cls.txid1 = w.mine(theft)
        w.seize("v1", theft, cls.txid1)
        cls.base = w

    def setUp(self):
        self.w = copy.deepcopy(self.base)


class Registration(Sentenced):
    def test_beneficiaries_are_pinned_signed_and_exact(self):
        w = copy.deepcopy(self.fresh)
        txids = [chains.item_id(w.authorized("v1"))]
        for bad in ({},                                   # nobody
                    {BEN_KEYS["b1"]: 9_999},              # not 100%
                    {BEN_KEYS["b1"]: 10_001},
                    {**BENEFICIARIES, BEN_KEYS["b3"]: 0},  # empty share
                    {"alice": 10_000},                    # a name
                    {f"pk:{i:066x}": 1 for i in range(257)},
                    {BEN_KEYS["b1"]: True},
                    [(BEN_KEYS["b1"], 10_000)]):
            with self.assertRaises(TokenLedgerError):
                w.led.theft_registration_terms("v1", txids, bad,
                                               w.l1_blocks)
        terms = w.led.theft_registration_terms("v1", txids, BENEFICIARIES,
                                               w.l1_blocks)
        self.assertEqual(terms["beneficiaries_bps"],
                         dict(sorted(BENEFICIARIES.items())))
        sigs = {j: vb.sign_theft_registration(SECRETS[j], terms)
                for j in JUDGES}
        # Victims swapped after the judges signed: their consents
        # cover the set they saw, so nothing books.
        swapped = {**terms, "beneficiaries_bps": {STRANGER: 10_000}}
        before = w.led.to_dict()
        with self.assertRaises(TokenLedgerError):
            w.led.register_theft_tribunal_vault(swapped, sigs, w.l1_blocks)
        self.assertEqual(w.led.to_dict(), before)
        w.led.register_theft_tribunal_vault(terms, sigs, w.l1_blocks)
        # A bounty owed to a bare name is a debt nobody can collect.
        theft = w.spend("v1", "thieves")
        with self.assertRaisesRegex(TokenLedgerError, "pk: key"):
            w.seize("v1", theft, w.mine(theft), presenter="watchtower")


class Claims(Sentenced):
    def test_sentence_pays_everyone_once_under_the_halt(self):
        w = self.w
        # The seizure halted issuance terminally; claims are the
        # point of the sentence, so the halt stops births, not them.
        self.assertEqual(w.led.issuance_state()["state"],
                         "HALTED_ADJUDICATED_THEFT")
        self.assertEqual(
            [share_of(COVERAGE_UNITS, b) for b in BEN_NAMES],
            [100_028_805, 41_678_668, 25_007_201])   # hand arithmetic
        paid = {}
        for name in ("b2", "b1"):        # order is not a race
            rec = claim(w, "v1", name, self.txid1)
            paid[name] = rec["paid_units"]
            self.assertEqual(rec["paid_units"],
                             share_of(COVERAGE_UNITS, name))
            self.assertEqual(rec["dust_to_reserve_units"], 0)
            self.assertEqual(rec["shortfall_units"], 0)
            assert_conserved(self, w.led)
        # The same authenticated claim again: a no-op, not a second
        # payment and not a logged event.
        before = w.led.to_dict()
        again = claim(w, "v1", "b1", self.txid1)
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(again["paid_units"], paid["b1"])
        self.assertEqual(w.led.to_dict(), before)
        rec = bounty(w, "v1", self.txid1)
        self.assertEqual((rec["paid_units"], rec["balance_units"]),
                         (BOUNTY, BOUNTY))
        self.assertTrue(bounty(w, "v1", self.txid1)["idempotent_replay"])
        # The last beneficiary sends the floor dust to the reserve.
        rec = claim(w, "v1", "b3", self.txid1)
        self.assertEqual(rec["paid_units"], 25_007_201)
        self.assertEqual(rec["dust_to_reserve_units"], 1)
        self.assertEqual(rec["pool_unclaimed_units"], 0)
        state = assert_conserved(self, w.led)
        self.assertEqual(state["reserve_units"], RESERVE + 1)
        self.assertEqual(state["bounty_owed_units"], {})
        self.assertEqual(w.led.satd_supply(), 2_000_000)  # no SATD minted

        # The patient second theft: the reserve -- dust included --
        # pays what it can, the shortfall is stated, and shares
        # divide what was booked, never the coverage it could not.
        theft2 = w.spend("v2", "thieves")
        txid2 = w.mine(theft2)
        rec2 = w.seize("v2", theft2, txid2, seq=2)
        self.assertEqual((rec2["compensation_units"],
                          rec2["shortfall_units"], rec2["bounty_units"]),
                         (163_380_393, 3_334_282, 0))
        total = 0
        for name in BEN_NAMES:
            rec = claim(w, "v2", name, txid2)
            self.assertEqual(rec["paid_units"],
                             share_of(163_380_393, name))
            self.assertEqual(rec["shortfall_units"], 3_334_282)
            total += rec["paid_units"]
        self.assertEqual([share_of(163_380_393, b) for b in BEN_NAMES],
                         [98_028_235, 40_845_098, 24_507_058])
        self.assertEqual(total + rec["dust_to_reserve_units"], 163_380_393)
        self.assertEqual(rec["dust_to_reserve_units"], 2)
        state = assert_conserved(self, w.led)
        self.assertEqual(state["reserve_units"], 2)
        self.assertEqual(sum(state["tribunal_balances_units"].values()),
                         SEIZED - 2)
        # Balances accumulate across sentences, per key.
        self.assertEqual(state["tribunal_balances_units"][BEN_KEYS["b1"]],
                         100_028_805 + 98_028_235)
        self.assertTrue(w.led.audit())   # replay re-derives every payment

    def test_order_changes_nothing(self):
        results = []
        for order in (BEN_NAMES, list(reversed(BEN_NAMES))):
            w = copy.deepcopy(self.base)
            results.append({b: claim(w, "v1", b, self.txid1)["paid_units"]
                            for b in order})
            self.assertEqual(
                w.led.stake_coverage_state()["verified"]["reserve_units"],
                RESERVE + 1)
        self.assertEqual(results[0], results[1])

    def test_no_amount_is_claimable_because_none_is_carried(self):
        # Inflated and partial claims are not refused; the door has
        # no field for them.  The entitlement is re-derived whole.
        for fn in (TokenLedger.claim_tribunal_compensation,
                   TokenLedger.claim_tribunal_bounty,
                   vb.VerifiedStakeCoverage.claim_compensation,
                   vb.VerifiedStakeCoverage.claim_bounty,
                   vb.sign_pool_claim):
            self.assertFalse(
                [p for p in inspect.signature(fn).parameters
                 if "amount" in p or "units" in p or "share" in p], fn)
        # And the reserve has no claimant door at all.
        self.assertFalse(hasattr(self.w.led, "claim_tribunal_reserve"))

    def test_restart_resurrects_no_entitlement(self):
        w = self.w
        claim(w, "v1", "b1", self.txid1)
        bounty(w, "v1", self.txid1)
        restored = TokenLedger.from_dict(copy.deepcopy(w.led.to_dict()))
        self.assertEqual(restored.stake_coverage_state(),
                         w.led.stake_coverage_state())
        w.led = restored
        self.assertTrue(claim(w, "v1", "b1", self.txid1)
                        ["idempotent_replay"])
        self.assertTrue(bounty(w, "v1", self.txid1)["idempotent_replay"])
        for name in ("b2", "b3"):
            claim(w, "v1", name, self.txid1)
        state = assert_conserved(self, w.led)
        self.assertEqual(state["compensation_pools_units"], {"v1": 0})
        self.assertEqual(state["reserve_units"], RESERVE + 1)


class Refusals(Sentenced):
    def test_every_wrong_claim_refuses_whole(self):
        w = self.w
        theft2 = w.spend("v2", "thieves")
        txid2 = w.mine(theft2)
        # No sentence yet, however well signed.
        cases = {
            "no-sentence": lambda: claim(w, "v2", "b1", txid2),
            "unknown-vault": lambda: claim(w, "v9", "b1", self.txid1),
        }
        w.seize("v2", theft2, txid2, seq=2)
        sig = lambda secret, kind, vault, txid: vb.sign_pool_claim(  # noqa: E731
            secret, CONTRACT, kind, vault, txid)
        cases.update({
            # A stranger's own valid signature confers no share.
            "third-party": lambda: w.led.claim_tribunal_compensation(
                "v1", STRANGER,
                sig(STRANGER_SECRET, "compensation", "v1", self.txid1)),
            # The presenter's bounty is not a beneficiary share, and
            # a share is not the bounty.
            "presenter-as-victim": lambda: w.led.claim_tribunal_compensation(
                "v1", PRESENTER,
                sig(PRESENTER_SECRET, "compensation", "v1", self.txid1)),
            "victim-as-presenter": lambda: w.led.claim_tribunal_bounty(
                "v1", BEN_KEYS["b1"],
                sig(BEN_SECRETS["b1"], "bounty", "v1", self.txid1)),
            # Somebody else's signature under the beneficiary's key.
            "forged": lambda: w.led.claim_tribunal_compensation(
                "v1", BEN_KEYS["b1"],
                sig(BEN_SECRETS["b2"], "compensation", "v1", self.txid1)),
            # Cross-sentence, cross-vault and cross-kind replays.
            "v2-signature-on-v1": lambda: w.led.claim_tribunal_compensation(
                "v1", BEN_KEYS["b1"],
                sig(BEN_SECRETS["b1"], "compensation", "v2", txid2)),
            "v1-txid-on-v2": lambda: w.led.claim_tribunal_compensation(
                "v2", BEN_KEYS["b1"],
                sig(BEN_SECRETS["b1"], "compensation", "v2", self.txid1)),
            "compensation-sig-as-bounty": lambda: w.led.claim_tribunal_bounty(
                "v1", PRESENTER,
                sig(PRESENTER_SECRET, "compensation", "v1", self.txid1)),
            "other-contract": lambda: w.led.claim_tribunal_compensation(
                "v1", BEN_KEYS["b1"], vb.sign_pool_claim(
                    BEN_SECRETS["b1"], "tribunal-2", "compensation",
                    "v1", self.txid1)),
            # The reserve paid v2's victims; it owes no presenter.
            "zero-bounty": lambda: bounty(w, "v2", txid2),
            "bare-name": lambda: w.led.claim_tribunal_compensation(
                "v1", "alice", "00" * 64),
            "garbage-signature": lambda: w.led.claim_tribunal_compensation(
                "v1", BEN_KEYS["b1"], "not hex"),
        })
        # The two pre-sentence cases were built before v2 was judged;
        # run them on the world they were true of.
        early = copy.deepcopy(self.base)
        cases["no-sentence"] = lambda: claim(early, "v2", "b1", txid2)
        for name, fn in cases.items():
            with self.subTest(name=name):
                ledger = early.led if name == "no-sentence" else w.led
                before = ledger.to_dict()
                with self.assertRaises(TokenLedgerError):
                    fn()
                self.assertEqual(ledger.to_dict(), before)
        # Nothing above spent the real entitlements.
        self.assertEqual(claim(w, "v1", "b1", self.txid1)["paid_units"],
                         100_028_805)
        self.assertEqual(bounty(w, "v1", self.txid1)["paid_units"], BOUNTY)
        assert_conserved(self, w.led)

    def test_state_from_before_claims_invents_no_victim(self):
        # A gate serialized before beneficiaries existed: the pool
        # stands recorded, unclaimable by name, and a bounty owed to
        # a bare name stays unauthenticatable.
        data = self.w.led._coverage.to_dict()
        meta = data["verified"]
        del meta["theft_registrations"]["v1"]["beneficiaries_bps"]
        for key in ("compensation_claims", "bounty_claims",
                    "tribunal_balances_units"):
            del meta[key]
        meta["seizures"]["v1"]["presenter"] = "watchtower"
        meta["bounty_owed_units"] = {"watchtower": BOUNTY}
        gate = vb.VerifiedStakeCoverage.from_dict(data)
        with self.assertRaisesRegex(CoverageRefused, "unclaimable"):
            gate.claim_compensation(
                "v1", BEN_KEYS["b1"], vb.sign_pool_claim(
                    BEN_SECRETS["b1"], CONTRACT, "compensation", "v1",
                    self.txid1))
        with self.assertRaises(CoverageRefused):
            gate.claim_bounty(
                "v1", PRESENTER, vb.sign_pool_claim(
                    PRESENTER_SECRET, CONTRACT, "bounty", "v1", self.txid1))
        self.assertEqual(gate.compensation_pools_units["v1"],
                         COVERAGE_UNITS)
        self.assertEqual(gate.tribunal_balances_units, {})


class Edges(unittest.TestCase):
    """Arithmetic edges on injected sentence records; the proof path
    that books real sentences is the classes above."""

    def gate(self):
        gate = vb.VerifiedStakeCoverage(CONTRACT)
        gate.theft_registrations["v1"] = {"beneficiaries_bps": {
            BEN_KEYS["b1"]: 9_999, BEN_KEYS["b2"]: 1}}
        gate.theft_registrations["v2"] = {"beneficiaries_bps": {
            PRESENTER: 10_000}}
        for vault, txid, comp, bounty_units in (
                ("v1", "aa" * 32, 9_999, 7), ("v2", "bb" * 32, 5, 11)):
            gate.seizures[vault] = {
                "vault_id": vault, "theft_txid": txid,
                "presenter": PRESENTER, "compensation_units": comp,
                "shortfall_units": 1, "bounty_units": bounty_units,
                "seized_units": comp + bounty_units}
            gate.compensation_pools_units[vault] = comp
        gate.bounty_owed_units = {PRESENTER: 18}
        return gate

    def test_zero_share_sole_beneficiary_and_two_bounties(self):
        gate = self.gate()
        sign = vb.sign_pool_claim
        # 1 bp of 9,999 floors to nothing: claimed, paid zero, and
        # the dust still reaches the reserve at the end.
        rec = gate.claim_compensation("v1", BEN_KEYS["b2"], sign(
            BEN_SECRETS["b2"], CONTRACT, "compensation", "v1", "aa" * 32))
        self.assertEqual((rec["paid_units"], rec["balance_units"]), (0, 0))
        rec = gate.claim_compensation("v1", BEN_KEYS["b1"], sign(
            BEN_SECRETS["b1"], CONTRACT, "compensation", "v1", "aa" * 32))
        self.assertEqual((rec["paid_units"],
                          rec["dust_to_reserve_units"]), (9_998, 1))
        # The presenter may also be the sole pinned beneficiary --
        # the contract forbids neither -- and the two kinds and two
        # sentences stay separate debts.
        self.assertEqual(gate.claim_compensation(
            "v2", PRESENTER, sign(PRESENTER_SECRET, CONTRACT,
                                  "compensation", "v2", "bb" * 32)
        )["paid_units"], 5)
        self.assertEqual(gate.claim_bounty(
            "v2", PRESENTER, sign(PRESENTER_SECRET, CONTRACT, "bounty",
                                  "v2", "bb" * 32))["paid_units"], 11)
        self.assertEqual(gate.bounty_owed_units, {PRESENTER: 7})
        self.assertEqual(gate.claim_bounty(
            "v1", PRESENTER, sign(PRESENTER_SECRET, CONTRACT, "bounty",
                                  "v1", "aa" * 32))["balance_units"], 23)
        self.assertEqual(gate.bounty_owed_units, {})
        self.assertEqual(
            sum(r["seized_units"] for r in gate.seizures.values()),
            sum(gate.tribunal_balances_units.values())
            + sum(gate.compensation_pools_units.values())
            + gate.reserve_units)


    def test_sentence_without_registration_and_tiny_bounty_refuse(self):
        # Restored state can hold a sentence whose registration is
        # gone: a clean refusal, never a KeyError or an invented
        # victim.  And a seizure under 100 units floors the 1%
        # bounty to zero -- owed nothing, stated as such.
        gate = self.gate()
        del gate.theft_registrations["v1"]
        sign = vb.sign_pool_claim
        with self.assertRaisesRegex(CoverageRefused, "unclaimable"):
            gate.claim_compensation("v1", BEN_KEYS["b1"], sign(
                BEN_SECRETS["b1"], CONTRACT, "compensation", "v1",
                "aa" * 32))
        gate.seizures["v2"]["bounty_units"] = 0
        gate.seizures["v2"]["seized_units"] = 50
        with self.assertRaisesRegex(CoverageRefused, "owes no bounty"):
            gate.claim_bounty("v2", PRESENTER, sign(
                PRESENTER_SECRET, CONTRACT, "bounty", "v2", "bb" * 32))


if __name__ == "__main__":
    unittest.main()

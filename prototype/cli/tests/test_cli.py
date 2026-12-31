#!/usr/bin/env python3
"""WP4 + WP6 tests (PHASE1_PLAN.md WP4/WP6; DLC_ORACLE_SPEC.md
sections 2, 3, 4.2, 6.2, 7, 8).

Every number is a spec section 8 vector or a cross-check against
simulate.py. Standard library only; run with:

    python3 -m unittest discover -s tests -v

No network calls, no node, no funds. Funding uses the offline-fixture
mode, which is labelled as such everywhere it appears.
"""
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CLI_DIR = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CLI_DIR))
sys.path.insert(0, CLI_DIR)
sys.path.insert(0, os.path.join(REPO, "prototype", "satd-oracle"))
sys.path.insert(0, REPO)

import bip340  # noqa: E402
import ledger as ledger_mod  # noqa: E402
import oracle  # noqa: E402
import satd as satd_mod  # noqa: E402
import vault_address  # noqa: E402
import simulate  # noqa: E402

SECRET_1 = (1).to_bytes(32, "big")
SECRET_2 = (2).to_bytes(32, "big")
SECRET_3 = (3).to_bytes(32, "big")
USER_PK = bip340.compressed_pubkey(SECRET_1)
HP_PK = bip340.compressed_pubkey(SECRET_2)
ORACLE_PK = bip340.pubkey_from_secret(SECRET_3)
CREATED = 1_796_000_000
MINT_CENTS = 1_000_000      # $10,000
P0_CENTS = 9_000_000        # $90,000

# Spec section 8 rows: (P1 cents, user sats, hp sats).
SECTION_8_ROWS = [
    (8_100_000, 12_345_679, 9_876_543),    # -10%
    (9_900_000, 10_101_010, 12_121_212),   # +10%
    (4_500_000, 22_222_222, 0),            # -50% floor
    (18_000_000, 5_555_555, 16_666_667),   # +100% cap
    (11_700_000, 8_547_008, 13_675_214),   # +30%
]


def attestation(vault_id, price_cents, end=CREATED + 3600,
                attestation_type="settlement"):
    return oracle.build_attestation(
        oracle_secret=SECRET_3,
        oracle_set_id_hex=oracle.oracle_set_id(ORACLE_PK).hex(),
        vault_id_hex=vault_id,
        attestation_type=attestation_type,
        price_cents=price_cents,
        twap_start=end - 3600,
        twap_end=end,
        sources=["binance", "coinbase", "kraken", "bitstamp"],
    )


def maturity_attestation(vault_id, price_cents):
    return attestation(vault_id, price_cents, end=CREATED + 604_800,
                       attestation_type="maturity")


_fixture_counter = [0]


def active_vault(led, created_at=CREATED, p0_cents=P0_CENTS):
    # Funding txids are unique per vault (one tx backs one role in
    # one vault), so each helper vault gets fresh fixture ids.
    _fixture_counter[0] += 1
    n = _fixture_counter[0]
    vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=p0_cents,
                        created_at=created_at)
    led.fund(vault["vault_id"], user_txid=f"fixture-user-{n}",
             hp_txid=f"fixture-hp-{n}", user_confirmations=1,
             hp_confirmations=1, mode="offline-fixture", now=created_at)
    led.activate(vault["vault_id"], now=created_at)
    return led.status(vault["vault_id"])


def aged_signet_vault(led, created_at, activate=True):
    """A Signet vault whose funding (and activation) genuinely
    happened at `created_at`, in the past: the record is written
    exactly as fund()/activate() would have written it then.
    Live fund()/activate() now refuse a backdated rehearsal clock
    for Signet, so an aged vault can only enter a test as this
    historical record, never by backdating a live call."""
    vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=created_at)
    vid = vault["vault_id"]
    addr = vault["funding_address"]
    record = led.data["vaults"][vid]
    record["funding"] = {
        "mode": "signet", "user_txid": "ab" * 32,
        "hp_txid": "cd" * 32, "user_confirmations": 1,
        "hp_confirmations": 1, "funding_address": addr,
        "user_output": {"address": addr, "sats": 11_111_111,
                        "vout": 0, "unspent": True,
                        "block_time": created_at},
        "hp_output": {"address": addr, "sats": 11_111_111,
                      "vout": 1, "unspent": True,
                      "block_time": created_at},
    }
    record["state"] = "FUNDED"
    led.data["events"].append({
        "ts": created_at, "vault_id": vid, "from": "PROPOSED",
        "to": "FUNDED", "attestation": None,
        "txids": {"user_funding": "ab" * 32,
                  "hp_funding": "cd" * 32},
        "detail": {"mode": "signet", "funding_address": addr}})
    if activate:
        record["state"] = "ACTIVE"
        record["satd_minted_cents"] = MINT_CENTS - 1_000
        record["fees"] = [{"kind": "mint", "fee_cents": 1_000,
                           "to_insurance_fund_cents": 500}]
        led.data["insurance_fund_cents"] += 500
        led.data["events"].append({
            "ts": created_at, "vault_id": vid, "from": "FUNDED",
            "to": "ACTIVE", "attestation": None, "txids": {},
            "detail": {"mint_fee_cents": 1_000,
                       "funding_unspent": {"user": True,
                                           "hp": True}}})
    return vid


class TestLifecycle(unittest.TestCase):
    def test_propose_terms_match_spec_section_3(self):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        self.assertEqual(vault["state"], "PROPOSED")
        self.assertEqual(vault["collateral_sats_per_side"], 11_111_111)
        self.assertEqual(vault["total_sats"], 22_222_222)
        self.assertEqual(vault["maturity_at"], CREATED + 604_800)
        expected_id = oracle.vault_id(
            USER_PK, HP_PK, P0_CENTS, MINT_CENTS, CREATED).hex()
        self.assertEqual(vault["vault_id"], expected_id)

    def test_activate_mints_minus_fee_and_funds_insurance(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        self.assertEqual(vault["state"], "ACTIVE")
        # 0.10% of $10,000 = $10 fee; minted $9,990; 50% to the fund.
        self.assertEqual(vault["satd_minted_cents"], 999_000)
        self.assertEqual(led.data["insurance_fund_cents"], 500)

    def test_illegal_transitions_rejected(self):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        with self.assertRaises(ledger_mod.LedgerError):
            led.activate(vid)  # PROPOSED -> ACTIVE skips FUNDED
        att = attestation(vid, 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=CREATED + 3600)
        led.fund(vid, user_txid="fixture-u", hp_txid="fixture-h",
                 user_confirmations=1, hp_confirmations=1,
                 mode="offline-fixture", now=CREATED)
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vid, user_txid="fixture-u", hp_txid="fixture-h",
                     user_confirmations=1, hp_confirmations=1,
                     mode="offline-fixture", now=CREATED)  # FUNDED

    def test_funding_guards(self):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        base = dict(user_confirmations=1, hp_confirmations=1)
        with self.assertRaises(ledger_mod.LedgerError):  # unconfirmed
            led.fund(vid, user_txid="fixture-u", hp_txid="fixture-h",
                     user_confirmations=0, hp_confirmations=1,
                     mode="offline-fixture", now=CREATED)
        with self.assertRaises(ledger_mod.LedgerError):  # fake Signet id
            led.fund(vid, user_txid="ab" * 32, hp_txid="cd" * 32,
                     mode="offline-fixture", now=CREATED, **base)
        with self.assertRaises(ledger_mod.LedgerError):  # fixture as Signet
            led.fund(vid, user_txid="fixture-u", hp_txid="fixture-h",
                     mode="signet", now=CREATED, **base)
        self.assertEqual(led.status(vid)["state"], "PROPOSED")


class TestFundingBinding(unittest.TestCase):
    """Premise check 2026-12-12: funding was booked on a bare txid.

    The same txid could fund both sides and a second vault (minting
    twice against one lock), signet mode never checked the tx paid
    this vault, and identical/non-point keys proposed fine. These
    tests pin the guards; the address golden is cross-pinned in
    prototype/satd-vault/src/tx.rs for the same secret-1/2 keys.
    """

    GOLDEN_AGGREGATE = ("023b46d262d2f610e9038b44beabdfe97ab5a0feb898"
                        "70acc2264edfb7f63ec2ec")
    GOLDEN_ADDRESS = "tb1p405nwnnqu3gcl77xrxcde0vw26jc5ffae540a50cm6cffcxxstkqnrc39g"

    def propose(self, led, created_at=CREATED):
        return led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                           oracle_pubkey32=ORACLE_PK,
                           mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                           created_at=created_at)

    def test_propose_binds_funding_address(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        self.assertEqual(vault["funding_address"], self.GOLDEN_ADDRESS)
        self.assertEqual(vault["funding_aggregate_pubkey"],
                         self.GOLDEN_AGGREGATE)
        # Order-independent: swapped parties, same vault address.
        swapped = vault_address.funding_address(HP_PK, USER_PK)
        self.assertEqual(swapped["address"], self.GOLDEN_ADDRESS)
        self.assertEqual(led.status()["unbound_vaults"], [])
        self.assertEqual(led.status()["duplicate_txids"], [])

    def test_address_encoder_refuses_non_signet_shapes(self):
        # Network gate: the bech32m helper is the one place the
        # Python side turns a witness program into an address
        # string. It previously minted a mainnet "bc1p..." form
        # of a vault address, a version-0 program under bech32m
        # encoding (version 0 is bech32), and empty/short
        # programs -- all plausible-looking strings. Phase 1 is
        # Signet P2TR only.
        program = bytes(32)
        golden = vault_address.bech32m_segwit_address("tb", 1, program)
        self.assertTrue(golden.startswith("tb1p"))
        for hrp, version, prog in (
                ("bc", 1, program),      # mainnet
                ("bcrt", 1, program),    # regtest is Rust-side only
                ("tb", 0, bytes(20)),    # v0 is bech32, not bech32m
                ("tb", True, program),   # bool is not version 1
                ("tb", 1, b""),          # empty program
                ("tb", 1, bytes(31)),    # short program
                ("tb", 1, bytes(33)),    # long program
                ("tb", 1, "00" * 32)):   # hex text, not bytes
            with self.assertRaises(vault_address.VaultAddressError):
                vault_address.bech32m_segwit_address(hrp, version, prog)

    def test_propose_rejects_identical_and_non_point_keys(self):
        led = ledger_mod.Ledger()
        with self.assertRaises(ledger_mod.LedgerError):  # user == HP
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=USER_PK,
                        oracle_pubkey32=ORACLE_PK, mint_cents=MINT_CENTS,
                        p0_cents=P0_CENTS, created_at=CREATED)
        # The pre-2026-12-10 Rust HP_PK fixture: x is a non-residue.
        bad = bytes.fromhex(
            "02c6047f9441ed7d6d30459fe2a4b8bc7278221831933c760ea8fed2ba"
            "356d8f03")
        with self.assertRaises(ledger_mod.LedgerError):
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=bad,
                        oracle_pubkey32=ORACLE_PK, mint_cents=MINT_CENTS,
                        p0_cents=P0_CENTS, created_at=CREATED)
        with self.assertRaises(ledger_mod.LedgerError):  # oracle x bad
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=bad[1:], mint_cents=MINT_CENTS,
                        p0_cents=P0_CENTS, created_at=CREATED)
        self.assertEqual(led.status()["vaults"], [])

    def test_key_separation_is_by_x_coordinate(self):
        # Key-separation gate (premise check 2026-12-14): distinct
        # was judged by byte equality, so a negation pair (same x,
        # opposite parity prefix; secrets d and n-d) proposed as a
        # clean 2-of-2 -- one holder controls both MuSig2 halves
        # and both payout addresses coincide, since payout
        # derivation drops the prefix. An oracle key equal to a
        # party's x likewise let that party attest its own
        # settlement price. All three refuse at propose, and a
        # hand-edited record carrying either is flagged, not clean.
        led = ledger_mod.Ledger()
        negation = bytes([USER_PK[0] ^ 1]) + USER_PK[1:]
        self.assertEqual(vault_address.payout_address(negation),
                         vault_address.payout_address(USER_PK))
        with self.assertRaises(ledger_mod.LedgerError):  # negation
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=negation,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=CREATED)
        for party_pk in (USER_PK, HP_PK):  # oracle == party x
            with self.assertRaises(ledger_mod.LedgerError):
                led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=party_pk[1:],
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        self.assertEqual(led.status()["vaults"], [])
        vault = self.propose(led)
        record = led.data["vaults"][vault["vault_id"]]
        record["hp_pubkey"] = negation.hex()
        audit = led.status(vault["vault_id"])["audit"]
        self.assertFalse(audit["clean"])
        self.assertIn("terms_mismatch", audit["flags"])
        self.assertIn("party_pubkeys", led._terms_mismatches(record))
        record["hp_pubkey"] = HP_PK.hex()
        record["oracle_pubkey"] = USER_PK[1:].hex()
        record["oracle_set_id"] = oracle.oracle_set_id(
            USER_PK[1:]).hex()
        audit = led.status(vault["vault_id"])["audit"]
        self.assertFalse(audit["clean"])
        self.assertIn("terms_mismatch", audit["flags"])
        self.assertIn("oracle_pubkey", led._terms_mismatches(record))

    def test_funding_txid_uniqueness(self):
        led = ledger_mod.Ledger()
        v1 = self.propose(led)
        with self.assertRaises(ledger_mod.LedgerError):  # same both sides
            led.fund(v1["vault_id"], user_txid="fixture-same",
                     hp_txid="fixture-same", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture",
                     now=CREATED)
        led.fund(v1["vault_id"], user_txid="fixture-u1",
                 hp_txid="fixture-h1", user_confirmations=1,
                 hp_confirmations=1, mode="offline-fixture",
                 now=CREATED)
        v2 = self.propose(led, created_at=CREATED + 1)
        with self.assertRaises(ledger_mod.LedgerError):  # reuse across vaults
            led.fund(v2["vault_id"], user_txid="fixture-u1",
                     hp_txid="fixture-h2", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture",
                     now=CREATED + 1)
        self.assertEqual(led.status(v2["vault_id"])["state"], "PROPOSED")
        # A funding txid cannot reappear as a CET txid.
        led.activate(v1["vault_id"], now=CREATED)
        att = attestation(v1["vault_id"], 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(v1["vault_id"], att, ORACLE_PK,
                       now=CREATED + 3600, manual=True,
                       cet_txid="fixture-u1")
        self.assertEqual(led.status(v1["vault_id"])["state"], "ACTIVE")
        # Hand-edited duplicate state is flagged, not hidden.
        led.data["vaults"][v2["vault_id"]]["funding"] = {
            "mode": "offline-fixture", "user_txid": "fixture-u1",
            "hp_txid": "fixture-h9"}
        self.assertEqual(led.status()["duplicate_txids"], ["fixture-u1"])

    def test_signet_funding_needs_bound_output_evidence(self):
        led = ledger_mod.Ledger()
        # Live Signet funding books against wall time inside the
        # 24 h proposal window, so propose at wall time.
        vault = self.propose(led, created_at=int(time.time()))
        vid = vault["vault_id"]
        good_user = {"address": self.GOLDEN_ADDRESS,
                     "sats": 11_111_111, "vout": 0, "unspent": True,
                     "block_time": int(time.time())}
        good_hp = {"address": self.GOLDEN_ADDRESS,
                   "sats": 11_111_111, "vout": 1, "unspent": True,
                   "block_time": int(time.time())}
        base = dict(user_txid="ab" * 32, hp_txid="cd" * 32,
                    user_confirmations=1, hp_confirmations=1,
                    mode="signet")
        with self.assertRaises(ledger_mod.LedgerError):  # no evidence
            led.fund(vid, **base)
        with self.assertRaises(ledger_mod.LedgerError):  # wrong address
            led.fund(vid, user_funding_output={
                         "address": "tb1p" + "q" * 58,
                         "sats": 11_111_111, "vout": 0, "unspent": True,
                         "block_time": int(time.time())},
                     hp_funding_output=good_hp, **base)
        with self.assertRaises(ledger_mod.LedgerError):  # wrong amount
            led.fund(vid, user_funding_output=good_user,
                     hp_funding_output={**good_hp, "sats": 11_111_110},
                     **base)
        self.assertEqual(led.status(vid)["state"], "PROPOSED")
        funded = led.fund(vid, user_funding_output=good_user,
                          hp_funding_output=good_hp, **base)
        self.assertEqual(funded["funding"]["user_output"], good_user)
        self.assertEqual(funded["funding"]["funding_address"],
                         self.GOLDEN_ADDRESS)

    def test_spent_funding_output_refused(self):
        # Premise check 2026-12-13: funding evidence came from
        # getrawtransaction alone, which reports a funding tx
        # identically whether its vault output still sits locked
        # or was already spent (CET/refund confirmed, conflicting
        # spend), so fund() + activate() minted $9,990 against
        # collateral that had left the vault. The evidence must
        # now prove the output unspent, exactly.
        led = ledger_mod.Ledger()
        vault = self.propose(led, created_at=int(time.time()))
        vid = vault["vault_id"]
        good_user = {"address": self.GOLDEN_ADDRESS,
                     "sats": 11_111_111, "vout": 0, "unspent": True,
                     "block_time": int(time.time())}
        good_hp = {"address": self.GOLDEN_ADDRESS,
                   "sats": 11_111_111, "vout": 1, "unspent": True,
                   "block_time": int(time.time())}
        base = dict(user_txid="ab" * 32, hp_txid="cd" * 32,
                    user_confirmations=5, hp_confirmations=5,
                    mode="signet")
        for bad in ({**good_user, "unspent": False},
                    {k: v for k, v in good_user.items()
                     if k != "unspent"},
                    {**good_user, "unspent": 1},
                    {**good_user, "unspent": "true"},
                    {**good_user, "extra": True}):
            with self.assertRaises(ledger_mod.LedgerError):
                led.fund(vid, user_funding_output=bad,
                         hp_funding_output=good_hp, **base)
            self.assertEqual(led.status(vid)["state"], "PROPOSED")
        led.fund(vid, user_funding_output=good_user,
                 hp_funding_output=good_hp, **base)
        # Activation re-proves unspent at mint time: no proof, or
        # a spent side, mints nothing.
        for proof in (None, {"user": True, "hp": False},
                      {"user": True}, {"user": 1, "hp": 1}):
            with self.assertRaises(ledger_mod.LedgerError):
                led.activate(vid, funding_unspent=proof)
            self.assertEqual(led.status(vid)["state"], "FUNDED")
            self.assertEqual(
                led.status(vid)["satd_minted_cents"], 0)
        activated = led.activate(
            vid, funding_unspent={"user": True, "hp": True})
        self.assertEqual(activated["state"], "ACTIVE")
        self.assertEqual(
            led.status()["funding_mismatch_vaults"], [])
        self.assertEqual(
            led.status()["activation_mismatch_vaults"], [])
        # Editing the stored proof away is flagged, never clean.
        led.data["vaults"][vid]["funding"]["user_output"][
            "unspent"] = False
        self.assertEqual(
            led.status()["funding_mismatch_vaults"], [vid])

    def test_cli_funding_evidence_reads_unspent_from_node(self):
        # The CLI half of the gate: _signet_funding_evidence must
        # ask gettxout (mempool included) and refuse a spent
        # output before the ledger is touched.
        tx = {"confirmations": 3, "blocktime": int(time.time()),
              "vout": [
            {"n": 0, "value": 0.11111111,
             "scriptPubKey": {"address": self.GOLDEN_ADDRESS}}]}
        unspent = {"value": 0.11111111, "confirmations": 3,
                   "scriptPubKey": {
                       "address": self.GOLDEN_ADDRESS}}
        saved = (satd_mod._signet_tx, satd_mod._signet_tx_out)
        try:
            satd_mod._signet_tx = lambda txid, source="node": tx
            satd_mod._signet_tx_out = (
                lambda txid, vout, source="node": unspent)
            conf, evidence = satd_mod._signet_funding_evidence(
                "ab" * 32, self.GOLDEN_ADDRESS, 11_111_111)
            self.assertEqual(conf, 3)
            self.assertEqual(evidence["unspent"], True)
            satd_mod._signet_tx_out = lambda txid, vout, source="node": None
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_funding_evidence(
                    "ab" * 32, self.GOLDEN_ADDRESS, 11_111_111)
            # Reorg gate (premise check 2026-12-14): gettxout with
            # mempool inclusion still returns a reorged-out
            # funding output unspent, at 0 confirmations -- the
            # shape activate() re-reads before minting. It (and a
            # missing/bool confirmations field) must refuse, or
            # the mint books against a mempool lock.
            for conf in (0, True, None):
                out = dict(unspent)
                if conf is None:
                    del out["confirmations"]
                else:
                    out["confirmations"] = conf
                satd_mod._signet_tx_out = (
                    lambda txid, vout, source="node", _o=out: _o)
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=repr(conf)):
                    satd_mod._require_unspent(
                        "ab" * 32, 0, self.GOLDEN_ADDRESS, 11_111_111)
            satd_mod._signet_tx_out = (
                lambda txid, vout, source="node":
                dict(unspent, confirmations=1))
            satd_mod._require_unspent(
                "ab" * 32, 0, self.GOLDEN_ADDRESS, 11_111_111)
        finally:
            satd_mod._signet_tx, satd_mod._signet_tx_out = saved

    def test_tampered_funding_address_refused(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        led.data["vaults"][vault["vault_id"]]["funding_address"] = \
            "tb1p" + "q" * 58
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vault["vault_id"], user_txid="fixture-u",
                     hp_txid="fixture-h", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture",
                     now=CREATED)
        self.assertEqual(
            led.status(vault["vault_id"])["state"], "PROPOSED")

    def test_roll_funding_prevalidated_before_settling(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        funding = led.status(vault["vault_id"])["funding"]
        att = attestation(vault["vault_id"], 11_700_000)  # +30%
        with self.assertRaises(ledger_mod.LedgerError):
            led.roll(vault["vault_id"], att, ORACLE_PK,
                     now=CREATED + 3600,
                     new_funding=dict(
                         user_txid=funding["user_txid"],  # already booked
                         hp_txid="fixture-new-hp",
                         user_confirmations=1, hp_confirmations=1,
                         mode="offline-fixture"))
        # The old vault must not have settled on a refused roll.
        self.assertEqual(led.status(vault["vault_id"])["state"], "ACTIVE")

    def test_roll_successor_dry_run_before_settling(self):
        # Premise check 2026-12-13: pre-validation covered only
        # txid reuse and output address/amount, so each of these
        # failed inside fund()/propose() after the old vault had
        # settled -- successor PROPOSED or absent, SATD neither
        # rolled nor redeemable. Every refusal now leaves the old
        # vault ACTIVE and opens no successor.
        good = dict(user_txid="fixture-nu", hp_txid="fixture-nh",
                    user_confirmations=1, hp_confirmations=1,
                    mode="offline-fixture")
        variants = [
            dict(good, user_confirmations=0),
            dict(good, user_confirmations=True),
            dict(good, mode="bogus"),
            # A fixture vault never rolls into a claimed Signet
            # successor (and, by the same check, a Signet vault
            # never rolls into a fixture one minted on no lock).
            dict(good, mode="signet", user_txid="ab" * 32,
                 hp_txid="cd" * 32),
            dict(good, user_txid="nu", hp_txid="nh"),
            dict(user_txid="fixture-nu"),          # missing keys
            dict(good, now=CREATED),               # extra key
            dict(good, user_funding_output={
                "address": None, "sats": 8_547_008, "vout": -1}),
        ]
        for nf in variants:
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            if nf.get("user_funding_output"):
                nf["user_funding_output"]["address"] = \
                    vault["funding_address"]
            with self.assertRaises(ledger_mod.LedgerError, msg=str(nf)):
                led.roll(vault["vault_id"],
                         attestation(vault["vault_id"], 11_700_000),
                         ORACLE_PK, now=CREATED + 3600, new_funding=nf)
            self.assertEqual(
                led.status(vault["vault_id"])["state"], "ACTIVE")
            self.assertEqual(len(led.data["vaults"]), 1)
        # A non-integer top-up declaration was compared only after
        # the transitions (TypeError on a settled vault).
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        with self.assertRaises(ledger_mod.LedgerError):
            led.roll(vault["vault_id"],
                     attestation(vault["vault_id"], 6_300_000),
                     ORACLE_PK, now=CREATED + 3600,
                     hp_available_topup_sats="plenty")
        self.assertEqual(led.status(vault["vault_id"])["state"],
                         "ACTIVE")
        # Successor id collision: an identical-terms vault already
        # proposed at the roll second.
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                    oracle_pubkey32=ORACLE_PK, mint_cents=MINT_CENTS,
                    p0_cents=11_700_000, created_at=CREATED + 3600)
        with self.assertRaises(ledger_mod.LedgerError):
            led.roll(vault["vault_id"],
                     attestation(vault["vault_id"], 11_700_000),
                     ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vault["vault_id"])["state"],
                         "ACTIVE")
        self.assertEqual(len(led.data["vaults"]), 2)


class TestSettlement(unittest.TestCase):
    def test_section_8_rows_reproduce_exactly(self):
        for p1, user_sats, hp_sats in SECTION_8_ROWS:
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            att = maturity_attestation(vault["vault_id"], p1)
            settled, cet = led.settle(vault["vault_id"], att, ORACLE_PK,
                                      now=CREATED + 604_800)
            self.assertEqual(settled["state"], "SETTLED", f"P1={p1}")
            self.assertEqual(cet["user_sats"], user_sats, f"P1={p1}")
            self.assertEqual(cet["hp_sats"], hp_sats, f"P1={p1}")
            self.assertEqual(cet["user_sats"] + cet["hp_sats"], 22_222_222)
            # Cross-check against the float reference within 1 satoshi.
            ref = simulate.settle(10_000, 90_000, p1 / 100)
            self.assertLess(abs(cet["user_sats"] - ref["user_btc"] * 1e8), 1)

    def test_nearest_cet_quantizes_off_grid_price(self):
        # $100,000 is 111.11% of P0; nearest grid step is 111.00%
        # ($99,900), so the payout is the $99,900 split, not $100,000.
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = maturity_attestation(vault["vault_id"], 10_000_000)
        _, cet = led.settle(vault["vault_id"], att, ORACLE_PK,
                            now=CREATED + 604_800)
        self.assertEqual(cet["price_cents"], 9_990_000)
        user, hp = ledger_mod.settle_sats(MINT_CENTS, 22_222_222, 9_990_000)
        self.assertEqual((cet["user_sats"], cet["hp_sats"]), (user, hp))

    def test_payout_math_primitives_refuse_degenerate_inputs(self):
        # Premise check 2026-12-15: the ledger math helpers
        # divided by a zero price, and a negative price/notional
        # produced a split with a negative user share and an HP
        # share above the vault total (conservation held, so no
        # downstream check flagged it). They now refuse, mirroring
        # satd-vault cet.rs returning None at price 0.
        total = 22_222_222
        for fn in (
                lambda: ledger_mod.collateral_sats(MINT_CENTS, 0),
                lambda: ledger_mod.collateral_sats(-MINT_CENTS, P0_CENTS),
                lambda: ledger_mod.owed_sats(MINT_CENTS, 0),
                lambda: ledger_mod.settle_sats(MINT_CENTS, total, 0),
                lambda: ledger_mod.settle_sats(MINT_CENTS, total, -P0_CENTS),
                lambda: ledger_mod.settle_sats(-MINT_CENTS, total, P0_CENTS),
                lambda: ledger_mod.settle_sats(MINT_CENTS, -total, P0_CENTS),
                lambda: ledger_mod.fund_target_sats(MINT_CENTS, 0),
                lambda: ledger_mod.settle_sats(MINT_CENTS, total, True),
        ):
            with self.assertRaises(ValueError):
                fn()
        # No CET at a zero entry/settlement price (previously a
        # division by p0_cents when both were zero).
        self.assertIsNone(
            ledger_mod.cet_for_price(MINT_CENTS, 0, total, 0))
        self.assertIsNone(
            ledger_mod.cet_for_price(MINT_CENTS, P0_CENTS, total, 0))
        # Valid inputs are unchanged: the peg split and a one-cent
        # price clamping to the whole vault.
        self.assertEqual(
            ledger_mod.settle_sats(MINT_CENTS, total, P0_CENTS),
            (11_111_111, 11_111_111))
        self.assertEqual(
            ledger_mod.settle_sats(MINT_CENTS, total, 1), (total, 0))

    def test_bad_attestations_rejected_state_unchanged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        wrong_vault = attestation("00" * 32, 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, wrong_vault, ORACLE_PK, now=CREATED + 3600)
        tampered = attestation(vid, 9_900_000)
        tampered["price_usd_cents"] = 8_100_000  # signature no longer valid
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, tampered, ORACLE_PK, now=CREATED + 3600)
        out_of_range = attestation(vid, 4_499_999)  # one cent below floor
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, out_of_range, ORACLE_PK, now=CREATED + 3600)
        stale = attestation(vid, 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, stale, ORACLE_PK, now=CREATED + 3600 + 601)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_redeem_charges_fee_half_to_fund(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 9_900_000)
        settled, cet = led.redeem(vault["vault_id"], att, ORACLE_PK,
                                  now=CREATED + 3600)
        self.assertEqual(cet["user_sats"], 10_101_010)
        self.assertEqual(settled["settlement"]["redeem_fee_cents"], 1_000)
        # $5 from mint + $5 from redeem.
        self.assertEqual(led.data["insurance_fund_cents"], 1_000)

    def test_stability_fee_accrual(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        fee = led.accrue_stability_fee(vault["vault_id"], days=7,
                                 now=CREATED + 7 * 86_400)
        # simulate.py: $10,000 * 3% * 7/365 = $5.75 (575 cents, floored).
        self.assertAlmostEqual(simulate.stability_fee(10_000, 0.03, 7),
                               5.7534, places=4)
        self.assertEqual(fee, 575)
        # 20% of 575 = 115, on top of the $5 mint share.
        self.assertEqual(led.data["insurance_fund_cents"], 500 + 115)


class TestRoll(unittest.TestCase):
    def test_roll_up_30_percent_hp_withdraws(self):
        # Spec section 6.2 verified example: $90,000 -> $117,000.
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 11_700_000)
        old, new, detail = led.roll(
            vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600,
            new_funding=dict(user_txid="fixture-u2", hp_txid="fixture-h2",
                             user_confirmations=1, hp_confirmations=1,
                             mode="offline-fixture"))
        self.assertEqual(old["state"], "SETTLED")
        self.assertEqual(detail["cet"]["hp_sats"], 13_675_214)
        # Net of the agreed 212-sat CET fee, which the waterfall
        # takes from the HP share: the HP relocks from what the
        # CET pays it, so the withdrawal is the gross excess
        # minus the fee.
        self.assertEqual(detail["cet_hp_paid_sats"], 13_675_002)
        self.assertEqual(detail["cet_effective_fee_sats"], 212)
        self.assertEqual(detail["new_lock_sats_per_side"], 8_547_008)
        self.assertEqual(detail["hp_withdraw_sats"], 5_127_994)
        self.assertEqual(detail["hp_topup_sats"], 0)
        self.assertEqual(detail["roll_fee_cents"], 0)  # Q11.7 undecided
        self.assertEqual(new["state"], "ACTIVE")
        self.assertEqual(new["p0_cents"], 11_700_000)
        self.assertEqual(new["rolled_from"], vault["vault_id"])
        # simulate.py roll chain first leg: HP withdraws $6,000
        # before the on-chain CET fee; net of the 212-sat fee it
        # is $5,999.75.
        legs, _ = simulate.roll_chain(10_000, 90_000, [117_000])
        self.assertAlmostEqual(detail["hp_withdraw_sats"] / 1e8 * 117_000,
                               -legs[0]["topup_usd"] - 212 / 1e8 * 117_000,
                               delta=0.01)

    def test_roll_down_30_percent_hp_tops_up(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 6_300_000)
        old, new, detail = led.roll(vault["vault_id"], att, ORACLE_PK,
                                    now=CREATED + 3600)
        self.assertEqual(detail["cet"]["user_sats"], 15_873_015)
        self.assertEqual(detail["cet"]["hp_sats"], 6_349_207)
        self.assertEqual(detail["new_lock_sats_per_side"], 15_873_015)
        # $6,000 top-up at $63,000 (whitepaper section 6.4), plus
        # the 212-sat CET fee taken from the HP share: the HP
        # relocks from its net CET payout, not the gross split.
        self.assertEqual(detail["cet_hp_paid_sats"], 6_348_995)
        self.assertEqual(detail["hp_topup_sats"], 9_524_020)
        self.assertEqual(new["state"], "PROPOSED")  # no funding supplied

    def test_roll_fails_closed_when_hp_cannot_top_up(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 6_300_000)
        old, new, detail = led.roll(
            vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600,
            hp_available_topup_sats=9_524_019)  # one satoshi short
        self.assertIsNone(new)
        self.assertTrue(detail["fail_closed"])
        self.assertEqual(old["state"], "SETTLED")
        self.assertTrue(old["redeemable_immediately"])
        self.assertEqual(len(led.data["vaults"]), 1)

    def test_roll_topup_counts_cet_fee_from_hp_share(self):
        # Premise check 2026-12-14: the top-up was computed on
        # the gross CET split, so an HP declaring exactly the
        # recorded need (9,523,809) opened the successor while
        # still 212 sats short of the new lock -- the agreed CET
        # fee comes out of its share. The gross need now fails
        # closed; the net need (9,524,021) rolls.
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 6_300_000)
        old, new, detail = led.roll(
            vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600,
            hp_available_topup_sats=9_523_809)  # gross-split need
        self.assertIsNone(new)
        self.assertTrue(detail["fail_closed"])
        self.assertEqual(detail["hp_topup_sats"], 9_524_020)

        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 6_300_000)
        old, new, detail = led.roll(
            vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600,
            hp_available_topup_sats=9_524_020)  # net-of-fee need
        self.assertIsNotNone(new)
        self.assertEqual(detail["cet_user_paid_sats"], 15_873_015)
        self.assertEqual(detail["cet_hp_paid_sats"], 6_348_995)
        self.assertEqual(detail["cet_effective_fee_sats"], 212)
        # status() re-derives the same net detail, no mismatch.
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_full_cycle_settle_then_roll_then_settle(self):
        # WP4 acceptance cycle across vaults: propose -> fund ->
        # activate -> settle, and propose -> ... -> roll -> settle.
        led = ledger_mod.Ledger()
        v1 = active_vault(led)
        led.settle(v1["vault_id"], attestation(v1["vault_id"], 9_900_000),
                   ORACLE_PK, now=CREATED + 3600, manual=True)
        v2 = active_vault(led, created_at=CREATED + 7200)
        _, v3, _ = led.roll(
            v2["vault_id"],
            attestation(v2["vault_id"], 11_700_000, end=CREATED + 10_800),
            ORACLE_PK, now=CREATED + 10_800,
            new_funding=dict(user_txid="fixture-u3", hp_txid="fixture-h3",
                             user_confirmations=1, hp_confirmations=1,
                             mode="offline-fixture"))
        # Second leg of the spec roll chain: $117,000 -> $81,000.
        att = attestation(v3["vault_id"], 8_100_000, end=CREATED + 14_400)
        settled, cet = led.settle(v3["vault_id"], att, ORACLE_PK,
                                  now=CREATED + 14_400, manual=True)
        self.assertEqual(settled["state"], "SETTLED")
        self.assertEqual(cet["user_sats"] + cet["hp_sats"],
                         v3["total_sats"])
        states = [(e["from"], e["to"]) for e in led.data["events"]]
        for expected in [("PROPOSED", "FUNDED"), ("FUNDED", "ACTIVE"),
                         ("ACTIVE", "SETTLING"), ("SETTLING", "SETTLED"),
                         ("ACTIVE", "ROLLING"), ("ROLLING", "SETTLED")]:
            self.assertIn(expected, states)



class TestTriggerGate(unittest.TestCase):
    """Spec section 6.1: ACTIVE exits only at maturity, on the
    +/-30% roll trigger, or by user redemption. Premise check
    2026-12-13: none of it was enforced -- a routine hourly
    roll_check attestation settled a vault fee-free one hour after
    creation, and a +1% move rolled it on day zero."""

    def test_roll_check_cannot_settle_or_redeem(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        att = attestation(vid, 9_900_000, attestation_type="roll_check")
        for fn in (led.settle, led.redeem):
            with self.assertRaises(ledger_mod.LedgerError):
                fn(vid, att, ORACLE_PK, now=CREATED + 3600)
        with self.assertRaises(ledger_mod.LedgerError):  # +10%: no trigger
            led.roll(vid, att, ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_early_settle_refused_manual_labelled(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        att = attestation(vid, 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        settled, _ = led.settle(vid, att, ORACLE_PK,
                                now=CREATED + 3600, manual=True)
        self.assertEqual(settled["settlement"]["trigger"], "manual")
        # Manual settle is still fee-free; only redeem charges.
        self.assertEqual([f["kind"] for f in settled["fees"]], ["mint"])

    def test_maturity_settle_needs_maturity_type_and_time(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        early = attestation(vid, 9_900_000, attestation_type="maturity")
        with self.assertRaises(ledger_mod.LedgerError):  # type, no time
            led.settle(vid, early, ORACLE_PK, now=CREATED + 3600)
        at = CREATED + 604_800
        wrong_type = attestation(vid, 9_900_000, end=at)
        with self.assertRaises(ledger_mod.LedgerError):  # time, no type
            led.settle(vid, wrong_type, ORACLE_PK, now=at)
        settled, _ = led.settle(vid, maturity_attestation(vid, 9_900_000),
                                ORACLE_PK, now=at)
        self.assertEqual(settled["settlement"]["trigger"], "maturity")

    def test_redeem_anytime_settlement_type_only(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        mat = attestation(vid, 9_900_000, attestation_type="maturity")
        with self.assertRaises(ledger_mod.LedgerError):
            led.redeem(vid, mat, ORACLE_PK, now=CREATED + 3600)
        settled, _ = led.redeem(vid, attestation(vid, 9_900_000),
                                ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(settled["settlement"]["trigger"], "user_redeem")

    def test_roll_needs_trigger_maturity_or_manual_label(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        small = attestation(vid, 9_090_000)  # +1% on day zero
        with self.assertRaises(ledger_mod.LedgerError):
            led.roll(vid, small, ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        old, new, detail = led.roll(vid, small, ORACLE_PK,
                                    now=CREATED + 3600, manual=True)
        self.assertEqual(detail["trigger"], "manual")
        self.assertIsNotNone(new)

        led2 = ledger_mod.Ledger()
        vault2 = active_vault(led2)
        vid2 = vault2["vault_id"]
        check = attestation(vid2, 11_700_000,
                            attestation_type="roll_check")  # +30%
        _, _, detail2 = led2.roll(vid2, check, ORACLE_PK,
                                  now=CREATED + 3600)
        self.assertEqual(detail2["trigger"], "roll_trigger")

        # A manual roll under a roll_check attestation: the type
        # the live WP5 roll attested. Requiring settlement there
        # stranded its confirmed CET unbookable (2026-12-15).
        led4 = ledger_mod.Ledger()
        vault4 = active_vault(led4)
        vid4 = vault4["vault_id"]
        small_check = attestation(vid4, 9_090_000,
                                  attestation_type="roll_check")
        with self.assertRaises(ledger_mod.LedgerError):
            led4.roll(vid4, small_check, ORACLE_PK,
                      now=CREATED + 3600)
        old4, new4, detail4 = led4.roll(
            vid4, small_check, ORACLE_PK,
            now=CREATED + 3600, manual=True)
        self.assertEqual(detail4["trigger"], "manual")
        self.assertIsNotNone(new4)
        self.assertEqual(
            led4.status()["settlement_mismatch_vaults"], [])

        led3 = ledger_mod.Ledger()
        vault3 = active_vault(led3)
        vid3 = vault3["vault_id"]
        at = CREATED + 604_800
        stale_check = attestation(vid3, 9_900_000, end=at,
                                  attestation_type="roll_check")
        with self.assertRaises(ledger_mod.LedgerError):
            led3.roll(vid3, stale_check, ORACLE_PK, now=at)
        _, _, detail3 = led3.roll(
            vid3, maturity_attestation(vid3, 9_900_000),
            ORACLE_PK, now=at)
        self.assertEqual(detail3["trigger"], "maturity")

class TestPersistenceAndCli(unittest.TestCase):
    def test_ledger_persists_and_reloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            led = ledger_mod.Ledger(path)
            vault = active_vault(led)
            reloaded = ledger_mod.Ledger(path)
            self.assertEqual(reloaded.status(vault["vault_id"])["state"],
                             "ACTIVE")
            self.assertEqual(reloaded.data["insurance_fund_cents"], 500)
            self.assertTrue(reloaded.data["events"])

    def test_malformed_ledger_file_refused_at_load(self):
        # Premise check 2026-12-13: plain json.load crashed on a
        # non-object file (AttributeError), loaded a file missing
        # "vaults" and crashed status() (KeyError), operated a
        # version-999 file as version 1, and silently kept the
        # last of two "vaults" objects. Every malformed shape is
        # now a LedgerError at load; the pre-WP6 writer shape
        # (no WP6 trio) still loads.
        base = ('"version": 1, "vaults": {}, "events": [], '
                '"insurance_fund_cents": 0')
        wp6 = (', "insurance_fund_sats": 0, '
               '"insurance_fund_seeds": [], "haircuts": []')
        refused = [
            "[1, 2, 3]",                                   # non-object
            '{"version": 1, "events": [], '
            '"insurance_fund_cents": 0}',                  # no vaults
            '{"version": 999, "vaults": {}, "events": [], '
            '"insurance_fund_cents": 0}',                  # version
            '{"version": true, "vaults": {}, "events": [], '
            '"insurance_fund_cents": 0}',                  # true == 1
            "{" + base + ', "vaults": {}}',                # duplicate
            "{" + base + wp6 + ', "backdoor": true}',      # unknown
            "{" + base + ', "insurance_fund_sats": 0}',    # partial WP6
            "{" + base + ', "insurance_fund_sats": NaN, '
            '"insurance_fund_seeds": [], "haircuts": []}',
            # Float-overflow number: valid JSON syntax, parses
            # to inf past parse_constant (premise 2026-12-14).
            '{"version": 1, "vaults": {}, "events": [], '
            '"insurance_fund_cents": 1e999}',
            '{"version": 1, "vaults": [], "events": [], '
            '"insurance_fund_cents": 0}',                  # vaults list
            "not json at all",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            for text in refused:
                with open(path, "w") as f:
                    f.write(text)
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=text):
                    ledger_mod.Ledger(path)
            # Pre-WP6 shape and current shape both load clean.
            for text in ("{" + base + "}", "{" + base + wp6 + "}"):
                with open(path, "w") as f:
                    f.write(text)
                led = ledger_mod.Ledger(path)
                self.assertEqual(led.status()["vaults"], [])
                self.assertEqual(led.data["insurance_fund_sats"], 0)

    def test_cli_refused_ledger_file_is_clean_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            with open(path, "w") as f:
                f.write('{"version": 1, "vaults": {"hidden": {}}, '
                        '"vaults": {}, "events": [], '
                        '"insurance_fund_cents": 0}')
            proc = subprocess.run(
                [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                 "--ledger", path, "status"],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("rejected:", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_malformed_attestation_file_refused(self):
        # Duplicate keys loaded last-wins: a file showing one
        # price and settling at another. Non-object crashed.
        refused = [
            '{"price_usd_cents": 1, "price_usd_cents": 9000000}',
            '{"attestation": {"price_usd_cents": 1, '
            '"price_usd_cents": 9000000}}',
            '{"attestation": [1, 2]}',
            "[1, 2]",
            '{"price_usd_cents": NaN}',
            '{"price_usd_cents": 1e999}',
            "not json at all",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "att.json")
            for text in refused:
                with open(path, "w") as f:
                    f.write(text)
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=text):
                    satd_mod._load_attestation(path)
            with open(path, "w") as f:
                json.dump({"attestation": {"price_usd_cents": 5},
                           "note": "wrapper"}, f)
            self.assertEqual(satd_mod._load_attestation(path),
                             {"price_usd_cents": 5})
            # attest-outcome evidence (the WP5 settlement path)
            # nests the price attestation under
            # "price_attestation"; it must unwrap identically,
            # or settle refuses the wrapper after the nonce burn.
            with open(path, "w") as f:
                json.dump({"announcement": {},
                           "outcome_attestation": {},
                           "price_attestation":
                               {"price_usd_cents": 5},
                           "note": "outcome evidence"}, f)
            self.assertEqual(satd_mod._load_attestation(path),
                             {"price_usd_cents": 5})
            for wrapper in (
                    {"attestation": {"price_usd_cents": 5},
                     "price_attestation": {"price_usd_cents": 6}},
                    {"price_attestation": None}):
                with open(path, "w") as f:
                    json.dump(wrapper, f)
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=str(wrapper)):
                    satd_mod._load_attestation(path)

    def test_cli_offline_fixture_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")

            def run(*argv):
                proc = subprocess.run(
                    [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                     "--ledger", ledger_path, *argv],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            vault = run("propose", "--user-pubkey", USER_PK.hex(),
                        "--hp-pubkey", HP_PK.hex(),
                        "--oracle-pubkey", ORACLE_PK.hex(),
                        "--created-at", str(CREATED))
            vid = vault["vault_id"]
            run("fund", vid, "--user-txid", "fixture-u",
                "--hp-txid", "fixture-h", "--mode", "offline-fixture",
                "--now", str(CREATED))
            run("activate", vid, "--now", str(CREATED))
            att_path = os.path.join(tmp, "att.json")
            with open(att_path, "w") as f:
                json.dump(attestation(vid, 9_900_000), f)
            out = run("settle", vid, "--attestation", att_path,
                      "--oracle-pubkey", ORACLE_PK.hex(),
                      "--now", str(CREATED + 3600), "--manual",
                      "--cet-txid", "fixture-cet")
            self.assertEqual(out["vault"]["settlement"]["trigger"],
                             "manual")
            self.assertEqual(out["cet"]["user_sats"], 10_101_010)
            status = run("status")
            self.assertEqual(status["vaults"][0]["state"], "SETTLED")
            self.assertEqual(status["insurance_fund_cents"], 500)

    def test_cli_accrue_stability_fee(self):
        # Premise check 2026-12-14: accrue_stability_fee existed
        # only as a library call -- satd.py had no command for it,
        # so the operator could not book the stability fee (or
        # its 20% insurance-fund share) through the CLI at all.
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")

            def run(*argv, expect=0):
                proc = subprocess.run(
                    [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                     "--ledger", ledger_path, *argv],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, expect, proc.stderr)
                return proc

            vault = json.loads(run(
                "propose", "--user-pubkey", USER_PK.hex(),
                "--hp-pubkey", HP_PK.hex(),
                "--oracle-pubkey", ORACLE_PK.hex(),
                "--created-at", str(CREATED)).stdout)
            vid = vault["vault_id"]
            run("fund", vid, "--user-txid", "fixture-u",
                "--hp-txid", "fixture-h", "--mode", "offline-fixture",
                "--now", str(CREATED))
            run("activate", vid, "--now", str(CREATED))
            out = json.loads(run(
                "accrue-stability-fee", vid, "--days", "7",
                "--now", str(CREATED + 7 * 86_400)).stdout)
            # Same vector as test_stability_fee_accrual: 575 cents,
            # 115 to the fund on top of the 500 mint share.
            self.assertEqual(out["stability_fee_cents"], 575)
            self.assertEqual(out["insurance_fund_cents"], 615)
            # The same elapsed period cannot accrue twice, and a
            # zero-day accrual is refused; both leave state intact.
            for days, now in (("7", CREATED + 7 * 86_400),
                              ("0", CREATED + 7 * 86_400),
                              ("1", CREATED + 7 * 86_400)):
                proc = run("accrue-stability-fee", vid,
                           "--days", days, "--now", str(now),
                           expect=1)
                self.assertIn("rejected:", proc.stderr)
            status = json.loads(run("status").stdout)
            self.assertEqual(status["insurance_fund_cents"], 615)
            with open(ledger_path) as f:
                record = json.load(f)["vaults"][vid]
            fees = [f for f in record["fees"]
                    if f["kind"] == "stability"]
            self.assertEqual(len(fees), 1)
            self.assertEqual(fees[0]["days"], 7)
            self.assertEqual(fees[0]["accrued_from"], CREATED)
            self.assertEqual(fees[0]["accrued_through"],
                             CREATED + 7 * 86_400)


# WP6 gap-crash rows (PHASE1_PLAN.md WP6; spec section 7): one $10,000
# Shortfall/remaining include the 212-sat agreed CET fee: the user
# receives the floor payout 22,222,222 - 212, not the gross total.
# vault at $90,000, fund seeded at the 10.5% BTC target for that vault
# (1,166,667 sats). Amounts are 1/1000 of the $10,000,000-supply rows
# in simulate.py; the percentages are identical.
GAP_ROWS = [
    # P1 cents, owed, shortfall, fund paid, remaining, haircut_bps (ceil)
    (4_275_000, 23_391_812, 1_169_802, 1_166_667, 3_135, 2),      # $42,750
    (4_000_000, 25_000_000, 2_777_990, 1_166_667, 1_611_323, 645),  # $40,000
    (3_000_000, 33_333_333, 11_111_323, 1_166_667, 9_944_656, 2_984),  # $30,000
]


class TestGapDefault(unittest.TestCase):
    def test_fund_target_matches_simulate(self):
        self.assertEqual(
            ledger_mod.fund_target_sats(MINT_CENTS, P0_CENTS), 1_166_667)
        # 10.5% of $10,000,000 supply at $90,000 = 11.67 BTC (spec s.7).
        self.assertEqual(
            ledger_mod.fund_target_sats(1_000_000_000, P0_CENTS),
            1_166_666_667)
        self.assertAlmostEqual(
            simulate.fund_target_btc(10_000_000, 0.105, 90_000),
            1_166_666_667 / 1e8, places=8)

    def test_gap_rows_match_simulate(self):
        for p1, owed, shortfall, paid, remaining, bps in GAP_ROWS:
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            led.seed_insurance_fund_sats(
                ledger_mod.fund_target_sats(MINT_CENTS, P0_CENTS),
                note="WP6 demo seed, 10.5% target")
            att = attestation(vault["vault_id"], p1,
                              attestation_type="default")
            defaulted, detail = led.gap_default(
                vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600)
            self.assertEqual(defaulted["state"], "DEFAULTED", f"P1={p1}")
            self.assertEqual(detail["owed_sats"], owed, f"P1={p1}")
            self.assertEqual(detail["shortfall_sats"], shortfall, f"P1={p1}")
            self.assertEqual(detail["fund_paid_sats"], paid, f"P1={p1}")
            self.assertEqual(detail["remaining_shortfall_sats"], remaining,
                             f"P1={p1}")
            self.assertEqual(detail["haircut_bps"], bps, f"P1={p1}")
            self.assertEqual(detail["hp_sats"], 0)
            self.assertEqual(detail["user_sats"], 22_222_222 - 212 + paid)
            self.assertEqual(led.data["insurance_fund_sats"], 0)
            self.assertEqual(led.data["haircuts"][0]["haircut_bps"], bps)
            # Cross-check the USD split against simulate.py on the
            # $10,000,000-supply ledger (1000x this vault), within a
            # cent per vault of integer-satoshi rounding.
            ref_paid, ref_remaining, ref_haircut = \
                simulate.apply_insurance_fund_btc(
                    10_000_000,
                    simulate.fund_target_btc(10_000_000, 0.105, 90_000),
                    p1 / 100,
                    simulate.shortfall(10_000_000, 90_000, p1 / 100))
            self.assertAlmostEqual(paid / 1e8 * (p1 / 100),
                                   ref_paid / 1000, delta=0.01)
            # Remaining includes the 212-sat agreed CET fee the
            # user bears at the floor, which simulate.py's
            # gross-share split does not model (212 sats is
            # $0.09-$0.06 at these prices).
            self.assertAlmostEqual(remaining / 1e8 * (p1 / 100),
                                   ref_remaining / 1000, delta=0.10)
            self.assertAlmostEqual(
                remaining / 1e8 * (p1 / 100) / 10_000, ref_haircut,
                delta=0.0001)

    def test_gap_guards_state_unchanged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.seed_insurance_fund_sats(1_166_667, note="demo")
        # A settlement attestation cannot default the vault, even
        # below the floor.
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vid, attestation(vid, 4_275_000), ORACLE_PK,
                            now=CREATED + 3600)
        # A default attestation at/above the floor is not a gap.
        for p1 in (4_500_000, 9_900_000):
            with self.assertRaises(ledger_mod.LedgerError):
                led.gap_default(
                    vid, attestation(vid, p1, attestation_type="default"),
                    ORACLE_PK, now=CREATED + 3600)
        # Tampered default attestation: signature no longer valid.
        tampered = attestation(vid, 4_275_000, attestation_type="default")
        tampered["price_usd_cents"] = 3_000_000
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vid, tampered, ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertEqual(led.data["insurance_fund_sats"], 1_166_667)
        self.assertEqual(led.data["haircuts"], [])

    def test_empty_fund_full_haircut_recorded(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = attestation(vault["vault_id"], 4_275_000,
                          attestation_type="default")
        defaulted, detail = led.gap_default(
            vault["vault_id"], att, ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(defaulted["state"], "DEFAULTED")
        self.assertEqual(detail["fund_paid_sats"], 0)
        self.assertEqual(detail["remaining_shortfall_sats"], 1_169_802)
        # $500 on $10,000 = 5.00% = 500 bps (ceil of 500.0001...).
        self.assertEqual(detail["haircut_bps"], 501)
        self.assertEqual(led.status()["haircuts"][0]["haircut_bps"], 501)

    def test_cli_seed_fund_and_gap_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")

            def run(*argv):
                proc = subprocess.run(
                    [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                     "--ledger", ledger_path, *argv],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            vault = run("propose", "--user-pubkey", USER_PK.hex(),
                        "--hp-pubkey", HP_PK.hex(),
                        "--oracle-pubkey", ORACLE_PK.hex(),
                        "--created-at", str(CREATED))
            vid = vault["vault_id"]
            run("fund", vid, "--user-txid", "fixture-u",
                "--hp-txid", "fixture-h", "--mode", "offline-fixture",
                "--now", str(CREATED))
            run("activate", vid, "--now", str(CREATED))
            seeded = run("seed-fund", "--sats", "1166667",
                         "--note", "WP6 demo seed")
            self.assertEqual(seeded["insurance_fund_sats"], 1_166_667)
            att_path = os.path.join(tmp, "att.json")
            with open(att_path, "w") as f:
                json.dump(attestation(vid, 4_000_000,
                                      attestation_type="default"), f)
            out = run("gap-default", vid, "--attestation", att_path,
                      "--oracle-pubkey", ORACLE_PK.hex(),
                      "--now", str(CREATED + 3600))
            self.assertEqual(out["vault"]["state"], "DEFAULTED")
            self.assertEqual(out["detail"]["haircut_bps"], 645)
            status = run("status")
            self.assertEqual(status["insurance_fund_sats"], 0)
            self.assertEqual(status["haircuts"][0]["haircut_bps"], 645)


class TestOraclePinning(unittest.TestCase):
    """The signer must be the oracle key bound at propose time.

    oracle_set_id is only a field inside the signed JSON, so before
    this guard a fresh key could copy the vault's set id, sign a fake
    price, pass its own pubkey in, and pin itself (premise check
    2026-12-12: forged settlement at the floor was accepted).
    """

    EVIL_PK = bip340.pubkey_from_secret((99).to_bytes(32, "big"))

    def forged(self, vault, price_cents, attestation_type="settlement"):
        kw = dict(oracle_set_id_hex=vault["oracle_set_id"],
                  vault_id_hex=vault["vault_id"],
                  attestation_type=attestation_type,
                  price_cents=price_cents,
                  twap_start=CREATED, twap_end=CREATED + 3600,
                  sources=["binance", "coinbase", "kraken", "bitstamp"])
        kw["oracle_" + "secret"] = (99).to_bytes(32, "big")
        return oracle.build_attestation(**kw)

    def test_fresh_signer_settlement_refused_state_unchanged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        att = self.forged(vault, 4_500_000)  # floor: user takes all
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vault["vault_id"], att, self.EVIL_PK,
                       now=CREATED + 3600)
        self.assertEqual(led.status(vault["vault_id"])["state"], "ACTIVE")
        self.assertEqual(led.status()["oracle_unpinned_vaults"], [])

    def test_fresh_signer_gap_default_refused_fund_untouched(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        led.seed_insurance_fund_sats(1_166_667, note="demo")
        att = self.forged(vault, 4_000_000, attestation_type="default")
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vault["vault_id"], att, self.EVIL_PK,
                            now=CREATED + 3600)
        self.assertEqual(led.status(vault["vault_id"])["state"], "ACTIVE")
        self.assertEqual(led.status()["insurance_fund_sats"], 1_166_667)

    def test_tampered_pin_refused_and_flagged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        # Hand-edited record: stored key no longer hashes to the set id.
        led.data["vaults"][vault["vault_id"]]["oracle_pubkey"] = \
            self.EVIL_PK.hex()
        att = attestation(vault["vault_id"], 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vault["vault_id"], att, ORACLE_PK,
                       now=CREATED + 3600)
        self.assertEqual(led.status()["oracle_unpinned_vaults"],
                         [vault["vault_id"]])


class TestCetEvidence(unittest.TestCase):
    """Premise check 2026-12-12: settlement booked a bare txid.

    Funding evidence was bound to the vault address, but a
    Signet-funded vault settled against any well-formed --cet-txid
    (reproduced: 'ef'*32 accepted, vault SETTLED) or none at all --
    redeem fee charged, insurance fund drawable, roll successor
    opened -- with nothing proving the CET spent the two funding
    outpoints or paid the section 8 split to the parties. Now the
    funding mode decides: signet vaults need node-read CET evidence,
    fixture vaults accept only fixture- CET ids.
    """

    USER_PAYOUT = ("tb1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6"
                   "lm87hf5ssk79hv2")
    HP_PAYOUT = ("tb1pet7ep3czdu9k4wvdlz2fp5p8x2yp7t6ttyqg2c6cmh0"
                 "lgeuu9lasvfnc28")

    def signet_active(self, led, created_at=None):
        # Signet vaults verify against wall time (rehearsal clocks
        # are fixture-only), so signet tests run on a wall clock:
        # created an hour ago, attestations end at self.wall.
        self.wall = int(time.time())
        if created_at is None:
            created_at = self.wall - 3600
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=created_at)
        addr = vault["funding_address"]
        led.fund(vault["vault_id"], user_txid="ab" * 32,
                 hp_txid="cd" * 32, user_confirmations=1,
                 hp_confirmations=1, mode="signet",
                 user_funding_output={"address": addr,
                                      "sats": 11_111_111, "vout": 0,
                                      "unspent": True,
                                      "block_time": created_at + 60},
                 hp_funding_output={"address": addr,
                                    "sats": 11_111_111, "vout": 1,
                                    "unspent": True,
                                    "block_time": created_at + 60},
                 now=self.wall)
        led.activate(vault["vault_id"], now=self.wall,
                     funding_unspent={"user": True, "hp": True})
        return led.status(vault["vault_id"])

    def evidence(self, user_sats, hp_paid, confirmations=1):
        outputs = [{"address": self.USER_PAYOUT, "sats": user_sats}]
        if hp_paid is not None:
            outputs.append({"address": self.HP_PAYOUT,
                            "sats": hp_paid})
        return {
            "confirmations": confirmations,
            "inputs": [{"txid": "ab" * 32, "vout": 0},
                       {"txid": "cd" * 32, "vout": 1}],
            "outputs": outputs,
        }

    def test_payout_addresses_golden(self):
        # Cross-pinned in satd-vault tx.rs (scriptPubKey hex).
        self.assertEqual(vault_address.payout_address(USER_PK),
                         self.USER_PAYOUT)
        self.assertEqual(vault_address.payout_address(HP_PK),
                         self.HP_PAYOUT)
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        self.assertEqual(vault["user_payout_address"], self.USER_PAYOUT)
        self.assertEqual(vault["hp_payout_address"], self.HP_PAYOUT)

    def test_signet_settle_needs_bound_cet_evidence(self):
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        vid = vault["vault_id"]
        att = attestation(vid, 9_900_000, end=self.wall)  # +10%: 10,101,010/12,121,212
        good = self.evidence(10_101_010, 12_121_212 - 212)
        bad_variants = [
            dict(),                                   # no CET at all
            dict(cet_txid="ef" * 32),                 # bare bogus txid
            dict(cet_txid="fixture-cet"),             # fixture id
            dict(cet_txid="ef" * 32,
                 cet_evidence=self.evidence(10_101_010, 12_121_000,
                                            confirmations=0)),
            dict(cet_txid="ef" * 32, cet_evidence={
                **good, "inputs": [{"txid": "ab" * 32, "vout": 0},
                                   {"txid": "cd" * 32, "vout": 2}]}),
            dict(cet_txid="ef" * 32,
                 cet_evidence=self.evidence(10_101_011, 12_121_000)),
            dict(cet_txid="ef" * 32,
                 cet_evidence=self.evidence(10_101_010, 12_121_213)),
            dict(cet_txid="ef" * 32, cet_evidence={
                **good, "outputs": good["outputs"] + [
                    {"address": "tb1p" + "q" * 58, "sats": 1}]}),
        ]
        for kwargs in bad_variants:
            with self.assertRaises(ledger_mod.LedgerError):
                led.settle(vid, att, ORACLE_PK, now=self.wall,
                           manual=True, **kwargs)
            self.assertEqual(led.status(vid)["state"], "ACTIVE")
        settled, cet = led.settle(vid, att, ORACLE_PK,
                                  now=self.wall, manual=True,
                                  cet_txid="ef" * 32,
                                  cet_evidence=good)
        self.assertEqual(settled["state"], "SETTLED")
        evidence = settled["settlement"]["cet_evidence"]
        self.assertEqual(evidence["fee_sats"], 212)
        self.assertEqual(evidence["user_paid_sats"], 10_101_010)
        self.assertEqual(
            led.status()["settled_without_cet_evidence_vaults"], [])

    def test_signet_floor_settle_waterfall_evidence(self):
        # Floor step (-50%, $45,000): HP share 0, so the waterfall
        # takes the fee from the user's share and omits the HP
        # output. That CET relays; the old zero-fee/zero-output
        # shape never could. Evidence must match the waterfall
        # exactly -- user paid in full with no HP output would
        # imply a zero fee, and a split taking the fee from the
        # user while the HP share could carry it is no pre-signed
        # CET at all.
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        vid = vault["vault_id"]
        att = attestation(vid, 4_500_000, end=self.wall)
        settled, _ = led.settle(
            vid, att, ORACLE_PK, now=self.wall, manual=True,
            cet_txid="ef" * 32,
            cet_evidence=self.evidence(22_222_222 - 212, None))
        self.assertEqual(settled["state"], "SETTLED")
        evidence = settled["settlement"]["cet_evidence"]
        self.assertEqual(evidence["fee_sats"], 212)
        self.assertEqual(evidence["user_paid_sats"], 22_222_010)
        self.assertEqual(evidence["hp_paid_sats"], 0)

        led2 = ledger_mod.Ledger()
        vault2 = self.signet_active(led2)
        att2 = attestation(vault2["vault_id"], 9_900_000, end=self.wall)  # +10%
        with self.assertRaises(ledger_mod.LedgerError):
            # Fee taken from the user while the HP share is ample.
            led2.settle(vault2["vault_id"], att2, ORACLE_PK,
                        now=self.wall, manual=True,
                        cet_txid="ef" * 32,
                        cet_evidence=self.evidence(10_101_010 - 212,
                                                   12_121_212))
        self.assertEqual(led2.status(vault2["vault_id"])["state"],
                         "ACTIVE")

    def test_cet_evidence_fee_must_be_the_agreed_fee(self):
        # Premise check 2026-12-13: the implied evidence fee was
        # only required non-negative, so a spend paying the user
        # 331 sats and burning 22,221,891 as "miner fee" settled
        # clean at +10%, a zero-fee spend settled too, and a gap
        # default booked a 645 bps haircut while the user received
        # ~5% of the 25,000,000 sats owed. The agreed exit fees are
        # now recorded at propose time (defaults: 212-sat CET,
        # 106/side refund) and evidence must carry exactly them.
        for user_paid, hp_paid in (
                (331, None),                    # burn almost all
                (10_101_010, 12_121_212),       # zero fee
                (10_101_010, 12_121_212 - 213),  # one sat over
                (10_101_010, 12_121_212 - 211)):  # one sat under
            led = ledger_mod.Ledger()
            vault = self.signet_active(led)
            vid = vault["vault_id"]
            self.assertEqual(vault["cet_fee_sats"], 212)
            self.assertEqual(vault["refund_fee_per_side_sats"], 106)
            att = attestation(vid, 9_900_000, end=self.wall)
            with self.assertRaises(ledger_mod.LedgerError):
                led.settle(vid, att, ORACLE_PK, now=self.wall,
                           manual=True, cet_txid="ef" * 32,
                           cet_evidence=self.evidence(user_paid,
                                                      hp_paid))
            self.assertEqual(led.status(vid)["state"], "ACTIVE")
        # Gap default with a burning floor CET: refused, fund whole.
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        vid = vault["vault_id"]
        led.seed_insurance_fund_sats(1_166_667, note="demo")
        att = attestation(vid, 4_000_000, end=self.wall,
                          attestation_type="default")
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vid, att, ORACLE_PK, now=self.wall,
                            cet_txid="ef" * 32,
                            cet_evidence=self.evidence(331, None))
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertEqual(led.status()["insurance_fund_sats"],
                         1_166_667)
        self.assertEqual(led.data["haircuts"], [])
        # A hand-edited agreed fee is flagged, and a settled record
        # whose evidence fee no longer matches it is flagged too.
        led2 = ledger_mod.Ledger()
        vault2 = self.signet_active(led2)
        vid2 = vault2["vault_id"]
        att2 = attestation(vid2, 9_900_000, end=self.wall)
        led2.settle(vid2, att2, ORACLE_PK, now=self.wall, manual=True,
                    cet_txid="ef" * 32,
                    cet_evidence=self.evidence(10_101_010,
                                               12_121_212 - 212))
        self.assertEqual(
            led2.status()["settlement_mismatch_vaults"], [])
        led2.data["vaults"][vid2]["cet_fee_sats"] = 22_222_222
        self.assertIn(vid2,
                      led2.status()["settlement_mismatch_vaults"])
        self.assertIn(vid2, led2.status()["terms_mismatch_vaults"])
        # A hand-edited below-relay-floor fee is likewise flagged,
        # never settled against as an agreed fee.
        led2.data["vaults"][vid2]["cet_fee_sats"] = 1
        self.assertIn(vid2, led2.status()["terms_mismatch_vaults"])
        # Propose refuses dead or dust-leaving agreed fees. A
        # merely nonzero fee is dead too (premise check
        # 2026-12-14: a 1-sat CET fee passed every gate): the
        # floors are the 212 vB signed exits at 1 sat/vB.
        for kwargs in ({"cet_fee_sats": 0},
                       {"cet_fee_sats": 1},
                       {"cet_fee_sats": 211},
                       {"refund_fee_per_side_sats": 0},
                       {"refund_fee_per_side_sats": 1},
                       {"refund_fee_per_side_sats": 105},
                       {"cet_fee_sats": 22_222_222},
                       {"refund_fee_per_side_sats": 11_111_111},
                       {"cet_fee_sats": True}):
            with self.assertRaises(ledger_mod.LedgerError):
                ledger_mod.Ledger().propose(
                    user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                    oracle_pubkey32=ORACLE_PK, mint_cents=MINT_CENTS,
                    p0_cents=P0_CENTS, created_at=CREATED, **kwargs)

    def test_fixture_vault_rejects_signet_looking_cet(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        att = attestation(vid, 9_900_000)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=CREATED + 3600,
                       manual=True, cet_txid="ef" * 32)
        funding = led.status(vid)["funding"]
        wrong = {
            "confirmations": 1,
            "inputs": [{"txid": funding["user_txid"], "vout": 0},
                       {"txid": funding["hp_txid"], "vout": 0}],
            "outputs": [{"address": self.USER_PAYOUT, "sats": 1},
                        {"address": self.HP_PAYOUT, "sats": 1}],
        }
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=CREATED + 3600,
                       manual=True, cet_txid="fixture-cet",
                       cet_evidence=wrong)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        settled, _ = led.settle(vid, att, ORACLE_PK,
                                now=CREATED + 3600, manual=True,
                                cet_txid="fixture-cet")
        self.assertEqual(settled["state"], "SETTLED")
        self.assertIsNone(settled["settlement"]["cet_evidence"])

    def test_signet_gap_default_and_roll_need_cet_evidence(self):
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        vid = vault["vault_id"]
        led.seed_insurance_fund_sats(1_166_667, note="demo")
        att = attestation(vid, 4_000_000, end=self.wall,
                          attestation_type="default")
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vid, att, ORACLE_PK, now=self.wall,
                            cet_txid="ef" * 32)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertEqual(led.status()["insurance_fund_sats"], 1_166_667)
        # Floor CET: user takes the whole total, no HP output.
        defaulted, _ = led.gap_default(
            vid, att, ORACLE_PK, now=self.wall,
            cet_txid="ef" * 32,
            cet_evidence=self.evidence(22_222_222 - 212, None))
        self.assertEqual(defaulted["state"], "DEFAULTED")

        led2 = ledger_mod.Ledger()
        vault2 = self.signet_active(led2)
        att2 = attestation(vault2["vault_id"], 11_700_000, end=self.wall)  # +30%
        with self.assertRaises(ledger_mod.LedgerError):
            led2.roll(vault2["vault_id"], att2, ORACLE_PK,
                      now=self.wall, cet_txid="ef" * 32)
        self.assertEqual(led2.status(vault2["vault_id"])["state"],
                         "ACTIVE")
        self.assertEqual(len(led2.status()["vaults"]), 1)

    def test_status_flags_settled_signet_without_evidence(self):
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        record = led.data["vaults"][vault["vault_id"]]
        record["state"] = "SETTLED"  # pre-guard / hand-edited state
        record["settlement"] = {"cet_txid": "ef" * 32}
        self.assertEqual(
            led.status()["settled_without_cet_evidence_vaults"],
            [vault["vault_id"]])

    def test_cli_cet_evidence_extraction_and_mode(self):
        import satd
        tx = {"confirmations": 2,
              "vin": [{"txid": "ab" * 32, "vout": 0},
                      {"txid": "cd" * 32, "vout": 1}],
              "vout": [
                  {"value": 0.10101010,
                   "scriptPubKey": {"address": self.USER_PAYOUT}},
                  {"value": 0.12121000,
                   "scriptPubKey": {"address": self.HP_PAYOUT}}]}
        evidence = satd._cet_evidence_from_tx(tx)
        self.assertEqual(evidence["confirmations"], 2)
        self.assertEqual(evidence["outputs"][0]["sats"], 10_101_010)
        self.assertEqual(evidence["outputs"][1]["sats"], 12_121_000)

        class Args:
            cet_txid = None
        led = ledger_mod.Ledger()
        vault = self.signet_active(led)
        with self.assertRaises(ledger_mod.LedgerError):
            satd._cet_args(Args(), led, vault["vault_id"])
        fixture = active_vault(led, created_at=CREATED + 1)
        Args.cet_txid = "fixture-cet"
        self.assertEqual(
            satd._cet_args(Args(), led, fixture["vault_id"]),
            ("fixture-cet", None))


class TestVerificationClock(unittest.TestCase):
    """Freshness (spec section 5.3) and maturity (section 6.1) are
    decided against `now`, so a caller-supplied `now` decided
    both. Premise check 2026-12-13: a Signet-funded vault settled
    on a 3-day-old attestation replayed with now=twap_end, and
    another settled fee-free a week before maturity with
    now=maturity_at. A rehearsal clock far from wall time is now
    fixture-only; Signet vaults verify against wall time."""

    def signet_active(self, led, created_at):
        # Aged Signet vault: historical record (live fund/activate
        # refuse a backdated rehearsal clock for Signet).
        return aged_signet_vault(led, created_at)

    def test_stale_replay_refused_on_signet_vault(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        created = wall - 3 * 86_400
        vid = self.signet_active(led, created)
        att = attestation(vid, 9_900_000, end=created + 3600)
        for fn, kwargs in ((led.settle, {"manual": True}),
                           (led.redeem, {}),
                           (led.roll, {"manual": True})):
            with self.assertRaises(ledger_mod.LedgerError):
                fn(vid, att, ORACLE_PK, now=created + 3600, **kwargs)
        default = attestation(vid, 4_000_000, end=created + 3600,
                              attestation_type="default")
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(vid, default, ORACLE_PK,
                            now=created + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_future_maturity_refused_on_signet_vault(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall)
        att = attestation(vid, 9_900_000, end=wall + 604_800,
                          attestation_type="maturity")
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=wall + 604_800)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_fixture_rehearsal_clock_still_works_and_is_labelled(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        settled, _ = led.settle(vault["vault_id"],
                                attestation(vault["vault_id"],
                                            9_900_000),
                                ORACLE_PK, now=CREATED + 3600,
                                manual=True)
        self.assertEqual(settled["settlement"]["verification_clock"],
                         "rehearsal-fixture")

    def test_signet_wall_clock_settle_labelled_wall(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 3600)
        evidence = {
            "confirmations": 1,
            "inputs": [{"txid": "ab" * 32, "vout": 0},
                       {"txid": "cd" * 32, "vout": 1}],
            "outputs": [
                {"address": vault_address.payout_address(USER_PK),
                 "sats": 10_101_010},
                {"address": vault_address.payout_address(HP_PK),
                 "sats": 12_121_212 - 212}],
        }
        settled, _ = led.settle(
            vid, attestation(vid, 9_900_000, end=wall), ORACLE_PK,
            now=wall, manual=True, cet_txid="ef" * 32,
            cet_evidence=evidence)
        self.assertEqual(settled["settlement"]["verification_clock"],
                         "wall")

    def _cet_evidence(self, user_paid, hp_paid):
        outputs = [{"address": vault_address.payout_address(USER_PK),
                    "sats": user_paid}]
        if hp_paid is not None:
            outputs.append(
                {"address": vault_address.payout_address(HP_PK),
                 "sats": hp_paid})
        return {"confirmations": 1,
                "inputs": [{"txid": "ab" * 32, "vout": 0},
                           {"txid": "cd" * 32, "vout": 1}],
                "outputs": outputs}

    def test_confirmed_cet_books_after_freshness_bound(self):
        # Premise check 2026-12-14: WP5 step 4 attests, broadcasts
        # the CET, waits >= 1 confirmation, then settles -- but
        # freshness was judged at booking, and the confirmation
        # wait alone averages one 600-second block interval, so a
        # CET confirmed 30 minutes after twap_end could never be
        # booked. Freshness is the pre-broadcast check (spec
        # section 5.3); a confirmed CET books with every other
        # check intact, labelled "confirmed-cet", status clean.
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 7200)
        att = attestation(vid, 9_900_000, end=wall - 1800)
        settled, _ = led.settle(
            vid, att, ORACLE_PK, now=wall, manual=True,
            cet_txid="ef" * 32,
            cet_evidence=self._cet_evidence(10_101_010,
                                            12_121_212 - 212))
        self.assertEqual(settled["settlement"]["verification_clock"],
                         "confirmed-cet")
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_stale_attestation_without_cet_evidence_refused(self):
        # The waiver is the confirmed CET, not the stale
        # attestation: no evidence, no booking, state unchanged.
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 7200)
        att = attestation(vid, 9_900_000, end=wall - 1800)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, att, ORACLE_PK, now=wall, manual=True)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_stale_attestation_with_bad_cet_evidence_refused(self):
        # Evidence that does not verify (wrong split) books
        # nothing: the waiver never stands alone.
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 7200)
        att = attestation(vid, 9_900_000, end=wall - 1800)
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(
                vid, att, ORACLE_PK, now=wall, manual=True,
                cet_txid="ef" * 32,
                cet_evidence=self._cet_evidence(10_101_010, 1_000_000))
        self.assertEqual(led.status(vid)["state"], "ACTIVE")

    def test_confirmed_cet_gap_default_books_stale(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        led.seed_insurance_fund_sats(2_000_000, now=wall)
        vid = self.signet_active(led, wall - 7200)
        default = attestation(vid, 4_000_000, end=wall - 1800,
                              attestation_type="default")
        vault, detail = led.gap_default(
            vid, default, ORACLE_PK, now=wall, cet_txid="ef" * 32,
            cet_evidence=self._cet_evidence(22_222_222 - 212, None))
        self.assertEqual(detail["verification_clock"],
                         "confirmed-cet")
        self.assertEqual(vault["state"], "DEFAULTED")
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_confirmed_cet_roll_books_stale(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 7200)
        att = attestation(vid, 11_700_000, end=wall - 1800,
                          attestation_type="roll_check")
        old, new, _detail = led.roll(
            vid, att, ORACLE_PK, now=wall, cet_txid="ef" * 32,
            cet_evidence=self._cet_evidence(8_547_008,
                                            13_675_214 - 212))
        self.assertEqual(old["settlement"]["verification_clock"],
                         "confirmed-cet")
        self.assertEqual(new["state"], "PROPOSED")
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_confirmed_cet_label_on_fresh_booking_flagged(self):
        # The writer labels a fresh booking "wall"; relabelling it
        # "confirmed-cet" is a hand-edit status() must flag.
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = self.signet_active(led, wall - 3600)
        led.settle(vid, attestation(vid, 9_900_000, end=wall),
                   ORACLE_PK, now=wall, manual=True,
                   cet_txid="ef" * 32,
                   cet_evidence=self._cet_evidence(
                       10_101_010, 12_121_212 - 212))
        led.data["vaults"][vid]["settlement"][
            "verification_clock"] = "confirmed-cet"
        self.assertIn(vid,
                      led.status()["settlement_mismatch_vaults"])


class TestRollSuccessorTerms(unittest.TestCase):
    """Premise check 2026-12-14: the roll successor was stamped
    with the booking time, but its funding transactions and
    co-signed exit set must be built before either funding
    broadcast, and booking waits for the old CET plus both new
    funding transactions to confirm. Terms agreed at the
    attestation never matched the ledger successor -- a different
    vault_id (created_at is bound into it) and a maturity/refund
    unlock later than the co-signed refund by the whole
    confirmation wait. The agreed created_at is now booked as
    given, bounded to [twap_end, booking] inside the 24 h
    proposal window; status() re-derives the same bounds."""

    def test_agreed_successor_terms_booked_exactly(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        terms_created = CREATED + 3600  # the attestation twap_end
        old, new, detail = led.roll(
            vault["vault_id"],
            attestation(vault["vault_id"], 11_700_000,
                        attestation_type="roll_check"),
            ORACLE_PK, now=terms_created + 300,
            successor_created_at=terms_created,
            new_funding=dict(user_txid="fixture-roll-u2",
                             hp_txid="fixture-roll-h2",
                             user_confirmations=1, hp_confirmations=1,
                             mode="offline-fixture"))
        self.assertEqual(new["state"], "ACTIVE")
        self.assertEqual(new["created_at"], terms_created)
        self.assertEqual(new["maturity_at"], terms_created + 604_800)
        self.assertEqual(
            new["vault_id"],
            oracle.vault_id(USER_PK, HP_PK, 11_700_000, MINT_CENTS,
                            terms_created).hex())
        self.assertEqual(detail["successor_created_at"],
                         terms_created)
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_successor_terms_bounds_refuse_untouched(self):
        for bad in (CREATED + 3599,      # before twap_end
                    CREATED + 3901,      # after booking
                    True, 1.5, "soon"):  # not an epoch integer
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            with self.assertRaises(ledger_mod.LedgerError):
                led.roll(
                    vault["vault_id"],
                    attestation(vault["vault_id"], 11_700_000,
                                attestation_type="roll_check"),
                    ORACLE_PK, now=CREATED + 3900,
                    successor_created_at=bad)
            self.assertEqual(
                led.status(vault["vault_id"])["state"], "ACTIVE")
            self.assertEqual(len(led.data["vaults"]), 1)

    def test_expired_successor_terms_refused_on_confirmed_cet(self):
        # A confirmed CET books past the freshness bound, but
        # successor terms agreed more than the 24 h proposal
        # window before booking are expired: re-agree and re-sign
        # the refund, never book them. The old vault stays ACTIVE
        # so the roll can be retried with fresh terms.
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vid = aged_signet_vault(led, wall - 3 * 86_400)
        att = attestation(vid, 11_700_000, end=wall - 90_000,
                          attestation_type="roll_check")
        evidence = {
            "confirmations": 1,
            "inputs": [{"txid": "ab" * 32, "vout": 0},
                       {"txid": "cd" * 32, "vout": 1}],
            "outputs": [
                {"address": vault_address.payout_address(USER_PK),
                 "sats": 8_547_008},
                {"address": vault_address.payout_address(HP_PK),
                 "sats": 13_675_214 - 212}],
        }
        with self.assertRaises(ledger_mod.LedgerError):
            led.roll(vid, att, ORACLE_PK, now=wall,
                     cet_txid="ef" * 32, cet_evidence=evidence,
                     successor_created_at=wall - 90_000)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        # Terms re-agreed inside the window book cleanly.
        _old, new, _detail = led.roll(
            vid, att, ORACLE_PK, now=wall, cet_txid="ef" * 32,
            cet_evidence=evidence,
            successor_created_at=wall - 3600)
        self.assertEqual(new["created_at"], wall - 3600)
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])

    def test_confirmed_successor_funding_books_late_roll(self):
        # Premise check 2026-12-14: roll() allows a late booking
        # when the successor's Signet funding confirmed inside
        # the 24 h proposal window (confirmed-funding), but the
        # lineage auditor judged the window by booking time
        # alone, so fund() refused the successor the writer had
        # just opened -- after the old vault had settled and
        # propose() had saved, stranding SATD neither rolled nor
        # redeemable with a successor that could never fund.
        # The auditor now mirrors the writer: in-window funding
        # block_times book late clean; a block outside the
        # window still refuses with the old vault untouched.
        wall = int(time.time())
        # Booking 13,600 s past the 24 h window; a block at wall
        # is past window + 7,200 s miner skew, so it cannot pass
        # as in-window confirmation.
        successor_created = wall - 100_000
        for block_time, books in ((successor_created + 3600, True),
                                  (wall, False)):
            led = ledger_mod.Ledger()
            vid = aged_signet_vault(led, wall - 3 * 86_400)
            att = attestation(vid, 11_700_000,
                              end=successor_created,
                              attestation_type="roll_check")
            evidence = {
                "confirmations": 1,
                "inputs": [{"txid": "ab" * 32, "vout": 0},
                           {"txid": "cd" * 32, "vout": 1}],
                "outputs": [
                    {"address": vault_address.payout_address(USER_PK),
                     "sats": 8_547_008},
                    {"address": vault_address.payout_address(HP_PK),
                     "sats": 13_675_214 - 212}],
            }
            addr = led.status(vid)["funding_address"]
            # Successor lock per side: collateral_sats($10,000,
            # $117,000) = 8,547,008 sats.
            new_funding = dict(
                user_txid="12" * 32, hp_txid="34" * 32,
                user_confirmations=1, hp_confirmations=1,
                mode="signet",
                user_funding_output={
                    "address": addr, "sats": 8_547_008, "vout": 0,
                    "unspent": True, "block_time": block_time},
                hp_funding_output={
                    "address": addr, "sats": 8_547_008, "vout": 1,
                    "unspent": True, "block_time": block_time})
            if not books:
                with self.assertRaises(ledger_mod.LedgerError):
                    led.roll(vid, att, ORACLE_PK, now=wall,
                             cet_txid="ef" * 32,
                             cet_evidence=evidence,
                             successor_created_at=successor_created,
                             new_funding=new_funding)
                self.assertEqual(led.status(vid)["state"], "ACTIVE")
                self.assertEqual(len(led.data["vaults"]), 1)
                continue
            _old, new, _detail = led.roll(
                vid, att, ORACLE_PK, now=wall, cet_txid="ef" * 32,
                cet_evidence=evidence,
                successor_created_at=successor_created,
                new_funding=new_funding)
            self.assertEqual(new["state"], "ACTIVE")
            self.assertEqual(new["created_at"], successor_created)
            funded = [e for e in led.data["events"]
                      if e["vault_id"] == new["vault_id"]
                      and e["to"] == "FUNDED"]
            self.assertEqual(funded[0]["detail"]["booking"],
                             "confirmed-funding")
            self.assertEqual(
                led.status()["settlement_mismatch_vaults"], [])

    def test_edited_successor_created_at_flagged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        _old, new, _detail = led.roll(
            vault["vault_id"],
            attestation(vault["vault_id"], 11_700_000,
                        attestation_type="roll_check"),
            ORACLE_PK, now=CREATED + 3900,
            successor_created_at=CREATED + 3600)
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])
        # Moving the successor's creation before the attestation
        # (terms agreed before the price existed) is a hand-edit.
        led.data["vaults"][new["vault_id"]]["created_at"] = CREATED
        self.assertIn(new["vault_id"],
                      led.status()["settlement_mismatch_vaults"])


class TestTermsRederivation(unittest.TestCase):
    """Premise check 2026-12-13: derived terms were trusted as
    recorded. Editing collateral/total down 10x funded against
    signet evidence matching the edited amount and activated a
    full $10,000 mint against a tenth of the lock, unflagged.
    Every derived field now re-derives from the primitives before
    fund/activate/settle/roll/gap-default, and status() flags
    records that do not."""

    def propose(self, led, created_at=CREATED):
        return led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                           oracle_pubkey32=ORACLE_PK,
                           mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                           created_at=created_at)

    def test_edited_collateral_refused_and_flagged(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        vid = vault["vault_id"]
        record = led.data["vaults"][vid]
        record["collateral_sats_per_side"] //= 10
        record["total_sats"] //= 10
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vid, user_txid="aa" * 32, hp_txid="bb" * 32,
                     user_confirmations=1, hp_confirmations=1,
                     mode="signet",
                     user_funding_output={
                         "address": record["funding_address"],
                         "sats": record["collateral_sats_per_side"],
                         "vout": 0, "unspent": True},
                     hp_funding_output={
                         "address": record["funding_address"],
                         "sats": record["collateral_sats_per_side"],
                         "vout": 0, "unspent": True})
        self.assertEqual(record["state"], "PROPOSED")
        self.assertEqual(led.status()["terms_mismatch_vaults"], [vid])
        # Cancel stays available: the safe exit for a bad record.
        led.cancel(vid, now=CREATED)
        # status(vid) is a copy (single-vault status gate), so
        # re-read it rather than watching the earlier dict change.
        self.assertEqual(led.status(vid)["state"], "CANCELLED")

    def test_edited_mint_refused_at_settle_and_gap_default(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.data["vaults"][vid]["mint_cents"] *= 10
        with self.assertRaises(ledger_mod.LedgerError):
            led.settle(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
        led.seed_insurance_fund_sats(1_166_667, now=CREATED)
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(
                vid,
                attestation(vid, 4_275_000,
                            attestation_type="default"),
                ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertEqual(led.data["insurance_fund_sats"], 1_166_667)
        self.assertEqual(led.status()["terms_mismatch_vaults"], [vid])

    def test_each_derived_field_is_checked(self):
        edits = {
            "total_sats": lambda r: r.update(
                total_sats=r["total_sats"] + 1),
            "maturity_at": lambda r: r.update(
                maturity_at=r["maturity_at"] + 604_800),
            "mint_fee_bps": lambda r: r.update(mint_fee_bps=0),
            "range_min_bps": lambda r: r.update(range_min_bps=1),
            "funding_address": lambda r: r.update(
                funding_address="tb1p" + "q" * 58),
            "user_payout_address": lambda r: r.update(
                user_payout_address=r["hp_payout_address"]),
            "created_at": lambda r: r.update(
                created_at=r["created_at"] + 1),
        }
        for field, edit in edits.items():
            led = ledger_mod.Ledger()
            vault = self.propose(led)
            edit(led.data["vaults"][vault["vault_id"]])
            self.assertEqual(
                led.status()["terms_mismatch_vaults"],
                [vault["vault_id"]], field)

    def test_dust_collateral_propose_refused(self):
        led = ledger_mod.Ledger()
        with self.assertRaises(ledger_mod.LedgerError):
            # $0.10 at $90,000: 111 sats a side, below P2TR dust.
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK, mint_cents=10,
                        p0_cents=P0_CENTS, created_at=CREATED)
        self.assertEqual(led.status()["vaults"], [])
        self.assertEqual(led.status()["terms_mismatch_vaults"], [])
        # Premise check 2026-12-15: collateral above dust is not
        # enough. $0.45 at $90,000 locks 500 sats a side -- the
        # funding output relays, but the cap CET's user share is
        # 250 sats, at or below dust, so the Rust signer refuses
        # that CET at any fee and the grid cannot be pre-signed
        # whole. The exact boundary is C = 661 (cap share 331);
        # at C = 660 the cap share is exactly the dust limit.
        # P0 = $1,000,000 makes mint cents equal sats.
        for mint_cents, p0_cents in ((45, P0_CENTS),
                                     (661, 100_000_000)):
            with self.assertRaises(ledger_mod.LedgerError):
                led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=mint_cents, p0_cents=p0_cents,
                            created_at=CREATED)
        self.assertEqual(led.status()["vaults"], [])
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK, mint_cents=662,
                            p0_cents=100_000_000, created_at=CREATED)
        self.assertEqual(vault["collateral_sats_per_side"],
                         ledger_mod.MIN_COLLATERAL_SATS)
        cap = ledger_mod.cet_for_price(662, 100_000_000,
                                       vault["total_sats"],
                                       200_000_000)
        self.assertEqual(cap["user_sats"],
                         ledger_mod.P2TR_DUST_SATS + 1)
        self.assertEqual(led.status()["terms_mismatch_vaults"], [])


class TestFundingRecordRederivation(unittest.TestCase):
    """Premise check 2026-12-13: the state field and the funding
    record were trusted as recorded -- editing PROPOSED -> FUNDED
    minted against no lock, and downgrading a Signet vault's mode
    to offline-fixture redeemed it with no CET evidence."""

    def propose(self, led, created_at=CREATED):
        return led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                           oracle_pubkey32=ORACLE_PK,
                           mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                           created_at=created_at)

    def signet_active(self, led):
        # Aged Signet vault at the fixture epoch: historical
        # record, as live Signet funding is wall-clock only.
        return aged_signet_vault(led, CREATED)

    def test_state_edited_to_funded_cannot_mint(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        vid = vault["vault_id"]
        led.data["vaults"][vid]["state"] = "FUNDED"  # funding still None
        self.assertEqual(led.status()["funding_mismatch_vaults"], [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.activate(vid, now=CREATED)
        record = led.status(vid)
        self.assertEqual(record["state"], "FUNDED")
        self.assertEqual(record["satd_minted_cents"], 0)
        self.assertEqual(led.data["insurance_fund_cents"], 0)
        # Cancel stays available: the safe exit for a bad record.
        led.cancel(vid, now=CREATED)
        # status(vid) is a copy (single-vault status gate), so
        # re-read it rather than watching the earlier dict change.
        self.assertEqual(led.status(vid)["state"], "CANCELLED")

    def test_signet_mode_downgrade_cannot_redeem(self):
        led = ledger_mod.Ledger()
        vid = self.signet_active(led)
        led.data["vaults"][vid]["funding"]["mode"] = "offline-fixture"
        self.assertEqual(led.status()["funding_mismatch_vaults"], [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.redeem(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertIsNone(led.status(vid)["settlement"])

    def test_edited_funding_fields_are_flagged(self):
        edits = {
            "user_txid": lambda f: f.update(user_txid="c" * 64),
            "user_confirmations": lambda f: f.update(
                user_confirmations=0),
            "funding_address": lambda f: f.update(
                funding_address="tb1p" + "q" * 58),
            "user_output": lambda f: f["user_output"].update(
                sats=f["user_output"]["sats"] - 1),
            "extra_field": lambda f: f.update(note="trust me"),
        }
        for field, edit in edits.items():
            led = ledger_mod.Ledger()
            vid = self.signet_active(led)
            edit(led.data["vaults"][vid]["funding"])
            self.assertEqual(
                led.status()["funding_mismatch_vaults"], [vid], field)
            with self.assertRaises(ledger_mod.LedgerError, msg=field):
                led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)

    def test_hand_written_funding_cannot_be_overwritten_by_fund(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        vid = vault["vault_id"]
        led.data["vaults"][vid]["funding"] = {"mode": "signet"}
        self.assertEqual(led.status()["funding_mismatch_vaults"], [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vid, user_txid="fixture-user-x",
                     hp_txid="fixture-hp-x", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture",
                     now=CREATED)
        self.assertEqual(led.status(vid)["state"], "PROPOSED")

    def test_duplicated_funding_txid_flags_both_vaults(self):
        led = ledger_mod.Ledger()
        first = active_vault(led)
        second = active_vault(led, created_at=CREATED + 1)
        led.data["vaults"][second["vault_id"]]["funding"][
            "user_txid"] = first["funding"]["user_txid"]
        self.assertEqual(
            led.status()["funding_mismatch_vaults"],
            sorted([first["vault_id"], second["vault_id"]]))

    def test_clean_lifecycle_has_no_funding_mismatch(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        led.redeem(vault["vault_id"],
                   attestation(vault["vault_id"], 9_900_000),
                   ORACLE_PK, now=CREATED + 3600)
        self.assertEqual(led.status()["funding_mismatch_vaults"], [])


class TestActivationRecordRederivation(unittest.TestCase):
    """Premise check 2026-12-13: activation was trusted as
    recorded -- editing FUNDED -> ACTIVE (nothing minted, no mint
    fee, no activation event) redeemed the full CET payout
    unflagged, and the fee-income fund balance was whatever the
    record said."""

    def funded(self, led):
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        led.fund(vault["vault_id"], user_txid="fixture-act-u",
                 hp_txid="fixture-act-h", user_confirmations=1,
                 hp_confirmations=1, mode="offline-fixture",
                 now=CREATED)
        return vault["vault_id"]

    def test_state_edited_to_active_cannot_redeem(self):
        led = ledger_mod.Ledger()
        vid = self.funded(led)
        record = led.data["vaults"][vid]
        record["state"] = "ACTIVE"  # minted 0, fees [], no event
        self.assertEqual(led.status()["activation_mismatch_vaults"],
                         [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.redeem(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
        self.assertEqual(record["state"], "ACTIVE")
        self.assertIsNone(record["settlement"])
        self.assertEqual(record["fees"], [])
        self.assertEqual(led.data["insurance_fund_cents"], 0)

    def test_edited_minted_and_fees_are_flagged(self):
        edits = {
            "minted": lambda r: r.update(
                satd_minted_cents=r["satd_minted_cents"] * 10),
            "mint_fee_deleted": lambda r: r.update(fees=[]),
            "mint_fee_share": lambda r: r["fees"][0].update(
                to_insurance_fund_cents=0),
            "extra_fee": lambda r: r["fees"].append(
                {"kind": "redeem", "fee_cents": 1_000,
                 "to_insurance_fund_cents": 500}),
            "fee_note": lambda r: r["fees"][0].update(note="trust me"),
        }
        for field, edit in edits.items():
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            vid = vault["vault_id"]
            edit(led.data["vaults"][vid])
            self.assertEqual(
                led.status()["activation_mismatch_vaults"], [vid],
                field)
            with self.assertRaises(ledger_mod.LedgerError, msg=field):
                led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)

    def test_pre_activation_record_must_be_empty(self):
        led = ledger_mod.Ledger()
        vid = self.funded(led)
        led.data["vaults"][vid]["satd_minted_cents"] = 999_000
        self.assertEqual(led.status()["activation_mismatch_vaults"],
                         [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.activate(vid, now=CREATED)
        self.assertEqual(led.status(vid)["state"], "FUNDED")
        self.assertEqual(led.data["insurance_fund_cents"], 0)
        # Cancel stays available: the safe exit for a bad record.
        led.cancel(vid, now=CREATED)
        self.assertEqual(led.status(vid)["state"], "CANCELLED")

    def test_edited_fund_balance_refuses_fee_charges(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.data["insurance_fund_cents"] += 1_000_000  # no fee booked
        self.assertTrue(led.status()["insurance_fund_cents_mismatch"])
        with self.assertRaises(ledger_mod.LedgerError):
            led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
        with self.assertRaises(ledger_mod.LedgerError):
            led.redeem(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
        # Refusal is before settlement: nothing moved.
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertIsNone(led.status(vid)["settlement"])

    def test_deleted_stability_fee_breaks_fund_balance(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
        # Deleting the whole entry leaves a record the writer
        # could have written (no accrual yet); the fund balance
        # is what catches it.
        del led.data["vaults"][vid]["fees"][1]
        self.assertEqual(led.status()["activation_mismatch_vaults"],
                         [])
        self.assertTrue(led.status()["insurance_fund_cents_mismatch"])
        with self.assertRaises(ledger_mod.LedgerError):
            led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)

    def test_clean_lifecycle_has_no_activation_mismatch(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
        led.redeem(vid, attestation(vid, 9_900_000,
                                    end=CREATED + 7 * 86_400),
                   ORACLE_PK, now=CREATED + 7 * 86_400)
        status = led.status()
        self.assertEqual(status["activation_mismatch_vaults"], [])
        self.assertFalse(status["insurance_fund_cents_mismatch"])
        # 500 mint share + 115 stability share + 500 redeem share.
        self.assertEqual(status["insurance_fund_cents"], 1_115)


class TestStabilityFeePeriodGate(unittest.TestCase):
    """Premise check 2026-12-13: `days` was a bare declaration --
    a just-activated vault accrued 7 days twice and then 36,500
    days (a $30,000 fee on a $10,000 mint, $6,007.30 of it to
    the insurance fund) with status() clean."""

    def test_unelapsed_days_refused_state_unchanged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        for days, now in ((7, CREATED), (1, CREATED + 86_399),
                          (36_500, CREATED + 7 * 86_400)):
            with self.assertRaises(ledger_mod.LedgerError):
                led.accrue_stability_fee(vid, days, now=now)
        self.assertEqual(len(led.status(vid)["fees"]), 1)  # mint only
        self.assertEqual(led.data["insurance_fund_cents"], 500)

    def test_periods_are_contiguous_and_cannot_repeat(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        fee = led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
        self.assertEqual(fee, 575)
        entry = led.status(vid)["fees"][1]
        self.assertEqual(entry["days"], 7)
        self.assertEqual(entry["accrued_from"], CREATED)
        self.assertEqual(entry["accrued_through"], CREATED + 7 * 86_400)
        # The same week again: the next period has not elapsed.
        with self.assertRaises(ledger_mod.LedgerError):
            led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
        self.assertEqual(led.status()["activation_mismatch_vaults"], [])

    def test_split_accrual_equals_one_shot(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        first = led.accrue_stability_fee(vid, 3, now=CREATED + 3 * 86_400)
        second = led.accrue_stability_fee(vid, 4, now=CREATED + 7 * 86_400)
        # Cumulative formula: 3 + 4 days charges the 7-day 575
        # cents exactly, no per-entry flooring loss.
        self.assertEqual(first + second, 575)
        self.assertEqual(led.status()["activation_mismatch_vaults"], [])

    def test_edited_or_legacy_stability_entry_is_flagged(self):
        edits = {
            "days": lambda e: e.update(days=36_500),
            "period": lambda e: e.update(
                accrued_through=e["accrued_through"] + 86_400),
            "fee": lambda e: e.update(fee_cents=3_000_000,
                                      to_insurance_fund_cents=600_000),
            "legacy": lambda e: [e.pop(k) for k in
                                 ("days", "accrued_from",
                                  "accrued_through")],
        }
        for field, edit in edits.items():
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            vid = vault["vault_id"]
            led.accrue_stability_fee(vid, 7, now=CREATED + 7 * 86_400)
            edit(led.data["vaults"][vid]["fees"][1])
            self.assertEqual(
                led.status()["activation_mismatch_vaults"], [vid],
                field)
            with self.assertRaises(ledger_mod.LedgerError, msg=field):
                led.accrue_stability_fee(
                    vid, 1, now=CREATED + 8 * 86_400)


class TestSettlementRecordRederivation(unittest.TestCase):
    """Premise check 2026-12-13: the settlement record and the BTC
    insurance-fund balance were trusted as recorded -- editing
    ACTIVE -> SETTLED presented a completed exit with no
    attestation or CET, editing a redeemed CET split paid the
    user the whole vault, and inflating insurance_fund_sats paid
    a gap shortfall from phantom sats, all unflagged."""

    def test_state_edited_to_settled_is_flagged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        record = led.data["vaults"][vid]
        record["state"] = "SETTLED"
        record["settlement"] = {
            "attested_price_cents": 9_900_000,
            "trigger": "maturity",
            "verification_clock": "wall",
            "cet": ledger_mod.cet_for_price(
                MINT_CENTS, P0_CENTS, record["total_sats"], 9_900_000),
            "cet_txid": None,
            "cet_evidence": None,
        }
        self.assertEqual(led.status()["settlement_mismatch_vaults"],
                         [vid])

    def test_fake_settlement_on_active_vault_cannot_redeem(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        record = led.data["vaults"][vid]
        record["settlement"] = {"trigger": "user_redeem"}
        self.assertEqual(led.status()["settlement_mismatch_vaults"],
                         [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.redeem(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
        self.assertEqual(record["state"], "ACTIVE")
        self.assertEqual(len(record["fees"]), 1)  # mint fee only

    def test_edited_cet_split_and_trigger_are_flagged(self):
        edits = {
            "payout": lambda r: r["settlement"]["cet"].update(
                user_sats=r["total_sats"], hp_sats=0),
            "trigger": lambda r: r["settlement"].update(
                trigger="maturity"),
            "price": lambda r: r["settlement"].update(
                attested_price_cents=8_100_000),
            "extra_field": lambda r: r["settlement"].update(
                note="trust me"),
        }
        for field, edit in edits.items():
            led = ledger_mod.Ledger()
            vault = active_vault(led)
            vid = vault["vault_id"]
            led.redeem(vid, attestation(vid, 9_900_000), ORACLE_PK,
                       now=CREATED + 3600)
            self.assertEqual(
                led.status()["settlement_mismatch_vaults"], [], field)
            edit(led.data["vaults"][vid])
            self.assertEqual(
                led.status()["settlement_mismatch_vaults"], [vid],
                field)

    def test_phantom_fund_sats_cannot_pay_gap_default(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.data["insurance_fund_sats"] = 10_000_000  # no seed booked
        self.assertTrue(led.status()["insurance_fund_sats_mismatch"])
        with self.assertRaises(ledger_mod.LedgerError):
            led.gap_default(
                vid,
                attestation(vid, 3_000_000,
                            attestation_type="default"),
                ORACLE_PK, now=CREATED + 3600)
        # Refusal is before the draw: nothing moved.
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertIsNone(led.status(vid)["settlement"])
        self.assertEqual(led.data["haircuts"], [])
        with self.assertRaises(ledger_mod.LedgerError):
            led.seed_insurance_fund_sats(1, now=CREATED)

    def test_edited_seed_and_haircut_are_flagged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.seed_insurance_fund_sats(1_166_667, note="demo",
                                     now=CREATED)
        led.gap_default(
            vid, attestation(vid, 4_000_000,
                             attestation_type="default"),
            ORACLE_PK, now=CREATED + 3600)
        status = led.status()
        self.assertEqual(status["settlement_mismatch_vaults"], [])
        self.assertFalse(status["insurance_fund_sats_mismatch"])
        led.data["haircuts"][0]["fund_paid_sats"] = 0
        status = led.status()
        self.assertEqual(status["settlement_mismatch_vaults"], [vid])
        self.assertTrue(status["insurance_fund_sats_mismatch"])

    def test_fake_roll_lineage_cannot_fund(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        fake = led.propose(
            user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
            oracle_pubkey32=ORACLE_PK, mint_cents=MINT_CENTS,
            p0_cents=P0_CENTS, created_at=CREATED + 7200,
            rolled_from=vault["vault_id"])  # predecessor still ACTIVE
        self.assertEqual(led.status()["settlement_mismatch_vaults"],
                         [fake["vault_id"]])
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(fake["vault_id"], user_txid="fixture-fake-u",
                     hp_txid="fixture-fake-h", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture",
                     now=CREATED + 7200)
        self.assertEqual(led.status(fake["vault_id"])["state"],
                         "PROPOSED")

    def test_clean_roll_and_gap_have_no_settlement_mismatch(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        old, new, _ = led.roll(
            vault["vault_id"],
            attestation(vault["vault_id"], 11_700_000), ORACLE_PK,
            now=CREATED + 3600,
            new_funding=dict(user_txid="fixture-roll-u",
                             hp_txid="fixture-roll-h",
                             user_confirmations=1, hp_confirmations=1,
                             mode="offline-fixture"))
        self.assertEqual(new["state"], "ACTIVE")
        status = led.status()
        self.assertEqual(status["settlement_mismatch_vaults"], [])
        self.assertFalse(status["insurance_fund_sats_mismatch"])
        # Fail-closed roll is clean too.
        led2 = ledger_mod.Ledger()
        vault2 = active_vault(led2)
        led2.roll(vault2["vault_id"],
                  attestation(vault2["vault_id"], 6_300_000),
                  ORACLE_PK, now=CREATED + 3600,
                  hp_available_topup_sats=0)
        self.assertEqual(led2.status()["settlement_mismatch_vaults"],
                         [])



class TestCancelRefundGate(unittest.TestCase):
    """Premise check 2026-12-13: cancel() was unguarded.

    A FUNDED vault (both collaterals locked) cancelled in the
    second it funded, no refund, no timeout, status clean. Now
    PROPOSED cancels freely (funding timeout / bad record) and
    FUNDED cancels only through the joint refund at/after
    maturity + 7 days, evidence-bound like a CET but with the
    equal per-side fee split (212 vB refund, 106 sats per side).
    """

    UNLOCK = CREATED + 604_800 + 604_800

    def funded(self, led):
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        led.fund(vault["vault_id"], user_txid="fixture-cu",
                 hp_txid="fixture-ch", user_confirmations=1,
                 hp_confirmations=1, mode="offline-fixture",
                 now=CREATED,
                 user_funding_output={
                     "address": vault["funding_address"],
                     "sats": 11_111_111, "vout": 0, "unspent": True},
                 hp_funding_output={
                     "address": vault["funding_address"],
                     "sats": 11_111_111, "vout": 1, "unspent": True})
        return vault

    def evidence(self, vault, user_sats, hp_sats):
        return {
            "confirmations": 1,
            "inputs": [{"txid": "fixture-cu", "vout": 0},
                       {"txid": "fixture-ch", "vout": 1}],
            "outputs": [
                {"address": vault["user_payout_address"],
                 "sats": user_sats},
                {"address": vault["hp_payout_address"],
                 "sats": hp_sats}],
        }

    def test_funded_cancel_needs_unlock_and_refund_evidence(self):
        led = ledger_mod.Ledger()
        vault = self.funded(led)
        vid = vault["vault_id"]
        good = self.evidence(vault, 11_111_111 - 106,
                             11_111_111 - 106)
        bad = [
            dict(now=CREATED),                       # same second
            dict(now=self.UNLOCK - 1,                # before unlock
                 refund_txid="fixture-refund",
                 refund_evidence=good),
            dict(now=self.UNLOCK),                   # no refund id
            dict(now=self.UNLOCK, refund_txid="ef" * 32,
                 refund_evidence=good),              # signet-looking
            dict(now=self.UNLOCK, refund_txid="fixture-refund",
                 refund_evidence=self.evidence(
                     vault, 11_111_111, 11_111_111 - 212)),  # unequal
            # A bare fixture- refund txid, no evidence: the
            # attestation-free exit booked both collaterals
            # returned on a string, status clean (2026-12-13).
            dict(now=self.UNLOCK, refund_txid="fixture-refund"),
        ]
        for kwargs in bad:
            with self.assertRaises(ledger_mod.LedgerError):
                led.cancel(vid, **kwargs)
            self.assertEqual(led.status(vid)["state"], "FUNDED")
        cancelled = led.cancel(vid, now=self.UNLOCK,
                               refund_txid="fixture-refund",
                               refund_evidence=good)
        self.assertEqual(cancelled["state"], "CANCELLED")
        self.assertEqual(
            cancelled["refund"]["refund_evidence"]["fee_sats"], 212)
        self.assertEqual(led.status()["refund_mismatch_vaults"], [])
        # The refund txid is booked: it backs no other role.
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vid, user_txid="fixture-refund",
                     hp_txid="fixture-x", user_confirmations=1,
                     hp_confirmations=1, mode="offline-fixture")

    def test_proposed_cancel_stays_free_but_claims_no_refund(self):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        with self.assertRaises(ledger_mod.LedgerError):
            led.cancel(vid, now=CREATED,
                       refund_txid="fixture-refund")
        led.cancel(vid, now=CREATED)
        self.assertEqual(led.status(vid)["state"], "CANCELLED")
        self.assertEqual(led.status()["refund_mismatch_vaults"], [])

    def test_edited_funded_cancellation_is_flagged(self):
        led = ledger_mod.Ledger()
        vault = self.funded(led)
        vid = vault["vault_id"]
        # Pre-guard / hand-edited: terminal with no refund record.
        led.data["vaults"][vid]["state"] = "CANCELLED"
        led.data["events"].append({
            "ts": CREATED, "vault_id": vid, "from": "FUNDED",
            "to": "CANCELLED", "attestation": None, "txids": {},
            "detail": {"reason": "funding timeout"}})
        self.assertEqual(led.status()["refund_mismatch_vaults"], [vid])
        # A bad FUNDED record still cancels (safe exit), flagged.
        led2 = ledger_mod.Ledger()
        vault2 = self.funded(led2)
        led2.data["vaults"][vault2["vault_id"]][
            "satd_minted_cents"] = 999_000
        led2.cancel(vault2["vault_id"], now=CREATED)
        self.assertEqual(
            led2.status(vault2["vault_id"])["state"], "CANCELLED")
        self.assertEqual(led2.status()["refund_mismatch_vaults"],
                         [vault2["vault_id"]])

    def test_signet_funded_cancel_needs_node_evidence(self):
        led = ledger_mod.Ledger()
        wall = int(time.time())
        created = wall - 2 * 604_800 - 3600  # unlock an hour ago
        vid = aged_signet_vault(led, created, activate=False)
        vault = led.status(vid)
        evidence = {
            "confirmations": 1,
            "inputs": [{"txid": "ab" * 32, "vout": 0},
                       {"txid": "cd" * 32, "vout": 1}],
            "outputs": [
                {"address": vault["user_payout_address"],
                 "sats": 11_111_111 - 106},
                {"address": vault["hp_payout_address"],
                 "sats": 11_111_111 - 106}],
        }
        with self.assertRaises(ledger_mod.LedgerError):
            led.cancel(vid, now=wall)  # bare, no refund evidence
        with self.assertRaises(ledger_mod.LedgerError):
            led.cancel(vid, now=created + 2 * 604_800,
                       refund_txid="ef" * 32,
                       refund_evidence=evidence)  # rehearsal clock
        cancelled = led.cancel(vid, now=wall,
                               refund_txid="ef" * 32,
                               refund_evidence=evidence)
        self.assertEqual(cancelled["state"], "CANCELLED")
        self.assertEqual(led.status()["refund_mismatch_vaults"], [])


    def test_active_cancel_books_joint_refund(self):
        # Premise check 2026-12-14: the joint refund is co-signed
        # for the live vault (dead-oracle exit, spec section 4.3),
        # but cancel accepted it only from FUNDED. Once WP5
        # activated, a confirmed refund had no booking: settle/
        # roll/redeem need an attestation that will never exist,
        # so the ledger stayed ACTIVE, audit-clean, SATD
        # outstanding over a lock already spent. ACTIVE now takes
        # the same evidence-bound refund gate as FUNDED, and its
        # mint/fee accounting re-derives after cancellation.
        led = ledger_mod.Ledger()
        vault = self.funded(led)
        vid = vault["vault_id"]
        led.activate(vid, now=CREATED)
        good = self.evidence(vault, 11_111_111 - 106,
                             11_111_111 - 106)
        bad = [
            dict(now=self.UNLOCK - 1,        # before unlock
                 refund_txid="fixture-refund",
                 refund_evidence=good),
            dict(now=self.UNLOCK),           # no refund id
            dict(now=self.UNLOCK, refund_txid="fixture-refund"),
            dict(now=self.UNLOCK, refund_txid="fixture-refund",
                 refund_evidence=self.evidence(
                     vault, 11_111_111, 11_111_111 - 212)),
        ]
        for kwargs in bad:
            with self.assertRaises(ledger_mod.LedgerError):
                led.cancel(vid, **kwargs)
            self.assertEqual(led.status(vid)["state"], "ACTIVE")
        cancelled = led.cancel(vid, now=self.UNLOCK,
                               refund_txid="fixture-refund",
                               refund_evidence=good)
        self.assertEqual(cancelled["state"], "CANCELLED")
        self.assertEqual(cancelled["satd_minted_cents"], 999_000)
        self.assertEqual(
            cancelled["refund"]["refund_evidence"]["fee_sats"], 212)
        status = led.status()
        self.assertEqual(status["refund_mismatch_vaults"], [])
        self.assertEqual(status["activation_mismatch_vaults"], [])
        self.assertTrue(led.status(vid)["audit"]["clean"])
        # Hand-edited ACTIVE -> CANCELLED with no refund record
        # flags, never presents as a proven return of the lock.
        led2 = ledger_mod.Ledger()
        vault2 = self.funded(led2)
        led2.activate(vault2["vault_id"], now=CREATED)
        led2.data["vaults"][vault2["vault_id"]]["state"] = \
            "CANCELLED"
        led2.data["events"].append({
            "ts": self.UNLOCK, "vault_id": vault2["vault_id"],
            "from": "ACTIVE", "to": "CANCELLED",
            "attestation": None, "txids": {},
            "detail": {"reason": "funding timeout"}})
        self.assertEqual(led2.status()["refund_mismatch_vaults"],
                         [vault2["vault_id"]])

    def test_signet_active_cancel_needs_node_evidence(self):
        # Same gate on the Signet path: an aged ACTIVE vault
        # books its confirmed joint refund against node-shaped
        # evidence at wall time; a rehearsal clock refuses.
        led = ledger_mod.Ledger()
        wall = int(time.time())
        created = wall - 2 * 604_800 - 3600  # unlock an hour ago
        vid = aged_signet_vault(led, created, activate=True)
        vault = led.status(vid)
        evidence = {
            "confirmations": 1,
            "inputs": [{"txid": "ab" * 32, "vout": 0},
                       {"txid": "cd" * 32, "vout": 1}],
            "outputs": [
                {"address": vault["user_payout_address"],
                 "sats": 11_111_111 - 106},
                {"address": vault["hp_payout_address"],
                 "sats": 11_111_111 - 106}],
        }
        with self.assertRaises(ledger_mod.LedgerError):
            led.cancel(vid, now=wall)  # bare, no refund evidence
        with self.assertRaises(ledger_mod.LedgerError):
            led.cancel(vid, now=created + 2 * 604_800,
                       refund_txid="ef" * 32,
                       refund_evidence=evidence)  # rehearsal clock
        cancelled = led.cancel(vid, now=wall,
                               refund_txid="ef" * 32,
                               refund_evidence=evidence)
        self.assertEqual(cancelled["state"], "CANCELLED")
        status = led.status()
        self.assertEqual(status["refund_mismatch_vaults"], [])
        self.assertEqual(status["activation_mismatch_vaults"], [])

    def test_evidence_free_refund_record_is_flagged(self):
        # Pre-guard shape: FUNDED cancelled with a refund txid
        # and refund_evidence None. Re-derivation must flag it,
        # never present it as a proven return of the lock.
        led = ledger_mod.Ledger()
        vault = self.funded(led)
        vid = vault["vault_id"]
        led.cancel(vid, now=self.UNLOCK,
                   refund_txid="fixture-refund",
                   refund_evidence=self.evidence(
                       vault, 11_111_111 - 106, 11_111_111 - 106))
        self.assertEqual(led.status()["refund_mismatch_vaults"], [])
        led.data["vaults"][vid]["refund"]["refund_evidence"] = None
        self.assertEqual(
            led.status()["refund_mismatch_vaults"], [vid])


class TestCancelCli(unittest.TestCase):
    """Premise check 2026-12-13: Ledger.cancel had the joint-
    refund gate but satd.py had no cancel command, so the
    operator could neither cancel an expired proposal nor book
    a FUNDED vault's broadcast joint refund -- the exit existed
    only as a library call. The CLI now routes by the recorded
    state/mode: Signet refund evidence from the node only, a
    fixture refund from its evidence file, PROPOSED plain."""

    UNLOCK = CREATED + 604_800 + 604_800

    def run_cli(self, path, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = satd_mod.main(["--ledger", path, *argv])
        self.assertEqual(rc, 0)
        return json.loads(out.getvalue())

    def run_cli_rejected(self, path, *argv):
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                satd_mod.main(["--ledger", path, *argv])
        self.assertTrue(
            str(ctx.exception).startswith("rejected:"),
            ctx.exception)

    def propose_funded_fixture(self, path):
        vault = self.run_cli(
            path, "propose",
            "--user-pubkey", USER_PK.hex(),
            "--hp-pubkey", HP_PK.hex(),
            "--oracle-pubkey", ORACLE_PK.hex(),
            "--created-at", str(CREATED))
        vid = vault["vault_id"]
        self.run_cli(
            path, "fund", vid,
            "--user-txid", "fixture-cu", "--hp-txid", "fixture-ch",
            "--mode", "offline-fixture", "--now", str(CREATED))
        return vault

    def evidence_file(self, vault, user_sats=11_111_111 - 106,
                      hp_sats=11_111_111 - 106):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump({
                "confirmations": 1,
                "inputs": [{"txid": "fixture-cu", "vout": 0},
                           {"txid": "fixture-ch", "vout": 1}],
                "outputs": [
                    {"address": vault["user_payout_address"],
                     "sats": user_sats},
                    {"address": vault["hp_payout_address"],
                     "sats": hp_sats}]}, f)
        self.addCleanup(os.unlink, path)
        return path

    def test_proposed_cancel_and_refund_claim_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            vault = self.run_cli(
                path, "propose",
                "--user-pubkey", USER_PK.hex(),
                "--hp-pubkey", HP_PK.hex(),
                "--oracle-pubkey", ORACLE_PK.hex(),
                "--created-at", str(CREATED))
            vid = vault["vault_id"]
            self.run_cli_rejected(
                path, "cancel", vid, "--now", str(CREATED),
                "--refund-txid", "fixture-refund")
            cancelled = self.run_cli(
                path, "cancel", vid, "--now", str(CREATED))
            self.assertEqual(cancelled["state"], "CANCELLED")
            status = self.run_cli(path, "status")
            self.assertEqual(status["refund_mismatch_vaults"], [])

    def test_funded_fixture_cancel_needs_evidence_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            vault = self.propose_funded_fixture(path)
            vid = vault["vault_id"]
            # No evidence file: a bare refund txid proves nothing.
            self.run_cli_rejected(
                path, "cancel", vid, "--now", str(self.UNLOCK),
                "--refund-txid", "fixture-refund")
            # Signet-looking refund id on a fixture vault.
            self.run_cli_rejected(
                path, "cancel", vid, "--now", str(self.UNLOCK),
                "--refund-txid", "ef" * 32,
                "--refund-evidence", self.evidence_file(vault))
            # Unequal split is not the pre-signed joint refund.
            self.run_cli_rejected(
                path, "cancel", vid, "--now", str(self.UNLOCK),
                "--refund-txid", "fixture-refund",
                "--refund-evidence", self.evidence_file(
                    vault, 11_111_111, 11_111_111 - 212))
            self.assertEqual(
                self.run_cli(path, "status", vid)["state"],
                "FUNDED")
            cancelled = self.run_cli(
                path, "cancel", vid, "--now", str(self.UNLOCK),
                "--refund-txid", "fixture-refund",
                "--refund-evidence", self.evidence_file(vault))
            self.assertEqual(cancelled["state"], "CANCELLED")
            self.assertEqual(
                cancelled["refund"]["refund_evidence"]["fee_sats"],
                212)
            status = self.run_cli(path, "status")
            self.assertEqual(status["refund_mismatch_vaults"], [])

    def test_signet_cancel_evidence_from_node_only(self):
        # FUNDED and ACTIVE (dead-oracle refund after minting,
        # premise check 2026-12-14): both read evidence from
        # the node only.
          for activate in (False, True):
            with self.subTest(activate=activate), \
                  tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "ledger.json")
                led = ledger_mod.Ledger(path)
                wall = int(time.time())
                created = wall - 2 * 604_800 - 3600  # unlock past
                vid = aged_signet_vault(led, created,
                                        activate=activate)
                led.save()
                vault = led.status(vid)
                refund_tx = {
                    "confirmations": 1,
                    "vin": [{"txid": "ab" * 32, "vout": 0},
                            {"txid": "cd" * 32, "vout": 1}],
                    "vout": [
                        {"n": 0, "value": 0.11111005,
                         "scriptPubKey": {
                             "address":
                                 vault["user_payout_address"]}},
                        {"n": 1, "value": 0.11111005,
                         "scriptPubKey": {
                             "address": vault["hp_payout_address"]}}]}
                saved = satd_mod._signet_tx
                try:
                    satd_mod._signet_tx = lambda txid, source="node": refund_tx
                    # An evidence file can never substitute for the
                    # node on a Signet vault, even a correct one.
                    self.run_cli_rejected(
                        path, "cancel", vid,
                        "--refund-txid", "ef" * 32,
                        "--refund-evidence",
                        self.evidence_file(vault))
                    cancelled = self.run_cli(
                        path, "cancel", vid,
                        "--refund-txid", "ef" * 32)
                finally:
                    satd_mod._signet_tx = saved
                self.assertEqual(cancelled["state"], "CANCELLED")
                self.assertEqual(
                    cancelled["refund"]["refund_evidence"]
                    ["user_paid_sats"], 11_111_005)
                status = self.run_cli(path, "status")
                self.assertEqual(status["refund_mismatch_vaults"], [])


class TestProposalWindowGate(unittest.TestCase):
    """Premise check 2026-12-13: the spec section 2 24 h proposal
    timeout was enforced nowhere. A vault proposed 30 days in
    the past funded and activated today and settled at the
    maturity trigger the same day -- stale-P0 collateral, no
    hedge period, no stability fee -- with status() clean."""

    def propose(self, led, created_at=CREATED):
        return led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                           oracle_pubkey32=ORACLE_PK,
                           mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                           created_at=created_at)

    def fund_fixture(self, led, vid, now, suffix="w"):
        return led.fund(vid, user_txid=f"fixture-{suffix}u",
                        hp_txid=f"fixture-{suffix}h",
                        user_confirmations=1, hp_confirmations=1,
                        mode="offline-fixture", now=now)

    def test_funding_outside_24h_window_refused(self):
        for now in (CREATED - 1, CREATED + 86_401,
                    CREATED + 30 * 86_400):
            led = ledger_mod.Ledger()
            vault = self.propose(led)
            with self.assertRaises(ledger_mod.LedgerError):
                self.fund_fixture(led, vault["vault_id"], now)
            self.assertEqual(led.status(vault["vault_id"])["state"],
                             "PROPOSED")
            self.assertIsNone(
                led.status(vault["vault_id"])["funding"])
        # Both window edges fund cleanly.
        for now in (CREATED, CREATED + 86_400):
            led = ledger_mod.Ledger()
            vault = self.propose(led)
            funded = self.fund_fixture(led, vault["vault_id"], now)
            self.assertEqual(funded["state"], "FUNDED")
            self.assertEqual(
                led.status()["funding_mismatch_vaults"], [])

    def test_signet_funding_refuses_rehearsal_clock(self):
        wall = int(time.time())
        led = ledger_mod.Ledger()
        vault = self.propose(led, created_at=wall - 30 * 86_400)
        addr = vault["funding_address"]
        output = {"address": addr, "sats": 11_111_111, "vout": 0,
                  "unspent": True, "block_time": wall}
        # Backdated rehearsal clock, and a funding block confirmed
        # 30 days after the window: both refused, state unchanged.
        # (A block confirmed inside the window books late instead;
        # see test_confirmed_funding_books_after_window.)
        for now in (wall - 30 * 86_400, wall):
            with self.assertRaises(ledger_mod.LedgerError):
                led.fund(vault["vault_id"], user_txid="ab" * 32,
                         hp_txid="cd" * 32, user_confirmations=1,
                         hp_confirmations=1, mode="signet", now=now,
                         user_funding_output=output,
                         hp_funding_output=dict(output, vout=1))
        self.assertEqual(led.status(vault["vault_id"])["state"],
                         "PROPOSED")

    def test_confirmed_funding_books_after_window(self):
        # Premise check 2026-12-14: the 24 h proposal window was
        # judged at booking, but spec section 2 bounds when the
        # funding tx confirms. WP5 co-signs the exit set,
        # broadcasts, waits for confirmations, then books -- a
        # lock confirmed at T+2 h booked after T+24 h refused, and
        # the only exit was a plain PROPOSED cancel asserting
        # nothing was locked, over 2C locked on-chain. The window
        # now judges each funding block's timestamp; the late
        # booking is labelled confirmed-funding.
        wall = int(time.time())
        created = wall - 25 * 3600
        led = ledger_mod.Ledger()
        vault = self.propose(led, created_at=created)
        addr = vault["funding_address"]
        output = {"address": addr, "sats": 11_111_111, "vout": 0,
                  "unspent": True, "block_time": created + 7200}
        base = dict(user_txid="ab" * 32, hp_txid="cd" * 32,
                    user_confirmations=140, hp_confirmations=139,
                    mode="signet", now=wall)
        # A block confirmed after the window, a missing/bool
        # block_time, and one beyond miner skew ahead of booking
        # all refuse, state unchanged.
        for bad in (dict(output, block_time=created + 86_401 + 7200),
                    {k: v for k, v in output.items()
                     if k != "block_time"},
                    dict(output, block_time=True),
                    dict(output, block_time=wall + 7201)):
            with self.assertRaises(ledger_mod.LedgerError):
                led.fund(vault["vault_id"],
                         user_funding_output=bad,
                         hp_funding_output=dict(output, vout=1),
                         **base)
            self.assertEqual(
                led.status(vault["vault_id"])["state"], "PROPOSED")
        funded = led.fund(vault["vault_id"],
                          user_funding_output=output,
                          hp_funding_output=dict(output, vout=1),
                          **base)
        self.assertEqual(funded["state"], "FUNDED")
        event = [e for e in led.data["events"]
                 if e["to"] == "FUNDED"][0]
        self.assertEqual(event["detail"]["booking"],
                         "confirmed-funding")
        self.assertEqual(
            led.status()["funding_mismatch_vaults"], [])
        activated = led.activate(
            vault["vault_id"], now=wall,
            funding_unspent={"user": True, "hp": True})
        self.assertEqual(activated["state"], "ACTIVE")
        self.assertEqual(
            led.status()["funding_mismatch_vaults"], [])
        # A roll attestation with no usable price refuses cleanly
        # in the CLI funding read instead of crashing the division.
        for att in ({}, {"price_usd_cents": 0},
                    {"price_usd_cents": "11700000"}, None):
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._expected_funding(
                    led, vault["vault_id"],
                    attestation=att if att is not None else {})
        # Editing the recorded block_time out of the window is
        # flagged, never clean.
        led.data["vaults"][vault["vault_id"]]["funding"][
            "user_output"]["block_time"] = created + 86_401 + 7200
        self.assertEqual(
            led.status()["funding_mismatch_vaults"],
            [vault["vault_id"]])

    def test_activation_window_and_clock(self):
        led = ledger_mod.Ledger()
        vault = self.propose(led)
        vid = vault["vault_id"]
        self.fund_fixture(led, vid, CREATED + 3600)
        for now in (CREATED, CREATED + 604_800,
                    CREATED + 30 * 86_400):
            with self.assertRaises(ledger_mod.LedgerError):
                led.activate(vid, now=now)
            self.assertEqual(led.status(vid)["state"], "FUNDED")
            self.assertEqual(
                led.status(vid)["satd_minted_cents"], 0)
        activated = led.activate(vid, now=CREATED + 604_799)
        self.assertEqual(activated["state"], "ACTIVE")
        self.assertEqual(
            led.status()["activation_mismatch_vaults"], [])
        # Signet activation is wall-clock only.
        wall = int(time.time())
        led2 = ledger_mod.Ledger()
        vault2 = self.propose(led2, created_at=wall - 3600)
        addr = vault2["funding_address"]
        output = {"address": addr, "sats": 11_111_111, "vout": 0,
                  "unspent": True, "block_time": wall - 1800}
        led2.fund(vault2["vault_id"], user_txid="ab" * 32,
                  hp_txid="cd" * 32, user_confirmations=1,
                  hp_confirmations=1, mode="signet", now=wall,
                  user_funding_output=output,
                  hp_funding_output=dict(output, vout=1))
        with self.assertRaises(ledger_mod.LedgerError):
            led2.activate(vault2["vault_id"], now=wall - 3600,
                          funding_unspent={"user": True,
                                           "hp": True})
        self.assertEqual(
            led2.activate(vault2["vault_id"], now=wall,
                          funding_unspent={"user": True,
                                           "hp": True})["state"],
            "ACTIVE")

    def test_edited_event_timestamps_are_flagged(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        for event in led.data["events"]:
            if event["to"] == "FUNDED":
                event["ts"] = CREATED + 86_401
        self.assertEqual(led.status()["funding_mismatch_vaults"],
                         [vid])
        led2 = ledger_mod.Ledger()
        vault2 = active_vault(led2)
        vid2 = vault2["vault_id"]
        for event in led2.data["events"]:
            if event["to"] == "ACTIVE":
                event["ts"] = CREATED + 604_800
        self.assertEqual(
            led2.status()["activation_mismatch_vaults"], [vid2])
        with self.assertRaises(ledger_mod.LedgerError):
            led2.redeem(vid2, attestation(vid2, 9_900_000),
                        ORACLE_PK, now=CREATED + 3600)

    def test_non_integer_terms_refused_at_propose(self):
        led = ledger_mod.Ledger()
        for kwargs in ({"mint_cents": 1_000_000.9},
                       {"p0_cents": 9_000_000.0},
                       {"created_at": CREATED + 0.5},
                       {"mint_cents": True},
                       {"created_at": -1}):
            args = dict(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=CREATED)
            args.update(kwargs)
            with self.assertRaises(ledger_mod.LedgerError):
                led.propose(**args)
        self.assertEqual(led.status()["vaults"], [])

    def test_u64_terms_gate_refuses_and_flags(self):
        # Premise check 2026-12-14: terms are u64 in the vault-id
        # preimage, but only their sign was judged -- a mint or
        # created_at at/above 2**64 crashed propose() with a raw
        # OverflowError, and a hand-edited record carrying one
        # crashed status() instead of being flagged.
        led = ledger_mod.Ledger()
        for kwargs in ({"mint_cents": 2**64},
                       {"p0_cents": 2**64},
                       {"created_at": 2**64},
                       # Maturity must stay inside u64 too.
                       {"created_at": 2**64 - 604_800}):
            args = dict(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=CREATED)
            args.update(kwargs)
            with self.assertRaises(ledger_mod.LedgerError):
                led.propose(**args)
        self.assertEqual(led.status()["vaults"], [])
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        for field in ("mint_cents", "p0_cents", "created_at"):
            record = led.data["vaults"][vid]
            original = record[field]
            record[field] = 2**64
            self.assertEqual(
                led.status()["terms_mismatch_vaults"], [vid], field)
            record[field] = original
        self.assertEqual(led.status()["terms_mismatch_vaults"], [])

    def test_cap_grid_entry_price_gate_refuses_and_flags(self):
        # Premise check 2026-12-15: Rust VaultTerms refuses an
        # entry price past u64::MAX / 2 (its 2.0x cap grid price
        # overflows u64 cents), but propose() judged only the u64
        # encoding -- mint and P0 both at u64::MAX proposed and
        # audited clean at 1e8 sats/side, a vault whose terms and
        # 301-CET grid the Rust signer can never build whole.
        led = ledger_mod.Ledger()
        max_u64 = 2**64 - 1
        for p0 in (max_u64 // 2 + 1, max_u64):
            with self.assertRaises(ledger_mod.LedgerError):
                led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=max_u64, p0_cents=p0,
                            created_at=CREATED)
        self.assertEqual(led.status()["vaults"], [])
        # The boundary itself still proposes: cap price is
        # max_u64 - 1 cents, collateral 2e8 sats/side.
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=max_u64,
                            p0_cents=max_u64 // 2,
                            created_at=CREATED)
        self.assertEqual(vault["collateral_sats_per_side"],
                         200_000_000)
        self.assertEqual(led.status()["terms_mismatch_vaults"], [])
        # A hand-edited record past the bound is flagged, not
        # trusted, even though P0 still fits the u64 encoding.
        record = led.data["vaults"][vault["vault_id"]]
        record["p0_cents"] = max_u64 // 2 + 1
        self.assertEqual(led.status()["terms_mismatch_vaults"],
                         [vault["vault_id"]])


class TestWriterBoundaryStrictness(unittest.TestCase):
    """Premise check 2026-12-13: the evidence/seed writers booked
    records their own re-derivation condemned, or crashed raw.

    CET evidence with bool confirmations (True == 1) settled a
    Signet vault and stored a record status() then flagged as a
    settlement mismatch; a bool vout matched the vout-1 funding
    outpoint (True == 1) and passed even the checker; extra keys
    were silently dropped; non-dict evidence/inputs/outputs and a
    non-string cet_txid raised AttributeError/TypeError instead
    of refusing. The fund seed truncated bool/float sats to 1,
    and a non-string note or negative `now` booked a seed its
    own checker flagged, freezing the fund. All of it now
    refuses with LedgerError, state unchanged."""

    def test_malformed_cet_evidence_refused_state_unchanged(self):
        helper = TestCetEvidence()
        led = ledger_mod.Ledger()
        vault = helper.signet_active(led)
        vid = vault["vault_id"]
        att = attestation(vid, 9_900_000, end=helper.wall)
        good = helper.evidence(10_101_010, 12_121_000)
        bad = [
            dict(cet_txid="ef" * 32,
                 cet_evidence=helper.evidence(
                     10_101_010, 12_121_000, confirmations=True)),
            dict(cet_txid="ef" * 32, cet_evidence={
                **good, "inputs": [{"txid": "ab" * 32, "vout": 0},
                                   {"txid": "cd" * 32,
                                    "vout": True}]}),
            dict(cet_txid="ef" * 32,
                 cet_evidence={**good, "note": "extra"}),
            dict(cet_txid="ef" * 32, cet_evidence={
                **good, "inputs": [
                    {"txid": "ab" * 32, "vout": 0, "x": 1},
                    {"txid": "cd" * 32, "vout": 1}]}),
            dict(cet_txid="ef" * 32, cet_evidence={
                **good, "outputs": [
                    {"address": helper.USER_PAYOUT,
                     "sats": 10_101_010, "x": 1},
                    {"address": helper.HP_PAYOUT,
                     "sats": 12_121_000}]}),
            dict(cet_txid="ef" * 32, cet_evidence="not-a-dict"),
            dict(cet_txid="ef" * 32,
                 cet_evidence={**good, "inputs": ["x", "y"]}),
            dict(cet_txid="ef" * 32,
                 cet_evidence={**good, "outputs": ["x"]}),
            dict(cet_txid=123, cet_evidence=good),
            dict(cet_txid="", cet_evidence=good),
        ]
        for kwargs in bad:
            with self.assertRaises(ledger_mod.LedgerError):
                led.settle(vid, att, ORACLE_PK, now=helper.wall,
                           manual=True, **kwargs)
            self.assertEqual(led.status(vid)["state"], "ACTIVE")
        settled, _ = led.settle(vid, att, ORACLE_PK,
                                now=helper.wall, manual=True,
                                cet_txid="ef" * 32,
                                cet_evidence=good)
        self.assertEqual(settled["state"], "SETTLED")
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [])
        # A hand-edited bool vout in the stored evidence is now
        # flagged too, not matched against the vout-1 outpoint.
        record = led.data["vaults"][vid]
        record["settlement"]["cet_evidence"]["inputs"][1]["vout"] \
            = True
        self.assertEqual(
            led.status()["settlement_mismatch_vaults"], [vid])

    def test_malformed_fund_seed_refused_state_unchanged(self):
        led = ledger_mod.Ledger()
        for args, kwargs in (
                ((True,), {}), ((1.9,), {}), (("100",), {}),
                ((0,), {}), ((-5,), {}),
                ((21_000_000 * 100_000_000 + 1,), {}),
                ((100,), {"note": 123}),
                ((100,), {"now": -1}),
                ((100,), {"now": 1.9}),
                ((100,), {"now": True})):
            with self.assertRaises(ledger_mod.LedgerError):
                led.seed_insurance_fund_sats(*args, **kwargs)
            self.assertEqual(led.status()["insurance_fund_sats"], 0)
            self.assertFalse(
                led.status()["insurance_fund_sats_mismatch"])
        self.assertEqual(
            led.seed_insurance_fund_sats(100, note="demo",
                                         now=CREATED), 100)
        self.assertFalse(
            led.status()["insurance_fund_sats_mismatch"])


class TestExactShapeRecordGate(unittest.TestCase):
    """Premise check 2026-12-13: every re-derivation audit checks
    the fields it knows, so a field no writer writes passed all
    of them. A hand-added "beneficiary"/"private_key" on a vault
    record and an "operator_note" on an event left status()
    clean and the vault still accrued its stability fee; an
    orphan event for a nonexistent vault and a vault record
    filed under a different dict key than its vault_id did the
    same, and a non-object/empty vault record crashed status()
    instead of being flagged. Records now count only in writer
    shape (a vault may lack pre-guard fields, never carry extra
    ones; an event is exact and names a held vault), operations
    refuse while unaudited content stands, and cancel stays the
    flagged safe exit."""

    def test_unaudited_content_flagged_and_operations_refuse(self):
        tampers = [
            lambda led, vid: led.data["vaults"][vid].update(
                beneficiary="attacker", private_key="deadbeef"),
            lambda led, vid: led.data["events"][-1].update(
                operator_note="y"),
            lambda led, vid: led.data["events"].append({
                "ts": 1, "vault_id": "ff" * 32, "from": None,
                "to": "PROPOSED", "attestation": None, "txids": {},
                "detail": {"private_key": "x"}}),
            lambda led, vid: led.data["events"].append([]),
        ]
        for tamper in tampers:
            led = ledger_mod.Ledger()
            vid = active_vault(led)["vault_id"]
            tamper(led, vid)
            status = led.status()
            self.assertTrue(status["unaudited_field_vaults"]
                            or status["unaudited_events"])
            with self.assertRaises(ledger_mod.LedgerError):
                led.accrue_stability_fee(
                    vid, 7, now=CREATED + 7 * 86_400)
            with self.assertRaises(ledger_mod.LedgerError):
                led.settle(vid, attestation(vid, 9_900_000),
                           ORACLE_PK, now=CREATED + 3600,
                           manual=True)
            self.assertEqual(led.status(vid)["state"], "ACTIVE")
            self.assertEqual(
                len(led.status(vid)["fees"]), 1)  # mint fee only
        # The clean record still operates.
        led = ledger_mod.Ledger()
        vid = active_vault(led)["vault_id"]
        self.assertEqual(led.status()["unaudited_field_vaults"], [])
        self.assertEqual(led.status()["unaudited_events"], 0)
        self.assertEqual(
            led.accrue_stability_fee(vid, 7,
                                     now=CREATED + 7 * 86_400), 575)

    def test_renamed_and_malformed_records_flagged_not_crash(self):
        led = ledger_mod.Ledger()
        vid = active_vault(led)["vault_id"]
        led.data["vaults"]["aa" * 32] = led.data["vaults"].pop(vid)
        status = led.status()
        self.assertEqual(status["unaudited_field_vaults"],
                         ["aa" * 32])
        self.assertEqual(status["unaudited_events"], 3)
        with self.assertRaises(ledger_mod.LedgerError):
            led.accrue_stability_fee("aa" * 32, 7,
                                     now=CREATED + 7 * 86_400)
        for record in ([], {}):
            led = ledger_mod.Ledger()
            led.data["vaults"]["aa"] = record
            status = led.status()
            self.assertEqual(status["unaudited_field_vaults"],
                             ["aa"])
            self.assertEqual(status["terms_mismatch_vaults"],
                             ["aa"])
        # Cancel stays the safe exit for a bad record, flagged.
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        led.data["vaults"][vid]["beneficiary"] = "attacker"
        with self.assertRaises(ledger_mod.LedgerError):
            led.fund(vid, user_txid="fixture-u", hp_txid="fixture-h",
                     user_confirmations=1, hp_confirmations=1,
                     mode="offline-fixture", now=CREATED)
        led.cancel(vid, now=CREATED)
        self.assertEqual(led.status(vid)["state"], "CANCELLED")
        self.assertEqual(led.status()["unaudited_field_vaults"],
                         [vid])



class TestIdentityStateGate(unittest.TestCase):
    """Premise check 2026-12-14: the checkers flag a record with no
    writer state or a non-string vault_id, but operations indexed
    vault["state"] / used vault_id as a dict key before any checker
    ran -- an empty record, a deleted state, or a vault_id edited
    to a JSON array crashed fund/activate/settle/cancel with
    KeyError/TypeError instead of the LedgerError refusal the CLI
    reports, and cancel wrote an event naming the edited id. A
    record with no known state now refuses every write cleanly
    (status() keeps flagging it; no exit is invented over an
    unknown lock), the shape checker flags a non-string vault_id
    instead of raising, and cancel stays the safe exit for an
    identity-edited record, booking its event under the addressed
    dict key while the record stays flagged unaudited."""

    def proposed(self):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        return led, vault["vault_id"]

    def test_stateless_record_refuses_every_write_cleanly(self):
        tampers = [
            lambda led, vid: led.data["vaults"].__setitem__(vid, {}),
            lambda led, vid: led.data["vaults"][vid].pop("state"),
            lambda led, vid: led.data["vaults"][vid].__setitem__(
                "state", []),
            lambda led, vid: led.data["vaults"][vid].__setitem__(
                "state", "BOGUS"),
        ]
        for tamper in tampers:
            led, vid = self.proposed()
            tamper(led, vid)
            before = json.dumps(led.data, sort_keys=True)
            writes = [
                lambda: led.fund(
                    vid, user_txid="fixture-u", hp_txid="fixture-h",
                    user_confirmations=1, hp_confirmations=1,
                    mode="offline-fixture", now=CREATED),
                lambda: led.activate(vid, now=CREATED),
                lambda: led.accrue_stability_fee(
                    vid, 7, now=CREATED + 7 * 86_400),
                lambda: led.settle(
                    vid, attestation(vid, 9_900_000), ORACLE_PK,
                    now=CREATED + 3600, manual=True),
                lambda: led.cancel(vid, now=CREATED),
            ]
            for write in writes:
                with self.assertRaises(ledger_mod.LedgerError):
                    write()
            self.assertEqual(
                json.dumps(led.data, sort_keys=True), before)
            status = led.status()
            self.assertTrue(
                vid in status["unaudited_field_vaults"]
                or vid in status["terms_mismatch_vaults"]
                or vid in status["funding_mismatch_vaults"])

    def test_non_string_vault_id_flagged_and_cancel_books_key(self):
        for bad_id in ([], {}, None, 7):
            led, vid = self.proposed()
            led.data["vaults"][vid]["vault_id"] = bad_id
            with self.assertRaises(ledger_mod.LedgerError):
                led.fund(vid, user_txid="fixture-u",
                         hp_txid="fixture-h", user_confirmations=1,
                         hp_confirmations=1, mode="offline-fixture",
                         now=CREATED)
            with self.assertRaises(ledger_mod.LedgerError):
                led.accrue_stability_fee(
                    vid, 7, now=CREATED + 7 * 86_400)
            # Cancel is still the safe exit, and its event names the
            # addressed key, never the edited identity.
            led.cancel(vid, now=CREATED)
            self.assertEqual(led.data["vaults"][vid]["state"],
                             "CANCELLED")
            self.assertEqual(led.data["events"][-1]["vault_id"], vid)
            status = led.status()
            self.assertEqual(status["unaudited_field_vaults"], [vid])
            self.assertEqual(status["unaudited_events"], 0)
        # A deleted vault_id takes the same safe exit.
        led, vid = self.proposed()
        led.data["vaults"][vid].pop("vault_id")
        led.cancel(vid, now=CREATED)
        self.assertEqual(led.data["events"][-1]["vault_id"], vid)
        self.assertEqual(
            led.status()["unaudited_field_vaults"], [vid])


class TestLedgerSaveGate(unittest.TestCase):
    """save() must never write through a planted symlink, and a
    booked transition must survive a crash (fsync before rename,
    directory fsync after) -- the ledger is the WP5 evidence."""

    def test_planted_tmp_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            victim = os.path.join(d, "victim.txt")
            with open(victim, "w") as f:
                f.write("ORIGINAL")
            path = os.path.join(d, "ledger.json")
            os.symlink(victim, path + ".tmp")
            ledger_mod.Ledger(path).save()
            with open(victim) as f:
                self.assertEqual(f.read(), "ORIGINAL")
            self.assertFalse(os.path.islink(path))
            reloaded = ledger_mod.Ledger(path)
            self.assertEqual(reloaded.data["version"], 1)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_rewrite_preserves_mode_and_leaves_no_temp(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            os.chmod(path, 0o640)
            led.data["insurance_fund_cents"] = 123
            led.save()
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                123)
            # The empty lost-update lock beside the ledger is
            # expected (never unlinked); no temp file remains.
            self.assertEqual(sorted(os.listdir(d)),
                             ["ledger.json", "ledger.json.lock"])

    def test_nan_refuses_and_keeps_previous_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            led.data["insurance_fund_cents"] = float("nan")
            with self.assertRaises(ledger_mod.LedgerError):
                led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                0)
            self.assertEqual(sorted(os.listdir(d)),
                             ["ledger.json", "ledger.json.lock"])

    def test_stale_writer_refuses_instead_of_erasing_booking(self):
        # Lost-update gate: two writers load the same state (two
        # CLI commands started together); the first books, the
        # second must refuse rather than silently erase the
        # first booking -- before this, seeds of 500 and 700
        # sats on a 1,000-sat fund both reported success and
        # left 1,700, not 2,200.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            ledger_mod.Ledger(path).seed_insurance_fund_sats(
                1_000, note="init")
            first = ledger_mod.Ledger(path)
            stale = ledger_mod.Ledger(path)
            self.assertEqual(
                first.seed_insurance_fund_sats(500, note="first"),
                1_500)
            with self.assertRaises(ledger_mod.LedgerError):
                stale.seed_insurance_fund_sats(700, note="stale")
            reloaded = ledger_mod.Ledger(path)
            self.assertEqual(
                reloaded.data["insurance_fund_sats"], 1_500)
            # After reloading, the same booking goes through.
            self.assertEqual(
                reloaded.seed_insurance_fund_sats(700, note="retry"),
                2_200)
            # Sequential saves from one object keep working, and
            # the lock file is private.
            self.assertEqual(
                reloaded.seed_insurance_fund_sats(1, note="again"),
                2_201)
            self.assertEqual(
                os.stat(path + ".lock").st_mode & 0o777, 0o600)
            # A ledger created by another writer after this one
            # loaded "no file" is likewise never overwritten.
            fresh_path = os.path.join(d, "fresh.json")
            early = ledger_mod.Ledger(fresh_path)
            ledger_mod.Ledger(fresh_path).seed_insurance_fund_sats(
                10, note="creator")
            with self.assertRaises(ledger_mod.LedgerError):
                early.seed_insurance_fund_sats(20, note="early")
            self.assertEqual(
                ledger_mod.Ledger(fresh_path)
                .data["insurance_fund_sats"], 10)
            # A planted symlink at the lock path refuses the save
            # and is never followed.
            victim = os.path.join(d, "victim.txt")
            with open(victim, "w") as f:
                f.write("ORIGINAL")
            linked_path = os.path.join(d, "linked.json")
            os.symlink(victim, linked_path + ".lock")
            with self.assertRaises(ledger_mod.LedgerError):
                ledger_mod.Ledger(linked_path) \
                    .seed_insurance_fund_sats(1, note="linked")
            with open(victim) as f:
                self.assertEqual(f.read(), "ORIGINAL")
            self.assertFalse(os.path.exists(linked_path))



class TestLedgerFilesystemResistance(unittest.TestCase):
    """Aliasing/replacement resistance for the CLI ledger store,
    parity with the engine/frost durable stores, adapted to this
    structure: the lock is held only across save's
    check-and-replace and load happens in __init__ without it.

    Real filesystem operations only: hard links, symlinks,
    directory modes, and chown to another uid (skipping where
    chown is not permitted rather than faking the filesystem,
    the same pattern as the engine-store tests). Every refusal
    is LedgerError and byte-identical: nothing created (in
    particular no alias lock), nothing modified.
    """

    def make_dir(self, base, name, mode):
        path = os.path.join(base, name)
        os.mkdir(path)
        os.chmod(path, mode)

        def restore_mode():
            # Runs after the TemporaryDirectory context exits,
            # so the directory may already be gone.
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass

        self.addCleanup(restore_mode)
        return path

    def chown_to_other(self, path):
        other_uid = 65534 if os.geteuid() != 65534 else 65533
        try:
            os.chown(path, other_uid, -1)
        except (PermissionError, OSError) as exc:
            self.skipTest(
                f"cannot chown to another uid here: {exc}")
        self.assertEqual(os.stat(path).st_uid, other_uid)
        return other_uid

    @staticmethod
    def read_bytes(path):
        with open(path, "rb") as f:
            return f.read()

    def test_hard_linked_ledger_refused_load_and_save_both_names(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            alias = os.path.join(d, "alias.json")
            led = ledger_mod.Ledger(path)
            led.save()
            # Loaded under the alias name before the alias exists,
            # so its save reaches the save path (load under a
            # hard-linked name refuses in the constructor).
            alias_led = ledger_mod.Ledger(alias)
            before = self.read_bytes(path)
            os.link(path, alias)
            # An alias name carries a different .lock, so a writer
            # under it could save concurrently over one ledger
            # and fork it at the atomic-replace write; both names
            # refuse on load and on save, byte-identical, and no
            # alias lock is created by the refused save.
            for name in (path, alias):
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "hard links"):
                    ledger_mod.Ledger(name)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                led.save()
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                alias_led.save()
            self.assertFalse(os.path.exists(alias + ".lock"))
            self.assertEqual(self.read_bytes(path), before)
            self.assertEqual(self.read_bytes(alias), before)
            # Removing the alias restores the legitimate flow.
            os.unlink(alias)
            led.data["insurance_fund_cents"] = 7
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                7)

    def test_oversized_ledger_refused_by_size_before_parse(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            with open(path, "wb") as f:
                f.seek(ledger_mod.MAX_LEDGER_BYTES)
                f.write(b"\x00")
            before = os.path.getsize(path)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "ceiling"):
                ledger_mod.Ledger(path)
            self.assertEqual(os.path.getsize(path), before)

    def test_valid_ledger_refused_with_lowered_ceiling_then_loads(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            size = os.path.getsize(path)
            self.assertGreater(size, 0)
            with unittest.mock.patch.object(
                    ledger_mod, "MAX_LEDGER_BYTES", size - 1):
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "ceiling"):
                    ledger_mod.Ledger(path)
            self.assertEqual(
                ledger_mod.Ledger(path).data["version"], 1)

    def test_hard_linked_lock_refused_and_after_load(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            lock = path + ".lock"
            alias = os.path.join(d, "lock-alias")
            with open(lock, "wb"):
                pass
            os.link(lock, alias)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                ledger_mod.Ledger(path).save()
            # Nothing was created by the refused save.
            self.assertFalse(os.path.exists(path))
            os.unlink(alias)
            led = ledger_mod.Ledger(path)
            led.save()
            before = self.read_bytes(path)
            # A hard link added to the lock after load refuses
            # the next save instead of persisting under an
            # aliased lock, byte-identical, no temp litter.
            os.link(lock, alias)
            led.data["insurance_fund_cents"] = 9
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                led.save()
            self.assertEqual(self.read_bytes(path), before)
            self.assertEqual(
                sorted(os.listdir(d)),
                ["ledger.json", "ledger.json.lock", "lock-alias"])
            os.unlink(alias)
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                9)

    def test_symlink_and_nonregular_ledger_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            ledger_mod.Ledger(path).save()
            before = self.read_bytes(path)
            # A symlinked alias carries a different .lock, exactly
            # like a hard link: load and save refuse, the target
            # is untouched, and no alias lock is created.
            alias = os.path.join(d, "alias.json")
            alias_led = ledger_mod.Ledger(alias)
            os.symlink(path, alias)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "symlink"):
                ledger_mod.Ledger(alias)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "symlink"):
                alias_led.save()
            self.assertFalse(os.path.exists(alias + ".lock"))
            self.assertEqual(self.read_bytes(path), before)
            # A dangling symlink is a planted alias name, not
            # "no ledger yet": it refuses instead of starting
            # empty and replacing the link on save.
            dangling = os.path.join(d, "dangling.json")
            os.symlink(os.path.join(d, "missing.json"), dangling)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "symlink"):
                ledger_mod.Ledger(dangling)
            # A fifo/directory at the ledger path refuses as
            # non-regular instead of blocking on open or
            # crashing; the save path refuses the same way.
            fifo = os.path.join(d, "fifo.json")
            fifo_led = ledger_mod.Ledger(fifo)
            os.mkfifo(fifo)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "not a regular file"):
                ledger_mod.Ledger(fifo)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "not a regular file"):
                fifo_led.save()
            self.assertFalse(os.path.exists(fifo + ".lock"))
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "not a regular file"):
                ledger_mod.Ledger(d)

    def test_writable_non_sticky_parent_refused_nothing_created(self):
        with tempfile.TemporaryDirectory() as d:
            for mode in (0o770, 0o777):
                directory = self.make_dir(
                    d, f"open-{mode:o}", mode)
                path = os.path.join(directory, "ledger.json")
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "sticky"):
                    ledger_mod.Ledger(path).save()
                # Nothing created inside the unsafe directory:
                # no ledger, no lock.
                self.assertEqual(os.listdir(directory), [])

    def test_writable_non_sticky_ancestor_refused(self):
        with tempfile.TemporaryDirectory() as d:
            ancestor = self.make_dir(d, "ancestor-open", 0o777)
            inner = os.path.join(ancestor, "private")
            os.mkdir(inner)
            os.chmod(inner, 0o700)
            path = os.path.join(inner, "ledger.json")
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "ancestor directory"):
                ledger_mod.Ledger(path).save()
            self.assertEqual(os.listdir(inner), [])
            # Fixing the ancestor mode restores the flow.
            os.chmod(ancestor, 0o700)
            ledger_mod.Ledger(path).save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["version"], 1)

    def test_parent_made_writable_after_load_refuses_save(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            before = self.read_bytes(path)
            os.chmod(d, 0o777)
            try:
                led.data["insurance_fund_cents"] = 11
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "sticky"):
                    led.save()
            finally:
                os.chmod(d, 0o700)
            self.assertEqual(self.read_bytes(path), before)
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                11)

    def test_sticky_writable_parent_allowed(self):
        # A sticky directory (1777, like /tmp) only lets an
        # entry's owner unlink/rename it, so a ledger may live
        # there (the squatted-name case is refused separately by
        # the foreign-ownership check).
        with tempfile.TemporaryDirectory() as d:
            directory = self.make_dir(d, "sticky", 0o1777)
            path = os.path.join(directory, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            led.data["insurance_fund_cents"] = 13
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                13)
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(os.stat(path + ".lock").st_mode),
                0o600)

    def test_foreign_owned_directory_refused(self):
        # A directory owned by another user can be chmodded and
        # its entries renamed by that user regardless of mode
        # bits (the sticky bit does not bind the directory
        # owner), so the chain refuses it even at mode 0700.
        with tempfile.TemporaryDirectory() as d:
            directory = self.make_dir(d, "foreign", 0o700)
            path = os.path.join(directory, "ledger.json")
            self.chown_to_other(directory)

            def restore_owner():
                try:
                    os.chown(directory, os.geteuid(), -1)
                except OSError:
                    pass

            self.addCleanup(restore_owner)
            try:
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "owned by uid"):
                    ledger_mod.Ledger(path).save()
            finally:
                os.chown(directory, os.geteuid(), -1)
            # Nothing was created inside it, and restoring
            # ownership restores the flow.
            self.assertEqual(os.listdir(directory), [])
            ledger_mod.Ledger(path).save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["version"], 1)

    def test_foreign_owned_lock_squat_refused(self):
        # In a sticky shared directory another local user can
        # squat the lock name world-writable: the lock inode
        # would be theirs to unlink/replace at will (the sticky
        # bit does not bind the file owner), defeating the save
        # lock. Save must refuse with LedgerError and
        # create/change nothing.
        with tempfile.TemporaryDirectory() as d:
            directory = self.make_dir(d, "sticky-squat", 0o1777)
            path = os.path.join(directory, "ledger.json")
            squat = path + ".lock"
            with open(squat, "wb") as handle:
                handle.write(b"squatted")
            os.chmod(squat, 0o666)
            other_uid = self.chown_to_other(squat)
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "owned by uid"):
                ledger_mod.Ledger(path).save()
            self.assertFalse(os.path.exists(path))
            self.assertEqual(
                os.listdir(directory), ["ledger.json.lock"])
            self.assertEqual(self.read_bytes(squat), b"squatted")
            self.assertEqual(
                stat.S_IMODE(os.stat(squat).st_mode), 0o666)
            self.assertEqual(os.stat(squat).st_uid, other_uid)
            # Clearing the squatted name restores the flow (the
            # directory owner may unlink it in a sticky dir).
            os.unlink(squat)
            ledger_mod.Ledger(path).save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["version"], 1)

    def test_foreign_owned_ledger_and_lock_refused(self):
        # A ledger/lock file owned by another uid was not
        # written by this user; load and save refuse explicitly
        # as foreign-owned (not only via mode/open failure),
        # byte-identical, and restoring ownership restores the
        # legitimate flow.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            led = ledger_mod.Ledger(path)
            led.save()
            before = self.read_bytes(path)
            self.chown_to_other(path)
            try:
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "owned by uid"):
                    ledger_mod.Ledger(path)
                led.data["insurance_fund_cents"] = 17
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "owned by uid"):
                    led.save()
                self.assertEqual(self.read_bytes(path), before)
            finally:
                os.chown(path, os.geteuid(), -1)
            led.save()
            before = self.read_bytes(path)
            lock = path + ".lock"
            self.chown_to_other(lock)
            try:
                led.data["insurance_fund_cents"] = 19
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "owned by uid"):
                    led.save()
                self.assertEqual(self.read_bytes(path), before)
            finally:
                os.chown(lock, os.geteuid(), -1)
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                19)

    def test_aliasing_mid_save_refuses_before_rename(self):
        # The lock is held only across one save, so there is no
        # lifetime in which to tamper between operations; the
        # mid-save window is reached by wrapping the temp-file
        # creation save() itself calls (a test-side mock, no
        # production hook): the tamper lands after the
        # before-temp checks and must be caught by the
        # before-rename re-checks, byte-identical with the temp
        # file removed, and clearing it restores the flow.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")
            lock = path + ".lock"
            led = ledger_mod.Ledger(path)
            led.save()
            real_mkstemp = ledger_mod.tempfile.mkstemp

            def save_tampering(action):
                def wrapper(*args, **kwargs):
                    result = real_mkstemp(*args, **kwargs)
                    action()
                    return result
                with mock.patch.object(
                        ledger_mod.tempfile, "mkstemp", wrapper):
                    led.save()

            # Hard link added to the ledger mid-save.
            alias = os.path.join(d, "alias.json")
            before = self.read_bytes(path)
            led.data["insurance_fund_cents"] = 21
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                save_tampering(lambda: os.link(path, alias))
            self.assertEqual(self.read_bytes(path), before)
            self.assertEqual(self.read_bytes(alias), before)
            self.assertEqual(
                sorted(os.listdir(d)),
                ["alias.json", "ledger.json", "ledger.json.lock"])
            os.unlink(alias)
            led.save()
            # Lock replaced mid-save: the lock path no longer
            # names the held inode, so a newcomer could hold the
            # replacement concurrently.
            moved = lock + ".moved"
            before = self.read_bytes(path)
            led.data["insurance_fund_cents"] = 23

            def replace_lock():
                os.rename(lock, moved)
                with open(lock, "wb"):
                    pass

            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "no longer names"):
                save_tampering(replace_lock)
            self.assertEqual(self.read_bytes(path), before)
            os.unlink(lock)
            os.rename(moved, lock)
            led.save()
            # Lock unlinked mid-save (st_nlink 0 on the held
            # inode) refuses the same way.
            before = self.read_bytes(path)
            led.data["insurance_fund_cents"] = 25
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "hard links"):
                save_tampering(lambda: os.unlink(lock))
            self.assertEqual(self.read_bytes(path), before)
            led.save()  # recreates the lock name
            # Parent made writable mid-save.
            before = self.read_bytes(path)
            led.data["insurance_fund_cents"] = 27
            try:
                with self.assertRaisesRegex(
                        ledger_mod.LedgerError, "sticky"):
                    save_tampering(lambda: os.chmod(d, 0o777))
            finally:
                os.chmod(d, 0o700)
            self.assertEqual(self.read_bytes(path), before)
            led.save()
            self.assertEqual(
                ledger_mod.Ledger(path).data["insurance_fund_cents"],
                27)
            self.assertEqual(
                sorted(os.listdir(d)),
                ["ledger.json", "ledger.json.lock"])


class TestCliBoundaryGate(unittest.TestCase):
    """Every operator/node input at the CLI boundary refuses
    cleanly (LedgerError -> "rejected:"), never as a traceback,
    and evidence files are read boundedly.

    Premise check 2026-12-14, all reproduced before the fix: a
    mistyped --user-pubkey raised ValueError out of main(); a
    deeply nested attestation raised RecursionError past the
    refusal handler; a 20 MB attestation was read whole before
    any check; a missing/timing-out bitcoin-cli raised
    FileNotFoundError/TimeoutExpired mid-read-back; non-JSON
    node stdout raised JSONDecodeError and a JSON array raised
    AttributeError on .get()."""

    def test_invalid_hex_pubkey_is_clean_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")
            proc = subprocess.run(
                [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                 "--ledger", ledger_path, "propose",
                 "--user-pubkey", "zz", "--hp-pubkey", HP_PK.hex(),
                 "--oracle-pubkey", ORACLE_PK.hex()],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("rejected:", proc.stderr)
            self.assertIn("--user-pubkey is not valid hex",
                          proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            # No transition ran, so no ledger was written.
            self.assertFalse(os.path.exists(ledger_path))

    def test_deep_and_oversized_evidence_refused(self):
        deep = '{"a":' * 100_000 + "1" + "}" * 100_000
        oversized = '{"x":"' + "A" * 1_000_001 + '"}'
        with tempfile.TemporaryDirectory() as tmp:
            for name, loader in (
                    ("att.json", satd_mod._load_attestation),
                    ("refund.json", satd_mod._load_refund_evidence)):
                path = os.path.join(tmp, name)
                for text in (deep, oversized):
                    with open(path, "w") as f:
                        f.write(text)
                    with self.assertRaises(ledger_mod.LedgerError):
                        loader(path)
            # A deeply nested ledger file refuses the same way.
            path = os.path.join(tmp, "ledger.json")
            with open(path, "w") as f:
                f.write(deep)
            with self.assertRaises(ledger_mod.LedgerError):
                ledger_mod.Ledger(path)

    def test_node_failures_are_clean_refusals(self):
        saved = satd_mod.subprocess.run
        try:
            for boom in (
                    FileNotFoundError("no bitcoin-cli"),
                    subprocess.TimeoutExpired("bitcoin-cli", 30)):
                def run(*_a, _boom=boom, **_k):
                    raise _boom
                satd_mod.subprocess.run = run
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._signet_tx("ab" * 32)
            for stdout in ("not json", "[1, 2]", '"a string"',
                           # Duplicate keys last-wins and a
                           # float-overflow number both read as
                           # evidence before the strict parse.
                           '{"confirmations": 0, '
                           '"confirmations": 6}',
                           '{"confirmations": 1, "value": 1e999}',
                           '{"confirmations": Infinity}'):
                satd_mod.subprocess.run = (
                    lambda *_a, _out=stdout, **_k:
                    subprocess.CompletedProcess(
                        _a, 0, stdout=_out, stderr=""))
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._signet_tx("ab" * 32)
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._signet_tx_out("ab" * 32, 0)
        finally:
            satd_mod.subprocess.run = saved

    def test_float_overflow_number_refused_everywhere(self):
        # Premise check 2026-12-14: parse_constant refuses the
        # literal Infinity/NaN tokens, but 1e999 is valid JSON
        # syntax that overflows float to inf, so the ledger,
        # evidence and public-API parsers all loaded it (status
        # printed the invalid token Infinity; save crashed with
        # a raw ValueError). Finite floats still parse.
        with self.assertRaises(ledger_mod.LedgerError):
            satd_mod._parse_public_json(
                '{"value": 1e999}', "/tx/" + "ab" * 32)
        self.assertEqual(
            satd_mod._parse_public_json('{"value": 1.5}', "/tx/x"),
            {"value": 1.5})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "refund.json")
            with open(path, "w") as f:
                f.write('{"confirmations": 1e999}')
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._load_refund_evidence(path)

    def test_malformed_node_tx_shapes_refused(self):
        address = "tb1qexample"
        good_vout = {"n": 0, "value": 0.11111111,
                     "scriptPubKey": {"address": address}}
        malformed = [
            # confirmations: bool / string / negative
            {"confirmations": True, "vout": [good_vout]},
            {"confirmations": "1", "vout": [good_vout]},
            {"confirmations": -1, "vout": [good_vout]},
            # vout not a list of objects
            {"confirmations": 1, "vout": {"n": 0}},
            {"confirmations": 1, "vout": [42]},
            # value: bool / text / sub-satoshi / non-finite
            {"confirmations": 1, "vout": [
                dict(good_vout, value=True)]},
            {"confirmations": 1, "vout": [
                dict(good_vout, value="lots")]},
            {"confirmations": 1, "vout": [
                dict(good_vout, value=0.111111111)]},
            {"confirmations": 1, "vout": [
                dict(good_vout, value=float("inf"))]},
            # output index: bool / missing on the matching output
            {"confirmations": 1, "vout": [
                dict(good_vout, n=True)]},
            {"confirmations": 1, "vout": [
                {k: v for k, v in good_vout.items() if k != "n"}]},
        ]
        saved = (satd_mod._signet_tx, satd_mod._signet_tx_out)
        try:
            satd_mod._signet_tx_out = lambda txid, vout, source="node": {
                "value": 0.11111111, "confirmations": 1,
                "scriptPubKey": {"address": address}}
            for tx in malformed:
                satd_mod._signet_tx = lambda txid, source="node", _tx=tx: _tx
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=repr(tx)):
                    satd_mod._signet_funding_evidence(
                        "ab" * 32, address, 11_111_111)
            # The well-formed shape still reads back exactly.
            satd_mod._signet_tx = lambda txid, source="node": {
                "confirmations": 1, "blocktime": 1_797_246_101,
                "vout": [good_vout]}
            conf, evidence = satd_mod._signet_funding_evidence(
                "ab" * 32, address, 11_111_111)
            self.assertEqual(conf, 1)
            self.assertEqual(evidence["vout"], 0)
            # CET extraction refuses the same malformed shapes
            # instead of truncating a sub-satoshi value.
            for tx in ({"confirmations": 1, "vin": [],
                        "vout": [dict(good_vout,
                                      value=0.101010101)]},
                       {"confirmations": 1, "vin": "x",
                        "vout": []},
                       [1, 2]):
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._cet_evidence_from_tx(tx)
        finally:
            satd_mod._signet_tx, satd_mod._signet_tx_out = saved


class TestPublicApiSignetSource(unittest.TestCase):
    """Premise check 2026-12-14: Signet evidence could only be
    read from the local node, which cannot sync on this machine
    (WP1_ENVIRONMENT.md section 5, block 0 / 0 peers), so a real
    confirmed Signet tx was invisible to fund/settle -- WP5 would
    stay unbookable even after faucet coins arrive (reproduced
    against a live tip-block tx). --signet-source public-api
    reads the same evidence from the pinned public Signet API
    under the same gates; node stays the default and the source
    is never silently substituted."""

    ADDRESS = "tb1pexamplefundingaddress"
    TXID = "ab" * 32

    def public_tx(self, **overrides):
        tx = {
            "txid": self.TXID,
            "vin": [{"txid": "cd" * 32, "vout": 1}],
            "vout": [
                {"scriptpubkey_address": self.ADDRESS,
                 "value": 11_111_111},
                {"scriptpubkey_type": "op_return", "value": 0}],
            "status": {"confirmed": True, "block_height": 100,
                       "block_time": 1_797_246_101},
        }
        tx.update(overrides)
        return tx

    def serve(self, tx, spent=False, tip="102"):
        """Install a fake public API; returns the restore fn."""
        saved = (satd_mod._public_api_get_json,
                 satd_mod._public_api_get)

        def get_json(path):
            if "/outspend/" in path:
                return {"spent": spent}
            return tx

        def get(path, content_type):
            self.assertEqual(path, "/blocks/tip/height")
            return tip

        satd_mod._public_api_get_json = get_json
        satd_mod._public_api_get = get
        return lambda: setattr(
            satd_mod, "_public_api_get_json", saved[0]) or setattr(
                satd_mod, "_public_api_get", saved[1])

    def test_public_funding_evidence_matches_node_gates(self):
        restore = self.serve(self.public_tx())
        try:
            conf, evidence = satd_mod._signet_funding_evidence(
                self.TXID, self.ADDRESS, 11_111_111,
                source="public-api")
            self.assertEqual(conf, 3)  # tip 102 - height 100 + 1
            self.assertEqual(evidence, {
                "address": self.ADDRESS, "sats": 11_111_111,
                "vout": 0, "unspent": True,
                "block_time": 1_797_246_101})
            # CET extraction reads the same shape exactly,
            # OP_RETURN address None and all.
            cet = satd_mod._cet_evidence_from_tx(
                satd_mod._signet_tx(self.TXID, "public-api"))
            self.assertEqual(cet["confirmations"], 3)
            self.assertEqual(cet["inputs"],
                             [{"txid": "cd" * 32, "vout": 1}])
            self.assertEqual(cet["outputs"], [
                {"address": self.ADDRESS, "sats": 11_111_111},
                {"address": None, "sats": 0}])
        finally:
            restore()
        # A spent lock refuses, exactly as gettxout does.
        restore = self.serve(self.public_tx(), spent=True)
        try:
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_funding_evidence(
                    self.TXID, self.ADDRESS, 11_111_111,
                    source="public-api")
        finally:
            restore()
        # A reorged-out lock refuses too (premise check
        # 2026-12-14): outspend still reads spent=false, but the
        # tx is back in the mempool at 0 confirmations, and the
        # output read must carry that fact into _require_unspent
        # instead of discarding it.
        restore = self.serve(self.public_tx(
            status={"confirmed": False}))
        try:
            out = satd_mod._signet_tx_out(self.TXID, 0, "public-api")
            self.assertEqual(out["confirmations"], 0)
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._require_unspent(
                    self.TXID, 0, self.ADDRESS, 11_111_111,
                    source="public-api")
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_funding_evidence(
                    self.TXID, self.ADDRESS, 11_111_111,
                    source="public-api")
        finally:
            restore()

    def test_public_malformed_answers_refuse(self):
        cases = [
            self.public_tx(txid="ef" * 32),          # wrong tx
            self.public_tx(status={"confirmed": True,
                                   "block_height": 200}),  # > tip
            self.public_tx(status={"confirmed": "yes"}),
            self.public_tx(status={"confirmed": True,
                                   "block_height": True}),
            self.public_tx(vout=[{"scriptpubkey_address":
                                  self.ADDRESS, "value": True}]),
            self.public_tx(vout=[{"scriptpubkey_address":
                                  self.ADDRESS, "value": 0.11111111}]),
            self.public_tx(vout=[{"scriptpubkey_address": 42,
                                  "value": 11_111_111}]),
            self.public_tx(vin=[{"txid": "../tip", "vout": 0}]),
            self.public_tx(vin="x"),
        ]
        for tx in cases:
            restore = self.serve(tx)
            try:
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=repr(tx)):
                    satd_mod._signet_tx(self.TXID, "public-api")
            finally:
                restore()
        # Unconfirmed is 0 confirmations, never a refusal here;
        # the ledger's >= 1 gate decides.
        restore = self.serve(self.public_tx(
            status={"confirmed": False}))
        try:
            tx = satd_mod._signet_tx(self.TXID, "public-api")
            self.assertEqual(tx["confirmations"], 0)
        finally:
            restore()
        # Malformed tip / outspend shapes refuse too.
        restore = self.serve(self.public_tx(), tip="soon")
        try:
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_tx(self.TXID, "public-api")
        finally:
            restore()
        restore = self.serve(self.public_tx(), spent="no")
        try:
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_tx_out(self.TXID, 0, "public-api")
        finally:
            restore()

    def test_txid_validated_before_any_fetch(self):
        calls = []
        saved = satd_mod._public_api_get_json
        satd_mod._public_api_get_json = (
            lambda path: calls.append(path))
        try:
            for bad in ("../blocks/tip/height", "AB" * 32,
                        "fixture-user", "ab" * 31, "", None):
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._signet_tx(bad, "public-api")
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._signet_tx_out(bad, 0, "public-api")
            self.assertEqual(calls, [])
        finally:
            satd_mod._public_api_get_json = saved

    def test_public_transport_refuses_redirect_and_bad_shape(self):
        import urllib.error

        class Headers:
            def __init__(self, content_type):
                self._content_type = content_type

            def get_content_type(self):
                return self._content_type

        class Resp:
            def __init__(self, url, body=b"{}", status=200,
                         content_type="application/json"):
                self._url = url
                self._body = body
                self.status = status
                self.headers = Headers(content_type)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return self._url

            def read(self, _n=-1):
                body, self._body = self._body, b""
                return body

        path = f"/tx/{self.TXID}"
        url = satd_mod._PUBLIC_API_BASE + path
        saved = satd_mod._open_public_api
        try:
            for resp in (
                    Resp("https://example.com/tx"),       # redirect
                    Resp(url, status=500),
                    Resp(url, content_type="text/html")):
                satd_mod._open_public_api = (
                    lambda req, timeout, _r=resp: _r)
                with self.assertRaises(ledger_mod.LedgerError):
                    satd_mod._public_api_get(path,
                                             "application/json")
            def http_404(req, timeout):
                raise urllib.error.HTTPError(
                    url, 404, "not found", None, None)
            satd_mod._open_public_api = http_404
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._public_api_get(path, "application/json")
            # Duplicate keys refuse, never last-wins.
            satd_mod._open_public_api = (
                lambda req, timeout: Resp(
                    url, b'{"spent": false, "spent": true}'))
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._public_api_get_json(path)
            # The well-formed answer still reads back.
            satd_mod._open_public_api = (
                lambda req, timeout: Resp(url, b'{"spent": false}'))
            self.assertEqual(satd_mod._public_api_get_json(path),
                             {"spent": False})
        finally:
            satd_mod._open_public_api = saved
        # The redirect handler itself refuses every redirect.
        handler = satd_mod._NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, "found", None, "https://example.com"))

    def test_public_api_fallback_only_when_unreachable(self):
        # Premise check 2026-12-15: the single pinned base
        # (mempool.space) timed out repeatedly from this machine
        # while the faucet coins sat confirmed, so WP5's first
        # on-chain step had no chain read at all. A second pinned
        # Esplora base now answers -- but only when the first is
        # transport-unreachable. A definite HTTP answer refuses
        # in place: consulting the other base after a 500 could
        # mask inconsistent evidence with a plausible answer.
        import urllib.error

        class Headers:
            def get_content_type(self):
                return "application/json"

        class Resp:
            def __init__(self, url):
                self._url = url
                self._body = b'{"spent": false}'
                self.status = 200
                self.headers = Headers()

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return self._url

            def read(self, _n=-1):
                body, self._body = self._body, b""
                return body

        path = f"/tx/{self.TXID}/outspend/0"
        saved = satd_mod._open_public_api
        try:
            calls = []

            def first_down(req, timeout):
                calls.append(req.full_url)
                if "blockstream.info" in req.full_url:
                    raise urllib.error.URLError("timed out")
                return Resp(req.full_url)

            satd_mod._open_public_api = first_down
            self.assertEqual(
                satd_mod._public_api_get_json(path),
                {"spent": False})
            self.assertEqual(len(calls), 2)
            self.assertIn("mempool.space", calls[1])

            # A definite HTTP answer never falls through.
            calls.clear()

            def first_500(req, timeout):
                calls.append(req.full_url)
                raise urllib.error.HTTPError(
                    req.full_url, 500, "boom", None, None)

            satd_mod._open_public_api = first_500
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._public_api_get_json(path)
            self.assertEqual(len(calls), 1)

            # Both bases unreachable: one refusal naming both.
            def all_down(req, timeout):
                raise urllib.error.URLError("timed out")

            satd_mod._open_public_api = all_down
            with self.assertRaises(ledger_mod.LedgerError) as ctx:
                satd_mod._public_api_get_json(path)
            self.assertIn("mempool.space", str(ctx.exception))
            self.assertIn("blockstream.info", str(ctx.exception))
        finally:
            satd_mod._open_public_api = saved

    def test_cli_fund_and_activate_via_public_api(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.json")

            def run(*argv):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = satd_mod.main(
                        ["--ledger", path,
                         "--signet-source", "public-api", *argv])
                self.assertEqual(rc, 0)
                return json.loads(out.getvalue())

            vault = run("propose",
                        "--user-pubkey", USER_PK.hex(),
                        "--hp-pubkey", HP_PK.hex(),
                        "--oracle-pubkey", ORACLE_PK.hex())
            vid = vault["vault_id"]
            address = vault["funding_address"]
            txids = {"user": "ab" * 32, "hp": "cd" * 32}

            def get_json(api_path):
                if "/outspend/" in api_path:
                    return {"spent": False}
                txid = api_path.rsplit("/", 1)[1]
                return {
                    "txid": txid,
                    "vin": [{"txid": "ef" * 32, "vout": 0}],
                    "vout": [{"scriptpubkey_address": address,
                              "value": 11_111_111}],
                    "status": {"confirmed": True,
                               "block_height": 100,
                               "block_time": int(time.time())}}

            saved = (satd_mod._public_api_get_json,
                     satd_mod._public_api_get)
            satd_mod._public_api_get_json = get_json
            satd_mod._public_api_get = lambda p, c: "100"
            try:
                funded = run("fund", vid,
                             "--user-txid", txids["user"],
                             "--hp-txid", txids["hp"],
                             "--mode", "signet")
                self.assertEqual(funded["state"], "FUNDED")
                self.assertEqual(
                    funded["funding"]["user_confirmations"], 1)
                active = run("activate", vid)
                self.assertEqual(active["state"], "ACTIVE")
            finally:
                (satd_mod._public_api_get_json,
                 satd_mod._public_api_get) = saved


class TestBroadcastGate(unittest.TestCase):
    """Premise check 2026-12-14: WP5's broadcast step had no
    tool -- the runbook's "broadcast both funding transactions"
    / "broadcast the CET" was a manual paste, checked by the
    evidence gates only after confirmation. broadcast now
    refuses unless the hex parses as a signed non-coinbase tx
    computing exactly --expect-txid, reports an already-known
    tx instead of rebroadcasting it, and holds the source's
    answer to the same txid. No network: the public API and
    bitcoin-cli are faked."""

    def segwit_tx(self, witness=b"\x40" + bytes.fromhex("33" * 64),
                  value=11_111_111):
        vin = (bytes.fromhex("11" * 32)
               + (0).to_bytes(4, "little") + b"\x00"
               + (0xFFFFFFFD).to_bytes(4, "little"))
        vout = (value.to_bytes(8, "little")
                + b"\x22\x51\x20" + bytes.fromhex("22" * 32))
        raw = ((2).to_bytes(4, "little") + b"\x00\x01" + b"\x01"
               + vin + b"\x01" + vout
               + bytes([1 if witness else 0]) + witness
               + (0).to_bytes(4, "little"))
        stripped = ((2).to_bytes(4, "little") + b"\x01" + vin
                    + b"\x01" + vout + (0).to_bytes(4, "little"))
        import hashlib
        txid = hashlib.sha256(
            hashlib.sha256(stripped).digest()).digest()[::-1].hex()
        return raw.hex(), txid

    def test_txid_computed_from_stripped_serialization(self):
        raw_hex, txid = self.segwit_tx()
        self.assertEqual(satd_mod._raw_tx_txid(raw_hex), txid)
        # Legacy form: scriptSig carries the authorization.
        vin = (bytes.fromhex("11" * 32)
               + (1).to_bytes(4, "little") + b"\x02\x30\x44"
               + (0xFFFFFFFF).to_bytes(4, "little"))
        vout = ((5000).to_bytes(8, "little")
                + b"\x19\x76\xa9\x14" + bytes.fromhex("44" * 20)
                + b"\x88\xac")
        raw = ((1).to_bytes(4, "little") + b"\x01" + vin
               + b"\x01" + vout + (0).to_bytes(4, "little"))
        import hashlib
        txid = hashlib.sha256(
            hashlib.sha256(raw).digest()).digest()[::-1].hex()
        self.assertEqual(satd_mod._raw_tx_txid(raw.hex()), txid)

    def test_malformed_or_unsigned_hex_refuses_before_network(self):
        raw_hex, txid = self.segwit_tx()
        unsigned, _ = self.segwit_tx(witness=b"")
        coinbase_vin = (b"\x00" * 32
                        + (0xFFFFFFFF).to_bytes(4, "little")
                        + b"\x01\x00"
                        + (0xFFFFFFFF).to_bytes(4, "little"))
        coinbase = ((1).to_bytes(4, "little") + b"\x01"
                    + coinbase_vin + b"\x01"
                    + (50 * 100_000_000).to_bytes(8, "little")
                    + b"\x01\x51" + (0).to_bytes(4, "little")).hex()
        # Consensus-/relay-invalid shapes the strict parser
        # used to wave through to the network (premise check
        # 2026-12-14): a duplicated input outpoint (the
        # two-input CET with one side pasted twice), segwit
        # serialization with every witness empty (superfluous
        # witness, BIP 144 -- scriptSig authorization does not
        # save it), and version 0.
        vin = (bytes.fromhex("11" * 32)
               + (0).to_bytes(4, "little") + b"\x00"
               + (0xFFFFFFFD).to_bytes(4, "little"))
        vout = ((11_111_111).to_bytes(8, "little")
                + b"\x22\x51\x20" + bytes.fromhex("22" * 32))
        witness = b"\x01\x40" + bytes.fromhex("33" * 64)
        duplicated = ((2).to_bytes(4, "little") + b"\x00\x01"
                      + b"\x02" + vin + vin + b"\x01" + vout
                      + witness + witness
                      + (0).to_bytes(4, "little")).hex()
        legacy_vin = (bytes.fromhex("11" * 32)
                      + (0).to_bytes(4, "little") + b"\x02\x30\x44"
                      + (0xFFFFFFFF).to_bytes(4, "little"))
        superfluous = ((2).to_bytes(4, "little") + b"\x00\x01"
                       + b"\x01" + legacy_vin + b"\x01" + vout
                       + b"\x00"
                       + (0).to_bytes(4, "little")).hex()
        version_zero = ((0).to_bytes(4, "little") + b"\x01"
                        + legacy_vin + b"\x01" + vout
                        + (0).to_bytes(4, "little")).hex()
        cases = [
            "", "zz", raw_hex[:-1],          # not even hex
            duplicated, superfluous, version_zero,
            raw_hex + "00",                  # trailing byte
            raw_hex[:-2],                    # truncated locktime
            unsigned,                        # no signature material
            coinbase,                        # coinbase
            self.segwit_tx(value=21_000_001 * 100_000_000)[0],
            # Non-canonical input-count varint (0xfd 0x01 0x00).
            raw_hex[:12] + "fd0100" + raw_hex[14:],
        ]
        calls = []
        saved = satd_mod._public_api_get_json
        satd_mod._public_api_get_json = (
            lambda *a, **k: calls.append(a))
        try:
            for bad in cases:
                with self.assertRaises(
                        ledger_mod.LedgerError, msg=bad[:40]):
                    satd_mod._broadcast(bad, txid, "public-api")
            # Wrong expected txid: refused before any fetch.
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._broadcast(raw_hex, "ab" * 32, "public-api")
            self.assertEqual(calls, [])
        finally:
            satd_mod._public_api_get_json = saved

    def serve_api(self, known, post_answer=None, post_error=None):
        """Fake public API; returns (restore, posted list)."""
        saved = (satd_mod._public_api_get_json,
                 satd_mod._public_api_request)
        posted = []

        def get_json(path, allow_not_found=False):
            self.assertTrue(allow_not_found)
            return known

        def request(path, content_type, data=None,
                    allow_not_found=False):
            posted.append((path, data))
            if post_error is not None:
                raise post_error
            return post_answer

        satd_mod._public_api_get_json = get_json
        satd_mod._public_api_request = request
        return (lambda: setattr(
            satd_mod, "_public_api_get_json", saved[0]) or setattr(
                satd_mod, "_public_api_request", saved[1])), posted

    def test_public_api_broadcast_and_already_known(self):
        raw_hex, txid = self.segwit_tx()
        restore, posted = self.serve_api(None, post_answer=txid)
        try:
            result = satd_mod._broadcast(
                raw_hex, txid, "public-api")
            self.assertEqual(result, {
                "txid": txid, "broadcast": True,
                "already_known": False, "source": "public-api"})
            self.assertEqual(
                posted, [("/tx", raw_hex.encode("ascii"))])
        finally:
            restore()
        # Already known: reported, never rebroadcast.
        restore, posted = self.serve_api({"txid": txid})
        try:
            result = satd_mod._broadcast(
                raw_hex, txid, "public-api")
            self.assertFalse(result["broadcast"])
            self.assertTrue(result["already_known"])
            self.assertEqual(posted, [])
        finally:
            restore()
        # A mismatched answer is an uncertain outcome, and a
        # transport failure after submission is too; an HTTP
        # refusal is definite and carries the node's reason.
        restore, _ = self.serve_api(None, post_answer="cd" * 32)
        try:
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "uncertain"):
                satd_mod._broadcast(raw_hex, txid, "public-api")
        finally:
            restore()
        restore, _ = self.serve_api(
            None, post_error=ledger_mod.LedgerError("timed out"))
        try:
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "uncertain"):
                satd_mod._broadcast(raw_hex, txid, "public-api")
        finally:
            restore()
        restore, _ = self.serve_api(
            None, post_error=satd_mod._PublicApiHttpError(
                "HTTP 400: bad-txns-inputs-missingorspent", 400))
        try:
            with self.assertRaisesRegex(
                    ledger_mod.LedgerError, "missingorspent"):
                satd_mod._broadcast(raw_hex, txid, "public-api")
        finally:
            restore()

    def test_node_broadcast_and_cli(self):
        raw_hex, txid = self.segwit_tx()
        saved = satd_mod._bitcoin_cli
        calls = []

        class Proc:
            def __init__(self, rc, out="", err=""):
                self.returncode, self.stdout, self.stderr = rc, out, err

        def fake_cli(*args):
            calls.append(args)
            if args[0] == "getrawtransaction":
                return Proc(1, err="No such mempool transaction")
            return Proc(0, out=txid + "\n")

        satd_mod._bitcoin_cli = fake_cli
        try:
            result = satd_mod._broadcast(raw_hex, txid, "node")
            self.assertTrue(result["broadcast"])
            self.assertEqual(calls[-1][0], "sendrawtransaction")
            # CLI: broadcast loads no ledger (path need not exist
            # and is not created).
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "ledger.json")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = satd_mod.main(
                        ["--ledger", path, "broadcast",
                         "--raw-hex", raw_hex,
                         "--expect-txid", txid])
                self.assertEqual(rc, 0)
                self.assertEqual(
                    json.loads(out.getvalue())["txid"], txid)
                self.assertFalse(os.path.exists(path))
        finally:
            satd_mod._bitcoin_cli = saved


class TestSignetBalance(unittest.TestCase):
    """Premise check 2026-12-14: WP5 step 1 -- confirm both
    wallets actually hold Signet coins, verified on-chain, not
    assumed -- had no tool, only a manual curl whose answer
    nothing checked; a mistyped or mainnet address would read
    back a plausible zero and the run would start, or stall, on
    that. signet-balance reads the pinned public API under the
    same gates as the evidence reads, cross-checks the UTXO
    list against the reported balance, and judges readiness on
    confirmed unspent sats only. Live-checked the same day:
    both WP5 wallets 0/0, a mempool-spent funded address
    cross-checking exactly."""

    USER = "tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7"
    HP = "tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr"

    def stats(self, funded, spent):
        return {"funded_txo_count": 0, "funded_txo_sum": funded,
                "spent_txo_count": 0, "spent_txo_sum": spent,
                "tx_count": 0}

    def serve(self, answers):
        """answers: address -> (address_json, utxo_list)."""
        saved = (satd_mod._public_api_get_json,
                 satd_mod._public_api_get_json_list)

        def get_json(path):
            address = path.rsplit("/", 1)[1]
            return answers[address][0]

        def get_list(path):
            address = path.split("/")[-2]
            return answers[address][1]

        satd_mod._public_api_get_json = get_json
        satd_mod._public_api_get_json_list = get_list

        def restore():
            satd_mod._public_api_get_json = saved[0]
            satd_mod._public_api_get_json_list = saved[1]
        return restore

    def zero(self, address):
        return ({"address": address,
                 "chain_stats": self.stats(0, 0),
                 "mempool_stats": self.stats(0, 0)}, [])

    def test_zero_and_funded_balances_cross_check(self):
        funded = (
            {"address": self.HP,
             # 11,111,111 confirmed in, 212 spent in mempool,
             # 500,000 arriving unconfirmed.
             "chain_stats": self.stats(11_111_111, 0),
             "mempool_stats": self.stats(500_000, 212)},
            [{"txid": "ab" * 32, "vout": 0, "value": 11_110_899,
              "status": {"confirmed": True}},
             {"txid": "cd" * 32, "vout": 1, "value": 500_000,
              "status": {"confirmed": False}}])
        restore = self.serve({self.USER: self.zero(self.USER),
                              self.HP: funded})
        try:
            user = satd_mod._signet_balance(self.USER)
            self.assertEqual(user["total_sats"], 0)
            self.assertEqual(user["confirmed_utxo_sats"], 0)
            hp = satd_mod._signet_balance(self.HP)
            self.assertEqual(hp["chain_sats"], 11_111_111)
            self.assertEqual(hp["mempool_sats"], 499_788)
            self.assertEqual(hp["total_sats"], 11_610_899)
            # Readiness counts confirmed unspent only: the
            # unconfirmed 500,000 and the mempool-spent 212
            # are not lockable collateral.
            self.assertEqual(hp["confirmed_utxo_sats"], 11_110_899)
        finally:
            restore()

    def test_inconsistent_answers_refuse(self):
        cases = [
            # Answer names another address.
            ({"address": self.HP,
              "chain_stats": self.stats(0, 0),
              "mempool_stats": self.stats(0, 0)}, []),
            # Negative confirmed balance.
            ({"address": self.USER,
              "chain_stats": self.stats(0, 5),
              "mempool_stats": self.stats(0, 0)}, []),
            # UTXOs do not sum to the reported balance.
            ({"address": self.USER,
              "chain_stats": self.stats(1_000, 0),
              "mempool_stats": self.stats(0, 0)},
             [{"txid": "ab" * 32, "vout": 0, "value": 999,
               "status": {"confirmed": True}}]),
            # Same outpoint listed twice.
            ({"address": self.USER,
              "chain_stats": self.stats(1_000, 0),
              "mempool_stats": self.stats(0, 0)},
             [{"txid": "ab" * 32, "vout": 0, "value": 500,
               "status": {"confirmed": True}},
              {"txid": "ab" * 32, "vout": 0, "value": 500,
               "status": {"confirmed": True}}]),
            # Bool / float sats never pass as integers.
            ({"address": self.USER,
              "chain_stats": self.stats(True, 0),
              "mempool_stats": self.stats(0, 0)}, []),
            ({"address": self.USER,
              "chain_stats": self.stats(1_000, 0),
              "mempool_stats": self.stats(0, 0)},
             [{"txid": "ab" * 32, "vout": 0, "value": 1000.0,
               "status": {"confirmed": True}}]),
        ]
        for answer in cases:
            restore = self.serve({self.USER: answer})
            try:
                with self.assertRaises(ledger_mod.LedgerError,
                                       msg=repr(answer)):
                    satd_mod._signet_balance(self.USER)
            finally:
                restore()

    def test_address_gate_refuses_other_networks(self):
        # BIP 173 mainnet example, regtest hrp, a corrupted
        # checksum, and mixed case all refuse before any request.
        for address in (
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                self.USER[:-1] + "8",
                self.USER.upper(),
                "tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx"):
            with self.assertRaises(ledger_mod.LedgerError,
                                   msg=address):
                satd_mod._require_signet_address(address)
        # Both WP5 wallets and a derived P2TR payout address pass.
        self.assertEqual(
            satd_mod._require_signet_address(self.USER), self.USER)
        self.assertEqual(
            satd_mod._require_signet_address(self.HP), self.HP)
        payout = vault_address.payout_address(USER_PK)
        self.assertEqual(
            satd_mod._require_signet_address(payout), payout)

    def test_cli_require_sats_and_source_gate(self):
        restore = self.serve({self.USER: self.zero(self.USER),
                              self.HP: self.zero(self.HP)})
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = satd_mod.main(
                    ["--signet-source", "public-api",
                     "signet-balance", self.USER, self.HP])
            self.assertEqual(rc, 0)
            balances = json.loads(out.getvalue())
            self.assertEqual(
                [b["total_sats"] for b in balances], [0, 0])
            # Readiness floor unmet: balances still print, then
            # a clean refusal naming both shortfalls.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-balance", "--require-sats",
                         "11111323", self.USER, self.HP])
            self.assertIn("WP5 readiness not met", str(ctx.exception))
            self.assertEqual(
                len(json.loads(out.getvalue())), 2)
            # Node source refuses: never a silent substitution,
            # never a stale-chain zero.
            with self.assertRaises(SystemExit) as ctx:
                satd_mod.main(["signet-balance", self.USER])
            self.assertIn("public-api", str(ctx.exception))
        finally:
            restore()

    def test_duplicate_address_refuses_before_any_read(self):
        """Premise check 2026-12-14: readiness judged each
        argument independently, so the funded user wallet named
        twice passed --require-sats with the HP wallet never
        read (reproduced). A duplicate refuses before any
        request, printing nothing."""
        funded = (
            {"address": self.USER,
             "chain_stats": self.stats(11_111_323, 0),
             "mempool_stats": self.stats(0, 0)},
            [{"txid": "ab" * 32, "vout": 0, "value": 11_111_323,
              "status": {"confirmed": True}}])
        restore = self.serve({self.USER: funded})
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-balance", "--require-sats",
                         "11111323", self.USER, self.USER])
            self.assertIn("named twice", str(ctx.exception))
            self.assertIn(self.USER, str(ctx.exception))
            self.assertEqual(out.getvalue(), "")
        finally:
            restore()
        restore = self.serve({self.USER: funded,
                              self.HP: self.zero(self.HP)})
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-balance", "--require-sats",
                         "11111323", self.USER, self.HP])
            self.assertIn("WP5 readiness not met",
                          str(ctx.exception))
            self.assertEqual(
                len(json.loads(out.getvalue())), 2)
        finally:
            restore()


class TestSignetTip(unittest.TestCase):
    """Premise check 2026-12-14: WP5 setup derives the refund
    locktime from (current_height, now) and every Rust gate
    validates against the height it is handed, but no tool read
    that height -- a manual curl nothing checked, or the local
    node's block 0, from which the locktime is already past on
    the real chain and the joint refund spendable as soon as
    funding confirms. signet-tip pairs height with a sampled
    now and cross-checks tip height, tip hash, and that hash's
    block against each other. Live-checked the same day: height
    335111, block timestamp 143 s before now."""

    NOW = 1_797_244_573
    HASH = "00" * 31 + "ab"

    def serve(self, heights, block, block_hash=None):
        """heights: successive /blocks/tip/height answers."""
        saved = (satd_mod._public_api_get,
                 satd_mod._public_api_get_json)
        answers = iter(heights)

        def get(path, content_type):
            if path == "/blocks/tip/height":
                return str(next(answers))
            self.assertEqual(path, "/blocks/tip/hash")
            return (block_hash or self.HASH) + "\n"

        def get_json(path):
            self.assertEqual(path, "/block/" + self.HASH)
            return block

        satd_mod._public_api_get = get
        satd_mod._public_api_get_json = get_json

        def restore():
            satd_mod._public_api_get = saved[0]
            satd_mod._public_api_get_json = saved[1]
        return restore

    def block(self, **over):
        block = {"id": self.HASH, "height": 335_111,
                 "timestamp": self.NOW - 143,
                 "mediantime": self.NOW - 3_579}
        block.update(over)
        return block

    def test_tip_pair_cross_checks(self):
        restore = self.serve([335_111, 335_111], self.block())
        try:
            tip = satd_mod._signet_tip(now=self.NOW)
            self.assertEqual(tip["height"], 335_111)
            self.assertEqual(tip["hash"], self.HASH)
            self.assertEqual(tip["now"], self.NOW)
            self.assertEqual(tip["block_timestamp"],
                             self.NOW - 143)
        finally:
            restore()

    def test_inconsistent_answers_refuse(self):
        cases = [
            # Block names another hash / another height.
            ([335_111], self.block(id="cd" * 32), None),
            ([335_111], self.block(height=335_110), None),
            ([335_111], self.block(height=True), None),
            # Height outside the locktime range.
            ([0], self.block(height=0), None),
            ([500_000_000],
             self.block(height=500_000_000), None),
            # Future / stale / malformed chain times.
            ([335_111],
             self.block(timestamp=self.NOW + 7_201), None),
            ([335_111],
             self.block(timestamp=self.NOW - 172_801), None),
            ([335_111], self.block(mediantime="soon"), None),
            # Malformed tip hash never reaches the block read.
            ([335_111], self.block(), "not-a-hash"),
            # Tip moved during the read: no stale pairing.
            ([335_111, 335_112], self.block(), None),
        ]
        for heights, block, block_hash in cases:
            restore = self.serve(heights, block, block_hash)
            try:
                with self.assertRaises(
                        ledger_mod.LedgerError,
                        msg=repr((heights, block, block_hash))):
                    satd_mod._signet_tip(now=self.NOW)
            finally:
                restore()

    def test_cli_source_gate(self):
        # Node source refuses before any request: never a
        # block-0 height deriving an already-past locktime.
        with self.assertRaises(SystemExit) as ctx:
            satd_mod.main(["signet-tip"])
        self.assertIn("public-api", str(ctx.exception))
        restore = self.serve([335_111, 335_111], self.block())
        saved_time = satd_mod.time.time
        satd_mod.time.time = lambda: self.NOW
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = satd_mod.main(
                    ["--signet-source", "public-api",
                     "signet-tip"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["height"],
                             335_111)
        finally:
            satd_mod.time.time = saved_time
            restore()


class TestSignetTx(unittest.TestCase):
    """Premise check 2026-12-14: after `broadcast`, WP5 says
    "wait for >= 1 confirmation" (funding pair, CET, WP1 test
    payment) but no tool read that state -- a manual curl, or
    retrying fund/settle until the evidence gate stops
    refusing; neither distinguishes confirmed, mempool 0-conf,
    and not-known-at-all (never broadcast, dropped, wrong
    txid), and the last waits forever if read as the second.
    signet-tx reports all three, derives confirmations from
    block height against the tip, and cross-checks the block
    record. Live-checked the same day: tip block 335113's
    coinbase at 1 confirmation, an all-zero txid unknown."""

    TXID = "ab" * 32
    HASH = "00" * 31 + "cd"
    TIP = 335_113

    def tx(self, **over):
        tx = {"txid": self.TXID, "fee": 212, "weight": 848,
              "status": {"confirmed": True,
                         "block_height": self.TIP - 2,
                         "block_hash": self.HASH,
                         "block_time": 1_797_246_101}}
        tx.update(over)
        return tx

    def serve(self, tx, block=None, tip=None):
        saved = (satd_mod._public_api_get,
                 satd_mod._public_api_get_json)

        def get(path, content_type):
            self.assertEqual(path, "/blocks/tip/height")
            return str(self.TIP if tip is None else tip)

        def get_json(path, allow_not_found=False):
            if path == "/tx/" + self.TXID:
                return tx
            self.assertEqual(path, "/block/" + self.HASH)
            return block if block is not None else {
                "id": self.HASH, "height": self.TIP - 2,
                "timestamp": 1_797_246_101}

        satd_mod._public_api_get = get
        satd_mod._public_api_get_json = get_json

        def restore():
            satd_mod._public_api_get = saved[0]
            satd_mod._public_api_get_json = saved[1]
        return restore

    def test_oversized_integer_text_refuses_cleanly(self):
        # Premise check 2026-12-14: plain-text numbers were
        # converted with unbounded int()/Decimal, so a 5000-digit
        # tip height or --expect-payment floor crashed int()
        # itself (Python's 4300-digit limit) and a node output
        # value of "1e999999" crashed with decimal.Overflow --
        # tracebacks where every other malformed read refuses.
        restore = self.serve(self.tx(), tip="9" * 5000)
        try:
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._signet_tx_status(self.TXID)
        finally:
            restore()
        with self.assertRaises(ledger_mod.LedgerError):
            satd_mod._parse_expect_payment(
                "tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:"
                "tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr:"
                + "9" * 5000)
        for value in ("1e999999", "1e5000", "9" * 5000, -1,
                      "21000000.00000001"):
            with self.assertRaises(ledger_mod.LedgerError,
                                   msg=str(value)[:20]):
                satd_mod._value_sats({"value": value}, "output")
        # In-range values still read exactly. The floor's
        # spelling is canonical since the canonical-integer
        # gate (TestCanonicalIntegerGate): a leading-zero floor
        # refuses cleanly instead of reading as 1.
        self.assertEqual(
            satd_mod._value_sats({"value": "0.11111111"}, "o"),
            11_111_111)
        with self.assertRaises(ledger_mod.LedgerError):
            satd_mod._parse_expect_payment(
                "tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:"
                "tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr:"
                + "0" * 5000 + "1")

    def test_confirmed_mempool_and_unknown_states(self):
        restore = self.serve(self.tx())
        try:
            status = satd_mod._signet_tx_status(self.TXID)
            self.assertTrue(status["known"])
            self.assertTrue(status["confirmed"])
            self.assertEqual(status["confirmations"], 3)
            self.assertEqual(status["block_height"],
                             self.TIP - 2)
            self.assertEqual(status["fee_sats"], 212)
            self.assertEqual(status["vsize"], 212)
        finally:
            restore()
        restore = self.serve(self.tx(
            status={"confirmed": False}))
        try:
            status = satd_mod._signet_tx_status(self.TXID)
            self.assertTrue(status["known"])
            self.assertFalse(status["confirmed"])
            self.assertEqual(status["confirmations"], 0)
            self.assertIsNone(status["block_height"])
        finally:
            restore()
        restore = self.serve(None)
        try:
            status = satd_mod._signet_tx_status(self.TXID)
            self.assertFalse(status["known"])
            self.assertEqual(status["confirmations"], 0)
            self.assertEqual(status["tip_height"], self.TIP)
        finally:
            restore()

    def test_inconsistent_answers_refuse(self):
        cases = [
            # Answer names another tx.
            (self.tx(txid="ef" * 32), None, None),
            # Bool / negative fee, zero weight.
            (self.tx(fee=True), None, None),
            (self.tx(fee=-1), None, None),
            (self.tx(weight=0), None, None),
            # Malformed status.
            (self.tx(status={"confirmed": "yes"}), None, None),
            # Unconfirmed but carrying block fields.
            (self.tx(status={"confirmed": False,
                             "block_height": self.TIP}),
             None, None),
            # Confirmed with malformed block fields.
            (self.tx(status={"confirmed": True,
                             "block_height": True,
                             "block_hash": self.HASH,
                             "block_time": 1_797_246_101}),
             None, None),
            (self.tx(status={"confirmed": True,
                             "block_height": self.TIP,
                             "block_hash": "not-a-hash",
                             "block_time": 1_797_246_101}),
             None, None),
            # Block above the tip.
            (self.tx(), None, self.TIP - 3),
            # Block record disagrees on height / time / id.
            (self.tx(), {"id": self.HASH,
                         "height": self.TIP - 3,
                         "timestamp": 1_797_246_101}, None),
            (self.tx(), {"id": self.HASH,
                         "height": self.TIP - 2,
                         "timestamp": 1_797_246_102}, None),
            (self.tx(), {"id": "ef" * 32,
                         "height": self.TIP - 2,
                         "timestamp": 1_797_246_101}, None),
        ]
        for tx, block, tip in cases:
            restore = self.serve(tx, block, tip)
            try:
                with self.assertRaises(
                        ledger_mod.LedgerError,
                        msg=repr((tx, block, tip))):
                    satd_mod._signet_tx_status(self.TXID)
            finally:
                restore()
        # A fixture/uppercase txid refuses before any request.
        for txid in ("fixture-" + "ab" * 28, self.TXID.upper()):
            with self.assertRaises(ledger_mod.LedgerError,
                                   msg=txid):
                satd_mod._signet_tx_status(txid)

    USER = "tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7"
    HP = "tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr"

    def payment_tx(self, **over):
        # Plain user -> HP payment: 100,000 in, 10,000 to the
        # HP (split across two outputs), 89,788 change, 212 fee.
        tx = self.tx(
            vin=[{"is_coinbase": False,
                  "prevout": {"value": 100_000,
                              "scriptpubkey_address": self.USER}}],
            vout=[{"value": 6_000,
                   "scriptpubkey_address": self.HP},
                  {"value": 4_000,
                   "scriptpubkey_address": self.HP},
                  {"value": 89_788,
                   "scriptpubkey_address": self.USER}])
        tx.update(over)
        return tx

    def test_expect_payment_verifies_plain_user_to_hp(self):
        """Premise check 2026-12-14: the WP1 test payment was
        booked from --require-confirmations alone, which a
        confirmed coinbase paying a stranger satisfies exactly
        (reproduced); it has no ledger booking behind it, unlike
        the funding pair and CET. --expect-payment must prove
        sender, recipient, floor, and fee arithmetic."""
        expect = (self.USER, self.HP, 10_000)
        restore = self.serve(self.payment_tx())
        try:
            status = satd_mod._signet_tx_status(
                self.TXID, expect_payment=expect)
            self.assertTrue(status["payment"]["verified"])
            self.assertEqual(status["payment"]["paid_sats"],
                             10_000)
            self.assertEqual(status["payment"]["change_sats"],
                             89_788)
            self.assertIsNone(status["payment"]["reason"])
        finally:
            restore()
        # Well-formed txs that are not the payment report
        # unverified with reasons, never verified.
        not_payments = [
            # Coinbase paying the HP: still not a user payment.
            self.payment_tx(
                vin=[{"is_coinbase": True, "prevout": None}],
                vout=[{"value": 10_000,
                       "scriptpubkey_address": self.HP}],
                fee=0),
            # Co-funded by a stranger.
            self.payment_tx(vin=[
                {"is_coinbase": False,
                 "prevout": {"value": 50_000,
                             "scriptpubkey_address": self.USER}},
                {"is_coinbase": False,
                 "prevout": {"value": 50_000,
                             "scriptpubkey_address": self.HP}}]),
            # Third-party / unaddressed output.
            self.payment_tx(vout=[
                {"value": 10_000,
                 "scriptpubkey_address": self.HP},
                {"value": 89_788,
                 "scriptpubkey_address": None}]),
            # Paid short of the floor (change absorbs it).
            self.payment_tx(vout=[
                {"value": 9_999,
                 "scriptpubkey_address": self.HP},
                {"value": 89_789,
                 "scriptpubkey_address": self.USER}]),
            # Reverse direction: HP -> user.
            self.payment_tx(
                vin=[{"is_coinbase": False,
                      "prevout": {"value": 100_000,
                                  "scriptpubkey_address":
                                      self.HP}}],
                vout=[{"value": 10_000,
                       "scriptpubkey_address": self.USER},
                      {"value": 89_788,
                       "scriptpubkey_address": self.HP}]),
        ]
        for tx in not_payments:
            restore = self.serve(tx)
            try:
                status = satd_mod._signet_tx_status(
                    self.TXID, expect_payment=expect)
                self.assertFalse(
                    status["payment"]["verified"], msg=repr(tx))
                self.assertTrue(status["payment"]["reason"])
            finally:
                restore()
        # Unknown tx: no payment proven, said as unknown.
        restore = self.serve(None)
        try:
            status = satd_mod._signet_tx_status(
                self.TXID, expect_payment=expect)
            self.assertFalse(status["payment"]["verified"])
            self.assertIn("not known",
                          status["payment"]["reason"])
        finally:
            restore()
        # Inconsistent / malformed evidence refuses outright:
        # fee arithmetic that does not reproduce, missing
        # prevout, bool value, no vin/vout at all.
        bad = [
            self.payment_tx(fee=211),
            self.payment_tx(vin=[{"is_coinbase": False,
                                  "prevout": None}]),
            self.payment_tx(vout=[
                {"value": True,
                 "scriptpubkey_address": self.HP}]),
            self.tx(),
        ]
        for tx in bad:
            restore = self.serve(tx)
            try:
                with self.assertRaises(
                        ledger_mod.LedgerError, msg=repr(tx)):
                    satd_mod._signet_tx_status(
                        self.TXID, expect_payment=expect)
            finally:
                restore()
        # Expectation parse: mainnet, self-payment, and a
        # non-positive / non-integer floor refuse before any
        # request.
        for text in (
                f"bc1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:"
                f"{self.HP}:10000",
                f"{self.USER}:{self.USER}:10000",
                f"{self.USER}:{self.HP}:0",
                f"{self.USER}:{self.HP}:-5",
                f"{self.USER}:{self.HP}:10.5",
                f"{self.USER}:{self.HP}",
                f"{self.USER}:{self.HP}:10000:extra"):
            with self.assertRaises(ledger_mod.LedgerError,
                                   msg=text):
                satd_mod._parse_expect_payment(text)
        # CLI: verified payment + confirmation passes; a
        # coinbase refuses as payment-not-met after printing;
        # two txids refuse before any request.
        restore = self.serve(self.payment_tx())
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = satd_mod.main(
                    ["--signet-source", "public-api", "signet-tx",
                     "--require-confirmations", "1",
                     "--expect-payment",
                     f"{self.USER}:{self.HP}:10000", self.TXID])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())[0]
                            ["payment"]["verified"])
        finally:
            restore()
        restore = self.serve(not_payments[0])
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-tx", "--require-confirmations",
                         "1", "--expect-payment",
                         f"{self.USER}:{self.HP}:10000",
                         self.TXID])
            self.assertIn("payment requirement not met",
                          str(ctx.exception))
            self.assertIn("coinbase", str(ctx.exception))
            self.assertEqual(len(json.loads(out.getvalue())), 1)
        finally:
            restore()
        with self.assertRaises(SystemExit) as ctx:
            satd_mod.main(
                ["--signet-source", "public-api", "signet-tx",
                 "--expect-payment",
                 f"{self.USER}:{self.HP}:10000",
                 self.TXID, "cd" * 32])
        self.assertIn("exactly one txid", str(ctx.exception))

    def test_cli_require_confirmations_and_source_gate(self):
        restore = self.serve(self.tx(
            status={"confirmed": False}))
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = satd_mod.main(
                    ["--signet-source", "public-api",
                     "signet-tx", self.TXID])
            self.assertEqual(rc, 0)
            self.assertEqual(
                json.loads(out.getvalue())[0]
                ["confirmations"], 0)
            # Requirement unmet: status still prints, then a
            # clean refusal naming the shortfall.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-tx",
                         "--require-confirmations", "1",
                         self.TXID])
            self.assertIn("confirmation requirement not met",
                          str(ctx.exception))
            self.assertEqual(
                len(json.loads(out.getvalue())), 1)
            # Node source refuses: never a false "unknown".
            with self.assertRaises(SystemExit) as ctx:
                satd_mod.main(["signet-tx", self.TXID])
            self.assertIn("public-api", str(ctx.exception))
        finally:
            restore()
        # Unknown tx refuses the requirement as unknown, not
        # as a mempool wait.
        restore = self.serve(None)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-tx",
                         "--require-confirmations", "1",
                         self.TXID])
            self.assertIn("not known", str(ctx.exception))
        finally:
            restore()

    def test_duplicate_txid_refuses_before_any_read(self):
        """Premise check 2026-12-14: the funding-pair wait
        judged each argument independently, so one confirmed
        funding txid named twice passed
        --require-confirmations 1 with the other side's
        transaction never checked (reproduced) -- the pair
        wait is exactly where a paste-twice hides a dropped
        or never-broadcast funding tx. A duplicate refuses
        before any request, printing nothing."""
        restore = self.serve(self.tx())
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    satd_mod.main(
                        ["--signet-source", "public-api",
                         "signet-tx",
                         "--require-confirmations", "1",
                         self.TXID, self.TXID])
            self.assertIn("named twice", str(ctx.exception))
            self.assertIn(self.TXID, str(ctx.exception))
            self.assertEqual(out.getvalue(), "")
        finally:
            restore()


class TestUnhashableRecordGate(unittest.TestCase):
    """Premise check 2026-12-14: every checker promises never to
    raise, so status() flags hand-edited state -- but a JSON
    array/object where a string belongs (valid JSON, so the strict
    loader accepts the file) crashed status() with TypeError:
    unhashable state/rolled_from/event vault_id/funding and CET
    txids/haircut vault_id, and non-string pubkeys crashing
    bytes.fromhex. The audit that is the WP5 evidence record died
    on exactly the edited record it exists to flag. Checkers now
    flag those values, and the writer boundary (propose
    rolled_from, gap_default attestation, vault id) refuses them
    with LedgerError instead of a traceback."""

    def test_unhashable_hand_edits_flagged_not_crash(self):
        tampers = [
            lambda led, vid: led.data["vaults"][vid].update(
                state=["ACTIVE"]),
            lambda led, vid: led.data["vaults"][vid].update(
                rolled_from=["x"]),
            lambda led, vid: led.data["vaults"][vid].update(
                user_pubkey=["x"]),
            lambda led, vid: led.data["vaults"][vid].update(
                oracle_pubkey={"x": 1}),
            lambda led, vid: led.data["events"][-1].update(
                vault_id=["x"]),
            lambda led, vid: led.data["vaults"][vid]["funding"].update(
                user_txid=["x"]),
            lambda led, vid: led.data["haircuts"].append(
                {"vault_id": ["x"], "fund_paid_sats": 1}),
            # Fee kind is a dict key in the share table: an
            # array/object kind crashed the activation checker
            # (and every operation gating on it) with TypeError
            # instead of flagging / refusing (2026-12-14).
            lambda led, vid: led.data["vaults"][vid]["fees"][0].update(
                kind=["mint"]),
            lambda led, vid: led.data["vaults"][vid]["fees"][0].update(
                kind={"kind": "mint"}),
        ]
        for tamper in tampers:
            led = ledger_mod.Ledger()
            vid = active_vault(led)["vault_id"]
            tamper(led, vid)
            status = led.status()  # flags, never raises
            flagged = (
                status["unaudited_events"]
                or status["terms_mismatch_vaults"]
                or status["funding_mismatch_vaults"]
                or status["activation_mismatch_vaults"]
                or status["settlement_mismatch_vaults"]
                or status["insurance_fund_sats_mismatch"])
            self.assertTrue(flagged, status)
        # The fee-kind edit also refuses at the writer boundary
        # with LedgerError, state unchanged -- not a TypeError
        # traceback out of the activation gate.
        led = ledger_mod.Ledger()
        vid = active_vault(led)["vault_id"]
        led.data["vaults"][vid]["fees"][0]["kind"] = ["mint"]
        self.assertEqual(
            led.status()["activation_mismatch_vaults"], [vid])
        with self.assertRaises(ledger_mod.LedgerError):
            led.accrue_stability_fee(vid, 1, now=CREATED + 86_400)
        self.assertEqual(led.status(vid)["state"], "ACTIVE")
        self.assertEqual(len(led.data["vaults"][vid]["fees"]), 1)

    def test_writer_boundary_refuses_unhashable(self):
        led = ledger_mod.Ledger()
        with self.assertRaises(ledger_mod.LedgerError):
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=CREATED, rolled_from=["x"])
        self.assertEqual(led.status()["vaults"], [])
        vid = active_vault(led)["vault_id"]
        for bad in (None, [], "x", 42):
            with self.assertRaises(ledger_mod.LedgerError):
                led.gap_default(vid, bad, ORACLE_PK,
                                now=CREATED + 3600)
        with self.assertRaises(ledger_mod.LedgerError):
            led.status(["x"])
        self.assertEqual(led.status(vid)["state"], "ACTIVE")



class TestCliRecordShapeGate(unittest.TestCase):
    """Premise check 2026-12-14: the ledger checkers flag a
    hand-edited record and its operations refuse cleanly, but the
    CLI helpers that read the record first (_cet_args,
    _refund_args, _funding_unspent, _expected_funding) assumed
    writer shapes: funding edited to a string/array crashed
    settle/cancel with AttributeError (cancel is the safe exit
    for a bad record), a Signet funding record missing its
    txids/outputs crashed activate with KeyError/TypeError
    before any node read, and a missing/text/past-u64 mint or
    collateral was carried into the funding-evidence comparison
    (a past-u64 mint derived a lock past the money supply).
    The helpers now judge the fields they read: non-object
    funding has no mode and the ledger judges it (cancel's plain
    exit preserved), malformed Signet outpoints and expected
    funding refuse with LedgerError before any node read."""

    def proposed(self, tamper):
        led = ledger_mod.Ledger()
        vault = led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                            oracle_pubkey32=ORACLE_PK,
                            mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                            created_at=CREATED)
        vid = vault["vault_id"]
        tamper(led.data["vaults"][vid])
        return led, vid

    def test_non_object_funding_reaches_ledger_judgement(self):
        args = type("A", (), {"cet_txid": None,
                              "refund_txid": None,
                              "refund_evidence": None,
                              "signet_source": "node"})()
        for bad in ("signet", ["signet"], 42):
            led, vid = self.proposed(
                lambda r, bad=bad: r.update(funding=bad))
            self.assertEqual(
                satd_mod._cet_args(args, led, vid), (None, None))
            self.assertEqual(
                satd_mod._refund_args(args, led, vid), (None, None))
            self.assertIsNone(satd_mod._funding_unspent(led, vid))
            # Cancel stays the safe exit over the bad record.
            self.assertEqual(
                led.cancel(vid, now=CREATED)["state"], "CANCELLED")

    def test_malformed_signet_record_refuses_before_node_read(self):
        tampers = [
            lambda r: r.update(state="FUNDED",
                               funding={"mode": "signet"}),
            lambda r: r.update(
                state="FUNDED",
                funding={"mode": "signet", "user_txid": "ab" * 32,
                         "user_output": "x",
                         "hp_txid": "cd" * 32, "hp_output": {}}),
            lambda r: r.update(
                state="FUNDED",
                funding={"mode": "signet", "user_txid": "ab" * 32,
                         "user_output": {"vout": "0",
                                         "address": "tb1p",
                                         "sats": 11_111_111},
                         "hp_txid": "cd" * 32,
                         "hp_output": {"vout": 1,
                                       "address": "tb1p",
                                       "sats": "11111111"}}),
        ]
        for tamper in tampers:
            led, vid = self.proposed(tamper)
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._funding_unspent(led, vid)
            self.assertEqual(led.status(vid)["state"], "FUNDED")
        # Expected funding: missing/text collateral, text and
        # past-u64 mint, non-string funding address.
        for tamper, att in [
                (lambda r: r.pop("collateral_sats_per_side"), None),
                (lambda r: r.update(collateral_sats_per_side="x"),
                 None),
                (lambda r: r.update(funding_address=42), None),
                (lambda r: r.update(mint_cents="x"),
                 {"price_usd_cents": 9_900_000}),
                (lambda r: r.update(mint_cents=10**30),
                 {"price_usd_cents": 9_900_000})]:
            led, vid = self.proposed(tamper)
            with self.assertRaises(ledger_mod.LedgerError):
                satd_mod._expected_funding(led, vid, attestation=att)
        # The honest record still derives the section 8 lock.
        led, vid = self.proposed(lambda r: None)
        address, sats = satd_mod._expected_funding(led, vid)
        self.assertEqual(sats, 11_111_111)
        self.assertTrue(address.startswith("tb1p"))


class TestSingleVaultStatusGate(unittest.TestCase):
    """Premise check 2026-12-14: status(vault_id) returned the raw
    record -- a live reference with none of the aggregate audit
    flags -- so `status <id>` printed a hand-edited settlement
    split as clean evidence while aggregate status flagged the
    same vault. Single-vault status now carries the same
    re-derived audit verdict, on a copy."""

    def test_edited_settlement_flagged_in_single_vault_status(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        # A clean vault audits clean, with no flags.
        self.assertEqual(led.status(vid)["audit"],
                         {"clean": True, "flags": [],
                          "duplicate_txids": [], "ledger_flags": []})
        led.settle(vid, attestation=attestation(vid, 9_900_000),
                   oracle_pubkey32=ORACLE_PK, now=CREATED + 3600,
                   manual=True)
        # Hand-edit the booked split: the user gets everything.
        cet = led.data["vaults"][vid]["settlement"]["cet"]
        cet["user_sats"] = 22_222_222
        cet["hp_sats"] = 0
        single = led.status(vid)
        self.assertFalse(single["audit"]["clean"])
        self.assertIn("settlement_mismatch", single["audit"]["flags"])
        # The aggregate and single-vault verdicts agree.
        self.assertEqual(led.status()["settlement_mismatch_vaults"],
                         [vid])
        # The returned record is a copy: mutating it does not edit
        # the ledger.
        single["state"] = "ACTIVE"
        self.assertEqual(led.data["vaults"][vid]["state"], "SETTLED")

    def test_planted_audit_field_is_flagged_not_trusted(self):
        led = ledger_mod.Ledger()
        vault = active_vault(led)
        vid = vault["vault_id"]
        led.data["vaults"][vid]["audit"] = {"clean": True, "flags": []}
        audit = led.status(vid)["audit"]
        self.assertFalse(audit["clean"])
        self.assertIn("unaudited_fields", audit["flags"])

    def test_aggregate_status_scales_linearly_with_vault_count(self):
        # Round 81 (response speed is quality): the per-vault
        # audit checkers each re-scanned the whole ledger -- the
        # unaudited-key scan, the booked-txid table, the full
        # transition log, the haircut table and the vault set --
        # once per vault, so aggregate status() over 2,000
        # proposed vaults took 8.1 s and grew ~4x per doubling.
        # status() now builds one whole-ledger index and each
        # checker reads only its own vault's rows: measured
        # 2,000 vaults in ~1.1 s, ~2x per doubling. The 2 s
        # ceiling follows the perf_counter precedent in the
        # oracle suite; the pre-fix code fails it by ~4x.
        led = ledger_mod.Ledger()
        for i in range(2_000):
            led.propose(user_pubkey33=USER_PK, hp_pubkey33=HP_PK,
                        oracle_pubkey32=ORACLE_PK,
                        mint_cents=MINT_CENTS, p0_cents=P0_CENTS,
                        created_at=CREATED + i)
        started = time.perf_counter()
        result = led.status()
        self.assertLess(time.perf_counter() - started, 2.0)
        self.assertEqual(len(result["vaults"]), 2_000)


class TestRunbookWalkthrough(unittest.TestCase):
    """RUNBOOK section 4 is the repeatable acceptance walkthrough;
    it must run as written, on any later date.

    Premise check 2026-12-14: the walkthrough proposes at the
    deterministic created_at 1796000000 but its fund/activate
    lines carried no --now, so once the proposal-window and
    maturity gates landed, fund judged the 24 h window against
    wall time and refused (reproduced), and activate refused the
    already-matured vault -- the documented sequence could not
    reach ACTIVE at all, while settle/gap-default below it
    already carried their rehearsal clocks. The fund/activate
    lines now carry --now 1796000000, and this test executes the
    documented sequence end to end (settle and gap rows included)
    and pins the runbook text and the stated CLI test counts to
    it, so the docs cannot drift from a sequence that runs."""

    V = "5f1088fbf97c975895b2dce427e5c59875a5003ff9b295c6266bf4ef07e75519"

    def run_cli(self, ledger_path, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = satd_mod.main(
                ["--ledger", ledger_path, *argv])
        self.assertEqual(rc, 0, argv)
        return json.loads(out.getvalue())

    def propose_fund_activate(self, ledger_path):
        vault = self.run_cli(
            ledger_path, "propose",
            "--user-pubkey", USER_PK.hex(),
            "--hp-pubkey", HP_PK.hex(),
            "--oracle-pubkey", ORACLE_PK.hex(),
            "--mint-cents", "1000000", "--p0-cents", "9000000",
            "--created-at", "1796000000")
        self.assertEqual(vault["vault_id"], self.V)
        self.assertEqual(vault["state"], "PROPOSED")
        self.assertEqual(vault["collateral_sats_per_side"], 11_111_111)
        self.assertEqual(vault["total_sats"], 22_222_222)
        funded = self.run_cli(
            ledger_path, "fund", self.V,
            "--user-txid", "fixture-user", "--hp-txid", "fixture-hp",
            "--mode", "offline-fixture", "--now", "1796000000")
        self.assertEqual(funded["state"], "FUNDED")
        active = self.run_cli(
            ledger_path, "activate", self.V, "--now", "1796000000")
        self.assertEqual(active["state"], "ACTIVE")
        self.assertEqual(active["satd_minted_cents"], 999_000)

    def test_walkthrough_settle_and_gap_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            settle_att = os.path.join(tmp, "settle-99000.json")
            with open(settle_att, "w") as f:
                json.dump(attestation(self.V, 9_900_000), f)
            ledger_path = os.path.join(tmp, "satd-ledger.json")
            self.propose_fund_activate(ledger_path)
            settled = self.run_cli(
                ledger_path, "settle", self.V,
                "--attestation", settle_att,
                "--oracle-pubkey", ORACLE_PK.hex(),
                "--now", "1796003600", "--manual")
            self.assertEqual(settled["vault"]["state"], "SETTLED")
            self.assertEqual(settled["cet"]["user_sats"], 10_101_010)
            self.assertEqual(settled["cet"]["hp_sats"], 12_121_212)

            gap_att = os.path.join(tmp, "gap-42750.json")
            with open(gap_att, "w") as f:
                json.dump(attestation(self.V, 4_275_000,
                                      attestation_type="default"), f)
            ledger2 = os.path.join(tmp, "satd-ledger2.json")
            self.propose_fund_activate(ledger2)
            seeded = self.run_cli(
                ledger2, "seed-fund", "--sats", "1166667",
                "--note", "WP6 demo seed: 10.5% target")
            self.assertEqual(seeded["insurance_fund_sats"], 1_166_667)
            defaulted = self.run_cli(
                ledger2, "gap-default", self.V,
                "--attestation", gap_att,
                "--oracle-pubkey", ORACLE_PK.hex(),
                "--now", "1796003600")
            self.assertEqual(defaulted["vault"]["state"], "DEFAULTED")
            detail = defaulted["detail"]
            self.assertEqual(detail["shortfall_sats"], 1_169_802)
            self.assertEqual(detail["fund_paid_sats"], 1_166_667)
            self.assertEqual(detail["remaining_shortfall_sats"], 3_135)
            self.assertEqual(detail["haircut_bps"], 2)
            self.assertEqual(detail["hp_sats"], 0)
            self.assertEqual(detail["user_sats"], 23_388_677)

    def test_runbook_text_and_counts_match(self):
        with open(os.path.join(REPO, "prototype", "RUNBOOK.md")) as f:
            runbook = f.read()
        # Both rehearsal clocks are in the documented sequence.
        self.assertGreaterEqual(runbook.count("--now 1796000000"), 2)
        # The live roll's funding-source constraint stays
        # documented: change alone cannot fund the successor.
        self.assertIn(
            "successor funding cannot be\n   built from the "
            "change alone", runbook)
        # Suite counts live ONLY in the root README tables, enforced
        # by scripts/check_docs.py (2026-12-17): a narrative count
        # here is drift waiting to happen (one runbook still said a
        # stale number), so neither document may restate one.
        import re as _re
        self.assertIsNone(_re.search(r"# \d+ tests", runbook))
        with open(os.path.join(CLI_DIR, "README.md")) as f:
            self.assertIsNone(_re.search(r"# \d+ tests", f.read()))


class TestCanonicalIntegerGate(unittest.TestCase):
    """Every integer argument has one canonical spelling.

    Premise check 2026-12-14, reproduced before the fix:
    argparse type=int is Python int(), so `seed-fund --sats
    1_000` and `--sats` in Arabic-Indic digits booked
    silently -- the amount a reviewer reads in the transcript
    could be spelled differently from the value booked, for
    every price, fee, clock and floor argument alike. The
    --expect-payment floor already demanded ASCII digits but
    still accepted leading zeros. Non-canonical spellings now
    refuse at parse time, before the ledger is loaded;
    canonical negatives still reach the domain gates, which
    refuse them by name."""

    SPELLINGS = ("1_000", "+1000", "01000", "-0", "٥٠٠",
                 " 1000", "1000 ", "1e3", "")

    def test_spellings_refuse_before_any_booking(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")
            for spelling in self.SPELLINGS:
                proc = subprocess.run(
                    [sys.executable,
                     os.path.join(CLI_DIR, "satd.py"),
                     "--ledger", ledger_path, "seed-fund",
                     "--sats", spelling, "--note", "x"],
                    capture_output=True, text=True, timeout=60)
                self.assertNotEqual(proc.returncode, 0,
                                    msg=repr(spelling))
                self.assertIn("not a canonical integer",
                              proc.stderr, msg=repr(spelling))
                self.assertNotIn("Traceback", proc.stderr)
            # Refused at parse time: no ledger was even created.
            self.assertFalse(os.path.exists(ledger_path))
            # The canonical spelling still books, and a canonical
            # negative still reaches the domain refusal by name.
            proc = subprocess.run(
                [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                 "--ledger", ledger_path, "seed-fund",
                 "--sats", "1000", "--note", "x"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                json.loads(proc.stdout)["insurance_fund_sats"],
                1000)
            proc = subprocess.run(
                [sys.executable, os.path.join(CLI_DIR, "satd.py"),
                 "--ledger", ledger_path, "seed-fund",
                 "--sats", "-500", "--note", "x"],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("positive integer", proc.stderr)

    def test_canonical_int_and_expect_payment_floor(self):
        self.assertEqual(satd_mod._canonical_int("0"), 0)
        self.assertEqual(satd_mod._canonical_int("-500"), -500)
        self.assertEqual(
            satd_mod._canonical_int("11111111"), 11_111_111)
        for spelling in self.SPELLINGS + ("9" * 5000,):
            with self.assertRaises(
                    satd_mod.argparse.ArgumentTypeError,
                    msg=repr(spelling[:20])):
                satd_mod._canonical_int(spelling)
        pair = ("tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:"
                "tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr:")
        self.assertEqual(
            satd_mod._parse_expect_payment(pair + "500")[2], 500)
        with self.assertRaises(ledger_mod.LedgerError):
            satd_mod._parse_expect_payment(pair + "0500")


class TestSingleOptionGate(unittest.TestCase):
    """Every option is given at most once, unabbreviated.

    Premise check 2026-12-14, reproduced before the fix:
    argparse is last-wins, so `seed-fund --sats 100 --sats 700`
    booked 700 and the abbreviation `--sat 50` booked too --
    the transcript could name one amount, attestation file or
    oracle key first and silently act on another, the same
    ambiguity the duplicate-JSON-key gates refuse in evidence
    files. Repeats and abbreviations now refuse at parse time,
    before the ledger is loaded."""

    def _run(self, argv):
        return subprocess.run(
            [sys.executable, os.path.join(CLI_DIR, "satd.py")]
            + argv, capture_output=True, text=True, timeout=60)

    def test_repeats_and_abbreviations_refuse_before_booking(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.json")
            cases = [
                (["--ledger", ledger_path, "seed-fund",
                  "--sats", "100", "--sats", "700"],
                 "may be given only once"),
                (["--ledger", ledger_path, "--ledger", ledger_path,
                  "seed-fund", "--sats", "100"],
                 "may be given only once"),
                (["--ledger", ledger_path, "seed-fund",
                  "--sats=100", "--sats=700"],
                 "may be given only once"),
                (["settle", "abc", "--attestation", "x.json",
                  "--oracle-pubkey", "aa",
                  "--manual", "--manual"],
                 "may be given only once"),
                (["--ledger", ledger_path, "seed-fund",
                  "--sat", "50"], "required: --sats"),
                (["--ledg", ledger_path, "seed-fund",
                  "--sats", "50"], "invalid choice"),
            ]
            for argv, marker in cases:
                proc = self._run(argv)
                self.assertNotEqual(proc.returncode, 0, msg=argv)
                self.assertIn(marker, proc.stderr, msg=argv)
                self.assertNotIn("Traceback", proc.stderr)
            # Refused at parse time: no ledger was even created.
            self.assertFalse(os.path.exists(ledger_path))
            # The single, full spelling still books.
            proc = self._run(["--ledger", ledger_path,
                              "seed-fund", "--sats", "100"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                json.loads(proc.stdout)["insurance_fund_sats"],
                100)


class TestExactStepSelectionParity(unittest.TestCase):
    """AUD-12 integration: the CLI selects CET steps by the one exact
    rule shared with satd-oracle, frost outcome_v2, and Rust
    cet::nearest_step -- no price -> bps -> step double rounding."""

    def test_boundary_and_even_ties(self):
        total = 22_222_222
        def step(p1):
            return ledger_mod.cet_for_price(
                MINT_CENTS, P0_CENTS, total, p1)["step"]
        # Old double rounding fired step 101 at $90,220.50; the true
        # 100/101 midpoint is $90,225.00, and that exact tie goes to
        # the even step, 100. One cent above it is 101.
        self.assertEqual(step(9_022_050), 100)
        self.assertEqual(step(9_022_500), 100)
        self.assertEqual(step(9_022_501), 101)
        # The 101/102 midpoint ($90,675.00) ties to even 102.
        self.assertEqual(step(9_067_500), 102)
        self.assertEqual(step(9_067_499), 101)
        # Grid ends unchanged, one cent outside has no core CET.
        self.assertEqual(step(4_500_000), 0)
        self.assertEqual(step(18_000_000), 300)
        self.assertIsNone(ledger_mod.cet_for_price(
            MINT_CENTS, P0_CENTS, total, 4_499_999))


if __name__ == "__main__":
    unittest.main()

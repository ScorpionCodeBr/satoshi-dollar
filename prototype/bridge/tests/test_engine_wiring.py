"""Wired bridge-engine tests, adversarial first.

Before this wiring (reproduced 2026-12-17): the engine activated a
vault against an opaque proof id with no shard, price or oracle set,
and under the declared regime it accepted a caller-invented price of
999,999,999 cents.  Every refusal below is one of those births, or a
neighbour of it, offered to the wired path.

The oracle is independent of the producer where numbers matter:
exposure and buffer are recomputed here from the design's arithmetic,
expected medians are stated, not re-selected, and conservation is
checked on supplies and charges read back from the books.  Round 0
evidence is built with the consensus module because that is what
honest oracles run; the assertions never call it for the answer.
"""

import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import breaker_evidence  # noqa: E402
import engine_wiring  # noqa: E402
import price_consensus  # noqa: E402
import signed_intents  # noqa: E402  (engine path set by engine_wiring)
import threshold_policy  # noqa: E402
import verified_bonds  # noqa: E402
from bridge import VAULT_SCRIPT, lock_commitment, pubkey_from_secret  # noqa: E402
from chains import L1Chain, encode_tx, item_id  # noqa: E402
from engine_wiring import (WiredBridgeEngine, WiringRefused,  # noqa: E402
                           sign_consent, terms_hash_for)

BASE = 1_700_000_400          # minute-aligned
STEP = 300                    # emulated blocks, faster than Bitcoin's mean
PRICE = 10_000_000            # cents per BTC, a test number, not a market
MINT = 100_000                # cents
SOURCES = sorted(threshold_policy.KNOWN_SOURCES)[:3]
BOND_UNITS = 400_000_000      # per judge, under the coinbase cap; at
                              # the test prices (bond = bitcoin) that
                              # is 400,000,000 sats, ~266 charges
CONTRACT = "tribunal-1"


def secret(n):
    return bytes([0] * 31 + [n])


def ceil_div(a, b):
    return -(-a // b)


def buffer_for(mint=MINT, bps=300, days=7):
    return ceil_div(mint * bps * days, 10_000 * 365)


def exposure_for(mint, buffer, price):
    return ceil_div((2 * mint + buffer) * 100_000_000, price)


def vault_id(n):
    return f"{n:064x}"


ORACLE_SECRETS = {i: secret(10 + i) for i in range(1, 8)}
JUDGE_SECRETS = {"j1": secret(21), "j2": secret(22), "j3": secret(23),
                 "k1": secret(24), "k2": secret(25), "k3": secret(26)}
USER = pubkey_from_secret(secret(31)).hex()
HP = pubkey_from_secret(secret(32)).hex()


_PUBKEYS = {}


def pubkey(n):
    if n not in _PUBKEYS:
        _PUBKEYS[n] = pubkey_from_secret(secret(n))
    return _PUBKEYS[n]


def config():
    # Keys and a threshold, no bond number: bonds exist only as
    # signed locks on the world's tribunal chain, re-derived at
    # every birth.  The bond price here is a placeholder operator
    # attestation; a World replaces it with its own mutable one.
    def shard(names):
        return {"threshold": 2,
                "judge_bond_keys": {
                    j: signed_intents.account_for_secret(JUDGE_SECRETS[j])
                    for j in names},
                "judge_pubkeys": {j: pubkey(JUDGE_SECRETS[j][-1])
                                  for j in names}}
    return {"birth_verifier_secret": secret(61),
            "tier_pubkeys": {"normal": pubkey(41), "stress": pubkey(42)},
            "oracle_identity_pubkeys": {
                i: pubkey(10 + i) for i in ORACLE_SECRETS},
            "tribunal_contract_id": CONTRACT,
            "bond_price_source": lambda now: {
                "price_cents": PRICE, "attested_at": now},
            "shards": {"s1": shard(("j1", "j2", "j3")),
                       "s2": shard(("k1", "k2", "k3"))}}


def reference_evidence(set_id, vault, end, price, secrets=None,
                       signers=(1, 2, 3, 4, 5), sources=SOURCES,
                       prices=None, forged=()):
    """The signed hour before the record's hour, as honest oracles
    produce it.  Producer side only: the assertions state the
    expected breaker state from the two prices themselves."""
    secrets = secrets or ORACLE_SECRETS
    start, ref_end = end - 7200, end - 3600
    session = breaker_evidence.reference_session_id(set_id, vault, end)
    prices = prices or {i: price for i in signers}
    proposals = [price_consensus.make_proposal(
        identity_secret=secret(90 + i) if i in forged else secrets[i],
        oracle_id=i, session_id=session,
        closes_cents={t: p for t in range(start, ref_end, 60)},
        sources=sources, twap_start=start, twap_end=ref_end)
        for i, p in prices.items()]
    keys = {i: pubkey_from_secret(secrets[i]) for i in secrets}
    try:
        result = price_consensus.select_consensus(
            proposals, session_id=session, twap_start=start,
            twap_end=ref_end, identity_pubkeys=keys, threshold=5)
    except ValueError:
        return {"proposals": proposals, "acceptances": []}
    return {"proposals": proposals, "acceptances": [
        price_consensus.make_acceptance(
            identity_secret=secrets[i], oracle_id=i, result=result)
        for i in signers if i not in forged]}


class World:
    def __init__(self, path=None, bonds=BOND_UNITS):
        self.cfg = config()
        self._pin_bonds(bonds)
        self.now = None          # operator clock override, tests only
        self.l1 = L1Chain()
        self.l1.add_block(timestamp=BASE)
        self.system = WiredBridgeEngine(path=path,
                                        clock=self.operator_clock,
                                        **self.cfg)

    def _pin_bonds(self, units=BOND_UNITS):
        """The emulated tribunal: every judge's signed lock, buried,
        plus the operator's mutable bond-price attestation."""
        self.bond_units = units
        self.bond_price_cents = PRICE
        self.bond_price_age = 0
        self.cfg["bond_price_source"] = lambda now: {
            "price_cents": self.bond_price_cents,
            "attested_at": now - self.bond_price_age}
        self.tribunal = verified_bonds.TribunalChain()
        self.bond_locks = {}
        ts = BASE - 10_000
        funded = {}
        for judge in JUDGE_SECRETS:
            coin = encode_tx("coinbase", [], [{
                "sats": units, "script": "miner", "commitment": None}],
                {"height": self.tribunal.tip_height + 1})
            ts += STEP
            self.tribunal.add_block([coin], timestamp=ts)
            funded[judge] = (item_id(coin), 0)
        txs = []
        for judge, out in funded.items():
            tx = self.tribunal.lock_bond(
                JUDGE_SECRETS[judge], [out], units, {
                    "contract_id": CONTRACT,
                    "shard_id": "s1" if judge.startswith("j") else "s2",
                    "judge": judge,
                    "judge_key": signed_intents.account_for_secret(
                        JUDGE_SECRETS[judge]),
                    "liability_until": BASE + 365 * 86_400})
            self.bond_locks[judge] = (item_id(tx), 0)
            txs.append(tx)
        ts += STEP
        self.tribunal.add_block(txs, timestamp=ts)
        for _ in range(verified_bonds.MIN_CONFIRMATIONS - 1):
            ts += STEP
            self.tribunal.add_block(timestamp=ts)

    def tribunal_blocks(self, until=None):
        """Extend the tribunal tip to the L1 tip (or a named time)
        and present the whole chain, as an honest presenter would."""
        until = until if until is not None else \
            self.l1.blocks[-1]["header"]["timestamp"]
        if self.tribunal.blocks[-1]["header"]["timestamp"] < until:
            self.tribunal.add_block(timestamp=until)
        return copy.deepcopy(self.tribunal.blocks)

    def operator_clock(self):
        # Honest operator: now is the tip's time unless a test moves
        # the wall clock away from the chain on purpose.
        return self.now if self.now is not None else \
            self.l1.blocks[-1]["header"]["timestamp"]

    def _next_ts(self):
        return self.l1.blocks[-1]["header"]["timestamp"] + STEP

    def evidence(self, kind, vault, end, prices=None, sources=SOURCES,
                 forged=(), acceptors=None, tier="normal"):
        start = end - 3600
        need = 6 if tier == "stress" else 5
        acceptors = acceptors or tuple(range(1, need + 1))
        session = price_consensus.session_id_for(
            oracle_set_id=self.system.oracle_set_id, vault_id=vault,
            attestation_type="entry" if kind == "mint" else "roll_check",
            tier=tier, twap_start=start, twap_end=end)
        prices = prices or {i: PRICE for i in range(1, need + 1)}
        proposals = []
        for i, price in prices.items():
            key = secret(90 + i) if i in forged else ORACLE_SECRETS[i]
            proposals.append(price_consensus.make_proposal(
                identity_secret=key, oracle_id=i, session_id=session,
                closes_cents={t: price for t in range(start, end, 60)},
                sources=sources, twap_start=start, twap_end=end))
        try:
            result = price_consensus.select_consensus(
                proposals, session_id=session, twap_start=start,
                twap_end=end,
                identity_pubkeys=self.cfg["oracle_identity_pubkeys"],
                threshold=need)
            acceptances = [price_consensus.make_acceptance(
                identity_secret=ORACLE_SECRETS[i], oracle_id=i,
                result=result) for i in acceptors]
            return session, result, proposals, acceptances
        except ValueError:
            return session, None, proposals, []

    def breaker_reference(self, vault, end, price):
        return reference_evidence(self.system.oracle_set_id, vault,
                                  end, price)

    def prepare(self, kind="mint", vault=1, old=None, seq=1, shard="s1",
                mint=MINT, prices=None, price_claim=None, end_offset=0,
                collateral_delta=0, spend=None, confirm=5, sources=SOURCES,
                forged=(), acceptors=None, set_id=None,
                recipient=USER, consent_judges=None, skip_consent=(),
                tier="normal", reference_price=None, reference=None,
                theft_prices=None,
                theft_beneficiaries=None):
        vault = vault_id(vault) if isinstance(vault, int) else vault
        old = vault_id(old) if isinstance(old, int) else old
        # Coinbase first, then the lock one step later; the price
        # window ends at the lock unless a test moves it.
        coin_ts = self._next_ts()
        lock_ts = coin_ts + STEP
        end = lock_ts + end_offset
        session, result, proposals, acceptances = self.evidence(
            kind, vault, end, prices, sources, forged, acceptors,
            tier=tier)
        price = price_claim or (result.price_usd_cents if result else PRICE)
        # Default reference: the previous hour at the record's own
        # re-derived price -- a calm hour, stated, not assumed away.
        if reference is None:
            reference = self.breaker_reference(
                vault, end, reference_price if reference_price is not None
                else (result.price_usd_cents if result else PRICE))
        buffer = buffer_for(mint)
        record = {
            "version": 5, "kind": kind, "seq": seq, "vault_id": vault,
            "old_vault_id": old, "shard_id": shard,
            "oracle_set_id": set_id or self.system.oracle_set_id,
            "recipient": recipient, "hp": HP, "mint_cents": mint,
            "mint_fee_bps": 10 if kind == "mint" else 0,
            "stability_bps_annual": 300, "stability_cycle_days": 7,
            "stability_buffer_cents": buffer,
            "liability_end": lock_ts + 30 * 86_400,
            "price_cents_per_btc": price, "session_id": session,
            "evidence_root": result.evidence_root if result else "00" * 32,
            "twap_start": end - 3600, "twap_end": end,
            "proposals": proposals, "acceptances": acceptances,
            "tier": tier, "breaker_reference": reference,
            "breaker_root": breaker_evidence.evidence_digest(reference),
            "outpoint": "", "terms_hash": "", "consents": {},
            "tribunal_blocks": [], "theft_registration": None}
        record["terms_hash"] = terms_hash_for(record)
        collateral = exposure_for(mint, buffer, price) + collateral_delta
        coin = encode_tx("coinbase", [], [{"sats": collateral,
                                           "script": "miner",
                                           "commitment": None}],
                         {"height": self.l1.tip_height + 1})
        self.l1.add_block([coin], timestamp=coin_ts)
        inputs = [(item_id(coin), 0)]
        if spend:
            txid, vout = spend.rsplit(":", 1)
            inputs.append((txid, int(vout)))
        tx = encode_tx("lock", inputs, [{
            "sats": collateral, "script": VAULT_SCRIPT,
            "commitment": lock_commitment(vault, mint, recipient,
                                          record["terms_hash"],
                                          collateral)}])
        self.l1.add_block([tx], timestamp=lock_ts)
        for _ in range(confirm):
            self.l1.add_block(timestamp=self._next_ts())
        record["tribunal_blocks"] = self.tribunal_blocks()
        record["outpoint"] = f"{item_id(tx)}:0"
        # Mandatory theft registration, as an honest presenter
        # carries it: the presigned CETs re-derived from this
        # record's terms (three outcomes by default -- a test set,
        # not a production grid, PRESIGNED_SET_DECISION.md), terms
        # predicted from the pinned genesis and this record, signed
        # by every judge of the shard.  Beneficiaries default to two
        # pinned keys, 60/40.
        if shard not in ("s1", "s2"):
            # No pinned judges exist to sign theft terms for a ghost
            # shard; the birth must refuse the shard by name before
            # any bundle is read, so none is invented here.
            self.resign(record, consent_judges, skip_consent)
            return record, tx
        entry = record["price_cents_per_btc"]
        presigned = self.system.birth_presigned_set(
            record, theft_prices or (entry // 2, entry, entry * 2))
        terms = self.system.birth_theft_terms(
            record, self.l1.blocks,
            sorted(item_id(bytes.fromhex(e["tx"])) for e in presigned),
            theft_beneficiaries or {
                signed_intents.account_for_secret(secret(51)): 6_000,
                signed_intents.account_for_secret(secret(52)): 4_000})
        names = ("j1", "j2", "j3") if shard == "s1" else ("k1", "k2", "k3")
        record["theft_registration"] = {
            "terms": terms, "presigned": presigned,
            "signatures": {j: verified_bonds.sign_theft_registration(
                JUDGE_SECRETS[j], terms) for j in names}}
        self.resign(record, consent_judges, skip_consent)
        return record, tx

    def resign(self, record, judges=None, skip=()):
        names = judges or ("j1", "j2", "j3") \
            if record["shard_id"] == "s1" else ("k1", "k2", "k3")
        if judges:
            names = judges
        record["consents"] = {
            j: sign_consent(JUDGE_SECRETS[j], record)
            for j in names if j not in skip}
        return record

    def proof(self, tx):
        return self.l1.proof_for(item_id(tx))

    def mint(self, **kw):
        record, tx = self.prepare(**kw)
        return self.system.mint(record, self.l1.blocks, self.proof(tx)), \
            record, tx


class HonestPathTests(unittest.TestCase):
    def test_mint_books_once_covered_at_the_verified_outpoint(self):
        w = World()
        result, record, _ = w.mint()
        state = w.system.state()
        self.assertEqual(state["satd_supply_cents"], MINT)
        self.assertEqual(state["bridge_balances"], {})   # one supply
        self.assertTrue(state["stake_coverage"]["required"])
        self.assertEqual(state["next_seq"], 2)
        vault = w.system.vault_record(record["vault_id"])
        self.assertEqual(vault["lock_proof_id"], record["outpoint"])
        self.assertEqual(vault["oracle_set_id"], w.system.oracle_set_id)
        self.assertEqual(result["collateral_sats"],
                         exposure_for(MINT, buffer_for(), PRICE))
        charge = state["stake_coverage"]["charges"][record["vault_id"]]
        # 1.5 margin, threshold 2, ceiling at every step: stated here.
        covered = ceil_div(result["collateral_sats"] * 15_000, 10_000)
        self.assertEqual(charge["charge_sats"], ceil_div(covered, 2))
        self.assertEqual(charge["shard_id"], "s1")
        self.assertEqual(w.system.satd_balance(f"xonly:{USER}"),
                         MINT - MINT * 10 // 10_000)

    def test_genesis_has_no_uncovered_shape(self):
        cfg = config()
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**{**cfg, "shards": {}})
        partial = dict(cfg["oracle_identity_pubkeys"])
        partial.pop(7)
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**{**cfg, "oracle_identity_pubkeys": partial})
        same_person = copy.deepcopy(cfg)
        same_person["shards"]["s2"]["judge_pubkeys"]["k1"] = \
            cfg["shards"]["s1"]["judge_pubkeys"]["j1"]
        with self.assertRaises(WiringRefused):
            WiredBridgeEngine(**same_person)

    def test_opaque_or_short_record_is_no_record(self):
        w = World()
        with self.assertRaises(WiringRefused):
            w.system.mint({"vault_id": vault_id(1),
                           "lock_proof_id": "opaque"}, w.l1.blocks, None)
        record, tx = w.prepare()
        for field in ("shard_id", "proposals", "oracle_set_id", "consents"):
            short = {k: v for k, v in record.items() if k != field}
            with self.assertRaises(WiringRefused, msg=field):
                w.system.mint(short, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 1)


class PriceTests(unittest.TestCase):
    def test_invented_price_refused_and_burns_nothing(self):
        w = World()
        record, tx = w.prepare(price_claim=999_999_999)
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.next_seq, 1)
        self.assertEqual(w.system.state()["registry"], {})
        w.mint(vault=2)                       # same sequence, honest
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)

    def test_stale_at_funding_and_old_at_tip_refused(self):
        w = World()
        record, tx = w.prepare(end_offset=-660)
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        record, tx = w2.prepare()
        w2.l1.mine(4)                         # +2,400s: price over 1h old
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))

    def test_forged_proposals_make_no_quorum(self):
        w = World()
        record, tx = w.prepare(forged=(5,))
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))

    def test_manipulation_inside_band_bounded_outside_excluded(self):
        # Two at the very edge of the 10 bps band: the lower median of
        # five honest at PRICE and two at PRICE+10,000 is PRICE.
        w = World()
        prices = {i: PRICE for i in range(1, 6)}
        prices.update({6: PRICE + 10_000, 7: PRICE + 10_000})
        result, _, _ = w.mint(prices=prices)
        self.assertEqual(result["price_cents_per_btc"], PRICE)
        # Two 20% high: excluded, never averaged in.
        w2 = World()
        prices = {i: PRICE for i in range(1, 6)}
        prices.update({6: PRICE * 6 // 5, 7: PRICE * 6 // 5})
        result, _, _ = w2.mint(prices=prices)
        self.assertEqual(result["price_cents_per_btc"], PRICE)
        self.assertEqual(result["oracle_ids"], [1, 2, 3, 4, 5])

    def test_split_market_and_thin_sources_fail_closed(self):
        w = World()
        prices = {1: PRICE, 2: PRICE, 3: PRICE,
                  4: PRICE * 6 // 5, 5: PRICE * 6 // 5,
                  6: PRICE * 6 // 5, 7: PRICE * 6 // 5}
        record, tx = w.prepare(prices=prices)
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        record, tx = w2.prepare(sources=SOURCES[:2])
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))

    def test_evidence_for_another_vault_does_not_replay(self):
        w = World()
        record, tx = w.prepare()
        other, _ = World().prepare(vault=9)
        record["proposals"] = other["proposals"]
        record["acceptances"] = other["acceptances"]
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))


class ShardAndSetTests(unittest.TestCase):
    def test_ghost_wrong_and_missing_shard_consents(self):
        w = World()
        record, tx = w.prepare(shard="ghost")
        with self.assertRaisesRegex(WiringRefused, "never pinned"):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        record, tx = w2.prepare()
        # s2's judges sign, under s1's names: pinned keys say no.
        record["consents"] = {
            j: sign_consent(JUDGE_SECRETS[k], record)
            for j, k in (("j1", "k1"), ("j2", "k2"), ("j3", "k3"))}
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))
        w3 = World()
        record, tx = w3.prepare(skip_consent=("j3",))
        with self.assertRaises(WiringRefused):
            w3.system.mint(record, w3.l1.blocks, w3.proof(tx))

    def test_divergent_oracle_set_and_tampered_terms(self):
        w = World()
        record, tx = w.prepare(set_id="ab" * 32)
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        record, tx = w2.prepare()
        record["liability_end"] += 86_400    # terms no longer the lock's
        w2.resign(record)
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))

    def test_uncovered_shard_stops_the_birth(self):
        w = World(bonds=1_000)                # locks far under the charge
        record, tx = w.prepare()
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], 0)

    def test_one_satoshi_under_or_over_is_refused(self):
        for delta in (-1, 1):
            w = World()
            record, tx = w.prepare(collateral_delta=delta)
            with self.assertRaises(WiringRefused, msg=str(delta)):
                w.system.mint(record, w.l1.blocks, w.proof(tx))


class OrderAndReplayTests(unittest.TestCase):
    def test_reordering_refused_then_order_works(self):
        w = World()
        # Default confirmations: the judges sign theft terms at a
        # tip where the lock is already buried six deep, so an
        # honest first record cannot be prepared unconfirmed.
        first, tx1 = w.prepare(vault=1, seq=1)
        second, tx2 = w.prepare(vault=2, seq=2)
        with self.assertRaises(WiringRefused):
            w.system.mint(second, w.l1.blocks, w.proof(tx2))
        w.system.mint(first, w.l1.blocks, w.proof(tx1))
        w.system.mint(second, w.l1.blocks, w.proof(tx2))
        self.assertEqual(w.system.state()["satd_supply_cents"], 2 * MINT)

    def test_replay_same_record_and_resequenced_lock(self):
        w = World()
        _, record, tx = w.mint()
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        again = copy.deepcopy(record)
        again["seq"] = 2
        w.resign(again)                       # fresh consents, same lock
        with self.assertRaises(WiringRefused):
            w.system.mint(again, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)

    def test_spent_lock_and_unconfirmed_lock_refused(self):
        w = World()
        record, tx = w.prepare()
        spend = encode_tx("spend", [(item_id(tx), 0)],
                          [{"sats": 1000, "script": "elsewhere",
                            "commitment": None}])
        w.l1.add_block([spend], timestamp=w._next_ts())
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        record, tx = w2.prepare(confirm=2)
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))


class RollAndMachineTests(unittest.TestCase):
    def _rolled(self, w, prices=None, spend=True, seq=2, **kw):
        old = w.system.state()["registry"][vault_id(1)]
        return w.prepare(kind="roll", vault=2, old=1, seq=seq,
                         prices=prices,
                         spend=old["outpoint"] if spend else None, **kw)

    def test_roll_after_a_fall_charges_beside_predecessor(self):
        w = World()
        w.mint()
        half = {i: PRICE // 2 for i in range(1, 8)}
        record, tx = self._rolled(w, prices=half)
        result = w.system.roll(record, w.l1.blocks, w.proof(tx))
        state = w.system.state()
        self.assertEqual(state["satd_supply_cents"], MINT)   # no new SATD
        self.assertEqual(result["collateral_sats"],
                         exposure_for(MINT, buffer_for(), PRICE // 2))
        self.assertEqual(set(state["stake_coverage"]["charges"]),
                         {vault_id(1), vault_id(2)})
        self.assertEqual(w.system.vault_record(vault_id(1))["state"],
                         "ROLLED")

    def test_roll_beside_a_live_vault_is_not_a_roll(self):
        w = World()
        w.mint()
        record, tx = self._rolled(w, spend=False)
        with self.assertRaises(WiringRefused):
            w.system.roll(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.vault_record(vault_id(1))["state"],
                         "ACTIVE")

    def test_roll_cannot_change_notional_or_user(self):
        w = World()
        w.mint()
        record, tx = self._rolled(w, mint=MINT * 2)
        with self.assertRaises(WiringRefused):
            w.system.roll(record, w.l1.blocks, w.proof(tx))

    def test_breaker_stops_mint_never_roll(self):
        w = World()
        w.mint()
        w.system.record_breaker(True, "breaker:test")
        record, tx = w.prepare(vault=3, seq=2)
        with self.assertRaises(WiringRefused):
            w.system.mint(record, w.l1.blocks, w.proof(tx))
        record, tx = self._rolled(w, seq=2)
        w.system.roll(record, w.l1.blocks, w.proof(tx))
        self.assertEqual(w.system.state()["satd_supply_cents"], MINT)

    def test_failed_set_and_theft_halt_births(self):
        w = World()
        w.mint()
        w.system.record_oracle_set_failed("failed:test", 2)
        record, tx = self._rolled(w)
        with self.assertRaises(WiringRefused):
            w.system.roll(record, w.l1.blocks, w.proof(tx))
        w2 = World()
        w2.mint()
        w2.system.record_adjudicated_theft(
            vault_id(1), "verdict:test", "cd" * 32, 2)
        record, tx = w2.prepare(vault=3, seq=2)
        with self.assertRaises(WiringRefused):
            w2.system.mint(record, w2.l1.blocks, w2.proof(tx))


class PersistenceTests(unittest.TestCase):
    def test_restart_keeps_sequence_nullifiers_and_books(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)
            _, record, tx = w.mint()
            w.system = WiredBridgeEngine(path=path, clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.next_seq, 2)
            self.assertEqual(w.system.state()["satd_supply_cents"], MINT)
            with self.assertRaises(WiringRefused):
                w.system.mint(record, w.l1.blocks, w.proof(tx))
            old = w.system.state()["registry"][vault_id(1)]
            roll, rtx = w.prepare(kind="roll", vault=2, old=1, seq=2,
                                  spend=old["outpoint"])
            w.system.roll(roll, w.l1.blocks, w.proof(rtx))
            self.assertEqual(w.system.next_seq, 3)

    def test_tampered_store_and_changed_genesis_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = World(path=path)
            w.mint()
            # A different pinned contract is a different genesis.
            # (This once changed pinned bonds_sats; genesis holds no
            # bond number to change any more.)
            with self.assertRaises(WiringRefused):
                WiredBridgeEngine(path=path, **{
                    **config(), "tribunal_contract_id": "tribunal-2"})
            with open(path) as fh:
                envelope = json.load(fh)
            envelope["state"]["next_seq"] = 1
            with open(path, "w") as fh:
                json.dump(envelope, fh)
            with self.assertRaises(WiringRefused):
                WiredBridgeEngine(path=path, **w.cfg)


if __name__ == "__main__":
    unittest.main()

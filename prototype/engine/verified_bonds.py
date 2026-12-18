"""Verified tribunal bonds for the stake-coverage gate (items 6/7).

The residue this closes, in the words that named it: "shard bonds are
still pinned numbers, not verified tribunal locks"
(AUDIT_REMEDIATION_2026-12-17.md, item 6).  Reproduced before this
module existed: ``StakeCoverage.register_shard`` accepted a typed
1,000,000,000 sats per judge -- no lock, no key, no chain, no
maturity anywhere -- and ``commit`` charged a 6,001,728-sat vault
against it.  A number a caller types is not a guarantee.

What stands here instead, labelled emulation
---------------------------------------------
The theft tribunal's bond asset lives on the tribunal's own chain,
never in bitcoin (a Bitcoin bond cannot be seized by the contract;
``prototype/judges/contracts/src/TheftTribunal.sol``).  So this is
not a Bitcoin lock and does not pretend to be: it is an emulated
tribunal chain, built on the bridge's already-tested emulated-chain
machinery (pinned genesis, header linkage, proof of work, Merkle
roots, whole-chain re-validation, UTXO double-spend scan, coinbase
cap -- ``prototype/bridge/chains.py``), with the bond rules the
contract states enforced as chain rules:

* **Value is conserved.**  A bond output is funded by spent inputs
  under a coinbase cap; nobody mints bond units by typing them.
* **The lock is signed by the judge's key** (secp256k1, the engine's
  existing ``pk:`` keys) over the whole transaction body: inputs,
  outputs, contract, shard, judge key and liability end.  The output
  commitment is the hash of those terms, so the output itself, not a
  side note, carries what it is for.
* **The bond cannot leave early.**  Before its liability end a bond
  output may be spent only into the tribunal reserve (seizure: the
  money stops being the judge's, which is the point); a spend back to
  anyone else before maturity invalidates the chain.  Who may
  *trigger* a seizure, and on what proof, is the contract's theft
  proof -- modelled in the gate below, not in this chain rule; an
  early trigger in
  this emulation can only destroy a bond, never free one, so the
  gate's side of the line stays conservative.
* **One lock, one promise.**  Terms bind contract, shard and judge
  key, so the same outpoint cannot answer for another shard, another
  contract or another judge; shards stay disjoint and the summed
  charge rule (``stake_coverage.py``, parity-pinned to the contract)
  still caps what one bond answers for.

The verifier never trusts the presenter: it re-validates the whole
chain, counts only unspent bond outputs whose terms match the pinned
contract, shard and judge keys, whose signature verifies, whose
liability reaches at least the vault's liability end, and which sit
under the pinned confirmation depth, on a tip that is fresh at the
attested now and descends from the last tip this gate accepted (a
fork or a regression is refused, not averaged in).

Denomination, stated plainly
----------------------------
Bond units are not satoshis and their price against bitcoin moves --
the oracle problem the contract names and does not solve.  This gate
converts verified units to satoshis at each birth, floored, from two
dated price attestations (bitcoin, the same one the coverage charge
uses; the bond asset, refused stale or future by the same hour rule),
and re-derives the bond from the chain at every mint or roll: a bond
that shrank, was seized or fell in price below what it already
answers for stops the next birth instead of lending credibility.
What that does not do: re-check between births, or make either price
true.  The bridge re-derives the bitcoin price from Round 0
signatures; a bond-asset price source with that property does not
exist in this repository yet, so the bond price remains an
attestation and is labelled one wherever it enters.

Update 2026-12-18 (birth certificate v4): this gate is also a ledger
regime -- declared at genesis in ``token_ledger.py``, every mint or
roll presents fresh tribunal evidence, the charge is re-derived from
it in the booking, and the signed certificate commits to the derived
bond set, divergence refused (``birth_proof.py``).  The bridge caller
still declares the attested regime and syncs numbers it derived
itself; switching it to this regime is bridge-area work.

Update 2026-12-18: the wired bridge path now carries this evidence
-- version 3 mint/roll records hold the whole emulated tribunal
chain, genesis pins no bond number, and this verifier re-derives the
shard locks at every birth (``prototype/bridge/engine_wiring.py``).
What remains open: the real contract's state proof
(storage proof under a finality rule the author has not chosen, no
L2 decided here) replacing this emulation; price drift between
births; custody, seeding and every
external actor, honest limits and never denominators.  Roster
successors are the author's decision: judge keys are pinned inputs
here, whoever they turn out to be.

Update 2026-12-18 (seizure on a theft proof): the residue named
above is modelled to exactly the depth this emulation's evidence
allows, and no deeper.  Measured before it: no seizure door existed
at all, the same judges covered a second 1,000,000-cent mint whole
(33,342,936 sats committed per judge), and the attested theft halt
left every bond and charge untouched, with no reserve anywhere.

The contract's theft is two facts (``TheftTribunal.sol``): a
confirmed transaction spends the registered outpoint, and its txid
is outside the set committed before funding; who signed comes from
the witness.  Here a vault is registered only on terms every shard
judge signed with their pinned key -- contract, shard, vault, the
ledger's own outpoint, the authorized txids, the emulated L1 tip the
unspent, buried UTXO was read at, liability and coverage re-derived
from the charge -- so nobody registers a trap around an honest
settlement after the fact.  A theft proof is then re-derived, never
attested: the whole emulated L1 chain re-validates, descends from
the registered tip, and contains, buried, a transaction spending
that outpoint whose txid is outside the signed set; at least the
threshold of shard judges signed that exact transaction body with
their pinned keys (the witness analogue: signatures sit outside the
txid, as in Bitcoin), and one forged or foreign signature refuses
the proof whole.  The sentence is the contract's, in bond units
because that is what the bond is -- satoshis only as a floored
conversion at dated, labelled price attestations: signers' bonds
seized whole as re-derived from a fresh tribunal chain, a presenter
bounty floored, compensation capped at the vault's coverage, the
rest kept in a mutual reserve, every unit accounted
(seized + reserve before = bounty + compensation + reserve after),
a shortfall stated rather than rounded away.  Slashed keys never
judge again and their shard freezes, whatever locks the tribunal
chain still shows; the judged vault's charge ends, other live
charges stay recorded against bonds now at zero -- those vaults
stand on the reserve, not on bonds, and the state says so in
numbers.  The same proof again is a no-op; a second vault's theft
pays from the reserve, because the patient coalition is a named
case.  In the ledger the seizure and the terminal issuance halt are
one atomic step.

What this is not, exact: the emulated L1 has no script, so an
unattributed spend can be encoded by anyone and collective slashing
would punish the honest on a stranger's transaction -- only
attributed seizure (threshold signatures) is modelled, and the
contract's collective fallback waits for script enforcement.  No
SPV relay, heaviest-chain rule or challenge window: descent from the
registered tip plus burial in the presented chain, at emulation
difficulty, is the whole finality here, and the contract's
recommended 144 confirmations and 18-day window are not these
numbers.  The engine cannot move a tribunal-chain UTXO, so a seized
lock may still stand unspent there; the gate counts it at zero
forever, which is the conservative side, but custody of the units
is the contract's, not this ledger's.  Compensation pools are
recorded per vault, not claimed: beneficiaries and shares are not
pinned in this engine, and inventing them at seizure time would be
theft with better paperwork.  A plain early spend into the reserve
remains possible on the emulated chain (no input signatures there);
it destroys a bond, adjudicates nothing, and marks nobody slashed.
A lock not yet buried at seizure counts for nothing, exactly as at
a birth.  A proof that lands after the liability end, charge already
released, is still heard against whatever stands, exactly as the
contract hears it; the record says the charge was gone.  The two
seizure prices are caller attestations, dated and freshness-checked
but pinned to no oracle: a dishonest attestation cannot create a
unit, change what was seized or move the bounty share, but it does
move the pool-versus-reserve split and the stated shortfall, because
coverage is signed in satoshis and paid in bond units -- that split
is only as honest as the attestation, and is never called verified.
An idempotent replay is keyed by vault and theft transaction and
moves nothing; its evidence is not re-verified, because nothing
turns on it.  The bridge caller does not register vaults or present proofs yet;
that wiring is bridge-area work.

No real money, no mainnet, no token, nothing deployed.  Test keys.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# chains.py is standalone (it imports nothing of the bridge), so it is
# loaded by path: one emulated-chain implementation, not a second copy.
_spec = importlib.util.spec_from_file_location(
    "satd_bridge_chains", os.path.join(_HERE, "..", "bridge", "chains.py"))
_chains = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_chains)

import signed_intents  # noqa: E402  (the engine's secp256k1 keys)
from stake_coverage import (  # noqa: E402
    MAX_PRICE_AGE_SECONDS, CoverageRefused, StakeCoverage)

ChainError = _chains.ChainError
canonical = _chains.canonical

BOND_SCRIPT = "theft-tribunal-bond"
RESERVE_SCRIPT = "theft-tribunal-reserve"
BOND_DOMAIN = "satd-tribunal-bond-emulation-v1"
# Declared emulation parameters, not security claims: a real tribunal
# chain's finality rule replaces the depth, and its block time the age.
MIN_CONFIRMATIONS = 6
MAX_TIP_AGE_SECONDS = 3_600
UNITS_PER_BOND = 100_000_000    # bond units are 1e-8 of the bond asset
# Declared emulation parameters, not the contract's security numbers
# (144 confirmations, an 18-day challenge window, a bounty sized
# against stress-regime proof gas -- TheftTribunal.sol): burial at
# the gate's depth and the contract's EXAMPLE 100 bps bounty.
THEFT_MIN_CONFIRMATIONS = MIN_CONFIRMATIONS
BOUNTY_BPS = 100
THEFT_REGISTRATION_DOMAIN = "satd-theft-vault-registration-emulation-v1"
THEFT_WITNESS_DOMAIN = b"satd-emulated-l1-witness-v1\x00"

_TERM_KEYS = {"contract_id", "shard_id", "judge", "judge_key",
              "liability_until"}


def _int(value, what, low=0):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < low:
        raise CoverageRefused(
            f"{what} must be an integer >= {low}, not {value!r}")
    return value


def bond_commitment(terms):
    return hashlib.sha256(
        b"satd-tribunal-bond\x00" + canonical(terms)).hexdigest()


def _lock_digest(inputs, outputs, terms):
    return hashlib.sha256(canonical({
        "domain": BOND_DOMAIN, "inputs": [list(i) for i in inputs],
        "outputs": outputs, "terms": terms})).digest()


def _check_terms(terms):
    if not isinstance(terms, dict) or set(terms) != _TERM_KEYS:
        raise ChainError("bond terms have the wrong shape")
    for key in ("contract_id", "shard_id", "judge"):
        _chains.check_id(terms[key], f"bond {key}")
    try:
        signed_intents._parse_account(terms["judge_key"])
    except Exception as exc:
        raise ChainError(f"bond judge_key: {exc}") from None
    _chains.check_int(terms["liability_until"], "liability_until")
    return terms


_BOND_CACHE = {}    # txid -> verified (vout, terms) or None; a signed
                    # lock never changes, and pure-Python ECDSA is the
                    # whole cost of re-validating a chain per birth


def _bond_of_tx(tx, txid=None):
    if txid is not None and txid in _BOND_CACHE:
        return _BOND_CACHE[txid]
    found = _bond_of_tx_uncached(tx)
    if txid is not None:
        if len(_BOND_CACHE) > 100_000:
            _BOND_CACHE.clear()
        _BOND_CACHE[txid] = found
    return found


def _bond_of_tx_uncached(tx):
    """(vout, terms) for a bond lock, None for other transactions.

    Raises on anything that wears the bond script without being a
    well-formed, judge-signed lock: a malformed bond in the presented
    chain fails the evidence closed instead of being skipped."""
    vouts = [v for v, o in enumerate(tx["outputs"])
             if o["script"] == BOND_SCRIPT]
    if not vouts:
        return None
    if tx["kind"] != "lock" or len(vouts) != 1 \
            or set(tx["data"]) != {"terms", "signature"}:
        raise ChainError("bond output outside a well-formed lock")
    terms = _check_terms(tx["data"]["terms"])
    if tx["outputs"][vouts[0]]["commitment"] != bond_commitment(terms):
        raise ChainError("bond output commitment is not its terms")
    sig = tx["data"]["signature"]
    if not isinstance(sig, str):
        raise ChainError("bond signature is not hex")
    try:
        sig = bytes.fromhex(sig)
    except ValueError:
        raise ChainError("bond signature is not hex") from None
    point = signed_intents._parse_account(terms["judge_key"])
    if not signed_intents._ecdsa_verify(
            point, _lock_digest(tx["inputs"], tx["outputs"], terms), sig):
        raise ChainError(
            "bond lock is not signed by the judge key it names")
    return vouts[0], terms


class TribunalChain(_chains.L1Chain):
    """Emulated tribunal chain: the bridge's UTXO chain plus bond rules.

    The transaction field is called ``sats`` because the shared
    encoding names it so; here it counts bond units, and every public
    name in this module says units.
    """

    chain_id = "satd-emulated-tribunal-v1"

    def validate_items(self, blocks):
        bonds = {}      # outpoint -> terms, in chain order
        for block in blocks:
            when = block["header"]["timestamp"]
            for raw_hex in block["items"]:
                raw = bytes.fromhex(raw_hex)
                tx, txid = _chains.decode_tx(raw), _chains.item_id(raw)
                for inp in tx["inputs"]:
                    terms = bonds.get(tuple(inp))
                    if terms is None:
                        continue
                    if when < terms["liability_until"] and any(
                            o["script"] != RESERVE_SCRIPT
                            for o in tx["outputs"]):
                        raise ChainError(
                            "bond spent before its liability end to "
                            "somewhere other than the tribunal reserve: "
                            "a bond that can walk away is theatre")
                found = _bond_of_tx(tx, txid)
                if found:
                    bonds[(txid, found[0])] = found[1]
        self.utxo_set(blocks)   # conservation, double spend, coinbase cap

    # -- producer side (the emulated judge / miner) ----------------------

    def lock_bond(self, secret, inputs, units, terms, change_units=0):
        """Encode one judge-signed bond lock; mining it is the caller's."""
        _check_terms(terms)
        if signed_intents.account_for_secret(secret) != terms["judge_key"]:
            raise CoverageRefused(
                "secret key does not control the judge key in the terms")
        outputs = [{"sats": _int(units, "units", 1), "script": BOND_SCRIPT,
                    "commitment": bond_commitment(terms)}]
        if change_units:
            outputs.append({"sats": _int(change_units, "change_units", 1),
                            "script": "change", "commitment": None})
        sig = signed_intents._ecdsa_sign(
            secret, _lock_digest(inputs, outputs, terms)).hex()
        return _chains.encode_tx("lock", inputs, outputs,
                                 {"terms": terms, "signature": sig})


def verify_bond_state(blocks, contract_id, shard_id, judge_keys,
                      attested_now, liability_until,
                      min_confirmations=MIN_CONFIRMATIONS, chain=None):
    """Re-derive one shard's bonds from a presented tribunal chain.

    Returns units and outpoints per judge (zero and empty for a judge
    with no qualifying lock -- absence is a result, not an error; the
    gate decides what zero refuses), plus the tip it was read at.
    Raises CoverageRefused on a chain that does not validate whole, a
    stale or future tip, or malformed inputs."""
    _int(attested_now, "attested_now")
    _int(liability_until, "liability_until")
    _int(min_confirmations, "min_confirmations", 1)
    chain = chain or TribunalChain()
    try:
        chain.validate(blocks)
    except ChainError as exc:
        raise CoverageRefused(f"tribunal chain refused: {exc}") from None
    tip = blocks[-1]["header"]
    if tip["timestamp"] > attested_now:
        raise CoverageRefused("tribunal tip is in the future")
    if attested_now - tip["timestamp"] > MAX_TIP_AGE_SECONDS:
        raise CoverageRefused(
            f"tribunal tip is {attested_now - tip['timestamp']} seconds "
            f"old, past the {MAX_TIP_AGE_SECONDS} allowed: a stale tip "
            "is how a seized bond still looks standing")
    unspent = TribunalChain.utxo_set(blocks)
    units = {j: 0 for j in judge_keys}
    outpoints = {j: [] for j in judge_keys}
    for block in blocks:
        height = block["header"]["height"]
        if tip["height"] - height + 1 < min_confirmations:
            continue            # not buried yet; counts for nothing
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            tx, txid = _chains.decode_tx(raw), _chains.item_id(raw)
            found = _bond_of_tx(tx, txid)
            if not found:
                continue
            vout, terms = found
            if (txid, vout) not in unspent \
                    or terms["contract_id"] != contract_id \
                    or terms["shard_id"] != shard_id \
                    or judge_keys.get(terms["judge"]) != terms["judge_key"] \
                    or terms["liability_until"] < liability_until:
                continue
            units[terms["judge"]] += unspent[(txid, vout)]["sats"]
            outpoints[terms["judge"]].append([txid, vout])
    return {"units": units, "outpoints": outpoints,
            "tip_height": tip["height"],
            "tip_hash": TribunalChain.header_hash(tip),
            "tip_timestamp": tip["timestamp"]}


def units_to_sats(units, bond_price_cents, btc_price_cents):
    """Verified units as satoshis, floored: rounding never flatters
    the guarantee.  Units are 1e-8 of the asset and satoshis 1e-8 of
    bitcoin, so the 1e8s cancel."""
    return (_int(units, "units") * _int(bond_price_cents, "bond price", 1)
            // _int(btc_price_cents, "bitcoin price", 1))


# -- theft proof: signed registration, confirmed unauthorized spend ------
#
# Module level, because judges and presenters sign before any gate is
# asked anything.  The gate re-derives every term and signature; a
# helper here is a pen, never a verdict.


def _hex32(value, what):
    if not isinstance(value, str) or len(value) != 64 \
            or any(c not in "0123456789abcdef" for c in value):
        raise CoverageRefused(f"{what} must be 64 lowercase hex, not {value!r}")
    return value


def _parse_outpoint(outpoint):
    if not isinstance(outpoint, str) or outpoint.count(":") != 1:
        raise CoverageRefused(
            f"outpoint must be 'txid:vout', not {outpoint!r}")
    txid, _, vout = outpoint.partition(":")
    _hex32(txid, "outpoint txid")
    if not vout.isdigit() or str(int(vout)) != vout:
        raise CoverageRefused(f"outpoint vout must be an integer, not {vout!r}")
    return txid, int(vout)


def _registration_digest(terms):
    return hashlib.sha256(canonical(
        {"domain": THEFT_REGISTRATION_DOMAIN, "terms": terms})).digest()


def sign_theft_registration(secret, terms):
    """One judge's consent to be liable for one registered vault."""
    return signed_intents._ecdsa_sign(
        secret, _registration_digest(terms)).hex()


def _witness_digest(raw_tx):
    return hashlib.sha256(THEFT_WITNESS_DOMAIN + raw_tx).digest()


def sign_theft_spend(secret, raw_tx_hex):
    """The witness analogue: a judge key signing one L1 transaction
    body.  The signature sits outside the txid, as a Bitcoin witness
    does; whether the transaction is a theft is the gate's question,
    answered against the signed registration, never the signer's."""
    return signed_intents._ecdsa_sign(
        secret, _witness_digest(bytes.fromhex(raw_tx_hex))).hex()


def _verify_signature(key, digest, signature, what):
    if not isinstance(signature, str):
        raise CoverageRefused(f"{what} signature is not hex")
    try:
        raw = bytes.fromhex(signature)
    except ValueError:
        raise CoverageRefused(f"{what} signature is not hex") from None
    if not signed_intents._ecdsa_verify(
            signed_intents._parse_account(key), digest, raw):
        raise CoverageRefused(
            f"{what} is not signed by the pinned judge key it names; "
            "one forged signature refuses the proof whole")


def _validated_l1(blocks):
    try:
        _chains.L1Chain().validate(blocks)
    except ChainError as exc:
        raise CoverageRefused(f"emulated L1 chain refused: {exc}") from None
    return blocks


def _l1_transaction(blocks, txid):
    """(height, raw bytes, decoded tx) for one txid, or None."""
    for block in blocks:
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            if _chains.item_id(raw) == txid:
                return (block["header"]["height"], raw,
                        _chains.decode_tx(raw))
    return None


class VerifiedStakeCoverage(StakeCoverage):
    """The coverage gate with no attested-bond door left open.

    Pinned registration, attested top-up and attested withdrawal are
    refused by name; a shard exists only from a verified chain, and
    every birth re-derives its bonds from a fresh one.  The raw
    ``StakeCoverage`` keeps its declared attested regime for the paths
    that still use it, honestly labelled there."""

    def __init__(self, contract_id, min_confirmations=MIN_CONFIRMATIONS):
        super().__init__()
        _chains.check_id(contract_id, "contract_id")
        self.contract_id = contract_id
        self.min_confirmations = _int(min_confirmations,
                                      "min_confirmations", 1)
        self.judge_keys = {}    # shard_id -> {judge: pk: key}
        self.tip = None         # (height, hash) last accepted
        self.theft_registrations = {}   # vault_id -> signed terms
        self.seizures = {}              # vault_id -> sentence record
        self.slashed_keys = {}          # pk: key -> who, where, for what
        self.reserve_units = 0          # mutual, kept, never burned
        self.bounty_owed_units = {}     # presenter -> bond units
        self.compensation_pools_units = {}  # vault_id -> bond units

    # -- the doors that stay shut -----------------------------------------

    def register_shard(self, *args, **kwargs):
        raise CoverageRefused(
            "pinned bond numbers are not accepted here; register the "
            "shard from a verified tribunal chain")

    def top_up_bond(self, *args, **kwargs):
        raise CoverageRefused(
            "a bond grows by a new signed lock on the tribunal chain, "
            "re-derived at the next birth, never by attestation")

    def withdraw_bond(self, *args, **kwargs):
        raise CoverageRefused(
            "a bond leaves on the tribunal chain, after its liability "
            "end, and the next birth re-derives what stands")

    def commit(self, *args, **kwargs):
        raise CoverageRefused(
            "no birth against remembered bonds; commit_verified "
            "re-derives them from a fresh tribunal chain first")

    # -- evidence -----------------------------------------------------------

    def _fresh_price(self, attested_at, now, what):
        _int(attested_at, f"{what} price_attested_at")
        if attested_at > now:
            raise CoverageRefused(f"{what} price attested in the future")
        if now - attested_at > MAX_PRICE_AGE_SECONDS:
            raise CoverageRefused(
                f"{what} price is {now - attested_at} seconds old, past "
                f"the {MAX_PRICE_AGE_SECONDS} allowed")

    def _accept_chain(self, blocks):
        """The presented chain must descend from the last accepted tip:
        a fork that un-seizes a bond, or a regression, is refused."""
        if self.tip is None:
            return
        height, wanted = self.tip
        if not isinstance(blocks, list) or len(blocks) <= height \
                or TribunalChain.header_hash(
                    blocks[height]["header"]) != wanted:
            raise CoverageRefused(
                "tribunal chain does not descend from the last accepted "
                f"tip at height {height}: a fork or regression cannot "
                "un-spend a bond this gate already saw standing")

    def _derive(self, shard_id, judge_keys, blocks, now, liability_until,
                btc_price_cents, bond_price_cents, bond_price_attested_at):
        self._fresh_price(bond_price_attested_at, now, "bond-asset")
        state = verify_bond_state(
            blocks, self.contract_id, shard_id, judge_keys, now,
            liability_until, self.min_confirmations)
        self._accept_chain(blocks)   # whole chain valid first, then ancestry
        state["bonds_sats"] = {
            j: units_to_sats(u, bond_price_cents, btc_price_cents)
            for j, u in state["units"].items()}
        return state

    # -- registration and births ---------------------------------------------

    def register_verified_shard(self, shard_id, threshold, judge_keys,
                                blocks, attested_now, btc_price_cents,
                                bond_price_cents, prices_attested_at):
        if not isinstance(judge_keys, dict) or not judge_keys:
            raise CoverageRefused("judge_keys must name at least one judge")
        for judge, key in judge_keys.items():
            try:
                signed_intents._parse_account(key)
            except Exception as exc:
                raise CoverageRefused(f"judge {judge!r} key: {exc}") from None
        slashed = sorted(set(judge_keys.values()) & set(self.slashed_keys))
        if slashed:
            raise CoverageRefused(
                "a slashed judge key never judges again, under any "
                f"name or shard: {slashed}")
        if len(set(judge_keys.values())) != len(judge_keys):
            raise CoverageRefused(
                "two judges, one key: the threshold would count one "
                "person twice")
        _int(attested_now, "attested_now")
        self._fresh_price(prices_attested_at, attested_now, "bitcoin")
        state = self._derive(shard_id, judge_keys, blocks, attested_now,
                             attested_now, btc_price_cents,
                             bond_price_cents, prices_attested_at)
        empty = [j for j, s in state["bonds_sats"].items() if s < 1]
        if empty:
            raise CoverageRefused(
                f"judges {sorted(empty)} have no verified bond standing "
                "for this contract and shard: no empty seats")
        result = super().register_shard(shard_id, state["bonds_sats"],
                                        threshold)
        self.judge_keys[shard_id] = dict(sorted(judge_keys.items()))
        self.tip = (state["tip_height"], state["tip_hash"])
        result["verified"] = {k: state[k] for k in
                              ("units", "outpoints", "tip_height",
                               "tip_hash")}
        return result

    def _birth_state(self, coverage, blocks, bond_price_cents,
                     bond_price_attested_at):
        if not isinstance(coverage, dict):
            raise CoverageRefused("coverage must be a dict")
        shard_id = coverage.get("shard_id")
        shard = self._shard(shard_id)
        frozen = sorted(j for j, k in self.judge_keys[shard_id].items()
                        if k in self.slashed_keys)
        if frozen:
            raise CoverageRefused(
                f"shard {shard_id!r} is frozen: judges {frozen} were "
                "seized on a theft proof and never judge again, "
                "whatever locks the tribunal chain still shows; "
                "reconstitution is new keys and new stake")
        now = _int(coverage.get("attested_now"), "attested_now")
        if now < self.clock:
            raise CoverageRefused("attested_now regresses below the "
                                  "latest coverage attestation")
        liability_end = _int(coverage.get("liability_end"), "liability_end")
        state = self._derive(
            shard_id, self.judge_keys[shard_id], blocks, now,
            liability_end, coverage.get("price_cents_per_btc"),
            bond_price_cents, bond_price_attested_at)
        return shard, state

    def _check_committed(self, state):
        for judge, bond in state["bonds_sats"].items():
            committed = self.committed_sats(judge)
            if bond < committed:
                raise CoverageRefused(
                    f"judge {judge!r} verified bond is {bond} sats, "
                    f"below the {committed} already committed: seized, "
                    "shrunk or fallen in price, it stops births instead "
                    "of borrowing credibility")

    def _bond_record(self, state, bond_price_cents,
                     bond_price_attested_at):
        return {
            "contract_id": self.contract_id, "units": state["units"],
            "outpoints": state["outpoints"],
            "bonds_sats": state["bonds_sats"],
            "bond_price_cents": bond_price_cents,
            "bond_price_attested_at": bond_price_attested_at,
            "tip_height": state["tip_height"],
            "tip_hash": state["tip_hash"],
            "emulation": "emulated tribunal chain; no contract state "
                         "proof, no L2 chosen, bond price attested"}

    def derive_verified(self, vault_id, mint_cents,
                        stability_buffer_cents, cycle_days, coverage,
                        blocks, bond_price_cents, bond_price_attested_at):
        """The exact verified charge this birth would book, no state moved.

        The preview a birth-certificate signer commits to (v4,
        birth_proof.py): bonds re-derived whole from the presented
        tribunal chain, the charge derived against those bonds and
        nothing remembered, then the standing bonds, tip and clock
        restored exactly.  A preview is never a promise -- booking
        re-derives from the evidence presented then and refuses any
        divergence from the signed set."""
        shard, state = self._birth_state(coverage, blocks,
                                         bond_price_cents,
                                         bond_price_attested_at)
        self._check_committed(state)
        standing = shard["bonds"]
        shard["bonds"] = dict(sorted(state["bonds_sats"].items()))
        try:
            record = StakeCoverage.derive(
                self, vault_id, mint_cents, stability_buffer_cents,
                cycle_days, coverage)
        finally:
            shard["bonds"] = standing
        record["verified_bonds"] = self._bond_record(
            state, bond_price_cents, bond_price_attested_at)
        return record

    def commit_verified(self, vault_id, mint_cents,
                        stability_buffer_cents, cycle_days, coverage,
                        blocks, bond_price_cents, bond_price_attested_at):
        """Charge one vault against bonds re-derived at this birth.

        The bitcoin price is the coverage attestation's own -- one
        birth, one bitcoin price -- and the liability every counted
        lock must reach is the vault's.  A bond that no longer covers
        even what it already answers for refuses the birth instead of
        lending credibility and stays recorded at its true size in
        this gate (a ledger booking rolls its whole atomic step back,
        and the remembered number authorizes nothing there either,
        because the next birth re-derives from fresh evidence before
        it charges anything)."""
        shard, state = self._birth_state(coverage, blocks,
                                         bond_price_cents,
                                         bond_price_attested_at)
        shard["bonds"] = dict(sorted(state["bonds_sats"].items()))
        self.tip = (state["tip_height"], state["tip_hash"])
        self._check_committed(state)   # true size stays recorded here
        record = super().commit(vault_id, mint_cents,
                                stability_buffer_cents, cycle_days, coverage)
        record["verified_bonds"] = self._bond_record(
            state, bond_price_cents, bond_price_attested_at)
        self.charges[vault_id] = copy.deepcopy(record)
        return record

    # -- theft registration and seizure --------------------------------------

    def _depth(self):
        return max(self.min_confirmations, THEFT_MIN_CONFIRMATIONS)

    def theft_registration_terms(self, vault_id, outpoint,
                                 authorized_txids, l1_blocks):
        """The exact terms every shard judge must sign, no state moved.

        Shard, liability, coverage and threshold are re-derived from
        the vault's charge, never supplied; the outpoint must stand
        unspent and buried in the presented emulated L1 chain, whose
        tip the terms pin, so a later proof descends from the chain
        the judges actually saw.  The ledger additionally requires
        the outpoint to be its own vault's."""
        charge = self.charges.get(vault_id)
        if charge is None:
            raise CoverageRefused(
                f"nothing committed for {vault_id!r}: a vault no bond "
                "answers for registers no theft liability")
        if vault_id in self.theft_registrations:
            raise CoverageRefused(
                f"vault {vault_id!r} is already registered; terms "
                "signed once are not renegotiated around a theft")
        if not isinstance(authorized_txids, list) or not authorized_txids:
            raise CoverageRefused(
                "authorized_txids must name the committed legitimate "
                "spends (the presigned set and the refunds); an empty "
                "set makes an honest settlement look like a theft")
        for txid in authorized_txids:
            _hex32(txid, "authorized txid")
        if authorized_txids != sorted(set(authorized_txids)):
            raise CoverageRefused(
                "authorized_txids must be sorted and unique: one set, "
                "one encoding, or two signatures mean two sets")
        txid, vout = _parse_outpoint(outpoint)
        blocks = _validated_l1(l1_blocks)
        found = _l1_transaction(blocks, txid)
        tip = blocks[-1]["header"]
        if found is None or vout >= len(found[2]["outputs"]) \
                or (txid, vout) not in _chains.L1Chain.utxo_set(blocks):
            raise CoverageRefused(
                f"outpoint {outpoint!r} does not stand unspent in the "
                "presented L1 chain; liability for a UTXO nobody can "
                "see is theatre")
        if tip["height"] - found[0] + 1 < self._depth():
            raise CoverageRefused(
                f"vault UTXO is buried {tip['height'] - found[0] + 1} "
                f"deep, under the {self._depth()} required")
        return {"contract_id": self.contract_id,
                "shard_id": charge["shard_id"], "vault_id": vault_id,
                "outpoint": outpoint,
                "authorized_txids": list(authorized_txids),
                "l1_tip_height": tip["height"],
                "l1_tip_hash": _chains.L1Chain.header_hash(tip),
                "liability_end": charge["liability_end"],
                "coverage_sats": charge["coverage_sats"],
                "threshold": charge["threshold"]}

    def register_theft_vault(self, terms, signatures, l1_blocks):
        """Book one registration: terms re-derived whole, then every
        shard judge's consent checked against their pinned key.  A
        missing judge is not a smaller liability; it is no
        registration, exactly as the contract's consents gate it."""
        if not isinstance(terms, dict):
            raise CoverageRefused("registration terms must be a dict")
        derived = self.theft_registration_terms(
            terms.get("vault_id"), terms.get("outpoint"),
            terms.get("authorized_txids"), l1_blocks)
        if terms != derived:
            raise CoverageRefused(
                "registration terms are not the terms this gate "
                "derives from the charge and the presented chain; "
                "judges sign what stands, or nothing books")
        keys = self.judge_keys[derived["shard_id"]]
        if not isinstance(signatures, dict) \
                or set(signatures) != set(keys):
            raise CoverageRefused(
                f"registration needs every shard judge's consent "
                f"({sorted(keys)}), no more and no fewer")
        for judge in sorted(keys):
            _verify_signature(keys[judge], _registration_digest(derived),
                              signatures[judge],
                              f"registration consent of {judge!r}")
        self.theft_registrations[derived["vault_id"]] = copy.deepcopy(derived)
        return copy.deepcopy(derived)

    def seize_on_theft_proof(self, vault_id, theft_txid, signatures,
                             l1_blocks, tribunal_blocks, presenter,
                             attested_now, btc_price_cents,
                             bond_price_cents, prices_attested_at):
        """Verify one theft proof whole and execute the sentence.

        Returns the sentence record, with ``idempotent_replay`` true
        and nothing moved when the same vault and theft transaction
        are presented again.  See the module docstring for exactly
        what is verified, what is attested (the two prices) and what
        this emulation cannot model (script, collective slashing,
        the challenge window, custody, claims)."""
        _hex32(theft_txid, "theft_txid")
        standing = self.seizures.get(vault_id)
        if standing is not None:
            if standing["theft_txid"] == theft_txid:
                return {**copy.deepcopy(standing),
                        "idempotent_replay": True}
            raise CoverageRefused(
                f"vault {vault_id!r} was already judged for "
                f"{standing['theft_txid']}; one incident per vault, a "
                "UTXO spends once")
        terms = self.theft_registrations.get(vault_id)
        if terms is None:
            raise CoverageRefused(
                f"vault {vault_id!r} has no judge-signed theft "
                "registration: without committed terms there is no "
                "unauthorized set to prove a spend outside of, and an "
                "attested halt is the only door that remains")
        # No charge is not no case: the contract hears a proof that
        # lands after the liability end against whatever stands
        # (the reserve, bonds not yet withdrawn), and the signed
        # terms -- coverage, threshold, authorized set -- are the
        # whole case file.  What ended at the liability end is the
        # promise the bond is still here, not the hearing.
        charge = self.charges.get(vault_id)
        # The Bitcoin-shaped facts, re-derived from the whole chain.
        blocks = _validated_l1(l1_blocks)
        height, wanted = terms["l1_tip_height"], terms["l1_tip_hash"]
        if len(blocks) <= height or _chains.L1Chain.header_hash(
                blocks[height]["header"]) != wanted:
            raise CoverageRefused(
                "L1 chain does not descend from the tip the judges "
                f"signed at height {height}: a fork is not a theft")
        found = _l1_transaction(blocks, theft_txid)
        if found is None:
            raise CoverageRefused(
                "the theft transaction is not in the presented L1 "
                "chain; a signed spend nobody confirmed is not the "
                "contract's theft")
        theft_height, raw, tx = found
        tip = blocks[-1]["header"]
        confirmations = tip["height"] - theft_height + 1
        if confirmations < self._depth():
            raise CoverageRefused(
                f"theft is buried {confirmations} deep, under the "
                f"{self._depth()} required; depth alone is not the "
                "contract's challenge window, and less than this is "
                "not even depth")
        if list(_parse_outpoint(terms["outpoint"])) not in tx["inputs"]:
            raise CoverageRefused(
                "the transaction does not spend the registered "
                "outpoint; somebody else's UTXO judges nobody here")
        if theft_txid in terms["authorized_txids"]:
            raise CoverageRefused(
                "the transaction is in the authorized set the judges "
                "signed: a legitimate settlement is not a theft, "
                "whoever presents it as one")
        # Attribution: threshold pinned keys over the exact body.
        keys = self.judge_keys[terms["shard_id"]]
        if not isinstance(signatures, dict) or not signatures \
                or not set(signatures) <= set(keys):
            raise CoverageRefused(
                "theft signatures must name shard judges only; a "
                "foreign key in the witness refuses the proof whole")
        for judge in sorted(signatures):
            _verify_signature(keys[judge], _witness_digest(raw),
                              signatures[judge],
                              f"theft witness of {judge!r}")
        signers = sorted(signatures)
        if len(signers) < terms["threshold"]:
            raise CoverageRefused(
                f"{len(signers)} judge signatures, under the "
                f"threshold {terms['threshold']}: the emulated L1 has "
                "no script, so an unattributed spend can be encoded "
                "by anyone and collective slashing on it would punish "
                "the honest; only attributed seizure is modelled")
        # The money, as it stands now on a fresh tribunal chain.
        now = _int(attested_now, "attested_now")
        if now < self.clock:
            raise CoverageRefused("attested_now regresses below the "
                                  "latest coverage attestation")
        if not isinstance(presenter, str) or not presenter:
            raise CoverageRefused("presenter must name who the bounty "
                                  "is owed to")
        self._fresh_price(prices_attested_at, now, "bitcoin")
        state = self._derive(terms["shard_id"], keys, tribunal_blocks,
                             now, 0, btc_price_cents, bond_price_cents,
                             prices_attested_at)
        shard = self._shard(terms["shard_id"])
        seized_by, seized_sats = {}, 0
        for judge in signers:
            already = keys[judge] in self.slashed_keys
            seized_by[judge] = 0 if already else state["units"][judge]
            seized_sats += 0 if already else state["bonds_sats"][judge]
            self.slashed_keys.setdefault(keys[judge], {
                "shard_id": terms["shard_id"], "judge": judge,
                "vault_id": vault_id, "theft_txid": theft_txid})
        shard["bonds"] = {j: (0 if keys[j] in self.slashed_keys else sats)
                          for j, sats in
                          sorted(state["bonds_sats"].items())}
        self.tip = (state["tip_height"], state["tip_hash"])
        # The judged vault's charge ends with the sentence; other live
        # charges stay, against bonds now at zero where seized.
        released = self.charges.pop(vault_id, None)
        seized = sum(seized_by.values())
        bounty = seized * BOUNTY_BPS // 10_000
        # Coverage in units, ceiling: the cap never understates what
        # victims were promised because a division rounded.
        coverage_units = -(-terms["coverage_sats"] * btc_price_cents
                           // bond_price_cents)
        reserve_before = self.reserve_units
        available = seized - bounty + reserve_before
        compensation = min(available, coverage_units)
        self.reserve_units = available - compensation
        self.bounty_owed_units[presenter] = \
            self.bounty_owed_units.get(presenter, 0) + bounty
        self.compensation_pools_units[vault_id] = compensation
        record = {
            "vault_id": vault_id, "shard_id": terms["shard_id"],
            "theft_txid": theft_txid, "signers": signers,
            "presenter": presenter, "attested_now": now,
            "seized_units_by_judge": seized_by,
            "seized_units": seized, "seized_sats": seized_sats,
            "bounty_units": bounty, "bounty_bps": BOUNTY_BPS,
            "coverage_sats": terms["coverage_sats"],
            "coverage_units": coverage_units,
            "compensation_units": compensation,
            "shortfall_units": coverage_units - compensation,
            "reserve_units_before": reserve_before,
            "reserve_units_after": self.reserve_units,
            "released_charge_sats":
                released["charge_sats"] if released else 0,
            "charge_standing": released is not None,
            "live_committed_sats": {j: self.committed_sats(j)
                                    for j in sorted(keys)},
            "bonds_sats_after": dict(shard["bonds"]),
            "btc_price_cents": btc_price_cents,
            "bond_price_cents": bond_price_cents,
            "prices_attested_at": prices_attested_at,
            "l1_theft_height": theft_height,
            "l1_confirmations": confirmations,
            "tribunal_tip_height": state["tip_height"],
            "tribunal_tip_hash": state["tip_hash"],
            "idempotent_replay": False,
            "emulation": "emulated L1 and tribunal chains; no script, "
                         "SPV relay, challenge window or contract "
                         "state proof, prices attested, compensation "
                         "recorded and not claimed"}
        assert seized + reserve_before == \
            bounty + compensation + self.reserve_units
        self.clock = now
        self.seizures[vault_id] = copy.deepcopy(record)
        return record

    # -- state ----------------------------------------------------------------

    def to_dict(self):
        data = super().to_dict()
        data["verified"] = {
            "contract_id": self.contract_id,
            "min_confirmations": self.min_confirmations,
            "judge_keys": copy.deepcopy(self.judge_keys),
            "tip": list(self.tip) if self.tip else None,
            "theft_registrations":
                copy.deepcopy(self.theft_registrations),
            "seizures": copy.deepcopy(self.seizures),
            "slashed_keys": copy.deepcopy(self.slashed_keys),
            "reserve_units": self.reserve_units,
            "bounty_owed_units": dict(sorted(
                self.bounty_owed_units.items())),
            "compensation_pools_units": dict(sorted(
                self.compensation_pools_units.items()))}
        return data

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or "verified" not in data:
            raise CoverageRefused(
                "not a verified-bonds gate; an attested gate cannot be "
                "restored as a verified one")
        data = copy.deepcopy(data)
        meta = data.pop("verified")
        base = StakeCoverage.from_dict(data)
        gate = cls(meta["contract_id"], meta["min_confirmations"])
        gate.required, gate.clock = base.required, base.clock
        gate.shards, gate.charges = base.shards, base.charges
        gate.judge_keys = meta["judge_keys"]
        gate.tip = tuple(meta["tip"]) if meta["tip"] else None
        # States serialized before seizure existed restore with the
        # empty record that was true then, never an invented one.
        gate.theft_registrations = meta.get("theft_registrations", {})
        gate.seizures = meta.get("seizures", {})
        gate.slashed_keys = meta.get("slashed_keys", {})
        gate.reserve_units = meta.get("reserve_units", 0)
        gate.bounty_owed_units = meta.get("bounty_owed_units", {})
        gate.compensation_pools_units = meta.get(
            "compensation_pools_units", {})
        if set(gate.judge_keys) != set(gate.shards):
            raise CoverageRefused("shards and pinned judge keys disagree")
        return gate

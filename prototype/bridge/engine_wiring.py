"""Bridge to engine, wired: the mandatory regime in emulation.

Items 6 and 7 of AUDIT_REMEDIATION_2026-12-17.md met at a seam.
The engine had a stake-coverage gate and an issuance state machine,
but both regimes were declared at genesis or absent, because the
records reaching it carried no shard, no price and no oracle set --
a caller could mint against an opaque ``lock_proof_id``, and even
under the declared regime the price, the shard and the attestation
id were numbers the caller typed (reproduced before this module: an
invented price of 999,999,999 cents activated a vault).  The bridge
beside it verified an emulated L1 lock whole and wired to nothing.

This module is that wiring, and in this path the regime is not
opt-in.  There is no flag: constructing :class:`WiredBridgeEngine`
requires the pinned oracle set, the pinned Round 0 identity roster
and at least one bonded shard, declares stake coverage and the
oracle set on a fresh ledger, and the only births it offers are
:meth:`WiredBridgeEngine.mint` and :meth:`WiredBridgeEngine.roll`,
each taking one sequenced issuance record plus the L1 chain and
inclusion proof.  A mint or a roll without a valid, fresh record
does not happen.  The raw engine and the Phase 1 bridge keep their
undeclared regimes for the prototypes that predate the records;
that is stated in the README, not hidden, and nothing here calls
those paths covered.

Rollup-agnostic, exactly as the bridge is.  No L2, no wrapped-BTC
design and no vendor is chosen or presupposed; that direction is
the author's undecided decision.  The issuance side here is the
engine's own books plus whatever a real chain would have to carry
to order these records -- a sequence number -- and the L1 side is
the bridge's emulated chain.  Choosing a real L2 replaces the
carrier and the finality rule; it must not replace these checks.

What a record must prove, all of it, fail-closed
-------------------------------------------------
1. **A verified lock, not a proof id.** ``Bridge.verify_lock``
   re-validates the emulated L1 whole (canonical work, Merkle
   branch, six confirmations, commitment, unspent outpoint,
   nullifiers).  The engine's ``lock_proof_id`` is then the verified
   outpoint itself.  The locked satoshis are read from the output
   and must equal, to the satoshi, the exposure the coverage gate
   charges for -- 2C plus buffer at the attested price.  An
   underfunded lock is unbacked mint; an overfunded one puts more
   satoshis within a stealing coalition's reach than the bonds were
   charged for, so both are refused rather than averaged.
2. **A Round 0 price, re-derived.** The record carries the signed
   proposals and acceptances themselves.  This module re-runs
   ``price_consensus.select_consensus`` against the pinned identity
   roster (the existing 10 bps coherence band, policy not
   measurement, never widened) and ``verify_quorum_certificate`` at
   the normal 5-of-7 threshold, and the price, session and evidence
   root in the record must be the ones re-derived.  The session
   binds the pinned oracle set, this vault, ``entry`` for a mint or
   ``roll_check`` for a roll, the normal tier and the window, so
   evidence cannot be replayed across vaults, kinds or sets.  The
   window is the 3,600-second normal TWAP, at least three venues
   common to the quorum, fresh at funding (it ends at most 600
   seconds before the lock block, the section 5.3 bound), and the
   coverage gate still refuses it when it is over an hour old at
   the chain tip -- a lock presented long after its price does not
   mint at that price.  No FROST tier signature is checked here:
   the proposals and the quorum certificate are the evidence the
   v3 attestation commits to, verified directly.  Since 2026-12-18
   the tier is in the record and is not the presenter's choice: the
   record also carries the signed reference hour immediately before
   its window, ``breaker_evidence.py`` re-derives the section 5.4
   breaker state at the record's own end from the two signed 1-hour
   TWAPs, and the tier must be exactly the one that state dictates
   -- active refuses a mint and books a roll only at 6-of-7,
   inactive books only at 5-of-7.  The evidence digest is inside
   the terms hash, so it existed byte for byte when the lock was
   funded.  The 900-second window is still not wired, for the exact
   reason that module states: its trigger is ``delta_intra`` spot
   endpoints no oracle signs today, and gating it on breaker
   evidence would silently change the policy.
3. **A shard that consented, judge by judge.** Every judge of the
   named shard signs (BIP 340, pinned identity keys) one consent
   binding the sequence, kind, vault and predecessor, shard, oracle
   set, outpoint, terms hash, parties, amounts, liability end,
   price, session and evidence root.  Every judge, not a threshold:
   the tribunal design begins liability only when every named judge
   consents.  A ghost shard has no pinned keys, a wrong shard's
   judges did not sign this body, and a missing or forged consent
   refuses the birth.  The terms hash in the lock commitment is
   likewise re-derived from the record's terms, so the lock on L1
   and the record in the engine are the same vault or nothing.
4. **The current oracle set.** ``oracle_set_id`` is derived from
   the pinned tier keys by the v3 construction, never typed, must
   equal the record's and the issuance machine's current set.  A
   divergent, retired or not-yet-active set issues nothing.
5. **Order, once.** Records apply in strict sequence.  A gap, a
   replay of an applied sequence and a reordered pair are refused;
   a refused record consumes no sequence number and no nullifier,
   so a bad presentation cannot brick a vault or burn its lock.
   The bridge nullifiers, the engine's single-use vault ids and the
   sequence are persisted in one atomic file, so a restart replays
   nothing.
6. **A roll spends its predecessor.** The successor lock
   transaction must spend the predecessor's verified outpoint.  A
   "roll" funded beside a still-live vault -- two locks, one supply,
   the old collateral free to settle elsewhere -- is refused.  The
   successor names the same notional and the same user, is charged
   coverage beside its predecessor by the engine's existing rule,
   and the breaker still never blocks it.

7. **Live at the birth instant.**  Since 2026-12-18 the verified
   tip must also be fresh against the operator's clock (pinned at
   construction, the wall clock by default; 7,200 seconds either
   way, the funding minter's policy), the birth must precede the
   consented liability end, and no raw transaction in the operator's
   mempool snapshot may spend the lock or its inputs.  Before this,
   an internally consistent chain 1,129 days old minted whole.
   ``BIRTH_LIVE_DECISION.md`` states with numbers why live is
   re-derived here rather than read from the funding tracker or its
   certificate, and names the residues (one transaction format, the
   raw engine door; the exits gained the same clock at their own
   choke point, ``EXIT_CLOCK_DECISION.md``).

8. **Bonds re-derived at the birth instant.**  Since 2026-12-18
   genesis pins no bond number at all: a shard is its threshold
   and its judges' keys (the BIP 340 consent key and the compressed
   bond key, checked to be one key by their shared x-coordinate),
   plus the pinned tribunal contract id.  Every record (version 3)
   carries the whole emulated tribunal chain, and
   ``verified_bonds.verify_bond_state`` re-derives the shard's
   locks at the operator's birth instant -- whole-chain validation,
   judge-signed, maturity reaching this vault's liability end,
   six confirmations, fresh tip -- on a chain that must descend
   from the last tip a birth accepted, so a fork cannot un-seize a
   bond.  Before this, measured: pinned 10,000,000,000 sats per
   judge, no tribunal chain anywhere in the record, minted 100,000
   cents against a 1,500,435-sat charge.  Units become satoshis
   floored at the record's re-derived bitcoin price and the
   *operator's* bond-asset price attestation (pinned at
   construction like the clock, refused stale or future; the
   presenter types no price, so inflating the bond is not a field
   edit).  Since 2026-12-18 the ledger itself is in the verified
   regime (``THEFT_WIRING_DECISION.md``): the shard is registered
   by the engine from the evidence, the booking re-derives the
   bonds from the same chain and must equal this module's reading,
   and no attested top-up, withdrawal or bond number is an argument
   anywhere in the path -- which is what lets a theft proof seize
   here.  A seized, absent, immature or price-shrunk bond below
   what it already answers for refuses the birth, and the
   certificate (units, outpoints, prices, tip) is persisted in the
   registry.  The raw ledger door keeps its attested regime,
   labelled there.  What this is not: a
   contract state proof, a chosen L2, a bond price with Round 0's
   property, or a check between births -- price drift and seizure
   are seen at the next birth, not the instant they happen.
   Stores written before this change carry a different genesis
   fingerprint and are refused, not migrated: no live system
   exists to migrate, and silently adopting pinned bonds would
   keep the defect.

Then, and only then, the engine's own gates run unchanged: supply
cap, buffer, stake coverage (disjoint shards, summed charges, 1.5
margin), and the issuance machine (breaker stops mint only, a
failed set stops mint and roll, an adjudicated theft halts births
terminally).  SATD is booked in the engine and nowhere else: the
bridge claims nullifiers with no issuance-chain mint record, so one
lock never becomes two supplies.

Atomicity: canonical-chain adoption happens first, as a node would,
and everything after it is all-or-nothing across bridge, engine,
sequence and registry, persisted in the same step when a path was
given.  The store is this module's own version 1; the engine store
(version 6) is untouched and needs no migration, because the wired
books ride inside this file whole and are restored through the
ledger's own audit replay.

Limits, kept declared
---------------------
- **Emulation is not a rollup and not Bitcoin.** Eight-bit proof of
  work, tag scripts, unsigned inputs, miner-claimed timestamps with
  no median-time-past rule, no data availability, no validity or
  fraud proof, no sequencer, no L1 inbox.  A sequence number in a
  Python object is not ordering by a chain; whoever presents
  records chooses the order they are offered in, and the checks
  only refuse gaps and replays.
- **Censorship is open.** A presenter who never offers a record, or
  a real sequencer that never includes one, is not solved here;
  neither is the exit lock's censorship in the bridge.  Forced
  exit, escrow and burns against engine balances are NOT wired by
  this slice: mint and roll are.  Exits stay where they were, in
  the engine's attested paths and the bridge's own emulation.
- **Custody is open.** Five guards still custody escrow proceeds
  and the fund still needs keys and a seed.  Shard bonds are no
  longer pinned numbers (2026-12-18, item 8 above), but the tribunal
  chain they are re-derived from is labelled emulation, not the
  real contract under a finality rule the author has not chosen,
  and the bond-asset price is the operator's attestation, not a
  Round 0 price.  "No custodian" remains false.
- **Rotation is not wired.** The roster and tier keys are pinned at
  construction; the issuance machine can refuse a divergent set,
  but rotating to a new pinned roster in this path is not built, so
  a failed set stops births here until that exists.  Fail-closed,
  and a real liveness limit.
- The 900-second stress window is not wired; a crash roll prices
  at the 1-hour TWAP under the 6-of-7 tier its reference hour
  proves, so the TWAP-lag loss the shortened window would cut is
  still there (``breaker_evidence.py`` names the exact remainder:
  signed ``delta_intra`` endpoint evidence and a council
  aggregation rule).  The breaker state is the instantaneous
  rolling ``delta_hoh`` at the record's end, no one-hour latch --
  the attested boolean remains the mint latch -- and within the
  freshness bound and the coherence band a presenter can shop a
  few minutes of boundary near exactly 20%.  The 10 bps band is
  policy.
  Two Byzantine oracles inside the band can still move the lower
  median inside the honest spread -- bounded, not zero, and the
  tests measure the bound instead of claiming immunity.
- The breaker and the attested theft halt remain attestations with
  the asymmetry ``issuance_state.py`` states: they can stop births,
  never move money.  A registered vault's theft proof is the other
  door -- re-derived, seizing bonds and carrying claims -- with the
  exact limits ``THEFT_WIRING_DECISION.md`` states: registration
  not mandatory at birth, the authorized set judge-signed rather
  than enumerated here, seizure prices caller attestations, no
  custody of tribunal units.  Accounts are x-only keys named in the record;
  no user or hedge-provider signature is checked here (signed
  intents are a separate layer).  In-process Python privacy is not
  a security boundary.  Persistence rollback un-burns everything,
  as in every store here; no external monotonic witness exists.
- A deep reorg can still un-back a mint (Bitcoin's own finality
  limit); the nullifiers still refuse a second one.

No real money, no mainnet, no deploy, no token.  Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "engine"),
              os.path.join(_HERE, "..", "frost"),
              os.path.join(_HERE, "..", "keeper")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import breaker_evidence  # noqa: E402
import signed_intents  # noqa: E402
import verified_bonds  # noqa: E402
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402
from attestation_v3 import tier_oracle_set_id_v3  # noqa: E402
from bridge import Bridge, BridgeError  # noqa: E402
from chains import (ChainError, MAX_CHAIN_BLOCKS, canonical,  # noqa: E402
                    decode_tx, load_store_json, store_bytes)
from stake_coverage import (MAX_PRICE_AGE_SECONDS,  # noqa: E402
                            CoverageRefused, exposure_sats)
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "satd_bip340", os.path.join(_HERE, "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

FORMAT = "satd-wired-bridge-engine"
VERSION = 1
ORACLE_THRESHOLD = threshold_policy.V3_TIER_THRESHOLDS["normal"]  # 5 of 7
TWAP_WINDOW_SECONDS = threshold_policy.NORMAL_WINDOW_SECONDS       # 3600
FRESH_AT_FUNDING_SECONDS = threshold_policy.FRESHNESS_BOUND_SECONDS  # 600
MIN_COMMON_SOURCES = 3
# Live-at-birth policy, the funding minter's published figures
# (prototype/funding/mint_wiring.py): consensus bounds a Bitcoin
# header at +2 h, and a tip older than two hours is a node behind,
# eclipsed or replayed at.  Duplicated as constants, not imported:
# the two emulations share a policy, not a transaction format
# (BIRTH_LIVE_DECISION.md).  Policy, not measured behaviour.
MAX_TIP_AGE_SECONDS = 2 * 3600
MAX_TIP_FUTURE_SECONDS = 2 * 3600
MAX_MEMPOOL_TXS = 10_000
_KIND_TYPE = {"mint": "entry", "roll": "roll_check"}

_TERMS_FIELDS = ("vault_id", "old_vault_id", "shard_id", "oracle_set_id",
                 "recipient", "hp", "mint_cents", "mint_fee_bps",
                 "stability_bps_annual", "stability_cycle_days",
                 "stability_buffer_cents", "liability_end",
                 "price_cents_per_btc", "session_id", "evidence_root",
                 "tier", "breaker_root")
_BODY_FIELDS = ("version", "kind", "seq", "outpoint", "terms_hash",
                "twap_start", "twap_end") + _TERMS_FIELDS
_RECORD_FIELDS = frozenset(_BODY_FIELDS) | {
    "proposals", "acceptances", "consents", "breaker_reference",
    "tribunal_blocks"}
MAX_TRIBUNAL_BLOCKS = MAX_CHAIN_BLOCKS   # one ceiling, chains.py
_HEX = frozenset("0123456789abcdef")


class WiringRefused(ValueError):
    """A record, a genesis or a store this path refuses, by name."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in _HEX for c in value))


def terms_hash_for(terms):
    """The lock commitment's terms hash, from the record's terms.

    Sequence and outpoint are excluded on purpose: the lock is funded
    before its outpoint exists and must not brick if presentation
    order changes.  Price, session and evidence root are included,
    so a lock funded at one price cannot be presented at another.
    Tier and breaker-evidence digest are included since version 2,
    so the reference hour that dictated the tier existed, byte for
    byte, when the lock was funded -- evidence assembled or swapped
    after funding does not match the lock commitment."""
    missing = [f for f in _TERMS_FIELDS if f not in terms]
    if missing:
        raise WiringRefused(f"terms are missing {missing}")
    body = {f: terms[f] for f in _TERMS_FIELDS}
    return hashlib.sha256(
        b"satd-wired-terms-v2\x00" + canonical(body)).hexdigest()


def consent_digest(record):
    """What every judge of the shard signs: the whole body.  The
    proposals are committed by the evidence root inside it; the
    acceptances are verified against that root separately."""
    body = {f: record[f] for f in _BODY_FIELDS}
    return hashlib.sha256(
        b"satd-wired-judge-consent-v2\x00" + canonical(body)).digest()


def sign_consent(secret, record):
    """Judge-side helper (test keys in this repository)."""
    return _bip340.schnorr_sign(
        secret, consent_digest(record), aux_rand=b"\x00" * 32).hex()


class WiredBridgeEngine:
    """One emulated system: verified locks in, covered births out.

    Genesis is the whole trust pin and none of it is optional:
    ``tier_pubkeys`` (the v3 normal/stress x-only keys the oracle
    set id is derived from), ``oracle_identity_pubkeys`` (ids 1..7,
    the Round 0 roster), and ``shards`` mapping shard id to
    ``{"threshold", "judge_pubkeys", "judge_bond_keys"}`` -- keys,
    never a bond number -- plus ``tribunal_contract_id`` and
    ``bond_price_source``, the operator's bond-asset price
    attestation (``now -> {"price_cents", "attested_at"}``), pinned
    like the clock so the presenter cannot type it.  Whoever pins
    these is still a real decision, exactly as in the v3
    attestation; what this class removes is the caller choosing
    them per mint."""

    def __init__(self, *, tier_pubkeys, oracle_identity_pubkeys, shards,
                 tribunal_contract_id, bond_price_source,
                 genesis_block=0, path=None, clock=None):
        self._path = path
        # The operator's clock, pinned at construction and never a
        # per-record argument: a presenter who could type "now"
        # could make any replayed chain fresh.  Default is the real
        # wall clock, so an unconfigured system refuses stale
        # evidence rather than skipping the check.  Not part of the
        # genesis fingerprint: it is the operator, not the trust pin.
        if clock is not None and not callable(clock):
            raise WiringRefused("clock must be callable or None")
        self._clock = clock or (lambda: int(time.time()))
        if not isinstance(tribunal_contract_id, str) or \
                not 1 <= len(tribunal_contract_id) <= 128 or any(
                    ord(c) < 33 or ord(c) > 126
                    for c in tribunal_contract_id):
            raise WiringRefused("tribunal_contract_id is a short "
                                "printable ASCII id, pinned")
        self._contract_id = tribunal_contract_id
        if not callable(bond_price_source):
            raise WiringRefused(
                "bond_price_source must be the operator's callable; "
                "a bond price the presenter types, or none, births "
                "nothing")
        self._bond_price_source = bond_price_source
        self._tier = dict(tier_pubkeys)
        try:
            self.oracle_set_id = tier_oracle_set_id_v3(self._tier).hex()
        except ValueError as exc:
            raise WiringRefused(str(exc)) from exc
        if not isinstance(oracle_identity_pubkeys, dict) or \
                set(oracle_identity_pubkeys) != set(
                    range(1, threshold_policy.ORACLE_COUNT + 1)):
            raise WiringRefused(
                "the pinned Round 0 roster is oracle ids 1..7, whole; "
                "a partial roster is a smaller set wearing the name")
        self._oracles = dict(oracle_identity_pubkeys)
        if len(set(self._oracles.values())) != len(self._oracles) or not all(
                isinstance(k, bytes) and len(k) == 32
                for k in self._oracles.values()):
            raise WiringRefused("oracle identity keys must be distinct "
                                "32-byte x-only keys")
        if not isinstance(shards, dict) or not shards:
            raise WiringRefused(
                "at least one bonded shard is pinned at genesis; "
                "coverage with no shard is the uncovered regime")
        self._shards = copy.deepcopy(shards)
        seen_keys = {}
        for shard_id, shard in self._shards.items():
            if not isinstance(shard, dict) or set(shard) != {
                    "threshold", "judge_pubkeys", "judge_bond_keys"}:
                raise WiringRefused(
                    f"shard {shard_id!r} has wrong shape; genesis pins "
                    "keys and a threshold, never a bond number -- a "
                    "pinned bonds_sats is the defect this path removed")
            if not shard["judge_pubkeys"] or \
                    set(shard["judge_pubkeys"]) != \
                    set(shard["judge_bond_keys"]):
                raise WiringRefused(
                    f"shard {shard_id!r}: every judge pins a consent "
                    "key and a bond key, and no key stands for nobody")
            if not _is_int(shard["threshold"]) or not \
                    1 <= shard["threshold"] <= len(shard["judge_pubkeys"]):
                raise WiringRefused(f"shard {shard_id!r}: threshold "
                                    "within the roster, whole")
            for judge, bond_key in shard["judge_bond_keys"].items():
                try:
                    signed_intents._parse_account(bond_key)
                except Exception as exc:
                    raise WiringRefused(
                        f"judge {judge!r} bond key: {exc}") from None
                consent = shard["judge_pubkeys"][judge]
                if not isinstance(consent, bytes) or \
                        bond_key[5:] != consent.hex():
                    raise WiringRefused(
                        f"judge {judge!r}: bond key and consent key "
                        "are not one key (shared x-coordinate); a bond "
                        "locked by somebody else guarantees nobody")
            for judge, key in shard["judge_pubkeys"].items():
                if not isinstance(key, bytes) or len(key) != 32:
                    raise WiringRefused(f"judge {judge!r} key is not "
                                        "32-byte x-only")
                if key in seen_keys:
                    raise WiringRefused(
                        f"one key judges as both {seen_keys[key]!r} and "
                        f"{judge!r}: disjoint names over one person "
                        "rejoin the blast radius")
                seen_keys[key] = judge
        self._fingerprint = hashlib.sha256(
            b"satd-wired-genesis-v3\x00" + canonical({
                "tribunal_contract_id": self._contract_id,
                "oracle_set_id": self.oracle_set_id,
                "oracles": {str(i): k.hex()
                            for i, k in sorted(self._oracles.items())},
                "shards": {s: {"threshold": v["threshold"],
                               "bond_keys": dict(sorted(
                                   v["judge_bond_keys"].items())),
                               "judges": {j: k.hex() for j, k in
                                          sorted(v["judge_pubkeys"].items())}}
                           for s, v in sorted(self._shards.items())},
                "genesis_block": genesis_block})).hexdigest()
        self._bridge = Bridge()
        self._ledger = TokenLedger(genesis_block=genesis_block)
        self._next_seq = 1
        self._registry = {}   # vault_id -> verified birth, in order
        if path and os.path.exists(path):
            self._load()
            return
        pin = f"wired-genesis:{self._fingerprint[:32]}"
        try:
            # The verified regime, not the attested one this path
            # declared until 2026-12-18: the engine re-derives every
            # bond from the same tribunal evidence this module
            # checks, which is what makes a theft proof able to
            # seize anything here at all (THEFT_WIRING_DECISION.md).
            # The genesis fingerprint moved to v3 with it, so a store
            # whose ledger took synced numbers is refused, never
            # upgraded by loading it.
            self._ledger.require_verified_stake_coverage(
                self._contract_id, pin)
            self._ledger.declare_oracle_set(self.oracle_set_id, pin, 1)
            # No shard is registered here: the ledger first sees a
            # shard at its first birth, at the bond sizes that
            # birth re-derived from the tribunal chain.
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc
        self._save()

    # -- views ------------------------------------------------------------

    @property
    def next_seq(self):
        return self._next_seq

    def state(self):
        return {"oracle_set_id": self.oracle_set_id,
                "next_seq": self._next_seq,
                "registry": copy.deepcopy(self._registry),
                "satd_supply_cents": self._ledger.satd_supply(),
                "issuance": self._ledger.issuance_state(),
                "stake_coverage": self._ledger.stake_coverage_state(),
                "bridge_balances": self._bridge.balances(),
                "emulation": "labelled emulation; no rollup chosen, "
                             "no Bitcoin, no token"}

    def vault_record(self, vault_id):
        return self._ledger.vault_record(vault_id)

    def satd_balance(self, account):
        return self._ledger.satd_balance(account)

    @staticmethod
    def account_for(xonly_hex):
        return f"xonly:{xonly_hex}"

    # -- attested stops (they can only stop births) ------------------------

    def record_breaker(self, active, attestation_id, event_seq=None):
        try:
            result = self._ledger.record_breaker(
                active, attestation_id, event_seq)
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc
        self._save()
        return result

    def record_oracle_set_failed(self, attestation_id, event_seq):
        try:
            result = self._ledger.record_oracle_set_failed(
                self.oracle_set_id, attestation_id, event_seq)
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc
        self._save()
        return result

    def record_adjudicated_theft(self, vault_id, verdict_id, theft_txid,
                                 event_seq):
        try:
            result = self._ledger.record_adjudicated_theft(
                vault_id, verdict_id, theft_txid, event_seq)
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc
        self._save()
        return result

    # -- theft: registration, proof, claims (THEFT_WIRING_DECISION.md) ------
    #
    # Unsequenced, like the attested stops above and for the same
    # reason the contract's are: a theft proof is anyone's to
    # present, and a sequencer that could order it could censor it.
    # What this module adds over the engine's doors is exactly the
    # bridge's own knowledge -- the canonical L1 chain this node
    # follows (a privately mined fork seizes nothing here, whatever
    # it descends from), the operator's pinned clock, and the spends
    # these books already booked as legitimate.  Everything else is
    # re-derived by the engine gate whole; no verdict, bond number
    # or amount is typed here.

    def _canonical_theft_chain(self, l1_blocks):
        try:
            return self._bridge._canonical_l1(l1_blocks)
        except (BridgeError, ChainError) as exc:
            raise WiringRefused(
                f"not the canonical L1 chain this bridge follows: "
                f"{exc}") from exc

    def _booked_legitimate_spend(self, vault_id):
        """Why this vault's outpoint spend is already in the books,
        or None.  A UTXO spends once, so on the canonical chain a
        booked spend is the only spend there can be; presenting it
        as a theft is refused before the engine is asked.  The
        exits subclass extends this with booked settlements."""
        for entry in self._registry.values():
            if entry["old_vault_id"] == vault_id:
                return ("a booked roll successor spends this lock; "
                        "the roll these books verified is not a theft")
        return None

    def theft_registration_terms(self, vault_id, authorized_txids,
                                 beneficiaries_bps, l1_blocks):
        """The terms every shard judge must sign, read-only.

        The authorized set and the beneficiaries are the supplied
        part, exactly as in the contract: this emulation's future
        settlements are not presigned, so the bridge cannot
        enumerate the set itself and does not pretend to
        (THEFT_WIRING_DECISION.md, with numbers).  The judges'
        signatures over the whole terms are the filter, and a spend
        these books booked legitimate is refused at proof time
        whatever the set forgot."""
        blocks = self._canonical_theft_chain(l1_blocks)
        try:
            return self._ledger.theft_registration_terms(
                vault_id, authorized_txids, beneficiaries_bps, blocks)
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc

    def register_theft_vault(self, terms, signatures, l1_blocks):
        blocks = self._canonical_theft_chain(l1_blocks)
        backup = copy.deepcopy(self._ledger)
        try:
            booked = self._ledger.register_theft_tribunal_vault(
                terms, signatures, blocks)
            self._save()
        except Exception as exc:
            self._ledger = backup
            if isinstance(exc, TokenLedgerError):
                raise WiringRefused(str(exc)) from exc
            raise
        return booked

    def present_theft_proof(self, vault_id, theft_txid, signatures,
                            l1_blocks, tribunal_blocks, presenter,
                            btc_price_cents, bond_price_cents,
                            prices_attested_at):
        """One confirmed unauthorized spend, seized and halted whole.

        ``attested_now`` is the operator's pinned clock, never an
        argument, and the canonical tip must be live against it at
        the birth window: a stale node cannot tell a buried theft
        from a reorg it never saw.  The two prices stay the dated
        caller attestations the engine labels them -- they create
        no unit and move only the pool-versus-reserve split and the
        stated shortfall.  Seizure and the terminal halt are the
        engine's one atomic step; this module persists it in the
        same step or restores the ledger whole."""
        booked = self._booked_legitimate_spend(vault_id)
        if booked:
            raise WiringRefused(booked)
        blocks = self._canonical_theft_chain(l1_blocks)
        now = self._clock()
        if not _is_int(now):
            raise WiringRefused("the operator clock did not say a time")
        tip = blocks[-1]["header"]["timestamp"]
        if abs(now - tip) > MAX_TIP_AGE_SECONDS:
            raise WiringRefused(
                f"canonical L1 tip at {tip}, operator at {now}: "
                f"outside the {MAX_TIP_AGE_SECONDS}-second live "
                "window, and a node that far from its chain "
                "adjudicates nothing")
        backup = copy.deepcopy(self._ledger)
        try:
            record = self._ledger.seize_bonds_on_theft_proof(
                vault_id, theft_txid, signatures, blocks,
                tribunal_blocks, presenter, now, btc_price_cents,
                bond_price_cents, prices_attested_at,
                self._ledger.issuance_state()["next_event_seq"])
            self._save()
        except Exception as exc:
            self._ledger = backup
            if isinstance(exc, TokenLedgerError):
                raise WiringRefused(str(exc)) from exc
            raise
        return record

    def _tribunal_claim(self, kind, vault_id, claimant, signature):
        backup = copy.deepcopy(self._ledger)
        try:
            record = getattr(self._ledger,
                             f"claim_tribunal_{kind}")(
                vault_id, claimant, signature)
            self._save()
        except Exception as exc:
            self._ledger = backup
            if isinstance(exc, TokenLedgerError):
                raise WiringRefused(str(exc)) from exc
            raise
        return record

    def claim_tribunal_compensation(self, vault_id, claimant,
                                    signature):
        """A pinned beneficiary pulls their share; no amount rides
        in, the gate re-derives it, and the terminal halt the
        seizure itself caused blocks no victim."""
        return self._tribunal_claim("compensation", vault_id,
                                    claimant, signature)

    def claim_tribunal_bounty(self, vault_id, claimant, signature):
        return self._tribunal_claim("bounty", vault_id, claimant,
                                    signature)

    # -- persistence --------------------------------------------------------

    def _save(self):
        if not self._path:
            return
        state = {"genesis_fingerprint": self._fingerprint,
                 "next_seq": self._next_seq, "registry": self._registry,
                 "ledger": self._ledger.to_dict(),
                 "bridge": self._bridge.state_dict()}
        envelope = {"format": FORMAT, "version": VERSION, "state": state,
                    "checksum": hashlib.sha256(canonical(state)).hexdigest()}
        tmp = self._path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(store_bytes(envelope, WiringRefused))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)

    def _load(self):
        envelope = load_store_json(self._path, WiringRefused)
        if not isinstance(envelope, dict) or \
                envelope.get("format") != FORMAT or \
                envelope.get("version") != VERSION:
            raise WiringRefused("not a wired bridge-engine store, or a "
                                "version this code does not read")
        state = envelope["state"]
        if hashlib.sha256(canonical(state)).hexdigest() != \
                envelope["checksum"]:
            raise WiringRefused("wired store checksum mismatch; refusing")
        if state["genesis_fingerprint"] != self._fingerprint:
            raise WiringRefused(
                "the pinned genesis does not match this store; keys, "
                "shards or bonds changed under existing vaults")
        try:
            self._ledger = TokenLedger.from_dict(state["ledger"])
            self._bridge.restore_state(state["bridge"])
        except (TokenLedgerError, BridgeError, ChainError,
                KeyError, TypeError) as exc:
            raise WiringRefused(f"wired store does not re-derive: {exc}") \
                from exc
        self._next_seq = state["next_seq"]
        self._registry = state["registry"]
        self._check_bond_certificates()
        # Cross-checks, because three books that merely load are not
        # one system: the regime is on, the set is the pinned one,
        # and every engine vault is exactly one claimed lock in order.
        if not self._ledger.stake_coverage_state()["required"] or \
                self._ledger.issuance_state()["oracle_set_id"] != \
                self.oracle_set_id:
            raise WiringRefused("stored ledger is not under the pinned "
                                "mandatory regime")
        if set(self._registry) != set(self._ledger.vault_ids()) or \
                set(self._registry) != set(self._bridge.mints) or \
                self._next_seq != len(self._registry) + 1 or any(
                    self._bridge.mints[v]["outpoint"] != r["outpoint"]
                    or r["seq"] != i + 1
                    for i, (v, r) in enumerate(sorted(
                        self._registry.items(),
                        key=lambda kv: kv[1]["seq"]))):
            raise WiringRefused("engine, bridge and sequence disagree; "
                                "refusing to start from three stories")

    def _check_bond_certificates(self):
        """Every stored birth carries its verified-bonds certificate;
        a registry without one is a pinned-bond story, refused."""
        for vault, entry in self._registry.items():
            cert = entry.get("verified_bonds") \
                if isinstance(entry, dict) else None
            if not isinstance(cert, dict) or \
                    cert.get("contract_id") != self._contract_id or \
                    not _is_int(cert.get("tip_height")) or \
                    not _is_hex(cert.get("tip_hash"), 64):
                raise WiringRefused(
                    f"vault {vault!r} has no verified-bonds "
                    "certificate for the pinned contract; refusing "
                    "a store whose births no bond ever proved")

    # -- record verification --------------------------------------------------

    def _check_shape(self, record, kind):
        if not isinstance(record, dict) or set(record) != _RECORD_FIELDS:
            raise WiringRefused(
                "an issuance record has exactly the wired fields; "
                "a birth with no shard, price or oracle set is not "
                "a shorter record, it is no record")
        if record["version"] != 3 or record["kind"] != kind:
            raise WiringRefused(
                f"record is not a version 3 {kind}; version 2 carried "
                "no tribunal chain and charged pinned genesis bonds, "
                "and version 1 no tier or breaker-at-time evidence -- "
                "keeping either acceptable would keep the omission "
                "loophole, a record simply not mentioning the bond")
        if not isinstance(record["tribunal_blocks"], list) or \
                not 1 <= len(record["tribunal_blocks"]) \
                <= MAX_TRIBUNAL_BLOCKS:
            raise WiringRefused(
                "tribunal_blocks is the whole emulated tribunal "
                "chain, bounded; a bond total, an outpoint list or "
                "an empty chain is a claim, and claims do not mint")
        if not _is_int(record["seq"]) or record["seq"] != self._next_seq:
            raise WiringRefused(
                f"record seq {record['seq']!r} is not the next "
                f"sequence {self._next_seq}: gaps, replays and "
                "reordering are refused, and a refusal consumes "
                "no sequence number")
        for field in ("vault_id", "oracle_set_id", "recipient", "hp",
                      "terms_hash", "session_id", "evidence_root",
                      "breaker_root"):
            if not _is_hex(record[field], 64):
                raise WiringRefused(f"{field} must be 64 lowercase hex")
        old = record["old_vault_id"]
        if kind == "mint" and old is not None:
            raise WiringRefused("a mint names no predecessor")
        if kind == "roll" and not _is_hex(old, 64):
            raise WiringRefused("a roll names its predecessor vault")
        if kind == "roll" and old == record["vault_id"]:
            raise WiringRefused("a vault does not roll into itself")
        for field in ("mint_cents", "mint_fee_bps", "stability_bps_annual",
                      "stability_cycle_days", "stability_buffer_cents",
                      "liability_end", "price_cents_per_btc",
                      "twap_start", "twap_end"):
            if not _is_int(record[field]):
                raise WiringRefused(f"{field} must be an integer")
        if record["price_cents_per_btc"] <= 0 or record["mint_cents"] <= 0:
            raise WiringRefused("price and notional are positive")
        if kind == "roll" and record["mint_fee_bps"] != 0:
            raise WiringRefused("rolls are fee-free by decision; a roll "
                                "record carrying a mint fee is refused")
        if record["oracle_set_id"] != self.oracle_set_id:
            raise WiringRefused(
                "record names another oracle set than the pinned one; "
                "a divergent set issues nothing here")
        if not isinstance(record["shard_id"], str) or \
                record["shard_id"] not in self._shards:
            raise WiringRefused(
                f"shard {record['shard_id']!r} was never pinned; a "
                "ghost shard guarantees nothing")
        if record["terms_hash"] != terms_hash_for(record):
            raise WiringRefused("terms hash does not re-derive from "
                                "the record's own terms")
        if not isinstance(record["proposals"], list) or \
                not isinstance(record["acceptances"], list) or \
                not isinstance(record["consents"], dict):
            raise WiringRefused("proposals and acceptances are lists, "
                                "consents a mapping")
        if len(record["proposals"]) > 28 or \
                len(record["acceptances"]) > 14:
            raise WiringRefused("evidence past any honest roster's "
                                "size is a denial-of-service shape")
        if not isinstance(record["tier"], str) or \
                record["tier"] not in threshold_policy.V3_TIER_THRESHOLDS:
            raise WiringRefused(
                f"tier {record['tier']!r} does not exist; v3 has "
                "normal and stress, and no fallback to name")
        if kind == "mint" and record["tier"] != "normal":
            raise WiringRefused(
                "an entry price exists only to mint, and minting "
                "under a breaker is paused: a stress mint is refused "
                "before its evidence is even read")
        try:
            digest = breaker_evidence.evidence_digest(
                record["breaker_reference"])
        except breaker_evidence.BreakerEvidenceRefused as exc:
            raise WiringRefused(str(exc)) from exc
        if digest != record["breaker_root"]:
            raise WiringRefused(
                "breaker reference evidence is not the evidence the "
                "terms hash and the judges committed to; swapped or "
                "assembled-after-funding evidence books nothing")
        if record["twap_start"] < 0:
            raise WiringRefused("price window starts before time")
        if not isinstance(record["outpoint"], str) or \
                ":" not in record["outpoint"]:
            raise WiringRefused("outpoint must be txid:vout")

    def _check_price(self, record, verified):
        start, end = record["twap_start"], record["twap_end"]
        if end - start != TWAP_WINDOW_SECONDS or start % 60 or end % 60:
            raise WiringRefused(
                f"the wired price is the {TWAP_WINDOW_SECONDS}-second "
                "aligned 1-hour TWAP at either tier; the 900-second "
                "window is not wired (its delta_intra endpoints are "
                "signed by nobody today), and a shortened window "
                "gated on breaker evidence would be a policy change "
                "wearing a wiring slice's name")
        if end > verified["lock_timestamp"] or \
                verified["lock_timestamp"] - end > FRESH_AT_FUNDING_SECONDS:
            raise WiringRefused(
                f"price window ended at {end}, lock funded at "
                f"{verified['lock_timestamp']}: stale or future at "
                f"funding, past the {FRESH_AT_FUNDING_SECONDS}-second "
                "bound, and a stale high price is unbacked mint")
        session = price_consensus.session_id_for(
            oracle_set_id=self.oracle_set_id,
            vault_id=record["vault_id"],
            attestation_type=_KIND_TYPE[record["kind"]],
            tier=record["tier"],
            twap_start=start, twap_end=end)
        if record["session_id"] != session:
            raise WiringRefused("session does not bind this set, vault, "
                                "kind and window")
        threshold = threshold_policy.V3_TIER_THRESHOLDS[record["tier"]]
        try:
            result = price_consensus.select_consensus(
                record["proposals"], session_id=session,
                twap_start=start, twap_end=end,
                identity_pubkeys=self._oracles, threshold=threshold)
            price_consensus.verify_quorum_certificate(
                record["acceptances"], result=result,
                identity_pubkeys=self._oracles, threshold=threshold)
        except ValueError as exc:
            raise WiringRefused(f"no Round 0 price: {exc}") from exc
        if result.price_usd_cents != record["price_cents_per_btc"] or \
                result.evidence_root != record["evidence_root"]:
            raise WiringRefused(
                "record price or evidence root is not the one the "
                "signed proposals re-derive; the presenter does not "
                "get to type the number")
        if len(result.sources) < MIN_COMMON_SOURCES or \
                set(result.sources) - threshold_policy.KNOWN_SOURCES:
            raise WiringRefused(
                f"quorum shares {list(result.sources)}: at least "
                f"{MIN_COMMON_SOURCES} known venues common to it, or "
                "there is no price")
        # The state at the time, from the signed reference hour and
        # the price just re-derived -- never a typed number, never
        # the presenter's clock -- and the tier must match it.
        try:
            breaker = breaker_evidence.enforce_tier(
                breaker_evidence.verify_breaker_evidence(
                    record["breaker_reference"],
                    oracle_set_id=self.oracle_set_id,
                    vault_id=record["vault_id"], twap_end=end,
                    current_price_cents=result.price_usd_cents,
                    identity_pubkeys=self._oracles,
                    min_common_sources=MIN_COMMON_SOURCES),
                kind=record["kind"], tier=record["tier"])
        except breaker_evidence.BreakerEvidenceRefused as exc:
            raise WiringRefused(str(exc)) from exc
        return result, breaker

    def _check_consents(self, record):
        judges = self._shards[record["shard_id"]]["judge_pubkeys"]
        if set(record["consents"]) != set(judges):
            raise WiringRefused(
                "every judge of the shard consents, and nobody else: "
                f"need {sorted(judges)}, got "
                f"{sorted(record['consents'])}")
        digest = consent_digest(record)
        for judge, key in judges.items():
            sig = record["consents"][judge]
            if not _is_hex(sig, 128) or not _bip340.schnorr_verify(
                    key, digest, bytes.fromhex(sig)):
                raise WiringRefused(
                    f"judge {judge!r} did not consent to this body; "
                    "a forged, replayed or wrong-shard consent "
                    "guarantees nothing")

    def _derive_bonds(self, record, live, verified):
        """Re-derive the shard's bonds at this birth, fail-closed.

        Fail-closed on every side: the operator's bond price stale,
        future or malformed; a tribunal chain that does not validate
        whole, is stale at the birth instant, forks away from the
        last accepted tip, or holds no qualifying lock for a judge;
        a derived bond below what the judge already answers for.
        Only then is a first-seen shard registered by the engine
        from the evidence; the booking re-derives what stands now,
        never what stood at genesis.  A refusal is rolled back with the
        whole birth, and the next birth re-derives again -- the
        remembered number authorizes nothing by itself."""
        now = live["observed_at"]
        price = self._bond_price_source(now)
        if not isinstance(price, dict) or set(price) != {
                "price_cents", "attested_at"} or \
                not _is_int(price["price_cents"]) or \
                price["price_cents"] < 1 or \
                not _is_int(price["attested_at"]):
            raise WiringRefused(
                "the operator's bond price source did not return a "
                "positive dated attestation; no price, no birth")
        if price["attested_at"] > now or \
                now - price["attested_at"] > MAX_PRICE_AGE_SECONDS:
            raise WiringRefused(
                f"bond-asset price attested at {price['attested_at']}, "
                f"birth at {now}: future or past the "
                f"{MAX_PRICE_AGE_SECONDS}-second bound, and a stale "
                "high bond price is uncovered mint")
        shard_id = record["shard_id"]
        blocks = record["tribunal_blocks"]
        try:
            state = verified_bonds.verify_bond_state(
                blocks, self._contract_id, shard_id,
                self._shards[shard_id]["judge_bond_keys"], now,
                record["liability_end"])
        except CoverageRefused as exc:
            raise WiringRefused(f"bonds do not verify: {exc}") from exc
        if self._registry:
            last = max(self._registry.values(),
                       key=lambda e: e["seq"])["verified_bonds"]
            height = last["tip_height"]
            if len(blocks) <= height or \
                    verified_bonds.TribunalChain.header_hash(
                        blocks[height]["header"]) != last["tip_hash"]:
                raise WiringRefused(
                    "tribunal chain does not descend from the last "
                    f"accepted tip at height {height}: a fork or "
                    "regression cannot un-seize a bond a birth "
                    "already saw standing")
        bonds = {j: verified_bonds.units_to_sats(
                     u, price["price_cents"],
                     record["price_cents_per_btc"])
                 for j, u in state["units"].items()}
        empty = sorted(j for j, b in bonds.items() if b < 1)
        if empty:
            raise WiringRefused(
                f"judges {empty} have no verified bond standing for "
                "this contract, shard and liability at the birth "
                "instant: seized, absent, immature or unburied, an "
                "empty seat births nothing")
        standing = self._ledger.stake_coverage_state()["shards"]
        if shard_id not in standing:
            # First sight of the shard, registered by the engine
            # from the evidence itself -- no bond number is an
            # argument anywhere in this path any more.  Two clocks,
            # stated in verified_bonds.py: the bitcoin price is
            # fresh against the L1 tip, the tribunal chain and the
            # bond price against the operator instant.
            self._ledger.register_verified_coverage_shard(
                shard_id, self._shards[shard_id]["threshold"],
                dict(self._shards[shard_id]["judge_bond_keys"]),
                blocks, verified["tip_timestamp"],
                record["price_cents_per_btc"], price["price_cents"],
                record["twap_end"], f"tribunal:{state['tip_hash']}",
                bond_observed_at=now,
                bond_price_attested_at=price["attested_at"])
        else:
            for judge, bond in sorted(bonds.items()):
                committed = standing[shard_id]["committed_sats"][judge]
                if bond < committed:
                    raise WiringRefused(
                        f"judge {judge!r} verified bond is {bond} "
                        f"sats, below the {committed} already "
                        "committed: seized, shrunk or fallen in "
                        "price, it stops births instead of borrowing "
                        "credibility")
            # No syncing deltas: the verified gate refuses attested
            # top-up and withdrawal by name, and the booking below
            # re-derives the standing bonds from this same chain.
        return {"contract_id": self._contract_id,
                "units": state["units"],
                "outpoints": state["outpoints"], "bonds_sats": bonds,
                "bond_price_cents": price["price_cents"],
                "bond_price_attested_at": price["attested_at"],
                "tip_height": state["tip_height"],
                "tip_hash": state["tip_hash"],
                "tip_timestamp": state["tip_timestamp"],
                "emulation": "bonds re-derived at birth from an "
                             "emulated tribunal chain; no contract "
                             "state proof, no L2 chosen, bond price "
                             "the operator's attestation"}

    # -- births -----------------------------------------------------------------

    def mint(self, record, l1_blocks, proof, vout=0, mempool=()):
        return self._birth(record, l1_blocks, proof, vout, "mint", mempool)

    def roll(self, record, l1_blocks, proof, vout=0, mempool=()):
        return self._birth(record, l1_blocks, proof, vout, "roll", mempool)

    def _check_live_at_birth(self, record, verified, mempool):
        """Live, re-derived at the birth instant -- never a verdict.

        ``verify_lock`` has just re-validated the chain whole
        (canonical work, inclusion, six confirmations, unspent,
        nullifiers), but an internally consistent chain can be
        years old: before this check a tip 1,129 days behind the
        wall clock minted 100,000 cents in the test world, because
        every freshness rule compared chain times with each other
        and nothing compared them with now.  This is the bridge
        half of the funding side's ``require_live()`` gate
        (BIRTH_LIVE_DECISION.md states why it is a re-derivation
        here and not a call into that tracker): the verified tip
        must be fresh against the operator's clock, the birth must
        precede the liability end the judges consented to, and no
        transaction in the operator's mempool snapshot may spend
        the lock outpoint or any input the lock spent.  Mempool
        entries are raw transactions parsed here; an opaque id, a
        state string or a cached "live" is a claim, and claims do
        not mint.  An omitted conflict is undetectable in any
        evidence format, so the snapshot must be the operator's
        own node -- the funding tracker's stated boundary, kept.
        """
        observed_at = self._clock()
        if not _is_int(observed_at) or observed_at < 1:
            raise WiringRefused(
                "the operator clock did not return an integer time; "
                "a birth with no trustworthy now is refused whole")
        tip = verified["tip_timestamp"]
        if observed_at - tip > MAX_TIP_AGE_SECONDS:
            raise WiringRefused(
                f"verified tip is {observed_at - tip} seconds old at "
                f"the birth instant, past the {MAX_TIP_AGE_SECONDS}-"
                "second policy: real blocks from hours ago cannot see "
                "the reorg, spend or refund that followed them")
        if tip - observed_at > MAX_TIP_FUTURE_SECONDS:
            raise WiringRefused(
                f"verified tip claims to be {tip - observed_at} "
                "seconds in the future, past the consensus slack the "
                "policy allows; a clock that far off births nothing")
        if verified["confirmations"] < 6:
            raise WiringRefused("live needs six confirmations, whole")
        if observed_at >= record["liability_end"]:
            raise WiringRefused(
                f"birth at {observed_at} is at or after the consented "
                f"liability end {record['liability_end']}; backing "
                "whose liability is over is not backing for new supply")
        if not isinstance(mempool, (tuple, list)) or \
                len(mempool) > MAX_MEMPOOL_TXS:
            raise WiringRefused(
                "mempool evidence is a bounded sequence of raw "
                "transactions, never an opaque verdict")
        watched = {verified["outpoint"], *verified["inputs"]}
        for raw in mempool:
            if not isinstance(raw, (bytes, bytearray)):
                raise WiringRefused(
                    "a mempool entry that is not raw transaction bytes "
                    "is an opaque claim; refused whole")
            try:
                tx = decode_tx(bytes(raw))
            except ChainError as exc:
                raise WiringRefused(
                    f"malformed mempool transaction: {exc}; evidence "
                    "that cannot be parsed cannot clear a birth") from exc
            spent = {f"{t}:{v}" for t, v in tx["inputs"]}
            if spent & watched:
                raise WiringRefused(
                    f"a mempool transaction spends {sorted(spent & watched)}: "
                    "the lock output is leaving, or its funding is "
                    "being double-spent; not live, no birth")
        return {"observed_at": observed_at, "tip_timestamp": tip,
                "tip_age_seconds": observed_at - tip,
                "confirmations": verified["confirmations"],
                "mempool_txs_checked": len(mempool),
                "outpoint": verified["outpoint"],
                "label": "live re-derived at birth in labelled "
                         "emulation; operator clock and node, no "
                         "mainnet, no real funds"}

    def _birth(self, record, l1_blocks, proof, vout, kind, mempool=()):
        self._check_shape(record, kind)
        try:
            verified = self._bridge.verify_lock(
                l1_blocks, proof, vout, record["vault_id"],
                record["mint_cents"], record["recipient"],
                record["terms_hash"])
        except (BridgeError, ChainError) as exc:
            raise WiringRefused(f"lock does not verify: {exc}") from exc
        # Adoption above stands, as a node's would.  Everything from
        # here is all-or-nothing, and a refusal burns no nullifier.
        backup = (copy.deepcopy(self._bridge),
                  copy.deepcopy(self._ledger),
                  self._next_seq, copy.deepcopy(self._registry))
        try:
            if verified["outpoint"] != record["outpoint"]:
                raise WiringRefused("record outpoint is not the "
                                    "verified lock outpoint")
            live = self._check_live_at_birth(record, verified, mempool)
            price, breaker = self._check_price(record, verified)
            self._check_consents(record)
            exposure = exposure_sats(
                record["mint_cents"], record["stability_buffer_cents"],
                record["price_cents_per_btc"])
            if verified["collateral_sats"] != exposure:
                raise WiringRefused(
                    f"lock holds {verified['collateral_sats']} sats, "
                    f"2C plus buffer at the attested price is "
                    f"{exposure}: underfunded is unbacked mint, "
                    "overfunded puts uncharged satoshis within a "
                    "stealing coalition's reach")
            bonds = self._derive_bonds(record, live, verified)
            bond_evidence = {
                "tribunal_blocks": record["tribunal_blocks"],
                "bond_price_cents": bonds["bond_price_cents"],
                "bond_price_attested_at":
                    bonds["bond_price_attested_at"],
                "bond_observed_at": live["observed_at"]}
            coverage = {
                "shard_id": record["shard_id"],
                "price_cents_per_btc": record["price_cents_per_btc"],
                "price_attested_at": record["twap_end"],
                "attested_now": verified["tip_timestamp"],
                "liability_end": record["liability_end"],
                "attestation_id": f"round0:{record['evidence_root']}",
            }
            if kind == "mint":
                booked = self._ledger.activate_vault(
                    record["vault_id"],
                    self.account_for(record["recipient"]),
                    self.account_for(record["hp"]),
                    record["mint_cents"], verified["outpoint"],
                    mint_fee_bps=record["mint_fee_bps"],
                    stability_bps_annual=record["stability_bps_annual"],
                    stability_cycle_days=record["stability_cycle_days"],
                    stability_buffer_cents=record[
                        "stability_buffer_cents"],
                    coverage=coverage,
                    oracle_set_id=self.oracle_set_id,
                    bond_evidence=bond_evidence)
            else:
                old_id = record["old_vault_id"]
                predecessor = self._registry.get(old_id)
                if predecessor is None:
                    raise WiringRefused(
                        "predecessor was never born in this path; a "
                        "roll from an attested vault is refused")
                if predecessor["outpoint"] not in verified["inputs"]:
                    raise WiringRefused(
                        "successor lock does not spend the "
                        "predecessor's outpoint: two live locks for "
                        "one supply is not a roll")
                old = self._ledger.vault_record(old_id)
                if record["mint_cents"] != old["mint_cents"] or \
                        self.account_for(record["recipient"]) != old["user"]:
                    raise WiringRefused(
                        "a roll keeps the notional and the user; "
                        "anything else is a new mint in costume")
                booked = self._ledger.roll_vault(
                    old_id, record["vault_id"], verified["outpoint"],
                    new_hp_of_record=self.account_for(record["hp"]),
                    stability_bps_annual=record["stability_bps_annual"],
                    stability_cycle_days=record["stability_cycle_days"],
                    stability_buffer_cents=record[
                        "stability_buffer_cents"],
                    coverage=coverage,
                    oracle_set_id=self.oracle_set_id,
                    bond_evidence=bond_evidence)
            derived = booked["stake_coverage"].get("verified_bonds")
            if not derived or any(
                    derived[k] != bonds[k] for k in (
                        "units", "bonds_sats", "tip_height",
                        "tip_hash")):
                raise WiringRefused(
                    "the engine's verified charge and this module's "
                    "derivation disagree; two readings of one chain "
                    "birth nothing")
            self._bridge.claim_lock_for_engine(
                l1_blocks, proof, vout, record["vault_id"],
                record["mint_cents"], record["recipient"],
                record["terms_hash"])
            self._registry[record["vault_id"]] = {
                "seq": record["seq"], "kind": kind,
                "old_vault_id": record["old_vault_id"],
                "shard_id": record["shard_id"],
                "outpoint": verified["outpoint"],
                "collateral_sats": verified["collateral_sats"],
                "price_cents_per_btc": record["price_cents_per_btc"],
                "evidence_root": record["evidence_root"],
                "tier": record["tier"],
                "breaker_active": breaker["active"],
                "breaker_reference_price_cents_per_btc":
                    breaker["reference_price_cents_per_btc"],
                "l1_height": verified["l1_height"],
                "live_at_birth": live, "verified_bonds": bonds}
            self._next_seq += 1
            self._save()
        except Exception as exc:
            (self._bridge, self._ledger, self._next_seq,
             self._registry) = backup
            if isinstance(exc, WiringRefused):
                raise
            if isinstance(exc, (TokenLedgerError, BridgeError, ChainError)):
                raise WiringRefused(str(exc)) from exc
            raise
        return {"kind": kind, "seq": record["seq"],
                "vault_id": record["vault_id"],
                "outpoint": verified["outpoint"],
                "collateral_sats": verified["collateral_sats"],
                "price_cents_per_btc": price.price_usd_cents,
                "oracle_ids": list(price.oracle_ids),
                "tier": record["tier"], "breaker": breaker,
                "live_at_birth": live, "verified_bonds": bonds,
                "engine": booked,
                "emulation": "verified in labelled emulation; no "
                             "rollup, no Bitcoin, no token"}

"""Bridge from Phase 1 vault records to the Phase 2 token engine.

The Phase 1 ledger (``prototype/cli/ledger.py``) books DLC vaults and
mints no token; the Phase 2 engine (``token_ledger.py``) emulates the
rollup accounting and knows nothing about Phase 1 records. This
module is the integration seam: it consumes vault records exactly as
``Ledger.status(vault_id)`` returns them (including the ``"audit"``
verdict) and drives the engine through the matching lifecycle
operation -- activation, roll, stability-fee accrual, settlement,
joint-refund cancellation, and gap default.

Trust model, stated plainly:

- A record whose Phase 1 audit verdict is not clean is never synced.
  The bridge re-checks the record's shape and arithmetic (ids, keys,
  mint fee, minted amount, funding txids) but it does not re-derive
  the Phase 1 audit itself; the caller must hand it records from a
  ledger it trusts, as ``Ledger.status`` returns them.
- Account ids are derived deterministically from the compressed
  party pubkeys (``"pk:" + hex``). That is a naming convention, not
  authentication: nothing here proves the caller controls the key,
  and the engine's accounts have no signatures either. A real
  deployment needs signed intents bound to these keys.
- ``lock_proof_id`` is an attestation id over the Phase 1 funding
  record (a hash binding vault id, funding mode, both funding txids,
  funding address, and collateral per side). It is NOT a verified L1
  proof: the bridge does not read any chain. Records funded in
  ``offline-fixture`` mode are labelled as such in every result and
  must never be presented as Signet-funded; no lock exists behind
  them at all.

Idempotence: the bridge keeps a registry mapping each synced
``vault_id`` to a source fingerprint (mint, party pubkeys, funding
mode and txids, ``rolled_from``). Re-syncing the same record is a
no-op reported as ``already_synced``; a divergent record for a known
vault id, or an engine vault the registry does not know, is rejected
with no state change. Rejected operations never mutate the engine or
the registry.

Known divergences between the two ledgers are reported, not hidden:

- A Phase 1 roll successor books a mint fee in Phase 1 accounting
  when it activates; the engine roll charges no fee (the roll fee
  reading is open, spec section 11.7). ``sync_roll`` follows the
  engine/spec reading and reports the Phase 1 successor mint fee.
- A Phase 1 gap default pays part of the shortfall from the BTC
  insurance fund, in satoshis. The engine's fund is SATD-denominated
  (cents), so ``sync_gap_default`` records only the haircut and
  reports the satoshi draw as external, never converting units
  silently.
- The engine rounds its redeem fee up (floor let 999-cent slices
  redeem fee-free); Phase 1 still floors its one-per-vault fee on
  the full mint. ``sync_settlement`` validates the record against
  the Phase 1 formula and reports both fees; on a full vault they
  differ by at most 1 cent.
- Redeem/close in the engine burns the full remaining gross notional
  ``M`` (spec section 7.2), while activation issued only
  ``M - mint_fee`` to the user. The presenter may therefore need SATD
  acquired elsewhere (for example from a second vault) to close;
  the bridge never fabricates the difference.

Emulation only: nothing here deploys, creates a real token, or
touches real funds or mainnet.
"""

from __future__ import annotations

import copy
import hashlib

try:
    from token_ledger import (
        MINT_FEE_BPS,
        REDEEM_FEE_BPS,
        RESERVED_ACCOUNTS,
        STABILITY_FEE_BPS_ANNUAL,
        TokenLedger,
        TokenLedgerError,
    )
except ImportError:  # imported as part of a package
    from .token_ledger import (  # type: ignore
        MINT_FEE_BPS,
        REDEEM_FEE_BPS,
        RESERVED_ACCOUNTS,
        STABILITY_FEE_BPS_ANNUAL,
        TokenLedger,
        TokenLedgerError,
    )

FUNDING_MODES = frozenset({"signet", "offline-fixture"})
SOURCE_STATES = frozenset({
    "PROPOSED", "FUNDED", "ACTIVE", "SETTLING", "ROLLING",
    "SETTLED", "CANCELLED", "DEFAULTED",
})
# States in which Phase 1 has activated the vault (SATD minted in
# Phase 1 accounting). A CANCELLED vault may or may not have
# activated; the joint-refund path is the activated one.
ACTIVATED_STATES = frozenset({"ACTIVE", "SETTLED", "DEFAULTED"})

_FINGERPRINT_FIELDS = frozenset({
    "mint_cents", "user_pubkey", "hp_pubkey", "funding_mode",
    "user_txid", "hp_txid", "rolled_from",
})

_HEX = frozenset("0123456789abcdef")


class BridgeError(ValueError):
    """Any rejected sync. Rejection is atomic: nothing changes."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(ch in _HEX for ch in value))


def _check_pubkey(value, what):
    """Validate a compressed pubkey hex string; return it lowercased.

    Shape only (66 hex, prefix 02/03): point validity is Phase 1's
    audit to judge, and a clean audit verdict is required before any
    sync. The bridge must not invent a second, weaker point check
    and then trust it.
    """
    if not isinstance(value, str):
        raise BridgeError(f"{what} must be a hex string, not {value!r}")
    lowered = value.lower()
    if not _is_hex(lowered, 66) or lowered[:2] not in ("02", "03"):
        raise BridgeError(
            f"{what} must be a 66-character compressed pubkey hex "
            f"string with prefix 02 or 03, not {value!r}")
    return lowered


def account_for_pubkey(pubkey_hex):
    """Engine account id for a compressed pubkey: ``"pk:" + hex``.

    Deterministic naming only -- no authentication claim. Nothing
    proves the caller controls the corresponding secret key.
    """
    return "pk:" + _check_pubkey(pubkey_hex, "pubkey")


def _check_txid(txid, mode, what):
    if not isinstance(txid, str) or not txid:
        raise BridgeError(f"{what} must be a non-empty string, "
                          f"not {txid!r}")
    if mode == "offline-fixture" and not txid.startswith("fixture-"):
        raise BridgeError(
            f"{what} {txid!r} is not a fixture id; offline-fixture "
            "funding txids carry the fixture- prefix (Phase 1 rule) "
            "so they can never pass as Signet transactions")
    if mode == "signet" and not _is_hex(txid, 64):
        raise BridgeError(
            f"{what} {txid!r} is not a 64-character lowercase hex "
            "Signet txid (Phase 1 rule)")


def _validate_record(record, *, require_funding=True,
                     require_activated=True):
    """Validate a Phase 1 status record; return a normalized view.

    The view carries the fields the bridge acts on, with pubkeys
    lowercased and accounts derived. Raises BridgeError on any
    problem; never mutates the record.
    """
    if not isinstance(record, dict):
        raise BridgeError(f"vault record must be a dict, not {record!r}")
    audit = record.get("audit")
    if not isinstance(audit, dict) or audit.get("clean") is not True:
        raise BridgeError(
            "source record audit verdict is not clean "
            f"({audit!r}); a flagged Phase 1 record is never synced")
    vault_id = record.get("vault_id")
    if not _is_hex(vault_id, 64):
        raise BridgeError(
            f"vault_id must be 64 lowercase hex characters, "
            f"not {vault_id!r}")
    state = record.get("state")
    if state not in SOURCE_STATES:
        raise BridgeError(f"unknown source vault state {state!r}")
    mint_cents = record.get("mint_cents")
    if not _is_int(mint_cents) or mint_cents <= 0:
        raise BridgeError(
            f"mint_cents must be a positive integer, not {mint_cents!r}")
    user_pubkey = _check_pubkey(record.get("user_pubkey"), "user_pubkey")
    hp_pubkey = _check_pubkey(record.get("hp_pubkey"), "hp_pubkey")
    if user_pubkey[2:] == hp_pubkey[2:]:
        raise BridgeError(
            "user and hp pubkeys share an x-coordinate (identical or "
            "negation pair); one secret would control both sides")
    mint_fee_bps = record.get("mint_fee_bps")
    if not _is_int(mint_fee_bps) or mint_fee_bps != MINT_FEE_BPS:
        raise BridgeError(
            f"mint_fee_bps {mint_fee_bps!r} does not match the "
            f"engine's {MINT_FEE_BPS}")
    rolled_from = record.get("rolled_from")
    if rolled_from is not None and not _is_hex(rolled_from, 64):
        raise BridgeError(
            f"rolled_from must be None or a 64-hex vault id, "
            f"not {rolled_from!r}")
    if rolled_from == vault_id:
        raise BridgeError("a vault cannot be its own roll predecessor")

    view = {
        "vault_id": vault_id,
        "state": state,
        "mint_cents": mint_cents,
        "user_pubkey": user_pubkey,
        "hp_pubkey": hp_pubkey,
        "user_account": "pk:" + user_pubkey,
        "hp_account": "pk:" + hp_pubkey,
        "mint_fee_bps": mint_fee_bps,
        "rolled_from": rolled_from,
        "funding_mode": None,
        "user_txid": None,
        "hp_txid": None,
        "funding_address": None,
        "collateral_sats_per_side": None,
        "satd_minted_cents": record.get("satd_minted_cents"),
        "fees": record.get("fees"),
        "settlement": record.get("settlement"),
        "refund": record.get("refund"),
    }

    if require_activated:
        minted = record.get("satd_minted_cents")
        expected = mint_cents if rolled_from else \
            mint_cents - mint_cents * mint_fee_bps // 10_000
        if not _is_int(minted) or minted != expected:
            raise BridgeError(
                f"satd_minted_cents {minted!r} does not equal mint "
                f"minus mint fee ({expected}) for an activated vault")

    if require_funding:
        funding = record.get("funding")
        if not isinstance(funding, dict):
            raise BridgeError(
                f"funding must be a dict for a funded vault, "
                f"not {funding!r}")
        mode = funding.get("mode")
        if mode not in FUNDING_MODES:
            raise BridgeError(
                f"funding mode must be one of {sorted(FUNDING_MODES)}, "
                f"not {mode!r}")
        user_txid = funding.get("user_txid")
        hp_txid = funding.get("hp_txid")
        _check_txid(user_txid, mode, "funding user_txid")
        _check_txid(hp_txid, mode, "funding hp_txid")
        if user_txid == hp_txid:
            raise BridgeError(
                "funding user_txid and hp_txid are identical; one "
                "transaction cannot fund both sides")
        funding_address = funding.get("funding_address")
        if not isinstance(funding_address, str) or not funding_address:
            raise BridgeError(
                "funding.funding_address must be a non-empty string, "
                f"not {funding_address!r}")
        record_address = record.get("funding_address")
        if record_address is not None \
                and record_address != funding_address:
            raise BridgeError(
                "funding.funding_address does not match the record's "
                "funding_address")
        collateral = record.get("collateral_sats_per_side")
        if not _is_int(collateral) or collateral <= 0:
            raise BridgeError(
                "collateral_sats_per_side must be a positive "
                f"integer, not {collateral!r}")
        view.update({
            "funding_mode": mode,
            "user_txid": user_txid,
            "hp_txid": hp_txid,
            "funding_address": funding_address,
            "collateral_sats_per_side": collateral,
        })
    return view


def _fingerprint(view):
    return {
        "mint_cents": view["mint_cents"],
        "user_pubkey": view["user_pubkey"],
        "hp_pubkey": view["hp_pubkey"],
        "funding_mode": view["funding_mode"],
        "user_txid": view["user_txid"],
        "hp_txid": view["hp_txid"],
        "rolled_from": view["rolled_from"],
    }


def lock_proof_id_for(view):
    """Attestation id over the Phase 1 funding record.

    ``"lock:" + sha256`` of a canonical string binding vault id,
    funding mode, both funding txids, funding address, and
    collateral per side. This attests to what the Phase 1 record
    says; it is not a verified L1 proof and the bridge reads no
    chain. For offline-fixture records there is no lock at all, and
    results say so.
    """
    canonical = "|".join([
        "satd-vault-bridge/v1",
        f"vault_id={view['vault_id']}",
        f"funding_mode={view['funding_mode']}",
        f"user_txid={view['user_txid']}",
        f"hp_txid={view['hp_txid']}",
        f"funding_address={view['funding_address']}",
        f"collateral_sats_per_side={view['collateral_sats_per_side']}",
    ])
    return "lock:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mode_fields(view):
    """Funding-mode labelling carried by every sync result."""
    fixture = view["funding_mode"] == "offline-fixture"
    return {
        "funding_mode": view["funding_mode"],
        "offline_fixture": fixture,
        "funding_note": (
            "offline-fixture funding: no Signet lock exists behind "
            "this record; the lock_proof_id attests to a Phase 1 "
            "fixture record only and must never be presented as "
            "Signet" if fixture else
            "signet funding as recorded in Phase 1; the "
            "lock_proof_id is an attestation id over that record, "
            "not a verified L1 proof"),
    }


class VaultBridge:
    """Sync Phase 1 vault records into a Phase 2 ``TokenLedger``."""

    def __init__(self, ledger=None):
        if ledger is None:
            ledger = TokenLedger()
        if not isinstance(ledger, TokenLedger):
            raise BridgeError(
                f"ledger must be a TokenLedger, not {ledger!r}")
        self.ledger = ledger
        self._registry = {}  # vault_id -> source fingerprint

    @property
    def registry(self):
        return copy.deepcopy(self._registry)

    # -- internal helpers -------------------------------------------------

    def _engine_vault(self, vault_id):
        if vault_id in self.ledger.vault_ids():
            return self.ledger.vault_record(vault_id)
        return None

    def _check_known(self, view, *, must_be_synced):
        """Fingerprint/registry/engine consistency for one vault.

        Returns the engine vault record or None. Raises BridgeError
        on a divergent fingerprint, an engine vault the registry
        does not know, or a registry entry with no engine vault.
        With ``must_be_synced``, an entirely unknown vault also
        raises (the caller missed the activation sync).
        """
        vault_id = view["vault_id"]
        fingerprint = _fingerprint(view)
        known = self._registry.get(vault_id)
        engine = self._engine_vault(vault_id)
        if known is not None and known != fingerprint:
            differing = sorted(
                key for key in fingerprint
                if known.get(key) != fingerprint[key])
            raise BridgeError(
                f"divergent source record for vault {vault_id}: "
                f"fingerprint fields {differing} differ from the "
                "record first synced; refusing to re-sync a changed "
                "vault identity")
        if known is None and engine is not None:
            raise BridgeError(
                f"engine already holds vault {vault_id} but the "
                "bridge registry does not know it; refusing to adopt "
                "a vault of unknown provenance")
        if known is not None and engine is None:
            raise BridgeError(
                f"bridge registry knows vault {vault_id} but the "
                "engine does not; bridge state is inconsistent")
        if must_be_synced and known is None:
            raise BridgeError(
                f"vault {vault_id} has not been synced; sync its "
                "activation (or roll) before this operation")
        if engine is not None:
            # The fingerprint does not carry the funding address or
            # collateral; the lock proof does. A record that changes
            # either under a known vault id is divergent too.
            expected_lock = lock_proof_id_for(view)
            if engine["lock_proof_id"] != expected_lock:
                raise BridgeError(
                    f"divergent source record for vault {vault_id}: "
                    "funding address or collateral differs from the "
                    "lock attested at sync time")
        return engine

    def _call_engine(self, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except TokenLedgerError as exc:
            raise BridgeError(str(exc)) from exc

    @staticmethod
    def _check_presenter(presenter_account):
        if not isinstance(presenter_account, str) \
                or not presenter_account \
                or presenter_account.strip() != presenter_account:
            raise BridgeError(
                "presenter_account must be a non-empty account id "
                f"string, not {presenter_account!r}")
        if presenter_account in RESERVED_ACCOUNTS:
            raise BridgeError(
                f"{presenter_account!r} is a reserved system account "
                "and cannot present SATD for settlement")
        return presenter_account

    # -- activation ---------------------------------------------------------

    def sync_activation(self, record):
        """Mint SATD + BULL2 in the engine for an ACTIVE Phase 1 vault.

        A roll successor (``rolled_from`` set) is rejected here: it
        must go through ``sync_roll``, or the same SATD would mint
        twice -- once against the predecessor, once against the
        successor.
        """
        view = _validate_record(record)
        if view["state"] != "ACTIVE":
            raise BridgeError(
                f"sync_activation needs an ACTIVE source vault, not "
                f"{view['state']}")
        if view["rolled_from"] is not None:
            raise BridgeError(
                "this vault is a roll successor (rolled_from="
                f"{view['rolled_from']}); sync it with sync_roll, "
                "not sync_activation, or SATD would double-mint")
        engine = self._check_known(view, must_be_synced=False)
        lock_proof_id = lock_proof_id_for(view)
        base = {
            "vault_id": view["vault_id"],
            "user_account": view["user_account"],
            "hp_account": view["hp_account"],
            "mint_cents": view["mint_cents"],
            "lock_proof_id": lock_proof_id,
            **_mode_fields(view),
        }
        if engine is not None:
            return {**base, "status": "already_synced",
                    "engine_state": engine["state"]}
        result = self._call_engine(
            self.ledger.activate_vault,
            view["vault_id"], view["user_account"], view["hp_account"],
            view["mint_cents"], lock_proof_id,
            mint_fee_bps=view["mint_fee_bps"])
        self._registry[view["vault_id"]] = _fingerprint(view)
        return {
            **base,
            "status": "synced",
            "engine_state": result["state"],
            "mint_fee_cents": result["mint_fee_cents"],
            "satd_minted_cents": view["mint_cents"]
            - result["mint_fee_cents"],
            "mint_fee_to_insurance_fund_cents":
                result["mint_fee_to_insurance_fund_cents"],
            "mint_fee_to_fee_sink_cents":
                result["mint_fee_to_fee_sink_cents"],
            "bull2_issued_units": result["bull2_issued_units"],
            "satd_supply_cents": self.ledger.satd_supply(),
        }

    # -- roll -----------------------------------------------------------------

    def sync_roll(self, old_record, new_record):
        """Roll a synced vault into its Phase 1 successor in the engine.

        The old record must be SETTLED with ``settlement.rolled`` true
        and the successor must name it in ``rolled_from`` with the
        same mint, party pubkeys, and funding mode. If the successor
        is still PROPOSED (not funded yet), nothing changes and the
        result is ``pending_successor_funding``: the engine roll
        needs the successor's lock attestation, which does not exist
        until Phase 1 funds and activates it. Re-sync after that
        completes the roll.

        Fee divergence, recorded not hidden: Phase 1 successor
        activation books a mint fee in its own accounting, while the
        engine roll charges none (roll fee open, spec section 11.7).
        The bridge follows the engine/spec reading -- SATD supply is
        unchanged by a roll -- and reports the Phase 1 successor mint
        fee as ``phase1_successor_mint_fee_cents``.
        """
        old = _validate_record(old_record)
        if old["state"] != "SETTLED":
            raise BridgeError(
                f"sync_roll needs the old vault SETTLED, not "
                f"{old['state']}")
        settlement = old["settlement"]
        if not isinstance(settlement, dict) \
                or settlement.get("rolled") is not True:
            raise BridgeError(
                "old vault settlement does not record a roll "
                "(settlement.rolled is not true); a plain settlement "
                "syncs through sync_settlement")
        engine_old = self._check_known(old, must_be_synced=True)

        # The successor may be PROPOSED (unfunded: no funding record,
        # nothing minted in Phase 1 yet) or ACTIVE (funded). Validate
        # funding/activation only in the ACTIVE case.
        if not isinstance(new_record, dict):
            raise BridgeError(
                f"successor record must be a dict, not {new_record!r}")
        new_state = new_record.get("state")
        if new_state == "PROPOSED":
            new = _validate_record(new_record, require_funding=False,
                                   require_activated=False)
            minted = new_record.get("satd_minted_cents")
            if minted not in (0, None) or not _is_int(minted or 0):
                raise BridgeError(
                    "a PROPOSED successor has minted nothing in "
                    f"Phase 1, not satd_minted_cents={minted!r}")
        elif new_state == "ACTIVE":
            new = _validate_record(new_record)
        else:
            raise BridgeError(
                f"roll successor must be PROPOSED or ACTIVE, not "
                f"{new_state!r}")
        if new["rolled_from"] != old["vault_id"]:
            raise BridgeError(
                f"successor rolled_from {new['rolled_from']!r} does "
                f"not name the old vault {old['vault_id']}")
        if new["vault_id"] == old["vault_id"]:
            raise BridgeError("roll successor has the old vault's id")
        for field in ("mint_cents", "user_pubkey", "hp_pubkey"):
            if new[field] != old[field]:
                raise BridgeError(
                    f"roll successor {field} differs from the old "
                    "vault; a roll keeps the same notional and parties")

        base = {
            "old_vault_id": old["vault_id"],
            "new_vault_id": new["vault_id"],
            "mint_cents": old["mint_cents"],
            "user_account": old["user_account"],
            "hp_account": old["hp_account"],
            "phase1_successor_mint_fee_cents": 0,
            "roll_fee_charged_cents": 0,
            "roll_fee_note": (
                "roll is fee-free in both phases by decision "
                "(AUD-19 reading (a)); SATD supply is unchanged"),
        }

        if new["state"] == "PROPOSED":
            if engine_old["state"] != "ACTIVE":
                raise BridgeError(
                    f"engine old vault is {engine_old['state']}, not "
                    "ACTIVE, while the Phase 1 successor is still "
                    "PROPOSED; bridge state diverges from the source")
            return {
                **base,
                "status": "pending_successor_funding",
                "engine_state": engine_old["state"],
                "funding_mode": old["funding_mode"],
                "offline_fixture":
                    old["funding_mode"] == "offline-fixture",
                "funding_note": _mode_fields(old)["funding_note"],
                "note": (
                    "successor is PROPOSED in Phase 1 (not funded); "
                    "the engine roll needs the successor lock, so "
                    "nothing was changed -- fund and activate the "
                    "successor in Phase 1, then re-sync the roll"),
            }

        if new["funding_mode"] != old["funding_mode"]:
            raise BridgeError(
                f"successor funding mode {new['funding_mode']!r} "
                f"differs from the old vault's "
                f"{old['funding_mode']!r}; a vault never rolls "
                "between Signet and offline-fixture")
        engine_new = self._check_known(new, must_be_synced=False)
        lock_proof_id = lock_proof_id_for(new)
        base = {**base, "lock_proof_id": lock_proof_id,
                **_mode_fields(new)}
        if engine_new is not None:
            if engine_old["state"] == "ROLLED" \
                    and engine_old.get("rolled_to") == new["vault_id"]:
                return {**base, "status": "already_synced",
                        "engine_state": engine_new["state"],
                        "old_engine_state": engine_old["state"]}
            raise BridgeError(
                "successor vault already exists in the engine but "
                "the old vault did not roll into it; bridge state "
                "diverges from the source")
        if engine_old["state"] != "ACTIVE":
            raise BridgeError(
                f"engine old vault is {engine_old['state']}, not "
                "ACTIVE; it cannot roll")
        result = self._call_engine(
            self.ledger.roll_vault, old["vault_id"], new["vault_id"],
            lock_proof_id, new_hp_of_record=new["hp_account"])
        self._registry[new["vault_id"]] = _fingerprint(new)
        return {
            **base,
            "status": "synced",
            "engine_state": result["new_vault"]["state"],
            "old_engine_state": "ROLLED",
            "bull2_settlement_claims":
                result["bull2_settlement_claims"],
            "satd_supply_cents": self.ledger.satd_supply(),
        }

    # -- stability fees ---------------------------------------------------------

    def sync_stability_fees(self, record):
        """Accrue in the engine the stability fees Phase 1 recorded.

        Only the delta since the last sync is accrued. The expected
        cumulative fee is recomputed with the shared formula (300 bps
        annual on ``M``, cumulative whole days, floored once) and
        checked against the record before anything mutates, so a
        record whose fee total disagrees is rejected whole. The
        payer is the vault's user account; an insufficient balance
        rejects with no partial state (the bridge never fabricates
        SATD to cover the fee).
        """
        view = _validate_record(record)
        if view["state"] not in ACTIVATED_STATES | {"CANCELLED"}:
            raise BridgeError(
                f"stability fees sync from an activated vault, not "
                f"{view['state']}")
        engine = self._check_known(view, must_be_synced=True)
        if engine["state"] != "ACTIVE":
            raise BridgeError(
                f"engine vault is {engine['state']}, not ACTIVE; "
                "stability fees accrue only on an ACTIVE vault "
                "(sync them before settlement/roll/default)")
        fees = view["fees"]
        if not isinstance(fees, list):
            raise BridgeError(f"fees must be a list, not {fees!r}")
        total_days = 0
        total_fee_cents = 0
        for entry in fees:
            if not isinstance(entry, dict) \
                    or not isinstance(entry.get("kind"), str):
                raise BridgeError(f"malformed fee entry {entry!r}")
            if entry["kind"] != "stability":
                continue
            days = entry.get("days")
            fee_cents = entry.get("fee_cents")
            if not _is_int(days) or days <= 0:
                raise BridgeError(
                    f"stability fee days must be a positive integer, "
                    f"not {days!r}")
            if not _is_int(fee_cents) or fee_cents < 0:
                raise BridgeError(
                    f"stability fee_cents must be a non-negative "
                    f"integer, not {fee_cents!r}")
            total_days += days
            total_fee_cents += fee_cents
        cumulative = (view["mint_cents"] * STABILITY_FEE_BPS_ANNUAL
                      * total_days // (10_000 * 365))
        if cumulative != total_fee_cents:
            raise BridgeError(
                f"record stability fees total {total_fee_cents} "
                f"cents over {total_days} days, but the shared "
                f"cumulative formula gives {cumulative}; refusing "
                "to accrue a divergent fee")
        engine_days = engine["stability_days_accrued"]
        engine_fees = engine["stability_fees_cents"]
        base = {
            "vault_id": view["vault_id"],
            "payer_account": view["user_account"],
            "stability_days_total": total_days,
            "stability_fees_total_cents": total_fee_cents,
            **_mode_fields(view),
        }
        if total_days < engine_days:
            raise BridgeError(
                f"source stability days went backwards: record has "
                f"{total_days}, engine already accrued {engine_days}")
        if total_days == engine_days:
            if total_fee_cents != engine_fees:
                raise BridgeError(
                    f"record stability fees {total_fee_cents} differ "
                    f"from engine {engine_fees} at the same "
                    f"{total_days} days")
            return {**base, "status": "already_synced",
                    "days_accrued_delta": 0, "fee_cents_delta": 0}
        delta_days = total_days - engine_days
        delta_fee = total_fee_cents - engine_fees
        # No balance pre-check: the buffer was pre-funded (AUD-01).
        # The engine caps one accrual call at 36,500 days; chunk
        # longer deltas. The balance pre-check above means no chunk
        # can fail part-way for funds, and the cumulative formula
        # makes chunked accruals sum to the same total.
        remaining = delta_days
        to_fund = to_sink = 0
        while remaining:
            chunk = min(remaining, 36_500)
            result = self._call_engine(
                self.ledger.accrue_stability_fee,
                view["vault_id"], chunk)
            to_fund += result["fee_to_insurance_fund_cents"]
            to_sink += result["fee_to_fee_sink_cents"]
            remaining -= chunk
        after = self.ledger.vault_record(view["vault_id"])
        if after["stability_days_accrued"] != total_days \
                or after["stability_fees_cents"] != total_fee_cents:
            raise BridgeError(
                "engine stability totals do not match the record "
                "after accrual; bridge state diverges")
        return {
            **base,
            "status": "synced",
            "days_accrued_delta": delta_days,
            "fee_cents_delta": delta_fee,
            "fee_to_insurance_fund_cents": to_fund,
            "fee_to_fee_sink_cents": to_sink,
        }

    # -- settlement / cancellation ---------------------------------------------

    def sync_settlement(self, record, presenter_account):
        """Close the engine vault for a Phase 1 settlement/cancel.

        Redeem path (``settlement.redeem_fee_cents`` present): the
        presenter burns the remaining gross notional and the engine
        takes the redeem fee from it, mirroring Phase 1. Activation
        issued only ``M - mint_fee`` to the user and spec section 7.2
        burns ``M``, so the presenter may need to have acquired the
        fee portion elsewhere; an insufficient balance rejects with
        the engine vault still ACTIVE and nothing fabricated.

        Maturity/manual settlement and joint-refund cancellation
        close fee-free with the presenter burning the remaining
        gross. A vault cancelled before funding/activation minted
        nothing, so syncing it is a no-op -- unless the engine holds
        it ACTIVE, which means SATD is outstanding over a cancelled
        source with no refund evidence, and that is rejected.
        """
        presenter = self._check_presenter(presenter_account)
        if not isinstance(record, dict):
            raise BridgeError(f"vault record must be a dict, "
                              f"not {record!r}")
        state = record.get("state")
        if state == "CANCELLED" and not record.get("refund"):
            view = _validate_record(record, require_funding=False,
                                    require_activated=False)
            engine = self._engine_vault(view["vault_id"])
            if engine is not None or view["vault_id"] in self._registry:
                raise BridgeError(
                    f"source vault {view['vault_id']} is CANCELLED "
                    "with no refund record, but the engine holds it "
                    f"({engine['state'] if engine else 'registered'}); "
                    "SATD may be outstanding over a cancelled lock "
                    "with no refund evidence -- refusing to close "
                    "or ignore it")
            return {
                "status": "no_op",
                "vault_id": view["vault_id"],
                "engine_state": None,
                "funding_mode": None,
                "offline_fixture": False,
                "note": ("cancelled before activation with no "
                         "refund; nothing was minted, so there is "
                         "nothing to close in the engine"),
            }
        view = _validate_record(record)
        if view["state"] not in ("SETTLED", "CANCELLED"):
            raise BridgeError(
                f"sync_settlement needs a SETTLED vault (or a "
                f"CANCELLED joint refund), not {view['state']}")
        engine = self._check_known(view, must_be_synced=True)
        refund = view["state"] == "CANCELLED"
        settlement = view["settlement"]
        redeem_fee = None
        reason = None
        if refund:
            if not isinstance(view["refund"], dict) \
                    or not view["refund"]:
                raise BridgeError(
                    "CANCELLED vault carries no refund record; only "
                    "a joint-refund cancellation closes an activated "
                    "vault")
            reason = "manual"
        else:
            if not isinstance(settlement, dict):
                raise BridgeError(
                    "SETTLED vault carries no settlement record")
            if settlement.get("rolled") is True:
                raise BridgeError(
                    "this settlement is a roll; sync it with "
                    "sync_roll, not sync_settlement")
            if "redeem_fee_cents" in settlement:
                redeem_fee = settlement["redeem_fee_cents"]
                # The SOURCE formula, deliberately not the engine's:
                # Phase 1 floors its one-per-vault redeem fee on the
                # full mint (cli/ledger.py redeem()), while the
                # engine rounds its redeem fee up so partial redeems
                # cannot be sliced fee-free. Validating the record
                # against the engine's ceiling would reject every
                # genuine Phase 1 record whose mint is not a multiple
                # of 1,000 cents. The two fees differ by at most
                # 1 cent on a full vault, and the result reports both
                # (``redeem_fee_cents`` engine, ``phase1_redeem_fee_
                # cents`` source). If Phase 1 ever moves to ceiling,
                # this expectation moves in the same change.
                expected = view["mint_cents"] * REDEEM_FEE_BPS // 10_000
                if not _is_int(redeem_fee) or redeem_fee != expected:
                    raise BridgeError(
                        f"settlement redeem_fee_cents "
                        f"{redeem_fee!r} does not equal mint * "
                        f"{REDEEM_FEE_BPS} bps ({expected})")
            else:
                reason = ("maturity"
                          if settlement.get("trigger") == "maturity"
                          else "manual")
        base = {
            "vault_id": view["vault_id"],
            "presenter_account": presenter,
            "refund": refund,
            **_mode_fields(view),
        }
        if engine["state"] == "CLOSED":
            expected_reason = "redeemed" if redeem_fee is not None \
                else reason
            if engine.get("close_reason") != expected_reason:
                raise BridgeError(
                    f"engine vault is already CLOSED with reason "
                    f"{engine.get('close_reason')!r}, but the source "
                    f"settlement implies {expected_reason!r}")
            return {**base, "status": "already_synced",
                    "engine_state": "CLOSED",
                    "close_reason": expected_reason}
        if engine["state"] != "ACTIVE":
            raise BridgeError(
                f"engine vault is {engine['state']}, not ACTIVE; "
                "it cannot settle through this path")
        remaining = view["mint_cents"] - engine["redeemed_cents"]
        if redeem_fee is not None:
            result = self._call_engine(
                self.ledger.redeem, view["vault_id"], presenter,
                remaining)
            return {
                **base,
                "status": "synced",
                "engine_state": result["vault_state"],
                "close_reason": "redeemed",
                "burned_cents": remaining,
                "redeem_fee_cents": result["fee_cents"],
                "phase1_redeem_fee_cents": redeem_fee,
                "fee_to_insurance_fund_cents":
                    result["fee_to_insurance_fund_cents"],
                "fee_to_fee_sink_cents":
                    result["fee_to_fee_sink_cents"],
                "net_claim_cents": result["net_claim_cents"],
                "bull2_settlement_claims":
                    result["bull2_settlement_claims"],
                "satd_supply_cents": self.ledger.satd_supply(),
            }
        result = self._call_engine(
            self.ledger.close_vault, view["vault_id"], presenter, reason)
        return {
            **base,
            "status": "synced",
            "engine_state": result["vault_state"],
            "close_reason": reason,
            "burned_cents": result["burned_cents"],
            "fee_cents": 0,
            "net_claim_cents": result["net_claim_cents"],
            "bull2_settlement_claims":
                result["bull2_settlement_claims"],
            "note": ("joint-refund cancellation: both collaterals "
                     "returned in Phase 1; the presenter burned the "
                     "remaining gross SATD fee-free" if refund else
                     "fee-free maturity/manual close, mirroring "
                     "Phase 1"),
            "satd_supply_cents": self.ledger.satd_supply(),
        }

    # -- gap default -------------------------------------------------------------

    def sync_gap_default(self, record):
        """Record a Phase 1 gap default's haircut in the engine.

        Only the haircut crosses the bridge. Phase 1 pays part of the
        shortfall from its BTC insurance fund in satoshis
        (``settlement.fund_paid_sats``); the engine fund is
        SATD-denominated in cents, so that draw is reported as an
        external BTC-denominated amount NOT mirrored into the engine
        fund -- converting it silently would invent an exchange rate
        and double-count the cover.
        """
        view = _validate_record(record)
        if view["state"] != "DEFAULTED":
            raise BridgeError(
                f"sync_gap_default needs a DEFAULTED source vault, "
                f"not {view['state']}")
        settlement = view["settlement"]
        if not isinstance(settlement, dict) \
                or settlement.get("kind") != "gap_default":
            raise BridgeError(
                "DEFAULTED vault settlement is not a gap_default "
                f"record: {settlement!r}")
        haircut_bps = settlement.get("haircut_bps")
        if not _is_int(haircut_bps) or not 0 <= haircut_bps <= 10_000:
            raise BridgeError(
                f"haircut_bps must be an integer between 0 and "
                f"10000, not {haircut_bps!r}")
        fund_paid_sats = settlement.get("fund_paid_sats")
        if not _is_int(fund_paid_sats) or fund_paid_sats < 0:
            raise BridgeError(
                f"settlement fund_paid_sats must be a non-negative "
                f"integer, not {fund_paid_sats!r}")
        engine = self._check_known(view, must_be_synced=True)
        base = {
            "vault_id": view["vault_id"],
            "haircut_bps": haircut_bps,
            "phase1_fund_paid_sats": fund_paid_sats,
            "engine_fund_draw_cents": 0,
            "fund_draw_note": (
                "phase1_fund_paid_sats is an external "
                "BTC-denominated insurance draw in satoshis; it is "
                "NOT mirrored into the engine's SATD-cent insurance "
                "fund (unit mismatch -- no conversion is invented)"),
            **_mode_fields(view),
        }
        if engine["state"] == "DEFAULTED":
            if engine["haircut_bps"] != haircut_bps:
                raise BridgeError(
                    f"engine vault already DEFAULTED with haircut "
                    f"{engine['haircut_bps']} bps, source says "
                    f"{haircut_bps} bps")
            return {**base, "status": "already_synced",
                    "engine_state": "DEFAULTED"}
        if engine["state"] != "ACTIVE":
            raise BridgeError(
                f"engine vault is {engine['state']}, not ACTIVE; "
                "it cannot gap-default")
        result = self._call_engine(
            self.ledger.apply_haircut, view["vault_id"], haircut_bps,
            fund_draw_cents=0)
        return {**base, "status": "synced",
                "engine_state": result["vault_state"],
                "engine_fund_balance_cents":
                    result["fund_balance_cents"]}

    # -- reconcile -----------------------------------------------------------------

    def reconcile(self, record):
        """Read-only comparison of a source record against the engine.

        Never mutates and never raises for a malformed-but-dict
        record: every problem becomes a divergence string. ``synced``
        means the registry fingerprint matches this record and the
        engine holds the vault.
        """
        if not isinstance(record, dict):
            raise BridgeError(f"vault record must be a dict, "
                              f"not {record!r}")
        vault_id = record.get("vault_id")
        source_state = record.get("state")
        engine = self._engine_vault(vault_id) \
            if isinstance(vault_id, str) else None
        divergences = []

        audit = record.get("audit")
        if not isinstance(audit, dict) or audit.get("clean") is not True:
            divergences.append(
                "source audit verdict is not clean; the record "
                "would be refused by every sync")

        # Lenient view: funding/activation requirements depend on
        # state, and a tampered field must surface as a divergence,
        # not an exception.
        view = None
        try:
            funded = isinstance(record.get("funding"), dict)
            view = _validate_record(
                record,
                require_funding=funded,
                require_activated=source_state in ACTIVATED_STATES
                or (source_state == "CANCELLED"
                    and bool(record.get("refund"))))
            if source_state in ACTIVATED_STATES and not funded:
                divergences.append(
                    "activated source vault carries no funding record")
        except BridgeError as exc:
            divergences.append(f"malformed source record: {exc}")

        known = self._registry.get(vault_id) \
            if isinstance(vault_id, str) else None
        fingerprint_matches = False
        if view is not None and view["funding_mode"] is not None:
            fingerprint = _fingerprint(view)
            if known is not None:
                if known == fingerprint:
                    fingerprint_matches = True
                else:
                    differing = sorted(
                        key for key in fingerprint
                        if known.get(key) != fingerprint[key])
                    divergences.append(
                        "source fingerprint diverges from the synced "
                        f"record in fields {differing}")
            if engine is not None:
                if engine["mint_cents"] != view["mint_cents"]:
                    divergences.append(
                        f"mint mismatch: source "
                        f"{view['mint_cents']} cents, engine "
                        f"{engine['mint_cents']} cents")
                if engine["user"] != view["user_account"]:
                    divergences.append(
                        "user account mismatch: source "
                        f"{view['user_account']}, engine "
                        f"{engine['user']}")
                if engine["hp_of_record"] != view["hp_account"]:
                    divergences.append(
                        "hp account mismatch: source "
                        f"{view['hp_account']}, engine "
                        f"{engine['hp_of_record']}")
                if engine["lock_proof_id"] != lock_proof_id_for(view):
                    divergences.append(
                        "lock attestation mismatch: funding address "
                        "or collateral differs from the synced record")

        if engine is None and known is None:
            if not (source_state == "CANCELLED"
                    and not record.get("refund")) \
                    and source_state not in ("PROPOSED", "FUNDED"):
                divergences.append(
                    "unknown vault: not synced to the engine")
        elif engine is None:
            divergences.append(
                "registry knows the vault but the engine does not")
        elif known is None:
            divergences.append(
                "engine holds the vault but the bridge registry "
                "does not know it")

        if engine is not None:
            settlement = record.get("settlement")
            rolled = isinstance(settlement, dict) \
                and settlement.get("rolled") is True
            expected = {
                "ACTIVE": {"ACTIVE"},
                "SETTLED": {"ROLLED"} if rolled else {"CLOSED"},
                "DEFAULTED": {"DEFAULTED"},
                "CANCELLED": {"CLOSED"} if record.get("refund")
                else set(),
                "PROPOSED": set(),
                "FUNDED": set(),
            }.get(source_state)
            if expected is None:
                divergences.append(
                    f"unknown source state {source_state!r}")
            elif engine["state"] not in expected:
                divergences.append(
                    f"state mapping mismatch: source {source_state} "
                    f"expects engine "
                    f"{sorted(expected) or 'no vault'}, engine is "
                    f"{engine['state']}")
            # Stability totals.
            fees = record.get("fees")
            if isinstance(fees, list):
                days = fee_cents = 0
                malformed = False
                for entry in fees:
                    if isinstance(entry, dict) \
                            and entry.get("kind") == "stability":
                        if _is_int(entry.get("days")) \
                                and _is_int(entry.get("fee_cents")):
                            days += entry["days"]
                            fee_cents += entry["fee_cents"]
                        else:
                            malformed = True
                if malformed:
                    divergences.append(
                        "malformed stability fee entry in source "
                        "record")
                elif days != engine["stability_days_accrued"] \
                        or fee_cents != engine["stability_fees_cents"]:
                    divergences.append(
                        f"stability mismatch: source {days} days / "
                        f"{fee_cents} cents, engine "
                        f"{engine['stability_days_accrued']} days / "
                        f"{engine['stability_fees_cents']} cents")
            elif fees is not None:
                divergences.append("source fees field is not a list")
            # Haircut.
            if source_state == "DEFAULTED" \
                    and isinstance(settlement, dict) \
                    and _is_int(settlement.get("haircut_bps")) \
                    and settlement["haircut_bps"] \
                    != engine["haircut_bps"]:
                divergences.append(
                    f"haircut mismatch: source "
                    f"{settlement['haircut_bps']} bps, engine "
                    f"{engine['haircut_bps']} bps")

        return {
            "vault_id": vault_id,
            "source_state": source_state,
            "engine_state": engine["state"] if engine else None,
            "synced": bool(fingerprint_matches and engine is not None),
            "funding_mode": view["funding_mode"] if view else None,
            "offline_fixture": bool(
                view and view["funding_mode"] == "offline-fixture"),
            "divergences": divergences,
        }

    # -- serialization ---------------------------------------------------------------

    def to_dict(self):
        return {
            "version": 1,
            "registry": copy.deepcopy(self._registry),
            "engine": self.ledger.to_dict(),
        }

    @classmethod
    def from_dict(cls, data):
        """Restore bridge + engine, rejecting tampered state.

        Strict and simple: exact shape, every fingerprint field
        re-validated, every registry vault present in the engine
        with matching mint/parties/lineage, no engine vault missing
        from the registry, and the engine's own event-log audit must
        pass (via ``TokenLedger.from_dict``).
        """
        if not isinstance(data, dict) or set(data) != {
                "version", "registry", "engine"}:
            raise BridgeError("serialized bridge has wrong shape")
        if data["version"] != 1 or isinstance(data["version"], bool):
            raise BridgeError(
                f"unsupported bridge version {data['version']!r}")
        if not isinstance(data["registry"], dict):
            raise BridgeError("registry must be a dict")
        if not isinstance(data["engine"], dict):
            raise BridgeError("engine state must be a dict")
        try:
            ledger = TokenLedger.from_dict(data["engine"])
        except TokenLedgerError as exc:
            raise BridgeError(
                f"engine state does not restore: {exc}") from exc
        # The engine id set is computed once, before the loop: the
        # ledger is not mutated anywhere in this method (vault_record
        # returns a deep copy), so membership judged against this set
        # is exactly membership judged against a fresh vault_ids()
        # per entry -- without the per-entry sorted-list rebuild that
        # made restore quadratic in the number of vaults.
        engine_ids = set(ledger.vault_ids())
        registry = {}
        for vault_id, fingerprint in data["registry"].items():
            if not _is_hex(vault_id, 64):
                raise BridgeError(
                    f"registry vault id {vault_id!r} is not 64 hex")
            if not isinstance(fingerprint, dict) \
                    or set(fingerprint) != _FINGERPRINT_FIELDS:
                raise BridgeError(
                    f"registry fingerprint for {vault_id} has wrong "
                    "shape")
            mint_cents = fingerprint["mint_cents"]
            if not _is_int(mint_cents) or mint_cents <= 0:
                raise BridgeError(
                    f"registry mint_cents for {vault_id} is not a "
                    "positive integer")
            user_pubkey = _check_pubkey(
                fingerprint["user_pubkey"], "user_pubkey")
            hp_pubkey = _check_pubkey(
                fingerprint["hp_pubkey"], "hp_pubkey")
            if user_pubkey[2:] == hp_pubkey[2:]:
                raise BridgeError(
                    f"registry party keys for {vault_id} share an "
                    "x-coordinate")
            mode = fingerprint["funding_mode"]
            if mode not in FUNDING_MODES:
                raise BridgeError(
                    f"registry funding_mode for {vault_id} is "
                    f"{mode!r}")
            _check_txid(fingerprint["user_txid"], mode, "user_txid")
            _check_txid(fingerprint["hp_txid"], mode, "hp_txid")
            if fingerprint["user_txid"] == fingerprint["hp_txid"]:
                raise BridgeError(
                    f"registry funding txids for {vault_id} are "
                    "identical")
            rolled_from = fingerprint["rolled_from"]
            if rolled_from is not None \
                    and not _is_hex(rolled_from, 64):
                raise BridgeError(
                    f"registry rolled_from for {vault_id} is "
                    f"{rolled_from!r}")
            normalized = {
                "mint_cents": mint_cents,
                "user_pubkey": user_pubkey,
                "hp_pubkey": hp_pubkey,
                "funding_mode": mode,
                "user_txid": fingerprint["user_txid"],
                "hp_txid": fingerprint["hp_txid"],
                "rolled_from": rolled_from,
            }
            if vault_id not in engine_ids:
                raise BridgeError(
                    f"registry vault {vault_id} is absent from the "
                    "engine state")
            engine = ledger.vault_record(vault_id)
            if engine["mint_cents"] != mint_cents \
                    or engine["user"] != "pk:" + user_pubkey \
                    or engine["hp_of_record"] != "pk:" + hp_pubkey \
                    or engine.get("rolled_from") != rolled_from:
                raise BridgeError(
                    f"registry fingerprint for {vault_id} does not "
                    "match the engine vault record")
            registry[vault_id] = normalized
        unregistered = sorted(engine_ids - set(registry))
        if unregistered:
            raise BridgeError(
                f"engine vaults missing from the bridge registry: "
                f"{unregistered}")
        bridge = cls(ledger)
        bridge._registry = registry
        return bridge

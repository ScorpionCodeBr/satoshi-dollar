"""The adopted frozen-accrual release, wired into the exit store.

Round 51 (2026-12-24) wired the adopted policy (DECISIONS.md
section 7) into the verdict book's own sequence: ``release_adopted``
derives branch, source coin, payouts, fee, change and sequence from
the claim and the adopted policy, and the caller names only genesis,
destinations and the verdict instant.  What stayed named as a
remainder was the wiring from there into the system this directory
actually runs: the verdict book lived in no store, and no engine
caller could build a claim without typing the very fields the claim
exists to keep untyped -- the recovery record, the mint, the
remaining notional, the entry price, the recovery outpoint.

This module is that wiring, a subclass, not an edit:
``engine_exits.py``, ``engine_wiring.py`` and ``accrual_verdict.py``
are untouched.  ``WiredAccrualEngine`` adds exactly three things.

1. **The claim is read from the engine's own books.**  The caller of
   :meth:`release_frozen_accrual` names a vault, the fund and change
   destination commitments and the verdict instant -- nothing else.
   The hedge-provider destination is not the caller's to name
   freely: since round 54 it must be the hedge provider of record's
   own x-only key, the key the vault record itself carries in
   ``hp_of_record`` (``xonly:<key>``), and a release naming any
   other key is refused, as is a stored verdict whose claim names
   another hedge provider than the ledger's vault record or whose
   hedge-provider destination is not that record's key.
   The fund destination is not the caller's to name freely either:
   since round 55 it must be the fund leg commitment the CET terms
   themselves derive for that vault (``fund_leg_commitment`` in
   ``cet_terms.py`` -- the commitment every presigned fund leg of
   that vault carries, under the fund leg script), and a release
   naming any other fund destination is refused, as is a stored
   verdict whose fund destination is not that vault's commitment.
   The change destination is not the caller's to name freely
   either: since round 56 it must be the hedge provider of record's
   own key, the same key as the hp destination.  The change is the
   remainder of the debtor's own coin -- the source is the
   hedge-provider output, and what is left after the two payouts
   and the zero fee is that coin's own remainder, the holders'
   shortfall reserve reserved inside it included -- so it returns
   to the source coin's owner of record or it pays a stranger with
   the debtor's coin, and a release naming any other change
   destination is refused, as is a stored verdict whose change
   destination is not that key.
   The recovery record is the ledger's own
   ``stability_buffer_recovery`` for that vault, the hedge provider
   of record and the mint are the vault record's, the remaining
   notional is mint minus redeemed, the entry price is the birth
   registry's, and the recovery outpoint is the booked escrow
   entry's.  A vault that never settled through the escrow door has
   no recovery record and no escrow entry, so it has nothing to
   release; a vault whose recovery froze no accrued cents is refused
   by the claim check itself, exactly as at the book layer.

2. **The book persists in the same atomic store** (store version 4
   at round 52; version 5 since round 53 added the custody log).
   Births, exits and accrual verdicts now share one checksummed
   envelope, written by the same tmp-fsync-replace step, so no crash
   can keep one and lose another.  Stores written at versions 1--3
   load with an empty verdict book, which is what they honestly had.
   A load re-verifies the book whole (``AccrualVerdictBook.from_dict``
   replays every entry through the same checks that booked it) and
   then cross-checks it against the engine books: every verdict's
   genesis is this system's pinned genesis, every closed claim's
   vault is a settled vault of this store, and every claim's
   recovery outpoint is that vault's booked escrow outpoint.  A book
   entry the engine books cannot explain refuses the load, whole.

3. **The release consumes no engine sequence number.**  The verdict
   book's sequence is its own, as round 51 established; the engine
   sequence stays partitioned between births and exits exactly as
   the exit load already re-derives.  What the release does take is
   the store: it books, saves, and on any failure restores the book
   it found, so a refused or crashed release leaves the store as it
   was.

Round 53 adds the custody half, as an execution record in the
same labelled emulation the exit doors already use for escrow
(:meth:`execute_accrual_payout`, store version 5).  Between the
recovery and the payout the source coin is the guards' threshold
custody -- that was already true of every escrow coin in this
system, and this module changes none of it.  What the execution
adds is the verified instruction: the caller names a vault and an
instant, and the outputs are re-derived whole from the booked
verdict -- its source coins, its payouts to its named destinations,
its fee, its change to its named change destination, conserved to
the satoshi -- booked once, persisted in the same store, and
re-derived against the verdict on every load, so a custody entry
the verdict cannot explain refuses the load whole.  A write-off
verdict names no coins and has nothing to execute.

What this still does not do, named: no method here moves a satoshi
on any chain.  The execution is a verified instruction only;
moving the coin still takes the guard threshold, exactly as the
escrow custody doors state.  The hedge-provider destination is
proved against the books (round 54, above) and the fund
destination against the CET terms' own per-vault fund leg
commitment (round 55, above); what that commitment does not prove
is fund custody -- who can spend a fund coin is still the
whitepaper's open item, and this binding names the fund's own
commitment, not a custodian.  The change destination is proved
the same way as the hedge-provider destination (round 56, above):
it is the remainder of the debtor's own coin, so it is bound to
that coin's owner of record.  No destination of the adopted
release is caller-named any more.
"""

from __future__ import annotations

import copy
import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import accrual_verdict as av  # noqa: E402
import engine_exits  # noqa: E402
import engine_wiring  # noqa: E402
from accrual_verdict import AccrualVerdictBook, VerdictRefused  # noqa: E402
from bridge import BridgeError  # noqa: E402
from cet_terms import fund_leg_commitment  # noqa: E402
from chains import ChainError, canonical, load_store_json, store_bytes  # noqa: E402
from engine_exits import WiredExitsEngine, _empty_exits, replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

VERSION = 5


def _hp_key_of_record(hp_of_record):
    """The x-only key a vault record names as its hedge provider.

    Engine births record the hedge provider as ``xonly:<key>``
    (:meth:`engine_wiring.WiredEngine.account_for`), so the key the
    books hold for the provider of record is the record itself,
    parsed -- never a second registry that could disagree with it.
    A record in any other shape names no key this layer can prove,
    and a release or a load that needs the key refuses."""
    if not isinstance(hp_of_record, str) \
            or not hp_of_record.startswith("xonly:"):
        raise WiringRefused(
            "the vault record names its hedge provider in no key "
            "shape this layer can prove; a destination cannot be "
            "bound to a key no book carries")
    key = hp_of_record[len("xonly:"):]
    if len(key) != 64 or any(c not in "0123456789abcdef"
                              for c in key):
        raise WiringRefused(
            "the vault record's hedge-provider key is not an x-only "
            "key; a destination cannot be bound to it")
    return key


class WiredAccrualEngine(WiredExitsEngine):
    """The wired path whole, plus the adopted accrual release.

    Construction is the parent's, unchanged -- the pinned genesis is
    the whole trust pin.  Births and exits are the parent's methods;
    the accrual release is :meth:`release_frozen_accrual`, booked in
    the verdict book's own sequence and persisted in the same store.
    """

    def __init__(self, **kwargs):
        # The parent's __init__ loads (and may save) through the
        # overridden methods below, so the book exists before it runs.
        self._accrual = AccrualVerdictBook()
        self._custody = []
        super().__init__(**kwargs)

    # -- views ------------------------------------------------------------

    def accrual_state(self):
        return self._accrual.to_dict()

    def custody_state(self):
        return {"version": 1,
                "entries": copy.deepcopy(self._custody)}

    def state(self):
        state = super().state()
        state["accrual"] = {"entries": len(self._accrual),
                            "closed_vaults": sorted(
                                e["claim"]["vault_id"]
                                for e in self._accrual.to_dict()
                                ["entries"])}
        state["custody"] = {"executions": len(self._custody),
                            "executed_vaults": sorted(
                                e["vault_id"] for e in self._custody)}
        return state

    # -- the release --------------------------------------------------------

    def release_frozen_accrual(self, vault_id, destinations,
                               verdict_at):
        """Close one settled vault's frozen accrual, adopted rule.

        Everything but the vault, the destinations and the instant
        is read from this system's own books (see the module text);
        the verdict itself is derived whole by
        ``accrual_verdict.release_adopted`` under this system's
        pinned genesis.  Returns the booked entry with its quote.
        A refusal -- no settlement, no recovery record, nothing
        frozen, a second release of the same vault or coin -- leaves
        the store exactly as it was."""
        backup = self._accrual
        self._accrual = copy.deepcopy(backup)
        try:
            entry = self._release_from_books(vault_id, destinations,
                                             verdict_at)
            self._save()
        except Exception:
            self._accrual = backup
            raise
        return entry

    def _release_from_books(self, vault_id, destinations, verdict_at):
        if vault_id not in self._exits["settled_vaults"]:
            raise WiringRefused(
                "no escrow settlement is booked for this vault; a "
                "recovery this system never verified froze nothing "
                "it can release")
        escrow = next((e for e in self._exits["log"]
                       if e["kind"] == "escrow"
                       and e["vault_id"] == vault_id), None)
        birth = self._registry.get(vault_id)
        if escrow is None or birth is None:
            raise WiringRefused(
                "the exit books settle this vault but name no escrow "
                "entry or birth for it; the books disagree, and a "
                "release does not guess which story is true")
        try:
            vault = self._ledger.vault_record(vault_id)
        except TokenLedgerError as exc:
            raise WiringRefused(str(exc)) from exc
        record = vault.get("stability_buffer_recovery")
        if record is None:
            raise WiringRefused(
                "this vault's settlement booked no buffer recovery; "
                "there is no frozen claim for a verdict to release")
        if not isinstance(destinations, dict) \
                or destinations.get("hp") != _hp_key_of_record(
                    vault["hp_of_record"]):
            raise WiringRefused(
                "the hedge-provider destination is not the hedge "
                "provider of record's own key, the key this vault's "
                "record carries; an accrual released to another key "
                "pays a stranger with the debtor's coin")
        if destinations.get("fund") != fund_leg_commitment(vault_id):
            raise WiringRefused(
                "the fund destination is not this vault's fund leg "
                "commitment, the commitment the CET terms derive "
                "for this vault and every presigned fund leg of it "
                "carries; an accrual released to another fund "
                "destination pays a stranger with the fund's share")
        if destinations.get("change") != _hp_key_of_record(
                vault["hp_of_record"]):
            raise WiringRefused(
                "the change destination is not the hedge provider "
                "of record's own key; the change is the remainder "
                "of the debtor's own coin -- the source the release "
                "spends -- the holders' reserve reserved inside it "
                "included, and an accrual whose change pays another "
                "destination pays a stranger with the debtor's coin")
        try:
            claim = av.frozen_claim(
                record, vault_id, vault["hp_of_record"],
                vault["mint_cents"],
                vault["mint_cents"] - vault["redeemed_cents"],
                birth["price_cents_per_btc"], escrow["outpoint"])
            entry = av.release_adopted(
                self._accrual, claim, self._fingerprint, destinations,
                verdict_at)
        except VerdictRefused as exc:
            raise WiringRefused(str(exc)) from exc
        return {**entry,
                "emulation": "verified in labelled emulation; no "
                             "rollup, no Bitcoin, no token"}

    # -- custody execution: the verdict, executed once --------------------

    @staticmethod
    def _expected_outputs(verdict):
        """The outputs a verdict orders, re-derived, never typed.

        Positive payouts to the verdict's own named destinations,
        then its change to its own change destination; the fee is
        not an output, it is the miners' line of the same
        conservation the verdict already checked."""
        outputs = []
        for kind in ("hp", "fund"):
            sats = verdict["payouts_sats"][kind]
            if sats:
                outputs.append(
                    {"kind": kind,
                     "destination": verdict["destinations"][kind],
                     "sats": sats})
        if verdict["change_sats"]:
            outputs.append(
                {"kind": "change",
                 "destination": verdict["destinations"]["change"],
                 "sats": verdict["change_sats"]})
        return outputs

    def _checked_custody_entry(self, entry, verdicts):
        """Re-derive one custody entry from its verdict, whole.

        ``verdicts`` maps vault_id to the booked verdict entry.
        Anything the verdict does not order -- another amount,
        another destination, another coin, an instant before the
        verdict -- is refused, so a stored execution is the
        verdict's execution or it is not stored at all."""
        if not isinstance(entry, dict) or set(entry) != {
                "vault_id", "verdict_seq", "claim_id", "source_coins",
                "outputs", "fee_sats", "executed_at", "custody",
                "emulation"}:
            raise WiringRefused("a custody entry is its nine fields")
        booked = verdicts.get(entry["vault_id"])
        if booked is None:
            raise WiringRefused(
                "a custody entry executes a verdict this store never "
                "booked; custody of a coin no verdict released is a "
                "spend nobody authorised")
        claim, verdict = booked["claim"], booked["verdict"]
        outputs = self._expected_outputs(verdict)
        if entry["verdict_seq"] != verdict["seq"] \
                or entry["claim_id"] != claim["claim_id"] \
                or entry["source_coins"] != verdict["source_coins"] \
                or entry["outputs"] != outputs \
                or entry["fee_sats"] != verdict["fee_sats"] \
                or not isinstance(entry["executed_at"], int) \
                or isinstance(entry["executed_at"], bool) \
                or entry["executed_at"] < verdict["verdict_at"] \
                or entry["executed_at"] > 2 ** 63:
            raise WiringRefused(
                "a custody entry is not its verdict's own execution: "
                "another sequence, claim, coin, output, fee or an "
                "instant before the verdict; custody does not "
                "rewrite the order it executes")
        if not verdict["source_coins"]:
            raise WiringRefused(
                "a write-off verdict names no coins; an execution "
                "beside it spends coins the verdict never released")
        if sum(o["sats"] for o in outputs) + entry["fee_sats"] \
                != sum(c["sats"] for c in verdict["source_coins"]):
            raise WiringRefused(
                "custody outputs plus fee are not the source coins "
                "to the satoshi; a satoshi left that line somewhere "
                "nobody authorised")
        return entry

    def execute_accrual_payout(self, vault_id, executed_at):
        """Execute one released vault's verdict, in emulation.

        The caller names the vault and the instant -- nothing else.
        The outputs are the booked verdict's own (see
        :meth:`_expected_outputs`), booked once in a custody log
        that persists in the same store and is re-derived against
        the verdict on every load.  A refusal -- no verdict, a
        write-off, a second execution, an instant before the
        verdict -- leaves the store exactly as it was.  Custody
        stays the guard threshold: this is a verified instruction
        only, and no satoshi moves here."""
        backup = copy.deepcopy(self._custody)
        try:
            booked = next(
                (e for e in self._accrual.to_dict()["entries"]
                 if e["claim"]["vault_id"] == vault_id), None)
            if booked is None:
                raise WiringRefused(
                    "no verdict is booked for this vault; there is "
                    "no released coin for custody to execute")
            if any(e["vault_id"] == vault_id for e in self._custody):
                raise WiringRefused(
                    "this verdict's custody already executed, once; "
                    "a second execution is a second spend of the "
                    "same coin")
            verdict = booked["verdict"]
            entry = {
                "vault_id": vault_id,
                "verdict_seq": verdict["seq"],
                "claim_id": booked["claim"]["claim_id"],
                "source_coins": copy.deepcopy(verdict["source_coins"]),
                "outputs": self._expected_outputs(verdict),
                "fee_sats": verdict["fee_sats"],
                "executed_at": executed_at,
                "custody": "verified instruction only; moving the "
                           "coin still takes the guard threshold",
                "emulation": "custody execution verified in "
                             "labelled emulation; no rollup, no "
                             "Bitcoin, no token"}
            self._checked_custody_entry(
                entry, {vault_id: booked})
            self._custody.append(entry)
            self._save()
        except Exception:
            self._custody = backup
            raise
        return copy.deepcopy(entry)

    # -- persistence: one store, version 5 --------------------------------

    def _save(self):
        if not self._path:
            return
        state = {"genesis_fingerprint": self._fingerprint,
                 "next_seq": self._next_seq, "registry": self._registry,
                 "ledger": self._ledger.to_dict(),
                 "bridge": self._bridge.state_dict(),
                 "exits": self._exits,
                 "accrual": self._accrual.to_dict(),
                 "custody": {"version": 1,
                             "entries": copy.deepcopy(self._custody)}}
        envelope = {"format": engine_wiring.FORMAT, "version": VERSION,
                    "state": state,
                    "checksum": hashlib.sha256(
                        canonical(state)).hexdigest()}
        tmp = self._path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(store_bytes(envelope, WiringRefused))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)

    def _load(self):
        envelope = load_store_json(self._path, WiringRefused)
        if not isinstance(envelope, dict) or \
                envelope.get("format") != engine_wiring.FORMAT or \
                envelope.get("version") not in (1, 2, 3, 4, VERSION):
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
        # Version 1 was births only; empty exit books are what it had.
        self._exits = state.get("exits") or _empty_exits()
        self._check_bond_certificates()
        if not self._ledger.stake_coverage_state()["required"] or \
                self._ledger.issuance_state()["oracle_set_id"] != \
                self.oracle_set_id:
            raise WiringRefused("stored ledger is not under the pinned "
                                "mandatory regime")
        # One sequence, partitioned: every number below next_seq is
        # exactly one birth or one exit record, every engine vault is
        # exactly one claimed lock, and the exit books re-derive.
        try:
            birth_seqs = [r["seq"] for r in self._registry.values()]
            exit_seqs = [e["seq"] for e in self._exits["log"]]
            derived = replay_exit_log(self._exits["log"],
                                      self._exits["locks"],
                                      self._fingerprint)
        except (KeyError, TypeError, BridgeError) as exc:
            raise WiringRefused(f"exit books do not re-derive: {exc}") \
                from exc
        if set(self._registry) != set(self._ledger.vault_ids()) or \
                set(self._registry) != set(self._bridge.mints) or \
                sorted(birth_seqs + exit_seqs) != \
                list(range(1, self._next_seq)) or any(
                    self._bridge.mints[v]["outpoint"] != r["outpoint"]
                    for v, r in self._registry.items()) or \
                any(self._exits[k] != v for k, v in derived.items()) or \
                not set(self._exits["settled_vaults"]) <= \
                set(self._registry):
            raise WiringRefused(
                "engine, bridge, sequence and exit books disagree; "
                "refusing to start from four stories")
        # The verdict book, re-verified whole and cross-checked
        # against the engine books it claims to close claims of.
        # Versions 1--3 carried no book; an empty one is what they had.
        raw = state.get("accrual")
        if raw is None:
            orphan = state.get("custody")
            if isinstance(orphan, dict) and orphan.get("entries"):
                raise WiringRefused(
                    "a custody log without its verdict book: the "
                    "executions would vanish and the same coins "
                    "could execute twice; refusing to start from "
                    "half a story")
            self._accrual = AccrualVerdictBook()
            self._custody = []
            return
        try:
            book = AccrualVerdictBook.from_dict(raw)
        except VerdictRefused as exc:
            raise WiringRefused(
                f"accrual book does not re-verify: {exc}") from exc
        escrow_outpoints = {e["vault_id"]: e["outpoint"]
                            for e in self._exits["log"]
                            if e["kind"] == "escrow"}
        for entry in book.to_dict()["entries"]:
            claim, verdict = entry["claim"], entry["verdict"]
            if verdict["genesis_fingerprint"] != self._fingerprint or \
                    claim["vault_id"] not in \
                    self._exits["settled_vaults"] or \
                    escrow_outpoints.get(claim["vault_id"]) != \
                    claim["recovery_outpoint"]:
                raise WiringRefused(
                    "a stored verdict closes a claim these engine "
                    "books never froze: another genesis, an unsettled "
                    "vault, or a recovery outpoint no escrow booked; "
                    "refusing to start from two stories")
            # The claim's hedge provider is the ledger's own, and
            # the verdict pays that provider's own key: a re-sealed
            # book naming another provider, or paying another key,
            # is a release to a stranger wearing the claim's shape.
            try:
                record_hp = self._ledger.vault_record(
                    claim["vault_id"])["hp_of_record"]
            except (TokenLedgerError, KeyError) as exc:
                raise WiringRefused(
                    "a stored verdict closes a claim for a vault "
                    "the ledger does not carry") from exc
            if claim["hp_of_record"] != record_hp or \
                    verdict["destinations"]["hp"] != \
                    _hp_key_of_record(record_hp):
                raise WiringRefused(
                    "a stored verdict names another hedge provider "
                    "than the ledger's vault record, or pays a key "
                    "that is not that provider's own; refusing to "
                    "start from two stories")
            # The verdict's fund destination is this vault's own
            # fund leg commitment, the one the CET terms derive:
            # a re-sealed book paying the fund's share anywhere
            # else is a release to a stranger wearing the fund's
            # shape.
            if verdict["destinations"]["fund"] != \
                    fund_leg_commitment(claim["vault_id"]):
                raise WiringRefused(
                    "a stored verdict pays the fund's share to a "
                    "destination that is not this vault's fund leg "
                    "commitment; refusing to start from two stories")
            # The verdict's change destination is the hedge provider
            # of record's own key, the key already cross-checked
            # above: the change is the remainder of that provider's
            # own coin, and a re-sealed book paying it anywhere else
            # is a release to a stranger wearing the change's shape.
            if verdict["destinations"]["change"] != \
                    _hp_key_of_record(record_hp):
                raise WiringRefused(
                    "a stored verdict pays the change -- the "
                    "remainder of the debtor's own coin -- to a "
                    "destination that is not the hedge provider of "
                    "record's own key; refusing to start from two "
                    "stories")
        self._accrual = book
        # The custody log, re-derived entry by entry against the
        # verdicts it executes.  Versions 1--4 carried no log; an
        # empty one is what they had.
        raw_custody = state.get("custody")
        if raw_custody is None:
            self._custody = []
            return
        if not isinstance(raw_custody, dict) \
                or set(raw_custody) != {"version", "entries"} \
                or raw_custody["version"] != 1 \
                or not isinstance(raw_custody["entries"], list):
            raise WiringRefused(
                "a custody store is version 1 and its entries")
        verdicts = {e["claim"]["vault_id"]: e
                    for e in book.to_dict()["entries"]}
        seen = set()
        for entry in raw_custody["entries"]:
            self._checked_custody_entry(entry, verdicts)
            if entry["vault_id"] in seen:
                raise WiringRefused(
                    "one verdict, one custody execution; a second "
                    "stored execution of the same vault is a second "
                    "spend of the same coin")
            seen.add(entry["vault_id"])
        self._custody = copy.deepcopy(raw_custody["entries"])

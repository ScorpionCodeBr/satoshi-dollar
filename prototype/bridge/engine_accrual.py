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
   :meth:`release_frozen_accrual` names a vault, the three
   destination commitments and the verdict instant -- nothing else.
   The recovery record is the ledger's own
   ``stability_buffer_recovery`` for that vault, the hedge provider
   of record and the mint are the vault record's, the remaining
   notional is mint minus redeemed, the entry price is the birth
   registry's, and the recovery outpoint is the booked escrow
   entry's.  A vault that never settled through the escrow door has
   no recovery record and no escrow entry, so it has nothing to
   release; a vault whose recovery froze no accrued cents is refused
   by the claim check itself, exactly as at the book layer.

2. **The book persists in the same atomic store** (store version 4).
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

What this does not do, named: it does not spend the released coin.
Custody of the source coin after the verdict -- who holds the
hedge-provider output between the recovery and the payout the
verdict orders -- is a separate, still-open remainder, and no method
here moves a satoshi.  The verdict is the system's order, verified
and persisted; executing it on a chain is not claimed.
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
from chains import ChainError, canonical, load_store_json, store_bytes  # noqa: E402
from engine_exits import WiredExitsEngine, _empty_exits, replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

VERSION = 4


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
        super().__init__(**kwargs)

    # -- views ------------------------------------------------------------

    def accrual_state(self):
        return self._accrual.to_dict()

    def state(self):
        state = super().state()
        state["accrual"] = {"entries": len(self._accrual),
                            "closed_vaults": sorted(
                                e["claim"]["vault_id"]
                                for e in self._accrual.to_dict()
                                ["entries"])}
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

    # -- persistence: one store, version 4 --------------------------------

    def _save(self):
        if not self._path:
            return
        state = {"genesis_fingerprint": self._fingerprint,
                 "next_seq": self._next_seq, "registry": self._registry,
                 "ledger": self._ledger.to_dict(),
                 "bridge": self._bridge.state_dict(),
                 "exits": self._exits,
                 "accrual": self._accrual.to_dict()}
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
                envelope.get("version") not in (1, 2, 3, VERSION):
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
            self._accrual = AccrualVerdictBook()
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
        self._accrual = book

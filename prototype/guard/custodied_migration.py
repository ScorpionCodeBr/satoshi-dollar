"""Vault migration inside custodied decision memory, in emulation.

``vault_migration.py`` proved the drain as an in-memory state
machine and named this residue: "wiring the two -- old guards
signing a roll whose successor bundle the current set verified,
inside custodied decision memory, where a retiring key's service
boundary has already passed".  This module closes the
decision-memory half of that sentence, and only that half.  The
successor bundle's buffered verification and the re-derivation of
roll amounts from an attested price are ``buffered_guard.py``'s
acts and remain unwired here, by name, as do transaction bytes,
tapscript sighashes and the regtest rehearsal: what is burned into
memory below is a domain-separated policy statement a quorum
signed, never a claim that a node relayed anything.

Who signs what is the whole design, because the obvious wiring is
the dangerous one.  A migration act is signed by the keys its
script demands -- five old guards and both parties for a vault
roll, five old guards for an escrow sweep, the party for a
fallback claim, the pinned observer for a settlement, five current
guards for retirement at zero -- and those signatures arrive here
already made.  The guard node that records the act signs none of
it.  Its service key signs exactly one thing, the store head the
off-store witness must accept before the act's receipt is
released, through the same ``_witnessed_transact`` chokepoint
every custodied act passes.  So the retiring key's service
boundary is not bent around migration: a process whose key the
witness has rotated past records nothing, advances no store and
burns not even a refusal, because the witness no longer accepts
its heads -- that is what a boundary means.  The retained old keys
sign migration statements in their own domain, elsewhere; code
here cannot constrain what whoever holds one signs elsewhere, and
does not pretend to.  What it can do, and does, is refuse a
retired key where a current one is demanded (retirement verifies
under the current set), refuse a successor key where the old leaf
is demanded, and make one guard's memory of the drain impossible
to roll back, replay or quietly restate.

The chain is the witness's, never the caller's.  Genesis and
certificates are read from the node's head custodian, so a forked,
stale or caller-chosen rotation history cannot be migrated
against at all; an uncustodied node, an unenrolled custodian and a
custody with no rotation are each refused by name, because
uncustodied migration memory is the in-memory ledger with better
marketing.  If the witness rotates further after this object
opened, every later act refuses: the ledger stands on one witnessed
chain, and carrying a half-drained overlap across a second
rotation -- re-attestation under the new chain head, the old slots
still burned in the same store -- is a named residue, not a silent
reinterpretation.

Memory shape.  Each accepted act is one immutable decision in the
guard store, keyed by its sequence slot on this chain head, beside
a small content-digest marker; the store itself refuses to restate
a burned decision, and the slot is re-checked under the store lock,
so a stale second process that validated against yesterday's
ledger meets its slot already taken, halts its own in-memory copy
by name and must reopen -- never overwrites, never merges.
Validation and cryptography run off the lock (a hostile inventory
must not price the lock; the ledger refuses counts and shape before
any derivation or verification), and the locked section is two
key lookups and one commit.  A refusal is burned into the bounded
refusal ledger through the same witnessed path before it is
raised, exactly as a refused signing act is, and burns no slot:
the honest act that follows takes the sequence the hostile one
wanted.  The one refusal that cannot be burned is the boundary
itself, above.

Restart is re-proof, not trust.  Opening enumerates the slots from
the pin-audited snapshot -- a gap, a slot past the declared
ceiling or a malformed entry refuses whole -- and replays every
act through a fresh ledger, re-verifying every quorum and checking
each receipt digest, chain link and content digest against what
was burned.  A store edited on disk dies on its pins before that;
a store rewritten whole dies against the custodian's head at node
construction.  The honest price is that reopening costs the whole
drain's cryptography once per process, linear in acts, the same
bargain custody already makes for its set chain: a cached ledger
is a ledger whoever edited the file chose.

Deliberately not burned: births.  ``record_birth`` in the ledger is
unsigned and labelled recorded-not-proved, and an unsigned
assertion has no place in decision memory -- whoever could call it
could plant current-epoch coins, squat outpoints and vault names,
durably.  Custodied migration therefore accounts the old coins and
what the signed acts created from them, and a birth enters only
when a funding proof can sign for it, which is the funding wiring's
residue.  Retirement is unaffected: it was always about the old
epoch's coins reaching zero.

Who chooses a successor, and recovery below quorum, stay the
author's open decisions.  Below five old guards every act is
refused by name, the refusal burned, with no flag, no override and
no recovery path in this file.  One guard's memory is also only
one guard's: seven custodians do not move at once, nothing here
coordinates which guards recorded which acts, and an act recorded
here is evidence this guard saw a valid quorum, not that the fleet
agreed or that coins moved on any chain.  Labelled test keys, one
process, no operators, no mainnet, no real funds.
"""

from __future__ import annotations

import copy

import guard_policy as gp   # puts satd-oracle on the path
import vault_migration as vm

__all__ = ["CustodiedMigration", "MAX_MIGRATION_ACTS"]

#: Acts one chain head may burn into one guard's memory.  Two store
#: files an act (slot and content marker) against the store's
#: 262,144-file ceiling, and far past a 4,096-coin epoch settling,
#: sweeping and retiring act by act; a number refused before the
#: commit, instead of memory priced by whoever can append to it.
MAX_MIGRATION_ACTS = 65_536

_SLOT = "satd-migration-slot:v1:"
_CONTENT = "satd-migration-content:v1:"
_EVENT_KINDS = ("roll_vault", "settle_vault", "migrate_escrow",
                "distribute_escrow", "claim_fallback", "retire_epoch",
                "roll_vault_buffered", "migrate_escrow_tx")
_KINDS = ("inventory",) + _EVENT_KINDS
_ENTRY_FIELDS = {"act", "kind", "sequence", "chain_head", "prev",
                 "content_digest", "receipt_digest", "at", "payload"}


def _err(message):
    raise gp.GuardError(message)


def _content_digest(chain_head, kind, payload):
    return gp._digest("SATD-GUARD-MIGRATION-MEMORY-ACT-v1",
                      {"chain_head": chain_head, "kind": kind,
                       "payload": payload}).hex()


class CustodiedMigration:
    """One current guard's durable, witnessed memory of one drain.

    ``node`` must stand at the set its head witness stands at, with
    custody enrolled and at least one rotation witnessed; the
    ledger is rebuilt from the store before the constructor
    returns, so a restarted guard refuses replays with the same
    memory it had, re-proved.
    """

    def __init__(self, node):
        custodian = node._custodian
        if custodian is None:
            _err("no head custodian is attached; uncustodied "
                 "migration memory is an in-memory ledger with "
                 "better marketing, and is not claimed here")
        if custodian.latest_statement() is None:
            _err("head custodian attached but never enrolled; "
                 "migration acts are not burned unwitnessed -- "
                 "enroll deliberately or detach it")
        history = custodian.guard_set_history()
        if len(history) < 2:
            _err("the head witness stands on no rotation; there is "
                 "no old set whose coins could migrate")
        if history[-1] != node._guards:
            _err("this guard's key is not the set the head witness "
                 "stands at; a retired key records nothing new -- "
                 "the service boundary is not bent around migration")
        self.node = node
        self._history = history
        self.ledger = vm.MigrationLedger(
            [k.hex() for k in history[0]], custodian.set_rotations(),
            chain_observer_xonly=node._chain_observer)
        if [tuple(bytes.fromhex(k) for k in keys)
                for keys in self.ledger.sets] != list(history):
            _err("the ledger's chain is not the witnessed chain; "
                 "refusing to migrate against a history custody "
                 "never moved through")
        self._halted = None
        self._rebuild()

    # -- restart: re-proof, not trust --------------------------------

    def _slot(self, sequence):
        return f"{_SLOT}{self.ledger.chain_head}:{sequence}"

    def _rebuild(self):
        prefix = f"{_SLOT}{self.ledger.chain_head}:"
        slots = {}
        for key, entry in self.node.snapshot()["decisions"].items():
            if not key.startswith(prefix):
                continue        # signing decisions, other chains
            tail = key[len(prefix):]
            if not tail.isdigit() or tail != str(int(tail)):
                _err("a migration slot stands under a malformed "
                     "name; refusing the memory whole")
            slots[int(tail)] = entry
        if len(slots) > MAX_MIGRATION_ACTS:
            _err(f"migration memory carries {len(slots)} acts, past "
                 f"the declared {MAX_MIGRATION_ACTS}; refusing it "
                 "by its count")
        if sorted(slots) != list(range(len(slots))):
            _err("migration memory has a gap in its sequence; a "
                 "drain with a missing act proves nothing about "
                 "the acts after it")
        for sequence in range(len(slots)):
            entry = slots[sequence]
            if not isinstance(entry, dict) \
                    or set(entry) != _ENTRY_FIELDS \
                    or entry.get("act") != "migration_memory" \
                    or entry.get("sequence") != sequence \
                    or entry.get("chain_head") != self.ledger.chain_head \
                    or entry.get("kind") not in _KINDS \
                    or not gp._is_int(entry.get("at")):
                _err(f"migration act {sequence} is malformed in "
                     "memory; refusing the memory whole")
            if entry["content_digest"] != _content_digest(
                    self.ledger.chain_head, entry["kind"],
                    entry["payload"]):
                _err(f"migration act {sequence} is not the act its "
                     "content digest burned; refusing it whole")
            prev = (self.ledger.receipts[-1]["digest"]
                    if self.ledger.receipts
                    else self.ledger.chain_head)
            if entry["prev"] != prev:
                _err(f"migration act {sequence} does not stand on "
                     "the receipt before it; a reordered drain is "
                     "another drain")
            receipt = self._apply(entry["kind"],
                                  copy.deepcopy(entry["payload"]))
            if receipt["digest"] != entry["receipt_digest"] \
                    or receipt["sequence"] != sequence:
                _err(f"migration act {sequence} re-proves to a "
                     "different receipt than the one burned; "
                     "refusing the memory whole")

    def _apply(self, kind, payload):
        if kind == "inventory":
            return self.ledger.attest_inventory(payload)
        if not isinstance(payload, dict) \
                or set(payload) != {"body", "signatures"} \
                or not isinstance(payload["body"], dict) \
                or payload["body"].get("kind") != kind:
            _err("malformed migration event in memory; refusing "
                 "it whole")
        return self.ledger.apply(payload["body"],
                                 payload["signatures"])

    # -- the boundary, checked every act ------------------------------

    def _boundary(self):
        if self._halted is not None:
            _err(f"this migration memory is halted ({self._halted}); "
                 "reopen it from the store -- an in-memory ledger "
                 "that may stand beside the burned one records "
                 "nothing further")
        history = self.node._custodian.guard_set_history()
        if history != self._history:
            _err("the head witness has rotated past the chain this "
                 "drain stands on; carrying a half-drained overlap "
                 "across a second rotation is a named residue, "
                 "never a silent reinterpretation")
        if history[-1] != self.node._guards:
            _err("this guard's key is not the set the head witness "
                 "stands at; a retired key records nothing new")

    # -- acts ----------------------------------------------------------

    def prepare(self, event):
        """The body an event's signers sign, against burned state."""
        self._boundary()
        return self.ledger.prepare(event)

    def account(self):
        return self.ledger.account()

    def record_inventory(self, inventory, *, now):
        """An old epoch's coins, five of its own guards, burned."""
        at = inventory.get("at") if isinstance(inventory, dict) else None
        return self._record("inventory", inventory, at, now)

    def record_event(self, body, signatures, *, now):
        """One signed migration event: roll, sweep, retirement..."""
        kind = body.get("kind") if isinstance(body, dict) else None
        if kind not in _EVENT_KINDS:
            kind = "event"
        at = body.get("at") if isinstance(body, dict) else None
        return self._record(kind, {"body": body,
                                   "signatures": signatures}, at, now)

    def record_birth(self, coin, *, now):
        self._boundary()
        try:
            _err("a birth is unsigned and recorded-not-proved in the "
             "ledger; unsigned assertions are not burned into "
             "decision memory, where they could squat outpoints "
             "durably -- a birth enters when a funding proof can "
             "sign for it")
        except gp.GuardError as refusal:
            self._burn_refusal("migration_birth", now, refusal)
            raise

    def _record(self, kind, payload, at, now):
        self._boundary()
        if not gp._is_int(now) or now < 0:
            _err("the guard's clock must be a whole number of seconds")
        act = f"migration_{kind}"
        try:
            if kind == "event":
                _err("unknown migration event; refusing it whole")
            if len(self.ledger.receipts) >= MAX_MIGRATION_ACTS:
                _err(f"this chain has burned {MAX_MIGRATION_ACTS} "
                     "migration acts, the declared ceiling; "
                     "refusing another by its count")
            if gp._is_int(at) and at > now:
                _err("the act claims a clock past this guard's own; "
                     "a quorum can sign early, but memory does not "
                     "burn a roll before its maturity or a claim "
                     "before its fallback")
            # Off the store lock: counts and shape before derivation
            # and cryptography, inside the ledger, so a hostile act
            # prices neither the lock nor the witness.  The ledger
            # mutates only on a whole accepted act.
            # No copy first: a hostile list is refused by its
            # count inside, and copying it here would pay for it.
            receipt = self._apply(kind, payload)
        except gp.GuardError as refusal:
            self._burn_refusal(act, now, refusal)
            raise
        try:
            return self._commit(kind, payload, receipt, now)
        except Exception as exc:
            self._halted = str(exc)
            raise

    def _commit(self, kind, payload, receipt, now):
        sequence = receipt["sequence"]
        entry = {"act": "migration_memory", "kind": kind,
                 "sequence": sequence,
                 "chain_head": self.ledger.chain_head,
                 "prev": receipt["prev"],
                 "content_digest": _content_digest(
                     self.ledger.chain_head, kind, payload),
                 "receipt_digest": receipt["digest"], "at": now,
                 "payload": copy.deepcopy(payload)}

        def transact(store):
            slot = self._slot(sequence)
            marker = _CONTENT + entry["content_digest"]
            if marker in store["decisions"]:
                _err("this exact migration act already stands "
                     "burned in decision memory; a second write "
                     "is refused, never re-applied")
            if slot in store["decisions"]:
                _err(f"migration slot {sequence} already stands "
                     "taken; this process validated against a "
                     "stale ledger, and the burned act wins")
            store["decisions"][slot] = entry
            store["decisions"][marker] = {
                "act": "migration_memory_content", "kind": kind,
                "sequence": sequence,
                "chain_head": self.ledger.chain_head, "at": now}
            return receipt, True

        # Released only once the witness accepts the head: the
        # same chokepoint, and the same fail-closed window, as
        # every custodied signing act.
        return self.node._witnessed_transact(transact, now)

    def _burn_refusal(self, act, now, refusal):
        def transact(store):
            store["refusals"].append(
                {"act": act, "at": now,
                 "reason": "migration_refused",
                 "detail": str(refusal)})
            return None, True
        # A witness that will not accept the refusal's head is its
        # own named failure and replaces the refusal: memory that
        # cannot be witnessed must not look like memory that was.
        self.node._witnessed_transact(transact, now)

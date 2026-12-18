"""Pause, oracle rotation and incident halt as one state machine.

Item 6 of the 2026-12-17 audit record, the half that was still prose:
"an adjudicated theft does not halt issuance here; oracle rotation
and pause conditions are not a state machine".  This module is that
machine, and ``token_ledger.py`` wires it into mint and roll.  Every
condition below is one the repository already declares; where the
documents name a condition but not its mechanics, the choice made
here is registered with its reason instead of presented as spec.

The declared conditions
-----------------------
* **Circuit breaker** (DLC_ORACLE_SPEC.md section 5.4, invariant
  I5): BTC moves more than 20% in an hour (TWAP) and *minting*
  pauses; redemption, settlement, rolls and closes never pause for
  it.  It entered this engine as an attested boolean; it is now a
  named state with named transitions, same economics.
* **Failed oracle set** (section 5.4, conflicting attestations):
  "a set that keeps conflicting is treated as failed and the
  section 5.5 fallback applies", and the fallback is settlement
  only -- "never to mint new vaults, and never roll_check,
  maturity, or default".  So a failed set refuses mint *and* roll,
  and the only way out is a completed rotation to a new set.  No
  attestation says "the set feels better now".
* **Oracle rotation** (section 5.1): "a new oracle set means a new
  oracle_set_id (new tier keys included) and new vaults only.
  Existing vaults keep the set they were created with.  Rotation is
  a material change and requires a fresh audit note."  The supply
  cap adds that rotation is "a separate timelocked process"
  (supply_cap.py).  Announce (audit note named, timelock ahead),
  then activate at or after the effective block: one current-set
  pointer, switched atomically, so there is no window in which two
  sets issue, and a retired set id can never come back.
* **Adjudicated theft** (prototype/remediation/SECURITY_PROFILE.md):
  "All new issuance halts, the affected shard freezes... There is
  no resume method: reconstitution is a new system, with new keys
  and new stake."  Terminal here, exactly that: mint and roll are
  refused forever (a roll is a new vault needing a new consent,
  and the tribunal record halts new consents after an incident),
  exits stay open, a pending rotation is dropped, and a second
  verdict on a *different* vault is still recorded -- the patient
  coalition's second theft is a named case, not an error -- while
  the same vault is never judged twice (the tribunal contract's
  one-incident-per-vault rule).

The honest objection, answered plainly
--------------------------------------
stake_coverage.py refused this wiring a round ago, in writing: an
attested "theft happened" flag "would be a pause switch wearing a
costume".  That is still true of the input: this engine verifies no
tribunal chain, so a verdict arrives as an attestation naming the
vault (which must exist here), the verdict and the theft
transaction, and a lying sequencer can halt issuance.  What the
machine guarantees is the asymmetry: the switch only ever stops
births, it can never resume, un-halt, mint, move a balance or block
an exit, so abusing it is one-way griefing of growth, never theft
and never a freeze of holders.  The alternative on the table --
issuance continuing after a real adjudicated theft because the
engine cannot verify the verdict itself -- is the worse failure,
and item 7's verified bridge is where the attestation is replaced
by a proof.  Until then this is labelled attestation everywhere,
never verification.

Registered choices where the documents are silent
--------------------------------------------------
* **No silent timeout.**  Section 5.4 pauses minting "for 1 hour",
  but this engine has no trusted clock -- every timestamp it sees
  is attested.  Auto-expiring the breaker on an attested clock
  would let whoever supplies the clock resume minting by lying
  about the hour.  Resume is therefore only the declared
  transition: an attested breaker-off event.  The hour is the
  attester's rule; the machine enforces that *someone* attested the
  end, in order, on the record.
* **Timelock length.**  The documents require a timelock and an
  audit note, not a duration.  ``ROTATION_TIMELOCK_BLOCKS`` (1,008
  Bitcoin blocks, the same week as the forced-exit window) is a
  declared policy constant of this emulation, not a protocol
  constant found in the spec.
* **Cancellation before the effective block.**  Not in the
  documents; without it one mistaken announcement bricks rotation
  until a bad set is activated just to rotate away from it.  At or
  after the effective block there is no cancel: activate, or stay.
* **A pending rotation does not pause a healthy set.**  The
  timelock is a notice period; the old set issues until the atomic
  switch, the new set only after.  A *failed* set issues nothing
  while it waits.
* **The oracle-set regime is declared at genesis or absent**, the
  same pattern as stake coverage and for the same reason: the
  Phase 1 bridge does not forward ``oracle_set_id`` yet (its
  validated view drops the field), so a ledger that never declares
  a set says so in its state, mints name no set, and rotation and
  set-failure are unavailable rather than decorative.  Breaker and
  theft halt work in both regimes: neither needs to know which set
  signs.  Making the set mandatory is bridge integration, built
  2026-12-17 for mint and roll in ``prototype/bridge/
  engine_wiring.py`` (the set is derived from pinned tier keys and a
  divergent record is refused), exactly as with coverage; rotation
  to a new pinned roster is not built there, so a failed set stops
  births in that path, and this engine raw keeps the shape above.

Ordering, replay, idempotence
-----------------------------
Every machine event carries a sequence number.  Events apply in
strict order: a gap is out-of-order and refused, a sequence number
already applied with a *different* payload is a conflict and
refused, and the exact same event again is an idempotent no-op --
a retried delivery is not a second transition.  A refused
transition consumes no sequence number, so the caller may correct
and retry with the same one.  The one legacy path is
``record_breaker`` without a sequence number (the keeper and store
callers predate this machine): the machine assigns the next number
itself, which keeps ordering total but means that path cannot
detect its own replay -- stated, not hidden; sequenced callers get
the full rule.  Block heights on rotation events never regress
against heights this machine accepted.  That clock is attested and
separate from the supply cap's; two attested clocks can disagree,
and only verified L1 heights (item 7) fix that.

What this is not: no oracle signature is checked, no tribunal
verdict is verified, no audit note is read, depeg remains an
attested supply-cap event (it pauses scaling, and no document
makes it pause issuance, so this machine does not invent that),
hedge-provider liquidity exhaustion pauses mint by absence of a
funded lock rather than by state, and shard-level freezing of
bonds stays in the tribunal and coverage records -- this machine
halts issuance, it does not slash.  Emulation only; nothing is
deployed and no token exists.
"""

from __future__ import annotations

import copy
import hashlib
import json

NORMAL = "NORMAL"
PAUSED_BREAKER = "PAUSED_BREAKER"
PAUSED_ORACLE_SET_FAILED = "PAUSED_ORACLE_SET_FAILED"
PAUSED_BREAKER_AND_ORACLE_SET_FAILED = \
    "PAUSED_BREAKER_AND_ORACLE_SET_FAILED"
HALTED_ADJUDICATED_THEFT = "HALTED_ADJUDICATED_THEFT"

STATES = (NORMAL, PAUSED_BREAKER, PAUSED_ORACLE_SET_FAILED,
          PAUSED_BREAKER_AND_ORACLE_SET_FAILED,
          HALTED_ADJUDICATED_THEFT)

# Declared policy constant of this emulation (see module docstring):
# the documents require a timelocked rotation with a fresh audit
# note and name no duration.  1,008 blocks is the forced-exit week.
ROTATION_TIMELOCK_BLOCKS = 1008

_BREAKER_ON = {NORMAL: PAUSED_BREAKER,
               PAUSED_BREAKER: PAUSED_BREAKER,
               PAUSED_ORACLE_SET_FAILED:
                   PAUSED_BREAKER_AND_ORACLE_SET_FAILED,
               PAUSED_BREAKER_AND_ORACLE_SET_FAILED:
                   PAUSED_BREAKER_AND_ORACLE_SET_FAILED}
_BREAKER_OFF = {NORMAL: NORMAL,
                PAUSED_BREAKER: NORMAL,
                PAUSED_ORACLE_SET_FAILED: PAUSED_ORACLE_SET_FAILED,
                PAUSED_BREAKER_AND_ORACLE_SET_FAILED:
                    PAUSED_ORACLE_SET_FAILED}
_SET_FAILED = {NORMAL: PAUSED_ORACLE_SET_FAILED,
               PAUSED_BREAKER:
                   PAUSED_BREAKER_AND_ORACLE_SET_FAILED}
_SET_REPLACED = {NORMAL: NORMAL,
                 PAUSED_BREAKER: PAUSED_BREAKER,
                 PAUSED_ORACLE_SET_FAILED: NORMAL,
                 PAUSED_BREAKER_AND_ORACLE_SET_FAILED: PAUSED_BREAKER}


class IssuanceRefused(ValueError):
    """A transition or an issuance the machine refuses, by name."""


def _check_block(value, what):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise IssuanceRefused(
            f"{what} must be a non-negative integer block height, "
            f"not {value!r}")
    return value


def _fingerprint(kind, payload):
    try:
        canonical = json.dumps({"kind": kind, "payload": payload},
                               sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True)
    except (TypeError, ValueError) as exc:
        raise IssuanceRefused(f"event payload is not plain data: {exc}")
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


class IssuanceState:
    """The machine.  The ledger owns ids, vaults and the event log;
    this owns states, transitions, ordering and the issuance gate."""

    def __init__(self):
        self.state = NORMAL
        # None until declared at genesis: absent is stated, never
        # dressed up as a set nobody named.
        self.oracle_set_id = None
        self.oracle_epoch = 0
        self.retired_oracle_set_ids = []
        self.pending_rotation = None
        self.theft_incidents = []   # one per vault, in verdict order
        self.last_event_seq = 0
        self._applied = {}          # str(seq) -> event fingerprint
        self.last_block_height = 0

    # -- ordering ---------------------------------------------------------

    def _begin(self, event_seq, kind, payload, allow_auto=False):
        """Validate ordering; return the seq, or None for an exact
        replay (idempotent no-op).  Nothing is recorded yet: a
        transition refused below consumes no sequence number."""
        if event_seq is None:
            if not allow_auto:
                raise IssuanceRefused(
                    "this issuance event must carry its event_seq; "
                    "only the legacy breaker path is assigned one")
            return self.last_event_seq + 1
        if not isinstance(event_seq, int) or isinstance(event_seq, bool) \
                or event_seq < 1:
            raise IssuanceRefused(
                f"event_seq must be a positive integer, not {event_seq!r}")
        seen = self._applied.get(str(event_seq))
        if seen is not None:
            if seen == _fingerprint(kind, payload):
                return None
            raise IssuanceRefused(
                f"event_seq {event_seq} was already applied with a "
                "different payload; a rewritten history is refused, "
                "not merged")
        if event_seq != self.last_event_seq + 1:
            raise IssuanceRefused(
                f"event_seq {event_seq} is out of order: the next "
                f"issuance event is {self.last_event_seq + 1}; gaps "
                "and replays of unknown events are refused")
        return event_seq

    def _commit(self, seq, kind, payload):
        self._applied[str(seq)] = _fingerprint(kind, payload)
        self.last_event_seq = seq

    def _accept_block(self, height, what):
        _check_block(height, what)
        if height < self.last_block_height:
            raise IssuanceRefused(
                f"{what} {height} regresses below the last attested "
                f"height {self.last_block_height}; the rotation clock "
                "never runs backwards")
        return height

    def _refuse_if_halted(self, what):
        if self.state == HALTED_ADJUDICATED_THEFT:
            raise IssuanceRefused(
                f"{what} refused: issuance is halted by an adjudicated "
                "theft and there is no resume method; reconstitution "
                "is a new system, with new keys and new stake")

    # -- the gate mint and roll pass through -------------------------------

    @property
    def breaker_active(self):
        return self.state in (PAUSED_BREAKER,
                              PAUSED_BREAKER_AND_ORACLE_SET_FAILED)

    def check_issuance(self, kind, oracle_set_id):
        """Refuse a mint or a roll the state does not allow.

        ``kind`` is "mint" or "roll".  Returns the oracle set id to
        record on the new vault (None in the undeclared regime).
        Exits never call this: redemption, close, forced exit and
        settlement are open in every state, halted included."""
        if self.state == HALTED_ADJUDICATED_THEFT:
            raise IssuanceRefused(
                f"{kind} refused: issuance halted by an adjudicated "
                "theft (no resume; exits stay open)")
        if self.state in (PAUSED_ORACLE_SET_FAILED,
                          PAUSED_BREAKER_AND_ORACLE_SET_FAILED):
            raise IssuanceRefused(
                f"{kind} refused: the oracle set is failed and the "
                "section 5.5 fallback is settlement only, never new "
                "vaults and never roll_check; a completed rotation "
                "is the only way out")
        if kind == "mint" and self.state == PAUSED_BREAKER:
            raise IssuanceRefused(
                "circuit breaker is active; minting is paused "
                "(spec section 5.4)")
        if self.oracle_set_id is None:
            if oracle_set_id is not None:
                raise IssuanceRefused(
                    "oracle_set_id supplied to a ledger that never "
                    "declared an oracle set; undeclared is stated, "
                    "never dressed up")
            return None
        if oracle_set_id is None:
            raise IssuanceRefused(
                f"{kind} must name its oracle_set_id: this ledger "
                f"declared set {self.oracle_set_id!r} at genesis")
        if oracle_set_id != self.oracle_set_id:
            raise IssuanceRefused(
                f"{kind} refused: oracle set {oracle_set_id!r} is not "
                f"the current set {self.oracle_set_id!r}; a retired "
                "or not-yet-active set issues nothing, so two sets "
                "never issue in the same window")
        return oracle_set_id

    # -- transitions --------------------------------------------------------
    # Each returns True when applied, False for an exact replay.

    def declare_oracle_set(self, oracle_set_id, attestation_id,
                           event_seq, has_vaults=False):
        payload = {"oracle_set_id": oracle_set_id,
                   "attestation_id": attestation_id}
        seq = self._begin(event_seq, "declare_oracle_set", payload)
        if seq is None:
            return False
        self._refuse_if_halted("oracle set declaration")
        if has_vaults:
            raise IssuanceRefused(
                "the oracle set is declared at genesis or not at "
                "all: this ledger already has vaults created "
                "naming no set")
        if self.oracle_set_id is not None:
            raise IssuanceRefused(
                f"oracle set {self.oracle_set_id!r} is already "
                "declared; changing sets is rotation, not redeclaration")
        self.oracle_set_id = oracle_set_id
        self._commit(seq, "declare_oracle_set", payload)
        return True

    def record_breaker(self, active, attestation_id, event_seq):
        payload = {"active": active, "attestation_id": attestation_id}
        seq = self._begin(event_seq, "record_breaker", payload,
                          allow_auto=True)
        if seq is None:
            return False
        self._refuse_if_halted("circuit breaker event")
        # Same-state re-attestation is accepted and stays on the
        # record: the breaker enters as an attested boolean from
        # callers that report what they see, not only edges.
        self.state = (_BREAKER_ON if active else _BREAKER_OFF)[self.state]
        self._commit(seq, "record_breaker", payload)
        return True

    def record_oracle_set_failed(self, oracle_set_id, attestation_id,
                                 event_seq):
        payload = {"oracle_set_id": oracle_set_id,
                   "attestation_id": attestation_id}
        seq = self._begin(event_seq, "record_oracle_set_failed", payload)
        if seq is None:
            return False
        self._refuse_if_halted("oracle set failure")
        if self.oracle_set_id is None:
            raise IssuanceRefused(
                "no oracle set is declared on this ledger, so none "
                "can be failed; declare at genesis or not at all")
        if oracle_set_id != self.oracle_set_id:
            raise IssuanceRefused(
                f"set {oracle_set_id!r} is not the current set "
                f"{self.oracle_set_id!r}; a retired set conflicting "
                "with itself pauses nothing")
        if self.state not in _SET_FAILED:
            raise IssuanceRefused(
                "the oracle set is already failed; the way out is a "
                "completed rotation, not a second failure record")
        self.state = _SET_FAILED[self.state]
        self._commit(seq, "record_oracle_set_failed", payload)
        return True

    def announce_rotation(self, new_oracle_set_id, audit_note_id,
                          announced_block, effective_block,
                          attestation_id, event_seq):
        payload = {"new_oracle_set_id": new_oracle_set_id,
                   "audit_note_id": audit_note_id,
                   "announced_block": announced_block,
                   "effective_block": effective_block,
                   "attestation_id": attestation_id}
        seq = self._begin(event_seq, "announce_rotation", payload)
        if seq is None:
            return False
        self._refuse_if_halted("oracle rotation")
        if self.oracle_set_id is None:
            raise IssuanceRefused(
                "no oracle set is declared on this ledger, so there "
                "is nothing to rotate")
        if self.pending_rotation is not None:
            raise IssuanceRefused(
                "a rotation is already pending "
                f"({self.pending_rotation['new_oracle_set_id']!r} at "
                f"block {self.pending_rotation['effective_block']}); "
                "one timelock at a time, or cancel it before it is "
                "effective")
        if new_oracle_set_id == self.oracle_set_id:
            raise IssuanceRefused(
                "rotation to the current set is not a rotation; a "
                "new set means a new oracle_set_id")
        if new_oracle_set_id in self.retired_oracle_set_ids:
            raise IssuanceRefused(
                f"set {new_oracle_set_id!r} is retired; retired keys "
                "never come back")
        self._accept_block(announced_block, "announced_block")
        _check_block(effective_block, "effective_block")
        if effective_block < announced_block + ROTATION_TIMELOCK_BLOCKS:
            raise IssuanceRefused(
                f"effective_block {effective_block} is inside the "
                f"{ROTATION_TIMELOCK_BLOCKS}-block rotation timelock "
                f"from {announced_block}; a material change with a "
                "fresh audit note is announced ahead, never sprung")
        self.pending_rotation = {
            "new_oracle_set_id": new_oracle_set_id,
            "audit_note_id": audit_note_id,
            "announced_block": announced_block,
            "effective_block": effective_block,
            "from_oracle_set_id": self.oracle_set_id,
            "from_epoch": self.oracle_epoch}
        self.last_block_height = announced_block
        self._commit(seq, "announce_rotation", payload)
        return True

    def cancel_rotation(self, new_oracle_set_id, block_height,
                        attestation_id, event_seq):
        payload = {"new_oracle_set_id": new_oracle_set_id,
                   "block_height": block_height,
                   "attestation_id": attestation_id}
        seq = self._begin(event_seq, "cancel_rotation", payload)
        if seq is None:
            return False
        self._refuse_if_halted("rotation cancellation")
        pending = self._pending_for(new_oracle_set_id)
        self._accept_block(block_height, "block_height")
        if block_height >= pending["effective_block"]:
            raise IssuanceRefused(
                "the rotation is effective; there is no cancel at or "
                "after the effective block -- activate it, or stay")
        self.pending_rotation = None
        self.last_block_height = block_height
        self._commit(seq, "cancel_rotation", payload)
        return True

    def activate_rotation(self, new_oracle_set_id, block_height,
                          attestation_id, event_seq):
        payload = {"new_oracle_set_id": new_oracle_set_id,
                   "block_height": block_height,
                   "attestation_id": attestation_id}
        seq = self._begin(event_seq, "activate_rotation", payload)
        if seq is None:
            return False
        self._refuse_if_halted("oracle rotation")
        pending = self._pending_for(new_oracle_set_id)
        self._accept_block(block_height, "block_height")
        if block_height < pending["effective_block"]:
            raise IssuanceRefused(
                f"rotation is timelocked until block "
                f"{pending['effective_block']}, not {block_height}")
        # One pointer, switched here and nowhere else: before this
        # line only the old set issues, after it only the new one.
        self.retired_oracle_set_ids.append(self.oracle_set_id)
        self.oracle_set_id = new_oracle_set_id
        self.oracle_epoch += 1
        self.pending_rotation = None
        self.state = _SET_REPLACED[self.state]
        self.last_block_height = block_height
        self._commit(seq, "activate_rotation", payload)
        return True

    def _pending_for(self, new_oracle_set_id):
        if self.pending_rotation is None:
            raise IssuanceRefused("no rotation is pending")
        if self.pending_rotation["new_oracle_set_id"] != new_oracle_set_id:
            raise IssuanceRefused(
                f"the pending rotation is to "
                f"{self.pending_rotation['new_oracle_set_id']!r}, not "
                f"{new_oracle_set_id!r}; the timelock announced one "
                "set and no other set rides it")
        return self.pending_rotation

    def record_adjudicated_theft(self, vault_id, verdict_id, theft_txid,
                                 event_seq):
        payload = {"vault_id": vault_id, "verdict_id": verdict_id,
                   "theft_txid": theft_txid}
        seq = self._begin(event_seq, "record_adjudicated_theft", payload)
        if seq is None:
            return False
        if any(i["vault_id"] == vault_id for i in self.theft_incidents):
            raise IssuanceRefused(
                f"vault {vault_id!r} was already judged; one incident "
                "per vault, a UTXO spends once")
        # Terminal, from every state, and further verdicts on other
        # vaults still record while halted.  A pending rotation is
        # dropped: new keys are reconstitution, not a transition of
        # a halted system.
        self.theft_incidents.append(dict(payload))
        self.state = HALTED_ADJUDICATED_THEFT
        self.pending_rotation = None
        self._commit(seq, "record_adjudicated_theft", payload)
        return True

    # -- serialization ------------------------------------------------------

    def to_dict(self):
        return {"state": self.state,
                "oracle_set_id": self.oracle_set_id,
                "oracle_epoch": self.oracle_epoch,
                "retired_oracle_set_ids":
                    list(self.retired_oracle_set_ids),
                "pending_rotation": copy.deepcopy(self.pending_rotation),
                "theft_incidents": copy.deepcopy(self.theft_incidents),
                "last_event_seq": self.last_event_seq,
                "applied_events": dict(sorted(self._applied.items(),
                                              key=lambda kv: int(kv[0]))),
                "last_block_height": self.last_block_height}

    @classmethod
    def from_dict(cls, data):
        # Shape only; the ledger's audit replay is what proves the
        # contents, exactly as for the cap and the coverage gate.
        if not isinstance(data, dict) or set(data) != {
                "state", "oracle_set_id", "oracle_epoch",
                "retired_oracle_set_ids", "pending_rotation",
                "theft_incidents", "last_event_seq", "applied_events",
                "last_block_height"}:
            raise IssuanceRefused("serialized issuance state has "
                                  "wrong shape")
        if data["state"] not in STATES:
            raise IssuanceRefused(
                f"unknown issuance state {data['state']!r}")
        machine = cls()
        machine.state = data["state"]
        machine.oracle_set_id = data["oracle_set_id"]
        machine.oracle_epoch = data["oracle_epoch"]
        machine.retired_oracle_set_ids = \
            copy.deepcopy(data["retired_oracle_set_ids"])
        machine.pending_rotation = copy.deepcopy(data["pending_rotation"])
        machine.theft_incidents = copy.deepcopy(data["theft_incidents"])
        machine.last_event_seq = data["last_event_seq"]
        machine._applied = copy.deepcopy(data["applied_events"])
        machine.last_block_height = data["last_block_height"]
        return machine

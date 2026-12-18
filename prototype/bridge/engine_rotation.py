"""Rotation to a new pinned roster, in the wired path.

Items 6 and 7 of AUDIT_REMEDIATION_2026-12-17.md, the residue both
``engine_wiring.py`` and ``engine_exits.py`` kept declared: "rotation
to a new pinned roster is not built, so a failed set stops births
here".  The engine's issuance machine already had the transitions
(announce with a named audit note, a 1,008-block timelock, one
current-set pointer switched atomically, retired ids never back), but
in the raw engine the heights are attested and the authorisation is
an attestation id a caller types -- forward that as-is and the
presenter is an admin key wearing no costume at all.  This module is
the wired half: heights are read from the verified canonical L1, the
successor roster arrives whole and is pinned by a certificate anyone
can re-verify, and the books remember every roster that ever issued,
because the spec's rule (section 5.1) is that existing vaults keep
the set they were created with.

It is a subclass, not an edit: ``engine_wiring.py``,
``engine_exits.py``, ``bridge.py`` and the engine are untouched.
Births stay the parent's methods against the current roster; the one
overridden check is the settlement price, which is verified against
the roster of the vault's own birth, never the current one.  Rotation
records take the SAME sequence as births and exits -- one order for
the whole system -- and everything persists in the same atomic store
(version 4; versions 1 to 3 load as what they honestly had: one
genesis roster, no rotation log).  On load the rotation log is
replayed whole, signatures included, and must re-derive the rosters,
the pending rotation, the epoch and the engine's own pointer, or the
store is refused, never repaired.

Who may rotate: a mechanism, not a decision
--------------------------------------------
The documents require a timelocked rotation with a fresh audit note
and name no decider; the 2026-12-09 adversarial review already
flagged that a deciding party is what the no-governance principle
denies.  That choice is the author's and is NOT made here.  What is
built is one verifiable rule, pinned at genesis or absent:
``rotation_rule="quorum_continuity"`` means a successor is authorised
by at least 5 of the 7 identity keys of the current roster -- the
same quorum that can already attest a price, so the rule adds no new
trusted party -- plus an acceptance signature from every successor
key (proof the keys exist and are held), over one certificate binding
this system's genesis fingerprint, the outgoing set, the epoch, the
successor roster whole, the audit-note hash and the effective block.
With no rule pinned, rotation refuses: absent is stated, never
dressed up.  Pre-committed successor rosters, a holder vote, bonded
judges as electors and who judges an audit note adequate are all
still open, and adopting any of them is a decision this code does not
smuggle in.  The audit note is named by hash inside the signed bytes
and never read here; a hash of nothing is still a hash, and that
limit is stated, not hidden.

What the timelock is for, concretely: announcement changes nothing
that issues.  A healthy outgoing set issues until the switch, a
failed one issues nothing while it waits, and exits are open under
every state, so the 1,008 verified L1 blocks between announcement
and the effective block are a window in which any holder who
distrusts the successor can leave first.  A colluding 5-of-7 can
still name its own successor -- it could already attest prices, and
continuity cannot subtract trust the quorum already has -- but it
cannot spring it, cannot reuse a key, and cannot touch a vault born
under another roster.

The rules, fail-closed
----------------------
1. **One current roster issues.** Births verify against the current
   roster only, exactly as before: a retired, pending or divergent
   set issues nothing, before, during and after the timelock.  There
   is no window in which two rosters birth, and a failed set never
   births again -- rotation replaces it, nothing revives it.
2. **Vaults keep their birth roster.** Escrow booking and compelled
   live redeem re-derive the settlement price under the roster
   recorded on the vault at birth, retired or not, because that is
   what the vault's pre-signed exits are bound to.  Evidence from
   the current roster for an old vault is the wrong set's evidence
   and refuses, however honest it looks.  A failed set can therefore
   still price its own vaults' settlements (the section 5.5 fallback
   is settlement only); it cannot birth, and burns and forced exit
   need no price at all.
3. **Fresh keys, whole roster.** The successor is the v3 tier keys
   (the set id derived, never typed) and identity ids 1..7 whole,
   distinct, and disjoint from every roster this system ever pinned
   and from every judge key: a compromised or retired key does not
   ride into the new set, and one person does not judge and attest.
4. **Verified clock.** Announcement, cancellation and activation
   heights are the canonical L1 tip this bridge follows, read after
   chain adoption, never typed.  A certificate presented too late
   for its own effective block to keep the full timelock refuses;
   activation a block early refuses; cancellation at or after the
   effective block refuses (the engine's rule, on a real height).
   Since the exit wall-clock gate (``EXIT_CLOCK_DECISION.md``) that
   tip must also be live against the operator's clock, 7,200
   seconds either way, because the heights come through the same
   ``_canonical`` choke point: an announcement timed from a stale
   tip could name an effective block the real chain had already
   passed, and the cancellation window would have evaporated
   before anyone saw it open.
   The mempool snapshot the exits gained at the same choke point
   (``EXIT_MEMPOOL_DECISION.md``) deliberately does not bind
   rotation: it rests on no coin, and a guard spend of the escrow
   must not be able to hold a cancellation hostage until its
   timelock runs out.
5. **Replay dies with the epoch.** The certificate binds genesis,
   outgoing set and epoch, so it authorises exactly one transition of
   exactly one system.  A cancelled certificate's digest is burned
   permanently -- the same roster may return only under fresh
   signatures -- a second pending rotation refuses, and a terminal
   adjudicated-theft halt drops a pending rotation for good:
   reconstitution is a new system, not a transition of a halted one.
6. **Nothing else moves.** Rotation touches no balance, vault,
   escrow outpoint, reservation, nonce, nullifier or coverage charge.
   An exit lock reserved before the switch executes after it at the
   same payout; a nullifier paid under one roster is paid under all
   of them; the pool is one pool, never re-counted per epoch.  The
   tests sum the books across the switch instead of asserting this
   paragraph.

Cancellation takes the same 5-of-7 continuity quorum over the
pending certificate's digest; activation is permissionless, because
the announced set and the verified height are the whole authority
and a signer who could withhold activation could strand a failed
set's system forever.

Limits, kept declared
---------------------
- **A set that cannot sign cannot rotate.** If fewer than five
  outgoing identity keys can or will sign -- lost, seized or simply
  gone -- quorum continuity has no path, births stay stopped, and
  only the price-free exits (burns against funded escrow, forced
  exit) are guaranteed to keep working; escrow booking for the dead
  set's vaults needs its quorum's evidence or a settlement that
  already happened with it.  That is the honest price of no admin
  key, and the recovery rule, if any, is the author's open decision
  above, not a back door built here.
- **Continuity is not independence.** Seven fresh keys prove seven
  keys, not seven organisations; the spec's independence requirement
  is deployment work no emulation verifies.  The audit note is a
  hash, unread.  Shard rosters do not rotate here: judges, bonds and
  coverage stay the genesis pins, and a failed shard is still the
  tribunal's problem, named in the parents' limits.
- **Emulation, unchanged.** Eight-bit proof of work, tag scripts,
  miner-claimed timestamps, a sequence number that is not chain
  ordering, censorship of a record open (a presenter who never
  offers the activation delays births; exits never wait on it), no
  data availability, no L2 chosen or presupposed -- that direction,
  and wrapped BTC with it, remains the author's undecided decision.
  A deep reorg can un-mine the blocks a timelock was counted in;
  the sequence and the nullifiers still refuse a second story, and
  persistence rollback un-burns everything, as in every store here.
- The 900-second stress window is still not wired (the 6-of-7
  booking tier is, since 2026-12-18, and a vault's breaker
  reference hour prices under its birth roster like its settlement;
  ``breaker_evidence.py``), signed transfers
  between holders are still a separate layer, and custody is still
  open: a payout is a verified instruction the guard threshold must
  move.  Rotation closes the failed-set liveness hole for births; it
  closes none of those.

No real money, no mainnet, no deploy, no token.  Test keys only.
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

import engine_exits  # noqa: E402  (also puts engine/frost/keeper on path)
import engine_wiring  # noqa: E402
import threshold_policy  # noqa: E402
from attestation_v3 import tier_oracle_set_id_v3  # noqa: E402
from bridge import BridgeError  # noqa: E402
from chains import ChainError, canonical, load_store_json, store_bytes  # noqa: E402
from engine_exits import WiredExitsEngine, replay_exit_log  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from issuance_state import (HALTED_ADJUDICATED_THEFT,  # noqa: E402
                            ROTATION_TIMELOCK_BLOCKS)
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "satd_bip340", os.path.join(_HERE, "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

VERSION = 4
QUORUM_CONTINUITY = "quorum_continuity"
CONTINUITY_THRESHOLD = engine_wiring.ORACLE_THRESHOLD      # 5 of 7
ORACLE_IDS = tuple(range(1, threshold_policy.ORACLE_COUNT + 1))
_HEX = frozenset("0123456789abcdef")
_CERT_FIELDS = ("genesis_fingerprint", "from_oracle_set_id", "epoch",
                "new_tier_pubkeys", "new_oracle_identity_pubkeys",
                "audit_note_id", "effective_block")
_ANNOUNCE_FIELDS = {"version", "kind", "seq", "continuity_signatures",
                    "successor_acceptances"} | set(_CERT_FIELDS)
_CANCEL_FIELDS = {"version", "kind", "seq", "new_oracle_set_id",
                  "continuity_signatures"}
_ACTIVATE_FIELDS = {"version", "kind", "seq", "new_oracle_set_id"}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in _HEX for c in value))


def certificate_digest(certificate):
    """What the outgoing quorum and every successor key sign: the
    whole transition, and nothing about presentation order.  The
    sequence number is excluded on purpose (a certificate signed
    before other records land must not brick); genesis, outgoing set
    and epoch are included, so it can never authorise another
    transition, another system, or the same one twice."""
    body = {f: certificate[f] for f in _CERT_FIELDS}
    return hashlib.sha256(
        b"satd-wired-rotation-certificate-v1\x00"
        + canonical(body)).digest()


def cancel_digest(genesis_fingerprint, from_oracle_set_id, epoch,
                  new_oracle_set_id, certificate):
    return hashlib.sha256(
        b"satd-wired-rotation-cancel-v1\x00" + canonical({
            "genesis_fingerprint": genesis_fingerprint,
            "from_oracle_set_id": from_oracle_set_id, "epoch": epoch,
            "new_oracle_set_id": new_oracle_set_id,
            "certificate": certificate})).digest()


def sign_rotation(secret, digest):
    """Oracle-side helper (test keys in this repository)."""
    return _bip340.schnorr_sign(
        secret, digest, aux_rand=b"\x00" * 32).hex()


def _roster_of(tier_pubkeys, identity_pubkeys):
    """One roster in stored shape: hex keys, string ids, set id
    derived from the tier keys by the v3 construction."""
    return {"tier_pubkeys": {t: k.hex() if isinstance(k, bytes) else k
                             for t, k in sorted(tier_pubkeys.items())},
            "oracle_identity_pubkeys": {
                str(i): (k.hex() if isinstance(k, bytes) else k)
                for i, k in sorted(identity_pubkeys.items(),
                                   key=lambda kv: int(kv[0]))}}


def _set_id_of(roster):
    try:
        return tier_oracle_set_id_v3({
            t: bytes.fromhex(k)
            for t, k in roster["tier_pubkeys"].items()}).hex()
    except (ValueError, KeyError, TypeError) as exc:
        raise WiringRefused(f"tier keys name no v3 set: {exc}") from exc


class WiredRotationEngine(WiredExitsEngine):
    """The wired path whole, with a roster that can be replaced.

    Construction is the parents', plus ``rotation_rule``: ``None``
    (rotation absent, stated) or :data:`QUORUM_CONTINUITY`, pinned
    for the life of the store.  Which rule a real deployment should
    pin -- or whether any of the unbuilt alternatives should exist
    instead -- is the author's open decision; this class implements
    the mechanism and adopts nothing."""

    def __init__(self, *, rotation_rule=None, **kwargs):
        if rotation_rule not in (None, QUORUM_CONTINUITY):
            raise WiringRefused(
                f"rotation_rule {rotation_rule!r} is not a rule this "
                "code verifies; pin None or 'quorum_continuity', "
                "never a name with no checks behind it")
        self._rotation_rule = rotation_rule
        self._rotation = None       # born with the genesis pins
        super().__init__(**kwargs)

    # -- books --------------------------------------------------------------

    def _genesis_roster(self):
        return _roster_of(self._tier, self._oracles)

    def _books(self):
        if self._rotation is None:
            self._rotation = {
                "rule": self._rotation_rule,
                "rosters": {self.oracle_set_id: self._genesis_roster()},
                "cancelled_certificates": [], "log": []}
        return self._rotation

    @property
    def genesis_fingerprint(self):
        return self._fingerprint

    def rotation_state(self):
        issuance = self._ledger.issuance_state()
        return {"rule": self._rotation_rule,
                "current_oracle_set_id": self.oracle_set_id,
                "epoch": issuance["oracle_epoch"],
                "retired_oracle_set_ids":
                    issuance["retired_oracle_set_ids"],
                "pending_rotation": issuance["pending_rotation"],
                "rosters": copy.deepcopy(self._books()["rosters"]),
                "cancelled_certificates":
                    list(self._books()["cancelled_certificates"]),
                "timelock_blocks": ROTATION_TIMELOCK_BLOCKS,
                "emulation": "labelled emulation; no L2 chosen, the "
                             "rotation rule a deployment pins is the "
                             "author's open decision"}

    def state(self):
        state = super().state()
        state["rotation"] = self.rotation_state()
        return state

    def _adopt_roster(self, set_id):
        roster = self._books()["rosters"][set_id]
        self.oracle_set_id = set_id
        self._tier = {t: bytes.fromhex(k)
                      for t, k in roster["tier_pubkeys"].items()}
        self._oracles = {int(i): bytes.fromhex(k) for i, k in
                         roster["oracle_identity_pubkeys"].items()}

    # -- vaults keep their birth roster --------------------------------------

    def _check_settlement_price(self, record, settled_at):
        birth_set = self._ledger.vault_record(
            record["vault_id"])["oracle_set_id"]
        if birth_set not in self._books()["rosters"]:
            raise WiringRefused(
                "vault was born under a roster this system never "
                "pinned; its settlement prices under nobody")
        if birth_set == self.oracle_set_id:
            return super()._check_settlement_price(record, settled_at)
        # The parent check, whole, against the birth roster: copying
        # it here would let the two drift, so the current pointers
        # move for one call and always move back.
        current = self.oracle_set_id
        self._adopt_roster(birth_set)
        try:
            return super()._check_settlement_price(record, settled_at)
        finally:
            self._adopt_roster(current)

    # -- atomicity and persistence: one store, version 4 ----------------------

    def _atomic(self, apply):
        backup = (copy.deepcopy(self._books()), self.oracle_set_id,
                  copy.deepcopy(self._tier), copy.deepcopy(self._oracles))
        try:
            return super()._atomic(apply)
        except Exception:
            (self._rotation, self.oracle_set_id,
             self._tier, self._oracles) = backup
            raise

    def _save(self):
        if not self._path:
            return
        state = {"genesis_fingerprint": self._fingerprint,
                 "next_seq": self._next_seq, "registry": self._registry,
                 "ledger": self._ledger.to_dict(),
                 "bridge": self._bridge.state_dict(),
                 "exits": self._exits, "rotation": self._books()}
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
        genesis_set = self.oracle_set_id
        genesis_roster = self._genesis_roster()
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
        self._exits = state.get("exits") or engine_exits._empty_exits()
        self._check_bond_certificates()
        stored = state.get("rotation")
        if stored is None:
            # Versions 1 to 3: one genesis roster is what they had.
            # The rule the constructor pins now is pinned from the
            # upgrade on, and the version 4 store remembers it.
            stored = {"rule": self._rotation_rule,
                      "rosters": {genesis_set: genesis_roster},
                      "cancelled_certificates": [], "log": []}
        if stored.get("rule") != self._rotation_rule:
            raise WiringRefused(
                "the pinned rotation rule does not match this store; "
                "a rule changed under existing vaults is a new system")
        self._rotation = stored
        issuance = self._ledger.issuance_state()
        try:
            derived = self._replay_rotation_log(
                stored["log"], genesis_set, genesis_roster)
            birth_seqs = [r["seq"] for r in self._registry.values()]
            exit_seqs = [e["seq"] for e in self._exits["log"]]
            rotation_seqs = [e["seq"] for e in stored["log"]]
            exits = replay_exit_log(self._exits["log"],
                                    self._exits["locks"],
                                    self._fingerprint)
        except (KeyError, TypeError, BridgeError) as exc:
            raise WiringRefused(f"books do not re-derive: {exc}") from exc
        pending = issuance["pending_rotation"]
        halted = issuance["state"] == HALTED_ADJUDICATED_THEFT
        if not self._ledger.stake_coverage_state()["required"] or \
                derived["rosters"] != stored["rosters"] or \
                derived["cancelled_certificates"] != \
                stored["cancelled_certificates"] or \
                derived["current"] != issuance["oracle_set_id"] or \
                derived["epoch"] != issuance["oracle_epoch"] or \
                derived["retired"] != issuance["retired_oracle_set_ids"] or \
                (derived["pending"] !=
                 (pending["new_oracle_set_id"] if pending else None)
                 and not (halted and pending is None)) or \
                set(self._registry) != set(self._ledger.vault_ids()) or \
                set(self._registry) != set(self._bridge.mints) or \
                sorted(birth_seqs + exit_seqs + rotation_seqs) != \
                list(range(1, self._next_seq)) or any(
                    self._bridge.mints[v]["outpoint"] != r["outpoint"]
                    for v, r in self._registry.items()) or \
                any(self._exits[k] != v for k, v in exits.items()) or \
                not set(self._exits["settled_vaults"]) <= \
                set(self._registry) or any(
                    self._ledger.vault_record(v)["oracle_set_id"]
                    not in stored["rosters"] for v in self._registry):
            raise WiringRefused(
                "engine, bridge, sequence, exit books and rotation "
                "log disagree; refusing to start from five stories")
        self._adopt_roster(issuance["oracle_set_id"])

    # -- certificate verification, shared by records and replay ---------------

    def _check_successor(self, certificate, rosters):
        tier = certificate["new_tier_pubkeys"]
        identity = certificate["new_oracle_identity_pubkeys"]
        if not isinstance(tier, dict) or set(tier) != {"normal", "stress"} \
                or not isinstance(identity, dict) or \
                set(identity) != {str(i) for i in ORACLE_IDS} or \
                not all(_is_hex(k, 64)
                        for k in list(tier.values())
                        + list(identity.values())):
            raise WiringRefused(
                "a successor is the v3 tier keys and identity ids "
                "1..7, whole, 64 lowercase hex; a partial roster is "
                "a smaller set wearing the name")
        roster = _roster_of(tier, identity)
        set_id = _set_id_of(roster)
        keys = list(identity.values())
        if len(set(keys)) != len(keys):
            raise WiringRefused("successor identity keys are distinct; "
                                "one key twice is a smaller quorum")
        seen = {k for r in rosters.values()
                for k in list(r["tier_pubkeys"].values())
                + list(r["oracle_identity_pubkeys"].values())}
        judges = {k.hex() for s in self._shards.values()
                  for k in s["judge_pubkeys"].values()}
        if set(keys) & (seen | judges) or \
                set(tier.values()) & (seen | judges | set(keys)):
            raise WiringRefused(
                "successor keys are fresh: no key of any roster this "
                "system pinned, and no judge key, rides into the new "
                "set -- a retired or compromised key stays retired")
        if set_id in rosters:
            raise WiringRefused("successor set is already pinned here; "
                                "retired sets never come back")
        return set_id, roster

    @staticmethod
    def _check_signatures(signatures, keys, digest, need, what):
        if not isinstance(signatures, dict) or \
                not set(signatures) <= {str(i) for i in ORACLE_IDS} or \
                len(signatures) < need:
            raise WiringRefused(
                f"{what} takes at least {need} of the 7 pinned keys, "
                f"named by id; got {sorted(signatures) if isinstance(signatures, dict) else signatures!r}")
        for oracle_id, sig in signatures.items():
            if not _is_hex(sig, 128) or not _bip340.schnorr_verify(
                    bytes.fromhex(keys[oracle_id]), digest,
                    bytes.fromhex(sig)):
                raise WiringRefused(
                    f"oracle {oracle_id} did not sign this {what}; a "
                    "forged, replayed or wrong-roster signature "
                    "authorises nothing")

    def _verify_certificate(self, record, current, epoch, rosters,
                            cancelled):
        if record["genesis_fingerprint"] != self._fingerprint or \
                record["from_oracle_set_id"] != current or \
                record["epoch"] != epoch:
            raise WiringRefused(
                "certificate does not bind this genesis, the current "
                "set and the current epoch; another system's, another "
                "epoch's or a replayed certificate rotates nothing")
        if not _is_hex(record["audit_note_id"], 64) or \
                not _is_int(record["effective_block"]) or \
                record["effective_block"] < 0:
            raise WiringRefused(
                "the fresh audit note is named by its 64-hex hash "
                "inside the signed bytes, and the effective block is "
                "a height; neither is optional")
        digest = certificate_digest(record)
        if digest.hex() in cancelled:
            raise WiringRefused(
                "this certificate was cancelled and its digest is "
                "burned; the same roster returns only under fresh "
                "signatures, never by re-presenting the old ones")
        set_id, roster = self._check_successor(record, rosters)
        self._check_signatures(
            record["continuity_signatures"],
            rosters[current]["oracle_identity_pubkeys"], digest,
            CONTINUITY_THRESHOLD, "rotation certificate")
        acceptances = record["successor_acceptances"]
        if not isinstance(acceptances, dict) or \
                set(acceptances) != {str(i) for i in ORACLE_IDS}:
            raise WiringRefused(
                "every successor key accepts, all seven: a roster "
                "of keys nobody holds is a failed set announced in "
                "advance")
        self._check_signatures(acceptances,
                               roster["oracle_identity_pubkeys"], digest,
                               len(ORACLE_IDS), "rotation certificate")
        return set_id, roster, digest.hex()

    def _replay_rotation_log(self, log, genesis_set, genesis_roster):
        """Re-derive the rosters from the log alone, signatures and
        timelock included.  A hand-edited key, height or epoch fails
        here, exactly as a hand-edited satoshi fails the exit log."""
        rosters = {genesis_set: genesis_roster}
        current, epoch, retired, cancelled = genesis_set, 0, [], []
        pending = None          # (set_id, certificate, digest, height)
        for entry in log:
            kind = entry["kind"]
            if kind == "rotation_announce":
                if pending is not None:
                    raise WiringRefused("rotation log announces twice")
                set_id, roster, digest = self._verify_certificate(
                    entry["record"], current, epoch, rosters, cancelled)
                if set_id != entry["new_oracle_set_id"] or \
                        digest != entry["certificate"] or \
                        entry["record"]["effective_block"] < \
                        entry["announced_block"] + \
                        ROTATION_TIMELOCK_BLOCKS:
                    raise WiringRefused(
                        "rotation log announcement does not re-derive, "
                        "or its timelock was never whole")
                rosters[set_id] = roster
                pending = (set_id, entry["record"], digest,
                           entry["announced_block"])
            elif kind in ("rotation_cancel", "rotation_activate"):
                if pending is None or \
                        entry["new_oracle_set_id"] != pending[0]:
                    raise WiringRefused(
                        f"rotation log {kind} names no pending rotation")
                effective = pending[1]["effective_block"]
                if kind == "rotation_cancel":
                    if entry["block_height"] >= effective:
                        raise WiringRefused(
                            "rotation log cancels at or after the "
                            "effective block")
                    self._check_signatures(
                        entry["continuity_signatures"],
                        rosters[current]["oracle_identity_pubkeys"],
                        cancel_digest(self._fingerprint, current, epoch,
                                      pending[0], pending[2]),
                        CONTINUITY_THRESHOLD, "rotation cancellation")
                    del rosters[pending[0]]
                    cancelled.append(pending[2])
                else:
                    if entry["block_height"] < effective:
                        raise WiringRefused(
                            "rotation log activates inside the timelock")
                    retired.append(current)
                    current, epoch = pending[0], epoch + 1
                pending = None
            else:
                raise WiringRefused(f"unknown rotation log kind {kind!r}")
        return {"rosters": rosters, "current": current, "epoch": epoch,
                "retired": retired, "cancelled_certificates": cancelled,
                "pending": pending[0] if pending else None}

    # -- the three records ------------------------------------------------------

    def _tip(self, l1_blocks):
        # No mempool snapshot, deliberately (EXIT_MEMPOOL_DECISION.md):
        # rotation rests on no coin, only on the live tip height, and
        # gating it on the escrow's mempool would let a guard spend
        # hold a cancellation hostage until its timelock ran out.
        blocks = self._canonical(l1_blocks, None)
        return blocks[-1]["header"]["height"]

    def _require_rule(self):
        if self._rotation_rule != QUORUM_CONTINUITY:
            raise WiringRefused(
                "no rotation rule is pinned on this system, so "
                "nothing rotates it; which rule a deployment pins "
                "is the author's open decision, and absent is stated")

    def _event_seq(self):
        return self._ledger.issuance_state()["next_event_seq"]

    def announce_rotation(self, record, l1_blocks):
        """Pin a successor whole, a verified timelock ahead.  Nothing
        that issues changes: the outgoing set keeps its state, healthy
        or failed, and every exit stays open for the whole window."""
        self._require_rule()
        self._check_seq(record, "rotation_announce", _ANNOUNCE_FIELDS)
        tip = self._tip(l1_blocks)

        def apply():
            books = self._books()
            issuance = self._ledger.issuance_state()
            set_id, roster, digest = self._verify_certificate(
                record, self.oracle_set_id, issuance["oracle_epoch"],
                books["rosters"], books["cancelled_certificates"])
            # The engine's machine, on the verified height: one
            # pending rotation, the whole timelock, no retired id,
            # no transition of a halted system.
            self._ledger.announce_oracle_rotation(
                set_id, record["audit_note_id"], tip,
                record["effective_block"],
                f"rotation-certificate:{digest}", self._event_seq())
            books["rosters"][set_id] = roster
            books["log"].append({
                "seq": record["seq"], "kind": "rotation_announce",
                "announced_block": tip, "new_oracle_set_id": set_id,
                "certificate": digest,
                "record": {k: copy.deepcopy(record[k])
                           for k in _ANNOUNCE_FIELDS
                           - {"version", "kind", "seq"}}})
            return {"kind": "rotation_announce", "seq": record["seq"],
                    "from_oracle_set_id": self.oracle_set_id,
                    "new_oracle_set_id": set_id, "announced_block": tip,
                    "effective_block": record["effective_block"],
                    "certificate": digest,
                    "emulation": "announced in labelled emulation; "
                                 "the audit note is a hash, unread, "
                                 "and exits stay open all timelock"}
        return self._atomic(apply)

    def _pending(self, record):
        pending = self._ledger.issuance_state()["pending_rotation"]
        if pending is None or \
                record["new_oracle_set_id"] != pending["new_oracle_set_id"]:
            raise WiringRefused(
                "no such rotation is pending; the timelock announced "
                "one set and no other set rides it")
        announced = [e for e in self._books()["log"]
                     if e["kind"] == "rotation_announce"
                     and e["new_oracle_set_id"] ==
                     pending["new_oracle_set_id"]][-1]
        return pending, announced

    def cancel_rotation(self, record, l1_blocks):
        """The continuity quorum withdraws its own certificate, only
        before the effective block; the digest burns for good."""
        self._require_rule()
        self._check_seq(record, "rotation_cancel", _CANCEL_FIELDS)
        tip = self._tip(l1_blocks)

        def apply():
            books = self._books()
            pending, announced = self._pending(record)
            issuance = self._ledger.issuance_state()
            self._check_signatures(
                record["continuity_signatures"],
                books["rosters"][self.oracle_set_id]
                ["oracle_identity_pubkeys"],
                cancel_digest(self._fingerprint, self.oracle_set_id,
                              issuance["oracle_epoch"],
                              pending["new_oracle_set_id"],
                              announced["certificate"]),
                CONTINUITY_THRESHOLD, "rotation cancellation")
            self._ledger.cancel_oracle_rotation(
                pending["new_oracle_set_id"], tip,
                f"rotation-cancel:{announced['certificate']}",
                self._event_seq())
            del books["rosters"][pending["new_oracle_set_id"]]
            books["cancelled_certificates"].append(
                announced["certificate"])
            books["log"].append({
                "seq": record["seq"], "kind": "rotation_cancel",
                "block_height": tip,
                "new_oracle_set_id": pending["new_oracle_set_id"],
                "continuity_signatures":
                    copy.deepcopy(record["continuity_signatures"])})
            return {"kind": "rotation_cancel", "seq": record["seq"],
                    "new_oracle_set_id": pending["new_oracle_set_id"],
                    "block_height": tip,
                    "certificate_burned": announced["certificate"]}
        return self._atomic(apply)

    def activate_rotation(self, record, l1_blocks):
        """Switch the one current roster, at or after the effective
        block.  Permissionless: the announced certificate and the
        verified height are the whole authority.  No balance, vault,
        escrow, reservation, nonce or nullifier moves."""
        self._require_rule()
        self._check_seq(record, "rotation_activate", _ACTIVATE_FIELDS)
        tip = self._tip(l1_blocks)

        def apply():
            books = self._books()
            pending, announced = self._pending(record)
            outgoing = self.oracle_set_id
            self._ledger.activate_oracle_rotation(
                pending["new_oracle_set_id"], tip,
                f"rotation-certificate:{announced['certificate']}",
                self._event_seq())
            self._adopt_roster(pending["new_oracle_set_id"])
            books["log"].append({
                "seq": record["seq"], "kind": "rotation_activate",
                "block_height": tip,
                "new_oracle_set_id": pending["new_oracle_set_id"]})
            return {"kind": "rotation_activate", "seq": record["seq"],
                    "from_oracle_set_id": outgoing,
                    "new_oracle_set_id": self.oracle_set_id,
                    "epoch": self._ledger.issuance_state()
                    ["oracle_epoch"],
                    "block_height": tip,
                    "emulation": "one current roster issues; vaults "
                                 "keep their birth roster, exits and "
                                 "nullifiers are untouched"}
        return self._atomic(apply)

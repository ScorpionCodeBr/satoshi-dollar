"""Bridge exits against engine balances: escrow, burns, forced exit.

Items 6 and 7 of AUDIT_REMEDIATION_2026-12-17.md, the exit half.
``engine_wiring.py`` wired births into the mandatory emulated path --
a verified lock, a re-derived Round 0 price, a consenting shard, one
strict sequence -- and stated plainly what it had not done: "escrow,
burns and forced exit against engine balances" stayed in the engine's
attested paths (``record_l1_settlement_without_roll`` took cent legs
and a proof id a caller typed; ``redeem_escrow`` burned against
whatever those books said) and in the Phase 1 bridge's own balances,
which the wired path deliberately keeps empty so one lock is never
two supplies.  A holder in the mandatory path could be born and
could not leave.  This module is the leaving.

It is a subclass, not an edit: ``engine_wiring.py`` and ``bridge.py``
are untouched, and so is the engine.  What the engine does not expose
is adapted here and named: it has no sats pool (its escrow books are
cents), no holder signatures, no per-account nonces, and no
reservation for a locked exit, so those books live in this module,
persisted in the same atomic store as bridge, engine, sequence and
registry (store version 2; a version 1 births-only store loads and
gains empty exit books, because that is what it honestly had).
Exit records take the SAME sequence as births -- one order for the
whole system, not a second stream a presenter could interleave at
will -- which is why the load cross-checks here re-derive the
partition of sequence numbers between births and exits instead of
the parent's births-only contiguity.

Rollup-agnostic, exactly as the rest of this directory.  No L2, no
wrapped-BTC design and no vendor is chosen or presupposed; that
direction is the author's undecided decision, untouched here.  The
carrier is still a sequence number and the emulated L1; choosing a
real L2 replaces the carrier and the finality rule, and must not
replace these checks.

The three exits, fail-closed
-----------------------------
1. **Escrow, only from the vault's own lock.** A sequenced escrow
   record presents an L1 transaction whose single input is the
   vault's verified lock outpoint -- settlement spends the vault, it
   is not a deposit beside a still-live lock, and no extra input can
   inflate it -- with the bridge's escrow commitment binding vault
   and obligation, the obligation equal to the engine's remaining
   notional to the cent, six confirmations, the escrow output
   unspent, and at most one further output, the hedge-provider leg
   committing to the same vault.  Satoshis are read from the
   outputs, never typed; outputs plus the named L1 fee difference
   are the collateral exactly.  The record carries the signed Round
   0 ``settlement`` proposals and quorum certificate, re-derived
   under the pinned roster and the existing coherence band, fresh at
   the settlement block -- not at presentation, so booking a
   settlement long after it happened on L1 still works, which is
   liveness a holder needs and a birth must not have.  The price is
   what turns verified satoshis into the engine's cent books without
   inventing them: the holder leg is floored at that price and
   capped at the remaining notional, an escrow above par at that
   price is refused (the design caps the holder leg at par; more is
   the hedge provider's coins wearing escrow's name), and any
   shortfall enters the engine's socialised loss pool through its
   own ``record_l1_settlement_without_roll``, unchanged.  One
   booking per vault and per outpoint, permanently: replay, restart
   and re-inclusion of the same transaction after a reorganisation
   all refuse.  No issuance state is consulted: a breaker, a failed
   set or a terminal theft halt stops births, and none of them is
   allowed to strand a settlement that already happened on L1.

2. **Burns, signed, against the engine's balances.** A burn record
   is one batch of holder claims, each BIP 340-signed by the account
   key over the sequence, account, nonce, cents and destination, so
   a presenter cannot move a claim to another batch, another
   destination or another amount, and nobody burns another account.
   Nonces are sequential per account across burns and exit locks;
   the (account, nonce) nullifier is permanent, so two different
   claims signed with one nonce are paid once.  The engine debits
   the real balance and charges its own redeem fee; a burn above
   the balance, above the unreserved escrow obligation, or against
   an escrow outpoint since spent on L1 is refused whole.  The pool
   pays on the NET cents -- the fee SATD still exists in the fund
   and pools, so its backing stays in escrow and the pool's claim
   cents fall only by what was paid for -- one snapshot per batch,
   the entitled pool floored so rounding remainder stays with those
   who have not redeemed, largest remainder inside the batch with a
   deterministic tie-break, claims applied in nullifier order so
   presentation order changes no book.  Redeeming first is never an
   advantage; conservation is exact in satoshis and in cents, and
   the residual is named: escrow sats against the claim cents of
   holders who have not left, fee accounts included.

3. **Forced exit, locked and reserved.** A holder signs an exit
   lock binding the current canonical L1 tip; the SATD moves in the
   engine to a lock account in the same step, and the amount is
   RESERVED against the escrow obligation, so later burns cannot
   consume the obligation a locked holder is waiting on -- the
   engine has no such reservation, which is why it is a book here.
   An anchor transaction committing to that exact lock and a
   request transaction committing to it must both be included on L1
   after the lock's tip, the request at or after the anchor, and
   after 1,008 L1 blocks from the request anyone can execute: the
   locked SATD burns through the engine at the same fee, the payout
   is the same pro-rata pool share a burn would get, so a forced
   exit is neither a fee dodge nor a loss dodge nor a queue jump.
   Before the window, twice, for another lock, or with a request
   that predates the lock: refused.  There is no cancel in this
   slice; a lock is a decision, stated below.

Exits stay open under every stop.  Nothing here reads the issuance
machine except to report it: the section 5.4 breaker, a failed
oracle set and the terminal adjudicated-theft halt all stop births
in the parent class, and escrow booking, burns and forced exit are
tested working under each of them.  That asymmetry -- a stop can
only stop births, never trap money -- is the point of the machine,
and this module is where it is finally exercised from the exit side.
Burns and forced exit need no price and no oracle at all: the pool
is satoshis against claim cents, and a dead oracle set cannot freeze
it.  Only escrow booking prices anything, with evidence that was
fresh when L1 settled, because a real settlement could not have
happened without that attestation either.

A refused record consumes no sequence number, no nonce and no
nullifier, and moves no balance: canonical-chain adoption happens
first, as a node would, and everything after it is all-or-nothing
across bridge, engine, sequence, registry and exit books, persisted
in the same step when a path was given.  On load, the exit log is
replayed against the pool -- every batch's payouts re-derived from
the snapshot it was paid from -- and the derived books must equal
the stored ones, or the store is refused, never repaired.

Limits, kept declared
---------------------
- **Funded escrow only.** Exits pay from settlements that happened
  on L1.  A direct redeem against a live vault, compelling L1
  settlement of a live vault, and the engine's FIFO forced
  redemption against live vaults are NOT wired here: an exit with no
  escrow behind it stays a claim, not money, and a holder whose
  vaults never settle has, in this emulation, no exit yet.  Signed
  transfers between holders are likewise not wired (signed intents
  are a separate layer); accounts here are mint recipients.
- **The settlement split is bounded, not re-derived.** Tag scripts
  cannot enforce a CET: this module requires the lock spent whole,
  the holder leg at or below par at the re-derived price, one
  hedge-provider leg and exact conservation, but an escrow smaller
  than the design's split -- guards who settled badly or stole part
  -- books at what is actually there, with the shortfall in the
  loss pool, rather than refusing holders the remainder.  The
  guarded vault's pre-signed outcomes are proved in regtest
  elsewhere; the buffer's own split is not enforced here.
- **Custody is open, unchanged.** A payout is a verified
  instruction; moving escrow coins still takes the guard threshold,
  and an escrow outpoint spent on L1 before payout refuses the
  batch instead of issuing an unbacked instruction.  Fee accounts
  (fund, keeper and oracle pools) hold SATD no key signs for here,
  so their claim cents and the sats behind them stay in the pool;
  sweeping them is not wired.  Dust is real: a claim whose floored
  share is zero satoshis pays zero, and the remainder stays pooled.
- **Censorship and ordering are open, unchanged.** A sequence
  number in a Python object is not chain ordering; whoever presents
  records chooses the order they are offered in, a record never
  offered is not solved, and the forced-exit lock itself can be
  censored before it exists -- this is the lock, reservation and
  window half, not censorship resistance.  A presenter who withholds
  newer L1 blocks can also make a lock's tip older than the real
  chain; the window is still 1,008 L1 blocks from a request that
  commits to the lock, and the payout is the burn payout, but
  operator visibility during the window is not proved here.
- **Pooling has a stated edge.** One pool socialises every booked
  settlement among the claim cents outstanding when a batch pays;
  a holder who left before an underfunded settlement was booked did
  not bear it, because it was not yet known.  The engine's cent
  loss pool and the sats pool are two views of one shortfall and
  are never both deducted from one payout: cents book the loss,
  satoshis pay what is there.
- Emulation is not a rollup and not Bitcoin: eight-bit proof of
  work, tag scripts, unsigned inputs, miner-claimed timestamps, no
  data availability, no validity or fraud proof, no sequencer, no
  L1 inbox.  A deep reorg can still un-back an escrow (Bitcoin's
  own finality limit); the nullifiers still refuse a second
  booking, and a payout against an outpoint the canonical chain no
  longer holds unspent is refused.  The stress window and tier are
  not wired; a crash settlement prices at the normal window or
  waits.  Persistence rollback un-burns everything, as in every
  store here; no external monotonic witness exists.  Rotation to a
  new pinned roster is still not built, so escrow evidence is the
  pinned set's or nothing.

No real money, no mainnet, no deploy, no token.  Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import engine_wiring  # noqa: E402  (also puts engine/frost/keeper on path)
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402
from bridge import (ESCROW_SCRIPT, FORCED_EXIT_WINDOW_BLOCKS,  # noqa: E402
                    L1_CONFIRMATIONS, BridgeError, allocate_pro_rata,
                    escrow_commitment, exit_request_commitment)
from chains import ChainError, L1Chain, canonical, decode_tx, item_id  # noqa: E402
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "satd_bip340", os.path.join(_HERE, "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

VERSION = 2
HP_LEG_SCRIPT = "satd-hp-leg-v2"
EXIT_LOCK_ACCOUNT = "wired:exit-lock"
SATS_PER_BTC = 100_000_000
MAX_CLAIMS_PER_BATCH = 256
_HEX = frozenset("0123456789abcdef")
_ESCROW_FIELDS = {"version", "kind", "seq", "vault_id",
                  "obligation_cents", "outpoint", "price_cents_per_btc",
                  "session_id", "evidence_root", "twap_start", "twap_end",
                  "proposals", "acceptances"}
_CLAIM_FIELDS = {"account", "nonce", "cents", "destination", "sig"}
_LOCK_FIELDS = {"version", "kind", "seq", "account", "nonce", "cents",
                "destination", "l1_tip_height", "l1_tip_hash", "sig"}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in _HEX for c in value))


def _check_destination(value):
    if not isinstance(value, str) or not value or len(value) > 128 \
            or value.strip() != value \
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise WiringRefused(f"destination {value!r} is not a plain id")
    return value


def hp_leg_commitment(vault_id):
    return hashlib.sha256(
        b"satd-wired-hp-leg-v1\x00" + canonical(
            {"vault_id": vault_id})).hexdigest()


def exit_anchor_commitment(lock_id):
    """The L1 anchor for one applied exit lock.  The Phase 1 bridge
    anchors an issuance header; this path has no issuance chain, so
    the anchor commits to the lock record itself, and the lock's own
    signed L1 tip is what a pre-made anchor cannot predate."""
    return hashlib.sha256(
        b"satd-wired-exit-anchor-v1\x00" + canonical(
            {"lock_record": lock_id})).hexdigest()


def claim_digest(kind, seq, claim):
    body = {"kind": kind, "seq": seq, "account": claim["account"],
            "nonce": claim["nonce"], "cents": claim["cents"],
            "destination": claim["destination"]}
    if kind == "exit_lock":
        body["l1_tip_height"] = claim["l1_tip_height"]
        body["l1_tip_hash"] = claim["l1_tip_hash"]
    return hashlib.sha256(
        b"satd-wired-exit-claim-v1\x00" + canonical(body)).digest()


def sign_claim(secret, kind, seq, claim):
    """Holder-side helper (test keys in this repository)."""
    claim = dict(claim)
    claim["sig"] = _bip340.schnorr_sign(
        secret, claim_digest(kind, seq, claim), aux_rand=b"\x00" * 32).hex()
    return claim


def _empty_exits():
    return {"pool_sats": 0, "pool_claim_cents": 0, "reserved_cents": 0,
            "escrow_outpoints": [], "settled_vaults": [],
            "paid_nullifiers": [], "nonces": {}, "locks": {}, "log": []}


def replay_exit_log(log, locks):
    """Re-derive the exit books from the log alone.

    Every batch's payouts are recomputed from the pool snapshot the
    log says they were paid from; a hand-edited satoshi, fee or
    order fails here.  Returns the derived books, or raises
    :class:`WiringRefused` naming the disagreement."""
    pool_sats = pool_claims = 0
    outpoints, settled, paid, nonces = [], [], [], {}
    for entry in log:
        kind = entry["kind"]
        if kind == "escrow":
            if entry["outpoint"] in outpoints or \
                    entry["vault_id"] in settled:
                raise WiringRefused("exit log books one escrow twice")
            outpoints.append(entry["outpoint"])
            settled.append(entry["vault_id"])
            pool_sats += entry["sats"]
            pool_claims += entry["obligation_cents"]
        elif kind in ("burn", "forced_exit"):
            payouts = entry["payouts"]
            shares = allocate_pro_rata(
                pool_sats, pool_claims,
                [(p["nullifier"], p["net_cents"]) for p in payouts]) \
                if payouts else {}
            for p in payouts:
                if p["nullifier"] in paid:
                    raise WiringRefused("exit log pays one nullifier twice")
                if shares.get(p["nullifier"]) != p["sats"] or \
                        p["cents"] - p["fee_cents"] != p["net_cents"]:
                    raise WiringRefused(
                        "exit log payout does not re-derive from the "
                        "pool snapshot it was paid from")
                paid.append(p["nullifier"])
            pool_sats -= sum(p["sats"] for p in payouts)
            pool_claims -= sum(p["net_cents"] for p in payouts)
            if kind == "burn":
                for p in payouts:
                    if nonces.get(p["account"], 0) != p["nonce"]:
                        raise WiringRefused("exit log nonces skip or repeat")
                    nonces[p["account"]] = p["nonce"] + 1
        elif kind == "exit_lock":
            if nonces.get(entry["account"], 0) != entry["nonce"]:
                raise WiringRefused("exit log nonces skip or repeat")
            nonces[entry["account"]] = entry["nonce"] + 1
        else:
            raise WiringRefused(f"unknown exit log kind {kind!r}")
        if pool_sats < 0 or pool_claims < 0:
            raise WiringRefused("exit log pays out of an empty pool")
    reserved = sum(lock["cents"] for lock in locks.values()
                   if lock["state"] == "locked")
    return {"pool_sats": pool_sats, "pool_claim_cents": pool_claims,
            "reserved_cents": reserved,
            "escrow_outpoints": sorted(outpoints),
            "settled_vaults": sorted(settled),
            "paid_nullifiers": sorted(paid), "nonces": nonces}


class WiredExitsEngine(WiredBridgeEngine):
    """The wired path whole: covered births in, verified exits out.

    Construction is the parent's, unchanged -- the pinned genesis is
    the whole trust pin and none of it is optional.  Births are the
    parent's methods; exits are :meth:`fund_escrow`, :meth:`burn`,
    :meth:`lock_exit` and :meth:`execute_forced_exit`, each one
    sequenced record in the same order as the births."""

    def __init__(self, **kwargs):
        self._exits = _empty_exits()
        super().__init__(**kwargs)

    # -- views ------------------------------------------------------------

    def exit_state(self):
        return copy.deepcopy(self._exits)

    def state(self):
        state = super().state()
        state["exits"] = self.exit_state()
        return state

    # -- persistence: one store, version 2 --------------------------------

    def _save(self):
        if not self._path:
            return
        state = {"genesis_fingerprint": self._fingerprint,
                 "next_seq": self._next_seq, "registry": self._registry,
                 "ledger": self._ledger.to_dict(),
                 "bridge": self._bridge.state_dict(),
                 "exits": self._exits}
        envelope = {"format": engine_wiring.FORMAT, "version": VERSION,
                    "state": state,
                    "checksum": hashlib.sha256(canonical(state)).hexdigest()}
        tmp = self._path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(canonical(envelope))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)

    def _load(self):
        with open(self._path, "rb") as fh:
            envelope = json.loads(fh.read())
        if not isinstance(envelope, dict) or \
                envelope.get("format") != engine_wiring.FORMAT or \
                envelope.get("version") not in (1, VERSION):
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
                                      self._exits["locks"])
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

    # -- shared checks ------------------------------------------------------

    def _check_seq(self, record, kind, fields):
        if not isinstance(record, dict) or set(record) != fields:
            raise WiringRefused(f"a {kind} record has exactly the "
                                "wired fields, no more, no less")
        if record["version"] != 1 or record["kind"] != kind:
            raise WiringRefused(f"record is not a version 1 {kind}")
        if not _is_int(record["seq"]) or record["seq"] != self._next_seq:
            raise WiringRefused(
                f"record seq {record['seq']!r} is not the next sequence "
                f"{self._next_seq}: gaps, replays and reordering are "
                "refused, and a refusal consumes no sequence number")

    def _atomic(self, apply):
        backup = (copy.deepcopy(self._bridge), copy.deepcopy(self._ledger),
                  self._next_seq, copy.deepcopy(self._registry),
                  copy.deepcopy(self._exits))
        try:
            result = apply()
            self._next_seq += 1
            self._save()
            return result
        except Exception as exc:
            (self._bridge, self._ledger, self._next_seq, self._registry,
             self._exits) = backup
            if isinstance(exc, WiringRefused):
                raise
            if isinstance(exc, (TokenLedgerError, BridgeError, ChainError)):
                raise WiringRefused(str(exc)) from exc
            raise

    def _canonical(self, l1_blocks):
        # The bridge is the L1 node; same-package private, on purpose,
        # so exits and births can never follow different chains.
        try:
            return self._bridge._canonical_l1(l1_blocks)
        except (BridgeError, ChainError) as exc:
            raise WiringRefused(f"L1 chain refused: {exc}") from exc

    def _escrow_still_there(self, l1_blocks):
        utxos = L1Chain.utxo_set(l1_blocks)
        for outpoint in self._exits["escrow_outpoints"]:
            txid, vout = outpoint.rsplit(":", 1)
            if (txid, int(vout)) not in utxos:
                raise WiringRefused(
                    f"escrow outpoint {outpoint} is no longer unspent "
                    "on the canonical L1; an instruction against coins "
                    "that are not there is refused, not issued")

    def _check_claim(self, kind, seq, claim):
        if not _is_hex(claim.get("account"), 64):
            raise WiringRefused("claim account must be an x-only key, "
                                "64 lowercase hex")
        if not _is_int(claim["nonce"]) or claim["nonce"] < 0 or \
                not _is_int(claim["cents"]) or claim["cents"] <= 0:
            raise WiringRefused("claim nonce and cents are integers, "
                                "cents positive")
        _check_destination(claim["destination"])
        nullifier = f"{claim['account']}:{claim['nonce']}"
        if nullifier in self._exits["paid_nullifiers"]:
            raise WiringRefused("claim already paid (nullifier)")
        if claim["nonce"] != self._exits["nonces"].get(claim["account"], 0):
            raise WiringRefused(
                "nonce is not the next expected nonce: a replayed, "
                "skipped or second claim under one nonce pays nobody")
        if not _is_hex(claim["sig"], 128) or not _bip340.schnorr_verify(
                bytes.fromhex(claim["account"]),
                claim_digest(kind, seq, claim), bytes.fromhex(claim["sig"])):
            raise WiringRefused(
                "the account key did not sign this claim; nobody "
                "burns, locks or redirects another account")
        return nullifier

    def _pay_pool(self, claims):
        """Pay signed claims from one pool snapshot, engine first.

        ``claims`` are (nullifier, engine_account, record_claim) with
        the SATD still in ``engine_account``.  The engine debits and
        charges its fee per claim in nullifier order; the pool then
        pays the net cents pro-rata.  Returns the instructions."""
        exits = self._exits
        if exits["pool_claim_cents"] <= 0:
            raise WiringRefused("no funded escrow behind this claim")
        booked = []
        for nullifier, engine_account, claim in sorted(claims):
            result = self._ledger.redeem_escrow(engine_account,
                                                claim["cents"])
            booked.append((nullifier, claim, result))
        shares = allocate_pro_rata(
            exits["pool_sats"], exits["pool_claim_cents"],
            [(n, c["cents"] - r["fee_cents"]) for n, c, r in booked])
        instructions = []
        for nullifier, claim, result in booked:
            instructions.append({
                "nullifier": nullifier, "account": claim["account"],
                "nonce": claim["nonce"], "cents": claim["cents"],
                "fee_cents": result["fee_cents"],
                "net_cents": claim["cents"] - result["fee_cents"],
                "global_loss_cents": result["global_loss_cents"],
                "sats": shares[nullifier],
                "destination": claim["destination"],
                "custody": "verified instruction only; moving escrow "
                           "coins still takes the guard threshold"})
        exits["pool_sats"] -= sum(p["sats"] for p in instructions)
        exits["pool_claim_cents"] -= sum(p["net_cents"]
                                         for p in instructions)
        exits["paid_nullifiers"] = sorted(
            exits["paid_nullifiers"] + [p["nullifier"]
                                        for p in instructions])
        return instructions

    # -- escrow in ----------------------------------------------------------

    def _check_settlement_price(self, record, settled_at):
        start, end = record["twap_start"], record["twap_end"]
        if not _is_int(start) or not _is_int(end) or \
                end - start != engine_wiring.TWAP_WINDOW_SECONDS or \
                start % 60 or end % 60 or start < 0:
            raise WiringRefused(
                "the wired settlement price is the aligned normal "
                "TWAP; the stress window is not wired")
        if end > settled_at or \
                settled_at - end > engine_wiring.FRESH_AT_FUNDING_SECONDS:
            raise WiringRefused(
                f"price window ended at {end}, L1 settled at "
                f"{settled_at}: stale or future at settlement, and a "
                "stale price books a loss that is not the loss")
        session = price_consensus.session_id_for(
            oracle_set_id=self.oracle_set_id, vault_id=record["vault_id"],
            attestation_type="settlement", tier="normal",
            twap_start=start, twap_end=end)
        if record["session_id"] != session:
            raise WiringRefused("session does not bind this set, vault, "
                                "settlement and window")
        try:
            result = price_consensus.select_consensus(
                record["proposals"], session_id=session, twap_start=start,
                twap_end=end, identity_pubkeys=self._oracles,
                threshold=engine_wiring.ORACLE_THRESHOLD)
            price_consensus.verify_quorum_certificate(
                record["acceptances"], result=result,
                identity_pubkeys=self._oracles,
                threshold=engine_wiring.ORACLE_THRESHOLD)
        except ValueError as exc:
            raise WiringRefused(f"no Round 0 settlement price: {exc}") \
                from exc
        if result.price_usd_cents != record["price_cents_per_btc"] or \
                result.evidence_root != record["evidence_root"]:
            raise WiringRefused(
                "record price or evidence root is not the one the "
                "signed proposals re-derive; the presenter does not "
                "get to type the number")
        if len(result.sources) < engine_wiring.MIN_COMMON_SOURCES or \
                set(result.sources) - threshold_policy.KNOWN_SOURCES:
            raise WiringRefused("quorum shares too few known venues; "
                                "there is no settlement price")
        return result

    def fund_escrow(self, record, l1_blocks, proof):
        """Book one vault's L1 settlement into escrow, whole."""
        self._check_seq(record, "escrow", _ESCROW_FIELDS)
        for field in ("vault_id", "session_id", "evidence_root"):
            if not _is_hex(record[field], 64):
                raise WiringRefused(f"{field} must be 64 lowercase hex")
        if not _is_int(record["obligation_cents"]) or \
                not _is_int(record["price_cents_per_btc"]) or \
                record["price_cents_per_btc"] <= 0 or \
                not isinstance(record["proposals"], list) or \
                not isinstance(record["acceptances"], list) or \
                len(record["proposals"]) > 28 or \
                len(record["acceptances"]) > 14:
            raise WiringRefused("escrow amounts are integers and the "
                                "evidence is an honest roster's size")
        l1_blocks = self._canonical(l1_blocks)

        def apply():
            vault_id = record["vault_id"]
            birth = self._registry.get(vault_id)
            if birth is None:
                raise WiringRefused("escrow for a vault never born in "
                                    "this path")
            if vault_id in self._exits["settled_vaults"]:
                raise WiringRefused("vault escrow already booked "
                                    "(nullifier)")
            vault = self._ledger.vault_record(vault_id)
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            if vault["state"] not in ("ACTIVE", "DEFAULTED") or \
                    record["obligation_cents"] != remaining:
                raise WiringRefused(
                    f"obligation {record['obligation_cents']} is not the "
                    f"engine's remaining notional {remaining} of an open "
                    "vault; the books, not the presenter, say what is owed")
            raw, height, _ = self._bridge.l1.verify_inclusion(
                l1_blocks, proof, L1_CONFIRMATIONS)
            tx, txid = decode_tx(raw), item_id(raw)
            outpoint = f"{txid}:0"
            if record["outpoint"] != outpoint:
                raise WiringRefused("record outpoint is not the verified "
                                    "escrow outpoint")
            if outpoint in self._exits["escrow_outpoints"]:
                raise WiringRefused("escrow outpoint already booked "
                                    "(nullifier)")
            if tx["kind"] != "escrow" or \
                    [f"{t}:{v}" for t, v in tx["inputs"]] != \
                    [birth["outpoint"]]:
                raise WiringRefused(
                    "settlement spends the vault's verified lock, whole "
                    "and alone: a deposit beside a live lock, or extra "
                    "inputs inflating the escrow, is not a settlement")
            if len(tx["outputs"]) not in (1, 2):
                raise WiringRefused("a settlement is the holder leg and "
                                    "at most the hedge-provider leg")
            out = tx["outputs"][0]
            if out["script"] != ESCROW_SCRIPT or out["commitment"] != \
                    escrow_commitment(vault_id, remaining):
                raise WiringRefused("escrow claim does not match the "
                                    "commitment")
            hp_sats = 0
            if len(tx["outputs"]) == 2:
                leg = tx["outputs"][1]
                if leg["script"] != HP_LEG_SCRIPT or \
                        leg["commitment"] != hp_leg_commitment(vault_id):
                    raise WiringRefused("second output is not this "
                                        "vault's hedge-provider leg")
                hp_sats = leg["sats"]
            if (txid, 0) not in L1Chain.utxo_set(l1_blocks):
                raise WiringRefused("escrow outpoint already spent on L1")
            settled_at = l1_blocks[height]["header"]["timestamp"]
            price = self._check_settlement_price(record, settled_at)
            sats, cents = out["sats"], record["price_cents_per_btc"]
            par_sats = -(-remaining * SATS_PER_BTC // cents)
            if sats > par_sats:
                raise WiringRefused(
                    f"escrow holds {sats} sats, par at the settlement "
                    f"price is {par_sats}: the holder leg is capped at "
                    "par, and more is the hedge provider's coins")
            holder_leg_cents = min(remaining, sats * cents // SATS_PER_BTC)
            booked = self._ledger.record_l1_settlement_without_roll(
                vault_id, holder_leg_cents,
                hp_sats * cents // SATS_PER_BTC, outpoint)
            exits = self._exits
            exits["pool_sats"] += sats
            exits["pool_claim_cents"] += remaining
            exits["escrow_outpoints"] = sorted(
                exits["escrow_outpoints"] + [outpoint])
            exits["settled_vaults"] = sorted(
                exits["settled_vaults"] + [vault_id])
            entry = {"seq": record["seq"], "kind": "escrow",
                     "vault_id": vault_id, "outpoint": outpoint,
                     "sats": sats, "hp_leg_sats": hp_sats,
                     "l1_fee_sats": birth["collateral_sats"] - sats - hp_sats,
                     "obligation_cents": remaining,
                     "holder_leg_cents": holder_leg_cents,
                     "global_loss_added_cents":
                         booked["global_loss_added_cents"],
                     "price_cents_per_btc": cents,
                     "evidence_root": record["evidence_root"],
                     "l1_height": height}
            exits["log"].append(entry)
            return {**entry, "engine": booked,
                    "oracle_ids": list(price.oracle_ids),
                    "emulation": "verified in labelled emulation; no "
                                 "rollup, no Bitcoin, no token"}
        return self._atomic(apply)

    # -- burns ----------------------------------------------------------------

    def burn(self, record, l1_blocks):
        """One batch of signed holder burns against the escrow pool."""
        self._check_seq(record, "burn",
                        {"version", "kind", "seq", "claims"})
        claims = record["claims"]
        if not isinstance(claims, list) or not claims or \
                len(claims) > MAX_CLAIMS_PER_BATCH or any(
                    not isinstance(c, dict) or set(c) != _CLAIM_FIELDS
                    for c in claims):
            raise WiringRefused("a burn is a non-empty batch of signed "
                                "claims, bounded, each exactly shaped")
        l1_blocks = self._canonical(l1_blocks)

        def apply():
            self._escrow_still_there(l1_blocks)
            checked = [(self._check_claim("burn", record["seq"], c),
                        self.account_for(c["account"]), c) for c in claims]
            if len({n for n, *_ in checked}) != len(checked) or \
                    len({c["account"] for _, _, c in checked}) != len(checked):
                raise WiringRefused("same account or claim twice in one "
                                    "batch; one nonce, one claim")
            gross = sum(c["cents"] for _, _, c in checked)
            obligation = self._ledger.remediation_state()[
                "escrow_obligation_cents"]
            if gross > obligation - self._exits["reserved_cents"]:
                raise WiringRefused(
                    f"batch burns {gross} cents against "
                    f"{obligation - self._exits['reserved_cents']} "
                    "unreserved escrow obligation: a locked exit's "
                    "reservation is not first-come money")
            for _, engine_account, claim in checked:
                if self._ledger.satd_balance(engine_account) < claim["cents"]:
                    raise WiringRefused(
                        f"burn of {claim['cents']} cents above the "
                        "engine balance of the signing account")
            payouts = self._pay_pool(checked)
            for p in payouts:
                self._exits["nonces"][p["account"]] = p["nonce"] + 1
            self._exits["log"].append(
                {"seq": record["seq"], "kind": "burn", "payouts": payouts})
            return {"kind": "burn", "seq": record["seq"],
                    "payouts": payouts,
                    "pool_sats_remaining": self._exits["pool_sats"],
                    "pool_claim_cents_remaining":
                        self._exits["pool_claim_cents"],
                    "emulation": "verified instructions in labelled "
                                 "emulation; custody still the guards"}
        return self._atomic(apply)

    # -- forced exit ------------------------------------------------------------

    def lock_exit(self, record, l1_blocks):
        """Lock SATD in the engine and reserve its escrow obligation."""
        self._check_seq(record, "exit_lock", _LOCK_FIELDS)
        l1_blocks = self._canonical(l1_blocks)

        def apply():
            self._escrow_still_there(l1_blocks)
            tip = l1_blocks[-1]["header"]
            if record["l1_tip_height"] != tip["height"] or \
                    record["l1_tip_hash"] != L1Chain.header_hash(tip):
                raise WiringRefused(
                    "exit lock does not bind the current canonical L1 "
                    "tip; a lock signed against another history starts "
                    "no clock here")
            nullifier = self._check_claim("exit_lock", record["seq"], record)
            obligation = self._ledger.remediation_state()[
                "escrow_obligation_cents"]
            if record["cents"] > obligation - self._exits["reserved_cents"]:
                raise WiringRefused(
                    "exit lock above the unreserved escrow obligation; "
                    "an exit with no escrow behind it is a claim, not "
                    "a reservation")
            self._ledger.transfer_satd(
                self.account_for(record["account"]), EXIT_LOCK_ACCOUNT,
                record["cents"])
            lock_id = hashlib.sha256(canonical(record)).hexdigest()
            self._exits["locks"][lock_id] = {
                "seq": record["seq"], "account": record["account"],
                "nonce": record["nonce"], "cents": record["cents"],
                "destination": record["destination"],
                "l1_tip_height": record["l1_tip_height"],
                "nullifier": nullifier, "state": "locked"}
            self._exits["reserved_cents"] += record["cents"]
            self._exits["nonces"][record["account"]] = record["nonce"] + 1
            self._exits["log"].append(
                {"seq": record["seq"], "kind": "exit_lock",
                 "lock_id": lock_id, "account": record["account"],
                 "nonce": record["nonce"], "cents": record["cents"],
                 "nullifier": nullifier})
            return {"kind": "exit_lock", "seq": record["seq"],
                    "lock_id": lock_id, "cents": record["cents"],
                    "window_blocks": FORCED_EXIT_WINDOW_BLOCKS}
        return self._atomic(apply)

    def execute_forced_exit(self, record, l1_blocks, anchor_proof,
                            request_proof):
        """Pay a locked exit once its L1 request is a window old."""
        self._check_seq(record, "forced_exit",
                        {"version", "kind", "seq", "lock_id"})
        if not _is_hex(record["lock_id"], 64):
            raise WiringRefused("lock_id must be 64 lowercase hex")
        l1_blocks = self._canonical(l1_blocks)

        def apply():
            self._escrow_still_there(l1_blocks)
            lock = self._exits["locks"].get(record["lock_id"])
            if lock is None or lock["state"] != "locked":
                raise WiringRefused("no such locked exit, or it was "
                                    "already paid (nullifier)")
            araw, anchor_height, _ = self._bridge.l1.verify_inclusion(
                l1_blocks, anchor_proof, 1)
            atx = decode_tx(araw)
            if atx["kind"] != "anchor" or \
                    atx["outputs"][0]["commitment"] != \
                    exit_anchor_commitment(record["lock_id"]):
                raise WiringRefused("anchor does not commit to this lock")
            raw, request_height, _ = self._bridge.l1.verify_inclusion(
                l1_blocks, request_proof, 1)
            tx = decode_tx(raw)
            if tx["kind"] != "exit_request" or \
                    tx["outputs"][0]["commitment"] != \
                    exit_request_commitment(record["lock_id"]):
                raise WiringRefused("request does not commit to this "
                                    "lock; another holder's clock is "
                                    "not this holder's")
            if anchor_height <= lock["l1_tip_height"] or \
                    request_height < anchor_height:
                raise WiringRefused(
                    "anchor and request must follow the lock's own L1 "
                    "tip, request at or after the anchor: a clock "
                    "started before the lock existed is no window")
            waited = (len(l1_blocks) - 1) - request_height
            if waited < FORCED_EXIT_WINDOW_BLOCKS:
                raise WiringRefused(
                    f"forced-exit window not elapsed: {waited} of "
                    f"{FORCED_EXIT_WINDOW_BLOCKS} L1 blocks")
            claim = {"account": lock["account"], "nonce": lock["nonce"],
                     "cents": lock["cents"],
                     "destination": lock["destination"]}
            payouts = self._pay_pool(
                [(lock["nullifier"], EXIT_LOCK_ACCOUNT, claim)])
            lock["state"] = "paid"
            self._exits["reserved_cents"] -= lock["cents"]
            self._exits["log"].append(
                {"seq": record["seq"], "kind": "forced_exit",
                 "lock_id": record["lock_id"], "payouts": payouts,
                 "request_height": request_height, "waited_blocks": waited})
            return {"kind": "forced_exit", "seq": record["seq"],
                    "lock_id": record["lock_id"], "payout": payouts[0],
                    "waited_blocks": waited,
                    "emulation": "verified instruction in labelled "
                                 "emulation; custody still the guards"}
        return self._atomic(apply)

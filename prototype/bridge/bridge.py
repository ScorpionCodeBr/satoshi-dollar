"""The SATD bridge as a protocol, demonstrated in labelled emulation.

Audit gap 7 (AUDIT_REMEDIATION_2026-12-17.md): "The engine books
attested proof ids; it does not verify Bitcoin transactions, rollup
burns, or L1 inclusion. Double-mint exclusion, forced exit on a real
rollup, and escrow distribution against real burns are
undemonstrated."

This module demonstrates the protocol shape against the emulated
chains in ``chains.py``. It chooses NO rollup and NO wrapped-BTC
design: that direction is the author's undecided decision, and
nothing here treats a proposal as adopted. The issuance side is
"a chain with blocks, inclusion proofs and a finality depth"; any
real L2 must supply at least that, and the checks below are written
against that interface, not against a vendor.

What is verified, never trusted
-------------------------------
Mint. The presenter supplies a whole L1 chain, a Merkle inclusion
proof for the lock transaction, and the vault claim (vault id, mint
cents, recipient key, terms hash, collateral). The bridge
re-validates the chain (work, linkage, no double spend, coinbase
cap), checks the branch reaches the header root, requires
``L1_CONFIRMATIONS``, recomputes the output commitment from the
claim -- so inflating the mint or swapping the recipient breaks the
commitment -- and requires the lock outpoint to still be unspent at
the tip. An attested proof id appears nowhere.

Double mint is excluded by two permanent nullifiers, checked before
any state change and persisted with the state: the lock OUTPOINT
(the same coins never mint twice, including replay after a restart
and re-inclusion of the same transaction after a reorganisation)
and the VAULT ID (a second, different funding transaction for the
same vault never mints either). A reorg shallower than the
confirmation depth cannot remove a minted lock; a reorg that removes
an unconfirmed lock makes its proof fail. A reorg DEEPER than the
confirmation depth can still un-back a mint -- that is Bitcoin's own
finality limit, stated, not coded away. The nullifier still prevents
the re-included lock from minting a second time.

Escrow. Settlement money enters the books only from a verified L1
escrow transaction whose commitment binds the vault and the
obligation in cents, once per vault and once per outpoint. The
amount is read from the output, not from the presenter.

Burns. Holder records (transfer, burn, exit lock) are BIP340-signed
by the account key, with a sequential per-account nonce, and the
issuance chain is REPLAYED from genesis before any payout: mint
records must match locks this bridge verified, balances may not go
negative, nonces may not skip or repeat. A wholly forged issuance
chain with real proof of work therefore drains nothing -- its mints
are unauthorised or its burns are unsigned or unfunded. The burn
nullifier is (account, nonce), not the record hash, so a holder who
signs two different burns with one nonce on two forks is paid once.

Distribution. One batch, one snapshot: entitled sats are
``escrow * burned // obligation`` (floor, so the remainder stays
with those who have not redeemed -- redeeming first is never an
advantage), split by largest remainder with a deterministic
tie-break. Conservation is exact: payouts + remaining escrow =
escrow before, in satoshis, always.

Forced exit. The holder locks SATD on the issuance side (signed,
finalised), anchors a request transaction on L1 committing to that
exact lock record, and after ``FORCED_EXIT_WINDOW_BLOCKS`` L1 blocks
anyone can execute the pro-rata payout. Before the window: refused.
Twice: refused. Honest limits below -- this is the lock-and-window
half of forced exit, not censorship resistance.

Limits, kept declared
---------------------
- Emulation is not a rollup. No data availability, no validity or
  fraud proof, no sequencer, no L1 inbox contract; finality is a
  block depth on a 8-bit chain. Censorship of the exit LOCK itself
  is not solved here and cannot be solved before the L2 direction
  exists: a holder whose lock is never included has, in this
  emulation, no exit. Censorship resistance stays a conjecture.
- Bitcoin Script cannot see issuance-side burns without covenants or
  a ZK bridge. This code produces a VERIFIED PAYOUT INSTRUCTION;
  moving the escrow coins still takes the guard threshold. Threshold
  custody of escrow does not disappear because the accounting got
  better. "No custodian" remains false for the whole system.
- A forced exit against a LIVE vault (compelling L1 settlement) is
  not demonstrated; exits pay from funded escrow, and an exit with
  no escrow behind it stays a claim, not money.
- The verifier is a full node of both emulated chains. Light-client
  verification of a real L2 depends on that L2's proofs.
- Input signatures and Script are not modelled on the emulated L1;
  the guarded vault itself is proved in Bitcoin Core regtest
  elsewhere in this repository, and this module does not re-claim it.
- Supply cap, fees, buffer, BULL2 and the engine's books are out of
  scope here (other fronts); mint cents are whatever the verified
  commitment says. Wiring this verifier into the engine in place of
  attested proof ids is ``engine_wiring.py`` (2026-12-17), for mint
  and roll in emulation; escrow, burns and forced exit against engine
  balances are not wired there or here.
- Persistence is one checksummed JSON file written atomically.
  Rolling the file back to an older copy un-burns nullifiers; no
  external monotonic witness exists here, same limit as the
  evidence burn store.

No real money, no mainnet, no deploy, no token. Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# The checked bridge-to-wire correspondence (txformat, DECISIONS 6):
# imported by name, never copied, so this booking door and the
# adapter's own tests judge with one module and one registry type.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "txformat"))
import bridge_wire  # noqa: E402
from chains import (ChainError, IssuanceChain, L1Chain, canonical,  # noqa: E402
                    check_hex, check_id, check_int, decode_tx, item_id,
                    load_store_json, store_bytes)

# BIP340 Schnorr from the oracle prototype: one curve implementation
# in the repository, not a second one copied here.
_spec = importlib.util.spec_from_file_location(
    "satd_bip340", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)
pubkey_from_secret = _bip340.pubkey_from_secret

L1_CONFIRMATIONS = 6
ISSUANCE_FINALITY = 6
FORCED_EXIT_WINDOW_BLOCKS = 1008     # one week of Bitcoin blocks
VAULT_SCRIPT = "satd-guarded-vault-v2"
ESCROW_SCRIPT = "satd-escrow-v2"
RECORD_DOMAIN = "satd-bridge-record-v1"
MAX_CENTS = 2 ** 63 - 1


class BridgeError(ValueError):
    pass


def _commit(tag, obj) -> str:
    return hashlib.sha256(tag.encode() + b"\x00" + canonical(obj)).hexdigest()


def lock_commitment(vault_id, mint_cents, recipient, terms_hash,
                    collateral_sats) -> str:
    return _commit("satd-bridge-lock-v1",
                   {"vault_id": vault_id, "mint_cents": mint_cents,
                    "recipient": recipient, "terms_hash": terms_hash,
                    "collateral_sats": collateral_sats})


def escrow_commitment(vault_id, obligation_cents) -> str:
    return _commit("satd-bridge-escrow-v1",
                   {"vault_id": vault_id,
                    "obligation_cents": obligation_cents})


def anchor_commitment(issuance_header_hash) -> str:
    return _commit("satd-bridge-state-anchor-v1",
                   {"issuance_header": issuance_header_hash})


def exit_request_commitment(lock_record_id) -> str:
    return _commit("satd-bridge-exit-request-v1",
                   {"lock_record": lock_record_id})


# ------------------------------------------------------------- records

def sign_record(secret: bytes, record: dict) -> bytes:
    """Holder-side helper (test keys): sign and canonically encode."""
    body = dict(record)
    digest = hashlib.sha256(RECORD_DOMAIN.encode() + b"\x00"
                            + canonical(body)).digest()
    body["sig"] = _bip340.schnorr_sign(secret, digest,
                                       aux_rand=b"\x00" * 32).hex()
    return canonical(body)


def _record_signature_ok(record) -> bool:
    body = {k: v for k, v in record.items() if k != "sig"}
    digest = hashlib.sha256(RECORD_DOMAIN.encode() + b"\x00"
                            + canonical(body)).digest()
    try:
        return _bip340.schnorr_verify(bytes.fromhex(record["account"]),
                                      digest, bytes.fromhex(record["sig"]))
    except (ValueError, TypeError, KeyError):
        return False


def decode_record(raw: bytes) -> dict:
    try:
        rec = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        # RecursionError: a deeply nested payload is third-party
        # bytes, not a crash (round 58; chains.py and
        # state_checkpoint.py refuse the same shape by name).
        raise BridgeError("record is not canonical JSON") from None
    if not isinstance(rec, dict):
        raise BridgeError("record encoding is not canonical")
    try:
        encoded = canonical(rec)
    except RecursionError:
        raise BridgeError("record encoding is not canonical") from None
    if encoded != raw:
        raise BridgeError("record encoding is not canonical")
    kind = rec.get("kind")
    shapes = {
        "mint": {"kind", "vault_id", "outpoint", "recipient", "cents"},
        "transfer": {"kind", "account", "nonce", "cents", "to", "sig"},
        "burn": {"kind", "account", "nonce", "cents", "destination", "sig"},
        "exit_lock": {"kind", "account", "nonce", "cents", "destination",
                      "sig"},
    }
    if kind not in shapes or set(rec) != shapes[kind]:
        raise BridgeError("malformed record shape")
    check_int(rec["cents"], "record cents", lo=1, hi=MAX_CENTS)
    if kind == "mint":
        check_id(rec["vault_id"], "vault_id")
        check_id(rec["outpoint"], "outpoint")
        check_hex(rec["recipient"], "recipient")
    else:
        check_hex(rec["account"], "account")
        check_hex(rec["sig"], "sig", nbytes=64)
        check_int(rec["nonce"], "nonce")
        if kind == "transfer":
            check_hex(rec["to"], "to")
        else:
            check_id(rec["destination"], "destination")
    return rec


def replay_issuance(blocks, authorised_mints):
    """Replay the issuance chain from genesis. Returns balances,
    locked amounts by record id, and every record by id.

    ``authorised_mints`` maps vault id to the exact mint record the
    bridge verified on L1. A mint record that is not byte-for-byte
    that record, or a second mint for one vault, invalidates the
    chain -- this is what a forged chain cannot get past."""
    balances, nonces, records, locked, minted = {}, {}, {}, {}, set()
    for block in blocks:
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            rec, rid = decode_record(raw), item_id(raw)
            if rid in records:
                raise BridgeError("same record twice in the chain")
            records[rid] = rec
            if rec["kind"] == "mint":
                if authorised_mints.get(rec["vault_id"]) != rec:
                    raise BridgeError("mint record not authorised by a "
                                      "verified L1 lock")
                if rec["vault_id"] in minted:
                    raise BridgeError("second mint for one vault")
                minted.add(rec["vault_id"])
                balances[rec["recipient"]] = (
                    balances.get(rec["recipient"], 0) + rec["cents"])
                continue
            account = rec["account"]
            if not _record_signature_ok(rec):
                raise BridgeError("holder record signature invalid")
            if rec["nonce"] != nonces.get(account, 0):
                raise BridgeError("nonce is not the next expected nonce")
            if balances.get(account, 0) < rec["cents"]:
                raise BridgeError("record spends more than the balance")
            nonces[account] = rec["nonce"] + 1
            balances[account] -= rec["cents"]
            if rec["kind"] == "transfer":
                balances[rec["to"]] = balances.get(rec["to"], 0) + rec["cents"]
            elif rec["kind"] == "exit_lock":
                locked[rid] = rec
            # burn: cents leave existence; the escrow side pays sats
    return {"balances": balances, "nonces": nonces, "records": records,
            "locked": locked, "minted": minted}


def allocate_pro_rata(escrow_sats, obligation_cents, claims):
    """Exact pro-rata split. ``claims`` = [(nullifier, cents), ...].

    Entitled pool is floored, so rounding remainder stays with the
    holders who have not redeemed; inside the batch, largest
    remainder, ties by nullifier, so presentation order pays nobody.
    Returns {nullifier: sats} summing to the entitled pool exactly."""
    check_int(escrow_sats, "escrow sats")
    check_int(obligation_cents, "obligation cents", lo=1, hi=MAX_CENTS)
    total = sum(c for _, c in claims)
    if not claims or total > obligation_cents:
        raise BridgeError("claims empty or above the obligation")
    if len({n for n, _ in claims}) != len(claims):
        raise BridgeError("same claim twice in one batch")
    pool = escrow_sats * total // obligation_cents
    floors, remainders = {}, []
    for nullifier, cents in claims:
        exact = pool * cents
        floors[nullifier] = exact // total
        remainders.append((-(exact % total), nullifier))
    leftover = pool - sum(floors.values())
    for _, nullifier in sorted(remainders)[:leftover]:
        floors[nullifier] += 1
    return floors


# -------------------------------------------------------------- bridge

class Bridge:
    """Verified bridge state: nullifiers, escrow books, issuance chain.

    Every mutation is checked whole before it is applied, and the
    state is persisted atomically (if a path was given) in the same
    step, so a restart cannot resurrect a spent nullifier."""

    def __init__(self, path=None, bits=None):
        self.path = path
        self.l1 = L1Chain() if bits is None else L1Chain(bits=bits)
        self.issuance = (IssuanceChain() if bits is None
                         else IssuanceChain(bits=bits))
        self.mints = {}              # vault_id -> authorised mint record
        self.lock_outpoints = set()  # "txid:vout", permanent
        self.escrow_outpoints = set()
        self.settled_vaults = set()
        self.paid_nullifiers = set()  # "account:nonce" burns and exits
        self.escrow_sats = 0
        self.obligation_cents = 0
        self.payouts = []            # verified instructions, in order
        # Book-to-wire pairs verified in this process (DECISIONS 6).
        # In memory on purpose and fail-closed: a restart forgets
        # every pair, so a wire-checked booking after one refuses
        # on the unregistered parent until the external coins are
        # re-seeded and the parents re-verified -- never a stored
        # mapping trusted without the bytes that proved it.
        # Persistence with ceilings and restart re-verification is
        # the named remainder, not a silent gap here.
        self._wire = bridge_wire.Correspondence()
        if path and os.path.exists(path):
            self._load()

    # -- persistence --
    def _state(self):
        return {"mints": self.mints,
                "lock_outpoints": sorted(self.lock_outpoints),
                "escrow_outpoints": sorted(self.escrow_outpoints),
                "settled_vaults": sorted(self.settled_vaults),
                "paid_nullifiers": sorted(self.paid_nullifiers),
                "escrow_sats": self.escrow_sats,
                "obligation_cents": self.obligation_cents,
                "payouts": self.payouts,
                "issuance_blocks": self.issuance.blocks,
                "l1_blocks": self.l1.blocks}

    def _save(self):
        if not self.path:
            return
        state = self._state()
        envelope = {"state": state,
                    "checksum": hashlib.sha256(canonical(state)).hexdigest()}
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(store_bytes(envelope, BridgeError))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def _load(self):
        envelope = load_store_json(self.path, BridgeError)
        state = envelope["state"]
        if hashlib.sha256(canonical(state)).hexdigest() != envelope["checksum"]:
            raise BridgeError("bridge state checksum mismatch; refusing")
        self.restore_state(state)

    def state_dict(self):
        """The whole verifier state, for a caller that persists it
        atomically beside other books (engine_wiring.py)."""
        return copy.deepcopy(self._state())

    def restore_state(self, state):
        """Restore ``state_dict`` output, re-validating both chains
        and the issuance replay; a state that does not re-derive is
        refused, never repaired."""
        state = copy.deepcopy(state)
        self.mints = state["mints"]
        self.lock_outpoints = set(state["lock_outpoints"])
        self.escrow_outpoints = set(state["escrow_outpoints"])
        self.settled_vaults = set(state["settled_vaults"])
        self.paid_nullifiers = set(state["paid_nullifiers"])
        self.escrow_sats = state["escrow_sats"]
        self.obligation_cents = state["obligation_cents"]
        self.payouts = state["payouts"]
        self.issuance.blocks = state["issuance_blocks"]
        self.l1.blocks = state["l1_blocks"]
        self.l1.validate()
        self.issuance.validate()
        replay_issuance(self.issuance.blocks, self.mints)

    # -- real wire, when a caller has it (DECISIONS 6) --
    def seed_wire_coin(self, bridge_id, wire_txid):
        """Name which real coin an external book coin stands for.

        The correspondence's one trust boundary, typed on both
        sides (``chains.BridgeItemId``, ``bridge_wire.WireTxId``)
        and bijective.  Seeding a transaction this bridge could
        have verified from bytes is the caller's stated choice,
        visible in its code; nothing seeds implicitly, and a
        booking whose parents were never seeded or verified
        refuses by name."""
        try:
            self._wire.seed_external(bridge_id, wire_txid)
        except bridge_wire.BridgeWireError as exc:
            raise BridgeError(f"wire coin refused: {exc}") from None

    def _check_wire(self, raw, wire):
        """The book against the wire, whole, before anything books.

        ``wire`` is a ``bridge_wire.WireEvidence`` or the booking
        refuses -- bare bytes carry no declared policy and no
        scripts derived from terms, so accepting them would mean
        defaulting a locktime and copying expectations out of the
        bytes under check.  Registration inside the correspondence
        happens only after every field agreed, and every caller
        here runs this after its own book checks and before its
        first mutation, so a refusal books nothing and registers
        nothing.  Wire is never synthesized from the book."""
        if not isinstance(wire, bridge_wire.WireEvidence):
            raise BridgeError(
                "wire evidence must be bridge_wire.WireEvidence "
                "(bytes, scripts derived from the terms, declared "
                "policy); bare bytes would default the policy")
        try:
            return self._wire.verify_and_register(
                raw, wire.wire_raw,
                output_scripts=wire.output_scripts, policy=wire.policy)
        except bridge_wire.BridgeWireError as exc:
            raise BridgeError(
                f"wire correspondence refused: {exc}") from None

    def _canonical_l1(self, blocks):
        """The bridge is an L1 node, not a proof vending machine: a
        presented chain is adopted only with strictly more work than
        the chain already known, an equal-work different chain is not
        canonical, and a stale chain proves nothing. Without this, a
        privately mined fork with invented coinbases would mint."""
        self.l1.validate(blocks)
        known, offered = self.l1.work(self.l1.blocks), self.l1.work(blocks)
        if offered > known:
            self.l1.blocks = copy.deepcopy(blocks)
            self._save()
        elif blocks != self.l1.blocks:
            raise BridgeError("presented L1 chain is not the canonical "
                              "chain this bridge follows")
        return self.l1.blocks

    # -- mint: L1 lock in, SATD out --
    def verify_lock(self, l1_blocks, proof, vout, vault_id, mint_cents,
                    recipient, terms_hash, *, wire=None):
        """Verify a lock whole WITHOUT claiming its nullifiers.

        Canonical-chain adoption still happens (a node follows the
        most-work valid chain whether or not a mint follows), but no
        nullifier is spent and nothing is issued, so a caller that
        must also verify price, shard and coverage can refuse first
        without bricking the vault (engine_wiring.py).  Returns only
        facts read from the verified chain: the outpoint, the locked
        satoshis, the inputs the lock transaction spent, heights and
        the block timestamps of the lock and the tip.  Timestamps are
        what the emulated headers claim; on Bitcoin they would be
        miner-claimed and bounded by median-time-past, not a clock
        this code trusts beyond that.

        When ``wire`` (a ``bridge_wire.WireEvidence``) is present,
        the lock book read from the verified chain -- never a book
        the presenter also supplied -- must correspond to those
        strict wire bytes field for field through parents seeded
        or already verified, or the whole verification refuses by
        name before any claim; the result then carries
        ``wire_txid``, read from the bytes.  No upstream path
        supplies wire yet: the wired birth record carries no
        funding plan, so this door is wired and its supplier is
        the named remainder, quoted as such.
        """
        check_id(vault_id, "vault_id")
        check_int(mint_cents, "mint cents", lo=1, hi=MAX_CENTS)
        check_hex(recipient, "recipient")
        check_hex(terms_hash, "terms_hash")
        check_int(vout, "vout", hi=10_000)
        l1_blocks = self._canonical_l1(l1_blocks)
        raw, height, confs = self.l1.verify_inclusion(
            l1_blocks, proof, L1_CONFIRMATIONS)
        tx, txid = decode_tx(raw), item_id(raw)
        if tx["kind"] != "lock" or vout >= len(tx["outputs"]):
            raise BridgeError("not a lock transaction output")
        out = tx["outputs"][vout]
        if out["script"] != VAULT_SCRIPT:
            raise BridgeError("lock output is not the guarded vault script")
        if out["commitment"] != lock_commitment(
                vault_id, mint_cents, recipient, terms_hash, out["sats"]):
            raise BridgeError("claim does not match the lock commitment")
        if (txid, vout) not in L1Chain.utxo_set(l1_blocks):
            raise BridgeError("lock outpoint already spent on L1")
        outpoint = f"{txid}:{vout}"
        if outpoint in self.lock_outpoints:
            raise BridgeError("lock outpoint already minted (nullifier)")
        if vault_id in self.mints:
            raise BridgeError("vault already minted (nullifier)")
        pair = self._check_wire(raw, wire) if wire is not None else None
        result = {"vault_id": vault_id, "cents": mint_cents,
                "l1_height": height, "confirmations": confs,
                "outpoint": outpoint, "collateral_sats": out["sats"],
                "inputs": [f"{t}:{v}" for t, v in tx["inputs"]],
                "lock_timestamp": l1_blocks[height]["header"]["timestamp"],
                "tip_height": len(l1_blocks) - 1,
                "tip_timestamp": l1_blocks[-1]["header"]["timestamp"]}
        if pair is not None:
            result["wire_txid"] = pair.wire_txid.hex
        return result

    def _claim_lock(self, l1_blocks, proof, vout, vault_id, mint_cents,
                    recipient, terms_hash, *, issue_record, wire=None):
        # Re-verify at claim time, never trust a dict a caller carried
        # back from verify_lock: the check and the claim see the same
        # chain, in one step.
        verified = self.verify_lock(l1_blocks, proof, vout, vault_id,
                                    mint_cents, recipient, terms_hash,
                                    wire=wire)
        record = {"kind": "mint", "vault_id": vault_id,
                  "outpoint": verified["outpoint"],
                  "recipient": recipient, "cents": mint_cents}
        self.mints[vault_id] = record
        self.lock_outpoints.add(verified["outpoint"])
        if issue_record:
            self.issuance.add_block([canonical(record)])
        self._save()
        return verified

    def mint(self, l1_blocks, proof, vout, vault_id, mint_cents,
             recipient, terms_hash, *, wire=None):
        verified = self._claim_lock(l1_blocks, proof, vout, vault_id,
                                    mint_cents, recipient, terms_hash,
                                    issue_record=True, wire=wire)
        result = {"vault_id": vault_id, "cents": mint_cents,
                  "l1_height": verified["l1_height"],
                  "confirmations": verified["confirmations"],
                  "outpoint": verified["outpoint"]}
        if "wire_txid" in verified:
            result["wire_txid"] = verified["wire_txid"]
        return result

    def claim_lock_for_engine(self, l1_blocks, proof, vout, vault_id,
                              mint_cents, recipient, terms_hash, *,
                              wire=None):
        """Claim the nullifiers with NO issuance-chain mint record.

        The wired path (engine_wiring.py) books SATD in the engine and
        nowhere else; also minting here would be two supplies for one
        lock.  The authorised-mint entry still stands, so escrow for
        a vault that never locked is refused exactly as before, and
        this bridge's holder balances stay empty in that mode --
        burns against engine balances are not wired by this claim."""
        return self._claim_lock(l1_blocks, proof, vout, vault_id,
                                mint_cents, recipient, terms_hash,
                                issue_record=False, wire=wire)

    # -- issuance side --
    def submit_record(self, raw: bytes):
        """Include a holder record if the whole chain still replays."""
        decode_record(raw)
        candidate = copy.deepcopy(self.issuance)
        candidate.add_block([raw])
        candidate.validate()
        replay_issuance(candidate.blocks, self.mints)
        self.issuance = candidate
        self._save()
        return item_id(raw)

    def mine_issuance(self, n=1):
        self.issuance.mine(n)
        self._save()

    def balances(self):
        return replay_issuance(self.issuance.blocks, self.mints)["balances"]

    # -- escrow in --
    def fund_escrow(self, l1_blocks, proof, vout, vault_id,
                    obligation_cents, *, wire=None):
        # With wire present the escrow book read from the verified
        # chain must correspond to it whole before a satoshi is
        # booked.  Today that refusal is the honest answer for a
        # real settlement: the bridge CET is at most three outputs
        # and the wire settlement five (separate fee leg, anchor,
        # dust folded), so a wire-checked escrow refuses by name
        # until the economic shapes are aligned by decision --
        # never by ignoring the anchor here.  See
        # txformat/BRIDGE_SHAPE_ALIGNMENT.md.
        check_int(obligation_cents, "obligation cents", lo=1, hi=MAX_CENTS)
        l1_blocks = self._canonical_l1(l1_blocks)
        raw, height, _ = self.l1.verify_inclusion(
            l1_blocks, proof, L1_CONFIRMATIONS)
        tx, txid = decode_tx(raw), item_id(raw)
        if tx["kind"] != "escrow" or vout >= len(tx["outputs"]):
            raise BridgeError("not an escrow transaction output")
        out = tx["outputs"][vout]
        if out["script"] != ESCROW_SCRIPT or out["commitment"] != \
                escrow_commitment(vault_id, obligation_cents):
            raise BridgeError("escrow claim does not match the commitment")
        if vault_id not in self.mints:
            raise BridgeError("escrow for a vault that never minted")
        if obligation_cents > self.mints[vault_id]["cents"]:
            raise BridgeError("obligation above what the vault minted")
        if (txid, vout) not in L1Chain.utxo_set(l1_blocks):
            raise BridgeError("escrow outpoint already spent on L1")
        outpoint = f"{txid}:{vout}"
        if outpoint in self.escrow_outpoints or vault_id in self.settled_vaults:
            raise BridgeError("escrow already booked (nullifier)")
        pair = self._check_wire(raw, wire) if wire is not None else None
        self.escrow_outpoints.add(outpoint)
        self.settled_vaults.add(vault_id)
        self.escrow_sats += out["sats"]
        self.obligation_cents += obligation_cents
        self._save()
        result = {"vault_id": vault_id, "sats": out["sats"],
                  "obligation_cents": obligation_cents,
                  "l1_height": height}
        if pair is not None:
            result["wire_txid"] = pair.wire_txid.hex
        return result

    # -- payouts --
    def _verified_records(self, issuance_blocks, proofs, kind):
        """Replay the presented chain, then check each proof in it."""
        self.issuance.validate(issuance_blocks)
        state = replay_issuance(issuance_blocks, self.mints)
        records = []
        for proof in proofs:
            raw, rec_height, _ = self.issuance.verify_inclusion(
                issuance_blocks, proof, ISSUANCE_FINALITY)
            rec = decode_record(raw)
            if rec["kind"] != kind or state["records"].get(item_id(raw)) != rec:
                raise BridgeError(f"proof is not a replayed {kind} record")
            nullifier = f"{rec['account']}:{rec['nonce']}"
            if nullifier in self.paid_nullifiers:
                raise BridgeError("claim already paid (nullifier)")
            records.append((nullifier, rec, item_id(raw), rec_height))
        if len({n for n, *_ in records}) != len(records):
            raise BridgeError("same claim twice in one batch")
        return records

    def _pay(self, records, why):
        if self.obligation_cents <= 0 or self.escrow_sats <= 0:
            raise BridgeError("no funded escrow behind this claim")
        shares = allocate_pro_rata(
            self.escrow_sats, self.obligation_cents,
            [(n, r["cents"]) for n, r, *_ in records])
        instructions = []
        for nullifier, rec, rid, _h in records:
            instructions.append(
                {"why": why, "record": rid, "nullifier": nullifier,
                 "destination": rec["destination"], "cents": rec["cents"],
                 "sats": shares[nullifier],
                 "custody": "verified instruction only; moving escrow "
                            "coins still takes the guard threshold"})
        self.escrow_sats -= sum(shares.values())
        self.obligation_cents -= sum(r["cents"] for _, r, *_ in records)
        self.paid_nullifiers.update(n for n, *_ in records)
        self.payouts.extend(instructions)
        self._save()
        return instructions

    def distribute_against_burns(self, issuance_blocks, burn_proofs):
        if not burn_proofs:
            raise BridgeError("empty burn batch")
        records = self._verified_records(issuance_blocks, burn_proofs, "burn")
        return self._pay(records, "burn")

    def execute_forced_exit(self, issuance_blocks, lock_proof,
                            l1_blocks, anchor_proof, request_proof,
                            vout=0):
        """Pay a locked exit once its L1 request is a window old.

        The request transaction must commit to this exact lock record,
        so a request anchored for one holder can never start the
        clock for another, and the clock is L1 block height -- not an
        attested timestamp."""
        l1_blocks = self._canonical_l1(l1_blocks)
        records = self._verified_records(issuance_blocks, [lock_proof],
                                         "exit_lock")
        _, _, lock_id, lock_height = records[0]
        # The lock must already have been final in an issuance header
        # anchored on L1 at or before the request. Without this, a
        # holder could anchor a request for a lock record they had
        # merely written down, let the window run, and only then lock
        # -- an exit with no operator window at all.
        araw, anchor_height, _ = self.l1.verify_inclusion(
            l1_blocks, anchor_proof, 1)
        atx = decode_tx(araw)
        if atx["kind"] != "anchor":
            raise BridgeError("not a state anchor transaction")
        anchored = [h for h, b in enumerate(issuance_blocks)
                    if anchor_commitment(
                        IssuanceChain.header_hash(b["header"]))
                    == atx["outputs"][0]["commitment"]]
        if not anchored or anchored[0] < lock_height + ISSUANCE_FINALITY - 1:
            raise BridgeError("anchor does not cover a finalised lock")
        raw, request_height, _ = self.l1.verify_inclusion(
            l1_blocks, request_proof, 1)
        tx = decode_tx(raw)
        if tx["kind"] != "exit_request" or vout >= len(tx["outputs"]):
            raise BridgeError("not an exit request transaction")
        if tx["outputs"][vout]["commitment"] != \
                exit_request_commitment(lock_id):
            raise BridgeError("request does not commit to this lock record")
        if anchor_height > request_height:
            raise BridgeError("state anchored after the exit request")
        tip = len(l1_blocks) - 1
        waited = tip - request_height
        if waited < FORCED_EXIT_WINDOW_BLOCKS:
            raise BridgeError(
                f"forced-exit window not elapsed: {waited} of "
                f"{FORCED_EXIT_WINDOW_BLOCKS} L1 blocks")
        return self._pay(records, "forced_exit")[0]

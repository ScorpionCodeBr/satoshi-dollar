"""Joint funding builder for the guarded vault v2 (gap item 4).

``AUDIT_REMEDIATION_2026-12-17.md`` item 4: "Guarded spends, refunds,
and the roll shape are implemented and measured; building and
verifying the joint funding transaction (bundle verified whole, then
published, then funded) is specified, not implemented."  This module
is that builder plus the state machine that makes the order
unskippable.  ``verify_funding.py`` beside it is the independent
verifier: it re-reads the serialized bytes and re-derives every
number from the terms, importing nothing from here.

The ordering fact the specification left implicit, and the one this
module is built around: **the funding transaction must be frozen
before the bundle is signed, not after.**  Every pre-signed CET and
refund spends the funding outpoint, so its txid and vout exist before
the first guard signature.  "Bundle verified, then published, then
funded" therefore means, exactly:

1. Freeze the unsigned funding transaction (inputs, outputs, fee,
   locktime, sequences).  SegWit inputs only, so witnesses added at
   signing time cannot change the txid the CETs point at.
2. Verify the whole bundle *bound to that txid, vout and terms hash*
   -- all 21 subsets x 603 outcomes through the coverage modules' own
   verifiers (imported, not reimplemented): unbuffered, 601 distinct
   CET txids; buffered, the 603 CET transactions themselves, byte for
   byte against the Rust form, 602 distinct
   (``coverage/buffered_coverage.py``).  At least one refund, both
   parties' signatures over the
   terms hash, and every guard signature through an injected
   cryptographic verifier.  No verifier injected means no
   verification, not a weaker one: the session fails closed.
3. Publish, and check the receipt names the digest that was
   verified.  Publishing a different bundle than the one verified is
   not a state this machine has.
4. Fund: re-verify the raw bytes independently, claim the vault id
   in a replay registry, broadcast, and require the returned txid to
   be the frozen one.  A broadcaster that raises leaves the session
   ``funding_uncertain`` -- the transaction may be in a mempool, so a
   blind retry is refused instead of offered.

Two fee-market consequences of freezing, decided here and tested:

* **No RBF.**  Sequences are final (``0xffffffff``).  A fee-bumped
  replacement would have a different txid and orphan 12,663
  pre-signed entries; signalling replaceability would be offering a
  footgun as a feature.
* **A P2A anchor output (240 sats, the guarded CETs' own anchor) is
  the last output**, so a funding transaction whose frozen fee went
  stale can still be CPFP-bumped by anyone without changing its
  txid.  Without it, a stuck funding transaction has no bump path at
  all: the vault output cannot be spent cooperatively (that is the
  whole point of the guard leaf) and the change outputs belong to
  parties who may be the ones stalling.  The anchor and the fee are
  split between the parties by a fixed rule (user pays the odd
  satoshi), never negotiated per build, so both sides re-derive the
  same bytes.

Honest limits, named rather than papered over:

* **Emulation.**  Publication, broadcast and the replay registry are
  injected/local objects.  No network, no mempool, no confirmation
  tracking, no mainnet anything.  Regtest rehearsal of this builder
  is not done; the guarded spends it funds were proved in regtest
  separately (``prototype/regtest/rehearse_guarded.py``).
* **Guard signature cryptography is a hook, not an implementation.**
  Real adaptor verification is Rust's ``verify_guard_adaptor`` and
  the bundle builder that calls it per signature is still gap item
  2's open wiring.  This session refuses to verify a bundle without
  an injected verifier, and the tests inject a labelled test-only
  tag checker -- that proves the gate rejects swapped or forged
  blobs, not that any Schnorr signature was ever checked here.
* **Unbuffered CET and all refund contents are bound by txid, not
  re-derived.**  Buffered CETs are re-derived whole (below); the
  unbuffered path still checks only that the bundle names 601
  distinct CETs, and a refund is a txid in both forms -- its contents
  (Rust ``refund_tx_buffered`` at an attested price, timelocked) are
  not in the bundle check, named as residue.  Garbage transactions
  behind those txids would need the guard signatures to pass the
  injected verifier, so the residual trust is exactly the item-2
  verifier, stated.
* **The vault script is supplied, not derived.**  Deriving the NUMS
  + guard-leaf Taproot output is Rust's ``guarded.rs``; here the
  script must be a 34-byte P2TR script and is committed in the terms
  hash both parties sign, so a swapped vault address breaks the
  signatures and the bundle binding -- but nobody in this module
  proves the script *is* the guarded leaf.
* **The buffer is wired, through its verifier or not at all**
  (2026-12-17, items 1/2/4).  ``coverage/buffered_coverage.py``
  checks the buffered bundle whole against the Rust form
  (``satd-vault/src/buffered.rs``): all 21 subsets x 603 outcomes,
  one CET transaction per outcome index, 602 distinct, up to five
  outputs exact to the satoshi, conservation ``outputs + fee ==
  2C + buffer``, dust folded to the holder and reported, a satoshi
  moved between legs refused.  So the old ``buffer_sats != 0``
  refusal is gone, replaced by stricter terms: a buffered vault must
  commit its four settlement scripts and its one declared pre-signed
  CET fee in the terms hash both parties sign, the envelope must
  carry the 603 CET transactions (txids alone cannot be checked),
  and terms whose form collapses below 602 distinct transactions --
  a pre-signed fee that eats the buffer, a vault whose steps or dust
  folds collide -- are refused with the count named.  The issuer
  pre-funds the buffer with the lock (the ``simulate.py`` AUD-01
  decision: no holder balance is ever billed), so the user side owes
  ``C + buffer`` and the hedge provider ``C``; the independent
  verifier restates that arithmetic itself.
* **Entry-price attestation is not checked here.**  Rust
  ``verify_p0`` / v3 ``verify_entry_price`` own that gate; the terms
  hash commits ``p0_cents`` so the checked price and the funded price
  cannot silently differ once the gates are wired in front.
* Input ownership and UTXO existence are declarations.  Nothing here
  queries a chain; a double-spent input fails at broadcast in the
  real system and lands in ``funding_uncertain`` handling here.

Migration: a funded v1 vault is never retrofitted.  ``migration_gate``
allows a v2 successor only at a roll event with an attested price and
a distinct vault id, and says plainly that the v1 cooperative spend
itself is the existing bilateral prototype's transaction, not built
here.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "coverage"))
import buffered_coverage as bc  # noqa: E402
import combined_coverage as cc  # noqa: E402

__all__ = [
    "FundingError", "VaultTermsV2", "FundingInput", "FundingPlan",
    "BundleEnvelope", "FundingSession", "ReplayRegistry",
    "migration_gate", "ANCHOR_SATS", "ANCHOR_SCRIPT",
    "MIN_COLLATERAL_V2_SATS", "VAULT_VOUT",
]

# Mirrored from Rust (guarded.rs / terms.rs); a test parses those
# sources so drift fails loudly instead of forking constants.
ANCHOR_SATS = 240
P2TR_DUST_SATS = 330
MIN_COLLATERAL_V2_SATS = 8 * (P2TR_DUST_SATS + 1)
MAX_COLLATERAL_SATS = 21_000_000 * 100_000_000 // 2
MATURITY_SECONDS = 604_800
ANCHOR_SCRIPT = bytes.fromhex("51024e73")  # OP_1 <0x4e73>, P2A
VAULT_VOUT = 0
FINAL_SEQUENCE = 0xFFFFFFFF
DISTINCT_CETS = 601  # UNBUFFERED form: tails pay the grid ends
# (combined_coverage). The buffered form has 602 distinct
# transactions (buffered.rs / buffered_coverage); both numbers are
# true, per form, and each path enforces its own.


class FundingError(ValueError):
    """Refuse to build, verify, publish or fund; the message says why."""


def _int(name, value, *, minimum=0):
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise FundingError(f"{name} must be an integer >= {minimum}")
    return value


def _is_segwit_script(script):
    # v0 P2WPKH/P2WSH or v1 P2TR: the only shapes whose witnesses
    # cannot change the txid.  A legacy input would let signing move
    # the outpoint 12,663 signatures point at.
    return (isinstance(script, (bytes, bytearray))
            and ((len(script) == 22 and script[0] == 0x00 and script[1] == 20)
                 or (len(script) == 34 and script[0] == 0x00 and script[1] == 32)
                 or (len(script) == 34 and script[0] == 0x51 and script[1] == 32)))


@dataclass(frozen=True)
class VaultTermsV2:
    """Rust ``VaultTerms`` fields plus the guarded script they fund.

    ``vault_id`` is re-derived exactly as Rust derives it
    (``sha256(user || hp || p0_be64 || mint_be64 || created_be64)``)
    and refused if it does not match, so edited terms cannot ride a
    known id.
    """
    vault_id: bytes
    user_pubkey: bytes
    hp_pubkey: bytes
    p0_cents: int
    mint_cents: int
    created_at: int
    vault_script: bytes
    buffer_sats: int = 0
    # Buffered form only, and then mandatory: the four settlement
    # scripts (buffered_coverage.SettlementScripts) and the one
    # declared pre-signed CET fee, committed in the terms hash so the
    # bundle the guards signed and the vault being funded cannot
    # disagree about where a CET pays or what it leaves for miners.
    settlement_scripts: object = None
    cet_fee_sats: int = 0

    def __post_init__(self):
        for name in ("user_pubkey", "hp_pubkey"):
            v = getattr(self, name)
            if not isinstance(v, (bytes, bytearray)) or len(v) != 33:
                raise FundingError(f"{name} must be 33 bytes")
        _int("p0_cents", self.p0_cents, minimum=1)
        _int("mint_cents", self.mint_cents, minimum=1)
        _int("created_at", self.created_at, minimum=1)
        _int("buffer_sats", self.buffer_sats)
        _int("cet_fee_sats", self.cet_fee_sats)
        if self.buffer_sats:
            if not isinstance(self.settlement_scripts, bc.SettlementScripts):
                raise FundingError(
                    "a buffered vault must commit its four settlement "
                    "scripts (buffered_coverage.SettlementScripts): "
                    "without them no CET output can be checked")
            if self.cet_fee_sats < 1:
                raise FundingError(
                    "a buffered vault must declare its pre-signed CET "
                    "fee (at least 1 sat; the anchor and CPFP, not a "
                    "fat pre-signed fee, are the fee-market path)")
            # The Rust buffered terms gate, whole: grid minimum, u64
            # grid prices, 2C + buffer inside the money supply.
            try:
                bc.BufferedTerms(self.p0_cents, self.mint_cents,
                                 self.buffer_sats)
            except bc.BufferedBundleError as exc:
                raise FundingError(str(exc)) from exc
        elif self.settlement_scripts is not None or self.cet_fee_sats:
            raise FundingError(
                "settlement scripts / a CET fee without a buffer: the "
                "unbuffered path checks txids, not contents, and terms "
                "must not claim a check nobody runs")
        if not (isinstance(self.vault_script, (bytes, bytearray))
                and len(self.vault_script) == 34
                and self.vault_script[0] == 0x51 and self.vault_script[1] == 32):
            raise FundingError("vault_script must be a 34-byte P2TR script")
        if bytes(self.vault_id) != self.derived_vault_id():
            raise FundingError("vault_id does not re-derive from keys, "
                               "price, notional and creation time")
        c = self.collateral_sats
        if c < MIN_COLLATERAL_V2_SATS:
            raise FundingError(
                f"collateral {c} sats/side is below the v2 minimum "
                f"{MIN_COLLATERAL_V2_SATS}: the 8.0x user share would be dust")
        if c > MAX_COLLATERAL_SATS:
            raise FundingError("collateral per side exceeds half the "
                               "21M BTC money supply")

    def derived_vault_id(self):
        h = hashlib.sha256()
        h.update(bytes(self.user_pubkey)); h.update(bytes(self.hp_pubkey))
        for v in (self.p0_cents, self.mint_cents, self.created_at):
            h.update(v.to_bytes(8, "big"))
        return h.digest()

    @property
    def collateral_sats(self):
        return self.mint_cents * 100_000_000 // self.p0_cents

    @property
    def vault_sats(self):
        """What vout 0 pays: ``2C``, or ``2C + buffer`` in one UTXO."""
        return 2 * self.collateral_sats + self.buffer_sats

    @property
    def maturity(self):
        return self.created_at + MATURITY_SECONDS

    @property
    def terms_hash(self):
        """What both parties sign and the bundle binds to."""
        h = hashlib.sha256(b"SATD-GUARDED-TERMS-v2\x00")
        h.update(bytes(self.vault_id))
        h.update(bytes(self.user_pubkey)); h.update(bytes(self.hp_pubkey))
        for v in (self.p0_cents, self.mint_cents, self.created_at,
                  self.collateral_sats, self.buffer_sats):
            h.update(v.to_bytes(8, "big"))
        h.update(bytes(self.vault_script))
        if self.buffer_sats:
            # Own trailer, so unbuffered hashes are byte-identical to
            # before the wiring and no buffered terms can collide
            # with an unbuffered signature.
            h.update(b"\x00BUFFERED\x00")
            h.update(self.cet_fee_sats.to_bytes(8, "big"))
            for script in self.settlement_scripts.ordered():
                h.update(script)
        return h.digest()


@dataclass(frozen=True)
class FundingInput:
    txid_hex: str          # display order, as explorers print it
    vout: int
    value_sats: int
    owner: str             # "user" | "hp"
    prev_script: bytes

    def __post_init__(self):
        try:
            raw = bytes.fromhex(self.txid_hex)
        except (ValueError, TypeError):
            raise FundingError("input txid must be 64 hex characters")
        if len(raw) != 32:
            raise FundingError("input txid must be 64 hex characters")
        _int("vout", self.vout)
        _int("value_sats", self.value_sats, minimum=1)
        if self.owner not in ("user", "hp"):
            raise FundingError("input owner must be 'user' or 'hp'")
        if not _is_segwit_script(self.prev_script):
            raise FundingError(
                "funding inputs must be SegWit: a legacy witness would "
                "change the txid the pre-signed bundle spends")


def _varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


@dataclass(frozen=True)
class FundingPlan:
    """The frozen unsigned joint funding transaction.

    Canonical by construction: user inputs then HP inputs, each
    sorted by outpoint; vault at vout 0, then user change, HP change
    (each omitted only when exactly zero), anchor last.  Two parties
    given the same terms, inputs and fee derive the same bytes
    whatever order they listed inputs in -- tested.
    """
    terms: VaultTermsV2
    inputs: tuple
    fee_sats: int
    user_change_script: bytes
    hp_change_script: bytes

    def __post_init__(self):
        _int("fee_sats", self.fee_sats, minimum=1)
        inputs = tuple(self.inputs)
        if not inputs or any(not isinstance(i, FundingInput) for i in inputs):
            raise FundingError("inputs must be FundingInput objects")
        outpoints = [(i.txid_hex.lower(), i.vout) for i in inputs]
        if len(set(outpoints)) != len(outpoints):
            raise FundingError("the same outpoint appears twice; a joint "
                               "transaction cannot spend one coin twice")
        for owner in ("user", "hp"):
            if not any(i.owner == owner for i in inputs):
                raise FundingError(f"{owner} contributes no input; this is "
                                   "not a joint funding transaction")
        for name in ("user_change_script", "hp_change_script"):
            if not _is_segwit_script(getattr(self, name)):
                raise FundingError(f"{name} must be a SegWit script")
        ordered = tuple(sorted(inputs, key=lambda i: (
            0 if i.owner == "user" else 1, i.txid_hex.lower(), i.vout)))
        object.__setattr__(self, "inputs", ordered)
        self._changes()  # refuse short or dust-change plans at build time

    @property
    def extra_shares(self):
        """(user, hp) shares of fee+anchor; user pays the odd satoshi."""
        extra = self.fee_sats + ANCHOR_SATS
        return extra - extra // 2, extra // 2

    def _changes(self):
        changes = {}
        for owner, share in zip(("user", "hp"), self.extra_shares):
            have = sum(i.value_sats for i in self.inputs if i.owner == owner)
            # The issuer pre-funds the buffer with the lock
            # (simulate.py, AUD-01); the hedge provider owes C alone.
            buffer = self.terms.buffer_sats if owner == "user" else 0
            need = self.terms.collateral_sats + buffer + share
            if have < need:
                raise FundingError(
                    f"{owner} inputs {have} sats do not cover collateral "
                    f"{self.terms.collateral_sats}"
                    + (f" + buffer {buffer}" if buffer else "")
                    + f" + fee/anchor share {share}")
            change = have - need
            if 0 < change <= P2TR_DUST_SATS:
                raise FundingError(
                    f"{owner} change {change} sats is dust; adjust inputs "
                    "or fee -- dust is refused, never silently folded "
                    "into the fee of a frozen transaction")
            changes[owner] = change
        return changes

    @property
    def outputs(self):
        changes = self._changes()
        out = [(self.terms.vault_sats, bytes(self.terms.vault_script))]
        if changes["user"]:
            out.append((changes["user"], bytes(self.user_change_script)))
        if changes["hp"]:
            out.append((changes["hp"], bytes(self.hp_change_script)))
        out.append((ANCHOR_SATS, ANCHOR_SCRIPT))
        return tuple(out)

    @property
    def raw(self):
        """Non-witness serialization: the bytes the txid commits to."""
        b = bytearray((2).to_bytes(4, "little"))
        b += _varint(len(self.inputs))
        for i in self.inputs:
            b += bytes.fromhex(i.txid_hex)[::-1]
            b += i.vout.to_bytes(4, "little")
            b += b"\x00"  # empty scriptSig, SegWit inputs only
            b += FINAL_SEQUENCE.to_bytes(4, "little")
        b += _varint(len(self.outputs))
        for value, script in self.outputs:
            b += value.to_bytes(8, "little")
            b += _varint(len(script)) + script
        b += (0).to_bytes(4, "little")  # locktime
        return bytes(b)

    @property
    def txid_hex(self):
        return hashlib.sha256(hashlib.sha256(self.raw).digest()).digest()[::-1].hex()

    def declaration(self):
        """Plain data for the independent verifier -- no objects."""
        t = self.terms
        return {
            "vault_id": bytes(t.vault_id).hex(),
            "user_pubkey": bytes(t.user_pubkey).hex(),
            "hp_pubkey": bytes(t.hp_pubkey).hex(),
            "p0_cents": t.p0_cents, "mint_cents": t.mint_cents,
            "created_at": t.created_at,
            "vault_script": bytes(t.vault_script).hex(),
            "buffer_sats": t.buffer_sats,
            "fee_sats": self.fee_sats,
            "user_change_script": bytes(self.user_change_script).hex(),
            "hp_change_script": bytes(self.hp_change_script).hex(),
            "inputs": [{"txid": i.txid_hex.lower(), "vout": i.vout,
                        "value_sats": i.value_sats, "owner": i.owner,
                        "prev_script": bytes(i.prev_script).hex()}
                       for i in self.inputs],
        }


@dataclass(frozen=True)
class BundleEnvelope:
    """The whole pre-signed set, bound to one outpoint and terms hash."""
    vault_id: bytes
    terms_hash: bytes
    funding_txid_hex: str
    funding_vout: int
    entries: tuple            # combined_coverage.BundleEntry
    cet_txids_hex: tuple
    refund_txids_hex: tuple
    # Buffered form only, and then mandatory: (outcome_index,
    # raw_bytes) for all 603 CETs.  Txids alone cannot be checked
    # against the terms, which is exactly the claim the old refusal
    # existed to prevent.
    cet_txs: tuple = ()

    @property
    def digest(self):
        h = hashlib.sha256(b"SATD-GUARDED-BUNDLE-v2\x00")
        h.update(bytes(self.vault_id)); h.update(bytes(self.terms_hash))
        h.update(bytes.fromhex(self.funding_txid_hex))
        h.update(self.funding_vout.to_bytes(4, "big"))
        for e in sorted(self.entries,
                        key=lambda e: (tuple(e.subset), e.outcome_index)):
            h.update(bytes(e.subset))
            h.update(e.outcome_index.to_bytes(4, "big"))
            h.update(bytes(e.adaptor_point)); h.update(bytes(e.guard_ids))
            for s in e.guard_signatures:
                h.update(bytes(s))
        for txid in list(self.cet_txids_hex) + [None] + list(self.refund_txids_hex):
            h.update(b"\x00" if txid is None else bytes.fromhex(txid))
        for index, raw in sorted(self.cet_txs):
            h.update(index.to_bytes(4, "big"))
            h.update(len(raw).to_bytes(4, "big"))
            h.update(bytes(raw))
        return h.digest()


class ReplayRegistry:
    """Vault ids already funded (or uncertain), durable when given a path.

    A vault id is claimed *before* broadcast: the failure mode being
    prevented is funding the same vault twice, and a crash between
    broadcast and bookkeeping must leave the claim standing, not the
    door open.
    """

    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self._claims = {}
        if self.path and self.path.exists():
            self._claims = json.loads(self.path.read_text())

    def claim(self, vault_id_hex, txid_hex):
        if vault_id_hex in self._claims:
            raise FundingError(
                f"vault already claimed by funding tx "
                f"{self._claims[vault_id_hex]}; replay refused")
        self._claims[vault_id_hex] = txid_hex
        if self.path:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._claims, sort_keys=True))
            os.replace(tmp, self.path)


@dataclass
class FundingSession:
    plan: FundingPlan
    registry: ReplayRegistry
    guard_signature_verifier: object = None   # (entry, envelope) -> bool
    terms_signature_verifier: object = None   # (owner, terms_hash, sig) -> bool
    state: str = "frozen"
    _envelope: object = field(default=None, repr=False)
    _receipt: object = field(default=None, repr=False)

    def verify_bundle(self, envelope, party_terms_signatures):
        if self.state != "frozen":
            raise FundingError(f"bundle verification needs state 'frozen', "
                               f"not {self.state!r}")
        if self.guard_signature_verifier is None or \
                self.terms_signature_verifier is None:
            raise FundingError(
                "no cryptographic verifier injected (Rust "
                "verify_guard_adaptor wiring is gap item 2); refusing "
                "to call shape-checking verification")
        t = self.plan.terms
        if bytes(envelope.vault_id) != bytes(t.vault_id):
            raise FundingError("bundle is for a different vault")
        if bytes(envelope.terms_hash) != t.terms_hash:
            raise FundingError("bundle terms hash differs from the funded "
                               "terms; swapped terms refused")
        if envelope.funding_txid_hex.lower() != self.plan.txid_hex or \
                envelope.funding_vout != VAULT_VOUT:
            raise FundingError(
                "bundle spends a different outpoint than the frozen "
                "funding transaction; any input, fee or output change "
                "after signing orphans the bundle")
        for owner in ("user", "hp"):
            sig = (party_terms_signatures or {}).get(owner)
            if not sig or not self.terms_signature_verifier(
                    owner, t.terms_hash, sig):
                raise FundingError(f"{owner} signature over the terms "
                                   "hash missing or invalid")
        try:
            cets = [bytes.fromhex(x).hex() for x in envelope.cet_txids_hex]
            refunds = [bytes.fromhex(x).hex() for x in envelope.refund_txids_hex]
        except (ValueError, TypeError):
            raise FundingError("CET/refund txids must be hex")
        if any(len(x) != 64 for x in cets + refunds):
            raise FundingError("CET/refund txids must be 32 bytes")
        if not refunds or set(refunds) & set(cets) or \
                len(set(refunds)) != len(refunds):
            raise FundingError("bundle needs at least one refund, distinct "
                               "from every CET")
        if t.buffer_sats:
            if not envelope.cet_txs:
                raise FundingError(
                    "a buffered bundle must carry its 603 CET "
                    "transactions, not txids alone: contents are the "
                    "check that replaced the buffer refusal")
            try:
                summary = bc.verify_buffered_bundle(
                    list(envelope.entries),
                    bc.BufferedTerms(t.p0_cents, t.mint_cents, t.buffer_sats),
                    t.settlement_scripts, t.cet_fee_sats,
                    self.plan.txid_hex, VAULT_VOUT, envelope.cet_txs)
            except bc.BufferedBundleError as exc:
                raise FundingError(str(exc)) from exc
            if sorted(cets) != list(summary["cet_txids_hex"]):
                raise FundingError(
                    "the CET txids the bundle names are not the "
                    f"{bc.DISTINCT_BUFFERED_CETS} transactions that were "
                    "verified byte for byte; a verified set beside a "
                    "different named set funds neither")
        else:
            if envelope.cet_txs:
                raise FundingError(
                    "CET transactions in an unbuffered envelope: that "
                    "path checks txids only, and unchecked contents "
                    "must not ride a verified label")
            if len(cets) != DISTINCT_CETS or len(set(cets)) != DISTINCT_CETS:
                raise FundingError(
                    f"bundle must name {DISTINCT_CETS} distinct CET "
                    f"transactions, got {len(cets)} "
                    f"({len(set(cets))} distinct)")
            summary = cc.verify_bundle(list(envelope.entries))
        for entry in envelope.entries:
            if not self.guard_signature_verifier(entry, envelope):
                raise FundingError(
                    f"guard signatures failed cryptographic verification "
                    f"at subset {tuple(entry.subset)} outcome "
                    f"{entry.outcome_index}")
        self._envelope = envelope
        self.state = "bundle_verified"
        return {**summary, "bundle_digest": envelope.digest.hex(),
                "funding_txid": self.plan.txid_hex,
                "cet_transactions": len(cets), "refunds": len(refunds)}

    def publish(self, publisher):
        """``publisher(digest_hex, envelope) -> receipt dict with 'digest'``."""
        if self.state == "published":
            return self._receipt  # same bundle, idempotent; never a second
        if self.state != "bundle_verified":
            raise FundingError(f"publication needs a verified bundle, "
                               f"state is {self.state!r}")
        digest = self._envelope.digest.hex()
        receipt = publisher(digest, self._envelope)
        if not isinstance(receipt, dict) or receipt.get("digest") != digest:
            raise FundingError("publication receipt does not name the "
                               "verified bundle digest; not published")
        self._receipt = receipt
        self.state = "published"
        return receipt

    def fund(self, broadcaster):
        """``broadcaster(raw_bytes) -> txid_hex``.  Emulated transport."""
        if self.state != "published":
            raise FundingError(
                f"funding needs state 'published', not {self.state!r}: "
                "bundle verified whole, then published, then funded -- "
                "in that order, with no shortcut state")
        # Independent re-read of the exact bytes about to move.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import verify_funding
        checked = verify_funding.verify_funding_tx(
            self.plan.raw, self.plan.declaration())
        if checked["txid"] != self.plan.txid_hex:
            raise FundingError("independent verifier disagrees on the txid")
        self.registry.claim(bytes(self.plan.terms.vault_id).hex(),
                            self.plan.txid_hex)
        try:
            returned = broadcaster(self.plan.raw)
        except Exception as exc:  # may be in a mempool; never blind-retry
            self.state = "funding_uncertain"
            raise FundingError(
                f"broadcast outcome unknown ({exc!r}); vault id stays "
                "claimed and this session will not retry blindly -- "
                "check the chain for the frozen txid first") from exc
        if not isinstance(returned, str) or returned.lower() != self.plan.txid_hex:
            self.state = "funding_uncertain"
            raise FundingError("broadcaster returned a different txid than "
                               "the frozen transaction; outcome uncertain")
        self.state = "funded"
        return {"txid": self.plan.txid_hex, "vault_vout": VAULT_VOUT,
                "vault_sats": self.plan.terms.vault_sats,
                "fee_sats": self.plan.fee_sats,
                "bundle_digest": self._envelope.digest.hex(),
                "independent_check": checked}


def migration_gate(*, v1_funded, v1_vault_id, at_roll, attested_price_cents,
                   new_terms):
    """v1 -> v2 only at the roll; a funded v1 vault is never retrofitted.

    Returns the gate verdict as data.  The v1 cooperative 2-of-2 spend
    into the guarded output is the bilateral prototype's transaction
    (``tx.rs``) and Rust ``roll_tx_v2`` covers guarded-to-guarded;
    building the v1-to-v2 spend here is not claimed.
    """
    if v1_funded and not at_roll:
        raise FundingError("a funded v1 vault cannot be retrofitted with "
                           "guards; migration happens at the roll or not at all")
    if at_roll:
        _int("attested_price_cents", attested_price_cents, minimum=1)
        if bytes(new_terms.vault_id) == bytes(v1_vault_id):
            raise FundingError("successor must be a new vault id, not the "
                               "v1 vault wearing a guard leaf")
    return {"allowed": True, "path": "roll" if at_roll else "fresh_v2",
            "new_vault_id": bytes(new_terms.vault_id).hex(),
            "spend_builder": "not here: v1 bilateral tx.rs / Rust roll_tx_v2"}

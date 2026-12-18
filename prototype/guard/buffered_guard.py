"""Buffered guard policy: the 2C + buffer form, signed or refused.

Item 5's named residue in ``AUDIT_REMEDIATION_2026-12-17.md`` was
that ``guard_policy.py`` re-derives the unbuffered form only, while
the wired transaction (Rust ``satd-vault/src/buffered.rs``) locks
``2C + buffer`` and pays up to five outputs per CET, and the regtest
roll rehearsal plain-signed guards over a builder's transaction at a
scenario price, with no successor bundle or entry attestation
checked.  This module is that policy check, in the same labelled
emulation: one guard, its own key and durable state (inherited, not
copied), re-deriving every buffered act before signing it.

The acts, and what is re-derived:

1. **Buffered setup terms.**  Terms rebuilt from primitives; the
   buffer is not a request parameter to trust -- it must equal the
   published stability rate's satoshis for this collateral and cycle
   (``buffered_coverage.stability_buffer_sats``, imported), so a pair
   cannot guard-sign a zero, shrunken or inflated buffer.  The entry
   price is authenticated exact under the pinned v3 set *and* the
   buffer is inside a signature: the v3 message has no buffer field,
   so policy additionally requires the Rust buffered ``P0``
   attestation (``p0_message_buffered`` byte for byte: own domain,
   Rust guard-set id, parties, mint, ``P0``, buffer satoshis, the
   fund-share constant, window end, creation) under the pinned
   normal-tier group key, its window end equal to the v3 entry's.
   Two attestations until the v3 message carries the buffer itself;
   that port is item 2's, named, not faked here.  Scripts re-derived:
   vault, holder escrow, HP-leg escrow (5-of-7, CLTV fallback to the
   hedge provider of record), HP fee -- and the fund script is
   *pinned in the guard*, never named by the request, because fund
   custody (item 9) is open and a request-named fund is the pair's
   address wearing a label.  All 603 CET payouts recomputed through
   the verified form (``coverage/buffered_coverage.py``, which the
   coverage tests lock to the Rust vectors), the 603 Rust buffered
   outcome messages re-derived and bound by digest (two vaults
   differing only in buffer get different messages), and the terms
   refused at setup unless they settle in exactly 602 distinct
   transactions: a pre-signed fee that eats the buffer, or a vault
   small enough that dust folds collide, is refused before anyone
   adaptor-signs, not discovered at funding.
2. **Buffered setup bundle.**  The whole 21 x 603 bundle plus the
   603 CET transactions themselves, byte for byte, through the
   imported verifier; the funding outpoint is bound to this vault
   and refused if another vault in this guard's memory already
   spends it.
3. **Buffered refund update.**  Sequential daily slot, attested
   price, the five-output waterfall exact.  One policy correction to
   the unbuffered clamp, with the reason: the price is clamped only
   above 8.0x (where the clamp CET pays holders more than an exact
   refund).  Below the floor the exact price stands -- clamping up
   to 0.5x would pay the holder *less* and pay the buffer out in a
   crash, the opposite of subordination, and the tail-low CET (the
   whole net, live now) already pays at least the exact refund.
4. **Buffered cooperative roll, multi-input.**  Actually due, an
   attested price (never a scenario constant: the price is whatever
   the pinned set signed, to the cent), the successor verified whole
   *at roll time* -- terms, v3 entry, buffered ``P0`` signature,
   scripts, and its whole bundle and 603 CET bytes, which must spend
   output 0 of the exact roll transaction this guard re-derived, so
   a successor bundle built for any other funding is refused.
   Amounts are Rust ``roll_tx_buffered``'s: successor ``2C2 +
   buffer2``, old HP-leg escrow, HP fee, fund share, dust shares in
   the change and reported, top-ups distinct P2TR above dust and
   never the vault itself, underfunding and dust change refused.
   Two things the Rust builder deliberately left to policy are
   decided here: change pays only the successor HP's re-derived
   payout script (the funder of record; never the vault, an escrow
   or the fund), and the claimed roll transaction must equal the
   re-derived bytes exactly.  Slightly below the floor a roll may
   still close while the buffer covers the holder -- the buffer
   doing its job, as in Rust -- but a short holder settles, and
   above 8.0x the clamp CET pays holders more than a roll would
   lock, so both are refused.

What this is not, exactly: signatures are over re-derived policy
statements (the roll statement carries the exact transaction bytes),
not tapscript sighashes; bundle adaptor signatures are structural
here, cryptographic verification is ``coverage/guard_crypto.py`` and
announcement provenance is still open, so the outcome-message digest
binds what the guard re-derived, not proof that a submitted adaptor
point adapts it; top-up prevouts are claimed outpoints, amounts and
scripts, not chain-verified (a real sighash commits to them, and a
mis-stated prevout fails there, as regtest showed -- this emulation
has no chain to check them against); the funding transaction itself
is the funding builder's check, not repeated here; guard-set
rotation at the roll is not implemented (same pinned set, as the
Rust builder); holder- and HP-leg-escrow observation and
distribution for the buffered form are not in this slice -- the
HP leg belongs to BULL2 holders of record, whose burn evidence no
front has defined yet, and inventing it here would be a label, not a
policy.  Escrow amounts a CET or refund pays are nevertheless fully
committed above, to the satoshi, before funding.

Test keys only: no mainnet, no real funds, no token, no operators.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "coverage", _HERE.parent / "frost",
              _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v3  # noqa: E402
import auto_roll  # noqa: E402
import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import combined_coverage  # noqa: E402
import guard_policy as gp  # noqa: E402
import taproot_scripts  # noqa: E402

__all__ = [
    "BufferedGuardNode", "rust_guard_set_id", "p0_message_buffered",
    "outcome_message_buffered", "roll_shares", "roll_transaction",
    "STABILITY_FEE_BPS_ANNUAL", "BUFFER_DAYS", "MAX_TOPUP_INPUTS",
]

#: The published stability rate (engine ``token_ledger`` and the CLI
#: agree; a test pins this to both).  Rust takes the rate as a
#: per-cycle parameter; guard policy does not: a negotiable rate in
#: the request is a buffer the pair can shrink to nothing and still
#: call buffered.  Changing the rate is a policy change, made here.
STABILITY_FEE_BPS_ANNUAL = 300
#: One vault life: ``MATURITY_SECONDS`` is seven days, and the buffer
#: is priced for the cycle it protects, never a longer or shorter one.
BUFFER_DAYS = gp.MATURITY_SECONDS // 86_400
P0_MAX_AGE_SECONDS = 600       # guarded.rs, pinned by test
#: A roll is one vault input plus the funder's top-ups; an unbounded
#: input list is unbounded weight a guard would sign blind.
MAX_TOPUP_INPUTS = 16
_KIND_BYTE = {"tail_low": 0, "grid": 1, "tail_high": 2}   # buffered.rs

_require, _refuse = gp._require, gp._refuse
_exact_keys, _int, _hex = gp._exact_keys, gp._int, gp._hex


# ------------------------------------------------- Rust signed messages
def rust_guard_set_id(guard_xonly, oracle_xonly):
    """Rust ``GuardSet::set_id``: SHA256(domain || oracle || G1..G7)."""
    h = hashlib.sha256(b"SATD-GUARD-SET-v2")
    h.update(bytes(oracle_xonly))
    for key in guard_xonly:
        h.update(bytes(key))
    return h.digest()


def p0_message_buffered(set_id, terms, buffer_sats, window_end):
    """Rust ``buffered::p0_message_buffered``, field for field."""
    h = hashlib.sha256()
    h.update(b"SATD-P0-ATTESTATION-v2-BUFFERED")
    h.update(set_id)
    h.update(bytes.fromhex(terms["user_pubkey"]))
    h.update(bytes.fromhex(terms["hp_pubkey"]))
    for value in (terms["mint_cents"], terms["p0_cents"], buffer_sats,
                  bc.FUND_SHARE_STABILITY_BPS, window_end,
                  terms["created_at"]):
        h.update(value.to_bytes(8, "big"))
    return h.digest()


def outcome_message_buffered(set_id, vault_id, buffer_sats, outcome):
    """Rust ``buffered::outcome_message_buffered``, field for field."""
    h = hashlib.sha256()
    h.update(b"SATD-DLC-OUTCOME-v2-BUFFERED")
    h.update(bytes.fromhex(vault_id))
    h.update(set_id)
    h.update(buffer_sats.to_bytes(8, "big"))
    h.update(outcome.index.to_bytes(4, "big"))
    h.update(bytes([_KIND_BYTE[outcome.kind]]))
    h.update(outcome.price_bps.to_bytes(4, "big"))
    return h.digest()


# ------------------------------------------------------------------ roll
def roll_shares(terms, buffer_sats, price_cents):
    """The raw old-vault shares of a roll, Rust ``waterfall`` at cost 0.

    This is the one split reimplemented in the guard, because the
    verified CET form folds dust to the holder while a roll keeps
    dust in the change -- the raw shares are not recoverable from a
    folded payout.  The tests lock it to the Rust roll vectors
    (+10% and the 0.4999x dust roll, parsed from ``buffered.rs``)
    and to ``buffered_coverage.payout_at_price`` wherever no dust
    folds, so it cannot drift from the oracle silently.
    """
    _require(price_cents > 0, "bad_price", "zero roll price")
    total = 2 * terms["collateral_sats"] + buffer_sats
    owed = terms["mint_cents"] * gp.SATS_PER_BTC // price_cents
    holder = min(owed, total)
    buffer_paid = min(buffer_sats, total - holder)
    fund = buffer_paid * bc.FUND_SHARE_STABILITY_BPS // 10_000
    return {"holder_sats": holder,
            "hp_leg_sats": total - holder - buffer_paid,
            "hp_fee_sats": buffer_paid - fund, "fund_sats": fund,
            "shortfall_sats": owed - holder}


def _varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def roll_transaction(inputs, outputs):
    """Non-witness bytes of Rust ``roll_tx_buffered``'s transaction.

    Version 2, every input empty scriptSig at sequence
    ``0xfffffffe``, locktime 0, outputs in the order given.  The
    txid of these bytes is what the successor's CETs must spend.
    """
    b = bytearray((2).to_bytes(4, "little"))
    b += _varint(len(inputs))
    for txid_hex, vout in inputs:
        b += bytes.fromhex(txid_hex)[::-1]
        b += vout.to_bytes(4, "little")
        b += b"\x00"
        b += bc.CET_SEQUENCE.to_bytes(4, "little")
    b += _varint(len(outputs))
    for value, script in outputs:
        b += value.to_bytes(8, "little")
        b += _varint(len(script)) + script
    b += (0).to_bytes(4, "little")
    raw = bytes(b)
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    return raw, txid


def _payout_dict(payout):
    return {"holder_escrow_sats": payout.holder_sats,
            "hp_leg_escrow_sats": payout.hp_leg_sats,
            "hp_fee_sats": payout.hp_fee_sats,
            "fund_sats": payout.fund_sats,
            "anchor_sats": bc.ANCHOR_SATS,
            "dust_folded_sats": payout.dust_folded_sats,
            "shortfall_sats": payout.shortfall_sats}


def _buffered_terms(record_or_terms, buffer_sats=None):
    terms = record_or_terms.get("terms", record_or_terms)
    if buffer_sats is None:
        buffer_sats = record_or_terms["buffer_sats"]
    return bc.BufferedTerms(terms["p0_cents"], terms["mint_cents"],
                            buffer_sats)


def _settlement_scripts(scripts):
    return bc.SettlementScripts(
        bytes.fromhex(scripts["holder_escrow"]),
        bytes.fromhex(scripts["hp_leg_escrow"]),
        bytes.fromhex(scripts["hp_fee"]), bytes.fromhex(scripts["fund"]))


class BufferedGuardNode(gp.GuardNode):
    """A guard that also signs the buffered form; same key and state.

    ``fund_script`` is pinned at construction, beside the guard set
    and tier keys, and folded into the policy set id: two guards
    pinning different funds sign divergent statements and can never
    be counted together by an honest coordinator.
    """

    def __init__(self, *args, fund_script, **kwargs):
        super().__init__(*args, **kwargs)
        fund_script = bytes(fund_script)
        if len(fund_script) != 34 or fund_script[:2] != b"\x51\x20" \
                or bip340._lift_x(int.from_bytes(fund_script[2:],
                                                 "big")) is None:
            raise gp.GuardError(
                "the pinned fund script must be P2TR to a curve point")
        self._fund_script = fund_script
        self._rust_set_id = rust_guard_set_id(self._guards,
                                              self._tiers["normal"])
        h = hashlib.sha256(b"SATD-GUARD-POLICY-SET-BUFFERED-v1\x00")
        h.update(bytes.fromhex(self.policy_set_id))
        h.update(self._fund_script)
        h.update(self._rust_set_id)
        self.policy_set_id = h.hexdigest()

    @property
    def fund_script(self):
        return self._fund_script

    # -- setup ----------------------------------------------------------
    def _verify_buffered_setup(self, request, now, breaker):
        _exact_keys(request, {"terms", "buffer_sats", "scripts",
                              "cet_fee_sats", "refund_updates",
                              "escrow_fallback_locktime",
                              "entry_attestation", "buffered_p0"},
                    "buffered setup request")
        claimed = request["terms"]
        _exact_keys(claimed, {"vault_id", "user_pubkey", "hp_pubkey",
                              "p0_cents", "mint_cents",
                              "collateral_sats", "created_at",
                              "maturity"}, "terms")
        for field in ("p0_cents", "mint_cents", "collateral_sats",
                      "created_at", "maturity"):
            _int(claimed, field)
        user = _hex(claimed, "user_pubkey", 33)
        hp = _hex(claimed, "hp_pubkey", 33)
        terms = gp.derive_terms(
            user, hp, _int(claimed, "p0_cents"),
            _int(claimed, "mint_cents"), _int(claimed, "created_at", low=0))
        _require(claimed == terms, "terms_do_not_rederive",
                 "claimed vault id, collateral or maturity is not what "
                 "the primitive fields derive")
        _require(terms["created_at"] <= now + 600, "vault_from_the_future")
        _require(now < terms["maturity"], "setup_after_maturity",
                 "a vault whose life is over cannot be set up")
        buffer = bc.stability_buffer_sats(terms["collateral_sats"],
                                          STABILITY_FEE_BPS_ANNUAL,
                                          BUFFER_DAYS)
        _require(_int(request, "buffer_sats") == buffer and buffer > 0,
                 "buffer_out_of_policy",
                 f"the published {STABILITY_FEE_BPS_ANNUAL} bps/yr, "
                 f"{BUFFER_DAYS}-day buffer on this collateral is "
                 f"{buffer} sats; a shrunken, inflated or zero buffer "
                 "is not the buffered form")
        verdict = attestation_v3.verify_entry_price(
            request["entry_attestation"], tier_pubkeys=self._tiers,
            vault_id=terms["vault_id"], p0_cents=terms["p0_cents"],
            funding_at=terms["created_at"], breaker_active=breaker)
        _require(verdict.accepted, "entry_price_refused",
                 f"{verdict.reason}: {verdict.detail}")
        # The buffer inside a signature: the Rust buffered P0, under
        # the pinned normal-tier group key, same window as the v3 entry.
        p0 = request["buffered_p0"]
        _exact_keys(p0, {"p0_cents", "window_end", "signature"},
                    "buffered P0 attestation")
        window_end = _int(p0, "window_end", low=0)
        _require(_int(p0, "p0_cents") == terms["p0_cents"]
                 and window_end
                 == request["entry_attestation"]["twap_end"]
                 and window_end <= terms["created_at"]
                 and terms["created_at"] - window_end
                 <= P0_MAX_AGE_SECONDS,
                 "buffered_p0_refused",
                 "the buffered P0 must name this price and the v3 "
                 "entry's own window, fresh at creation")
        _require(bip340.schnorr_verify(
            self._tiers["normal"],
            p0_message_buffered(self._rust_set_id, terms, buffer,
                                window_end),
            _hex(p0, "signature", 64)),
            "buffered_p0_refused",
            "no pinned-oracle signature over this vault's exact "
            "buffer satoshis and fund share; an unbuffered or "
            "other-buffer attestation does not replay here")
        _require(request["refund_updates"] == gp.REFUND_UPDATES,
                 "refund_schedule_out_of_policy",
                 f"policy is exactly {gp.REFUND_UPDATES} daily updates")
        fallback = (terms["maturity"]
                    + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
        _require(request["escrow_fallback_locktime"] == fallback,
                 "fallback_out_of_policy",
                 "the CLTV fallback is maturity + 180 days by policy")
        total = 2 * terms["collateral_sats"] + buffer
        fee = _int(request, "cet_fee_sats")
        self._check_fee(fee, total, gp.PRESIGNED_FEE_CAP_BPS, "CET")
        try:
            scripts = {
                "vault": taproot_scripts.vault_script(
                    self._guards, user, hp).hex(),
                "holder_escrow": taproot_scripts.escrow_script(
                    self._guards, user, fallback).hex(),
                "hp_leg_escrow": taproot_scripts.escrow_script(
                    self._guards, hp, fallback).hex(),
                "hp_fee": taproot_scripts.hp_payout_script(hp).hex(),
                "fund": self._fund_script.hex(),
            }
            _settlement_scripts(scripts)   # P2TR, pairwise distinct
        except (taproot_scripts.ScriptError,
                bc.BufferedBundleError) as exc:
            _refuse("bad_terms", str(exc))
        _require(scripts["vault"] not in
                 {v for k, v in scripts.items() if k != "vault"},
                 "bad_terms",
                 "the vault script repeats a settlement script")
        _require(request["scripts"] == scripts, "scripts_do_not_rederive",
                 "a declared script is not the guarded script this "
                 "set, these parties and the pinned fund derive; "
                 "neither escrow nor the fund is an address the "
                 "requester gets to name")
        # Every CET, through the verified form; admissibility now,
        # not at funding.  Distinct payouts are distinct transactions
        # (scripts fixed and distinct, anchor fixed).
        bt = _buffered_terms(terms, buffer)
        cet_hash = hashlib.sha256(b"SATD-GUARD-BUFFERED-CET-SET-v1\x00")
        outcome_hash = hashlib.sha256(
            b"SATD-GUARD-BUFFERED-OUTCOME-MESSAGES-v1\x00")
        distinct = set()
        try:
            for outcome in combined_coverage.outcomes():
                payout = bc.cet_payout(bt, outcome, fee)
                distinct.add((payout.holder_sats, payout.hp_leg_sats,
                              payout.hp_fee_sats, payout.fund_sats))
                message = outcome_message_buffered(
                    self._rust_set_id, terms["vault_id"], buffer, outcome)
                outcome_hash.update(message)
                cet_hash.update(gp._canonical(
                    [outcome.index, outcome.kind,
                     bt.grid_price_cents(outcome),
                     _payout_dict(payout), message.hex()]))
            initial = _payout_dict(bc.payout_at_price(
                bt, terms["p0_cents"], fee + bc.ANCHOR_SATS))
        except bc.BufferedBundleError as exc:
            _refuse("buffered_form_inadmissible", str(exc))
        _require(len(distinct) == bc.DISTINCT_BUFFERED_CETS,
                 "buffered_form_inadmissible",
                 f"these terms settle in {len(distinct)} distinct CET "
                 f"transactions, not {bc.DISTINCT_BUFFERED_CETS}: a "
                 "pre-signed fee that eats the buffer collapses the "
                 "floor into tail-low, and a vault this small collides "
                 "grid steps or dust folds -- refused at setup, never "
                 "adaptor-signed smaller")
        schedule = gp.refund_schedule(terms["maturity"])
        record = {
            "form": "buffered", "terms": terms, "buffer_sats": buffer,
            "total_sats": total, "scripts": scripts, "cet_fee_sats": fee,
            "escrow_fallback_locktime": fallback,
            "refund_schedule": schedule,
            "cet_set_digest": cet_hash.hexdigest(),
            "outcome_messages_digest": outcome_hash.hexdigest(),
            "bundle_digest": None, "bundle_content_digest": None,
            "bundle_guard_set": None, "funding": None,
            "refunds": {"0": {"slot": 0, "price_cents": terms["p0_cents"],
                              "locktime": schedule[0], "fee_sats": fee,
                              "outputs": initial}},
            "rolled_to": None, "escrow": None,
        }
        body = {"vault_id": terms["vault_id"], "form": "buffered",
                "terms": terms, "buffer_sats": buffer,
                "total_sats": total, "scripts": scripts,
                "cet_fee_sats": fee,
                "escrow_fallback_locktime": fallback,
                "refund_schedule": schedule,
                "cet_set_digest": record["cet_set_digest"],
                "outcome_messages_digest":
                    record["outcome_messages_digest"],
                "distinct_cet_transactions": len(distinct),
                "entry_attestation": request["entry_attestation"],
                "buffered_p0": p0}
        return record, body

    def buffered_setup_terms(self, request, *, now, breaker_active=False):
        def work(payload):
            record, body = self._verify_buffered_setup(
                request, now, breaker_active)
            vault_id = record["terms"]["vault_id"]
            _require(vault_id not in payload["vaults"],
                     "vault_already_approved",
                     "one vault id, one setup, one form")
            return body, lambda p: p["vaults"].__setitem__(vault_id, record)
        return self._run("buffered_setup_terms", now, work)

    def _verify_buffered_bundle(self, payload, record, entries, cet_txs,
                                funding_txid, funding_vout):
        """Whole bundle + CET bytes, imported; outpoint bound once."""
        vault_id = record["terms"]["vault_id"]
        _require(isinstance(funding_txid, str)
                 and len(funding_txid) == 64
                 and all(c in "0123456789abcdef" for c in funding_txid)
                 and gp._is_int(funding_vout)
                 and 0 <= funding_vout <= 0xFFFF_FFFF
                 and isinstance(cet_txs, (list, tuple)),
                 "malformed_request",
                 "funding outpoint must be lowercase txid hex and a "
                 "u32 vout, and the CETs a list of pairs")
        for other_id, other in payload["vaults"].items():
            _require(other.get("funding") != {"txid": funding_txid,
                                              "vout": funding_vout}
                     or other_id == vault_id,
                     "bundle_refused",
                     "that funding outpoint already funds another "
                     "vault in this guard's memory")
        digest, content, summary = self._verify_bundle(
            payload, vault_id, entries)
        try:
            cets = bc.verify_buffered_cets(
                _buffered_terms(record), _settlement_scripts(
                    record["scripts"]), record["cet_fee_sats"],
                funding_txid, funding_vout, cet_txs)
        except bc.BufferedBundleError as exc:
            _refuse("bundle_refused", str(exc))
        return digest, content, summary, cets

    def buffered_setup_bundle(self, request, *, now):
        def work(payload):
            _exact_keys(request, {"vault_id", "entries", "cet_txs",
                                  "funding_txid", "funding_vout"},
                        "buffered bundle request")
            record = self._vault(payload, request["vault_id"], "buffered")
            _require(record["bundle_digest"] is None,
                     "bundle_already_approved")
            _require(now < record["terms"]["maturity"],
                     "setup_after_maturity")
            digest, content, summary, cets = self._verify_buffered_bundle(
                payload, record, request["entries"], request["cet_txs"],
                request["funding_txid"], request["funding_vout"])
            body = {"vault_id": request["vault_id"], "form": "buffered",
                    "cet_set_digest": record["cet_set_digest"],
                    "outcome_messages_digest":
                        record["outcome_messages_digest"],
                    "bundle_digest": digest,
                    "funding": {"txid": request["funding_txid"],
                                "vout": request["funding_vout"]},
                    "vault_sats": cets["vault_sats"],
                    "cet_outcomes": cets["cet_outcomes"],
                    "distinct_cet_transactions":
                        cets["distinct_cet_transactions"],
                    "output_shapes": {str(k): v for k, v in
                                      cets["output_shapes"].items()},
                    "entries": summary["entries"],
                    "guard_signatures": summary["guard_signatures"],
                    "cryptographic_adaptor_verification":
                        "not done here: coverage/guard_crypto.py, "
                        "announcement provenance still open"}
            def apply(p):
                kept = p["vaults"][request["vault_id"]]
                kept["bundle_digest"] = digest
                kept["bundle_content_digest"] = content
                kept["bundle_guard_set"] = list(summary["guard_set"])
                kept["funding"] = body["funding"]
            return body, apply
        return self._run("buffered_setup_bundle", now, work)

    # -- refund update ----------------------------------------------------
    def buffered_refund_update(self, request, *, now, breaker_active=False):
        """One daily slot, five outputs exact; clamp above 8.0x only."""
        def work(payload):
            _exact_keys(request, {"vault_id", "slot", "attestation",
                                  "fee_sats", "outputs", "locktime"},
                        "buffered refund request")
            record = self._vault(payload, request["vault_id"], "buffered")
            terms = record["terms"]
            _require(record["bundle_digest"] is not None,
                     "vault_not_funded_shape",
                     "no whole bundle, no funded vault, no refund")
            _require(record["rolled_to"] is None, "vault_already_spent")
            slot = _int(request, "slot")
            signed = sorted(int(s) for s in record["refunds"])
            _require(slot == signed[-1] + 1 and slot <= gp.REFUND_UPDATES,
                     "refund_slot_out_of_order",
                     f"slots are sequential; next is {signed[-1] + 1} "
                     f"of {gp.REFUND_UPDATES}")
            _require(now >= terms["created_at"] + slot * 86_400,
                     "refund_slot_not_due",
                     "a future slot signed today at a favourable price "
                     "is how the pair burns the crash update")
            locktime = record["refund_schedule"][slot]
            _require(now < locktime, "refund_slot_stale")
            _require(request["locktime"] == locktime,
                     "refund_locktime_mismatch",
                     "the locktime is the schedule pinned at setup")
            price = self._attested_price(
                request["attestation"], terms["vault_id"],
                {"roll_check"}, now, breaker_active)
            # Above 8.0x the clamp CET pays holders more; below the
            # floor the exact price subordinates the buffer and the
            # tail-low CET already pays at least as much.  See module.
            clamped = min(price, gp._grid_price_cents(terms["p0_cents"],
                                                      80_000))
            fee = _int(request, "fee_sats")
            self._check_fee(fee, record["total_sats"],
                            gp.LIVE_FEE_CAP_BPS, "refund")
            try:
                outputs = _payout_dict(bc.payout_at_price(
                    _buffered_terms(record), clamped, fee + bc.ANCHOR_SATS))
            except bc.BufferedBundleError as exc:
                _refuse("unrelayable_split", str(exc))
            _require(request["outputs"] == outputs,
                     "refund_split_mismatch",
                     f"the attested split is {outputs}; one satoshi "
                     "of buffer, leg, fee or fund moved anywhere is a "
                     "different refund")
            body = {"vault_id": terms["vault_id"], "form": "buffered",
                    "slot": slot, "attested_price_cents": price,
                    "clamped_price_cents": clamped, "locktime": locktime,
                    "fee_sats": fee, "outputs": outputs,
                    "scripts": record["scripts"],
                    "funding": record["funding"],
                    "attestation": request["attestation"]}
            def apply(p):
                p["vaults"][terms["vault_id"]]["refunds"][str(slot)] = {
                    "slot": slot, "price_cents": clamped,
                    "locktime": locktime, "fee_sats": fee,
                    "outputs": outputs}
            return body, apply
        return self._run("buffered_refund_update", now, work)

    # -- cooperative roll -------------------------------------------------
    def buffered_cooperative_roll(self, request, *, now,
                                  breaker_active=False):
        """Old buffered vault + top-ups into a whole-verified successor.

        The successor's bundle is checked against output 0 of the
        re-derived roll transaction itself, and the expensive whole
        check runs last, so a diverting roll is refused cheaply.
        The successor entry is checked with the breaker off only
        because the roll price already passed breaker policy at the
        same price: the breaker pauses minting, never exits.
        """
        def work(payload):
            _exact_keys(request, {"old_vault_id", "price_attestation",
                                  "new_setup", "new_bundle_entries",
                                  "new_cet_txs", "topups", "fee_sats",
                                  "roll_tx_hex"}, "buffered roll request")
            record = self._vault(payload, request["old_vault_id"],
                                 "buffered")
            terms = record["terms"]
            _require(record["bundle_digest"] is not None
                     and record["funding"] is not None,
                     "vault_not_funded_shape")
            _require(record["rolled_to"] is None, "vault_already_spent")
            _require(now < terms["maturity"] + 7 * 86_400,
                     "roll_in_refund_era",
                     "the earliest refund is live; a roll now races it")
            price = self._attested_price(
                request["price_attestation"], terms["vault_id"],
                {"roll_check", "maturity"}, now, breaker_active)
            _require(now >= terms["maturity"]
                     or auto_roll.roll_trigger_fires(terms["p0_cents"],
                                                     price),
                     "roll_not_due",
                     "neither maturity nor the +-30% trigger; repeated "
                     "undue rolls would defer maturity forever")
            _require(price * 10_000 <= terms["p0_cents"] * 80_000,
                     "roll_outside_committed_range",
                     "above 8.0x the clamp CET pays the holder escrow "
                     "more than a roll at the exact price would lock")
            shares = roll_shares(terms, record["buffer_sats"], price)
            _require(shares["shortfall_sats"] == 0, "holder_short",
                     "the holder is short at the roll price, buffer "
                     "included: this vault settles, it does not roll "
                     "at the same notional")
            new_record, new_body = self._verify_buffered_setup(
                request["new_setup"], now, False)
            new = new_record["terms"]
            _require(new["vault_id"] not in payload["vaults"],
                     "vault_already_approved")
            _require(new["mint_cents"] == terms["mint_cents"],
                     "roll_changes_mint",
                     "a roll touches no SATD: same mint, to the cent")
            _require(new["p0_cents"] == price, "roll_entry_not_attested",
                     "the successor's P0 is the attested price exactly, "
                     "to the cent, never a scenario constant")
            _require(new["created_at"] > terms["created_at"],
                     "successor_not_after_old")
            _require(shares["holder_sats"] == new["collateral_sats"],
                     "holder_leg_not_successor_collateral")
            _require(new_record["scripts"]["vault"] not in
                     {record["scripts"][k] for k in
                      ("holder_escrow", "hp_leg_escrow", "hp_fee", "fund")},
                     "successor_repeats_settlement_script")
            fee = _int(request, "fee_sats")
            self._check_fee(fee, record["total_sats"],
                            gp.LIVE_FEE_CAP_BPS, "roll")
            topups = request["topups"]
            _require(isinstance(topups, list)
                     and 1 <= len(topups) <= MAX_TOPUP_INPUTS,
                     "malformed_request",
                     f"1..{MAX_TOPUP_INPUTS} top-up inputs; the new HP "
                     "side, buffer and fee are new money")
            seen = {(record["funding"]["txid"], record["funding"]["vout"])}
            inputs = [(record["funding"]["txid"],
                       record["funding"]["vout"])]
            topup_total = 0
            for topup in topups:
                _exact_keys(topup, {"txid", "vout", "sats", "script"},
                            "top-up input")
                _hex(topup, "txid", 32)
                vout = _int(topup, "vout", low=0, high=0xFFFF_FFFF)
                sats = _int(topup, "sats", low=0,
                            high=21_000_000 * gp.SATS_PER_BTC)
                script = _hex(topup, "script", 34)
                _require((topup["txid"], vout) not in seen,
                         "topup_repeats_outpoint",
                         "a repeated input, or the vault as its own "
                         "top-up, funds nothing twice")
                seen.add((topup["txid"], vout))
                _require(script[:2] == b"\x51\x20"
                         and bip340._lift_x(int.from_bytes(script[2:],
                                                           "big"))
                         is not None and sats > gp.P2TR_DUST_SATS,
                         "bad_topup_input",
                         "top-ups are P2TR outputs above dust")
                inputs.append((topup["txid"], vout))
                topup_total += sats
            # Dust shares are not outputs; their sats stay in the
            # change, reported -- never folded into the successor,
            # whose amount is exact, and never into the fee.
            dust = 0
            paid = {}
            for name in ("hp_leg_sats", "hp_fee_sats", "fund_sats"):
                value = shares[name]
                if 0 < value <= gp.P2TR_DUST_SATS:
                    dust += value
                    value = 0
                paid[name] = value
            outputs_total = new_record["total_sats"] + sum(paid.values())
            needed = outputs_total + fee - record["total_sats"]
            _require(topup_total >= needed, "topup_underfunds_roll",
                     f"the successor, its buffer and the fee need "
                     f"{needed} top-up sats; {topup_total} were offered")
            change = topup_total - needed
            _require(change == 0 or change > gp.P2TR_DUST_SATS,
                     "dust_change",
                     "adjust the top-up; nothing burns silently")
            outputs = [(new_record["total_sats"],
                        bytes.fromhex(new_record["scripts"]["vault"]))]
            for name, key in (("hp_leg_sats", "hp_leg_escrow"),
                              ("hp_fee_sats", "hp_fee"),
                              ("fund_sats", "fund")):
                if paid[name] > 0:
                    outputs.append((paid[name],
                                    bytes.fromhex(record["scripts"][key])))
            if change > 0:
                # Policy's pin, where the Rust builder takes an input:
                # the successor HP of record, re-derived.
                outputs.append((change, bytes.fromhex(
                    new_record["scripts"]["hp_fee"])))
            raw, txid = roll_transaction(inputs, outputs)
            _require(request["roll_tx_hex"] == raw.hex(),
                     "roll_transaction_mismatch",
                     "the claimed roll is not the transaction "
                     "re-derived from the attested price, both terms, "
                     "the pinned scripts, the top-ups and the fee; one "
                     "satoshi of buffer moved to change, fee or any "
                     "leg is a different transaction")
            digest, content, summary, cets = self._verify_buffered_bundle(
                payload, new_record, request["new_bundle_entries"],
                request["new_cet_txs"], txid, 0)
            amounts = {"new_vault_sats": new_record["total_sats"],
                       "new_buffer_sats": new_record["buffer_sats"],
                       **paid, "dust_to_change_sats": dust,
                       "topup_needed_sats": needed,
                       "topup_sats": topup_total,
                       "change_sats": change,
                       "change_script": new_record["scripts"]["hp_fee"],
                       "fee_sats": fee}
            body = {"old_vault_id": terms["vault_id"], "form": "buffered",
                    "attested_price_cents": price,
                    "new_vault_id": new["vault_id"],
                    "new_setup": new_body, "new_bundle_digest": digest,
                    "new_distinct_cet_transactions":
                        cets["distinct_cet_transactions"],
                    "roll_tx_hex": raw.hex(), "roll_txid": txid,
                    "topups": topups, "amounts": amounts,
                    "old_scripts": record["scripts"],
                    "old_funding": record["funding"],
                    "price_attestation": request["price_attestation"],
                    "topup_prevouts":
                        "claimed, not chain-verified in emulation; a "
                        "real sighash commits to them"}
            def apply(p):
                new_record["bundle_digest"] = digest
                new_record["bundle_content_digest"] = content
                new_record["bundle_guard_set"] = list(summary["guard_set"])
                new_record["funding"] = {"txid": txid, "vout": 0}
                p["vaults"][new["vault_id"]] = new_record
                p["vaults"][terms["vault_id"]]["rolled_to"] = new["vault_id"]
            return body, apply
        return self._run("buffered_cooperative_roll", now, work)

"""The buffered successor bundle and exact migration bytes, in emulation.

``custodied_migration.py`` named this residue exactly: "the successor
bundle's buffered verification and roll amounts re-derived from an
attested price, transaction bytes/sighashes/regtest".  This module
closes the bundle, the amounts and the bytes.  Sighashes and
witnesses followed in ``migration_sighash.py``; the regtest
rehearsal stays a named residue (a node is present in this
environment -- ``~/.local/bin/bitcoind``; an earlier check here
looked only on ``PATH`` and said otherwise, corrected 2026-12-18),
the signatures over a
migration act remain domain-separated policy statements, and nothing
here claims a node relayed, accepted or mined anything.  What the
bytes prove is that one exact non-witness transaction -- version 2,
empty scriptSigs, the Rust spend sequence, locktime 0 -- spends the
inventoried coin and its declared top-ups into the re-derived coins
and shares, to the satoshi, and that the successor's 603 CETs spend
output 0 of that transaction and no other.

Why the old terms can be believed without this guard's old record.
An inventory exists precisely because two guards may never have seen
a vault, so requiring a local record would strand the guards the
inventory was for.  The terms arrive with the request and are bound,
not trusted: the vault id re-derives from the parties, ``P0``, mint
and creation (``guard_policy.derive_terms``), and that id, the
parties, the maturity, the old epoch's script and the satoshis are
exactly what five old guards signed into the inventory.  The
satoshis must be ``2C + buffer`` at the published policy buffer, so
an unbuffered or shrunken-buffer coin cannot migrate as buffered,
and a different ``P0`` or mint is a different vault id.  The old
entry attestation is not re-checked and need not be: the price it
attested is inside the id the quorum signed.

Who verifies, who signs.  A current-set ``BufferedGuardNode``
verifies the successor whole through its own acts, imported, never a
second formula: setup terms under the current guards (v3 entry, the
Rust buffered ``P0`` signature, scripts, 602 distinct CETs), then,
last, the whole 21 x 603 bundle and the 603 CET transactions byte
for byte against output 0 of the re-derived roll.  Roll amounts are
``buffered_guard.roll_shares`` at the price the pinned set attested,
to the cent, never a scenario constant.  One destination differs
from the same-set roll, deliberately: a live transaction chooses
its destinations, so the old HP-leg escrow is born under the
*current* set on the old fallback clock, as ``vault_migration.py``
decided -- the same-set guard's stored old script would grow the
old tail the rotation exists to drain.  The body this returns is
then signed by five old guards and both parties (the old leaf) and
burned through custodied decision memory; the verifying guard signs
none of it, exactly as before.

Restart, stated precisely.  The bundle entries are not stored --
the guard store has never kept them, only digests -- so a reopening
re-proves the quorum, the clocks, the conservation and the exact
transaction bytes against the body, and the digests are what the
quorum signed after the whole verification above.  It does not
re-verify 12,663 entries it does not hold, and does not pretend to.
Bundle adaptor signatures are structural plus distinctness here, as
in the guard; cryptographic adaptor verification and announcement
provenance stay ``coverage/``'s named gate.  Top-up prevouts are
claimed, not chain-verified.  The same pair rolls the vault (a
different hedge provider is the roll policy's question), trigger
rolls before maturity are not claimed, settlement bytes stay the
observer seam, and below quorum and who chooses a successor stay
the author's open decisions.  Labelled test keys, one process, no
mainnet, no real funds, no token.
"""

from __future__ import annotations

import buffered_guard as bg   # puts coverage/frost/keeper on the path
import buffered_coverage as bc
import combined_coverage
import guard_policy as gp
import taproot_scripts
import vault_migration as vm

__all__ = ["verify_buffered_migration_roll", "escrow_sweep_body",
           "MAX_BUNDLE_ENTRIES", "MAX_CET_TXS"]

#: Counted before any derivation or cryptography: the committed
#: bundle is exactly 21 subsets x 603 outcomes, and a longer list is
#: a denial of service wearing a bundle.
MAX_BUNDLE_ENTRIES = 21 * 603
MAX_CET_TXS = 603

_require, _refuse = gp._require, gp._refuse


def _guarded(call, *args, **kwargs):
    # The guard's acts raise its internal refusal, converted at its
    # signing chokepoint; here there is no chokepoint, so the
    # conversion is this module's boundary, reason and detail kept.
    try:
        return call(*args, **kwargs)
    except gp._Refuse as refusal:
        raise gp.GuardError(
            f"{refusal.reason}: {refusal.detail}") from None


def _live_coin(ledger, outpoint, kinds):
    _require(isinstance(outpoint, str) and len(outpoint) <= 80,
             "malformed_request", "malformed outpoint")
    coin = ledger.coins.get(outpoint)
    _require(coin is not None and coin["kind"] in kinds
             and coin["epoch"] < ledger.current_epoch,
             "unknown_coin",
             "that coin stands in no attested old inventory, or is "
             "not an old coin of the kind this act moves")
    return coin


def verify_buffered_migration_roll(node, ledger, request, *, now,
                                   breaker_active=False):
    return _guarded(_verify_roll, node, ledger, request, now=now,
                    breaker_active=breaker_active)


def _verify_roll(node, ledger, request, *, now, breaker_active=False):
    """One buffered migration roll, verified whole; the unsigned body.

    ``node`` is a current-set buffered guard, ``ledger`` the drain
    whose inventory holds the old coin.  The expensive bundle check
    runs last, so a diverting roll is refused cheaply; counts and
    sizes are refused before anything at all.  The body returned is
    what five old guards and both parties sign -- this function
    signs nothing and records nothing.
    """
    _require(isinstance(node, bg.BufferedGuardNode),
             "malformed_request",
             "the successor is verified by a buffered guard or not "
             "at all")
    _require([k.hex() for k in node._guards]
             == ledger.sets[ledger.current_epoch],
             "wrong_set",
             "this guard does not stand at the ledger's current "
             "set; a retired or forked set verifies no successor")
    gp._exact_keys(request, {"coin", "old_terms", "price_attestation",
                             "new_setup", "new_bundle_entries",
                             "new_cet_txs", "topups", "fee_sats",
                             "roll_tx_hex"}, "buffered migration roll")
    entries, cet_txs = request["new_bundle_entries"], request["new_cet_txs"]
    _require(isinstance(entries, (list, tuple))
             and len(entries) <= MAX_BUNDLE_ENTRIES
             and isinstance(cet_txs, (list, tuple))
             and len(cet_txs) <= MAX_CET_TXS
             and isinstance(request["roll_tx_hex"], str)
             and len(request["roll_tx_hex"])
             <= 2 * vm.MAX_MIGRATION_TX_BYTES
             and isinstance(request["topups"], list)
             and len(request["topups"]) <= vm.MAX_MIGRATION_TOPUPS,
             "oversize_request",
             f"at most {MAX_BUNDLE_ENTRIES} bundle entries, "
             f"{MAX_CET_TXS} CETs, {vm.MAX_MIGRATION_TOPUPS} top-ups "
             f"and {vm.MAX_MIGRATION_TX_BYTES} transaction bytes; "
             "counted before any derivation or cryptography")
    coin = _live_coin(ledger, request["coin"], ("vault",))
    _require(coin["maturity"] <= now
             < coin["maturity"] + 7 * 86_400, "roll_not_due",
             "a migration roll stands at maturity and before the "
             "refund era; trigger rolls are not claimed here")

    # The old terms, bound to the inventoried coin, never trusted.
    claimed = request["old_terms"]
    gp._exact_keys(claimed, {"vault_id", "user_pubkey", "hp_pubkey",
                             "p0_cents", "mint_cents",
                             "collateral_sats", "created_at",
                             "maturity"}, "old terms")
    for field in ("p0_cents", "mint_cents", "collateral_sats",
                  "created_at", "maturity"):
        gp._int(claimed, field)
    terms = gp.derive_terms(
        gp._hex(claimed, "user_pubkey", 33),
        gp._hex(claimed, "hp_pubkey", 33), claimed["p0_cents"],
        claimed["mint_cents"], gp._int(claimed, "created_at", low=0))
    buffer = bc.stability_buffer_sats(terms["collateral_sats"],
                                      bg.STABILITY_FEE_BPS_ANNUAL,
                                      bg.BUFFER_DAYS)
    _require(claimed == terms
             and terms["vault_id"] == coin["vault_id"]
             and terms["user_pubkey"] == coin["user_pubkey"]
             and terms["hp_pubkey"] == coin["hp_pubkey"]
             and terms["maturity"] == coin["maturity"]
             and coin["sats"] == 2 * terms["collateral_sats"] + buffer
             and buffer > 0,
             "old_terms_not_the_coin",
             "the terms are not the inventoried coin: id, parties, "
             "maturity and 2C + the policy buffer are what five old "
             "guards signed, and an unbuffered coin does not "
             "migrate as buffered")

    price = node._attested_price(
        request["price_attestation"], terms["vault_id"],
        {"roll_check", "maturity"}, now, breaker_active)
    _require(price * 10_000 <= terms["p0_cents"] * 80_000,
             "roll_outside_committed_range",
             "above 8.0x the clamp CET pays holders more than a "
             "roll at the exact price would lock")
    shares = bg.roll_shares(terms, buffer, price)
    _require(shares["shortfall_sats"] == 0, "holder_short",
             "the holder is short at the attested price, buffer "
             "included: this vault settles into old escrows, it "
             "does not roll at the same notional")

    # The successor, whole, under the current set.  Breaker off for
    # the entry only because the roll price already passed breaker
    # policy at the same price, as in the same-set roll.
    new_record, _ = node._verify_buffered_setup(
        request["new_setup"], now, False)
    new = new_record["terms"]
    _require(new["user_pubkey"] == terms["user_pubkey"]
             and new["hp_pubkey"] == terms["hp_pubkey"],
             "successor_changes_parties",
             "the same pair rolls a migrating vault; a different "
             "hedge provider is the roll policy's question")
    _require(new["mint_cents"] == terms["mint_cents"]
             and new["p0_cents"] == price
             and shares["holder_sats"] == new["collateral_sats"]
             and coin["maturity"] <= new["created_at"] <= now,
             "successor_not_the_roll",
             "same mint, P0 the attested price to the cent, the "
             "holder leg exactly the successor collateral, created "
             "in the roll window")
    fee = gp._int(request, "fee_sats")
    node._check_fee(fee, coin["sats"], gp.LIVE_FEE_CAP_BPS, "roll")

    seen = {(coin["txid"], coin["vout"])}
    topups = [ledger._topup(t, seen) for t in request["topups"]]
    _require(topups, "malformed_request",
             "the successor side, buffer and fee are new money")
    topup_total = sum(t["sats"] for t in topups)
    dust, paid = 0, {}
    for name in ("hp_leg_sats", "hp_fee_sats", "fund_sats"):
        value = shares[name]
        if 0 < value <= gp.P2TR_DUST_SATS:
            dust += value
            value = 0
        paid[name] = value
    needed = (new_record["total_sats"] + sum(paid.values()) + fee
              - coin["sats"])
    _require(topup_total >= needed, "topup_underfunds_roll",
             f"the successor, its buffer and the fee need {needed} "
             f"top-up sats; {topup_total} were offered")
    change = topup_total - needed
    _require(change == 0 or change > gp.P2TR_DUST_SATS, "dust_change",
             "adjust the top-up; nothing burns silently")

    # The exact bytes.  The old HP leg under the current set, on the
    # old fallback clock; change only to the HP of record.
    fallback = (coin["maturity"]
                + gp.ESCROW_FALLBACK_AFTER_MATURITY_SECONDS)
    hp_escrow = taproot_scripts.escrow_script(
        node._guards, bytes.fromhex(coin["hp_pubkey"]), fallback)
    hp_script = bytes.fromhex(new_record["scripts"]["hp_fee"])
    outputs = [(new_record["total_sats"],
                bytes.fromhex(new_record["scripts"]["vault"]))]
    if paid["hp_leg_sats"]:
        outputs.append((paid["hp_leg_sats"], hp_escrow))
    if paid["hp_fee_sats"]:
        outputs.append((paid["hp_fee_sats"], hp_script))
    if paid["fund_sats"]:
        outputs.append((paid["fund_sats"], node.fund_script))
    if change:
        outputs.append((change, hp_script))
    raw, txid = bg.roll_transaction(
        [(coin["txid"], coin["vout"])]
        + [(t["txid"], t["vout"]) for t in topups], outputs)
    _require(request["roll_tx_hex"] == raw.hex(),
             "roll_transaction_mismatch",
             "the claimed roll is not the transaction re-derived "
             "from the attested price, both terms, the current "
             "set's scripts, the top-ups and the fee; the old HP "
             "leg under the old set, or one satoshi of buffer moved "
             "anywhere, is a different transaction")

    # Last, the whole bundle and the 603 CET bytes spending this
    # roll's output 0 -- a successor built for any other funding,
    # or spliced from two bundles, dies here.
    _require(all(isinstance(e, combined_coverage.BundleEntry)
                 for e in entries), "malformed_request",
             "bundle entries must be BundleEntry objects")
    try:
        summary = combined_coverage.verify_bundle(entries)
    except combined_coverage.CoverageBundleError as exc:
        _refuse("bundle_refused", str(exc))
    signatures = [bytes(s) for e in entries for s in e.guard_signatures]
    _require(len(set(signatures)) == len(signatures), "bundle_refused",
             "a guard adaptor signature is reused across entries")
    try:
        cets = bc.verify_buffered_cets(
            bg._buffered_terms(new_record),
            bg._settlement_scripts(new_record["scripts"]),
            new_record["cet_fee_sats"], txid, 0, cet_txs)
    except bc.BufferedBundleError as exc:
        _refuse("bundle_refused", str(exc))

    body = {
        "kind": "roll_vault_buffered", "at": new["created_at"],
        "coin": request["coin"],
        "successor": {"vault_id": new["vault_id"], "txid": txid,
                      "vout": 0, "sats": new_record["total_sats"]},
        "hp_leg_escrow": ({"txid": txid, "vout": 1,
                           "sats": paid["hp_leg_sats"]}
                          if paid["hp_leg_sats"] else None),
        "topups": topups, "topup_sats": topup_total,
        "hp_fee_sats": paid["hp_fee_sats"],
        "fund_sats": paid["fund_sats"], "change_sats": change,
        "dust_to_change_sats": dust, "fee_sats": fee,
        "attested_price_cents": price,
        "bundle_digest": gp.bundle_digest(new["vault_id"], entries),
        "cet_set_digest": new_record["cet_set_digest"],
        "outcome_messages_digest":
            new_record["outcome_messages_digest"],
        "distinct_cet_transactions": cets["distinct_cet_transactions"],
        "fund_script": node.fund_script.hex(), "tx_hex": raw.hex()}
    # The ledger judges its own body before anyone signs it: clocks,
    # conservation, scripts and the bytes again, independently.
    return ledger.prepare(body), {
        "entries": summary["entries"],
        "guard_signatures": summary["guard_signatures"],
        "cet_outcomes": cets["cet_outcomes"],
        "distinct_cet_transactions": cets["distinct_cet_transactions"],
        "txid": txid, "tx_bytes": len(raw),
        "cryptographic_adaptor_verification":
            "not done here: coverage/guard_crypto.py, announcement "
            "provenance still open"}


def escrow_sweep_body(ledger, coin_outpoint, topup, *, at):
    """An escrow sweep as exact bytes; the unsigned, judged body.

    The fee is the declared top-up, exactly, the one output is the
    current set's escrow on the original fallback clock preserving
    the satoshis, and ``ledger.prepare`` re-derives and re-parses
    all of it before five old guards sign.  A top-up at or below
    dust is refused there: a fee input no node relays sweeps
    nothing.
    """
    coin = _live_coin(ledger, coin_outpoint,
                      ("holder_escrow", "hp_leg_escrow"))
    checked = ledger._topup(topup, {(coin["txid"], coin["vout"])})
    script = vm.coin_script(ledger.sets[ledger.current_epoch],
                            coin["kind"], coin["user_pubkey"],
                            coin["hp_pubkey"],
                            coin["fallback_locktime"])
    raw, txid = bg.roll_transaction(
        [(coin["txid"], coin["vout"]),
         (checked["txid"], checked["vout"])],
        [(coin["sats"], bytes.fromhex(script))])
    return ledger.prepare({
        "kind": "migrate_escrow_tx", "at": at, "coin": coin_outpoint,
        "successor": {"txid": txid, "vout": 0}, "topup": checked,
        "topup_sats": checked["sats"], "fee_sats": checked["sats"],
        "tx_hex": raw.hex()})

"""The CET terms both ends of a vault's life re-derive.  EMULATION.

Moved out of ``engine_exits.py`` unchanged (2026-12-18,
``PRESIGNED_SET_DECISION.md``) for one reason: the birth path must
re-derive the presigned settlement set from the record's terms, and
the exit path must re-derive the settlement that actually landed,
and two copies of the waterfall would be two waterfalls the day one
of them was edited.  ``engine_exits`` re-exports every name here, so
its callers and tests read the same surface as before; the only
change in the move is the refusal type, which the exits wrapper
translates back to ``WiringRefused``.

What a CET is here: the continuous waterfall at one declared
outcome price, tag scripts, unsigned inputs.  Since 2026-12-18
(``GRID_COMPLETENESS_DECISION.md``) this module also owns the
presigned grid a birth must carry whole -- the guarded vault's own
603 outcomes, mirrored constant for constant, never a second grid
invented for the bridge.  No adaptor signature and no Bitcoin
Script exist in this emulation, the compelled settlement path
still books the continuous waterfall at its attested price, and
nothing in this module claims otherwise.

Standard library only.  No real money, no mainnet, no token.
"""

from __future__ import annotations

import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "engine")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from bridge import ESCROW_SCRIPT, escrow_commitment  # noqa: E402
from chains import canonical, encode_tx  # noqa: E402
from token_ledger import FUND_SHARE_STABILITY_BPS  # noqa: E402

HP_LEG_SCRIPT = "satd-hp-leg-v2"
FUND_LEG_SCRIPT = "satd-fund-leg-v2"
# The pre-signed CET fee of the design (212 vB at 1 sat/vB, the
# simulate.py / ledger default).  Fixed, not presented: a fee the
# presenter could raise is satoshis taken from the hedge provider in
# the core and from the holder in the low tail.  Fee bumping and
# child-pays-for-parent are not wired; named in the limits.
CET_FEE_SATS = 212
SATS_PER_BTC = 100_000_000
# The presigned grid, mirrored from the guarded vault that decided
# it (satd-vault terms.rs / cet.rs / guarded.rs; the bridge tests
# parse those sources and fail if any of these drift, the same
# discipline coverage/combined_coverage.py already keeps): tail-low,
# 301 core steps 0.5x-2.0x at 50 bps, 300 upper steps to 8.0x at
# 200 bps, tail-high.  603 outcomes, every positive price mapping
# to exactly one of them under the guarded vault's selection rule.
RANGE_MIN_BPS = 5_000
CET_STEP_BPS = 50
CET_COUNT = 301
RANGE_V2_MAX_BPS = 80_000
UPPER_STEP_BPS = 200
OUTCOME_V2_COUNT = 603
# Policy, not a market claim (10**12 cents is ten billion dollars a
# bitcoin): no grid price past it, so an entry price past an eighth
# of it has no grid and is refused by bound before any waterfall
# arithmetic touches a caller integer with 200,000 digits.
MAX_OUTCOME_PRICE_CENTS = 10 ** 12


class CetRefused(ValueError):
    """Terms or a price no CET exists for, by name."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def hp_leg_commitment(vault_id):
    return hashlib.sha256(
        b"satd-wired-hp-leg-v1\x00" + canonical(
            {"vault_id": vault_id})).hexdigest()


def fund_leg_commitment(vault_id):
    return hashlib.sha256(
        b"satd-wired-fund-leg-v1\x00" + canonical(
            {"vault_id": vault_id})).hexdigest()


def _validated_terms(mint_cents, p0_cents, total_sats):
    if not all(_is_int(v) and v > 0 for v in
               (mint_cents, p0_cents, total_sats)):
        raise CetRefused("CET terms and prices are positive integers")
    per_side = mint_cents * SATS_PER_BTC // p0_cents
    buffer_sats = total_sats - 2 * per_side
    if buffer_sats < 0 or total_sats <= CET_FEE_SATS:
        raise CetRefused(
            "locked total does not cover 2C and the pre-signed CET "
            "fee; no split exists to re-derive")
    return per_side, buffer_sats, total_sats - CET_FEE_SATS


def cet_split_sats(mint_cents, p0_cents, total_sats, p1_cents):
    """The settlement split, re-derived from terms and price alone.

    The normative integer waterfall of ``simulate.py::cet_payout_sats``
    (holder first at ``floor(M/P1)``, the pre-funded buffer
    subordinated to the holder, 20% of the paid buffer to the fund,
    the rest of the buffer and the residual to the hedge provider),
    with one council decision recorded here because the wired lock
    and the simulation round differently: the lock actually funded
    is ``ceil((2M + buffer_cents) / P0)`` (``exposure_sats``, checked
    to the satoshi at birth), while the simulation writes
    ``2*floor(M/P0) + buffer_sats``.  The locked total is the
    authority -- it is the coins that exist -- so the buffer in
    satoshis is the residual ``total - 2*floor(M/P0)``, which is the
    funded buffer plus at most the two ceiling satoshis, never less
    than the buffer the terms promised.  Nothing here is read from
    the presenter: mint, entry price and total come from the books,
    the settlement price from re-derived Round 0 evidence, and the
    network fee is the fixed pre-signed :data:`CET_FEE_SATS`.
    Conservation is exact: holder + hedge provider + fund + fee is
    the locked total, at every positive price, tails included.
    This is the continuous waterfall at the attested price; the
    presigned grid below evaluates it at the guarded vault's 603
    outcomes, and the compelled path still books it continuous,
    named in the limits."""
    if not _is_int(p1_cents) or p1_cents <= 0:
        raise CetRefused("CET terms and prices are positive integers")
    per_side, buffer_sats, net = _validated_terms(
        mint_cents, p0_cents, total_sats)
    owed = mint_cents * SATS_PER_BTC // p1_cents
    holder = min(owed, net)
    buffer_paid = min(buffer_sats, net - holder)
    fund = buffer_paid * FUND_SHARE_STABILITY_BPS // 10_000
    return {"collateral_sats_per_side": per_side,
            "buffer_sats": buffer_sats, "total_sats": total_sats,
            "holder_escrow_sats": holder,
            "hp_leg_sats": net - holder - buffer_paid,
            "hp_fee_sats": buffer_paid - fund, "fund_fee_sats": fund,
            "network_fee_sats": CET_FEE_SATS,
            "shortfall_sats": owed - holder,
            "tail": ("low" if p1_cents * 2 < p0_cents else
                     "high" if p1_cents > 2 * p0_cents else None)}


def cet_outputs(vault_id, mint_cents, split):
    """The only L1 outputs a compelled settlement may have.

    Tag scripts and commitments in a fixed order, zero legs omitted
    (the emulated chain refuses zero-satoshi outputs, as dust rules
    would): holder escrow first, then the hedge provider's leg and
    buffer fee as one output to one commitment, then the fund's
    share.  A presenter who moves one satoshi, swaps a tag, adds a
    fourth output or redirects a commitment presents a different
    list, and a different list is refused whole."""
    outputs = [{"sats": split["holder_escrow_sats"],
                "script": ESCROW_SCRIPT,
                "commitment": escrow_commitment(vault_id, mint_cents)}]
    hp = split["hp_leg_sats"] + split["hp_fee_sats"]
    if hp:
        outputs.append({"sats": hp, "script": HP_LEG_SCRIPT,
                        "commitment": hp_leg_commitment(vault_id)})
    if split["fund_fee_sats"]:
        outputs.append({"sats": split["fund_fee_sats"],
                        "script": FUND_LEG_SCRIPT,
                        "commitment": fund_leg_commitment(vault_id)})
    return outputs


def cet_tx(vault_id, mint_cents, p0_cents, total_sats, p1_cents,
           outpoint):
    """The exact presigned settlement transaction for one outcome.

    One input, the vault's lock and nothing beside it -- a presigned
    CET that also spent a second coin would be a transaction nobody
    could presign before that coin existed -- kind ``escrow`` and an
    empty data object, byte for byte the transaction the compelled
    settlement path verifies when it lands at this price, so a set
    committed at birth and a settlement booked later are the same
    bytes or honestly different ones, never two encodings of one
    outcome.  Everything in it is re-derived from the terms and the
    declared outcome price; the presenter supplies no satoshi, no
    script and no commitment."""
    return _tx_from_split(
        vault_id, mint_cents,
        cet_split_sats(mint_cents, p0_cents, total_sats, p1_cents),
        outpoint)


def _tx_from_split(vault_id, mint_cents, split, outpoint):
    txid, sep, vout = str(outpoint).rpartition(":")
    # Bounded before int(): a 5,000-digit vout crashed with a plain
    # ValueError past every CetRefused handler (integration pass,
    # 2026-12-18), and decode_tx accepts no vout past 10,000 and no
    # non-hex txid, so a CET built past either could never land.
    if (not sep or len(txid) != 64
            or any(c not in "0123456789abcdef" for c in txid)
            or not 1 <= len(vout) <= 5
            or any(c not in "0123456789" for c in vout)
            or int(vout) > 10_000):
        raise CetRefused("outpoint must be txid:vout")
    return encode_tx("escrow", [(txid, int(vout))],
                     cet_outputs(vault_id, mint_cents, split))


def grid_outcomes(p0_cents):
    """The 603 presigned outcomes these entry terms declare.

    Index 0 tail-low, 1..601 the grid (301 core steps of 50 bps from
    0.5x, then 200 bps steps to 8.0x), 602 tail-high -- built the
    way ``guarded::grid_v2_bps`` and ``guarded::outcome_v2`` build
    them, prices rounded the guarded vault's way,
    ``(P0 * bps + 5000) // 10000`` cents, so the bridge and the
    regtest vault name the same outcome the same price.  The tails
    carry the grid ends' bps and price, as in Rust; what they pay
    is :func:`presigned_grid_txs`'s decision, recorded there.  An
    entry price whose 8.0x end passes the outcome ceiling has no
    grid here and is refused by bound, whole."""
    if not _is_int(p0_cents) or not 1 <= p0_cents \
            <= MAX_OUTCOME_PRICE_CENTS // 8:
        raise CetRefused(
            "entry price has no presigned grid: positive, and its "
            "8.0x grid end inside the outcome price ceiling, or no "
            "outcome set exists to demand")
    grid = [RANGE_MIN_BPS + k * CET_STEP_BPS for k in range(CET_COUNT)]
    bps = grid[-1] + UPPER_STEP_BPS
    while bps <= RANGE_V2_MAX_BPS:
        grid.append(bps)
        bps += UPPER_STEP_BPS
    named = [(0, "tail_low", RANGE_MIN_BPS)]
    named += [(i + 1, "grid", b) for i, b in enumerate(grid)]
    named.append((len(grid) + 1, "tail_high", RANGE_V2_MAX_BPS))
    return tuple(
        {"index": index, "kind": kind, "price_bps": b,
         "price_cents": (p0_cents * b + 5_000) // 10_000}
        for index, kind, b in named)


def presigned_grid_txs(vault_id, mint_cents, p0_cents, total_sats,
                       outpoint):
    """Every outcome's CET, re-derived from the terms alone.

    Grid steps and tail-high pay the shared waterfall at the
    outcome's price -- tail-high is the 8.0x clamp, so its
    transaction is the grid end's, one transaction under two
    outcomes, exactly as the guarded vault counts it.  Tail-low
    pays the holder the whole net, the buffered vault's rule
    (``buffered_cet_payout``): a single presigned tail cannot know
    how far below 0.5x the attested price is, and the buffer is
    subordinated to the holder, so the floor-price waterfall --
    which would still pay the buffer out in a deep crash -- is
    wrong for the tail.  The declared cost travels with it: a
    discontinuity at the floor equal to the buffer the floor step
    still pays, named in the decision note, not smuggled away.
    Adjacent steps of a small vault may derive one transaction;
    outcomes stay 603, distinct transactions honestly fewer, and
    the authorized set is the distinct txids.  Terms whose grid
    end would pay the holder zero satoshis -- a buffer dwarfing
    the mint -- are refused by name: the emulated chain carries
    no zero-satoshi output, so no such CET exists to presign.
    The guarded vault's dust minimum (2,648 sats a side) is NOT
    imposed here: this emulation folds no dust and its honest
    fund leg can be 116 satoshis, so borrowing the number without
    the dust rule would be a policy wearing a mirror's name."""
    per_side, buffer_sats, net = _validated_terms(
        mint_cents, p0_cents, total_sats)
    built = []
    for outcome in grid_outcomes(p0_cents):
        if outcome["kind"] == "tail_low":
            split = {"collateral_sats_per_side": per_side,
                     "buffer_sats": buffer_sats,
                     "total_sats": total_sats,
                     "holder_escrow_sats": net, "hp_leg_sats": 0,
                     "hp_fee_sats": 0, "fund_fee_sats": 0,
                     "network_fee_sats": CET_FEE_SATS,
                     "shortfall_sats": None, "tail": "low"}
        else:
            split = cet_split_sats(mint_cents, p0_cents, total_sats,
                                   outcome["price_cents"])
            if split["holder_escrow_sats"] < 1:
                raise CetRefused(
                    "the grid end pays the holder zero satoshis: "
                    "a buffer dwarfing the mint has no presigned "
                    "settlement the chain could carry, and no grid "
                    "is demanded of terms no CET exists for")
        built.append((outcome, _tx_from_split(
            vault_id, mint_cents, split, outpoint)))
    return built

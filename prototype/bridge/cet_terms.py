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
invented for the bridge -- and, later the same day
(``QUANTIZATION_DECISION.md``), the selection that makes the grid
the exit mechanism: an attested price names exactly one of those
outcomes by the guarded vault's own rule, and the compelled
settlement is that outcome's presigned transaction byte for byte,
never the continuous waterfall between grid points.  No adaptor
signature and no Bitcoin Script exist in this emulation, the
bounded recovery door still books what actually reached escrow,
and nothing in this module claims otherwise.

Standard library only.  No real money, no mainnet, no token.
"""

from __future__ import annotations

import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "engine"),
              os.path.join(_HERE, "..", "coverage")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import combined_coverage  # noqa: E402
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
# The attested price's own domain is the guarded vault's, not the
# grid ceiling's: ``outcome_for_price_v2`` takes a u64 of cents and
# every positive one maps, the tails included, so a bridge ceiling
# below that would strand a vault the vault itself would settle.
# Past u64 there is no Rust price to agree with, and a caller integer
# with 200,000 digits is refused by bit length before any product.
MAX_ATTESTED_PRICE_CENTS = 2 ** 64 - 1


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
    This is the continuous waterfall at one price; the presigned
    grid below evaluates it at the guarded vault's 603 outcomes,
    and since the quantization decision the compelled path books
    only the selected outcome's evaluation of it, never the
    attested price's own."""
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
    _validated_terms(mint_cents, p0_cents, total_sats)
    return [(outcome, _tx_from_split(
        vault_id, mint_cents,
        _split_for_outcome(mint_cents, p0_cents, total_sats, outcome),
        outpoint)) for outcome in grid_outcomes(p0_cents)]


def _split_for_outcome(mint_cents, p0_cents, total_sats, outcome):
    """One outcome's split: the only copy birth and exit both read.

    Tail-low pays the holder the whole net, every other outcome the
    shared waterfall at the outcome's price, and an outcome paying
    the holder zero satoshis does not exist -- the reasoning and the
    declared floor discontinuity are :func:`presigned_grid_txs`'s,
    kept in one place so the transaction a birth commits and the
    transaction an attested price later selects cannot drift into
    two settlements under one outcome index."""
    per_side, buffer_sats, net = _validated_terms(
        mint_cents, p0_cents, total_sats)
    if outcome["kind"] == "tail_low":
        return {"collateral_sats_per_side": per_side,
                "buffer_sats": buffer_sats, "total_sats": total_sats,
                "holder_escrow_sats": net, "hp_leg_sats": 0,
                "hp_fee_sats": 0, "fund_fee_sats": 0,
                "network_fee_sats": CET_FEE_SATS,
                "shortfall_sats": None, "tail": "low"}
    split = cet_split_sats(mint_cents, p0_cents, total_sats,
                           outcome["price_cents"])
    if split["holder_escrow_sats"] < 1:
        raise CetRefused(
            "the grid end pays the holder zero satoshis: "
            "a buffer dwarfing the mint has no presigned "
            "settlement the chain could carry, and no grid "
            "is demanded of terms no CET exists for")
    return split


def outcome_for_price(p0_cents, p1_cents):
    """The one presigned outcome an attested price settles at.

    The guarded vault's ``outcome_for_price_v2``, not a bridge rule
    beside it: the selection itself is
    ``coverage/combined_coverage.py``'s exact mirror of the Rust --
    strictly below 0.5x tail-low, strictly above 8.0x tail-high,
    otherwise the nearest grid step by exact integer distance
    ``|P1*10000 - P0*bps|`` (AUD-12, one comparison, no price-to-bps
    double rounding), an exact midpoint to the even grid index --
    imported rather than copied, so Python holds one selection rule
    and a drift in it is one edit, never two grids.  Two bridge
    guards stand around it, both fail-closed.  The domain first: an
    entry price with no presigned grid here (the 8.0x ceiling
    :func:`grid_outcomes` already refuses by) and an attested price
    that is not a positive u64 of cents -- the Rust type, tails
    included, so no bridge ceiling strands a vault at a price the
    vault would settle, and a 200,000-digit integer is refused by
    bit length before any product touches it.  Then the answer is
    checked against this module's own grid: index, kind and bps
    must name the outcome a birth here would have committed, or the
    two mirrors have drifted and nothing settles until they agree.
    Distance is against the exact ratio, never the rounded grid
    cents: half a cent below an odd entry's floor is the tail, and
    a tiny entry price whose grid prices round onto one cent still
    separates its outcomes."""
    outcomes = grid_outcomes(p0_cents)     # entry domain, by bound
    if not _is_int(p1_cents) or p1_cents <= 0 \
            or p1_cents.bit_length() > 64:
        raise CetRefused(
            "an attested price is a positive u64 of cents, the "
            "guarded vault's own type: zero, negative, non-integer "
            "or past u64 names no outcome, and no fallback price "
            "is invented for it")
    chosen = combined_coverage.outcome_for_price(p0_cents, p1_cents)
    outcome = outcomes[chosen.index] \
        if 0 <= chosen.index < len(outcomes) else None
    if outcome is None or outcome["kind"] != chosen.kind \
            or outcome["price_bps"] != chosen.price_bps:
        raise CetRefused(
            "the selection mirror and this module's grid disagree "
            "about the outcome; two grids settle nothing")
    return dict(outcome)


def presigned_settlement_for_price(vault_id, mint_cents, p0_cents,
                                   total_sats, p1_cents, outpoint):
    """``(outcome, split, transaction)`` for one attested price.

    The transaction is the selected outcome's member of the grid a
    birth commits -- same split function, same encoding, byte for
    byte -- so the compelled exit can demand the bytes themselves
    instead of a split that merely resembles them: an extra data
    object or a moved satoshi is a transaction nobody presigned,
    whatever its outputs add up to.  What quantization costs is
    declared in ``QUANTIZATION_DECISION.md`` with numbers: nearest
    step is at most 25 bps of the entry price away in the core and
    100 in the upper band, the holder's shortfall or excess against
    par at the attested price is real money the books name, and the
    tails clamp exactly as the guarded vault decided."""
    outcome = outcome_for_price(p0_cents, p1_cents)
    split = _split_for_outcome(mint_cents, p0_cents, total_sats,
                               outcome)
    return outcome, split, _tx_from_split(vault_id, mint_cents, split,
                                          outpoint)


# 21 million bitcoin in satoshis: no lock, buffer or leg in this
# emulation is larger, so a caller integer past it is refused by
# bound before any product touches it.
MAX_SATS = 2_100_000_000_000_000


def buffer_sats_disposition(split, attested_price_cents):
    """Where every buffer satoshi of one presigned CET went.

    BUFFER_SATS_DECISION.md.  The split names the buffer satoshis
    paid out (``hp_fee_sats`` plus ``fund_fee_sats``) and is silent
    about the rest, which is exactly the silence the engine's cents
    books used to fill by guessing from the sign of the loss.  The
    rest is not a guess; it is the waterfall's own algebra.  With
    ``unpaid = buffer - paid``: a positive ``unpaid`` means the
    holder leg consumed the net down to the buffer, so the
    hedge-provider leg is zero and the holder holds
    ``2C + unpaid - network fee`` -- the network fee is borne by
    the buffer first, and only an unpaid buffer past the whole fee
    reaches the holder.  A zero ``unpaid`` means the buffer was
    paid whole and the fee fell on the hedge-provider leg.  So the
    buffer decomposes exactly, at every outcome, into the hedge
    provider's fee, the fund's share, the holder, and the network
    fee -- no satoshi created, none destroyed, and the floor step
    (buffer partly paid, the fee eating the rest) and the tail
    (the holder taking the buffer past the fee) are the same rule,
    not two cases.  A split that does not conserve the locked
    total, whose fund share is not the stated share of the paid
    buffer, whose fee is not the pre-signed fee, or whose legs
    contradict that algebra is a divergent CET, refused by name
    rather than reconciled into books it never paid.  The attested
    price travels with the disposition because the cents books
    value these satoshis at that price, as they already value the
    holder and hedge-provider legs -- never at the grid price and
    never at the entry price the buffer's cents were sized at."""
    fields = ("collateral_sats_per_side", "buffer_sats", "total_sats",
              "holder_escrow_sats", "hp_leg_sats", "hp_fee_sats",
              "fund_fee_sats", "network_fee_sats")
    if not isinstance(split, dict) or any(
            not _is_int(split.get(f)) or not 0 <= split[f] <= MAX_SATS
            for f in fields) \
            or not _is_int(attested_price_cents) \
            or attested_price_cents <= 0 \
            or attested_price_cents.bit_length() > 64:
        raise CetRefused(
            "a buffer disposition needs one presigned split of "
            "bounded satoshi legs and a positive u64 attested "
            "price; anything else names no coins to reconcile")
    per_side = split["collateral_sats_per_side"]
    buffer = split["buffer_sats"]
    paid = split["hp_fee_sats"] + split["fund_fee_sats"]
    fee = split["network_fee_sats"]
    unpaid = buffer - paid
    if fee != CET_FEE_SATS or unpaid < 0 \
            or split["total_sats"] != 2 * per_side + buffer \
            or split["holder_escrow_sats"] + split["hp_leg_sats"] \
            + paid + fee != split["total_sats"] \
            or split["fund_fee_sats"] \
            != paid * FUND_SHARE_STABILITY_BPS // 10_000 \
            or (unpaid > 0 and (split["hp_leg_sats"] != 0
                                or split["holder_escrow_sats"]
                                != 2 * per_side + unpaid - fee)):
        raise CetRefused(
            "divergent CET: the split does not conserve the lock, "
            "pay the fund its stated share of the paid buffer, "
            "carry the pre-signed fee, and subordinate the buffer "
            "to the holder at once, so its buffer satoshis have "
            "no disposition the books may believe")
    to_holder = max(0, unpaid - fee)
    return {"buffer_sats": buffer,
            "hp_fee_sats": split["hp_fee_sats"],
            "fund_fee_sats": split["fund_fee_sats"],
            "holder_sats": to_holder,
            "network_fee_sats_from_buffer": unpaid - to_holder,
            "network_fee_sats": fee,
            "price_cents_per_btc": attested_price_cents}


def recovery_buffer_observation(mint_cents, p0_cents, total_sats,
                                holder_escrow_sats, hp_output_sats,
                                attested_price_cents):
    """What a bounded recovery settlement actually shows, no more.

    RECOVERY_BUFFER_DECISION.md.  Recovery (``fund_escrow``) books a
    settlement that already happened -- theft remainder, a
    non-presigned spend -- at what reached escrow, deliberately not
    the presigned grid.  Its transaction is fully observed: the
    vault's lock alone in, the holder escrow and at most one
    hedge-provider output out, the rest network fee.  What is NOT
    observed is which satoshis were the stability buffer.  The lock
    is one coin; the buffer was never segregated in it, there is no
    fund output to read, and the same observed outputs are
    consistent with the buffer in the holder leg, the
    hedge-provider output, the fee, or split among them.  The old
    books filled that silence from the sign of the loss and created
    hedge-provider and fund claims on transactions that paid
    neither.  So this returns the observation exactly -- the buffer
    satoshis the terms funded (``total - 2*floor(M/P0)``, the same
    residual the waterfall names), the three observed destinations
    conserving the lock to the satoshi, and the attested price --
    and attributes the buffer to nobody.  Attribution would be a
    convention dressed as a reading; the engine closes the buffer
    unattributed and creates no claim from it.

    A lock that does not cover its two collateral sides, outputs
    past the lock, or a hostile integer past the coins that can
    exist / u64 / the books' amount bound is refused by bound
    before any product touches it.  No pre-signed fee is demanded:
    a recovery fee is whatever the spend actually paid, including
    zero and including most of the lock, and refusing holders the
    remainder over its size would be the worse rule already
    rejected for this door."""
    sats = (total_sats, holder_escrow_sats, hp_output_sats)
    if not _is_int(mint_cents) or not 0 < mint_cents <= 10 ** 18 \
            or not _is_int(p0_cents) or p0_cents <= 0 \
            or p0_cents.bit_length() > 64 \
            or any(not _is_int(s) or not 0 <= s <= MAX_SATS
                   for s in sats) \
            or not _is_int(attested_price_cents) \
            or attested_price_cents <= 0 \
            or attested_price_cents.bit_length() > 64:
        raise CetRefused(
            "a recovery observation needs bounded terms, satoshi "
            "outputs within the coins that can exist, and positive "
            "u64 entry and attested prices; anything else names no "
            "settlement to book")
    buffer = total_sats - 2 * (mint_cents * SATS_PER_BTC // p0_cents)
    fee = total_sats - holder_escrow_sats - hp_output_sats
    if buffer < 0 or fee < 0 or not total_sats or not holder_escrow_sats:
        raise CetRefused(
            "divergent recovery: the lock does not cover its two "
            "collateral sides, the outputs exceed the lock, or "
            "nothing reached holder escrow, so these coins are not "
            "this vault's settlement to book")
    return {"buffer_sats": buffer, "total_sats": total_sats,
            "holder_escrow_sats": holder_escrow_sats,
            "hp_output_sats": hp_output_sats,
            "network_fee_sats": fee,
            "price_cents_per_btc": attested_price_cents}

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
outcome price, tag scripts, unsigned inputs.  No adaptor signature,
no grid quantisation and no Bitcoin Script exist in this emulation,
and nothing in this module claims them.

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
    This is the continuous waterfall at the attested price, not the
    603-outcome pre-signed grid of the regtest vault; grid
    quantisation stays with that front, named in the limits."""
    if not all(_is_int(v) and v > 0 for v in
               (mint_cents, p0_cents, total_sats, p1_cents)):
        raise CetRefused("CET terms and prices are positive integers")
    per_side = mint_cents * SATS_PER_BTC // p0_cents
    buffer_sats = total_sats - 2 * per_side
    if buffer_sats < 0 or total_sats <= CET_FEE_SATS:
        raise CetRefused(
            "locked total does not cover 2C and the pre-signed CET "
            "fee; no split exists to re-derive")
    net = total_sats - CET_FEE_SATS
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
    txid, sep, vout = str(outpoint).rpartition(":")
    if not sep or len(txid) != 64 or not vout.isdigit():
        raise CetRefused("outpoint must be txid:vout")
    split = cet_split_sats(mint_cents, p0_cents, total_sats, p1_cents)
    return encode_tx("escrow", [(txid, int(vout))],
                     cet_outputs(vault_id, mint_cents, split))

"""Whole-bundle verifier for the BUFFERED guarded vault.

Closes the verifier half of the item 1/2/4 wiring gap in
``AUDIT_REMEDIATION_2026-12-17.md``: the buffered form existed in
Rust (``satd-vault/src/buffered.rs`` -- one joint ``2C + buffer``
UTXO, up to five outputs per CET, 602 distinct transactions on the
canonical vault) while ``combined_coverage.verify_bundle`` checked
only adaptor points and signatures, and the funding builder refused
``buffer_sats != 0`` because nothing could check the buffered
transactions whole.  This module is that check.  The funding builder
(``prototype/funding/funding_v2.py``) calls it before a buffered
vault can be published or funded.

The source of the form is the Rust, not this file.  The waterfall,
the tail rule, the dust rule and the transaction shape below mirror
``buffered.rs`` (``waterfall``, ``fold_dust_to_holder``,
``buffered_cet_payout``, ``payout_outputs``) and ``guarded.rs``
(``spend_tx``: version 2, one input, empty scriptSig, sequence
``0xfffffffe``, locktime 0 for a CET; ``outcome_at``: grid price
``(P0 * bps + 5000) // 10000`` cents).  The tests do not trust that
sentence: they parse the constants and the published payout vectors
out of ``buffered.rs`` itself and lock this module to them (the
6,393-sat canonical buffer, the 22,228,615-sat total, the six
named-price splits, the 5,153-sat floor discontinuity, the
2/4/5-output shape counts, 602 distinct transactions, the dust and
minimum-vault vectors), and check the rest by properties read back
from the submitted bytes -- exact conservation, dust, script order,
monotonicity, tail behaviour, distinctness by enumeration.

What ``verify_buffered_bundle`` refuses, by construction rather than
sampling:

* anything ``combined_coverage.verify_bundle`` refuses (a missing
  signer subset, a missing tail or grid point, a duplicate or
  off-grid adaptor entry, a reused adaptor point, guard-set defects)
  -- all 21 subsets x 603 outcomes, imported, not reimplemented;
* a CET set that is not exactly one transaction per outcome index
  0..602 (a missing tail, a duplicate index, an index off the grid).
  The mapping matters, not just the set: tail-high and the 8.0x step
  are the same bytes, so a bare set of 602 transactions cannot say
  which outcome a signature belongs to;
* any CET whose bytes differ in any way from the transaction
  re-derived from the terms, the settlement scripts, the declared
  pre-signed fee and the funding outpoint -- a satoshi moved between
  legs (conserving or not), a swapped script, a resized anchor, a
  different outpoint, sequence or locktime, trailing bytes.  The
  submitted bytes are also parsed and checked on their own terms
  (outputs + fee == ``2C + buffer`` exactly, no non-anchor dust
  output, anchor last), so the summary reports what the bytes say;
* terms whose buffered form is not 602 distinct transactions.  That
  is an admissibility gate, stated rather than hidden: a pre-signed
  CET fee that eats the buffer makes the floor step collapse into
  tail-low (the buffer then protects nobody at the floor -- the
  anchor and CPFP, not a fat pre-signed fee, are the fee-market
  path), and a vault small enough that grid steps or dust folds
  collide is below the minimum this form can settle distinctly.
  Such a vault is refused with the count named; it is never funded
  on a verifier that quietly expected fewer transactions.

One declared pre-signed fee for all 603 CETs: the Rust builder takes
a fee per CET, but a bundle whose fees vary by outcome would let a
setup steer which outcome relays cheaply, and nothing in the design
asks for that freedom.  Varying it is a design change, not a
parameter this verifier silently accepts.

Honest limits: adaptor points and guard signatures are checked for
completeness and uniqueness here, never cryptographically -- that is
``guard_crypto.py`` beside this file (2026-12-17: every signature
over its CET's real sighash, announced points pinned, the funding
hook included), and a caller who runs only this module has checked
the form, not the signatures.  The
settlement scripts must be pairwise-distinct P2TR (the Rust rule),
but proving the escrow scripts really are the guarded escrows is
Rust's derivation, not this module's.  Refunds and the cooperative
roll are not in this bundle check: the refund is still bound by txid
only in the funding envelope, and the roll is built at roll time.
Signed-transaction weights (438/309 vB in the Rust tests) are not
re-derived here; no witness is built in Python.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import combined_coverage as cc  # noqa: E402

__all__ = [
    "BufferedBundleError", "BufferedTerms", "BufferedPayout",
    "SettlementScripts", "CetTransaction", "stability_buffer_sats",
    "payout_at_price", "cet_payout", "expected_cets",
    "verify_buffered_cets", "verify_buffered_bundle",
    "DISTINCT_BUFFERED_CETS", "ANCHOR_SATS", "P2TR_DUST_SATS",
    "FUND_SHARE_STABILITY_BPS", "MIN_BUFFER_PAID_FOR_FUND_SATS",
]

# Mirrored from Rust; the tests parse buffered.rs / guarded.rs /
# terms.rs and fail if any of these drift.
ANCHOR_SATS = 240                       # guarded.rs
P2TR_DUST_SATS = 330                    # terms.rs
FUND_SHARE_STABILITY_BPS = 2_000        # buffered.rs
MIN_BUFFER_PAID_FOR_FUND_SATS = 1_655   # buffered.rs
MIN_COLLATERAL_V2_SATS = 8 * (P2TR_DUST_SATS + 1)   # guarded.rs
SATS_PER_BTC = 100_000_000              # terms.rs
ANCHOR_SCRIPT = bytes.fromhex("51024e73")           # guarded.rs P2A
CET_SEQUENCE = 0xFFFF_FFFE              # guarded.rs spend_tx
DISTINCT_BUFFERED_CETS = 602            # buffered.rs tests, canonical
_U64_MAX = 2**64 - 1

# TX_FORMAT.md D10, declared: the pre-broadcast CLI gate refuses a
# raw transaction past 100,000 bytes, and witness serialization is
# never shorter than the frozen form, so the same cap here refuses
# nothing that could ever broadcast.  A buffered CET is at most 236
# bytes (one input, five outputs) -- a 423x margin, not a guess.
# Uncapped was not fast, it was unbounded; 603 submitted CETs are
# now each bounded before any parse work is spent on them.
MAX_RAW_TX_BYTES = 100_000
MAX_MONEY_SATS = 21_000_000 * SATS_PER_BTC


class BufferedBundleError(ValueError):
    """The buffered bundle is not the whole committed set; do not fund."""


def _int(name, value, *, minimum=0):
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise BufferedBundleError(f"{name} must be an integer >= {minimum}")
    return value


def stability_buffer_sats(collateral_sats, rate_bps_annual, days):
    """Rust ``buffered::stability_buffer_sats``: ceil, ``None`` on zero."""
    if collateral_sats == 0 or days == 0:
        return None
    num = collateral_sats * rate_bps_annual * days
    den = 10_000 * 365
    return -(-num // den)


@dataclass(frozen=True)
class BufferedTerms:
    """The economic terms a buffered CET set is re-derived from.

    Collateral re-derives as Rust ``VaultTerms`` derives it
    (``floor(mint * 1e8 / P0)``); it is never supplied, so edited
    collateral cannot ride known terms.  A zero buffer is
    representable, as in Rust, and settles -- but the bundle verifier
    below is for the buffered form and refuses it by name.
    """
    p0_cents: int
    mint_cents: int
    buffer_sats: int

    def __post_init__(self):
        _int("p0_cents", self.p0_cents, minimum=1)
        _int("mint_cents", self.mint_cents, minimum=1)
        _int("buffer_sats", self.buffer_sats)
        if self.p0_cents > _U64_MAX // 2:
            raise BufferedBundleError(
                "entry price too large: grid prices overflow u64 cents")
        if self.grid_price_cents(cc.outcomes()[-1]) > _U64_MAX:
            raise BufferedBundleError(
                "entry price too large: the 8.0x grid price overflows "
                "u64 cents, so Rust outcome_v2 refuses the terms whole")
        c = self.collateral_sats
        if c < MIN_COLLATERAL_V2_SATS:
            raise BufferedBundleError(
                "collateral too small for the v2 grid: the 8.0x holder "
                "share would be dust")
        if 2 * c + self.buffer_sats > 21_000_000 * SATS_PER_BTC:
            raise BufferedBundleError("2C + buffer exceeds the 21M BTC "
                                      "money supply")

    @property
    def collateral_sats(self):
        return self.mint_cents * SATS_PER_BTC // self.p0_cents

    @property
    def total_sats(self):
        """``2C + buffer``, the exact prevout every CET spends."""
        return 2 * self.collateral_sats + self.buffer_sats

    def grid_price_cents(self, outcome):
        """Rust ``outcome_at``: ``(P0 * bps + 5000) // 10000``, exact."""
        return (self.p0_cents * outcome.price_bps + 5_000) // 10_000


@dataclass(frozen=True)
class SettlementScripts:
    """The four P2TR destinations, in Rust output order.

    Pairwise distinct, the Rust rule: a builder that lets the fund
    script equal the HP fee script would let one party quietly take
    both.
    """
    holder_escrow: bytes
    hp_leg_escrow: bytes
    hp_fee: bytes
    fund: bytes

    def __post_init__(self):
        scripts = self.ordered()
        if any(not (isinstance(s, (bytes, bytearray)) and len(s) == 34
                    and s[0] == 0x51 and s[1] == 0x20) for s in scripts):
            raise BufferedBundleError(
                "settlement scripts must be P2TR: the dust rule is the "
                "P2TR limit")
        if len({bytes(s) for s in scripts}) != 4:
            raise BufferedBundleError(
                "settlement scripts repeat: escrows, HP fee and fund "
                "must be distinct")

    def ordered(self):
        return (bytes(self.holder_escrow), bytes(self.hp_leg_escrow),
                bytes(self.hp_fee), bytes(self.fund))


@dataclass(frozen=True)
class BufferedPayout:
    holder_sats: int
    hp_leg_sats: int
    hp_fee_sats: int
    fund_sats: int
    dust_folded_sats: int   # already inside holder_sats, reported
    shortfall_sats: int


def _waterfall(terms, price_cents, cost_sats):
    if price_cents == 0:
        raise BufferedBundleError("zero settlement price")
    if cost_sats >= terms.total_sats:
        raise BufferedBundleError("fee + anchor consumes the whole vault")
    net = terms.total_sats - cost_sats
    owed = terms.mint_cents * SATS_PER_BTC // price_cents
    holder = min(owed, net)
    buffer_paid = min(terms.buffer_sats, net - holder)
    fund = buffer_paid * FUND_SHARE_STABILITY_BPS // 10_000
    return (holder, net - holder - buffer_paid, buffer_paid - fund,
            fund, owed - holder)


def _fold_dust_to_holder(raw):
    holder, hp_leg, hp_fee, fund, shortfall = raw
    shares, dust = [], 0
    for share in (hp_leg, hp_fee, fund):
        if 0 < share <= P2TR_DUST_SATS:
            dust += share
            holder += share
            share = 0
        shares.append(share)
    if holder <= P2TR_DUST_SATS:
        raise BufferedBundleError(
            "holder leg at or below dust: no relayable settlement")
    return BufferedPayout(holder, *shares, dust, shortfall)


def payout_at_price(terms, price_cents, cost_sats):
    """The Rust waterfall at a known price, dust folded to the holder."""
    _int("price_cents", price_cents)
    _int("cost_sats", cost_sats)
    return _fold_dust_to_holder(_waterfall(terms, price_cents, cost_sats))


def cet_payout(terms, outcome, fee_sats):
    """One pre-signed outcome's payout, tail rule included.

    Tail-low pays the holder the whole net, buffer subordinated --
    a single pre-signed tail CET cannot know how far below 0.5x the
    attested price is.  Grid and tail-high run the waterfall at the
    outcome's grid price, so tail-high equals the 8.0x step and
    tail-low, in the admissible form, equals nothing else.
    """
    _int("fee_sats", fee_sats)
    if outcome not in cc.outcomes():
        raise BufferedBundleError("outcome is not on the 603-outcome grid")
    cost = fee_sats + ANCHOR_SATS
    if outcome.kind == "tail_low":
        if cost >= terms.total_sats:
            raise BufferedBundleError("fee + anchor consumes the whole vault")
        net = terms.total_sats - cost
        if net <= P2TR_DUST_SATS:
            raise BufferedBundleError(
                "holder leg at or below dust: no relayable settlement")
        # Shortfall is price-dependent and the tail price is not in
        # the CET, exactly as the Rust struct states.
        return BufferedPayout(net, 0, 0, 0, 0, 0)
    return _fold_dust_to_holder(
        _waterfall(terms, terms.grid_price_cents(outcome), cost))


def _varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _outputs(payout, scripts):
    holder, hp_leg, hp_fee, fund = scripts.ordered()
    out = [(payout.holder_sats, holder)]
    for value, script in ((payout.hp_leg_sats, hp_leg),
                          (payout.hp_fee_sats, hp_fee),
                          (payout.fund_sats, fund)):
        if value > 0:
            out.append((value, script))
    out.append((ANCHOR_SATS, ANCHOR_SCRIPT))
    return tuple(out)


def _raw_tx(funding_txid_hex, funding_vout, outputs):
    """Non-witness serialization of Rust ``spend_tx`` for a CET."""
    b = bytearray((2).to_bytes(4, "little"))
    b += _varint(1)
    b += bytes.fromhex(funding_txid_hex)[::-1]
    b += funding_vout.to_bytes(4, "little")
    b += b"\x00"  # empty scriptSig
    b += CET_SEQUENCE.to_bytes(4, "little")
    b += _varint(len(outputs))
    for value, script in outputs:
        b += value.to_bytes(8, "little")
        b += _varint(len(script)) + script
    b += (0).to_bytes(4, "little")  # CET locktime
    return bytes(b)


def _txid(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


@dataclass(frozen=True)
class CetTransaction:
    outcome_index: int
    raw: bytes
    txid_hex: str
    outputs: tuple
    payout: BufferedPayout


def _check_outpoint(funding_txid_hex, funding_vout):
    try:
        raw = bytes.fromhex(funding_txid_hex)
    except (ValueError, TypeError):
        raise BufferedBundleError("funding txid must be 64 hex characters")
    if len(raw) != 32:
        raise BufferedBundleError("funding txid must be 64 hex characters")
    _int("funding_vout", funding_vout)


def expected_cets(terms, scripts, cet_fee_sats,
                  funding_txid_hex, funding_vout):
    """All 603 CETs re-derived from the terms, one per outcome index."""
    _int("cet_fee_sats", cet_fee_sats)
    _check_outpoint(funding_txid_hex, funding_vout)
    cets = []
    for outcome in cc.outcomes():
        payout = cet_payout(terms, outcome, cet_fee_sats)
        outputs = _outputs(payout, scripts)
        raw = _raw_tx(funding_txid_hex, funding_vout, outputs)
        cets.append(CetTransaction(outcome.index, raw, _txid(raw),
                                   outputs, payout))
    return tuple(cets)


def _parse_outputs(raw, index):
    """Outputs read back from submitted bytes, nothing trusted."""
    raw = bytes(raw)
    if len(raw) > MAX_RAW_TX_BYTES:
        raise BufferedBundleError(
            f"CET {index}: {len(raw)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte Phase 1 cap; refused unparsed")
    at = 0

    def take(n):
        nonlocal at
        if at + n > len(raw):
            raise BufferedBundleError(f"CET {index}: transaction truncated")
        out = raw[at:at + n]
        at += n
        return out

    def uint(n):
        return int.from_bytes(take(n), "little")

    def varint():
        # TX_FORMAT.md D1 reader residue: canonical or refused.
        # Exact-byte equality downstream saved the verifier, and
        # that was not the same as a canonical reader -- a bent CET
        # now refuses by name here instead of being read loosely
        # and caught later as an unexplained divergence.
        first = take(1)[0]
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = uint(size)
        if value < {2: 0xFD, 4: 0x1_0000, 8: 0x1_0000_0000}[size]:
            raise BufferedBundleError(
                f"CET {index}: non-canonical varint: {value} in "
                f"{size}-byte form")
        return value

    # TX_FORMAT.md D7 closed 2026-12-18y: the version is a signed
    # int32 in Bitcoin's own serialization (nVersion), so all-ones
    # is -1 here as in btc_proof and the CLI, never 2^32-1 -- an
    # unsigned reading would also make -1 look >= 2, the BIP 68
    # gate.  Which versions are acceptable stays caller policy.
    version = int.from_bytes(take(4), "little", signed=True)
    # D5/D6/D8 at this owner, as at the chain parsers: a zero input
    # count is the segwit marker or an empty transaction, duplicate
    # outpoints, no outputs and over-supply values (per output and
    # summed) refuse by name.  Coinbase and version stay caller
    # policy; the verifier's exact equality still decides the rest.
    count = varint()
    if count == 0:
        raise BufferedBundleError(
            f"CET {index}: no inputs (or a witness marker): CET "
            "bytes here are non-witness")
    inputs, seen = [], set()
    for _ in range(count):
        txid = take(32)[::-1].hex()
        vout = uint(4)
        if (txid, vout) in seen:
            raise BufferedBundleError(
                f"CET {index}: duplicate input outpoint; the same "
                "coin cannot be spent twice in one transaction")
        seen.add((txid, vout))
        script_sig = take(varint())
        inputs.append((txid, vout, script_sig, uint(4)))
    outputs, total = [], 0
    for _ in range(varint()):
        value = uint(8)
        if value > MAX_MONEY_SATS:
            raise BufferedBundleError(
                f"CET {index}: output value {value} sats is outside "
                "the money supply")
        total += value
        if total > MAX_MONEY_SATS:
            raise BufferedBundleError(
                f"CET {index}: outputs exceed the money supply")
        outputs.append((value, take(varint())))
    if not outputs:
        raise BufferedBundleError(f"CET {index}: no outputs")
    locktime = uint(4)
    if at != len(raw):
        raise BufferedBundleError(f"CET {index}: trailing bytes")
    return version, inputs, outputs, locktime


def verify_buffered_cets(terms, scripts, cet_fee_sats, funding_txid_hex,
                         funding_vout, cet_txs):
    """Refuse anything but the exact buffered CET set.  Returns a summary.

    ``cet_txs`` is one ``(outcome_index, raw_bytes)`` pair per outcome,
    non-witness serialization -- the bytes the txid commits to, which
    is what guards rebuild and sign.
    """
    if terms.buffer_sats == 0:
        raise BufferedBundleError(
            "zero buffer is the unbuffered form; the buffered verifier "
            "does not bless it under a buffered label")
    _int("cet_fee_sats", cet_fee_sats, minimum=1)
    expected = expected_cets(terms, scripts, cet_fee_sats,
                             funding_txid_hex, funding_vout)
    distinct = {c.raw for c in expected}
    if len(distinct) != DISTINCT_BUFFERED_CETS:
        raise BufferedBundleError(
            f"these terms settle in {len(distinct)} distinct CET "
            f"transactions, not {DISTINCT_BUFFERED_CETS}: a pre-signed "
            "fee that eats the buffer collapses the floor into "
            "tail-low, and a vault this small collides grid steps or "
            "dust folds -- refused, not funded on a smaller expectation")
    submitted = {}
    for item in cet_txs:
        try:
            index, raw = item
        except (TypeError, ValueError):
            raise BufferedBundleError(
                "CETs must be (outcome_index, raw_bytes) pairs")
        if not isinstance(index, int) or isinstance(index, bool):
            raise BufferedBundleError("CET outcome index must be an integer")
        if index in submitted:
            raise BufferedBundleError(f"duplicate CET for outcome {index}")
        if not isinstance(raw, (bytes, bytearray)):
            raise BufferedBundleError(f"CET {index}: raw transaction "
                                      "must be bytes")
        submitted[index] = bytes(raw)
    wanted = {c.outcome_index for c in expected}
    extra = sorted(set(submitted) - wanted)
    if extra:
        raise BufferedBundleError(
            f"{len(extra)} CETs off the 603-outcome grid, first index "
            f"{extra[0]}")
    missing = sorted(wanted - set(submitted))
    if missing:
        raise BufferedBundleError(
            f"{len(missing)} committed CETs missing, first outcome "
            f"{missing[0]}; a vault funded without a tail or a grid "
            "step strands the prices that CET covered")
    shapes = {}
    for cet in expected:
        raw = submitted[cet.outcome_index]
        # The bytes on their own terms first, so a divergence is
        # reported as what it is, then exact equality with the
        # re-derived transaction: one satoshi moved between legs
        # conserves and still fails here.
        version, inputs, outputs, locktime = _parse_outputs(
            raw, cet.outcome_index)
        if (version, locktime) != (2, 0) or inputs != [(
                funding_txid_hex.lower(), funding_vout, b"", CET_SEQUENCE)]:
            raise BufferedBundleError(
                f"CET {cet.outcome_index}: not a version-2 spend of the "
                "funding outpoint with the Rust sequence and locktime")
        if sum(v for v, _ in outputs) + cet_fee_sats != terms.total_sats:
            raise BufferedBundleError(
                f"CET {cet.outcome_index}: outputs + declared fee != "
                "2C + buffer")
        if not outputs or outputs[-1] != (ANCHOR_SATS, ANCHOR_SCRIPT):
            raise BufferedBundleError(
                f"CET {cet.outcome_index}: anchor is not last at "
                f"{ANCHOR_SATS} sats")
        if any(v <= P2TR_DUST_SATS for v, _ in outputs[:-1]):
            raise BufferedBundleError(
                f"CET {cet.outcome_index}: dust output; dust shares "
                "fold to the holder, never ride as outputs")
        if raw != cet.raw:
            raise BufferedBundleError(
                f"CET {cet.outcome_index}: bytes diverge from the "
                "transaction re-derived from the terms, scripts, "
                "declared fee and outpoint "
                f"(got {[(v, s.hex()) for v, s in outputs]}, expected "
                f"{[(v, s.hex()) for v, s in cet.outputs]})")
        shapes[len(outputs)] = shapes.get(len(outputs), 0) + 1
    return {
        "cet_outcomes": len(expected),
        "distinct_cet_transactions": len(distinct),
        "cet_txids_hex": tuple(sorted({c.txid_hex for c in expected})),
        "cet_txid_by_outcome": {c.outcome_index: c.txid_hex
                                for c in expected},
        "output_shapes": dict(sorted(shapes.items())),
        "dust_folded_sats_total": sum(c.payout.dust_folded_sats
                                      for c in expected),
        "vault_sats": terms.total_sats,
        "cet_fee_sats": cet_fee_sats,
    }


def verify_buffered_bundle(entries, terms, scripts, cet_fee_sats,
                           funding_txid_hex, funding_vout, cet_txs):
    """The whole buffered bundle: 21 x 603 points and the 603 CETs.

    Adaptor completeness is ``combined_coverage.verify_bundle``
    unchanged; transaction contents are ``verify_buffered_cets``.
    Cryptographic signature verification is neither -- see the module
    docstring.
    """
    summary = cc.verify_bundle(list(entries))
    summary.update(verify_buffered_cets(
        terms, scripts, cet_fee_sats, funding_txid_hex, funding_vout,
        cet_txs))
    return summary

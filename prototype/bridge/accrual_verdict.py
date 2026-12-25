"""A frozen accrual's verdict: the mechanism, and no rule chosen.

FROZEN_ACCRUAL_VERDICT.md.  A recovery freezes the still-open
stability-fee claims exact (``RECOVERY_BUFFER_DECISION.md``) and the
fund sweep refused to become a tribunal by accident
(``FUND_SWEEP_DECISION.md``): a frozen claim is cents with no named
coins, so releasing it means naming a source of satoshis, a price
that turned cents into satoshis, a shortage rule and an authority.
The quantified material in the decision file separates what the code
already decides from what it does not.  The presigned waterfall pays
the buffer in satoshis, subordinated to the holder, however the price
moved, so a cents-par price would pay a recovery claimant more than
the presigned path ever pays in a crash -- that part is technical.
Who bears the loss of an unsegregated spend when the coins the buffer
was in are gone -- the hedge-provider output, the holders' pool, the
insurance reserve, the judges' bonds, or the claimants themselves --
is an economic decision, and so is any new power for judges.  Those
were the author's, and this module chose neither: there is no
default policy anywhere below, and a policy missing one field is
refused rather than completed.  On 2026-12-19 the author adopted
the recommendation in FROZEN_ACCRUAL_VERDICT.md whole (recorded in
DECISIONS.md section 7); it is stated below as an explicit policy
(``adopted_policy`` / ``adopted_policy_for``), never as a default:
a caller must name it, and the generic mechanism still completes
no policy on anyone's behalf.

What the mechanism does, for any policy stated whole: it re-derives
the satoshis per claimant from the frozen record and the policy, so a
presenter never types a payout; it names the exact source coins and
conserves them to the satoshi (payouts plus change plus a fee under
the policy's own ceiling); a holder-senior policy reserves the
holders' shortfall before one accrued satoshi is paid; a release-time
price must be an attestation inside the policy's age bound, never
future, never stale; authority is either deterministic (no signature
at all: the books re-derive everything) or a stated judge threshold
signing the whole body, genesis included; and a claim closes whole
or not at all, once, its source coins nullified, in a strict sequence
that a restart re-verifies entry by entry instead of trusting.

What it does not do, exact: it verifies no chain and holds no
custody.  For the hedge-provider output the coin is derived from the
recovery record itself, outpoint and satoshis; for a pool, reserve or
bond source the caller books must prove the named coins exist, are
that source's, and were spent as the verdict says, exactly as the
engine's attested doors already state.  The adopted release is wired
into this book's own sequence (``release_adopted``, 2026-12-24): the
verdict is built from the adopted policy alone -- policy branch,
source coin, payouts and change all re-derived, nothing typed by a
presenter -- and booked once, in order, re-verified on restart.
Since round 52 (2026-12-24) ``engine_accrual.WiredAccrualEngine``
wires it into the exit store and the engine books: the claim is read
from the engine's own records and the book persists in the same
atomic store, cross-checked on load.  Since round 53 the same
engine also executes the verdict's payout as a custody record in
that store: the outputs are re-derived from the booked verdict
alone, booked once and re-derived on every load, custody itself
staying the guard threshold -- a verified instruction only, no
satoshi moved.  Still open, not papered over: no book here can
yet prove that a destination key is the hedge provider of
record's -- BULL2's enforceable claim and fund custody are open
in the whitepaper.
Emulation, rollup-agnostic, no L2 chosen.

Standard library only.  No real money, no mainnet, no token.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (_HERE, os.path.join(_HERE, "..", "engine")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import cet_terms  # noqa: E402
from chains import canonical  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "satd_bip340_accrual",
    os.path.join(_HERE, "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _bip340
_spec.loader.exec_module(_bip340)

SATS_PER_BTC = 100_000_000
MAX_SATS = 2_100_000_000_000_000       # the coins that can exist
MAX_CENTS = 10 ** 18                   # the books' amount bound
MAX_SOURCE_COINS = 64                  # the fund sweep's own bound
MAX_JUDGES = 32
MAX_ENTRIES = 100_000
MAX_FEE_BOUND_SATS = 1_000_000         # a hostility bound, not a policy
PRICE_RULES = ("entry", "recovery", "release", "buffer_fraction")
SOURCES = ("hp_output", "escrow_pool", "reserve", "bonds", "write_off")
CAPS = ("none", "buffer_sats", "waterfall_room")
SHORTAGES = ("refuse", "pro_rata", "hp_first", "fund_first")


class VerdictRefused(ValueError):
    """A claim, policy or verdict these books will not honour."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return isinstance(value, str) and len(value) == length and all(
        c in "0123456789abcdef" for c in value)


def _bounded(value, low, high, what):
    # The bound is judged before any product touches the number: a
    # prebuilt 200,000-digit integer dies here, in a comparison.
    if not _is_int(value) or not low <= value <= high:
        raise VerdictRefused(
            f"{what} is an integer in {low}..{high}; a hostile or "
            f"hand-typed number past the books' bounds is refused "
            f"before arithmetic")
    return value


def _price(value, what):
    if not _is_int(value) or value <= 0 or value.bit_length() > 64:
        raise VerdictRefused(f"{what} is a positive u64 price")
    return value


def _name(value, what):
    if not isinstance(value, str) or not 1 <= len(value) <= 128 \
            or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise VerdictRefused(f"{what} is a short printable name")
    return value


def _outpoint(value, what="outpoint"):
    if not isinstance(value, str) or len(value) > 72:
        raise VerdictRefused(f"{what} is a bounded outpoint")
    txid, sep, vout = value.rpartition(":")
    if not sep or not _is_hex(txid, 64) or not vout.isdigit() \
            or len(vout) > 6 or (len(vout) > 1 and vout[0] == "0"):
        raise VerdictRefused(
            f"{what} is 64 lowercase hex, a colon and one canonical "
            f"output index; another spelling of a coin is refused")
    return value


# -- the frozen claim, derived from the recovery record -----------------

_CLAIM_FIELDS = {
    "vault_id", "hp_of_record", "mint_cents", "remaining_cents",
    "entry_price_cents_per_btc", "recovery_outpoint", "buffer_sats",
    "total_sats", "holder_escrow_sats", "hp_output_sats",
    "network_fee_sats", "recovery_price_cents_per_btc",
    "entry_buffer_cents", "accrued_fees_cents", "accrued_days",
    "hp_cents", "fund_cents", "claim_id"}


def _claim_id(claim):
    body = {k: v for k, v in claim.items() if k != "claim_id"}
    return hashlib.sha256(
        b"satd-frozen-accrual-claim-v1\x00" + canonical(body)).hexdigest()


def frozen_claim(record, vault_id, hp_of_record, mint_cents,
                 remaining_cents, entry_price_cents_per_btc,
                 recovery_outpoint):
    """One recovery's frozen accrual, read from the engine's record.

    ``record`` is the vault's ``stability_buffer_recovery`` exactly as
    the engine booked it; the terms beside it are what the books
    already pin (mint, remaining notional, the authenticated entry
    price, the escrow outpoint the recovery made).  Nothing is
    recomputed from a presenter: the cents are the frozen ones, the
    coins are the observed ones, and a record that does not conserve,
    froze nothing, or froze more than accrued is refused whole --
    there is no verdict over a claim the books cannot explain."""
    if not isinstance(record, dict):
        raise VerdictRefused("a frozen claim reads a recovery record")
    try:
        unresolved = record["unresolved_accrued_claims_cents"]
        claim = {
            "vault_id": _name(vault_id, "vault_id"),
            "hp_of_record": _name(hp_of_record, "hp_of_record"),
            "mint_cents": mint_cents,
            "remaining_cents": remaining_cents,
            "entry_price_cents_per_btc": entry_price_cents_per_btc,
            "recovery_outpoint": _outpoint(recovery_outpoint,
                                           "recovery_outpoint"),
            "buffer_sats": record["buffer_sats"],
            "total_sats": record["total_sats"],
            "holder_escrow_sats": record["holder_escrow_sats"],
            "hp_output_sats": record["hp_output_sats"],
            "network_fee_sats": record["network_fee_sats"],
            "recovery_price_cents_per_btc": record["price_cents_per_btc"],
            "entry_buffer_cents": record["entry_buffer_cents_closed"],
            "accrued_fees_cents": record["accrued_fees_cents"],
            "accrued_days": record["accrued_days"],
            "hp_cents": unresolved["hp_claimable_cents"],
            "fund_cents": unresolved["fund_claim_cents"]}
    except (KeyError, TypeError) as exc:
        raise VerdictRefused(
            "the recovery record is missing its observed coins or "
            "its frozen claims; no verdict reads a partial record"
        ) from exc
    if record.get("attribution") != "unobservable_unsegregated_lock":
        raise VerdictRefused(
            "only an unsegregated recovery freezes an accrual; a "
            "presigned settlement paid its buffer on chain and has "
            "nothing for a verdict to release")
    claim["claim_id"] = _claim_id(claim)
    return _checked_claim(claim)


def _checked_claim(claim):
    if not isinstance(claim, dict) or set(claim) != _CLAIM_FIELDS:
        raise VerdictRefused("a frozen claim is exactly its fields")
    _name(claim["vault_id"], "vault_id")
    _name(claim["hp_of_record"], "hp_of_record")
    _outpoint(claim["recovery_outpoint"], "recovery_outpoint")
    if not claim["recovery_outpoint"].endswith(":0"):
        raise VerdictRefused(
            "the recovery escrow is output zero of its transaction; "
            "the hedge-provider output is derived from that, never "
            "named by a presenter")
    _bounded(claim["mint_cents"], 1, MAX_CENTS, "mint_cents")
    _bounded(claim["remaining_cents"], 1, claim["mint_cents"],
             "remaining_cents")
    _price(claim["entry_price_cents_per_btc"], "entry price")
    _price(claim["recovery_price_cents_per_btc"], "recovery price")
    for field in ("buffer_sats", "total_sats", "holder_escrow_sats",
                  "hp_output_sats", "network_fee_sats"):
        _bounded(claim[field], 0, MAX_SATS, field)
    for field in ("entry_buffer_cents", "accrued_fees_cents",
                  "hp_cents", "fund_cents"):
        _bounded(claim[field], 0, MAX_CENTS, field)
    _bounded(claim["accrued_days"], 0, 36_500, "accrued_days")
    if claim["holder_escrow_sats"] + claim["hp_output_sats"] \
            + claim["network_fee_sats"] != claim["total_sats"] \
            or not claim["total_sats"] \
            or claim["buffer_sats"] > claim["total_sats"] \
            or claim["hp_cents"] + claim["fund_cents"] \
            > claim["accrued_fees_cents"] \
            or claim["accrued_fees_cents"] > claim["entry_buffer_cents"]:
        raise VerdictRefused(
            "the recovery does not conserve its lock, or the frozen "
            "claims exceed what accrued out of the entry buffer; a "
            "verdict does not close books it cannot explain")
    if not claim["hp_cents"] + claim["fund_cents"]:
        raise VerdictRefused(
            "nothing is frozen on this recovery; a verdict over zero "
            "cents would be a spend looking for a reason")
    if claim["claim_id"] != _claim_id(claim):
        raise VerdictRefused(
            "the claim id is not this claim; a hand-edited cent or "
            "satoshi is a different claim, refused as written")
    return claim


def holder_shortfall_sats(claim):
    """Satoshis the holders are short of par at the recovery price.

    Par is the ceiling the wired escrow door itself judges
    (``ceil(remaining / price)``); an escrow at or above it is short
    nothing.  This is the seniority number: the presigned waterfall
    pays the holder first and the buffer only out of the room left,
    so a holder-senior policy reserves exactly this before accrual."""
    _checked_claim(claim)
    par = -(-claim["remaining_cents"] * SATS_PER_BTC
            // claim["recovery_price_cents_per_btc"])
    return max(0, par - claim["holder_escrow_sats"])


def waterfall_room_sats(claim):
    """What the presigned waterfall would have paid the buffer whole.

    The protocol's own counterfactual at the recovery's attested
    price: holder first, the buffer only out of the room left, the
    whole cycle's buffer however early.  A claim paid past this was
    paid better for being recovered than for settling presigned."""
    _checked_claim(claim)
    try:
        split = cet_terms.cet_split_sats(
            claim["mint_cents"], claim["entry_price_cents_per_btc"],
            claim["total_sats"], claim["recovery_price_cents_per_btc"])
    except cet_terms.CetRefused as exc:
        raise VerdictRefused(str(exc)) from exc
    return split["hp_fee_sats"] + split["fund_fee_sats"]


# -- the policy, stated whole or not at all ------------------------------

_POLICY_FIELDS = {"rule_id", "price_rule", "source", "cap", "shortage",
                  "holder_senior", "max_fee_sats",
                  "max_price_age_seconds", "authority"}


def _checked_policy(policy):
    if not isinstance(policy, dict) or set(policy) != _POLICY_FIELDS:
        raise VerdictRefused(
            "a policy is exactly its rule, price, source, cap, "
            "shortage, seniority, fee ceiling, price age and "
            "authority; this module completes no missing field, "
            "because a default here would be the unchosen decision "
            "wearing plumbing")
    _name(policy["rule_id"], "rule_id")
    if policy["price_rule"] not in PRICE_RULES \
            or policy["source"] not in SOURCES \
            or policy["cap"] not in CAPS \
            or policy["shortage"] not in SHORTAGES \
            or not isinstance(policy["holder_senior"], bool):
        raise VerdictRefused(
            f"price one of {PRICE_RULES}, source one of {SOURCES}, "
            f"cap one of {CAPS}, shortage one of {SHORTAGES}, "
            f"seniority a boolean; an unnamed rule is not a rule")
    _bounded(policy["max_fee_sats"], 0, MAX_FEE_BOUND_SATS,
             "max_fee_sats")
    if policy["price_rule"] == "release":
        _bounded(policy["max_price_age_seconds"], 0, 10 ** 9,
                 "max_price_age_seconds")
    elif policy["max_price_age_seconds"] is not None:
        raise VerdictRefused(
            "only a release-time price has an age; an age beside an "
            "entry or recovery price is a second story")
    authority = policy["authority"]
    if authority == {"kind": "deterministic"}:
        return policy
    if not isinstance(authority, dict) \
            or set(authority) != {"kind", "threshold", "judges"} \
            or authority["kind"] != "judge_threshold" \
            or not isinstance(authority["judges"], dict) \
            or not 1 <= len(authority["judges"]) <= MAX_JUDGES:
        raise VerdictRefused(
            "authority is deterministic, or a judge threshold over "
            f"1..{MAX_JUDGES} named judges; an unnamed authority "
            "signs nothing")
    judges = authority["judges"]
    for judge, key in judges.items():
        _name(judge, "judge id")
        if not _is_hex(key, 64):
            raise VerdictRefused("a judge pins one x-only key, hex")
    if len(set(judges.values())) != len(judges):
        raise VerdictRefused(
            "two judges share one key; a threshold one person can "
            "meet alone is not a threshold")
    _bounded(authority["threshold"], 1, len(judges), "threshold")
    return policy


# -- the adopted rule (author's decision, 2026-12-19) -------------------
#
# DECISIONS.md section 7 adopts the verdict file's recommendation
# whole: deterministic, fixed in advance; the entry price, capped at
# the waterfall room, so no claimant is ever paid better than the
# presigned path would have paid and a buyer of the hedge-provider
# output inherits at most this quote, computable from the entry
# record before they buy; holders senior, their shortfall reserved
# first; the source is the hedge-provider output -- the debtor's own
# coin -- where it exists; a shortage is split pro-rata and the
# unpaid remainder is the written-off residue, named in the quote,
# never silently dropped; the reserve does not pay (rejected by
# name), no escrow, no bonds, no new judge power.  Where the
# hedge-provider coin is gone there is nothing to take, so the same
# rule closes the claim as a write-off with the whole amount named
# unpaid.  This layer pays no network fee: the recovery record
# already booked its own, and any on-chain batch fee belongs to the
# wiring that spends real coins, which does not exist yet.

ADOPTED_RULE_ID = "satd-frozen-accrual-v1-adopted-2026-12-19"


def adopted_policy():
    """The author's adopted rule, stated whole, as a policy."""
    return {"rule_id": ADOPTED_RULE_ID, "price_rule": "entry",
            "source": "hp_output", "cap": "waterfall_room",
            "shortage": "pro_rata", "holder_senior": True,
            "max_fee_sats": 0, "max_price_age_seconds": None,
            "authority": {"kind": "deterministic"}}


def adopted_writeoff_policy():
    """The adopted rule's other branch: the debtor's coin is gone."""
    policy = adopted_policy()
    policy["source"] = "write_off"
    return policy


def adopted_policy_for(claim):
    """Which branch of the adopted rule closes this claim.

    The hedge-provider output at its observed satoshis, or -- when
    the recovery paid the hedge provider nothing -- a write-off
    naming every unpaid satoshi.  No third branch exists: the
    reserve, the escrow pool and the bonds are not sources under
    the adopted rule, however liquid they look."""
    _checked_claim(claim)
    return adopted_policy() if claim["hp_output_sats"] \
        else adopted_writeoff_policy()


# -- the quote: every satoshi re-derived ---------------------------------

def _allocate(wanted, room, shortage, what):
    """``wanted`` (hp, fund) inside ``room``, by the stated rule."""
    total = sum(wanted)
    if total <= room:
        return wanted
    if shortage == "refuse":
        raise VerdictRefused(
            f"the claim wants {total} satoshis and {what} holds "
            f"{room}; this policy refuses a partial release rather "
            f"than inventing who is shorted")
    if shortage == "hp_first":
        hp = min(wanted[0], room)
        return (hp, min(wanted[1], room - hp))
    if shortage == "fund_first":
        fund = min(wanted[1], room)
        return (min(wanted[0], room - fund), fund)
    # Pro-rata, floored, the remainder by largest fractional part,
    # the hedge provider winning an exact tie -- stated, so two
    # books never split one satoshi two ways.
    floors = [room * w // total for w in wanted]
    left = room - sum(floors)
    order = sorted(range(2),
                   key=lambda i: (-(room * wanted[i] % total), i))
    for i in order[:left]:
        floors[i] += 1
    return tuple(floors)


def quote_release(claim, policy, source_sats, fee_sats,
                  release_price=None, verdict_at=None):
    """What one stated policy pays this claim, to the satoshi.

    Desired satoshis are each claimant's frozen cents at the policy's
    price, floored per claimant exactly as the engine floors a leg,
    or the buffer's own satoshis by the cents' fraction of the entry
    buffer.  Then the cap, then the coins: a holder-senior policy
    reserves the holders' shortfall out of the hedge-provider output
    (and pays an escrow source only out of an excess over par, which
    the wired door refuses to create), the fee comes out of what is
    left, and a shortage is split by the stated rule or refused.
    ``write_off`` is a real policy and pays zero from no coins: the
    claimants bear the spend, named, not frozen forever by silence.
    """
    _checked_claim(claim)
    _checked_policy(policy)
    _bounded(source_sats, 0, MAX_SATS, "source_sats")
    _bounded(fee_sats, 0, policy["max_fee_sats"], "fee_sats")
    price = None
    if policy["price_rule"] == "release":
        if not isinstance(release_price, dict) \
                or set(release_price) != {"price_cents_per_btc",
                                          "attested_at"}:
            raise VerdictRefused(
                "a release-time price is one attestation: its price "
                "and when it was attested, nothing typed beside it")
        price = _price(release_price["price_cents_per_btc"],
                       "release price")
        attested = _bounded(release_price["attested_at"], 0, 2 ** 63,
                            "attested_at")
        _bounded(verdict_at, 0, 2 ** 63, "verdict_at")
        if attested > verdict_at \
                or verdict_at - attested \
                > policy["max_price_age_seconds"]:
            raise VerdictRefused(
                "the release price is future or older than the "
                "policy allows; a claimant shopping history for a "
                "cheap bitcoin is the timing option this bound "
                "exists to refuse")
    elif release_price is not None:
        raise VerdictRefused(
            "this policy prices from the record; a presented release "
            "price beside it is a second price, refused")
    if policy["price_rule"] == "buffer_fraction":
        if not claim["entry_buffer_cents"]:
            raise VerdictRefused("no entry buffer, no fraction of it")
        wanted = tuple(claim["buffer_sats"] * cents
                       // claim["entry_buffer_cents"]
                       for cents in (claim["hp_cents"],
                                     claim["fund_cents"]))
    else:
        price = price or claim[
            "entry_price_cents_per_btc"
            if policy["price_rule"] == "entry"
            else "recovery_price_cents_per_btc"]
        wanted = tuple(cents * SATS_PER_BTC // price
                       for cents in (claim["hp_cents"],
                                     claim["fund_cents"]))
    cap = {"none": None, "buffer_sats": claim["buffer_sats"],
           "waterfall_room": None}[policy["cap"]]
    if policy["cap"] == "waterfall_room":
        cap = waterfall_room_sats(claim)
    capped = wanted if cap is None else _allocate(
        wanted, cap, policy["shortage"], "the policy's cap")
    if policy["source"] == "write_off":
        if source_sats or fee_sats:
            raise VerdictRefused(
                "a write-off spends no coins and pays no fee; coins "
                "beside it are a release wearing its name")
        payouts, reserve = (0, 0), 0
    else:
        reserve = 0
        if policy["holder_senior"]:
            if policy["source"] == "hp_output":
                reserve = min(source_sats, holder_shortfall_sats(claim))
            elif policy["source"] == "escrow_pool":
                par = -(-claim["remaining_cents"] * SATS_PER_BTC
                        // claim["recovery_price_cents_per_btc"])
                excess = max(0, claim["holder_escrow_sats"] - par)
                reserve = source_sats - min(source_sats, excess)
        if fee_sats > source_sats - reserve:
            raise VerdictRefused(
                "the fee alone eats the source past the holders' "
                "reserve; seniority is not paid away to miners")
        payouts = _allocate(capped, source_sats - reserve - fee_sats,
                            policy["shortage"], "the source coins")
    return {"price_cents_per_btc": price,
            "desired_sats": {"hp": wanted[0], "fund": wanted[1]},
            "cap_sats": cap,
            "holder_reserve_sats": reserve,
            "payouts_sats": {"hp": payouts[0], "fund": payouts[1]},
            "unpaid_sats": {"hp": wanted[0] - payouts[0],
                            "fund": wanted[1] - payouts[1]}}


# -- the verdict and its book --------------------------------------------

_VERDICT_FIELDS = {"version", "seq", "genesis_fingerprint", "claim_id",
                   "policy", "release_price", "verdict_at",
                   "source_coins", "payouts_sats", "destinations",
                   "fee_sats", "change_sats"}


def verdict_digest(verdict):
    """What a judge signs: the whole body, genesis and policy in it.

    A signature over amounts alone could be replayed under another
    rule, another system or another coin set; this one cannot move
    one field -- sequence, claim, policy whole, price attestation,
    coins, payouts, destinations, fee, change -- and still verify."""
    return hashlib.sha256(
        b"satd-frozen-accrual-verdict-v1\x00"
        + canonical(verdict)).digest()


def sign_verdict(secret, verdict):
    """Judge-side helper (test keys in this repository)."""
    return _bip340.schnorr_sign(secret, verdict_digest(verdict),
                                aux_rand=b"\x00" * 32).hex()


def _checked_verdict(claim, verdict, signatures):
    _checked_claim(claim)
    if not isinstance(verdict, dict) \
            or set(verdict) != _VERDICT_FIELDS \
            or verdict["version"] != 1:
        raise VerdictRefused(
            "a verdict is exactly version 1 and its fields; a field "
            "outside the digest is a second story about what was "
            "authorised")
    _bounded(verdict["seq"], 0, MAX_ENTRIES, "seq")
    _bounded(verdict["verdict_at"], 0, 2 ** 63, "verdict_at")
    if not _is_hex(verdict["genesis_fingerprint"], 64) \
            or verdict["claim_id"] != claim["claim_id"]:
        raise VerdictRefused(
            "the verdict names another system or another recovery's "
            "claim; an accrual is released by its own verdict only")
    policy = _checked_policy(verdict["policy"])
    coins = verdict["source_coins"]
    if not isinstance(coins, list) or len(coins) > MAX_SOURCE_COINS \
            or any(not isinstance(c, dict)
                   or set(c) != {"outpoint", "sats"} for c in coins):
        raise VerdictRefused(
            f"source coins are at most {MAX_SOURCE_COINS} named "
            f"outpoints with their satoshis, no field more")
    for coin in coins:
        _outpoint(coin["outpoint"], "source coin")
        _bounded(coin["sats"], 1, MAX_SATS, "source coin sats")
    outpoints = [c["outpoint"] for c in coins]
    if outpoints != sorted(set(outpoints)):
        raise VerdictRefused(
            "source coins are unique and in outpoint order; a repeat "
            "is one coin counted twice, an unordered set a second "
            "encoding of one spend")
    if policy["source"] == "hp_output":
        derived = claim["recovery_outpoint"][:-1] + "1"
        if coins != [{"outpoint": derived,
                      "sats": claim["hp_output_sats"]}] \
                or not claim["hp_output_sats"]:
            raise VerdictRefused(
                "the hedge-provider source is this recovery's own "
                "second output at its observed satoshis, derived "
                "from the record; another coin, another amount, or "
                "a recovery that paid the hedge provider nothing "
                "releases nothing from it")
    elif policy["source"] == "write_off":
        if coins:
            raise VerdictRefused("a write-off names no coins")
    elif not coins:
        raise VerdictRefused(
            "a release from a pool, the reserve or the bonds names "
            "its coins; satoshis from nowhere are the defect the "
            "freeze exists to refuse")
    destinations = verdict["destinations"]
    if not isinstance(destinations, dict) \
            or set(destinations) != {"hp", "fund", "change"} \
            or not all(_is_hex(v, 64) for v in destinations.values()):
        raise VerdictRefused(
            "the hedge provider, fund and change destinations are "
            "named keys or commitments, hex, "
            "even when a payout is zero: where money would have "
            "gone is part of what was authorised")
    source = sum(c["sats"] for c in coins)
    _bounded(source, 0, MAX_SATS, "source satoshis")
    quote = quote_release(claim, policy, source, verdict["fee_sats"],
                          verdict["release_price"],
                          verdict["verdict_at"])
    if verdict["payouts_sats"] != quote["payouts_sats"]:
        raise VerdictRefused(
            f"the payouts are not the policy's own arithmetic "
            f"({quote['payouts_sats']}); a presenter does not type "
            f"what a claimant gets")
    _bounded(verdict["change_sats"], 0, MAX_SATS, "change_sats")
    if source != sum(quote["payouts_sats"].values()) \
            + verdict["fee_sats"] + verdict["change_sats"]:
        raise VerdictRefused(
            "source coins are payouts plus fee plus change to the "
            "satoshi; a satoshi missing from that line went "
            "somewhere nobody authorised")
    authority = policy["authority"]
    if not isinstance(signatures, dict):
        raise VerdictRefused("signatures are a judge-to-signature map")
    if authority["kind"] == "deterministic":
        if signatures:
            raise VerdictRefused(
                "a deterministic verdict carries no signature; one "
                "beside it claims an authority the policy did not")
    else:
        judges = authority["judges"]
        if not set(signatures) <= set(judges) \
                or len(signatures) < authority["threshold"]:
            raise VerdictRefused(
                f"{authority['threshold']} of the named judges must "
                f"sign; a stranger, or fewer, is not the authority "
                f"the policy stated")
        for judge, sig in signatures.items():
            if not _is_hex(sig, 128) or not _bip340.schnorr_verify(
                    bytes.fromhex(judges[judge]),
                    verdict_digest(verdict), bytes.fromhex(sig)):
                raise VerdictRefused(
                    f"judge {judge!r} did not sign this verdict: "
                    f"another body, another key or one byte moved "
                    f"releases nobody's accrual")
    return quote


# -- the adopted release, wired into this book's sequence ---------------
#
# DECISIONS.md section 7 chose the custody half for the adopted rule:
# the debtor's own coin (the hedge-provider output, derived from the
# recovery record) where it exists, a named write-off where it does
# not.  So the release sequence needs no guessed source: the caller
# names only what no book can derive -- the system genesis, the three
# destination commitments and the verdict instant -- and every other
# field of the verdict is re-derived here from the claim and the
# adopted policy.  A presenter cannot type a payout, a coin, a fee or
# a policy branch, because none of those is a parameter.


def adopted_verdict(claim, seq, genesis_fingerprint, destinations,
                    verdict_at):
    """The verdict the adopted rule gives this claim, built whole.

    Branch, source coins, payouts and change come from
    ``adopted_policy_for`` and ``quote_release`` alone; the fee is
    the adopted policy's own zero.  The built verdict is passed
    through the same check a presented verdict faces, so what this
    builder returns is exactly what the book will honour."""
    _checked_claim(claim)
    policy = adopted_policy_for(claim)
    coins = ([{"outpoint": claim["recovery_outpoint"][:-1] + "1",
               "sats": claim["hp_output_sats"]}]
             if policy["source"] == "hp_output" else [])
    source = sum(c["sats"] for c in coins)
    quote = quote_release(claim, policy, source, 0, None, verdict_at)
    verdict = {"version": 1, "seq": seq,
               "genesis_fingerprint": genesis_fingerprint,
               "claim_id": claim["claim_id"], "policy": policy,
               "release_price": None, "verdict_at": verdict_at,
               "source_coins": coins,
               "payouts_sats": quote["payouts_sats"],
               "destinations": destinations, "fee_sats": 0,
               "change_sats": source
               - sum(quote["payouts_sats"].values())}
    _checked_verdict(claim, verdict, {})
    return verdict


def release_adopted(book, claim, genesis_fingerprint, destinations,
                    verdict_at):
    """Close ``claim`` in ``book`` under the adopted rule, once.

    The sequence number is the book's own next one, so a caller
    cannot leave a gap for a verdict it prefers later; the book's
    apply re-checks the whole verdict, the claim, the vault and the
    source coin, so a second release of the same recovery -- or of
    the same coin under another recovery -- is refused by the
    nullifiers, not by this helper's memory."""
    verdict = adopted_verdict(claim, len(book), genesis_fingerprint,
                              destinations, verdict_at)
    return book.apply(claim, verdict, {})


class AccrualVerdictBook:
    """Closed claims, once each, in order, re-verified on restart.

    The sequence here is this book's own, labelled as such, and since
    2026-12-24 it is the sequence the adopted release runs in
    (``release_adopted`` above); since round 52 the book is also
    wired into the exit store and the engine books by
    ``engine_accrual.WiredAccrualEngine``, which reads the claim from
    the engine's own records and persists this book in the same
    atomic store.  Custody of the spent source coin after a verdict
    is executed at that engine layer (round 53: a custody log in
    the same store, outputs re-derived from the verdict, custody
    itself still the guard threshold).  What already
    holds at this layer is everything a
    replay could otherwise bless -- a claim or a vault closed twice, a
    source coin spent on two verdicts, a gap or a repeat in the
    sequence, a hand-edited store -- because a restart replays every
    entry through the same checks that booked it."""

    def __init__(self):
        self._entries = []
        self._claims, self._vaults, self._coins = set(), set(), set()

    def __len__(self):
        return len(self._entries)

    def apply(self, claim, verdict, signatures):
        quote = _checked_verdict(claim, verdict, signatures)
        if verdict["seq"] != len(self._entries):
            raise VerdictRefused(
                f"the next verdict is {len(self._entries)}, not "
                f"{verdict['seq']}; a gap is a verdict somebody "
                f"could still insert, a repeat one already spent")
        if self._entries and verdict["genesis_fingerprint"] \
                != self._entries[0]["verdict"]["genesis_fingerprint"]:
            raise VerdictRefused(
                "one book, one system; another genesis is another "
                "book, never an entry in this one")
        # Nullifiers in sets, never a scan of the book: a restart of
        # 100,000 entries must not cost the square of its length.
        if claim["claim_id"] in self._claims \
                or claim["vault_id"] in self._vaults:
            raise VerdictRefused(
                "this recovery's accrual is already closed, whole; "
                "a second verdict is a double release however it "
                "is dressed")
        if self._coins & {c["outpoint"]
                          for c in verdict["source_coins"]}:
            raise VerdictRefused(
                "a source coin already spent on a verdict is "
                "spent; nullifiers do not refill")
        entry = {"claim": copy.deepcopy(claim),
                 "verdict": copy.deepcopy(verdict),
                 "signatures": copy.deepcopy(signatures),
                 "quote": quote}
        self._entries.append(entry)
        self._claims.add(claim["claim_id"])
        self._vaults.add(claim["vault_id"])
        self._coins |= {c["outpoint"] for c in verdict["source_coins"]}
        return copy.deepcopy(entry)

    def to_dict(self):
        return {"version": 1, "entries": [
            {k: copy.deepcopy(e[k])
             for k in ("claim", "verdict", "signatures")}
            for e in self._entries]}

    @classmethod
    def from_dict(cls, store):
        if not isinstance(store, dict) \
                or set(store) != {"version", "entries"} \
                or store["version"] != 1 \
                or not isinstance(store["entries"], list) \
                or len(store["entries"]) > MAX_ENTRIES:
            raise VerdictRefused(
                f"a verdict store is version 1 and at most "
                f"{MAX_ENTRIES} entries; its length is judged before "
                f"one entry is read")
        book = cls()
        for entry in store["entries"]:
            if not isinstance(entry, dict) or set(entry) != {
                    "claim", "verdict", "signatures"}:
                raise VerdictRefused("a stored entry is its three parts")
            book.apply(entry["claim"], entry["verdict"],
                       entry["signatures"])
        return book

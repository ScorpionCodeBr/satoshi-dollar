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
registry (store version 3; a version 1 births-only store loads and
gains empty exit books, and a version 2 funded-escrow store loads
as it was, because that is what each honestly had).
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

The four exits, fail-closed
----------------------------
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

4. **Direct redeem against live vaults, strict FIFO**
   (2026-12-18, the funded-escrow-only limit below it replaced).
   One holder-signed claim, paid from unreserved escrow first; live
   vaults are compelled only for the shortfall, exactly the FIFO
   head by birth sequence (a roll successor is as young as its own
   birth, as the engine already treats it), whole vaults because
   the lock is one outpoint, stopping as soon as the shortfall is
   covered.  A skipped, extra, repeated or younger vault is a queue
   jump and refuses the record whole.  Each compelled settlement
   spends that vault's verified lock alone and must carry EXACTLY
   the outputs re-derived from the books -- mint, entry price,
   locked total re-checked against ``exposure_sats``, the buffer as
   the locked residual over 2C, the fixed pre-signed 212-satoshi
   CET fee, holder first at ``floor(M/P1)`` under the re-derived
   Round 0 settlement price, buffer subordinated, 20% of the paid
   buffer to the fund tag, the rest to the hedge-provider tag -- so
   the presenter types no leg, no fee and no obligation, and one
   satoshi moved is refused.  What the claim does not consume stays
   pooled for the holders behind it; settlements and payout are one
   sequence number, all-or-nothing, and the log replay re-derives
   the payout from the pool the settlements made.  The voluntary
   escrow booking of exit 1 stays BOUNDED on purpose: it is the
   recovery path for a settlement that already happened badly, and
   refusing holders the remainder because guards stole part would
   punish the wrong people; the compelled path, which this system
   itself orders, is exact or nothing.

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

One gate does bind every exit, and it is not a stop
(``EXIT_CLOCK_DECISION.md``, 2026-12-18): the canonical tip must be
live against the operator's pinned clock, the birth policy's 7,200
seconds either way, checked at the single ``_canonical`` choke
point so escrow, burn, exit lock, forced exit, compelled redeem
and roster rotation all pass it.  Every exit rests on an absence
read from the known chain -- escrow still unspent above all -- and
a stale tip proves no absence: measured before the gate, thirty
days past the tip with the escrow spent in withheld blocks, a burn
destroyed 10,000 cents for a 99,900-satoshi instruction against
coins that were not there and an exit lock locked 10,000 cents,
with no cancel, behind that same spent escrow.  The asymmetry
above survives because no exit here expires: a settlement stays
bookable however old it is (only the tip must be current), the
forced-exit window is a minimum with no maximum, and a refusal
consumes no sequence, nonce, nullifier or balance, so freshness
delays a record until the node syncs and can never forfeit one.
Crystallised rights are not re-priced or re-proved; only the
absence the record is about to rely on must be current.  The one
state paused indefinitely is an L1 with no block for two hours,
on which the escrow coins could not move anyway.  The same choke
point now takes the operator's mempool snapshot too
(``EXIT_MEMPOOL_DECISION.md``, 2026-12-18), the birth gate's raw
evidence pattern: a fresh tip proves the escrow unspent in blocks,
not that it is not already leaving in the operator's own mempool.
Measured before, tip age zero and a raw escrow spend unconfirmed,
a burn destroyed 10,000 cents for a 99,900-satoshi instruction the
next block unbacked, booking pooled 1,000,000 phantom satoshis, a
no-cancel lock locked 10,000 cents behind leaving coins, and a
compelled redeem destroyed 50,000 cents and pooled 500,500 phantom
satoshis -- the exits could not even be handed the snapshot.  Any
snapshot transaction spending a pooled escrow outpoint, or the
escrow a record is about to book, refuses the record whole and
consumes nothing, so a spend that drops costs a retry and a spend
that confirms is then refused on the truth with the SATD intact.
Rotation is deliberately not mempool-gated: it rests on no coin,
only on the tip height, and a guard spend must not be able to hold
a cancellation hostage until its timelock runs out.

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
- **Compulsion is verification, not force.** A live redeem verifies
  a settlement transaction that is on the emulated L1 with exactly
  the re-derived split; it cannot make guards sign or broadcast
  one.  In the real design the pre-signed CET is what removes that
  cooperation, and tag scripts are not Bitcoin Script: no adaptor
  signature -- the grid is quantized since 2026-12-18
  (``QUANTIZATION_DECISION.md``: the attested price selects one of
  the 603 presigned outcomes by the guarded vault's own rule and
  only that transaction books, at the declared quantization cost),
  but no fee bumping or child-pays-for-parent behind the fixed
  212-satoshi fee, and no dust rule beyond zero legs omitted.  A
  small shortfall can settle a large vault whole, because the lock
  is one outpoint and a partial redeem with a change lock is not
  designed here; the remainder stays pooled and the hedge provider
  receives its exact leg, but the vault's cycle ends early and that
  griefing cost is real.  One claim per record, at most 64 vaults;
  the sequence is the request order, so whoever presents records
  still chooses which claim is offered first (censorship, below).
  The engine's own attested FIFO forced-redemption queue is not
  this path and stays uncovered.  Signed transfers between holders
  are likewise not wired (signed intents are a separate layer);
  accounts here are mint recipients.
- **The recovery split is bounded, the compelled split exact.**
  Exit 1 books a settlement that already happened at what is
  actually there, holder leg at or below par, shortfall in the loss
  pool, rather than refusing holders the remainder of a theft.
  That asymmetry is deliberate and is also a surface: a settlement
  presented through recovery instead of compulsion is only bounded,
  so the exactness guarantee holds for vaults this system compels,
  not for every coin that reaches escrow.
- **Custody is a path, not a solution.** A payout is a verified
  instruction; moving escrow coins still takes the guard threshold,
  and an escrow outpoint spent on L1 before payout refuses the
  batch instead of issuing an unbacked instruction.  What closed
  2026-12-18 is the accounting of an honest execution
  (``rebook_escrow_change``): change re-books, the pool lives, one
  coin or the exact set of two or more
  (``MULTICOIN_PAYOUT_DECISION.md``), so a payout the aggregate
  pro-rata instructed above every single coin's size is payable;
  which outstanding instructions one payout executes, and from
  which coins, stays the guards' choice -- censorship of execution
  is open, and the fee cap is pinned emulation policy, not a fee
  market.  A pool instructed to the last satoshi still cannot pay
  its own fee from these coins, because the fee may only come from
  satoshis no instruction has claimed; what closed the same day
  (``EXTERNAL_FEE_INPUT_DECISION.md``) is the one external fee coin
  beside the pooled coins, each side conserving alone, the payer's
  change back to the payer -- and, later the same day, the payer's
  BIP 340 consent over the exact payout, the fee ceiling and the
  change destination, so an earmark alone books nothing and a
  stranger's coin is no longer anyone's fee.  That consent governs
  these books, not the emulated chain, whose inputs stay unsigned:
  a spend nobody signed can still confirm there, and what it cannot
  do is enter the accounting.  Replacement fee bumping and
  package relay are not emulated -- this chain has no sequence
  numbers, mempool fees or weight, and booking sees only the
  transaction that confirmed -- though a child may spend the payer's
  fee change without bricking the holders' books, which is the
  accounting half of child-pays-for-parent and no more.  Fee accounts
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
- **The clock is the operator's, the timestamps the miners'.**
  The wall-clock gate catches a node behind, eclipsed or replayed
  at, and a clock that is broken or a claim; it cannot catch an
  operator whose clock and node are wrong together, and header
  times here are miner-claimed with no median-time-past rule, so a
  miner who timestamps fresh blocks old can pause exits until an
  honest header lands -- delay, never forfeiture, and the same
  boundary births already state.  The mempool snapshot has the
  same boundary (``EXIT_MEMPOOL_DECISION.md``): an omitted conflict
  is undetectable in any evidence format, the default empty
  snapshot is the operator asserting his node's mempool holds
  nothing against the pool, exactly as at birth, and a spend no
  node has seen -- private relay, a miner's own transaction -- is
  still invisible until it confirms.  Inputs here are unsigned, so
  the snapshot must be a validated node's mempool; in the real
  design a spend of the escrow needs the guard threshold, here a
  crafted raw spend in the snapshot can only delay, never take.
  A confirmed legitimate payout no longer ends pool records
  (``CHANGE_REBOOKING_DECISION.md``, 2026-12-18, the exact coin set
  in ``MULTICOIN_PAYOUT_DECISION.md``): one coin alone or two or
  more named whole, exactly the outstanding instructions the payout
  executes plus at most one committed change output, fee capped and
  paid only from un-claimed pool satoshis or from one external
  fee coin its payer signed for, conserving alone
  (``EXTERNAL_FEE_INPUT_DECISION.md``), re-books exactly the
  change that exists.  A theft, or any spend that is not exactly that,
  still books nothing and pool records keep refusing -- recovery is
  the tribunal's and the bonds', not an accounting entry.  The
  Phase 1 ``Bridge`` in ``bridge.py`` has no clock at
  all -- its mint, escrow and payouts are the un-wired door, kept
  empty by the wired path and named with the raw engine door.
- Emulation is not a rollup and not Bitcoin: eight-bit proof of
  work, tag scripts, unsigned inputs, miner-claimed timestamps, no
  data availability, no validity or fraud proof, no sequencer, no
  L1 inbox.  A deep reorg can still un-back an escrow (Bitcoin's
  own finality limit); the nullifiers still refuse a second
  booking, and a payout against an outpoint the canonical chain no
  longer holds unspent is refused.  Since 2026-12-18 a settlement
  record carries its tier and the signed reference hour before its
  window (``breaker_evidence.py``): the section 5.4 state at
  settlement time is re-derived from the two signed 1-hour TWAPs,
  a crash settlement books only at 6-of-7 and a calm one only at
  5-of-7, escrow recovery and compelled settlements alike -- the
  booking rule ``threshold_policy`` always stated, now with the
  evidence to judge it.  The edge is real and named: a settlement
  that happened on L1 under five signatures in a breaker hour does
  not book here until a sixth oracle signs the same window, which
  honest oracles can still do after the fact because the closes are
  history; five colluders' normal CET is exactly what the rule
  refuses to account.  Settlement evidence is anchored by session
  and freshness against the L1 timestamp, not by a commitment in
  the transaction, so signing time is unprovable.  The 900-second
  window stays unwired (``delta_intra`` endpoints are signed by
  nobody today); a crash settlement prices at the 1-hour TWAP
  under 6-of-7, lag and all.  Persistence rollback un-burns
  everything, as in every
  store here; no external monotonic witness exists.  Rotation to a
  new pinned roster is still not built, so escrow evidence is the
  pinned set's or nothing.

No real money, no mainnet, no deploy, no token.  Test keys only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import breaker_evidence  # noqa: E402
import cet_terms  # noqa: E402
import engine_wiring  # noqa: E402  (also puts engine/frost/keeper on path)
import price_consensus  # noqa: E402
import threshold_policy  # noqa: E402
from bridge import (ESCROW_SCRIPT, FORCED_EXIT_WINDOW_BLOCKS,  # noqa: E402
                    L1_CONFIRMATIONS, BridgeError, allocate_pro_rata,
                    escrow_commitment, exit_request_commitment)
from chains import (ChainError, L1Chain, canonical, decode_tx,  # noqa: E402
                    item_id, load_store_json, store_bytes)
from engine_wiring import WiredBridgeEngine, WiringRefused  # noqa: E402
from stake_coverage import exposure_sats  # noqa: E402
from token_ledger import (MAX_FUND_COINS_PER_SWEEP, TokenLedger,  # noqa: E402
                          TokenLedgerError)

_spec = importlib.util.spec_from_file_location(
    "satd_bip340", os.path.join(_HERE, "..", "satd-oracle", "bip340.py"))
_bip340 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bip340)

VERSION = 3
# The CET scripts, fee and waterfall live in cet_terms.py, shared
# with the birth path (PRESIGNED_SET_DECISION.md); re-exported here
# so this module's surface is the one its callers already read.
HP_LEG_SCRIPT = cet_terms.HP_LEG_SCRIPT
FUND_LEG_SCRIPT = cet_terms.FUND_LEG_SCRIPT
CET_FEE_SATS = cet_terms.CET_FEE_SATS
cet_outputs = cet_terms.cet_outputs
hp_leg_commitment = cet_terms.hp_leg_commitment
fund_leg_commitment = cet_terms.fund_leg_commitment
MAX_SETTLEMENTS_PER_REDEEM = 64
EXIT_LOCK_ACCOUNT = "wired:exit-lock"
SATS_PER_BTC = cet_terms.SATS_PER_BTC
MAX_CLAIMS_PER_BATCH = 256
# Escrow custody execution (CHANGE_REBOOKING_DECISION.md, multi-coin
# in MULTICOIN_PAYOUT_DECISION.md).  A payout output is its own tag
# script committing to one issued instruction; change returns to the
# escrow script committing to the coin -- or the exact coin set -- it
# came from.  The fee cap is a pinned emulation policy, not a fee
# market: an uncapped difference is pool satoshis burned to miners at
# the guards' discretion, one re-booking at a time.  1,000 satoshis
# is roughly five pre-signed CET fees -- generous for the labelled
# emulation, and named as a policy a real deployment must re-derive
# from transaction weight and a fee-rate ceiling, never copy.  The
# cap deliberately does not scale with the input count: a per-coin
# allowance would let the guards buy fee headroom by sweeping in
# coins a payout never needed, and the fee may only ever come from
# the pool satoshis no instruction has claimed.
PAYOUT_SCRIPT = "satd-escrow-payout-v1"
MAX_ESCROW_PAYOUT_FEE_SATS = 1_000
MAX_ESCROW_COINS_PER_PAYOUT = 64
# The external fee input (EXTERNAL_FEE_INPUT_DECISION.md).  A pool
# instructed to the last satoshi cannot pay its own fee, and the fee
# may never be taken from another holder's instruction, so a payout
# may instead carry one fee coin beside the pooled coins.  The coin
# sits under its own script committed to the payer's x-only BIP 340
# key itself -- not a hash of a plain id, as version 3 had it -- which
# is exactly why a vault lock, a hedge-provider or fund leg, another
# escrow coin or a payout can never be swept in and called "external",
# and why the key that must sign the consent is read off the chain,
# never presented beside the record.  The script is version 2 for the
# same reason the record is version 4: a version 1 coin's commitment
# is a hash nobody can sign for, and redefining it in place would let
# one encoding mean two things.  The same pinned fee cap binds the
# coin above the payer's own signed ceiling: the cap is emulation
# policy, not a fee market, and a signature does not make an uncapped
# difference a number these books can judge.  Fee change is either
# absent (the coin spent to the satoshi) or at least the dust floor,
# the classic 546-satoshi policy bound; tag scripts have no weight,
# so a real deployment re-derives cap and dust alike from script and
# weight, never copies either number.
FEE_COIN_SCRIPT = "satd-fee-coin-v2"
# The fund sweep (FUND_SWEEP_DECISION.md).  A compelled CET pays the
# fund's fifth of the paid buffer as its own output; those coins had
# books (a sats-paid claim per vault) and no path anywhere.  A sweep
# consolidates named unswept fund coins into one reserve output
# committed to the exact set it came from, under its own script so a
# reserve coin is never an escrow coin, a fund leg or a fee coin in
# costume.  The fee cap is the escrow payout's pinned cap, for the
# same reason and with the same warning: emulation policy, not a fee
# market, re-derived from weight in a real deployment -- and the
# canonical fund coin is 116 satoshis, under one pre-signed CET fee,
# so batching is the point and a lone dust coin honestly waits.
FUND_RESERVE_SCRIPT = "satd-fund-reserve-v1"
MAX_FUND_SWEEP_FEE_SATS = MAX_ESCROW_PAYOUT_FEE_SATS
FEE_CHANGE_DUST_SATS = 546
_HEX = frozenset("0123456789abcdef")
_ESCROW_FIELDS = {"version", "kind", "seq", "vault_id",
                  "obligation_cents", "outpoint", "price_cents_per_btc",
                  "session_id", "evidence_root", "twap_start", "twap_end",
                  "proposals", "acceptances", "tier", "breaker_root",
                  "breaker_reference"}
_CLAIM_FIELDS = {"account", "nonce", "cents", "destination", "sig"}
_LOCK_FIELDS = {"version", "kind", "seq", "account", "nonce", "cents",
                "destination", "l1_tip_height", "l1_tip_hash", "sig"}
_SETTLEMENT_FIELDS = _ESCROW_FIELDS - {"version", "kind", "seq",
                                       "obligation_cents"}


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


def cet_split_sats(mint_cents, p0_cents, total_sats, p1_cents):
    """``cet_terms.cet_split_sats``, refusals in this module's type.

    The waterfall itself lives in ``cet_terms.py`` since 2026-12-18,
    shared with the birth path that re-derives the presigned set;
    this wrapper keeps every existing caller's refusal type."""
    try:
        return cet_terms.cet_split_sats(mint_cents, p0_cents,
                                        total_sats, p1_cents)
    except cet_terms.CetRefused as exc:
        raise WiringRefused(str(exc)) from exc


def payout_commitment(nullifier, destination):
    """One issued payout instruction, and where its holder signed for
    it to go.  The satoshis are checked against the books separately;
    this binds the output to one nullifier so an instruction can
    never be executed twice, redirected, or invented."""
    return hashlib.sha256(
        b"satd-wired-escrow-payout-v1\x00" + canonical(
            {"nullifier": nullifier,
             "destination": destination})).hexdigest()


def escrow_change_commitment(parent_outpoint):
    """Change of one pooled escrow coin, back under the escrow script.

    Bound to the parent outpoint alone, so the guards can build it
    before anyone presents the record, a change output of some other
    coin never re-books as this one, and change of change is the
    same rule applied again -- no counter, no operator word."""
    return hashlib.sha256(
        b"satd-wired-escrow-change-v1\x00" + canonical(
            {"parent_outpoint": parent_outpoint})).hexdigest()


def escrow_multicoin_change_commitment(parent_outpoints):
    """Change of two or more pooled escrow coins spent together.

    Bound to the exact parent set, in sorted order, under its own
    domain: change committed to one of the coins, to a subset, or to
    a set with a stranger inside is a different commitment and never
    re-books as this payout's change, and a one-coin payout keeps
    the version 1 commitment -- one case, one encoding, so the same
    execution can never be presented two ways."""
    return hashlib.sha256(
        b"satd-wired-escrow-change-v2\x00" + canonical(
            {"parent_outpoints": sorted(parent_outpoints)})).hexdigest()


def fund_reserve_commitment(coin_outpoints):
    """One reserve output, bound to the exact fund coins it swept.

    Sorted order, its own domain: a reserve output committed to a
    subset, a superset or some other vaults' coins is a different
    commitment and never books as this sweep, and the guards can
    build it before anyone presents the record -- no counter, no
    operator word, exactly as escrow change."""
    return hashlib.sha256(
        b"satd-wired-fund-reserve-v1\x00" + canonical(
            {"coin_outpoints": sorted(coin_outpoints)})).hexdigest()


def _fund_coin_outpoint(settlement):
    """The fund-leg outpoint a booked presigned settlement made.

    Derived, never presented: the escrow is output zero of the
    verified CET, the hedge provider's combined leg follows when it
    is positive, and the fund's share is last (``cet_terms``
    ``cet_outputs``, zero legs omitted).  ``None`` when the CET paid
    the fund nothing or no buffer record proves a presigned split --
    a recovery, a legacy inference and a frozen unresolved accrual
    make no fund coin, however their cents read."""
    split, buffer = settlement.get("split"), settlement.get("buffer")
    if buffer is None or not isinstance(split, dict) or \
            not split.get("fund_fee_sats"):
        return None
    outpoint = settlement.get("outpoint")
    txid, sep, vout = str(outpoint).rpartition(":")
    if not sep or vout != "0" or not _is_hex(txid, 64):
        raise WiringRefused(
            "a presigned settlement that paid the fund does not "
            "name its escrow as output zero of a transaction; its "
            "fund coin cannot be derived, and a presenter does not "
            "get to name it instead")
    return f"{txid}:{1 + bool(split['hp_leg_sats'] + split['hp_fee_sats'])}"


def fee_consent_digest(genesis_fingerprint, fee_outpoint, fee_coin_sats,
                       payer, parents, executed, escrow_change_sats,
                       max_fee_sats):
    """What the fee payer signs: one coin, one payout, one ceiling.

    The body is everything the books will later hold the payer to,
    and nothing a presenter can choose afterwards: the pinned genesis
    (a consent is for this system, not for any pool that happens to
    name the same coins), the fee outpoint and its satoshis, the
    payer's x-only key -- which is also the change destination, named
    again as such so the remainder's home is signed, not implied --
    the pooled parents with their satoshis, the executed instructions
    (nullifier, the destination each holder signed, satoshis), the
    escrow change, and the most fee the payer authorises.  Parents in
    outpoint order and instructions in nullifier order, whatever order
    the signer listed them in: one payout, one encoding.

    Deliberately not the transaction id and not the booking sequence.
    A ceiling consent can be signed before the transaction exists --
    the guards choose the fee up to the ceiling when they broadcast,
    and a replacement inside the ceiling needs no second signature --
    while a sequence number would let any record booked first kill a
    consent for a payout already confirmed.  What the payer gives up
    against a SIGHASH_ALL input signature is the exact fee inside the
    ceiling and the output order, and the books pin the order
    themselves; what no one can do with the signature is spend the
    coin on another instruction, another coin set, another system,
    above the ceiling, or with the change going anywhere else.  The
    coin is a nullifier once booked, so the consent pays once."""
    body = {"genesis_fingerprint": genesis_fingerprint,
            "fee_outpoint": fee_outpoint,
            "fee_coin_sats": fee_coin_sats,
            "payer": payer,
            "parents": [{"outpoint": q["outpoint"], "sats": q["sats"]}
                        for q in sorted(parents,
                                        key=lambda q: q["outpoint"])],
            "executed": [{"nullifier": q["nullifier"],
                          "destination": q["destination"],
                          "sats": q["sats"]}
                         for q in sorted(executed,
                                         key=lambda q: q["nullifier"])],
            "escrow_change_sats": escrow_change_sats,
            "max_fee_sats": max_fee_sats,
            "change_commitment": payer}
    return hashlib.sha256(
        b"satd-wired-fee-consent-v1\x00" + canonical(body)).digest()


def sign_fee_consent(secret, genesis_fingerprint, fee_outpoint,
                     fee_coin_sats, payer, parents, executed,
                     escrow_change_sats, max_fee_sats):
    """Payer-side helper (test keys in this repository): the consent a
    version 4 record carries.  ``payer`` is the x-only key the fee
    coin is committed to on the chain; a signature by any other key
    over the same body is exactly the forgery the books refuse."""
    return {"max_fee_sats": max_fee_sats,
            "sig": _bip340.schnorr_sign(
                secret,
                fee_consent_digest(genesis_fingerprint, fee_outpoint,
                                   fee_coin_sats, payer, parents, executed,
                                   escrow_change_sats, max_fee_sats),
                aux_rand=b"\x00" * 32).hex()}


def _check_fee_consent_shape(consent, stored=False):
    """The consent's shape before anyone verifies a curve point: the
    exact fields, a ceiling inside the pinned policy, one lowercase
    BIP 340 signature.  Extra fields are refused, never ignored -- a
    field the digest does not cover is a second story about what was
    authorised -- and uppercase or short hex is not a signature in
    another spelling, it is refused as written."""
    fields = {"max_fee_sats", "sig"} | \
        ({"genesis_fingerprint"} if stored else set())
    if not isinstance(consent, dict) or set(consent) != fields or \
            not _is_int(consent["max_fee_sats"]) or \
            not 1 <= consent["max_fee_sats"] <= \
            MAX_ESCROW_PAYOUT_FEE_SATS or \
            not _is_hex(consent["sig"], 128) or \
            (stored and not _is_hex(consent["genesis_fingerprint"], 64)):
        raise WiringRefused(
            "a fee consent is exactly a ceiling of 1.."
            f"{MAX_ESCROW_PAYOUT_FEE_SATS} satoshis and one BIP 340 "
            "signature, lowercase hex, no field more: a ceiling of "
            "zero authorises nothing, one above the pinned cap asks "
            "the books to honour a number their policy cannot judge, "
            "and a field outside the digest is ambiguity about what "
            "the payer signed")


def _fee_consent_signed(consent, genesis_fingerprint, fee_outpoint,
                        fee_coin_sats, payer, parents, executed,
                        escrow_change_sats, fee_sats):
    """The ceiling honoured and the payer's own key over this payout.

    One check, called by the producer from the chain and the books and
    by the replay from the log alone, so an entry the producer would
    refuse cannot be hand-written into a store the load then blesses.
    BIP 340 signatures are not malleable here -- the verifier refuses
    r and s outside their fields -- and the shape check has already
    refused every other spelling of the same bytes."""
    if fee_sats > consent["max_fee_sats"]:
        raise WiringRefused(
            f"external fee {fee_sats} satoshis is above the "
            f"{consent['max_fee_sats']} the payer signed for: the "
            "pinned cap is the books' policy, the ceiling is the "
            "payer's money, and the smaller number wins")
    if not _bip340.schnorr_verify(
            bytes.fromhex(payer),
            fee_consent_digest(genesis_fingerprint, fee_outpoint,
                               fee_coin_sats, payer, parents, executed,
                               escrow_change_sats,
                               consent["max_fee_sats"]),
            bytes.fromhex(consent["sig"])):
        raise WiringRefused(
            "the fee coin's own key did not sign this payout: an "
            "earmark is not consent, and a signature by another key, "
            "over another coin, instruction set, coin set, system, "
            "ceiling or change destination, or with one byte moved, "
            "spends nobody's coin here")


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


def _chain_output(blocks, outpoint):
    """The output one outpoint names on a validated chain, or None.

    History, not the UTXO set: the coin a confirmed payout spent is
    gone from the tip by construction, and its satoshis, script and
    commitment are read from the block that made it, never typed by
    the presenter.  The chain was validated whole before this runs,
    so a txid names one transaction and an input of a confirmed
    transaction always names an output that was there."""
    txid, sep, vout = outpoint.rpartition(":")
    if not sep or not vout.isdigit():
        return None
    for block in blocks:
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            if item_id(raw) == txid:
                outputs = decode_tx(raw)["outputs"]
                return outputs[int(vout)] \
                    if int(vout) < len(outputs) else None
    return None


def _chain_outputs(blocks, outpoints):
    """``_chain_output`` for a set, in one pass over the chain.

    A sweep may name 64 coins and the chain 100,000 blocks; scanning
    and hashing every item once per coin would make the record's cost
    the product of two bounds a presenter chooses.  One pass, the
    wanted transactions only kept."""
    wanted = {}
    for outpoint in outpoints:
        txid, _, vout = outpoint.rpartition(":")
        wanted.setdefault(txid, []).append((outpoint, int(vout)))
    found = {}
    for block in blocks:
        for raw_hex in block["items"]:
            raw = bytes.fromhex(raw_hex)
            hits = wanted.get(item_id(raw))
            if hits:
                outputs = decode_tx(raw)["outputs"]
                for outpoint, vout in hits:
                    if vout < len(outputs):
                        found[outpoint] = outputs[vout]
    return found


def _empty_exits():
    return {"pool_sats": 0, "pool_claim_cents": 0, "reserved_cents": 0,
            "escrow_outpoints": [], "settled_vaults": [],
            "paid_nullifiers": [], "nonces": {}, "locks": {}, "log": []}


def replay_exit_log(log, locks, genesis_fingerprint=None):
    """Re-derive the exit books from the log alone.

    Every batch's payouts are recomputed from the pool snapshot the
    log says they were paid from; a hand-edited satoshi, fee or
    order fails here.  An external fee entry must still carry the
    payer's signed consent over the payout the entry itself states,
    re-verified here from the log and nothing else; when the caller
    pins ``genesis_fingerprint`` -- every load and booking in this
    system does -- a consent signed for another system fails too.
    Returns the derived books, or raises :class:`WiringRefused`
    naming the disagreement."""
    return _replay_exit_log(log, locks, genesis_fingerprint)[0]


def _replay_exit_log(log, locks, genesis_fingerprint=None):
    """The replay, plus the coin and instruction books it proves.

    ``coins`` is every pooled escrow outpoint with the satoshis the
    verified booking (or change re-booking) read off the chain;
    ``outstanding`` is every positive payout instruction issued and
    not yet executed on L1.  Neither is stored separately -- the log
    is the book, so a store cannot carry a coin or an instruction
    the log never made, and stores written before change re-booking
    replay exactly as they did.  The invariant the whole replay
    keeps: pool satoshis are the live coins minus the instructions
    already issued against them, because a payout left the pool
    books when it was instructed and leaves the coins only when the
    guards execute it."""
    pool_sats = pool_claims = 0
    # Membership books are sets, never lists: every load and booking
    # replays the whole log, and a list scan per entry made that
    # quadratic in the log's length (measured: 4,000 escrow entries
    # cost ~272 ms of CPU per replay before, ~linear after; the
    # books are only ever membership-tested, appended after a failed
    # test, and returned sorted, so the outputs and refusals are
    # identical).
    seen, settled, paid, nonces = set(), set(), set(), {}
    coins, outstanding = {}, {}
    # External fee coins are nobody's pool money, but their outpoints
    # are still nullifiers: one fee coin pays for one payout, its
    # change is a new outpoint that may pay for a later one, and no
    # outpoint is ever both the pool's and a payer's.
    fee_spent, fee_changes = set(), {}
    # Unswept presigned fund coins, derived from the settlements
    # that made them, and every outpoint a sweep has consumed or
    # made: one fund coin sweeps once, a reserve coin is nobody's
    # escrow, fee coin or second fund coin (FUND_SWEEP_DECISION.md).
    fund_coins, fund_used = {}, set()

    def book(entry):
        nonlocal pool_sats, pool_claims
        if entry["outpoint"] in seen or \
                entry["outpoint"] in fee_spent | fee_changes.keys() or \
                entry["vault_id"] in settled:
            raise WiringRefused("exit log books one escrow twice")
        seen.add(entry["outpoint"])
        coins[entry["outpoint"]] = entry["sats"]
        settled.add(entry["vault_id"])
        pool_sats += entry["sats"]
        pool_claims += entry["obligation_cents"]

    def pay(payouts, advance_nonces):
        nonlocal pool_sats, pool_claims
        shares = allocate_pro_rata(
            pool_sats, pool_claims,
            [(q["nullifier"], q["net_cents"]) for q in payouts]) \
            if payouts else {}
        for q in payouts:
            if q["nullifier"] in paid:
                raise WiringRefused("exit log pays one nullifier twice")
            if shares.get(q["nullifier"]) != q["sats"] or \
                    q["cents"] - q["fee_cents"] != q["net_cents"]:
                raise WiringRefused(
                    "exit log payout does not re-derive from the "
                    "pool snapshot it was paid from")
            paid.add(q["nullifier"])
        pool_sats -= sum(q["sats"] for q in payouts)
        pool_claims -= sum(q["net_cents"] for q in payouts)
        for q in payouts:
            # A zero-satoshi instruction has no L1 output to execute
            # (the chain refuses one, as dust rules would); it is
            # complete as issued, and its remainder stayed pooled.
            if q["sats"] > 0:
                outstanding[q["nullifier"]] = q
        if advance_nonces:
            for q in payouts:
                if nonces.get(q["account"], 0) != q["nonce"]:
                    raise WiringRefused("exit log nonces skip or repeat")
                nonces[q["account"]] = q["nonce"] + 1

    for entry in log:
        kind = entry["kind"]
        if kind == "escrow":
            # A present recovery observation must be this entry's
            # own coins (RECOVERY_BUFFER_DECISION.md): the holder
            # escrow, hedge-provider output, fee and price the log
            # states, conserving one lock, the buffer inside it.
            # A hand-edited satoshi fails the load.  Absent is a
            # store written before the record, replayed as the
            # cents inference it was.
            obs = entry.get("buffer_recovery")
            if obs is not None and (
                    not isinstance(obs, dict)
                    or set(obs) != {"buffer_sats", "total_sats",
                                    "holder_escrow_sats",
                                    "hp_output_sats",
                                    "network_fee_sats",
                                    "price_cents_per_btc"}
                    or any(not _is_int(v) for v in obs.values())
                    or obs["holder_escrow_sats"] != entry.get("sats")
                    or obs["hp_output_sats"] != entry.get("hp_leg_sats")
                    or obs["network_fee_sats"] != entry.get("l1_fee_sats")
                    or obs["price_cents_per_btc"]
                    != entry.get("price_cents_per_btc")
                    or obs["holder_escrow_sats"] + obs["hp_output_sats"]
                    + obs["network_fee_sats"] != obs["total_sats"]
                    or not 0 <= obs["buffer_sats"] <= obs["total_sats"]
                    or not obs["holder_escrow_sats"]
                    or min(obs.values()) < 0
                    or obs["total_sats"] > cet_terms.MAX_SATS
                    or not 0 < obs["price_cents_per_btc"]
                    or obs["price_cents_per_btc"].bit_length() > 64):
                raise WiringRefused(
                    "exit log recovery observation is not the "
                    "entry's own observed coins conserving one "
                    "lock; the log does not get to move a satoshi "
                    "the chain already moved")
            book(entry)
        elif kind == "live_redeem":
            # Settlements first, then the claim they were compelled
            # for: the same order the record applied, so the payout
            # re-derives from the pool it was actually paid from and
            # a hand-edited split satoshi breaks the payout too.
            for settlement in entry["settlements"]:
                split = settlement["split"]
                if settlement["sats"] != split["holder_escrow_sats"] or \
                        split["holder_escrow_sats"] + split["hp_leg_sats"] \
                        + split["hp_fee_sats"] + split["fund_fee_sats"] \
                        + split["network_fee_sats"] != split["total_sats"]:
                    raise WiringRefused(
                        "exit log settlement split does not conserve "
                        "the locked total")
                # Entries written since the quantization decision
                # name the presigned outcome the attested price
                # selected; a present outcome must be one of the
                # 603, shaped exactly, its kind the index's own.
                # Absent is a store written before the decision,
                # replayed as the continuous settlement it was --
                # the log is the books, and rewriting history here
                # would prove nothing about the chain.
                outcome = settlement.get("outcome")
                if outcome is not None and (
                        not isinstance(outcome, dict)
                        or set(outcome) != {"index", "kind",
                                            "price_bps",
                                            "price_cents"}
                        or not _is_int(outcome["index"])
                        or not 0 <= outcome["index"]
                        < cet_terms.OUTCOME_V2_COUNT
                        or outcome["kind"] != (
                            "tail_low" if outcome["index"] == 0 else
                            "tail_high" if outcome["index"]
                            == cet_terms.OUTCOME_V2_COUNT - 1 else
                            "grid")
                        or not _is_int(outcome["price_bps"])
                        or not _is_int(outcome["price_cents"])
                        or outcome["price_cents"] <= 0):
                    raise WiringRefused(
                        "exit log settlement outcome is not one of "
                        "the 603 presigned outcomes, shaped exactly")
                # A present buffer disposition must re-derive from
                # the settlement's own split and attested price
                # (BUFFER_SATS_DECISION.md): a hand-edited buffer
                # satoshi, or one dressed on a split that never
                # paid it, fails the load.  Absent is a store
                # written before the record existed, replayed as
                # the cents inference it was.
                if settlement.get("buffer") is not None:
                    try:
                        derived = cet_terms.buffer_sats_disposition(
                            split,
                            settlement.get("price_cents_per_btc"))
                    except cet_terms.CetRefused as exc:
                        raise WiringRefused(
                            f"exit log buffer disposition does not "
                            f"re-derive: {exc}") from exc
                    if settlement["buffer"] != derived:
                        raise WiringRefused(
                            "exit log buffer disposition is not the "
                            "one its split and attested price "
                            "re-derive; the log does not get to move "
                            "a buffer satoshi")
                book(settlement)
                coin = _fund_coin_outpoint(settlement)
                if coin is not None:
                    if coin in fund_coins or coin in fund_used or \
                            coin in seen or \
                            coin in fee_spent | fee_changes.keys():
                        raise WiringRefused(
                            "exit log makes one fund coin twice, or "
                            "a coin another book already holds")
                    fund_coins[coin] = {
                        "vault_id": settlement["vault_id"],
                        "outpoint": coin,
                        "sats": split["fund_fee_sats"]}
            pay(entry["payouts"], True)
        elif kind in ("burn", "forced_exit"):
            pay(entry["payouts"], kind == "burn")
        elif kind == "escrow_change":
            # One coin (the original entry, replayed exactly as
            # written) or the exact set a multi-coin payout spent,
            # never both shapes at once and never one coin dressed
            # as a set: one case, one encoding, in the log too.
            if "parents" in entry:
                parents = entry["parents"]
                if "parent_outpoint" in entry or \
                        "parent_sats" in entry or \
                        not isinstance(parents, list) or \
                        not 2 <= len(parents) <= \
                        MAX_ESCROW_COINS_PER_PAYOUT or any(
                            not isinstance(p, dict) or
                            set(p) != {"outpoint", "sats"} or
                            not isinstance(p["outpoint"], str)
                            for p in parents) or \
                        [p["outpoint"] for p in parents] != \
                        sorted({p["outpoint"] for p in parents}):
                    raise WiringRefused(
                        "exit log multi-coin parents are two or more "
                        "distinct pooled coins, bounded, in outpoint "
                        "order, in one shape only")
            else:
                parents = [{"outpoint": entry["parent_outpoint"],
                            "sats": entry["parent_sats"]}]
            executed = entry["executed"]
            if any(p["outpoint"] not in coins or
                   not _is_int(p["sats"]) or
                   p["sats"] != coins[p["outpoint"]]
                   for p in parents) or \
                    not executed or \
                    [q["nullifier"] for q in executed] != \
                    sorted({q["nullifier"] for q in executed}) or any(
                        q["nullifier"] not in outstanding or
                        q["sats"] != outstanding[q["nullifier"]]["sats"] or
                        q["destination"] !=
                        outstanding[q["nullifier"]]["destination"]
                        for q in executed):
                raise WiringRefused(
                    "exit log re-books a coin the pool does not hold, "
                    "or executes an instruction never issued, already "
                    "executed, or at other satoshis or destination")
            if not _is_int(entry["fee_sats"]) or \
                    not 0 <= entry["fee_sats"] <= \
                    MAX_ESCROW_PAYOUT_FEE_SATS or \
                    entry["fee_sats"] > pool_sats or \
                    not _is_int(entry["change_sats"]) or \
                    entry["change_sats"] < 0 or \
                    sum(p["sats"] for p in parents) != \
                    sum(q["sats"] for q in executed) + \
                    entry["change_sats"] + entry["fee_sats"] or \
                    bool(entry["change_sats"]) != \
                    bool(entry["change_outpoint"]) or \
                    entry["change_outpoint"] in seen or \
                    entry["change_outpoint"] in fee_spent | fee_changes.keys():
                raise WiringRefused(
                    "exit log change does not conserve the parent "
                    "coins: executed plus change plus a capped fee "
                    "paid only from the satoshis no instruction has "
                    "claimed is the parents exactly, or the entry "
                    "is refused")
            external = entry.get("external_fee")
            if external is not None:
                # The pool side above already conserved alone, and
                # with a fee coin beside it the pool's own fee is
                # zero to the satoshi: a mixed fee would let an
                # external coin mask pool satoshis leaking to
                # miners, or principal quietly donated into the
                # change, and neither is an accounting anyone can
                # re-prove.  The coin conserves alone too -- fee
                # plus the payer's change, capped, no dust change.
                if not isinstance(external, dict) or \
                        set(external) != {"outpoint", "sats",
                                          "commitment", "fee_sats",
                                          "change_outpoint",
                                          "change_sats", "consent"} or \
                        entry["fee_sats"] != 0 or \
                        not isinstance(external["outpoint"], str) or \
                        not (external["change_outpoint"] is None or
                             isinstance(external["change_outpoint"],
                                        str)) or \
                        external["outpoint"] in seen or \
                        external["outpoint"] in fee_spent or \
                        external["outpoint"] in coins or \
                        (external["outpoint"] in fee_changes and
                         fee_changes[external["outpoint"]] !=
                         (external["sats"],
                          external["commitment"])) or \
                        not _is_hex(external["commitment"], 64) or \
                        not _is_int(external["sats"]) or \
                        not _is_int(external["fee_sats"]) or \
                        not _is_int(external["change_sats"]) or \
                        not 1 <= external["fee_sats"] <= \
                        MAX_ESCROW_PAYOUT_FEE_SATS or \
                        external["change_sats"] < 0 or \
                        0 < external["change_sats"] < \
                        FEE_CHANGE_DUST_SATS or \
                        external["sats"] != external["fee_sats"] + \
                        external["change_sats"] or \
                        bool(external["change_sats"]) != \
                        bool(external["change_outpoint"]) or \
                        (external["change_outpoint"] is not None and
                         (external["change_outpoint"] in seen or
                          external["change_outpoint"] in
                          fee_spent | fee_changes.keys() |
                          {external["outpoint"],
                           entry["change_outpoint"]})):
                    raise WiringRefused(
                        "exit log external fee does not conserve its "
                        "own coin: a pool fee of zero, one unspent "
                        "coin the pool never held, a capped positive "
                        "fee plus change that is absent or above dust, "
                        "the payer's signed consent beside it, and "
                        "outpoints nobody has used, or the entry is "
                        "refused -- an entry written before the "
                        "signature existed included, because keeping "
                        "the unsigned shape readable would keep the "
                        "omission loophole a hand-edited store needs")
                # The consent, re-proved from the log alone: the
                # parents and instructions this entry states, its
                # escrow change, the coin and the ceiling.  A store
                # edited to spend a stranger's coin, raise the fee
                # past the signed ceiling, swap an instruction of the
                # same satoshis or move the change has no signature
                # for the entry it now is; a fee inside the ceiling is
                # inside what was authorised, and says so.
                consent = external["consent"]
                _check_fee_consent_shape(consent, stored=True)
                if genesis_fingerprint is not None and \
                        consent["genesis_fingerprint"] != \
                        genesis_fingerprint:
                    raise WiringRefused(
                        "exit log fee consent was signed for another "
                        "system's genesis; a payout transplanted "
                        "between pools books nothing here")
                _fee_consent_signed(
                    consent, consent["genesis_fingerprint"],
                    external["outpoint"], external["sats"],
                    external["commitment"], parents, executed,
                    entry["change_sats"], external["fee_sats"])
                fee_spent.add(external["outpoint"])
                if external["change_outpoint"]:
                    # Tied, not just named: a change coin that pays
                    # again pays at the satoshis and commitment the
                    # entry that made it booked, so a hand-edited
                    # store cannot inflate a payer's coin or hand it
                    # to another payer between payouts.
                    fee_changes[external["change_outpoint"]] = (
                        external["change_sats"],
                        external["commitment"])
            for q in executed:
                del outstanding[q["nullifier"]]
            for p in parents:
                del coins[p["outpoint"]]
            if entry["change_outpoint"]:
                seen.add(entry["change_outpoint"])
                coins[entry["change_outpoint"]] = entry["change_sats"]
            # The payouts left the pool when instructed; only the
            # network fee is new money out of the holders' coins.
            pool_sats -= entry["fee_sats"]
        elif kind == "fund_sweep":
            swept = entry.get("coins")
            if not isinstance(swept, list) or \
                    not 1 <= len(swept) <= MAX_FUND_COINS_PER_SWEEP or \
                    any(not isinstance(c, dict) or
                        set(c) != {"vault_id", "outpoint", "sats"} or
                        not isinstance(c["outpoint"], str)
                        for c in swept) or \
                    [c["outpoint"] for c in swept] != \
                    sorted({c["outpoint"] for c in swept}) or \
                    any(fund_coins.get(c["outpoint"]) != c
                        for c in swept):
                raise WiringRefused(
                    "exit log sweeps a coin no presigned settlement "
                    "made, one already swept, or one at other "
                    "satoshis or for another vault: a recovery's "
                    "frozen accrual, a holder's escrow and a "
                    "hand-typed coin are all the same refusal")
            if not isinstance(entry.get("reserve_outpoint"), str) or \
                    entry["reserve_outpoint"] in seen or \
                    entry["reserve_outpoint"] in fund_coins or \
                    entry["reserve_outpoint"] in fund_used or \
                    entry["reserve_outpoint"] in \
                    fee_spent | fee_changes.keys() or \
                    not _is_int(entry.get("reserve_sats")) or \
                    not _is_int(entry.get("fee_sats")) or \
                    entry["reserve_sats"] < 1 or \
                    not 0 <= entry["fee_sats"] <= \
                    MAX_FUND_SWEEP_FEE_SATS or \
                    sum(c["sats"] for c in swept) != \
                    entry["reserve_sats"] + entry["fee_sats"]:
                raise WiringRefused(
                    "exit log fund sweep does not conserve its "
                    "coins: a positive reserve output nobody has "
                    "used plus a fee under the pinned cap is the "
                    "coins exactly, or the entry is refused")
            for c in swept:
                del fund_coins[c["outpoint"]]
                fund_used.add(c["outpoint"])
            fund_used.add(entry["reserve_outpoint"])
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
    if pool_sats != sum(coins.values()) - \
            sum(q["sats"] for q in outstanding.values()):
        raise WiringRefused(
            "exit log pool is not the live coins minus the "
            "instructions issued against them")
    return ({"pool_sats": pool_sats, "pool_claim_cents": pool_claims,
             "reserved_cents": reserved,
             "escrow_outpoints": sorted(coins),
             "settled_vaults": sorted(settled),
             "paid_nullifiers": sorted(paid), "nonces": nonces},
            coins, outstanding, fee_spent, fund_coins)


class WiredExitsEngine(WiredBridgeEngine):
    """The wired path whole: covered births in, verified exits out.

    Construction is the parent's, unchanged -- the pinned genesis is
    the whole trust pin and none of it is optional.  Births are the
    parent's methods; exits are :meth:`fund_escrow`, :meth:`burn`,
    :meth:`lock_exit` and :meth:`execute_forced_exit`, each one
    sequenced record in the same order as the births."""

    def __init__(self, **kwargs):
        self._exits = _empty_exits()
        self._live_tip_facts = None
        self._mempool_spent = None
        super().__init__(**kwargs)

    # -- views ------------------------------------------------------------

    @property
    def genesis_fingerprint(self):
        """The pinned genesis a fee payer signs a consent for."""
        return self._fingerprint

    def exit_state(self):
        return copy.deepcopy(self._exits)

    def _booked_legitimate_spend(self, vault_id):
        # A booked settlement is the one canonical spend of the
        # lock there can be (THEFT_WIRING_DECISION.md): whatever
        # the judge-signed authorized set forgot, the settlement
        # these books verified whole is never seized as a theft.
        if vault_id in self._exits["settled_vaults"]:
            return ("a booked settlement spends this lock; the "
                    "exit these books verified is not a theft")
        return super()._booked_legitimate_spend(vault_id)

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
            fh.write(store_bytes(envelope, WiringRefused))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)

    def _load(self):
        envelope = load_store_json(self._path, WiringRefused)
        if not isinstance(envelope, dict) or \
                envelope.get("format") != engine_wiring.FORMAT or \
                envelope.get("version") not in (1, 2, VERSION):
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
        self._check_bond_certificates()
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
                                      self._exits["locks"],
                                      self._fingerprint)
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

    def _check_seq(self, record, kind, fields, version=1):
        if not isinstance(record, dict) or set(record) != fields:
            raise WiringRefused(f"a {kind} record has exactly the "
                                "wired fields, no more, no less")
        if record["version"] != version or record["kind"] != kind:
            raise WiringRefused(
                f"record is not a version {version} {kind}"
                + ("; version 1 priced a settlement with no tier and "
                   "no breaker-at-time evidence, and keeping it "
                   "acceptable would keep the omission loophole"
                   if version == 2 and kind in ("escrow",
                                                "live_redeem")
                   else ""))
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

    def _canonical(self, l1_blocks, mempool):
        # The bridge is the L1 node; same-package private, on purpose,
        # so exits and births can never follow different chains.
        # Adoption first, as a node would -- a heavier chain is kept
        # even when the record riding it is refused below -- then the
        # wall-clock gate, here and nowhere else, so every record
        # this class or a subclass applies (escrow, burn, exit lock,
        # forced exit, compelled redeem, roster rotation) acts only
        # on a tip the operator's clock calls live.  One choke point
        # a future exit cannot forget to call.  ``mempool`` has no
        # default here on purpose: a caller must say what its record
        # rests on -- the operator's raw snapshot for every record
        # that relies on escrow coins, or ``None`` only for rotation,
        # which relies on no coin at all (EXIT_MEMPOOL_DECISION.md).
        try:
            blocks = self._bridge._canonical_l1(l1_blocks)
        except (BridgeError, ChainError) as exc:
            raise WiringRefused(f"L1 chain refused: {exc}") from exc
        self._live_tip_facts = self._check_live_tip(blocks)
        self._mempool_spent = None
        if mempool is not None:
            self._mempool_spent = self._parse_mempool(mempool)
            self._live_tip_facts = {
                **self._live_tip_facts,
                "mempool_txs_checked": len(mempool)}
            # The pool is one pool: while any pooled escrow is being
            # spent in the operator's mempool, no record burns,
            # locks, books or pays against books whose coins are
            # leaving.  The escrow a record is about to book is not
            # pooled yet, so its own check rides the verified
            # outpoint inside the record (_check_mempool_clear).
            for outpoint in self._exits["escrow_outpoints"]:
                self._check_mempool_clear(outpoint, "pooled escrow")
        return blocks

    def _parse_mempool(self, mempool):
        """The operator's snapshot, raw transactions parsed here.

        The birth gate's evidence pattern, its constants included
        (``engine_wiring.MAX_MEMPOOL_TXS``): a bounded sequence of
        raw bytes, every one decoded in this module.  An opaque id,
        a state string, a cached "clear" or unparseable bytes refuse
        the record whole -- evidence that cannot be parsed cannot
        clear an exit.  Returns every outpoint the snapshot spends.
        What a snapshot omits is undetectable in any format, so it
        must be the operator's own validated node, the boundary
        births already state; inputs in this emulation are unsigned,
        where a real node's mempool would hold only a spend the
        guard threshold actually signed.
        """
        if not isinstance(mempool, (tuple, list)) or \
                len(mempool) > engine_wiring.MAX_MEMPOOL_TXS:
            raise WiringRefused(
                "mempool evidence is a bounded sequence of raw "
                "transactions, never an opaque verdict")
        spent = set()
        for raw in mempool:
            if not isinstance(raw, (bytes, bytearray)):
                raise WiringRefused(
                    "a mempool entry that is not raw transaction bytes "
                    "is an opaque claim; refused whole")
            try:
                tx = decode_tx(bytes(raw))
            except ChainError as exc:
                raise WiringRefused(
                    f"malformed mempool transaction: {exc}; evidence "
                    "that cannot be parsed cannot clear an exit") from exc
            spent.update(f"{t}:{v}" for t, v in tx["inputs"])
        return frozenset(spent)

    def _check_mempool_clear(self, outpoint, what):
        """No snapshot transaction spends the coins this record needs.

        A mempool spend is not consensus and this gate does not call
        it theft: it may drop, be replaced, or be the guards' own
        payout.  What it is, certainly, is the absence the record
        was about to rely on already failing in the operator's own
        node, and every irreversible half of an exit -- SATD
        destroyed, a no-cancel lock, phantom satoshis pooled -- is
        on the holder's side.  Refusing whole consumes no sequence,
        nonce, nullifier or balance, so the same record applies the
        moment the snapshot clears, and if the spend confirms
        instead the confirmed check refuses it on the truth with the
        claim still intact.  Delay, never forfeiture, exactly the
        wall-clock gate's shape.  Only the unspent escrow output is
        watched, not the settlement's confirmed-spent input or the
        hedge-provider and fund legs: a double-spend of a
        six-confirmation input is a reorganisation no honest mempool
        holds, and the other legs are not the holders' coins.
        """
        if self._mempool_spent is None:
            raise WiringRefused(
                "an exit record reached the escrow with no mempool "
                "snapshot; the choke point was bypassed, refusing")
        if outpoint in self._mempool_spent:
            raise WiringRefused(
                f"a mempool transaction spends {what} outpoint "
                f"{outpoint}: the coins are already leaving in the "
                "operator's own node, so nothing burns, locks, books "
                "or pays against them; the claim, nonce and sequence "
                "stay exactly as they were for a snapshot that clears")

    def _check_live_tip(self, blocks):
        """The tip is live against the operator's clock, or nothing.

        EXIT_CLOCK_DECISION.md carries the measurement and the
        trade-off; the short form: every exit rests on an ABSENCE
        read from the known chain -- escrow still unspent, a lock
        still the vault's to settle -- and a stale tip proves no
        absence at all, because the spend that empties the escrow
        sits in exactly the blocks the operator has not seen.
        Before this gate, with the clock 30 days past the tip and
        the escrow already spent in withheld blocks, a burn
        destroyed 10,000 cents for a 99,900-satoshi instruction
        against coins that were not there, an exit lock locked
        10,000 cents with no cancel behind a spent escrow, and a
        compelled redeem paid 499,500 satoshis and pooled 500,500
        phantom ones.  The clock was never even read: a clock
        returning the string "live" paid out whole.

        Same published policy as births, from the same constants
        (``engine_wiring.MAX_TIP_AGE_SECONDS`` and its future twin,
        7,200 seconds each), same pinned operator clock, wall clock
        by default.  What makes the gate safe on the exit side --
        where a stop must never trap money -- is that no exit here
        expires: a settlement already on L1 stays bookable, a
        locked exit's window is a minimum with no maximum, a claim
        keeps its nonce, and a refusal consumes no sequence, no
        nonce, no nullifier and no balance.  Freshness can only
        delay a record until the operator's node and clock agree
        with the chain again; it cannot forfeit one.  The one state
        it pauses indefinitely is an L1 that has produced no block
        for two hours, and on a halted L1 the escrow coins a payout
        instructs cannot move either.  Crystallised rights are
        therefore never re-priced or re-proved here -- only the
        absence each record is about to rely on must be current.
        """
        observed_at = self._clock()
        if not _is_int(observed_at) or observed_at < 1:
            raise WiringRefused(
                "the operator clock did not return an integer time; "
                "a record with no trustworthy now is refused whole, "
                "and nothing it carried is consumed")
        tip = blocks[-1]["header"]
        age = observed_at - tip["timestamp"]
        if age > engine_wiring.MAX_TIP_AGE_SECONDS:
            raise WiringRefused(
                f"verified tip is {age} seconds old against the "
                f"operator's clock, past the "
                f"{engine_wiring.MAX_TIP_AGE_SECONDS}-second policy: "
                "an unspent escrow on a stale chain is an absence "
                "nobody has checked, and no SATD burns, locks or "
                "books against it; the claim, nonce and sequence "
                "stay exactly as they were for a synced node")
        if -age > engine_wiring.MAX_TIP_FUTURE_SECONDS:
            raise WiringRefused(
                f"verified tip claims to be {-age} seconds in the "
                "future, past the consensus slack the policy allows; "
                "a clock that far off exits nothing")
        return {"observed_at": observed_at,
                "tip_height": tip["height"],
                "tip_timestamp": tip["timestamp"],
                "tip_age_seconds": age,
                "label": "tip live against the operator clock in "
                         "labelled emulation; operator clock and "
                         "node, no mainnet, no real funds"}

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
                "the wired settlement price is the aligned 1-hour "
                "TWAP at either tier; the 900-second window is not "
                "wired (its delta_intra endpoints are signed by "
                "nobody today)")
        if end > settled_at or \
                settled_at - end > engine_wiring.FRESH_AT_FUNDING_SECONDS:
            raise WiringRefused(
                f"price window ended at {end}, L1 settled at "
                f"{settled_at}: stale or future at settlement, and a "
                "stale price books a loss that is not the loss")
        if not isinstance(record["tier"], str) or \
                record["tier"] not in threshold_policy.V3_TIER_THRESHOLDS:
            raise WiringRefused(
                f"tier {record['tier']!r} does not exist; v3 has "
                "normal and stress, and no fallback to name")
        try:
            digest = breaker_evidence.evidence_digest(
                record["breaker_reference"])
        except breaker_evidence.BreakerEvidenceRefused as exc:
            raise WiringRefused(str(exc)) from exc
        if digest != record["breaker_root"]:
            raise WiringRefused(
                "breaker reference evidence is not the evidence the "
                "record commits to; swapped evidence books nothing")
        session = price_consensus.session_id_for(
            oracle_set_id=self.oracle_set_id, vault_id=record["vault_id"],
            attestation_type="settlement", tier=record["tier"],
            twap_start=start, twap_end=end)
        if record["session_id"] != session:
            raise WiringRefused("session does not bind this set, vault, "
                                "settlement and window")
        threshold = threshold_policy.V3_TIER_THRESHOLDS[record["tier"]]
        try:
            result = price_consensus.select_consensus(
                record["proposals"], session_id=session, twap_start=start,
                twap_end=end, identity_pubkeys=self._oracles,
                threshold=threshold)
            price_consensus.verify_quorum_certificate(
                record["acceptances"], result=result,
                identity_pubkeys=self._oracles, threshold=threshold)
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
        # The state at settlement time, re-derived -- under the
        # vault's birth roster, because rotation moves the pointers
        # for this whole call -- and the tier must match it exactly.
        try:
            breaker = breaker_evidence.enforce_tier(
                breaker_evidence.verify_breaker_evidence(
                    record["breaker_reference"],
                    oracle_set_id=self.oracle_set_id,
                    vault_id=record["vault_id"], twap_end=end,
                    current_price_cents=result.price_usd_cents,
                    identity_pubkeys=self._oracles,
                    min_common_sources=engine_wiring.MIN_COMMON_SOURCES),
                kind="settlement", tier=record["tier"])
        except breaker_evidence.BreakerEvidenceRefused as exc:
            raise WiringRefused(str(exc)) from exc
        return result, breaker

    def fund_escrow(self, record, l1_blocks, proof, mempool=()):
        """Book one vault's L1 settlement into escrow, whole."""
        self._check_seq(record, "escrow", _ESCROW_FIELDS, version=2)
        for field in ("vault_id", "session_id", "evidence_root",
                      "breaker_root"):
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
        l1_blocks = self._canonical(l1_blocks, mempool)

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
            self._check_mempool_clear(outpoint, "settlement escrow")
            settled_at = l1_blocks[height]["header"]["timestamp"]
            price, breaker = self._check_settlement_price(record,
                                                           settled_at)
            sats, cents = out["sats"], record["price_cents_per_btc"]
            par_sats = -(-remaining * SATS_PER_BTC // cents)
            if sats > par_sats:
                raise WiringRefused(
                    f"escrow holds {sats} sats, par at the settlement "
                    f"price is {par_sats}: the holder leg is capped at "
                    "par, and more is the hedge provider's coins")
            holder_leg_cents = min(remaining, sats * cents // SATS_PER_BTC)
            # The buffer, observed and unattributed
            # (RECOVERY_BUFFER_DECISION.md): the lock must still
            # re-derive from the vault's terms, as compulsion
            # already demanded, or the buffer residual names
            # coins the books cannot explain; then the engine gets
            # the coins this transaction actually showed -- never
            # the sign of the loss, which used to create
            # hedge-provider and fund claims on spends that paid
            # neither, and never a waterfall convention for a
            # spend nobody presigned.  Prior accrual, if a direct
            # engine caller booked any (this path never accrues),
            # freezes exact and unresolved in the engine record.
            if birth["collateral_sats"] != exposure_sats(
                    vault["mint_cents"],
                    vault["stability_buffer_initial_cents"],
                    birth["price_cents_per_btc"]):
                raise WiringRefused(
                    "locked total does not re-derive from the "
                    "vault's terms; the books disagree, and a "
                    "recovery does not guess which lock it spent")
            try:
                observation = cet_terms.recovery_buffer_observation(
                    vault["mint_cents"], birth["price_cents_per_btc"],
                    birth["collateral_sats"], sats, hp_sats, cents)
            except cet_terms.CetRefused as exc:
                raise WiringRefused(str(exc)) from exc
            booked = self._ledger.record_l1_settlement_without_roll(
                vault_id, holder_leg_cents,
                hp_sats * cents // SATS_PER_BTC, outpoint,
                buffer_recovery=observation)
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
                     "tier": record["tier"],
                     "breaker_active": breaker["active"],
                     "breaker_reference_price_cents_per_btc":
                         breaker["reference_price_cents_per_btc"],
                     "buffer_recovery": observation,
                     "l1_height": height,
                     "live_tip": self._live_tip_facts}
            exits["log"].append(entry)
            return {**entry, "engine": booked, "breaker": breaker,
                    "oracle_ids": list(price.oracle_ids),
                    "emulation": "verified in labelled emulation; no "
                                 "rollup, no Bitcoin, no token"}
        return self._atomic(apply)

    # -- burns ----------------------------------------------------------------

    def burn(self, record, l1_blocks, mempool=()):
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
        l1_blocks = self._canonical(l1_blocks, mempool)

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
                {"seq": record["seq"], "kind": "burn", "payouts": payouts,
                 "live_tip": self._live_tip_facts})
            return {"kind": "burn", "seq": record["seq"],
                    "payouts": payouts,
                    "pool_sats_remaining": self._exits["pool_sats"],
                    "pool_claim_cents_remaining":
                        self._exits["pool_claim_cents"],
                    "live_tip": self._live_tip_facts,
                    "emulation": "verified instructions in labelled "
                                 "emulation; custody still the guards"}
        return self._atomic(apply)

    # -- forced exit ------------------------------------------------------------

    def lock_exit(self, record, l1_blocks, mempool=()):
        """Lock SATD in the engine and reserve its escrow obligation."""
        self._check_seq(record, "exit_lock", _LOCK_FIELDS)
        l1_blocks = self._canonical(l1_blocks, mempool)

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
                 "nullifier": nullifier,
                 "live_tip": self._live_tip_facts})
            return {"kind": "exit_lock", "seq": record["seq"],
                    "lock_id": lock_id, "cents": record["cents"],
                    "window_blocks": FORCED_EXIT_WINDOW_BLOCKS,
                    "live_tip": self._live_tip_facts}
        return self._atomic(apply)

    def execute_forced_exit(self, record, l1_blocks, anchor_proof,
                            request_proof, mempool=()):
        """Pay a locked exit once its L1 request is a window old."""
        self._check_seq(record, "forced_exit",
                        {"version", "kind", "seq", "lock_id"})
        if not _is_hex(record["lock_id"], 64):
            raise WiringRefused("lock_id must be 64 lowercase hex")
        l1_blocks = self._canonical(l1_blocks, mempool)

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
                 "request_height": request_height, "waited_blocks": waited,
                 "live_tip": self._live_tip_facts})
            return {"kind": "forced_exit", "seq": record["seq"],
                    "lock_id": record["lock_id"], "payout": payouts[0],
                    "waited_blocks": waited,
                    "live_tip": self._live_tip_facts,
                    "emulation": "verified instruction in labelled "
                                 "emulation; custody still the guards"}
        return self._atomic(apply)

    # -- direct redeem against live vaults, strict FIFO ----------------------

    def fifo_live_vaults(self):
        """Live vaults in the declared redemption order.

        Birth sequence in this path, then vault id (the sequence is
        already unique; the id only makes the order total on paper).
        Council decision, recorded: a roll successor is as young as
        its own birth, exactly as the engine's ``activation_seq``
        already treats it -- its lock, buffer and price are a new
        cycle, and inheriting its predecessor's age would pin one
        lineage at the head of the queue forever.  L1 height is not
        the order: two locks can share a block, and the sequence is
        the one order this system already refuses to reorder."""
        live = []
        for vault_id, birth in self._registry.items():
            vault = self._ledger.vault_record(vault_id)
            if vault["state"] in ("ACTIVE", "DEFAULTED") and \
                    vault_id not in self._exits["settled_vaults"]:
                live.append((birth["seq"], vault_id, vault))
        return [(v, rec) for _, v, rec in sorted(live)]

    def redeem_live(self, record, l1_blocks, proofs, mempool=()):
        """Burn one signed claim, compelling the oldest live vaults.

        The claim is paid from escrow first and live vaults are
        compelled only for the shortfall against the UNRESERVED
        obligation, so a locked forced exit's reservation is never
        spent and no vault is settled to pay a claim the pool already
        covers.  Exactly the FIFO head is compelled -- oldest first,
        whole vaults, stopping as soon as the shortfall is covered,
        no vault skipped, none extra, none presented out of order.
        Each settlement must spend that vault's verified lock alone
        and be, byte for byte, the presigned transaction of the one
        outcome the re-derived settlement price selects
        (``QUANTIZATION_DECISION.md``); the
        presenter types no leg, no fee and no obligation.  Whole
        vaults because the lock is one outpoint: what the claim does
        not consume stays in the escrow pool for the holders behind
        it, which is also why a small shortfall can settle a large
        vault (named in the limits, not hidden).  One sequence
        number for settlements and payout together, all-or-nothing:
        a lying split on the second vault books nothing on the
        first.  No issuance state is consulted, as with every exit.
        """
        self._check_seq(record, "live_redeem",
                        {"version", "kind", "seq", "claim", "settlements"},
                        version=2)
        claim, settlements = record["claim"], record["settlements"]
        if not isinstance(claim, dict) or set(claim) != _CLAIM_FIELDS or \
                not isinstance(settlements, list) or not settlements or \
                len(settlements) > MAX_SETTLEMENTS_PER_REDEEM or \
                not isinstance(proofs, list) or \
                len(proofs) != len(settlements) or any(
                    not isinstance(x, dict) or set(x) != _SETTLEMENT_FIELDS
                    for x in settlements):
            raise WiringRefused(
                "a live redeem is one signed claim and a bounded, "
                "non-empty list of exactly shaped settlements, one "
                "inclusion proof each")
        for x in settlements:
            if not all(_is_hex(x[f], 64) for f in
                       ("vault_id", "session_id", "evidence_root",
                        "breaker_root")) or \
                    not _is_int(x["price_cents_per_btc"]) or \
                    x["price_cents_per_btc"] <= 0 or \
                    not isinstance(x["proposals"], list) or \
                    not isinstance(x["acceptances"], list) or \
                    len(x["proposals"]) > 28 or len(x["acceptances"]) > 14:
                raise WiringRefused("settlement evidence is an honest "
                                    "roster's size, ids 64 lowercase hex")
        l1_blocks = self._canonical(l1_blocks, mempool)

        def apply():
            self._escrow_still_there(l1_blocks)
            nullifier = self._check_claim("live_redeem", record["seq"],
                                          claim)
            if self._ledger.satd_balance(
                    self.account_for(claim["account"])) < claim["cents"]:
                raise WiringRefused("live redeem above the engine "
                                    "balance of the signing account")
            obligation = self._ledger.remediation_state()[
                "escrow_obligation_cents"]
            shortfall = claim["cents"] - (
                obligation - self._exits["reserved_cents"])
            if shortfall <= 0:
                raise WiringRefused(
                    "unreserved escrow already covers this claim; "
                    "burn against the pool -- no live vault is "
                    "settled to pay money that is already there")
            expected, covered = [], 0
            for vault_id, vault in self.fifo_live_vaults():
                if covered >= shortfall:
                    break
                remaining = vault["mint_cents"] - vault["redeemed_cents"]
                if remaining <= 0:
                    continue
                expected.append((vault_id, vault, remaining))
                covered += remaining
            if covered < shortfall:
                raise WiringRefused(
                    f"live vaults exhausted: {covered} cents of live "
                    f"notional against a {shortfall}-cent shortfall; "
                    "the claim stays a claim, no partial invention")
            if [x["vault_id"] for x in settlements] != \
                    [v for v, _, _ in expected]:
                raise WiringRefused(
                    "settlements are not exactly the FIFO head, oldest "
                    f"first ({[v[:8] for v, _, _ in expected]}): a "
                    "skipped, extra, repeated or younger vault is a "
                    "queue jump, refused whole")
            booked = []
            for (vault_id, vault, remaining), x, proof in zip(
                    expected, settlements, proofs, strict=True):
                birth = self._registry[vault_id]
                if vault["redeemed_cents"]:
                    raise WiringRefused(
                        "live vault partly redeemed in the engine has "
                        "no whole lock to split; this path never "
                        "creates one, and refuses to guess")
                if birth["collateral_sats"] != exposure_sats(
                        vault["mint_cents"],
                        vault["stability_buffer_initial_cents"],
                        birth["price_cents_per_btc"]):
                    raise WiringRefused(
                        "locked total does not re-derive from the "
                        "vault's terms; the books disagree")
                raw, height, _ = self._bridge.l1.verify_inclusion(
                    l1_blocks, proof, L1_CONFIRMATIONS)
                tx, txid = decode_tx(raw), item_id(raw)
                outpoint = f"{txid}:0"
                if x["outpoint"] != outpoint or \
                        outpoint in self._exits["escrow_outpoints"]:
                    raise WiringRefused("settlement outpoint is not the "
                                        "verified one, or already booked")
                if tx["kind"] != "escrow" or \
                        [f"{t}:{v}" for t, v in tx["inputs"]] != \
                        [birth["outpoint"]]:
                    raise WiringRefused(
                        "compelled settlement spends the vault's "
                        "verified lock, whole and alone")
                settled_at = l1_blocks[height]["header"]["timestamp"]
                _, breaker = self._check_settlement_price(x, settled_at)
                price = x["price_cents_per_btc"]
                # Quantization (QUANTIZATION_DECISION.md): the
                # attested price selects one of the 603 outcomes the
                # birth committed, by the guarded vault's own rule,
                # and the settlement is that outcome's presigned
                # transaction byte for byte.  The continuous
                # waterfall between grid points -- exact arithmetic
                # nobody presigned -- books nothing here any more,
                # and neither does a presigned split carrying an
                # extra data object: outputs that resemble the CET
                # are not the CET, and only the CET is in the
                # judge-signed authorized set.
                try:
                    outcome, split, presigned = \
                        cet_terms.presigned_settlement_for_price(
                            vault_id, vault["mint_cents"],
                            birth["price_cents_per_btc"],
                            birth["collateral_sats"], price,
                            birth["outpoint"])
                except cet_terms.CetRefused as exc:
                    raise WiringRefused(str(exc)) from exc
                if raw != presigned:
                    raise WiringRefused(
                        f"settlement is not outcome "
                        f"{outcome['index']} ({outcome['kind']}, "
                        f"{outcome['price_bps']} bps, grid price "
                        f"{outcome['price_cents']} cents), the one "
                        f"presigned transaction the attested price "
                        f"{price} selects: holder "
                        f"{split['holder_escrow_sats']}, hedge "
                        f"provider "
                        f"{split['hp_leg_sats'] + split['hp_fee_sats']}, "
                        f"fund {split['fund_fee_sats']}, fee "
                        f"{split['network_fee_sats']} satoshis, byte "
                        "for byte.  The continuous split between grid "
                        "points, one satoshi moved, one tag swapped, "
                        "one output or data field added is a "
                        "settlement nobody presigned, refused whole")
                if (txid, 0) not in L1Chain.utxo_set(l1_blocks):
                    raise WiringRefused("escrow outpoint already spent "
                                        "on L1")
                self._check_mempool_clear(outpoint, "compelled escrow")
                sats = split["holder_escrow_sats"]
                # Assets at the attested price, never the grid price:
                # a step above the market leaves the holder short of
                # par and that shortfall is a named loss, a step
                # below leaves excess satoshis in the pool against a
                # claim capped at par, and the tail at its floor
                # price would book a crash as no loss at all.
                holder_leg_cents = min(
                    remaining, sats * price // SATS_PER_BTC)
                # The buffer in satoshis, not the sign of the loss
                # (BUFFER_SATS_DECISION.md): the disposition is
                # re-derived from the split whose bytes just
                # verified, the BULL2 leg is the hedge-provider leg
                # alone -- the buffer fee inside the same output is
                # the hedge provider of record's pay, and passing
                # the combined output distributed it to BULL2
                # holders while the engine credited it again -- and
                # the engine books the fund, holder and fee shares
                # the CET actually paid, at the attested price.
                try:
                    buffer = cet_terms.buffer_sats_disposition(
                        split, price)
                except cet_terms.CetRefused as exc:
                    raise WiringRefused(str(exc)) from exc
                engine = self._ledger.record_l1_settlement_without_roll(
                    vault_id, holder_leg_cents,
                    split["hp_leg_sats"] * price // SATS_PER_BTC,
                    outpoint, buffer_settlement=buffer)
                exits = self._exits
                exits["pool_sats"] += sats
                exits["pool_claim_cents"] += remaining
                exits["escrow_outpoints"] = sorted(
                    exits["escrow_outpoints"] + [outpoint])
                exits["settled_vaults"] = sorted(
                    exits["settled_vaults"] + [vault_id])
                booked.append({
                    "vault_id": vault_id, "outpoint": outpoint,
                    "sats": sats, "obligation_cents": remaining,
                    "holder_leg_cents": holder_leg_cents,
                    "global_loss_added_cents":
                        engine["global_loss_added_cents"],
                    "price_cents_per_btc": price,
                    "evidence_root": x["evidence_root"],
                    "tier": x["tier"],
                    "breaker_active": breaker["active"],
                    "breaker_reference_price_cents_per_btc":
                        breaker["reference_price_cents_per_btc"],
                    "l1_height": height, "outcome": outcome,
                    "buffer": buffer, "split": split})
            obligation = self._ledger.remediation_state()[
                "escrow_obligation_cents"]
            if claim["cents"] > obligation - self._exits["reserved_cents"]:
                raise WiringRefused("claim still above the unreserved "
                                    "obligation after settlement")
            payouts = self._pay_pool(
                [(nullifier, self.account_for(claim["account"]), claim)])
            self._exits["nonces"][claim["account"]] = claim["nonce"] + 1
            entry = {"seq": record["seq"], "kind": "live_redeem",
                     "shortfall_cents": shortfall,
                     "settlements": booked, "payouts": payouts,
                     "live_tip": self._live_tip_facts}
            self._exits["log"].append(entry)
            return {**entry,
                    "pool_sats_remaining": self._exits["pool_sats"],
                    "pool_claim_cents_remaining":
                        self._exits["pool_claim_cents"],
                    "emulation": "compelled settlement verified in "
                                 "labelled emulation; no rollup, no "
                                 "Bitcoin, no token, and moving escrow "
                                 "coins still takes the guard threshold"}
        return self._atomic(apply)

    # -- custody execution: change re-booking ------------------------------

    def rebook_escrow_change(self, record, l1_blocks, proof, mempool=()):
        """Book the guards' confirmed escrow payout, whole.

        CHANGE_REBOOKING_DECISION.md (one coin) and
        MULTICOIN_PAYOUT_DECISION.md (two or more) carry the
        measurements and the council reasoning.  Version 1 names one
        parent outpoint, version 2 the exact parent set -- two to
        :data:`MAX_ESCROW_COINS_PER_PAYOUT` distinct pooled coins in
        outpoint order, because a payout the pool's aggregate
        pro-rata instructed above every single coin's size is real
        money owed and one coin alone can never pay it.  One case,
        one encoding: a one-coin payout in the set shape, or a set
        in the one-coin shape, is refused, so the same execution
        can never be presented two ways.  Everything else is read
        from the canonical chain and the exit log, never typed.
        The transaction must be :data:`L1_CONFIRMATIONS` deep and
        spend exactly the named coins, whole, in that order -- no
        foreign input inflating the change, no pooled coin hiding
        inside unnamed, none named and absent -- and carry exactly:
        one output per outstanding payout instruction it executes,
        under the payout script, committing to that nullifier and
        the destination its holder signed, at the instructed
        satoshis to the satoshi, in nullifier order, at least one
        of them; then at most one change output, last, back under
        the escrow script committing to the parent or to the exact
        parent set.  Anything else refuses whole: a foreign script
        or input, an invented or replayed instruction, one satoshi
        moved, two candidate changes, change to a subset's or a
        stranger's commitment, a pure consolidation that pays
        nobody, or a fee above the pinned cap -- the difference
        between coins and outputs is the holders' money, and an
        uncapped fee is theft to miners in instalments.  The cap is
        the same 1,000 satoshis whatever the input count, so
        sweeping in coins a payout never needed buys no fee
        headroom, and the fee may only come from the pool satoshis
        no instruction has claimed: measured before that second
        bound, a capped fee paid out of another holder's
        outstanding instruction booked, drove the pool negative
        and bricked the store on its next load.  A pool instructed
        to the last satoshi therefore cannot pay its own fee from
        these coins at all, and never by a quiet shorting of the
        instruction that happens to execute last.

        Version 4 is that pool's honest path
        (EXTERNAL_FEE_INPUT_DECISION.md): the pooled coins -- one
        or the exact set -- beside one fee coin, last, read from the
        canonical chain under the fee script committed to the payer's
        x-only key, so a vault lock, a hedge-provider or fund leg, a
        pooled coin or a payout can never be swept in as "external",
        and the record carries that key's BIP 340 consent over the
        genesis, the coin, the parents, the executed instructions,
        the escrow change, the fee ceiling and the change destination
        (:func:`fee_consent_digest`).  Version 3 was the same shape
        with consent an earmark and not a signature -- measured, a
        stranger's 10,000-satoshi coin paid the whole 1,000-satoshi
        cap for a payout nobody had signed anything for -- and it is
        refused outright, record and log entry alike, because keeping
        it acceptable would keep the omission loophole.  The signature
        governs these books, not the emulated chain: its inputs are
        still unsigned, a spend nobody signed can still confirm
        there, and what it cannot do is enter the accounting or move
        the pool's records past the spent coins.  Each side conserves
        alone to the satoshi: parents are the executed instructions
        plus the escrow change, the pool's fee zero, never shared
        or topped up; the fee coin is a positive fee under the same
        pinned cap plus change that is absent or above dust and
        returns to the coin's own commitment -- the payer, never
        the pool or a beneficiary.  The payer's change is not
        booked and not required unspent, so a child spending it
        cannot brick the holders' books; the fee outpoint is a
        nullifier in the log, its change may pay for a later
        payout -- under a fresh consent for that payout, the spent
        coin's signature being for another coin and another
        instruction set -- and no outpoint is ever both the pool's and
        a payer's.  Replacement and package relay stay unemulated:
        booking sees only what confirmed, though a replacement inside
        the signed ceiling needs no second signature.

        What re-books is exactly the change output that exists,
        unspent at the tip and clear of the operator's mempool,
        never more: parents = executed + change + fee, checked
        here and again on every load.  The payouts already left
        the pool books when they were instructed, so only the fee
        leaves ``pool_sats`` now; claim cents do not move at all,
        because executing an instruction owes nobody anything new.
        No change output is the exact-drain case -- the coins end,
        the fee still capped -- not an ambiguity.  Which coins a
        payout sweeps is deliberately not second-guessed: the pool
        is one pool, the fee cannot grow with the sweep, and a
        minimality rule would refuse honest consolidation to
        police a choice the books already make exact.

        Other pooled coins are deliberately not required unspent:
        if the guards executed against two sets of coins before
        anyone presented a record, requiring each other's absence
        would deadlock both forever.  Each record repairs its own
        coins, and pool records keep refusing until every coin is
        accounted for.  A theft still ends pool records, and now
        precisely: a spend that is not exactly issued instructions
        plus committed change books nothing, so the books never
        bless it -- recovery of stolen coins is the tribunal's and
        the guards' bonds, not an accounting entry.  Which
        outstanding instructions one payout executes, and from
        which coins, is the guards' choice (censorship, unchanged
        and named); that each is exact, once, is not.
        """
        if not isinstance(record, dict) or \
                not _is_int(record.get("version")) or \
                record["version"] not in (1, 2, 4):
            raise WiringRefused(
                "an escrow_change record is version 1 (one pooled "
                "coin), version 2 (the exact set of two or more) or "
                "version 4 (pooled coins beside one external fee "
                "coin and its payer's signed consent); version 3 "
                "spent an earmarked coin on nobody's signature, and "
                "keeping it acceptable would keep the omission "
                "loophole")
        fee_outpoint = fee_consent = None
        if record["version"] == 1:
            self._check_seq(record, "escrow_change",
                            {"version", "kind", "seq",
                             "parent_outpoint"})
            if not isinstance(record["parent_outpoint"], str):
                raise WiringRefused(
                    "parent_outpoint must be an outpoint id")
            parents = [record["parent_outpoint"]]
        else:
            version = record["version"]
            self._check_seq(record, "escrow_change",
                            {"version", "kind", "seq",
                             "parent_outpoints"}
                            | ({"fee_outpoint", "fee_consent"}
                               if version == 4 else set()),
                            version=version)
            parents = record["parent_outpoints"]
            # Version 4 is distinguished by the fee coin, not the
            # coin count, so its pooled side may be one coin; a
            # payout with no fee coin keeps version 1 or 2 exactly.
            if not isinstance(parents, list) or \
                    not (2 if version == 2 else 1) <= len(parents) <= \
                    MAX_ESCROW_COINS_PER_PAYOUT or \
                    any(not isinstance(o, str) for o in parents) or \
                    parents != sorted(set(parents)):
                raise WiringRefused(
                    "parent_outpoints are distinct pooled coins, "
                    "bounded, in outpoint order -- two or more for "
                    "version 2, one or more beside the fee coin for "
                    "version 4: one coin with no fee coin keeps the "
                    "version 1 record, and a set "
                    "nobody can order is refused, never sorted for "
                    "the presenter")
            if version == 4:
                fee_outpoint = record["fee_outpoint"]
                if not isinstance(fee_outpoint, str) or \
                        fee_outpoint in parents:
                    raise WiringRefused(
                        "fee_outpoint is one external coin, never a "
                        "pooled parent wearing a second name")
                fee_consent = record["fee_consent"]
                _check_fee_consent_shape(fee_consent)
        l1_blocks = self._canonical(l1_blocks, mempool)

        def apply():
            books, coins, outstanding, fee_spent, _fund = \
                _replay_exit_log(
                self._exits["log"], self._exits["locks"],
                self._fingerprint)
            if any(o not in coins for o in parents):
                raise WiringRefused(
                    "a parent is not a pooled escrow coin: never "
                    "booked, or already re-booked (nullifier); a set "
                    "with one stranger inside books nothing")
            raw, height, _ = self._bridge.l1.verify_inclusion(
                l1_blocks, proof, L1_CONFIRMATIONS)
            tx, txid = decode_tx(raw), item_id(raw)
            if tx["kind"] != "spend" or \
                    [f"{t}:{v}" for t, v in tx["inputs"]] != \
                    parents + ([fee_outpoint] if fee_outpoint
                               else []):
                raise WiringRefused(
                    "a custody payout spends exactly the named "
                    "pooled escrow coins, whole, in outpoint order, "
                    "beside at most the one named fee coin, last: "
                    "a foreign input inflating the change, a pooled "
                    "coin hiding inside unnamed, a second fee coin, "
                    "or one named and absent is not an execution "
                    "anyone can account")
            fee_coin = None
            if fee_outpoint:
                fee_coin = _chain_output(l1_blocks, fee_outpoint)
                if fee_outpoint in coins or \
                        fee_outpoint in fee_spent or \
                        fee_coin is None or \
                        fee_coin["script"] != FEE_COIN_SCRIPT or \
                        not _is_hex(fee_coin["commitment"], 64):
                    raise WiringRefused(
                        "the fee coin is not a signed-for external "
                        "coin on the canonical chain, unspent in these "
                    "books (a reorg that resurrects a fee coin an "
                    "earlier payout already spent does not resurrect "
                    "it here, or the store would refuse its own "
                    "replay on the next load): a pooled coin, "
                        "a vault lock, a hedge-provider or fund leg, "
                        "a payout or an uncommitted stranger swept "
                        "in as 'external' books nothing: the coin "
                        "must carry the payer's own x-only key, read "
                        "off the chain, because that key is who must "
                        "have signed the consent and a presenter does "
                        "not get to name it")
            outputs = tx["outputs"]
            if len(outputs) > MAX_CLAIMS_PER_BATCH + \
                    (2 if fee_coin else 1):
                raise WiringRefused("a custody payout is bounded, as "
                                    "every batch here is")
            changes = [o for o in outputs
                       if o["script"] == ESCROW_SCRIPT]
            fee_changes = [o for o in outputs
                           if o["script"] == FEE_COIN_SCRIPT]
            # One suffix, in one order: the pool's change, then the
            # payer's, each at most one.  A fee-script output with
            # no fee coin, two of either, or either out of place is
            # ambiguity about whose coin is whose.
            suffix = changes + fee_changes
            if len(changes) > 1 or len(fee_changes) > 1 or \
                    (fee_changes and not fee_coin) or \
                    (suffix and outputs[len(outputs) - len(suffix):]
                     != suffix):
                raise WiringRefused(
                    "two candidate change outputs, a fee change "
                    "with no fee coin, or change out of its place "
                    "at the end: ambiguity about which coin is the "
                    "pool's and which the payer's is refused, never "
                    "resolved by the presenter")
            change = changes[0] if changes else None
            fee_change = fee_changes[0] if fee_changes else None
            if fee_change is not None and \
                    fee_change["commitment"] != fee_coin["commitment"]:
                raise WiringRefused(
                    "fee change does not return to the fee coin's "
                    "own commitment: the payer's remainder goes "
                    "back to the payer, never to the pool, a "
                    "beneficiary or whoever presented the record")
            committed = escrow_change_commitment(parents[0]) \
                if len(parents) == 1 else \
                escrow_multicoin_change_commitment(parents)
            if change is not None and \
                    change["commitment"] != committed:
                raise WiringRefused(
                    "change does not commit to these parent coins: "
                    "escrow-script coins of some other origin, or "
                    "of a subset of this set, are not this pool's "
                    "change")
            by_commitment = {}
            for q in outstanding.values():
                key = payout_commitment(q["nullifier"],
                                        q["destination"])
                if key in by_commitment:
                    raise WiringRefused("two instructions, one "
                                        "commitment; refusing")
                by_commitment[key] = q
            executed = []
            for out in outputs[:len(outputs) - len(suffix)]:
                q = by_commitment.get(out["commitment"]) \
                    if out["script"] == PAYOUT_SCRIPT else None
                if q is None or out["sats"] != q["sats"]:
                    raise WiringRefused(
                        "an output is not an outstanding instruction "
                        "at its instructed satoshis: a foreign "
                        "script, an invented, replayed or redirected "
                        "payout, or one satoshi moved books nothing")
                executed.append({"nullifier": q["nullifier"],
                                 "destination": q["destination"],
                                 "sats": q["sats"]})
            if not executed or [q["nullifier"] for q in executed] != \
                    sorted({q["nullifier"] for q in executed}):
                raise WiringRefused(
                    "a custody payout executes at least one issued "
                    "instruction, each once, in nullifier order: a "
                    "consolidation that pays nobody only burns a fee")
            change_sats = change["sats"] if change else 0
            fee = sum(coins[o] for o in parents) \
                - sum(q["sats"] for q in executed) - change_sats
            if fee_coin and fee != 0:
                raise WiringRefused(
                    f"the pool side is {fee} satoshis from exact "
                    "beside a fee coin: parents are the executed "
                    "instructions plus the escrow change to the "
                    "satoshi, or the external coin is masking pool "
                    "satoshis leaking to miners or principal donated "
                    "into the change, and a mixed fee is not an "
                    "accounting anyone can re-prove")
            if not 0 <= fee <= MAX_ESCROW_PAYOUT_FEE_SATS:
                raise WiringRefused(
                    f"payout fee {fee} satoshis is outside the pinned "
                    f"0..{MAX_ESCROW_PAYOUT_FEE_SATS} policy, which "
                    "does not scale with the input count: the "
                    "difference is the holders' money, and an "
                    "uncapped fee is theft to miners in instalments")
            if fee > books["pool_sats"]:
                raise WiringRefused(
                    f"payout fee {fee} satoshis exceeds the "
                    f"{books['pool_sats']} pool satoshis no "
                    "instruction has claimed: a capped fee paid out "
                    "of another holder's outstanding instruction "
                    "shorts whoever executes last, and a pool "
                    "instructed to the last satoshi needs an "
                    "external fee, not a quiet taking")
            external = None
            if fee_coin:
                # Each side conserves alone, to the satoshi.  The
                # pool's fee is zero -- not shared, not topped up --
                # so an external coin too small for the fee cannot
                # dip into the holders, and one too generous cannot
                # donate principal into the escrow change and call
                # it a fee; the coin is its fee plus its payer's
                # change, the fee positive and under the same pinned
                # cap, the change absent or above dust.
                fee_change_sats = fee_change["sats"] \
                    if fee_change else 0
                external_fee = fee_coin["sats"] - fee_change_sats
                if not 1 <= external_fee <= \
                        MAX_ESCROW_PAYOUT_FEE_SATS:
                    raise WiringRefused(
                        f"external fee {external_fee} satoshis is "
                        "outside the pinned "
                        f"1..{MAX_ESCROW_PAYOUT_FEE_SATS} policy: a "
                        "fee coin that pays nothing is a version 1 "
                        "or 2 payout in costume, and the pinned cap "
                        "stands above even a signed ceiling: policy "
                        "these books can judge, re-derived from "
                        "weight in a real deployment, never waived "
                        "by a signature")
                if 0 < fee_change_sats < FEE_CHANGE_DUST_SATS:
                    raise WiringRefused(
                        f"fee change of {fee_change_sats} satoshis "
                        f"is dust under the {FEE_CHANGE_DUST_SATS}-"
                        "satoshi policy floor: fold it into a fee "
                        "still under the cap, spend the coin whole, "
                        "or bring a coin that leaves a real remainder")
                # The payer's own key, over this payout and no
                # other, checked only now that the chain and the
                # books have stated what the payout is -- a consent
                # is never verified against the presenter's account
                # of it.  Refusal is whole, as every check here is:
                # no partial booking, no sequence consumed.
                _fee_consent_signed(
                    fee_consent, self._fingerprint, fee_outpoint,
                    fee_coin["sats"], fee_coin["commitment"],
                    [{"outpoint": o, "sats": coins[o]}
                     for o in parents],
                    executed, change_sats, external_fee)
                # The payer's change is deliberately not required
                # unspent or mempool-clear: it is not booked, the
                # payer may already have spent it -- a child paying
                # for this parent through that output included --
                # and requiring it would let the payer's own next
                # transaction brick the holders' books.
                external = {"outpoint": fee_outpoint,
                            "sats": fee_coin["sats"],
                            "commitment": fee_coin["commitment"],
                            "fee_sats": external_fee,
                            "change_outpoint":
                                f"{txid}:{len(outputs) - 1}"
                                if fee_change else None,
                            "change_sats": fee_change_sats,
                            # Stored whole, genesis included, so the
                            # replay re-proves the signature from the
                            # log alone and a hand-edited entry has
                            # no consent for what it now says.
                            "consent": {
                                "genesis_fingerprint":
                                    self._fingerprint,
                                **fee_consent}}
            change_outpoint = None
            if change:
                index = len(outputs) - len(suffix)
                change_outpoint = f"{txid}:{index}"
                if (txid, index) not in L1Chain.utxo_set(l1_blocks):
                    raise WiringRefused(
                        "change outpoint already spent on L1; booking "
                        "coins that are not there is refused")
                self._check_mempool_clear(change_outpoint,
                                          "escrow change")
            exits = self._exits
            exits["escrow_outpoints"] = sorted(
                [o for o in exits["escrow_outpoints"]
                 if o not in parents]
                + ([change_outpoint] if change_outpoint else []))
            exits["pool_sats"] -= fee
            # The log keeps the record's shape: one coin as it was
            # always written, a set with every coin's satoshis, so
            # the replay re-proves the same sum the chain paid.
            entry = {"seq": record["seq"], "kind": "escrow_change",
                     **({"parent_outpoint": parents[0],
                         "parent_sats": coins[parents[0]]}
                        if len(parents) == 1 else
                        {"parents": [{"outpoint": o,
                                      "sats": coins[o]}
                                     for o in parents]}),
                     "executed": executed,
                     "change_outpoint": change_outpoint,
                     "change_sats": change_sats, "fee_sats": fee,
                     **({"external_fee": external} if external
                        else {}),
                     "l1_height": height,
                     "live_tip": self._live_tip_facts}
            exits["log"].append(entry)
            return {**entry,
                    "pool_sats_remaining": exits["pool_sats"],
                    "pool_claim_cents_remaining":
                        exits["pool_claim_cents"],
                    "emulation": "confirmed custody payout verified "
                                 "in labelled emulation; tag scripts "
                                 "are not Bitcoin Script, chain inputs "
                                 "are unsigned -- a fee payer's consent "
                                 "governs these books, not the chain -- "
                                 "and moving escrow coins still takes "
                                 "the guard threshold"}
        return self._atomic(apply)

    # -- the fund's own coins: the sweep -----------------------------------

    def unswept_fund_coins(self):
        """Presigned fund coins the log made and no sweep consumed.

        Derived from the exit log alone, in outpoint order: each
        compelled settlement whose buffer record proves a presigned
        split and whose CET paid the fund a positive leg, at the
        satoshis that leg held.  Recovery vaults, legacy entries
        and frozen unresolved accrual appear nowhere here, because
        none of them is a coin."""
        _, _, _, _, fund = _replay_exit_log(
            self._exits["log"], self._exits["locks"], self._fingerprint)
        return [fund[o] for o in sorted(fund)]

    def sweep_fund_coins(self, record, l1_blocks, proof, mempool=()):
        """Book the guards' confirmed fund consolidation, whole.

        FUND_SWEEP_DECISION.md carries the measurement.  The record
        names only outpoints -- one to
        :data:`MAX_FUND_COINS_PER_SWEEP` unswept fund coins in
        outpoint order -- and everything else is read from the log
        and the canonical chain: each coin must be the fund leg a
        booked presigned settlement derived, still carrying the
        fund script, that vault's commitment and its exact satoshis
        on the chain that made it, and the confirmed transaction
        must spend exactly those coins, whole and alone, into one
        reserve output committed to that exact set, unspent at the
        tip and clear of the operator's mempool.  The difference is
        the network fee, under the escrow payout's pinned cap; the
        coins are the reserve plus that fee to the satoshi, and the
        engine credits its BTC reserve the output that exists,
        closes each vault's sats-paid claim whole and nullifies the
        coin, here and on every replay.  A holder's escrow, a hedge
        provider's leg, a recovery's frozen accrual dressed as an
        outpoint, a coin already swept, a foreign input or output,
        one satoshi redirected or a fee over the cap books nothing
        and consumes no sequence.  No escrow coin is required
        unspent: the fund's coins are not the holders', and a stolen
        pool must not freeze the reserve that insures it -- only the
        live-tip and mempool choke point binds, as every record.
        Which coins batch together is the guards' choice, named as
        censorship always is here; that each is exact, once, is not.
        Custody stays the guard threshold: tag scripts, unsigned
        inputs, and a fund coin spent to anywhere else simply never
        books, its claim open and its coin unswept in these books
        until a tribunal path exists.
        """
        self._check_seq(record, "fund_sweep",
                        {"version", "kind", "seq", "coin_outpoints"})
        outpoints = record["coin_outpoints"]
        if not isinstance(outpoints, list) or \
                not 1 <= len(outpoints) <= MAX_FUND_COINS_PER_SWEEP or \
                any(not isinstance(o, str) or len(o) > 70 or
                    not _is_hex(o.rpartition(":")[0], 64) or
                    not o.rpartition(":")[2] or
                    any(c not in "0123456789"
                        for c in o.rpartition(":")[2])
                    for o in outpoints) or \
                outpoints != sorted(set(outpoints)):
            raise WiringRefused(
                "coin_outpoints are one to "
                f"{MAX_FUND_COINS_PER_SWEEP} distinct fund coins in "
                "outpoint order, each a transaction and an output: "
                "a set nobody can order, a coin named twice or an "
                "unbounded list is refused, never sorted or trimmed "
                "for the presenter")
        l1_blocks = self._canonical(l1_blocks, mempool)

        def apply():
            _, _, _, _, fund = _replay_exit_log(
                self._exits["log"], self._exits["locks"],
                self._fingerprint)
            if any(o not in fund for o in outpoints):
                raise WiringRefused(
                    "a coin is not an unswept presigned fund leg: "
                    "never made by a booked settlement, already "
                    "swept (nullifier), a holder's escrow, a hedge "
                    "provider's leg, or a recovery's frozen accrual "
                    "dressed as an outpoint -- a sweep releases "
                    "only coins the chain already paid the fund")
            coins = [fund[o] for o in outpoints]
            on_chain = _chain_outputs(l1_blocks, outpoints)
            if any(on_chain.get(c["outpoint"]) != {
                    "sats": c["sats"], "script": FUND_LEG_SCRIPT,
                    "commitment": fund_leg_commitment(c["vault_id"])}
                   for c in coins):
                raise WiringRefused(
                    "a fund coin on the canonical chain is not that "
                    "vault's fund leg at its booked satoshis, under "
                    "the fund script and commitment; the log and "
                    "the chain do not get to tell two stories")
            raw, height, _ = self._bridge.l1.verify_inclusion(
                l1_blocks, proof, L1_CONFIRMATIONS)
            tx, txid = decode_tx(raw), item_id(raw)
            if tx["kind"] != "spend" or \
                    [f"{t}:{v}" for t, v in tx["inputs"]] != outpoints:
                raise WiringRefused(
                    "a fund sweep spends exactly the named fund "
                    "coins, whole, in outpoint order and alone: a "
                    "foreign input inflating the reserve, a coin "
                    "hiding inside unnamed, or one named and absent "
                    "is not a consolidation anyone can account")
            outputs = tx["outputs"]
            if len(outputs) != 1 or \
                    outputs[0]["script"] != FUND_RESERVE_SCRIPT or \
                    outputs[0]["commitment"] != \
                    fund_reserve_commitment(outpoints):
                raise WiringRefused(
                    "a fund sweep makes exactly one reserve output, "
                    "under the reserve script, committed to the "
                    "exact coin set it swept: a second output, a "
                    "foreign script or a subset's commitment is "
                    "satoshis leaving the fund by another name")
            reserve_sats = outputs[0]["sats"]
            fee = sum(c["sats"] for c in coins) - reserve_sats
            if not 0 <= fee <= MAX_FUND_SWEEP_FEE_SATS:
                raise WiringRefused(
                    f"sweep fee {fee} satoshis is outside the pinned "
                    f"0..{MAX_FUND_SWEEP_FEE_SATS} policy: the "
                    "difference is the fund's money, an uncapped "
                    "fee is theft to miners in instalments, and a "
                    "negative one invents satoshis no coin held")
            reserve_outpoint = f"{txid}:0"
            if (txid, 0) not in L1Chain.utxo_set(l1_blocks):
                raise WiringRefused(
                    "reserve outpoint already spent on L1; booking "
                    "a reserve that is not there is refused")
            self._check_mempool_clear(reserve_outpoint, "fund reserve")
            engine = self._ledger.record_fund_coin_sweep(
                coins, reserve_sats, fee, reserve_outpoint)
            entry = {"seq": record["seq"], "kind": "fund_sweep",
                     "coins": coins,
                     "reserve_outpoint": reserve_outpoint,
                     "reserve_sats": reserve_sats, "fee_sats": fee,
                     "l1_height": height,
                     "live_tip": self._live_tip_facts}
            self._exits["log"].append(entry)
            return {**entry, "engine": engine,
                    "emulation": "confirmed fund consolidation "
                                 "verified in labelled emulation; "
                                 "tag scripts are not Bitcoin Script, "
                                 "chain inputs are unsigned, and "
                                 "moving fund coins still takes the "
                                 "guard threshold"}
        return self._atomic(apply)

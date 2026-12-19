"""The frozen cooperative roll, and live or nothing for its successor.

``mint_wiring.py`` named this residue exactly: "Rolls are not wired.
A successor lock spends its predecessor, so it is not a joint
``FundingPlan`` and this tracker does not track it."  Measured
2026-12-18 before this module existed, on the canonical vault (old
lock 22,228,615 sats, a maturity roll at 9,900,000 cents into a
20,207,832-sat successor, the guard's own ``roll_shares`` and
``roll_transaction`` bytes, six confirmations, tip fresh):

* ``LiveMinter`` had no roll door at all and ``FundingTracker``
  refuses anything that is not a joint ``FundingPlan``, so a ledger
  that had declared the birth-proof regime refused the genuinely
  confirmed roll outright -- ``an opaque lock_proof_id births
  nothing`` -- because no funding caller could re-derive it live or
  sign it.  The old vault stayed ``ACTIVE`` against a lock the chain
  had already spent into its successor: books and chain apart, with
  no honest way to join them.
* On an undeclared ledger the same vault rolled the other way:
  ``roll_vault`` with the string ``invented-lock-no-chain`` and no
  chain evidence of any kind booked an ``ACTIVE`` successor for the
  whole 1,000,000 cents.  A roll is where the backing moves; it was
  the one birth nobody checked.

The transaction shape is not invented here.  It is Rust
``roll_tx_buffered`` as the guard policy already re-derives it
(``guard/buffered_guard.py``): old vault plus 1..16 P2TR top-ups
above dust into the successor ``2C2 + buffer2`` at output 0, the old
HP-leg escrow, HP fee and fund share (dust shares in the change,
reported, never folded into the successor or the fee), change only
to the successor HP's fee script, fee inside the guard's live cap,
underfunding and dust change refused.  ``roll_shares`` and
``roll_transaction`` are imported, never reimplemented, so the
funding caller and the guard cannot drift into two rolls; the tests
additionally re-derive every satoshi by hand.  What the guard owns
stays the guard's, and is a named seam below, not a silent claim:
the attested price and whether the roll was due, the successor
bundle and its 603 CET bytes, entry attestations, guard signatures.
Here the successor's ``p0_cents`` *is* the roll price -- there is no
second price argument in which the two could disagree -- and a short
holder, a price past 8.0x (where the clamp CET pays holders more
than a roll locks), a changed notional, a successor not starting
after its predecessor or repeating a settlement script are refused
at plan construction, before any chain is read.  One engine fact is
also a plan refusal: ``roll_vault`` keeps the predecessor's user and
has no user-rotation door, so a successor naming another user key
cannot be booked honestly and is refused here rather than signed
over to the old account; the hedge provider may change, because the
engine has that door.

``RollTracker`` then mirrors ``FundingTracker`` state for state, on
the same shared chain proof (``confirmation_tracking.
verify_chain_evidence`` -- one verifier, not two that can drift):
exact frozen bytes or nothing, output 0 exact, N confirmations
derived from verified headers, confirmed inside the window, the
successor neither spent nor leaving.  The differences are the
roll's own, stated:

* **A conflict is any other spend of the old vault or of a top-up.**
  A settlement, a refund or a rival roll spending the predecessor,
  or the funder revoking a top-up, each kill this frozen transaction
  just as finally; confirmed to depth the abort is terminal, and a
  deeper reorg does not resurrect it.
* **The window is the funding window, for the funding reason.**  The
  successor is priced at its ``p0_cents`` at its creation, and until
  the roll confirms the funder can abort it alone by double-spending
  a top-up -- a free option against that price, exactly as an
  unconfirmed funding is.  Six hours by default, judged by the roll
  block's header time; late is ``confirmed_too_late``, real coins in
  a real successor output that this caller never books.  (The coins
  are then the successor bundle's settlement or refund business,
  and the books saying ``ACTIVE`` about a spent predecessor is the
  operator's alarm, not something a late signature should paper
  over.)  There is no anchor and no CPFP child: Rust's roll pays a
  current fee, so no pin state exists here.
* **Spent means the successor.**  A confirmed or mempool spend of
  output 0 -- a settlement, the next roll racing this booking -- is
  not a live successor, however deep the roll itself is.

The trust boundary is the tracker's, unchanged: the operator's own
full node, omission undetectable in any evidence format, headers
and merkle commitments verified, block contents beyond the txid list
not validated (the top-up prevouts are claimed amounts the frozen
conservation is checked against, as the guard states of its own
check; a real sighash and a validating node commit to them),
evidence size capped by the shared policy (``confirmation_tracking``:
blocks, raw transactions and raw bytes derived there, txids per
block by consensus) -- a node that hands over a million blocks or a
mempool dump is refused whole and fast, never truncated, because
the transaction a truncation dropped could be the conflict.
Labelled emulation only: regtest-shaped headers, no network code,
no mainnet, no real funds, nothing deployed.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "guard"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
import buffered_guard as bg  # noqa: E402
import confirmation_tracking as ct  # noqa: E402
import funding_v2 as fv  # noqa: E402
import guard_policy as gp  # noqa: E402

__all__ = ["RollRefused", "RollTopUp", "RollPlan", "RollTracker"]

TERMINAL = ("aborted_conflict",)


class RollRefused(ValueError):
    """The roll said no; the message says which rule, and nothing moved."""


def _int(name, value, *, minimum=0):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < minimum:
        raise RollRefused(f"{name} must be an integer >= {minimum}")
    return value


def _txid(value, what):
    value = str(value).lower()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise RollRefused(f"{what} must be 64 hex characters")
    return value


@dataclass(frozen=True)
class RollTopUp:
    """One funder input: the new HP side, buffer and fee are new money."""
    txid_hex: str
    vout: int
    value_sats: int
    script: bytes

    def __post_init__(self):
        object.__setattr__(self, "txid_hex", _txid(self.txid_hex,
                                                   "top-up txid"))
        _int("vout", self.vout)
        if self.vout > 0xFFFF_FFFF:
            raise RollRefused("vout past u32")
        _int("value_sats", self.value_sats, minimum=1)
        script = bytes(self.script) if isinstance(
            self.script, (bytes, bytearray)) else b""
        # The guard's rule, imported numbers: P2TR above dust.  The
        # guard also lifts the x-coordinate; a script nobody can
        # spend cannot confirm in a validating node's chain either,
        # and this tracker only ever books what confirmed.
        if len(script) != 34 or script[:2] != b"\x51\x20" \
                or self.value_sats <= fv.P2TR_DUST_SATS:
            raise RollRefused("top-ups are P2TR outputs above dust; "
                              "anything else is not the guard's roll")
        object.__setattr__(self, "script", script)


@dataclass(frozen=True)
class RollPlan:
    """The frozen cooperative roll: both terms, top-ups, one fee.

    Everything else is derived -- shares, outputs, bytes, txid --
    so there is no argument in which a caller can move a satoshi of
    buffer to the change, resize the successor, or name another
    price than the successor's own ``p0_cents``.
    """
    old_terms: object        # funding_v2.VaultTermsV2
    new_terms: object        # funding_v2.VaultTermsV2
    old_txid_hex: str
    old_vout: int
    topups: tuple
    fee_sats: int

    def __post_init__(self):
        old, new = self.old_terms, self.new_terms
        if not isinstance(old, fv.VaultTermsV2) \
                or not isinstance(new, fv.VaultTermsV2):
            raise RollRefused("both terms must be funding_v2.VaultTermsV2; "
                              "a description of a vault is not a vault")
        object.__setattr__(self, "old_txid_hex",
                           _txid(self.old_txid_hex, "old txid"))
        _int("old_vout", self.old_vout)
        if self.old_vout > 0xFFFF_FFFF:
            raise RollRefused("old_vout past u32")
        if new.mint_cents != old.mint_cents:
            raise RollRefused("successor notional differs: a roll touches "
                              "no SATD, same mint to the cent")
        if new.created_at <= old.created_at:
            raise RollRefused("successor does not start after the old vault")
        if bytes(new.user_pubkey) != bytes(old.user_pubkey):
            raise RollRefused(
                "successor names another user key; the engine's roll "
                "keeps the predecessor's user and has no rotation door, "
                "so this cannot be booked honestly -- settle and mint, "
                "or build that door first")
        if new.p0_cents * 10_000 > old.p0_cents * 80_000:
            raise RollRefused(
                "roll price past 8.0x the entry price; the clamp CET "
                "pays the holder escrow more than a roll at the exact "
                "price would lock, so this vault settles")
        shares = bg.roll_shares(
            {"collateral_sats": old.collateral_sats,
             "mint_cents": old.mint_cents}, old.buffer_sats, new.p0_cents)
        if shares["shortfall_sats"]:
            raise RollRefused(
                f"holder is short {shares['shortfall_sats']} sats at the "
                "roll price, buffer included: this vault settles, it "
                "does not roll at the same notional")
        if shares["holder_sats"] != new.collateral_sats:
            raise RollRefused("holder leg is not the successor collateral")
        if bytes(new.vault_script) in {
                bytes(s) for s in old.settlement_scripts.ordered()}:
            raise RollRefused("successor vault script repeats a "
                              "settlement script")
        _int("fee_sats", self.fee_sats, minimum=1)
        cap = old.vault_sats * gp.LIVE_FEE_CAP_BPS // 10_000
        if self.fee_sats > cap:
            raise RollRefused(
                f"roll fee {self.fee_sats} sats past the guard's live cap "
                f"{cap} ({gp.LIVE_FEE_CAP_BPS} bps of the vault); an "
                "uncapped fee is a theft channel to a colluding miner")
        topups = tuple(self.topups)
        if not 1 <= len(topups) <= bg.MAX_TOPUP_INPUTS \
                or any(not isinstance(x, RollTopUp) for x in topups):
            raise RollRefused(f"1..{bg.MAX_TOPUP_INPUTS} RollTopUp inputs; "
                              "the new HP side, buffer and fee are new "
                              "money, and unbounded inputs are unbounded "
                              "weight")
        seen = {self.old_outpoint}
        for x in topups:
            if (x.txid_hex, x.vout) in seen:
                raise RollRefused("a repeated input, or the vault as its "
                                  "own top-up, funds nothing twice")
            seen.add((x.txid_hex, x.vout))
        object.__setattr__(self, "topups", topups)
        self.amounts  # refuse underfunding and dust change at build time

    @property
    def old_outpoint(self):
        return (self.old_txid_hex, self.old_vout)

    @property
    def inputs(self):
        return (self.old_outpoint,) + tuple(
            (x.txid_hex, x.vout) for x in self.topups)

    @property
    def amounts(self):
        """The guard's amounts, dust in the change and reported."""
        old, new = self.old_terms, self.new_terms
        shares = bg.roll_shares(
            {"collateral_sats": old.collateral_sats,
             "mint_cents": old.mint_cents}, old.buffer_sats, new.p0_cents)
        dust, paid = 0, {}
        for name in ("hp_leg_sats", "hp_fee_sats", "fund_sats"):
            value = shares[name]
            if 0 < value <= fv.P2TR_DUST_SATS:
                dust += value
                value = 0
            paid[name] = value
        needed = new.vault_sats + sum(paid.values()) + self.fee_sats \
            - old.vault_sats
        total = sum(x.value_sats for x in self.topups)
        if total < needed:
            raise RollRefused(
                f"the successor, its buffer and the fee need {needed} "
                f"top-up sats; {total} were offered")
        change = total - needed
        if 0 < change <= fv.P2TR_DUST_SATS:
            raise RollRefused("dust change: adjust the top-up; nothing "
                              "burns silently into the fee")
        return {"holder_sats": shares["holder_sats"],
                "new_vault_sats": new.vault_sats,
                "new_buffer_sats": new.buffer_sats, **paid,
                "dust_to_change_sats": dust,
                "topup_needed_sats": needed, "topup_sats": total,
                "change_sats": change, "fee_sats": self.fee_sats}

    @property
    def outputs(self):
        amounts, scripts = self.amounts, self.old_terms.settlement_scripts
        out = [(self.new_terms.vault_sats,
                bytes(self.new_terms.vault_script))]
        for name, script in (("hp_leg_sats", scripts.hp_leg_escrow),
                             ("hp_fee_sats", scripts.hp_fee),
                             ("fund_sats", scripts.fund)):
            if amounts[name] > 0:
                out.append((amounts[name], bytes(script)))
        if amounts["change_sats"] > 0:
            # The guard policy's pin, where the Rust builder takes an
            # input: the successor HP of record, never a caller script.
            out.append((amounts["change_sats"],
                        bytes(self.new_terms.settlement_scripts.hp_fee)))
        return tuple(out)

    @property
    def raw(self):
        return bg.roll_transaction(list(self.inputs),
                                   list(self.outputs))[0]

    @property
    def txid_hex(self):
        return bg.roll_transaction(list(self.inputs),
                                   list(self.outputs))[1]


@dataclass
class RollTracker:
    """One frozen roll against evidence; live only at depth, unspent.

    The state machine is ``FundingTracker``'s, renamed only where
    the roll differs (module docstring): ``broadcast_unseen``,
    ``in_mempool``, ``conflict_in_mempool``, ``confirming``, ``live``,
    ``conflict_confirming``, ``aborted_conflict`` (terminal),
    ``expired_unconfirmed``, ``confirmed_too_late``, ``reorged_out``,
    ``successor_spend_pending``, ``successor_spent``.  Refused
    evidence raises and moves nothing; accepted evidence re-derives
    the state whole, so nothing is sticky except the terminal abort
    and the alarm record.
    """
    plan: RollPlan
    checkpoint: ct.Checkpoint
    policy: ct.TrackingPolicy
    state: str = "broadcast_unseen"
    alarms: list = field(default_factory=list)
    history: list = field(default_factory=list)
    _last_hashes: tuple = field(default=(), repr=False)
    _seen_tips: set = field(default_factory=set, repr=False)
    _last_tip: object = field(default=None, repr=False)
    _was_confirmed: bool = field(default=False, repr=False)
    _reorged_pending: bool = field(default=False, repr=False)
    _verdict: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        if not isinstance(self.plan, RollPlan):
            raise RollRefused("plan must be a RollPlan; the tracker tracks "
                              "frozen bytes, not a description of some")

    @property
    def txid_hex(self):
        return self.plan.txid_hex

    @property
    def successor_outpoint(self):
        return (self.txid_hex, fv.VAULT_VOUT)

    @property
    def deadline(self):
        return self.plan.new_terms.created_at \
            + self.policy.confirm_within_seconds

    @property
    def live(self):
        return self.state == ct.LIVE

    def require_live(self):
        if not self.live:
            raise ct.TrackingError(
                f"successor is {self.state!r}, not live: no roll booking, "
                f"no 'probably confirmed' -- "
                f"{self._verdict.get('why', 'unobserved')}")
        return dict(self._verdict)

    def _classify(self, raw):
        tx = ct.parse_tx_any(raw)
        txid = ct.txid_of(raw)
        spends = {(i["txid"], i["vout"]) for i in tx["inputs"]}
        return {"txid": txid, "raw": bytes(raw), "tx": tx,
                "spends": spends, "is_roll": txid == self.txid_hex,
                "conflict": txid != self.txid_hex
                and bool(spends & set(self.plan.inputs)),
                "successor_spender": self.successor_outpoint in spends}

    def _check_roll_bytes(self, found):
        if ct.strip_witness(found["raw"]) != self.plan.raw:
            raise ct.TrackingError(
                "bytes presented for the roll txid are not the frozen "
                "transaction; a hash collision is not a roll")
        value, script = found["tx"]["outputs"][fv.VAULT_VOUT]
        if (value, bytes(script)) != (self.plan.new_terms.vault_sats,
                                      bytes(self.plan.new_terms.vault_script)):
            raise ct.TrackingError("successor output is not 2C2 + buffer2 "
                                   "to the pinned script; exact or nothing")
        return value

    def observe(self, chain, mempool=None, *, observed_at):
        """One polling round: verified chain, raw mempool, one verdict."""
        _int("observed_at", observed_at, minimum=1)
        if not isinstance(chain, ct.ChainEvidence):
            raise ct.TrackingError("chain must be ChainEvidence")
        mempool = mempool or ct.MempoolEvidence()
        chain_raw = ct.check_raw_evidence(self.policy, chain.raw_txs,
                                          "chain")
        pool_raw = ct.check_raw_evidence(self.policy, mempool.raw_txs,
                                         "mempool")
        blocks = ct.verify_chain_evidence(self.checkpoint, self.policy,
                                          chain)
        tip_height = blocks[-1]["height"] if blocks else self.checkpoint.height
        tip_hash = blocks[-1]["hash"] if blocks else self.checkpoint.hash_hex
        hashes = tuple(b["hash"] for b in blocks)
        if tip_hash in self._seen_tips and tip_hash != self._last_tip:
            raise ct.TrackingError(
                "tip was seen before and superseded; stale or replayed "
                "evidence is refused, not re-lived (re-baseline by hand "
                "if a real chain flip-flopped)")
        reorg_depth = 0
        if self._last_hashes:
            common = 0
            for a, b in zip(self._last_hashes, hashes, strict=True):
                if a != b:
                    break
                common += 1
            reorg_depth = len(self._last_hashes) - common
            if reorg_depth:
                self.alarms.append(
                    {"alarm": "reorg", "depth": reorg_depth,
                     "common_height": self.checkpoint.height + common,
                     "observed_at": observed_at})

        in_chain = {t: b for b in blocks for t in b["txids"]}
        presented = {}
        for raw in chain_raw:
            c = self._classify(raw)
            if c["txid"] in in_chain:
                presented[c["txid"]] = c
        pool = [c for c in (self._classify(r) for r in pool_raw)
                if c["txid"] not in in_chain]

        roll_block = in_chain.get(self.txid_hex)
        conflicts = [c for c in presented.values() if c["conflict"]]
        spenders = [c for c in presented.values()
                    if c["successor_spender"]]
        if roll_block and conflicts:
            raise ct.TrackingError(
                "chain contains both the roll and another spend of the "
                "old vault or a top-up; no honest chain does, so this "
                "evidence is forged whole")
        if spenders and not roll_block:
            raise ct.TrackingError("successor spent in a chain that never "
                                   "created it; forged evidence")
        for s in spenders:
            if in_chain[s["txid"]]["height"] < roll_block["height"]:
                raise ct.TrackingError("successor spent before the roll; "
                                       "forged evidence")

        n = self.policy.required_confirmations
        verdict = {"txid": self.txid_hex, "tip_height": tip_height,
                   "tip_hash": tip_hash, "required_confirmations": n,
                   "confirmations": 0, "block_height": None,
                   "block_hash": None, "reorg_depth": reorg_depth,
                   "deadline": self.deadline, "observed_at": observed_at,
                   "vault_sats": self.plan.new_terms.vault_sats,
                   "old_outpoint": f"{self.plan.old_txid_hex}:"
                                   f"{self.plan.old_vout}"}

        def confs(block):
            return tip_height - block["height"] + 1

        if self.state in TERMINAL:
            state, why = self.state, ("terminal: a conflict confirmed to "
                                      "depth ends this roll; a deeper reorg "
                                      "does not resurrect it")
            if roll_block:
                self.alarms.append({"alarm": "resurrection_refused",
                                    "observed_at": observed_at})
        elif roll_block:
            found = presented.get(self.txid_hex)
            if found is None:
                raise ct.TrackingError(
                    "roll txid in a verified block but its bytes were not "
                    "presented; the successor is checked exact or the "
                    "observation is refused")
            self._check_roll_bytes(found)
            verdict.update(confirmations=confs(roll_block),
                           block_height=roll_block["height"],
                           block_hash=roll_block["hash"],
                           block_time=roll_block["time"])
            if self._reorged_pending and confs(roll_block) >= n:
                self._reorged_pending = False
            self._was_confirmed = True
            pending = [c for c in pool if c["successor_spender"]]
            if spenders:
                state, why = "successor_spent", (
                    f"successor output spent by {spenders[0]['txid'][:16]}.. "
                    f"at height {in_chain[spenders[0]['txid']]['height']}; "
                    "a settlement or the next roll, either way not a live "
                    "successor to book")
            elif roll_block["time"] > self.deadline:
                state, why = "confirmed_too_late", (
                    f"mined at header time {roll_block['time']}, past the "
                    f"{self.deadline} roll deadline; a stale successor "
                    "price the funder chose to let confirm is an option "
                    "exercised, not a birth to book")
            elif confs(roll_block) < n:
                state, why = "confirming", (
                    f"{confs(roll_block)} of {n} confirmations; depth is "
                    "the policy, not a feeling")
            elif pending:
                state, why = "successor_spend_pending", (
                    "a spend of the successor output is in the mempool; "
                    "not declared live while it is leaving")
            else:
                state, why = ct.LIVE, (
                    f"exact roll, exact successor, {confs(roll_block)} "
                    "confirmations inside the window, successor unspent "
                    "in the evidence")
        elif conflicts:
            worst = max(conflicts, key=lambda c: confs(in_chain[c["txid"]]))
            block = in_chain[worst["txid"]]
            verdict.update(confirmations=confs(block),
                           block_height=block["height"],
                           conflict_txid=worst["txid"])
            if self._was_confirmed:
                self.alarms.append({"alarm": "roll_replaced_by_conflict",
                                    "observed_at": observed_at})
                self._reorged_pending = True
            if confs(block) >= n:
                state, why = "aborted_conflict", (
                    f"the old vault or a top-up was spent by something else "
                    f"and the conflict has {confs(block)} confirmations; "
                    "this frozen roll can never confirm")
            else:
                state, why = "conflict_confirming", (
                    f"conflict {worst['txid'][:16]}.. at {confs(block)} of "
                    f"{n} confirmations; the roll cannot confirm in this "
                    "chain")
        else:
            if self._was_confirmed and not self._reorged_pending:
                self._reorged_pending = True
                self.alarms.append({"alarm": "roll_reorged_out",
                                    "observed_at": observed_at})
            pool_conflict = [c for c in pool if c["conflict"]]
            pool_roll = [c for c in pool if c["is_roll"]]
            for c in pool_roll:
                self._check_roll_bytes(c)
            verdict.update(in_mempool=bool(pool_roll))
            if pool_conflict:
                verdict["conflict_txid"] = pool_conflict[0]["txid"]
                state, why = "conflict_in_mempool", (
                    "another spend of the old vault or a top-up is in the "
                    "mempool"
                    + (" beside the roll itself, which no honest mempool "
                       "holds; fail-closed either way" if pool_roll else
                       "; the predecessor may be settling, or the funder "
                       "revoking its top-up"))
            elif self._reorged_pending:
                state, why = "reorged_out", (
                    "the roll had confirmed and this chain does not contain "
                    "it; not live at any former depth, until the exact "
                    f"transaction re-confirms to {n} here"
                    + (" (it is back in the mempool)" if pool_roll else ""))
            elif observed_at > self.deadline:
                state, why = "expired_unconfirmed", (
                    f"unconfirmed past the {self.deadline} roll deadline; "
                    "the free option is over -- a fresh successor at a "
                    "fresh price, never this one")
            elif pool_roll:
                state, why = "in_mempool", (
                    "exact roll at 0 confirmations; the funder can still "
                    "revoke a top-up alone")
            else:
                state, why = "broadcast_unseen", (
                    "neither chain nor mempool evidence contains the "
                    "frozen txid; a broadcaster's word is not a sighting")

        self.state = state
        verdict.update(state=state, live=state == ct.LIVE, why=why,
                       alarms=list(self.alarms))
        self._verdict = verdict
        self.history.append(dict(verdict))
        self._last_hashes = hashes
        self._seen_tips.add(tip_hash)
        self._last_tip = tip_hash
        return dict(verdict)

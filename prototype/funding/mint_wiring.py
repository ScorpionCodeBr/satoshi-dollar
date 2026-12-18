"""The mint wiring: no birth against a funding that is not live now.

``confirmation_tracking.py`` built the gate and named the residue
exactly: "no engine/minter calls ``require_live()`` yet -- the gate
exists, the mint wiring does not."  What that meant in code, measured
2026-12-18 before this module existed:

* The engine's only mint path, ``TokenLedger.activate_vault``, takes
  an opaque ``lock_proof_id``.  With the tracker still at
  ``broadcast_unseen`` -- no chain, no mempool, a broadcaster's word
  at most -- a direct call minted the canonical vault's whole
  1,000,000 cents, ``ACTIVE``.
* The same funding outpoint minted *twice*: vault ids are single-use
  in the ledger, lock proofs are not checked at all, so a second
  vault id against the identical ``txid:0`` took supply to
  2,000,000 cents on one 22,228,615-sat lock.
* The tracker alone is not a freshness proof.  A fresh tracker shown
  the six-confirmation chain thirty days later (``observed_at`` =
  creation + 2,592,000 s, tip header time creation + 4,200 s, the
  vault seven days from creation to maturity) answered ``live``:
  the headers were real, they were just old, and everything after
  that tip -- a reorg, a settlement spend, a refund -- was invisible
  by construction.  Its replay refusal only knows tips that same
  tracker instance saw superseded.

This module is the funding side's minter, and the shape is deliberate:
it does not accept a verdict, a state string, a confirmation count or
a cached ``live``.  ``LiveMinter.mint`` takes the tracker and the
evidence, calls ``observe`` itself at the mint instant, then
``require_live()`` on what was just re-derived -- so broadcast-only,
in-mempool, pinned, five of six confirmations, a double-spend in the
mempool or confirmed to terminal abort, a reorg that demoted a
formerly live vault, an expired free option, a too-late confirmation
and a vault output spent or leaving are all the tracker's own
refusals, arriving here before any ledger state moves.  On top of the
tracker, and only where the tracker is silent, the minter adds:

* **Freshness.**  The verified tip's header time must sit within a
  declared window of ``observed_at`` (default two hours each way:
  consensus already bounds a header at +2 h, and a tip older than
  two hours is a node that is behind, eclipsed or being replayed at,
  not a chain to mint against).  Header times are miner-claimed
  within median-time-past and that +2 h bound; the window is policy
  with that slack understood, exactly as the funding window is.
* **The tracker's policy has floors.**  A tracker is constructed by
  a caller, and a caller can construct a weak one -- one confirmation,
  a seven-day funding window -- and present its ``live`` with a
  straight face.  The minter refuses a tracker whose required depth
  is under six or whose window is past six hours, whatever its
  verdict says.  (Expected bits it cannot judge: that is the
  operator's chain, named in the seam below.)
* **No birth at or after maturity.**  A vault whose seven days are
  over is a settlement or a refund waiting to happen; minting
  fungible supply against it buys an obligation whose backing may
  leave in the next block.
* **Nothing about the vault is a caller parameter.**  Vault id,
  notional, stability rate and cycle and the lock proof
  (``txid:0``, the bridge's outpoint spelling) are derived from the
  frozen plan the tracker verified byte for byte.  A caller cannot
  present one vault's live funding and book another vault's
  notional, because there is no argument in which to say so.  The
  engine's cents buffer is its own ceiling arithmetic (576 cents on
  the canonical vault, where the exact 6,393 buffer satoshis are
  575.37 cents at ``P0``); the satoshis on chain are exact and are
  what the certificate records, and no caller buffer rides in.
* **One outpoint, one birth, read from the ledger itself.**  Before
  booking, every vault the ledger already holds is checked for this
  lock proof, so a second minter instance, a renamed vault or a
  vault booked directly against the same outpoint are all refused
  by the same scan.  (A direct booking under a *different* spelling
  of the proof is the seam below, not something this scan can see.)

A ledger refusal (coverage, cap, breaker, a bad account) burns
nothing: the observation stands -- it was a fact about a chain -- no
outpoint is consumed here, and the same evidence may be presented
again once the ledger's objection is answered, because the tracker
allows its current tip to be re-observed.

The exact seam, stated so nobody mistakes this for the whole road.
The emulated production minter is ``prototype/bridge/engine_wiring.py``
(``_birth``): it verifies a lock on the bridge's own emulated chain
-- inclusion, depth, unspent, its own outpoint nullifier -- and then
calls ``activate_vault`` / ``roll_vault`` itself.  That chain knows
nothing of a frozen ``FundingPlan``, the six-hour funding window and
the free option it closes, mempool double-spends and anchor pins,
terminal abort, or a spend of the vault output still in the mempool.
Wiring the two together is bridge-area work, not done here: ``_birth``
must either book mints through ``LiveMinter.mint`` (passing its
consent-checked coverage, oracle set and fee, which this module
forwards untouched) or demand this module's certificate bound to the
record's outpoint and terms hash before it books.  Until then:

* ``TokenLedger.activate_vault`` called directly still accepts an
  opaque proof -- this module is the honest path, not a lock on the
  engine's door.  Closing that door is an engine regime decision
  (the stake-coverage shape: declared at genesis or not at all),
  and the bridge records would have to carry the live certificate.
* Rolls are not wired.  A successor lock spends its predecessor, so
  it is not a joint ``FundingPlan`` and this tracker does not track
  it; ``roll_vault`` still births a successor on an opaque proof in
  the raw engine and on the emulated chain in the bridge.
* Account binding is the caller's.  Which rollup account a user or
  hedge-provider pubkey owns is the bridge's ``account_for`` rule;
  the certificate carries both pubkeys beside both accounts so that
  binding can be checked where the rule lives, and this module
  invents no second convention.
* The evidence source must be the operator's own full node, for the
  tracker's stated reason: omission of a known conflict is
  undetectable in any evidence format.  Freshness bounds how old a
  tip may be; it does not prove the tip is the best chain.

Labelled emulation only: an in-memory ledger, regtest-shaped headers,
no network code, no mainnet, no real funds, nothing deployed.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import confirmation_tracking as ct  # noqa: E402
import funding_v2 as fv  # noqa: E402

__all__ = ["MintRefused", "MintPolicy", "LiveMinter"]

# Consensus bounds a header time at two hours past a node's clock;
# the same two hours behind is the declared staleness policy (module
# docstring).  A policy constant, not a measured behaviour.
MAX_TIP_SKEW_SECONDS = 2 * 3600


class MintRefused(ValueError):
    """The mint said no; the message says which rule, and no supply moved."""


@dataclass(frozen=True)
class MintPolicy:
    """How old verified evidence may be at the mint instant.

    Both bounds default to the consensus +2 h figure.  Zero is
    refused: header times are miner-claimed and blocks arrive about
    every ten minutes, so a zero window is a minter that can never
    mint, dressed as strictness.
    """
    max_tip_age_seconds: int = MAX_TIP_SKEW_SECONDS
    max_tip_future_seconds: int = MAX_TIP_SKEW_SECONDS
    # Floors under the tracker's own policy, at the tracker's published
    # defaults: stricter trackers mint, weaker ones are refused whole.
    min_confirmations: int = 6
    max_funding_window_seconds: int = 6 * 3600

    def __post_init__(self):
        for name in ("max_tip_age_seconds", "max_tip_future_seconds",
                     "min_confirmations", "max_funding_window_seconds"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 1:
                raise MintRefused(f"{name} must be an integer >= 1")


class LiveMinter:
    """Book vault births into a token ledger, live funding or nothing.

    The ledger is the engine's ``TokenLedger`` (or anything with its
    ``activate_vault`` / ``vault_ids`` / ``vault_record`` surface);
    it is passed in, never constructed here, because its regimes --
    supply cap, stake coverage, issuance state -- are declared by
    whoever owns it, and a minter that quietly made its own ledger
    would be a minter that chose its own rules.
    """

    def __init__(self, ledger, policy=None):
        for method in ("activate_vault", "vault_ids", "vault_record"):
            if not callable(getattr(ledger, method, None)):
                raise MintRefused(
                    f"ledger has no {method}(); the minter books into "
                    "the engine's ledger, not into a lookalike")
        self._ledger = ledger
        self.policy = policy or MintPolicy()
        if not isinstance(self.policy, MintPolicy):
            raise MintRefused("policy must be a MintPolicy")

    # -- the one birth path -------------------------------------------------
    def mint(self, tracker, chain, mempool=None, *, observed_at,
             user_account, hp_account, coverage=None, oracle_set_id=None,
             mint_fee_bps=None):
        """Re-derive live from evidence, then book exactly that vault.

        ``coverage``, ``oracle_set_id`` and ``mint_fee_bps`` are the
        ledger's and the bridge's business and are forwarded
        untouched (the fee only when named, so the engine default
        stands where nobody negotiated another).  Everything the
        frozen plan already decided is derived, never accepted.
        Returns the ledger's vault record plus ``live_funding``, the
        serializable certificate of what was verified at the mint
        instant.
        """
        if not isinstance(tracker, ct.FundingTracker):
            raise MintRefused(
                "tracker must be a confirmation_tracking.FundingTracker; "
                "a verdict dictionary, a state string or a confirmation "
                "count is a claim, and claims do not mint")
        if not isinstance(observed_at, int) \
                or isinstance(observed_at, bool) or observed_at < 1:
            raise MintRefused("observed_at must be an integer >= 1")
        plan, terms = tracker.plan, tracker.plan.terms
        outpoint = f"{plan.txid_hex}:{fv.VAULT_VOUT}"

        # One outpoint, one birth -- asked of the ledger, before the
        # evidence is even read, so a spent nullifier cannot be
        # re-argued with a fresher chain.
        for vault_id in self._ledger.vault_ids():
            if self._ledger.vault_record(vault_id)["lock_proof_id"] \
                    == outpoint:
                raise MintRefused(
                    f"funding outpoint {outpoint} already birthed vault "
                    f"{vault_id!r}; one lock backs one supply, whatever "
                    "the second vault is called")

        if tracker.policy.required_confirmations \
                < self.policy.min_confirmations \
                or tracker.policy.confirm_within_seconds \
                > self.policy.max_funding_window_seconds:
            raise MintRefused(
                f"tracker policy is weaker than the mint floor "
                f"({tracker.policy.required_confirmations} confirmations, "
                f"{tracker.policy.confirm_within_seconds}-second window, "
                f"against {self.policy.min_confirmations} and "
                f"{self.policy.max_funding_window_seconds}); a caller "
                "who builds the gate does not get to lower it")

        if observed_at >= terms.maturity:
            raise MintRefused(
                f"observed_at {observed_at} is at or after maturity "
                f"{terms.maturity}; a vault whose seven days are over "
                "is a settlement or a refund, not backing for new supply")

        # The gate, at the mint instant, on evidence re-derived here:
        # observe() first, so no cached live survives a reorg, a
        # spend or an expiry the new evidence shows; require_live()
        # second, so every other state is the tracker's refusal.
        try:
            tracker.observe(chain, mempool, observed_at=observed_at)
            verdict = tracker.require_live()
        except ct.TrackingError as exc:
            raise MintRefused(str(exc)) from exc

        # Cross-check the verdict against the frozen plan.  The
        # tracker derives all of this itself; a minter that did not
        # look would be trusting the one object it exists to check.
        if verdict.get("state") != ct.LIVE \
                or verdict.get("txid") != plan.txid_hex \
                or verdict.get("vault_sats") != terms.vault_sats \
                or verdict.get("confirmations", 0) \
                < tracker.policy.required_confirmations:
            raise MintRefused(
                "live verdict does not name this frozen transaction, "
                "its exact vault output and the required depth; "
                "refused whole")

        # Freshness, from the tip header the tracker just verified
        # (linkage, work, merkle): its time is bytes 68..72, read
        # here rather than claimed in any summary.
        if not chain.blocks:
            raise MintRefused("live with no blocks is not a chain")
        tip_time = int.from_bytes(bytes(chain.blocks[-1].header)[68:72],
                                  "little")
        if observed_at - tip_time > self.policy.max_tip_age_seconds:
            raise MintRefused(
                f"verified tip is {observed_at - tip_time} seconds old "
                f"at the mint instant, past the "
                f"{self.policy.max_tip_age_seconds}-second policy; real "
                "headers from hours ago cannot see the reorg, spend or "
                "refund that followed them")
        if tip_time - observed_at > self.policy.max_tip_future_seconds:
            raise MintRefused(
                f"verified tip claims to be {tip_time - observed_at} "
                "seconds in the future, past the consensus slack the "
                "policy allows; a clock that far off mints nothing")

        extra = {} if mint_fee_bps is None else {"mint_fee_bps": mint_fee_bps}
        booked = self._ledger.activate_vault(
            terms.vault_id.hex(), user_account, hp_account,
            terms.mint_cents, outpoint,
            stability_bps_annual=fv.STABILITY_FEE_BPS_ANNUAL,
            stability_cycle_days=fv.BUFFER_DAYS,
            coverage=coverage, oracle_set_id=oracle_set_id, **extra)

        booked = dict(booked)
        booked["live_funding"] = {
            "label": "labelled emulation; operator-node evidence, "
                     "no mainnet, no real funds",
            "outpoint": outpoint,
            "txid": plan.txid_hex,
            "vault_id": terms.vault_id.hex(),
            "terms_hash": terms.terms_hash.hex(),
            "mint_cents": terms.mint_cents,
            "collateral_sats_per_side": terms.collateral_sats,
            "buffer_sats": terms.buffer_sats,
            "vault_sats": terms.vault_sats,
            "confirmations": verdict["confirmations"],
            "required_confirmations": verdict["required_confirmations"],
            "block_height": verdict["block_height"],
            "block_hash": verdict["block_hash"],
            "block_time": verdict["block_time"],
            "tip_height": verdict["tip_height"],
            "tip_hash": verdict["tip_hash"],
            "tip_time": tip_time,
            "funding_deadline": verdict["deadline"],
            "maturity": terms.maturity,
            "observed_at": observed_at,
            "user_pubkey": bytes(terms.user_pubkey).hex(),
            "hp_pubkey": bytes(terms.hp_pubkey).hex(),
            "user_account": user_account,
            "hp_account": hp_account,
            "alarms": list(verdict.get("alarms", ())),
        }
        return booked

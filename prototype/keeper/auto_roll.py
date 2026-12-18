"""Auto-roll keeper decision engine for Satoshi Dollar (SATD), Phase 2 slice.

Pure, deterministic, standard-library-only decision function implementing the
rules already specified in ``DLC_ORACLE_SPEC.md``:

* Section 2 -- vault lifecycle: only an ``ACTIVE`` vault can roll or settle.
* Section 5.3 -- attestation types, price domains, and freshness: the TWAP
  window must end no more than 10 minutes (600 seconds) before signing /
  verification. Non-``default`` attestations are valid only inside the DLC
  range ``[0.5 * P0, 2.0 * P0]`` (integer floor ``(P0 + 1) // 2`` cents);
  a ``default`` attestation must attest strictly below that floor and
  authorizes the insurance-fund draw, never a CET.
* Section 5.4 -- circuit breaker: a >20% hourly TWAP move pauses *minting*
  for one hour and raises the settlement threshold from 5-of-7 to 6-of-7.
  It does not block settlement or roll of an existing vault, so this engine
  never returns a breaker pause in place of a due roll/settlement; it only
  reports ``minting_paused`` / ``required_oracle_threshold`` alongside the
  action, and returns ``PAUSED_BREAKER`` when nothing else is due.
* Section 6.1 -- triggers: maturity (``now >= maturity_at``) and the early
  roll trigger ``|P / P0 - 1| >= 0.30`` on a ``roll_check`` or ``settlement``
  attestation. The maturity exit needs a ``maturity`` attestation.
* Section 6.3 -- auto-roll authorization: with a standing authorization the
  keeper rolls; without it an early trigger waits for a fresh user
  signature, and a vault that hits maturity settles instead of rolling.
  Auto-roll never changes ``M``, the fee schedule, or the oracle set.

Deliberately undecided here (open questions, not this module's to settle):
the roll fee (spec section 11.7 -- free vs mint-only vs mint+redeem, and who
pays), the rollup choice, and whether BULL2 is tradable. This engine charges
no fee and assumes no rollup; it only decides *whether* to roll/settle/wait.

Scope limits: signature verification (FROST aggregate, outcome attestation),
CET construction/broadcast, HP top-up, and the section 7 fund draw are other
components' jobs. A ``default`` attestation is routed to default handling
(``ROUTE_TO_DEFAULT``); the keeper never settles a gap crash itself, and a
vault must never settle a price outside the DLC range (invariant I3).
User redemption is likewise out of scope: there is no redeem-instruction
input, so a ``settlement`` attestation with no trigger due is a no-op here.

All money/price inputs are integer USD cents; all timestamps are Unix
seconds. The +/-30% trigger uses integer cross-multiplication
(``|P - P0| * 10 >= 3 * P0``), so exactly +/-30% fires and one cent inside
does not, with no floating-point boundary error.

Signet/test design only: nothing here touches mainnet, real funds, or a
token.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = [
    "Action",
    "Attestation",
    "BreakerState",
    "Decision",
    "Trigger",
    "VaultState",
    "decide",
    "roll_trigger_fires",
    "FRESHNESS_BOUND_SECONDS",
    "VAULT_STATES",
    "ATTESTATION_TYPES",
]

#: Spec section 5.3: TWAP window ends no more than 10 minutes before signing.
FRESHNESS_BOUND_SECONDS = 600

#: Spec section 2: the complete vault lifecycle.
VAULT_STATES = frozenset(
    {
        "PROPOSED",
        "FUNDED",
        "ACTIVE",
        "SETTLING",
        "ROLLING",
        "SETTLED",
        "CANCELLED",
        "DEFAULTED",
    }
)

#: Spec section 5.3 attestation types.
ATTESTATION_TYPES = frozenset({"settlement", "roll_check", "maturity", "default"})

_NORMAL_THRESHOLD = 5  # 5-of-7 (spec section 5.1)
_BREAKER_THRESHOLD = 6  # 6-of-7 under the circuit breaker (spec section 5.4)


class Action(str, Enum):
    """What the keeper should do next."""

    NOOP = "NOOP"
    ROLL = "ROLL"
    SETTLE_AT_MATURITY = "SETTLE_AT_MATURITY"
    PAUSED_BREAKER = "PAUSED_BREAKER"
    ROUTE_TO_DEFAULT = "ROUTE_TO_DEFAULT"
    REJECT = "REJECT"


class Trigger(str, Enum):
    """Settlement trigger labels from spec section 6.1."""

    MATURITY = "maturity"
    ROLL_TRIGGER = "roll_trigger"


@dataclass(frozen=True)
class VaultState:
    """Plain-data snapshot of one vault (spec sections 2, 3, 6.3)."""

    state: str
    m_cents: int  # M: SATD minted against the vault, USD cents
    p0_cents: int  # P0: entry price, USD cents per BTC
    maturity_at: int  # Unix seconds; created_at + 604800 (7 days)
    auto_roll_authorized: bool  # standing authorization (spec section 6.3)


@dataclass(frozen=True)
class Attestation:
    """Plain-data oracle attestation summary (spec section 5.3).

    Signature verification happens elsewhere; this engine judges type,
    price domain, and freshness of an attestation already presented to it.
    ``twap_end`` is the end of the 1-hour TWAP window (Unix seconds), the
    timestamp the section 5.3 freshness bound applies to.
    """

    attestation_type: str
    price_usd_cents: int
    twap_end: int


@dataclass(frozen=True)
class BreakerState:
    """Circuit-breaker state (spec section 5.4).

    ``active`` means minting is paused and settlement needs 6-of-7.
    ``paused_until`` (Unix seconds), when given, is when the one-hour mint
    pause lapses; at/after it the breaker is treated as expired.
    """

    active: bool = False
    paused_until: int | None = None


@dataclass(frozen=True)
class Decision:
    """Explicit keeper decision.

    ``minting_paused`` and ``required_oracle_threshold`` always reflect the
    breaker state, including on ``ROLL``/``SETTLE_AT_MATURITY``: the breaker
    pauses new mints and raises the threshold, it never blocks an exit.
    ``p0_new_cents``/``m_cents`` are set on ``ROLL`` (``P0_new = P1``,
    ``M`` unchanged per sections 6.1/6.3). ``route`` names the component a
    non-keeper path belongs to (e.g. ``"default_handling"``).
    """

    action: Action
    reason: str
    trigger: Trigger | None = None
    minting_paused: bool = False
    required_oracle_threshold: int = _NORMAL_THRESHOLD
    p0_new_cents: int | None = None
    m_cents: int | None = None
    route: str | None = None
    detail: str = ""


def _is_int(value: object) -> bool:
    # bool is a subclass of int; True is not a price or a timestamp.
    # Magnitude ceiling: every sat, cent, timestamp and index here
    # fits far inside 128 bits.  An unbounded caller integer is not
    # a bigger refusal, it is a crash -- formatting 10**5000 into a
    # refusal detail raised ValueError (the 4,300-digit conversion
    # limit) instead of refusing by name, and arithmetic on
    # million-bit values is caller-priced work.
    return (isinstance(value, int) and not isinstance(value, bool)
            and value.bit_length() <= 128)


def roll_trigger_fires(p0_cents: int, price_cents: int) -> bool:
    """Early-roll trigger ``|P / P0 - 1| >= 0.30`` in integer cents.

    Cross-multiplied (``|P - P0| * 10 >= 3 * P0``) so the boundary is exact
    for any integer ``P0``, including odd-cent entry prices.
    """
    return abs(price_cents - p0_cents) * 10 >= 3 * p0_cents


def decide(
    vault: VaultState,
    attestation: Attestation,
    now: int,
    breaker: BreakerState | None = None,
) -> Decision:
    """Decide the keeper's next action for one vault. Pure and deterministic.

    Decision order (first match wins): malformed inputs, non-ACTIVE vault,
    attestation type/freshness/price-domain validity, default routing,
    maturity, early-roll trigger, otherwise no-op (or breaker mint pause).
    """
    if breaker is None:
        breaker = BreakerState()

    # --- Breaker state (validated early so every Decision can report it). ---
    breaker_error = _breaker_error(breaker, now)
    breaker_active = breaker_error is None and _breaker_active(breaker, now)
    minting_paused = breaker_active
    threshold = _BREAKER_THRESHOLD if breaker_active else _NORMAL_THRESHOLD

    def make(action: Action, reason: str, **kwargs: object) -> Decision:
        return Decision(
            action=action,
            reason=reason,
            minting_paused=minting_paused,
            required_oracle_threshold=threshold,
            **kwargs,  # type: ignore[arg-type]
        )

    def reject(reason: str, detail: str = "", **kwargs: object) -> Decision:
        return make(Action.REJECT, reason, detail=detail, **kwargs)

    # --- Malformed plain-data inputs. ---
    if not _is_int(now) or now < 0:
        return reject("malformed_now", "now must be a non-negative integer (Unix seconds).")
    if breaker_error is not None:
        return reject("malformed_breaker_state", breaker_error)
    if not isinstance(vault.state, str) or vault.state not in VAULT_STATES:
        return reject("unknown_vault_state", f"state must be one of {sorted(VAULT_STATES)}.")
    if not _is_int(vault.m_cents) or vault.m_cents <= 0:
        return reject("malformed_m", "M must be a positive integer (USD cents).")
    if not _is_int(vault.p0_cents) or vault.p0_cents <= 0:
        return reject("malformed_p0", "P0 must be a positive integer (USD cents).")
    if not _is_int(vault.maturity_at) or vault.maturity_at < 0:
        return reject("malformed_maturity_at", "maturity_at must be a non-negative integer.")
    if not isinstance(vault.auto_roll_authorized, bool):
        return reject(
            "malformed_auto_roll_authorized",
            "auto-roll authorization must be a boolean standing instruction.",
        )

    # --- Section 2: only an ACTIVE vault can roll or settle. ---
    if vault.state != "ACTIVE":
        return reject(
            "vault_not_active",
            f"vault is {vault.state}; only ACTIVE vaults roll or settle (spec section 2).",
        )

    # --- Attestation shape, type, and freshness (section 5.3). ---
    if (
        not isinstance(attestation.attestation_type, str)
        or attestation.attestation_type not in ATTESTATION_TYPES
    ):
        return reject(
            "unknown_attestation_type",
            f"attestation_type must be one of {sorted(ATTESTATION_TYPES)} (spec section 5.3).",
        )
    if not _is_int(attestation.price_usd_cents) or attestation.price_usd_cents <= 0:
        return reject(
            "malformed_price", "price_usd_cents must be a positive integer (USD cents)."
        )
    if not _is_int(attestation.twap_end) or attestation.twap_end < 0:
        return reject("malformed_twap_end", "twap_end must be a non-negative integer.")
    age = now - attestation.twap_end
    if age < 0:
        return reject(
            "future_attestation",
            "TWAP window ends in the future; freshness cannot be established (section 5.3).",
        )
    if age > FRESHNESS_BOUND_SECONDS:
        return reject(
            "stale_attestation",
            f"TWAP ended {age}s ago; bound is {FRESHNESS_BOUND_SECONDS}s (section 5.3).",
        )

    # --- Price domains (sections 5.3, 5.4; invariant I3). ---
    # Integer floor is the CET grid's step-0 price, (P0 + 1) // 2: at an
    # odd-cent P0 the cent P0 // 2 is strictly below 0.5 * P0, has no CET,
    # and belongs to the default domain.
    floor_cents = (vault.p0_cents + 1) // 2
    cap_cents = 2 * vault.p0_cents
    price = attestation.price_usd_cents

    if attestation.attestation_type == "default":
        if price >= floor_cents:
            return reject(
                "default_price_not_below_floor",
                "a default attestation must attest strictly below 0.5 * P0 "
                "(section 5.3); the price domains are disjoint.",
                route="default_handling",
            )
        return make(
            Action.ROUTE_TO_DEFAULT,
            "gap_crash_below_floor",
            route="default_handling",
            detail=(
                "valid default attestation below the DLC floor: route to "
                "section 7 default handling (insurance-fund draw). The keeper "
                "never settles a gap crash and no CET exists below the floor."
            ),
        )

    if price < floor_cents:
        return reject(
            "price_below_floor_requires_default_attestation",
            "non-default attestation below 0.5 * P0 is invalid and must never "
            "settle (sections 5.3/5.4, invariant I3); a default attestation "
            "routes this vault to section 7 default handling.",
            route="default_handling",
        )
    if price > cap_cents:
        return reject(
            "price_above_cap",
            "attested price above 2.0 * P0 is outside the DLC range; no CET "
            "exists there and the vault must not settle it (sections 5.3/5.4, "
            "invariant I3).",
        )

    at_maturity = now >= vault.maturity_at
    trigger_fires = roll_trigger_fires(vault.p0_cents, price)

    # --- Type must match the exit (section 6.1). ---
    if attestation.attestation_type == "maturity":
        if not at_maturity:
            return reject(
                "premature_maturity_attestation",
                "maturity attestation before maturity_at; the maturity exit "
                "is not due (section 6.1). Request a roll_check instead.",
            )
        if vault.auto_roll_authorized:
            return make(
                Action.ROLL,
                "maturity_with_auto_roll_authorization",
                trigger=Trigger.MATURITY,
                p0_new_cents=price,
                m_cents=vault.m_cents,
                detail="roll at maturity: P0_new = P1, M unchanged (sections 6.1/6.3).",
            )
        return make(
            Action.SETTLE_AT_MATURITY,
            "maturity_without_auto_roll_authorization",
            trigger=Trigger.MATURITY,
            detail=(
                "no standing auto-roll authorization: settle at maturity and "
                "pay the user out; re-minting is the user's next step (section 6.3)."
            ),
        )

    # roll_check / settlement attestations: early-roll trigger (section 6.1).
    if trigger_fires:
        if vault.auto_roll_authorized:
            return make(
                Action.ROLL,
                "roll_trigger_with_auto_roll_authorization",
                trigger=Trigger.ROLL_TRIGGER,
                p0_new_cents=price,
                m_cents=vault.m_cents,
                detail="|P / P0 - 1| >= 0.30: roll immediately, P0_new = P1, M unchanged.",
            )
        if at_maturity:
            # Maturity without authorization settles, but the maturity exit
            # needs a maturity attestation; this attestation cannot book it.
            return make(
                Action.NOOP,
                "maturity_without_authorization_requires_maturity_attestation",
                trigger=Trigger.MATURITY,
                detail=(
                    "vault is at maturity without auto-roll authorization and "
                    "must settle, but settlement needs a maturity attestation "
                    "(section 6.1); request one. Do not roll without authorization."
                ),
            )
        return make(
            Action.NOOP,
            "roll_trigger_without_auto_roll_authorization",
            trigger=Trigger.ROLL_TRIGGER,
            detail=(
                "|P / P0 - 1| >= 0.30 but no standing authorization: wait for "
                "a fresh user signature; the keeper must not roll (section 6.3)."
            ),
        )

    if at_maturity:
        return make(
            Action.NOOP,
            "maturity_requires_maturity_attestation",
            trigger=Trigger.MATURITY,
            detail=(
                "vault is at maturity; the maturity roll/settle needs a "
                "maturity attestation (section 6.1). Request one."
            ),
        )

    # Nothing due. The breaker, if active, pauses minting only (section 5.4).
    if breaker_active:
        return make(
            Action.PAUSED_BREAKER,
            "circuit_breaker_minting_paused",
            detail=(
                "no roll/settle due; circuit breaker pauses minting for one "
                "hour and settlement requires 6-of-7 (section 5.4). Existing "
                "vault exits are not blocked."
            ),
        )
    return make(
        Action.NOOP,
        "no_trigger_due",
        detail="inside the +/-30% band and before maturity; keep checking hourly.",
    )


def _breaker_error(breaker: BreakerState, now: int) -> str | None:
    if not isinstance(breaker.active, bool):
        return "breaker active flag must be a boolean."
    if breaker.paused_until is not None:
        if not _is_int(breaker.paused_until) or breaker.paused_until < 0:
            return "breaker paused_until must be a non-negative integer or None."
        if (
            not breaker.active
            and _is_int(now)
            and breaker.paused_until > now
        ):
            return "breaker is marked inactive but its mint pause runs into the future."
    return None


def _breaker_active(breaker: BreakerState, now: int) -> bool:
    if not breaker.active or not _is_int(now):
        return False
    if breaker.paused_until is not None and now >= breaker.paused_until:
        return False  # one-hour mint pause has lapsed (section 5.4)
    return True

"""Stress-TWAP selection engine for Satoshi Dollar (SATD), Phase 2 slice.

Pure, deterministic, standard-library-only decision function implementing
the oracle-lag decision in ``DECISIONS.md`` section 3 (candidate (a) of
whitepaper section 5.4 / ``DLC_ORACLE_SPEC.md`` section 11.6):

* Normally the attested price is the 1-hour TWAP.
* When the 1-hour move exceeds 20% (strictly greater; exactly +/-20% does
  not fire), the attested price is the TWAP of the last 15 minutes of the
  hour instead, cutting the TWAP-lag loss in a -30% crash hour from
  17.65% to 5.08% of peg (whitepaper section 5.4, verified in
  ``simulate.py``).

Two different 20% triggers live side by side here, and keeping them apart
is the point of this module. They share a threshold number and nothing
else:

1. **Window shortening (stress)** reads the *within-hour spot move*: the
   price at the start of the hour against the price at the end of the
   hour. A -30% crash hour ($90,000 -> $63,000) fires it immediately, so
   that hour attests the 15-minute TWAP ($66,375), not the 1-hour TWAP
   ($76,500). It changes *which price is attested*; it does not pause
   minting and does not change the signer threshold.
2. **Circuit breaker** (spec section 5.4, reading pinned in
   ``DECISIONS.md`` section 3) reads *hour-over-hour TWAP*: this hour's
   1-hour TWAP against the previous hour's 1-hour TWAP. It pauses minting
   for one hour and raises the settlement threshold from 5-of-7 to
   6-of-7; it does not change which price is attested, and it never
   blocks settlement or roll of an existing vault. The comparison always
   uses the plain 1-hour TWAPs, never the shortened attested price --
   comparing the $66,375 stress price against the previous $90,000 would
   fire the breaker in the first crash hour, which is not the pinned
   reading.

So a -30% crash hour from a flat $90,000 fires shortening at once but not
the breaker: the hour's 1-hour TWAP is $76,500, only -15% against the
previous hour's $90,000. The breaker fires at the *next* hourly check if
the move continues (second -30% hour: 1-hour TWAP $53,550 against
$76,500, -30%). The converse also happens: a slow drift can trip the
hour-over-hour breaker in an hour whose within-hour move never exceeds
20%, pausing minting while the attested price stays the 1-hour TWAP.

Phase 1 is unchanged and this module is not wired into signing: the v0.1
attestation still attests the plain 1-hour TWAP with
``twap_window_seconds`` fixed at 3600. The rule arrives with the Phase 2
threshold oracle, together with the attestation-format change it needs
(the signed window length, 3600 or 900, becomes part of what verifiers
check). Until then this engine only *selects*; each oracle computes both
TWAPs every hour, so the 15-minute TWAP is a required input even in a
normal hour -- a missing or invalid one fails closed (``ValueError``)
rather than silently falling back to the 1-hour TWAP in a stress hour,
which would reintroduce exactly the lag loss the decision removes.

All prices are integer USD cents. Both trigger comparisons use integer
cross-multiplication (``|end - start| * 5 > start`` for >20%), so exactly
+/-20% does not fire and one cent past it does, with no floating-point
boundary error. Inputs are not cross-checked against each other (a TWAP
outside the start/end range is legitimate when the intra-hour path
overshoots an endpoint); deriving the TWAPs from source samples, and
signing the selection, are other components' jobs.

Signet/test design only: nothing here touches mainnet, real funds, or a
token.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "StressTwapSelection",
    "select_attested_price",
    "stress_window_fires",
    "circuit_breaker_fires",
    "NORMAL_WINDOW_SECONDS",
    "STRESS_WINDOW_SECONDS",
    "NORMAL_REQUIRED_SIGNERS",
    "BREAKER_REQUIRED_SIGNERS",
]

#: Normal attestation window: the plain 1-hour TWAP (spec section 5.2).
NORMAL_WINDOW_SECONDS = 3600

#: Stress attestation window: TWAP of the last 15 minutes of the hour
#: (DECISIONS.md section 3). Phase 2 only; v0.1 signs 3600 always.
STRESS_WINDOW_SECONDS = 900

_NORMAL_REQUIRED_SIGNERS = 5  # 5-of-7 (spec section 5.1)
_BREAKER_REQUIRED_SIGNERS = 6  # 6-of-7 under the circuit breaker (section 5.4)

NORMAL_REQUIRED_SIGNERS = _NORMAL_REQUIRED_SIGNERS
BREAKER_REQUIRED_SIGNERS = _BREAKER_REQUIRED_SIGNERS


@dataclass(frozen=True)
class StressTwapSelection:
    """Which price the oracle set attests for one hour, and breaker state.

    ``window_seconds`` is the signed window length the Phase 2 attestation
    format must carry (3600 normal, 900 stress). ``stress`` (window
    shortening) and ``breaker_active`` (mint pause + 6-of-7) are
    independent: either can be true without the other.
    ``required_signers``/``minting_paused`` always reflect the breaker,
    never the stress flag.
    """

    attested_price_cents: int
    window_seconds: int
    stress: bool
    breaker_active: bool
    required_signers: int
    minting_paused: bool
    detail: str = ""


def _is_int(value: object) -> bool:
    # bool is a subclass of int; True is not a price.
    return isinstance(value, int) and not isinstance(value, bool)


def _require_positive_cents(name: str, value: int) -> int:
    if not _is_int(value) or value <= 0:
        raise ValueError(f"{name} must be a positive integer (USD cents).")
    return value


def stress_window_fires(hour_start_cents: int, hour_end_cents: int) -> bool:
    """Window-shortening trigger: within-hour spot move strictly over 20%.

    Cross-multiplied (``|end - start| * 5 > start``) so the boundary is
    exact for any integer start price: exactly +/-20% does not fire, one
    cent past it does. Assumes validated positive inputs (see
    ``select_attested_price``); the comparison itself is total.
    """
    return abs(hour_end_cents - hour_start_cents) * 5 > hour_start_cents


def circuit_breaker_fires(
    previous_hour_twap_cents: int, hour_twap_cents: int
) -> bool:
    """Circuit-breaker trigger: hour-over-hour 1-hour TWAP move over 20%.

    Same strict, cross-multiplied comparison as the stress trigger, but on
    consecutive 1-hour TWAPs -- never on the shortened attested price and
    never on the within-hour spot move (DECISIONS.md section 3). Assumes
    validated positive inputs.
    """
    return (
        abs(hour_twap_cents - previous_hour_twap_cents) * 5
        > previous_hour_twap_cents
    )


def select_attested_price(
    hour_start_cents: int,
    hour_end_cents: int,
    hour_twap_cents: int,
    quarter_hour_twap_cents: int,
    previous_hour_twap_cents: int,
) -> StressTwapSelection:
    """Select the attested price for one hour. Pure and deterministic.

    ``hour_start_cents``/``hour_end_cents`` are the spot prices at the
    window boundaries (the within-hour move the stress trigger reads);
    ``hour_twap_cents`` is the plain 1-hour TWAP; ``quarter_hour_twap_cents``
    is the TWAP of the last 15 minutes of the hour, required every hour
    because each oracle computes both; ``previous_hour_twap_cents`` is the
    previous hour's 1-hour TWAP (the breaker's reference).

    Fails closed: any input that is not a positive integer (zero,
    negative, bool, float, ``None``, ...) raises ``ValueError``. There is
    deliberately no fallback path that attests the 1-hour TWAP when the
    15-minute TWAP is missing -- in a stress hour that fallback would
    silently restore the lag loss this rule exists to remove.
    """
    hour_start_cents = _require_positive_cents(
        "hour_start_cents", hour_start_cents
    )
    hour_end_cents = _require_positive_cents("hour_end_cents", hour_end_cents)
    hour_twap_cents = _require_positive_cents("hour_twap_cents", hour_twap_cents)
    quarter_hour_twap_cents = _require_positive_cents(
        "quarter_hour_twap_cents", quarter_hour_twap_cents
    )
    previous_hour_twap_cents = _require_positive_cents(
        "previous_hour_twap_cents", previous_hour_twap_cents
    )

    stress = stress_window_fires(hour_start_cents, hour_end_cents)
    # Breaker reads 1-hour TWAPs only, even when stress shortens the
    # attested window (see module docstring).
    breaker_active = circuit_breaker_fires(
        previous_hour_twap_cents, hour_twap_cents
    )

    if stress:
        attested_price_cents = quarter_hour_twap_cents
        window_seconds = STRESS_WINDOW_SECONDS
        detail = (
            "within-hour move exceeds 20%: attest the 15-minute TWAP "
            "(DECISIONS.md section 3)."
        )
    else:
        attested_price_cents = hour_twap_cents
        window_seconds = NORMAL_WINDOW_SECONDS
        detail = "within-hour move within 20%: attest the 1-hour TWAP."
    if breaker_active:
        detail += (
            " Hour-over-hour TWAP move exceeds 20%: circuit breaker pauses "
            "minting and settlement requires 6-of-7 (spec section 5.4)."
        )

    return StressTwapSelection(
        attested_price_cents=attested_price_cents,
        window_seconds=window_seconds,
        stress=stress,
        breaker_active=breaker_active,
        required_signers=(
            _BREAKER_REQUIRED_SIGNERS if breaker_active else _NORMAL_REQUIRED_SIGNERS
        ),
        minting_paused=breaker_active,
        detail=detail,
    )

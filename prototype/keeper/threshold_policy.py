"""Threshold-tier attestation policy for Satoshi Dollar (SATD), Phase 2 slice.

Pure, deterministic, standard-library-only validation of a Phase 2
attestation (format v2, ``DLC_ORACLE_SPEC.md`` section 5.3) against the
state that decides which signer threshold policy requires: circuit-breaker
state (section 5.4), vault maturity, and whether an oracle quorum signed
within 24 hours after maturity (section 5.5 fallback).

Why tiers exist. A FROST aggregate signature verifies under one group key
and reveals nothing about how many signers produced it: with a single
group key, nobody can prove an attestation met 5-of-7 rather than 4-of-7,
or 6-of-7 rather than 5-of-7, so the keeper could report a required
threshold that nothing could verify and the 4-of-7 fallback was
unenforceable. The Phase 2 design therefore gives each threshold tier its
own FROST group key from a separate DKG -- normal 5-of-7, stress 6-of-7,
fallback 4-of-7 -- and the vault terms pin all three tier public keys via
the ``oracle_set_id`` commitment. Each tier has its own pre-signed CET
grid (3 x 301 CETs) and its own outcome nonce announcement; an outcome
nonce is never reused across tiers. The tier of an attestation is proven
by *which group key verifies its signature*, never by a claimed signer
count: format v2 carries no trusted ``signer_count`` field, and this
module rejects one if present.

This module does no signature verification. It judges schema and policy
and returns, in the verdict, which tier's key must verify the signature
(``tier`` / ``cet_grid_tier``); the caller verifies the FROST aggregate
under exactly that tier's pinned public key and rejects on mismatch. It
also does not check that ``oracle_set_id`` / ``vault_id`` match a
particular vault's terms, nor the price domain against ``P0`` (section
5.3 / invariant I3, judged by ``auto_roll.py`` and the rollup): those
need vault terms this module deliberately does not take. Acceptance here
means "policy-conformant; verify under this tier key", not "settled".

Honest enforceability limit (spec section 5.1). The fallback tier is
cryptographically time-locked: fallback-grid CETs carry
``nLockTime = maturity_at + 72h``, so they cannot confirm early even if
four oracles collude. The stress tier is not symmetric: the normal 5-of-7
grid exists for every funded vault, so five colluding oracles could still
confirm a normal-grid CET on L1 during a circuit breaker. The breaker
cannot raise the L1 threshold of an already-funded vault; requiring the
stress tier is a booking/policy rule for honest operation, whose hard
effects are the mint pause and rollup booking rejection plus audit
evidence. This module enforces that booking rule; it cannot make the
normal grid unspendable.

Scope note on minting: this module judges attestations, and minting
produces no attestation of the types judged here. "Fallback never mints"
and "breaker pauses minting" are therefore enforced by the mint path
(which must never accept the fallback tier and must honor the pause),
not by anything in this file. Likewise a ``default`` attestation never
unlocks a CET (it authorizes the section 7 fund draw), so its
``cet_grid_tier`` is always ``None``.

Window rule (``DECISIONS.md`` section 3, read literally): the signed
900-second stress TWAP is allowed only for ``settlement`` and
``roll_check`` attestations. ``maturity`` and ``default`` stay at 3600
seconds. Whether a maturity exit during a stress hour should also get
the shortened window is an open note (spec sections 5.3/11.6), not
silently extended here.

Phase 1 is unchanged: v1 attestations (fixed 3600-second window,
``"fallback": true`` marking) belong to the Phase 1 service and are
rejected by this v2 validator. This module is not wired into Phase 1
signing.

All timestamps are Unix seconds; prices are integer USD cents. Every
malformed input fails closed with a named reason; nothing is coerced
(bool is not int, ids are 64-hex, unknown fields are rejected).

Signet/test design only: nothing here touches mainnet, real funds, or a
token.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "Verdict",
    "validate_attestation_v2",
    "fallback_unlock_time",
    "fallback_is_open",
    "required_threshold",
    "TIER_THRESHOLDS",
    "ORACLE_COUNT",
    "KNOWN_SOURCES",
    "ATTESTATION_TYPES",
    "FRESHNESS_BOUND_SECONDS",
    "NORMAL_WINDOW_SECONDS",
    "STRESS_WINDOW_SECONDS",
    "FALLBACK_QUORUM_WAIT_SECONDS",
    "FALLBACK_TIMELOCK_SECONDS",
    "FALLBACK_DELAY_SECONDS",
]

#: Signer threshold per tier (spec sections 5.1, 5.4, 5.5). Each tier is
#: its own FROST group key; the tier is proven by which key verifies.
TIER_THRESHOLDS = {"normal": 5, "stress": 6, "fallback": 4}

#: Oracle set size: every tier is t-of-7 (spec section 5.1).
ORACLE_COUNT = 7

#: The four price sources (spec section 5.2); at least 3 distinct required.
KNOWN_SOURCES = frozenset({"binance", "coinbase", "kraken", "bitstamp"})

#: Spec section 5.3 attestation types.
ATTESTATION_TYPES = frozenset({"settlement", "roll_check", "maturity", "default"})

#: Spec section 5.3: TWAP window ends no more than 10 minutes before signing.
FRESHNESS_BOUND_SECONDS = 600

#: Signed TWAP window lengths in v2 (DECISIONS.md section 3).
NORMAL_WINDOW_SECONDS = 3600
STRESS_WINDOW_SECONDS = 900

#: Section 5.5: quorum wait after maturity, then the fallback timelock.
FALLBACK_QUORUM_WAIT_SECONDS = 24 * 3600
FALLBACK_TIMELOCK_SECONDS = 48 * 3600
FALLBACK_DELAY_SECONDS = FALLBACK_QUORUM_WAIT_SECONDS + FALLBACK_TIMELOCK_SECONDS

# Exact v2 field set (spec section 5.3). Strict schema: anything else --
# including a v1 "fallback" boolean or a claimed "signer_count" -- rejects.
_V2_FIELDS = frozenset(
    {
        "version",
        "oracle_set_id",
        "vault_id",
        "attestation_type",
        "threshold_tier",
        "price_usd_cents",
        "twap_window_seconds",
        "twap_start",
        "twap_end",
        "sources",
        "signature",
    }
)

_HEX = frozenset("0123456789abcdefABCDEF")

# Types allowed the 900-second stress window (DECISIONS.md section 3).
_STRESS_WINDOW_TYPES = frozenset({"settlement", "roll_check"})


@dataclass(frozen=True)
class Verdict:
    """Policy verdict on one v2 attestation.

    ``tier`` is the attestation's declared ``threshold_tier`` when it
    parsed as a known tier, else ``None``; on acceptance it names the
    tier group key the caller must verify the signature under.
    ``required_threshold`` is the minimum signer threshold policy
    requires in the current state (6 under the breaker, 5 otherwise, 4
    for an accepted fallback settlement); it is ``None`` only when the
    breaker input itself was malformed. An accepted stress attestation
    outside a breaker therefore reports ``required_threshold == 5`` with
    tier threshold 6 -- stronger than required, never stranded.
    ``cet_grid_tier`` is the tier whose pre-signed CET grid an accepted
    attestation can unlock; ``None`` on rejection and always for
    ``default`` (fund draw, never a CET).
    """

    accepted: bool
    reason: str
    tier: str | None = None
    required_threshold: int | None = None
    cet_grid_tier: str | None = None
    detail: str = ""


def _is_int(value: object) -> bool:
    # bool is a subclass of int; True is not a price or a timestamp.
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in _HEX for char in value)
    )


def required_threshold(breaker_active: bool) -> int:
    """Minimum signer threshold policy requires (spec sections 5.1/5.4).

    6-of-7 while the circuit breaker is active, 5-of-7 otherwise. The
    fallback tier's 4-of-7 is an exception gated by section 5.5, not a
    state this helper reports. Fails closed on a non-boolean input.
    """
    if not isinstance(breaker_active, bool):
        raise ValueError("breaker_active must be a boolean.")
    return TIER_THRESHOLDS["stress"] if breaker_active else TIER_THRESHOLDS["normal"]


def fallback_unlock_time(maturity_at: int) -> int:
    """When the fallback tier can open: ``maturity_at + 72h`` (section 5.5).

    24-hour quorum wait plus 48-hour timelock. Fallback-grid CETs carry
    this instant as ``nLockTime``, so the tier cannot confirm on L1
    before it even if four oracles collude. Fails closed on malformed
    input.
    """
    if not _is_int(maturity_at) or maturity_at < 0:
        raise ValueError("maturity_at must be a non-negative integer (Unix seconds).")
    return maturity_at + FALLBACK_DELAY_SECONDS


def fallback_is_open(
    maturity_at: int, quorum_reached_within_24h: bool, now: int
) -> bool:
    """Whether the section 5.5 fallback tier is open at ``now``.

    Open iff ``now >= maturity_at + 72h`` and no quorum signed within
    24 hours after maturity. If a quorum did sign in that window the
    fallback never opens for the vault. Fails closed on malformed input.
    """
    if not isinstance(quorum_reached_within_24h, bool):
        raise ValueError("quorum_reached_within_24h must be a boolean.")
    if not _is_int(now) or now < 0:
        raise ValueError("now must be a non-negative integer (Unix seconds).")
    if quorum_reached_within_24h:
        return False
    return now >= fallback_unlock_time(maturity_at)


def validate_attestation_v2(
    attestation: object,
    *,
    breaker_active: bool,
    maturity_at: int,
    quorum_reached_within_24h: bool,
    now: int,
) -> Verdict:
    """Validate one v2 attestation dict against threshold policy.

    Pure and deterministic; the input dict is never mutated. Decision
    order (first match wins): malformed state inputs, malformed schema
    (strict field set, types, window span, freshness, sources), then
    tier/state policy:

    * Breaker active: ``settlement`` / ``roll_check`` / ``maturity`` /
      ``default`` require the stress tier; normal is rejected. Fallback
      is accepted only when open (section 5.5) and only for settlement.
    * Breaker inactive: normal or stress accepted (stress is stronger
      and must never strand a vault); fallback only when open.
    * Fallback tier: settlement only, 3600-second window only, never
      ``roll_check`` / ``maturity`` / ``default`` (and never mint --
      minting is judged by the mint path, see module docstring).
    * ``default`` is never fallback tier and never unlocks a CET grid.
    """
    # --- State inputs (validated first; fail closed). ---
    state_required = (
        required_threshold(breaker_active)
        if isinstance(breaker_active, bool)
        else None
    )

    def reject(
        reason: str, detail: str = "", tier: str | None = None
    ) -> Verdict:
        return Verdict(
            accepted=False,
            reason=reason,
            tier=tier,
            required_threshold=state_required,
            cet_grid_tier=None,
            detail=detail,
        )

    if not _is_int(now) or now < 0:
        return reject("malformed_now", "now must be a non-negative integer (Unix seconds).")
    if not isinstance(breaker_active, bool):
        return reject("malformed_breaker_active", "breaker_active must be a boolean.")
    if not _is_int(maturity_at) or maturity_at < 0:
        return reject(
            "malformed_maturity_at", "maturity_at must be a non-negative integer."
        )
    if not isinstance(quorum_reached_within_24h, bool):
        return reject(
            "malformed_quorum_reached_within_24h",
            "quorum_reached_within_24h must be a boolean.",
        )

    # --- Schema: exact field set, with named reasons for the two fields
    # v2 deliberately removes/refuses before the generic unknown check. ---
    if not isinstance(attestation, dict):
        return reject("malformed_attestation", "attestation must be a JSON object (dict).")
    if not all(isinstance(key, str) for key in attestation):
        # JSON object keys are strings; anything else is malformed.
        # Refuse before the sorted() unknown-field check below, which
        # raised TypeError comparing mixed-type keys (e.g. {1: ..,
        # "x": ..}) instead of failing closed with a named reason.
        return reject(
            "malformed_attestation",
            "attestation field names must be strings.",
        )
    if "signer_count" in attestation:
        return reject(
            "signer_count_not_trusted",
            "v2 carries no signer_count: the tier is proven by which tier "
            "group key verifies the signature, never by a claimed count "
            "(spec section 5.1).",
        )
    if "fallback" in attestation:
        return reject(
            "fallback_field_removed_in_v2",
            "the v1 \"fallback\" boolean is removed in v2; "
            "threshold_tier carries it (spec section 5.3).",
        )
    unknown = sorted(set(attestation) - _V2_FIELDS)
    if unknown:
        return reject(
            "unknown_field",
            f"unknown v2 field(s) {unknown}; strict schema (spec section 5.3).",
        )
    missing = sorted(_V2_FIELDS - set(attestation))
    if missing:
        return reject("missing_field", f"missing v2 field(s) {missing}.")

    version = attestation["version"]
    if not _is_int(version) or version != 2:
        return reject(
            "unsupported_version",
            "this validator judges v2 only; v1 is the Phase 1 format and "
            "is unchanged (spec section 5.3).",
        )
    if not _is_hex(attestation["oracle_set_id"], 64):
        return reject("malformed_oracle_set_id", "oracle_set_id must be 64 hex chars.")
    if not _is_hex(attestation["vault_id"], 64):
        return reject("malformed_vault_id", "vault_id must be 64 hex chars.")

    attestation_type = attestation["attestation_type"]
    if not isinstance(attestation_type, str) or attestation_type not in ATTESTATION_TYPES:
        return reject(
            "unknown_attestation_type",
            f"attestation_type must be one of {sorted(ATTESTATION_TYPES)} (spec section 5.3).",
        )
    tier = attestation["threshold_tier"]
    if not isinstance(tier, str) or tier not in TIER_THRESHOLDS:
        return reject(
            "unknown_threshold_tier",
            f"threshold_tier must be one of {sorted(TIER_THRESHOLDS)} (spec section 5.1).",
        )

    price = attestation["price_usd_cents"]
    if not _is_int(price) or price <= 0:
        return reject(
            "malformed_price",
            "price_usd_cents must be a positive integer (USD cents).",
            tier=tier,
        )

    window = attestation["twap_window_seconds"]
    if not _is_int(window) or window not in (NORMAL_WINDOW_SECONDS, STRESS_WINDOW_SECONDS):
        return reject(
            "malformed_twap_window_seconds",
            "twap_window_seconds must be 3600 or 900 (DECISIONS.md section 3).",
            tier=tier,
        )
    if window == STRESS_WINDOW_SECONDS and attestation_type not in _STRESS_WINDOW_TYPES:
        return reject(
            "stress_window_not_allowed_for_type",
            "the 900-second stress window is allowed only for settlement "
            "and roll_check; maturity and default stay at 3600 "
            "(DECISIONS.md section 3).",
            tier=tier,
        )

    twap_start = attestation["twap_start"]
    twap_end = attestation["twap_end"]
    if not _is_int(twap_start) or twap_start < 0:
        return reject("malformed_twap_start", "twap_start must be a non-negative integer.", tier=tier)
    if not _is_int(twap_end) or twap_end < 0:
        return reject("malformed_twap_end", "twap_end must be a non-negative integer.", tier=tier)
    if twap_end - twap_start != window:
        return reject(
            "window_span_mismatch",
            f"twap_end - twap_start must equal the declared {window}s window.",
            tier=tier,
        )
    age = now - twap_end
    if age < 0:
        return reject(
            "future_attestation",
            "TWAP window ends in the future; freshness cannot be established (section 5.3).",
            tier=tier,
        )
    if age > FRESHNESS_BOUND_SECONDS:
        return reject(
            "stale_attestation",
            f"TWAP ended {age}s ago; bound is {FRESHNESS_BOUND_SECONDS}s (section 5.3).",
            tier=tier,
        )

    sources = attestation["sources"]
    if not isinstance(sources, list) or not all(
        isinstance(source, str) for source in sources
    ):
        return reject(
            "malformed_sources", "sources must be a list of source names.", tier=tier
        )
    if len(set(sources)) != len(sources):
        return reject(
            "duplicate_source", "sources must be distinct (spec section 5.3).", tier=tier
        )
    unknown_sources = sorted(set(sources) - KNOWN_SOURCES)
    if unknown_sources:
        return reject(
            "unknown_source",
            f"unknown source(s) {unknown_sources}; known sources are {sorted(KNOWN_SOURCES)}.",
            tier=tier,
        )
    if len(sources) < 3:
        return reject(
            "insufficient_sources",
            "at least 3 distinct of the 4 sources must be present (spec section 5.3).",
            tier=tier,
        )

    if not _is_hex(attestation["signature"], 128):
        return reject(
            "malformed_signature",
            "signature must be 128 hex chars (64-byte FROST aggregate); "
            "this module checks shape only, the caller verifies it under "
            "the tier key.",
            tier=tier,
        )

    # --- Tier/state policy (sections 5.4, 5.5). ---
    if tier == "fallback":
        if attestation_type == "default":
            return reject(
                "default_never_fallback_tier",
                "a default attestation authorizes the section 7 fund draw "
                "and is never fallback tier (spec section 5.5).",
                tier=tier,
            )
        if attestation_type != "settlement":
            return reject(
                "fallback_settlement_only",
                "the fallback tier is settlement only: never roll_check, "
                "maturity, default, or mint (spec section 5.5).",
                tier=tier,
            )
        if window != NORMAL_WINDOW_SECONDS:
            return reject(
                "fallback_requires_3600_window",
                "fallback settlement attests the plain 1-hour TWAP; the "
                "900-second stress window does not apply (spec section 5.5).",
                tier=tier,
            )
        if quorum_reached_within_24h:
            return reject(
                "fallback_never_opens_quorum_reached",
                "a quorum signed within 24h after maturity, so the "
                "fallback tier never opens for this vault (spec section 5.5).",
                tier=tier,
            )
        unlock = fallback_unlock_time(maturity_at)
        if now < unlock:
            return reject(
                "fallback_not_yet_open",
                f"fallback opens at maturity_at + 72h = {unlock}; "
                f"now is {now} (spec section 5.5).",
                tier=tier,
            )
        return Verdict(
            accepted=True,
            reason="accepted_fallback",
            tier=tier,
            required_threshold=TIER_THRESHOLDS["fallback"],
            cet_grid_tier="fallback",
            detail=(
                "fallback open (no quorum within 24h of maturity, 72h "
                "elapsed): verify under the fallback tier key and settle "
                "on the fallback CET grid, whose nLockTime is "
                "maturity_at + 72h (spec section 5.5)."
            ),
        )

    if breaker_active and tier == "normal":
        return reject(
            "normal_tier_rejected_under_breaker",
            "circuit breaker active: settlement, roll_check, maturity, "
            "and default attestations require the stress (6-of-7) tier "
            "to book (spec section 5.4).",
            tier=tier,
        )

    # Normal without breaker, or stress with or without breaker: stress
    # is stronger than required and must never strand a vault.
    return Verdict(
        accepted=True,
        reason=f"accepted_{tier}",
        tier=tier,
        required_threshold=state_required,
        cet_grid_tier=None if attestation_type == "default" else tier,
        detail=(
            f"verify the signature under the {tier} tier group key "
            f"({TIER_THRESHOLDS[tier]}-of-{ORACLE_COUNT}); a signature "
            "that verifies under any other tier key does not meet this "
            "attestation's tier (spec section 5.1)."
        ),
    )

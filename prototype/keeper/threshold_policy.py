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

Window rule, as remediated 2026-12-17 (AUD-08): the signed
900-second stress TWAP is allowed for ``settlement``, ``roll_check``
**and ``maturity``**.  The original literal reading left a maturity
that fell inside a crash hour on the 1-hour TWAP -- a 17.65% peg loss
in the -30%/hour reference case, 21.76% with the full 600-second
freshness delay, against 5.08% / 9.83% for the 15-minute window
(arithmetic in ``stress_twap.py``).  A maturity exit is a settlement
the calendar chose; pricing it worse than a settlement a party chose
had no defence.  ``default`` stays at 3600 seconds: it authorizes a
fund draw below the floor, where the slower window is the
conservative direction and no CET is unlocked.

v2 is the legacy format of already-funded vaults and keeps its
fallback tier below, because deleting a verifier branch does not
un-fund a pre-signed 4-of-7 CET grid on L1.  New vaults use
``validate_attestation_v3`` at the end of this module: no fallback
tier exists there at all (AUD-04), the evidence root of Round 0 is
mandatory, and the stress freshness bound is 180 seconds.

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
_STRESS_WINDOW_TYPES = frozenset({"settlement", "roll_check", "maturity"})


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
    # Magnitude ceiling: every sat, cent, timestamp and index here
    # fits far inside 128 bits.  An unbounded caller integer is not
    # a bigger refusal, it is a crash -- formatting 10**5000 into a
    # refusal detail raised ValueError (the 4,300-digit conversion
    # limit) instead of refusing by name, and arithmetic on
    # million-bit values is caller-priced work.
    return (isinstance(value, int) and not isinstance(value, bool)
            and value.bit_length() <= 128)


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
    if len(attestation) > len(_V2_FIELDS) + 2:
        # Count before any scan or sort: 300,000 fields cost ~0.7 s
        # and the refusal detail formatted every caller name.  The
        # +2 keeps the two named removed fields judged by name below
        # at any plausible size; past it an unknown field is certain.
        return reject("unknown_field",
                      f"{len(attestation)} fields; strict schema "
                      "(spec section 5.3).")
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
            f"{len(unknown)} unknown v2 field(s); strict schema (spec "
            "section 5.3). Caller names are never formatted back.",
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
            "the 900-second stress window is allowed for settlement, "
            "roll_check and maturity; default stays at 3600 "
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
    if not isinstance(sources, list) or len(sources) > 16 or not all(
        isinstance(source, str) for source in sources
    ):
        # 16 is four times the known set: duplicates and unknowns
        # at plausible sizes keep their named reasons below, and a
        # 300,000-entry list is refused by count, not scanned,
        # sorted and formatted.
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
            f"{len(unknown_sources)} unknown source(s); known sources are "
            f"{sorted(KNOWN_SOURCES)}.",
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


# --- v3 policy: no threshold downgrade, Round 0 evidence mandatory -------
#
# Audit remediation 2026-12-17 (B-09 / AUD-04, B-07 / AUD-02, AUD-08).
#
# The v2 fallback was the design's cheapest theft: four colluding
# oracles (or three honest ones kept offline by a DDoS) plus 72 hours
# of patience settled any vault at a price of their choosing.  The
# nLockTime was cryptographic; the condition "no quorum signed" never
# was -- Bitcoin cannot see it, so the grid was spendable at
# maturity+72h whether or not a quorum had signed, as long as the
# vault was still open.  v3 therefore does not *gate* the downgrade
# better, it deletes it: a v3 oracle set has two tier keys (normal
# 5-of-7, stress 6-of-7), no fallback key is committed in its
# oracle_set_id, and no fallback CET grid is pre-signed.  A policy
# function alone could never have done this -- the safety is that the
# transactions do not exist -- so this validator's job is the smaller
# one of refusing to book anything that claims otherwise.
#
# What replaces it when 5-of-7 will not sign is `no_quorum_path`
# below: a public dispute/coordination window, then the timelocked
# refund.  Stated plainly, because the external audit's "on-chain
# dispute with a market-price proof" cannot move a DLC output without
# covenants: the dispute window is evidence, coordination and an
# emergency re-share opportunity, not an L1 enforcement mechanism.
# The L1 exits remain exactly two -- a 5-of-7 (or 6-of-7) CET, or the
# refund.  That makes refund design load-bearing (a static 50/50
# refund pays whoever caused the silence); it is not this module's
# to fix, and nothing here should be read as having fixed it.
#
# Stress tier, same honesty: 6-of-7 cannot be enforced on L1 against
# an already-funded normal grid without covenants.  Five colluding
# oracles can confirm a normal CET during a breaker.  What the keeper
# can in fact impose is booking: mint pause, rejection of normal-tier
# accounting, and public evidence that it happened.  The real L1
# threshold of a v3 vault is 5-of-7, in every regime, and the
# documentation must say that number and no other.

#: v3 tiers.  There is no fallback tier to name.
V3_TIER_THRESHOLDS = {"normal": 5, "stress": 6}

#: v3 adds ``entry``: the signed price a vault's P0 must match
#: (B-03).  It unlocks no CET and never books under a breaker.
V3_ATTESTATION_TYPES = frozenset(
    {"settlement", "roll_check", "maturity", "default", "entry"})

#: Stress-window freshness in v3 (AUD-08).  At -30%/hour the
#: 600-second bound added 4.75 points of peg loss on top of the
#: 15-minute TWAP's own 5.08%; 180 seconds adds 1.42.  The cost is
#: liveness: Round 0 plus a FROST session must finish inside it, and
#: a session that misses is retried on the next window, never booked
#: late.
STRESS_FRESHNESS_BOUND_SECONDS = 180

#: No-quorum timeline: quorum wait, then dispute/coordination.
DISPUTE_WINDOW_SECONDS = 48 * 3600

_V3_FIELDS = frozenset({
    "version", "oracle_set_id", "vault_id", "attestation_type",
    "threshold_tier", "price_usd_cents", "twap_window_seconds",
    "twap_start", "twap_end", "sources", "session_id",
    "evidence_root", "signature",
})


def no_quorum_path(maturity_at, now, *, quorum_signed):
    """What happens when 5-of-7 has not signed -- never a downgrade.

    Returns ``(state, detail)``: ``settled_by_quorum``,
    ``quorum_wait`` (first 24h), ``dispute_window`` (24h..72h: public
    evidence, emergency re-share after proven exclusion, booking
    frozen), then ``refund_only``.  No state lowers the signer
    threshold, however long the silence lasts and however many
    oracles are offline: three oracles under DDoS delay a vault, they
    do not make it cheaper to steal.
    """
    if not _is_int(maturity_at) or not _is_int(now) \
            or not isinstance(quorum_signed, bool):
        raise ValueError("maturity_at/now integers, quorum_signed boolean")
    if quorum_signed:
        return "settled_by_quorum", "a 5-of-7 or 6-of-7 CET is the exit"
    if now < maturity_at + FALLBACK_QUORUM_WAIT_SECONDS:
        return "quorum_wait", "normal threshold, retry each window"
    if now < maturity_at + FALLBACK_QUORUM_WAIT_SECONDS + DISPUTE_WINDOW_SECONDS:
        return ("dispute_window",
                "public evidence and emergency re-share opportunity; "
                "booking frozen; threshold unchanged; this window "
                "cannot move the L1 output without covenants")
    return ("refund_only",
            "the timelocked refund is the remaining L1 exit; no "
            "4-of-7 grid exists to fall back to")


def validate_attestation_v3(attestation, *, breaker_active, now):
    """Policy verdict on a v3 attestation.  Note the missing inputs.

    No ``maturity_at`` and no ``quorum_reached_within_24h``: with no
    fallback tier, no clock and no silence can change the required
    threshold, so the validator does not even accept the values an
    attacker would want to lie about.  Signature verification remains
    the caller's (``attestation_v3.py``), under exactly the declared
    tier's pinned key.
    """
    state_required = (required_threshold(breaker_active)
                      if isinstance(breaker_active, bool) else None)

    def reject(reason, detail="", tier=None):
        return Verdict(False, reason, tier=tier,
                       required_threshold=state_required,
                       cet_grid_tier=None, detail=detail)

    if not _is_int(now) or now < 0:
        return reject("malformed_now")
    if not isinstance(breaker_active, bool):
        return reject("malformed_breaker_active")
    if not isinstance(attestation, dict):
        return reject("malformed_attestation")
    if attestation.get("threshold_tier") == "fallback":
        return reject(
            "fallback_tier_does_not_exist_in_v3",
            "v3 commits no 4-of-7 key and pre-signs no 4-of-7 grid; "
            "silence never lowers the threshold (AUD-04)")
    if len(attestation) > len(_V3_FIELDS):
        # Count before any scan (see v2): past the exact field count
        # an unknown field is certain.  The fallback tier above is
        # one dict lookup, so it keeps its name at any size.
        return reject("unknown_field",
                      f"{len(attestation)} fields; strict schema")
    if not all(isinstance(k, str) for k in attestation):
        return reject("malformed_attestation")
    unknown = sorted(set(attestation) - _V3_FIELDS)
    if unknown:
        return reject("unknown_field", f"{len(unknown)} unknown v3 field(s)")
    missing = sorted(_V3_FIELDS - set(attestation))
    if missing:
        return reject("missing_field", f"missing v3 field(s) {missing}")
    if attestation["version"] != 3 or not _is_int(attestation["version"]):
        return reject("unsupported_version", "this validator judges v3 only")
    for field in ("oracle_set_id", "vault_id", "session_id", "evidence_root"):
        if not _is_hex(attestation[field], 64):
            return reject(f"malformed_{field}",
                          f"{field} must be 64 hex chars; Round 0 "
                          "evidence is mandatory in v3, not an annex")
    kind = attestation["attestation_type"]
    tier = attestation["threshold_tier"]
    # Type before membership: an unhashable caller value (a list)
    # crashed with TypeError, and repr() formatted caller data of
    # any size into the verdict.
    if not isinstance(kind, str) or kind not in V3_ATTESTATION_TYPES:
        return reject("unknown_attestation_type")
    if not isinstance(tier, str) or tier not in V3_TIER_THRESHOLDS:
        return reject("unknown_threshold_tier")
    price = attestation["price_usd_cents"]
    if not _is_int(price) or price <= 0:
        return reject("malformed_price", tier=tier)
    window = attestation["twap_window_seconds"]
    if not _is_int(window) or window not in (NORMAL_WINDOW_SECONDS,
                                             STRESS_WINDOW_SECONDS):
        return reject("malformed_twap_window_seconds", tier=tier)
    if window == STRESS_WINDOW_SECONDS and kind not in _STRESS_WINDOW_TYPES:
        return reject("stress_window_not_allowed_for_type",
                      "900s for settlement/roll_check/maturity; "
                      "default and entry stay at 3600", tier=tier)
    start, end = attestation["twap_start"], attestation["twap_end"]
    if not _is_int(start) or not _is_int(end) or end - start != window:
        return reject("window_span_mismatch", tier=tier)
    if start % 60 or end % 60:
        return reject("window_not_candle_aligned",
                      "v3 windows sit on the deterministic 1-minute "
                      "candle grid (Round 0)", tier=tier)
    age = now - end
    bound = (STRESS_FRESHNESS_BOUND_SECONDS
             if window == STRESS_WINDOW_SECONDS else FRESHNESS_BOUND_SECONDS)
    if age < 0:
        return reject("future_attestation", tier=tier)
    if age > bound:
        return reject("stale_attestation",
                      f"TWAP ended {age}s ago; bound is {bound}s", tier=tier)
    sources = attestation["sources"]
    if not isinstance(sources, list) or len(sources) > 16 \
            or not all(isinstance(s, str) for s in sources) \
            or len(set(sources)) != len(sources):
        return reject("malformed_sources", tier=tier)
    if set(sources) - KNOWN_SOURCES:
        return reject("unknown_source",
                      f"{len(set(sources) - KNOWN_SOURCES)} unknown "
                      "source(s)", tier=tier)
    if len(sources) < 3:
        return reject("insufficient_sources",
                      "at least 3 venues common to the Round 0 quorum",
                      tier=tier)
    if not _is_hex(attestation["signature"], 128):
        return reject("malformed_signature", tier=tier)
    if kind == "entry" and breaker_active:
        return reject("entry_paused_under_breaker",
                      "the breaker pauses minting, and an entry price "
                      "exists only to mint", tier=tier)
    if breaker_active and tier == "normal" and kind != "entry":
        return reject("normal_tier_rejected_under_breaker",
                      "booking rule only: the normal grid remains "
                      "spendable on L1 without covenants", tier=tier)
    return Verdict(
        accepted=True, reason=f"accepted_{tier}", tier=tier,
        required_threshold=state_required,
        cet_grid_tier=None if kind in ("default", "entry") else tier,
        detail=f"verify under the {tier} tier key "
               f"({V3_TIER_THRESHOLDS[tier]}-of-{ORACLE_COUNT})")

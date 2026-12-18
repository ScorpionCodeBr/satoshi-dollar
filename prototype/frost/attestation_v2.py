"""Phase 2 attestation v2 signing and verification for SATD.

This module wires together the three Phase 2 pieces that previously
existed side by side (``DLC_ORACLE_SPEC.md`` sections 5.1 and 5.3):

- ``frost.py`` / ``dkg.py`` -- FROST threshold signing under three
  tier group keys (normal 5-of-7, stress 6-of-7, fallback 4-of-7),
  each tier its own key so the tier of an attestation is proven by
  which key verifies its signature, never by a claimed signer count;
- ``prototype/keeper/threshold_policy.py`` -- schema and tier/state
  policy (breaker requires stress to book, fallback opens only at
  ``maturity_at + 72h`` with no quorum in the first 24h, the signed
  900-second stress window for settlement/roll_check/maturity, AUD-08). It does
  no signature verification and returns which tier key must verify;
- this module -- the ``oracle_set_id`` commitment to the three tier
  keys, the canonical v2 message and its hash, preparation of the
  exact unsigned attestation a signing session signs
  (``prepare_attestation_v2``), assembly of the signed dict from a
  completed aggregate signature (``assemble_attestation_v2``), a
  signer that refuses before signing anything the verifier or the
  policy would refuse, and a verifier that runs the policy, checks
  the pinned
  ``oracle_set_id`` (and, when supplied, the vault id and the price
  domain against ``P0``), and BIP340-verifies the aggregate signature
  under *only* the declared tier's pinned key. A signature that
  verifies under another tier's key does not meet the attestation's
  tier and is rejected.

``oracle_set_id`` v2 construction (spec section 5.1). The id is the
SHA-256 of this exact preimage, tiers in the fixed order normal,
stress, fallback::

    "SATD-ORACLE-SET/v2" || 0x00
    || "normal"   || 0x00 || 5 || 7 || normal_pubkey   (32 bytes)
    || "stress"   || 0x00 || 6 || 7 || stress_pubkey   (32 bytes)
    || "fallback" || 0x00 || 4 || 7 || fallback_pubkey (32 bytes)

where each threshold and the oracle count 7 are single bytes and each
pubkey is the 32-byte BIP340 x-only tier group key. The domain tag
separates this commitment from every other SATD hash (in particular
from the Phase 1 ``oracle_set_id``, a bare SHA-256 of the single
oracle key, which is unchanged). Because each tier name, threshold,
and key sits at a fixed position, swapping two tier keys changes the
id, and the same key cannot silently serve two tiers: duplicate tier
keys are refused, as are missing/extra tiers and malformed or
off-curve keys. The id commits to the three tier keys, their
thresholds, and the set size -- not to participant identities,
verification shares, CET grids, or other vault terms. A verifier
still needs the actual pinned tier keys from the vault terms; the id
alone cannot verify a signature, it binds the attestation to the set
the vault was funded under.

Canonical message (spec section 5.3, same rule as v1): canonical
JSON, keys sorted, no whitespace, ``signature`` field removed; the
FROST signature covers the SHA-256 of that byte string. Phase 1 v1
attestations and ``prototype/satd-oracle/oracle.py`` are unchanged.

Error contract. Signing refusals and malformed *caller* inputs to the
verifier (``tier_pubkeys``, ``expected_vault_id``, ``p0_cents`` --
values that come from the vault terms, not from the attestation
under judgement) raise ``ValueError``: those are caller bugs, and
failing loudly beats silently rejecting every attestation. A
malformed *attestation* never raises out of ``verify_attestation_v2``;
it fails closed with a named reason, like the policy module.

Honest limits:

- **This module's signer is in-process; the distributed evidence
  signer lives in ``auth_transport.py``.** ``sign_attestation_v2``
  takes a collected setup object (a ``frost.DealerSetup`` or a
  ``dkg.DkgResult``) holding every share in one process; it remains
  the local/test path. ``AuthenticatedEvidenceCoordinator`` /
  ``AuthenticatedEvidenceParticipant`` in ``auth_transport.py`` wire
  the same preparation and assembly over authenticated channels:
  each selected signer holds only its own share, independently
  prepares (and thereby validates) the exact unsigned attestation,
  and produces its partial over its own handshake-authenticated
  channel, while the coordinator holds only public data and
  partials. That transport is an emulated in-memory relay with a
  custom unaudited composition -- no sockets, TLS, or Noise -- and
  identity provisioning/rotation/revocation remains deployment
  work; see that module's honest limits.
- **Price evidence only.** A v2 attestation is the section 5.3 price
  evidence; by itself it unlocks no CET. The outcome attestation and
  its CET adaptor relation are a separate signed object (spec
  sections 4.2/5.3) and are not produced or checked here.
- **Caller-supplied state and provenance.** Verification judges
  freshness, breaker, maturity, and quorum against the values the
  caller passes; the caller must supply wall time and authoritative
  vault state, never attestation-claimed values. The ``sources`` list
  is signed claimed provenance: this module does not fetch prices,
  recompute the TWAP, or check sample density (spec section 5.2), and
  the price domain is checked only when ``p0_cents`` is supplied.
- **Nonce freshness is load-bearing.** Every signing session needs a
  fresh nonce pair per signer per message -- never reused across
  messages, tiers, or between price-evidence and outcome signing --
  because two partials under one pair leak the signer's share.
  Injected ``nonce_pairs`` are a test fixture only.
- **Custom prototype crypto, not audited, not for production**
  (see ``README.md`` in this directory): production means an audited
  FROST implementation (RFC 9591 ciphersuite) with its DKG and real
  transport. The stress tier's booking rule also remains policy, not
  an L1 guarantee (spec section 5.1 enforceability limit).

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

# Sibling modules, imported the same way dkg.py and the tests import
# them: this directory for frost, ../keeper for threshold_policy.
# frost.py itself puts ../satd-oracle on the path for bip340.
_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import frost  # noqa: E402
import threshold_policy  # noqa: E402

_bip340 = frost.bip340

__all__ = [
    "AttestationV2Error",
    "AttestationV2Verdict",
    "tier_oracle_set_id",
    "canonical_message_v2",
    "attestation_message_hash_v2",
    "prepare_attestation_v2",
    "assemble_attestation_v2",
    "sign_attestation_v2",
    "verify_attestation_v2",
    "vault_floor_cents",
    "TIER_ORDER",
    "ORACLE_SET_ID_TAG",
]

#: Fixed tier order in the oracle_set_id preimage (spec section 5.1).
TIER_ORDER = ("normal", "stress", "fallback")

#: Domain-separation tag of the oracle_set_id v2 commitment.
ORACLE_SET_ID_TAG = "SATD-ORACLE-SET/v2"

_HEX = frozenset("0123456789abcdefABCDEF")

# Types allowed the 900-second stress window (DECISIONS.md section 3;
# mirrors threshold_policy, which re-checks it at verification).
_STRESS_WINDOW_TYPES = frozenset({"settlement", "roll_check", "maturity"})


class AttestationV2Error(ValueError):
    """A v2 signing rule or caller input was violated; nothing signed."""


@dataclass(frozen=True)
class AttestationV2Verdict:
    """Verification verdict on one v2 attestation.

    ``accepted`` is true only when the policy accepts, the
    ``oracle_set_id`` matches the pinned tier keys, the optional
    vault/price-domain checks pass, and the signature verifies under
    the declared tier's pinned key. ``reason`` names the first failed
    check (or ``accepted_<tier>``); ``tier`` / ``required_threshold``
    / ``cet_grid_tier`` carry the policy verdict's values through.
    """

    accepted: bool
    reason: str
    detail: str = ""
    tier: str | None = None
    required_threshold: int | None = None
    cet_grid_tier: str | None = None

    @property
    def reasons(self) -> tuple:
        """The named reason(s) as a tuple (first failure wins)."""
        return (self.reason,)


def _is_int(value: object) -> bool:
    # bool is a subclass of int; True is not a price or a timestamp.
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in _HEX for char in value)
    )


def tier_oracle_set_id(tier_pubkeys) -> bytes:
    """Commitment to the three tier group keys (spec section 5.1).

    ``tier_pubkeys`` maps each of ``normal`` / ``stress`` /
    ``fallback`` to its 32-byte BIP340 x-only group key. Returns the
    32-byte ``oracle_set_id``; see the module docstring for the exact
    preimage. Refuses (``AttestationV2Error``) a non-mapping, missing
    or extra tiers, non-bytes or wrong-length keys, keys that are not
    valid x-only curve points, and duplicate keys across tiers --
    two tiers sharing a key would make the tiers indistinguishable
    to a verifier, which is the failure the three-key design exists
    to prevent.
    """
    if not isinstance(tier_pubkeys, Mapping):
        raise AttestationV2Error(
            "tier_pubkeys must be a mapping of tier name to 32-byte "
            "x-only group pubkey."
        )
    if set(tier_pubkeys) != set(TIER_ORDER):
        raise AttestationV2Error(
            f"tier_pubkeys must carry exactly the tiers "
            f"{list(TIER_ORDER)}; got {sorted(map(repr, tier_pubkeys))}."
        )
    preimage = bytearray(ORACLE_SET_ID_TAG.encode("ascii") + b"\x00")
    seen = set()
    for tier in TIER_ORDER:
        pubkey = tier_pubkeys[tier]
        if not isinstance(pubkey, bytes) or len(pubkey) != 32:
            raise AttestationV2Error(
                f"{tier} tier pubkey must be 32 bytes (BIP340 x-only)."
            )
        if _bip340._lift_x(int.from_bytes(pubkey, "big")) is None:
            raise AttestationV2Error(
                f"{tier} tier pubkey is not a valid x-only curve point."
            )
        if pubkey in seen:
            raise AttestationV2Error(
                "tier pubkeys must be distinct: two tiers sharing a "
                "group key would make the tiers indistinguishable "
                "(spec section 5.1)."
            )
        seen.add(pubkey)
        preimage += tier.encode("ascii") + b"\x00"
        preimage += bytes(
            (threshold_policy.TIER_THRESHOLDS[tier],
             threshold_policy.ORACLE_COUNT)
        )
        preimage += pubkey
    return hashlib.sha256(bytes(preimage)).digest()


def canonical_message_v2(attestation) -> bytes:
    """Canonical v2 message bytes (spec section 5.3).

    JSON with keys sorted and no whitespace, ``signature`` field
    removed -- the same rule as Phase 1 v1. This hashes whatever
    fields are present; schema judgement is the policy module's job
    (and the signer's, before it builds the dict). Refuses a
    non-dict, non-string keys (JSON would silently coerce them, so
    two different dicts could share one canonical form), and values
    that are not JSON-serializable.
    """
    if not isinstance(attestation, dict):
        raise AttestationV2Error("attestation must be a JSON object (dict).")
    if not all(isinstance(key, str) for key in attestation):
        raise AttestationV2Error("attestation field names must be strings.")
    unsigned = {k: v for k, v in attestation.items() if k != "signature"}
    try:
        return json.dumps(
            unsigned, sort_keys=True, separators=(",", ":")
        ).encode()
    except (TypeError, ValueError) as exc:
        raise AttestationV2Error(
            f"attestation is not canonical JSON: {exc}"
        ) from exc


def attestation_message_hash_v2(attestation) -> bytes:
    """SHA-256 of the canonical v2 message: what the signature covers."""
    return hashlib.sha256(canonical_message_v2(attestation)).digest()


def vault_floor_cents(p0_cents: int) -> int:
    """The vault floor in integer cents: ``(p0 + 1) // 2``.

    The CET grid's step-0 price, round-half-up (spec section 5.3),
    mirroring ``prototype/satd-oracle/oracle.py``: at an odd-cent
    ``P0`` the cent ``p0 // 2`` is strictly below ``0.5 * P0`` and
    has no CET, so it belongs to the ``default`` domain and the two
    price domains partition the integer prices.
    """
    return (p0_cents + 1) // 2


def _price_domain_failure(attestation_type, price, p0_cents):
    """Named reason if ``price`` is outside its domain, else None.

    Settlement types (settlement / roll_check / maturity) attest
    inside ``[floor, 2 * p0]``; ``default`` attests strictly below
    the floor and above zero (spec section 5.3). The domains are
    disjoint, so neither type can be replayed as the other.
    """
    floor = vault_floor_cents(p0_cents)
    if attestation_type == "default":
        if not 0 < price < floor:
            return (
                "default_price_not_below_floor",
                f"default price {price} cents is not in (0, {floor}) "
                f"for P0 {p0_cents} cents (spec section 5.3).",
            )
        return None
    if price < floor:
        return (
            "price_below_vault_floor",
            f"price {price} cents is below the vault floor {floor} "
            f"cents for P0 {p0_cents} cents (spec section 5.3).",
        )
    if price > 2 * p0_cents:
        return (
            "price_above_vault_cap",
            f"price {price} cents is above the vault cap "
            f"{2 * p0_cents} cents for P0 {p0_cents} cents "
            "(spec section 5.3).",
        )
    return None


def _check_p0(p0_cents) -> None:
    if not _is_int(p0_cents) or p0_cents <= 0:
        raise AttestationV2Error(
            "p0_cents must be a positive integer (USD cents)."
        )


def _check_tier(tier) -> None:
    if not isinstance(tier, str) or tier not in threshold_policy.TIER_THRESHOLDS:
        raise AttestationV2Error(
            f"tier must be one of {list(TIER_ORDER)} (spec section 5.1)."
        )


def _check_attestation_type(attestation_type) -> None:
    if (
        not isinstance(attestation_type, str)
        or attestation_type not in threshold_policy.ATTESTATION_TYPES
    ):
        raise AttestationV2Error(
            f"attestation_type must be one of "
            f"{sorted(threshold_policy.ATTESTATION_TYPES)} (spec 5.3)."
        )


def _check_signer_ids(signer_ids, tier) -> None:
    """Signer set: at least the tier threshold, distinct, known."""
    if not isinstance(signer_ids, (list, tuple)):
        raise AttestationV2Error("signer_ids must be a list or tuple of ids.")
    if not all(_is_int(signer_id) for signer_id in signer_ids):
        raise AttestationV2Error("signer ids must be integers (bool is not).")
    if len(set(signer_ids)) != len(signer_ids):
        raise AttestationV2Error("duplicate signer id.")
    if not set(signer_ids) <= set(range(1, threshold_policy.ORACLE_COUNT + 1)):
        raise AttestationV2Error(
            f"signer ids must be within 1..{threshold_policy.ORACLE_COUNT}."
        )
    if len(signer_ids) < threshold_policy.TIER_THRESHOLDS[tier]:
        raise AttestationV2Error(
            f"the {tier} tier needs at least "
            f"{threshold_policy.TIER_THRESHOLDS[tier]} signers, got "
            f"{len(signer_ids)} (spec section 5.1)."
        )


def _check_nonce_pairs(nonce_pairs, signer_ids) -> None:
    """Injected nonce pairs (tests only) must not reuse a value."""
    if nonce_pairs is not None:
        if not isinstance(nonce_pairs, Mapping):
            raise AttestationV2Error(
                "nonce_pairs must be a mapping of signer id to "
                "(hiding, binding) pair."
            )
        if not set(nonce_pairs) <= set(signer_ids):
            raise AttestationV2Error(
                "nonce_pairs names a signer outside signer_ids."
            )
        injected = []
        for signer_id, pair in nonce_pairs.items():
            try:
                hiding, binding = pair
            except (TypeError, ValueError) as exc:
                raise AttestationV2Error(
                    f"nonce pair of signer {signer_id} must be a "
                    "(hiding, binding) pair."
                ) from exc
            # A negated scalar is the same nonce with a known sign
            # (one x-coordinate), so distinctness keys on the
            # canonical scalar.  Malformed values keep their own
            # identity here and are refused by the scalar check in
            # frost signing, never silently canonicalized.
            def key(value):
                if (isinstance(value, int) and not isinstance(value, bool)
                        and 1 <= value <= frost._N - 1):
                    return frost._nonce_scalar_key(value)
                return ("malformed", type(value).__name__, repr(value))

            if key(hiding) == key(binding):
                raise AttestationV2Error(
                    f"nonce pair of signer {signer_id} reuses one "
                    "value as both hiding and binding nonce "
                    "(negated scalars included)."
                )
            injected.extend((key(hiding), key(binding)))
        if len(set(injected)) != len(injected):
            raise AttestationV2Error(
                "injected nonce values must be distinct across "
                "signers, negated scalars included; a reused nonce "
                "pair leaks the signer's share."
            )


def prepare_attestation_v2(
    *,
    tier,
    signer_ids,
    tier_pubkeys,
    vault_id,
    attestation_type,
    price_usd_cents,
    twap_window_seconds,
    twap_start,
    twap_end,
    sources,
    breaker_active=None,
    maturity_at=None,
    quorum_reached_within_24h=None,
    now=None,
    p0_cents=None,
) -> dict:
    """Validate and build the exact unsigned v2 attestation to sign.

    This is every refusal ``sign_attestation_v2`` makes that does not
    depend on holding shares: unknown tier/type, a malformed pinned
    tier-key set (from which ``oracle_set_id`` is derived, never
    caller-claimed), a below-threshold or malformed signer set, bad
    ids, a non-positive or boolean price, a window other than
    3600/900 or not spanning ``twap_start``..``twap_end``, the
    900-second window outside settlement/roll_check, the fallback
    tier outside settlement at 3600 seconds, and fewer than 3
    distinct known sources. ``vault_id`` is 64 hex chars, prepared
    in lowercase canonical form; sources are prepared sorted. The
    returned dict carries exactly the v2 field set minus
    ``signature`` -- never a ``signer_count`` or v1 ``fallback``
    field -- and ``attestation_message_hash_v2`` of it is what a
    signing session signs.

    Two judgements need state the signer may not have, so they are
    opt-in but all-or-nothing: pass ``breaker_active``,
    ``maturity_at``, ``quorum_reached_within_24h``, and ``now`` to
    also refuse what the tier/state policy would refuse at that
    instant (normal tier under the breaker, fallback before it
    opens, a stale window) -- a production signer must pass them;
    pass ``p0_cents`` to also refuse a price outside its domain.

    The distributed evidence signer (``auth_transport.py``) has the
    coordinator and every selected participant prepare independently
    from the same fields, so no participant signs a message hash it
    did not itself validate, and a coordinator that prepared
    different fields cannot collect partials for them from
    participants who prepared these.
    """
    _check_tier(tier)
    _check_attestation_type(attestation_type)
    oracle_set_id = tier_oracle_set_id(tier_pubkeys)
    _check_signer_ids(signer_ids, tier)

    # --- Attestation fields, mirroring the policy schema. ---
    if not _is_hex64(vault_id):
        raise AttestationV2Error("vault_id must be 64 hex chars.")
    if not _is_int(price_usd_cents) or price_usd_cents <= 0:
        raise AttestationV2Error(
            "price_usd_cents must be a positive integer (USD cents)."
        )
    if not _is_int(twap_window_seconds) or twap_window_seconds not in (
        threshold_policy.NORMAL_WINDOW_SECONDS,
        threshold_policy.STRESS_WINDOW_SECONDS,
    ):
        raise AttestationV2Error(
            "twap_window_seconds must be 3600 or 900 "
            "(DECISIONS.md section 3)."
        )
    if (
        twap_window_seconds == threshold_policy.STRESS_WINDOW_SECONDS
        and attestation_type not in _STRESS_WINDOW_TYPES
    ):
        raise AttestationV2Error(
            "the 900-second stress window is allowed for settlement, "
            "roll_check and maturity, not default (AUD-08)."
        )
    if tier == "fallback" and attestation_type != "settlement":
        raise AttestationV2Error(
            "the fallback tier is settlement only: never roll_check, "
            "maturity, default, or mint (spec section 5.5)."
        )
    if (
        tier == "fallback"
        and twap_window_seconds != threshold_policy.NORMAL_WINDOW_SECONDS
    ):
        raise AttestationV2Error(
            "fallback settlement attests the plain 1-hour TWAP; the "
            "900-second stress window does not apply (spec 5.5)."
        )
    if not _is_int(twap_start) or twap_start < 0:
        raise AttestationV2Error(
            "twap_start must be a non-negative integer (Unix seconds)."
        )
    if not _is_int(twap_end) or twap_end < 0:
        raise AttestationV2Error(
            "twap_end must be a non-negative integer (Unix seconds)."
        )
    if twap_end - twap_start != twap_window_seconds:
        raise AttestationV2Error(
            f"twap_end - twap_start must equal the declared "
            f"{twap_window_seconds}s window."
        )
    if not isinstance(sources, (list, tuple)) or not all(
        isinstance(source, str) for source in sources
    ):
        raise AttestationV2Error("sources must be a list of source names.")
    if len(set(sources)) != len(sources):
        raise AttestationV2Error("sources must be distinct (spec 5.3).")
    unknown_sources = sorted(set(sources) - threshold_policy.KNOWN_SOURCES)
    if unknown_sources:
        raise AttestationV2Error(
            f"unknown source(s) {unknown_sources}; known sources are "
            f"{sorted(threshold_policy.KNOWN_SOURCES)}."
        )
    if len(sources) < 3:
        raise AttestationV2Error(
            "at least 3 distinct of the 4 sources must be present "
            "(spec section 5.3)."
        )
    if p0_cents is not None:
        _check_p0(p0_cents)
        failure = _price_domain_failure(
            attestation_type, price_usd_cents, p0_cents
        )
        if failure is not None:
            raise AttestationV2Error(failure[1])

    attestation = {
        "version": 2,
        "oracle_set_id": oracle_set_id.hex(),
        "vault_id": vault_id.lower(),
        "attestation_type": attestation_type,
        "threshold_tier": tier,
        "price_usd_cents": price_usd_cents,
        "twap_window_seconds": twap_window_seconds,
        "twap_start": twap_start,
        "twap_end": twap_end,
        "sources": sorted(sources),
    }

    # --- Optional tier/state policy dry run. The placeholder
    # signature satisfies the policy schema only; it is never
    # released. State inputs are all-or-nothing so a caller cannot
    # half-supply them and believe the check ran. ---
    state = (breaker_active, maturity_at, quorum_reached_within_24h, now)
    if any(value is not None for value in state):
        if any(value is None for value in state):
            raise AttestationV2Error(
                "breaker_active, maturity_at, "
                "quorum_reached_within_24h, and now must be passed "
                "together or not at all."
            )
        verdict = threshold_policy.validate_attestation_v2(
            {**attestation, "signature": "00" * 64},
            breaker_active=breaker_active,
            maturity_at=maturity_at,
            quorum_reached_within_24h=quorum_reached_within_24h,
            now=now,
        )
        if not verdict.accepted:
            raise AttestationV2Error(
                f"refusing to sign what policy rejects "
                f"({verdict.reason}): {verdict.detail}"
            )

    return attestation


def assemble_attestation_v2(unsigned_attestation, signature) -> dict:
    """Attach a completed aggregate signature to a prepared attestation.

    ``unsigned_attestation`` must be a dict without a ``signature``
    field (as ``prepare_attestation_v2`` returns) and ``signature``
    the 64-byte BIP340 aggregate over its message hash. This only
    assembles the signed dict in exactly the shape
    ``sign_attestation_v2`` returns; it does not verify the
    signature -- ``verify_attestation_v2`` is the verifier, and the
    distributed signer checks the signature under the pinned tier
    key before assembling. The input dict is not mutated.
    """
    if not isinstance(unsigned_attestation, dict):
        raise AttestationV2Error("unsigned attestation must be a dict.")
    if "signature" in unsigned_attestation:
        raise AttestationV2Error(
            "unsigned attestation already carries a signature field."
        )
    # Canonical-form check: the dict being signed must hash exactly
    # as the verifier will hash it.
    attestation_message_hash_v2(unsigned_attestation)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise AttestationV2Error(
            "signature must be 64 bytes (BIP340 aggregate)."
        )
    return {**unsigned_attestation, "signature": signature.hex()}


def sign_attestation_v2(
    *,
    tier,
    setup,
    signer_ids,
    tier_pubkeys,
    vault_id,
    attestation_type,
    price_usd_cents,
    twap_window_seconds,
    twap_start,
    twap_end,
    sources,
    nonce_pairs=None,
    breaker_active=None,
    maturity_at=None,
    quorum_reached_within_24h=None,
    now=None,
    p0_cents=None,
) -> dict:
    """Build and FROST-sign one v2 price attestation (spec 5.1/5.3).

    ``setup`` is the declared tier's collected setup -- a
    ``frost.DealerSetup`` or ``dkg.DkgResult`` holding every share
    in this process; this is the in-process path. The distributed
    path, where each selected signer holds only its own share and
    partials travel over authenticated channels, is
    ``AuthenticatedEvidenceCoordinator`` /
    ``AuthenticatedEvidenceParticipant`` in ``auth_transport.py``;
    both prepare through ``prepare_attestation_v2`` and assemble
    through ``assemble_attestation_v2``, so the signed dict is
    byte-identical for the same fields and nonce pairs.

    Everything the verifier or the policy would refuse is refused
    before any partial is produced (see ``prepare_attestation_v2``),
    plus a setup whose threshold or group key does not match the
    declared tier's pinned key. ``nonce_pairs`` injects
    deterministic per-signer nonce pairs for tests only; by default
    each signer draws a fresh pair from ``secrets``. A pair must
    never sign two messages (see the module docstring).
    """
    _check_tier(tier)
    _check_attestation_type(attestation_type)
    # Validates the pinned set before tier_pubkeys[tier] is read.
    tier_oracle_set_id(tier_pubkeys)

    # --- The setup must be the declared tier's own key and threshold.
    # Signing a stress-labelled message with the normal key (or a
    # 5-of-7 setup relabelled stress) is exactly the tier forgery
    # the three-key design exists to prevent, so it refuses here
    # rather than producing evidence no honest verifier accepts. ---
    setup_threshold = getattr(setup, "threshold", None)
    setup_pubkey = getattr(setup, "group_pubkey", None)
    participant_ids = getattr(getattr(setup, "public", None),
                              "participant_ids", None)
    if setup_threshold != threshold_policy.TIER_THRESHOLDS[tier]:
        raise AttestationV2Error(
            f"setup threshold {setup_threshold!r} does not match the "
            f"{tier} tier threshold "
            f"{threshold_policy.TIER_THRESHOLDS[tier]} (spec 5.1)."
        )
    if setup_pubkey != tier_pubkeys[tier]:
        raise AttestationV2Error(
            f"setup group pubkey does not match the pinned {tier} "
            "tier pubkey; refusing to sign a tier label with another "
            "tier's key (spec section 5.1)."
        )
    if tuple(participant_ids or ()) != tuple(
        range(1, threshold_policy.ORACLE_COUNT + 1)
    ):
        raise AttestationV2Error(
            f"setup participants must be exactly signer ids "
            f"1..{threshold_policy.ORACLE_COUNT} (spec section 5.1)."
        )

    _check_signer_ids(signer_ids, tier)
    _check_nonce_pairs(nonce_pairs, signer_ids)
    attestation = prepare_attestation_v2(
        tier=tier,
        signer_ids=signer_ids,
        tier_pubkeys=tier_pubkeys,
        vault_id=vault_id,
        attestation_type=attestation_type,
        price_usd_cents=price_usd_cents,
        twap_window_seconds=twap_window_seconds,
        twap_start=twap_start,
        twap_end=twap_end,
        sources=sources,
        breaker_active=breaker_active,
        maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h,
        now=now,
        p0_cents=p0_cents,
    )
    signature = frost.threshold_sign(
        setup,
        tuple(signer_ids),
        attestation_message_hash_v2(attestation),
        nonce_pairs=nonce_pairs,
    )
    return assemble_attestation_v2(attestation, signature)


def verify_attestation_v2(
    attestation,
    tier_pubkeys,
    *,
    breaker_active,
    maturity_at,
    quorum_reached_within_24h,
    now,
    expected_vault_id=None,
    p0_cents=None,
) -> AttestationV2Verdict:
    """Verify one v2 attestation against the pinned tier keys.

    ``tier_pubkeys`` is the vault terms' pinned key set (see
    ``tier_oracle_set_id``); malformed pinned keys, ``expected_vault_id``,
    or ``p0_cents`` are caller bugs and raise ``ValueError``. The
    attestation itself is untrusted input: malformed attestations
    fail closed with a named reason and never raise.

    Decision order (first failure wins): tier/state policy
    (``threshold_policy.validate_attestation_v2`` -- strict schema,
    freshness against ``now``, breaker and fallback rules), then
    ``oracle_set_id`` against the pinned keys, then the optional
    vault match, then the optional price domain against
    ``p0_cents``, then BIP340 verification of the signature under
    only the declared tier's pinned key. Acceptance means the price
    evidence is policy-conformant and tier-proven; it unlocks no CET
    by itself (outcome attestation is separate, spec section 5.3).
    """
    # Caller inputs first: a broken pin set must not masquerade as a
    # stream of rejected attestations.
    expected_set_id = tier_oracle_set_id(tier_pubkeys).hex()
    if expected_vault_id is not None and not _is_hex64(expected_vault_id):
        raise AttestationV2Error("expected_vault_id must be 64 hex chars.")
    if p0_cents is not None:
        _check_p0(p0_cents)

    def reject(reason, detail="", verdict=None):
        return AttestationV2Verdict(
            accepted=False,
            reason=reason,
            detail=detail,
            tier=verdict.tier if verdict else None,
            required_threshold=(
                verdict.required_threshold if verdict else None
            ),
            cet_grid_tier=None,
        )

    # The policy sorts unknown field names; non-string keys are
    # malformed JSON-object input and are refused here so no
    # comparison of mixed-type keys can raise out of the verifier.
    if isinstance(attestation, dict) and not all(
        isinstance(key, str) for key in attestation
    ):
        return reject(
            "malformed_attestation",
            "attestation field names must be strings.",
        )
    try:
        verdict = threshold_policy.validate_attestation_v2(
            attestation,
            breaker_active=breaker_active,
            maturity_at=maturity_at,
            quorum_reached_within_24h=quorum_reached_within_24h,
            now=now,
        )
    except (TypeError, ValueError, KeyError) as exc:
        return reject(
            "malformed_attestation",
            f"attestation could not be judged: {exc}",
        )
    if not verdict.accepted:
        return reject(verdict.reason, verdict.detail, verdict)

    # Policy accepted, so every field is well-typed; the checks below
    # bind the attestation to this vault's pinned terms and tier key.
    if attestation["oracle_set_id"].lower() != expected_set_id:
        return reject(
            "oracle_set_id_mismatch",
            "oracle_set_id does not commit to the pinned tier keys "
            "(spec section 5.1); the attestation belongs to another "
            "oracle set or was tampered with.",
            verdict,
        )
    if (
        expected_vault_id is not None
        and attestation["vault_id"].lower() != expected_vault_id.lower()
    ):
        return reject(
            "vault_id_mismatch",
            "vault_id does not match the vault being settled "
            "(spec section 5.3).",
            verdict,
        )
    if p0_cents is not None:
        failure = _price_domain_failure(
            attestation["attestation_type"],
            attestation["price_usd_cents"],
            p0_cents,
        )
        if failure is not None:
            return reject(failure[0], failure[1], verdict)
    try:
        signature = bytes.fromhex(attestation["signature"])
        message_hash = attestation_message_hash_v2(attestation)
    except (ValueError, AttestationV2Error) as exc:
        return reject(
            "malformed_attestation",
            f"signature or canonical message is malformed: {exc}",
            verdict,
        )
    # Only the declared tier's pinned key: a signature valid under
    # another tier proves that other tier, not this one (5.1).
    if not _bip340.schnorr_verify(
        tier_pubkeys[verdict.tier], message_hash, signature
    ):
        return reject(
            "signature_does_not_verify_under_tier_key",
            f"signature does not verify under the pinned "
            f"{verdict.tier} tier key "
            f"({threshold_policy.TIER_THRESHOLDS[verdict.tier]}-of-"
            f"{threshold_policy.ORACLE_COUNT}); a signature under any "
            "other tier key does not meet this attestation's tier "
            "(spec section 5.1).",
            verdict,
        )
    return AttestationV2Verdict(
        accepted=True,
        reason=verdict.reason,
        detail=(
            f"policy-conformant and signature verifies under the "
            f"pinned {verdict.tier} tier key; price evidence only, "
            "the outcome attestation is verified separately "
            "(spec section 5.3)."
        ),
        tier=verdict.tier,
        required_threshold=verdict.required_threshold,
        cet_grid_tier=verdict.cet_grid_tier,
    )

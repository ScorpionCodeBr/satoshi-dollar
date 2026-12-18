"""Combined subset x tails x guards coverage for the guarded vault.

Closes the design half of gap 2 in ``AUDIT_REMEDIATION_2026-12-17.md``
("subset coverage, tails, and guards are not combined ... which
tier's outcome a guarded CET is adaptor-locked to is a design
decision not yet made").  The decision, its numbers and the rejected
alternatives are in ``DECISION.md`` beside this file; this module is
the enumeration, the outcome message, the costing and the
whole-bundle verifier that decision needs.  It does not sign
anything: FROST announcements (``prototype/frost/outcome_v2.py``)
and Rust guard adaptor signatures (``satd-vault/src/guarded.rs``)
produce the objects, this module says exactly which objects must
exist before funding and refuses a bundle with one missing, extra,
duplicated or reused.

The three facts the design turns on, each checked in the code that
already exists rather than assumed:

1. **CET transactions do not multiply.**  A guarded CET is plain-
   signed by user and hedge provider and adaptor-signed by guards
   (``GUARDED_VAULT.md`` step 3).  The transaction bytes name no
   oracle, tier or subset, so 21 signer subsets over 603 outcomes
   are still 601 distinct transactions (tail-low pays the 0.5x
   split, tail-high the 8.0x split -- the regtest rehearsal already
   counted 603 outcomes / 601 distinct CETs).  What multiplies is
   adaptor points and guard adaptor signatures, off-chain objects.
2. **A stress CET grid buys no L1 security.**  ``threshold_policy.py``
   already states it: the normal 5-of-7 grid exists for every funded
   vault, so five colluding operators can confirm a normal CET
   during a circuit breaker whatever other grids exist.  Locking
   CETs to the stress tier as well would add 7 subsets and remove
   nothing.  CETs therefore lock to the normal tier only; the
   6-of-7 stress attestation stays what it honestly is, a booking
   and mint-pause rule over price evidence.  Liveness improves as a
   side effect: with two operators offline the L1 exit still works
   in a breaker, where a stress-locked grid could not book at all.
3. **Five guard signatures per point are enough, seven are waste.**
   The leaf needs at least five; the signatures are made before
   funding, verified whole before funding, and completed later by
   the attestation scalar alone -- no guard need be live, so an
   offline guard cannot strand a pre-signed signature.  Which five
   is a setup choice (a refusing guard is replaced before funding,
   when replacement is still free); the bundle verifier pins one
   fixed set of five per vault so accountability is unambiguous.
   Live guard liveness still matters where it always did: escrow
   distribution and refund updates, not settlement.

Outcome message: the Rust ``outcome_message_v2`` binds vault, guard
set, index, kind and bps but neither tier nor signer subset.  With
one CET tier the tier binding is a constant, but it is written into
the bytes anyway, and the subset mask is bound so an attestation
scalar is evidence about exactly one announced grid (the distinct
group nonces already separate the points cryptographically; the
mask makes the separation auditable and keeps a future nonce
construction from silently collapsing it).  ``outcome_message_v3``
below is the reference; porting it into Rust and ``outcome_v2.py``
is the wiring that remains, named in ``DECISION.md``.

Release burn: ``EvidenceBurnStore.burn_outcome`` already keys on
``vault:tier`` with no subset, so one released outcome per vault
across all 21 grids is the existing store's behaviour, provided
callers pass the 603-outcome index where v2 passed a 301-grid step.

Grid constants mirror Rust (``cet.rs`` / ``guarded.rs``) and a test
parses those files so drift fails loudly instead of forking the grid.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations

__all__ = [
    "CoverageBundleError", "Outcome", "BundleEntry", "PlanCost",
    "grid_bps", "outcomes", "outcome_for_price", "signer_subsets",
    "expected_entries", "outcome_message_v3", "verify_bundle",
    "plan_cost", "alternatives", "CET_TIER", "OPERATORS",
    "NORMAL_THRESHOLD", "GUARDS_PER_POINT", "ADAPTOR_SIG_BYTES",
    "ADAPTOR_POINT_BYTES", "NONCE_COMMITMENT_BYTES",
]

# Mirrored from Rust; tests/test_combined_coverage.py parses the
# Rust sources and fails if any of these drift.
RANGE_MIN_BPS = 5_000          # terms.rs
CET_STEP_BPS = 50              # cet.rs
CET_COUNT = 301                # cet.rs (core grid)
RANGE_V2_MAX_BPS = 80_000      # guarded.rs
UPPER_STEP_BPS = 200           # guarded.rs
OUTCOME_V2_COUNT = 603         # guarded.rs
GUARD_COUNT = 7                # guarded.rs
GUARD_THRESHOLD = 5            # guarded.rs

OPERATORS = tuple(range(1, GUARD_COUNT + 1))
NORMAL_THRESHOLD = 5           # attestation_v3 / threshold_policy v3
STRESS_THRESHOLD = 6
CET_TIER = "normal"            # the decision in DECISION.md
GUARDS_PER_POINT = GUARD_THRESHOLD

# Raw object sizes, not a wire format: musig2 AdaptorSignature is 65
# bytes (tx.rs reads 65-byte slices), an adaptor point is a 33-byte
# compressed point (guarded.rs takes &[u8; 33]), and a FROST nonce
# commitment pair is two compressed points.
ADAPTOR_SIG_BYTES = 65
ADAPTOR_POINT_BYTES = 33
NONCE_COMMITMENT_BYTES = 2 * 33

_KIND_BYTE = {"tail_low": 0, "grid": 1, "tail_high": 2}


class CoverageBundleError(ValueError):
    """The bundle is not the whole committed set; do not fund."""


@dataclass(frozen=True)
class Outcome:
    index: int
    kind: str
    price_bps: int


@lru_cache(maxsize=None)
def grid_bps():
    """The 601 grid prices, built the way ``guarded::grid_v2_bps`` does."""
    grid = [RANGE_MIN_BPS + k * CET_STEP_BPS for k in range(CET_COUNT)]
    bps = grid[-1] + UPPER_STEP_BPS
    while bps <= RANGE_V2_MAX_BPS:
        grid.append(bps)
        bps += UPPER_STEP_BPS
    return tuple(grid)


@lru_cache(maxsize=None)
def outcomes():
    """603 outcomes: 0 = tail-low, 1..=601 = grid, 602 = tail-high."""
    grid = grid_bps()
    result = [Outcome(0, "tail_low", RANGE_MIN_BPS)]
    result += [Outcome(i + 1, "grid", bps) for i, bps in enumerate(grid)]
    result.append(Outcome(len(grid) + 1, "tail_high", RANGE_V2_MAX_BPS))
    return tuple(result)


def outcome_for_price(p0_cents, p1_cents):
    """Mirror of ``guarded::outcome_for_price_v2``, exact integers.

    Every positive price maps to exactly one outcome; nearest grid
    step by exact distance, midpoint ties to the even grid index.
    """
    if not all(isinstance(v, int) and not isinstance(v, bool)
               for v in (p0_cents, p1_cents)) or p0_cents <= 0 or p1_cents <= 0:
        raise CoverageBundleError("prices must be positive integer cents")
    all_outcomes = outcomes()
    scaled = p1_cents * 10_000
    if scaled < p0_cents * RANGE_MIN_BPS:
        return all_outcomes[0]
    if scaled > p0_cents * RANGE_V2_MAX_BPS:
        return all_outcomes[-1]
    best = None
    for k, bps in enumerate(grid_bps()):
        dist = abs(scaled - p0_cents * bps)
        if best is None or dist < best[0] or (
                dist == best[0] and k % 2 == 0 and best[1] % 2 == 1):
            best = (dist, k)
    return all_outcomes[best[1] + 1]


def signer_subsets(threshold=NORMAL_THRESHOLD):
    """Every threshold subset of the seven operators.

    All of them, because tolerating ``7 - t`` failures needs every
    ``t``-subset (proven in ``prototype/frost/subset_coverage.py``:
    the complement of a maximal failure set is the only live grid).
    """
    return tuple(combinations(OPERATORS, threshold))


def expected_entries():
    """The whole committed set: (subset, outcome index) pairs."""
    return tuple((subset, outcome.index)
                 for subset in signer_subsets()
                 for outcome in outcomes())


def outcome_message_v3(*, vault_id, set_id, subset, outcome):
    """32-byte outcome message binding tier and subset, not just vault.

    ``vault_id`` and ``set_id`` are 32 bytes each, as in Rust.  The
    subset travels as a 7-bit mask (bit i-1 for operator i), so the
    encoding cannot represent a subset with a repeated or unknown
    operator.
    """
    for name, value in (("vault_id", vault_id), ("set_id", set_id)):
        if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
            raise CoverageBundleError(f"{name} must be 32 bytes")
    subset = tuple(subset)
    if (len(subset) != NORMAL_THRESHOLD or len(set(subset)) != len(subset)
            or any(op not in OPERATORS for op in subset)):
        raise CoverageBundleError(
            f"subset must be {NORMAL_THRESHOLD} distinct operators of 1..7")
    if outcome not in outcomes():
        raise CoverageBundleError("outcome is not on the 603-outcome grid")
    mask = sum(1 << (op - 1) for op in subset)
    h = hashlib.sha256()
    h.update(b"SATD-DLC-OUTCOME-v3")
    h.update(b"\x00" + CET_TIER.encode("ascii") + b"\x00")
    h.update(bytes(vault_id))
    h.update(bytes(set_id))
    h.update(bytes([mask]))
    h.update(outcome.index.to_bytes(4, "big"))
    h.update(bytes([_KIND_BYTE[outcome.kind]]))
    h.update(outcome.price_bps.to_bytes(4, "big"))
    return h.digest()


@dataclass(frozen=True)
class BundleEntry:
    """One adaptor point and its guard signatures, as published.

    Cryptographic verification of each signature is the Rust gate's
    job (``verify_guard_adaptor``); this object carries the bytes so
    completeness, uniqueness and reuse can be judged whole.
    """
    subset: tuple
    outcome_index: int
    adaptor_point: bytes
    guard_ids: tuple
    guard_signatures: tuple


def verify_bundle(entries):
    """Refuse anything but exactly the committed set.  Returns a summary.

    Detects, by construction rather than sampling: a missing subset,
    a missing tail or grid outcome, a duplicate entry, an outcome
    off the grid, a subset that is not a normal-tier subset, a
    reused adaptor point (nonce reuse across grids), the wrong
    guard set or count, and malformed object sizes.
    """
    entries = list(entries)
    expected = set(expected_entries())
    seen = {}
    points = {}
    guard_set = None
    for entry in entries:
        key = (tuple(entry.subset), entry.outcome_index)
        if key in seen:
            raise CoverageBundleError(f"duplicate bundle entry {key}")
        seen[key] = entry
        if not isinstance(entry.adaptor_point, (bytes, bytearray)) \
                or len(entry.adaptor_point) != ADAPTOR_POINT_BYTES:
            raise CoverageBundleError(f"{key}: adaptor point must be 33 bytes")
        point = bytes(entry.adaptor_point)
        if point in points:
            raise CoverageBundleError(
                f"adaptor point reused by {points[point]} and {key}; "
                "a reused outcome nonce is a key-leak hazard, not a saving")
        points[point] = key
        guards = tuple(entry.guard_ids)
        if (len(guards) != GUARDS_PER_POINT
                or len(set(guards)) != len(guards)
                or any(g not in OPERATORS for g in guards)):
            raise CoverageBundleError(
                f"{key}: need {GUARDS_PER_POINT} distinct guards of 1..7")
        if guard_set is None:
            guard_set = guards
        elif guards != guard_set:
            raise CoverageBundleError(
                f"{key}: guard set {guards} is not the vault's fixed "
                f"setup set {guard_set}")
        if len(entry.guard_signatures) != GUARDS_PER_POINT or any(
                not isinstance(s, (bytes, bytearray))
                or len(s) != ADAPTOR_SIG_BYTES
                for s in entry.guard_signatures):
            raise CoverageBundleError(
                f"{key}: need {GUARDS_PER_POINT} adaptor signatures "
                f"of {ADAPTOR_SIG_BYTES} bytes")
    extra = sorted(set(seen) - expected)
    if extra:
        raise CoverageBundleError(
            f"{len(extra)} entries off the committed set, first: {extra[0]}")
    missing = sorted(expected - set(seen))
    if missing:
        raise CoverageBundleError(
            f"{len(missing)} committed entries missing, first: {missing[0]}; "
            "a vault funded on a partial bundle strands the failure "
            "sets and prices the missing entries covered")
    return {
        "entries": len(entries),
        "subsets": len({k[0] for k in seen}),
        "outcomes": len({k[1] for k in seen}),
        "guard_set": guard_set,
        "guard_signatures": sum(len(e.guard_signatures) for e in entries),
        "raw_bytes": sum(len(e.adaptor_point)
                         + sum(len(s) for s in e.guard_signatures)
                         for e in entries),
    }


@dataclass(frozen=True)
class PlanCost:
    name: str
    grids: int
    outcomes_per_grid: int
    adaptor_points: int
    guard_signatures: int
    nonce_commitment_pairs: int
    distinct_cet_transactions: int
    raw_bytes: int
    failures_tolerated: int


def plan_cost(name, tiers, *, guards_per_point, failures_tolerated,
              subsets_by_tier=None, announcement_points_per_grid=None):
    """Cost a plan by enumerating its subsets, never by quoting counts.

    ``tiers`` is a tuple of thresholds.  ``raw_bytes`` counts adaptor
    points, guard adaptor signatures and announced nonce commitment
    pairs at raw object sizes -- a floor for any wire format, and
    labelled as such wherever it is reported.
    """
    outcome_count = len(outcomes())
    grids = points = pairs = 0
    for i, threshold in enumerate(tiers):
        subsets = (subsets_by_tier[i] if subsets_by_tier
                   else signer_subsets(threshold))
        announced = (announcement_points_per_grid
                     if announcement_points_per_grid is not None
                     else outcome_count)
        grids += len(subsets)
        points += len(subsets) * outcome_count
        pairs += len(subsets) * announced * threshold
    signatures = points * guards_per_point
    return PlanCost(
        name=name, grids=grids, outcomes_per_grid=outcome_count,
        adaptor_points=points, guard_signatures=signatures,
        nonce_commitment_pairs=pairs,
        # Tail-low and tail-high pay the grid ends' splits, so the
        # transaction set is the grid, whatever the grids of points.
        distinct_cet_transactions=len(grid_bps()),
        raw_bytes=(points * ADAPTOR_POINT_BYTES
                   + signatures * ADAPTOR_SIG_BYTES
                   + pairs * NONCE_COMMITMENT_BYTES),
        failures_tolerated=failures_tolerated)


def _one_failure_subsets():
    """A 4-subset one-failure cover, found by search, not asserted."""
    _c = combinations
    candidates = signer_subsets()
    for size in range(1, len(candidates) + 1):
        for chosen in _c(candidates, size):
            if all(any(op not in subset for subset in chosen)
                   for op in OPERATORS):
                return chosen
    raise AssertionError("unreachable: full coverage tolerates one failure")


def alternatives():
    """The council table, every number enumerated by this module.

    Digit decomposition is priced at its best case: two digits of 25
    cover 625 >= 603 outcomes, so announcements shrink to 50 points
    per grid -- and guard signatures do not shrink at all, because
    every CET of every subset still needs its own signature under
    its combined point.  That is why it loses: it optimizes the
    smaller term with new unaudited cryptography.
    """
    return (
        plan_cost("chosen: normal only, all subsets, 5 guards/point",
                  (NORMAL_THRESHOLD,), guards_per_point=GUARDS_PER_POINT,
                  failures_tolerated=2),
        plan_cost("naive: normal+stress grids, 7 guards/point",
                  (NORMAL_THRESHOLD, STRESS_THRESHOLD),
                  guards_per_point=GUARD_COUNT, failures_tolerated=2),
        plan_cost("normal only, all subsets, 7 guards/point",
                  (NORMAL_THRESHOLD,), guards_per_point=GUARD_COUNT,
                  failures_tolerated=2),
        plan_cost("one-failure normal cover, 5 guards/point",
                  (NORMAL_THRESHOLD,), guards_per_point=GUARDS_PER_POINT,
                  failures_tolerated=1,
                  subsets_by_tier=(_one_failure_subsets(),)),
        plan_cost("digit decomposition 25x25, normal, 5 guards/point",
                  (NORMAL_THRESHOLD,), guards_per_point=GUARDS_PER_POINT,
                  failures_tolerated=2, announcement_points_per_grid=50),
        plan_cost("designated subset (v2 shape), 5 guards/point",
                  (NORMAL_THRESHOLD,), guards_per_point=GUARDS_PER_POINT,
                  failures_tolerated=0,
                  subsets_by_tier=((OPERATORS[:NORMAL_THRESHOLD],),)),
    )

"""Phase 2 threshold outcome attestation for SATD (per tier).

This module links the two signed objects of ``DLC_ORACLE_SPEC.md``
sections 4.2/5.3 in their Phase 2 threshold form:

- price evidence -- the attestation v2 of ``attestation_v2.py``,
  FROST-signed under one tier group key (normal 5-of-7, stress
  6-of-7, fallback 4-of-7); by itself it unlocks no CET;
- outcome attestation -- a second FROST signature, under the same
  tier key, over the outcome message of the nearest CET step to the
  attested price. Its scalar ``s`` satisfies ``s*G == T(m)`` for the
  step's adaptor point ``T(m) = R_m + e*P_tier``, so ``s`` adapts
  exactly that step's CET in that tier's grid and no other.

Announcement (pre-funding). FROST binding factors depend on the
message *and* on the exact commitment list, so the group nonce
``R_m`` of a step is only determined once the signing subset is
fixed (spec section 5.1, per-outcome sessions). Each tier therefore
announces, per vault, a **designated signer set** of exactly the
tier threshold, fresh hiding+binding nonce pairs for those signers
per CET step ``m`` in 0..300, and the derived per-step group nonce
``R_m`` (x-only) and adaptor point ``T(m)`` (compressed), so every
CET of the tier grid can be adaptor-signed before funding. The
announcement commits to the ``oracle_set_id`` v2, the tier, the
vault id, ``P0``, the designated set, and every step's nonce
commitments, ``R_m``, and ``T(m)``.

Honest consequence of the designated set: price-evidence signing
keeps full threshold flexibility (any ``t`` of 7), but an outcome
can only be signed by the announced set -- if one designated signer
is unavailable at settlement, that tier's grid cannot be unlocked
and the vault falls to another tier's grid or the refund path.
Production must choose between this liveness trade, subset-indexed
announcements/CET grids (21 normal, 7 stress, 35 fallback subsets),
or another threshold-DLC construction; this prototype records the
trade instead of hiding it. A larger designated set would be
strictly worse (every announced signer must sign, since ``R_m`` is
derived from the whole commitment list), so exactly ``t`` signers
are announced.

Outcome message v2. Phase 1 signs
``SHA-256("SATD-DLC-OUTCOME-v1" || vault_id || step_be32 ||
price_bps_be32)`` (``prototype/satd-oracle/oracle.py``, mirrored in
``satd-vault/src/oracle.rs``). Those bytes cannot be reused here:
they bind neither the tier, nor the oracle set, nor ``P0``, so the
same message would be the outcome message of all three tier grids
and of any oracle set that ever serves the vault -- tier separation
would rest only on the keys differing, and a future key reuse or
set rotation could replay an outcome across tiers/sets. Phase 2
CET grids are new objects with no Phase 1 compatibility to keep,
so the v2 message adds domain separation and the missing bindings
while keeping the adaptor equations identical::

    SHA-256("SATD-DLC-OUTCOME-v2" || 0x00 || oracle_set_id (32)
            || tier || 0x00 || vault_id (32) || p0_cents_be64
            || step_be32 || price_bps_be32)

with ``e = H("BIP0340/challenge", R_x || P_tier_x || message)`` and
``T(m) = R_m_even + e*P_tier`` exactly as in Phase 1 (``R_m_even``
is the even-y lift of ``R_m``'s x-coordinate, which is what the
FROST flip in ``frost.py`` makes the aggregate scalar satisfy).

Grid math mirrors Phase 1 exactly: ``price_bps = 5000 + 50*m``,
grid price ``(P0 * price_bps + 5000) // 10000`` (round-half-up),
nearest step by ``oracle.nearest_cet_step``'s integer formula,
including strict rejection one cent past either grid end. That
formula used to round twice (price to bps, then bps to step), so
every boundary sat up to 0.5 bp of ``P0`` below the midpoint.
Remediated 2026-12-17 (AUD-12) by direct selection in cents in both
Python copies at once; the Rust vault must land the identical rule
in the same release, because the outcome step must match the CET
the vault and ledger select. The tests cross-check this module's grid
functions against the Phase 1 oracle module.

Burn rules (two distinct burns, do not conflate them):

- **Nonce burn, per (tier, vault, step).** A step's announced nonce
  pairs sign at most once ever in the state object: two partials
  under one pair leak the signer's share. The burn is recorded
  before any partial is produced; if aggregation then fails, the
  step stays burned without a release (a fresh announcement/vault
  is the recovery, never a retry under the same pairs). Other
  steps' pairs are cryptographically unaffected.
- **Release burn, per announcement.** Once an outcome is released
  for a tier/vault, a different outcome (another step, or the same
  step at a different attested price) is refused: two released
  outcomes for one vault are conflicting attestations (spec
  section 5.4), even though only one CET can confirm. Re-requesting
  the identical outcome (same tier/vault/``P0``/step/price, on
  freshly verified price evidence) re-releases the recorded
  outcome byte-identically without re-signing, so a lost evidence
  file does not strand the vault -- the Phase 1 rule.

Durable burns (opt-in). Passing ``burn_store_path`` to
``create_outcome_announcement`` (or restoring with
``restore_outcome_v2_state`` after a restart) persists both burns
in a per-announcement store file, mirroring the Phase 1 burn
record (``prototype/satd-oracle/attest.py``) and the engine store
envelope (``prototype/engine/engine_store.py``): one JSON envelope
``{format, version, generation, payload, sha256}`` whose payload is
exactly ``{announcement_fingerprint, burned_steps,
released_outcome}`` -- public/derived data only, never nonce pairs
or shares -- under a SHA-256 checksum over the canonical
serialization of ``{generation, payload}``. The fingerprint binds
the store to the exact announcement (oracle set, tier, vault,
``P0``, designated set, every step's commitments/``R_m``/``T(m)``),
so a store belonging to another announcement is refused. Writes
are atomic and durable before they are acknowledged: temp file in
the same directory (mode 0600 from creation), fsync, atomic rename
(or an exclusive link for the initial file, so a racing announce
cannot overwrite), directory fsync; the store file stays mode 0600
and a symlink at the store or lock path is refused. The store
and its lock file carry the same filesystem aliasing/replacement
resistance as the durable roster state (``owner_lock.py``
helpers, refusals wrapped as ``OutcomeV2Error``): on every lock
acquisition -- the one gate every attach, load, write, and
signing sequence passes through -- the parent/ancestor directory
chain is checked (a group/other-writable non-sticky directory,
or one owned by neither the effective user nor root, refuses
before anything is created, since another local user could
replace the mode-0600 store/lock files or rename the whole tree
aside and substitute a rolled-back burn record; a sticky 1777
directory stays allowed), an existing store file that is
hard-linked or owned by a uid other than the effective user
refuses before the lock file is created or opened, and the lock
file itself is ownership-checked via ``lstat`` before opening
and hard-link/ownership-checked via ``fstat`` before any
``fchmod``/``flock``; the load and write paths re-check the
store file (``lstat`` before opening, ``fstat`` on the opened
descriptor at load, ``lstat`` before the atomic replace at
write), so a hard link or foreign owner appearing mid-lifetime
refuses the next signing sequence byte-identically instead of
letting an alias name -- carrying a different ``.lock`` -- sign
concurrently over the same burn record. Signing holds
an advisory ``flock`` on ``<path>.lock`` across the whole
load-check-burn-sign-release sequence and re-reads the store under
the lock, so two processes or objects racing the same step cannot
both produce partials: the second waits, then re-releases the
identical outcome or refuses. The nonce burn is fsynced before any
partial exists and the release record (the exact outcome dict) is
fsynced before the outcome is returned, so a restart re-releases
byte-identically without nonce pairs, refuses a conflicting
outcome, and keeps a step burned without a release burned (the
stranded step is honest: recovery is another tier's grid, the
refund path, or a fresh announcement/vault, never a retry).
Restoring requires the store file to exist -- a missing burn
record is an operator problem to surface, never a silent fresh
start that would un-burn every step. Without ``burn_store_path``
the state is in-memory only and a restart forgets both burns;
that path remains for tests and emulation, and a deployment must
opt in (and keep one store per announcement, in a directory only
the oracle can write).

Load-time verification, precisely. Loading a store proves: the
envelope shape/format/version, the checksum over the canonical
payload, the announcement fingerprint, a canonical burned-step
set (sorted, unique, every step announced), and -- when a release
is recorded -- that the released outcome is structurally exact,
binds this announcement (oracle set/tier/vault/``P0``/designated
set), sits on the nearest grid step of its attested price, carries
the announced ``R_m``/``T(m)`` and the recomputed outcome message,
has its released step in the burned set, and satisfies
``s*G == T(m)`` for its recorded scalar. When the tier key is
known at load (always at announcement time; at restore when
``tier_pubkeys`` is supplied; and again on every signing call,
which re-reads the store under the lock), loading also proves the
announced ``R_m``/``T(m)`` recompute from the step's commitments
and the recorded signature verifies under the tier key. Loading
does NOT prove the price evidence was valid or fresh (evidence is
not stored; it is freshly verified on every signing/re-release
call, which also full-verifies the recorded outcome with
``verify_outcome_v2`` before re-releasing it), nor that a fallback
``cet_locktime`` equals ``maturity_at + 72h`` (maturity is caller
state, checked on the signing path), nor that the file is the
newest one ever written (see the rollback limit below).

Signing refuses before any partial exists when: the price evidence
does not pass ``verify_attestation_v2`` against the pinned tier
keys, this vault, and this ``P0``; the evidence tier differs from
the announcement tier; the evidence is a ``default`` attestation
(it authorizes the fund draw and has no CET step); the attested
price has no grid step or its step was not announced; the setup is
not the tier's pinned key/threshold; the signer set is below
threshold, names a signer outside the tier setup, or differs from
the designated announced set; or injected nonce pairs do not match
the announced commitments. The fallback tier additionally inherits
the section 5.5 gate through evidence verification (settlement
only, opens at ``maturity_at + 72h`` with no quorum in the first
24h) and the outcome records that instant as ``cet_locktime``.

Honest limits:

- **This module's signer is in-process; the distributed path is
  the outcome adapter in ``auth_transport.py``.** The state object
  here holds every designated signer's nonce pairs for every
  announced step in one process, and ``sign_outcome_v2`` takes a
  collected setup holding every share, exactly like
  ``attestation_v2.py``. ``AuthenticatedOutcomeCoordinator`` /
  ``AuthenticatedOutcomeParticipant`` in ``auth_transport.py`` wire
  the same announcement and signing over authenticated channels:
  each designated signer holds only its own share and nonce pairs,
  publishes only commitments, independently verifies the price
  evidence before burning its step, and partials are collected by a
  coordinator holding only public data. The shared pieces are
  ``build_outcome_announcement`` (announcement derivation from
  public commitments), ``verified_outcome_evidence_or_refuse`` (the
  evidence gate), ``assemble_outcome_v2`` (the outcome dict), and
  ``OutcomeBurnRecord`` (one signer's burn/release record, with the
  same opt-in durable store). Without the opt-in store a burn is
  only as strong as the holding process's memory.
- **The burn-store checksum is not authentication, and rollback is
  undetectable locally.** The checksum catches corruption and
  hand-edits that do not recompute it (an un-burn that just deletes
  a burned step or clears the release refuses on load), but anyone
  who can rewrite the file and recompute the checksum can roll the
  burns back, and restoring an older valid store file (for example
  from a backup) is indistinguishable from the current one from
  the file alone -- the same honest limit as ``engine_store.py``.
  The generation counter only helps a caller who remembers the
  last generation it saw; a live state object also never lets the
  disk shrink its in-memory burns (it merges monotonically and
  heals the file under the lock), but a fresh process after a
  rollback cannot tell. Preventing rollback needs signed state or
  an external anchor, which this emulation does not have. The
  store directory's write access is therefore part of the security
  boundary, exactly as in Phase 1. The filesystem checks above
  narrow who can substitute the file (another local user via a
  writable directory, a hard-linked alias, or a squatted lock
  name), but they do not close it: the ``flock`` is advisory
  (cooperating processes only; a same-user process editing,
  deleting, or replacing the store/lock files directly is not
  excluded), check-then-use races remain between a check and the
  use it guards, a sticky shared directory still exposes file
  names and lets others squat not-yet-created store/lock names
  (denial of service, cleared by the operator, never silently
  adopted), a stale hard link or copy left behind when an
  atomic-replace write moves the store path to a new inode is
  indistinguishable from a restored backup, and NFS or another
  network filesystem (where ``flock`` semantics vary or vanish)
  is not excluded.
- **Crash window between burn and release.** The nonce burn and
  the release are two durable writes with signing in between; a
  crash (or a failed release write whose caller then dies) after
  the burn but before the release record leaves the step burned
  with no outcome to re-release, stranding that tier's grid on
  another tier or the refund path. That is deliberate fail-closed
  behaviour -- the alternative, re-signing under burned pairs, can
  leak a share -- but it is a real liveness cost a deployment must
  price in.
- **Locktime and stress rules are not enforced by the signature.**
  The fallback ``cet_locktime`` is enforced by the fallback CET
  transaction's ``nLockTime`` on L1, not by the outcome signature;
  an early-released fallback outcome scalar still cannot confirm
  early, but this module's refusal to sign before the tier opens
  is policy. Symmetrically the stress tier remains a
  booking/policy rule, not an L1 gate: the normal grid exists and
  5 colluding oracles could confirm it during a breaker (spec
  section 5.1 enforceability limit).
- **Custom prototype crypto, not audited, not for production**
  (see ``README.md`` in this directory): production means an
  audited FROST implementation (RFC 9591 ciphersuite) with its DKG
  and real transport. Announcement derivation uses Jacobian
  coordinates for *public* point arithmetic in this module (the
  affine arithmetic in ``bip340.py`` would take minutes per tier
  grid); it is cross-checked against ``bip340.py`` in the tests,
  is not constant-time, and signing itself still runs through
  ``frost.Signer``/``frost.aggregate`` unchanged.
- **Caller-supplied state.** Evidence verification judges
  freshness, breaker, maturity, and quorum against caller-passed
  values; the caller must supply wall time and authoritative vault
  state, never attestation-claimed values.
- **Freshness across announcements is the caller's duty.** One
  state object enforces distinct nonce values within its own
  announcement, but it cannot detect a pair reused across tiers,
  vaults, or price-evidence signing; any such reuse can leak a
  share (spec section 5.1). Default pairs come from ``secrets``;
  injected pairs are a test fixture only.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

try:
    import fcntl
except ImportError:  # non-POSIX: durable signing refuses unlocked
    fcntl = None

# Sibling modules, imported the same way attestation_v2.py imports
# them: this directory for frost/attestation_v2, ../keeper for
# threshold_policy. frost.py puts ../satd-oracle on the path.
_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v2  # noqa: E402
import frost  # noqa: E402
import threshold_policy  # noqa: E402
from owner_lock import (  # noqa: E402
    OwnerLockError,
    check_state_directory,
    refuse_foreign_owned,
    refuse_hard_linked,
)

_bip340 = frost.bip340

__all__ = [
    "OutcomeV2Error",
    "OutcomeV2Verdict",
    "StepAnnouncement",
    "OutcomeAnnouncement",
    "OutcomeV2State",
    "cet_grid_price_cents",
    "price_bps_for_step",
    "nearest_cet_step",
    "outcome_message_v2",
    "adaptor_point_v2",
    "build_outcome_announcement",
    "outcome_nonce_commitment",
    "create_outcome_announcement",
    "outcome_announcement_from_dict",
    "outcome_announcement_fingerprint",
    "restore_outcome_v2_state",
    "verified_outcome_evidence_or_refuse",
    "assemble_outcome_v2",
    "OutcomeBurnRecord",
    "sign_outcome_v2",
    "verify_outcome_v2",
    "CET_COUNT",
    "CET_STEP_BPS",
    "RANGE_MIN_BPS",
    "OUTCOME_MESSAGE_TAG",
    "BURN_STORE_FORMAT",
    "BURN_STORE_VERSION",
]

#: CET grid shape (spec section 4.2), mirroring the Phase 1 oracle.
CET_COUNT = 301
CET_STEP_BPS = 50
RANGE_MIN_BPS = 5000
RANGE_MAX_BPS = 20000

#: Domain-separation tag of the v2 outcome message.
OUTCOME_MESSAGE_TAG = "SATD-DLC-OUTCOME-v2"

#: Durable burn store envelope (see the module docstring).
BURN_STORE_FORMAT = "satd-outcome-v2-burn-store"
BURN_STORE_VERSION = 1

_HEX = frozenset("0123456789abcdefABCDEF")
_HEX_LOWER = frozenset("0123456789abcdef")
_P = _bip340._P
_N = _bip340._N
_G = _bip340._G


class OutcomeV2Error(ValueError):
    """An outcome rule or caller input was violated; nothing signed."""


@dataclass(frozen=True)
class OutcomeV2Verdict:
    """Verification verdict on one v2 outcome attestation.

    ``accepted`` is true only when the price evidence verifies, the
    outcome binds the announcement's oracle set/tier/vault/``P0``,
    the step is the nearest grid step of the attested price, the
    group nonce and adaptor point match the announcement (and
    recompute from its commitments), and the signature verifies
    under the tier key with ``s*G == T(m)``.
    """

    accepted: bool
    reason: str
    detail: str = ""
    tier: str | None = None
    cet_step: int | None = None

    @property
    def reasons(self) -> tuple:
        """The named reason(s) as a tuple (first failure wins)."""
        return (self.reason,)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in _HEX for char in value)
    )


# --- Grid math (mirrors prototype/satd-oracle/oracle.py exactly) ---


def price_bps_for_step(step: int) -> int:
    """Grid price of CET ``step`` in basis points of ``P0``."""
    if not _is_int(step) or not 0 <= step < CET_COUNT:
        raise OutcomeV2Error(f"CET step {step!r} outside 0..{CET_COUNT - 1}.")
    return RANGE_MIN_BPS + step * CET_STEP_BPS


def cet_grid_price_cents(p0_cents: int, step: int) -> int:
    """Grid price of CET ``step`` in cents, round-half-up (spec 4.2)."""
    if not _is_int(p0_cents) or p0_cents <= 0:
        raise OutcomeV2Error("p0_cents must be a positive integer (USD cents).")
    return (p0_cents * price_bps_for_step(step) + 5000) // 10000


def nearest_cet_step(price_cents: int, p0_cents: int) -> int | None:
    """Nearest CET step for ``price_cents``, or None outside the grid.

    Direct selection in integer cents (AUD-12), identical to Phase 1
    ``oracle.nearest_cet_step`` and the Rust ``cet::nearest_step``:
    k minimises ``|price*10000 - P0*(5000+50k)|`` exactly, midpoint
    ties to the even k, prices one cent past either
    grid end have no CET.  The old double rounding (price to bps,
    bps to step) put every boundary up to 0.5 bp of ``P0`` below the
    midpoint; it is gone from both Python copies in the same change,
    and the Rust vault must land the same rule before any grid built
    by one side is settled by the other.
    """
    if not _is_int(p0_cents) or p0_cents <= 0:
        raise OutcomeV2Error("p0_cents must be a positive integer (USD cents).")
    if not _is_int(price_cents):
        raise OutcomeV2Error("price_cents must be an integer (USD cents).")
    grid = [cet_grid_price_cents(p0_cents, k) for k in range(CET_COUNT)]
    if price_cents < grid[0] or price_cents > grid[-1]:
        return None
    distances = [abs(price_cents * 10000 - p0_cents * (5000 + 50 * k))
                 for k in range(CET_COUNT)]
    best = min(distances)
    minimisers = [k for k, d in enumerate(distances) if d == best]
    even = [k for k in minimisers if k % 2 == 0]
    return even[0] if even else minimisers[0]

def outcome_message_v2(
    *, oracle_set_id: bytes, tier: str, vault_id: bytes,
    p0_cents: int, step: int,
) -> bytes:
    """The v2 outcome message hash for one CET step (see docstring)."""
    if not isinstance(oracle_set_id, bytes) or len(oracle_set_id) != 32:
        raise OutcomeV2Error("oracle_set_id must be 32 bytes.")
    if not isinstance(tier, str) or tier not in threshold_policy.TIER_THRESHOLDS:
        raise OutcomeV2Error(
            f"tier must be one of {list(attestation_v2.TIER_ORDER)} "
            "(spec section 5.1)."
        )
    if not isinstance(vault_id, bytes) or len(vault_id) != 32:
        raise OutcomeV2Error("vault_id must be 32 bytes.")
    if not _is_int(p0_cents) or not 0 < p0_cents <= 2**64 - 1:
        raise OutcomeV2Error("p0_cents must be a positive u64 integer.")
    price_bps = price_bps_for_step(step)
    digest = hashlib.sha256()
    digest.update(OUTCOME_MESSAGE_TAG.encode("ascii") + b"\x00")
    digest.update(oracle_set_id)
    digest.update(tier.encode("ascii") + b"\x00")
    digest.update(vault_id)
    digest.update(p0_cents.to_bytes(8, "big"))
    digest.update(step.to_bytes(4, "big"))
    digest.update(price_bps.to_bytes(4, "big"))
    return digest.digest()


# --- Public point arithmetic in Jacobian coordinates ---
#
# Only public points are multiplied here (nonce commitments from
# announced pairs, binding-factor multiples, adaptor points, the
# s*G check). The formulas are the standard a=0 Jacobian doubling /
# addition; tests cross-check every result shape against bip340.py's
# affine arithmetic, and signing never uses this code.

_INFINITY = (0, 1, 0)


def _jac_from_affine(point):
    return _INFINITY if point is None else (point[0], point[1], 1)


def _jac_to_affine(point):
    x, y, z = point
    if z == 0:
        return None
    z_inv = pow(z, _P - 2, _P)
    z_inv_sq = z_inv * z_inv % _P
    return (x * z_inv_sq % _P, y * z_inv_sq % _P * z_inv % _P)


def _jac_double(point):
    x, y, z = point
    if z == 0 or y == 0:
        return _INFINITY
    # a = 0 doubling: A = X^2, B = Y^2, C = B^2,
    # D = 2((X+B)^2 - A - C), E = 3A, F = E^2.
    a = x * x % _P
    b = y * y % _P
    c = b * b % _P
    d = 2 * ((x + b) ** 2 - a - c) % _P
    e = 3 * a % _P
    x3 = (e * e - 2 * d) % _P
    y3 = (e * (d - x3) - 8 * c) % _P
    return (x3, y3, 2 * y % _P * z % _P)


def _jac_add(left, right):
    x1, y1, z1 = left
    x2, y2, z2 = right
    if z1 == 0:
        return right
    if z2 == 0:
        return left
    z1_sq = z1 * z1 % _P
    z2_sq = z2 * z2 % _P
    u1 = x1 * z2_sq % _P
    u2 = x2 * z1_sq % _P
    s1 = y1 * z2 % _P * z2_sq % _P
    s2 = y2 * z1 % _P * z1_sq % _P
    h = (u2 - u1) % _P
    r = 2 * (s2 - s1) % _P
    if h == 0:
        return _jac_double(left) if r == 0 else _INFINITY
    i = (2 * h) ** 2 % _P
    j = h * i % _P
    v = u1 * i % _P
    x3 = (r * r - j - 2 * v) % _P
    y3 = (r * (v - x3) - 2 * s1 % _P * j) % _P
    z3 = ((z1 + z2) ** 2 - z1_sq - z2_sq) % _P * h % _P
    return (x3, y3, z3)


def _jac_add_affine(left, affine_point):
    """Jacobian + affine (mixed addition, Z2 = 1 formulas)."""
    x1, y1, z1 = left
    if z1 == 0:
        return _jac_from_affine(affine_point)
    x2, y2 = affine_point
    z1_sq = z1 * z1 % _P
    u2 = x2 * z1_sq % _P
    s2 = y2 * z1 % _P * z1_sq % _P
    h = (u2 - x1) % _P
    r = 2 * (s2 - y1) % _P
    if h == 0:
        return _jac_double(left) if r == 0 else _INFINITY
    hh = h * h % _P
    i = 4 * hh % _P
    j = h * i % _P
    v = x1 * i % _P
    x3 = (r * r - j - 2 * v) % _P
    y3 = (r * (v - x3) - 2 * y1 % _P * j) % _P
    return (x3, y3, 2 * z1 % _P * h % _P)


def _jac_mul(scalar: int, affine_point):
    """``scalar * affine_point`` as an affine point (or None)."""
    scalar %= _N
    if scalar == 0 or affine_point is None:
        return None
    result = _INFINITY
    for bit in bin(scalar)[2:]:
        result = _jac_double(result)
        if bit == "1":
            result = _jac_add_affine(result, affine_point)
    return _jac_to_affine(result)


def _encode_point(point) -> bytes:
    prefix = b"\x02" if point[1] % 2 == 0 else b"\x03"
    return prefix + _bip340._bytes_from_int(point[0])


def _decode_point(encoded, what: str):
    try:
        return frost._decode_point(encoded, what)
    except frost.FrostError as exc:
        raise OutcomeV2Error(str(exc)) from exc


def adaptor_point_v2(tier_pubkey: bytes, group_nonce_x: bytes,
                     message: bytes) -> bytes:
    """Adaptor point ``T = R_even + e*P_tier``, compressed (33 bytes).

    Same construction as Phase 1 ``bip340.adaptor_point``: ``R`` and
    ``P`` are the even-y lifts of the x-only group nonce and tier
    key, ``e`` is the BIP340 challenge over ``R_x || P_x || message``.
    ``R_x == P_x`` is refused, as in Phase 1: the released scalar
    would be ``s = d'(1 + e)`` for the effective secret ``d'``, so
    anyone could recover it -- here that means the tier group
    secret, compromising every vault on the tier key.
    """
    if not isinstance(tier_pubkey, bytes) or len(tier_pubkey) != 32:
        raise OutcomeV2Error("tier_pubkey must be 32 bytes (BIP340 x-only).")
    if not isinstance(group_nonce_x, bytes) or len(group_nonce_x) != 32:
        raise OutcomeV2Error("group_nonce_x must be 32 bytes (x-only).")
    if not isinstance(message, bytes) or len(message) != 32:
        raise OutcomeV2Error("message must be 32 bytes (the outcome hash).")
    if group_nonce_x == tier_pubkey:
        raise OutcomeV2Error(
            "group nonce equals the tier key; attesting under it "
            "would leak the tier group secret."
        )
    r_point = _bip340._lift_x(_bip340._int_from_bytes(group_nonce_x))
    p_point = _bip340._lift_x(_bip340._int_from_bytes(tier_pubkey))
    if r_point is None:
        raise OutcomeV2Error("group nonce is not a curve point.")
    if p_point is None:
        raise OutcomeV2Error("tier pubkey is not a curve point.")
    challenge = (
        _bip340._int_from_bytes(
            _bip340._tagged_hash(
                "BIP0340/challenge", group_nonce_x + tier_pubkey + message
            )
        )
        % _N
    )
    total = _jac_to_affine(
        _jac_add(
            _jac_from_affine(r_point),
            _jac_from_affine(_jac_mul(challenge, p_point)),
        )
    )
    if total is None:
        raise OutcomeV2Error("adaptor point is the point at infinity.")
    return _encode_point(total)


def _group_nonce_x(public, message: bytes, commitments: tuple) -> bytes:
    """Per-step group nonce ``R_m`` x-coordinate for a commitment list.

    Recomputes exactly what ``frost._session_context`` derives at
    signing time -- binding factors from ``frost._binding_factor``
    over the canonical commitment list, ``R = sum(D_i + rho_i*E_i)``
    -- with Jacobian public arithmetic instead of affine. The
    signing path asserts the aggregate signature's ``R`` equals the
    announced value, and the tests pin the equivalence directly.
    """
    total = _INFINITY
    for commitment in commitments:
        rho = frost._binding_factor(
            public, message, commitments, commitment.signer_id
        )
        hiding = _decode_point(commitment.hiding, "hiding commitment")
        binding = _decode_point(commitment.binding, "binding commitment")
        total = _jac_add(total, _jac_from_affine(hiding))
        total = _jac_add(
            total, _jac_from_affine(_jac_mul(rho, binding))
        )
    point = _jac_to_affine(total)
    if point is None:
        raise OutcomeV2Error(
            "group nonce is the point at infinity (degenerate session)."
        )
    return _bip340._xonly_bytes(point)


# --- Announcement (public) and state (secret nonce pairs + burns) ---


@dataclass(frozen=True)
class StepAnnouncement:
    """One CET step's announced outcome session (public data only)."""

    cet_step: int
    price_bps: int
    grid_price_usd_cents: int
    # tuple[tuple[signer_id, hiding_hex, binding_hex], ...], by signer id
    nonce_commitments: tuple
    group_nonce: str  # R_m x-only, hex
    adaptor_point: str  # T(m) compressed, hex

    def commitments(self) -> tuple:
        """The step's ``frost.NonceCommitment`` list, by signer id."""
        return tuple(
            frost.NonceCommitment(
                signer_id=signer_id,
                hiding=bytes.fromhex(hiding),
                binding=bytes.fromhex(binding),
            )
            for signer_id, hiding, binding in self.nonce_commitments
        )

    def to_dict(self) -> dict:
        return {
            "cet_step": self.cet_step,
            "price_bps": self.price_bps,
            "grid_price_usd_cents": self.grid_price_usd_cents,
            "nonce_commitments": [
                {"signer_id": signer_id, "hiding": hiding,
                 "binding": binding}
                for signer_id, hiding, binding in self.nonce_commitments
            ],
            "group_nonce": self.group_nonce,
            "adaptor_point": self.adaptor_point,
        }


@dataclass(frozen=True)
class OutcomeAnnouncement:
    """Pre-funding per-tier outcome announcement (public data only).

    Commits to the ``oracle_set_id`` v2, tier, vault, ``P0``, the
    designated signer set, and each announced step's nonce
    commitments, group nonce, and adaptor point. CETs for the tier
    grid are adaptor-signed under the steps' adaptor points before
    funding; nothing secret is in this object.
    """

    oracle_set_id: str  # hex
    threshold_tier: str
    vault_id: str  # hex, lowercase
    p0_usd_cents: int
    signer_ids: tuple
    steps: tuple  # tuple[StepAnnouncement, ...], by cet_step
    version: int = 2

    def step_announcement(self, step: int) -> StepAnnouncement | None:
        for entry in self.steps:
            if entry.cet_step == step:
                return entry
        return None

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "oracle_set_id": self.oracle_set_id,
            "threshold_tier": self.threshold_tier,
            "vault_id": self.vault_id,
            "p0_usd_cents": self.p0_usd_cents,
            "signer_ids": list(self.signer_ids),
            "steps": [entry.to_dict() for entry in self.steps],
        }


class OutcomeV2State:
    """Secret signing state for one announcement (in-process only).

    Holds the designated signers' nonce pairs per announced step and
    the burn/release records. Holding this object means holding
    every designated signer's outcome nonce secrets for the vault;
    a deployment keeps each pair with its own oracle and persists
    burns durably before releasing partials (see module docstring).
    With a durable burn store attached (``burn_store_path`` at
    announcement or restore time) the burn/release records survive
    a restart; the nonce pairs never enter the store. The repr
    never shows nonce material.
    """

    def __init__(self, announcement: OutcomeAnnouncement, nonce_pairs):
        self._announcement = announcement
        # {step: {signer_id: (hiding, binding)}} -- secret. A
        # restored state may hold no pairs (re-release only) or a
        # subset of steps; signing checks coverage before burning.
        self._nonce_pairs = nonce_pairs
        self._burned_steps = set()
        self._released = None  # recorded outcome dict, once released
        self._burn_store_path = None  # absolute path, once attached
        self._burn_store_generation = None  # last generation on disk

    @property
    def announcement(self) -> OutcomeAnnouncement:
        return self._announcement

    @property
    def burned_steps(self) -> tuple:
        """Steps whose nonce pairs are burned (signed or attempted)."""
        return tuple(sorted(self._burned_steps))

    @property
    def released_outcome(self) -> dict | None:
        """Copy of the released outcome, or None if none released."""
        return copy.deepcopy(self._released)

    @property
    def burn_store_path(self) -> str | None:
        """Durable burn store path, or None for in-memory burns."""
        return self._burn_store_path

    @property
    def burn_store_generation(self) -> int | None:
        """Last burn-store generation this state saw or wrote.

        None without a store. A caller who remembers the generation
        across restarts can detect a rollback to an older store
        file by comparing; the file alone cannot (module docstring).
        """
        return self._burn_store_generation

    def __repr__(self) -> str:
        return (
            f"OutcomeV2State(tier={self._announcement.threshold_tier!r}, "
            f"vault_id={self._announcement.vault_id[:16]!r}..., "
            f"steps={len(self._announcement.steps)}, "
            f"burned={sorted(self._burned_steps)}, "
            f"released={self._released is not None}, "
            f"durable_burns={self._burn_store_path is not None})"
        )

    # -- durable burn store (see the module docstring) --

    def _attach_burn_store(self, path, *, create_if_absent, tier_pubkey):
        """Bind this state to the burn store at ``path``.

        Under the store lock: an existing store is loaded
        fail-closed and its burns/release adopted; a missing store
        is initialized (generation 1, nothing burned) only when
        ``create_if_absent`` -- announcement time, before anything
        is funded under the announcement -- and refused otherwise,
        so a lost burn record never silently un-burns every step.
        """
        self._burn_store_path = _normalize_burn_store_path(path)
        with _burn_store_lock(self._burn_store_path):
            if _burn_store_exists(self._burn_store_path):
                generation, burned, released = _load_burn_store(
                    self._burn_store_path, self._announcement, tier_pubkey
                )
                self._burn_store_generation = generation
                self._merge_burns_locked(burned, released)
            elif create_if_absent:
                self._burn_store_generation = 0
                self._persist_burn_store_locked(exclusive=True)
            else:
                raise OutcomeV2Error(
                    f"burn store {self._burn_store_path!r} does not "
                    "exist; refusing to restore outcome state "
                    "without its burn record -- starting empty would "
                    "un-burn every step and could re-sign under a "
                    "burned nonce pair. Recover the store file or "
                    "treat the announcement as stranded."
                )

    def _merge_burns_locked(self, burned, released):
        """Merge disk burns into memory monotonically (lock held).

        Memory never shrinks: a rolled-back or stale disk state
        cannot un-burn a step or un-release an outcome this process
        already knows, and two different recorded releases are a
        conflict that refuses. Returns True when memory now holds
        more than the disk state that was merged in.
        """
        if (
            released is not None
            and self._released is not None
            and released != self._released
        ):
            raise OutcomeV2Error(
                "burn store records a different released outcome "
                "than this state already released; refusing to sign "
                "or re-release until an operator reconciles the "
                "conflicting burn records (spec section 5.4)."
            )
        merged_burned = self._burned_steps | set(burned)
        merged_released = (
            self._released if self._released is not None else released
        )
        changed = (
            merged_burned != set(burned)
            or merged_released != released
        )
        self._burned_steps = merged_burned
        self._released = copy.deepcopy(merged_released)
        return changed

    def _sync_burn_store_locked(self, tier_pubkey):
        """Re-read the store under the lock and merge (lock held).

        Every durable signing call starts here, so a burn or release
        recorded by another process/object after this state was
        created is seen before any check. If memory knows burns the
        disk does not (a rollback, or a burn whose persist failed
        in this process), the merged state is healed back to disk
        before proceeding. A vanished or corrupt store refuses:
        signing never proceeds on memory alone once a store is
        attached.
        """
        if not _burn_store_exists(self._burn_store_path):
            raise OutcomeV2Error(
                f"burn store {self._burn_store_path!r} vanished "
                "after this state attached to it; refusing to sign "
                "without the burn record."
            )
        generation, burned, released = _load_burn_store(
            self._burn_store_path, self._announcement, tier_pubkey
        )
        self._burn_store_generation = generation
        if self._merge_burns_locked(burned, released):
            self._persist_burn_store_locked()

    def _persist_burn_store_locked(self, *, exclusive=False):
        """Fsync the current burns/release to disk (lock held).

        On failure the in-memory burn/release stands (fail closed:
        a step this process burned is never signed again here) and
        ``OutcomeV2Error`` is raised; the caller must not produce
        partials or return an outcome on the back of a burn that
        is not durable.
        """
        generation = (self._burn_store_generation or 0) + 1
        if generation > _MAX_BURN_STORE_GENERATION:
            raise OutcomeV2Error(
                "burn store generation exhausted; refusing to sign."
            )
        payload = {
            "announcement_fingerprint": outcome_announcement_fingerprint(
                self._announcement
            ),
            "burned_steps": sorted(self._burned_steps),
            "released_outcome": copy.deepcopy(self._released),
        }
        try:
            _write_burn_store(
                self._burn_store_path, generation, payload,
                exclusive=exclusive,
            )
        except _BurnStoreWriteError as exc:
            if exc.after_replace:
                # The new generation may already be the file's
                # contents; the next sync re-reads and corrects
                # this either way.
                self._burn_store_generation = generation
            raise OutcomeV2Error(str(exc)) from exc
        self._burn_store_generation = generation


# --- Durable burn store (opt-in; see the module docstring) ---
#
# Envelope and write discipline mirror prototype/engine/
# engine_store.py; the advisory lock and the burn-before-partials /
# release-record-before-return ordering mirror the Phase 1 event
# burn in prototype/satd-oracle/attest.py. The payload carries only
# public/derived data: the announcement fingerprint, the burned
# step set, and the released outcome (public once released). Nonce
# pairs and shares are never persisted.

_BURN_ENVELOPE_FIELDS = frozenset(
    {"format", "version", "generation", "payload", "sha256"}
)
_BURN_PAYLOAD_FIELDS = frozenset(
    {"announcement_fingerprint", "burned_steps", "released_outcome"}
)
_MAX_BURN_STORE_GENERATION = 2**63 - 1
# An honest store is ~1 KB (fingerprint, step list, one outcome).
# The cap keeps a hostile or corrupted file from being read
# unboundedly before it is refused, as in attest.py.
_MAX_BURN_STORE_BYTES = 1_000_000


class _BurnStoreWriteError(OutcomeV2Error):
    """A store write failure; ``after_replace`` marks ambiguity."""

    def __init__(self, message, *, after_replace=False):
        super().__init__(message)
        self.after_replace = after_replace


def _canonical_bytes(value) -> bytes:
    """Canonical JSON bytes: sorted keys, compact, ASCII-escaped."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def outcome_announcement_fingerprint(announcement) -> str:
    """SHA-256 fingerprint of the exact announcement (hex).

    Over the canonical JSON of ``announcement.to_dict()`` -- oracle
    set, tier, vault, ``P0``, designated set, and every step's
    commitments, ``R_m``, and ``T(m)`` -- so two announcements that
    differ anywhere (another vault, tier, step grid, or nonce
    material) have different fingerprints and cannot share a burn
    store. Accepts an ``OutcomeAnnouncement`` or its dict form
    (parsed strictly first).
    """
    if isinstance(announcement, dict):
        announcement = outcome_announcement_from_dict(announcement)
    if not isinstance(announcement, OutcomeAnnouncement):
        raise OutcomeV2Error(
            "announcement must be an OutcomeAnnouncement or its dict."
        )
    return hashlib.sha256(
        _canonical_bytes(announcement.to_dict())
    ).hexdigest()


def _burn_store_checksum(generation, payload) -> str:
    return hashlib.sha256(_canonical_bytes(
        {"generation": generation, "payload": payload}
    )).hexdigest()


def _normalize_burn_store_path(path) -> str:
    if isinstance(path, bytes):
        raise OutcomeV2Error(
            f"burn_store_path must be str or PathLike, not {path!r}."
        )
    try:
        normalized = os.fspath(path)
    except TypeError as exc:
        raise OutcomeV2Error(
            f"burn_store_path must be str or PathLike, not {path!r}."
        ) from exc
    if not isinstance(normalized, str) or not normalized:
        raise OutcomeV2Error(
            f"burn_store_path must be a non-empty string, not {path!r}."
        )
    return os.path.abspath(normalized)


def _burn_filesystem_check(check, *args):
    """Run an ``owner_lock`` filesystem check as ``OutcomeV2Error``.

    The roster state/anchor wrap ``OwnerLockError`` in their own
    error types the same way; burn-store callers have always
    caught ``OutcomeV2Error``, so the shared helpers' refusals
    are converted here, message unchanged, never leaked as a
    different exception type.
    """
    try:
        check(*args)
    except OwnerLockError as exc:
        raise OutcomeV2Error(str(exc)) from exc


class _BurnStoreLock:
    """Exclusive advisory lock on ``<store>.lock`` (Phase 1 style).

    Blocking ``flock``: a racing signer waits, then re-reads the
    store and sees the winner's burn/release. The lock file is
    created mode 0600, never followed through a symlink, and never
    unlinked (unlinking would let a waiter and a newcomer hold
    locks on different inodes); an empty ``.lock`` file beside the
    store is expected. Each acquisition opens its own descriptor,
    so threads and objects in one process serialize too. Without
    ``fcntl`` (non-POSIX) durable signing refuses rather than
    running unlocked.

    Every acquisition is also the filesystem-resistance gate
    (module docstring), mirroring the roster write lock: the
    directory chain and any existing store file are checked
    before the lock file is created or opened, so those refusals
    create nothing and leave every file byte-identical, and the
    lock file itself is ownership-checked before opening and
    hard-link/ownership-checked on the opened descriptor before
    ``fchmod``/``flock``. Every attach, load, write, and signing
    sequence passes through this lock, so no durable entry point
    skips the checks.
    """

    def __init__(self, store_path):
        self._store_path = store_path
        self._lock_path = store_path + ".lock"
        self._fd = None

    def __enter__(self):
        if fcntl is None:
            raise OutcomeV2Error(
                "no fcntl on this platform, so the burn-store lock "
                "cannot be held; refusing durable outcome signing "
                "unlocked (run the oracle on a POSIX machine)."
            )
        # Re-checked on every lock acquisition, not only at
        # attach: a directory chain made group/other-writable
        # (non-sticky), or handed to another user, after opening
        # refuses the next signing sequence instead of letting
        # another local user replace the burn record (rolling
        # burns back) or the lock file mid-lifetime. A missing
        # parent directory refuses here too, before anything is
        # created; the store never creates directories.
        _burn_filesystem_check(
            check_state_directory, self._store_path, "burn store"
        )
        # An existing store file is checked (symlink, regular,
        # foreign-owned, hard-linked) before the lock file is
        # created or opened, so those refusals create nothing:
        # a hard-linked alias would carry a different ``.lock``
        # and could sign concurrently over the same burn
        # record, and a foreign-owned store was not written by
        # this user. A missing store is fine here; attach
        # decides whether creating it is allowed.
        _check_burn_store_path(self._store_path, "use")
        if os.path.islink(self._lock_path):
            raise OutcomeV2Error(
                f"burn store lock path {self._lock_path!r} is a "
                "symlink; refusing."
            )
        # An existing lock name is ownership-checked before it
        # is opened (a foreign-owned squat may not even open:
        # fs.protected_regular in a sticky directory, or mode
        # 0600); the fstat check after opening is authoritative
        # for the inode actually used.
        try:
            existing = os.lstat(self._lock_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise OutcomeV2Error(
                f"cannot stat burn store lock "
                f"{self._lock_path!r}: {exc}; refusing."
            ) from exc
        if existing is not None and stat.S_ISREG(existing.st_mode):
            _burn_filesystem_check(
                refuse_foreign_owned,
                existing, self._lock_path, "burn store lock",
            )
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except OSError as exc:
            raise OutcomeV2Error(
                f"cannot open burn store lock {self._lock_path!r}: "
                f"{exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OutcomeV2Error(
                    f"burn store lock {self._lock_path!r} is not a "
                    "regular file; refusing."
                )
            # Foreign-owned before fchmod: a squatted
            # world-writable lock name opens fine but fchmod
            # would raise a raw PermissionError, and the
            # squatter could unlink/replace the inode at will,
            # defeating the exclusion. Hard-linked likewise:
            # the alias name can unlink/replace this lock.
            _burn_filesystem_check(
                refuse_foreign_owned,
                info, self._lock_path, "burn store lock",
            )
            _burn_filesystem_check(
                refuse_hard_linked,
                info, self._lock_path, "burn store lock",
            )
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
        return False


def _burn_store_lock(store_path):
    return _BurnStoreLock(store_path)


def _check_burn_store_path(store_path, action) -> bool:
    """Refuse an unsafe existing store; return whether it exists.

    Symlink and non-regular paths refuse as before; an existing
    regular store file additionally refuses when it is
    foreign-owned or hard-linked (checked on the ``lstat``, so
    a foreign file that cannot even be opened refuses
    explicitly as foreign-owned, and a hard-linked alias --
    which would carry a different ``.lock`` over the same burn
    record -- refuses under either name). Called before lock
    acquisition, at load, and before the atomic replace at
    write, so a link or owner appearing mid-lifetime refuses
    the next touch byte-identically.
    """
    if os.path.islink(store_path):
        raise OutcomeV2Error(
            f"burn store path {store_path!r} is a symlink; "
            f"refusing to {action} through it."
        )
    try:
        info = os.lstat(store_path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise OutcomeV2Error(
            f"cannot stat burn store {store_path!r}: {exc}"
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise OutcomeV2Error(
            f"burn store path {store_path!r} is not a regular "
            f"file; refusing to {action}."
        )
    _burn_filesystem_check(
        refuse_foreign_owned, info, store_path, "burn store"
    )
    _burn_filesystem_check(
        refuse_hard_linked, info, store_path, "burn store"
    )
    return True


def _burn_store_exists(store_path) -> bool:
    return _check_burn_store_path(store_path, "use")


def _require_json_value(value, what, depth=0):
    """Reject anything JSON cannot round-trip exactly (floats etc.).

    ``1.0 == 1`` in Python, so a float step/price could otherwise
    slip past equality checks and serialize differently from the
    state the signer derives; engine_store.py rejects the same.
    """
    if depth > 64:
        raise OutcomeV2Error(f"{what} is nested too deeply.")
    if value is None or isinstance(value, (str, bool)):
        return
    if _is_int(value):
        return
    if isinstance(value, list):
        for item in value:
            _require_json_value(item, what, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise OutcomeV2Error(
                    f"{what} has a non-string key {key!r}."
                )
            _require_json_value(item, what, depth + 1)
        return
    raise OutcomeV2Error(
        f"{what} contains a non-JSON value {value!r} "
        f"({type(value).__name__}); burn state must be exact "
        "JSON types."
    )


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(name):
    raise ValueError(f"non-JSON constant {name!r}")


def _is_lower_hex(value, length) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(char in _HEX_LOWER for char in value)
    )


def _validate_released_outcome(announcement, outcome, tier_pubkey):
    """Validate a recorded released outcome against its announcement.

    The load-time half of ``verify_outcome_v2`` that needs no price
    evidence (see the module docstring for exactly what this does
    and does not prove). Raises ``OutcomeV2Error`` on any
    malformation; returns a deep copy in canonical form.
    """
    def refuse(why):
        raise OutcomeV2Error(
            f"recorded released outcome does not validate against "
            f"the announcement: {why}; refusing to load the burn "
            "store."
        )

    if not isinstance(outcome, dict) or set(outcome) != _OUTCOME_FIELDS:
        refuse("fields are not exactly the attested field set")
    if not _is_int(outcome["version"]) or outcome["version"] != 2:
        refuse("version is not 2")
    # Canonical binding: the writer emits lowercase hex and the
    # announcement's exact values; anything else is hand-edited.
    for field, expected in (
        ("oracle_set_id", announcement.oracle_set_id),
        ("threshold_tier", announcement.threshold_tier),
        ("vault_id", announcement.vault_id),
        ("p0_usd_cents", announcement.p0_usd_cents),
    ):
        if outcome[field] != expected or (
            field == "p0_usd_cents" and not _is_int(outcome[field])
        ):
            refuse(f"{field} does not match the announcement")
    if not isinstance(outcome["signer_ids"], list) or not all(
        _is_int(signer_id) for signer_id in outcome["signer_ids"]
    ) or outcome["signer_ids"] != list(announcement.signer_ids):
        refuse("signer_ids do not match the designated announced set")
    locktime = outcome["cet_locktime"]
    if announcement.threshold_tier == "fallback":
        # Equality with maturity_at + 72h needs caller maturity
        # state and is checked on the signing path, not at load.
        if not _is_int(locktime) or locktime <= 0:
            refuse("fallback cet_locktime must be a positive integer")
    elif locktime is not None:
        refuse("cet_locktime must be null outside the fallback tier")
    price = outcome["attested_price_usd_cents"]
    step = outcome["cet_step"]
    if not _is_int(price) or price <= 0:
        refuse("attested_price_usd_cents must be a positive integer")
    if not _is_int(step) or not 0 <= step < CET_COUNT:
        refuse(f"cet_step outside 0..{CET_COUNT - 1}")
    step_announcement = announcement.step_announcement(step)
    if step_announcement is None:
        refuse(f"cet_step {step} was not announced")
    if outcome["price_bps"] != price_bps_for_step(step) or not _is_int(
        outcome["price_bps"]
    ):
        refuse("price_bps does not match cet_step")
    if outcome["grid_price_usd_cents"] != cet_grid_price_cents(
        announcement.p0_usd_cents, step
    ) or not _is_int(outcome["grid_price_usd_cents"]):
        refuse("grid_price_usd_cents does not match cet_step/P0")
    if nearest_cet_step(price, announcement.p0_usd_cents) != step:
        refuse("cet_step is not the nearest grid step of the price")
    message = outcome_message_v2(
        oracle_set_id=bytes.fromhex(announcement.oracle_set_id),
        tier=announcement.threshold_tier,
        vault_id=bytes.fromhex(announcement.vault_id),
        p0_cents=announcement.p0_usd_cents,
        step=step,
    )
    if outcome["outcome_message"] != message.hex():
        refuse("outcome_message does not recompute from the announcement")
    if outcome["group_nonce"] != step_announcement.group_nonce:
        refuse("group_nonce is not the announced R_m for the step")
    if outcome["adaptor_point"] != step_announcement.adaptor_point:
        refuse("adaptor_point is not the announced T(m) for the step")
    if not _is_lower_hex(outcome["signature"], 128):
        refuse("signature must be 128 lowercase hex chars")
    signature = bytes.fromhex(outcome["signature"])
    if signature[:32].hex() != step_announcement.group_nonce:
        refuse("signature R is not the announced group nonce R_m")
    if outcome["adaptation_secret"] != signature[32:].hex():
        refuse("adaptation_secret is not the signature scalar")
    scalar = _bip340._int_from_bytes(signature[32:])
    if not 1 <= scalar <= _N - 1:
        refuse("signature scalar out of range")
    if _encode_point(_jac_mul(scalar, _G)) != bytes.fromhex(
        step_announcement.adaptor_point
    ):
        refuse("s*G is not the announced adaptor point T(m)")
    if tier_pubkey is not None:
        # With the tier key known, also prove the announced R_m/T(m)
        # derive from the step's commitments and the recorded
        # signature is the tier's -- the parts load cannot prove
        # from the announcement alone.
        try:
            recomputed_r = _group_nonce_x(
                _TierPublicShell(
                    announcement.threshold_tier, tier_pubkey
                ),
                message,
                step_announcement.commitments(),
            )
            recomputed_t = adaptor_point_v2(
                tier_pubkey, recomputed_r, message
            )
        except (OutcomeV2Error, frost.FrostError) as exc:
            refuse(str(exc))
        if recomputed_r.hex() != step_announcement.group_nonce:
            refuse("announced group_nonce does not derive from the "
                   "step's nonce commitments")
        if recomputed_t.hex() != step_announcement.adaptor_point:
            refuse("announced adaptor_point does not recompute as "
                   "R_m + e*P_tier")
        if not _bip340.schnorr_verify(tier_pubkey, message, signature):
            refuse("signature does not verify under the tier key")
    return copy.deepcopy(outcome)


def _load_burn_store(store_path, announcement, tier_pubkey):
    """Load and validate the store; return (generation, burned, released).

    Fail closed on every doubt -- corruption, truncation, checksum
    mismatch, unknown format/version, announcement mismatch,
    malformed burned set, or a released outcome that does not
    validate -- and never fall back to empty burns. The caller
    holds the store lock and has checked the file exists. The
    filesystem checks are repeated here anyway (``lstat``
    before opening, so a foreign-owned or hard-linked store
    swapped in since the caller's check refuses explicitly
    instead of as a bare open failure; ``fstat`` on the opened
    descriptor, so the inode checked is the inode read).
    """
    def corrupt(reason):
        return OutcomeV2Error(
            f"burn store {store_path!r} is not a valid "
            f"{BURN_STORE_FORMAT} envelope: {reason}; refusing to "
            "sign or start from empty burns -- a burn record that "
            "cannot be proven intact is an operator problem, not a "
            "state to guess around."
        )

    if not _check_burn_store_path(store_path, "load"):
        raise corrupt("missing at load time")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(store_path, flags)
    except OSError as exc:
        raise corrupt(f"cannot open ({exc})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise corrupt("not a regular file")
        _burn_filesystem_check(
            refuse_foreign_owned, info, store_path, "burn store"
        )
        _burn_filesystem_check(
            refuse_hard_linked, info, store_path, "burn store"
        )
        if info.st_mode & 0o077:
            raise corrupt(
                "mode grants group/other access; the burn record "
                "is written mode 0600 and a wider mode means the "
                "file was replaced or copied carelessly (chmod "
                "0600 after verifying it is the genuine record)"
            )
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_BURN_STORE_BYTES:
                raise corrupt(
                    f"larger than {_MAX_BURN_STORE_BYTES} bytes; an "
                    "honest burn store is about 1 KB"
                )
            chunks.append(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        raise corrupt(f"cannot read ({exc})") from exc
    finally:
        os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise corrupt(f"not UTF-8 ({exc})") from exc
    try:
        envelope = json.loads(
            text, object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise corrupt(f"not valid JSON ({exc})") from exc
    if not isinstance(envelope, dict) or set(envelope) != (
        _BURN_ENVELOPE_FIELDS
    ):
        raise corrupt(
            f"envelope keys must be exactly "
            f"{sorted(_BURN_ENVELOPE_FIELDS)}"
        )
    if envelope["format"] != BURN_STORE_FORMAT:
        raise corrupt(f"format is {envelope['format']!r}")
    version = envelope["version"]
    if not _is_int(version) or version != BURN_STORE_VERSION:
        raise corrupt(f"unsupported version {version!r}")
    generation = envelope["generation"]
    if not _is_int(generation) or not (
        1 <= generation <= _MAX_BURN_STORE_GENERATION
    ):
        raise corrupt(
            f"generation must be an integer in "
            f"[1, {_MAX_BURN_STORE_GENERATION}], not {generation!r}"
        )
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != (
        _BURN_PAYLOAD_FIELDS
    ):
        raise corrupt(
            f"payload keys must be exactly "
            f"{sorted(_BURN_PAYLOAD_FIELDS)}"
        )
    checksum = envelope["sha256"]
    if not _is_lower_hex(checksum, 64):
        raise corrupt("sha256 must be 64 lowercase hex characters")
    try:
        _require_json_value(payload, "burn store payload")
    except OutcomeV2Error as exc:
        raise corrupt(str(exc)) from exc
    if not hmac.compare_digest(
        _burn_store_checksum(generation, payload), checksum
    ):
        raise corrupt(
            "sha256 checksum mismatch (corruption or tampering; a "
            "hand-edited un-burn that does not recompute the "
            "checksum refuses here)"
        )
    fingerprint = payload["announcement_fingerprint"]
    if not _is_lower_hex(fingerprint, 64):
        raise corrupt(
            "announcement_fingerprint must be 64 lowercase hex chars"
        )
    if fingerprint != outcome_announcement_fingerprint(announcement):
        raise OutcomeV2Error(
            f"burn store {store_path!r} belongs to a different "
            "announcement (fingerprint mismatch: another oracle "
            "set, tier, vault, P0, designated set, or step grid); "
            "refusing to apply its burns to this announcement or "
            "to overwrite it. Use one burn store per announcement."
        )
    burned = payload["burned_steps"]
    if not isinstance(burned, list) or not all(
        _is_int(step) for step in burned
    ):
        raise corrupt("burned_steps must be a list of integers")
    if burned != sorted(set(burned)):
        raise corrupt("burned_steps must be sorted and unique")
    announced = {entry.cet_step for entry in announcement.steps}
    if not set(burned) <= announced:
        raise corrupt(
            "burned_steps names a step that was not announced"
        )
    released = payload["released_outcome"]
    if released is not None:
        released = _validate_released_outcome(
            announcement, released, tier_pubkey
        )
        if released["cet_step"] not in burned:
            raise corrupt(
                "released outcome's step is not in burned_steps; a "
                "release without its nonce burn is not a state the "
                "signer produces"
            )
    return generation, tuple(burned), released


def _write_burn_store(store_path, generation, payload, *, exclusive):
    """Write one envelope durably (caller holds the store lock).

    Temp file in the same directory, mode 0600 from creation
    (``mkstemp``), fsynced before it takes the store's name, then
    the directory is fsynced. The initial write takes the name via
    ``os.link`` with ``exclusive=True`` so it can never overwrite a
    store that appeared after the existence check; later writes
    atomically replace. A symlink swapped in at the store path is
    refused before the rename and its target left untouched; so
    is an existing store that has become foreign-owned or
    hard-linked since the load (``_check_burn_store_path`` runs
    before the temp file is created and again before the
    link/replace, and a refusal leaves the store byte-identical
    with the temp file unlinked). The temp file itself is the
    only other file this module creates: ``mkstemp`` in the
    already-checked directory, mode 0600, single-linked, and
    gone (renamed or unlinked) before the write returns.
    """
    envelope = {
        "format": BURN_STORE_FORMAT,
        "version": BURN_STORE_VERSION,
        "generation": generation,
        "payload": payload,
        "sha256": _burn_store_checksum(generation, payload),
    }
    data = (
        json.dumps(
            envelope, sort_keys=True, indent=2, ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("ascii")
    parent = os.path.dirname(store_path)
    tmp_path = None
    replaced = False
    try:
        exists = _check_burn_store_path(store_path, "save")
        if exclusive and exists:
            raise _BurnStoreWriteError(
                f"burn store {store_path!r} already exists; "
                "refusing to overwrite a burn record at "
                "announcement time."
            )
        if not exclusive and not exists:
            raise _BurnStoreWriteError(
                f"burn store {store_path!r} vanished before the "
                "burn could be persisted; refusing to recreate it "
                "silently."
            )
        fd, tmp_path = tempfile.mkstemp(
            dir=parent,
            prefix="." + os.path.basename(store_path) + ".tmp-",
        )
        with os.fdopen(fd, "wb") as tmp:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        _check_burn_store_path(store_path, "save")
        if exclusive:
            try:
                os.link(tmp_path, store_path)
            except FileExistsError as exc:
                raise _BurnStoreWriteError(
                    f"burn store {store_path!r} was created "
                    "concurrently; it was not overwritten."
                ) from exc
            replaced = True
            os.unlink(tmp_path)
            tmp_path = None
        else:
            os.replace(tmp_path, store_path)
            tmp_path = None
            replaced = True
        dir_fd = os.open(
            parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except _BurnStoreWriteError:
        raise
    except OutcomeV2Error as exc:
        raise _BurnStoreWriteError(
            str(exc), after_replace=replaced
        ) from exc
    except OSError as exc:
        raise _BurnStoreWriteError(
            f"cannot persist burn store generation {generation} "
            f"to {store_path!r}: {exc}; the burn/release stands "
            "in this process and nothing may be signed or returned "
            "on the back of it until it is durable",
            after_replace=replaced,
        ) from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass



class OutcomeBurnRecord:
    """One signer's burn/release record for one announcement.

    The distributed counterpart of ``OutcomeV2State``'s burns: it
    holds no share and no nonce pairs, only the burned-step set and
    the released outcome for exactly one announcement, optionally
    persisted in the same durable burn store format (one store file
    per signer per announcement; the fingerprint binds it to the
    announcement, never to a signer, so each signer keeps its own
    file). With ``burn_store_path`` the record attaches under the
    store lock at construction -- an existing store is loaded
    fail-closed, a missing one is initialized only when
    ``create_if_absent`` (first announcement acceptance, before
    anything is funded or signed) and refused otherwise, so a lost
    burn record never silently un-burns a step. Signing sequences
    run inside ``locked()``: the store is re-read and merged under
    the advisory lock, ``burn_step`` fsyncs the nonce burn before
    the caller produces its partial, and ``record_release`` fsyncs
    the release before the caller hands the outcome out. Without a
    store the burns are in-memory only. The checksum/rollback and
    crash-window limits of the store are the module docstring's,
    unchanged.
    """

    def __init__(self, announcement, *, burn_store_path=None,
                 tier_pubkey=None, create_if_absent=True):
        if isinstance(announcement, dict):
            announcement = outcome_announcement_from_dict(announcement)
        elif isinstance(announcement, OutcomeAnnouncement):
            announcement = outcome_announcement_from_dict(
                announcement.to_dict()
            )
        else:
            raise OutcomeV2Error(
                "announcement must be an OutcomeAnnouncement or its dict."
            )
        # An empty-pairs state is exactly the burn/release half of
        # OutcomeV2State; reusing it keeps one store implementation.
        self._state = OutcomeV2State(announcement, {})
        self._lock_depth = 0
        if burn_store_path is not None:
            self._state._attach_burn_store(
                burn_store_path,
                create_if_absent=create_if_absent,
                tier_pubkey=tier_pubkey,
            )

    @property
    def announcement(self) -> OutcomeAnnouncement:
        return self._state.announcement

    @property
    def burned_steps(self) -> tuple:
        return self._state.burned_steps

    @property
    def released_outcome(self) -> dict | None:
        return self._state.released_outcome

    @property
    def burn_store_path(self) -> str | None:
        return self._state.burn_store_path

    @property
    def burn_store_generation(self) -> int | None:
        return self._state.burn_store_generation

    @contextlib.contextmanager
    def locked(self, tier_pubkey=None):
        """Hold the burn-store lock, store re-read and merged.

        A no-op context without a durable store. ``tier_pubkey``,
        when known, lets the load additionally prove the recorded
        release under the tier key, as in ``sign_outcome_v2``.
        """
        if self._state._burn_store_path is None:
            self._lock_depth += 1
            try:
                yield self
            finally:
                self._lock_depth -= 1
            return
        with _burn_store_lock(self._state._burn_store_path):
            self._state._sync_burn_store_locked(tier_pubkey)
            self._lock_depth += 1
            try:
                yield self
            finally:
                self._lock_depth -= 1

    def _require_locked_if_durable(self, action):
        if (
            self._state._burn_store_path is not None
            and self._lock_depth == 0
        ):
            raise OutcomeV2Error(
                f"{action} on a durable burn record must run inside "
                "locked(), so the burn/release is checked and "
                "persisted under the store lock."
            )

    def burn_step(self, step):
        """Burn ``step`` before any partial exists; persist if durable.

        The caller must hold ``locked()`` when a store is attached.
        On a persist failure the burn stands in memory and
        ``OutcomeV2Error`` is raised: the caller must not produce a
        partial on the back of a burn that is not durable.
        """
        self._require_locked_if_durable("burn_step")
        if self._state.announcement.step_announcement(step) is None:
            raise OutcomeV2Error(
                f"CET step {step!r} was not announced for this "
                "tier/vault; refusing to burn an unannounced step."
            )
        if step in self._state._burned_steps:
            raise OutcomeV2Error(
                f"step {step}'s nonce pair is already burned; it "
                "must never sign again."
            )
        self._state._burned_steps.add(step)
        if self._state._burn_store_path is not None:
            self._state._persist_burn_store_locked()

    def record_release(self, outcome):
        """Record the released outcome; persist if durable.

        Recording the identical outcome again heals a store whose
        earlier persist failed. A different recorded release is a
        conflict and refuses. The caller must hold ``locked()``
        when a store is attached, and must have verified the
        outcome (``verify_outcome_v2``) before recording it.
        """
        self._require_locked_if_durable("record_release")
        if not isinstance(outcome, dict):
            raise OutcomeV2Error("released outcome must be a dict.")
        if (
            self._state._released is not None
            and self._state._released != outcome
        ):
            raise OutcomeV2Error(
                "a different outcome was already released for this "
                "tier/vault; refusing to record a conflicting "
                "release (spec section 5.4)."
            )
        self._state._released = copy.deepcopy(outcome)
        if self._state._burn_store_path is not None:
            self._state._persist_burn_store_locked()


def _check_setup_matches_tier(setup, tier: str, tier_pubkeys) -> None:
    """The setup must be the declared tier's own key and threshold."""
    threshold = getattr(setup, "threshold", None)
    pubkey = getattr(setup, "group_pubkey", None)
    participant_ids = getattr(
        getattr(setup, "public", None), "participant_ids", None
    )
    if threshold != threshold_policy.TIER_THRESHOLDS[tier]:
        raise OutcomeV2Error(
            f"setup threshold {threshold!r} does not match the {tier} "
            f"tier threshold {threshold_policy.TIER_THRESHOLDS[tier]} "
            "(spec section 5.1)."
        )
    if pubkey != tier_pubkeys[tier]:
        raise OutcomeV2Error(
            f"setup group pubkey does not match the pinned {tier} "
            "tier pubkey; refusing to announce/sign a tier label with "
            "another tier's key (spec section 5.1)."
        )
    if tuple(participant_ids or ()) != tuple(
        range(1, threshold_policy.ORACLE_COUNT + 1)
    ):
        raise OutcomeV2Error(
            f"setup participants must be exactly signer ids "
            f"1..{threshold_policy.ORACLE_COUNT} (spec section 5.1)."
        )


def _check_signer_ids(signer_ids, tier: str, *, exact_threshold: bool):
    """Validate a signer id list; return it as a sorted tuple."""
    if not isinstance(signer_ids, (list, tuple)):
        raise OutcomeV2Error("signer_ids must be a list or tuple of ids.")
    if not all(_is_int(signer_id) for signer_id in signer_ids):
        raise OutcomeV2Error("signer ids must be integers (bool is not).")
    if len(set(signer_ids)) != len(signer_ids):
        raise OutcomeV2Error("duplicate signer id.")
    if not set(signer_ids) <= set(
        range(1, threshold_policy.ORACLE_COUNT + 1)
    ):
        raise OutcomeV2Error(
            f"signer ids must be within 1..{threshold_policy.ORACLE_COUNT} "
            "(signer not in the tier setup)."
        )
    threshold = threshold_policy.TIER_THRESHOLDS[tier]
    if len(signer_ids) < threshold:
        raise OutcomeV2Error(
            f"the {tier} tier needs at least {threshold} signers, got "
            f"{len(signer_ids)} (spec section 5.1)."
        )
    if exact_threshold and len(signer_ids) != threshold:
        raise OutcomeV2Error(
            f"the announced {tier} signer set must be exactly the "
            f"tier threshold ({threshold} signers): R_m is derived "
            "from the whole commitment list, so every announced "
            "signer must sign and a larger set only loses liveness."
        )
    return tuple(sorted(signer_ids))


def _check_nonce_pair(pair, what: str):
    try:
        hiding, binding = pair
    except (TypeError, ValueError) as exc:
        raise OutcomeV2Error(
            f"{what} must be a (hiding, binding) pair."
        ) from exc
    for label, value in (("hiding", hiding), ("binding", binding)):
        if not _is_int(value) or not 1 <= value <= _N - 1:
            raise OutcomeV2Error(
                f"{what} {label} nonce must be an integer in [1, n-1]."
            )
    if frost._nonce_scalar_key(hiding) == frost._nonce_scalar_key(binding):
        raise OutcomeV2Error(
            f"{what} reuses one value as both hiding and binding nonce "
            "(a negated scalar is the same nonce with a known sign)."
        )
    return (hiding, binding)



def _check_public_matches_tier(public, tier: str, tier_pubkeys) -> None:
    """The public parameters must be the declared tier's own key."""
    threshold = getattr(public, "threshold", None)
    pubkey = getattr(public, "group_pubkey", None)
    participant_ids = getattr(public, "participant_ids", None)
    if threshold != threshold_policy.TIER_THRESHOLDS[tier]:
        raise OutcomeV2Error(
            f"public threshold {threshold!r} does not match the "
            f"{tier} tier threshold "
            f"{threshold_policy.TIER_THRESHOLDS[tier]} (spec section 5.1)."
        )
    if pubkey != tier_pubkeys[tier]:
        raise OutcomeV2Error(
            f"public group pubkey does not match the pinned {tier} "
            "tier pubkey; refusing to announce/sign a tier label "
            "with another tier's key (spec section 5.1)."
        )
    if tuple(participant_ids or ()) != tuple(
        range(1, threshold_policy.ORACLE_COUNT + 1)
    ):
        raise OutcomeV2Error(
            f"public participants must be exactly signer ids "
            f"1..{threshold_policy.ORACLE_COUNT} (spec section 5.1)."
        )


def outcome_nonce_commitment(signer_id, pair) -> frost.NonceCommitment:
    """Public commitment of one signer's secret nonce pair.

    Validates the pair exactly as announcement creation does and
    returns ``(signer_id, hiding*G, binding*G)`` compressed. This
    is the only thing a designated signer publishes at announcement
    time in the distributed path; the pair itself never leaves the
    signer.
    """
    if not _is_int(signer_id) or not (
        1 <= signer_id <= threshold_policy.ORACLE_COUNT
    ):
        raise OutcomeV2Error(
            f"signer_id must be within "
            f"1..{threshold_policy.ORACLE_COUNT}."
        )
    hiding, binding = _check_nonce_pair(
        pair, f"nonce pair of signer {signer_id}"
    )
    return frost.NonceCommitment(
        signer_id=signer_id,
        hiding=_encode_point(_jac_mul(hiding, _G)),
        binding=_encode_point(_jac_mul(binding, _G)),
    )


def build_outcome_announcement(
    *, tier, public, signer_ids, tier_pubkeys, vault_id, p0_cents,
    commitments_by_step,
) -> OutcomeAnnouncement:
    """Build the public announcement from public commitments only.

    The share-independent half of ``create_outcome_announcement``:
    ``commitments_by_step`` maps each announced CET step to
    ``{signer_id: frost.NonceCommitment}`` covering exactly the
    designated set (exactly the tier threshold). Every commitment
    point must be a valid compressed point, hiding must differ
    from binding, and no commitment x-coordinate may repeat
    anywhere in the announcement (a repeated x means reused nonce
    material: the negated point is the same scalar with a known
    sign, so whole encoded points are never compared). Per step the group nonce ``R_m`` and adaptor point
    ``T(m)`` are derived exactly as in-process announcement
    creation derives them, so for the same nonce pairs the result
    is identical to ``create_outcome_announcement``'s announcement.
    The distributed outcome coordinator in ``auth_transport.py``
    aggregates the designated signers' published commitments
    through this function; it never sees a nonce pair or a share.
    """
    if not isinstance(tier, str) or tier not in threshold_policy.TIER_THRESHOLDS:
        raise OutcomeV2Error(
            f"tier must be one of {list(attestation_v2.TIER_ORDER)} "
            "(spec section 5.1)."
        )
    oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)
    _check_public_matches_tier(public, tier, tier_pubkeys)
    designated = _check_signer_ids(signer_ids, tier, exact_threshold=True)
    if not _is_hex(vault_id, 64):
        raise OutcomeV2Error("vault_id must be 64 hex chars.")
    vault_id = vault_id.lower()
    if not _is_int(p0_cents) or not 0 < p0_cents <= 2**64 - 1:
        raise OutcomeV2Error("p0_cents must be a positive u64 integer.")
    if not isinstance(commitments_by_step, Mapping) or (
        not commitments_by_step
    ):
        raise OutcomeV2Error(
            "commitments_by_step must map each announced step to "
            "its designated signers' commitments."
        )
    announced_steps = []
    for step in commitments_by_step:
        price_bps_for_step(step)  # range/type check, named refusal
        announced_steps.append(step)
    announced_steps = tuple(sorted(announced_steps))

    tier_pubkey = tier_pubkeys[tier]
    seen_x = set()
    step_announcements = []
    for step in announced_steps:
        injected = commitments_by_step[step]
        if not isinstance(injected, Mapping) or (
            set(injected) != set(designated)
        ):
            raise OutcomeV2Error(
                f"nonce commitments for step {step} must cover "
                "exactly the designated signer set."
            )
        commitments = []
        for signer_id in designated:
            commitment = injected[signer_id]
            if not isinstance(commitment, frost.NonceCommitment) or (
                commitment.signer_id != signer_id
            ):
                raise OutcomeV2Error(
                    f"nonce commitment for signer {signer_id} at "
                    f"step {step} must be that signer's "
                    "NonceCommitment."
                )
            for label, encoded in (
                ("hiding", commitment.hiding),
                ("binding", commitment.binding),
            ):
                if not isinstance(encoded, bytes) or len(encoded) != 33:
                    raise OutcomeV2Error(
                        f"{label} commitment of signer {signer_id} "
                        f"at step {step} must be 33 bytes "
                        "(compressed point)."
                    )
                _decode_point(
                    encoded,
                    f"{label} commitment of signer {signer_id} "
                    f"at step {step}",
                )
                if frost._nonce_point_key(encoded) in seen_x:
                    raise OutcomeV2Error(
                        "a nonce commitment x-coordinate repeats "
                        "across the announcement; reused nonce "
                        "material (the negated point included) "
                        "leaks the signer's share."
                    )
                seen_x.add(frost._nonce_point_key(encoded))
            if commitment.hiding[1:] == commitment.binding[1:]:
                raise OutcomeV2Error(
                    f"signer {signer_id} at step {step} reuses one "
                    "point as both hiding and binding commitment."
                )
            commitments.append(commitment)
        commitments = tuple(commitments)
        message = outcome_message_v2(
            oracle_set_id=oracle_set_id,
            tier=tier,
            vault_id=bytes.fromhex(vault_id),
            p0_cents=p0_cents,
            step=step,
        )
        group_nonce_x = _group_nonce_x(public, message, commitments)
        # adaptor_point_v2 refuses R_x == P_x (group-secret leak).
        adaptor = adaptor_point_v2(tier_pubkey, group_nonce_x, message)
        step_announcements.append(
            StepAnnouncement(
                cet_step=step,
                price_bps=price_bps_for_step(step),
                grid_price_usd_cents=cet_grid_price_cents(p0_cents, step),
                nonce_commitments=tuple(
                    (c.signer_id, c.hiding.hex(), c.binding.hex())
                    for c in commitments
                ),
                group_nonce=group_nonce_x.hex(),
                adaptor_point=adaptor.hex(),
            )
        )
    return OutcomeAnnouncement(
        oracle_set_id=oracle_set_id.hex(),
        threshold_tier=tier,
        vault_id=vault_id,
        p0_usd_cents=p0_cents,
        signer_ids=designated,
        steps=tuple(step_announcements),
    )


def create_outcome_announcement(
    *,
    tier,
    setup,
    signer_ids,
    tier_pubkeys,
    vault_id,
    p0_cents,
    steps=None,
    nonce_pairs_by_step=None,
    burn_store_path=None,
) -> OutcomeV2State:
    """Announce one tier's outcome sessions for a vault (pre-funding).

    ``signer_ids`` is the designated set: exactly the tier threshold
    (see the module docstring for why). ``steps`` defaults to the
    full grid 0..300; a subset announces only those steps (signing
    an unannounced step later refuses) -- production announces the
    full grid, subsets exist for tests and partial rehearsals.
    ``nonce_pairs_by_step`` injects deterministic
    ``{step: {signer_id: (hiding, binding)}}`` pairs for tests only;
    by default every pair is drawn fresh from ``secrets``. Injected
    values must be distinct across every signer and step: a reused
    nonce value across two sessions leaks the signer's share.

    ``burn_store_path`` opts into durable burns (module docstring):
    a missing store is initialized empty before the state is
    returned -- so no CET is ever funded under an announcement
    whose burn record does not exist yet -- and an existing store
    must belong to this exact announcement (re-announcing the
    identical deterministic announcement reloads its burns; a
    fresh announcement reusing another announcement's store path
    refuses). Without it, burns are in-memory only.

    Returns the secret ``OutcomeV2State``; publish
    ``state.announcement`` (or its ``to_dict()``) before funding and
    adaptor-sign the tier grid under its adaptor points.
    """
    if not isinstance(tier, str) or tier not in threshold_policy.TIER_THRESHOLDS:
        raise OutcomeV2Error(
            f"tier must be one of {list(attestation_v2.TIER_ORDER)} "
            "(spec section 5.1)."
        )
    # Validates the pinned key set (distinct tier keys etc.) and
    # derives the commitment; never caller-claimed.
    oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)
    _check_setup_matches_tier(setup, tier, tier_pubkeys)
    designated = _check_signer_ids(signer_ids, tier, exact_threshold=True)
    if not _is_hex(vault_id, 64):
        raise OutcomeV2Error("vault_id must be 64 hex chars.")
    vault_id = vault_id.lower()
    if not _is_int(p0_cents) or not 0 < p0_cents <= 2**64 - 1:
        raise OutcomeV2Error("p0_cents must be a positive u64 integer.")
    if steps is None:
        announced_steps = tuple(range(CET_COUNT))
    else:
        if not isinstance(steps, (list, tuple)) or not steps:
            raise OutcomeV2Error("steps must be a non-empty list of CET steps.")
        if not all(_is_int(step) for step in steps):
            raise OutcomeV2Error("steps must be integers (bool is not).")
        if len(set(steps)) != len(steps):
            raise OutcomeV2Error("duplicate CET step in steps.")
        for step in steps:
            price_bps_for_step(step)  # range check, named refusal
        announced_steps = tuple(sorted(steps))

    if nonce_pairs_by_step is not None:
        if not isinstance(nonce_pairs_by_step, Mapping):
            raise OutcomeV2Error(
                "nonce_pairs_by_step must map step -> signer id -> pair."
            )
        if set(nonce_pairs_by_step) != set(announced_steps):
            raise OutcomeV2Error(
                "nonce_pairs_by_step must cover exactly the announced steps."
            )
    nonce_pairs = {}
    seen_values = set()
    for step in announced_steps:
        injected = (
            nonce_pairs_by_step[step]
            if nonce_pairs_by_step is not None else None
        )
        if injected is not None:
            if not isinstance(injected, Mapping) or (
                set(injected) != set(designated)
            ):
                raise OutcomeV2Error(
                    f"nonce pairs for step {step} must cover exactly "
                    "the designated signer set."
                )
        step_pairs = {}
        for signer_id in designated:
            if injected is not None:
                pair = _check_nonce_pair(
                    injected[signer_id],
                    f"nonce pair of signer {signer_id} at step {step}",
                )
            else:
                while True:
                    pair = (
                        secrets.randbelow(_N - 1) + 1,
                        secrets.randbelow(_N - 1) + 1,
                    )
                    keys = {frost._nonce_scalar_key(v) for v in pair}
                    if len(keys) == 2 and not keys & seen_values:
                        break
            for value in pair:
                if frost._nonce_scalar_key(value) in seen_values:
                    raise OutcomeV2Error(
                        "nonce values must be distinct across every "
                        "signer and step, negated scalars included; "
                        "a reused nonce pair leaks the signer's share."
                    )
                seen_values.add(frost._nonce_scalar_key(value))
            step_pairs[signer_id] = pair
        nonce_pairs[step] = step_pairs

    # Derivation from the public commitments is shared with the
    # distributed announcement path, so both produce the identical
    # announcement for the same nonce pairs.
    announcement = build_outcome_announcement(
        tier=tier,
        public=setup.public,
        signer_ids=designated,
        tier_pubkeys=tier_pubkeys,
        vault_id=vault_id,
        p0_cents=p0_cents,
        commitments_by_step={
            step: {
                signer_id: outcome_nonce_commitment(
                    signer_id, nonce_pairs[step][signer_id]
                )
                for signer_id in designated
            }
            for step in announced_steps
        },
    )
    state = OutcomeV2State(announcement, nonce_pairs)
    if burn_store_path is not None:
        state._attach_burn_store(
            burn_store_path,
            create_if_absent=True,
            tier_pubkey=tier_pubkeys[tier],
        )
    return state


_ANNOUNCEMENT_FIELDS = frozenset({
    "version", "oracle_set_id", "threshold_tier", "vault_id",
    "p0_usd_cents", "signer_ids", "steps",
})
_STEP_FIELDS = frozenset({
    "cet_step", "price_bps", "grid_price_usd_cents",
    "nonce_commitments", "group_nonce", "adaptor_point",
})
_COMMITMENT_FIELDS = frozenset({"signer_id", "hiding", "binding"})


def outcome_announcement_from_dict(record) -> OutcomeAnnouncement:
    """Parse an announcement dict strictly (structural checks only).

    Exact field sets, types, hex shapes, designated set of exactly
    the tier threshold, steps sorted and unique, commitments
    covering exactly the designated set with valid compressed
    points, and grid fields recomputed from ``P0``. Whether each
    ``group_nonce``/``adaptor_point`` actually derives from the
    commitments is judged by ``verify_outcome_v2`` for the step
    being settled (and by construction at announcement time).
    Raises ``OutcomeV2Error`` on any malformation.
    """
    if not isinstance(record, dict):
        raise OutcomeV2Error("announcement must be a JSON object (dict).")
    if not all(isinstance(key, str) for key in record):
        raise OutcomeV2Error("announcement field names must be strings.")
    if set(record) != _ANNOUNCEMENT_FIELDS:
        raise OutcomeV2Error(
            "announcement fields are not exactly the announced field set."
        )
    if not _is_int(record["version"]) or record["version"] != 2:
        raise OutcomeV2Error("announcement version is not 2.")
    if not _is_hex(record["oracle_set_id"], 64):
        raise OutcomeV2Error("oracle_set_id must be 64 hex chars.")
    tier = record["threshold_tier"]
    if not isinstance(tier, str) or tier not in threshold_policy.TIER_THRESHOLDS:
        raise OutcomeV2Error(
            f"threshold_tier must be one of "
            f"{list(attestation_v2.TIER_ORDER)} (spec section 5.1)."
        )
    if not _is_hex(record["vault_id"], 64):
        raise OutcomeV2Error("vault_id must be 64 hex chars.")
    p0_cents = record["p0_usd_cents"]
    if not _is_int(p0_cents) or not 0 < p0_cents <= 2**64 - 1:
        raise OutcomeV2Error("p0_usd_cents must be a positive u64 integer.")
    designated = _check_signer_ids(
        record["signer_ids"], tier, exact_threshold=True
    )
    if list(record["signer_ids"]) != list(designated):
        raise OutcomeV2Error("signer_ids must be sorted ascending.")
    raw_steps = record["steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise OutcomeV2Error("steps must be a non-empty list.")
    steps = []
    seen_commitment_x = set()
    for entry in raw_steps:
        if not isinstance(entry, dict) or not all(
            isinstance(key, str) for key in entry
        ):
            raise OutcomeV2Error("each announced step must be an object.")
        if set(entry) != _STEP_FIELDS:
            raise OutcomeV2Error(
                "announced step fields are not exactly the announced "
                "field set."
            )
        step = entry["cet_step"]
        price_bps = price_bps_for_step(step)  # also range-checks step
        if entry["price_bps"] != price_bps:
            raise OutcomeV2Error(f"price_bps does not match cet_step {step}.")
        if not _is_int(entry["grid_price_usd_cents"]) or (
            entry["grid_price_usd_cents"]
            != cet_grid_price_cents(p0_cents, step)
        ):
            raise OutcomeV2Error(
                f"grid_price_usd_cents does not match cet_step {step} "
                "and p0_usd_cents."
            )
        raw_commitments = entry["nonce_commitments"]
        if not isinstance(raw_commitments, list):
            raise OutcomeV2Error("nonce_commitments must be a list.")
        commitments = []
        for raw in raw_commitments:
            if not isinstance(raw, dict) or set(raw) != _COMMITMENT_FIELDS:
                raise OutcomeV2Error(
                    "nonce commitment fields are not exactly the "
                    "announced field set."
                )
            signer_id = raw["signer_id"]
            if not _is_int(signer_id):
                raise OutcomeV2Error("commitment signer_id must be an integer.")
            for label in ("hiding", "binding"):
                if not _is_hex(raw[label], 66):
                    raise OutcomeV2Error(
                        f"{label} commitment must be 66 hex chars "
                        "(compressed point)."
                    )
                encoded = bytes.fromhex(raw[label])
                _decode_point(encoded, f"{label} commitment")
                if frost._nonce_point_key(encoded) in seen_commitment_x:
                    raise OutcomeV2Error(
                        "a nonce commitment x-coordinate repeats "
                        "across the announcement; reused nonce "
                        "material (the negated point included) leaks "
                        "the signer's share."
                    )
                seen_commitment_x.add(frost._nonce_point_key(encoded))
            if raw["hiding"][2:].lower() == raw["binding"][2:].lower():
                raise OutcomeV2Error(
                    "hiding and binding commitments must differ."
                )
            commitments.append(
                (signer_id, raw["hiding"].lower(), raw["binding"].lower())
            )
        if tuple(c[0] for c in commitments) != designated:
            raise OutcomeV2Error(
                "nonce commitments must cover exactly the designated "
                "signer set, sorted by signer id."
            )
        if not _is_hex(entry["group_nonce"], 64):
            raise OutcomeV2Error("group_nonce must be 64 hex chars.")
        if _bip340._lift_x(
            int(entry["group_nonce"], 16)
        ) is None:
            raise OutcomeV2Error("group_nonce is not a curve point.")
        if not _is_hex(entry["adaptor_point"], 66):
            raise OutcomeV2Error(
                "adaptor_point must be 66 hex chars (compressed point)."
            )
        _decode_point(
            bytes.fromhex(entry["adaptor_point"]), "adaptor point"
        )
        steps.append(
            StepAnnouncement(
                cet_step=step,
                price_bps=price_bps,
                grid_price_usd_cents=entry["grid_price_usd_cents"],
                nonce_commitments=tuple(commitments),
                group_nonce=entry["group_nonce"].lower(),
                adaptor_point=entry["adaptor_point"].lower(),
            )
        )
    if [entry.cet_step for entry in steps] != sorted(
        {entry.cet_step for entry in steps}
    ):
        raise OutcomeV2Error("announced steps must be sorted and unique.")
    return OutcomeAnnouncement(
        oracle_set_id=record["oracle_set_id"].lower(),
        threshold_tier=tier,
        vault_id=record["vault_id"].lower(),
        p0_usd_cents=p0_cents,
        signer_ids=designated,
        steps=tuple(steps),
    )


def restore_outcome_v2_state(
    announcement,
    *,
    burn_store_path,
    nonce_pairs_by_step=None,
    tier_pubkeys=None,
) -> OutcomeV2State:
    """Restore outcome state after a restart from its burn store.

    ``announcement`` is the public ``OutcomeAnnouncement`` or its
    dict; it is re-validated strictly either way. The store at
    ``burn_store_path`` must exist and belong to this exact
    announcement (fingerprint): a missing, corrupt, or foreign
    burn record refuses, never a silent fresh start. The restored
    state carries the recorded burned steps and released outcome,
    so a burned step stays burned, a conflicting outcome refuses,
    and the identical outcome re-releases byte-identically.

    ``nonce_pairs_by_step`` optionally re-supplies secret pairs
    (``{step: {signer_id: (hiding, binding)}}`` for a subset of the
    announced steps, each covering exactly the designated set) so
    an unburned step can still sign; pairs are checked against the
    announced commitments at signing time, before any burn, and
    supplied values must be distinct across the supplied set.
    Without pairs the state can only re-release/refuse -- signing
    a fresh step refuses cleanly instead of guessing. In a
    deployment each oracle re-supplies only its own pairs from its
    own secret storage; this in-process prototype takes the whole
    designated set's, like ``create_outcome_announcement``.

    ``tier_pubkeys``, when supplied, must commit to the
    announcement's ``oracle_set_id`` and lets load additionally
    prove the recorded signature under the tier key (module
    docstring); without it, that proof happens on the first
    signing call, which re-reads the store under the lock with
    the pinned keys.
    """
    if isinstance(announcement, dict):
        announcement = outcome_announcement_from_dict(announcement)
    elif isinstance(announcement, OutcomeAnnouncement):
        # A hand-constructed instance gets the same strict
        # structural validation as the dict form.
        announcement = outcome_announcement_from_dict(
            announcement.to_dict()
        )
    else:
        raise OutcomeV2Error(
            "announcement must be an OutcomeAnnouncement or its dict."
        )
    if burn_store_path is None:
        raise OutcomeV2Error(
            "restore_outcome_v2_state requires burn_store_path; "
            "without the durable burn record there is nothing to "
            "restore burns from."
        )
    tier_pubkey = None
    if tier_pubkeys is not None:
        oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)
        if announcement.oracle_set_id != oracle_set_id.hex():
            raise OutcomeV2Error(
                "announcement oracle_set_id does not commit to the "
                "pinned tier keys (spec section 5.1); refusing to "
                "restore outcome state for another oracle set."
            )
        tier_pubkey = tier_pubkeys[announcement.threshold_tier]

    nonce_pairs = {}
    if nonce_pairs_by_step is not None:
        if not isinstance(nonce_pairs_by_step, Mapping):
            raise OutcomeV2Error(
                "nonce_pairs_by_step must map step -> signer id -> pair."
            )
        announced = {entry.cet_step for entry in announcement.steps}
        seen_values = set()
        for step, injected in nonce_pairs_by_step.items():
            if not _is_int(step) or step not in announced:
                raise OutcomeV2Error(
                    f"nonce pairs supplied for step {step!r}, which "
                    "was not announced for this tier/vault."
                )
            if not isinstance(injected, Mapping) or (
                set(injected) != set(announcement.signer_ids)
            ):
                raise OutcomeV2Error(
                    f"nonce pairs for step {step} must cover exactly "
                    "the designated signer set."
                )
            step_pairs = {}
            for signer_id in announcement.signer_ids:
                pair = _check_nonce_pair(
                    injected[signer_id],
                    f"nonce pair of signer {signer_id} at step {step}",
                )
                for value in pair:
                    if frost._nonce_scalar_key(value) in seen_values:
                        raise OutcomeV2Error(
                            "nonce values must be distinct across "
                            "every signer and step, negated scalars "
                            "included; a reused nonce pair leaks "
                            "the signer's share."
                        )
                    seen_values.add(frost._nonce_scalar_key(value))
                step_pairs[signer_id] = pair
            nonce_pairs[step] = step_pairs

    state = OutcomeV2State(announcement, nonce_pairs)
    state._attach_burn_store(
        burn_store_path,
        create_if_absent=False,
        tier_pubkey=tier_pubkey,
    )
    return state


# --- Signing ---


def verified_outcome_evidence_or_refuse(
    announcement: OutcomeAnnouncement, evidence, tier_pubkeys, *,
    breaker_active, maturity_at, quorum_reached_within_24h, now,
):
    """Verify price evidence for this announcement; return its step.

    The evidence gate every outcome signer runs before burning or
    signing: the evidence tier must be the announcement tier, the
    evidence must pass ``verify_attestation_v2`` against the pinned
    tier keys, the announcement vault, and its ``P0`` under the
    caller's breaker/maturity/quorum/``now`` state, a ``default``
    attestation is refused (it has no CET step), and the attested
    price must have a grid step. Returns ``(price_cents, step)``;
    refusals raise ``OutcomeV2Error`` and nothing is burned. The
    in-process signer and every distributed designated signer in
    ``auth_transport.py`` run this exact gate independently.
    """
    if isinstance(evidence, dict):
        claimed_tier = evidence.get("threshold_tier")
        if claimed_tier != announcement.threshold_tier:
            raise OutcomeV2Error(
                f"price evidence tier {claimed_tier!r} does not match "
                f"the announcement tier "
                f"{announcement.threshold_tier!r}; an outcome is "
                "signed only under the tier that attested the price "
                "(spec sections 5.1/5.3)."
            )
    verdict = attestation_v2.verify_attestation_v2(
        evidence,
        tier_pubkeys,
        breaker_active=breaker_active,
        maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h,
        now=now,
        expected_vault_id=announcement.vault_id,
        p0_cents=announcement.p0_usd_cents,
    )
    if not verdict.accepted:
        raise OutcomeV2Error(
            f"refusing to sign an outcome on unverified price "
            f"evidence ({verdict.reason}): {verdict.detail}"
        )
    if verdict.tier != announcement.threshold_tier:
        raise OutcomeV2Error(
            "verified evidence tier does not match the announcement tier."
        )
    if evidence["attestation_type"] == "default" or (
        verdict.cet_grid_tier is None
    ):
        raise OutcomeV2Error(
            "a default attestation authorizes the section 7 fund "
            "draw and has no CET step; no outcome is signed for it "
            "(spec section 5.3)."
        )
    price = evidence["price_usd_cents"]
    step = nearest_cet_step(price, announcement.p0_usd_cents)
    if step is None:
        raise OutcomeV2Error(
            f"attested price {price} cents has no CET step for P0 "
            f"{announcement.p0_usd_cents} cents (grid "
            f"{cet_grid_price_cents(announcement.p0_usd_cents, 0)}.."
            f"{cet_grid_price_cents(announcement.p0_usd_cents, CET_COUNT - 1)})."
        )
    return price, step


# Backwards-compatible private alias.
_verified_evidence_or_refuse = verified_outcome_evidence_or_refuse

def sign_outcome_v2(
    state: OutcomeV2State,
    *,
    setup,
    signer_ids,
    evidence,
    tier_pubkeys,
    breaker_active,
    maturity_at,
    quorum_reached_within_24h,
    now,
    nonce_pairs=None,
) -> dict:
    """Sign (or identically re-release) one tier outcome attestation.

    ``evidence`` is an attestation v2 dict; it must pass
    ``verify_attestation_v2`` against the pinned ``tier_pubkeys``,
    the announcement's vault, and its ``P0``, under the caller's
    breaker/maturity/quorum/``now`` state, and its tier must be the
    announcement's tier. The outcome step is the nearest grid step
    of the attested price. ``signer_ids`` must be exactly the
    designated announced set (below-threshold, unknown, and
    non-designated sets refuse before any partial). ``nonce_pairs``
    optionally injects ``{signer_id: (hiding, binding)}`` pairs,
    which must reproduce the announced commitments exactly -- the
    announced pairs in ``state`` are the default and the only ones
    a deployment uses.

    The step's nonce pairs burn before partials are produced and
    the announcement release-burns on success; see the module
    docstring. With a durable burn store attached, the whole
    load-check-burn-sign-release sequence runs under the store's
    advisory lock, the store is re-read under the lock, the nonce
    burn is fsynced before any partial exists, and the release
    record is fsynced before the outcome is returned -- a persist
    failure raises with the burn/release standing in this process
    and no partial or outcome handed out. Re-requesting the
    identical outcome on freshly verified evidence returns the
    recorded outcome byte-identically without re-signing, after
    full ``verify_outcome_v2`` re-verification of the record
    (signer/setup checks are skipped on that path: nothing is
    signed). Returns the outcome dict; its ``signature`` scalar
    is the adaptation secret for the step's CET in this tier's
    grid.
    """
    if not isinstance(state, OutcomeV2State):
        raise OutcomeV2Error("state must be an OutcomeV2State.")
    announcement = state.announcement
    tier = announcement.threshold_tier
    # Pinned keys first: a broken pin set is a caller bug, and the
    # announcement must belong to the pinned set being settled under.
    oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)
    if announcement.oracle_set_id != oracle_set_id.hex():
        raise OutcomeV2Error(
            "announcement oracle_set_id does not commit to the pinned "
            "tier keys (spec section 5.1); refusing to sign an "
            "outcome for another oracle set."
        )
    kwargs = dict(
        setup=setup,
        signer_ids=signer_ids,
        evidence=evidence,
        tier_pubkeys=tier_pubkeys,
        breaker_active=breaker_active,
        maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h,
        now=now,
        nonce_pairs=nonce_pairs,
    )
    if state._burn_store_path is None:
        return _sign_outcome_v2_locked(state, oracle_set_id, **kwargs)
    with _burn_store_lock(state._burn_store_path):
        # Re-read under the lock: a burn/release recorded by a
        # racing process/object is seen before any check, so two
        # signers can never both produce partials for one step.
        state._sync_burn_store_locked(tier_pubkeys[tier])
        return _sign_outcome_v2_locked(state, oracle_set_id, **kwargs)


def _sign_outcome_v2_locked(state, oracle_set_id, *, setup, signer_ids,
                            evidence, tier_pubkeys, breaker_active,
                            maturity_at, quorum_reached_within_24h,
                            now, nonce_pairs):
    """``sign_outcome_v2`` body; durable callers hold the store lock."""
    announcement = state.announcement
    tier = announcement.threshold_tier
    price, step = _verified_evidence_or_refuse(
        announcement, evidence, tier_pubkeys,
        breaker_active=breaker_active, maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h, now=now,
    )

    # Release burn: identical re-release, or refuse a second outcome.
    if state._released is not None:
        released = state._released
        if (
            released["cet_step"] == step
            and released["attested_price_usd_cents"] == price
        ):
            # Never re-release a record that does not full-verify
            # against the freshly verified evidence and pinned
            # keys (a hand-edited store or corrupted memory must
            # not adapt a CET the oracle did not attest).
            verdict = verify_outcome_v2(
                announcement, released, evidence, tier_pubkeys,
                breaker_active=breaker_active,
                maturity_at=maturity_at,
                quorum_reached_within_24h=quorum_reached_within_24h,
                now=now,
            )
            if not verdict.accepted:
                raise OutcomeV2Error(
                    "recorded released outcome does not verify "
                    f"({verdict.reason}): {verdict.detail} Refusing "
                    "to re-release it; nothing was signed."
                )
            return copy.deepcopy(released)
        raise OutcomeV2Error(
            "an outcome was already released for this tier/vault "
            f"(step {released['cet_step']} at "
            f"{released['attested_price_usd_cents']} cents); a second, "
            "different outcome is a conflicting attestation and is "
            "refused -- only the identical outcome re-releases "
            "(spec sections 4.2/5.4)."
        )
    if step in state._burned_steps:
        raise OutcomeV2Error(
            f"step {step}'s nonce pairs are already burned without a "
            "release; they must never sign again (two partials under "
            "one pair leak the signer's share). Recovery is a fresh "
            "announcement/vault, not a retry."
        )
    step_announcement = announcement.step_announcement(step)
    if step_announcement is None:
        raise OutcomeV2Error(
            f"CET step {step} was not announced for this tier/vault; "
            "no CET was adaptor-signed under an outcome point for it."
        )

    _check_setup_matches_tier(setup, tier, tier_pubkeys)
    requested = _check_signer_ids(signer_ids, tier, exact_threshold=False)
    if requested != announcement.signer_ids:
        raise OutcomeV2Error(
            f"signer set {list(requested)} is not the designated "
            f"announced set {list(announcement.signer_ids)}: R_m was "
            "derived from that set's commitments, so no other subset "
            "can produce the announced group nonce."
        )

    if nonce_pairs is not None:
        if not isinstance(nonce_pairs, Mapping) or (
            set(nonce_pairs) != set(announcement.signer_ids)
        ):
            raise OutcomeV2Error(
                "injected nonce_pairs must cover exactly the "
                "designated signer set."
            )
        pairs = {
            signer_id: _check_nonce_pair(
                nonce_pairs[signer_id],
                f"injected nonce pair of signer {signer_id}",
            )
            for signer_id in announcement.signer_ids
        }
    elif step in state._nonce_pairs:
        pairs = dict(state._nonce_pairs[step])
    else:
        raise OutcomeV2Error(
            f"this state does not hold nonce pairs for step {step} "
            "(for example a state restored after a restart without "
            "re-supplying them); refusing to sign without the "
            "announced pairs. Re-supply the pairs or recover via a "
            "fresh announcement/vault -- the step is not burned "
            "by this refusal."
        )

    # Build the FROST session and check every commitment against
    # the announcement before burning: a mismatched pair (injected,
    # or corrupted state) refuses with nothing consumed.
    signers = [
        setup.signer(signer_id, nonce_pair=pairs[signer_id])
        for signer_id in announcement.signer_ids
    ]
    commitments = [signer.commitment() for signer in signers]
    if tuple(commitments) != step_announcement.commitments():
        raise OutcomeV2Error(
            "nonce commitments do not match the announcement for "
            f"step {step}; refusing to sign under unannounced nonce "
            "material (the CETs were adaptor-signed under the "
            "announced R_m)."
        )

    message = outcome_message_v2(
        oracle_set_id=oracle_set_id,
        tier=tier,
        vault_id=bytes.fromhex(announcement.vault_id),
        p0_cents=announcement.p0_usd_cents,
        step=step,
    )
    # Burn before any partial exists: from here the step can never
    # sign again in this state, whatever happens next. With a
    # durable store the burn is fsynced first; if persisting
    # fails, the burn stands in memory and no partial is produced.
    state._burned_steps.add(step)
    if state._burn_store_path is not None:
        state._persist_burn_store_locked()
    partials = [signer.sign(message, commitments) for signer in signers]
    signature = frost.aggregate(setup.public, message, commitments, partials)
    # Assembly is shared with the distributed coordinator; its R
    # check refusal leaves the burn standing, as before.
    outcome = assemble_outcome_v2(
        announcement, price_cents=price, step=step,
        maturity_at=maturity_at, signature=signature,
    )
    # Self-verify before release; a failure leaves the burn standing.
    verdict = verify_outcome_v2(
        announcement, outcome, evidence, tier_pubkeys,
        breaker_active=breaker_active, maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h, now=now,
    )
    if not verdict.accepted:
        raise OutcomeV2Error(
            f"outcome self-verification failed ({verdict.reason}): "
            f"{verdict.detail} The step stays burned; nothing released."
        )
    state._released = copy.deepcopy(outcome)
    if state._burn_store_path is not None:
        # The release record is durable before the outcome is
        # handed out, so a restart re-releases byte-identically
        # instead of re-signing. If persisting fails, the outcome
        # is not returned; the release stands in memory and an
        # identical re-request heals the store and re-releases.
        state._persist_burn_store_locked()
    return outcome



def assemble_outcome_v2(
    announcement, *, price_cents, step, maturity_at, signature
) -> dict:
    """Assemble the outcome dict from a completed aggregate signature.

    The share-independent half of outcome signing, shared by the
    in-process signer and the distributed outcome coordinator in
    ``auth_transport.py`` so both release the identical dict for
    the same announcement, evidence price/step, and signature.
    Refuses an unannounced step, a malformed price/signature, and
    a signature whose ``R`` is not the announced group nonce for
    the step. This only assembles; ``verify_outcome_v2`` is the
    verifier, and callers self-verify before release. The fallback
    ``cet_locktime`` is ``maturity_at + 72h`` (spec section 5.5),
    enforced by the CET transaction, not by this signature; other
    tiers carry no outcome locktime.
    """
    if isinstance(announcement, dict):
        announcement = outcome_announcement_from_dict(announcement)
    if not isinstance(announcement, OutcomeAnnouncement):
        raise OutcomeV2Error(
            "announcement must be an OutcomeAnnouncement or its dict."
        )
    step_announcement = announcement.step_announcement(step)
    if step_announcement is None:
        raise OutcomeV2Error(
            f"CET step {step!r} was not announced for this "
            "tier/vault; no CET was adaptor-signed under an "
            "outcome point for it."
        )
    if not _is_int(price_cents) or price_cents <= 0:
        raise OutcomeV2Error(
            "price_cents must be a positive integer (USD cents)."
        )
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise OutcomeV2Error(
            "signature must be 64 bytes (BIP340 aggregate)."
        )
    if signature[:32].hex() != step_announcement.group_nonce:
        raise OutcomeV2Error(
            "aggregate signature R does not match the announced "
            "group nonce; nothing is released."
        )
    message = outcome_message_v2(
        oracle_set_id=bytes.fromhex(announcement.oracle_set_id),
        tier=announcement.threshold_tier,
        vault_id=bytes.fromhex(announcement.vault_id),
        p0_cents=announcement.p0_usd_cents,
        step=step,
    )
    return {
        "version": 2,
        "oracle_set_id": announcement.oracle_set_id,
        "threshold_tier": announcement.threshold_tier,
        "vault_id": announcement.vault_id,
        "p0_usd_cents": announcement.p0_usd_cents,
        "attested_price_usd_cents": price_cents,
        "cet_step": step,
        "price_bps": price_bps_for_step(step),
        "grid_price_usd_cents": cet_grid_price_cents(
            announcement.p0_usd_cents, step
        ),
        "outcome_message": message.hex(),
        "group_nonce": step_announcement.group_nonce,
        "adaptor_point": step_announcement.adaptor_point,
        "signer_ids": list(announcement.signer_ids),
        "cet_locktime": (
            threshold_policy.fallback_unlock_time(maturity_at)
            if announcement.threshold_tier == "fallback" else None
        ),
        "signature": signature.hex(),
        "adaptation_secret": signature[32:].hex(),
    }


# --- Verification (fail closed, like attestation_v2) ---

_OUTCOME_FIELDS = frozenset({
    "version", "oracle_set_id", "threshold_tier", "vault_id",
    "p0_usd_cents", "attested_price_usd_cents", "cet_step",
    "price_bps", "grid_price_usd_cents", "outcome_message",
    "group_nonce", "adaptor_point", "signer_ids", "cet_locktime",
    "signature", "adaptation_secret",
})


def verify_outcome_v2(
    announcement,
    outcome,
    evidence,
    tier_pubkeys,
    *,
    breaker_active,
    maturity_at,
    quorum_reached_within_24h,
    now,
) -> OutcomeV2Verdict:
    """Verify one v2 outcome against its announcement and evidence.

    ``announcement`` is an ``OutcomeAnnouncement`` or its dict form;
    ``tier_pubkeys`` is the vault terms' pinned key set (malformed
    pinned keys are a caller bug and raise, like
    ``verify_attestation_v2``). The announcement, outcome, and
    evidence are untrusted input: malformation fails closed with a
    named reason and never raises.

    Decision order (first failure wins): announcement structure and
    binding to the pinned oracle set; outcome structure and binding
    to the announcement (oracle set, tier, vault, ``P0``, signer
    set, locktime); price evidence verification (policy, pinned
    set, vault, price domain, tier signature) with tier match and
    non-``default`` type; step is the nearest grid step of the
    attested price and was announced; announced ``R_m``/``T(m)``
    recompute from the step's commitments and the outcome carries
    them; outcome message recomputes; BIP340 verification under
    only the tier key; ``s*G == T(m)``. Acceptance means the scalar
    adapts exactly that step's CET in that tier's grid.
    """
    oracle_set_id = attestation_v2.tier_oracle_set_id(tier_pubkeys)

    def reject(reason, detail="", tier=None, step=None):
        return OutcomeV2Verdict(
            accepted=False, reason=reason, detail=detail,
            tier=tier, cet_step=step,
        )

    if isinstance(announcement, dict):
        try:
            announcement = outcome_announcement_from_dict(announcement)
        except OutcomeV2Error as exc:
            return reject("malformed_announcement", str(exc))
    if not isinstance(announcement, OutcomeAnnouncement):
        return reject(
            "malformed_announcement",
            "announcement must be an OutcomeAnnouncement or its dict.",
        )
    tier = announcement.threshold_tier
    if announcement.oracle_set_id != oracle_set_id.hex():
        return reject(
            "announcement_oracle_set_id_mismatch",
            "announcement oracle_set_id does not commit to the pinned "
            "tier keys (spec section 5.1).",
            tier=tier,
        )

    if not isinstance(outcome, dict) or not all(
        isinstance(key, str) for key in outcome
    ):
        return reject(
            "malformed_outcome", "outcome must be a JSON object (dict).",
            tier=tier,
        )
    if set(outcome) != _OUTCOME_FIELDS:
        return reject(
            "malformed_outcome",
            "outcome fields are not exactly the attested field set.",
            tier=tier,
        )
    if not _is_int(outcome["version"]) or outcome["version"] != 2:
        return reject("unsupported_version", "outcome version is not 2.",
                      tier=tier)
    # Binding to the announcement: a relabelled tier, another vault,
    # another P0, or another oracle set rejects here, before any
    # signature math -- and the signature checks below bind the rest.
    for field, expected, reason in (
        ("oracle_set_id", announcement.oracle_set_id,
         "oracle_set_id_mismatch"),
        ("threshold_tier", tier, "tier_mismatch"),
        ("vault_id", announcement.vault_id, "vault_id_mismatch"),
        ("p0_usd_cents", announcement.p0_usd_cents, "p0_mismatch"),
    ):
        value = outcome[field]
        if isinstance(value, str):
            value = value.lower()
        if value != expected:
            return reject(
                reason,
                f"outcome {field} does not match the announcement; "
                "an outcome for another tier/vault/P0/oracle set "
                "adapts no CET of this grid.",
                tier=tier,
            )
    if not isinstance(outcome["signer_ids"], list) or not all(
        _is_int(signer_id) for signer_id in outcome["signer_ids"]
    ) or outcome["signer_ids"] != list(announcement.signer_ids):
        return reject(
            "signer_set_mismatch",
            "outcome signer_ids do not match the designated "
            "announced set.",
            tier=tier,
        )
    expected_locktime = None
    if tier == "fallback":
        if not _is_int(maturity_at) or maturity_at < 0:
            return reject(
                "malformed_maturity_at",
                "maturity_at must be a non-negative integer.",
                tier=tier,
            )
        expected_locktime = threshold_policy.fallback_unlock_time(
            maturity_at
        )
    if outcome["cet_locktime"] != expected_locktime:
        return reject(
            "cet_locktime_mismatch",
            "cet_locktime must be maturity_at + 72h for the fallback "
            "tier and null otherwise (spec section 5.5); the "
            "locktime itself is enforced by the CET transaction.",
            tier=tier,
        )
    price = outcome["attested_price_usd_cents"]
    step = outcome["cet_step"]
    if not _is_int(price) or price <= 0:
        return reject("malformed_price",
                      "attested_price_usd_cents must be positive.", tier=tier)
    if not _is_int(step) or not 0 <= step < CET_COUNT:
        return reject("malformed_cet_step",
                      f"cet_step outside 0..{CET_COUNT - 1}.", tier=tier)
    if not _is_int(outcome["price_bps"]) or (
        outcome["price_bps"] != price_bps_for_step(step)
    ):
        return reject("price_bps_mismatch",
                      "price_bps does not match cet_step.", tier, step)
    if not _is_int(outcome["grid_price_usd_cents"]) or (
        outcome["grid_price_usd_cents"]
        != cet_grid_price_cents(announcement.p0_usd_cents, step)
    ):
        return reject("grid_price_mismatch",
                      "grid_price_usd_cents does not match cet_step/P0.",
                      tier, step)

    # Price evidence: full v2 verification against the pinned set,
    # this vault, and this P0, under caller-supplied state.
    if isinstance(evidence, dict) and (
        evidence.get("threshold_tier") != tier
    ):
        return reject(
            "evidence_tier_mismatch",
            "price evidence tier does not match the outcome tier; "
            "the outcome tier is proven by the tier key, never by "
            "relabelling (spec section 5.1).",
            tier, step,
        )
    verdict = attestation_v2.verify_attestation_v2(
        evidence,
        tier_pubkeys,
        breaker_active=breaker_active,
        maturity_at=maturity_at,
        quorum_reached_within_24h=quorum_reached_within_24h,
        now=now,
        expected_vault_id=announcement.vault_id,
        p0_cents=announcement.p0_usd_cents,
    )
    if not verdict.accepted:
        return reject(
            f"evidence_{verdict.reason}",
            f"price evidence does not verify: {verdict.detail}",
            tier, step,
        )
    if verdict.tier != tier:
        return reject("evidence_tier_mismatch",
                      "verified evidence tier does not match.", tier, step)
    if evidence["attestation_type"] == "default" or (
        verdict.cet_grid_tier is None
    ):
        return reject(
            "default_has_no_cet_step",
            "a default attestation authorizes the fund draw and "
            "unlocks no CET (spec section 5.3).",
            tier, step,
        )
    if evidence["price_usd_cents"] != price:
        return reject(
            "price_mismatch",
            "outcome attested price does not match the price evidence.",
            tier, step,
        )
    nearest = nearest_cet_step(price, announcement.p0_usd_cents)
    if nearest != step:
        return reject(
            "step_not_nearest",
            f"cet_step {step} is not the nearest grid step of price "
            f"{price} cents for P0 {announcement.p0_usd_cents} cents "
            f"(nearest is {nearest}).",
            tier, step,
        )
    step_announcement = announcement.step_announcement(step)
    if step_announcement is None:
        return reject(
            "step_not_announced",
            f"CET step {step} was not announced for this tier/vault.",
            tier, step,
        )

    # The announced R_m/T(m) must recompute from the committed nonce
    # pairs and the v2 message; the outcome must carry exactly them.
    message = outcome_message_v2(
        oracle_set_id=oracle_set_id,
        tier=tier,
        vault_id=bytes.fromhex(announcement.vault_id),
        p0_cents=announcement.p0_usd_cents,
        step=step,
    )
    if outcome["outcome_message"] != message.hex():
        return reject(
            "outcome_message_mismatch",
            "outcome_message does not recompute from the oracle set, "
            "tier, vault, P0, and step.",
            tier, step,
        )
    # A GroupPublic is needed for binding factors; only its group
    # pubkey enters the derivation, so build the minimal public
    # shell around the pinned tier key via the commitment check in
    # frost (threshold/participants are the tier's by construction).
    try:
        commitments = step_announcement.commitments()
        recomputed_r = _group_nonce_x(
            _TierPublicShell(tier, tier_pubkeys[tier]), message, commitments
        )
        recomputed_t = adaptor_point_v2(
            tier_pubkeys[tier], recomputed_r, message
        )
    except (OutcomeV2Error, frost.FrostError) as exc:
        return reject("malformed_announcement", str(exc), tier, step)
    if recomputed_r.hex() != step_announcement.group_nonce:
        return reject(
            "announced_group_nonce_mismatch",
            "announced group_nonce does not derive from the step's "
            "nonce commitments; the announcement is not the session "
            "the CETs were adaptor-signed under.",
            tier, step,
        )
    if recomputed_t.hex() != step_announcement.adaptor_point:
        return reject(
            "announced_adaptor_point_mismatch",
            "announced adaptor_point does not recompute as "
            "R_m + e*P_tier.",
            tier, step,
        )
    if outcome["group_nonce"] != step_announcement.group_nonce:
        return reject(
            "group_nonce_mismatch",
            "outcome group_nonce is not the announced R_m for this "
            "tier/step.",
            tier, step,
        )
    if outcome["adaptor_point"] != step_announcement.adaptor_point:
        return reject(
            "adaptor_point_mismatch",
            "outcome adaptor_point is not the announced T(m).",
            tier, step,
        )

    if not _is_hex(outcome["signature"], 128):
        return reject("malformed_signature",
                      "signature must be 128 hex chars.", tier, step)
    signature = bytes.fromhex(outcome["signature"])
    if signature[:32].hex() != step_announcement.group_nonce:
        return reject(
            "signature_r_mismatch",
            "signature R is not the announced group nonce R_m.",
            tier, step,
        )
    if outcome["adaptation_secret"] != signature[32:].hex():
        return reject(
            "adaptation_secret_mismatch",
            "adaptation_secret is not the signature scalar.",
            tier, step,
        )
    # Only the tier's pinned key: a signature valid under another
    # tier proves that other tier, not this one (spec section 5.1).
    if not _bip340.schnorr_verify(tier_pubkeys[tier], message, signature):
        return reject(
            "signature_does_not_verify_under_tier_key",
            f"signature does not verify under the pinned {tier} tier "
            "key over the outcome message.",
            tier, step,
        )
    scalar = _bip340._int_from_bytes(signature[32:])
    if not 1 <= scalar <= _N - 1:
        return reject("malformed_signature",
                      "signature scalar out of range.", tier, step)
    if _encode_point(_jac_mul(scalar, _G)) != bytes.fromhex(
        step_announcement.adaptor_point
    ):
        return reject(
            "scalar_not_adaptor",
            "s*G is not the announced adaptor point T(m); the scalar "
            "adapts no CET of this grid.",
            tier, step,
        )
    return OutcomeV2Verdict(
        accepted=True,
        reason=f"accepted_{tier}_outcome",
        detail=(
            f"price evidence verifies under the {tier} tier key and "
            f"the outcome scalar adapts exactly CET step {step} of "
            f"the {tier} grid (s*G == T(m))."
            + (
                " Fallback CET locktime is maturity_at + 72h, "
                "enforced by the CET transaction."
                if tier == "fallback" else ""
            )
        ),
        tier=tier,
        cet_step=step,
    )


class _TierPublicShell:
    """Minimal public shell for binding-factor derivation.

    ``frost._binding_factor`` reads only ``group_pubkey``; the
    verifier has the pinned tier key but not the tier's full
    ``GroupPublic`` (commitments/verification shares live with the
    oracle set, not the vault terms). This shell carries exactly
    the pinned key so the recomputation cannot silently use any
    other key.
    """

    def __init__(self, tier: str, group_pubkey: bytes):
        self.threshold = threshold_policy.TIER_THRESHOLDS[tier]
        self.participant_ids = tuple(
            range(1, threshold_policy.ORACLE_COUNT + 1)
        )
        self.group_pubkey = group_pubkey

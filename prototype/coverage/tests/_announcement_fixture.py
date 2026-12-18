"""Deterministic announcement fixture, shared by tests and measure.

Trusted-dealer FROST groups, labelled (no distributed DKG claimed):
the dealer exists so tests can run real ``frost`` signing sessions
as the independent oracle for the re-derived points.  Nonce scalars
are an arithmetic sequence -- test material only, known so the
oracle sessions can sign; the points are real curve points built by
incremental Jacobian addition with one batch inversion, because
126,630 individual multiplications in stdlib Python is minutes of
fixture for no extra evidence.  A test locks sampled points to
plain scalar multiplication.
"""
import hashlib, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent.parent / "satd-oracle"),
                str(HERE.parent.parent / "frost"),
                str(HERE.parent.parent / "guard")]
import announcement_provenance as ap, combined_coverage as cc  # noqa: E402
import attestation_v3, bip340, frost, outcome_v2 as ec  # noqa: E402

N, P, G = bip340._N, bip340._P, bip340._G


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()


def scalar(*parts):
    return int.from_bytes(H(*parts), "big") % (N - 1) + 1


NORMAL = frost.dealer_setup(
    5, coefficients=[scalar("normal-coeff", j) for j in range(5)])
STRESS = frost.dealer_setup(
    6, coefficients=[scalar("stress-coeff", j) for j in range(6)])
TIER_KEYS = {"normal": NORMAL.group_pubkey, "stress": STRESS.group_pubkey}
SET_ID = attestation_v3.tier_oracle_set_id_v3(TIER_KEYS)
VAULT = H("announcement-fixture-vault")
P0, EPOCH = 9_000_000, 3
EARLIEST = 1_700_000_000
DEADLINE = EARLIEST + 86_400
NOW = EARLIEST + 7_200
IDENTITY_SECRETS = {op: H("identity-secret", op) for op in cc.OPERATORS}
IDENTITY = {op: bip340.pubkey_from_secret(s)
            for op, s in IDENTITY_SECRETS.items()}
PINS = ap.AnnouncementPins(
    vault_id=VAULT, p0_cents=P0, epoch=EPOCH, tier_pubkeys=TIER_KEYS,
    group_public=NORMAL.public, identity_xonly=IDENTITY,
    earliest_announcement=EARLIEST, announcement_deadline=DEADLINE,
    max_age_seconds=86_400)


def _batch_points(count):
    """(scalars, compressed points) for base + i*step, i in range(count)."""
    base, step = scalar("nonce-base"), scalar("nonce-step")
    scalars = [(base + i * step) % N for i in range(count)]
    assert 0 not in scalars and len(set(scalars)) == count
    step_point = ec._jac_mul(step, G)
    current = ec._jac_from_affine(ec._jac_mul(base, G))
    jacobians = []
    for _ in range(count):
        jacobians.append(current)
        current = ec._jac_add_affine(current, step_point)
    prefix, running = [], 1
    for _, _, z in jacobians:
        running = running * z % P
        prefix.append(running)
    inverse = pow(running, P - 2, P)
    points = [None] * count
    for i in range(count - 1, -1, -1):
        zi = inverse * (prefix[i - 1] if i else 1) % P
        inverse = inverse * jacobians[i][2] % P
        x, y, _ = jacobians[i]
        zi_sq = zi * zi % P
        affine = (x * zi_sq % P, y * zi_sq % P * zi % P)
        points[i] = (b"\x02" if affine[1] % 2 == 0 else b"\x03") \
            + affine[0].to_bytes(32, "big")
    return scalars, points


# One pair per (operator, canonical entry); scalars kept for the
# oracle signing sessions, never given to the verifier.
_ORDER = [(op, entry) for op in cc.OPERATORS
          for entry in ap.canonical_entries_for(op)]
_scalars, _points = _batch_points(2 * len(_ORDER))
NONCE_SCALARS, _pairs = {}, {op: [] for op in cc.OPERATORS}
for i, (op, (subset, index)) in enumerate(_ORDER):
    NONCE_SCALARS[(subset, index, op)] = (_scalars[2 * i], _scalars[2 * i + 1])
    _pairs[op].append(ap.NoncePairAnnouncement(
        subset, index, _points[2 * i], _points[2 * i + 1]))
COMMITMENTS = {op: tuple(pairs) for op, pairs in _pairs.items()}


def announced_at(op):
    return EARLIEST + 3_600 + op


def sign(op, commitments=None, at=None, secret=None, **fields):
    context = dict(vault_id=VAULT, set_id=SET_ID, epoch=EPOCH, p0_cents=P0)
    context.update(fields)
    return ap.sign_operator_announcement(
        secret or IDENTITY_SECRETS[op], operator_id=op,
        commitments=COMMITMENTS[op] if commitments is None else commitments,
        announced_at=announced_at(op) if at is None else at, **context)


ANNOUNCEMENTS = tuple(sign(op) for op in cc.OPERATORS)


def replaced(op, announcement):
    return tuple(announcement if item.operator_id == op else item
                 for item in ANNOUNCEMENTS)


def pairs_for(subset, index):
    return {op: next(p for p in COMMITMENTS[op]
                     if p.subset == subset and p.outcome_index == index)
            for op in subset}

"""Agree the window and tier before proposing a price (emulation).

The named residue this addresses (``scheduled_node.py``, 2026-12-18):
nodes fetch independently, so near a 20% boundary honest nodes can
select different windows or tiers and land in different sessions
with no quorum in either -- three oracles in the 3600-second session
and four in the 900-second one sign nothing, although all seven are
honest, present and looking at nearly the same market.  The failure
direction was silence, never a wrong price.  This module keeps that
direction and removes the split where it is only a boundary artefact.

Why not a canonical derivation from a common fixed input?  There is
no common input: the whole point of independent fetching is that no
venue, feed or coordinator is the price.  Pinning one node's series
(or one venue's) as canonical would solve the split by reintroducing
exactly the single trusted source Round 0 exists to refuse.  So the
window is agreed the same way the price already is
(``price_consensus.py``): signed observations, a deterministic rule
anyone recomputes, and a quorum certificate of single acceptances,
because determinism per view is not agreement across views.

The protocol, one roll-check slot, before any Round 0 proposal:

1. **Signed observation.**  Each oracle signs, with its pinned
   identity key (never its FROST share), the five integer inputs the
   published selection rule reads -- hour start, hour end, hour TWAP,
   quarter-hour TWAP, previous-hour TWAP -- derived inside
   :func:`make_observation` from its exact two-hour candle grid, never
   accepted as caller numbers, plus a hash of that grid.  The
   agreement id binds oracle set, vault and slot end, and deliberately
   *not* window or tier: those are what is being agreed.  A record
   for another slot, vault or set verifies as nothing here, so replay
   across slots is refused by identity, not by a clock.
2. **Deterministic decision.**  From at least five usable
   observations of the seven-oracle roster (equivocators excluded,
   with exportable proof), the decision inputs are the componentwise
   lower medians, and the window, breaker and tier come from
   ``stress_twap.select_attested_price`` alone -- the published rule,
   no second copy of the triggers.  Five is the floor because with at
   most two Byzantine oracles any five observations contain an honest
   majority, and a median of an honest-majority set lies inside the
   honest range component by component: two forged extremes can move
   the median at most to an honest edge, never outside what honest
   nodes observed.  The window is therefore always a published window
   chosen by the published rule from inputs inside the honest range;
   there is no field in any record where a caller, coordinator or
   attacker gets to *name* a window.
3. **Boundary-band acceptance.**  A median inside the honest range can
   still flip a trigger against one node's own data -- that is the
   case being fixed -- so an honest node concedes only near the
   boundary: it accepts a decision differing from its own selection
   only if every trigger that differs lies within one percentage
   point of 20% in *its own* observation (19% to 21%, exact integer
   comparison).  In a 30% crash no honest node can be talked into the
   3600-second window, and in a flat hour none into 900 seconds or a
   breaker, whatever set it is shown; the band is policy, declared,
   not a measured venue-revision statistic.  Dispersion wider than
   the band is silence, as before.
4. **Quorum certificate.**  Acceptance is durably burned before
   release (one decision per slot per oracle, across restarts, in the
   existing burn store under the domain-separated agreement id), and
   a job may be built only with a certificate of at least the tier's
   own threshold -- five normally, six under the breaker, so a
   stress-tier certificate is itself proof the signing quorum
   exists.  Two conflicting certificates would intersect in at least
   three oracles (5+5-7; more for six), so with at most two Byzantine
   and honest single acceptance they cannot both exist.  A presented
   double acceptance refuses the certificate outright.

What this does not do, stated plainly.  This module is the protocol
only; ``window_agreement_transport.py`` carries its records over the
authenticated channels (in-memory driver and TCP loopback tested, no
socket driver or scheduled-node wiring yet), no live venue fetch is
exercised, and the
scheduled node still fetches again when building the job (the agreed
window is fixed, so revised candles can change closes -- Round 0's
coherence band judges those -- but never the session).  Timing is
the hard honest limit: a 900-second slot opens at ``twap_end+60`` and
must start by ``+120``, so fetch plus two agreement rounds have 60
seconds in deployment; locally the agreement is milliseconds, which
proves nothing about wide-area rounds, and a decision that arrives
late is a declared slot failure at job build, never a fallback to
the long window.  Liveness still needs five present oracles (six
under the breaker) whose views converge on one observation set;
split views that collect no certificate are silence and the next
slot is the retry.  Componentwise medians can combine values no
single node observed together; each component stays inside the
honest range and the band bounds what a node concedes, but the
decision inputs are an agreement artefact, not a price -- the price
still comes only from Round 0 in the agreed window.  Identity-key
provisioning, unkeyed local files and pure-Python BIP340 not being
constant-time are inherited limits.  Signet/test design only: no
mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
import price_consensus as pc  # noqa: E402
import stress_twap  # noqa: E402
import threshold_policy as tp  # noqa: E402

__all__ = [
    "AgreementRefusal", "WindowDecision", "agreement_id_for",
    "make_observation", "verify_observation", "decide_window",
    "make_window_acceptance", "verify_window_acceptance",
    "verify_window_certificate", "MIN_OBSERVATIONS", "MAX_RECORDS",
    "BOUNDARY_BAND_DENOMINATOR", "VerifiedSignatures",
]

_HOUR = tp.NORMAL_WINDOW_SECONDS
#: Five of seven: an honest majority survives two Byzantine (header).
MIN_OBSERVATIONS = tp.TIER_THRESHOLDS["normal"]
#: Per phase, refused by length before walking: 4x the roster allows
#: retransmissions and equivocation evidence, not a flood to verify.
MAX_RECORDS = 4 * tp.ORACLE_COUNT
#: Concede only within 1/20 of the trigger base past the boundary
#: comparison -- one percentage point of move (19%..21%).  Policy.
BOUNDARY_BAND_DENOMINATOR = 20
_MAX_CENTS = (1 << 63) - 1
_INPUTS = ("hour_start_cents", "hour_end_cents", "hour_twap_cents",
           "quarter_hour_twap_cents", "previous_hour_twap_cents")
_OBSERVATION_FIELDS = frozenset(
    {"version", "kind", "agreement_id", "oracle_id", "twap_end",
     "series_hash", "signature"} | set(_INPUTS))
_ACCEPTANCE_FIELDS = frozenset({
    "version", "kind", "agreement_id", "oracle_id", "decision_root",
    "window_seconds", "breaker_active", "tier", "signature"})
_HEX = frozenset("0123456789abcdef")


class AgreementRefusal(ValueError):
    """No legitimate agreement; the slot stays silent, never wrong."""

    def __init__(self, reason, detail="", equivocations=()):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.equivocations = tuple(equivocations)


@dataclass(frozen=True)
class WindowDecision:
    agreement_id: str
    vault_id: str
    twap_end: int
    window_seconds: int
    breaker_active: bool
    tier: str
    median_inputs: tuple       # in _INPUTS order; artefact, not a price
    observations: tuple        # usable, sorted by oracle id
    decision_root: str
    equivocations: tuple = ()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    return (isinstance(value, str) and len(value) == length
            and all(c in _HEX for c in value))


def _canonical(unsigned):
    return json.dumps(unsigned, sort_keys=True,
                      separators=(",", ":")).encode()


def _sign(unsigned, identity_secret):
    digest = hashlib.sha256(
        b"SATD-WINDOW-AGREEMENT-v1\x00" + _canonical(unsigned)).digest()
    return {**unsigned,
            "signature": bip340.schnorr_sign(identity_secret, digest).hex()}


class VerifiedSignatures:
    """Bounded memo of one pure function, never of a judgment.

    ``bip340.schnorr_verify(pubkey, digest, signature)`` is
    deterministic, so remembering its answer for exactly those
    three inputs changes no output and no refusal -- the structural
    bounds in :func:`verify_observation` and
    :func:`verify_window_acceptance` still run on every record, and
    the digest commits to the whole unsigned record, so a tampered
    field, another key or another signature is another key and is
    verified in full.  It exists because the agreement store
    verifies every record at ingest and the judgment then verified
    them all again, on every store change: measured 2026-12-18,
    one decide plus one certificate at the store cap (14 + 14
    records) cost about 4.4 CPU seconds of pure-Python BIP340,
    started as late as the slot end and charged to nobody's budget
    (``SLOT_BUDGET.md``).  With the node's own memo the judgment
    re-checks structure and arithmetic only.

    Bounded and least-recently-used, in partitions a flood cannot
    cross (2026-12-18; one shared LRU let eight forged signatures
    evict an honest positive from a capacity-8 memo, measured, and
    256 did the same at the real capacity).  Positives and refusals
    are separate pools, so forged records -- the only kind a sender
    can mint under another oracle's key -- can never evict a verified
    honest answer.  Each pool also caps one pubkey at an eighth of
    the capacity: only a key's holder can produce its positives, so
    a flooding oracle evicts its own answers, and seven roster keys
    at that cap cannot fill the pool between them.  Exact bound: at
    the default 256, positives <= 256 (<= 32 a pubkey), refusals
    <= 128 (<= 16 a pubkey); the cross-key guarantee is stated for
    at most eight pubkeys, which the seven-oracle roster satisfies
    and a call-local judgment memo also sees.  Eviction still costs
    time, never correctness.  Refusals are remembered, so exact
    retransmissions of a forged record are one verification; a
    caller that wants no memo at all (an independent
    re-verification) passes none to the single-record functions,
    and the set judgments then use a memo that lives only for that
    call.
    """

    def __init__(self, capacity=256):
        if not _is_int(capacity) or not 1 <= capacity <= 4096:
            raise AgreementRefusal(
                "memo_capacity", "capacity must be 1..4096 entries; "
                "an unbounded memo of third-party signatures is a "
                "memory budget the sender chooses")
        self._capacity = capacity
        # (pool, pool cap, per-pubkey cap); refusals get half.
        self._pools = {
            True: (OrderedDict(), capacity, max(1, capacity // 8)),
            False: (OrderedDict(), max(1, capacity // 2),
                    max(1, capacity // 16))}
        self._lock = threading.Lock()

    def __len__(self):
        with self._lock:
            return sum(len(pool) for pool, _, _ in self._pools.values())

    def verify(self, pubkey, digest, signature):
        key = (bytes(pubkey), bytes(digest), bytes(signature))
        with self._lock:
            for answer, (pool, _, _) in self._pools.items():
                if key in pool:
                    pool.move_to_end(key)
                    return answer
        # Outside the lock: verification is the slow step and two
        # threads verifying the same new signature is wasted work,
        # not a wrong answer.
        answer = bool(bip340.schnorr_verify(*key))
        with self._lock:
            pool, cap, per_pubkey = self._pools[answer]
            pool[key] = answer
            pool.move_to_end(key)
            # This pubkey's oldest first: a flood spends its own
            # quota before it can touch anyone else's answers.
            mine = [k for k in pool if k[0] == key[0]]
            for stale in mine[:max(0, len(mine) - per_pubkey)]:
                del pool[stale]
            while len(pool) > cap:
                pool.popitem(last=False)
        return answer


def _signature_ok(record, pubkey, verified=None):
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    digest = hashlib.sha256(
        b"SATD-WINDOW-AGREEMENT-v1\x00" + _canonical(unsigned)).digest()
    signature = bytes.fromhex(record["signature"])
    if verified is None:
        return bip340.schnorr_verify(pubkey, digest, signature)
    return verified.verify(pubkey, digest, signature)


def _checked_roster(identity_pubkeys):
    if not isinstance(identity_pubkeys, dict) \
            or len(identity_pubkeys) != tp.ORACLE_COUNT:
        raise AgreementRefusal(
            "roster", f"the published roster is {tp.ORACLE_COUNT} "
            "oracles; the quorum arithmetic is not generic")
    return identity_pubkeys


def agreement_id_for(*, oracle_set_id, vault_id, twap_end):
    """Set, vault and slot -- not window or tier, the things agreed."""
    if not _is_hex(oracle_set_id, 64) or not _is_hex(vault_id, 64) \
            or not _is_int(twap_end) or not _HOUR <= twap_end <= _MAX_CENTS:
        raise AgreementRefusal("malformed_agreement_id_inputs")
    h = hashlib.sha256()
    h.update(b"SATD-WINDOW-AGREEMENT-ID-v1\x00")
    h.update(bytes.fromhex(oracle_set_id))
    h.update(bytes.fromhex(vault_id))
    h.update(b"roll_check\x00")
    h.update(twap_end.to_bytes(8, "big"))
    return h.hexdigest()


def selection_inputs(closes_cents, twap_end):
    """The five published-rule inputs from an exact two-hour grid."""
    end = twap_end
    hour = {t: closes_cents[t] for t in range(end - _HOUR, end, 60)} \
        if isinstance(closes_cents, dict) \
        and set(closes_cents) == set(range(end - 2 * _HOUR, end, 60)) \
        else None
    if hour is None:
        raise AgreementRefusal(
            "candle_grid_mismatch", "two exact hours are required; a "
            "gap is refused in the reference hour as much as the "
            "attested one")
    if not all(_is_int(v) and 0 < v <= _MAX_CENTS
               for v in closes_cents.values()):
        raise AgreementRefusal("malformed_candle_close")
    previous = {t: closes_cents[t]
                for t in range(end - 2 * _HOUR, end - _HOUR, 60)}
    quarter = end - tp.STRESS_WINDOW_SECONDS
    return {
        "hour_start_cents": closes_cents[end - _HOUR - 60],
        "hour_end_cents": closes_cents[end - 60],
        "hour_twap_cents": pc.twap_cents_from_closes(hour, end - _HOUR, end),
        "quarter_hour_twap_cents": pc.twap_cents_from_closes(
            {t: hour[t] for t in range(quarter, end, 60)}, quarter, end),
        "previous_hour_twap_cents": pc.twap_cents_from_closes(
            previous, end - 2 * _HOUR, end - _HOUR)}


def make_observation(*, identity_secret, oracle_id, agreement_id,
                     closes_cents, twap_end):
    """One oracle's signed observation, inputs derived here."""
    if not _is_int(oracle_id) or oracle_id <= 0 \
            or not _is_hex(agreement_id, 64):
        raise AgreementRefusal("malformed_observation_caller")
    inputs = selection_inputs(closes_cents, twap_end)
    h = hashlib.sha256()
    h.update(b"SATD-WINDOW-SERIES-v1\x00")
    for ts in sorted(closes_cents):
        h.update(ts.to_bytes(8, "big"))
        h.update(closes_cents[ts].to_bytes(8, "big"))
    return _sign({
        "version": 1, "kind": "window_observation",
        "agreement_id": agreement_id, "oracle_id": oracle_id,
        "twap_end": twap_end, "series_hash": h.hexdigest(), **inputs},
        identity_secret)


def verify_observation(record, *, agreement_id, twap_end, identity_pubkeys,
                       verified=None):
    """True iff well-formed, bounded, this slot, pinned-signed.

    Every bound is checked before any canonicalisation, so a hostile
    integer with a million digits is refused by comparison, never
    serialised.
    """
    if not isinstance(record, dict) or set(record) != _OBSERVATION_FIELDS \
            or record["version"] != 1 \
            or record["kind"] != "window_observation" \
            or record["agreement_id"] != agreement_id \
            or record["twap_end"] != twap_end \
            or not _is_int(record["oracle_id"]) \
            or record["oracle_id"] not in identity_pubkeys \
            or not _is_hex(record["series_hash"], 64) \
            or not _is_hex(record["signature"], 128) \
            or not all(_is_int(record[name])
                       and 0 < record[name] <= _MAX_CENTS
                       for name in _INPUTS):
        return False
    return _signature_ok(record, identity_pubkeys[record["oracle_id"]],
                         verified)


def _usable(records, verify):
    """Distinct-oracle records; equivocators excluded, proof kept."""
    if not isinstance(records, (list, tuple)) or len(records) > MAX_RECORDS:
        raise AgreementRefusal(
            "too_many_records", f"at most {MAX_RECORDS} records per "
            "phase; refused by length, not walked or verified")
    by_oracle, equivocations = {}, []
    for record in records:
        # No dedup by (oracle, signature) here: that is what this
        # loop used to do, and a forged record carrying an honest
        # oracle's copied signature, presented first, made the
        # honest record a "retransmission" -- five honest
        # observations refused as no quorum, order deciding safety
        # (regressed in the tests).  Exact retransmissions are
        # still one BIP340 verification, through the memo, whose
        # key commits to the whole record.
        if not verify(record):
            continue
        oracle_id = record["oracle_id"]
        seen = by_oracle.get(oracle_id)
        if seen is None and oracle_id not in by_oracle:
            by_oracle[oracle_id] = record
        elif seen is not None and {k: v for k, v in seen.items()
                                   if k != "signature"} != \
                {k: v for k, v in record.items() if k != "signature"}:
            equivocations.append((oracle_id, seen, record))
            by_oracle[oracle_id] = None
    return ([r for r in by_oracle.values() if r is not None],
            tuple(equivocations))


def decide_window(observations, *, oracle_set_id, vault_id, twap_end,
                  identity_pubkeys, verified=None):
    """The deterministic decision for one observation set, or refusal."""
    _checked_roster(identity_pubkeys)
    agreement_id = agreement_id_for(oracle_set_id=oracle_set_id,
                                    vault_id=vault_id, twap_end=twap_end)
    verified = VerifiedSignatures() if verified is None else verified
    usable, equivocations = _usable(
        observations,
        lambda r: verify_observation(r, agreement_id=agreement_id,
                                     twap_end=twap_end,
                                     identity_pubkeys=identity_pubkeys,
                                     verified=verified))
    if len(usable) < MIN_OBSERVATIONS:
        raise AgreementRefusal(
            "no_observation_quorum",
            f"{len(usable)} usable observations, need "
            f"{MIN_OBSERVATIONS} so an honest majority bounds the "
            "median; silence, not a guess", equivocations)
    usable = sorted(usable, key=lambda r: r["oracle_id"])
    medians = tuple(pc.lower_median(sorted(r[name] for r in usable))
                    for name in _INPUTS)
    selection = stress_twap.select_attested_price(
        **dict(zip(_INPUTS, medians)))
    tier = "stress" if selection.breaker_active else "normal"
    h = hashlib.sha256()
    h.update(b"SATD-WINDOW-DECISION-v1\x00")
    h.update(bytes.fromhex(agreement_id))
    h.update(len(usable).to_bytes(4, "big"))
    for record in usable:
        blob = _canonical(record)
        h.update(len(blob).to_bytes(4, "big"))
        h.update(blob)
    h.update(selection.window_seconds.to_bytes(8, "big"))
    h.update(b"\x01" if selection.breaker_active else b"\x00")
    return WindowDecision(
        agreement_id=agreement_id, vault_id=vault_id, twap_end=twap_end,
        window_seconds=selection.window_seconds,
        breaker_active=selection.breaker_active, tier=tier,
        median_inputs=medians, observations=tuple(usable),
        decision_root=h.hexdigest(), equivocations=equivocations)


def _near_boundary(base_cents, moved_cents):
    """Move within one percentage point of 20%, exact integers."""
    return (abs(abs(moved_cents - base_cents) * 5 - base_cents)
            * BOUNDARY_BAND_DENOMINATOR <= base_cents)


def make_window_acceptance(*, identity_secret, oracle_id, decision,
                           own_observation, burn_store=None):
    """Accept one decision, or refuse to concede outside the band.

    ``own_observation`` must be this oracle's observation inside the
    decided set: a node does not accept a window for a slot it did
    not observe, and the band is judged on the signed data it
    contributed, not on a second, convenient series.
    """
    if own_observation not in decision.observations \
            or own_observation.get("oracle_id") != oracle_id:
        raise AgreementRefusal(
            "not_an_observer", "acceptance requires this oracle's own "
            "signed observation inside the decided set")
    own = {name: own_observation[name] for name in _INPUTS}
    mine = stress_twap.select_attested_price(**own)
    if mine.window_seconds != decision.window_seconds and not \
            _near_boundary(own["hour_start_cents"], own["hour_end_cents"]):
        raise AgreementRefusal(
            "outside_boundary_band",
            f"own within-hour move selects {mine.window_seconds}s and "
            "is not within one percentage point of 20%; the window is "
            "not conceded")
    if mine.breaker_active != decision.breaker_active and not \
            _near_boundary(own["previous_hour_twap_cents"],
                           own["hour_twap_cents"]):
        raise AgreementRefusal(
            "outside_boundary_band",
            "own hour-over-hour move disagrees on the breaker and is "
            "not within one percentage point of 20%; the tier is not "
            "conceded")
    if burn_store is not None:
        burn_store.burn_window_agreement(
            decision.agreement_id, decision.decision_root,
            decision.window_seconds, decision.breaker_active)
    return _sign({
        "version": 1, "kind": "window_acceptance",
        "agreement_id": decision.agreement_id, "oracle_id": oracle_id,
        "decision_root": decision.decision_root,
        "window_seconds": decision.window_seconds,
        "breaker_active": decision.breaker_active,
        "tier": decision.tier}, identity_secret)


def verify_window_acceptance(record, *, agreement_id, identity_pubkeys,
                             verified=None):
    if not isinstance(record, dict) or set(record) != _ACCEPTANCE_FIELDS \
            or record["version"] != 1 \
            or record["kind"] != "window_acceptance" \
            or record["agreement_id"] != agreement_id \
            or not _is_int(record["oracle_id"]) \
            or record["oracle_id"] not in identity_pubkeys \
            or not _is_hex(record["decision_root"], 64) \
            or not _is_hex(record["signature"], 128) \
            or record["window_seconds"] not in (
                tp.NORMAL_WINDOW_SECONDS, tp.STRESS_WINDOW_SECONDS) \
            or not isinstance(record["breaker_active"], bool) \
            or record["tier"] != ("stress" if record["breaker_active"]
                                  else "normal"):
        return False
    return _signature_ok(record, identity_pubkeys[record["oracle_id"]],
                         verified)


def verify_window_certificate(acceptances, *, decision, identity_pubkeys,
                              verified=None):
    """Accepting ids for exactly this decision, at the tier threshold."""
    _checked_roster(identity_pubkeys)
    if not isinstance(acceptances, (list, tuple)) \
            or len(acceptances) > MAX_RECORDS:
        raise AgreementRefusal(
            "too_many_records", f"at most {MAX_RECORDS} records per "
            "phase; refused by length, not walked or verified")
    # A call-local memo when none is supplied: 28 exact
    # retransmissions of one acceptance were 28 verifications
    # (about 4.3 CPU seconds measured), where the observation
    # judgment had deduped for months.  Same outputs, same
    # refusals; the memo key is the whole record's digest.
    verified = VerifiedSignatures() if verified is None else verified
    threshold = tp.TIER_THRESHOLDS[decision.tier]
    accepted, roots = {}, {}
    for record in acceptances:
        if not verify_window_acceptance(
                record, agreement_id=decision.agreement_id,
                identity_pubkeys=identity_pubkeys, verified=verified):
            continue
        roots.setdefault(record["oracle_id"], set()).add(
            record["decision_root"])
        if record["decision_root"] == decision.decision_root \
                and record["window_seconds"] == decision.window_seconds \
                and record["breaker_active"] == decision.breaker_active:
            accepted[record["oracle_id"]] = record
    double = sorted(i for i, seen in roots.items() if len(seen) > 1)
    if double:
        raise AgreementRefusal(
            "double_acceptance",
            f"oracle(s) {double} accepted two decisions in one slot; "
            "quorum intersection no longer proves uniqueness")
    if len(accepted) < threshold:
        raise AgreementRefusal(
            "no_window_certificate",
            f"{len(accepted)} acceptances of this decision, need "
            f"{threshold} for the {decision.tier} tier; silence")
    return tuple(sorted(accepted))

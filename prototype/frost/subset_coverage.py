"""Subset coverage for threshold DLC outcomes (B-08 / AUD-03).

Verified in code first: the finding is true.  ``outcome_v2.py``
announces exactly ``t`` designated signers per tier, because FROST
binding factors depend on the exact commitment list, so the group
nonce ``R_m`` of a CET step exists only once the subset is fixed.
One designated signer offline strands that tier's grid: the outcome
is 5-of-5 wearing a 5-of-7 label, and with 2 of 7 randomly offline
the normal grid survives with probability 1/21.

The combinatorics, done rather than quoted -- including where the
external audit's "multiple disjoint subsets in coverage" is wrong:

* Tolerating **any** ``n - t`` failures needs **every** ``t``-subset.
  If exactly ``n - t`` oracles are offline, exactly one subset is
  fully live: the complement of the failure set.  A coverage missing
  that subset fails that failure set.  There is no smaller cover, no
  clever overlap, and "disjoint subsets" of size 5 in a set of 7 do
  not exist at all.  So real 5-of-7 is 21 grids, real 6-of-7 is 7.
* Tolerating **one** failure is much cheaper and is the honest
  middle option: 4 subsets of 5 suffice (each subset misses 2
  oracles, 3 subsets can miss at most 6 distinct oracles, so 4 is
  also necessary), while 6-of-7 tolerating one failure still needs
  all 7, and 6-of-7 tolerating two is impossible -- 5 live oracles
  cannot make a 6-signature.  Consequence worth stating: with 2
  offline the normal grid works and the stress tier cannot book, so
  a breaker plus 2 failures freezes booking until one returns.  That
  is a liveness limit of the tier design, not of the coverage.
* Cost, in objects rather than invented bytes: v3 (no fallback)
  full coverage is 21*301 + 7*301 = **8,428 CETs per vault**, against
  602 designated, each with its own announced nonce commitments and
  two adaptor signatures, all produced before funding and all of
  which somebody must store and later find.  One-failure coverage is
  4*301 + 7*301 = 3,311.  Setup computation and data availability,
  not L1 fees, are the price: only one CET ever confirms.

Two safety notes the coverage itself creates:

* **Global outcome burn.**  28 grids are 28 chances to release
  conflicting outcomes.  At most one outcome per vault/tier may be
  released across all subsets, durably (``EvidenceBurnStore.
  burn_outcome``); per-grid burns, which is what v2 has, are not
  enough once grids multiply.
* **Known subsets are known targets**, but now the attacker must
  silence 3 oracles to strand the normal tier instead of 1 named
  signer, which is the entire point.

The other two proposed routes, classified:

* **Re-announcement before funding** (implemented as a rule below):
  free and real, but only before funding.  It rescues a vault whose
  designated signer dies during setup; it does nothing for the seven
  days the vault is live, which is when the failure matters.
* **Epoch nonce by threshold DKG** -- *plausible conjecture, not
  implemented, and the audit's version of it is unsafe as written.*
  A single group nonce ``R`` for a global settlement epoch, reused
  across vaults, means several Schnorr signatures under one nonce
  with different challenges: ``s1 - s2 = (e1 - e2) x``, and the group
  secret falls out by subtraction.  "One R per epoch" is the
  vulnerability, not the invariant that prevents it.  The defensible
  variant is one DKG nonce per *vault event*, signed at most once
  ever, which would indeed make the adaptor point subset-independent
  -- but it is new threshold cryptography: nonce-DKG secrecy and
  bias, identifiable abort, even-y handling, a proof that one
  adaptive signature under a pre-announced nonce is safe in the
  threshold setting (the ROS family is about concurrency, and
  "we promise one session" is an operational claim a proof must
  model, including across restarts and retries), and a durable
  single-release burn as a cryptographic assumption.  None of that
  is a remediation-round implementation, and shipping unaudited
  threshold Schnorr to be able to say 5-of-7 would be worse than the
  designated set it replaced.  What it needs: a written construction,
  a security argument reviewed by someone who did not write it, and
  only then code.

This module computes and *proves* coverages (exact minimum by
search, tolerance by enumerating every failure set) and costs them.
Wiring 28 announcements through ``outcome_v2.py`` and the vault CET
builder is mechanical but large, and is not claimed here.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from math import comb

__all__ = [
    "CoverageError", "CoverageCost", "full_coverage", "tolerates",
    "counterexample", "minimum_coverage", "coverage_cost",
    "v3_coverage_plan", "reannouncement_allowed", "CET_STEPS",
    "TAILED_OUTCOMES", "guarded_tailed_plan",
]

CET_STEPS = 301
TAILED_OUTCOMES = 603  # tail-low + 301 core + 300 upper + tail-high


class CoverageError(ValueError):
    pass


@dataclass(frozen=True)
class CoverageCost:
    n: int
    t: int
    failures_tolerated: int
    subsets: int
    cets: int
    nonce_pairs: int
    adaptor_signatures: int


def _check(n, t, failures=None):
    if not all(isinstance(v, int) and not isinstance(v, bool)
               for v in (n, t)) or not 1 <= t <= n:
        raise CoverageError("need integers with 1 <= t <= n")
    if failures is not None and (not isinstance(failures, int)
                                 or isinstance(failures, bool)
                                 or failures < 0):
        raise CoverageError("failures must be a non-negative integer")
    if failures is not None and n - failures < t:
        raise CoverageError(
            f"impossible: {n - failures} live oracles cannot make a "
            f"{t}-of-{n} signature, whatever the coverage")


def full_coverage(n, t):
    """Every ``t``-subset of ``1..n`` -- necessary for ``n-t`` failures."""
    _check(n, t)
    return tuple(combinations(range(1, n + 1), t))


def counterexample(subsets, n, t, failures):
    """A failure set of that size no subset survives, or ``None``."""
    _check(n, t, failures)
    grids = [set(s) for s in subsets]
    if any(len(g) != t for g in grids):
        raise CoverageError(f"every subset must have exactly {t} signers")
    # A signer outside 1..n is disjoint from every failure set, so an
    # unvalidated grid like (1, 2, 3, 4, 99) "tolerated" failures no
    # real grid survives. Found by trying to break this module, not
    # by reading it kindly.
    if any(not isinstance(i, int) or isinstance(i, bool)
           or not 1 <= i <= n for g in grids for i in g):
        raise CoverageError(f"signers must be integers in 1..{n}")
    for failed in combinations(range(1, n + 1), failures):
        if not any(g.isdisjoint(failed) for g in grids):
            return failed
    return None


def tolerates(subsets, n, t, failures):
    """Proven by enumerating every failure set, not by sampling."""
    return counterexample(subsets, n, t, failures) is None


def minimum_coverage(n, t, failures):
    """An exact minimum coverage, by branch and bound over failure sets.

    Small ``n`` only (this is a 7-oracle design); the point is that
    the numbers in the documentation are minima, not guesses.
    """
    _check(n, t, failures)
    if failures == n - t:
        return full_coverage(n, t)   # proven necessary, see docstring
    candidates = full_coverage(n, t)
    failure_sets = list(combinations(range(1, n + 1), failures))
    covers = {s: {f for f in failure_sets if set(s).isdisjoint(f)}
              for s in candidates}
    best = [None]

    def search(chosen, uncovered):
        if best[0] is not None and len(chosen) >= len(best[0]):
            return
        if not uncovered:
            best[0] = tuple(chosen)
            return
        # Lower bound: even the best remaining subset covers only so
        # many of the failure sets still open.
        widest = max(len(covers[s] & uncovered) for s in candidates)
        if best[0] is not None and len(chosen) + \
                -(-len(uncovered) // widest) >= len(best[0]):
            return
        target = min(uncovered)
        for subset in candidates:
            if target in covers[subset]:
                search(chosen + [subset], uncovered - covers[subset])

    search([], set(failure_sets))
    return best[0]


def coverage_cost(n, t, failures, *, steps=CET_STEPS, subsets=None):
    _check(n, t, failures)
    if not isinstance(steps, int) or isinstance(steps, bool) or steps < 1:
        raise CoverageError("steps must be a positive integer")
    if subsets is not None:
        counterexample(subsets, n, t, 0)  # validates every signer
    count = len(subsets) if subsets is not None \
        else len(minimum_coverage(n, t, failures))
    return CoverageCost(
        n=n, t=t, failures_tolerated=failures, subsets=count,
        cets=count * steps,
        nonce_pairs=count * steps * t,
        adaptor_signatures=count * steps * 2)   # user + hedge provider


def v3_coverage_plan():
    """The v3 choice, with the alternative priced beside it.

    Full coverage for both tiers, because 2 offline oracles is the
    tolerance 5-of-7 was always advertised as having; the
    one-failure plan is returned too so the trade is a decision with
    numbers, not a slogan.
    """
    return {
        "full": {"normal": coverage_cost(7, 5, 2),
                 "stress": coverage_cost(7, 6, 1)},
        "one_failure": {"normal": coverage_cost(7, 5, 1),
                        "stress": coverage_cost(7, 6, 1)},
        "designated_v2": {"normal": coverage_cost(7, 5, 0, subsets=[(1, 2, 3, 4, 5)]),
                          "stress": coverage_cost(7, 6, 0, subsets=[(1, 2, 3, 4, 5, 6)])},
        "full_cets_per_vault": comb(7, 5) * CET_STEPS + comb(7, 6) * CET_STEPS,
    }


def reannouncement_allowed(*, funded, announcement_published):
    """A fresh announcement is free before funding and impossible after.

    After funding the CETs adaptor-signed under the announced nonces
    are the only exits the outputs know about; a new announcement
    would describe transactions nobody signed.
    """
    if funded:
        return False, "funded: the announced grids are the vault's exits"
    return True, ("pre-funding: discard the announcement and every "
                  "nonce in it, announce again"
                  + (" (published nonces are burned, never reused)"
                     if announcement_published else ""))


def guarded_tailed_plan(outcomes=TAILED_OUTCOMES, guards=7):
    """Gap 2 of the remediation record, priced here; decided elsewhere.

    The 301-step costs above predate the guarded vault's 603-outcome
    tailed grid, and a guarded CET is not signed the way a bilateral
    one was: the two parties plain-sign each transaction once (the
    transaction is the same in every grid, so those signatures are
    reused), while every guard adaptor-signs every outcome of every
    grid, because the adaptor point is exactly what changes with the
    signer subset.  Refunds are excluded and named: they are plain-
    signed, subset-independent, and add a constant, not a multiple.

    This function is the pre-decision price menu, at seven guard
    signatures per point, and chooses nothing.  The decision was
    taken the same day in ``prototype/coverage/DECISION.md``: CETs
    lock to the normal 5-of-7 tier only, all 21 subsets, exactly
    five guard signatures per point -- a stress CET grid buys no L1
    security, and a pre-signed signature needs nobody live.  Where
    the two modules price the same shape they agree exactly (full
    both tiers here is that document's naive plan: 28 grids, 16,884
    points, 118,188 guard signatures, 88,641 nonce pairs); the
    chosen plan's numbers live there, not here.  One correction at
    integration: the tails pay the grid ends' splits, so 603
    outcomes are 601 distinct transactions, and the parties'
    plain signatures are 2 x 601, not 2 x 603.  Objects, not
    invented bytes: setup computation and data availability are
    the price, since only one CET ever confirms.
    """
    if not isinstance(outcomes, int) or isinstance(outcomes, bool) \
            or outcomes < 3 or guards != 7:
        raise CoverageError("the guarded vault is 7 guards; outcomes "
                            "must be at least 3 (two tails plus a grid)")

    def plan(tiers):
        grids = sum(g for g, _t in tiers)
        return {
            "grids": grids,
            "signed_outcomes": grids * outcomes,
            "guard_adaptor_signatures": grids * outcomes * guards,
            "oracle_nonce_pairs": sum(g * t for g, t in tiers) * outcomes,
            # Once per vault, reused across grids. The two tails
            # pay the grid ends' splits, so distinct transactions
            # are outcomes - 2 (601 of 603), not outcomes.
            "party_plain_signatures": 2 * (outcomes - 2),
        }

    return {
        "designated_both_tiers": plan([(1, 5), (1, 6)]),
        "one_failure_both_tiers": plan([(4, 5), (7, 6)]),
        "full_both_tiers": plan([(comb(7, 5), 5), (comb(7, 6), 6)]),
        "full_normal_only": plan([(comb(7, 5), 5)]),
        "one_failure_normal_only": plan([(4, 5)]),
    }

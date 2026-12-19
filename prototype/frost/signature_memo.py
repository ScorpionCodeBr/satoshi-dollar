"""The bounded BIP340 answer memo, below both judgments that use it.

Extracted from ``window_agreement.py`` on 2026-12-18 so the Round 0
price consensus (``price_consensus.py``, which the window agreement
imports) can memoise the same pure function instead of copying the
partitioning -- one memo design, one set of flood bounds, never two
that drift.  ``window_agreement.VerifiedSignatures`` remains the
name its callers use, refusing a bad capacity in that module's own
refusal type.  Signet/test design only: no mainnet, no real funds.
"""

from __future__ import annotations

import sys
import threading
from collections import OrderedDict
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402

__all__ = ["MemoCapacityError", "VerifiedSignatures"]


class MemoCapacityError(ValueError):
    """A memo capacity nobody may choose (unbounded, or not a count)."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


class VerifiedSignatures:
    """Bounded memo of one pure function, never of a judgment.

    ``bip340.schnorr_verify(pubkey, digest, signature)`` is
    deterministic, so remembering its answer for exactly those
    three inputs changes no output and no refusal -- the caller's
    structural bounds still run on every record, and
    the digest commits to the whole unsigned record, so a tampered
    field, another key or another signature is another key and is
    verified in full.  It exists because the agreement store
    verifies every record at ingest and the judgment then verified
    them all again, on every store change: measured 2026-12-18,
    one decide plus one certificate at the store cap (14 + 14
    records) cost about 4.4 CPU seconds of pure-Python BIP340,
    started as late as the slot end and charged to nobody's budget
    (``SLOT_BUDGET.md``).  With the node's own memo the judgment
    re-checks structure and arithmetic only.  The Round 0 consensus
    records joined it 2026-12-18 (this module was extracted from
    ``window_agreement.py`` then, because that module imports
    ``price_consensus`` and the memo had to sit below both): the
    coordinator verified seven proposals and seven acceptances at
    ingest, then paid all of them again -- the certificate twice --
    to build the signing offer.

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
    re-verification) passes none; what a set judgment then does is
    that judgment's stated choice.  One memo belongs to one actor:
    sharing one between a coordinator and an oracle in one process
    would still be a pure function, but it would blur whose
    verification happened, so each actor mints its own.
    """

    def __init__(self, capacity=256):
        if not _is_int(capacity) or not 1 <= capacity <= 4096:
            raise MemoCapacityError(
                "memo_capacity: capacity must be 1..4096 entries; "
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

"""Durable burn store for price evidence and single-use decisions.

Audit remediation for B-21 / AUD-07(1,2), with the diagnosis stated
exactly, because the external audit overstates one half and misses
the half that matters:

* **Nonce reuse after restart is not the live risk it claims.**
  Price-evidence nonce pairs in ``frost.py`` are generated fresh from
  ``secrets`` per ``Signer`` and consumed in memory; nothing persists
  a pair to be re-supplied after a restart, so a restart alone
  cannot re-sign under an old pair.  Reuse needs a caller injecting
  the same pair twice (a test fixture), a broken RNG, or a future
  pre-generated nonce pool.  This store still records nonce
  *commitment* hashes and refuses a repeat, which closes the
  injected/pool path for any caller that routes through it.
* **The real risk is decision reuse.**  Round 0 safety
  (``price_consensus.py``) needs an honest oracle to accept at most
  one evidence root per session, and subset-covered outcome grids
  (``subset_coverage.py``) need at most one released outcome per
  vault/tier across *all* subsets.  In memory, a restart forgets
  both -- that, not the nonce, is what a durable burn is for.

One store file per signer.  Every burn is load-check-write under an
advisory ``flock``, written to a temp file in the same directory
(mode 0600), fsynced, atomically renamed, directory fsynced, and
only then acknowledged; a burn that cannot be persisted raises and
the caller must not sign.  The envelope carries a generation counter
and a SHA-256 checksum over the canonical payload, so a truncated or
edited file refuses instead of silently un-burning.

Rollback, honestly: a checksum cannot tell an old *valid* file from
the newest one.  An optional anchor file -- placed by the operator
in a different directory/mount/backup stream, mirroring
``roster_anchor.py`` -- records the highest generation and digest
seen; a store below the anchor, or at the anchored generation with a
different digest, refuses.  Rolling back both files together, or
restoring a whole machine image, still un-burns: only an external
monotonic witness (HSM counter, transparency log, on-chain anchor)
closes that, and none is implemented or claimed here.

The same file also carries the Round 0 oracle's committed session
state (``round0_sessions``, format version 2; a version 1 store
opens and gains the namespace on its next write), because the burn
and the state it justifies must not be separable by restoring one
file without the other.  Saves are merges checked under the lock
against what is already stored -- epochs only rise, signed records
never change, a minted participant is never un-minted -- so two live
copies of one oracle cannot diverge silently either.  The checksum
is unkeyed, so this store never claims the state is true: the oracle
re-verifies every signed record against the pinned keys on restore
(``round0_transport.py``).  No secret is ever stored here, least of
all a FROST nonce.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path

__all__ = ["BurnStoreError", "BurnRefusal", "EvidenceBurnStore",
           "MAX_STORE_BYTES"]

#: Declared ceiling for a store or anchor file, judged by size
#: BEFORE any byte is read.  Same value as the engine store's
#: MAX_STORE_BYTES: a burn store accumulates one small record per
#: burned decision for the life of a signer, so the ceiling is
#: generous -- but it is declared, so a hostile or corrupted file
#: is refused by size instead of being read whole and parsed
#: before any check can judge it (measured 2026-12-24: a sparse
#: 300 MB file was read in full and refused only as malformed
#: JSON after ~0.77 s of CPU).
MAX_STORE_BYTES = 256_000_000

_FORMAT = "satd-evidence-burn-store"
_NAMESPACES = ("acceptances", "nonce_commitments", "outcomes",
               "round0_sessions")
_V1_NAMESPACES = _NAMESPACES[:3]
#: Round 0 fields that, once stored, may only be repeated identically.
_ROUND0_IMMUTABLE = ("proposal", "judged_proposals", "acceptance",
                     "unsigned")
_ROUND0_FIELDS = frozenset(_ROUND0_IMMUTABLE) | {
    "epoch", "selected", "participant_minted", "peer_acceptances",
    "peer_proposals"}


class BurnStoreError(ValueError):
    """The store is malformed, rolled back, or cannot be persisted."""


class BurnRefusal(ValueError):
    """This session/commitment/outcome is already burned differently."""


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _atomic_write(path, blob):
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, blob)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class EvidenceBurnStore:
    """Per-signer durable record of decisions that may happen once."""

    def __init__(self, path, signer_id, *, anchor_path=None,
                 create_if_absent=True):
        self._path = Path(path)
        self._anchor = Path(anchor_path) if anchor_path else None
        self._signer_id = signer_id
        if self._path.is_symlink() or (self._anchor and self._anchor.is_symlink()):
            raise BurnStoreError("symlink at burn store or anchor path")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            if not create_if_absent:
                raise BurnStoreError(
                    "burn store missing and create_if_absent is False; "
                    "a lost store must not silently un-burn a signer")
            with self._locked():
                if not self._path.exists():
                    self._write(0, {name: {} for name in _NAMESPACES})
        with self._locked():
            self._load()          # refuse a bad/rolled-back store at open

    # -- file discipline ---------------------------------------------------
    def _locked(self):
        lock_path = self._path.with_name(self._path.name + ".lock")
        if lock_path.is_symlink():
            raise BurnStoreError("symlink at burn store lock path")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)

        class _Lock:
            def __enter__(_self):
                fcntl.flock(fd, fcntl.LOCK_EX)
                return _self

            def __exit__(_self, *exc):
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                return False
        return _Lock()

    def _write(self, generation, payload):
        body = {"format": _FORMAT, "version": 2,
                "signer_id": self._signer_id, "generation": generation,
                "payload": payload}
        digest = hashlib.sha256(_canonical(body)).hexdigest()
        _atomic_write(self._path, _canonical({**body, "sha256": digest}))
        if self._anchor is not None:
            # Anchor after the store: a crash between the two leaves a
            # stale anchor (healed on next write), never an anchor
            # blessing state the store does not hold.
            self._anchor.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(self._anchor, _canonical(
                {"generation": generation, "sha256": digest,
                 "signer_id": self._signer_id}))

    def _read_capped(self, path, what):
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise BurnStoreError(f"unreadable {what}: {exc}") from exc
        if size > MAX_STORE_BYTES:
            raise BurnStoreError(
                f"{what} is larger than the declared "
                f"{MAX_STORE_BYTES}-byte ceiling; refused by size "
                "before a byte is read")
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise BurnStoreError(f"unreadable {what}: {exc}") from exc
        if len(raw) > MAX_STORE_BYTES:
            raise BurnStoreError(
                f"{what} grew past the declared {MAX_STORE_BYTES}"
                "-byte ceiling while it was being read; refused")
        return raw

    def _load(self):
        try:
            record = json.loads(self._read_capped(self._path,
                                                  "burn store"))
        except BurnStoreError:
            raise
        except (ValueError, RecursionError) as exc:
            # RecursionError included, measured 2026-12-31: a store
            # nested 16,000 deep is far inside the size ceiling and
            # escaped as a raw RecursionError, not this refusal.
            raise BurnStoreError(f"unreadable burn store: {exc}") from exc
        if not isinstance(record, dict) or set(record) != {
                "format", "version", "signer_id", "generation",
                "payload", "sha256"} \
                or record["format"] != _FORMAT \
                or record["version"] not in (1, 2) \
                or record["signer_id"] != self._signer_id \
                or set(record["payload"]) != set(
                    _V1_NAMESPACES if record["version"] == 1
                    else _NAMESPACES) \
                or not all(isinstance(v, dict)
                           for v in record["payload"].values()):
            raise BurnStoreError("malformed burn store envelope")
        body = {k: v for k, v in record.items() if k != "sha256"}
        if hashlib.sha256(_canonical(body)).hexdigest() != record["sha256"]:
            raise BurnStoreError("burn store checksum mismatch; refusing")
        if self._anchor is not None and self._anchor.exists():
            try:
                anchor = json.loads(self._read_capped(self._anchor,
                                                       "anchor"))
            except BurnStoreError:
                raise
            except (ValueError, RecursionError) as exc:
                raise BurnStoreError(f"unreadable anchor: {exc}") from exc
            if anchor.get("signer_id") != self._signer_id:
                raise BurnStoreError("anchor belongs to another signer")
            if record["generation"] < anchor["generation"] or (
                    record["generation"] == anchor["generation"]
                    and record["sha256"] != anchor["sha256"]):
                raise BurnStoreError(
                    "burn store is behind or forked from its anchor "
                    "(rollback); refusing to sign from it")
        payload = record["payload"]
        for name in _NAMESPACES:       # version 1 gains the namespace
            payload.setdefault(name, {})
        return record["generation"], payload

    def _burn(self, namespace, key, value):
        with self._locked():
            generation, payload = self._load()
            seen = payload[namespace].get(key)
            if seen is not None:
                if seen != value:
                    raise BurnRefusal(
                        f"{namespace}[{key}] already burned as {seen!r}, "
                        f"refusing {value!r}")
                return False                  # idempotent retransmission
            payload[namespace][key] = value
            self._write(generation + 1, payload)
            return True

    # -- the three single-use decisions ------------------------------------
    def burn_acceptance(self, session_id, evidence_root, price_usd_cents):
        """One root per Round 0 session, across restarts."""
        return self._burn("acceptances", session_id,
                          {"evidence_root": evidence_root,
                           "price_usd_cents": price_usd_cents})

    def burn_window_agreement(self, agreement_id, decision_root,
                              window_seconds, breaker_active):
        """One window decision per slot, across restarts.

        Same namespace as Round 0 acceptances: the agreement id is
        domain-separated from every session id, so no store format
        change and no key can collide with a price acceptance.
        """
        return self._burn("acceptances", agreement_id,
                          {"decision_root": decision_root,
                           "window_seconds": window_seconds,
                           "breaker_active": breaker_active})

    def burn_nonce_commitment(self, commitment_bytes):
        """One use per nonce commitment, however the pair was supplied."""
        digest = hashlib.sha256(
            b"SATD-NONCE-COMMITMENT-v3\x00" + bytes(commitment_bytes)
        ).hexdigest()
        with self._locked():
            generation, payload = self._load()
            if digest in payload["nonce_commitments"]:
                raise BurnRefusal(
                    "nonce commitment already burned; a second partial "
                    "under one pair leaks the share")
            payload["nonce_commitments"][digest] = True
            self._write(generation + 1, payload)
        return digest

    def burn_outcome(self, vault_id, tier, step, evidence_root):
        """One released outcome per vault/tier across every subset grid."""
        return self._burn("outcomes", f"{vault_id}:{tier}",
                          {"step": step, "evidence_root": evidence_root})

    # -- committed Round 0 session state ----------------------------------
    def round0_session(self, session_id):
        """The stored committed state for one session, or ``None``."""
        with self._locked():
            _, payload = self._load()
        state = payload["round0_sessions"].get(session_id)
        return None if state is None else json.loads(_canonical(state))

    def save_round0_session(self, session_id, fields):
        """Merge committed fields, refusing any regression.

        Checked under the lock against the stored state, not the
        caller's memory: a second live copy of the oracle, or a
        restarted one that somehow derived different records, is
        refused here instead of overwriting what was already
        released to a coordinator.
        """
        if not isinstance(fields, dict) or not fields \
                or not set(fields) <= _ROUND0_FIELDS \
                or any(value is None for value in fields.values()):
            raise BurnStoreError(
                f"round0 session fields must be a non-empty subset of "
                f"{sorted(_ROUND0_FIELDS)} with no None values")
        with self._locked():
            generation, payload = self._load()
            state = payload["round0_sessions"].setdefault(session_id, {})
            if not isinstance(state, dict):
                raise BurnStoreError("stored round0 session is not a dict")
            epoch = fields.get("epoch")
            if epoch is not None and (not isinstance(epoch, int)
                                      or isinstance(epoch, bool)
                                      or epoch < state.get("epoch", 0)):
                raise BurnRefusal(
                    f"epoch {epoch!r} regresses the stored epoch "
                    f"{state.get('epoch')!r}; epochs are monotonic "
                    "across restarts too")
            for name in _ROUND0_IMMUTABLE:
                if name in fields and name in state \
                        and fields[name] != state[name]:
                    raise BurnRefusal(
                        f"round0 {name} is already committed "
                        "differently; released records do not change")
            if "peer_acceptances" in fields:
                # Verified peer evidence only grows, by claim: a
                # restart or a second copy must not un-learn a
                # double acceptance.  Signatures may converge to a
                # smaller re-signature of the same claim; claims
                # may not disappear.
                def claims(records):
                    return {(r.get("oracle_id"),
                             r.get("evidence_root"),
                             r.get("price_usd_cents"))
                            for r in records
                            if isinstance(r, dict)} \
                        if isinstance(records, list) else None
                new = claims(fields["peer_acceptances"])
                old = claims(state.get("peer_acceptances", []))
                if new is None or old is None or not old <= new:
                    raise BurnRefusal(
                        "peer acceptances shrink or are malformed; "
                        "learned evidence is not un-learned")
            if "peer_proposals" in fields:
                # The same monotonicity for proposals, by unsigned
                # claim: an equivocation proof only this node had
                # seen is exactly the record a shrinking save would
                # quietly lose.  Re-signatures may converge to a
                # smaller signature; claims may not disappear.
                def proposal_claims(records):
                    if not isinstance(records, list) or not all(
                            isinstance(r, dict) for r in records):
                        return None
                    try:
                        return {_canonical(
                            {k: v for k, v in r.items()
                             if k != "signature"})
                            for r in records}
                    except (TypeError, ValueError):
                        return None
                new = proposal_claims(fields["peer_proposals"])
                old = proposal_claims(state.get("peer_proposals", []))
                if new is None or old is None or not old <= new:
                    raise BurnRefusal(
                        "peer proposals shrink or are malformed; "
                        "learned evidence is not un-learned")
            if state.get("participant_minted"):
                if "selected" in fields \
                        and fields["selected"] != state.get("selected"):
                    raise BurnRefusal(
                        "the signer set froze when the FROST "
                        "participant was minted; a restart does not "
                        "unfreeze it")
                if fields.get("participant_minted") is False:
                    raise BurnRefusal("a minted participant is not "
                                      "un-minted")
            merged = {**state, **fields}
            if merged == state:
                return False
            payload["round0_sessions"][session_id] = merged
            self._write(generation + 1, payload)
            return True

    def snapshot(self):
        with self._locked():
            generation, payload = self._load()
        return {"generation": generation, "payload": payload}

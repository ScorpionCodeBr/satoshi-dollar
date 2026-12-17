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

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path

__all__ = ["BurnStoreError", "BurnRefusal", "EvidenceBurnStore"]

_FORMAT = "satd-evidence-burn-store"
_NAMESPACES = ("acceptances", "nonce_commitments", "outcomes")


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
        body = {"format": _FORMAT, "version": 1,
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

    def _load(self):
        try:
            record = json.loads(self._path.read_bytes())
        except (OSError, ValueError) as exc:
            raise BurnStoreError(f"unreadable burn store: {exc}") from exc
        if not isinstance(record, dict) or set(record) != {
                "format", "version", "signer_id", "generation",
                "payload", "sha256"} \
                or record["format"] != _FORMAT or record["version"] != 1 \
                or record["signer_id"] != self._signer_id \
                or set(record["payload"]) != set(_NAMESPACES) \
                or not all(isinstance(v, dict)
                           for v in record["payload"].values()):
            raise BurnStoreError("malformed burn store envelope")
        body = {k: v for k, v in record.items() if k != "sha256"}
        if hashlib.sha256(_canonical(body)).hexdigest() != record["sha256"]:
            raise BurnStoreError("burn store checksum mismatch; refusing")
        if self._anchor is not None and self._anchor.exists():
            try:
                anchor = json.loads(self._anchor.read_bytes())
            except (OSError, ValueError) as exc:
                raise BurnStoreError(f"unreadable anchor: {exc}") from exc
            if anchor.get("signer_id") != self._signer_id:
                raise BurnStoreError("anchor belongs to another signer")
            if record["generation"] < anchor["generation"] or (
                    record["generation"] == anchor["generation"]
                    and record["sha256"] != anchor["sha256"]):
                raise BurnStoreError(
                    "burn store is behind or forked from its anchor "
                    "(rollback); refusing to sign from it")
        return record["generation"], record["payload"]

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

    def snapshot(self):
        with self._locked():
            generation, payload = self._load()
        return {"generation": generation, "payload": payload}

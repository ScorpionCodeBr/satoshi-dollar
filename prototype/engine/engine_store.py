"""Durable persistence for the Phase 2 emulated rollup engine.

``EngineStore`` wraps a ``VaultBridge`` (bridge registry + token
engine: the integrated state) in a single on-disk file so the
emulated rollup survives a process restart. It is the persistence
milestone of the Phase 2 emulation; it deploys nothing, creates no
token, and touches no real funds.

On-disk format: one JSON envelope with exactly five keys --

- ``format``: the string ``"satd-engine-store"``;
- ``version``: the integer ``1``;
- ``generation``: a positive integer, incremented by exactly one on
  every persisted change (a fresh, never-persisted store is
  generation 0 and has no state file yet);
- ``payload``: ``VaultBridge.to_dict()``;
- ``sha256``: hex SHA-256 over the canonical JSON serialization
  (sorted keys, compact separators, ASCII-escaped) of
  ``{"generation": ..., "payload": ...}``.

Fail closed, never fall back. Loading validates the exact envelope
shape and field types (a bool is not an int), rejects duplicate JSON
keys and non-JSON values such as floats anywhere in the payload,
verifies the checksum, and only then restores through
``VaultBridge.from_dict``, whose event-log audit must reproduce the
payload exactly. Any corruption, truncation, tampering, wrong
format/version, or audit failure raises ``StoreError`` and leaves
the file untouched. The store NEVER silently starts empty and
NEVER falls back to an older state: silently rolling back a money
ledger -- resurrecting spent balances, un-minting vaults, forgetting
settlements -- is exactly the failure mode this design exists to
prevent. A state file that cannot be proven intact is an operator
problem to surface, not a state to guess around.

Writes are atomic and durable before they are acknowledged.
``transact(fn)`` is the only supported mutation path: ``fn`` runs
against the bridge, and if it raises, the in-memory state is
restored byte-identical from a pre-transaction snapshot and nothing
is persisted. If ``fn`` succeeds without changing state, nothing is
written and the generation does not move. If state changed, the new
envelope is written to a temporary file in the same directory,
fsynced, atomically renamed over the state path with
``os.replace``, and the directory is fsynced; only then does
``transact`` return. The state file mode is 0600. If persisting
fails before the rename, the in-memory snapshot is restored, the
on-disk state remains the previous generation, and ``StoreError``
is raised -- a transaction is never acknowledged as durable when it
is not. (If the directory fsync fails after the rename, the new
generation may already be visible on disk while its durability is
unconfirmed; the store then poisons itself and refuses further use
until closed and reopened, rather than letting restored in-memory
state diverge silently from disk.)

Single writer: the store holds an exclusive non-blocking ``flock``
on ``<path>.lock`` for its whole lifetime; a second opener fails
immediately with ``StoreError``. ``close()`` releases the lock (the
lock file itself remains, empty -- unlinking it would break flock
semantics). A symlink at the state path is refused before loading
and before saving: the store never follows one.

Honest limits:

- The checksum is integrity protection against corruption and
  tamper *detection*, NOT authentication. Anyone with write access
  to the file can recompute it. What still constrains a forged file
  is ``VaultBridge.from_dict``: the payload must be a state the
  event log actually derives, with a registry matching the engine
  vaults. A forger who can write the file can still substitute a
  different self-consistent history; preventing that needs signed
  state or an external anchor, which this emulation does not have.
- Rollback to an older valid file (for example restoring a backup)
  is undetectable from the file alone. The generation counter only
  helps a caller who remembers the last generation it saw and
  compares; there is no external anchor here.
- No encryption. The state contains no secrets -- account ids are
  public keys, vault records and balances are accounting data -- but
  it is not confidential against anyone who can read the file beyond
  the 0600 mode.
- Single-host, single-writer emulation only. This is not Citrea or
  rollup persistence: no data availability, no sequencer, no forced
  exit, no L1 anchoring. Authentication/signatures, emulated forced
  exit, and fee-sink distribution remain separate milestones.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import json
import os
import stat
import tempfile

try:
    from vault_bridge import BridgeError, VaultBridge
except ImportError:  # imported as part of a package
    from .vault_bridge import BridgeError, VaultBridge  # type: ignore

FORMAT = "satd-engine-store"
VERSION = 1
MAX_GENERATION = 2 ** 63 - 1

_ENVELOPE_KEYS = frozenset(
    {"format", "version", "generation", "payload", "sha256"})
_HEX = frozenset("0123456789abcdef")
_MAX_JSON_DEPTH = 64


class StoreError(ValueError):
    """Any persistence failure. The store fails closed, never guesses."""


class _PersistError(StoreError):
    """A save failure; ``after_replace`` marks the ambiguous window."""

    def __init__(self, message, *, after_replace=False):
        super().__init__(message)
        self.after_replace = after_replace


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_bytes(value):
    """Canonical JSON bytes: sorted keys, compact, ASCII-escaped."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("ascii")


def _checksum(generation, payload):
    return hashlib.sha256(_canonical_bytes(
        {"generation": generation, "payload": payload})).hexdigest()


def _require_json_value(value, what, depth=0):
    """Reject anything JSON cannot round-trip exactly.

    Floats are the important case: ``1.0 == 1`` in Python, so a
    float balance could otherwise slip past equality-based audit
    checks and then serialize differently from the integer state
    the engine actually derives.
    """
    if depth > _MAX_JSON_DEPTH:
        raise StoreError(f"{what} is nested too deeply")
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
                raise StoreError(
                    f"{what} has a non-string key {key!r}")
            _require_json_value(item, what, depth + 1)
        return
    raise StoreError(
        f"{what} contains a non-JSON value {value!r} "
        f"({type(value).__name__}); state must be exact JSON types")


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name):
    raise ValueError(f"non-JSON constant {name!r}")


class EngineStore:
    """Durable single-writer store around a ``VaultBridge``.

    Open with ``EngineStore.open(path)`` (or the constructor, which
    does the same work). A missing state file starts fresh: empty
    bridge, generation 0, nothing persisted until the first
    state-changing ``transact``. An existing file is loaded
    fail-closed as described in the module docstring.

    Mutate only through ``transact``. The ``bridge`` property exposes
    the live bridge for reads; mutating it directly bypasses
    durability and rollback, and a reference retained across a
    ``transact`` is detached from the store (each transaction swaps
    in a freshly restored bridge object), so retained references
    must not be treated as the store's state.
    """

    def __init__(self, path):
        if isinstance(path, bytes):
            raise StoreError(f"path must be str or PathLike, not {path!r}")
        try:
            path = os.fspath(path)
        except TypeError as exc:
            raise StoreError(
                f"path must be str or PathLike, not {path!r}") from exc
        if not isinstance(path, str) or not path:
            raise StoreError(f"path must be a non-empty string, not {path!r}")
        self._path = os.path.abspath(path)
        self._lock_path = self._path + ".lock"
        self._closed = False
        self._broken = False
        self._in_transact = False
        self._lock_fd = None
        self._bridge = None
        self._generation = 0
        try:
            self._acquire_lock()
            self._bridge, self._generation = self._load()
        except BaseException:
            self._release_lock()
            self._closed = True
            raise

    @classmethod
    def open(cls, path):
        """Open (creating the lock, not the state file) at ``path``."""
        return cls(path)

    # -- accessors ------------------------------------------------------

    @property
    def path(self):
        return self._path

    @property
    def generation(self):
        """Persisted generation: 0 fresh, +1 per persisted change."""
        return self._generation

    @property
    def bridge(self):
        """The live bridge, for reads. Mutate only via ``transact``."""
        self._require_usable()
        return self._bridge

    def _require_usable(self):
        if self._closed:
            raise StoreError(f"store at {self._path} is closed")
        if self._broken:
            raise StoreError(
                f"store at {self._path} is broken: a save failed "
                "after the atomic rename, so on-disk state may be "
                "newer than memory; close and reopen to reconcile "
                "instead of trusting either copy")

    # -- locking --------------------------------------------------------

    def _acquire_lock(self):
        parent = os.path.dirname(self._path)
        if not os.path.isdir(parent):
            raise StoreError(
                f"parent directory {parent!r} does not exist; "
                "the store does not create directories implicitly")
        if os.path.islink(self._lock_path):
            raise StoreError(
                f"lock path {self._lock_path!r} is a symlink; refusing")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except OSError as exc:
            raise StoreError(
                f"cannot open lock file {self._lock_path!r}: {exc}"
            ) from exc
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EWOULDBLOCK, errno.EACCES):
                raise StoreError(
                    f"store at {self._path!r} is already open by "
                    "another writer; single-writer lock is held"
                ) from exc
            raise StoreError(
                f"cannot lock {self._lock_path!r}: {exc}") from exc
        self._lock_fd = fd

    def _release_lock(self):
        if self._lock_fd is not None:
            fd, self._lock_fd = self._lock_fd, None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def close(self):
        """Release the writer lock. Idempotent; lock file remains."""
        if self._closed:
            return
        if self._in_transact:
            raise StoreError("cannot close the store inside transact")
        self._closed = True
        self._release_lock()

    def __enter__(self):
        self._require_usable()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __repr__(self):
        state = "closed" if self._closed else (
            "broken" if self._broken else "open")
        return (f"EngineStore({self._path!r}, "
                f"generation={self._generation}, {state})")

    # -- loading --------------------------------------------------------

    def _check_state_path(self, action):
        """Refuse a symlink or non-regular file at the state path."""
        if os.path.islink(self._path):
            raise StoreError(
                f"state path {self._path!r} is a symlink; refusing "
                f"to {action} through it")
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StoreError(
                f"cannot stat state path {self._path!r}: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise StoreError(
                f"state path {self._path!r} is not a regular file; "
                f"refusing to {action}")
        return True

    def _load(self):
        if not self._check_state_path("load"):
            return VaultBridge(), 0
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self._path, flags)
        except FileNotFoundError:
            # Vanished between stat and open. Under the writer lock
            # only an external actor could do this; a missing file
            # after one was seen is not a fresh store.
            raise StoreError(
                f"state file {self._path!r} vanished while loading; "
                "refusing to start empty over a ledger that existed")
        except OSError as exc:
            raise StoreError(
                f"cannot open state file {self._path!r}: {exc}") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StoreError(
                    f"state path {self._path!r} is not a regular file")
            chunks = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            raise StoreError(
                f"cannot read state file {self._path!r}: {exc}") from exc
        finally:
            os.close(fd)
        return self._parse_envelope(raw)

    def _parse_envelope(self, raw):
        def corrupt(reason):
            return StoreError(
                f"state file {self._path!r} is not a valid "
                f"{FORMAT} envelope: {reason}; refusing to start "
                "empty or fall back -- a money ledger is never "
                "silently rolled back")

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise corrupt(f"not UTF-8 ({exc})") from exc
        try:
            envelope = json.loads(
                text, object_pairs_hook=_no_duplicate_keys,
                parse_constant=_reject_constant)
        except (ValueError, RecursionError) as exc:
            raise corrupt(f"not valid JSON ({exc})") from exc
        if not isinstance(envelope, dict) \
                or set(envelope) != _ENVELOPE_KEYS:
            raise corrupt(
                f"envelope keys must be exactly "
                f"{sorted(_ENVELOPE_KEYS)}, not "
                f"{sorted(envelope) if isinstance(envelope, dict) else type(envelope).__name__}")
        if envelope["format"] != FORMAT:
            raise corrupt(f"format is {envelope['format']!r}")
        version = envelope["version"]
        if not _is_int(version) or version != VERSION:
            raise corrupt(f"unsupported version {version!r}")
        generation = envelope["generation"]
        if not _is_int(generation) \
                or not 1 <= generation <= MAX_GENERATION:
            raise corrupt(
                f"generation must be an integer in "
                f"[1, {MAX_GENERATION}], not {generation!r}")
        payload = envelope["payload"]
        if not isinstance(payload, dict):
            raise corrupt("payload must be an object")
        checksum = envelope["sha256"]
        if not isinstance(checksum, str) or len(checksum) != 64 \
                or any(ch not in _HEX for ch in checksum):
            raise corrupt("sha256 must be 64 lowercase hex characters")
        try:
            _require_json_value(payload, "payload")
        except StoreError as exc:
            raise corrupt(str(exc)) from exc
        if not hmac.compare_digest(
                _checksum(generation, payload), checksum):
            raise corrupt(
                "sha256 checksum mismatch (corruption or tampering)")
        try:
            bridge = VaultBridge.from_dict(payload)
        except BridgeError as exc:
            raise corrupt(
                f"payload does not restore through the bridge "
                f"audit: {exc}") from exc
        if bridge.to_dict() != payload:
            raise corrupt(
                "payload is not exactly the state the bridge "
                "derives from it (non-canonical or inconsistent)")
        return bridge, generation

    # -- saving ---------------------------------------------------------

    def _persist(self, generation, payload):
        envelope = {
            "format": FORMAT,
            "version": VERSION,
            "generation": generation,
            "payload": payload,
            "sha256": _checksum(generation, payload),
        }
        data = (json.dumps(
            envelope, sort_keys=True, indent=2, ensure_ascii=True,
            allow_nan=False) + "\n").encode("ascii")
        parent = os.path.dirname(self._path)
        tmp_path = None
        replaced = False
        try:
            self._check_state_path("save")
            fd, tmp_path = tempfile.mkstemp(
                dir=parent,
                prefix="." + os.path.basename(self._path) + ".tmp-")
            with os.fdopen(fd, "wb") as tmp:
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(data)
                tmp.flush()
                os.fsync(tmp.fileno())
            # Re-check immediately before the rename: a symlink
            # swapped in after open must still be refused, and its
            # target left untouched.
            self._check_state_path("save")
            os.replace(tmp_path, self._path)
            tmp_path = None
            replaced = True
            self._fsync_directory(parent)
        except StoreError as exc:
            raise _PersistError(
                str(exc), after_replace=replaced) from exc
        except OSError as exc:
            raise _PersistError(
                f"cannot persist generation {generation} to "
                f"{self._path!r}: {exc}",
                after_replace=replaced) from exc
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def _fsync_directory(parent):
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        fd = os.open(parent, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- transactions ---------------------------------------------------

    def _restore(self, snapshot):
        self._bridge = VaultBridge.from_dict(snapshot)

    def transact(self, fn):
        """Run ``fn(bridge)`` and persist its effect before returning.

        - ``fn`` raises: in-memory state is restored byte-identical
          from the pre-transaction snapshot, nothing is persisted,
          and the original exception propagates.
        - ``fn`` succeeds with no state change: nothing is written,
          the generation does not move, ``fn``'s result is returned.
        - ``fn`` succeeds with a change: the new state is persisted
          durably (see module docstring) and the generation
          increments by one, all before the result is returned.
        - Persisting fails: the snapshot is restored, on-disk state
          remains the previous generation, and ``StoreError`` is
          raised instead of acknowledging the transaction.

        The resulting state must restore through
        ``VaultBridge.from_dict``: mutations that bypass the bridge
        registry (for example activating a vault directly on
        ``bridge.ledger``) are rejected at this boundary and rolled
        back, because they could never be reloaded.
        """
        self._require_usable()
        if self._in_transact:
            raise StoreError("nested transact is not supported")
        if not callable(fn):
            raise StoreError(f"transact requires a callable, not {fn!r}")
        snapshot = self._bridge.to_dict()
        self._in_transact = True
        try:
            result = fn(self._bridge)
        except BaseException:
            self._restore(snapshot)
            raise
        finally:
            self._in_transact = False
        try:
            new_dict = self._bridge.to_dict()
            _require_json_value(new_dict, "bridge state")
            validated = VaultBridge.from_dict(new_dict)
            validated_dict = validated.to_dict()
        except BaseException as exc:
            self._restore(snapshot)
            if not isinstance(exc, Exception):
                raise
            raise StoreError(
                "transaction produced state that does not restore "
                f"through the bridge audit; rolled back: {exc}"
            ) from exc
        if validated_dict == snapshot:
            # Swap in the freshly restored bridge even on a no-op so
            # references retained by fn are detached from the store.
            self._bridge = validated
            return result
        new_generation = self._generation + 1
        if new_generation > MAX_GENERATION:
            self._restore(snapshot)
            raise StoreError(
                f"generation would exceed {MAX_GENERATION}; "
                "refusing to persist")
        try:
            self._persist(new_generation, validated_dict)
        except BaseException as exc:
            self._restore(snapshot)
            after_replace = isinstance(exc, _PersistError) \
                and exc.after_replace
            if after_replace:
                self._broken = True
            if not isinstance(exc, Exception):
                raise
            raise StoreError(
                f"transaction not acknowledged: {exc}; in-memory "
                "state restored"
                + ("; store is broken until reopened because the "
                   "rename already happened" if after_replace
                   else "; on-disk state remains generation "
                        f"{self._generation}")
            ) from exc
        self._bridge = validated
        self._generation = new_generation
        return result

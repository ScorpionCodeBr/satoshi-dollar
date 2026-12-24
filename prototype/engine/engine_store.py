"""Durable persistence for the Phase 2 emulated rollup engine.

``EngineStore`` wraps a ``VaultBridge`` (bridge registry + token
engine: the integrated state) together with the signed-intent
nonce state (``signed_intents.AuthenticatedEngine``) in a single
on-disk file so the emulated rollup survives a process restart.
Ledger and nonces live in the same envelope, under the same
checksum, written by the same atomic rename: they can never be
persisted separately, so a restart can never resurrect a spent
signed intent by pairing a current ledger with reset nonces. It
deploys nothing, creates no token, and touches no real funds.

On-disk format: one JSON envelope with exactly five keys --

- ``format``: the string ``"satd-engine-store"``;
- ``version``: the integer ``6`` (2026-12-17: the pause / oracle
  rotation / adjudicated-theft halt machine, issuance_state.py,
  changed the ledger shape again, after stake coverage's 5 and the
  supply cap's 4; older files refuse, there is no production state
  to migrate).  The machine rides inside the ledger payload, so a
  restart can never resurrect issuance a verdict halted or forget
  a pending rotation's timelock;
- ``generation``: a positive integer, incremented by exactly one on
  every persisted change (a fresh, never-persisted store is
  generation 0 and has no state file yet);
- ``payload``: exactly ``{"bridge": VaultBridge.to_dict(),
  "signed_intents": AuthenticatedEngine.to_dict()}`` -- the nonce
  state is bound to the ledger by the fingerprint inside
  ``signed_intents`` and must match the restored bridge ledger;
- ``sha256``: hex SHA-256 over the canonical JSON serialization
  (sorted keys, compact separators, ASCII-escaped) of
  ``{"generation": ..., "payload": ...}``.

Version 1 files are refused, not migrated. A v1 payload carried
only the bridge and never persisted nonce state, so loading one
would have to invent (reset) the nonces -- exactly the
replay-after-restart hole v2 exists to close. There is no silent
migration path: a v1 file raises ``StoreError`` and stays
untouched; recovering from one is an explicit operator decision
outside this store, made knowing replay protection restarts.

Fail closed, never fall back. Loading validates the exact envelope
and payload shapes and field types (a bool is not an int), rejects
duplicate JSON keys and non-JSON values such as floats anywhere in
the payload, verifies the checksum, and only then restores through
``VaultBridge.from_dict`` (whose event-log audit must reproduce the
bridge payload exactly) and ``AuthenticatedEngine.restore_nonces``
(whose ledger fingerprint must match the restored ledger, whose
nonce accounts must be valid ``pk:`` accounts, and whose nonce
values must be canonical: integers in [1, 2**63 - 1], because a
zero entry is a state ``AuthenticatedEngine`` never produces --
absent means zero). The re-serialized payload must equal the
loaded payload exactly. The file's size is judged against the
declared ``MAX_STORE_BYTES`` ceiling (256,000,000 bytes, the same
value as the bridge chain store's) from the opened descriptor
before any byte is read, and again on the bytes actually read.
Any corruption, truncation, tampering,
wrong format/version, or audit failure raises ``StoreError`` and
leaves the file untouched. The store NEVER silently starts empty
and NEVER falls back to an older state: silently rolling back a
money ledger -- resurrecting spent balances, un-minting vaults,
forgetting settlements, resetting intent nonces -- is exactly the
failure mode this design exists to prevent. A state file that
cannot be proven intact is an operator problem to surface, not a
state to guess around.

Writes are atomic and durable before they are acknowledged.
``transact(fn)`` is the only supported mutation path, and
``submit_intent(intent, signature_hex)`` is the supported path for
signed user intents: it runs the submission inside ``transact``,
so a successful intent persists its ledger change and its nonce
increment in one generation, and a rejected intent (bad signature,
wrong nonce, ledger rejection) persists nothing, leaves the
generation and the file untouched, and leaves in-memory state
byte-identical. Signed submission is also allowed inside
``transact(fn)`` via ``store.intents.submit(...)`` or a nested
``store.submit_intent(...)`` call, which then persists (or rolls
back) with the outer transaction; calling ``store.intents.submit``
outside a transaction is refused, because it would move the ledger
and consume a nonce without persisting either. ``fn`` runs against
the bridge, and if it raises, the in-memory state -- bridge and
nonces -- is restored byte-identical from a pre-transaction
snapshot and nothing is persisted. If ``fn`` succeeds without
changing state (bridge and nonces both compared), nothing is
written and the generation does not move. If state changed, the
new envelope is written to a temporary file in the same directory,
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

Filesystem aliasing and replacement are refused with the same
resistance the frost package's durable roster/burn stores carry
(``prototype/frost/owner_lock.py``; reimplemented locally here so
this component stays standalone). The lock is keyed by path, so a
hard-linked alias of the state file would take a different
``<alias>.lock`` and open the same ledger concurrently, then fork
it silently at the first atomic-replace write: an existing state
or lock file whose ``st_nlink`` is not exactly 1 refuses, checked
before the lock file is created and again on load and on every
save, so an alias added mid-lifetime refuses the next write
byte-identically instead of forking the ledger. A state or lock
file owned by a uid other than this process's effective user
refuses too (``lstat`` before opening an existing name, ``fstat``
on the opened descriptor before any ``fchmod``/``flock``):
root-owned files are not exempt, because a lock inode owned by
another user can be unlinked/replaced by that user at will (the
sticky bit does not bind the file owner), defeating the
single-writer exclusion, and a foreign-owned state file was not
written by this user. Likewise the parent *and every ancestor*
directory must not be writable by group or others without the
sticky bit, and must be owned by the effective user or root --
mode bits do not bind a directory owner, who can chmod it and
rename entries in it -- or another local user could replace the
mode-0600 state and lock files, or rename the whole state tree
aside and substitute their own, despite their permissions. The
chain is checked before the lock file is created and again on
every save; a sticky writable directory (mode 1777, like
``/tmp``) stays allowed at any level, because only an entry's
owner (or the directory owner) may unlink/rename it there. Mode
0700 for the state directory remains the recommendation; the
checks are the floor, not the goal. Every save also re-verifies
the held lock inode (single link, this user, still the inode the
lock path names), so a lock file unlinked, hard-linked, chowned,
or replaced mid-lifetime refuses the write instead of persisting
under a lock another opener no longer contends on.

Honest limits:

- The checksum is integrity protection against corruption and
  tamper *detection*, NOT authentication. Anyone with write access
  to the file can recompute it. What still constrains a forged file
  is ``VaultBridge.from_dict`` plus the nonce fingerprint: the
  bridge payload must be a state the event log actually derives,
  with a registry matching the engine vaults, and the nonce state
  must be bound to that exact ledger. Lowering a nonce while
  leaving the ledger (or its fingerprint) inconsistent is caught;
  but a forger who recomputes the checksum AND the fingerprint can
  still pair the genuine ledger with lowered nonces, or substitute
  a different self-consistent history wholesale. Preventing that
  needs signed state or an external anchor, which this emulation
  does not have.
- Rollback to an older valid file (for example restoring a backup)
  is undetectable from the file alone -- and an older file also
  carries older nonces, so intents spent after that generation
  would replay against it. The generation counter only helps a
  caller who remembers the last generation it saw and compares;
  there is no external anchor here.
- No encryption. The state contains no secrets -- account ids are
  public keys, vault records, balances, and nonces are accounting
  data -- but it is not confidential against anyone who can read
  the file beyond the 0600 mode.
- Single-host, single-writer emulation only. This is not Citrea or
  rollup persistence: no data availability, no sequencer, no forced
  exit, no L1 anchoring. Signed intents and emulated forced exit are
  authenticated and persisted, but their timestamps are still
  attested values, not L1 time.
- ``flock`` is advisory: it binds cooperating processes that open
  the store through this module. A process that reads or writes
  the files directly, deletes or replaces them as their owner
  (including any same-user process), or shares them over NFS or a
  similar network filesystem is not excluded. The aliasing checks
  close the live hard-link case, not every stale copy: a hard link
  or plain copy left behind when an atomic-replace write moves the
  state path to a new inode is a stale-but-valid older ledger
  under another name (the rollback limit above). Check-then-use
  races remain between the checks (caught at the next open/save,
  not retroactively), a sticky shared directory still exposes
  file names and lets others squat on not-yet-created state/lock
  names (denial of service, not silent substitution: a squatted
  name that exists is refused, never adopted, but only the
  operator can clear it), and a process running with a different
  effective user than the state owner refuses until the tree is
  chowned.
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
    from signed_intents import AuthenticatedEngine, IntentError
    from vault_bridge import BridgeError, VaultBridge
except ImportError:  # imported as part of a package
    from .signed_intents import AuthenticatedEngine, IntentError  # type: ignore
    from .vault_bridge import BridgeError, VaultBridge  # type: ignore

FORMAT = "satd-engine-store"
VERSION = 6
MAX_GENERATION = 2 ** 63 - 1
# Declared byte ceiling for the state file, judged from the opened
# descriptor's size before a single byte is read and re-judged on
# the bytes actually read (a file growing between the two still
# refuses). Same value as the bridge chain store's MAX_STORE_BYTES:
# the ledger's serialized-entry budget (100,000 entries) keeps any
# state this engine can derive far below it, so the ceiling only
# ever refuses foreign or corrupted files -- without it, load read,
# decoded and parsed a file of any size before any entry limit
# could judge it (a 300 MB sparse file cost ~1.9 s CPU just to be
# refused as not-JSON).
MAX_STORE_BYTES = 256_000_000

_ENVELOPE_KEYS = frozenset(
    {"format", "version", "generation", "payload", "sha256"})
_PAYLOAD_KEYS = frozenset({"bridge", "signed_intents"})
_HEX = frozenset("0123456789abcdef")
_MAX_JSON_DEPTH = 64


class StoreError(ValueError):
    """Any persistence failure. The store fails closed, never guesses."""


class _PersistError(StoreError):
    """A save failure; ``after_replace`` marks the ambiguous window."""

    def __init__(self, message, *, after_replace=False):
        super().__init__(message)
        self.after_replace = after_replace


def _refuse_hard_linked(info, path, description):
    """Refuse a durable file with ``st_nlink != 1``.

    ``info`` is an ``fstat``/``lstat`` result for ``path``; callers
    pass ``fstat`` of the opened descriptor wherever they hold
    one, so the inode checked is the inode used. A hard-linked
    state file is reachable under a second name whose lock is a
    different file, so two openers could hold "different" locks
    over one ledger and fork it at the first atomic-replace
    write; a hard-linked (or unlinked, ``st_nlink`` 0) lock file
    can be replaced through its alias, or no longer be the inode
    a newcomer locks. Either way the operator must restore
    exactly one name -- the store never unlinks anything on the
    operator's behalf.
    """
    if info.st_nlink != 1:
        raise StoreError(
            f"{description} file {path!r} has {info.st_nlink} "
            "hard links; refusing -- a hard-linked alias reaches "
            "the same file under a name with a different lock, "
            "bypassing single-writer exclusion. Remove the extra "
            "hard link(s) (keep exactly one name for the file), "
            "then retry")


def _refuse_foreign_owned(info, path, description):
    """Refuse a durable file not owned by the effective user.

    ``info`` is an ``fstat``/``lstat`` result for ``path``; callers
    pass ``fstat`` of the opened descriptor wherever they hold
    one, so the inode checked is the inode used, and additionally
    ``lstat`` an existing state/lock name before opening it, so a
    foreign-owned file that cannot even be opened (mode 0600
    under another uid, or ``fs.protected_regular`` in a sticky
    directory) still refuses explicitly as foreign-owned. The
    match is exact: root-owned files are not exempt, unlike
    directories in :func:`_check_directory_chain`, because the
    lock semantics require owning the lock inode -- its owner
    can unlink/replace it at will (the sticky bit does not bind
    the file owner), defeating single-writer exclusion, and a
    non-owner cannot ``fchmod`` it to 0600. A foreign-owned state
    file likewise was not written by this user. A root process
    has effective uid 0 and matches root-owned files. Where
    there is no effective uid (non-POSIX, where ``fcntl`` is
    unavailable anyway) the comparison has nothing to compare
    against and is skipped.
    """
    if not hasattr(os, "geteuid"):
        return
    effective_uid = os.geteuid()
    if info.st_uid != effective_uid:
        raise StoreError(
            f"{description} file {path!r} is owned by uid "
            f"{info.st_uid}, not this process's effective user "
            f"(uid {effective_uid}); refusing -- a lock inode "
            "owned by another user can be unlinked or replaced "
            "by that user at will (the sticky bit does not bind "
            "the file owner), defeating single-writer exclusion, "
            "and a foreign-owned state file was not written by "
            "this user. Remove the foreign-owned file (for "
            "example a squatted lock name in a shared "
            "directory), chown it to this user, or run as the "
            "owning user, then retry")


def _check_directory_chain(state_path):
    """Refuse an unsafe directory chain for the durable store.

    The parent directory must exist, and neither it nor any
    ancestor directory up to the filesystem root may be writable
    by group or others unless it has the sticky bit: in a
    writable non-sticky parent another local user can unlink and
    replace the mode-0600 state and lock files despite their
    permissions, and in a writable non-sticky ancestor they can
    rename the whole state directory aside and substitute their
    own tree, defeating the same exclusion one level up. Sticky
    writable directories (1777, like ``/tmp``) are allowed at
    any level because only an entry's owner (or the directory
    owner) may unlink/rename it there. Every directory in the
    chain must additionally be owned by this process's effective
    user or by root: a directory's owner can change its mode and
    rename entries in it regardless of the mode bits (the sticky
    bit does not bind the directory owner), so another user's
    directory anywhere in the chain could substitute the state
    tree even with every mode safe. The chain is walked on the
    resolved (symlink-free) parent path, each directory checked
    via ``fstat`` on an opened descriptor so the directory
    checked is the one the path resolves into.
    """
    parent = os.path.dirname(state_path) or "."
    resolved_parent = os.path.realpath(parent)
    chain = []
    current = resolved_parent
    while True:
        chain.append(current)
        ancestor = os.path.dirname(current)
        if ancestor == current:
            break
        current = ancestor
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else None
    for index, directory in enumerate(chain):
        try:
            fd = os.open(directory, flags)
        except OSError as exc:
            if index == 0:
                raise StoreError(
                    f"engine store directory {parent!r} does not "
                    "exist or cannot be opened; create it (mode "
                    "0700 recommended) before opening a store -- "
                    f"the store does not create directories "
                    f"implicitly ({exc})") from exc
            raise StoreError(
                f"engine store ancestor directory {directory!r} "
                "cannot be opened to verify it is safe for "
                f"durable state ({exc}); refusing") from exc
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise StoreError(
                f"engine store directory {directory!r} is not a "
                "directory; refusing")
        if effective_uid is not None and info.st_uid not in (
                0, effective_uid):
            where = ("directory" if index == 0
                     else "ancestor directory")
            raise StoreError(
                f"engine store {where} {directory!r} is owned "
                f"by uid {info.st_uid}, neither this process's "
                f"effective user (uid {effective_uid}) nor root; "
                "refusing -- that user could rename the state "
                "tree aside and substitute their own despite the "
                "mode-0600 state and lock files. Keep durable "
                "state under directories owned by this user "
                "(mode 0700 recommended for the state directory "
                "itself) or by root")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            if index == 0:
                raise StoreError(
                    f"engine store directory {parent!r} is "
                    "writable by group or others (mode "
                    f"{stat.S_IMODE(info.st_mode):04o}) without "
                    "the sticky bit; refusing -- another local "
                    "user could unlink and replace the state and "
                    "lock files despite their mode 0600. Use a "
                    "directory only this user can write (mode "
                    "0700 recommended), or a sticky shared "
                    "directory (mode 1777)")
            raise StoreError(
                f"engine store ancestor directory {directory!r} "
                "is writable by group or others (mode "
                f"{stat.S_IMODE(info.st_mode):04o}) without the "
                "sticky bit; refusing -- another local user "
                "could rename the state directory aside and "
                "substitute their own tree despite the mode-0600 "
                "state and lock files. Keep durable state under "
                "ancestors only this user can write (mode 0700 "
                "recommended for the state directory itself), or "
                "under a sticky shared directory (mode 1777)")


def _check_existing_file(path, description):
    """Refuse an aliased/foreign durable file before any lock.

    Returns True when a regular file exists at ``path``, False
    when nothing does (creation takes the name later). A symlink
    or non-regular file refuses. Ownership is checked on the
    ``lstat`` first, so a foreign-owned file this process cannot
    even open (mode 0600 under another uid) refuses explicitly
    as foreign-owned rather than as a bare open failure, and
    again with ``fstat`` on the opened descriptor; the inode is
    compared with the ``lstat`` that classified the path, so a
    file swapped in between refuses instead of being checked in
    place of the file that will be used. Nothing is read beyond
    metadata.
    """
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise StoreError(
            f"cannot stat {description} file {path!r}: {exc}; "
            "refusing") from exc
    if stat.S_ISLNK(before.st_mode):
        raise StoreError(
            f"{description} path {path!r} is a symlink; refusing")
    if not stat.S_ISREG(before.st_mode):
        raise StoreError(
            f"{description} path {path!r} is not a regular file; "
            "refusing")
    _refuse_foreign_owned(before, path, description)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise StoreError(
            f"cannot open {description} file {path!r} to verify "
            f"its ownership and hard links: {exc}; refusing"
        ) from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or (
            (info.st_dev, info.st_ino)
            != (before.st_dev, before.st_ino)):
        raise StoreError(
            f"{description} file {path!r} changed while it was "
            "being checked; refusing -- retry once the directory "
            "is quiet")
    _refuse_foreign_owned(info, path, description)
    _refuse_hard_linked(info, path, description)
    return True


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


class _StoreIntents(AuthenticatedEngine):
    """The store's authenticated engine, gated to the store's paths.

    The store keeps one instance for its whole lifetime and rebinds
    its ``ledger`` whenever the bridge object is swapped (load,
    rollback restore, no-op swap, success swap), so a retained
    reference always reads the store's current state -- unlike a
    retained ``bridge`` reference, which detaches. Mutation is
    gated: ``submit`` is allowed only inside ``transact`` (which is
    where ``EngineStore.submit_intent`` runs it), and
    ``restore_nonces`` is never allowed on a store-backed engine,
    because resetting nonces outside the atomic envelope would
    re-open replay. The store itself restores nonce state through
    ``AuthenticatedEngine.restore_nonces`` directly, bypassing this
    gate, on load and on rollback.
    """

    def __init__(self, ledger, store):
        super().__init__(ledger)
        self._store = store

    def submit(self, intent, signature_hex):
        if not self._store._in_transact:
            raise IntentError(
                "signed intents on a store-backed engine must go "
                "through EngineStore.submit_intent(...) or inside "
                "EngineStore.transact(...); a direct submit would "
                "change the ledger and consume the nonce without "
                "persisting either atomically")
        return super().submit(intent, signature_hex)

    def restore_nonces(self, data):
        raise IntentError(
            "nonce state of a store-backed engine is managed by "
            "EngineStore and persisted atomically with the ledger; "
            "restore_nonces would reset replay protection outside "
            "that envelope and is refused")


class EngineStore:
    """Durable single-writer store around a ``VaultBridge``.

    Open with ``EngineStore.open(path)`` (or the constructor, which
    does the same work). A missing state file starts fresh: empty
    bridge, empty nonce state, generation 0, nothing persisted
    until the first state-changing ``transact``. An existing file
    is loaded fail-closed as described in the module docstring.

    Mutate only through ``transact`` (or ``submit_intent`` for
    signed user intents). The ``bridge`` property exposes the live
    bridge for reads; mutating it directly bypasses durability and
    rollback, and a reference retained across a ``transact`` is
    detached from the store (each transaction swaps in a freshly
    restored bridge object), so retained references must not be
    treated as the store's state. The ``intents`` property exposes
    the authenticated engine bound to the current bridge ledger;
    the store keeps that one object and rebinds its ledger on every
    bridge swap, so a retained ``intents`` reference always reads
    current state -- but submitting through it outside ``transact``
    is refused (see ``_StoreIntents``).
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
        self._intents = None
        self._generation = 0
        try:
            self._acquire_lock()
            self._bridge, self._intents, self._generation = self._load()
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

    @property
    def intents(self):
        """Authenticated engine bound to the current bridge ledger.

        For reads (``next_nonce``) and for ``submit`` inside
        ``transact``; outside a transaction, submit signed intents
        through ``submit_intent`` so ledger and nonce persist
        atomically.
        """
        self._require_usable()
        return self._intents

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
        # Aliasing/replacement resistance first, before the lock
        # file is created or opened: an unsafe directory chain or
        # a hard-linked/foreign-owned state file refuses with
        # nothing created, so an alias name carrying a different
        # lock cannot open the same ledger concurrently.
        _check_directory_chain(self._path)
        _check_existing_file(self._path, "engine store state")
        if os.path.islink(self._lock_path):
            raise StoreError(
                f"lock path {self._lock_path!r} is a symlink; refusing")
        # An existing lock name is classified and
        # ownership-checked before it is opened: a non-regular
        # squat (fifo, directory, device) refuses instead of
        # being flocked, and a foreign-owned squat may not even
        # open (fs.protected_regular in a sticky directory, or
        # mode 0600) and must refuse explicitly as
        # foreign-owned, never be adopted. The fstat checks
        # after opening are the authoritative ones for the inode
        # actually used.
        try:
            existing = os.lstat(self._lock_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise StoreError(
                f"cannot stat engine store lock file "
                f"{self._lock_path!r}: {exc}; refusing") from exc
        if existing is not None:
            if not stat.S_ISREG(existing.st_mode):
                raise StoreError(
                    f"lock path {self._lock_path!r} is not a "
                    "regular file; refusing")
            _refuse_foreign_owned(
                existing, self._lock_path, "engine store lock")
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
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise StoreError(
                    f"lock path {self._lock_path!r} is not a "
                    "regular file; refusing")
            # Foreign-owned/hard-linked before fchmod: a squatted
            # world-writable lock name opens fine but fchmod
            # would fail, and the squatter could unlink/replace
            # the inode at will; a hard-linked lock can be
            # replaced through its alias.
            _refuse_foreign_owned(
                info, self._lock_path, "engine store lock")
            _refuse_hard_linked(
                info, self._lock_path, "engine store lock")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except StoreError:
            os.close(fd)
            raise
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

    def _check_held_lock(self):
        """Refuse a save under a lock inode that was tampered with.

        The held descriptor must still name a regular file with
        exactly one hard link, owned by this user, and the lock
        path must still name that same inode: a lock file
        unlinked (``st_nlink`` 0), hard-linked, chowned, or
        replaced mid-lifetime means a newcomer would lock a
        different inode and open the store concurrently, so the
        write refuses instead of persisting unexcluded.
        """
        info = os.fstat(self._lock_fd)
        if not stat.S_ISREG(info.st_mode):
            raise StoreError(
                f"lock path {self._lock_path!r} is not a regular "
                "file; refusing to save")
        _refuse_foreign_owned(
            info, self._lock_path, "engine store lock")
        _refuse_hard_linked(
            info, self._lock_path, "engine store lock")
        try:
            named = os.lstat(self._lock_path)
        except OSError as exc:
            raise StoreError(
                f"cannot stat engine store lock file "
                f"{self._lock_path!r}: {exc}; refusing to save "
                "under a lock whose name is gone") from exc
        if not stat.S_ISREG(named.st_mode) or (
                (named.st_dev, named.st_ino)
                != (info.st_dev, info.st_ino)):
            raise StoreError(
                f"lock path {self._lock_path!r} no longer names "
                "the lock inode this store holds; refusing to "
                "save -- the lock file was replaced mid-lifetime, "
                "so another opener could hold the replacement "
                "concurrently. Close and reopen the store once "
                "the directory is quiet")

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
        """Refuse an unsafe file at the state path.

        A symlink, a non-regular file, a foreign-owned file, or
        a hard-linked file (an alias name with a different lock
        could open the same ledger concurrently) refuses.
        Returns the ``lstat`` result, or ``None`` when no file
        exists yet.
        """
        if os.path.islink(self._path):
            raise StoreError(
                f"state path {self._path!r} is a symlink; refusing "
                f"to {action} through it")
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StoreError(
                f"cannot stat state path {self._path!r}: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise StoreError(
                f"state path {self._path!r} is not a regular file; "
                f"refusing to {action}")
        _refuse_foreign_owned(info, self._path, "engine store state")
        _refuse_hard_linked(info, self._path, "engine store state")
        return info

    def _load(self):
        checked = self._check_state_path("load")
        if checked is None:
            bridge = VaultBridge()
            return bridge, _StoreIntents(bridge.ledger, self), 0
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
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                    (info.st_dev, info.st_ino)
                    != (checked.st_dev, checked.st_ino)):
                raise StoreError(
                    f"state file {self._path!r} changed while it "
                    "was being checked; refusing to load -- retry "
                    "once the directory is quiet")
            # The descriptor actually read is ownership- and
            # hard-link-checked, not only the name that was
            # lstat-ed before opening.
            _refuse_foreign_owned(
                info, self._path, "engine store state")
            _refuse_hard_linked(
                info, self._path, "engine store state")
            if info.st_size > MAX_STORE_BYTES:
                raise StoreError(
                    f"state file {self._path!r} is {info.st_size} "
                    f"bytes, past the declared {MAX_STORE_BYTES}-byte "
                    f"ceiling for an engine store; refusing before "
                    f"reading it -- a state this engine derived "
                    f"cannot be that large, so the file is foreign "
                    f"or corrupted")
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STORE_BYTES:
                    raise StoreError(
                        f"state file {self._path!r} grew past the "
                        f"declared {MAX_STORE_BYTES}-byte ceiling "
                        f"while it was being read; refusing")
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
        if _is_int(version) and version == 1:
            raise corrupt(
                "version 1 did not persist signed-intent nonce "
                "state; loading it would reset nonces and re-open "
                "replay of already-spent signed intents, so it is "
                "refused rather than silently migrated")
        if not _is_int(version) or version != VERSION:
            raise corrupt(f"unsupported version {version!r}")
        generation = envelope["generation"]
        if not _is_int(generation) \
                or not 1 <= generation <= MAX_GENERATION:
            raise corrupt(
                f"generation must be an integer in "
                f"[1, {MAX_GENERATION}], not {generation!r}")
        payload = envelope["payload"]
        if not isinstance(payload, dict) \
                or set(payload) != _PAYLOAD_KEYS:
            raise corrupt(
                f"payload keys must be exactly "
                f"{sorted(_PAYLOAD_KEYS)} (bridge state and "
                f"signed-intent nonce state, persisted together), "
                f"not "
                f"{sorted(payload) if isinstance(payload, dict) else type(payload).__name__}")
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
            bridge = VaultBridge.from_dict(payload["bridge"])
        except BridgeError as exc:
            raise corrupt(
                f"bridge payload does not restore through the "
                f"bridge audit: {exc}") from exc
        intents = _StoreIntents(bridge.ledger, self)
        try:
            # Bypass the _StoreIntents gate: this is the store
            # restoring its own persisted nonce state, bound by
            # fingerprint to the ledger just restored above.
            AuthenticatedEngine.restore_nonces(
                intents, payload["signed_intents"])
        except IntentError as exc:
            raise corrupt(
                f"signed-intent nonce state does not restore "
                f"against the bridge ledger: {exc}") from exc
        if {"bridge": bridge.to_dict(),
                "signed_intents": intents.to_dict()} != payload:
            raise corrupt(
                "payload is not exactly the state the bridge and "
                "nonce state derive from it (non-canonical or "
                "inconsistent)")
        return bridge, intents, generation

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
            # Re-verify the whole filesystem posture on every
            # save: the directory chain, the held lock inode,
            # and the state file itself. A directory made
            # writable, a lock unlinked/replaced, or a hard link
            # or foreign owner appearing mid-lifetime refuses
            # the write byte-identically (transact rolls memory
            # back) instead of persisting unexcluded or forking
            # the ledger through an alias name.
            _check_directory_chain(self._path)
            self._check_held_lock()
            self._check_state_path("save")
            fd, tmp_path = tempfile.mkstemp(
                dir=parent,
                prefix="." + os.path.basename(self._path) + ".tmp-")
            with os.fdopen(fd, "wb") as tmp:
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(data)
                tmp.flush()
                os.fsync(tmp.fileno())
            # Re-check immediately before the rename: a symlink,
            # hard link, or foreign owner swapped in after open
            # must still be refused, and its target left
            # untouched.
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

    def _snapshot(self):
        """Current payload: bridge state + nonce state, as persisted."""
        return {"bridge": self._bridge.to_dict(),
                "signed_intents": self._intents.to_dict()}

    def _swap_bridge(self, bridge):
        """Install ``bridge`` and rebind intents to its ledger.

        Every bridge swap (load, rollback restore, no-op swap,
        success swap) goes through here or ``_load``, so
        ``self._intents.ledger`` is always the current bridge's
        ledger and a retained ``intents`` reference never operates
        on detached state.
        """
        self._bridge = bridge
        self._intents.ledger = bridge.ledger

    def _restore(self, snapshot):
        bridge = VaultBridge.from_dict(snapshot["bridge"])
        self._swap_bridge(bridge)
        # The snapshot fingerprint was taken over this same ledger
        # state, so this restore cannot legitimately fail; bypass
        # the _StoreIntents gate as on load.
        AuthenticatedEngine.restore_nonces(
            self._intents, snapshot["signed_intents"])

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
        ``VaultBridge.from_dict`` with the nonce state bound to its
        ledger: mutations that bypass the bridge registry (for
        example activating a vault directly on ``bridge.ledger``),
        or that leave nonces inconsistent with the ledger, are
        rejected at this boundary and rolled back, because they
        could never be reloaded. Signed intents may be submitted
        inside ``fn`` via ``store.intents.submit(...)`` or
        ``store.submit_intent(...)``; they persist or roll back
        with this transaction.
        """
        self._require_usable()
        if self._in_transact:
            raise StoreError("nested transact is not supported")
        if not callable(fn):
            raise StoreError(f"transact requires a callable, not {fn!r}")
        snapshot = self._snapshot()
        self._in_transact = True
        try:
            result = fn(self._bridge)
        except BaseException:
            self._restore(snapshot)
            raise
        finally:
            self._in_transact = False
        try:
            new_payload = self._snapshot()
            _require_json_value(new_payload, "engine state")
            validated = VaultBridge.from_dict(new_payload["bridge"])
            validated_intents = AuthenticatedEngine(validated.ledger)
            validated_intents.restore_nonces(
                new_payload["signed_intents"])
            validated_payload = {
                "bridge": validated.to_dict(),
                "signed_intents": validated_intents.to_dict(),
            }
            if validated_payload != new_payload:
                raise StoreError(
                    "state is not exactly what the bridge and nonce "
                    "state derive from it (non-canonical)")
        except BaseException as exc:
            self._restore(snapshot)
            if not isinstance(exc, Exception):
                raise
            raise StoreError(
                "transaction produced state that does not restore "
                f"through the bridge audit with its nonce state; "
                f"rolled back: {exc}"
            ) from exc
        if validated_payload == snapshot:
            # Swap in the freshly restored bridge even on a no-op so
            # references retained by fn are detached from the store;
            # intents rebind to the swapped ledger (nonces are
            # unchanged by definition of the no-op comparison).
            self._swap_bridge(validated)
            return result
        new_generation = self._generation + 1
        if new_generation > MAX_GENERATION:
            self._restore(snapshot)
            raise StoreError(
                f"generation would exceed {MAX_GENERATION}; "
                "refusing to persist")
        try:
            self._persist(new_generation, validated_payload)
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
        self._swap_bridge(validated)
        self._generation = new_generation
        return result

    def submit_intent(self, intent, signature_hex):
        """Submit one signed intent, persisted atomically.

        Success persists the ledger change and the nonce increment
        in one generation before returning the result. Rejection
        (``IntentError``: bad shape, signature, or nonce, or the
        ledger operation itself) persists nothing: generation and
        file are untouched and in-memory state is byte-identical,
        so the same signed intent may be retried and a replay after
        a restart fails the nonce check. Called inside
        ``transact(fn)``, the submission joins the outer transaction
        instead of opening a nested one.
        """
        self._require_usable()
        if self._in_transact:
            return self._intents.submit(intent, signature_hex)
        return self.transact(
            lambda bridge: self._intents.submit(intent, signature_hex))

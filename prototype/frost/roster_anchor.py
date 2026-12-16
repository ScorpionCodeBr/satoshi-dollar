"""Durable monotonic anchor for adopted roster-rotation state.

Post-v1.0 hardening slice. ``roster_state.py`` persists the
genesis roster, the accepted certificate chain, and the epoch,
but its recorded honest limit was that rolling the whole state
file back to an older *valid* state revived the pre-rotation
roster: the file alone cannot prove it is the newest state.
This module narrows that limit with code only. A
:class:`RosterAnchor` is a deliberately *separate* file recording
only a high-water mark -- the genesis roster digest it is bound
to, the highest epoch observed, the roster digest at that
epoch, and the chain digest (``roster_rotation.chain_digest``:
genesis digest plus every certificate's canonical wire bytes in
order) at that epoch. The operator places it in a different
directory, mount, or backup stream than the state file, so
rolling back, restoring, or losing one file does not roll back
the other:

- ``observe`` durably advances the high-water mark *before*
  returning success. Observing an epoch below the anchored one
  raises :class:`RollbackDetected` and changes nothing;
  observing the anchored epoch with a different roster or chain
  digest raises :class:`ForkDetected` (two valid chains claim
  the same epoch -- equivocation evidence, not a state to
  silently pick between); observing the anchored epoch with the
  same digests is idempotent; a higher epoch advances the mark.
- ``check`` is the restore-time question: it raises
  :class:`RollbackDetected` when the state presented is below
  the anchored epoch and :class:`ForkDetected` when it claims
  the anchored epoch with different digests, and passes when the
  state is at or above the mark. Above means the anchor is
  stale (for example it was restored from an older backup than
  the state file); the caller may ``observe`` to heal it, which
  the ``roster_state`` restore helpers do before an endpoint
  starts serving.
- The anchor is bound to one genesis digest at creation and
  refuses observations or checks for any other genesis, so an
  anchor provisioned for one roster can never bless another.

``AuthEndpoint`` accepts the anchor duck-typed (this module
imports ``auth_transport`` for ``Roster``, so the endpoint cannot
import this one), mirroring the roster-state store. Adoption
ordering with both attached is: persist the extended chain in
the state store, observe the new epoch in the anchor, then swap
the in-memory roster/epoch/identity. A state-persist failure
changes nothing anywhere. An anchor-observe failure after the
state persist leaves the store one epoch ahead of the anchor
and the in-memory roster unchanged; that endpoint must be
discarded and restored from the store, and restore heals the
stale anchor by observing the stored state before serving -- so
the failure direction is "anchor stale", never "anchor blessing
a roster the state file does not hold". The in-memory swap is
plain assignment after both durable steps and cannot fail. The
reverse order (anchor first) was rejected: an anchor ahead of
the state file refuses restore as a rollback, so every anchor
failure would manufacture the very recovery situation the
anchor exists to detect. An anchor that *is* ahead of the state
file -- the rollback case -- is recoverable because certificates
are self-verifying from the pinned genesis: any honest current
peer can export its chain (``AuthEndpoint.export_roster_chain``)
and the rolled-back endpoint imports it
(``AuthEndpoint.import_roster_chain``), which verifies the whole
chain, requires it to reach at least the anchored epoch with
matching digests, and only then persists, observes, and adopts.

File discipline mirrors ``roster_state.py``: a strict canonical
JSON envelope (exact field sets, duplicate keys and non-JSON
constants refused, wrong types refused, lowercase hex only, a
SHA-256 checksum over generation and payload, a size cap),
written via a temp file in the same directory (mode 0600 from
creation), fsync, atomic rename (the initial write takes the
name exclusively, so it can never overwrite an existing
anchor), and a directory fsync. A symlink or non-regular file
at the anchor or lock path is refused, a file mode wider than
0600 is refused on load, and reads/writes serialize on an
advisory ``<anchor>.lock`` flock (POSIX only; without ``fcntl``
the anchor refuses rather than running unlocked). Each advance
bumps a generation counter. Opening or creating an anchor also
takes cross-process ownership of the file (``owner_lock.py``: a
non-blocking exclusive flock on ``<anchor>.owner.lock``, held
for the anchor object's lifetime), so a second process opening
the same anchor fails closed instead of operating on one
durable identity concurrently; ownership is released by
:meth:`RosterAnchor.close`, dropping the last owning object,
or process exit/crash (the kernel drops the flock with the
descriptor, so there is no stale lock to clean up). Objects
for the same file inside one process share that process's
ownership, preserving the existing in-process behavior.
Filesystem aliasing/replacement is refused before ownership
is taken and again on every write: an anchor, owner-lock, or
write-lock file with ``st_nlink != 1`` (a hard-linked alias
would carry a different owner lock over the same inode), an
anchor, owner-lock, or write-lock file owned by a uid other
than this process's effective user, exactly (root-owned
files are not exempt: a lock inode owned by another user can
be unlinked/replaced by that user at will, sticky bit or
not, and cannot be ``fchmod``-ed to 0600 here, so a
world-writable squatted lock name in a sticky shared
directory refuses with this package's error instead of a raw
``PermissionError`` or a defeated exclusion; a foreign-owned
anchor file was not written by this user), a parent or
ancestor directory writable by group/others without the
sticky bit (another local user could replace the mode-0600
files, or rename the whole anchor tree aside and substitute
their own), and a parent or ancestor directory owned by
neither this process's effective user nor root (mode bits do
not bind a directory's owner) all fail closed; a sticky
writable directory (1777, like ``/tmp``) owned by this user
or root remains allowed at any level because only an
entry's owner (or the trusted directory owner) may
unlink/rename it there, and mode 0700 remains the
recommendation. Every ``observe``/``check`` re-reads
the file under the lock and requires it to match this object's
state exactly, so a live object detects the file being rolled
back or moved by another writer instead of blessing it.

Honest limits, recorded rather than papered over:

- The anchor only helps if it is kept separately. Rolling back
  *both* the state file and the anchor file to a consistent
  older pair revives the pre-rotation roster undetectably, as
  does rolling back every peer that could re-supply the current
  chain. A truly external witness (a counter in separate
  trusted hardware, a transparency log, peers gossiping the
  highest epoch seen) remains post-v1.0 deployment work; this
  module is the local, code-only narrowing of that limit.
- A missing anchor file on open refuses; it is never silently
  recreated, because recreating it would erase the high-water
  mark. Only the explicit :meth:`RosterAnchor.create` writes
  one, and it refuses to overwrite an existing file -- so
  deletion followed by re-creation is an explicit operator act
  that re-anchors whatever epoch the operator asserts, which is
  why the anchor directory must be protected and backed up like
  other trust-root state, separately from the state file.
- Creating an anchor late (at an epoch above genesis) anchors
  the operator's assertion of the current chain; verify that
  assertion against peers before trusting it. Creating at
  genesis, when the roster is first pinned, needs no such
  assertion.
- The checksum is tamper detection, not authentication: write
  access to the anchor directory can replace the whole file
  with a lower high-water mark under the same genesis. The
  anchor raises the bar from "roll back one file" to "roll back
  or rewrite two separately kept files consistently"; it does
  not make a hostile writer with access to both directories
  detectable.
- The anchor is consulted at restore, adoption, and chain
  import, not per handshake. A live endpoint's in-memory roster
  is unaffected by either file changing under it, and peers on
  the current epoch already refuse its handshakes on roster
  digest; the anchor's job is to stop a *restart* from quietly
  serving a rolled-back roster.
- The write lock and the owner lock are advisory: they bind
  cooperating processes opening the anchor through this
  package, not a process that edits the file directly as the
  same user, deletes or replaces a lock file as its owner, or
  shares the file from another host over NFS or a similar
  network filesystem. The hard-link, file-ownership, and
  directory checks close live aliasing, foreign-owned
  anchor/lock files (a squatted lock name refuses, never
  adopted), and replacement by another local user through
  the parent and ancestor directories (writable non-sticky
  directories, and directories owned by neither the process's
  effective user nor root, refuse); check-then-use races
  between checks, a stale hard link/copy left behind by an
  atomic-replace write (indistinguishable from a restored
  backup), and name confidentiality / squatting denial of
  service on not-yet-created names in a sticky shared
  directory remain in the TCB.
- Fork detection records that two chains claim the anchored
  epoch; it does not choose between them. Agreement on which
  chain is current remains deployment work, exactly as in
  ``roster_rotation.py`` -- the anchor only refuses to let this
  endpoint silently switch to, or restart on, the other fork.

Custom unaudited prototype cryptography, like the rest of this
package. No token, no deployment, no real funds.
"""

import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import weakref
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "satd-oracle"))

from auth_transport import Roster  # noqa: E402
from owner_lock import (  # noqa: E402
    OwnerLock,
    OwnerLockError,
    check_state_directory,
    refuse_foreign_owned,
    refuse_hard_linked,
)
from roster_rotation import chain_digest  # noqa: E402

__all__ = [
    "RosterAnchorError",
    "RollbackDetected",
    "ForkDetected",
    "RosterAnchor",
    "ROSTER_ANCHOR_FORMAT",
    "ROSTER_ANCHOR_VERSION",
]

ROSTER_ANCHOR_FORMAT = "satd-roster-anchor"
ROSTER_ANCHOR_VERSION = 1

_ENVELOPE_FIELDS = frozenset(
    {"format", "version", "generation", "payload", "sha256"}
)
_PAYLOAD_FIELDS = frozenset(
    {"genesis_digest", "epoch", "roster_digest", "chain_digest"}
)
_MAX_GENERATION = 2**63 - 1
_MAX_EPOCH = (1 << 64) - 1
# An honest anchor is a few hundred bytes (three digests and an
# epoch). The cap keeps a hostile or corrupted file from being
# read unboundedly before it is refused, as in roster_state.py.
_MAX_ANCHOR_BYTES = 65_536
_HEX_LOWER = frozenset("0123456789abcdef")


class RosterAnchorError(ValueError):
    """A roster-anchor rule was violated; fail closed.

    No high-water mark is produced or moved: the caller keeps
    whatever roster it already pins, or refuses to start.
    """


class RollbackDetected(RosterAnchorError):
    """State below the anchored epoch was presented or observed.

    The roster state file (or the chain offered for import) is
    older than the highest epoch this anchor has durably seen:
    starting on it would revive a retired identity key. Recover
    the current state file, or import the current certificate
    chain from an honest peer, before serving.
    """


class ForkDetected(RosterAnchorError):
    """A different chain claims the anchored epoch.

    Same epoch as the high-water mark, different roster or chain
    digest: two valid chains diverge (an equivocating rotation),
    or the state file was substituted. The anchor refuses to
    pick a side; agreement on which chain is current is an
    operator/deployment decision.
    """


class _AnchorWriteError(RosterAnchorError):
    """An anchor write failure; ``after_replace`` marks ambiguity."""

    def __init__(self, message, *, after_replace=False):
        super().__init__(message)
        self.after_replace = after_replace


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_lower_hex(value, length=None):
    return (
        isinstance(value, str)
        and (length is None or len(value) == length)
        and len(value) % 2 == 0
        and all(char in _HEX_LOWER for char in value)
    )


def _canonical_bytes(value):
    """Canonical JSON bytes: sorted keys, compact, ASCII-escaped."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("ascii")


def _anchor_checksum(generation, payload):
    return hashlib.sha256(_canonical_bytes(
        {"generation": generation, "payload": payload}
    )).hexdigest()


def _normalize_path(path):
    if isinstance(path, bytes):
        raise RosterAnchorError(
            f"roster anchor path must be str or PathLike, not {path!r}"
        )
    try:
        normalized = os.fspath(path)
    except TypeError as exc:
        raise RosterAnchorError(
            f"roster anchor path must be str or PathLike, not {path!r}"
        ) from exc
    if not isinstance(normalized, str) or not normalized:
        raise RosterAnchorError(
            f"roster anchor path must be a non-empty string, not {path!r}"
        )
    return os.path.abspath(normalized)


def _check_epoch(value, what="epoch"):
    if not _is_int(value) or not 0 <= value <= _MAX_EPOCH:
        raise RosterAnchorError(
            f"{what} must be an integer in [0, 2^64 - 1], not {value!r}"
        )
    return value


def _check_digest(value, what):
    if not isinstance(value, bytes) or len(value) != 32:
        raise RosterAnchorError(f"{what} must be exactly 32 bytes")
    return value


class _AnchorLock:
    """Exclusive advisory lock on ``<anchor>.lock`` (roster-state style).

    The lock file is created mode 0600, never followed through a
    symlink, and never unlinked (unlinking would let a waiter and
    a newcomer hold locks on different inodes); an empty ``.lock``
    file beside the anchor is expected. Each acquisition opens
    its own descriptor, so threads and objects in one process
    serialize too. Without ``fcntl`` (non-POSIX) the anchor
    refuses rather than running unlocked.
    """

    def __init__(self, anchor_path):
        self._anchor_path = anchor_path
        self._lock_path = anchor_path + ".lock"
        self._fd = None

    def __enter__(self):
        if fcntl is None:
            raise RosterAnchorError(
                "no fcntl on this platform, so the roster-anchor "
                "lock cannot be held; refusing a durable anchor "
                "unlocked (run on a POSIX machine)"
            )
        # Re-checked on every write-lock acquisition, not only
        # at open/create: a directory made group/other-writable
        # (non-sticky) after opening refuses the next write
        # instead of letting another local user replace the
        # state/lock files mid-lifetime.
        try:
            check_state_directory(
                self._anchor_path,
                "roster anchor",
            )
        except OwnerLockError as exc:
            raise RosterAnchorError(str(exc)) from exc
        if os.path.islink(self._lock_path):
            raise RosterAnchorError(
                f"roster anchor lock path {self._lock_path!r} is a "
                "symlink; refusing"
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
            raise RosterAnchorError(
                f"cannot stat roster anchor lock "
                f"{self._lock_path!r}: {exc}; refusing"
            ) from exc
        if existing is not None and stat.S_ISREG(existing.st_mode):
            try:
                refuse_foreign_owned(
                    existing, self._lock_path, "roster anchor lock"
                )
            except OwnerLockError as exc:
                raise RosterAnchorError(str(exc)) from exc
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except OSError as exc:
            raise RosterAnchorError(
                f"cannot open roster anchor lock "
                f"{self._lock_path!r}: {exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RosterAnchorError(
                    f"roster anchor lock {self._lock_path!r} is not "
                    "a regular file; refusing"
                )
            try:
                # Foreign-owned before fchmod: a squatted
                # world-writable lock name opens fine but
                # fchmod would raise a raw PermissionError,
                # and the squatter could unlink/replace the
                # inode at will.
                refuse_foreign_owned(
                    info, self._lock_path, "roster anchor lock"
                )
                refuse_hard_linked(
                    info, self._lock_path, "roster anchor lock"
                )
            except OwnerLockError as exc:
                raise RosterAnchorError(str(exc)) from exc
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


def _check_anchor_path(anchor_path, action):
    """Refuse a symlink/non-regular anchor; return whether it exists."""
    if os.path.islink(anchor_path):
        raise RosterAnchorError(
            f"roster anchor path {anchor_path!r} is a symlink; "
            f"refusing to {action} through it"
        )
    try:
        info = os.lstat(anchor_path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RosterAnchorError(
            f"cannot stat roster anchor {anchor_path!r}: {exc}"
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise RosterAnchorError(
            f"roster anchor path {anchor_path!r} is not a regular "
            f"file; refusing to {action}"
        )
    try:
        refuse_hard_linked(info, anchor_path, "roster anchor")
    except OwnerLockError as exc:
        raise RosterAnchorError(str(exc)) from exc
    return True


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(name):
    raise ValueError(f"non-JSON constant {name!r}")


def _payload_for(genesis_digest, epoch, roster_digest, chain_digest_value):
    return {
        "genesis_digest": genesis_digest.hex(),
        "epoch": epoch,
        "roster_digest": roster_digest.hex(),
        "chain_digest": chain_digest_value.hex(),
    }


def _load_anchor_file(anchor_path):
    """Load and validate the anchor file (caller holds the lock).

    Returns ``(generation, payload)``. Fail closed on every doubt
    -- corruption, truncation, checksum mismatch, unknown
    format/version/field, wrong types -- and never fall back to
    a genesis mark, because silently resetting would erase the
    high-water mark. The caller has checked the file exists.
    """
    def corrupt(reason):
        return RosterAnchorError(
            f"roster anchor {anchor_path!r} is not a valid "
            f"{ROSTER_ANCHOR_FORMAT} envelope: {reason}; refusing "
            "to use it or reset it -- resetting would erase the "
            "high-water mark, so an unverifiable anchor is an "
            "operator problem, not a state to guess around"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(anchor_path, flags)
    except OSError as exc:
        raise corrupt(f"cannot open ({exc})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise corrupt("not a regular file")
        try:
            refuse_foreign_owned(info, anchor_path, "roster anchor")
        except OwnerLockError as exc:
            raise corrupt(str(exc)) from exc
        if info.st_nlink != 1:
            raise corrupt(
                f"has {info.st_nlink} hard links; a hard-linked "
                "alias reaches the same anchor under a name "
                "with a different owner lock (remove the extra "
                "hard link, keeping exactly one name)"
            )
        if info.st_mode & 0o077:
            raise corrupt(
                "mode grants group/other access; the anchor is "
                "written mode 0600 and a wider mode means the "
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
            if total > _MAX_ANCHOR_BYTES:
                raise corrupt(
                    f"larger than {_MAX_ANCHOR_BYTES} bytes; an "
                    "honest roster anchor is a few hundred bytes"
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
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise corrupt(
            f"envelope keys must be exactly {sorted(_ENVELOPE_FIELDS)}"
        )
    if envelope["format"] != ROSTER_ANCHOR_FORMAT:
        raise corrupt(f"format is {envelope['format']!r}")
    version = envelope["version"]
    if not _is_int(version) or version != ROSTER_ANCHOR_VERSION:
        raise corrupt(f"unsupported version {version!r}")
    generation = envelope["generation"]
    if not _is_int(generation) or not 1 <= generation <= _MAX_GENERATION:
        raise corrupt(
            f"generation must be an integer in [1, {_MAX_GENERATION}], "
            f"not {generation!r}"
        )
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != _PAYLOAD_FIELDS:
        raise corrupt(
            f"payload keys must be exactly {sorted(_PAYLOAD_FIELDS)}"
        )
    checksum = envelope["sha256"]
    if not _is_lower_hex(checksum, 64):
        raise corrupt("sha256 must be 64 lowercase hex characters")
    if not hmac.compare_digest(
        _anchor_checksum(generation, payload), checksum
    ):
        raise corrupt(
            "sha256 checksum mismatch (corruption or tampering; a "
            "hand-edited high-water mark that does not recompute "
            "the checksum refuses here)"
        )
    for field in ("genesis_digest", "roster_digest", "chain_digest"):
        if not _is_lower_hex(payload[field], 64):
            raise corrupt(f"{field} must be 64 lowercase hex chars")
    epoch = payload["epoch"]
    if not _is_int(epoch) or not 0 <= epoch <= _MAX_EPOCH:
        raise corrupt(
            f"epoch must be an integer in [0, 2^64 - 1], not {epoch!r}"
        )
    return generation, payload


def _write_anchor_file(anchor_path, generation, payload, *, exclusive):
    """Write one envelope durably (caller holds the anchor lock).

    Temp file in the same directory, mode 0600 from creation
    (``mkstemp``), fsynced before it takes the anchor's name,
    then the directory is fsynced. The initial write takes the
    name via ``os.link`` with ``exclusive=True`` so it can never
    overwrite an anchor that appeared after the existence check;
    later writes atomically replace, and refuse if the anchor
    vanished. A symlink swapped in at the anchor path is refused
    before the rename and its target left untouched.
    """
    envelope = {
        "format": ROSTER_ANCHOR_FORMAT,
        "version": ROSTER_ANCHOR_VERSION,
        "generation": generation,
        "payload": payload,
        "sha256": _anchor_checksum(generation, payload),
    }
    data = (
        json.dumps(
            envelope, sort_keys=True, indent=2, ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("ascii")
    if len(data) > _MAX_ANCHOR_BYTES:
        raise _AnchorWriteError(
            f"roster anchor would exceed {_MAX_ANCHOR_BYTES} bytes; "
            "refusing to write an anchor load would refuse"
        )
    parent = os.path.dirname(anchor_path)
    tmp_path = None
    replaced = False
    try:
        exists = _check_anchor_path(anchor_path, "save")
        if exclusive and exists:
            raise _AnchorWriteError(
                f"roster anchor {anchor_path!r} already exists; "
                "refusing to overwrite its high-water mark"
            )
        if not exclusive and not exists:
            raise _AnchorWriteError(
                f"roster anchor {anchor_path!r} vanished before "
                "the epoch could be observed; refusing to "
                "recreate it silently"
            )
        fd, tmp_path = tempfile.mkstemp(
            dir=parent,
            prefix="." + os.path.basename(anchor_path) + ".tmp-",
        )
        with os.fdopen(fd, "wb") as tmp:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        _check_anchor_path(anchor_path, "save")
        if exclusive:
            try:
                os.link(tmp_path, anchor_path)
            except FileExistsError as exc:
                raise _AnchorWriteError(
                    f"roster anchor {anchor_path!r} was created "
                    "concurrently; it was not overwritten"
                ) from exc
            replaced = True
            os.unlink(tmp_path)
            tmp_path = None
        else:
            os.replace(tmp_path, anchor_path)
            tmp_path = None
            replaced = True
        dir_fd = os.open(
            parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except _AnchorWriteError:
        raise
    except RosterAnchorError as exc:
        raise _AnchorWriteError(
            str(exc), after_replace=replaced
        ) from exc
    except OSError as exc:
        raise _AnchorWriteError(
            f"cannot persist roster anchor generation {generation} "
            f"to {anchor_path!r}: {exc}; the high-water mark was "
            "not advanced",
            after_replace=replaced,
        ) from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class RosterAnchor:
    """One genesis roster's durable epoch high-water mark.

    Construct via :meth:`create` / :meth:`create_for_genesis`
    (explicit initial mark, refuses to overwrite) or :meth:`open`
    (restore, refuses a missing or unverifiable file). Attach to
    an endpoint with ``AuthEndpoint(..., roster_anchor=anchor)``,
    ``AuthEndpoint.from_roster_store(..., roster_anchor=anchor)``,
    or the ``roster_state`` create/restore helpers; afterwards
    adoption and chain import observe through it, and restore
    checks against it before serving. Keep the file in a
    different directory/mount/backup stream than the roster
    state file -- that separation is the whole mechanism. The
    anchor holds only public digests, never a secret. The
    object owns the anchor file cross-process for its lifetime
    (``owner_lock.py``): a second process opening the same file
    refuses until this object (and every same-process object
    sharing ownership) is closed or dropped, or the process
    exits.
    """

    def __init__(self, path, generation, payload, owner_lock):
        self._path = path
        self._generation = generation
        self._payload = payload
        self._owner_lock = owner_lock
        self._closed = False
        # Dropping the anchor releases its share of cross-process
        # ownership even without an explicit close(); the
        # finalizer holds only the lock handle, never the anchor.
        self._finalizer = weakref.finalize(self, owner_lock.close)

    @classmethod
    def create(cls, path, *, genesis_digest, epoch, roster_digest,
               chain_digest):
        """Write a new anchor at the asserted mark; refuse overwrite.

        This is the only way an anchor comes into existence, so a
        deleted anchor is never silently recreated by a restore
        path. The parent directory must already exist (mode 0700
        recommended, separate from the state directory). Prefer
        :meth:`create_for_genesis` at provisioning time; creating
        later anchors the operator's assertion of the current
        epoch and digests, which should be verified against
        peers first.
        """
        anchor_path = _normalize_path(path)
        _check_digest(genesis_digest, "genesis_digest")
        _check_epoch(epoch)
        _check_digest(roster_digest, "roster_digest")
        _check_digest(chain_digest, "chain_digest")
        payload = _payload_for(
            genesis_digest, epoch, roster_digest, chain_digest
        )
        if os.path.islink(anchor_path):
            raise RosterAnchorError(
                f"roster anchor path {anchor_path!r} is a "
                "symlink; refusing to create through it"
            )
        # Ownership first: a second process creating/opening the
        # same anchor refuses before anything is read or written.
        try:
            owner_lock = OwnerLock(anchor_path, "roster anchor")
        except OwnerLockError as exc:
            raise RosterAnchorError(str(exc)) from exc
        try:
            with _AnchorLock(anchor_path):
                if _check_anchor_path(anchor_path, "create"):
                    raise RosterAnchorError(
                        f"roster anchor {anchor_path!r} already "
                        "exists; refusing to overwrite its "
                        "high-water mark (open it, or remove it "
                        "as an explicit operator act)"
                    )
                _write_anchor_file(
                    anchor_path, 1, payload, exclusive=True
                )
        except BaseException:
            owner_lock.close()
            raise
        return cls(anchor_path, 1, payload, owner_lock)

    @classmethod
    def create_for_genesis(cls, path, genesis_roster):
        """Write a new anchor at epoch 0 for a pinned genesis roster."""
        if not isinstance(genesis_roster, Roster):
            raise RosterAnchorError("genesis_roster must be a Roster value")
        return cls.create(
            path,
            genesis_digest=genesis_roster.digest,
            epoch=0,
            roster_digest=genesis_roster.digest,
            chain_digest=chain_digest(genesis_roster.digest, ()),
        )

    @classmethod
    def open(cls, path, *, expected_genesis_digest=None):
        """Restore an anchor, refusing a missing/unverifiable file.

        A missing file refuses (never a silent reset of the
        high-water mark); ``expected_genesis_digest`` (32 bytes),
        when supplied, must match the genesis the anchor is bound
        to, so an anchor provisioned for another roster refuses.
        """
        anchor_path = _normalize_path(path)
        if expected_genesis_digest is not None:
            _check_digest(
                expected_genesis_digest, "expected_genesis_digest"
            )
        if os.path.islink(anchor_path):
            raise RosterAnchorError(
                f"roster anchor path {anchor_path!r} is a "
                "symlink; refusing to open through it"
            )
        # Ownership first, as in create(): a second process
        # opening this anchor refuses before reading it, leaving
        # the file byte-identical.
        try:
            owner_lock = OwnerLock(anchor_path, "roster anchor")
        except OwnerLockError as exc:
            raise RosterAnchorError(str(exc)) from exc
        try:
            with _AnchorLock(anchor_path):
                if not _check_anchor_path(anchor_path, "open"):
                    raise RosterAnchorError(
                        f"roster anchor {anchor_path!r} does not "
                        "exist; refusing to start without the "
                        "high-water mark -- recreating it would "
                        "erase the rollback evidence it exists to "
                        "keep. Recover the anchor file, or create "
                        "one explicitly if this really is first "
                        "provisioning"
                    )
                generation, payload = _load_anchor_file(anchor_path)
        except BaseException:
            owner_lock.close()
            raise
        if expected_genesis_digest is not None and not hmac.compare_digest(
            bytes.fromhex(payload["genesis_digest"]),
            expected_genesis_digest,
        ):
            owner_lock.close()
            raise RosterAnchorError(
                f"roster anchor {anchor_path!r} is bound to "
                f"genesis {payload['genesis_digest']}, not the "
                f"expected {expected_genesis_digest.hex()}; "
                "refusing an anchor provisioned for another roster"
            )
        return cls(anchor_path, generation, payload, owner_lock)

    @property
    def path(self):
        return self._path

    @property
    def closed(self):
        """True after close(): ownership released, use refuses."""
        return self._closed

    def close(self):
        """Release cross-process ownership of the anchor file.

        Idempotent. Afterwards check/observe through this
        object refuse; the in-memory mark remains a readable
        snapshot. Another process may then open the anchor, so
        a closed anchor (or an endpoint built on it) must not
        be used to serve sessions. Dropping the anchor without
        closing releases ownership the same way once collected,
        and process exit or crash releases it via the kernel.
        """
        if not self._closed:
            self._closed = True
            self._finalizer.detach()
            self._owner_lock.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _refuse_if_closed(self):
        if self._closed:
            raise RosterAnchorError(
                "roster anchor is closed; its cross-process "
                "ownership was released and another process may "
                "own the file now -- reopen the anchor instead "
                "of using a closed object"
            )

    @property
    def genesis_digest(self):
        return bytes.fromhex(self._payload["genesis_digest"])

    @property
    def epoch(self):
        """Highest epoch durably observed (the high-water mark)."""
        return self._payload["epoch"]

    @property
    def roster_digest(self):
        """Roster digest at the anchored epoch."""
        return bytes.fromhex(self._payload["roster_digest"])

    @property
    def chain_digest(self):
        """Chain digest at the anchored epoch (see module docstring)."""
        return bytes.fromhex(self._payload["chain_digest"])

    @property
    def generation(self):
        """Last anchor generation this object saw or wrote."""
        return self._generation

    def __repr__(self):
        return (
            f"RosterAnchor(path={self._path!r}, "
            f"epoch={self.epoch}, generation={self._generation})"
        )

    def _check_genesis(self, genesis_digest):
        _check_digest(genesis_digest, "genesis_digest")
        if not hmac.compare_digest(genesis_digest, self.genesis_digest):
            raise RosterAnchorError(
                f"roster anchor {self._path!r} is bound to "
                f"genesis {self.genesis_digest.hex()}, not "
                f"{genesis_digest.hex()}; refusing to observe or "
                "check another roster's chain against it"
            )

    def _load_matching_locked(self):
        """Re-read the file (lock held); refuse divergence/vanishing.

        A disk state that moved ahead, rolled back, or diverged
        from what this object last saw refuses instead of being
        blessed or overwritten: discard this object and reopen
        the anchor so the decision is made against the file as
        it actually is.
        """
        if not _check_anchor_path(self._path, "use"):
            raise RosterAnchorError(
                f"roster anchor {self._path!r} vanished after it "
                "was opened; refusing to recreate it silently -- "
                "recover the anchor file instead"
            )
        generation, payload = _load_anchor_file(self._path)
        if generation != self._generation or payload != self._payload:
            raise RosterAnchorError(
                f"roster anchor {self._path!r} on disk "
                f"(generation {generation}, epoch "
                f"{payload['epoch']}) does not match this "
                f"anchor's state (generation {self._generation}, "
                f"epoch {self.epoch}); another writer moved it, "
                "or it was rolled back -- refusing to bless or "
                "overwrite it. Discard this object and reopen "
                "the anchor"
            )

    def _judge(self, epoch, roster_digest, chain_digest_value):
        """Raise Rollback/Fork if the presented state is not acceptable.

        Below the mark is a rollback; at the mark with different
        digests is a fork; at the mark with the same digests, or
        above the mark (anchor stale, caller may observe), is
        acceptable. Pure judgement against this object's state;
        callers hold the lock and have re-read the file.
        """
        if epoch < self.epoch:
            raise RollbackDetected(
                f"roster state at epoch {epoch} is below the "
                f"anchored high-water mark epoch {self.epoch} "
                f"({self._path!r}); refusing to start on or "
                "adopt a rolled-back roster -- recover the "
                "current state file, or import the current "
                "certificate chain from an honest peer"
            )
        if epoch == self.epoch and not (
            hmac.compare_digest(roster_digest, self.roster_digest)
            and hmac.compare_digest(
                chain_digest_value, self.chain_digest
            )
        ):
            raise ForkDetected(
                f"roster state at anchored epoch {epoch} has "
                f"roster digest {roster_digest.hex()} / chain "
                f"digest {chain_digest_value.hex()}, not the "
                f"anchored {self.roster_digest.hex()} / "
                f"{self.chain_digest.hex()}; two chains claim "
                "this epoch and the anchor refuses to pick a side"
            )

    def check(self, epoch, roster_digest, chain_digest, *,
              genesis_digest):
        """Refuse rolled-back or forked state; pass at/above the mark.

        The restore-time question. Passing above the mark means
        the anchor is stale relative to the presented state; the
        caller may :meth:`observe` to heal it. The file is
        re-read under the lock first, so a diverged or vanished
        anchor refuses instead of judging from stale memory.
        Returns the anchored epoch.
        """
        self._refuse_if_closed()
        _check_epoch(epoch)
        _check_digest(roster_digest, "roster_digest")
        _check_digest(chain_digest, "chain_digest")
        self._check_genesis(genesis_digest)
        with _AnchorLock(self._path):
            self._load_matching_locked()
            self._judge(epoch, roster_digest, chain_digest)
        return self.epoch

    def observe(self, epoch, roster_digest, chain_digest, *,
                genesis_digest):
        """Durably advance the high-water mark; return anchored epoch.

        The new mark is persisted atomically *before* success is
        returned, so a crash after ``observe`` returns cannot
        lose it. Below the mark raises :class:`RollbackDetected`
        and at the mark with different digests raises
        :class:`ForkDetected`, both with no change; at the mark
        with the same digests is idempotent (no write); above
        the mark advances it. On a write failure the error
        propagates and this object's mark is unchanged (except
        the documented after-replace ambiguity, where the object
        adopts the on-disk mark so it never disagrees with its
        file).
        """
        self._refuse_if_closed()
        _check_epoch(epoch)
        _check_digest(roster_digest, "roster_digest")
        _check_digest(chain_digest, "chain_digest")
        self._check_genesis(genesis_digest)
        with _AnchorLock(self._path):
            self._load_matching_locked()
            self._judge(epoch, roster_digest, chain_digest)
            if epoch == self.epoch:
                return self.epoch
            payload = _payload_for(
                self.genesis_digest, epoch, roster_digest,
                chain_digest,
            )
            generation = self._generation + 1
            if generation > _MAX_GENERATION:
                raise RosterAnchorError(
                    "roster anchor generation exhausted; refusing "
                    "to observe"
                )
            try:
                _write_anchor_file(
                    self._path, generation, payload, exclusive=False
                )
            except _AnchorWriteError as exc:
                if exc.after_replace:
                    # The file may already hold the new mark;
                    # adopt it here so this object never
                    # disagrees with its file.
                    self._generation = generation
                    self._payload = payload
                raise RosterAnchorError(str(exc)) from exc
            self._generation = generation
            self._payload = payload
            return self.epoch

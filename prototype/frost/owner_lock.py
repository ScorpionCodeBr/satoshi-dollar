"""Cross-process ownership of one durable state file.

Post-v1.0 hardening slice. The roster-state store
(``roster_state.py``) and the monotonic anchor
(``roster_anchor.py``) already serialize each individual write
with a short advisory ``<state>.lock`` flock, and the endpoint
adapter claim (``auth_transport.py``) enforces one live adapter
per endpoint *in one process*. Neither excluded a second
process: two processes could each open the same store/anchor
files, construct endpoints on them, and run sessions (or adopt
rotations) concurrently, splitting one durable identity across
two operators. This module closes that recorded limit in code:
opening or creating a durable store/anchor takes a
non-blocking exclusive advisory flock on ``<state>.owner.lock``
and holds it for the object's lifetime, so a second process
opening the same file fails closed immediately with a clear
error instead of operating on it concurrently.

Semantics, deliberately narrow:

- Ownership is per durable file and per process. Several
  store/anchor objects for the same file inside one process
  share that process's ownership (a reference-counted registry),
  preserving the existing in-process behavior -- multiple
  restores in one process, generation checks catching divergent
  writers, the one-live-adapter endpoint claim -- while a
  second *process* is refused. The lock is released when the
  last owning object in the process is closed or dropped, or
  when the process exits.
- There is no stale-lock cleanup to get wrong: the lock is an
  ``flock`` held on an open descriptor, so the kernel releases
  it when the holding process exits or crashes, however it
  dies. The empty ``<state>.owner.lock`` file remaining beside
  the state file is expected and must never be unlinked or
  replaced while a holder may exist (unlinking would let a
  newcomer lock a different inode and defeat the exclusion).
- Refused acquisition changes nothing: the state file is not
  read, written, or created before ownership is held, so a
  refused open/create leaves the durable state byte-identical.
  The owner-lock file itself (mode 0600, never followed through
  a symlink) may be created by the attempt, exactly as the
  existing short write-lock file may.
- Filesystem aliasing and replacement are refused before any
  of that. Ownership is keyed by the resolved path, so a
  hard-linked alias of the state file would take a different
  owner lock and operate the same inode concurrently: an
  existing state file, owner-lock file, or short write-lock
  file whose ``st_nlink`` is not exactly 1 refuses (checked
  with ``fstat`` on the opened descriptor, so the file checked
  is the file used). Likewise a parent *or ancestor* directory
  writable by group or others *without* the sticky bit
  refuses: any local user with write access to the parent
  could unlink and replace the mode-0600 state and lock files
  despite their permissions, and write access to any ancestor
  lets them rename the whole state directory aside and
  substitute their own tree -- either way defeating the
  exclusion without ever holding the lock. The chain is
  walked on the resolved parent path up to the filesystem
  root. A sticky writable directory (mode 1777, like
  ``/tmp``) stays allowed at any level, because the sticky
  bit restricts unlink/rename of an entry to its owner (and
  the directory owner), so another local user cannot replace
  entries this process owns there. Ownership is checked too:
  every directory in the chain must be owned by this
  process's effective user or by root. Mode bits alone do
  not bind a directory's owner, who can always change the
  mode, rename entries in it (the sticky bit does not stop
  the directory owner), or -- for an ancestor -- rename the
  whole state tree aside, so a chain passing through another
  user's directory is refused even when every mode looks
  safe; root-owned ancestors (``/``, ``/home``, a sticky
  ``/tmp``) stay allowed because root is trusted either way.
  The durable files themselves are ownership-checked too: an
  existing state/anchor file, owner-lock file, or short
  write-lock file whose ``st_uid`` is not exactly this
  process's effective user refuses (``lstat`` before opening
  an existing name -- a foreign file may not even open, under
  ``fs.protected_regular`` or mode 0600 -- and ``fstat`` on
  the opened descriptor, before any ``fchmod``/``flock``).
  Root-owned files are *not* exempt here, unlike
  directories: a lock
  inode owned by another user can be unlinked/replaced by
  that user at will (the sticky bit does not bind the file
  owner) and cannot be ``fchmod``-ed to 0600 by this process,
  so squatting ``<state>.owner.lock`` or ``<state>.lock``
  world-writable in a sticky shared directory would otherwise
  defeat the exclusion or fail with a raw ``PermissionError``
  instead of this package's fail-closed error; likewise a
  foreign-owned state/anchor file was not written by this
  user and is refused explicitly, not only indirectly via
  its mode or an open failure. A root process (effective uid
  0) matches root-owned files exactly. Mode 0700 (or any
  mode not writable by group/others) remains the
  recommendation; the check is the floor, not the goal.
- A forked child does not inherit ownership: the registry
  records the holding pid, a child that tries to acquire sees
  the inherited entry, drops its inherited descriptor copy
  (which does not release the parent's lock), and attempts a
  fresh acquisition -- refused while the parent holds it.
  Forking a process that holds durable state and operating in
  both halves is still deployment error; this only makes the
  child fail closed instead of silently sharing the parent's
  ownership.

Honest limits: ``flock`` is advisory. It binds cooperating
processes that open the state through this package; a process
that reads or writes the files directly, deletes or replaces
the lock file as its owner, or runs on another host sharing
the files over NFS or a similar network filesystem (where
flock semantics vary or vanish) is not excluded. The aliasing
checks above close the live hard-link case, not every stale
copy: a hard link (or plain copy) made earlier and then left
behind when an atomic-replace write moves the state path to a
new inode is a stale-but-valid file under another name, which
only the monotonic anchor / external genesis pin can catch,
exactly like a restored backup. The directory
chain is checked at open/create and again on every write-lock
acquisition, but check-then-use races remain (a directory
made writable, or the tree renamed, between the check and the
use is caught at the next check, not retroactively; the
ownership checks trust root-owned directories and the
effective user, so a process running with a different
effective user than the state owner refuses until the tree
is chowned), and a sticky shared directory still exposes
file names and lets others squat on not-yet-created
state/lock names (denial of service, not silent
substitution: a squatted name that exists is refused as
foreign-owned, never adopted, but only the operator can
clear it). Name confidentiality therefore remains part
of the trusted computing base, as documented in
``roster_state.py``. It is an exclusion
mechanism for honest concurrent operators -- the split-brain
accident -- not a security boundary against a hostile writer
running as the same user. POSIX only: without ``fcntl``
acquisition refuses rather than running unlocked.

Custom unaudited prototype code, like the rest of this
package. No token, no deployment, no real funds.
"""

import os
import stat
import threading

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

__all__ = [
    "OwnerLockError",
    "OwnerLock",
    "check_state_directory",
    "refuse_hard_linked",
    "refuse_foreign_owned",
]

# lock_path -> [fd, reference count, holding pid]. One entry per
# durable file this process owns; the fd holds the flock for as
# long as the entry exists.
_REGISTRY = {}
_REGISTRY_LOCK = threading.Lock()


class OwnerLockError(ValueError):
    """Durable-state ownership could not be taken; fail closed.

    Either another process already owns the state file, or the
    owner lock itself could not be held safely (no ``fcntl``,
    a symlink or non-regular lock path, a missing directory,
    a hard-linked state/lock file, a state/anchor/lock file
    owned by a uid other than this process's effective user,
    a group/other-writable non-sticky parent or ancestor
    directory, or a parent or ancestor directory owned by
    neither this process's effective user nor root). Nothing
    was read or written.
    """


def refuse_hard_linked(info, path, description):
    """Refuse a durable file with ``st_nlink != 1``.

    ``info`` is an ``fstat``/``lstat`` result for ``path``; the
    callers pass ``fstat`` of the opened descriptor wherever
    they hold one, so the inode checked is the inode used. A
    hard-linked state file is reachable under a second name
    whose owner lock is a different file, so two processes
    could own "different" paths over one inode; a hard-linked
    lock file can be unlinked/replaced through its alias.
    Either way the alias must be removed by the operator --
    the package never unlinks anything on the operator's
    behalf.
    """
    if info.st_nlink != 1:
        raise OwnerLockError(
            f"{description} file {path!r} has "
            f"{info.st_nlink} hard links; refusing -- a "
            "hard-linked alias reaches the same file under a "
            "name with a different owner lock, bypassing "
            "cross-process ownership. Remove the extra hard "
            "link(s) (keep exactly one name for the file), "
            "then retry"
        )


def refuse_foreign_owned(info, path, description):
    """Refuse a durable file not owned by the effective user.

    ``info`` is an ``fstat``/``lstat`` result for ``path``; the
    callers pass ``fstat`` of the opened descriptor wherever
    they hold one, so the inode checked is the inode used,
    and additionally ``lstat`` an existing state/lock name
    before opening it, so a foreign-owned file that cannot
    even be opened (mode 0600 under another uid, or
    ``fs.protected_regular`` in a sticky directory) still
    refuses explicitly as foreign-owned. The match is exact:
    root-owned files are not exempt, unlike directories in
    :func:`check_state_directory`,
    because the lock semantics require owning the lock inode:
    its owner can unlink/replace it at will (the sticky bit
    does not bind the file owner), defeating cross-process
    exclusion, and a non-owner cannot ``fchmod`` it to 0600,
    which would otherwise surface as a raw ``PermissionError``
    for a world-writable squatted lock name instead of this
    package's fail-closed error. A foreign-owned state/anchor
    file likewise was not written by this user. A root
    process has effective uid 0 and matches root-owned files.
    Where there is no effective uid (non-POSIX, where durable
    state refuses without ``fcntl`` anyway) the comparison
    has nothing to compare against and is skipped, as in
    :func:`check_state_directory`.
    """
    if not hasattr(os, "geteuid"):
        return
    effective_uid = os.geteuid()
    if info.st_uid != effective_uid:
        raise OwnerLockError(
            f"{description} file {path!r} is owned by uid "
            f"{info.st_uid}, not this process's effective "
            f"user (uid {effective_uid}); refusing -- a lock "
            "inode owned by another user can be unlinked or "
            "replaced by that user at will (the sticky bit "
            "does not bind the file owner), defeating "
            "cross-process ownership, and a foreign-owned "
            "state file was not written by this user. Remove "
            "the foreign-owned file (for example a squatted "
            "lock name in a shared directory), chown it to "
            "this user, or run as the owning user, then retry"
        )


def check_state_directory(state_path, description):
    """Refuse an unsafe directory chain for durable state.

    The parent directory must exist, and neither it nor any
    ancestor directory up to the filesystem root may be
    writable by group or others unless it has the sticky bit:
    in a writable non-sticky parent another local user can
    unlink and replace the mode-0600 state/lock files despite
    their permissions, and in a writable non-sticky ancestor
    they can rename the whole state directory aside and
    substitute their own tree, which defeats the same
    exclusion one level up. Sticky writable directories
    (1777, like ``/tmp``) are allowed at any level because
    only an entry's owner (or the directory owner) may
    unlink/rename it there. Every directory in the chain
    must additionally be owned by this process's effective
    user or by root: a directory's owner can change its mode
    and rename entries in it regardless of the mode bits
    (the sticky bit does not bind the directory owner), so
    another user's directory anywhere in the chain could
    substitute the state tree even with every mode safe.
    The chain is walked on the resolved (symlink-free)
    parent path, each directory checked via ``fstat`` on an
    opened descriptor so the directory checked is the one
    the path resolves into.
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
    # POSIX only in practice (durable state refuses without
    # fcntl); where there is no effective uid the ownership
    # comparison has nothing to compare against.
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else None
    for index, directory in enumerate(chain):
        try:
            fd = os.open(directory, flags)
        except OSError as exc:
            if index == 0:
                raise OwnerLockError(
                    f"{description} directory {parent!r} does "
                    "not exist or cannot be opened; create it "
                    "(mode 0700 recommended) before creating a "
                    f"{description} -- the store does not "
                    f"create directories implicitly ({exc})"
                ) from exc
            raise OwnerLockError(
                f"{description} ancestor directory "
                f"{directory!r} cannot be opened to verify it "
                f"is safe for durable state ({exc}); refusing"
            ) from exc
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise OwnerLockError(
                f"{description} directory {directory!r} is not "
                "a directory; refusing"
            )
        if effective_uid is not None and info.st_uid not in (
            0, effective_uid
        ):
            # The directory owner can chmod it and rename
            # entries in it whatever the mode bits say (the
            # sticky bit does not bind the directory owner),
            # so another user's directory in the chain could
            # substitute the state tree under safe-looking
            # modes. Root-owned ancestors stay allowed: root
            # is trusted either way.
            where = (
                "directory" if index == 0 else "ancestor directory"
            )
            raise OwnerLockError(
                f"{description} {where} {directory!r} is owned "
                f"by uid {info.st_uid}, neither this process's "
                f"effective user (uid {effective_uid}) nor root; "
                "refusing -- that user could rename the state "
                "tree aside and substitute their own despite "
                "the mode-0600 state and lock files. Keep "
                "durable state under directories owned by this "
                "user (mode 0700 recommended for the state "
                "directory itself) or by root"
            )
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            if index == 0:
                raise OwnerLockError(
                    f"{description} directory {parent!r} is "
                    "writable by group or others (mode "
                    f"{stat.S_IMODE(info.st_mode):04o}) without "
                    "the sticky bit; refusing -- another local "
                    "user could unlink and replace the state "
                    "and lock files despite their mode 0600. "
                    "Use a directory only this user can write "
                    "(mode 0700 recommended), or a sticky "
                    "shared directory (mode 1777)"
                )
            raise OwnerLockError(
                f"{description} ancestor directory "
                f"{directory!r} is writable by group or "
                f"others (mode "
                f"{stat.S_IMODE(info.st_mode):04o}) without "
                "the sticky bit; refusing -- another local "
                "user could rename the state directory aside "
                "and substitute their own tree despite the "
                "mode-0600 state and lock files. Keep durable "
                "state under ancestors only this user can "
                "write (mode 0700 recommended for the state "
                "directory itself), or under a sticky shared "
                "directory (mode 1777)"
            )


def _check_existing_state_file(state_path, description):
    """Refuse a hard-linked/foreign-owned state file, pre-lock.

    A missing file is fine (creation takes the name
    exclusively later). Ownership is checked on the ``lstat``
    first, so a foreign-owned file this process cannot even
    open (mode 0600 under another uid) refuses explicitly as
    foreign-owned rather than as a bare open failure, and
    again with ``fstat`` on the opened descriptor; the inode
    is compared with the ``lstat`` that classified the path,
    so a file swapped in between refuses instead of being
    checked in place of the file that will be used. A symlink
    or non-regular file refuses here too, so no caller can
    reach the lock with one; nothing is read beyond metadata.
    """
    try:
        before = os.lstat(state_path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise OwnerLockError(
            f"cannot stat {description} file {state_path!r}: "
            f"{exc}; refusing"
        ) from exc
    if stat.S_ISLNK(before.st_mode):
        raise OwnerLockError(
            f"{description} path {state_path!r} is a symlink; "
            "refusing"
        )
    if not stat.S_ISREG(before.st_mode):
        raise OwnerLockError(
            f"{description} path {state_path!r} is not a "
            "regular file; refusing"
        )
    refuse_foreign_owned(before, state_path, description)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(state_path, flags)
    except OSError as exc:
        raise OwnerLockError(
            f"cannot open {description} file {state_path!r} "
            f"to verify its ownership and hard links: {exc}; "
            "refusing"
        ) from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or (
        (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino)
    ):
        raise OwnerLockError(
            f"{description} file {state_path!r} changed while "
            "it was being checked; refusing -- retry once the "
            "directory is quiet"
        )
    refuse_foreign_owned(info, state_path, description)
    refuse_hard_linked(info, state_path, description)


def _release(lock_path):
    """Drop one reference to ``lock_path``; close at zero.

    Runs from ``OwnerLock.close`` and from ``weakref.finalize``
    when an owning object is dropped, so it must never raise.
    An entry recorded under a different pid is an inherited
    pre-fork copy: closing this process's descriptor copy does
    not release the parent's lock, and the entry is dropped so
    this process stops believing it owns the file.
    """
    with _REGISTRY_LOCK:
        entry = _REGISTRY.get(lock_path)
        if entry is None:
            return
        fd, count, pid = entry
        if pid != os.getpid():
            del _REGISTRY[lock_path]
            try:
                os.close(fd)
            except OSError:
                pass
            return
        count -= 1
        if count > 0:
            entry[1] = count
            return
        del _REGISTRY[lock_path]
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except (OSError, AttributeError):
        pass
    try:
        os.close(fd)
    except OSError:
        pass


class OwnerLock:
    """One process's ownership of one durable state file.

    Constructing acquires (or, inside a process that already
    owns the file, shares) the ownership; :meth:`close`
    releases this handle's share, idempotently. ``description``
    names the state for error messages (for example ``"roster
    state"``). Acquisition is non-blocking and fail-closed:
    contention with another process raises
    :class:`OwnerLockError` immediately rather than queueing,
    because a second operator on one durable identity is an
    error to surface, not a wait to hide.
    """

    def __init__(self, state_path, description):
        self._closed = True
        # Resolve directory symlinks so two spellings of the
        # same file contend on one lock file. The state file
        # itself is refused as a symlink by the callers; the
        # owner lock sits beside the resolved path.
        self._lock_path = os.path.realpath(state_path) + ".owner.lock"
        self._description = description
        if fcntl is None:
            raise OwnerLockError(
                "no fcntl on this platform, so cross-process "
                f"ownership of the {description} cannot be held; "
                "refusing durable state unlocked (run on a POSIX "
                "machine)"
            )
        # Aliasing/replacement resistance first, before sharing
        # or taking ownership and before any lock file is
        # created: an unsafe parent directory or a hard-linked
        # state file refuses even for a same-process object
        # that would only share existing ownership.
        resolved_state = os.path.realpath(state_path)
        check_state_directory(resolved_state, description)
        _check_existing_state_file(resolved_state, description)
        with _REGISTRY_LOCK:
            entry = _REGISTRY.get(self._lock_path)
            if entry is not None and entry[2] == os.getpid():
                # The held owner-lock inode must still have a
                # single name and still belong to this user; a
                # hard link added, or the file chowned away,
                # since acquisition refuses this open instead
                # of silently sharing ownership over an aliased
                # or foreign-owned lock file.
                held = os.fstat(entry[0])
                refuse_foreign_owned(
                    held, self._lock_path,
                    f"{description} owner lock",
                )
                refuse_hard_linked(
                    held, self._lock_path,
                    f"{description} owner lock",
                )
                entry[1] += 1
                self._closed = False
                return
            if entry is not None:
                # Inherited across fork: this process is not the
                # owner. Drop the inherited descriptor copy
                # (the parent's lock is unaffected) and fall
                # through to a fresh, contended acquisition.
                del _REGISTRY[self._lock_path]
                try:
                    os.close(entry[0])
                except OSError:
                    pass
            fd = self._acquire_locked()
            _REGISTRY[self._lock_path] = [fd, 1, os.getpid()]
            self._closed = False

    def _acquire_locked(self):
        """Open and flock the owner-lock file; return the fd.

        Caller holds the registry lock; the flock is
        non-blocking, so this never waits with the registry
        held. Raises :class:`OwnerLockError` with no descriptor
        leaked on every failure.
        """
        # The parent directory was validated in __init__
        # (exists, not group/other-writable without the sticky
        # bit) before this point.
        if os.path.islink(self._lock_path):
            raise OwnerLockError(
                f"{self._description} owner lock path "
                f"{self._lock_path!r} is a symlink; refusing"
            )
        # An existing lock name is ownership-checked before it
        # is opened: a foreign-owned squat may not even open
        # (fs.protected_regular in a sticky directory, or mode
        # 0600), and must refuse explicitly as foreign-owned,
        # never be adopted. The fstat check after opening is
        # the authoritative one for the inode actually used.
        try:
            existing = os.lstat(self._lock_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise OwnerLockError(
                f"cannot stat {self._description} owner lock "
                f"{self._lock_path!r}: {exc}; refusing"
            ) from exc
        if existing is not None and stat.S_ISREG(existing.st_mode):
            refuse_foreign_owned(
                existing, self._lock_path,
                f"{self._description} owner lock",
            )
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except OSError as exc:
            raise OwnerLockError(
                f"cannot open {self._description} owner lock "
                f"{self._lock_path!r}: {exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OwnerLockError(
                    f"{self._description} owner lock "
                    f"{self._lock_path!r} is not a regular file; "
                    "refusing"
                )
            # Foreign-owned before fchmod: a squatted
            # world-writable lock name opens fine but fchmod
            # would raise a raw PermissionError, and the
            # squatter could unlink/replace the inode at will.
            refuse_foreign_owned(
                info, self._lock_path,
                f"{self._description} owner lock",
            )
            refuse_hard_linked(
                info, self._lock_path,
                f"{self._description} owner lock",
            )
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise OwnerLockError(
                    f"another process already owns this "
                    f"{self._description} (owner lock "
                    f"{self._lock_path!r} is held); refusing to "
                    "operate on the same durable state "
                    "concurrently -- stop the other process, or "
                    "wait for it to exit or close its endpoint, "
                    "then retry"
                ) from exc
            except OSError as exc:
                # Some platforms report contention as EACCES
                # rather than EWOULDBLOCK; either way the lock
                # was not taken and nothing may proceed.
                raise OwnerLockError(
                    f"cannot take {self._description} owner lock "
                    f"{self._lock_path!r}: {exc}; refusing to "
                    "operate on the durable state unlocked"
                ) from exc
        except BaseException:
            os.close(fd)
            raise
        return fd

    @property
    def lock_path(self):
        return self._lock_path

    @property
    def closed(self):
        return self._closed

    def close(self):
        """Release this handle's share of ownership (idempotent).

        The flock itself is released when the last owning
        object in this process closes or is dropped, or when
        the process exits -- including by crashing, since the
        kernel drops the lock with the descriptor.
        """
        if not self._closed:
            self._closed = True
            _release(self._lock_path)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

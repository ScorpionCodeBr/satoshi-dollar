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
the lock file, reaches the same file through a hard-linked
alias path (ownership is keyed by the resolved path, so
aliases contend only when they resolve to one path), or runs
on another host sharing the files over NFS or a similar
network filesystem (where flock semantics vary or vanish) is
not excluded. It is an exclusion mechanism
for honest concurrent operators -- the split-brain accident --
not a security boundary against a hostile writer with access
to the state directory, which remains part of the trusted
computing base as documented in ``roster_state.py``. POSIX
only: without ``fcntl`` acquisition refuses rather than
running unlocked.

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
    a symlink or non-regular lock path, a missing directory).
    Nothing was read or written.
    """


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
        with _REGISTRY_LOCK:
            entry = _REGISTRY.get(self._lock_path)
            if entry is not None and entry[2] == os.getpid():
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
        parent = os.path.dirname(self._lock_path)
        if not os.path.isdir(parent):
            raise OwnerLockError(
                f"{self._description} directory {parent!r} does "
                "not exist; create it (mode 0700 recommended) "
                f"before creating a {self._description} -- the "
                "store does not create directories implicitly"
            )
        if os.path.islink(self._lock_path):
            raise OwnerLockError(
                f"{self._description} owner lock path "
                f"{self._lock_path!r} is a symlink; refusing"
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
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OwnerLockError(
                    f"{self._description} owner lock "
                    f"{self._lock_path!r} is not a regular file; "
                    "refusing"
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

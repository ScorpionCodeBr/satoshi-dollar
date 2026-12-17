#!/usr/bin/env python3
"""SATD Phase 1 oracle service CLI (PHASE1_PLAN.md WP3).

Usage (run from prototype/satd-oracle/):
  python3 attest.py keygen
      Generate the single-oracle test key, once. The secret is stored
      OUTSIDE the repo at ~/.config/satd-oracle/oracle_key.json (mode
      0600) and is never committed. A second run is refused, never an
      overwrite: vaults pin this key and announcements are made under
      it, so replacing it would orphan every pre-signed CET. Test key
      only; the oracle never holds funds.
  python3 attest.py sample
      Fetch the live spot median from the four sources and append one
      sample to samples.jsonl (the steady-state TWAP input).
  python3 attest.py bootstrap [--minutes 60]
      Rebuild the last hour of per-minute median samples from public
      1-minute candle closes (Kraken, Coinbase, Bitstamp; Binance is
      region-blocked). Use only until the live sampler has run an hour.
  python3 attest.py attest --vault-id HEX --p0-cents N [--type settlement]
      Compute the 1-hour TWAP (and the 15-minute TWAP, spec section
      11.6 candidate (a)) from samples.jsonl, refuse to sign a price
      outside the vault range, sign the attestation, verify it with the
      independent verifier, and write attestation + evidence to runs/.
  python3 attest.py verify --file attestation.json --oracle-pubkey HEX --p0-cents N
      Run the four section 5.3 verification checks on an attestation.
  python3 attest.py announce --vault-id HEX
      Announce the DLC event nonce point R for one vault (spec
      section 4.2), BEFORE funding: the parties adaptor-sign every
      CET under T(m) = R + e(m)*P derived from this announcement.
      The nonce secret stays outside the repo
      (~/.config/satd-oracle/events/, mode 0600), one event per
      vault; the state file is created exclusively, never
      overwritten. Re-running announce for a vault that already
      has an event creates no new nonce: it re-prints the
      recorded (public) announcement and rewrites its runs/
      file if that was lost, so a lost announcement file never
      strands CETs pre-signed under the recorded R.
  python3 attest.py attest-outcome --vault-id HEX --p0-cents N [--price-cents N]
      Attest the outcome for the 1-hour TWAP price (or, with
      --price-cents, a crafted rehearsal price, labelled as such):
      sign the nearest CET step's outcome message with the
      announced nonce. The signature scalar adapts exactly that
      step's CET. The event is burned (durably, fsynced) before
      the signature is released — a second outcome under one
      nonce would leak the oracle secret, so it is refused,
      always, including from a second process running at the
      same time: announce/attest-outcome hold a per-event
      advisory lock (`<vault-id>.lock` beside the event state,
      never unlinked) across the load-sign-burn sequence, so a
      concurrent run waits and then sees the burned state. The
      burn record also stores the released
      signature (public), so re-running the command after a
      lost evidence file re-releases the identical outcome —
      never a new signature — and an evidence-write failure
      after the burn still prints the signature instead of
      stranding the vault on its refund. The event state is
      loaded strictly: a hand-edited or duplicate-key state
      that tries to un-burn the event, or to substitute a
      different recorded signature, refuses instead of
      attesting or re-releasing.
  python3 attest.py verify-outcome --file outcome.json \
      --announcement announcement.json --p0-cents N
      Check an outcome attestation against its announcement:
      matching vault/key/nonce, nearest step, valid BIP340
      signature, and s*G == T(m).

The durable stores (oracle key, per-vault event state and its
lock, samples.jsonl and its lock) carry filesystem
aliasing/replacement resistance at the same floor as the
frost/engine/CLI durable stores: a hard-linked, symlinked,
non-regular, or foreign-owned store or lock file refuses
before the lock is created or opened (an alias name carries a
different lock and could sign two outcomes under one nonce,
or keep an un-burned copy alive past the burn), as does a
group/other-writable non-sticky or foreign-owned parent or
ancestor directory (sticky 1777 stays allowed); loads read
only the checked descriptor, and writes re-verify the chain,
the held lock inode, and the store inode before they land.
Honest limits: flock is advisory (same-user direct edit and
NFS/multi-host sharing are not excluded), check-then-use
races remain, sticky-directory squatting can deny service on
not-yet-created names, and restoring a stale copy is
indistinguishable from restoring a backup.

Signet only. No mainnet, no token, no real funds.
"""
import argparse
import contextlib
import json
import math
import os
import re
import stat
import statistics
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # non-POSIX: outcome signing refuses, below
    fcntl = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import oracle  # noqa: E402
from bip340 import pubkey_from_secret  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_FILE = os.path.join(HERE, "samples.jsonl")
RUNS_DIR = os.environ.get("SATD_ORACLE_RUNS_DIR", os.path.join(HERE, "runs"))
KEY_FILE = os.path.expanduser("~/.config/satd-oracle/oracle_key.json")
EVENTS_DIR = os.path.expanduser("~/.config/satd-oracle/events")


# Filesystem aliasing/replacement resistance (2026-12-16, parity
# with the frost durable stores, the engine store in
# prototype/engine/engine_store.py, and the CLI ledger in
# prototype/cli/ledger.py, reimplemented locally so this oracle
# component stays standalone -- it imports neither). This
# component's durable stores are the oracle key file, the
# per-vault event state (the nonce burn record) with its
# per-event lock, and samples.jsonl with its lock; the locks are
# held only across one command's load-sign-burn or
# check-and-write sequence, not for a process lifetime, so the
# checks sit at the points this structure actually has: an
# existing store file is classified and ownership/hard-link
# checked before its lock file is created or opened (a
# hard-linked or symlinked alias carries a different lock name,
# so two writers could otherwise hold "different" locks over
# one event state and sign two outcomes under one nonce --
# leaking the oracle secret -- or fork the samples at the
# bootstrap rename; and a hard link left on the announced state
# would keep an un-burned copy of the nonce record alive past
# the burn's atomic replace, ready to roll back); the
# parent/ancestor directory chain is checked before the lock is
# created or opened, again once the lock is held (the blocking
# flock wait is a window too), and again before every write or
# rename; the lock file is classified and ownership-checked via
# lstat before opening and hard-link/ownership-checked via
# fstat before fchmod/flock; loads read only the checked
# descriptor (O_NOFOLLOW, fstat, inode compared with the
# classifying lstat); and writes re-verify the chain, the held
# lock inode, and the store inode (against the inode the load
# checked, where there was a load) inside the lock and again
# before the rename, so aliasing appearing mid-command refuses
# byte-identically. Every refusal is the component's existing
# contract -- sys.exit with a REFUSE line naming the fix; the
# helpers raise _StoreRefusal (a ValueError) and each caller
# wraps it in its own REFUSE prefix, so no new error type
# reaches the operator. A refusal creates and modifies nothing
# (in particular no lock file for a refused alias). Honest
# limits: flock is advisory (cooperating processes only; a
# same-user process can still edit/replace the files directly,
# and NFS/multi-host sharing is not excluded); check-then-use
# races between checks remain (caught at the next load/write,
# not retroactively); a sticky shared directory still exposes
# file names and lets others squat on not-yet-created store or
# lock names (denial of service, not silent substitution: a
# squatted name that exists is refused, never adopted, but only
# the operator can clear it); a stale hard link/copy left
# behind by an atomic-replace write is an older valid state
# under another name, and restoring it is indistinguishable
# from restoring a backup -- rollback detection still needs a
# remembered digest/generation or an external anchor; the
# public runs/ evidence files are written exclusively but are
# not store-checked (they are copies; the burn record is the
# authority); and a process running with a different effective
# user than the store owner refuses until the tree is chowned.


class _StoreRefusal(ValueError):
    """A durable store/lock filesystem refusal; callers wrap it
    in their REFUSE sys.exit line."""


def _refuse_hard_linked(info, path, description):
    """Refuse a durable file with ``st_nlink != 1``.

    ``info`` is an fstat/lstat result for ``path``; callers pass
    fstat of the opened descriptor wherever they hold one, so
    the inode checked is the inode used. A hard-linked store
    is reachable under a second name whose lock is a different
    file, so two writers could hold "different" locks over one
    event state or samples file and fork it at the first
    atomic-replace write -- and the alias keeps the pre-burn
    announced state alive after the burn replaces the name, an
    un-burned nonce record ready to restore. A hard-linked (or
    unlinked, ``st_nlink`` 0) lock file can be replaced through
    its alias, or no longer be the inode a newcomer locks.
    Either way the operator must restore exactly one name --
    the oracle never unlinks anything on the operator's behalf.
    """
    if info.st_nlink != 1:
        raise _StoreRefusal(
            f"{description} file {path} has {info.st_nlink} "
            "hard links; refusing -- a hard-linked alias reaches "
            "the same file under a name with a different lock, "
            "bypassing the store lock, and keeps a pre-write "
            "copy alive past an atomic-replace write. Remove "
            "the extra hard link(s) (keep exactly one name for "
            "the file), then retry")


def _refuse_foreign_owned(info, path, description):
    """Refuse a durable file not owned by the effective user.

    ``info`` is an fstat/lstat result for ``path``; callers pass
    fstat of the opened descriptor wherever they hold one, so
    the inode checked is the inode used, and additionally lstat
    an existing store/lock name before opening it, so a
    foreign-owned file that cannot even be opened (mode 0600
    under another uid, or fs.protected_regular in a sticky
    directory) still refuses explicitly as foreign-owned. The
    match is exact: root-owned files are not exempt, unlike
    directories in _check_directory_chain, because the lock
    semantics require owning the lock inode -- its owner can
    unlink/replace it at will (the sticky bit does not bind
    the file owner), defeating the store lock, and a non-owner
    cannot fchmod it to 0600. A foreign-owned store likewise
    was not written by this user. A root process has effective
    uid 0 and matches root-owned files. Where there is no
    effective uid (non-POSIX, where fcntl is unavailable anyway
    and signing refuses) the comparison has nothing to compare
    against and is skipped.
    """
    if not hasattr(os, "geteuid"):
        return
    effective_uid = os.geteuid()
    if info.st_uid != effective_uid:
        raise _StoreRefusal(
            f"{description} file {path} is owned by uid "
            f"{info.st_uid}, not this process's effective user "
            f"(uid {effective_uid}); refusing -- a lock inode "
            "owned by another user can be unlinked or replaced "
            "by that user at will (the sticky bit does not bind "
            "the file owner), defeating the store lock, and a "
            "foreign-owned store was not written by this user. "
            "Remove the foreign-owned file (for example a "
            "squatted lock name in a shared directory), chown "
            "it to this user, or run as the owning user, then "
            "retry")


def _check_directory_chain(directory, description):
    """Refuse an unsafe directory chain for a durable store.

    ``directory`` (the store's parent) must exist, and neither
    it nor any ancestor directory up to the filesystem root may
    be writable by group or others unless it has the sticky
    bit: in a writable non-sticky parent another local user can
    unlink and replace the mode-0600 store and lock files
    despite their permissions, and in a writable non-sticky
    ancestor they can rename the whole store directory aside
    and substitute their own tree, defeating the same lock one
    level up. Sticky writable directories (1777, like /tmp) are
    allowed at any level because only an entry's owner (or the
    directory owner) may unlink/rename it there. Every
    directory in the chain must additionally be owned by this
    process's effective user or by root: a directory's owner
    can change its mode and rename entries in it regardless of
    the mode bits (the sticky bit does not bind the directory
    owner), so another user's directory anywhere in the chain
    could substitute the store tree even with every mode safe.
    The chain is walked on the resolved (symlink-free) parent
    path, each directory checked via fstat on an opened
    descriptor so the directory checked is the one the path
    resolves into. Mode 0700 for the store directory remains
    the recommendation; the checks are the floor, not the goal.
    """
    resolved = os.path.realpath(directory)
    chain = []
    current = resolved
    while True:
        chain.append(current)
        ancestor = os.path.dirname(current)
        if ancestor == current:
            break
        current = ancestor
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else None
    for index, entry in enumerate(chain):
        try:
            fd = os.open(entry, flags)
        except OSError as exc:
            if index == 0:
                raise _StoreRefusal(
                    f"{description} directory {directory} does "
                    "not exist or cannot be opened; create it "
                    "(mode 0700 recommended) first -- the store "
                    f"does not create directories implicitly "
                    f"({exc})") from None
            raise _StoreRefusal(
                f"{description} ancestor directory {entry} "
                "cannot be opened to verify it is safe for "
                f"the store ({exc}); refusing") from None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise _StoreRefusal(
                f"{description} directory {entry} is not a "
                "directory; refusing")
        if effective_uid is not None and info.st_uid not in (
                0, effective_uid):
            where = ("directory" if index == 0
                     else "ancestor directory")
            raise _StoreRefusal(
                f"{description} {where} {entry} is owned by "
                f"uid {info.st_uid}, neither this process's "
                f"effective user (uid {effective_uid}) nor "
                "root; refusing -- that user could rename the "
                "store tree aside and substitute their own "
                "despite the mode-0600 store and lock files. "
                "Keep the store under directories owned by "
                "this user (mode 0700 recommended for the "
                "store directory itself) or by root")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            if index == 0:
                raise _StoreRefusal(
                    f"{description} directory {directory} is "
                    "writable by group or others (mode "
                    f"{stat.S_IMODE(info.st_mode):04o}) without "
                    "the sticky bit; refusing -- another local "
                    "user could unlink and replace the store "
                    "and lock files despite their mode 0600. "
                    "Use a directory only this user can write "
                    "(mode 0700 recommended), or a sticky "
                    "shared directory (mode 1777)")
            raise _StoreRefusal(
                f"{description} ancestor directory {entry} is "
                "writable by group or others (mode "
                f"{stat.S_IMODE(info.st_mode):04o}) without the "
                "sticky bit; refusing -- another local user "
                "could rename the store directory aside and "
                "substitute their own tree despite the "
                "mode-0600 store and lock files. Keep the "
                "store under ancestors only this user can "
                "write (mode 0700 recommended for the store "
                "directory itself), or under a sticky shared "
                "directory (mode 1777)")


def _ensure_store_directory(directory, description):
    """Create a secret store directory if needed, safely.

    The key/event directories are created on first use (the
    samples directory is the component directory and is never
    created or tightened here). Before creating anything, the
    nearest existing ancestor's chain is checked, so a first
    run under a writable non-sticky or foreign-owned tree
    refuses without creating directories in it; after creation
    the full chain is checked, and an existing directory this
    user owns is tightened to mode 0700, as keygen/announce
    have always done. A root-owned directory (allowed by the
    chain check) is left as it is -- this process cannot chmod
    it, and the mode-0600 files inside remain the boundary.
    """
    if not os.path.isdir(directory):
        ancestor = os.path.dirname(os.path.abspath(directory))
        missing = [os.path.abspath(directory)]
        while not os.path.isdir(ancestor):
            missing.append(ancestor)
            parent = os.path.dirname(ancestor)
            if parent == ancestor:
                break
            ancestor = parent
        _check_directory_chain(ancestor, description)
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            # Directories this call created are tightened to
            # 0700 explicitly: makedirs' mode is filtered by
            # the umask (and, on some systems, default ACLs),
            # so an intermediate directory can otherwise be
            # born group-writable and fail the chain check
            # below through no operator action. Pre-existing
            # ancestors are never chmodded here; an unsafe one
            # refuses in the chain check for the operator to
            # fix by hand.
            for created in missing:
                if os.path.isdir(created):
                    os.chmod(created, 0o700)
        except OSError as exc:
            raise _StoreRefusal(
                f"cannot create {description} directory "
                f"{directory}: {exc}") from None
    _check_directory_chain(directory, description)
    resolved = os.path.realpath(directory)
    info = os.stat(resolved)
    if hasattr(os, "geteuid") and info.st_uid == os.geteuid() \
            and stat.S_IMODE(info.st_mode) & 0o077:
        try:
            os.chmod(resolved, 0o700)
        except OSError as exc:
            raise _StoreRefusal(
                f"cannot tighten {description} directory "
                f"{directory} to mode 0700: {exc}") from None


def _classify_store_file(path, description):
    """lstat-classify a store path, refusing an unsafe name.

    Returns the lstat result, or None when nothing exists at
    ``path`` yet. A symlink (an alias name carrying a different
    lock, exactly like a hard link -- a dangling symlink
    included: it is a planted alias name, not "no store yet"),
    a non-regular file, a foreign-owned file, or a hard-linked
    file refuses. This is the name-level check; callers that
    open the file re-check via fstat on the descriptor they
    actually use, with the inode compared against this lstat.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _StoreRefusal(
            f"cannot stat {description} file {path}: {exc}; "
            "refusing") from None
    if stat.S_ISLNK(info.st_mode):
        raise _StoreRefusal(
            f"{description} path {path} is a symlink; "
            "refusing -- a symlinked alias reaches the same "
            "store under a name with a different lock, "
            "bypassing the store lock. Use the store's real "
            "path (exactly one name), then retry")
    if not stat.S_ISREG(info.st_mode):
        raise _StoreRefusal(
            f"{description} path {path} is not a regular "
            "file; refusing")
    _refuse_foreign_owned(info, path, description)
    _refuse_hard_linked(info, path, description)
    return info


def _check_existing_store_file(path, description):
    """Refuse an aliased/foreign store before any lock is made.

    Returns the lstat result when a regular store file exists
    at ``path``, None when nothing does (creation takes the
    name later). Ownership is checked on the lstat first, so a
    foreign-owned file this process cannot even open (mode
    0600 under another uid) refuses explicitly as
    foreign-owned rather than as a bare open failure, and again
    with fstat on the opened descriptor; the inode is compared
    with the lstat that classified the path, so a file swapped
    in between refuses instead of being checked in place of the
    file that will be used. Nothing is read beyond metadata,
    and nothing is created or modified on refusal -- in
    particular no lock file, so a refused alias name leaves no
    lock behind.
    """
    before = _classify_store_file(path, description)
    if before is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _StoreRefusal(
            f"cannot open {description} file {path} to verify "
            f"its ownership and hard links: {exc}; refusing") \
            from None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or (
            (info.st_dev, info.st_ino)
            != (before.st_dev, before.st_ino)):
        raise _StoreRefusal(
            f"{description} file {path} changed while it was "
            "being checked; refusing -- retry once the "
            "directory is quiet")
    _refuse_foreign_owned(info, path, description)
    _refuse_hard_linked(info, path, description)
    return before


def _check_held_lock(fd, lock_path, description,
                     lock_description=None):
    """Refuse to write under a lock inode that was tampered with.

    The held descriptor must still name a regular file with
    exactly one hard link, owned by this user, and the lock
    path must still name that same inode: a lock file unlinked
    (``st_nlink`` 0), hard-linked, chowned, or replaced
    mid-command means a newcomer would lock a different inode
    and write concurrently, so the write refuses instead of
    persisting unexcluded.
    """
    if lock_description is None:
        lock_description = f"{description} lock"
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise _StoreRefusal(
            f"{lock_description} {lock_path} is not a regular "
            "file")
    _refuse_foreign_owned(info, lock_path, lock_description)
    _refuse_hard_linked(info, lock_path, lock_description)
    try:
        named = os.lstat(lock_path)
    except OSError as exc:
        raise _StoreRefusal(
            f"cannot stat {lock_description} file {lock_path}: "
            f"{exc}; refusing to write under a lock whose name "
            "is gone") from None
    if not stat.S_ISREG(named.st_mode) or (
            (named.st_dev, named.st_ino)
            != (info.st_dev, info.st_ino)):
        raise _StoreRefusal(
            f"{lock_description} {lock_path} no longer names "
            "the lock inode this command holds; refusing to "
            "write -- the lock file was replaced mid-command, "
            "so another writer could hold the replacement "
            "concurrently. Retry once the directory is quiet")


def _verify_store_unchanged(path, description, expected):
    """Re-classify a store path and compare with ``expected``.

    ``expected`` is the lstat result the load (or the start of
    the write) checked, or None when no store file existed
    then. A store that appeared, vanished, or was replaced by
    a different inode since refuses: the write must land on
    the state that was loaded and judged, never silently over
    a substitute. Returns the current lstat result or None.
    """
    current = _classify_store_file(path, description)
    if (current is None) != (expected is None) or (
            current is not None
            and (current.st_dev, current.st_ino)
            != (expected.st_dev, expected.st_ino)):
        raise _StoreRefusal(
            f"{description} file {path} was replaced while "
            "this command was running; refusing to write over "
            "it -- retry once the directory is quiet")
    return current


@contextlib.contextmanager
def _store_lock(store_path, lock_path, description,
                lock_description=None):
    """Exclusive advisory lock beside a durable store file.

    Created 0600, never followed through a symlink, never
    unlinked (unlinking would let a waiter and a newcomer hold
    locks on different inodes); an empty lock file beside the
    store is expected. Before the lock file is created or
    opened, the parent/ancestor directory chain and any
    existing store file (hard-linked, symlinked, non-regular,
    or foreign-owned refuses, with no lock created) are
    checked, so an alias name carrying a different lock cannot
    write over the same store concurrently. An existing lock
    name is classified and ownership-checked via lstat before
    it is opened: a symlink or non-regular squat (fifo,
    directory, device) refuses instead of being flocked, and a
    foreign-owned squat may not even open
    (fs.protected_regular in a sticky directory, or mode 0600)
    and must refuse explicitly as foreign-owned, never be
    adopted -- its owner could unlink/replace the inode at
    will (the sticky bit does not bind the file owner),
    defeating the lock. After opening, the descriptor actually
    locked is hard-link/ownership-checked via fstat before any
    fchmod/flock: a squatted world-writable lock name opens
    fine but fchmod would fail, and a hard-linked lock can be
    replaced through its alias. Once the flock is held -- the
    blocking wait is a window too -- the chain, the held lock
    inode, and the store file are re-verified before the
    caller proceeds. Yields the held lock descriptor so writes
    can re-verify the held inode before they land. Raises
    _StoreRefusal; callers wrap it in their REFUSE line.
    """
    if lock_description is None:
        lock_description = f"{description} lock"
    directory = os.path.dirname(os.path.abspath(store_path))
    _check_directory_chain(directory, description)
    _check_existing_store_file(store_path, description)
    try:
        existing = os.lstat(lock_path)
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        raise _StoreRefusal(
            f"cannot stat {lock_description} file {lock_path}: "
            f"{exc}; refusing") from None
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode):
            raise _StoreRefusal(
                f"{lock_description} {lock_path} is a symlink; "
                "refusing")
        if not stat.S_ISREG(existing.st_mode):
            raise _StoreRefusal(
                f"{lock_description} {lock_path} is not a "
                "regular file")
        _refuse_foreign_owned(
            existing, lock_path, lock_description)
    try:
        fd = os.open(lock_path,
                     os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0),
                     0o600)
    except OSError as exc:
        raise _StoreRefusal(
            f"cannot open {lock_description} {lock_path}: "
            f"{exc}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _StoreRefusal(
                f"{lock_description} {lock_path} is not a "
                "regular file")
        _refuse_foreign_owned(
            info, lock_path, lock_description)
        _refuse_hard_linked(
            info, lock_path, lock_description)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise _StoreRefusal(
                f"cannot lock {lock_description} {lock_path}: "
                f"{exc}") from None
        _check_directory_chain(directory, description)
        _check_held_lock(fd, lock_path, description,
                         lock_description)
        _check_existing_store_file(store_path, description)
        yield fd
    finally:
        os.close(fd)  # closing releases the flock


def _canonical_int(text):
    """One integer argument in its one canonical spelling.

    Premise check 2026-12-14, reproduced before the fix:
    argparse type=int is Python int(), so `--p0-cents
    9_000_000` and non-ASCII digit spellings parsed silently
    -- the price a reviewer reads in the transcript could be
    spelled differently from the value attested against, and
    the same applied to --price-cents and --minutes.
    Canonical here is ASCII digits with an optional leading
    '-' (kept so the domain gates still refuse negatives by
    name), no leading zeros, no '-0', no plus sign,
    underscores, spaces or non-ASCII digits. Refusal is at
    parse time, before any key is loaded or price fetched.
    Duplicated in cli/satd.py: the two CLIs share no module
    and each runs standalone.
    """
    if not re.fullmatch(r"-?(?:0|[1-9][0-9]*)", text) \
            or text == "-0":
        raise argparse.ArgumentTypeError(
            "not a canonical integer (ASCII digits, optional "
            "leading '-', no leading zeros, plus sign, "
            "underscores or spaces)")
    if len(text) > 4300:
        # Past Python's int() digit limit the conversion itself
        # crashes; refuse by length instead. Shorter magnitudes
        # still reach the domain gates, which refuse by name.
        raise argparse.ArgumentTypeError(
            f"integer of {len(text)} digits is out of range")
    return int(text)


class _SingleUseAction(argparse.Action):
    """One option, given at most once.

    Premise check 2026-12-14, reproduced before the fix:
    argparse is last-wins, so `seed-fund --sats 100 --sats 700`
    booked 700 and `--sat 50` (an unambiguous abbreviation)
    booked too -- the command a reviewer reads in the
    transcript could name one amount, price, attestation file
    or oracle key first and silently act on another, the same
    ambiguity the duplicate-JSON-key gates refuse in evidence
    files. A repeated option now refuses at parse time, before
    the ledger is loaded or any key is read, and abbreviations
    are off (see _Parser), so every option has exactly one
    spelling and one value. Duplicated in the sibling CLI:
    the two share no module and each runs standalone.
    """

    def __call__(self, parser, namespace, values,
                 option_string=None):
        seen = getattr(namespace, "_seen_options", None)
        if seen is None:
            seen = set()
            namespace._seen_options = seen
        if self.dest in seen:
            parser.error(
                f"argument {option_string}: may be given only "
                "once (a repeat would silently override the "
                "first value)")
        seen.add(self.dest)
        setattr(namespace, self.dest,
                self.const if self.nargs == 0 else values)


class _Parser(argparse.ArgumentParser):
    """ArgumentParser with single-use, unabbreviated options."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def add_argument(self, *args, **kwargs):
        if args and args[0].startswith("-"):
            action = kwargs.get("action")
            if action is None:
                kwargs["action"] = _SingleUseAction
            elif action == "store_true":
                kwargs.update(action=_SingleUseAction, nargs=0,
                              const=True)
                kwargs.setdefault("default", False)
        return super().add_argument(*args, **kwargs)


def _load_key():
    """The oracle secret, exactly as `keygen` wrote it or refused.

    Premise check 2026-12-13: the loader trusted the file — a
    duplicate `secret_hex` key loaded last-wins, extra fields
    passed, and a malformed file crashed with a traceback instead
    of a refusal. A signing key is never coerced or guessed: one
    JSON object, exactly the `secret_hex` field, 64 hex digits,
    in secp256k1 range. The refusal never echoes the secret.

    Premise check 2026-12-14: the read itself was unbounded and
    followed symlinks, and the mode was never checked — a key
    file replaced by a symlink to a world-readable copy loaded
    and signed (reproduced), silently swapping the oracle
    identity vaults pinned. The key is now read boundedly,
    never through a symlink, and refused while group/other
    can read it (see `_read_json_bounded`); a hard-linked or
    foreign-owned key file, or an unsafe directory chain
    above it, likewise refuses (2026-12-16)."""
    if not os.path.lexists(KEY_FILE):
        sys.exit("no oracle key: run `python3 attest.py keygen` first")
    try:
        data = _read_json_bounded(
            KEY_FILE, secret=True, description="oracle key")
    except (OSError, ValueError) as exc:
        sys.exit(f"REFUSE TO SIGN: cannot read oracle key file "
                 f"{KEY_FILE}: {exc}")
    if not isinstance(data, dict) or set(data) != {"secret_hex"}:
        sys.exit("REFUSE TO SIGN: oracle key file is not exactly "
                 "the {\"secret_hex\": ...} object keygen writes")
    secret_hex = data["secret_hex"]
    if not isinstance(secret_hex, str) or len(secret_hex) != 64 \
            or any(c not in "0123456789abcdefABCDEF"
                   for c in secret_hex):
        sys.exit("REFUSE TO SIGN: oracle secret_hex is not 64 hex "
                 "digits (a 32-byte secret)")
    secret = bytes.fromhex(secret_hex)
    try:
        pubkey_from_secret(secret)
    except ValueError:
        sys.exit("REFUSE TO SIGN: oracle secret is out of "
                 "secp256k1 range")
    return secret


def _reject_json_constant(name):
    raise ValueError(f"non-finite JSON constant {name}")


def _finite_json_float(text):
    # parse_constant catches only the literal Infinity/NaN
    # tokens; a valid JSON number overflowing float (1e999)
    # parses to inf silently (premise check 2026-12-14). The
    # exchange parser in oracle.py already refuses it; the
    # file and sample loaders now match, so no inf can ride
    # into a key/event/attestation record or a sample row.
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number {text}")
    return value


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


# An honest key, event state, attestation, announcement or
# outcome file is ~1 KB of JSON. The cap is three orders of
# magnitude above that, so no honest file is refused, and a
# hostile or corrupted one cannot make the oracle read
# unbounded input into memory before refusing it (the same
# bound the SATD CLI applies to evidence files).
_MAX_JSON_BYTES = 1_000_000
# One sample row is ~200 bytes; the per-line cap is far above
# that, and the whole-file cap still holds ~200 days of
# per-minute samples. Past it the operator rebuilds with
# `bootstrap` instead of the signer reading without bound.
_MAX_SAMPLE_LINE_BYTES = 65_536
_MAX_SAMPLES_BYTES = 64_000_000


def _read_json_bounded(path, secret=False, description="secret"):
    """One JSON file, read strictly and boundedly (see
    `_read_json_bounded_checked`); returns only the data."""
    data, _info = _read_json_bounded_checked(
        path, secret=secret, description=description)
    return data


def _read_json_bounded_checked(path, secret=False,
                               description="secret"):
    """One JSON file, read strictly and boundedly.

    Premise check 2026-12-14: every oracle loader used plain
    `json.load` on the open file, so a deeply nested document
    crashed with RecursionError (not a ValueError, so it
    escaped the refusal handlers as a traceback -- reproduced
    on `verify`), an arbitrarily large file was read whole
    into memory before any check ran, and the secret files
    (oracle key, event nonce state) were followed through
    symlinks and accepted world-readable. With `secret=True`
    the file is a durable store: its parent/ancestor directory
    chain must be safe, and the name is classified via lstat
    before opening (symlink, non-regular, foreign-owned, or
    hard-linked refuses), then read only from the checked
    descriptor (`O_NOFOLLOW`, fstat ownership/hard-link/mode
    re-checked, inode compared with the classifying lstat, no
    group/other permission bits) -- exactly how
    `keygen`/`announce` write it; anything else refuses before
    a byte of secret is parsed. Returns (data, lstat result)
    for a secret store, (data, None) for a public file, so a
    later write can verify it still lands on the inode that
    was loaded. Raises OSError/ValueError with an
    operator-readable reason; callers turn it into their
    REFUSE/INVALID line."""
    flags = os.O_RDONLY
    checked = None
    if secret:
        _check_directory_chain(
            os.path.dirname(os.path.abspath(path)), description)
        checked = _classify_store_file(path, description)
        if checked is None:
            raise FileNotFoundError(
                f"no such {description} file: {path}")
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        if secret:
            if (info.st_dev, info.st_ino) != (
                    checked.st_dev, checked.st_ino):
                raise _StoreRefusal(
                    f"{description} file {path} changed while "
                    "it was being checked; refusing -- retry "
                    "once the directory is quiet")
            _refuse_foreign_owned(info, path, description)
            _refuse_hard_linked(info, path, description)
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError(
                    f"secret file mode "
                    f"{stat.S_IMODE(info.st_mode):04o} grants "
                    f"group/other access; chmod 600 it first")
        chunks = []
        remaining = _MAX_JSON_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > _MAX_JSON_BYTES:
        raise ValueError(
            f"file exceeds {_MAX_JSON_BYTES} bytes; "
            f"refusing to read it")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    return data, checked

def _load_json_file(path, what):
    """A public attestation/announcement file, strictly.

    Premise check 2026-12-13: `verify` and `verify-outcome` used a
    plain json.load, so a file carrying the attested price (or the
    announcement nonce) twice verified at whichever value came
    last -- the file a reader inspected was not necessarily the
    file that verified -- and a malformed file crashed with a
    traceback instead of an INVALID verdict. Premise check
    2026-12-14: the read is also bounded and deep nesting
    refuses cleanly (see `_read_json_bounded`)."""
    try:
        return _read_json_bounded(path)
    except (OSError, ValueError) as exc:
        print(f"INVALID: cannot read {what} file {path}: {exc}")
        sys.exit(1)


def _row_present_sources(row, lineno, price):
    """The set of sources present for one sample row, or refused.

    Premise check 2026-12-14: the attestation signed a hardcoded
    source list (coinbase/kraken/bitstamp) whatever the samples
    actually came from — rows with no provenance at all, or from a
    single source, signed as "3 of 4 present" (spec section 5.3).
    Provenance is now part of the signing input. A live `sample`
    row records the kept sources' prices under `sources` and the
    discarded names under `discarded` (present = kept + discarded:
    a discarded source was present, it just did not survive the
    1% rule). A `bootstrap` row records the present names as a
    list under `sources`, with `discarded` a subset. Anything
    else — missing, unknown, duplicated, or fewer than
    MIN_SOURCES present — refuses: re-run `bootstrap` or `sample`
    to rebuild the file with provenance; never invent it."""
    def refuse(why):
        sys.exit(f"REFUSE TO SIGN: {SAMPLES_FILE} line {lineno}: {why}")

    discarded = row.get("discarded", [])
    if not isinstance(discarded, list) or not all(
            isinstance(s, str) for s in discarded) \
            or len(set(discarded)) != len(discarded) \
            or any(s not in oracle.SOURCES for s in discarded):
        refuse(f"discarded {discarded!r} is not a list of distinct "
               "known source names")
    if "fallback" in row and not isinstance(row["fallback"], bool):
        refuse(f"fallback {row['fallback']!r} is not a boolean")
    sources = row.get("sources")
    if isinstance(sources, dict):
        # Live sample row: kept source -> its spot price.
        for name, value in sources.items():
            if name not in oracle.SOURCES:
                refuse(f"unknown source {name!r} in sources")
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                refuse(f"sources[{name!r}] {value!r} is not a finite "
                       "positive USD price")
        if set(discarded) & set(sources):
            refuse("a source is both kept and discarded")
        present = set(sources) | set(discarded)
    elif isinstance(sources, list):
        # Bootstrap row: the names present that minute.
        if not all(isinstance(s, str) for s in sources) \
                or len(set(sources)) != len(sources) \
                or any(s not in oracle.SOURCES for s in sources):
            refuse(f"sources {sources!r} is not a list of distinct "
                   "known source names")
        if not set(discarded) <= set(sources):
            refuse("discarded is not a subset of sources")
        present = set(sources)
    else:
        refuse("sample row carries no source provenance (sources); "
               "rebuild samples.jsonl with `bootstrap` or `sample`")
    if len(present) < oracle.MIN_SOURCES:
        refuse(f"only {len(present)} source(s) present "
               f"{sorted(present)}, need at least "
               f"{oracle.MIN_SOURCES} of {len(oracle.SOURCES)}")
    # Premise check 2026-12-14: provenance shape was judged but
    # never its arithmetic -- a live row whose every recorded
    # source price was $90,000 with median_usd $50,000 loaded,
    # and the signer would attest a $50,000 TWAP (inside the
    # vault range, so no downstream gate catches it) from
    # evidence that contradicts it (reproduced: a bad merge or
    # column mix-up signs a near-floor CET instead of the at-P0
    # step). The writers produce exactly one shape per row, so
    # the loader re-derives it: fallback means the discard
    # emptied the kept set, which needs all four sources present
    # (with three, the median source is within tolerance of
    # itself and always survives); otherwise the kept set is
    # non-empty and, on a live row, median_usd is the median of
    # the kept prices recorded in the same row -- exact float
    # equality, since the writer stores the computed float
    # through a JSON round-trip. Kept prices also all survived
    # the 1% discard against the all-source median, so their
    # spread cannot exceed 1.01/0.99. A fallback row's median
    # stays unverifiable (discarded prices are not recorded)
    # and a bootstrap row records names only; those are format
    # limits, not internal contradictions.
    kept = set(sources) if isinstance(sources, dict) \
        else present - set(discarded)
    if row.get("fallback", False):
        if kept or len(present) != len(oracle.SOURCES):
            refuse("fallback row must record all "
                   f"{len(oracle.SOURCES)} sources present with "
                   "none kept; the discard can only empty the "
                   "kept set when four sources are present")
    else:
        if not kept:
            refuse("non-fallback row keeps no source; the "
                   "median of an empty kept set is not a price")
        if isinstance(sources, dict):
            kept_prices = [float(v) for v in sources.values()]
            recomputed = statistics.median(kept_prices)
            if recomputed != float(price):
                refuse(f"median_usd {price!r} is not the median "
                       f"{recomputed!r} of the kept source "
                       "prices recorded in the same row")
            spread_cap = min(kept_prices) \
                * ((1 + oracle.DISCARD_TOL)
                   / (1 - oracle.DISCARD_TOL)) * (1 + 1e-12)
            if max(kept_prices) > spread_cap:
                refuse("kept source prices spread wider than "
                       "the 1% discard rule allows survivors "
                       "to spread")
    return frozenset(present)


def _window_sources(rows, start, end):
    """Sources present in EVERY sample of the TWAP window.

    The signed `sources` list is this intersection, never a
    hardcoded list: a source missing for part of the hour was not
    present for the attested window. If the intersection drops
    below the spec's 3-of-4 rule, signing refuses even though each
    minute individually had 3 — the attestation could not honestly
    name 3 sources for the whole window."""
    in_window = [present for ts, _price, present in rows
                 if start <= ts <= end]
    if not in_window:
        sys.exit("REFUSE TO SIGN: no samples in the TWAP window")
    common = set(in_window[0])
    for present in in_window[1:]:
        common &= present
    if len(common) < oracle.MIN_SOURCES:
        sys.exit(
            f"REFUSE TO SIGN: only {sorted(common)} present in every "
            f"sample of the window, need at least "
            f"{oracle.MIN_SOURCES} of {len(oracle.SOURCES)} for the "
            "whole hour (spec section 5.3)")
    return sorted(common)


def _load_samples():
    return [(ts, price) for ts, price, _present
            in _load_samples_with_sources()]


def _load_samples_with_sources():
    rows, _info = _load_samples_checked()
    return rows


def _load_samples_checked():
    """Samples from samples.jsonl, exactly as written or refused.

    Premise check 2026-12-13: the loader coerced whatever it read
    — `int()` turned a bool timestamp into 1 and truncated a
    float one, `float()` accepted a string price, the JSON
    parser accepted NaN and kept the last of duplicated keys,
    and a repeated timestamp carried two prices into the TWAP
    (one appended row moved a flat $90,000 hour to $90,750).
    A signing input is never coerced: each row is one JSON
    object with an integer `ts` and a finite positive numeric
    `median_usd`, and no timestamp repeats. Premise check
    2026-12-14: each row must also carry its source provenance
    (see `_row_present_sources`); returns (ts, price, present)
    triples so the signed source list can be derived from the
    window instead of hardcoded.

    Premise check 2026-12-14: the read was unbounded and
    text-mode, so invalid UTF-8 raised UnicodeDecodeError
    during iteration and a deeply nested row raised
    RecursionError — both tracebacks, not refusals (both
    reproduced). Rows are now read as bounded binary lines
    (per-line and whole-file caps), decoded strictly, and
    every parse failure refuses with its line number.

    The file is a durable store (2026-12-16): a dangling
    symlink at the samples path is a planted alias name, not
    "no samples yet", and a hard-linked, symlinked,
    non-regular, or foreign-owned samples file, or an unsafe
    parent/ancestor directory chain, refuses before a row is
    read -- the rows are read only from the checked descriptor
    (O_NOFOLLOW, fstat, inode compared with the classifying
    lstat). Returns (rows, lstat result), the lstat being None
    when no samples file exists yet, so the append that
    follows a load can verify it lands on the inode that was
    judged."""
    samples = []
    seen = set()
    checked = None
    if os.path.lexists(SAMPLES_FILE):
        try:
            _check_directory_chain(
                os.path.dirname(os.path.abspath(SAMPLES_FILE)),
                "samples")
            checked = _classify_store_file(SAMPLES_FILE, "samples")
        except _StoreRefusal as exc:
            sys.exit(f"REFUSE TO SIGN: {exc}")
        if checked is None:
            # Vanished between lexists and lstat: no samples.
            return [], None
        try:
            fd = os.open(SAMPLES_FILE, os.O_RDONLY
                         | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            sys.exit(f"REFUSE TO SIGN: cannot open "
                     f"{SAMPLES_FILE}: {exc}")
        info = os.fstat(fd)
        try:
            if not stat.S_ISREG(info.st_mode) or (
                    (info.st_dev, info.st_ino)
                    != (checked.st_dev, checked.st_ino)):
                sys.exit(
                    f"REFUSE TO SIGN: samples file "
                    f"{SAMPLES_FILE} changed while it was being "
                    "checked; refusing -- retry once the "
                    "directory is quiet")
            _refuse_foreign_owned(info, SAMPLES_FILE, "samples")
            _refuse_hard_linked(info, SAMPLES_FILE, "samples")
        except _StoreRefusal as exc:
            os.close(fd)
            sys.exit(f"REFUSE TO SIGN: {exc}")
        total = 0
        with os.fdopen(fd, "rb") as f:
            lineno = 0
            while True:
                raw_line = f.readline(_MAX_SAMPLE_LINE_BYTES + 2)
                if not raw_line:
                    break
                lineno += 1
                total += len(raw_line)
                if len(raw_line) > _MAX_SAMPLE_LINE_BYTES + 1:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: row exceeds "
                        f"{_MAX_SAMPLE_LINE_BYTES} bytes")
                if total > _MAX_SAMPLES_BYTES:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} exceeds "
                        f"{_MAX_SAMPLES_BYTES} bytes; rebuild it "
                        f"with `bootstrap`")
                try:
                    line = raw_line.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: not valid UTF-8 ({exc})")
                if not line:
                    continue
                try:
                    row = json.loads(
                        line,
                        object_pairs_hook=_strict_json_object,
                        parse_constant=_reject_json_constant,
                        parse_float=_finite_json_float)
                except RecursionError:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: JSON nesting too deep")
                except ValueError as exc:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: {exc}")
                if not isinstance(row, dict):
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: sample row is not a JSON object")
                ts = row.get("ts")
                price = row.get("median_usd")
                if isinstance(ts, bool) or not isinstance(ts, int) \
                        or ts < 0:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: ts {ts!r} is not a non-negative "
                        "integer timestamp")
                if isinstance(price, bool) \
                        or not isinstance(price, (int, float)) \
                        or not math.isfinite(price) or price <= 0:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: median_usd {price!r} is not a "
                        "finite positive USD price")
                if ts in seen:
                    sys.exit(
                        f"REFUSE TO SIGN: {SAMPLES_FILE} line "
                        f"{lineno}: duplicate sample timestamp {ts}")
                seen.add(ts)
                samples.append(
                    (ts, float(price), _row_present_sources(row, lineno, price)))
    return sorted(samples), checked


def cmd_keygen(_args):
    # Premise check 2026-12-13: the runbooks say keygen runs once,
    # but nothing enforced it — a second run silently replaced the
    # oracle key, orphaning every vault that pinned the old key
    # and every announcement made under it (their CETs can then
    # never adapt; collateral waits for the refund locktime).
    # Like `announce`, keygen refuses when its record exists, even
    # a malformed one: destroying a key file is an operator
    # decision made by hand, never a side effect of a re-run.
    if os.path.lexists(KEY_FILE):
        sys.exit(
            "REFUSE TO GENERATE: an oracle key already exists at "
            f"{KEY_FILE}. Vaults pin this key and announcements "
            "are made under it; replacing it would orphan their "
            "pre-signed CETs. Move the file aside by hand only if "
            "no vault or announcement depends on it.")
    # Draw until in range and derive the public key BEFORE
    # writing, so the file can never hold an unusable secret.
    while True:
        secret = os.urandom(32)
        try:
            pub = pubkey_from_secret(secret)
            break
        except ValueError:
            continue
    key_dir = os.path.dirname(KEY_FILE)
    # The key directory chain is checked before anything is
    # created in it (2026-12-16): generating a signing key
    # under a group/other-writable non-sticky or foreign-owned
    # tree would let another local user substitute the key
    # file despite its mode 0600.
    try:
        _ensure_store_directory(key_dir, "oracle key")
        if _classify_store_file(KEY_FILE, "oracle key") \
                is not None:
            sys.exit(
                "REFUSE TO GENERATE: an oracle key already "
                f"exists at {KEY_FILE} (created concurrently); "
                "it was not overwritten.")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO GENERATE: {exc}")
    try:
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     0o600)
    except FileExistsError:
        sys.exit(
            "REFUSE TO GENERATE: an oracle key already exists at "
            f"{KEY_FILE} (created concurrently); it was not "
            "overwritten.")
    except OSError as exc:
        sys.exit(f"REFUSE TO GENERATE: cannot create oracle "
                 f"key file {KEY_FILE}: {exc}")
    created = os.fstat(fd)
    try:
        _refuse_foreign_owned(created, KEY_FILE, "oracle key")
        _refuse_hard_linked(created, KEY_FILE, "oracle key")
    except _StoreRefusal as exc:
        os.close(fd)
        sys.exit(f"REFUSE TO GENERATE: {exc}")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"secret_hex": secret.hex()}, f)
            f.flush()
            os.fsync(f.fileno())
    except OSError as exc:
        # Never leave a partial key file behind to block keygen
        # forever; the file we just created exclusively is ours
        # -- but only unlink it while the name still names the
        # inode we created.
        try:
            named = os.lstat(KEY_FILE)
            if (named.st_dev, named.st_ino) == (
                    created.st_dev, created.st_ino):
                os.unlink(KEY_FILE)
        except OSError:
            pass
        sys.exit(f"cannot write oracle key file {KEY_FILE}: {exc}")
    # The name must still name the inode just written, under
    # exactly one name, before the public key is announced: a
    # key file aliased or replaced during generation is not
    # the identity vaults should pin.
    try:
        _check_directory_chain(key_dir, "oracle key")
        named = _classify_store_file(KEY_FILE, "oracle key")
        if named is None or (named.st_dev, named.st_ino) != (
                created.st_dev, created.st_ino):
            raise _StoreRefusal(
                f"oracle key file {KEY_FILE} was replaced "
                "while it was being generated; refusing to "
                "announce a public key for it -- inspect the "
                "file by hand before relying on it")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO GENERATE: {exc}")
    dir_fd = os.open(key_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    print(f"oracle public key: {pub.hex()}")
    print(f"oracle_set_id:     {oracle.oracle_set_id(pub).hex()}")
    print(f"secret stored at {KEY_FILE} (mode 0600, outside the repo; test key only)")


@contextlib.contextmanager
def _samples_lock(action="SAMPLE"):
    """Exclusive lock over the samples file's check-and-write.

    Premise check 2026-12-14: the freshness gate in `cmd_sample`
    refused a duplicate timestamp only sequentially. Two `sample`
    processes started together (cron plus a manual run) both
    loaded the same last row, both passed the gate, and both
    appended at the same `now` -- after which the loader refused
    the file forever (reproduced: two rows at one ts, every later
    signing refused until a hand edit). A `bootstrap` replacing
    the file between a `sample`'s check and its append strands
    the append the same way. So both writers hold an advisory
    `flock` on `<samples>.lock` beside the samples file across
    check-and-write (the network fetch stays outside; the lock
    is held for milliseconds), and the signing readers hold it
    across their load so they never read a half-appended row.
    The lock file is created 0600, never followed through a
    symlink, and never unlinked (unlinking would let a waiter
    and a newcomer hold locks on different inodes); an empty
    `samples.jsonl.lock` beside the samples is expected.
    Without `fcntl` (non-POSIX) writing refuses rather than
    running unlocked.

    The store/lock aliasing resistance (2026-12-16, see the
    helpers above) is applied by `_store_lock` before the lock
    file is created or opened and again once it is held: a
    hard-linked or symlinked samples file (an alias whose lock
    name differs), a foreign-owned or hard-linked lock squat,
    and a group/other-writable non-sticky or foreign-owned
    parent/ancestor directory all refuse with nothing created.
    Yields the held lock descriptor for write re-verification.
    """
    if fcntl is None:
        sys.exit(f"REFUSE TO {action}: no fcntl on this "
                 "platform, so the samples lock cannot be "
                 "held; run the oracle on a POSIX machine")
    try:
        with _store_lock(SAMPLES_FILE, SAMPLES_FILE + ".lock",
                         "samples") as lock_fd:
            yield lock_fd
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO {action}: {exc}")


def _append_sample(row, lock_fd=None, expected=None):
    """Append one sample row, never through a planted alias.

    Premise check 2026-12-14: `sample` appended with a plain
    open("a") and `bootstrap` rewrote with a plain open("w"), so a
    symlink planted at samples.jsonl was followed -- bootstrap
    truncated the link's target outright and sample appended a
    JSON row into it (both reproduced), the same planted-path
    failure the ledger-save and evidence-file gates closed for
    their files. The samples are the TWAP evidence the signed
    source list is derived from, so they get the same treatment:
    append refuses a symlink (O_NOFOLLOW) instead of writing
    through it, and the row is fsynced before the command reports
    success, so a crash cannot silently lose a sample the
    operator believes was recorded.

    Aliasing resistance (2026-12-16): inside the samples lock
    the directory chain, the held lock inode, and the samples
    file are re-verified against the inode the load checked
    (`expected`, None when no file existed at load) before the
    append opens, the descriptor actually appended to is
    ownership/hard-link-checked via fstat with its inode
    compared, and chain/held-lock/name are re-verified again
    before the write, so a hard link, symlink, foreign owner,
    writable directory, or replaced lock appearing mid-command
    refuses byte-identically instead of appending unexcluded
    or through an alias.
    """
    line = (json.dumps(row, allow_nan=False) + "\n").encode()
    directory = os.path.dirname(os.path.abspath(SAMPLES_FILE))
    lock_path = SAMPLES_FILE + ".lock"
    try:
        _check_directory_chain(directory, "samples")
        if lock_fd is not None:
            _check_held_lock(lock_fd, lock_path, "samples")
        before = _verify_store_unchanged(
            SAMPLES_FILE, "samples", expected) \
            if lock_fd is not None else \
            _classify_store_file(SAMPLES_FILE, "samples")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO SAMPLE: {exc}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(SAMPLES_FILE, flags, 0o644)
    except OSError as exc:
        sys.exit(f"REFUSE TO SAMPLE: cannot append to "
                 f"{SAMPLES_FILE}: {exc} (a symlink there is "
                 f"refused, never followed)")
    try:
        info = os.fstat(fd)
        try:
            if not stat.S_ISREG(info.st_mode) or (
                    before is not None
                    and (info.st_dev, info.st_ino)
                    != (before.st_dev, before.st_ino)):
                raise _StoreRefusal(
                    f"samples file {SAMPLES_FILE} changed "
                    "while it was being checked; refusing -- "
                    "retry once the directory is quiet")
            _refuse_foreign_owned(info, SAMPLES_FILE, "samples")
            _refuse_hard_linked(info, SAMPLES_FILE, "samples")
            _check_directory_chain(directory, "samples")
            if lock_fd is not None:
                _check_held_lock(lock_fd, lock_path, "samples")
            named = _classify_store_file(SAMPLES_FILE, "samples")
            if named is None or (named.st_dev, named.st_ino) != (
                    info.st_dev, info.st_ino):
                raise _StoreRefusal(
                    f"samples file {SAMPLES_FILE} no longer "
                    "names the inode being appended to; "
                    "refusing -- retry once the directory is "
                    "quiet")
        except _StoreRefusal as exc:
            sys.exit(f"REFUSE TO SAMPLE: {exc}")
        if os.write(fd, line) != len(line):
            sys.exit(f"REFUSE TO SAMPLE: short write to "
                     f"{SAMPLES_FILE}")
        os.fsync(fd)
    except OSError as exc:
        sys.exit(f"REFUSE TO SAMPLE: cannot append to "
                 f"{SAMPLES_FILE}: {exc}")
    finally:
        os.close(fd)


def _replace_samples(rows, lock_fd=None):
    """Replace the samples file atomically, never through a link.

    The bootstrap half of the premise check above: the old plain
    open("w") truncated whatever samples.jsonl pointed at, and a
    crash mid-rewrite destroyed the previous samples -- the only
    TWAP evidence on disk -- leaving a partial file. Rows are
    serialized before anything is touched (a non-finite price
    refuses with the old file intact), written to an exclusive
    temp file in the same directory (existing mode preserved,
    0644 for a new file), fsynced, then renamed over the samples
    path, and the directory is fsynced after.

    Aliasing resistance (2026-12-16): a symlinked, hard-linked,
    non-regular, or foreign-owned samples name now refuses
    outright instead of the rename replacing the link itself --
    an alias name carries a different lock, so replacing it
    would fork the samples evidence; the operator removes the
    alias by hand. Inside the samples lock the directory
    chain, the held lock inode, and the samples inode are
    re-verified before the temp write and again before the
    rename, so tampering appearing mid-bootstrap refuses
    byte-identically with the temp file removed.
    """
    payload = "".join(json.dumps(row, allow_nan=False) + "\n"
                      for row in rows)
    directory = os.path.dirname(os.path.abspath(SAMPLES_FILE))
    lock_path = SAMPLES_FILE + ".lock"
    try:
        _check_directory_chain(directory, "samples")
        if lock_fd is not None:
            _check_held_lock(lock_fd, lock_path, "samples")
        before = _check_existing_store_file(
            SAMPLES_FILE, "samples")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO BOOTSTRAP: {exc}")
    mode = stat.S_IMODE(before.st_mode) if before is not None \
        else 0o644
    fd, tmp = tempfile.mkstemp(
        dir=directory,
        prefix=os.path.basename(SAMPLES_FILE) + ".",
        suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        # Re-check immediately before the rename: a directory
        # made writable, a lock unlinked or replaced, or a
        # symlink/hard link/foreign owner swapped in after the
        # checks above must still be refused byte-identically
        # (the temp file is removed by the handler below),
        # never renamed over.
        try:
            _check_directory_chain(directory, "samples")
            if lock_fd is not None:
                _check_held_lock(lock_fd, lock_path, "samples")
            _verify_store_unchanged(
                SAMPLES_FILE, "samples", before)
        except _StoreRefusal as exc:
            sys.exit(f"REFUSE TO BOOTSTRAP: {exc}")
        os.replace(tmp, SAMPLES_FILE)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def cmd_sample(_args):
    prices, errors = oracle.fetch_spot_all()
    for source, err in errors.items():
        print(f"  source {source} missing: {err}")
    if len(prices) < oracle.MIN_SOURCES:
        sys.exit(f"only {len(prices)} sources answered, need at least 3")
    try:
        price, kept, discarded, fallback = oracle.attested_median(prices)
    except oracle.SourceDisagreementError as exc:
        sys.exit(f"REFUSE TO SAMPLE: {exc} (fail closed, AUD-15)")
    # The writer must not poison its own evidence file (premise
    # check 2026-12-14): two `sample` runs inside one second (cron
    # plus a manual run) appended two rows at the same ts, and the
    # loader then refused every signing until a hand edit; a row
    # already at or after `now` (duplicate, or a future-dated row
    # from a clock step) refuses the append instead. Appending onto
    # a file the loader already refuses is refused too -- rebuild
    # it with `bootstrap`, never pile new evidence on bad rows.
    # The check and the append are one locked sequence: unlocked,
    # two concurrent runs both passed the check before either
    # appended and poisoned the file anyway (reproduced).
    with _samples_lock() as lock_fd:
        now = int(time.time())
        try:
            existing, checked = _load_samples_checked()
        except SystemExit as exc:
            sys.exit(f"REFUSE TO SAMPLE: existing {SAMPLES_FILE} is "
                     f"not signable ({exc}); rebuild it with "
                     f"`bootstrap` first")
        if existing and existing[-1][0] >= now:
            sys.exit(f"REFUSE TO SAMPLE: {SAMPLES_FILE} already holds "
                     f"a sample at ts={existing[-1][0]}, not before "
                     f"now={now}; one timestamp carries exactly one "
                     f"median price")
        row = {
            "ts": now,
            "median_usd": price,
            "sources": {s: prices[s] for s in kept},
            "discarded": discarded,
            "fallback": fallback,
        }
        _append_sample(row, lock_fd=lock_fd, expected=checked)
    print(f"sample ts={now} median=${price:,.2f} kept={kept} "
          f"discarded={discarded} fallback={fallback}")


def cmd_bootstrap(args):
    # Fetch extra history: candle feeds rarely line up at the edges
    # (one source lags a few minutes), so the service takes the latest
    # fully covered 60-minute window instead of assuming the newest
    # candle completes the hour.
    samples, evidence = oracle.fetch_minute_medians(args.minutes + 30)
    found = oracle.latest_full_window(samples)
    if found is None:
        sys.exit(f"no fully covered 60-minute window in {len(samples)} medians")
    start, end, window = found
    # A fully covered window is not necessarily a usable one
    # (premise check 2026-12-14): venues serving a stale or
    # future-dated candle payload produced a complete window a
    # day old, and bootstrap replaced good live samples with it
    # -- evidence destroyed for a window no attestation could
    # ever sign (the verifier's freshness bound is the same
    # 10 minutes, and a future twap_end refuses outright).
    # Refuse before touching the file, leaving samples intact.
    # The freshness judgement and the replace hold the samples
    # lock, so a concurrent `sample` cannot append onto the old
    # file between them and have its row silently replaced away
    # (or append a pre-replace timestamp after the new window).
    with _samples_lock(action="BOOTSTRAP") as lock_fd:
        now = int(time.time())
        if end > now or now - end > oracle.FRESHNESS_SECONDS:
            sys.exit(f"REFUSE TO BOOTSTRAP: latest fully covered "
                     f"window ends at {end}, {now - end}s from now; "
                     f"a signable window must end within "
                     f"{oracle.FRESHNESS_SECONDS}s and not in the "
                     f"future -- existing samples left intact")
        by_ts = {e["ts"]: e for e in evidence
                 if not e.get("skipped")}
        rows = []
        for ts, price in window:
            # Provenance travels with the row (premise check
            # 2026-12-14): the signed source list is derived from
            # these, so a bootstrap row must say which sources were
            # actually present that minute, and which the discard
            # rule dropped.
            minute = by_ts[ts]
            rows.append({"ts": ts, "median_usd": price,
                         "source": "candle-bootstrap",
                         "sources": minute["sources"],
                         "discarded": minute["discarded"],
                         "fallback": minute["fallback"]})
        _replace_samples(rows, lock_fd=lock_fd)
    skipped = [e for e in evidence if e.get("skipped")]
    print(f"bootstrapped {len(window)} per-minute medians "
          f"({start}..{end}), {len(skipped)} minutes skipped in the fetch")
    print(f"first ${window[0][1]:,.2f} last ${window[-1][1]:,.2f}")
    print(f"wrote {SAMPLES_FILE}")


def cmd_attest(args):
    secret = _load_key()
    pub = pubkey_from_secret(secret)
    with _samples_lock(action="SIGN"):
        rows = _load_samples_with_sources()
    samples = [(ts, price) for ts, price, _present in rows]
    if not samples:
        sys.exit("no samples: run `sample` or `bootstrap` first")
    end = samples[-1][0]
    start = end - oracle.TWAP_WINDOW_SECONDS
    if samples[0][0] > start:
        sys.exit(f"samples start at {samples[0][0]}, window needs {start}")
    try:
        oracle.require_twap_density(samples, start, end)
    except ValueError as exc:
        sys.exit(f"REFUSE TO SIGN: {exc}")
    # The signed source list is derived from the samples, never
    # hardcoded (premise check 2026-12-14).
    window_sources = _window_sources(rows, start, end)
    twap_1h = oracle.twap(samples, start, end)
    twap_15m = oracle.twap(samples, end - 900, end)
    price_cents = oracle.round_to_cents(twap_1h)
    p0_cents = args.p0_cents
    # The floor is the CET grid's step-0 price, (p0 + 1) // 2, not
    # p0 // 2: at an odd-cent P0 the latter is a price no CET
    # settles and the default domain excluded it too, so the
    # signer produced settlement evidence nothing could book
    # (premise check 2026-12-14; oracle.vault_floor_cents).
    floor_cents = oracle.vault_floor_cents(p0_cents)
    if args.type == "default":
        # WP6: a default attestation must attest a gap price below the
        # floor; it authorizes the fund draw, never a CET (spec s.7).
        if not (0 < price_cents < floor_cents):
            sys.exit(
                f"REFUSE TO SIGN: default price ${price_cents / 100:,.2f} "
                f"is not below the vault floor ${floor_cents / 100:,.2f}"
            )
    elif not (floor_cents <= price_cents <= 2 * p0_cents):
        sys.exit(
            f"REFUSE TO SIGN: attested price ${price_cents / 100:,.2f} is outside "
            f"the vault range [${floor_cents / 100:,.2f}, ${p0_cents / 50:,.2f}]"
        )
    attestation = oracle.build_attestation(
        oracle_secret=secret,
        oracle_set_id_hex=oracle.oracle_set_id(pub).hex(),
        vault_id_hex=args.vault_id,
        attestation_type=args.type,
        price_cents=price_cents,
        twap_start=start,
        twap_end=end,
        sources=window_sources,
    )
    failures = oracle.verify_attestation(attestation, pub, p0_cents)
    if failures:
        sys.exit(f"self-verification FAILED: {failures}")
    # Circuit breaker, reading (b) hour-over-hour (RUNBOOK.md section 3).
    prev_start = start - oracle.TWAP_WINDOW_SECONDS
    breaker = None
    if samples[0][0] <= prev_start:
        prev_twap = oracle.twap(samples, prev_start, start)
        # Reading (a) is against the price at THIS window's start,
        # interpolated -- not samples[0], the oldest sample, which
        # this branch's condition places at least one full window
        # before the start (premise check 2026-12-14).
        breaker = oracle.breaker_reading(
            prev_twap, twap_1h, oracle.price_at(samples, start))
    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime(end))
    evidence = {
        "attestation": attestation,
        "oracle_pubkey": pub.hex(),
        "twap_1h_usd": twap_1h,
        "twap_15m_usd": twap_15m,
        "price_usd_cents": price_cents,
        "p0_usd_cents": p0_cents,
        "samples_used": len([s for s in samples if start <= s[0] <= end]),
        "sources_present_in_every_sample": window_sources,
        "window": {"start": start, "end": end},
        "breaker": breaker,
        "note": "15-minute TWAP is logged for the Phase 2 staleness "
                "decision (spec section 11.6 candidate (a)); it is not "
                "used for settlement in Phase 1.",
    }
    # Exclusive, never overwriting an earlier attestation that
    # shares the timestamp name (premise check 2026-12-14).
    path = _write_runs_json(f"attestation-{stamp}.json", evidence,
                            unique=True)
    print(f"attested TWAP (1h):  ${twap_1h:,.2f}")
    print(f"attested TWAP (15m): ${twap_15m:,.2f} (logged only, not for settlement)")
    print(f"price: ${price_cents / 100:,.2f}  vault P0: ${p0_cents / 100:,.2f}")
    print(f"breaker (hour-over-hour): {breaker}")
    print("self-verification: all four section 5.3 checks pass")
    if path is not None:
        print(f"wrote {path}")
    else:
        # The signed attestation itself must not be lost with
        # the evidence file.
        print("evidence file NOT written; the signed attestation:")
        print(json.dumps(attestation, indent=2, sort_keys=True))


def cmd_verify(args):
    data = _load_json_file(args.file, "attestation")
    # Same unwrap as the CLI loader: attest evidence nests the
    # attestation under "attestation", attest-outcome evidence
    # under "price_attestation" (null there is no attestation).
    if isinstance(data, dict):
        keys = [k for k in ("attestation", "price_attestation")
                if k in data]
        if len(keys) > 1:
            print("INVALID: evidence file carries both attestation "
                  "and price_attestation; ambiguous")
            sys.exit(1)
        attestation = data[keys[0]] if keys else data
    else:
        attestation = data
    try:
        pub = bytes.fromhex(args.oracle_pubkey)
    except ValueError:
        print("INVALID: --oracle-pubkey is not hex")
        sys.exit(1)
    failures = oracle.verify_attestation(attestation, pub, args.p0_cents)
    if failures:
        print("INVALID:")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(1)
    print("VALID: all four section 5.3 checks pass")


def _event_path(vault_id_hex):
    if len(vault_id_hex) != 64:
        sys.exit("vault-id must be 32-byte hex")
    try:
        bytes.fromhex(vault_id_hex)
    except ValueError:
        sys.exit("vault-id must be 32-byte hex")
    return os.path.join(EVENTS_DIR, f"{vault_id_hex.lower()}.json")


@contextlib.contextmanager
def _event_lock(vault_id_hex, action="SIGN"):
    """Exclusive per-event lock across load-sign-burn.

    Premise check 2026-12-14: the burn refused a second outcome
    only sequentially. Two `attest-outcome` processes started
    together (a double-run, cron plus manual) both loaded the
    announced state, both signed -- at different prices, two
    signatures under one nonce, which leaks the oracle secret
    -- and both burned and released (reproduced 30/30 concurrent
    pairs). The check-then-burn sequence is only sound under
    mutual exclusion, so announce and attest-outcome hold an
    advisory `flock` on `<vault-id>.lock` beside the event
    state for their whole run; the second process waits, then
    loads the burned state and re-releases the identical
    outcome or refuses. The lock file is created 0600, never
    followed through a symlink, and never unlinked (unlinking
    would let a waiter and a newcomer hold locks on different
    inodes); an empty `.lock` file beside each event is
    expected. Without `fcntl` (non-POSIX) signing refuses
    rather than running unlocked.

    The store/lock aliasing resistance (2026-12-16, see the
    helpers above) is applied before the lock file is created
    or opened and again once it is held: the events directory
    chain is checked before the directory is created or
    tightened, and a hard-linked or symlinked event state (an
    alias whose lock name differs -- the shape that would let
    a second writer sign under the same nonce, or keep an
    un-burned copy alive past the burn), a foreign-owned or
    hard-linked lock squat, and a group/other-writable
    non-sticky or foreign-owned parent/ancestor directory all
    refuse with nothing created, in particular no lock file for
    a refused alias. Yields the held lock descriptor for write
    re-verification.
    """
    if fcntl is None:
        sys.exit(f"REFUSE TO {action}: no fcntl on this "
                 "platform, so the per-event outcome lock "
                 "cannot be held; run the oracle on a POSIX "
                 "machine")
    lock_path = os.path.join(
        EVENTS_DIR, f"{vault_id_hex.lower()}.lock")
    try:
        _ensure_store_directory(EVENTS_DIR, "event state")
        with _store_lock(_event_path(vault_id_hex), lock_path,
                         "event state",
                         lock_description="event lock") as lock_fd:
            yield lock_fd
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO {action}: {exc}")


def _event_lock_path(path):
    """The per-event lock beside an event state path:
    `<vault-id>.json` -> `<vault-id>.lock`."""
    if path.endswith(".json"):
        return path[:-len(".json")] + ".lock"
    return path + ".lock"


def _write_event(path, state, exclusive=False, lock_fd=None,
                 expected=None, action="ATTEST"):
    """Persist one event state durably, mode 0600 from creation.

    The burn record is the only thing standing between one
    outcome attestation and a second one under the same nonce
    (which leaks the oracle secret), so it must survive a crash:
    the temp file is created 0600 (`mkstemp`, never briefly
    world-readable and never a pre-planted symlink), fsynced
    before it takes the event's name, and the directory is
    fsynced after. With `exclusive=True` (announce) the state
    takes its name via `os.link`, which refuses if the name
    already exists -- a racing or repeated announce can never
    overwrite a nonce secret CETs may already be signed under.
    The burn write replaces, atomically, the announced state.

    Aliasing resistance (2026-12-16): inside the per-event lock
    the directory chain, the held lock inode, and the event
    state are re-verified against the inode the load checked
    (`expected`; None for announce, where no state may exist)
    before the temp write and again before the link/rename, so
    a hard link, symlink, foreign owner, writable directory,
    or replaced/unlinked lock appearing mid-command refuses
    byte-identically with the temp file removed -- the burn
    never lands unexcluded, and never over a substitute state
    whose nonce was not the one signed under. After the
    link/rename and directory fsync the landed file is
    classified once more (exactly one name, this user); a
    refusal there leaves the durable state in place -- the safe
    direction, since re-running re-releases the recorded
    outcome or announcement once the operator clears the alias.
    """
    payload = json.dumps(state, indent=2, sort_keys=True,
                         allow_nan=False)
    directory = os.path.dirname(os.path.abspath(path))
    lock_path = _event_lock_path(path)

    def verify():
        try:
            _check_directory_chain(directory, "event state")
            if lock_fd is not None:
                _check_held_lock(lock_fd, lock_path, "event state",
                                 lock_description="event lock")
            _verify_store_unchanged(path, "event state", expected)
        except _StoreRefusal as exc:
            sys.exit(f"REFUSE TO {action}: {exc}")

    try:
        _ensure_store_directory(directory, "event state")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO {action}: {exc}")
    verify()
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".event-",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        verify()
        if exclusive:
            try:
                os.link(tmp, path)
            except FileExistsError:
                sys.exit(
                    "REFUSE TO ANNOUNCE: an event already exists for "
                    "this vault (created concurrently); it was not "
                    "overwritten.")
            # The state now has two names (temp + event); drop
            # the temp name before classifying the landed file,
            # so exactly one name remains.
            os.unlink(tmp)
            tmp = None
        else:
            os.replace(tmp, path)
            tmp = None
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        _check_directory_chain(directory, "event state")
        if lock_fd is not None:
            _check_held_lock(lock_fd, lock_path, "event state",
                             lock_description="event lock")
        if _classify_store_file(path, "event state") is None:
            raise _StoreRefusal(
                f"event state file {path} vanished after it "
                "was written; refusing")
    except _StoreRefusal as exc:
        sys.exit(f"REFUSE TO {action}: {exc}")


def _outcome_from_state(state):
    """The outcome attestation a burned state recorded, rebuilt
    from its public fields (announcement, price, P0, step,
    signature). The adaptation secret is the signature scalar,
    exactly as `oracle.attest_outcome` returns it."""
    announcement = state["announcement"]
    step = state["attested_cet_step"]
    p0_cents = state["attested_p0_usd_cents"]
    signature = state["attested_signature"]
    return {
        "version": oracle.ATTESTATION_VERSION,
        "vault_id": announcement["vault_id"],
        "oracle_pubkey": announcement["oracle_pubkey"],
        "nonce_point": announcement["nonce_point"],
        "attested_price_usd_cents":
            state["attested_price_usd_cents"],
        "p0_usd_cents": p0_cents,
        "cet_step": step,
        "price_bps": oracle.RANGE_MIN_BPS + step * oracle.CET_STEP_BPS,
        "grid_price_usd_cents":
            oracle.cet_grid_price_cents(p0_cents, step),
        "outcome_message": oracle.outcome_message(
            bytes.fromhex(announcement["vault_id"]), step).hex(),
        "signature": signature,
        "adaptation_secret": signature[64:],
    }


def _load_event(path, vault_id_hex, oracle_pub, action="ATTEST"):
    state, _info = _load_event_checked(
        path, vault_id_hex, oracle_pub, action=action)
    return state


def _load_event_checked(path, vault_id_hex, oracle_pub,
                        action="ATTEST"):
    """The event state, exactly as `announce`/the burn wrote it.

    Premise check 2026-12-13: the loader was a plain `json.load`
    and only `status` was read, so a hand-edited state carrying
    `"status": "attested"` first and `"status": "announced"`
    second loaded last-wins as announced — the burn was undone
    and a second outcome attested under the same nonce
    (reproduced end to end; two signatures under one nonce leak
    the oracle secret). Extra fields, a copied announcement for
    another vault, and a nonce secret that does not match the
    announced point likewise passed until self-verification
    happened to catch them, and malformed files crashed with a
    traceback. The burn record is a signing input: strict JSON
    (no duplicate keys, no non-finite constants), exactly the
    writer's fields for its status, the announcement bound to
    this vault and the loaded oracle key, and the nonce secret
    in range and deriving the announced nonce point. Any doubt
    refuses; the refusal never echoes the nonce secret.

    Premise check 2026-12-14: the burn record stored only the
    step and price, and the signature lived solely in the
    runs/ evidence file written after the burn — an evidence
    write failure (reproduced: runs/ replaced by a plain file)
    crashed with a traceback after the burn, the signature was
    never printed, and every retry refused as already
    attested, stranding the vault on its refund for want of a
    signature the oracle had already made. The burn now also
    records P0 and the released signature (public), and this
    loader re-verifies that recorded outcome in full (nearest
    step, message, BIP340 signature, s*G == T(m)) before any
    re-release, so a hand-edited signature refuses instead of
    adapting a different CET. A pre-2026-12-14 burn record
    (step + price only) still loads as burned — it can never
    sign again — but carries no signature to re-release.

    The state is a durable store (2026-12-16): the read is
    from the checked descriptor only (safe directory chain;
    symlink, non-regular, foreign-owned, or hard-linked state
    refuses -- a hard link would keep this announced state
    alive past the burn's atomic replace as an un-burned copy
    ready to roll back). Returns (state, lstat result) so the
    burn write can verify it lands on the inode that was
    loaded and judged."""
    def refuse(why):
        sys.exit(f"REFUSE TO {action}: {why}")

    try:
        # The state carries the nonce secret: bounded read
        # from the checked descriptor, never through a
        # symlink, never group/other-readable (premise checks
        # 2026-12-14 and 2026-12-16, `_read_json_bounded`).
        state, checked = _read_json_bounded_checked(
            path, secret=True, description="event state")
    except (OSError, ValueError) as exc:
        refuse(f"cannot read event state "
               f"{path}: {exc}")
    if not isinstance(state, dict):
        refuse("event state is not a JSON object")
    status = state.get("status")
    announced_fields = {"announcement", "nonce_secret_hex", "status"}
    # The current burn shape, plus the pre-2026-12-14 shape
    # (no recorded signature): both are burned, only the
    # current one can re-release its outcome.
    attested_fields = announced_fields | {
        "attested_cet_step", "attested_price_usd_cents",
        "attested_p0_usd_cents", "attested_signature"}
    legacy_attested_fields = announced_fields | {
        "attested_cet_step", "attested_price_usd_cents"}
    if status == "announced" and set(state) != announced_fields:
        refuse("announced event state is not "
                 "exactly the object announce writes")
    if status == "attested" and set(state) not in (
            attested_fields, legacy_attested_fields):
        refuse("attested event state is not "
                 "exactly the object the burn writes")
    if status not in ("announced", "attested"):
        refuse(f"event status {status!r} is "
                 "neither announced nor attested")
    announcement = state["announcement"]
    if not isinstance(announcement, dict) or set(announcement) != {
            "version", "vault_id", "oracle_pubkey", "nonce_point"}:
        refuse("announcement is not exactly "
                 "the object announce writes")
    version = announcement["version"]
    if isinstance(version, bool) \
            or version != oracle.ATTESTATION_VERSION:
        refuse("announcement version is not "
                 f"{oracle.ATTESTATION_VERSION}")
    if announcement["vault_id"] != vault_id_hex.lower():
        refuse("announcement is for a "
                 "different vault than the event file")
    if announcement["oracle_pubkey"] != oracle_pub.hex():
        refuse("announced oracle key does not "
                 "match the loaded oracle key")
    nonce_hex = state["nonce_secret_hex"]
    if not isinstance(nonce_hex, str) or len(nonce_hex) != 64 \
            or any(c not in "0123456789abcdef" for c in nonce_hex):
        refuse("nonce_secret_hex is not the "
                 "64 lowercase hex digits announce writes")
    try:
        nonce_point = pubkey_from_secret(bytes.fromhex(nonce_hex))
    except ValueError:
        refuse("nonce secret is out of "
                 "secp256k1 range")
    if nonce_point.hex() != announcement["nonce_point"]:
        refuse("nonce secret does not derive "
                 "the announced nonce point")
    # Premise check 2026-12-15: a state restored with the
    # oracle secret (or its negation) as the nonce secret
    # loaded clean, and attest-outcome would publish a scalar
    # anyone can divide back into the oracle secret (R == P).
    # Refuse before any burn or release, announced or attested.
    if nonce_point == oracle_pub:
        refuse("announced nonce point equals the oracle key; "
               "attesting under it would leak the oracle secret")
    if status == "attested":
        step = state["attested_cet_step"]
        price = state["attested_price_usd_cents"]
        if isinstance(step, bool) or not isinstance(step, int) \
                or not 0 <= step < oracle.CET_COUNT:
            refuse("attested_cet_step is not "
                     "a CET step")
        if isinstance(price, bool) or not isinstance(price, int) \
                or price <= 0:
            refuse("attested_price_usd_cents "
                     "is not a positive integer")
        if "attested_signature" in state:
            p0 = state["attested_p0_usd_cents"]
            if isinstance(p0, bool) or not isinstance(p0, int) \
                    or p0 <= 0:
                refuse("attested_p0_usd_cents "
                         "is not a positive integer")
            signature = state["attested_signature"]
            if not isinstance(signature, str) \
                    or len(signature) != 128 \
                    or any(c not in "0123456789abcdef"
                           for c in signature):
                refuse("attested_signature is not the 128 "
                         "lowercase hex digits the burn writes")
            # The recorded outcome must verify in full against
            # the announcement before it can be re-released: a
            # substituted signature/step/price/P0 refuses here,
            # never adapts a CET the oracle did not attest.
            failures = oracle.verify_outcome_attestation(
                _outcome_from_state(state), announcement, p0)
            if failures:
                refuse("recorded outcome does not verify: "
                       + "; ".join(failures))
    return state, checked


def _write_runs_json(filename, obj, unique=False):
    """Write one public evidence file under runs/, exclusively.

    Returns the path written, or None (with the reason printed
    as a WARNING) when the file could not be written. Evidence
    is public, but it is also the operator's copy of a
    signature: a plain open("w") followed a planted symlink
    and overwrote whatever it pointed at, and a same-second
    timestamp name silently replaced the previous evidence.
    Exclusive creation refuses both; with `unique=True` a
    taken timestamp name steps to `-2`, `-3`, ... instead of
    replacing the earlier file. Callers print the signature
    regardless of the outcome — after a burn, a failed
    evidence write must never be the reason the signature is
    lost (premise check 2026-12-14)."""
    stem, dot, ext = filename.rpartition(".")
    names = [filename]
    if unique:
        names += [f"{stem}-{n}{dot}{ext}" for n in range(2, 102)]
    try:
        os.makedirs(RUNS_DIR, exist_ok=True)
    except OSError as exc:
        print(f"WARNING: cannot create evidence directory "
              f"{RUNS_DIR}: {exc}")
        return None
    for name in names:
        path = os.path.join(RUNS_DIR, name)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o644)
        except FileExistsError:
            continue
        except OSError as exc:
            print(f"WARNING: cannot write evidence file {path}: {exc}")
            return None
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(obj, f, indent=2, sort_keys=True,
                          allow_nan=False)
                f.flush()
                os.fsync(f.fileno())
        except (OSError, ValueError) as exc:
            print(f"WARNING: cannot write evidence file {path}: {exc}")
            return None
        return path
    print(f"WARNING: evidence file {os.path.join(RUNS_DIR, filename)} "
          "already exists; it was not overwritten")
    return None


def cmd_announce(args):
    _event_path(args.vault_id)  # validate before locking
    with _event_lock(args.vault_id, action="ANNOUNCE") as lock_fd:
        _announce(args, lock_fd)


def _announce(args, lock_fd=None):
    secret = _load_key()
    path = _event_path(args.vault_id)
    vault_id = bytes.fromhex(args.vault_id)
    if os.path.lexists(path):
        # Recovery, never a second nonce (premise check
        # 2026-12-14): the recorded announcement is public, and
        # CETs may already be adaptor-signed under its R, so a
        # lost runs/announcement file must not strand the vault
        # — re-print the recorded announcement and rewrite its
        # file if missing. A malformed or dangling-symlink state
        # still refuses in the strict loader, untouched.
        state = _load_event(path, args.vault_id,
                            pubkey_from_secret(secret),
                            action="ANNOUNCE")
        announcement = state["announcement"]
        print(json.dumps(announcement, indent=2, sort_keys=True))
        print(f"event already exists for this vault "
              f"(status: {state['status']}); no new nonce was "
              "created — this is the recorded announcement")
        out = _write_runs_json(
            f"announcement-{args.vault_id.lower()}.json", announcement)
        if out is not None:
            print(f"announcement written to {out}")
        return
    while True:
        nonce_secret = os.urandom(32)
        try:
            announcement = oracle.announce_event(secret, vault_id, nonce_secret)
            break
        except ValueError:
            continue  # out-of-range nonce, or R == P; draw again
    # State first, announcement second: never publish an R whose
    # nonce secret was not durably stored. Exclusive: the state
    # file takes its name only if no event exists yet.
    _write_event(path, {
        "announcement": announcement,
        "nonce_secret_hex": nonce_secret.hex(),
        "status": "announced",
    }, exclusive=True, lock_fd=lock_fd, expected=None,
        action="ANNOUNCE")
    print(json.dumps(announcement, indent=2, sort_keys=True))
    print(f"nonce secret stored at {path} (mode 0600, outside the repo)")
    out = _write_runs_json(
        f"announcement-{args.vault_id.lower()}.json", announcement)
    if out is not None:
        print(f"announcement written to {out}")
    else:
        print("re-run `announce` to rewrite the announcement file; "
              "the recorded event above is unchanged")
    print("announce BEFORE funding; attest at most one outcome with it")


def _release_outcome(args, announcement, outcome, price_cents,
                     price_attestation, price_source, headline):
    """Print an outcome signature and write its evidence file.

    The signature is printed whether or not the evidence write
    succeeds: by the time this runs the event is burned, so
    losing the signature to a runs/ failure would strand the
    vault on its refund (premise check 2026-12-14). Re-running
    `attest-outcome` re-releases the identical recorded
    outcome and rewrites the evidence."""
    evidence = {
        "announcement": announcement,
        "outcome_attestation": outcome,
        "price_attestation": price_attestation,
        "price_source": price_source,
        "note": "The outcome signature scalar adapts exactly the "
                "cet_step CET; the oracle secret is not revealed. "
                "This event nonce is burned and must never attest again.",
    }
    stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime())
    out = _write_runs_json(
        f"outcome-{args.vault_id.lower()[:16]}-{stamp}.json",
        evidence, unique=True)
    print(f"attested price: ${price_cents / 100:,.2f} ({price_source})")
    print(f"CET step {outcome['cet_step']} "
          f"({outcome['price_bps']} bps, grid "
          f"${outcome['grid_price_usd_cents'] / 100:,.2f})")
    print(f"signature: {outcome['signature']}")
    print("self-verification: outcome adapts exactly this step (s*G == T(m))")
    if out is not None:
        print(f"{headline}; evidence written to {out}")
    else:
        print(f"{headline}; evidence file NOT written — the "
              "signature above is the release, and re-running "
              "`attest-outcome` re-releases this identical "
              "outcome and rewrites the evidence")


def cmd_attest_outcome(args):
    _event_path(args.vault_id)  # validate before locking
    with _event_lock(args.vault_id, action="ATTEST") as lock_fd:
        _attest_outcome(args, lock_fd)


def _attest_outcome(args, lock_fd=None):
    secret = _load_key()
    path = _event_path(args.vault_id)
    vault_id = bytes.fromhex(args.vault_id)
    if not os.path.lexists(path):
        sys.exit("no announced event for this vault: run `announce` first")
    state, checked = _load_event_checked(
        path, args.vault_id, pubkey_from_secret(secret))
    if state["status"] != "announced":
        # Burned: never a second outcome (that leaks the oracle
        # secret), but the identical recorded outcome can be
        # re-released — recovery for a lost evidence file, not
        # a new attestation. The loader has already re-verified
        # the recorded signature in full.
        if "attested_signature" not in state:
            sys.exit(
                "REFUSE TO ATTEST: this event was already attested "
                "and its burn record predates recorded signatures, "
                "so there is no outcome to re-release. A second "
                "outcome under one nonce leaks the oracle secret.")
        if args.p0_cents != state["attested_p0_usd_cents"]:
            sys.exit(
                "REFUSE TO ATTEST: this event was already attested "
                f"at P0 {state['attested_p0_usd_cents']} cents, not "
                f"{args.p0_cents}; a second outcome under one nonce "
                "leaks the oracle secret.")
        if args.price_cents is not None and args.price_cents != \
                state["attested_price_usd_cents"]:
            sys.exit(
                "REFUSE TO ATTEST: this event was already attested "
                f"at {state['attested_price_usd_cents']} cents, not "
                f"{args.price_cents}; a second outcome under one "
                "nonce leaks the oracle secret.")
        outcome = _outcome_from_state(state)
        _release_outcome(
            args, state["announcement"], outcome,
            state["attested_price_usd_cents"], None,
            "re-released identical recorded outcome "
            "(no new signature; price evidence is in the "
            "original evidence file)",
            "event already burned; identical outcome re-released")
        return
    announcement = state["announcement"]
    price_attestation = None
    if args.price_cents is not None:
        price_cents = args.price_cents
        price_source = "crafted-rehearsal (no TWAP evidence; WP5/WP6 drills only)"
    else:
        with _samples_lock(action="ATTEST"):
            rows = _load_samples_with_sources()
        samples = [(ts, price) for ts, price, _present in rows]
        if not samples:
            sys.exit("no samples: run `sample` or `bootstrap` first")
        end = samples[-1][0]
        start = end - oracle.TWAP_WINDOW_SECONDS
        if samples[0][0] > start:
            sys.exit(f"samples start at {samples[0][0]}, window needs {start}")
        try:
            oracle.require_twap_density(samples, start, end)
        except ValueError as exc:
            sys.exit(f"REFUSE TO ATTEST: {exc}")
        # Derived from the samples, never hardcoded (2026-12-14).
        window_sources = _window_sources(rows, start, end)
        twap_1h = oracle.twap(samples, start, end)
        price_cents = oracle.round_to_cents(twap_1h)
        price_source = "1-hour TWAP from samples.jsonl"
        price_attestation = oracle.build_attestation(
            oracle_secret=secret,
            oracle_set_id_hex=oracle.oracle_set_id(
                pubkey_from_secret(secret)).hex(),
            vault_id_hex=args.vault_id.lower(),
            attestation_type="settlement",
            price_cents=price_cents,
            twap_start=start,
            twap_end=end,
            sources=window_sources,
        )
        failures = oracle.verify_attestation(
            price_attestation, pubkey_from_secret(secret), args.p0_cents)
        if failures:
            sys.exit(f"price attestation self-verification FAILED: {failures}")
    try:
        outcome = oracle.attest_outcome(
            oracle_secret=secret,
            nonce_secret=bytes.fromhex(state["nonce_secret_hex"]),
            vault_id_bytes=vault_id,
            price_cents=price_cents,
            p0_cents=args.p0_cents,
        )
    except ValueError as exc:
        sys.exit(f"REFUSE TO ATTEST: {exc}")
    failures = oracle.verify_outcome_attestation(
        outcome, announcement, args.p0_cents)
    if failures:
        sys.exit(f"outcome self-verification FAILED: {failures}")
    # Burn the event BEFORE releasing the signature, recording
    # the signature itself (public) in the burn. The alternative
    # (release first, record later) risks a second outcome under
    # one nonce, which leaks the oracle secret; that failure is
    # unrecoverable. Recording the signature in the burn makes
    # the release recoverable — a crash or evidence-write
    # failure after this point re-releases the identical
    # outcome instead of stranding the vault on its refund.
    state["status"] = "attested"
    state["attested_cet_step"] = outcome["cet_step"]
    state["attested_price_usd_cents"] = price_cents
    state["attested_p0_usd_cents"] = args.p0_cents
    state["attested_signature"] = outcome["signature"]
    _write_event(path, state, lock_fd=lock_fd, expected=checked)
    _release_outcome(args, announcement, outcome, price_cents,
                     price_attestation, price_source, "event burned")


def cmd_verify_outcome(args):
    data = _load_json_file(args.file, "outcome attestation")
    outcome = data.get("outcome_attestation", data) \
        if isinstance(data, dict) else data
    announcement = _load_json_file(args.announcement, "announcement")
    announcement = announcement.get("announcement", announcement) \
        if isinstance(announcement, dict) else announcement
    failures = oracle.verify_outcome_attestation(
        outcome, announcement, args.p0_cents)
    if failures:
        print("INVALID:")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(1)
    print("VALID: outcome attestation adapts exactly its CET step")


def main():
    parser = _Parser(description="SATD Phase 1 oracle service")
    sub = parser.add_subparsers(dest="cmd", required=True,
                                parser_class=_Parser)
    sub.add_parser("keygen")
    sub.add_parser("sample")
    boot = sub.add_parser("bootstrap")
    boot.add_argument("--minutes", type=_canonical_int, default=60)
    att = sub.add_parser("attest")
    att.add_argument("--vault-id", required=True)
    att.add_argument("--p0-cents", type=_canonical_int, required=True)
    att.add_argument("--type", default="settlement",
                     choices=oracle.ATTESTATION_TYPES)
    ver = sub.add_parser("verify")
    ver.add_argument("--file", required=True)
    ver.add_argument("--oracle-pubkey", required=True)
    ver.add_argument("--p0-cents", type=_canonical_int, required=True)
    ann = sub.add_parser("announce")
    ann.add_argument("--vault-id", required=True)
    out = sub.add_parser("attest-outcome")
    out.add_argument("--vault-id", required=True)
    out.add_argument("--p0-cents", type=_canonical_int, required=True)
    out.add_argument("--price-cents", type=_canonical_int, default=None,
                     help="crafted rehearsal price (labelled as such)")
    vout = sub.add_parser("verify-outcome")
    vout.add_argument("--file", required=True)
    vout.add_argument("--announcement", required=True)
    vout.add_argument("--p0-cents", type=_canonical_int, required=True)
    args = parser.parse_args()
    {"keygen": cmd_keygen, "sample": cmd_sample, "bootstrap": cmd_bootstrap,
     "attest": cmd_attest, "verify": cmd_verify, "announce": cmd_announce,
     "attest-outcome": cmd_attest_outcome,
     "verify-outcome": cmd_verify_outcome}[args.cmd](args)


if __name__ == "__main__":
    main()

"""Durable persistence for adopted roster-rotation state.

Post-v1.0 hardening slice. ``roster_rotation.py`` verifies
identity-key rotation certificates against a pinned genesis
roster and ``AuthEndpoint.apply_roster_rotation`` adopts them
between sessions, but adoption used to be in-memory only: an
endpoint rolled back to saved pre-rotation state revived the
pre-rotation roster (and with it a retired identity key). This
module closes that recorded limit for deployments that opt in:
:class:`RosterStateStore` persists the pinned genesis roster, the
full accepted certificate chain, and the current epoch in one
file, and an endpoint constructed from the store persists each
new certificate atomically *before* the in-memory adoption takes
effect. A persistence failure changes nothing in memory and the
old roster stays in force (fail closed). Endpoints without a
store keep the exact previous in-memory-only behavior.

Why a new module rather than extending ``roster_rotation.py``:
that module stays pure verification (no filesystem), and
``auth_transport.py`` cannot import this one at module level
(this module imports ``AuthEndpoint``), so the endpoint accepts
the store duck-typed and this module owns the file format, the
locking, and the restore helpers.

File discipline mirrors the durable burn store in
``outcome_v2.py``: a strict canonical JSON envelope (exact field
sets, duplicate keys and non-JSON constants refused, wrong types
refused, lowercase hex only, a SHA-256 checksum over generation
and payload, a size cap), written via a temp file in the same
directory (mode 0600 from creation), fsync, atomic rename (the
initial genesis write takes the name exclusively, so it can
never overwrite an existing store), and a directory fsync. A
symlink or non-regular file at the store or lock path is
refused, a file mode wider than 0600 is refused on load, and
writes serialize on an advisory ``<store>.lock`` flock (POSIX
only; without ``fcntl`` the store refuses rather than running
unlocked). Each write bumps a generation counter. Opening or
creating a store also takes cross-process ownership of the
file (``owner_lock.py``: a non-blocking exclusive flock on
``<store>.owner.lock``, held for the store object's lifetime),
so a second process opening the same store fails closed
instead of operating on one durable identity concurrently;
ownership is released by :meth:`RosterStateStore.close`,
dropping the last owning object, or process exit/crash (the
kernel drops the flock with the descriptor, so there is no
stale lock to clean up). Objects for the same file inside one
process share that process's ownership, preserving the
existing in-process behavior. Filesystem aliasing/replacement
is refused before ownership is taken and again on every
write: a store, owner-lock, or write-lock file with
``st_nlink != 1`` (a hard-linked alias would carry a different
owner lock over the same inode), a store, owner-lock, or
write-lock file owned by a uid other than this process's
effective user, exactly (root-owned files are not exempt: a
lock inode owned by another user can be unlinked/replaced by
that user at will, sticky bit or not, and cannot be
``fchmod``-ed to 0600 here, so a world-writable squatted lock
name in a sticky shared directory refuses with this package's
error instead of a raw ``PermissionError`` or a defeated
exclusion; a foreign-owned store file was not written by
this user), a parent or ancestor directory writable by
group/others without the sticky bit (another local user
could replace the mode-0600 files, or rename the whole state
tree aside and substitute their own), and a parent or
ancestor directory owned by neither this process's effective
user nor root (mode bits do not bind a directory's owner,
who can chmod it and rename entries in it) all fail closed;
a sticky writable directory (1777, like
``/tmp``) owned by this user or root remains allowed at any
level because only an entry's owner (or the trusted
directory owner) may unlink/rename it there, and mode 0700
remains the recommendation.

Load re-verifies everything: the genesis roster is rebuilt and
its digest recomputed, every certificate is decoded from its
strict wire form, and the whole chain is folded from genesis
with ``roster_rotation.verify_chain`` -- epoch step, predecessor
digest, exactly-one-key rule, and both signatures per step. The
recorded epoch and current-roster digest must match the
verified result. Any tamper, gap, reorder, or forged
certificate raises :class:`RosterStateError`; load never falls
back to genesis, because silently resetting would revive a
retired key.

Honest limits, recorded rather than papered over:

- Rolling the whole file back to an older *valid* state still
  revives the pre-rotation roster *if the store is used alone*:
  the file alone cannot prove it is the newest state. The
  epoch/generation counters only help a caller who remembers
  and compares them outside the file, and a live store object
  detects the disk diverging from its own memory on the next
  append -- but a fresh restore cannot detect rollback from
  this file alone. The separate monotonic anchor
  (``roster_anchor.py``) narrows this: kept in a different
  directory/mount/backup than this file, it records the highest
  epoch/roster/chain digest observed, restore through
  :func:`restore_endpoint` with an anchor refuses a rolled-back
  store, and the current chain can be re-imported from any
  honest peer (``AuthEndpoint.import_roster_chain``). Rolling
  back *both* files consistently, or every peer, remains
  undetectable; a truly external witness remains post-v1.0
  deployment work.
- The genesis roster in the file is the trust root of the
  chain, so write access to the store directory is part of the
  trusted computing base: a writer who replaces the whole file
  can substitute its own genesis and a chain that verifies
  under it. The checksum is tamper detection, not
  authentication; the chain signatures authenticate rotations
  *from* the genesis, not the genesis itself. Deployments
  should pin the genesis digest out of band (in code or
  config) and pass ``expected_genesis_digest`` on open/restore
  so a substituted genesis refuses.
- A missing file on open/restore refuses; it is never treated
  as genesis. Only the explicit :meth:`RosterStateStore.create`
  writes a genesis store, and it refuses to overwrite an
  existing file -- so deletion followed by re-creation is an
  explicit operator act that revives the genesis roster, which
  is why the directory must be protected and backed up like
  other trust-root state. A store that vanishes after being
  opened refuses the next append rather than recreating itself.
- The identity private key is NOT persisted by this store (the
  file holds only public rosters and certificates). The caller
  supplies the identity on every restore, and restore refuses
  unless it matches the current roster pin for its participant
  id -- after a self-rotation that means the successor secret,
  whose provisioning, storage, and old-key destruction remain
  operational duties, as in ``roster_rotation.py``.
- Persist-before-adopt ordering: a crash after the file is
  replaced but before the endpoint swaps in memory restarts
  onto the new roster, which is the safe direction. The narrow
  ambiguity is a write that fails *after* the atomic replace
  (for example the directory fsync): the error propagates, the
  endpoint's in-memory roster/epoch/identity are unchanged, but
  the file may already hold the new chain, so that endpoint
  must be discarded and restored from the store rather than
  retried. The store object adopts the on-disk state in that
  case so it never disagrees with the file it manages.
- Agreement on which chain is current (distribution, ordering,
  fork choice between two valid chains) is still deployment
  work, exactly as in ``roster_rotation.py``; this store makes
  one endpoint's adopted chain durable, it does not make peers
  agree. The write lock and the owner lock are advisory: they
  bind cooperating processes opening the state through this
  package, not a process that edits the files directly as the
  same user, deletes or replaces a lock file as its owner, or
  shares the files from another host over NFS or a similar
  network filesystem. The hard-link, file-ownership, and
  directory checks close live aliasing, foreign-owned
  state/lock files (a squatted lock name refuses, never
  adopted), and replacement by another local user through
  the parent and ancestor directories; check-then-use races
  between checks, a stale hard link/copy left behind by an
  atomic-replace write (indistinguishable from a restored
  backup), and name confidentiality / squatting denial of
  service on not-yet-created names in a sticky shared
  directory remain.
- The chain is stored and re-verified in full on every load
  (capped at ``_MAX_CERTIFICATES`` certificates and
  ``_MAX_STATE_BYTES`` bytes), so load cost grows with the
  number of rotations. Compaction is an out-of-band re-pin of a
  new genesis roster, not a file edit.
- Only roster state is durable. The endpoint's ephemeral-reuse
  guard and session state remain in-memory, as documented in
  ``auth_transport.py``.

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

from auth_transport import (  # noqa: E402
    AuthEndpoint,
    AuthTransportError,
    Identity,
    Roster,
)
from owner_lock import (  # noqa: E402
    OwnerLock,
    OwnerLockError,
    check_state_directory,
    refuse_foreign_owned,
    refuse_hard_linked,
)
from roster_rotation import (  # noqa: E402
    GENESIS_EPOCH,
    RosterRotationError,
    RotationCertificate,
    apply_rotation,
    chain_digest,
    decode_certificate,
    encode_certificate,
    verify_chain,
)

__all__ = [
    "RosterStateError",
    "RosterStateStore",
    "create_endpoint",
    "restore_endpoint",
    "ROSTER_STATE_FORMAT",
    "ROSTER_STATE_VERSION",
]

ROSTER_STATE_FORMAT = "satd-roster-state"
ROSTER_STATE_VERSION = 1

_ENVELOPE_FIELDS = frozenset(
    {"format", "version", "generation", "payload", "sha256"}
)
_PAYLOAD_FIELDS = frozenset(
    {
        "genesis_entries",
        "genesis_digest",
        "certificates",
        "epoch",
        "current_digest",
    }
)
_MAX_GENERATION = 2**63 - 1
# An honest store is a few KB (one roster plus one small
# certificate per rotation). The caps keep a hostile or corrupted
# file from being read or re-verified unboundedly before it is
# refused, as in the outcome_v2 burn store.
_MAX_STATE_BYTES = 1_000_000
_MAX_CERTIFICATES = 1024
_HEX_LOWER = frozenset("0123456789abcdef")


class RosterStateError(ValueError):
    """A roster-state store rule was violated; fail closed.

    No roster is produced and nothing is adopted: the caller
    keeps whatever roster it already pins, or refuses to start.
    """


class _StateWriteError(RosterStateError):
    """A store write failure; ``after_replace`` marks ambiguity."""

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


def _state_checksum(generation, payload):
    return hashlib.sha256(_canonical_bytes(
        {"generation": generation, "payload": payload}
    )).hexdigest()


def _normalize_path(path):
    if isinstance(path, bytes):
        raise RosterStateError(
            f"roster state path must be str or PathLike, not {path!r}"
        )
    try:
        normalized = os.fspath(path)
    except TypeError as exc:
        raise RosterStateError(
            f"roster state path must be str or PathLike, not {path!r}"
        ) from exc
    if not isinstance(normalized, str) or not normalized:
        raise RosterStateError(
            f"roster state path must be a non-empty string, not {path!r}"
        )
    return os.path.abspath(normalized)


class _StateLock:
    """Exclusive advisory lock on ``<store>.lock`` (burn-store style).

    The lock file is created mode 0600, never followed through a
    symlink, and never unlinked (unlinking would let a waiter and
    a newcomer hold locks on different inodes); an empty ``.lock``
    file beside the store is expected. Each acquisition opens its
    own descriptor, so threads and objects in one process
    serialize too. Without ``fcntl`` (non-POSIX) the store
    refuses rather than running unlocked.
    """

    def __init__(self, store_path):
        self._store_path = store_path
        self._lock_path = store_path + ".lock"
        self._fd = None

    def __enter__(self):
        if fcntl is None:
            raise RosterStateError(
                "no fcntl on this platform, so the roster-state "
                "lock cannot be held; refusing durable roster "
                "state unlocked (run on a POSIX machine)"
            )
        # Re-checked on every write-lock acquisition, not only
        # at open/create: a directory made group/other-writable
        # (non-sticky) after opening refuses the next write
        # instead of letting another local user replace the
        # state/lock files mid-lifetime.
        try:
            check_state_directory(
                self._store_path,
                "roster state",
            )
        except OwnerLockError as exc:
            raise RosterStateError(str(exc)) from exc
        if os.path.islink(self._lock_path):
            raise RosterStateError(
                f"roster state lock path {self._lock_path!r} is a "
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
            raise RosterStateError(
                f"cannot stat roster state lock "
                f"{self._lock_path!r}: {exc}; refusing"
            ) from exc
        if existing is not None and stat.S_ISREG(existing.st_mode):
            try:
                refuse_foreign_owned(
                    existing, self._lock_path, "roster state lock"
                )
            except OwnerLockError as exc:
                raise RosterStateError(str(exc)) from exc
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._lock_path, flags, 0o600)
        except OSError as exc:
            raise RosterStateError(
                f"cannot open roster state lock "
                f"{self._lock_path!r}: {exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RosterStateError(
                    f"roster state lock {self._lock_path!r} is not "
                    "a regular file; refusing"
                )
            try:
                # Foreign-owned before fchmod: a squatted
                # world-writable lock name opens fine but
                # fchmod would raise a raw PermissionError,
                # and the squatter could unlink/replace the
                # inode at will.
                refuse_foreign_owned(
                    info, self._lock_path, "roster state lock"
                )
                refuse_hard_linked(
                    info, self._lock_path, "roster state lock"
                )
            except OwnerLockError as exc:
                raise RosterStateError(str(exc)) from exc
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


def _check_store_path(store_path, action):
    """Refuse a symlink/non-regular store; return whether it exists."""
    if os.path.islink(store_path):
        raise RosterStateError(
            f"roster state path {store_path!r} is a symlink; "
            f"refusing to {action} through it"
        )
    try:
        info = os.lstat(store_path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RosterStateError(
            f"cannot stat roster state {store_path!r}: {exc}"
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise RosterStateError(
            f"roster state path {store_path!r} is not a regular "
            f"file; refusing to {action}"
        )
    try:
        refuse_hard_linked(info, store_path, "roster state")
    except OwnerLockError as exc:
        raise RosterStateError(str(exc)) from exc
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


def _payload_for(genesis_roster, certificates, roster, epoch):
    return {
        "genesis_entries": [
            [participant_id, genesis_roster.pubkey_for(participant_id).hex()]
            for participant_id in genesis_roster.participant_ids
        ],
        "genesis_digest": genesis_roster.digest.hex(),
        "certificates": [
            encode_certificate(certificate).hex()
            for certificate in certificates
        ],
        "epoch": epoch,
        "current_digest": roster.digest.hex(),
    }


def _load_state_file(store_path, expected_genesis_digest=None):
    """Load and fully re-verify the store file (caller holds lock).

    Returns ``(generation, payload, genesis_roster, roster, epoch,
    certificates)``. Fail closed on every doubt -- corruption,
    truncation, checksum mismatch, unknown format/version/field,
    wrong types, a genesis digest that does not recompute (or
    does not match ``expected_genesis_digest`` when pinned), a
    certificate that does not decode canonically, or a chain
    that does not verify from genesis to the recorded epoch and
    current digest -- and never fall back to genesis. The caller
    has checked the file exists.
    """
    def corrupt(reason):
        return RosterStateError(
            f"roster state {store_path!r} is not a valid "
            f"{ROSTER_STATE_FORMAT} envelope: {reason}; refusing "
            "to start from it or reset to genesis -- resetting "
            "would revive a retired identity key, so an "
            "unverifiable store is an operator problem, not a "
            "state to guess around"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(store_path, flags)
    except OSError as exc:
        raise corrupt(f"cannot open ({exc})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise corrupt("not a regular file")
        try:
            refuse_foreign_owned(info, store_path, "roster state")
        except OwnerLockError as exc:
            raise corrupt(str(exc)) from exc
        if info.st_nlink != 1:
            raise corrupt(
                f"has {info.st_nlink} hard links; a hard-linked "
                "alias reaches the same store under a name with "
                "a different owner lock (remove the extra hard "
                "link, keeping exactly one name)"
            )
        if info.st_mode & 0o077:
            raise corrupt(
                "mode grants group/other access; the store is "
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
            if total > _MAX_STATE_BYTES:
                raise corrupt(
                    f"larger than {_MAX_STATE_BYTES} bytes; an "
                    "honest roster store is a few KB"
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
    if envelope["format"] != ROSTER_STATE_FORMAT:
        raise corrupt(f"format is {envelope['format']!r}")
    version = envelope["version"]
    if not _is_int(version) or version != ROSTER_STATE_VERSION:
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
        _state_checksum(generation, payload), checksum
    ):
        raise corrupt(
            "sha256 checksum mismatch (corruption or tampering; a "
            "hand-edited chain that does not recompute the "
            "checksum refuses here, and one that does still has "
            "to verify from genesis below)"
        )

    entries = payload["genesis_entries"]
    if not isinstance(entries, list) or len(entries) < 2:
        raise corrupt(
            "genesis_entries must be a list pinning at least two "
            "participants"
        )
    genesis_pubkeys = {}
    previous_id = -1
    for entry in entries:
        if not (isinstance(entry, list) and len(entry) == 2):
            raise corrupt(
                "genesis_entries must hold [participant_id, "
                "pubkey_hex] pairs"
            )
        participant_id, pubkey_hex = entry
        if not _is_int(participant_id) or not (
            0 <= participant_id <= 0xFFFFFFFF
        ):
            raise corrupt(
                "genesis entry id must be an integer in "
                "[0, 2^32 - 1]"
            )
        if participant_id <= previous_id:
            raise corrupt(
                "genesis_entries must be in strictly ascending "
                "participant id order"
            )
        previous_id = participant_id
        if not _is_lower_hex(pubkey_hex, 64):
            raise corrupt(
                "genesis entry pubkey must be 64 lowercase hex "
                "characters"
            )
        genesis_pubkeys[participant_id] = bytes.fromhex(pubkey_hex)
    try:
        genesis_roster = Roster(genesis_pubkeys)
    except AuthTransportError as exc:
        raise corrupt(f"genesis roster is not valid: {exc}") from exc
    genesis_digest = payload["genesis_digest"]
    if not _is_lower_hex(genesis_digest, 64):
        raise corrupt("genesis_digest must be 64 lowercase hex chars")
    if not hmac.compare_digest(
        genesis_digest, genesis_roster.digest.hex()
    ):
        raise corrupt(
            "genesis_digest does not recompute from genesis_entries"
        )
    if expected_genesis_digest is not None and not hmac.compare_digest(
        genesis_roster.digest, expected_genesis_digest
    ):
        raise RosterStateError(
            f"roster state {store_path!r} pins genesis roster "
            f"{genesis_roster.digest.hex()}, not the expected "
            f"{expected_genesis_digest.hex()}; refusing a "
            "substituted genesis trust root"
        )

    encoded = payload["certificates"]
    if not isinstance(encoded, list) or len(encoded) > _MAX_CERTIFICATES:
        raise corrupt(
            f"certificates must be a list of at most "
            f"{_MAX_CERTIFICATES} wire certificates"
        )
    certificates = []
    for item in encoded:
        if not _is_lower_hex(item) or not item:
            raise corrupt(
                "each certificate must be non-empty lowercase hex"
            )
        wire = bytes.fromhex(item)
        try:
            certificate = decode_certificate(wire)
        except RosterRotationError as exc:
            raise corrupt(
                f"certificate does not decode: {exc}"
            ) from exc
        if encode_certificate(certificate) != wire:
            raise corrupt("certificate wire form is not canonical")
        certificates.append(certificate)
    epoch = payload["epoch"]
    if not _is_int(epoch) or epoch != len(certificates):
        raise corrupt(
            f"epoch must be the integer certificate count "
            f"{len(certificates)}, not {epoch!r}"
        )
    current_digest = payload["current_digest"]
    if not _is_lower_hex(current_digest, 64):
        raise corrupt("current_digest must be 64 lowercase hex chars")
    try:
        roster, verified_epoch = verify_chain(
            genesis_roster, certificates
        )
    except RosterRotationError as exc:
        raise corrupt(
            f"certificate chain does not verify from genesis: {exc}"
        ) from exc
    if verified_epoch != epoch or not hmac.compare_digest(
        current_digest, roster.digest.hex()
    ):
        raise corrupt(
            "recorded epoch/current_digest do not match the "
            "verified chain"
        )
    return (
        generation, payload, genesis_roster, roster, epoch,
        tuple(certificates),
    )


def _write_state_file(store_path, generation, payload, *, exclusive):
    """Write one envelope durably (caller holds the store lock).

    Temp file in the same directory, mode 0600 from creation
    (``mkstemp``), fsynced before it takes the store's name, then
    the directory is fsynced. The initial genesis write takes the
    name via ``os.link`` with ``exclusive=True`` so it can never
    overwrite a store that appeared after the existence check;
    later writes atomically replace, and refuse if the store
    vanished. A symlink swapped in at the store path is refused
    before the rename and its target left untouched.
    """
    envelope = {
        "format": ROSTER_STATE_FORMAT,
        "version": ROSTER_STATE_VERSION,
        "generation": generation,
        "payload": payload,
        "sha256": _state_checksum(generation, payload),
    }
    data = (
        json.dumps(
            envelope, sort_keys=True, indent=2, ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("ascii")
    if len(data) > _MAX_STATE_BYTES:
        raise _StateWriteError(
            f"roster state would exceed {_MAX_STATE_BYTES} bytes; "
            "refusing to write a store load would refuse (re-pin "
            "a new genesis roster out of band to compact)"
        )
    parent = os.path.dirname(store_path)
    tmp_path = None
    replaced = False
    try:
        exists = _check_store_path(store_path, "save")
        if exclusive and exists:
            raise _StateWriteError(
                f"roster state {store_path!r} already exists; "
                "refusing to overwrite an adopted roster chain "
                "with a genesis store"
            )
        if not exclusive and not exists:
            raise _StateWriteError(
                f"roster state {store_path!r} vanished before the "
                "rotation could be persisted; refusing to "
                "recreate it silently"
            )
        fd, tmp_path = tempfile.mkstemp(
            dir=parent,
            prefix="." + os.path.basename(store_path) + ".tmp-",
        )
        with os.fdopen(fd, "wb") as tmp:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        _check_store_path(store_path, "save")
        if exclusive:
            try:
                os.link(tmp_path, store_path)
            except FileExistsError as exc:
                raise _StateWriteError(
                    f"roster state {store_path!r} was created "
                    "concurrently; it was not overwritten"
                ) from exc
            replaced = True
            os.unlink(tmp_path)
            tmp_path = None
        else:
            os.replace(tmp_path, store_path)
            tmp_path = None
            replaced = True
        dir_fd = os.open(
            parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except _StateWriteError:
        raise
    except RosterStateError as exc:
        raise _StateWriteError(
            str(exc), after_replace=replaced
        ) from exc
    except OSError as exc:
        raise _StateWriteError(
            f"cannot persist roster state generation {generation} "
            f"to {store_path!r}: {exc}; nothing was adopted in "
            "memory and the previous roster remains in force",
            after_replace=replaced,
        ) from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _check_expected_genesis_digest(value):
    if value is None:
        return None
    if not isinstance(value, bytes) or len(value) != 32:
        raise RosterStateError(
            "expected_genesis_digest must be 32 bytes or None"
        )
    return value


class RosterStateStore:
    """One endpoint's durable genesis roster + rotation chain.

    Construct via :meth:`create` (explicit genesis, refuses to
    overwrite) or :meth:`open` (restore, refuses a missing or
    unverifiable file). Attach to an endpoint with
    ``AuthEndpoint.from_roster_store`` or the :func:`create_endpoint`
    / :func:`restore_endpoint` helpers; afterwards
    ``AuthEndpoint.apply_roster_rotation`` persists through
    :meth:`append_certificate` before adopting in memory. The
    store holds only public data -- rosters and certificates,
    never an identity secret. The object owns the store file
    cross-process for its lifetime (``owner_lock.py``): a
    second process opening the same file refuses until this
    object (and every same-process object sharing ownership)
    is closed or dropped, or the process exits.
    """

    def __init__(self, path, generation, payload, genesis_roster,
                 roster, epoch, certificates, owner_lock):
        self._path = path
        self._generation = generation
        self._payload = payload
        self._genesis_roster = genesis_roster
        self._roster = roster
        self._epoch = epoch
        self._certificates = certificates
        self._owner_lock = owner_lock
        self._closed = False
        # Dropping the store releases its share of cross-process
        # ownership even without an explicit close(); the
        # finalizer holds only the lock handle, never the store.
        self._finalizer = weakref.finalize(self, owner_lock.close)

    @classmethod
    def create(cls, path, genesis_roster):
        """Write a new genesis store; refuse if the file exists.

        This is the only way a store comes into existence, so a
        deleted store is never silently recreated at genesis by a
        restore path. The parent directory must already exist
        (mode 0700 recommended).
        """
        store_path = _normalize_path(path)
        if not isinstance(genesis_roster, Roster):
            raise RosterStateError(
                "genesis_roster must be a Roster value"
            )
        payload = _payload_for(
            genesis_roster, (), genesis_roster, GENESIS_EPOCH
        )
        if os.path.islink(store_path):
            raise RosterStateError(
                f"roster state path {store_path!r} is a symlink; "
                "refusing to create through it"
            )
        # Ownership first: a second process creating/opening the
        # same store refuses before anything is read or written.
        try:
            owner_lock = OwnerLock(store_path, "roster state")
        except OwnerLockError as exc:
            raise RosterStateError(str(exc)) from exc
        try:
            with _StateLock(store_path):
                if _check_store_path(store_path, "create"):
                    raise RosterStateError(
                        f"roster state {store_path!r} already "
                        "exists; refusing to overwrite an adopted "
                        "roster chain with a genesis store (open "
                        "it, or remove it as an explicit operator "
                        "act)"
                    )
                _write_state_file(
                    store_path, 1, payload, exclusive=True
                )
        except BaseException:
            owner_lock.close()
            raise
        return cls(
            store_path, 1, payload, genesis_roster, genesis_roster,
            GENESIS_EPOCH, (), owner_lock,
        )

    @classmethod
    def open(cls, path, *, expected_genesis_digest=None):
        """Restore a store, re-verifying the chain from genesis.

        A missing file refuses (never a silent genesis reset);
        ``expected_genesis_digest`` (32 bytes), when supplied,
        must match the genesis roster the file pins, so a
        substituted trust root refuses.
        """
        store_path = _normalize_path(path)
        expected = _check_expected_genesis_digest(
            expected_genesis_digest
        )
        if os.path.islink(store_path):
            raise RosterStateError(
                f"roster state path {store_path!r} is a symlink; "
                "refusing to open through it"
            )
        # Ownership first, as in create(): a second process
        # opening this store refuses before reading it, leaving
        # the file byte-identical.
        try:
            owner_lock = OwnerLock(store_path, "roster state")
        except OwnerLockError as exc:
            raise RosterStateError(str(exc)) from exc
        try:
            with _StateLock(store_path):
                if not _check_store_path(store_path, "open"):
                    raise RosterStateError(
                        f"roster state {store_path!r} does not "
                        "exist; refusing to restore from nothing "
                        "-- starting at genesis would revive any "
                        "retired identity key. Recover the store "
                        "file, or create a genesis store "
                        "explicitly if this really is first "
                        "provisioning"
                    )
                loaded = _load_state_file(store_path, expected)
        except BaseException:
            owner_lock.close()
            raise
        return cls(store_path, *loaded, owner_lock)

    @property
    def path(self):
        return self._path

    @property
    def closed(self):
        """True after close(): ownership released, writes refuse."""
        return self._closed

    def close(self):
        """Release cross-process ownership of the store file.

        Idempotent. Afterwards durable writes through this
        object refuse; the in-memory roster/epoch remain a
        readable snapshot. Another process may then open the
        store, so a closed store (or an endpoint built on it)
        must not be used to serve sessions. Dropping the store
        without closing releases ownership the same way once
        collected, and process exit or crash releases it via
        the kernel.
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

    @property
    def genesis_roster(self):
        return self._genesis_roster

    @property
    def roster(self):
        """Current verified roster (genesis plus the whole chain)."""
        return self._roster

    @property
    def epoch(self):
        return self._epoch

    @property
    def certificates(self):
        return self._certificates

    @property
    def generation(self):
        """Last store generation this object saw or wrote.

        A caller who remembers the generation (or epoch) across
        restarts can detect a rollback to an older store file by
        comparing; the file alone cannot (module docstring).
        """
        return self._generation

    def __repr__(self):
        return (
            f"RosterStateStore(path={self._path!r}, "
            f"epoch={self._epoch}, generation={self._generation})"
        )

    def export_chain(self):
        """Canonical wire bytes of the stored chain, in epoch order.

        The recovery export: certificates are self-verifying
        from the pinned genesis roster, so any honest current
        peer can hand this tuple to a rolled-back endpoint,
        whose ``import_roster_chain`` re-verifies the whole
        chain before adopting it (see ``roster_anchor.py``).
        """
        return tuple(
            encode_certificate(certificate)
            for certificate in self._certificates
        )

    def append_certificate(self, certificate):
        """Persist ``certificate`` as the next epoch; return successor.

        The one-certificate case of :meth:`append_certificates`.
        """
        if not isinstance(certificate, RotationCertificate):
            raise RosterStateError(
                "certificate must be a RotationCertificate value"
            )
        return self.append_certificates((certificate,))

    def append_certificates(self, certificates):
        """Persist a chain suffix as the next epochs, all-or-nothing.

        Under the store lock the file is re-read, re-verified,
        and required to match this object's state exactly -- a
        disk state that moved ahead, rolled back, or diverged
        from what this store last saw refuses instead of being
        overwritten. Each certificate is verified in order
        against the roster the previous one produced, the whole
        extended chain is written durably in one atomic replace
        (one generation bump, however many certificates), and
        only then does this object adopt it -- so a chain import
        recovering several epochs at once never persists a
        prefix of the recovery. On any failure the error
        propagates and this object's roster/epoch are unchanged
        (except the documented after-replace ambiguity, where
        the object adopts the on-disk state so it never
        disagrees with its file). Returns
        ``(successor_roster, new_epoch)``.
        """
        if self._closed:
            raise RosterStateError(
                "roster state store is closed; its cross-process "
                "ownership was released and another process may "
                "own the file now -- reopen the store instead of "
                "writing through a closed object"
            )
        if not isinstance(certificates, (tuple, list)) or not certificates:
            raise RosterStateError(
                "certificates must be a non-empty tuple or list of "
                "RotationCertificate values"
            )
        for certificate in certificates:
            if not isinstance(certificate, RotationCertificate):
                raise RosterStateError(
                    "certificates must be RotationCertificate values"
                )
        certificates = tuple(certificates)
        with _StateLock(self._path):
            if not _check_store_path(self._path, "save"):
                raise RosterStateError(
                    f"roster state {self._path!r} vanished after "
                    "it was opened; refusing to persist a rotation "
                    "into a recreated store -- restore from a "
                    "recovered file instead"
                )
            generation, payload, *_ = _load_state_file(self._path)
            if generation != self._generation or payload != self._payload:
                raise RosterStateError(
                    f"roster state {self._path!r} on disk "
                    f"(generation {generation}, epoch "
                    f"{payload['epoch']}) does not match this "
                    f"store's state (generation {self._generation}, "
                    f"epoch {self._epoch}); another writer moved "
                    "it, or it was rolled back -- refusing to "
                    "overwrite it. Discard this endpoint and "
                    "restore from the store"
                )
            successor, new_epoch = self._roster, self._epoch
            try:
                for certificate in certificates:
                    successor, new_epoch = apply_rotation(
                        successor, new_epoch, certificate
                    )
            except RosterRotationError as exc:
                raise RosterStateError(
                    f"certificate does not extend the stored "
                    f"chain: {exc}"
                ) from exc
            certificates = self._certificates + certificates
            if len(certificates) > _MAX_CERTIFICATES:
                raise RosterStateError(
                    f"roster chain would exceed "
                    f"{_MAX_CERTIFICATES} certificates; re-pin a "
                    "new genesis roster out of band to compact"
                )
            new_payload = _payload_for(
                self._genesis_roster, certificates, successor,
                new_epoch,
            )
            new_generation = self._generation + 1
            if new_generation > _MAX_GENERATION:
                raise RosterStateError(
                    "roster state generation exhausted; refusing "
                    "to persist"
                )
            try:
                _write_state_file(
                    self._path, new_generation, new_payload,
                    exclusive=False,
                )
            except _StateWriteError as exc:
                if exc.after_replace:
                    # The file may already hold the new chain;
                    # adopt it here so this object never disagrees
                    # with its file. The endpoint still has not
                    # adopted in memory and must be restored.
                    self._generation = new_generation
                    self._payload = new_payload
                    self._roster = successor
                    self._epoch = new_epoch
                    self._certificates = certificates
                raise RosterStateError(str(exc)) from exc
            self._generation = new_generation
            self._payload = new_payload
            self._roster = successor
            self._epoch = new_epoch
            self._certificates = certificates
            return successor, new_epoch


def _check_identity_matches(identity, roster):
    if not isinstance(identity, Identity):
        raise RosterStateError("identity must be an Identity value")
    if identity.participant_id not in roster:
        raise RosterStateError(
            f"identity participant {identity.participant_id} is not "
            "in the stored roster; refusing to construct an "
            "endpoint that cannot authenticate as a roster member"
        )
    if not hmac.compare_digest(
        roster.pubkey_for(identity.participant_id), identity.pubkey
    ):
        raise RosterStateError(
            f"identity key does not match the stored roster pin "
            f"for participant {identity.participant_id} (a "
            "retired pre-rotation key, or the wrong secret); "
            "refusing to construct the endpoint -- supply the "
            "identity the current roster pins"
        )


def _anchor_check_and_observe(roster_anchor, store):
    """Check the store against the anchor, then heal a stale anchor.

    Duck-typed like the endpoint's store/anchor handling (the
    anchor module imports ``auth_transport``; nothing here may
    import it at module level in a cycle). A store below the
    anchored epoch raises the anchor's rollback error and a
    fork at the anchored epoch its fork error, before any
    endpoint exists to serve the rolled-back roster. A store
    above the mark means the anchor is stale, so observing the
    stored state heals it before serving; if that observe
    fails, the error propagates and no endpoint is constructed.
    """
    wire = store.export_chain()
    digest = chain_digest(store.genesis_roster.digest, wire)
    roster_anchor.check(
        store.epoch, store.roster.digest, digest,
        genesis_digest=store.genesis_roster.digest,
    )
    roster_anchor.observe(
        store.epoch, store.roster.digest, digest,
        genesis_digest=store.genesis_roster.digest,
    )


def create_endpoint(identity, genesis_roster, path, *,
                    roster_anchor=None):
    """Provision a genesis store and an endpoint bound to it.

    The identity must match the genesis pin for its participant
    id (checked before anything is written) and the store file
    must not already exist. With a ``roster_anchor``
    (``roster_anchor.RosterAnchor``, duck-typed), the anchor is
    checked against genesis *before* the store is written -- an
    anchor already ahead of genesis, or forked at epoch 0,
    refuses with no store created -- and the endpoint is bound
    to both, so later adoptions persist, observe, then swap
    (see ``roster_anchor.py`` for the ordering).
    """
    if not isinstance(genesis_roster, Roster):
        raise RosterStateError("genesis_roster must be a Roster value")
    _check_identity_matches(identity, genesis_roster)
    if roster_anchor is not None:
        digest = chain_digest(genesis_roster.digest, ())
        roster_anchor.check(
            GENESIS_EPOCH, genesis_roster.digest, digest,
            genesis_digest=genesis_roster.digest,
        )
    store = RosterStateStore.create(path, genesis_roster)
    if roster_anchor is not None:
        _anchor_check_and_observe(roster_anchor, store)
    return AuthEndpoint.from_roster_store(
        identity, store, roster_anchor=roster_anchor
    )


def restore_endpoint(identity, path, *, expected_genesis_digest=None,
                     roster_anchor=None):
    """Restore an endpoint (roster, epoch, store) from ``path``.

    The chain is re-verified from genesis and the supplied
    identity must match the current roster pin for its
    participant id, or construction refuses -- a retired
    pre-rotation secret cannot resurrect an endpoint. A missing
    store file refuses; it never resets to genesis.

    With a ``roster_anchor`` (``roster_anchor.RosterAnchor``,
    duck-typed, kept separately from the store file), the
    stored epoch/roster/chain digests are checked against the
    anchor's high-water mark before any endpoint exists: a
    store rolled back below the anchored epoch refuses with
    the anchor's rollback error, and a fork at the anchored
    epoch refuses likewise -- the endpoint does not start on a
    rolled-back roster. Recovery is importing the current
    chain from an honest peer into a manually constructed
    endpoint (``AuthEndpoint.import_roster_chain``; such an
    endpoint is quarantined from handshakes until the import
    reaches the anchor) or restoring the current store file. A
    stale anchor (below the stored epoch) is healed by
    observing the stored state before serving.
    """
    store = RosterStateStore.open(
        path, expected_genesis_digest=expected_genesis_digest
    )
    _check_identity_matches(identity, store.roster)
    if roster_anchor is not None:
        _anchor_check_and_observe(roster_anchor, store)
    return AuthEndpoint.from_roster_store(
        identity, store, roster_anchor=roster_anchor
    )

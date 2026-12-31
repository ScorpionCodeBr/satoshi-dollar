# SATD Phase 1 local ledger (PHASE1_PLAN.md WP4 + WP6).
#
# Implements the Phase 1 subset of DLC_ORACLE_SPEC.md sections 2 (state
# machine), 3 (vault terms), 4.2/4.3 (CET grid settlement), 6.2 (roll),
# 7 (insurance-fund draw on a gap crash, WP6) and 9 (rollup interface,
# stubbed by this ledger). The ledger is
# accounting only: it never holds BTC, never broadcasts, and mints no
# token. On-chain facts (funding confirmations, CET txids) enter only
# as records supplied by the caller; see satd.py for how the CLI
# verifies funding against a Signet node, and for the clearly labelled
# offline-fixture mode used until faucet coins exist.
#
# Payout math mirrors prototype/satd-vault/src/cet.rs exactly (integer
# satoshis, round-half-up user share, nearest 0.5% CET step) and is
# cross-checked against simulate.py in the tests. Every dollar figure
# in the tests is a spec section 8 vector.
#
# Signet only. No mainnet, no token, no real funds.

import contextlib
import copy
import hashlib
import json
import math
import os
import stat
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # non-POSIX: save() refuses rather than
    fcntl = None     # writing without the lost-update lock

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "satd-oracle"),
)
import oracle  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vault_address  # noqa: E402

SATS_PER_BTC = 100_000_000
DAY_SECONDS = 86_400
MATURITY_SECONDS = 604_800  # 7 days, spec section 3
PROPOSAL_TIMEOUT_SECONDS = 86_400  # 24 h funding window, spec s.2
# A block timestamp is miner-chosen within consensus bounds (after
# the median-time-past, at most 2 h ahead of network-adjusted time),
# so it can lag or lead wall time by up to ~2 h. The proposal
# window is judged on the funding blocks' timestamps (spec s.2:
# the funding tx *confirms* within 24 h) with this skew allowed at
# both edges; booking time is not the window's clock.
BLOCK_TIME_SKEW_SECONDS = 7_200
# Joint/partial refund unlock: maturity + 7 days (spec 4.3/3).
REFUND_TIMEOUT_SECONDS = 604_800
ROLL_TRIGGER_BPS = 3_000
RANGE_MIN_BPS = 5_000
RANGE_MAX_BPS = 20_000
CET_STEP_BPS = 50
CET_COUNT = 301
MINT_FEE_BPS = 10
REDEEM_FEE_BPS = 10
STABILITY_FEE_BPS_ANNUAL = 300
FUND_SHARE_MINT_REDEEM_BPS = 5_000   # 50% of mint/redeem fees, spec section 7
FUND_SHARE_STABILITY_BPS = 2_000     # 20% of the stability fee
FUND_TARGET_BPS = 1_050              # 10.5% of supply, held in BTC (spec s.7)
# Agreed exit fees, recorded per vault at propose time (mirroring
# satd-vault VaultSetupParams.cet_fee_sats / refund fee shares).
# Defaults are the rehearsed WP5 sizes at 1 sat/vB: the signed
# two-input CET and joint refund each measure 212 vB. Those
# defaults are also the floors (premise check 2026-12-14): the
# gates refused only a zero fee, so propose accepted a 1-sat CET
# fee and a 1-sat-per-side refund — exits no default-policy node
# relays (minimum relay fee 1 sat/vB), locked in at co-signing.
# A merely nonzero fee is as dead as a zero fee.
DEFAULT_CET_FEE_SATS = 212
DEFAULT_REFUND_FEE_PER_SIDE_SATS = 106
MIN_CET_FEE_SATS = DEFAULT_CET_FEE_SATS
MIN_REFUND_FEE_PER_SIDE_SATS = DEFAULT_REFUND_FEE_PER_SIDE_SATS

# Spec section 2: exactly these transitions, no other path.
TRANSITIONS = {
    "PROPOSED": {"FUNDED", "CANCELLED"},
    "FUNDED": {"ACTIVE", "CANCELLED"},
    # ACTIVE -> CANCELLED is the joint-refund exit (premise check
    # 2026-12-14): the refund is co-signed at setup for a live
    # vault too (spec section 4.3 dead-oracle path), so a refund
    # that confirms after activation must book, or the ledger
    # stays ACTIVE with SATD outstanding over a spent lock.
    "ACTIVE": {"SETTLING", "ROLLING", "CANCELLED"},
    "SETTLING": {"SETTLED", "DEFAULTED"},
    "ROLLING": {"SETTLED"},
    "SETTLED": set(),
    "CANCELLED": set(),
    "DEFAULTED": set(),
}


P2TR_DUST_SATS = 330
# Smallest per-side collateral whose whole CET grid can relay
# (mirrors satd-vault terms.rs::MIN_COLLATERAL_SATS). The binding
# output is the cap CET's user share, floor(M / 2P0) --
# about C/2 -- which clears dust exactly when C >= 662. Premise
# check 2026-12-15: propose refused only C <= 330, so a 500-sat
# vault proposed and funded cleanly while its cap CET (user 250
# sats) could never be built by the Rust signer -- no relayable
# exit at the cap, only the refund timelock.
MIN_COLLATERAL_SATS = 2 * (P2TR_DUST_SATS + 1)  # floor cap share (AUD-13)
# The vault total 2*C cannot exceed the 21M BTC money supply.
MAX_COLLATERAL_SATS = 21_000_000 * SATS_PER_BTC // 2
# Vault terms are big-endian u64 in the vault-id preimage (spec
# section 3, satd-vault VaultTerms): a term outside u64 has no
# encoding either side can sign, and created_at must leave room
# for maturity (created_at + 604800) inside u64 as in Rust.
MAX_U64 = 2**64 - 1
# The cap CET sits at 2.0x the entry price, so P0 itself must
# leave that grid price inside u64 cents (mirrors satd-vault
# VaultTerms::new/validate). Premise check 2026-12-15: the Rust
# terms refused P0 > u64::MAX / 2, but propose() judged only the
# u64 encoding, so mint and P0 both at u64::MAX proposed and
# audited clean (collateral 1e8 sats/side) while the Rust signer
# could never build the vault's terms or its 301-CET grid whole.
MAX_P0_CENTS = MAX_U64 // 2


def _cet_waterfall(user_sats, hp_sats, fee_sats):
    """CET outputs under the fee waterfall (satd-vault tx.rs):
    fee from the HP share first, a dust HP remainder omitted (0)
    and folded into the fee, the rest from the user's share.
    Mirrors `cet_outputs`/`cet_fee_sats` in Rust; idempotent in
    the effective fee, which is what evidence checking relies on."""
    from_hp = min(fee_sats, hp_sats)
    hp_after = hp_sats - from_hp
    # Only fee beyond the whole HP share touches the user; a folded
    # dust remainder is HP money becoming fee, not a user charge.
    from_user = max(0, fee_sats - hp_sats)
    if hp_after <= P2TR_DUST_SATS:
        hp_after = 0
    return user_sats - from_user, hp_after


def _cet_effective_fee_sats(user_sats, hp_sats, agreed_fee_sats):
    """The fee a pre-signed CET actually carries for the agreed fee
    under the waterfall: the agreed fee, plus a folded dust HP
    remainder when one is omitted. Mirrors tx.rs::cet_fee_sats."""
    user_paid, hp_paid = _cet_waterfall(
        user_sats, hp_sats, agreed_fee_sats)
    return user_sats + hp_sats - user_paid - hp_paid


def _agreed_exit_fees(vault):
    """(cet_fee_sats, refund_fee_per_side_sats) as recorded, or
    (None, None) when either is not an integer at or above its
    minimum relay fee (legacy or hand-edited record: no agreed,
    relayable fee was ever bound)."""
    fees = []
    for field, floor in (("cet_fee_sats", MIN_CET_FEE_SATS),
                         ("refund_fee_per_side_sats",
                          MIN_REFUND_FEE_PER_SIDE_SATS)):
        value = vault.get(field) if isinstance(vault, dict) else None
        fees.append(value if isinstance(value, int)
                    and not isinstance(value, bool)
                    and value >= floor
                    else None)
    return tuple(fees)


# Attestation-verification cache: status() re-verifies every settled
# vault's attestation against its pinned key at the event time, and
# pure-Python Schnorr verification is the slow part. The verdict is a
# pure function of (attestation, pinned key, entry price, event time).
_attestation_cache = {}


def _attestation_verifies(attestation, pinned, p0_cents, now):
    try:
        key = (json.dumps(attestation, sort_keys=True), pinned,
               p0_cents, now)
    except (TypeError, ValueError):
        return False
    verdict = _attestation_cache.get(key)
    if verdict is None:
        verdict = not oracle.verify_attestation(
            attestation, pinned, p0_cents, now=now)
        if len(_attestation_cache) < 4096:
            _attestation_cache[key] = verdict
    return verdict


# Point-validation cache: status() re-derives every vault's terms,
# and pure-Python point parsing is the slow part. Keys are public;
# caching the verdict by key bytes is safe.
_point_cache = {}


def _is_point(pubkey33):
    verdict = _point_cache.get(pubkey33)
    if verdict is None:
        try:
            vault_address.parse_compressed_pubkey(pubkey33)
            verdict = True
        except vault_address.VaultAddressError:
            verdict = False
        _point_cache[pubkey33] = verdict
    return verdict


class LedgerError(Exception):
    """A rejected operation. The ledger state is left unchanged."""


# Declared byte ceiling for the ledger file, judged from the opened
# descriptor's size before a single byte is read and re-judged as
# the bytes are read (a file growing between the two still refuses).
# Same value as the engine store's MAX_STORE_BYTES: a ledger this
# writer derived (bounded vault/event records) cannot be that
# large, so the ceiling only ever refuses foreign or corrupted
# files -- without it, load read, decoded and parsed a file of any
# size before any shape check could judge it (a 300 MB sparse file
# cost ~2.9 s CPU just to be refused as not-JSON).
MAX_LEDGER_BYTES = 256_000_000


# Filesystem aliasing/replacement resistance (2026-12-16, parity
# with the engine store in prototype/engine/engine_store.py and
# the frost durable stores, reimplemented locally so this CLI
# component stays standalone -- it imports neither). The save
# lock is keyed by path and held only across save's
# check-and-replace (unlike the engine store's lifetime lock),
# and load happens in __init__ without the lock, so the checks
# sit at the points this structure actually has: an existing
# ledger file is classified/ownership/hard-link-checked on load
# and again before the lock file is created or opened on save
# (a hard-linked or symlinked alias name carries a different
# ``<alias>.lock``, so two writers could otherwise hold
# "different" locks over one ledger and fork it silently at the
# first atomic-replace write, resurrecting spent vaults on one
# fork); the parent/ancestor directory chain is checked before
# the lock is created or opened, again once the lock is held
# (the blocking flock wait is a window too), and again before
# the atomic rename; the lock file is classified and
# ownership-checked via lstat before opening and
# hard-link/ownership-checked via fstat before fchmod/flock;
# and save re-checks the ledger file and the held lock inode
# before the temp write and before the rename, so aliasing
# appearing mid-save refuses byte-identically. Every refusal is
# LedgerError, the type CLI callers have always caught, and a
# refusal creates and modifies nothing. Honest limits: flock is
# advisory (cooperating processes only; a same-user process can
# still edit/replace the files directly, and NFS/multi-host
# sharing is not excluded); check-then-use races between checks
# remain (caught at the next load/save, not retroactively); a
# sticky shared directory still exposes file names and lets
# others squat on not-yet-created ledger/lock names (denial of
# service, not silent substitution: a squatted name that exists
# is refused, never adopted, but only the operator can clear
# it); a stale hard link/copy left behind by an atomic-replace
# write is an older valid ledger under another name, and
# restoring it is indistinguishable from restoring a backup --
# rollback detection still needs a remembered digest/generation
# or an external anchor; and a process running with a different
# effective user than the ledger owner refuses until the tree
# is chowned. (The oracle attest stores in
# prototype/satd-oracle/attest.py carry the same resistance
# since the round recorded in CHANGELOG.md.)


def _refuse_hard_linked(info, path, description):
    """Refuse a durable file with ``st_nlink != 1``.

    ``info`` is an fstat/lstat result for ``path``; callers pass
    fstat of the opened descriptor wherever they hold one, so
    the inode checked is the inode used. A hard-linked ledger
    is reachable under a second name whose lock is a different
    file, so two writers could hold "different" locks over one
    ledger and fork it at the first atomic-replace write; a
    hard-linked (or unlinked, ``st_nlink`` 0) lock file can be
    replaced through its alias, or no longer be the inode a
    newcomer locks. Either way the operator must restore
    exactly one name -- the ledger never unlinks anything on
    the operator's behalf.
    """
    if info.st_nlink != 1:
        raise LedgerError(
            f"{description} file {path} has {info.st_nlink} "
            "hard links; refusing -- a hard-linked alias reaches "
            "the same file under a name with a different lock, "
            "bypassing the save lock. Remove the extra hard "
            "link(s) (keep exactly one name for the file), then "
            "retry")


def _refuse_foreign_owned(info, path, description):
    """Refuse a durable file not owned by the effective user.

    ``info`` is an fstat/lstat result for ``path``; callers pass
    fstat of the opened descriptor wherever they hold one, so
    the inode checked is the inode used, and additionally lstat
    an existing ledger/lock name before opening it, so a
    foreign-owned file that cannot even be opened (mode 0600
    under another uid, or fs.protected_regular in a sticky
    directory) still refuses explicitly as foreign-owned. The
    match is exact: root-owned files are not exempt, unlike
    directories in _check_ledger_directory_chain, because the
    lock semantics require owning the lock inode -- its owner
    can unlink/replace it at will (the sticky bit does not bind
    the file owner), defeating the save lock, and a non-owner
    cannot fchmod it to 0600. A foreign-owned ledger likewise
    was not written by this user. A root process has effective
    uid 0 and matches root-owned files. Where there is no
    effective uid (non-POSIX, where fcntl is unavailable anyway
    and save refuses) the comparison has nothing to compare
    against and is skipped.
    """
    if not hasattr(os, "geteuid"):
        return
    effective_uid = os.geteuid()
    if info.st_uid != effective_uid:
        raise LedgerError(
            f"{description} file {path} is owned by uid "
            f"{info.st_uid}, not this process's effective user "
            f"(uid {effective_uid}); refusing -- a lock inode "
            "owned by another user can be unlinked or replaced "
            "by that user at will (the sticky bit does not bind "
            "the file owner), defeating the save lock, and a "
            "foreign-owned ledger was not written by this user. "
            "Remove the foreign-owned file (for example a "
            "squatted lock name in a shared directory), chown "
            "it to this user, or run as the owning user, then "
            "retry")


def _check_ledger_directory_chain(path):
    """Refuse an unsafe directory chain for the ledger file.

    The parent directory must exist, and neither it nor any
    ancestor directory up to the filesystem root may be writable
    by group or others unless it has the sticky bit: in a
    writable non-sticky parent another local user can unlink
    and replace the mode-0600 ledger and lock files despite
    their permissions, and in a writable non-sticky ancestor
    they can rename the whole ledger directory aside and
    substitute their own tree, defeating the same lock one
    level up. Sticky writable directories (1777, like /tmp) are
    allowed at any level because only an entry's owner (or the
    directory owner) may unlink/rename it there. Every
    directory in the chain must additionally be owned by this
    process's effective user or by root: a directory's owner
    can change its mode and rename entries in it regardless of
    the mode bits (the sticky bit does not bind the directory
    owner), so another user's directory anywhere in the chain
    could substitute the ledger tree even with every mode
    safe. The chain is walked on the resolved (symlink-free)
    parent path, each directory checked via fstat on an opened
    descriptor so the directory checked is the one the path
    resolves into. Mode 0700 for the ledger directory remains
    the recommendation; the checks are the floor, not the goal.
    """
    parent = os.path.dirname(os.path.abspath(path))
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
                raise LedgerError(
                    f"ledger directory {parent} does not exist "
                    "or cannot be opened; create it (mode 0700 "
                    "recommended) before saving -- the ledger "
                    f"does not create directories implicitly "
                    f"({exc})") from None
            raise LedgerError(
                f"ledger ancestor directory {directory} cannot "
                "be opened to verify it is safe for the ledger "
                f"({exc}); refusing") from None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise LedgerError(
                f"ledger directory {directory} is not a "
                "directory; refusing")
        if effective_uid is not None and info.st_uid not in (
                0, effective_uid):
            where = ("directory" if index == 0
                     else "ancestor directory")
            raise LedgerError(
                f"ledger {where} {directory} is owned by uid "
                f"{info.st_uid}, neither this process's "
                f"effective user (uid {effective_uid}) nor root; "
                "refusing -- that user could rename the ledger "
                "tree aside and substitute their own despite "
                "the mode-0600 ledger and lock files. Keep the "
                "ledger under directories owned by this user "
                "(mode 0700 recommended for the ledger directory "
                "itself) or by root")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            if index == 0:
                raise LedgerError(
                    f"ledger directory {parent} is writable by "
                    "group or others (mode "
                    f"{stat.S_IMODE(info.st_mode):04o}) without "
                    "the sticky bit; refusing -- another local "
                    "user could unlink and replace the ledger "
                    "and lock files despite their mode 0600. Use "
                    "a directory only this user can write (mode "
                    "0700 recommended), or a sticky shared "
                    "directory (mode 1777)")
            raise LedgerError(
                f"ledger ancestor directory {directory} is "
                "writable by group or others (mode "
                f"{stat.S_IMODE(info.st_mode):04o}) without the "
                "sticky bit; refusing -- another local user "
                "could rename the ledger directory aside and "
                "substitute their own tree despite the mode-0600 "
                "ledger and lock files. Keep the ledger under "
                "ancestors only this user can write (mode 0700 "
                "recommended for the ledger directory itself), "
                "or under a sticky shared directory (mode 1777)")


def _classify_ledger_file(path):
    """lstat-classify the ledger path, refusing an unsafe name.

    Returns the lstat result, or None when nothing exists at
    ``path`` yet. A symlink (an alias name carrying a different
    lock, exactly like a hard link), a non-regular file, a
    foreign-owned file, or a hard-linked file refuses. This is
    the name-level check; callers that open the file re-check
    via fstat on the descriptor they actually use, with the
    inode compared against this lstat.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LedgerError(
            f"cannot stat ledger file {path}: {exc}; refusing") \
            from None
    if stat.S_ISLNK(info.st_mode):
        raise LedgerError(
            f"ledger path {path} is a symlink; refusing -- a "
            "symlinked alias reaches the same ledger under a "
            "name with a different lock, bypassing the save "
            "lock. Use the ledger's real path (exactly one "
            "name), then retry")
    if not stat.S_ISREG(info.st_mode):
        raise LedgerError(
            f"ledger path {path} is not a regular file; refusing")
    _refuse_foreign_owned(info, path, "ledger")
    _refuse_hard_linked(info, path, "ledger")
    return info


def _check_existing_ledger_file(path):
    """Refuse an aliased/foreign ledger before any lock is made.

    Returns True when a regular ledger file exists at ``path``,
    False when nothing does (creation takes the name later, at
    the atomic rename). Ownership is checked on the lstat
    first, so a foreign-owned file this process cannot even
    open (mode 0600 under another uid) refuses explicitly as
    foreign-owned rather than as a bare open failure, and again
    with fstat on the opened descriptor; the inode is compared
    with the lstat that classified the path, so a file swapped
    in between refuses instead of being checked in place of the
    file that will be used. Nothing is read beyond metadata,
    and nothing is created or modified on refusal -- in
    particular no lock file, so a refused alias name leaves no
    ``<alias>.lock`` behind.
    """
    before = _classify_ledger_file(path)
    if before is None:
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise LedgerError(
            f"cannot open ledger file {path} to verify its "
            f"ownership and hard links: {exc}; refusing") \
            from None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode) or (
            (info.st_dev, info.st_ino)
            != (before.st_dev, before.st_ino)):
        raise LedgerError(
            f"ledger file {path} changed while it was being "
            "checked; refusing -- retry once the directory is "
            "quiet")
    _refuse_foreign_owned(info, path, "ledger")
    _refuse_hard_linked(info, path, "ledger")
    return True


def _check_held_ledger_lock(fd, lock_path):
    """Refuse a save under a lock inode that was tampered with.

    The held descriptor must still name a regular file with
    exactly one hard link, owned by this user, and the lock
    path must still name that same inode: a lock file unlinked
    (``st_nlink`` 0), hard-linked, chowned, or replaced
    mid-save means a newcomer would lock a different inode and
    save concurrently, so the write refuses instead of
    persisting unexcluded. (The lock is held only across one
    save, so the window is small; the check is the same one
    the engine store makes on every save.)
    """
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise LedgerError(
            f"ledger lock {lock_path} is not a regular file")
    _refuse_foreign_owned(info, lock_path, "ledger lock")
    _refuse_hard_linked(info, lock_path, "ledger lock")
    try:
        named = os.lstat(lock_path)
    except OSError as exc:
        raise LedgerError(
            f"cannot stat ledger lock file {lock_path}: {exc}; "
            "refusing to save under a lock whose name is gone") \
            from None
    if not stat.S_ISREG(named.st_mode) or (
            (named.st_dev, named.st_ino)
            != (info.st_dev, info.st_ino)):
        raise LedgerError(
            f"ledger lock {lock_path} no longer names the lock "
            "inode this save holds; refusing to save -- the "
            "lock file was replaced mid-save, so another writer "
            "could hold the replacement concurrently. Retry "
            "once the directory is quiet")


def _strict_json_object(pairs):
    """object_pairs_hook refusing duplicate keys at any depth.

    Premise check 2026-12-13: the ledger file was read with plain
    json.load, so a file carrying two "vaults" objects loaded with
    the second silently replacing the first -- the file an auditor
    reads is not the state the ledger operates on, and status()
    cannot flag what the parser already discarded. The writer
    never emits duplicates; a file that has them is refused whole.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise LedgerError(f"duplicate JSON key in ledger file: {key}")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    # NaN/Infinity/-Infinity are not JSON; Python's parser accepts
    # them by default and a NaN fund balance then poisons every
    # comparison the mismatch checks make.
    raise LedgerError(f"non-JSON constant in ledger file: {name}")


def _finite_json_float(text):
    # parse_constant catches only the literal Infinity/NaN tokens.
    # A syntactically valid JSON number that overflows float
    # (1e999) parses to inf silently -- premise check 2026-12-14:
    # an insurance_fund_cents of 1e999 loaded, status() printed
    # the invalid JSON token Infinity, and save() then crashed
    # with a raw ValueError (allow_nan=False) instead of the
    # loader refusing the file whole. The oracle's exchange
    # parser already gates this; the ledger loader now matches.
    value = float(text)
    if not math.isfinite(value):
        raise LedgerError(
            f"non-finite JSON number in ledger file: {text}")
    return value


# The exact top-level shape save() writes. The WP6 trio is absent
# in pre-WP6 files (all three or none -- a partial trio is a
# hand-edit, not a writer shape); anything else is refused at
# load, because a future format must bump "version", not smuggle
# fields past a version-1 reader. Values inside the shape that
# status() can flag (fund balances, vault records) are still
# flagged there, not refused here.
_LEDGER_REQUIRED_KEYS = {"version", "vaults", "events",
                         "insurance_fund_cents"}
_LEDGER_WP6_KEYS = {"insurance_fund_sats", "insurance_fund_seeds",
                    "haircuts"}

# The exact record shapes the writers emit: propose() for a vault
# record, _transition()/propose() for an event. Premise check
# 2026-12-13: every re-derivation audit checks the fields it
# knows, so a field no writer writes -- a hand-added
# "beneficiary"/"private_key" on a vault, an "operator_note" on
# an event, an orphan event for a vault that does not exist, a
# vault record filed under a different dict key than its own
# vault_id -- passed every audit and status() with no flag, and
# the vault still accrued fees: unaudited content, secrets
# included, could ride inside the state file that serves as WP5
# evidence. A vault record may lack fields a pre-guard writer
# had not added yet (the other audits flag those); it may never
# carry extra ones. An event counts only in exact writer shape
# and only for a vault the ledger holds.
_VAULT_FIELDS = {
    "vault_id", "state", "user_pubkey", "hp_pubkey",
    "oracle_pubkey", "oracle_set_id", "mint_cents", "p0_cents",
    "collateral_sats_per_side", "total_sats", "created_at",
    "maturity_at", "roll_trigger_bps", "range_min_bps",
    "range_max_bps", "mint_fee_bps", "redeem_fee_bps",
    "stability_fee_bps_annual", "cet_fee_sats",
    "refund_fee_per_side_sats", "rolled_from", "funding_address",
    "funding_aggregate_pubkey", "funding_output_key",
    "user_payout_address", "hp_payout_address", "funding",
    "satd_minted_cents", "fees", "settlement", "refund",
    "redeemable_immediately",
}
_EMPTY_SET = frozenset()
_EVENT_FIELDS = {"ts", "vault_id", "from", "to", "attestation",
                 "txids", "detail"}


def _load_ledger_file(path):
    """Read a ledger file strictly, or refuse it as LedgerError.

    Returns (data, digest): the sha256 of the exact bytes read,
    which save() re-checks under the ledger lock so a writer
    operating on a stale load refuses instead of silently
    overwriting another writer's booking (lost-update gate).

    Before this, a non-object file crashed with AttributeError, a
    file missing "vaults" loaded and crashed status() with
    KeyError, and version 999 (or true, which equals 1) loaded
    and operated as version 1 -- every one a traceback or a silent
    misread instead of a refusal the CLI can report.

    The name is classified before opening (symlink, non-regular,
    foreign-owned, or hard-linked refuses -- an alias name
    carries a different save lock and would fork the ledger at
    the first atomic-replace write), and the descriptor actually
    read is re-checked via fstat with its inode compared
    against the classifying lstat, so the file checked is the
    file loaded. Load holds no lock (the lock is save-only), so
    this is a point-in-time check; save re-checks everything
    under the lock before writing."""
    checked = _classify_ledger_file(path)
    if checked is None:
        raise LedgerError(
            f"cannot read ledger file {path}: no such file")
    try:
        fd = os.open(path, os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                    (info.st_dev, info.st_ino)
                    != (checked.st_dev, checked.st_ino)):
                raise LedgerError(
                    f"ledger file {path} changed while it was "
                    "being checked; refusing to load -- retry "
                    "once the directory is quiet")
            _refuse_foreign_owned(info, path, "ledger")
            _refuse_hard_linked(info, path, "ledger")
            if info.st_size > MAX_LEDGER_BYTES:
                raise LedgerError(
                    f"ledger file {path} is {info.st_size} bytes, "
                    f"past the declared {MAX_LEDGER_BYTES}-byte "
                    f"ceiling for a ledger; refusing before reading "
                    f"it -- a ledger this writer derived cannot be "
                    f"that large, so the file is foreign or corrupted")
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_LEDGER_BYTES:
                    raise LedgerError(
                        f"ledger file {path} grew past the declared "
                        f"{MAX_LEDGER_BYTES}-byte ceiling while it "
                        f"was being read; refusing")
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except LedgerError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        # RecursionError: a deeply nested document escapes the
        # ValueError handler as a traceback (premise check
        # 2026-12-14, CLI boundary gate).
        raise LedgerError(f"cannot read ledger file {path}: {exc}") \
            from None
    if not isinstance(data, dict):
        raise LedgerError("ledger file is not a JSON object")
    keys = set(data)
    if not _LEDGER_REQUIRED_KEYS <= keys:
        missing = sorted(_LEDGER_REQUIRED_KEYS - keys)
        raise LedgerError(
            f"ledger file is missing top-level keys: {missing}")
    if keys - _LEDGER_REQUIRED_KEYS - _LEDGER_WP6_KEYS:
        extra = sorted(keys - _LEDGER_REQUIRED_KEYS - _LEDGER_WP6_KEYS)
        raise LedgerError(
            f"ledger file has unknown top-level keys: {extra}")
    if keys & _LEDGER_WP6_KEYS not in (set(), _LEDGER_WP6_KEYS):
        raise LedgerError(
            "ledger file has a partial WP6 field set: "
            f"{sorted(keys & _LEDGER_WP6_KEYS)}")
    if type(data["version"]) is not int or data["version"] != 1:
        raise LedgerError(
            f"unsupported ledger version: {data['version']!r}")
    if not isinstance(data["vaults"], dict):
        raise LedgerError("ledger vaults is not a JSON object")
    if not isinstance(data["events"], list):
        raise LedgerError("ledger events is not a JSON array")
    for field in ("insurance_fund_seeds", "haircuts"):
        if field in data and not isinstance(data[field], list):
            raise LedgerError(f"ledger {field} is not a JSON array")
    return data, hashlib.sha256(raw).hexdigest()


def _require_math_int(name, value, minimum):
    """Refuse a degenerate payout-math input (premise check
    2026-12-15): the helpers below divided by a zero price and,
    worse, a negative price or notional produced a split with a
    negative user share and an HP share above the vault total —
    conservation held arithmetically, so nothing downstream
    flagged it. Internal callers already validate positivity;
    this keeps a direct caller from minting a nonsense split.
    Mirrors satd-vault cet.rs, which returns None at price 0."""
    if type(value) is not int or value < minimum:
        raise ValueError(
            f"{name} must be an integer >= {minimum}, not {value!r}")


def collateral_sats(mint_cents, p0_cents):
    """C_sats per side: floor(M_cents / P0_cents * 1e8), spec section 3."""
    _require_math_int("mint_cents", mint_cents, 0)
    _require_math_int("p0_cents", p0_cents, 1)
    return mint_cents * SATS_PER_BTC // p0_cents


def owed_sats(mint_cents, p1_cents):
    """Satoshis the user is owed at a price: floor(M / P1), unclamped
    (AUD-13: the floor that defines C_sats, matching Rust cet.rs;
    round-half-up created one satoshi against the re-locked
    collateral at $117,000). Below the DLC floor this exceeds the
    vault total -- the excess is the gap shortfall (spec section 7).
    """
    _require_math_int("mint_cents", mint_cents, 0)
    _require_math_int("p1_cents", p1_cents, 1)
    return mint_cents * SATS_PER_BTC // p1_cents


def settle_sats(mint_cents, total_sats, p1_cents):
    """Exact split at a price, mirroring satd-vault cet.rs::settle_sats.

    user = floor(M_cents * 1e8 / p1_cents), clamped to
    [0, total]; hp = total - user, so user + hp == total always.
    A zero or negative price refuses (ValueError): the split is
    undefined there and must not masquerade as the floor split.
    """
    _require_math_int("total_sats", total_sats, 0)
    user = min(owed_sats(mint_cents, p1_cents), total_sats)
    return user, total_sats - user


def fund_target_sats(supply_cents, p0_cents, fund_bps=FUND_TARGET_BPS):
    """Insurance-fund target in satoshis: fund_bps of supply, valued
    at the entry price, round-half-up. Mirrors
    simulate.py::fund_target_btc (10.5% of a $10,000 vault at $90,000
    is 1,166,667 sats; of $10,000,000 supply, 11.67 BTC). The fund is
    held in BTC, so at a crash price P1 it pays fund_sats marked at
    P1, not its entry-price value (adversarial review C2)."""
    _require_math_int("supply_cents", supply_cents, 0)
    _require_math_int("p0_cents", p0_cents, 1)
    _require_math_int("fund_bps", fund_bps, 0)
    num = supply_cents * fund_bps * SATS_PER_BTC
    den = 10_000 * p0_cents
    return (2 * num + den) // (2 * den)


def cet_for_price(mint_cents, p0_cents, total_sats, p1_cents):
    """The CET that settles a price: nearest 0.5% grid step, or None
    outside [0.5x, 2.0x] of P0 (spec section 4.2). Mirrors
    satd-vault cet.rs::cet_for_price, including the boundary rule: a
    price one cent outside the floor/cap grid price has no CET. A
    zero/negative entry or settlement price likewise has no CET
    (it previously divided by p0_cents when both were zero)."""
    if type(p0_cents) is not int or type(p1_cents) is not int \
            or p0_cents <= 0 or p1_cents <= 0:
        return None

    def grid_price(step):
        bps = RANGE_MIN_BPS + step * CET_STEP_BPS
        return (p0_cents * bps + 5_000) // 10_000, bps

    floor_price, _ = grid_price(0)
    cap_price, _ = grid_price(CET_COUNT - 1)
    if p1_cents < floor_price or p1_cents > cap_price:
        return None
    # AUD-12, integration 2026-12-17: ONE exact integer comparison,
    # identical to satd-oracle oracle.nearest_cet_step, frost
    # outcome_v2, and Rust cet::nearest_step. The old price -> bps ->
    # step double rounding moved the step-101 boundary at
    # P0 = $90,000 from the $90,225.00 midpoint down to $90,220.50,
    # a systematic half-bp transfer, not noise. Nearest exact
    # rational grid price wins; an exact midpoint tie goes to the
    # even step (round-half-to-even).
    distances = [abs(p1_cents * 10_000
                     - p0_cents * (RANGE_MIN_BPS + k * CET_STEP_BPS))
                 for k in range(CET_COUNT)]
    best = min(distances)
    minimisers = [k for k, d in enumerate(distances) if d == best]
    even = [k for k in minimisers if k % 2 == 0]
    step = even[0] if even else minimisers[0]
    price_cents, price_bps = grid_price(step)
    user, hp = settle_sats(mint_cents, total_sats, price_cents)
    return {
        "step": step,
        "price_bps": price_bps,
        "price_cents": price_cents,
        "user_sats": user,
        "hp_sats": hp,
    }


class Ledger:
    """JSON-file ledger: vaults, fee/fund accounting, transition log.

    Every state transition appends an event with the vault id, the
    attestation (when one caused it), and the Signet transaction ids
    known at that point (PHASE1_PLAN.md WP4 acceptance). Offline
    fixture ids are stored with their mode so they can never be
    mistaken for Signet transactions.
    """

    def __init__(self, path=None):
        self.path = path
        # Digest of the file bytes this state was loaded from
        # (None: no file existed at load). save() refuses when
        # the file no longer matches it (lost-update gate).
        self._loaded_digest = None
        # lexists, not exists: a dangling symlink at the ledger
        # path is a planted alias name, not "no ledger yet" --
        # it must refuse at load instead of starting empty and
        # replacing the link on save.
        if path and os.path.lexists(path):
            self.data, self._loaded_digest = _load_ledger_file(path)
            # WP6 fields, absent in pre-WP6 ledger files.
            self.data.setdefault("insurance_fund_sats", 0)
            self.data.setdefault("insurance_fund_seeds", [])
            self.data.setdefault("haircuts", [])
        else:
            self.data = {
                "version": 1,
                "vaults": {},
                "events": [],
                # Accounting only, in USD cents of fee income earmarked
                # for the fund (spec section 7: fee income accrues in
                # SATD and is converted to BTC via the redeem path;
                # that conversion is not modelled in Phase 1).
                "insurance_fund_cents": 0,
                # The fund itself, in satoshis (spec section 7: held
                # in BTC). Seeded explicitly for the WP6 demo; fee
                # conversion into it is not modelled in Phase 1.
                "insurance_fund_sats": 0,
                "insurance_fund_seeds": [],
                "haircuts": [],
            }

    @contextlib.contextmanager
    def _ledger_lock(self):
        """Exclusive advisory lock beside the ledger file.

        Mirrors the oracle outcome lock: created 0600, never
        followed through a symlink, never unlinked (unlinking
        would let a waiter and a newcomer hold locks on different
        inodes); an empty ``<ledger>.lock`` file beside the ledger
        is expected. Without ``fcntl`` (non-POSIX) saving refuses
        rather than writing unlocked.

        An existing lock name is classified and ownership-checked
        via lstat before it is opened: a symlink or non-regular
        squat (fifo, directory, device) refuses instead of being
        flocked, and a foreign-owned squat may not even open
        (fs.protected_regular in a sticky directory, or mode
        0600) and must refuse explicitly as foreign-owned, never
        be adopted -- its owner could unlink/replace the inode
        at will (the sticky bit does not bind the file owner),
        defeating the save lock. After opening, the descriptor
        actually locked is hard-link/ownership-checked via fstat
        before any fchmod/flock: a squatted world-writable lock
        name opens fine but fchmod would fail, and a hard-linked
        lock can be replaced through its alias. Yields the held
        lock descriptor so save() can re-verify the held inode
        before the rename.
        """
        if fcntl is None:
            raise LedgerError(
                "no fcntl on this platform, so the ledger "
                "lost-update lock cannot be held; refusing to "
                "save unlocked -- run the CLI on a POSIX machine")
        lock_path = self.path + ".lock"
        try:
            existing = os.lstat(lock_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise LedgerError(
                f"cannot stat ledger lock file {lock_path}: "
                f"{exc}; refusing") from None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise LedgerError(
                    f"ledger lock {lock_path} is a symlink; "
                    "refusing")
            if not stat.S_ISREG(existing.st_mode):
                raise LedgerError(
                    f"ledger lock {lock_path} is not a regular file")
            _refuse_foreign_owned(existing, lock_path, "ledger lock")
        try:
            fd = os.open(lock_path,
                         os.O_RDWR | os.O_CREAT
                         | getattr(os, "O_NOFOLLOW", 0),
                         0o600)
        except OSError as exc:
            raise LedgerError(
                f"cannot open ledger lock {lock_path}: {exc}") \
                from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise LedgerError(
                    f"ledger lock {lock_path} is not a regular file")
            _refuse_foreign_owned(info, lock_path, "ledger lock")
            _refuse_hard_linked(info, lock_path, "ledger lock")
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise LedgerError(
                    f"cannot lock ledger lock {lock_path}: {exc}") \
                    from None
            yield fd
        finally:
            os.close(fd)  # closing releases the flock

    def save(self):
        """Write the ledger durably, never through a planted path,
        and never over another writer's booking.

        Premise check 2026-12-14: the old save wrote to the
        predictable ``<path>.tmp`` with a plain open(), so a symlink
        planted there was followed -- the save overwrote the link's
        target and the ledger path itself became that symlink
        (reproduced); and with no fsync, a crash after a booked
        transition could resurrect the previous ledger or an empty
        file, the same failure the oracle event-state gate closed
        for the nonce burn. The ledger is the WP5 evidence record,
        so it gets the same treatment: an exclusive temp file in
        the ledger's own directory (mode 0600 for a new ledger, the
        existing ledger's mode preserved on rewrite), fsynced
        before it takes the ledger's name, directory fsynced after.
        NaN/Infinity refuse instead of writing a file the strict
        loader would reject.

        Premise check 2026-12-14 (lost-update gate): every CLI
        command loads the ledger, mutates it, and saves, with no
        exclusion between processes -- two commands started
        together (a double-run, cron plus manual, settle racing
        cancel) both loaded the same state, both reported success,
        and the second save silently erased the first booking
        (reproduced: two concurrent fund seeds of 500 and 700
        sats on a 1,000-sat fund left 1,700, not 2,200). The
        oracle outcome lock closed the same shape for signing;
        the ledger now holds an advisory flock on
        ``<ledger>.lock`` across check-and-replace and refuses
        when the file's digest no longer matches the bytes this
        state was loaded from, so the stale writer reloads and
        retries instead of overwriting. The lock is held only
        for the save itself, never across node/API reads.

        Filesystem aliasing/replacement resistance (2026-12-16,
        parity with the engine store; see the helpers above):
        before the lock file is created or opened, the
        parent/ancestor directory chain and any existing ledger
        file (hard-linked, symlinked, non-regular, or
        foreign-owned refuses, with no lock created) are
        checked, so an alias name carrying a different lock
        cannot save over the same ledger concurrently and fork
        it at the atomic rename. Once the lock is held -- the
        blocking flock wait is a window too -- the chain, the
        held lock inode, and the ledger file (lstat, then fstat
        plus inode comparison on the descriptor the digest is
        read from) are re-checked before the temp write, and
        again before the rename, so aliasing appearing mid-save
        refuses byte-identically with the temp file removed.
        """
        if not self.path:
            return
        try:
            payload = (json.dumps(self.data, indent=2,
                                  sort_keys=True,
                                  allow_nan=False)
                       + "\n").encode("utf-8")
        except ValueError as exc:
            raise LedgerError(
                f"ledger state is not writable JSON: {exc}") \
                from None
        directory = os.path.dirname(os.path.abspath(self.path))
        # Aliasing/replacement resistance first, before the lock
        # file is created or opened: an unsafe directory chain
        # or a hard-linked/symlinked/foreign-owned ledger
        # refuses with nothing created, so an alias name
        # carrying a different lock cannot save over the same
        # ledger concurrently and fork it at the rename.
        _check_ledger_directory_chain(self.path)
        _check_existing_ledger_file(self.path)
        with self._ledger_lock() as lock_fd:
            # Re-verify once the lock is held: the blocking
            # flock wait is a window in which the chain could
            # have been made writable or the ledger aliased.
            _check_ledger_directory_chain(self.path)
            _check_held_ledger_lock(lock_fd, self.path + ".lock")
            checked = _classify_ledger_file(self.path)
            mode = 0o600
            if checked is None:
                current = None
            else:
                # The digest is read from the descriptor that
                # was ownership/hard-link-checked via fstat,
                # with its inode compared against the lstat
                # that classified the path.
                try:
                    fd = os.open(
                        self.path,
                        os.O_RDONLY
                        | getattr(os, "O_NOFOLLOW", 0))
                except FileNotFoundError:
                    # Vanished between stat and open: not the
                    # file this state was loaded from.
                    current = None
                except OSError as exc:
                    raise LedgerError(
                        f"cannot re-read ledger file {self.path} "
                        f"before saving: {exc}") from None
                else:
                    try:
                        info = os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or (
                                (info.st_dev, info.st_ino)
                                != (checked.st_dev,
                                    checked.st_ino)):
                            raise LedgerError(
                                f"ledger file {self.path} changed "
                                "while it was being checked; "
                                "refusing to save -- retry once "
                                "the directory is quiet")
                        _refuse_foreign_owned(
                            info, self.path, "ledger")
                        _refuse_hard_linked(
                            info, self.path, "ledger")
                        mode = stat.S_IMODE(info.st_mode)
                        digest = hashlib.sha256()
                        while True:
                            chunk = os.read(fd, 65536)
                            if not chunk:
                                break
                            digest.update(chunk)
                        current = digest.hexdigest()
                    except OSError as exc:
                        raise LedgerError(
                            f"cannot re-read ledger file "
                            f"{self.path} before saving: {exc}") \
                            from None
                    finally:
                        os.close(fd)
            if current != self._loaded_digest:
                raise LedgerError(
                    "ledger file changed since it was loaded "
                    "(another writer booked first, or the file "
                    "was edited or removed); refusing to "
                    "overwrite it from stale state -- reload "
                    "and retry the operation")
            fd, tmp = tempfile.mkstemp(
                dir=directory,
                prefix=os.path.basename(self.path) + ".",
                suffix=".tmp")
            try:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "wb") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
                # Re-check immediately before the rename: a
                # directory made writable, a lock unlinked or
                # replaced, or a symlink/hard link/foreign owner
                # swapped in after the checks above must still
                # be refused byte-identically (the temp file is
                # removed by the handler below), never renamed
                # over.
                _check_ledger_directory_chain(self.path)
                _check_held_ledger_lock(
                    lock_fd, self.path + ".lock")
                named = _classify_ledger_file(self.path)
                if (named is None) != (checked is None) or (
                        named is not None
                        and (named.st_dev, named.st_ino)
                        != (checked.st_dev, checked.st_ino)):
                    raise LedgerError(
                        f"ledger file {self.path} was replaced "
                        "while saving; refusing to rename over "
                        "it -- reload and retry the operation")
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            # The file now holds exactly these bytes, even if
            # the directory fsync below fails.
            self._loaded_digest = hashlib.sha256(payload).hexdigest()
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    # -- internals -----------------------------------------------------

    def _vault(self, vault_id_hex, *, write=False):
        if not isinstance(vault_id_hex, str):
            raise LedgerError(
                f"vault id must be a string, not {vault_id_hex!r}")
        try:
            vault = self.data["vaults"][vault_id_hex]
        except KeyError:
            raise LedgerError(f"unknown vault: {vault_id_hex}") from None
        if not isinstance(vault, dict):
            raise LedgerError(
                f"vault record is not an object: {vault_id_hex}")
        if write and not (isinstance(vault.get("state"), str)
                          and vault["state"] in TRANSITIONS):
            # Premise check 2026-12-14 (identity/state gate): the
            # checkers flag a record with no writer state (empty
            # record, state deleted or edited to a non-string), but
            # every operation indexed vault["state"] before any
            # checker ran, so fund/activate/settle/cancel died with
            # KeyError/TypeError -- a traceback, not the LedgerError
            # refusal the CLI reports -- and cancel, the safe exit
            # for a bad record, crashed on exactly the records it
            # exists for. A record with no known state has no
            # transition to take (booking CANCELLED would invent an
            # exit over an unknown lock), so writing refuses cleanly
            # and status() keeps flagging it. The type is judged
            # before the TRANSITIONS lookup: `in` on a dict with an
            # unhashable state (JSON array/object) raises.
            raise LedgerError(
                f"vault record {vault_id_hex} carries no writer "
                f"state (state={vault.get('state')!r}); refusing to "
                "operate on a record status() flags as unaudited")
        return vault

    def _transition(self, vault, new_state, *, attestation=None,
                    txids=None, detail=None, now=None,
                    event_vault_id=None):
        old = vault.get("state")
        if not isinstance(old, str) or old not in TRANSITIONS \
                or new_state not in TRANSITIONS[old]:
            raise LedgerError(
                f"illegal transition {old!r} -> {new_state} "
                f"for vault {vault.get('vault_id')!r}"
            )
        vault["state"] = new_state
        self.data["events"].append({
            "ts": int(time.time()) if now is None else int(now),
            # Cancel passes the addressed dict key: a bad record's
            # own vault_id may be deleted or edited to a non-string,
            # and the writer must never append an event naming an
            # id no reader can audit (identity/state gate). Other
            # operations refuse an identity mismatch before any
            # transition, so record id and key already agree there.
            "vault_id": (vault.get("vault_id")
                         if event_vault_id is None
                         else event_vault_id),
            "from": old,
            "to": new_state,
            "attestation": attestation,
            "txids": txids or {},
            "detail": detail or {},
        })

    def _charge_fee(self, vault, kind, fee_cents, fund_share_bps,
                    extra=None):
        fund_cents = fee_cents * fund_share_bps // 10_000
        self.data["insurance_fund_cents"] += fund_cents
        entry = {
            "kind": kind,
            "fee_cents": fee_cents,
            "to_insurance_fund_cents": fund_cents,
        }
        if extra:
            entry.update(extra)
        vault["fees"].append(entry)
        return fund_cents

    def _pinned_oracle_pubkey(self, vault):
        """The oracle key bound at propose time, or None if the record
        is missing it or its set id does not hash from it (pre-guard or
        hand-edited state)."""
        try:
            pinned = bytes.fromhex(vault.get("oracle_pubkey") or "")
            vault_address.validate_xonly_pubkey(pinned)
        except (TypeError, ValueError,
                vault_address.VaultAddressError):
            return None
        if oracle.oracle_set_id(pinned).hex() != vault.get("oracle_set_id"):
            return None
        return pinned

    def _unaudited_vaults(self):
        """Dict keys whose vault record is not in writer shape:
        not an object, carrying a field propose() never writes,
        or filed under a key that is not its own vault_id (the
        audits read the record, operations address it by key --
        a renamed record operated under one id and audited under
        another). Never raises."""
        bad = []
        for key, record in self.data.get("vaults", {}).items():
            if not isinstance(record, dict) \
                    or set(record) - _VAULT_FIELDS \
                    or record.get("vault_id") != key:
                bad.append(key)
        return sorted(bad, key=str)

    def _unaudited_event_count(self):
        """Events not in exact writer shape, or naming a vault
        the ledger does not hold: the transition log is the
        evidence every re-derivation reads, so an entry no writer
        could have appended is unaudited content in it. Never
        raises -- including on unhashable hand-edited values
        (a JSON array/object where a string belongs), which
        crashed status() with TypeError instead of being flagged
        (premise check 2026-12-14, unhashable-record gate; the
        same guard now covers state, rolled_from, txids, haircut
        vault ids, non-string pubkeys, and fee-entry kind -- a
        dict key in the activation share table -- in every
        checker)."""
        vaults = self.data.get("vaults", {})
        count = 0
        for event in self.data.get("events", []):
            if not isinstance(event, dict) \
                    or set(event) != _EVENT_FIELDS \
                    or not isinstance(event.get("vault_id"), str) \
                    or event.get("vault_id") not in vaults:
                count += 1
        return count

    def _shape_mismatches(self, vault):
        mismatches = []
        if not isinstance(vault, dict) \
                or set(vault) - _VAULT_FIELDS:
            mismatches.append("vault_fields")
        elif not isinstance(vault.get("vault_id"), str) \
                or self.data.get("vaults", {}).get(
                    vault["vault_id"]) is not vault:
            # A non-string vault_id (JSON array/object) crashed this
            # checker with TypeError: unhashable -- the one dict-key
            # lookup the unhashable-record gate missed, reached from
            # every operation's exact-shape refusal (identity/state
            # gate, 2026-12-14). Checkers flag, never raise.
            mismatches.append("vault_key")
        if self._unaudited_event_count():
            mismatches.append("events")
        return mismatches

    def _require_exact_shape(self, vault):
        """Refuse to move a vault whose record, or the event log
        it is audited against, carries unaudited content (see
        _VAULT_FIELDS), state unchanged. Cancel is exempt: it is
        the safe exit for a bad record, and stays flagged."""
        mismatches = self._shape_mismatches(vault)
        if mismatches:
            raise LedgerError(
                "vault record or event log carries fields no "
                f"writer emits: {', '.join(mismatches)}; refusing "
                "to fund, mint, settle, roll, or draw the "
                "insurance fund against unaudited content")

    def _terms_mismatches(self, vault):
        """Every recorded term that does not re-derive from the
        primitive fields (party/oracle keys, mint, entry price,
        creation time), as a list of field names; [] when the
        record is exactly what propose() would have written.

        Premise check 2026-12-13: the derived fields were trusted
        as recorded, so hand-editing collateral_sats_per_side and
        total_sats down 10x funded (signet evidence matched the
        edited amount) and activated a full $10,000 mint against a
        tenth of the lock, with status() flagging nothing. The
        Rust crate had the same hole in its public VaultTerms
        fields; both sides now re-derive. Never raises: malformed
        primitives are themselves the mismatch, so status() can
        flag hand-edited state instead of crashing on it."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        mismatches = []
        mint = vault.get("mint_cents")
        p0 = vault.get("p0_cents")
        created = vault.get("created_at")
        if not is_int(mint) or mint <= 0 or mint > MAX_U64:
            mismatches.append("mint_cents")
        # P0 is bounded tighter than the u64 encoding: its 2.0x
        # cap grid price must stay inside u64 cents (MAX_P0_CENTS),
        # or the Rust signer refuses the terms this record books.
        if not is_int(p0) or p0 <= 0 or p0 > MAX_P0_CENTS:
            mismatches.append("p0_cents")
        if not is_int(created) or created < 0 \
                or created > MAX_U64 - MATURITY_SECONDS:
            mismatches.append("created_at")
        try:
            user_pk = bytes.fromhex(vault.get("user_pubkey") or "")
            hp_pk = bytes.fromhex(vault.get("hp_pubkey") or "")
            if not (_is_point(user_pk) and _is_point(hp_pk)):
                raise vault_address.VaultAddressError("not a point")
            if user_pk[1:] == hp_pk[1:]:
                # Identical or negation pair (same x, opposite
                # parity): one secret controls both halves of the
                # 2-of-2 and both payout addresses coincide
                # (key-separation gate, 2026-12-14).
                raise vault_address.VaultAddressError(
                    "party keys share an x-coordinate")
        except (TypeError, ValueError,
                vault_address.VaultAddressError):
            mismatches.append("party_pubkeys")
            user_pk = hp_pk = None
        pinned_oracle = self._pinned_oracle_pubkey(vault)
        if pinned_oracle is None or (
                user_pk is not None
                and pinned_oracle in (user_pk[1:], hp_pk[1:])):
            # An oracle key equal to a party's x-coordinate is that
            # party wearing the oracle hat: it can attest any price
            # and sign any CET outcome for its own vault.
            mismatches.append("oracle_pubkey")
        if mismatches:
            return mismatches
        c_sats = collateral_sats(mint, p0)
        if c_sats < MIN_COLLATERAL_SATS or c_sats > MAX_COLLATERAL_SATS:
            mismatches.append("collateral_sats_per_side")
        expected = {
            "vault_id": oracle.vault_id(
                user_pk, hp_pk, p0, mint, created).hex(),
            "collateral_sats_per_side": c_sats,
            "total_sats": 2 * c_sats,
            "maturity_at": created + MATURITY_SECONDS,
            "roll_trigger_bps": ROLL_TRIGGER_BPS,
            "range_min_bps": RANGE_MIN_BPS,
            "range_max_bps": RANGE_MAX_BPS,
            "mint_fee_bps": MINT_FEE_BPS,
            "redeem_fee_bps": REDEEM_FEE_BPS,
            "stability_fee_bps_annual": STABILITY_FEE_BPS_ANNUAL,
            "user_payout_address": vault_address.payout_address(user_pk),
            "hp_payout_address": vault_address.payout_address(hp_pk),
        }
        funding = vault_address.funding_address(user_pk, hp_pk)
        expected["funding_address"] = funding["address"]
        expected["funding_aggregate_pubkey"] = funding["aggregate_pubkey"]
        expected["funding_output_key"] = funding["output_key"]
        for field, value in expected.items():
            if vault.get(field) != value and field not in mismatches:
                mismatches.append(field)
        # The agreed exit fees are primitive terms (like the mint):
        # they cannot re-derive from other fields, but they must be
        # present, at or above the minimum relay fee, and leave
        # every exit above dust -- the floor CET pays the user
        # 2C - cet_fee, the joint refund
        # returns each side C - refund_fee_per_side. A record with
        # no agreed fee bound (legacy/hand-edited) is flagged, never
        # settled against whatever fee the evidence implies.
        cet_fee, refund_fee = _agreed_exit_fees(vault)
        if cet_fee is None or 2 * c_sats - cet_fee <= P2TR_DUST_SATS:
            mismatches.append("cet_fee_sats")
        if refund_fee is None or c_sats - refund_fee <= P2TR_DUST_SATS:
            mismatches.append("refund_fee_per_side_sats")
        return mismatches

    def _require_terms(self, vault):
        """Refuse to move a vault whose recorded terms do not
        re-derive (see _terms_mismatches), state unchanged.
        Cancel is exempt: it is the safe exit for a bad record."""
        mismatches = self._terms_mismatches(vault)
        if mismatches:
            raise LedgerError(
                "vault terms do not re-derive from the recorded "
                f"keys/mint/price/creation time: {', '.join(mismatches)}; "
                "refusing to fund, mint, settle, roll, or draw the "
                "insurance fund against an edited record")

    def _funding_mismatches(self, vault, index=None):
        """Every way the recorded funding disagrees with the state,
        the vault terms, and the transition log; [] when the record
        is exactly what fund() would have written.

        Premise check 2026-12-13: the state field and the funding
        record were trusted as recorded, so hand-editing a PROPOSED
        vault to FUNDED (funding still None) minted the full
        $9,990 against no lock at all, and downgrading a
        Signet-funded vault's mode to offline-fixture redeemed it
        with no CET evidence while the real lock sat untouched --
        status() flagged neither. The mode decides the CET-evidence
        and verification-clock gates, so it must be re-derived,
        never declared: a vault past PROPOSED needs exactly the
        funding record its single PROPOSED -> FUNDED event booked
        (mode, both txids, bound address), well-formed for its
        mode, paying exactly the collateral to the address derived
        from the keys, with no txid booked anywhere else. Honest
        limit: rewriting the record and the event together still
        passes; that is what the node evidence at fund time is for.
        Never raises, so status() can flag hand-edited state."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        state = vault.get("state")
        if not isinstance(state, str) or state not in TRANSITIONS:
            return ["state"]
        funding = vault.get("funding")
        funded_events = [
            e for e in self._vault_events(vault.get("vault_id"), index)
            if e.get("from") == "PROPOSED" and e.get("to") == "FUNDED"]
        if state == "PROPOSED" or (
                state == "CANCELLED" and funding is None
                and not funded_events):
            # Not yet funded (or cancelled before funding): any
            # funding record or FUNDED event is unaudited.
            return [] if funding is None and not funded_events \
                else ["funding"]
        mismatches = []
        if len(funded_events) != 1:
            mismatches.append("funding_event")
        if not isinstance(funding, dict):
            return mismatches + ["funding"]
        if set(funding) != {"mode", "user_txid", "hp_txid",
                            "user_confirmations", "hp_confirmations",
                            "funding_address", "user_output",
                            "hp_output"}:
            mismatches.append("funding_fields")
        mode = funding.get("mode")
        if mode not in ("signet", "offline-fixture"):
            mismatches.append("funding_mode")
        user_txid, hp_txid = funding.get("user_txid"), \
            funding.get("hp_txid")
        for role, txid in (("user", user_txid), ("hp", hp_txid)):
            if not isinstance(txid, str) or not txid:
                mismatches.append(f"{role}_txid")
            elif mode == "offline-fixture" \
                    and not txid.startswith("fixture-"):
                mismatches.append(f"{role}_txid")
            elif mode == "signet" and not (
                    len(txid) == 64 and txid == txid.lower() and all(
                        c in "0123456789abcdef" for c in txid)):
                mismatches.append(f"{role}_txid")
        if isinstance(user_txid, str) and user_txid == hp_txid:
            mismatches.append("funding_txids")
        for role in ("user", "hp"):
            if not is_int(funding.get(f"{role}_confirmations")) \
                    or funding[f"{role}_confirmations"] < 1:
                mismatches.append(f"{role}_confirmations")
        try:
            bound = vault_address.funding_address(
                bytes.fromhex(vault.get("user_pubkey") or ""),
                bytes.fromhex(vault.get("hp_pubkey") or ""))["address"]
        except (TypeError, ValueError,
                vault_address.VaultAddressError):
            bound = None
        if bound is None or funding.get("funding_address") != bound:
            mismatches.append("funding_address")
        mint, p0 = vault.get("mint_cents"), vault.get("p0_cents")
        collateral = collateral_sats(mint, p0) if (
            is_int(mint) and is_int(p0) and mint > 0 and p0 > 0) else None
        block_times = {}
        for role in ("user", "hp"):
            output = funding.get(f"{role}_output")
            if output is None:
                if mode == "signet":
                    mismatches.append(f"{role}_output")
                continue
            # Signet evidence carries the funding block's timestamp:
            # the proposal window judges when the lock confirmed,
            # not when the operator booked it. Fixture evidence may
            # omit it (the rehearsal clock judges the window).
            keys = {"address", "sats", "vout", "unspent"}
            if mode == "signet" or (isinstance(output, dict)
                                    and "block_time" in output):
                keys = keys | {"block_time"}
            if not isinstance(output, dict) \
                    or set(output) != keys \
                    or output.get("address") != bound \
                    or output.get("sats") != collateral \
                    or not is_int(output.get("vout")) \
                    or output["vout"] < 0 \
                    or output.get("unspent") is not True \
                    or ("block_time" in keys
                        and not is_int(output.get("block_time"))):
                mismatches.append(f"{role}_output")
            elif "block_time" in keys:
                block_times[role] = output["block_time"]
        if len(funded_events) == 1:
            event = funded_events[0]
            created = vault.get("created_at")
            ts = event.get("ts")
            # A Signet booking after the window is labelled
            # confirmed-funding (mirroring confirmed-cet): the lock
            # confirmed inside the window, only the booking is late.
            detail = {"mode": mode, "funding_address": bound}
            if mode == "signet" and is_int(created) and is_int(ts) \
                    and ts > created + PROPOSAL_TIMEOUT_SECONDS:
                detail["booking"] = "confirmed-funding"
            if event.get("txids") != {"user_funding": user_txid,
                                      "hp_funding": hp_txid} \
                    or event.get("detail") != detail:
                mismatches.append("funding_event")
            # The funding must land inside the proposal window
            # (spec section 2: 24 h timeout -> CANCELLED). For
            # Signet that is each funding block's timestamp (miner
            # skew allowed), with the booking at/after both blocks;
            # a fixture has no blocks, so its event stamp is the
            # landing. A landing outside the window is a
            # backdated/stale-P0 lock the writer never books.
            if not is_int(created) or not is_int(ts):
                mismatches.append("funding_event_ts")
            elif mode == "signet":
                if len(block_times) != 2 or any(
                        not created - BLOCK_TIME_SKEW_SECONDS
                        <= bt <= created + PROPOSAL_TIMEOUT_SECONDS
                        + BLOCK_TIME_SKEW_SECONDS
                        for bt in block_times.values()) \
                        or ts < max(block_times.values()) \
                        - BLOCK_TIME_SKEW_SECONDS:
                    mismatches.append("funding_event_ts")
            elif not created <= ts <= (
                    created + PROPOSAL_TIMEOUT_SECONDS):
                mismatches.append("funding_event_ts")
        booked = self._booked_txids()
        for txid in (user_txid, hp_txid):
            holders = booked.get(txid) or [] \
                if isinstance(txid, str) else []
            if len(holders) > 1:
                mismatches.append("duplicate_txid")
                break
        return mismatches

    def _require_funding(self, vault):
        """Refuse to mint, accrue, settle, roll, or draw the fund
        against a funding record that does not re-derive (see
        _funding_mismatches), state unchanged. Cancel is exempt:
        it is the safe exit for a bad record."""
        mismatches = self._funding_mismatches(vault)
        if mismatches:
            raise LedgerError(
                "vault funding record does not re-derive from the "
                "state, terms, and transition log: "
                f"{', '.join(mismatches)}; refusing to mint, "
                "settle, roll, or draw the insurance fund against "
                "an edited record")

    def _activation_mismatches(self, vault, index=None):
        """Every way the recorded mint/fee accounting disagrees
        with the state, the mint, and the transition log; [] when
        the record is exactly what activate() (plus any later fee
        accrual/redeem) would have written.

        Premise check 2026-12-13: activation was trusted as
        recorded, so hand-editing a FUNDED vault to ACTIVE --
        satd_minted_cents still 0, no mint fee, no FUNDED -> ACTIVE
        event -- redeemed the full CET payout with status()
        flagging nothing: the user collected the settlement split
        for SATD that was never minted and never paid the mint
        fee. Editing satd_minted_cents or deleting fee entries on
        a live vault was likewise invisible. A vault past FUNDED
        now needs exactly the activation its single FUNDED ->
        ACTIVE event booked (minted = mint minus the 0.10% fee,
        that fee first in the fee list at its 50% fund share);
        later entries must be stability fees (20% share) whose
        recorded periods run contiguously from the activation
        event, each amount exactly the cumulative 300 bps annual
        formula for its period, and at most one redeem fee,
        exact and last, only on a vault settled by user redeem.
        A stability entry with no recorded period (the pre-guard
        shape, whose amount nothing pinned) is a mismatch.
        Before activation the minted
        amount and fee list must still be empty. Honest limit:
        rewriting the record and the event together still passes.
        Never raises, so status() can flag hand-edited state."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        state = vault.get("state")
        if not isinstance(state, str) or state not in TRANSITIONS:
            return ["state"]
        mint = vault.get("mint_cents")
        if not is_int(mint) or mint <= 0:
            return ["mint_cents"]
        # AUD-19: roll is fee-free (reading (a)); a lineage-validated
        # successor books a zero mint fee, matching the engine.
        mint_fee = 0 if vault.get("rolled_from") else \
            mint * MINT_FEE_BPS // 10_000
        events = [
            e for e in self._vault_events(vault.get("vault_id"), index)
            if e.get("from") == "FUNDED" and e.get("to") == "ACTIVE"]
        fees = vault.get("fees")
        # A CANCELLED vault that had activated (joint-refund exit
        # from ACTIVE) keeps its mint/fee accounting and re-derives
        # it in full below; only a never-activated cancellation
        # takes the empty branch.
        if state in ("PROPOSED", "FUNDED") or (
                state == "CANCELLED" and not events):
            mismatches = []
            if events:
                mismatches.append("activation_event")
            if vault.get("satd_minted_cents") != 0:
                mismatches.append("satd_minted_cents")
            if fees != []:
                mismatches.append("fees")
            return mismatches
        mismatches = []
        activation_ts = events[0].get("ts") if len(events) == 1 else None
        # A Signet activation re-checked both funding outputs
        # unspent at mint time and records it; a fixture activation
        # records it only when the caller supplied the check.
        plain_detail = {"mint_fee_cents": mint_fee}
        checked_detail = {"mint_fee_cents": mint_fee,
                          "funding_unspent": {"user": True,
                                              "hp": True}}
        funding_mode = (vault.get("funding") or {}).get("mode") \
            if isinstance(vault.get("funding"), dict) else None
        detail = events[0].get("detail") if len(events) == 1 else None
        # `is True`, not ==: a hand-edited 1 must not pass as the
        # recorded unspent proof (1 == True in a dict compare).
        detail_ok = detail == checked_detail and isinstance(
            detail, dict) and isinstance(
                detail.get("funding_unspent"), dict) and \
            detail["funding_unspent"].get("user") is True and \
            detail["funding_unspent"].get("hp") is True
        if funding_mode != "signet":
            detail_ok = detail_ok or detail == plain_detail
        if len(events) != 1 or events[0].get("attestation") is not None \
                or events[0].get("txids") != {} \
                or not detail_ok \
                or not is_int(activation_ts) or activation_ts < 0:
            mismatches.append("activation_event")
            activation_ts = None
        if activation_ts is not None:
            # Activation mints against a live hedge: at/after the
            # funding event and before maturity (created_at + 7
            # days). An activation stamped at/after maturity mints
            # SATD whose vault is already settleable at the
            # maturity trigger, with no hedge period run.
            created = vault.get("created_at")
            funded_ts = [
                e.get("ts")
                for e in self._vault_events(vault.get("vault_id"),
                                            index)
                if e.get("from") == "PROPOSED"
                and e.get("to") == "FUNDED"]
            if not is_int(created) \
                    or activation_ts >= created + MATURITY_SECONDS \
                    or len(funded_ts) != 1 \
                    or not is_int(funded_ts[0]) \
                    or activation_ts < funded_ts[0]:
                mismatches.append("activation_event_ts")
        if vault.get("satd_minted_cents") != mint - mint_fee:
            mismatches.append("satd_minted_cents")
        if not isinstance(fees, list) or not fees:
            return mismatches + ["fees"]
        shares = {"mint": FUND_SHARE_MINT_REDEEM_BPS,
                  "redeem": FUND_SHARE_MINT_REDEEM_BPS,
                  "stability": FUND_SHARE_STABILITY_BPS}
        kinds = []
        accrued_days = 0
        accrued_fee_cents = 0
        for entry in fees:
            kind = entry.get("kind") if isinstance(entry, dict) else None
            expected_keys = {"kind", "fee_cents",
                             "to_insurance_fund_cents"}
            if kind == "stability":
                expected_keys |= {"days", "accrued_from",
                                  "accrued_through"}
            if not isinstance(entry, dict) \
                    or set(entry) != expected_keys \
                    or not isinstance(kind, str) \
                    or kind not in shares \
                    or not is_int(entry.get("fee_cents")) \
                    or entry["fee_cents"] < 0 \
                    or entry.get("to_insurance_fund_cents") != (
                        entry["fee_cents"] * shares[kind]
                        // 10_000):
                mismatches.append("fees")
                break
            if kind == "stability":
                # The period is the pin: contiguous whole days
                # from activation, amount = cumulative formula
                # minus what earlier periods already charged, so
                # splitting an accrual cannot change the total
                # and no entry can charge for unrecorded time.
                days = entry.get("days")
                if activation_ts is None or not is_int(days) \
                        or days <= 0 \
                        or entry.get("accrued_from") != (
                            activation_ts
                            + accrued_days * DAY_SECONDS) \
                        or entry.get("accrued_through") != (
                            activation_ts
                            + (accrued_days + days) * DAY_SECONDS):
                    mismatches.append("fees")
                    break
                cumulative = (mint * STABILITY_FEE_BPS_ANNUAL
                              * (accrued_days + days)
                              // (10_000 * 365))
                if entry["fee_cents"] != cumulative - accrued_fee_cents:
                    mismatches.append("fees")
                    break
                accrued_days += days
                accrued_fee_cents = cumulative
            kinds.append(kind)
        else:
            # Mint first, stability accruals while ACTIVE, the
            # redeem fee last: the only order the writers produce.
            if kinds[0] != "mint" or kinds.count("mint") != 1 \
                    or fees[0]["fee_cents"] != mint_fee \
                    or any(k not in ("stability", "redeem")
                           for k in kinds[1:]) \
                    or kinds.count("redeem") > 1 \
                    or ("redeem" in kinds and kinds[-1] != "redeem"):
                mismatches.append("fees")
            settlement = vault.get("settlement")
            trigger = settlement.get("trigger") \
                if isinstance(settlement, dict) else None
            redeem_fee = mint * REDEEM_FEE_BPS // 10_000
            if kinds.count("redeem") == 1 and not (
                    state == "SETTLED" and trigger == "user_redeem"
                    and fees[-1]["fee_cents"] == redeem_fee
                    and settlement.get("redeem_fee_cents")
                    == redeem_fee):
                mismatches.append("redeem_fee")
            if state == "SETTLED" and trigger == "user_redeem" \
                    and kinds.count("redeem") != 1:
                mismatches.append("redeem_fee")
        return mismatches

    def _require_activation(self, vault):
        """Refuse to fund, mint, accrue, settle, roll, or draw the
        fund against mint/fee accounting that does not re-derive
        (see _activation_mismatches), state unchanged. Cancel is
        exempt: it is the safe exit for a bad record."""
        mismatches = self._activation_mismatches(vault)
        if mismatches:
            raise LedgerError(
                "vault activation/fee record does not re-derive "
                "from the state, mint, and transition log: "
                f"{', '.join(mismatches)}; refusing to fund, mint, "
                "settle, roll, or draw the insurance fund against "
                "an edited record")

    def _insurance_fund_cents_mismatch(self):
        """True when the fee-income fund balance is not exactly
        the sum of the fund shares booked in every vault's fee
        list. The balance was trusted as recorded, so editing it
        (or deleting a stability-fee entry, whose amount no other
        record pins) inflated the fund invisibly; it now
        re-derives before any operation charges another fee into
        it. Never raises."""
        total = 0
        for vault in self.data.get("vaults", {}).values():
            fees = vault.get("fees") if isinstance(vault, dict) else None
            if not isinstance(fees, list):
                return True
            for entry in fees:
                share = entry.get("to_insurance_fund_cents") \
                    if isinstance(entry, dict) else None
                if not isinstance(share, int) \
                        or isinstance(share, bool) or share < 0:
                    return True
                total += share
        balance = self.data.get("insurance_fund_cents")
        return not isinstance(balance, int) \
            or isinstance(balance, bool) or balance != total

    def _require_insurance_fund_cents(self):
        if self._insurance_fund_cents_mismatch():
            raise LedgerError(
                "insurance fund balance (cents) does not re-derive "
                "from the booked fee shares; refusing to charge "
                "another fee into an edited balance")

    def _cet_evidence_mismatches(self, vault, settlement, user_sats,
                                 hp_sats, split="cet"):
        """Recorded CET (or joint-refund) evidence re-derived from
        the funding record, party keys, and shares; [] when it is
        exactly what _verify_cet_evidence would have stored. The
        refund split is equal per side (C minus a per-side fee
        share, tx.rs refund_tx_two_inputs), never the CET fee
        waterfall."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        mismatches = []
        funding = vault.get("funding") \
            if isinstance(vault.get("funding"), dict) else {}
        mode = funding.get("mode")
        cet_txid = settlement.get("cet_txid")
        evidence = settlement.get("cet_evidence")
        if mode == "signet":
            if not isinstance(cet_txid, str) or len(cet_txid) != 64 \
                    or cet_txid != cet_txid.lower() or any(
                        c not in "0123456789abcdef" for c in cet_txid):
                mismatches.append("cet_txid")
            if evidence is None:
                mismatches.append("cet_evidence")
        elif mode == "offline-fixture":
            if cet_txid is not None and not (
                    isinstance(cet_txid, str)
                    and cet_txid.startswith("fixture-")):
                mismatches.append("cet_txid")
            # A joint refund is the whole exit claim, unlike a
            # fixture CET id (optional colour on a settlement the
            # attestation already proves): a FUNDED cancellation
            # recorded with a refund txid but no evidence booked
            # the collateral returned on a bare string, status
            # clean (premise check 2026-12-13).
            if split == "refund" and (
                    not (isinstance(cet_txid, str)
                         and cet_txid.startswith("fixture-"))
                    or evidence is None):
                mismatches.append("cet_evidence")
        else:
            mismatches.append("cet_evidence_mode")
        if isinstance(cet_txid, str):
            holders = self._booked_txids().get(cet_txid) or []
            if len(holders) > 1:
                mismatches.append("duplicate_txid")
        if evidence is None:
            return mismatches
        if not isinstance(evidence, dict) or set(evidence) != {
                "mode", "confirmations", "inputs",
                "user_payout_address", "user_paid_sats",
                "hp_payout_address", "hp_paid_sats", "fee_sats"}:
            return mismatches + ["cet_evidence_fields"]
        if evidence.get("mode") != mode:
            mismatches.append("cet_evidence_mode")
        if not is_int(evidence.get("confirmations")) \
                or evidence["confirmations"] < 1:
            mismatches.append("cet_confirmations")
        expected_inputs = []
        for role in ("user", "hp"):
            output = funding.get(f"{role}_output")
            expected_inputs.append((
                funding.get(f"{role}_txid"),
                output.get("vout") if isinstance(output, dict)
                else None))
        inputs = evidence.get("inputs")
        actual_inputs = []
        if isinstance(inputs, list):
            for entry in inputs:
                # Strict types: a bool vout equals 1 in Python, so
                # (txid, True) would match the (txid, 1) funding
                # outpoint and pass as the recorded evidence.
                if isinstance(entry, dict) \
                        and set(entry) == {"txid", "vout"} \
                        and isinstance(entry.get("txid"), str) \
                        and is_int(entry.get("vout")) \
                        and entry["vout"] >= 0:
                    actual_inputs.append(
                        (entry.get("txid"), entry.get("vout")))
        if len(actual_inputs) != 2:
            mismatches.append("cet_inputs")
        elif any(vout is None for _, vout in expected_inputs):
            if sorted(t for t, _ in actual_inputs) != sorted(
                    t for t, _ in expected_inputs) or any(
                        not is_int(vout) or vout < 0
                        for _, vout in actual_inputs):
                mismatches.append("cet_inputs")
        elif sorted(actual_inputs) != sorted(expected_inputs):
            mismatches.append("cet_inputs")
        try:
            user_address = vault_address.payout_address(
                bytes.fromhex(vault.get("user_pubkey") or ""))
            hp_address = vault_address.payout_address(
                bytes.fromhex(vault.get("hp_pubkey") or ""))
        except (TypeError, ValueError,
                vault_address.VaultAddressError):
            user_address = hp_address = None
        if evidence.get("user_payout_address") != user_address:
            mismatches.append("cet_user_payout_address")
        if evidence.get("hp_payout_address") != hp_address:
            mismatches.append("cet_hp_payout_address")
        user_paid = evidence.get("user_paid_sats")
        hp_paid = evidence.get("hp_paid_sats")
        fee_sats = evidence.get("fee_sats")
        if not all(is_int(v) and v >= 0
                   for v in (user_paid, hp_paid, fee_sats)) \
                or user_paid <= P2TR_DUST_SATS \
                or 0 < hp_paid <= P2TR_DUST_SATS \
                or fee_sats != user_sats + hp_sats - user_paid - hp_paid \
                or (split == "cet" and (user_paid, hp_paid)
                    != _cet_waterfall(user_sats, hp_sats, fee_sats)) \
                or (split == "refund" and not (
                    user_paid == hp_paid
                    and hp_paid > P2TR_DUST_SATS
                    and fee_sats % 2 == 0)):
            mismatches.append("cet_outputs")
        # The implied fee must be the agreed one (effective, with a
        # folded dust HP remainder), never merely non-negative: a
        # spend paying the user dust and burning the rest as "miner
        # fee" is no pre-signed CET, and a zero fee never relays.
        cet_fee, refund_fee = _agreed_exit_fees(vault)
        agreed = None
        if split == "cet" and cet_fee is not None:
            agreed = _cet_effective_fee_sats(
                user_sats, hp_sats, cet_fee)
        elif split == "refund" and refund_fee is not None:
            agreed = 2 * refund_fee
        if agreed is None or fee_sats != agreed:
            mismatches.append("cet_fee_sats")
        return mismatches

    def _settlement_mismatches(self, vault, pending_funding=None,
                               index=None):
        """Every way the recorded settlement disagrees with the
        state, terms, funding, transition log, pinned oracle
        attestation, CET evidence, roll successor, and haircut
        record; [] when it is exactly what settle/redeem/roll/
        gap_default would have written.

        Premise check 2026-12-13: the settlement record was
        trusted as recorded, so hand-editing an ACTIVE vault to
        SETTLED with a maturity label presented a completed exit
        with no attestation, no transition, and no CET; editing a
        redeemed vault's CET split to pay the user the whole
        vault was likewise invisible. The BTC insurance-fund
        balance was also trusted, so inflating it paid a gap
        shortfall from phantom sats and recorded a near-zero
        haircut. A terminal vault now needs the exact event path
        and attestation its writer booked (signature re-verified
        against the pinned oracle key at the event time), the
        exact CET/gap math, bound CET evidence, and -- for a
        roll -- exactly the successor (or fail-closed record)
        the roll opened. Before settlement the record and the
        redeemable flag must still be empty. Honest limit:
        rewriting the record, events, attestation, and evidence
        together with a valid oracle signature still passes; that
        is what the node evidence at settlement time is for.
        Never raises, so status() can flag hand-edited state."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        state = vault.get("state")
        if not isinstance(state, str) or state not in TRANSITIONS:
            return ["state"]
        mint, p0 = vault.get("mint_cents"), vault.get("p0_cents")
        if not is_int(mint) or mint <= 0 \
                or not is_int(p0) or p0 <= 0:
            return ["terms"]
        total_sats = 2 * collateral_sats(mint, p0)
        settlement = vault.get("settlement")
        events = self._vault_events(vault.get("vault_id"), index)
        terminal_events = [
            e for e in events
            if e.get("from") in ("ACTIVE", "SETTLING", "ROLLING",
                                 "SETTLED")
            and e.get("to") in ("SETTLING", "ROLLING", "SETTLED",
                                "DEFAULTED")]
        haircuts = self._vault_haircuts(vault.get("vault_id"), index)
        mismatches = []

        # A claimed roll successor must be the one its predecessor's
        # roll actually opened: same parties/oracle/mint, entry
        # price the attested roll price, and terms created when the
        # parties agreed them -- at/after the attestation's
        # twap_end (the entry price exists only then) and booked
        # within the 24 h proposal window, never after the roll
        # event that opened it (successor-terms gate, 2026-12-14).
        # The window judges when the successor funding confirmed,
        # not the booking, exactly as roll()/fund() judge it: a
        # Signet successor whose both funding blocks landed
        # in-window books late as confirmed-funding. Premise check
        # 2026-12-14: this auditor judged booking time alone, so
        # a late roll over in-window successor funding settled
        # the old vault, saved the successor, and then refused
        # to fund it as a rolled_from mismatch -- SATD neither
        # rolled nor redeemable, the successor unfundable, the
        # roll unretryable. The dry-run clone cannot catch it: it
        # proposes without rolled_from, so lineage never audits
        # pre-settlement.
        rolled_from = vault.get("rolled_from")
        if rolled_from is not None:
            predecessor = self.data.get("vaults", {}).get(
                rolled_from) if isinstance(rolled_from, str) else None
            pred_settlement = predecessor.get("settlement") \
                if isinstance(predecessor, dict) else None
            pred_events = [
                e for e in self._vault_events(rolled_from, index)
                if e.get("from") == "ROLLING"
                and e.get("to") == "SETTLED"]
            successors = self._successor_records(rolled_from, index)
            # fund() audits lineage before it records the funding
            # it is booking, so a late-booked successor's
            # in-window blocks arrive as pending_funding; once
            # recorded, the record itself is what audits.
            funding = vault.get("funding") \
                if isinstance(vault.get("funding"), dict) else (
                    pending_funding
                    if isinstance(pending_funding, dict) else {})
            created_at = vault.get("created_at")
            block_times = [
                (funding.get(f"{role}_output") or {}).get("block_time")
                if isinstance(funding.get(f"{role}_output"), dict)
                else None
                for role in ("user", "hp")]
            confirmed_in_window = (
                funding.get("mode") == "signet"
                and is_int(created_at)
                and all(
                    is_int(bt)
                    and created_at - BLOCK_TIME_SKEW_SECONDS <= bt
                    <= created_at + PROPOSAL_TIMEOUT_SECONDS
                    + BLOCK_TIME_SKEW_SECONDS
                    for bt in block_times))
            if not isinstance(predecessor, dict) \
                    or predecessor.get("state") != "SETTLED" \
                    or not isinstance(pred_settlement, dict) \
                    or pred_settlement.get("rolled") is not True \
                    or len(successors) != 1 \
                    or successors[0].get("vault_id") \
                    != vault.get("vault_id") \
                    or len(pred_events) != 1 \
                    or not isinstance(pred_events[0].get("detail"), dict) \
                    or pred_events[0]["detail"].get("new_vault_id") \
                    != vault.get("vault_id") \
                    or vault.get("user_pubkey") \
                    != predecessor.get("user_pubkey") \
                    or vault.get("hp_pubkey") \
                    != predecessor.get("hp_pubkey") \
                    or vault.get("oracle_pubkey") \
                    != predecessor.get("oracle_pubkey") \
                    or vault.get("cet_fee_sats") \
                    != predecessor.get("cet_fee_sats") \
                    or vault.get("refund_fee_per_side_sats") \
                    != predecessor.get("refund_fee_per_side_sats") \
                    or mint != predecessor.get("mint_cents") \
                    or p0 != pred_settlement.get(
                        "attested_price_cents") \
                    or not is_int(vault.get("created_at")) \
                    or not is_int(pred_events[0].get("ts")) \
                    or not isinstance(
                        pred_events[0].get("attestation"), dict) \
                    or not is_int(pred_events[0]["attestation"].get(
                        "twap_end")) \
                    or vault["created_at"] \
                    < pred_events[0]["attestation"]["twap_end"] \
                    or vault["created_at"] > pred_events[0]["ts"] \
                    or (pred_events[0]["ts"] > vault["created_at"]
                        + PROPOSAL_TIMEOUT_SECONDS
                        and not confirmed_in_window) \
                    or pred_events[0]["detail"].get(
                        "successor_created_at",
                        vault["created_at"]) != vault["created_at"]:
                mismatches.append("rolled_from")

        if state in ("PROPOSED", "FUNDED", "ACTIVE", "CANCELLED"):
            if settlement is not None:
                mismatches.append("settlement")
            if vault.get("redeemable_immediately") is not False:
                mismatches.append("redeemable_immediately")
            if terminal_events:
                mismatches.append("settlement_event")
            if haircuts:
                mismatches.append("haircut")
            return mismatches
        if state in ("SETTLING", "ROLLING"):
            # Writers pass through these states inside one call; a
            # persisted record here is an interrupted or edited exit.
            return mismatches + ["settlement_event"]
        if not isinstance(settlement, dict):
            return mismatches + ["settlement"]

        paths = [(e.get("from"), e.get("to"))
                 for e in terminal_events]
        if state == "SETTLED" and paths in (
                [("ACTIVE", "SETTLING"), ("SETTLING", "SETTLED")],
                [("ACTIVE", "ROLLING"), ("ROLLING", "SETTLED")],
                [("ACTIVE", "ROLLING"), ("ROLLING", "SETTLED"),
                 ("SETTLED", "SETTLED")]):
            kind = "roll" if paths[0][1] == "ROLLING" else "settle"
        elif state == "DEFAULTED" and paths == [
                ("ACTIVE", "SETTLING"), ("SETTLING", "DEFAULTED")]:
            kind = "gap_default"
        else:
            return mismatches + ["settlement_event"]
        first, second = terminal_events[0], terminal_events[1]
        for event in terminal_events:
            if set(event) != {"ts", "vault_id", "from", "to",
                              "attestation", "txids", "detail"} \
                    or not is_int(event.get("ts")) \
                    or event["ts"] < 0 \
                    or not isinstance(event.get("detail"), dict) \
                    or not isinstance(event.get("txids"), dict):
                mismatches.append("settlement_event")
                break
        attestation = first.get("attestation")
        if not isinstance(attestation, dict) \
                or second.get("attestation") != attestation \
                or first.get("txids") != second.get("txids"):
            mismatches.append("settlement_attestation")
            attestation = attestation \
                if isinstance(attestation, dict) else {}
        price = attestation.get("price_usd_cents")
        if settlement.get("attested_price_cents") != price \
                or not is_int(price) or price <= 0:
            mismatches.append("attested_price_cents")
            price = price if is_int(price) and price > 0 else p0
        clock = settlement.get("verification_clock")
        funding_mode = (vault.get("funding") or {}).get("mode") \
            if isinstance(vault.get("funding"), dict) else None
        # A "confirmed-cet" booking verified every attestation
        # check except freshness at booking time, because the CET
        # had already confirmed (see _verify_attestation); the
        # audit re-derives it the same way, judged at twap_end,
        # and only for a Signet vault carrying CET evidence whose
        # attestation really was stale at the event time -- the
        # writer labels a fresh booking "wall", so a confirmed-cet
        # label on a fresh attestation is a hand-edit.
        twap_end = attestation.get("twap_end")
        confirmed_cet = clock == "confirmed-cet"
        verify_now = twap_end if confirmed_cet \
            and is_int(twap_end) else first.get("ts")
        pinned = self._pinned_oracle_pubkey(vault)
        if pinned is None \
                or attestation.get("vault_id") != vault.get("vault_id") \
                or attestation.get("oracle_set_id") \
                != vault.get("oracle_set_id") \
                or not is_int(first.get("ts")) \
                or not is_int(verify_now) \
                or not _attestation_verifies(
                    attestation, pinned, p0, verify_now):
            mismatches.append("settlement_attestation")
        cet_txid = settlement.get("cet_txid")
        if first.get("txids") != (
                {"cet": cet_txid} if cet_txid else {}):
            mismatches.append("cet_txid")
        if clock not in ("wall", "rehearsal-fixture",
                         "confirmed-cet") \
                or (clock == "rehearsal-fixture"
                    and funding_mode != "offline-fixture") \
                or (confirmed_cet and (
                    funding_mode != "signet"
                    or not isinstance(
                        settlement.get("cet_evidence"), dict)
                    or not is_int(twap_end)
                    or not is_int(first.get("ts"))
                    or first["ts"] - twap_end
                    <= oracle.FRESHNESS_SECONDS)):
            mismatches.append("verification_clock")
        event_ts = max(
            (e["ts"] for e in (first, second) if is_int(e.get("ts"))),
            default=0)
        maturity_at = vault.get("created_at", 0) + MATURITY_SECONDS \
            if is_int(vault.get("created_at")) else None
        triggered = abs(price - p0) * 10_000 >= ROLL_TRIGGER_BPS * p0
        atype = attestation.get("attestation_type")

        if kind in ("settle", "roll"):
            cet = cet_for_price(mint, p0, total_sats, price)
            if cet is None or settlement.get("cet") != cet:
                mismatches.append("cet")
                cet = cet or {"user_sats": 0, "hp_sats": 0}
            trigger = settlement.get("trigger")
            if kind == "settle":
                expected_fields = {
                    "attested_price_cents", "trigger",
                    "verification_clock", "cet", "cet_txid",
                    "cet_evidence"}
                if trigger == "user_redeem":
                    expected_fields.add("redeem_fee_cents")
                    trigger_ok = atype == "settlement"
                elif trigger == "maturity":
                    trigger_ok = atype == "maturity" \
                        and maturity_at is not None \
                        and event_ts >= maturity_at
                elif trigger == "manual":
                    trigger_ok = atype == "settlement"
                else:
                    trigger_ok = False
                if first.get("detail") != {} \
                        or second.get("detail") != {
                            "user_sats": cet["user_sats"],
                            "hp_sats": cet["hp_sats"],
                            "trigger": trigger}:
                    mismatches.append("settlement_event")
                if vault.get("redeemable_immediately") is not False:
                    mismatches.append("redeemable_immediately")
                if haircuts:
                    mismatches.append("haircut")
            else:
                expected_fields = {
                    "attested_price_cents", "cet", "trigger",
                    "verification_clock", "cet_txid", "cet_evidence",
                    "rolled"}
                if settlement.get("rolled") is not True:
                    mismatches.append("rolled")
                if trigger == "roll_trigger":
                    trigger_ok = triggered and atype in (
                        "roll_check", "settlement")
                elif trigger == "maturity":
                    trigger_ok = atype in ("maturity", "settlement") \
                        and maturity_at is not None \
                        and event_ts >= maturity_at
                elif trigger == "manual":
                    trigger_ok = atype in ("roll_check", "settlement")
                else:
                    trigger_ok = False
                new_lock = collateral_sats(mint, price)
                # The HP relocks from what the CET actually pays
                # it, not the gross §8 split: the agreed CET fee
                # comes out of its share first (waterfall), so a
                # top-up computed on the gross share understates
                # the need by the fee and a withdrawal overstates
                # the excess by the fee (premise check 2026-12-14).
                cet_fee, _ = _agreed_exit_fees(vault)
                cet_user_paid, cet_hp_paid = _cet_waterfall(
                    cet["user_sats"], cet["hp_sats"], cet_fee or 0)
                hp_diff = new_lock - cet_hp_paid
                detail = {
                    "attested_price_cents": price,
                    "trigger": trigger,
                    "cet": cet,
                    "cet_user_paid_sats": cet_user_paid,
                    "cet_hp_paid_sats": cet_hp_paid,
                    "cet_effective_fee_sats":
                        cet["user_sats"] + cet["hp_sats"]
                        - cet_user_paid - cet_hp_paid,
                    "new_lock_sats_per_side": new_lock,
                    "hp_topup_sats": max(0, hp_diff),
                    "hp_withdraw_sats": max(0, -hp_diff),
                    "roll_fee_cents": 0,
                    "roll_fee_note":
                        "open question 11.7, not decided; none charged",
                }
                successors = self._successor_records(
                    vault.get("vault_id"), index)
                fail_closed = new_lock < MIN_COLLATERAL_SATS or (
                    hp_diff > 0 and len(terminal_events) == 3)
                if fail_closed:
                    detail["fail_closed"] = True
                    fail_event = terminal_events[2] \
                        if len(terminal_events) == 3 else {}
                    available = (fail_event.get("detail") or {}).get(
                        "hp_available_topup_sats") \
                        if isinstance(fail_event.get("detail"), dict) \
                        else None
                    if len(terminal_events) != 3 \
                            or successors \
                            or vault.get("redeemable_immediately") \
                            is not True \
                            or fail_event.get("attestation") \
                            != attestation \
                            or fail_event.get("txids") \
                            != first.get("txids") \
                            or fail_event.get("detail") != {
                                "roll_fail_closed": True,
                                "hp_topup_needed_sats": hp_diff,
                                "hp_available_topup_sats": available,
                                "new_lock_sats_per_side": new_lock} \
                            or not (new_lock < MIN_COLLATERAL_SATS or (
                                is_int(available)
                                and available < hp_diff)):
                        mismatches.append("roll_fail_closed")
                else:
                    if len(successors) != 1:
                        mismatches.append("roll_successor")
                    else:
                        detail["new_vault_id"] = \
                            successors[0].get("vault_id")
                        # Records written before the successor-terms
                        # gate carry no successor_created_at; when
                        # present it must re-derive as the
                        # successor's own created_at.
                        if isinstance(first.get("detail"), dict) \
                                and "successor_created_at" \
                                in first["detail"]:
                            detail["successor_created_at"] = \
                                successors[0].get("created_at")
                    if vault.get("redeemable_immediately") is not False:
                        mismatches.append("redeemable_immediately")
                if first.get("detail") != detail \
                        or second.get("detail") != detail:
                    mismatches.append("settlement_event")
                if haircuts:
                    mismatches.append("haircut")
            if set(settlement) != expected_fields:
                mismatches.append("settlement_fields")
            if not trigger_ok:
                mismatches.append("trigger")
            mismatches.extend(self._cet_evidence_mismatches(
                vault, settlement, cet["user_sats"], cet["hp_sats"]))
            return mismatches

        # Gap default: floor CET plus the fund draw/haircut math.
        # The user receives the floor CET payout (total minus the
        # agreed CET fee), so the shortfall the fund must cover is
        # owed minus that payout, fee included.
        owed = owed_sats(mint, price)
        cet_fee, _ = _agreed_exit_fees(vault)
        user_paid = _cet_waterfall(
            total_sats, 0, cet_fee)[0] if cet_fee is not None else 0
        shortfall = owed - user_paid
        fund_paid = settlement.get("fund_paid_sats")
        remaining = settlement.get("remaining_shortfall_sats")
        fund_after = settlement.get("insurance_fund_sats_after")
        if not all(is_int(v) and v >= 0
                   for v in (fund_paid, remaining, fund_after)) \
                or shortfall <= 0 \
                or fund_paid > shortfall \
                or remaining != shortfall - fund_paid \
                or not (fund_paid == shortfall or fund_after == 0):
            mismatches.append("gap_math")
            fund_paid = fund_paid if is_int(fund_paid) else 0
            remaining = remaining if is_int(remaining) else 0
            fund_after = fund_after if is_int(fund_after) else 0
        num = remaining * price * 10_000
        den = SATS_PER_BTC * mint
        haircut_bps = -(-num // den) if remaining else 0
        detail = {
            "kind": "gap_default",
            "verification_clock": clock,
            "attested_price_cents": price,
            "owed_sats": owed,
            "vault_total_sats": total_sats,
            "shortfall_sats": shortfall,
            "fund_paid_sats": fund_paid,
            "remaining_shortfall_sats": remaining,
            "haircut_bps": haircut_bps,
            "user_sats": user_paid + fund_paid,
            "hp_sats": 0,
            "insurance_fund_sats_after": fund_after,
        }
        if atype != "default":
            mismatches.append("trigger")
        if set(settlement) != set(detail) | {"cet_txid",
                                             "cet_evidence"} \
                or any(settlement.get(k) != v
                       for k, v in detail.items()):
            mismatches.append("settlement_fields")
        if first.get("detail") != detail \
                or second.get("detail") != detail:
            mismatches.append("settlement_event")
        if vault.get("redeemable_immediately") is not False:
            mismatches.append("redeemable_immediately")
        if haircuts != [{
                "vault_id": vault.get("vault_id"),
                "attested_price_cents": price,
                "haircut_bps": haircut_bps,
                "remaining_shortfall_sats": remaining,
                "fund_paid_sats": fund_paid}]:
            mismatches.append("haircut")
        mismatches.extend(self._cet_evidence_mismatches(
            vault, settlement, total_sats, 0))
        return mismatches

    def _require_settlement(self, vault, pending_funding=None):
        """Refuse to move a vault whose recorded settlement (or
        claimed roll lineage) does not re-derive (see
        _settlement_mismatches), state unchanged. Cancel is
        exempt: it is the safe exit for a bad record."""
        mismatches = self._settlement_mismatches(
            vault, pending_funding=pending_funding)
        if mismatches:
            raise LedgerError(
                "vault settlement record does not re-derive from "
                "the state, terms, transition log, and attestation: "
                f"{', '.join(mismatches)}; refusing to fund, mint, "
                "accrue, settle, roll, or draw the insurance fund "
                "against an edited record")

    def _refund_mismatches(self, vault, index=None):
        """Every way the recorded cancellation/refund disagrees
        with the state, terms, funding, and transition log; []
        when it is exactly what cancel() would have written.

        Premise check 2026-12-13: cancel() was unguarded, so a
        FUNDED vault -- both collaterals locked in the 2-of-2 --
        cancelled in the same second it funded, with no refund
        transaction, no timeout, and status() flagging nothing:
        the ledger booked a terminal exit while the lock sat
        untouched and unrecorded. Spec section 2 cancels a
        PROPOSED vault on funding timeout; a FUNDED vault exits
        only via activation or the joint refund after its
        maturity + 7 day unlock (sections 3/4.3). Cancelling a
        bad PROPOSED record stays allowed; cancelling FUNDED now
        needs the refund evidence (both funding outpoints spent,
        each side back C minus its fee share) at or after the
        unlock, and the recorded refund re-derives here. The same
        evidence-bound exit now books from ACTIVE too (premise
        check 2026-12-14): the joint refund is co-signed for the
        live vault, and with no ACTIVE booking a confirmed
        dead-oracle refund stranded the ledger ACTIVE, SATD
        outstanding, over a lock already spent. A
        pre-guard FUNDED cancellation without refund evidence is
        flagged, never silently clean. Never raises."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        state = vault.get("state")
        if not isinstance(state, str) or state not in TRANSITIONS:
            return ["state"]
        refund = vault.get("refund")
        cancel_events = [
            e for e in self._vault_events(vault.get("vault_id"), index)
            if e.get("to") == "CANCELLED"]
        if state != "CANCELLED":
            return [] if refund is None and not cancel_events \
                else ["refund"]
        if len(cancel_events) != 1:
            return ["cancel_event"]
        event = cancel_events[0]
        if event.get("from") == "PROPOSED":
            # Funding timeout / bad record: nothing was locked, so
            # no refund may be claimed.
            if refund is not None or event.get("txids") != {} \
                    or not isinstance(event.get("detail"), dict) \
                    or set(event["detail"]) != {"reason"}:
                return ["refund"]
            return []
        if event.get("from") not in ("FUNDED", "ACTIVE"):
            return ["cancel_event"]
        mismatches = []
        if not isinstance(refund, dict) or set(refund) != {
                "refund_txid", "refund_evidence",
                "verification_clock"}:
            return ["refund"]
        mint, p0 = vault.get("mint_cents"), vault.get("p0_cents")
        created = vault.get("created_at")
        if not (is_int(mint) and mint > 0 and is_int(p0) and p0 > 0
                and is_int(created)):
            return ["refund_terms"]
        collateral = collateral_sats(mint, p0)
        unlock_at = created + MATURITY_SECONDS + REFUND_TIMEOUT_SECONDS
        if not is_int(event.get("ts")) or event["ts"] < unlock_at:
            mismatches.append("refund_unlock")
        if event.get("txids") != (
                {"refund": refund.get("refund_txid")}
                if refund.get("refund_txid") else {}):
            mismatches.append("refund_txid")
        detail = event.get("detail")
        if not isinstance(detail, dict) \
                or set(detail) != {"reason", "refund_unlock_at"} \
                or detail.get("refund_unlock_at") != unlock_at:
            mismatches.append("cancel_event")
        funding_mode = (vault.get("funding") or {}).get("mode") \
            if isinstance(vault.get("funding"), dict) else None
        clock = refund.get("verification_clock")
        if clock not in ("wall", "rehearsal-fixture") \
                or (clock == "rehearsal-fixture"
                    and funding_mode != "offline-fixture"):
            mismatches.append("verification_clock")
        mismatches += [
            "refund_" + m for m in self._cet_evidence_mismatches(
                vault,
                {"cet_txid": refund.get("refund_txid"),
                 "cet_evidence": refund.get("refund_evidence")},
                collateral, collateral, split="refund")]
        return mismatches

    def _require_refund(self, vault):
        """Refuse to move a vault whose cancellation/refund record
        does not re-derive (see _refund_mismatches)."""
        mismatches = self._refund_mismatches(vault)
        if mismatches:
            raise LedgerError(
                "vault cancellation/refund record does not "
                "re-derive from the state, terms, funding, and "
                f"transition log: {', '.join(mismatches)}; "
                "refusing to fund, mint, settle, roll, or draw "
                "the insurance fund against an edited record")

    def _insurance_fund_sats_mismatch(self):
        """True when the BTC insurance-fund balance is not exactly
        the recorded seeds minus the recorded gap-default draws,
        with every haircut record matching a defaulted vault's
        draw. The balance was trusted as recorded, so inflating
        it paid a shortfall from phantom sats; it now re-derives
        before another seed is credited or draw is paid. Never
        raises."""
        def is_int(value):
            return isinstance(value, int) and not isinstance(value, bool)

        seeds = self.data.get("insurance_fund_seeds")
        haircuts = self.data.get("haircuts")
        balance = self.data.get("insurance_fund_sats")
        if not isinstance(seeds, list) \
                or not isinstance(haircuts, list) \
                or not is_int(balance) or balance < 0:
            return True
        seeded = 0
        for seed in seeds:
            if not isinstance(seed, dict) or set(seed) != {
                    "ts", "sats", "note", "balance_sats"} \
                    or not is_int(seed.get("ts")) or seed["ts"] < 0 \
                    or not is_int(seed.get("sats")) \
                    or seed["sats"] <= 0 \
                    or not isinstance(seed.get("note"), str) \
                    or not is_int(seed.get("balance_sats")):
                return True
            seeded += seed["sats"]
            # Balance after a seed is cumulative seeds minus draws
            # already paid: at least the seed itself, never more
            # than everything seeded so far.
            if not seed["sats"] <= seed["balance_sats"] <= seeded:
                return True
        draws = {}
        for vault in self.data.get("vaults", {}).values():
            if not isinstance(vault, dict) \
                    or vault.get("state") != "DEFAULTED":
                continue
            settlement = vault.get("settlement")
            paid = settlement.get("fund_paid_sats") \
                if isinstance(settlement, dict) else None
            if not is_int(paid) or paid < 0 \
                    or not isinstance(vault.get("vault_id"), str):
                return True
            draws[vault.get("vault_id")] = paid
        recorded = {}
        for haircut in haircuts:
            if not isinstance(haircut, dict) \
                    or not isinstance(haircut.get("vault_id"), str) \
                    or haircut.get("vault_id") in recorded \
                    or not is_int(haircut.get("fund_paid_sats")):
                return True
            recorded[haircut.get("vault_id")] = \
                haircut["fund_paid_sats"]
        return recorded != draws \
            or balance != seeded - sum(draws.values())

    def _require_insurance_fund_sats(self):
        if self._insurance_fund_sats_mismatch():
            raise LedgerError(
                "insurance fund balance (sats) does not re-derive "
                "from the recorded seeds and gap-default draws; "
                "refusing to credit or draw against an edited "
                "balance")

    @staticmethod
    def _effective_now(now):
        """Caller clock as a strict integer epoch, or wall time."""
        if now is None:
            return int(time.time())
        if not isinstance(now, int) or isinstance(now, bool):
            raise LedgerError("now must be an integer epoch second")
        return now

    def _require_clock(self, vault, now):
        """The verification clock is not a caller declaration.

        Freshness (spec section 5.3: TWAP window ends within
        10 minutes) and the maturity trigger (section 6.1) are both
        decided against `now`, so a caller-supplied `now` decides
        both: premise check 2026-12-13, a Signet-funded vault
        settled on a 3-day-old attestation replayed with
        now=twap_end, and another settled fee-free a week before
        maturity with now=maturity_at and a future-dated maturity
        attestation. A supplied clock far from wall time is a
        rehearsal clock: it may only verify attestations for an
        offline-fixture vault (the deterministic walkthroughs),
        never for a Signet-funded one. Returns the clock label
        recorded with the settlement."""
        if now is None:
            return "wall"
        skew = abs(self._effective_now(now) - int(time.time()))
        if skew <= oracle.FRESHNESS_SECONDS:
            return "wall"
        mode = (vault.get("funding") or {}).get("mode")
        if mode != "offline-fixture":
            raise LedgerError(
                f"verification time is {skew}s from wall clock; a "
                "rehearsal clock may only settle, roll, redeem, or "
                "default an offline-fixture vault, never a "
                f"{mode!r}-funded one (freshness and maturity are "
                "decided against wall time, spec sections 5.3/6.1)")
        return "rehearsal-fixture"

    def _verify_attestation(self, vault, attestation, oracle_pubkey32, now,
                            allowed_types, confirmed_cet=False):
        # The attestation type is part of the authorization, not a
        # label: a routine hourly `roll_check` must never settle a
        # vault, and a `default` attestation authorizes only the
        # fund draw (spec sections 5.3 and 6.1; premise check
        # 2026-12-13: a roll_check settled a vault fee-free one hour
        # after creation, and a +1% move rolled it on day zero).
        if not isinstance(attestation, dict):
            raise LedgerError("attestation is not an object")
        if attestation.get("attestation_type") not in allowed_types:
            raise LedgerError(
                f"attestation_type "
                f"{attestation.get('attestation_type')!r} cannot "
                f"authorize this operation (needs "
                f"{' or '.join(sorted(allowed_types))})")
        if attestation.get("vault_id") != vault["vault_id"]:
            raise LedgerError("attestation vault_id does not match the vault")
        if attestation.get("oracle_set_id") != vault["oracle_set_id"]:
            raise LedgerError("attestation oracle_set_id does not match the vault")
        # The signer must be the oracle key bound at propose time, not
        # whichever key the caller hands in: oracle_set_id is only a
        # field inside the signed JSON, so a fresh key could copy the
        # vault's set id, sign a fake price, and pin itself (premise
        # check 2026-12-12: forged settlement at the floor accepted).
        pinned = self._pinned_oracle_pubkey(vault)
        if pinned is None:
            raise LedgerError(
                "vault has no pinned oracle key; attestation refused")
        if not isinstance(oracle_pubkey32, (bytes, bytearray)) \
                or bytes(oracle_pubkey32) != pinned:
            raise LedgerError(
                "oracle pubkey does not match the key pinned at propose")
        clock = self._require_clock(vault, now)
        # Freshness is a pre-broadcast check (spec section 5.3: all
        # four checks pass before a CET is broadcast), not a
        # booking check. Premise check 2026-12-14: WP5 step 4 is
        # attest -> broadcast CET -> wait >= 1 confirmation ->
        # settle, but the 10-minute freshness bound was judged at
        # booking time, and the confirmation wait alone averages
        # one 600-second block interval -- a CET broadcast on a
        # fresh attestation and confirmed half an hour after
        # twap_end could never be booked, stranding the ledger
        # ACTIVE while the lock had already paid out, and a fresh
        # attestation at a moved price mismatches the confirmed
        # split. When the caller carries CET evidence for a
        # Signet-funded vault, every check except freshness still
        # applies (signature, type, vault binding, window shape,
        # sources, price domain, twap_end not in the future), the
        # rehearsal-clock refusal above still applies, and the
        # caller must still verify that evidence -- exact funding
        # outpoints, exact split, agreed fee, >= 1 confirmation --
        # before any transition, so the waiver alone books
        # nothing. The record is labelled "confirmed-cet" so the
        # audit can tell a post-confirmation booking from a fresh
        # one. Fixture vaults never waive: no chain executed
        # anything, and the rehearsal clock covers them.
        mode = (vault.get("funding") or {}).get("mode")
        twap_end = attestation.get("twap_end")
        booking_now = self._effective_now(now)
        if confirmed_cet and mode == "signet" \
                and isinstance(twap_end, int) \
                and not isinstance(twap_end, bool) \
                and booking_now - twap_end > oracle.FRESHNESS_SECONDS:
            failures = oracle.verify_attestation(
                attestation, pinned, vault["p0_cents"], now=twap_end)
            if failures:
                raise LedgerError(
                    "attestation rejected: " + "; ".join(failures))
            return "confirmed-cet"
        failures = oracle.verify_attestation(
            attestation, pinned, vault["p0_cents"], now=now)
        if failures:
            raise LedgerError(
                "attestation rejected: " + "; ".join(failures))
        return clock

    def _require_trigger(self, vault, attestation, now, *, action,
                         manual=False):
        """Spec section 6.1: a vault leaves ACTIVE only at maturity,
        on the +/-30% roll trigger, or by user redemption. Returns
        the trigger label recorded with the settlement.

        `settle` is the maturity exit (no redeem fee): it needs a
        `maturity` attestation at or after `maturity_at` — settling
        early fee-free would let either side unwind the hedge at a
        moment of its choosing and evade the redeem fee. `roll`
        needs the trigger (a `roll_check` or `settlement`
        attestation at |P1/P0 - 1| >= 30%) or maturity. `redeem`
        is the user's anytime exit and needs no trigger.

        Phase 1 exception, explicit and recorded: `manual=True`
        labels a WP5 acceptance settle/roll at a smaller move
        (PHASE1_PLAN.md WP5 step 3) instead of letting it pass
        silently as a trigger exit. A manual settle still needs a
        `settlement` attestation; a manual roll takes either type
        a roll already takes (`roll_check` or `settlement`) — the
        live WP5 roll attested `roll_check`, the natural type for
        a roll, and requiring `settlement` there stranded the
        confirmed CET and successor funding unbookable (premise
        check 2026-12-15). The label lands in the settlement
        record and the transition detail, so a manual exit can
        never be mistaken for a trigger exit after the fact."""
        now_ts = int(time.time()) if now is None else int(now)
        atype = attestation.get("attestation_type")
        matured = now_ts >= vault["maturity_at"]
        p0, p1 = vault["p0_cents"], attestation["price_usd_cents"]
        triggered = abs(p1 - p0) * 10_000 >= ROLL_TRIGGER_BPS * p0
        if action == "redeem":
            return "user_redeem"
        if action == "settle":
            if matured and atype == "maturity":
                return "maturity"
            if manual and atype == "settlement":
                return "manual"
            raise LedgerError(
                "settle needs a 'maturity' attestation at or after "
                f"maturity_at {vault['maturity_at']} (now {now_ts}, "
                f"type {atype!r}); before maturity the exits are "
                "redeem (user burns, redeem fee) or an explicitly "
                "labelled manual settle (Phase 1 WP5 only)")
        if action == "roll":
            if triggered and atype in ("roll_check", "settlement"):
                return "roll_trigger"
            if matured and atype in ("maturity", "settlement"):
                return "maturity"
            if manual and atype in ("roll_check", "settlement"):
                return "manual"
            raise LedgerError(
                "roll needs the +/-30% trigger or maturity "
                f"(P0 {p0} cents, attested {p1} cents, now {now_ts}, "
                f"maturity_at {vault['maturity_at']}, type "
                f"{atype!r}); a smaller-move roll must be labelled "
                "manual (Phase 1 WP5 only)")
        raise LedgerError(f"unknown trigger action {action!r}")

    def _verify_cet_evidence(self, vault, cet_txid, cet_evidence,
                             user_sats, hp_sats, split="cet"):
        """Bind a settlement to the CET that actually spent the lock.

        Premise check 2026-12-12: funding evidence was bound to the
        vault address, but settlement booked any well-formed
        `--cet-txid` -- or none -- so a Signet-funded vault settled
        in the ledger (redeem fee charged, fund drawable on a gap
        default, roll successor opened) against a CET that may not
        exist, may spend other UTXOs, or may pay anyone any split,
        while the real lock sat untouched. The mode comes from the
        vault's recorded funding, never from the caller, so a
        Signet vault cannot be settled down the fixture path:

        - signet funding: `cet_txid` is required and `cet_evidence`
          {confirmations, inputs, outputs} read from the node must
          show >= 1 confirmation, exactly the two funding outpoints
          as inputs, and exactly the CET outputs under the fee
          waterfall (satd-vault tx.rs module docs): the miner fee
          comes from the HP share first, a dust HP remainder is
          omitted and folded into the fee, and any fee the HP share
          cannot carry comes from the user's share -- so the floor
          CET pays the user the whole total minus the fee with no
          HP output. The implied fee (shares minus outputs) must
          reproduce the observed outputs exactly under that rule;
          a split no pre-signed CET could have produced is refused.
        - offline-fixture funding: a recorded CET id must carry the
          fixture- prefix (a Signet-looking id would let a fixture
          run pass as on-chain); evidence is optional, but when
          supplied it is checked the same way.

        Returns the evidence record to store, or None. Every refusal
        leaves the ledger unchanged: callers verify before any
        transition.

        The evidence shape is exact (premise check 2026-12-13):
        bool confirmations (True == 1) settled a Signet vault and
        stored a record its own re-derivation then flagged, a bool
        vout matched the vout-1 funding outpoint, extra keys were
        silently dropped, and a non-dict evidence / non-dict input
        or output / non-string cet_txid crashed with a raw
        AttributeError/TypeError instead of refusing. Malformed
        evidence now refuses with LedgerError, state unchanged,
        and nothing the writer stores fails its own checker."""
        if cet_txid is not None and (
                not isinstance(cet_txid, str) or not cet_txid):
            raise LedgerError(
                f"cet txid must be a non-empty string or None, "
                f"not {cet_txid!r}")
        funding = vault.get("funding") or {}
        mode = funding.get("mode")
        if mode == "signet":
            if not cet_txid:
                raise LedgerError(
                    "signet-funded vault settles only against a "
                    "broadcast CET: --cet-txid is required")
            self._check_signet_txid(cet_txid, "cet")
            if cet_evidence is None:
                raise LedgerError(
                    "signet settlement needs CET evidence "
                    "(confirmations, inputs, outputs read from the "
                    "node); a txid alone does not prove the lock "
                    "was spent on this split")
        elif mode == "offline-fixture":
            if cet_txid and not cet_txid.startswith("fixture-"):
                raise LedgerError(
                    "offline-fixture vault: cet txid must start "
                    "with 'fixture-'; a Signet-looking id would let "
                    "a fixture run pass as on-chain")
            if cet_evidence is None:
                self._check_cet_txid(cet_txid)
                return None
        else:
            raise LedgerError(
                f"vault funding mode {mode!r} cannot settle")
        self._check_cet_txid(cet_txid)
        if not isinstance(cet_evidence, dict) or set(cet_evidence) != {
                "confirmations", "inputs", "outputs"}:
            raise LedgerError(
                "CET evidence must be exactly {confirmations, "
                "inputs, outputs}, not " + repr(cet_evidence))
        confirmations = cet_evidence.get("confirmations")
        if not isinstance(confirmations, int) \
                or isinstance(confirmations, bool) \
                or confirmations < 1:
            raise LedgerError(
                "CET needs at least 1 confirmation "
                f"(got {confirmations!r})")
        raw_inputs = cet_evidence.get("inputs")
        if not isinstance(raw_inputs, list) or any(
                not isinstance(i, dict)
                or set(i) != {"txid", "vout"}
                or not isinstance(i.get("txid"), str)
                or not isinstance(i.get("vout"), int)
                or isinstance(i.get("vout"), bool)
                or i["vout"] < 0
                for i in raw_inputs):
            raise LedgerError(
                "CET evidence inputs must be a list of exact "
                f"{{txid, vout}} outpoints, not {raw_inputs!r}")
        raw_outputs = cet_evidence.get("outputs")
        if not isinstance(raw_outputs, list) or any(
                not isinstance(o, dict)
                or set(o) != {"address", "sats"}
                or not isinstance(o.get("address"), str)
                for o in raw_outputs):
            raise LedgerError(
                "CET evidence outputs must be a list of exact "
                f"{{address, sats}} outputs, not {raw_outputs!r}")
        expected_inputs = []
        for role in ("user", "hp"):
            output = funding.get(f"{role}_output") or {}
            expected_inputs.append(
                (funding.get(f"{role}_txid"), output.get("vout")))
        actual_inputs = [
            (i.get("txid"), i.get("vout"))
            for i in cet_evidence.get("inputs") or []]
        # Fixture funding may record no vout; then only the txids
        # can be bound. Signet funding always records both.
        if any(vout is None for _, vout in expected_inputs):
            matches = sorted(t for t, _ in actual_inputs) == sorted(
                t for t, _ in expected_inputs)
        else:
            matches = sorted(actual_inputs) == sorted(expected_inputs)
        if not matches:
            raise LedgerError(
                f"CET inputs {actual_inputs} are not this vault's "
                f"funding outpoints {expected_inputs}")
        try:
            user_address = vault_address.payout_address(
                bytes.fromhex(vault["user_pubkey"]))
            hp_address = vault_address.payout_address(
                bytes.fromhex(vault["hp_pubkey"]))
        except (vault_address.VaultAddressError, TypeError,
                ValueError) as exc:
            raise LedgerError(
                f"vault keys do not derive payout addresses: {exc}"
            ) from None
        for role, stored, derived in (
                ("user", vault.get("user_payout_address"), user_address),
                ("hp", vault.get("hp_payout_address"), hp_address)):
            if stored is not None and stored != derived:
                raise LedgerError(
                    f"stored {role}_payout_address does not match "
                    "the address derived from the vault keys; "
                    "refusing to settle")
        outputs = cet_evidence.get("outputs") or []
        by_address = {}
        for output in outputs:
            address = output.get("address")
            if address in by_address:
                raise LedgerError(
                    f"CET pays {address} twice; exactly the user "
                    "and HP payout outputs are expected")
            by_address[address] = output.get("sats")
        if set(by_address) - {user_address, hp_address}:
            raise LedgerError(
                "CET pays an address that is neither party's "
                f"payout address: {sorted(by_address)}")
        user_paid = by_address.get(user_address)
        hp_paid = by_address.get(hp_address, 0)
        for role, paid in (("user", user_paid), ("HP", hp_paid)):
            if not isinstance(paid, int) or isinstance(paid, bool) \
                    or paid < 0:
                raise LedgerError(
                    f"CET pays the {role} {paid!r} sats, not a "
                    "non-negative integer")
        if user_paid <= P2TR_DUST_SATS or \
                0 < hp_paid <= P2TR_DUST_SATS:
            raise LedgerError(
                f"CET outputs user {user_paid} / HP {hp_paid} sats "
                f"include a dust output (limit {P2TR_DUST_SATS}); "
                "no pre-signed CET pays dust")
        fee_sats = user_sats + hp_sats - user_paid - hp_paid
        if fee_sats < 0:
            raise LedgerError(
                f"CET pays out {-fee_sats} sats more than the "
                f"shares {user_sats} + {hp_sats}")
        if split == "refund":
            # Joint refund (tx.rs refund_tx_two_inputs): each side
            # back C minus the same per-side fee share.
            if user_paid != hp_paid or hp_paid <= P2TR_DUST_SATS \
                    or fee_sats % 2:
                raise LedgerError(
                    f"refund pays user {user_paid} / HP {hp_paid} "
                    f"sats on collateral {user_sats} per side; the "
                    "pre-signed joint refund returns each side C "
                    "minus an equal per-side fee share -- no other "
                    "split is that refund")
        else:
            expected_user, expected_hp = _cet_waterfall(
                user_sats, hp_sats, fee_sats)
            if (user_paid, hp_paid) != (expected_user, expected_hp):
                raise LedgerError(
                    f"CET pays user {user_paid} / HP {hp_paid} sats; "
                    f"the fee waterfall on shares {user_sats} / "
                    f"{hp_sats} with implied fee {fee_sats} pays "
                    f"{expected_user} / {expected_hp} -- no "
                    "pre-signed CET produces this split")
        # Premise check 2026-12-13: the implied fee was only
        # required non-negative, so a spend paying the user 331
        # sats and burning the other 22,221,891 as "miner fee" --
        # and a zero-fee spend that never relays -- both settled
        # clean, and a gap default booked a 645 bps haircut while
        # the user actually received ~5% of what was owed. The
        # Rust setup treats the exit fees as agreed parameters
        # (VaultSetupParams); the ledger now records them at
        # propose time and the evidence fee must equal the agreed
        # fee (effective, dust fold included) exactly.
        cet_fee, refund_fee = _agreed_exit_fees(vault)
        agreed = None
        if split == "cet" and cet_fee is not None:
            agreed = _cet_effective_fee_sats(
                user_sats, hp_sats, cet_fee)
        elif split == "refund" and refund_fee is not None:
            agreed = 2 * refund_fee
        if agreed is None:
            raise LedgerError(
                "vault record binds no agreed exit fees "
                "(cet_fee_sats / refund_fee_per_side_sats); "
                "refusing to settle against an unbound fee")
        if fee_sats != agreed:
            raise LedgerError(
                f"{'CET' if split == 'cet' else 'refund'} evidence "
                f"carries a {fee_sats}-sat fee, not the agreed "
                f"{agreed} sats recorded at propose time; a split "
                "no pre-signed exit produces is refused")
        return {
            "mode": mode,
            "confirmations": confirmations,
            "inputs": [{"txid": t, "vout": v}
                       for t, v in actual_inputs],
            "user_payout_address": user_address,
            "user_paid_sats": user_paid,
            "hp_payout_address": hp_address,
            "hp_paid_sats": hp_paid,
            "fee_sats": fee_sats,
        }

    def _settle_at(self, vault, attestation, oracle_pubkey32, now,
                   cet_txid=None, cet_evidence=None, action="settle",
                   manual=False):
        """ACTIVE -> SETTLING -> SETTLED at the attested price's CET."""
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        self._require_settlement(vault)
        self._require_refund(vault)
        allowed = ({"settlement"} if action == "redeem"
                   else {"maturity", "settlement"})
        clock = self._verify_attestation(
            vault, attestation, oracle_pubkey32, now, allowed,
            confirmed_cet=cet_evidence is not None)
        trigger = self._require_trigger(vault, attestation, now,
                                        action=action, manual=manual)
        p1_cents = attestation["price_usd_cents"]
        cet = cet_for_price(vault["mint_cents"], vault["p0_cents"],
                            vault["total_sats"], p1_cents)
        if cet is None:  # verify_attestation already bounds the price
            raise LedgerError(f"no CET exists for price {p1_cents} cents")
        evidence = self._verify_cet_evidence(
            vault, cet_txid, cet_evidence,
            cet["user_sats"], cet["hp_sats"])
        txids = {"cet": cet_txid} if cet_txid else {}
        self._transition(vault, "SETTLING", attestation=attestation,
                         txids=txids, now=now)
        vault["settlement"] = {
            "attested_price_cents": p1_cents,
            "trigger": trigger,
            "verification_clock": clock,
            "cet": cet,
            "cet_txid": cet_txid,
            "cet_evidence": evidence,
        }
        self._transition(vault, "SETTLED", attestation=attestation,
                         txids=txids,
                         detail={"user_sats": cet["user_sats"],
                                 "hp_sats": cet["hp_sats"],
                                 "trigger": trigger},
                         now=now)
        return cet

    # -- lifecycle -----------------------------------------------------

    def propose(self, *, user_pubkey33, hp_pubkey33, oracle_pubkey32,
                mint_cents, p0_cents, created_at=None, rolled_from=None,
                cet_fee_sats=DEFAULT_CET_FEE_SATS,
                refund_fee_per_side_sats=(
                    DEFAULT_REFUND_FEE_PER_SIDE_SATS)):
        # Integer cents/seconds only: a float mint truncated on
        # store while collateral derived from the untruncated
        # value, proposing a vault whose own record immediately
        # failed terms re-derivation (premise check 2026-12-13).
        for field, value in (("mint_cents", mint_cents),
                             ("p0_cents", p0_cents),
                             ("created_at", created_at),
                             ("cet_fee_sats", cet_fee_sats),
                             ("refund_fee_per_side_sats",
                              refund_fee_per_side_sats)):
            if value is not None and (
                    not isinstance(value, int)
                    or isinstance(value, bool)):
                raise LedgerError(f"{field} must be an integer")
        if rolled_from is not None \
                and not isinstance(rolled_from, str):
            raise LedgerError(
                f"rolled_from must be a vault id string or None, "
                f"not {rolled_from!r}")
        if mint_cents <= 0 or p0_cents <= 0:
            raise LedgerError("mint and entry price must be positive")
        if created_at is not None and created_at < 0:
            raise LedgerError("created_at must not be negative")
        # U64 terms gate (premise check 2026-12-14): mint, entry
        # price and created_at are u64 in the vault-id preimage,
        # but only their sign was judged, so a term at/above 2**64
        # crashed propose() with a raw OverflowError from
        # to_bytes -- and a hand-edited record carrying one crashed
        # status(), whose terms checker promises never to raise and
        # to flag edited records instead. Terms outside u64 (or a
        # created_at whose maturity leaves u64, as Rust's
        # checked_add refuses) now refuse/flag cleanly.
        for field, value in (("mint_cents", mint_cents),
                             ("p0_cents", p0_cents)):
            if value > MAX_U64:
                raise LedgerError(
                    f"{field} {value} does not fit the u64 vault-"
                    "terms encoding (spec section 3)")
        if p0_cents > MAX_P0_CENTS:
            # Cap-grid gate (premise check 2026-12-15): P0 fits
            # the u64 terms encoding up to 2**64 - 1, but past
            # MAX_P0_CENTS its 2.0x cap CET price leaves u64
            # cents and the Rust VaultTerms refuses the vault --
            # propose must not book a grid no signer can build.
            raise LedgerError(
                f"p0_cents {p0_cents} is too large: the 2.0x cap "
                f"grid price overflows u64 cents (entry price "
                f"must be at most {MAX_P0_CENTS})")
        if created_at is not None \
                and created_at > MAX_U64 - MATURITY_SECONDS:
            raise LedgerError(
                f"created_at {created_at} leaves maturity "
                "(created_at + 604800) outside the u64 vault-terms "
                "encoding (spec section 3)")
        # Keys must be real curve points, and the two vault keys must
        # differ: a 2-of-2 whose keys are one key is a 1-of-1, and a
        # non-point key can never sign its half of a CET. Length
        # checks alone accepted both (premise check 2026-12-12).
        # Differ means distinct x-coordinates, not distinct bytes:
        # a negation pair (same x, opposite parity) is one secret
        # controlling both halves, and an oracle key equal to a
        # party's x lets that party attest its own settlement price
        # (key-separation gate, 2026-12-14; both proposed clean).
        try:
            vault_address.parse_compressed_pubkey(user_pubkey33)
            vault_address.parse_compressed_pubkey(hp_pubkey33)
            vault_address.validate_xonly_pubkey(oracle_pubkey32)
            if bytes(oracle_pubkey32) in (bytes(user_pubkey33[1:]),
                                          bytes(hp_pubkey33[1:])):
                raise vault_address.VaultAddressError(
                    "oracle pubkey equals a party key's "
                    "x-coordinate: that party could attest its own "
                    "settlement price")
            funding = vault_address.funding_address(
                user_pubkey33, hp_pubkey33)
        except vault_address.VaultAddressError as exc:
            raise LedgerError(str(exc)) from None
        created_at = int(time.time()) if created_at is None else int(created_at)
        vid = oracle.vault_id(user_pubkey33, hp_pubkey33,
                              p0_cents, mint_cents, created_at).hex()
        if vid in self.data["vaults"]:
            raise LedgerError(f"vault already exists: {vid}")
        c_sats = collateral_sats(mint_cents, p0_cents)
        if c_sats < MIN_COLLATERAL_SATS:
            raise LedgerError(
                f"collateral per side {c_sats} sats is below the "
                f"{MIN_COLLATERAL_SATS}-sat minimum; the cap CET "
                "user share (about C/2) would be at or below the "
                f"P2TR dust limit {P2TR_DUST_SATS}, so the cap CET "
                "could never relay")
        if c_sats > MAX_COLLATERAL_SATS:
            raise LedgerError(
                "collateral per side exceeds half the 21M BTC "
                "money supply")
        # Agreed exit fees (spec section 4.2): at or above the
        # minimum relay fee for the signed exit size (212 vB CET,
        # 212 vB joint refund split per side, at 1 sat/vB), and
        # every exit still pays above dust -- the floor CET pays
        # the user 2C - cet_fee, the joint refund C - refund_fee
        # per side.
        if cet_fee_sats < MIN_CET_FEE_SATS:
            raise LedgerError(
                f"agreed CET fee {cet_fee_sats} sats is below the "
                f"{MIN_CET_FEE_SATS}-sat minimum relay fee for the "
                f"212 vB signed CET at 1 sat/vB; it would not relay")
        if refund_fee_per_side_sats < MIN_REFUND_FEE_PER_SIDE_SATS:
            raise LedgerError(
                f"agreed refund fee {refund_fee_per_side_sats} sats "
                f"per side is below the "
                f"{MIN_REFUND_FEE_PER_SIDE_SATS}-sat-per-side minimum "
                f"relay fee for the 212 vB signed joint refund at "
                f"1 sat/vB; it would not relay")
        if 2 * c_sats - cet_fee_sats <= P2TR_DUST_SATS:
            raise LedgerError(
                f"agreed CET fee {cet_fee_sats} sats leaves the "
                f"floor CET user output at or below the P2TR dust "
                f"limit {P2TR_DUST_SATS}")
        if c_sats - refund_fee_per_side_sats <= P2TR_DUST_SATS:
            raise LedgerError(
                f"agreed refund fee {refund_fee_per_side_sats} sats "
                f"per side leaves a refund output at or below the "
                f"P2TR dust limit {P2TR_DUST_SATS}")
        vault = {
            "vault_id": vid,
            "state": "PROPOSED",
            "user_pubkey": user_pubkey33.hex(),
            "hp_pubkey": hp_pubkey33.hex(),
            "oracle_pubkey": oracle_pubkey32.hex(),
            "oracle_set_id": oracle.oracle_set_id(oracle_pubkey32).hex(),
            "mint_cents": int(mint_cents),
            "p0_cents": int(p0_cents),
            "collateral_sats_per_side": c_sats,
            "total_sats": 2 * c_sats,
            "created_at": created_at,
            "maturity_at": created_at + MATURITY_SECONDS,
            "roll_trigger_bps": ROLL_TRIGGER_BPS,
            "range_min_bps": RANGE_MIN_BPS,
            "range_max_bps": RANGE_MAX_BPS,
            "mint_fee_bps": MINT_FEE_BPS,
            "redeem_fee_bps": REDEEM_FEE_BPS,
            "stability_fee_bps_annual": STABILITY_FEE_BPS_ANNUAL,
            "cet_fee_sats": int(cet_fee_sats),
            "refund_fee_per_side_sats": int(refund_fee_per_side_sats),
            "rolled_from": rolled_from,
            # The one address funding may pay (spec section 4.1):
            # MuSig2 aggregate -> Taproot output key -> Signet P2TR,
            # derived at propose time and re-derived at fund time so
            # a tampered record cannot redirect the lock.
            "funding_address": funding["address"],
            "funding_aggregate_pubkey": funding["aggregate_pubkey"],
            "funding_output_key": funding["output_key"],
            # CET payout destinations, derived from each party key
            # (tx.rs::payout_script_pubkey) and re-derived when CET
            # evidence is verified, so a tampered record cannot
            # redirect the settlement split.
            "user_payout_address": vault_address.payout_address(
                user_pubkey33),
            "hp_payout_address": vault_address.payout_address(
                hp_pubkey33),
            "funding": None,
            "satd_minted_cents": 0,
            "fees": [],
            "settlement": None,
            "refund": None,
            "redeemable_immediately": False,
        }
        self.data["vaults"][vid] = vault
        self.data["events"].append({
            "ts": created_at, "vault_id": vid, "from": None,
            "to": "PROPOSED", "attestation": None, "txids": {},
            "detail": {"rolled_from": rolled_from},
        })
        self.save()
        return vault

    # -- txid uniqueness / binding guards (premise check 2026-12-12) --
    #
    # Before these guards the same funding txid could be booked for
    # both sides of one vault and again for a second vault, minting
    # SATD twice against one lock (or none: signet mode checked only
    # that some tx with that id had a confirmation, never that it
    # paid this vault's address the collateral amount). One txid now
    # backs exactly one role in exactly one vault, and signet funding
    # must carry the output evidence (address + sats + vout) the CLI
    # read from the node.

    def _booked_txids(self):
        """txid -> (vault_id, role) for every funding/CET txid booked."""
        booked = {}
        for v in self.data["vaults"].values():
            if not isinstance(v, dict):
                continue
            funding = v.get("funding")
            if not isinstance(funding, dict):
                funding = {}
            for role in ("user_txid", "hp_txid"):
                if isinstance(funding.get(role), str) \
                        and funding.get(role):
                    booked.setdefault(funding[role], []).append(
                        (v.get("vault_id"), role))
            settlement = v.get("settlement")
            if not isinstance(settlement, dict):
                settlement = {}
            if isinstance(settlement.get("cet_txid"), str) \
                    and settlement.get("cet_txid"):
                booked.setdefault(settlement["cet_txid"], []).append(
                    (v.get("vault_id"), "cet_txid"))
            refund = v.get("refund") or {}
            if isinstance(refund, dict) \
                    and isinstance(refund.get("refund_txid"), str) \
                    and refund.get("refund_txid"):
                booked.setdefault(refund["refund_txid"], []).append(
                    (v.get("vault_id"), "refund_txid"))
        return booked

    def _check_txid_free(self, txid, role):
        holders = self._booked_txids().get(txid)
        if holders:
            raise LedgerError(
                f"{role} txid {txid} is already booked for "
                + ", ".join(f"vault {vid} ({r})" for vid, r in holders)
                + "; one transaction backs one role in one vault")

    @staticmethod
    def _check_signet_txid(txid, role):
        if not (isinstance(txid, str) and len(txid) == 64
                and all(c in "0123456789abcdef" for c in txid.lower())
                and txid == txid.lower()):
            raise LedgerError(
                f"{role} txid must be 64 lowercase hex in signet mode")

    def _check_cet_txid(self, cet_txid):
        """A recorded CET txid must be well-formed and unbooked.
        Fixture CET ids stay legal in fixture runs (labelled, never
        Signet); anything else must be 64 lowercase hex."""
        if cet_txid is None:
            return
        if not isinstance(cet_txid, str) or not cet_txid:
            raise LedgerError(
                f"cet txid must be a non-empty string, "
                f"not {cet_txid!r}")
        if not cet_txid.startswith("fixture-"):
            self._check_signet_txid(cet_txid, "cet")
        self._check_txid_free(cet_txid, "cet")

    def _bound_funding_address(self, vault):
        """Re-derive the funding address from the recorded keys and
        refuse if the stored record disagrees (tampered state) or the
        keys no longer derive (legacy/hand-edited record)."""
        try:
            derived = vault_address.funding_address(
                bytes.fromhex(vault["user_pubkey"]),
                bytes.fromhex(vault["hp_pubkey"]))
        except (vault_address.VaultAddressError, TypeError,
                ValueError) as exc:
            raise LedgerError(
                f"vault keys do not derive a funding address: {exc}"
            ) from None
        stored = vault.get("funding_address")
        if stored is not None and stored != derived["address"]:
            raise LedgerError(
                "stored funding_address does not match the address "
                "derived from the vault keys; refusing to fund")
        return derived["address"]

    def fund(self, vault_id_hex, *, user_txid, hp_txid,
             user_confirmations, hp_confirmations, mode, now=None,
             user_funding_output=None, hp_funding_output=None):
        """PROPOSED -> FUNDED. Both funding transactions must show at
        least 1 confirmation (Phase 1, spec section 3 step 4). `mode`
        is "signet" (confirmations and output evidence read from a
        node by the caller) or "offline-fixture" (no chain involved;
        txids must carry the fixture- prefix so the record can never
        pass as Signet).

        Guards, all state-unchanged on refusal: the two sides are two
        different transactions; neither txid is already booked as
        funding or CET for any vault; in signet mode both txids are
        64-hex and each side carries output evidence
        {address, sats, vout, unspent, block_time} paying exactly the collateral
        to this vault's bound funding address (re-derived from the
        keys) and still unspent. Fixture mode may pass evidence too;
        if it does, it is checked the same way.

        Unspent gate (premise check 2026-12-13): the evidence was
        read from `getrawtransaction` alone, which reports a funding
        transaction identically whether its vault output still sits
        locked or was already spent -- a CET or refund confirmed, or
        a conflicting spend -- so fund() + activate() minted the
        full $9,990 against collateral that had already left the
        vault, status() clean. The caller must now also read the
        output back as unspent (`gettxout`, mempool included) and
        the evidence must say so exactly; anything else refuses.

        Proposal-window gate (spec section 2): funding must land
        within 24 h of `created_at`. Premise check 2026-12-13:
        neither bound existed, so a vault proposed 30 days in the
        past funded and activated today and settled at the maturity
        trigger the same day, status() clean -- stale-P0
        collateral, no hedge period run, no stability fee. An
        expired proposal is cancelled and re-proposed at a fresh
        P0, never funded. Premise check 2026-12-14: the window was
        then judged at booking time, but spec section 2 bounds when
        the funding tx *confirms* -- WP5 co-signs the whole exit
        set, broadcasts both funding txs, waits for confirmations,
        and only then books, so a lock confirmed at T+2 h but
        booked after T+24 h refused as stale-P0, and the only exit
        offered was a plain PROPOSED cancel asserting nothing was
        locked, booking CANCELLED clean over 2C locked on-chain.
        Signet evidence now carries each funding block's timestamp
        and the window judges those (miner skew allowed, mirroring
        the confirmed-CET freshness rule); a late booking is
        labelled confirmed-funding. A fixture has no blocks, so
        its rehearsal clock still judges the window."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "PROPOSED":
            raise LedgerError(
                f"fund needs a PROPOSED vault, not {vault['state']}")
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        # A roll successor booked late over in-window funding
        # blocks audits its lineage against the funding being
        # booked here, not yet recorded (see
        # _settlement_mismatches); the evidence itself is fully
        # validated below before anything records.
        self._require_settlement(vault, pending_funding={
            "mode": mode, "user_output": user_funding_output,
            "hp_output": hp_funding_output})
        self._require_refund(vault)
        if mode not in ("signet", "offline-fixture"):
            raise LedgerError(f"unknown funding mode: {mode}")
        effective_now = self._effective_now(now)
        if mode == "signet" and now is not None and abs(
                effective_now - int(time.time())) \
                > oracle.FRESHNESS_SECONDS:
            raise LedgerError(
                "signet funding is booked against wall time; a "
                "rehearsal clock may only fund an offline-fixture "
                "vault (backdating a Signet funding would move "
                "maturity into the past)")
        created = vault["created_at"]
        if mode == "offline-fixture" and not created <= effective_now <= (
                created + PROPOSAL_TIMEOUT_SECONDS):
            raise LedgerError(
                f"proposal window is {created}.."
                f"{created + PROPOSAL_TIMEOUT_SECONDS} (24 h, spec "
                f"section 2); funding at {effective_now} is outside "
                "it -- cancel and re-propose at a fresh entry price")
        for role, txid in (("user", user_txid), ("hp", hp_txid)):
            if not isinstance(txid, str) or not txid:
                raise LedgerError(
                    f"{role} funding txid must be a non-empty string")
        if mode == "offline-fixture" and not (
                user_txid.startswith("fixture-")
                and hp_txid.startswith("fixture-")):
            raise LedgerError(
                "offline-fixture txids must start with 'fixture-'")
        if mode == "signet":
            self._check_signet_txid(user_txid, "user funding")
            self._check_signet_txid(hp_txid, "hp funding")
            if user_funding_output is None or hp_funding_output is None:
                raise LedgerError(
                    "signet funding needs output evidence for both "
                    "sides (address, sats, vout, unspent, block_time read from "
                    "the node); a confirmation count alone does not "
                    "prove the vault was paid and still holds it")
        if user_txid == hp_txid:
            raise LedgerError(
                "user and HP funding are the same transaction; each "
                "side locks its own collateral (spec section 3)")
        self._check_txid_free(user_txid, "user funding")
        self._check_txid_free(hp_txid, "hp funding")
        for role, confirmations in (
                ("user", user_confirmations),
                ("hp", hp_confirmations)):
            if not isinstance(confirmations, int) \
                    or isinstance(confirmations, bool) \
                    or confirmations < 1:
                raise LedgerError(
                    "both funding transactions need at least 1 "
                    f"confirmation ({role} {confirmations!r})")
        bound_address = self._bound_funding_address(vault)
        outputs = {}
        for role, evidence in (("user", user_funding_output),
                               ("hp", hp_funding_output)):
            if evidence is None:
                continue
            keys = {"address", "sats", "vout", "unspent"}
            if mode == "signet" or (isinstance(evidence, dict)
                                    and "block_time" in evidence):
                keys = keys | {"block_time"}
            if not isinstance(evidence, dict) or set(evidence) != keys:
                raise LedgerError(
                    f"{role} funding output evidence must be exactly "
                    f"{sorted(keys)}, not {evidence!r}")
            if evidence.get("address") != bound_address:
                raise LedgerError(
                    f"{role} funding pays {evidence.get('address')}, "
                    f"not this vault's funding address {bound_address}")
            if evidence.get("sats") != vault["collateral_sats_per_side"]:
                raise LedgerError(
                    f"{role} funding pays {evidence.get('sats')} sats, "
                    f"not the collateral "
                    f"{vault['collateral_sats_per_side']} sats")
            vout = evidence.get("vout")
            if not isinstance(vout, int) or isinstance(vout, bool) \
                    or vout < 0:
                raise LedgerError(f"{role} funding vout is invalid")
            if evidence.get("unspent") is not True:
                raise LedgerError(
                    f"{role} funding output is not proven unspent "
                    f"({evidence.get('unspent')!r}); a spent lock "
                    "backs no mint -- the CET/refund that spent it "
                    "is the exit to book, not a new funding")
            output = {"address": bound_address,
                      "sats": vault["collateral_sats_per_side"],
                      "vout": vout, "unspent": True}
            if "block_time" in keys:
                block_time = evidence.get("block_time")
                if not isinstance(block_time, int) \
                        or isinstance(block_time, bool) \
                        or block_time <= 0:
                    raise LedgerError(
                        f"{role} funding block_time must be a "
                        f"positive integer epoch second, not "
                        f"{block_time!r}; without the confirmation "
                        "time the proposal window cannot be judged")
                if block_time > effective_now + BLOCK_TIME_SKEW_SECONDS:
                    raise LedgerError(
                        f"{role} funding block_time {block_time} is "
                        f"more than the {BLOCK_TIME_SKEW_SECONDS} s "
                        f"miner skew ahead of booking time "
                        f"{effective_now}; refusing inconsistent "
                        "evidence")
                output["block_time"] = block_time
            outputs[role] = output
        if mode == "signet":
            for role in ("user", "hp"):
                block_time = outputs[role]["block_time"]
                if not created - BLOCK_TIME_SKEW_SECONDS \
                        <= block_time <= created \
                        + PROPOSAL_TIMEOUT_SECONDS \
                        + BLOCK_TIME_SKEW_SECONDS:
                    raise LedgerError(
                        f"proposal window is {created}.."
                        f"{created + PROPOSAL_TIMEOUT_SECONDS} (24 h, "
                        f"spec section 2); {role} funding confirmed "
                        f"at block_time {block_time}, outside it -- "
                        "the lock landed on a stale entry price; "
                        "exit through the refund path and re-propose "
                        "at a fresh P0, never book it as funded")
        vault["funding"] = {
            "mode": mode,
            "user_txid": user_txid,
            "hp_txid": hp_txid,
            "user_confirmations": int(user_confirmations),
            "hp_confirmations": int(hp_confirmations),
            "funding_address": bound_address,
            "user_output": outputs.get("user"),
            "hp_output": outputs.get("hp"),
        }
        detail = {"mode": mode, "funding_address": bound_address}
        if mode == "signet" and effective_now > (
                created + PROPOSAL_TIMEOUT_SECONDS):
            detail["booking"] = "confirmed-funding"
        self._transition(
            vault, "FUNDED",
            txids={"user_funding": user_txid, "hp_funding": hp_txid},
            detail=detail, now=effective_now)
        self.save()
        return vault

    def activate(self, vault_id_hex, now=None, funding_unspent=None):
        """FUNDED -> ACTIVE; mints M minus the 0.10% mint fee.

        Activation must land at/after funding and before maturity
        on the mode's clock (wall for Signet, rehearsal only for
        a fixture): minting at/after maturity would issue SATD
        against a vault already settleable at the maturity
        trigger, with no hedge period run (premise check
        2026-12-13, with the fund() proposal window).

        A Signet vault also re-proves both funding outputs unspent
        at mint time (`funding_unspent` exactly {"user": True,
        "hp": True}, read back from the node by the caller): the
        fund-time check does not cover a CET or refund broadcast
        between fund and activate, and minting is the moment the
        collateral must actually be there. A fixture vault may
        pass the same check; if it does, it is held to it and
        recorded the same way."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "FUNDED":
            raise LedgerError(
                f"activate needs a FUNDED vault, not {vault['state']}")
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        self._require_settlement(vault)
        self._require_refund(vault)
        self._require_insurance_fund_cents()
        self._require_clock(vault, now)
        effective_now = self._effective_now(now)
        funded_ts = next(
            e["ts"] for e in self.data["events"]
            if e.get("vault_id") == vault["vault_id"]
            and e.get("from") == "PROPOSED" and e.get("to") == "FUNDED")
        if effective_now < funded_ts:
            raise LedgerError(
                f"activation at {effective_now} predates funding "
                f"at {funded_ts}")
        if effective_now >= vault["maturity_at"]:
            raise LedgerError(
                f"vault matured at {vault['maturity_at']}; "
                f"activating at {effective_now} would mint against "
                "an already-matured hedge -- cancel through the "
                "refund path and re-propose")
        mode = (vault.get("funding") or {}).get("mode")
        if funding_unspent is not None and not (
                isinstance(funding_unspent, dict)
                and set(funding_unspent) == {"user", "hp"}
                and funding_unspent["user"] is True
                and funding_unspent["hp"] is True):
            raise LedgerError(
                "funding_unspent must be exactly {'user': True, "
                f"'hp': True}}, not {funding_unspent!r}; a spent "
                "funding output backs no mint")
        if mode == "signet" and funding_unspent is None:
            raise LedgerError(
                "activating a Signet vault needs both funding "
                "outputs re-read as unspent from the node "
                "(funding_unspent); the fund-time check does not "
                "cover a spend between fund and activate")
        fee_cents = 0 if vault.get("rolled_from") else \
            vault["mint_cents"] * MINT_FEE_BPS // 10_000
        detail = {"mint_fee_cents": fee_cents}
        if funding_unspent is not None:
            detail["funding_unspent"] = {"user": True, "hp": True}
        self._transition(vault, "ACTIVE", now=effective_now,
                         detail=detail)
        vault["satd_minted_cents"] = vault["mint_cents"] - fee_cents
        self._charge_fee(vault, "mint", fee_cents,
                         FUND_SHARE_MINT_REDEEM_BPS)
        self.save()
        return vault

    def accrue_stability_fee(self, vault_id_hex, days, now=None):
        """Record the stability fee for the next `days` on an
        ACTIVE vault (300 bps annual default; 20% to the
        insurance fund).

        The days must already have elapsed. Premise check
        2026-12-13: `days` was a bare caller declaration with no
        clock and no record, so a just-activated $10,000 vault
        accrued 7 days twice and then 36,500 days -- a $30,000
        fee, $6,007.30 of it booked to the insurance fund --
        with status() flagging nothing. Accrual periods now run
        contiguously from the activation event, the period is
        recorded on the fee entry, and a period ending after
        `now` is refused: the fee charges for time the hedge
        actually ran, never for declared time. `now` follows
        the verification-clock rule (wall time for a
        Signet-funded vault, rehearsal clock only for an
        offline-fixture one)."""
        vault = self._vault(vault_id_hex, write=True)
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        self._require_settlement(vault)
        self._require_refund(vault)
        if vault["state"] != "ACTIVE":
            raise LedgerError("stability fee accrues only on an ACTIVE vault")
        if not isinstance(days, int) or isinstance(days, bool) \
                or days <= 0:
            raise LedgerError("days must be a positive integer")
        self._require_insurance_fund_cents()
        self._require_clock(vault, now)
        effective_now = int(time.time()) if now is None else int(now)
        activation_ts = next(
            e["ts"] for e in self.data["events"]
            if e.get("vault_id") == vault["vault_id"]
            and e.get("from") == "FUNDED" and e.get("to") == "ACTIVE")
        accrued_days = sum(
            entry["days"] for entry in vault["fees"]
            if entry["kind"] == "stability")
        accrued_fee_cents = sum(
            entry["fee_cents"] for entry in vault["fees"]
            if entry["kind"] == "stability")
        accrued_from = activation_ts + accrued_days * DAY_SECONDS
        accrued_through = accrued_from + days * DAY_SECONDS
        if accrued_through > effective_now:
            raise LedgerError(
                f"stability fee for {days} day(s) would accrue "
                f"through {accrued_through}, after now "
                f"{effective_now}; the fee charges only for time "
                "already elapsed since activation "
                f"({activation_ts}, {accrued_days} day(s) already "
                "accrued)")
        cumulative = (vault["mint_cents"] * STABILITY_FEE_BPS_ANNUAL
                      * (accrued_days + days) // (10_000 * 365))
        fee_cents = cumulative - accrued_fee_cents
        self._charge_fee(
            vault, "stability", fee_cents, FUND_SHARE_STABILITY_BPS,
            extra={"days": days, "accrued_from": accrued_from,
                   "accrued_through": accrued_through})
        self.save()
        return fee_cents

    def settle(self, vault_id_hex, attestation, oracle_pubkey32,
               now=None, cet_txid=None, cet_evidence=None, manual=False):
        """Maturity settlement (spec section 6.1), no redeem fee.
        Before maturity only an explicitly labelled manual settle
        (Phase 1 WP5) passes; the anytime user exit is redeem()."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "ACTIVE":
            raise LedgerError(
                f"settle needs an ACTIVE vault, not {vault['state']}")
        cet = self._settle_at(vault, attestation, oracle_pubkey32,
                              now, cet_txid, cet_evidence,
                              action="settle", manual=manual)
        self.save()
        return vault, cet

    def redeem(self, vault_id_hex, attestation, oracle_pubkey32,
               now=None, cet_txid=None, cet_evidence=None):
        """User redemption, anytime (spec sections 2 and 6.1): settle
        on a `settlement` attestation and charge the 0.10% redeem
        fee (50% to the fund). The fee is SATD accounting; the CET
        payout sats are unchanged."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "ACTIVE":
            raise LedgerError(
                f"redeem needs an ACTIVE vault, not {vault['state']}")
        # The redeem fee is charged after settlement; an edited
        # fund balance must refuse before the vault settles, not
        # after.
        self._require_insurance_fund_cents()
        cet = self._settle_at(vault, attestation, oracle_pubkey32,
                              now, cet_txid, cet_evidence,
                              action="redeem")
        self.save()
        fee_cents = vault["mint_cents"] * REDEEM_FEE_BPS // 10_000
        self._charge_fee(vault, "redeem", fee_cents,
                         FUND_SHARE_MINT_REDEEM_BPS)
        vault["settlement"]["redeem_fee_cents"] = fee_cents
        self.save()
        return vault, cet

    def seed_insurance_fund_sats(self, sats, note="", now=None):
        """Credit the BTC insurance fund (spec section 7 seeding).

        Phase 1 accounting only: no BTC moves. The seed is recorded
        with its note so a demo balance can never pass as fee income.

        Strict types (premise check 2026-12-13): bool/float sats
        truncated on store (True and 1.9 both seeded 1 sat), a
        non-string note or a negative/float `now` booked a seed
        record its own re-derivation then flagged -- freezing the
        fund against every later seed and draw -- and a string
        sats crashed the comparison. The writer now books only
        records the checker accepts.
        """
        if not isinstance(sats, int) or isinstance(sats, bool) \
                or sats <= 0:
            raise LedgerError(
                f"fund seed must be a positive integer number of "
                f"satoshis, not {sats!r}")
        if sats > 21_000_000 * SATS_PER_BTC:
            raise LedgerError(
                "fund seed exceeds the 21M BTC money supply")
        if not isinstance(note, str):
            raise LedgerError(
                f"fund seed note must be a string, not {note!r}")
        ts = self._effective_now(now)
        if ts < 0:
            raise LedgerError("fund seed time must not be negative")
        self._require_insurance_fund_sats()
        if self.data["insurance_fund_sats"] + sats \
                > 21_000_000 * SATS_PER_BTC:
            raise LedgerError(
                "insurance fund would exceed the 21M BTC money "
                "supply")
        self.data["insurance_fund_sats"] += sats
        self.data["insurance_fund_seeds"].append({
            "ts": ts,
            "sats": sats, "note": note,
            "balance_sats": self.data["insurance_fund_sats"],
        })
        self.save()
        return self.data["insurance_fund_sats"]

    def gap_default(self, vault_id_hex, attestation, oracle_pubkey32,
                    now=None, cet_txid=None, cet_evidence=None):
        """WP6: ACTIVE -> SETTLING -> DEFAULTED on a gap crash.

        Requires a `default` attestation below the DLC floor (spec
        sections 2 and 7); a settlement attestation, or a price at or
        above the floor, is rejected with the state unchanged. The
        floor CET pays the user the whole vault total (HP 0); the
        shortfall — owed minus total, in satoshis at the attested
        price — is paid from the BTC insurance fund first, and any
        remainder is recorded as a pro-rata haircut (`haircut_bps`,
        rounded up so the recorded figure never understates it; the
        exact remainder in satoshis is recorded alongside).
        Returns (vault, detail)."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "ACTIVE":
            raise LedgerError(
                f"gap_default needs an ACTIVE vault, not {vault['state']}")
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        self._require_settlement(vault)
        self._require_refund(vault)
        self._require_insurance_fund_sats()
        if not isinstance(attestation, dict):
            raise LedgerError("attestation is not an object")
        if attestation.get("attestation_type") != "default":
            raise LedgerError(
                "gap_default needs a 'default' attestation, not "
                f"{attestation.get('attestation_type')!r}")
        clock = self._verify_attestation(
            vault, attestation, oracle_pubkey32, now, {"default"},
            confirmed_cet=cet_evidence is not None)
        # The floor CET pays the user the whole vault total, HP 0;
        # the fund draw below is accounting on top of it and must
        # not happen against an unproven CET (see
        # _verify_cet_evidence).
        evidence = self._verify_cet_evidence(
            vault, cet_txid, cet_evidence, vault["total_sats"], 0)
        p1_cents = attestation["price_usd_cents"]
        owed = owed_sats(vault["mint_cents"], p1_cents)
        # The user receives the floor CET payout, total minus the
        # agreed CET fee; the fund covers owed minus that payout,
        # so the recorded haircut never understates the loss by
        # the fee (premise check 2026-12-13).
        cet_fee, _ = _agreed_exit_fees(vault)
        user_paid_sats = _cet_waterfall(
            vault["total_sats"], 0, cet_fee)[0]
        shortfall_sats = owed - user_paid_sats
        if shortfall_sats <= 0:  # verify already bounds price < floor
            raise LedgerError("no shortfall at the attested price")
        fund_paid_sats = min(self.data["insurance_fund_sats"],
                             shortfall_sats)
        remaining_sats = shortfall_sats - fund_paid_sats
        # Haircut as a fraction of the mint, in bps, rounded up:
        # remaining_cents / mint_cents * 10_000, where
        # remaining_cents = remaining_sats * p1_cents / 1e8.
        num = remaining_sats * p1_cents * 10_000
        den = SATS_PER_BTC * vault["mint_cents"]
        haircut_bps = -(-num // den) if remaining_sats else 0
        detail = {
            "kind": "gap_default",
            "verification_clock": clock,
            "attested_price_cents": p1_cents,
            "owed_sats": owed,
            "vault_total_sats": vault["total_sats"],
            "shortfall_sats": shortfall_sats,
            "fund_paid_sats": fund_paid_sats,
            "remaining_shortfall_sats": remaining_sats,
            "haircut_bps": haircut_bps,
            "user_sats": user_paid_sats + fund_paid_sats,
            "hp_sats": 0,
            "insurance_fund_sats_after":
                self.data["insurance_fund_sats"] - fund_paid_sats,
        }
        txids = {"cet": cet_txid} if cet_txid else {}
        self._transition(vault, "SETTLING", attestation=attestation,
                         txids=txids, detail=detail, now=now)
        self.data["insurance_fund_sats"] -= fund_paid_sats
        vault["settlement"] = {**detail, "cet_txid": cet_txid,
                               "cet_evidence": evidence}
        self.data["haircuts"].append({
            "vault_id": vault["vault_id"],
            "attested_price_cents": p1_cents,
            "haircut_bps": haircut_bps,
            "remaining_shortfall_sats": remaining_sats,
            "fund_paid_sats": fund_paid_sats,
        })
        self._transition(vault, "DEFAULTED", attestation=attestation,
                         txids=txids, detail=detail, now=now)
        self.save()
        return vault, detail

    def roll(self, vault_id_hex, attestation, oracle_pubkey32, now=None,
             cet_txid=None, hp_available_topup_sats=None,
             new_funding=None, cet_evidence=None, manual=False,
             successor_created_at=None):
        """Roll per spec section 6.2: settle the old vault at P1, open
        the new vault at P0_new = P1 with each side locking M / P1.

        The HP difference (new lock minus what the CET actually
        pays it, after the agreed CET fee waterfall) is a top-up
        when positive, a withdrawal when negative. If the HP cannot
        top up (`hp_available_topup_sats` below the need), the roll
        fails closed: the old vault settles, no new vault opens, and
        the user's SATD is redeemable immediately.

        No roll fee is charged: whether a roll charges the mint and/or
        redeem fee is open question 11.7, priced in whitepaper
        section 6.5 but not decided. The zero is recorded explicitly.

        `new_funding`, when given, is a dict with the fund() arguments
        for the new vault; the new vault is then funded and activated
        in the same flow. Without it the new vault stays PROPOSED.
        Returns (old_vault, new_vault_or_None, detail).

        `successor_created_at` is when the parties agreed the
        successor's terms. Premise check 2026-12-14: the successor
        was stamped with the booking time, but on Signet its
        funding transactions and co-signed exit set (301 CETs,
        joint and partial refunds, refund locktime from its
        maturity) must all be built before either funding
        broadcast -- and booking waits for the old CET plus both
        new funding transactions to confirm. Terms agreed at the
        attestation therefore never matched the ledger successor:
        a different vault_id (created_at is bound into it) and a
        maturity/refund unlock later than the co-signed refund by
        the whole confirmation wait. The agreed time is now booked
        as given, bounded: at/after the attestation's twap_end
        (P0_new = P1 exists only then), not after booking, and
        booking inside its 24 h proposal window -- older terms
        are re-agreed and the refund re-signed, never booked
        expired. Default (None) keeps the booking-time stamp for
        a successor agreed at booking."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] != "ACTIVE":
            raise LedgerError(
                f"roll needs an ACTIVE vault, not {vault['state']}")
        self._require_exact_shape(vault)
        self._require_terms(vault)
        self._require_funding(vault)
        self._require_activation(vault)
        self._require_settlement(vault)
        self._require_refund(vault)
        clock = self._verify_attestation(
            vault, attestation, oracle_pubkey32, now,
            {"roll_check", "settlement", "maturity"},
            confirmed_cet=cet_evidence is not None)
        trigger = self._require_trigger(vault, attestation, now,
                                        action="roll", manual=manual)
        p1_cents = attestation["price_usd_cents"]
        cet = cet_for_price(vault["mint_cents"], vault["p0_cents"],
                            vault["total_sats"], p1_cents)
        if cet is None:
            raise LedgerError(f"no CET exists for price {p1_cents} cents")
        evidence = self._verify_cet_evidence(
            vault, cet_txid, cet_evidence,
            cet["user_sats"], cet["hp_sats"])
        new_lock_sats = collateral_sats(vault["mint_cents"], p1_cents)
        # Net of the CET fee waterfall, never the gross split: the
        # HP relocks from its actual CET payout. On the gross share
        # a top-up was understated by the agreed fee (212 sats at
        # the default), so an HP declaring exactly the recorded
        # need still came up short for the new lock, and a
        # withdrawal overstated the excess by the same fee
        # (premise check 2026-12-14, reproduced).
        cet_fee_sats, _ = _agreed_exit_fees(vault)
        cet_user_paid_sats, cet_hp_paid_sats = _cet_waterfall(
            cet["user_sats"], cet["hp_sats"], cet_fee_sats)
        hp_diff_sats = new_lock_sats - cet_hp_paid_sats
        detail = {
            "attested_price_cents": p1_cents,
            "trigger": trigger,
            "cet": cet,
            "cet_user_paid_sats": cet_user_paid_sats,
            "cet_hp_paid_sats": cet_hp_paid_sats,
            "cet_effective_fee_sats":
                cet["user_sats"] + cet["hp_sats"]
                - cet_user_paid_sats - cet_hp_paid_sats,
            "new_lock_sats_per_side": new_lock_sats,
            "hp_topup_sats": max(0, hp_diff_sats),
            "hp_withdraw_sats": max(0, -hp_diff_sats),
            "roll_fee_cents": 0,
            "roll_fee_note": "open question 11.7, not decided; none charged",
        }
        txids = {"cet": cet_txid} if cet_txid else {}
        if hp_available_topup_sats is not None and (
                not isinstance(hp_available_topup_sats, int)
                or isinstance(hp_available_topup_sats, bool)
                or hp_available_topup_sats < 0):
            raise LedgerError(
                "hp_available_topup_sats must be a non-negative "
                f"integer or None, not {hp_available_topup_sats!r}")
        fail_closed = (
            new_lock_sats < MIN_COLLATERAL_SATS
            or new_lock_sats > MAX_COLLATERAL_SATS
            or (hp_diff_sats > 0
                and hp_available_topup_sats is not None
                and hp_available_topup_sats < hp_diff_sats))
        booking_now = self._effective_now(now)
        if successor_created_at is None:
            created_at = booking_now
        else:
            if not isinstance(successor_created_at, int) \
                    or isinstance(successor_created_at, bool):
                raise LedgerError(
                    "successor_created_at must be an integer epoch "
                    f"second, not {successor_created_at!r}")
            if successor_created_at < attestation["twap_end"]:
                raise LedgerError(
                    f"successor terms created at "
                    f"{successor_created_at} predate the attestation "
                    f"twap_end {attestation['twap_end']}; P0_new = P1 "
                    "exists only once the price is attested")
            if successor_created_at > booking_now:
                raise LedgerError(
                    f"successor terms created at "
                    f"{successor_created_at} are after the roll "
                    f"booking time {booking_now}")
            # The window judges when the successor funding
            # confirmed, not the booking (see fund()): a Signet
            # successor whose both funding blocks landed inside
            # the window books late as confirmed-funding. Without
            # that evidence the booking itself must be in-window.
            confirmed_in_window = False
            if isinstance(new_funding, dict) \
                    and new_funding.get("mode") == "signet":
                block_times = [
                    (new_funding.get(f"{role}_funding_output") or {})
                    .get("block_time")
                    if isinstance(
                        new_funding.get(f"{role}_funding_output"),
                        dict) else None
                    for role in ("user", "hp")]
                confirmed_in_window = all(
                    isinstance(bt, int) and not isinstance(bt, bool)
                    and successor_created_at - BLOCK_TIME_SKEW_SECONDS
                    <= bt <= successor_created_at
                    + PROPOSAL_TIMEOUT_SECONDS
                    + BLOCK_TIME_SKEW_SECONDS
                    for bt in block_times)
            if booking_now > successor_created_at \
                    + PROPOSAL_TIMEOUT_SECONDS \
                    and not confirmed_in_window:
                raise LedgerError(
                    f"successor proposal window is "
                    f"{successor_created_at}.."
                    f"{successor_created_at + PROPOSAL_TIMEOUT_SECONDS}"
                    f" (24 h, spec section 2); booking at "
                    f"{booking_now} is outside it and no funding "
                    "block_time proves confirmation inside it -- "
                    "re-agree the successor terms and re-sign its "
                    "refund at a fresh created_at, never book "
                    "expired terms")
            created_at = successor_created_at
        if not fail_closed:
            # Dry-run the whole successor opening on a clone BEFORE
            # settling the old vault. Premise check 2026-12-13: the
            # old pre-validation checked only txid reuse and output
            # address/amount, so zero confirmations, an unknown or
            # downgraded mode, a fixture txid without the prefix, a
            # missing/extra new_funding key, a bad vout, a successor
            # id collision, or a non-integer hp_available_topup_sats
            # (compared only after the transitions) failed inside
            # fund()/propose() AFTER the old vault had settled --
            # successor PROPOSED or absent, SATD neither rolled nor
            # marked redeemable. The clone runs the real propose /
            # fund / activate, so the check cannot drift from them;
            # a refusal leaves this ledger untouched and the old
            # vault ACTIVE.
            if new_funding is not None:
                if not isinstance(new_funding, dict):
                    raise LedgerError(
                        "roll new_funding must be a dict of fund() "
                        "arguments")
                required = {"user_txid", "hp_txid",
                            "user_confirmations", "hp_confirmations",
                            "mode"}
                allowed = required | {"user_funding_output",
                                      "hp_funding_output"}
                if set(new_funding) - allowed or required - set(
                        new_funding):
                    raise LedgerError(
                        "roll new_funding keys must be exactly the "
                        f"fund() arguments {sorted(required)} plus "
                        "optional output evidence; got "
                        f"{sorted(new_funding)}")
                old_mode = (vault.get("funding") or {}).get("mode")
                if new_funding["mode"] != old_mode:
                    raise LedgerError(
                        f"roll successor funding mode "
                        f"{new_funding['mode']!r} does not match the "
                        f"old vault's {old_mode!r}; a Signet vault "
                        "never rolls into an offline-fixture "
                        "successor (minted against no lock), nor a "
                        "fixture into a claimed Signet one")
                for role in ("user_txid", "hp_txid"):
                    if cet_txid is not None and \
                            new_funding[role] == cet_txid:
                        raise LedgerError(
                            "roll funding txid reuses the settlement "
                            "CET txid")
            clone = Ledger()
            clone.data = copy.deepcopy(self.data)
            try:
                # No rolled_from in the dry run: the predecessor is
                # still ACTIVE on the clone, so a claimed lineage
                # would (correctly) read as fake and fund() would
                # refuse it. The vault id does not bind rolled_from,
                # and fund/activate check everything else the same;
                # the real successor claims the lineage only after
                # the old vault has settled.
                successor = clone.propose(
                    user_pubkey33=bytes.fromhex(vault["user_pubkey"]),
                    hp_pubkey33=bytes.fromhex(vault["hp_pubkey"]),
                    oracle_pubkey32=oracle_pubkey32,
                    mint_cents=vault["mint_cents"],
                    p0_cents=p1_cents,
                    created_at=created_at,
                    cet_fee_sats=vault["cet_fee_sats"],
                    refund_fee_per_side_sats=(
                        vault["refund_fee_per_side_sats"]))
                if new_funding is not None:
                    clone.fund(successor["vault_id"], now=now,
                               **new_funding)
                    # fund() just gated both successor outputs
                    # unspent in this same call; carry that proof
                    # into the mint instead of re-reading the node.
                    clone.activate(
                        successor["vault_id"], now=now,
                        funding_unspent={"user": True, "hp": True}
                        if new_funding["mode"] == "signet" else None)
            except LedgerError as exc:
                raise LedgerError(
                    "roll successor cannot open, old vault left "
                    f"ACTIVE: {exc}") from None
        self._transition(vault, "ROLLING", attestation=attestation,
                         txids=txids, detail=detail, now=now)
        vault["settlement"] = {
            "attested_price_cents": p1_cents, "cet": cet,
            "trigger": trigger, "verification_clock": clock,
            "cet_txid": cet_txid, "cet_evidence": evidence,
            "rolled": True,
        }
        self._transition(vault, "SETTLED", attestation=attestation,
                         txids=txids, detail=detail, now=now)
        if fail_closed:
            vault["redeemable_immediately"] = True
            detail["fail_closed"] = True
            self.data["events"].append({
                "ts": int(time.time()) if now is None else int(now),
                "vault_id": vault["vault_id"], "from": "SETTLED",
                "to": "SETTLED", "attestation": attestation,
                "txids": txids,
                "detail": {"roll_fail_closed": True,
                           "hp_topup_needed_sats": hp_diff_sats,
                           "hp_available_topup_sats":
                               hp_available_topup_sats,
                           "new_lock_sats_per_side": new_lock_sats},
            })
            self.save()
            return vault, None, detail
        new_vault = self.propose(
            user_pubkey33=bytes.fromhex(vault["user_pubkey"]),
            hp_pubkey33=bytes.fromhex(vault["hp_pubkey"]),
            oracle_pubkey32=oracle_pubkey32,
            mint_cents=vault["mint_cents"],
            p0_cents=p1_cents,
            created_at=created_at,
            rolled_from=vault["vault_id"],
            cet_fee_sats=vault["cet_fee_sats"],
            refund_fee_per_side_sats=(
                vault["refund_fee_per_side_sats"]),
        )
        detail["new_vault_id"] = new_vault["vault_id"]
        detail["successor_created_at"] = created_at
        if new_funding is not None:
            self.fund(new_vault["vault_id"], now=now, **new_funding)
            self.activate(
                new_vault["vault_id"], now=now,
                funding_unspent={"user": True, "hp": True}
                if new_funding["mode"] == "signet" else None)
        self.save()
        return vault, new_vault, detail

    def cancel(self, vault_id_hex, now=None, reason="funding timeout",
               refund_txid=None, refund_evidence=None):
        """PROPOSED -> CANCELLED (funding timeout; also the safe
        exit for a bad record, so no re-derivation is demanded),
        or FUNDED/ACTIVE -> CANCELLED only through the joint
        refund: at/after maturity + 7 days, against refund
        evidence spending both funding outpoints and returning
        each side C minus its fee share (spec sections 2/3/4.3).
        A FUNDED vault cancelled without that booked a terminal
        exit while both collaterals sat locked and unrecorded
        (premise check 2026-12-13); an ACTIVE vault had no refund
        booking at all, so a confirmed dead-oracle refund left
        the ledger ACTIVE with SATD outstanding over a spent
        lock, audit-clean (premise check 2026-12-14)."""
        vault = self._vault(vault_id_hex, write=True)
        if vault["state"] == "PROPOSED":
            if refund_txid is not None or refund_evidence is not None:
                raise LedgerError(
                    "a PROPOSED vault locked nothing; no refund "
                    "may be claimed for its cancellation")
            self._transition(vault, "CANCELLED", now=now,
                             detail={"reason": reason},
                             event_vault_id=vault_id_hex)
            self.save()
            return vault
        if vault["state"] not in ("FUNDED", "ACTIVE"):
            raise LedgerError(
                f"cancel needs a PROPOSED, FUNDED, or ACTIVE "
                f"vault, not {vault['state']}")
        if (self._shape_mismatches(vault)
                or self._terms_mismatches(vault)
                or self._funding_mismatches(vault)
                or self._activation_mismatches(vault)
                or self._settlement_mismatches(vault)
                or self._refund_mismatches(vault)):
            # A record that does not re-derive books no trustworthy
            # lock (edited record, phantom mint): cancel stays the
            # safe exit for a bad record, and the cancellation
            # itself is flagged refund_mismatch_vaults forever --
            # never silently clean. An honest FUNDED/ACTIVE record
            # re-derives and takes the refund gate below.
            if refund_txid is not None or refund_evidence is not None:
                raise LedgerError(
                    "a vault record that does not re-derive cannot "
                    "claim a refund; cancel it plainly and it stays "
                    "flagged")
            self._transition(vault, "CANCELLED", now=now,
                             detail={"reason": reason},
                             event_vault_id=vault_id_hex)
            self.save()
            return vault
        clock = self._require_clock(vault, now)
        effective_now = int(time.time()) if now is None else int(now)
        unlock_at = (vault["created_at"] + MATURITY_SECONDS
                     + REFUND_TIMEOUT_SECONDS)
        if effective_now < unlock_at:
            raise LedgerError(
                f"joint refund unlocks at maturity + 7 days "
                f"({unlock_at}); cancelling a funded vault at "
                f"{effective_now} would book an exit the locked "
                "collateral cannot take")
        if not refund_txid:
            raise LedgerError(
                "cancelling a funded vault needs the joint refund "
                "transaction id; an unrecorded refund is the "
                "stranded lock this gate exists to prevent")
        if refund_evidence is None:
            # _verify_cet_evidence lets a fixture settlement omit
            # evidence (the attestation carries that exit); a
            # refund has no attestation, so evidence is the exit
            # proof in both modes -- a bare fixture- txid booked
            # both collaterals returned with status clean
            # (premise check 2026-12-13).
            raise LedgerError(
                "cancelling a funded vault needs refund evidence "
                "(confirmations, inputs, outputs: both funding "
                "outpoints spent, each side back C minus its fee "
                "share); a refund txid alone does not prove the "
                "lock was returned")
        collateral = vault["collateral_sats_per_side"]
        evidence = self._verify_cet_evidence(
            vault, refund_txid, refund_evidence,
            collateral, collateral, split="refund")
        vault["refund"] = {
            "refund_txid": refund_txid,
            "refund_evidence": evidence,
            "verification_clock": clock,
        }
        self._transition(
            vault, "CANCELLED", now=now,
            txids={"refund": refund_txid} if refund_txid else {},
            detail={"reason": reason, "refund_unlock_at": unlock_at},
            event_vault_id=vault_id_hex)
        self.save()
        return vault

    @staticmethod
    def _index_put(by_key, side, key, item):
        try:
            by_key.setdefault(key, []).append(item)
        except TypeError:
            side.append((key, item))

    @staticmethod
    def _index_get(pair, key):
        """Items indexed under key, in ledger order.

        A hashable key's matches all sit in the dict; an
        unhashable key's matches all sit in the side list (a
        hashable id never equals an unhashable one), so the two
        sources never interleave for one key and the concatenation
        is the original scan order for that key.
        """
        by_key, side = pair
        out = []
        try:
            out.extend(by_key.get(key, ()))
        except TypeError:
            pass
        for k, item in side:
            if k == key:
                out.append(item)
        return out

    def _ledger_index(self, booked):
        """Whole-ledger lookup tables for the audit checkers, built
        in one pass over the vaults, the transition log and the
        haircut table: unaudited keys, the duplicate-txid index,
        events and haircuts by vault id, and successor records by
        the vault id they rolled from.

        The per-vault checkers otherwise re-scan the whole log,
        the whole haircut table and the whole vault set once per
        vault, so an aggregate status() over N vaults cost N full
        scans (measured: 2,000 vaults took 8.1 s, growing ~4x per
        doubling). With the index, status() is one pass plus
        per-vault work. Ids that cannot be hashed (a hand-edited
        vault_id or rolled_from that is a list or object) are kept
        in side lists and matched by equality, exactly as the
        scans matched them; every list the index returns is in
        ledger order, so flags and re-derivations are unchanged.
        """
        events = ({}, [])
        for e in self.data.get("events") or []:
            if isinstance(e, dict):
                self._index_put(events[0], events[1],
                                e.get("vault_id"), e)
        haircuts = ({}, [])
        for h in self.data.get("haircuts") or []:
            if isinstance(h, dict):
                self._index_put(haircuts[0], haircuts[1],
                                h.get("vault_id"), h)
        successors = ({}, [])
        for v in self.data.get("vaults", {}).values():
            if isinstance(v, dict):
                self._index_put(successors[0], successors[1],
                                v.get("rolled_from"), v)
        return {
            "unaudited": set(self._unaudited_vaults()),
            "dup": self._duplicate_txid_index(booked),
            "events": events,
            "haircuts": haircuts,
            "successors": successors,
        }

    def _vault_events(self, vault_id, index):
        """This vault's transition-log entries, in log order."""
        if index is not None:
            return self._index_get(index["events"], vault_id)
        return [e for e in self.data.get("events") or []
                if isinstance(e, dict)
                and e.get("vault_id") == vault_id]

    def _vault_haircuts(self, vault_id, index):
        """This vault's haircut records, in table order."""
        if index is not None:
            return self._index_get(index["haircuts"], vault_id)
        return [h for h in self.data.get("haircuts") or []
                if isinstance(h, dict)
                and h.get("vault_id") == vault_id]

    def _successor_records(self, parent_id, index):
        """Records claiming parent_id as their rolled_from, in
        vault-table order."""
        if index is not None:
            return self._index_get(index["successors"], parent_id)
        return [v for v in self.data.get("vaults", {}).values()
                if isinstance(v, dict)
                and v.get("rolled_from") == parent_id]

    @staticmethod
    def _duplicate_txid_index(booked):
        """Index of multiply-booked txids by holder, built once.

        Returns (by_holder, unhashable): by_holder maps a hashable
        holder id to the set of txids it holds that are booked more
        than once; unhashable keeps (holder, txid) pairs whose
        holder id cannot be hashed (a hand-edited vault_id that is
        a list or object), matched by equality at lookup time --
        the same equality the per-vault scan used, so the flags
        are unchanged, only the cost: one pass over the booked
        table instead of one full scan per vault audited.
        """
        by_holder = {}
        unhashable = []
        for txid, holders in booked.items():
            if len(holders) <= 1:
                continue
            for holder, _role in holders:
                try:
                    by_holder.setdefault(holder, set()).add(txid)
                except TypeError:
                    unhashable.append((holder, txid))
        return by_holder, unhashable

    def _vault_audit(self, key, v, booked=None, *, index=None):
        """Audit flags for one vault record, in the same categories
        the aggregate status() lists vaults under, plus the
        duplicate txids this vault is a holder of. Never raises on
        a hand-edited record: the checkers flag, they do not crash.

        index is the whole-ledger lookup table (_ledger_index);
        the aggregate status() builds it once and passes it in, so
        auditing N vaults costs one pass over the ledger plus
        per-vault work, not one full scan per vault.
        """
        if booked is None:
            booked = self._booked_txids()
        if index is None:
            dup_index = self._duplicate_txid_index(booked)
            unaudited = None
        else:
            dup_index = index["dup"]
            unaudited = index["unaudited"]
        dup_by_holder, dup_unhashable = dup_index
        dup = set()
        for ident in (key, v.get("vault_id")):
            try:
                dup |= dup_by_holder.get(ident, _EMPTY_SET)
            except TypeError:
                pass
            for holder, txid in dup_unhashable:
                if holder == ident:
                    dup.add(txid)
        duplicate_txids = sorted(dup)
        flags = []
        if key in (self._unaudited_vaults() if unaudited is None
                   else unaudited):
            flags.append("unaudited_fields")
        if duplicate_txids:
            flags.append("duplicate_txids")
        if not v.get("funding_address"):
            flags.append("unbound")
        if self._pinned_oracle_pubkey(v) is None:
            flags.append("oracle_unpinned")
        if self._terms_mismatches(v):
            flags.append("terms_mismatch")
        # Signet-funded vault settled/defaulted with no CET
        # evidence: the ledger says settled, nothing proves the
        # lock was spent on the recorded split.
        if v.get("state") in ("SETTLED", "DEFAULTED") \
                and isinstance(v.get("funding"), dict) \
                and v["funding"].get("mode") == "signet" \
                and not (isinstance(v.get("settlement"), dict)
                         and v["settlement"].get("cet_evidence")):
            flags.append("settled_without_cet_evidence")
        if self._funding_mismatches(v, index=index):
            flags.append("funding_mismatch")
        if self._activation_mismatches(v, index=index):
            flags.append("activation_mismatch")
        if self._settlement_mismatches(v, index=index):
            flags.append("settlement_mismatch")
        if self._refund_mismatches(v, index=index):
            flags.append("refund_mismatch")
        return flags, duplicate_txids

    def status(self, vault_id_hex=None):
        if vault_id_hex:
            # Premise check 2026-12-14 (single-vault status gate):
            # this returned the raw record -- a live reference, with
            # none of the aggregate audit flags -- so `status <id>`
            # printed a hand-edited settlement split (user_sats
            # edited to the whole vault total) as clean evidence
            # while the aggregate status flagged the same vault,
            # and mutating the returned dict edited the ledger
            # itself. The operator checking one WP5 vault is
            # exactly who must see the flags: return a copy of the
            # record carrying an "audit" verdict re-derived by the
            # same checkers the aggregate lists use. A hand-added
            # "audit" field in the record is unaudited content; it
            # is flagged and overwritten in the copy, never trusted.
            vault = self._vault(vault_id_hex)
            flags, duplicate_txids = self._vault_audit(
                vault_id_hex, vault)
            ledger_flags = []
            if self._unaudited_event_count():
                ledger_flags.append("unaudited_events")
            if self._insurance_fund_cents_mismatch():
                ledger_flags.append("insurance_fund_cents_mismatch")
            if self._insurance_fund_sats_mismatch():
                ledger_flags.append("insurance_fund_sats_mismatch")
            record = copy.deepcopy(vault)
            record["audit"] = {
                "clean": not flags and not ledger_flags,
                "flags": flags,
                "duplicate_txids": duplicate_txids,
                "ledger_flags": ledger_flags,
            }
            return record
        # A non-object or field-missing record is flagged below,
        # never a crash: read it as {} under its dict key.
        records = [(key, v if isinstance(v, dict) else {})
                   for key, v in self.data["vaults"].items()]
        booked = self._booked_txids()
        index = self._ledger_index(booked)
        audits = {key: self._vault_audit(key, v, booked,
                                         index=index)[0]
                  for key, v in records}

        def listed(flag):
            return sorted(key for key, _v in records
                          if flag in audits[key])

        return {
            "vaults": [
                {"vault_id": v.get("vault_id", key),
                 "state": v.get("state"),
                 "mint_cents": v.get("mint_cents"),
                 "p0_cents": v.get("p0_cents"),
                 "satd_minted_cents": v.get("satd_minted_cents"),
                 "rolled_from": v.get("rolled_from")}
                for key, v in records
            ],
            # Records carrying fields no writer emits, filed under
            # a key that is not their vault_id, or events no
            # writer could have appended (extra fields, orphan
            # vault): operations refuse, cancel stays the safe
            # exit, and the flag never clears on its own
            # (premise check 2026-12-13).
            "unaudited_field_vaults": listed("unaudited_fields"),
            "unaudited_events": self._unaudited_event_count(),
            # Pre-guard or hand-edited state can still hold a txid
            # booked twice, or a vault with no bound funding address;
            # surface both instead of letting status look clean.
            "duplicate_txids": sorted(
                txid for txid, holders in booked.items()
                if len(holders) > 1),
            "unbound_vaults": listed("unbound"),
            "oracle_unpinned_vaults": listed("oracle_unpinned"),
            # Recorded terms that do not re-derive from the
            # primitive fields (hand-edited collateral/mint/price/
            # maturity/addresses): fund/activate/settle/roll/
            # gap-default refuse these vaults (premise check
            # 2026-12-13).
            "terms_mismatch_vaults": listed("terms_mismatch"),
            "settled_without_cet_evidence_vaults":
                listed("settled_without_cet_evidence"),
            # Funding records that do not re-derive from the state,
            # terms, and transition log (state edited to FUNDED with
            # no lock, signet mode downgraded to offline-fixture,
            # txids/outputs edited): activate/settle/roll/
            # gap-default refuse these vaults (premise check
            # 2026-12-13).
            "funding_mismatch_vaults": listed("funding_mismatch"),
            # Mint/fee accounting that does not re-derive from the
            # state, mint, and transition log (state edited to
            # ACTIVE with nothing minted, minted amount or fee
            # entries edited): fund/activate/accrue/settle/roll/
            # gap-default refuse these vaults (premise check
            # 2026-12-13).
            "activation_mismatch_vaults":
                listed("activation_mismatch"),
            # Settlement records that do not re-derive from the
            # state, terms, transition log, pinned attestation,
            # CET evidence, roll successor, and haircut record
            # (state edited to SETTLED, CET split edited, fake
            # roll lineage): fund/activate/accrue/settle/roll/
            # gap-default refuse these vaults (premise check
            # 2026-12-13).
            "settlement_mismatch_vaults":
                listed("settlement_mismatch"),
            # Cancellation/refund records that do not re-derive
            # (FUNDED cancelled with no refund evidence or before
            # the maturity + 7 day unlock, refund split edited):
            # operations refuse these vaults (premise check
            # 2026-12-13).
            "refund_mismatch_vaults": listed("refund_mismatch"),
            # Fee-income fund balance that is not the sum of the
            # booked fee shares: fee-charging operations refuse
            # until it re-derives.
            "insurance_fund_cents_mismatch":
                self._insurance_fund_cents_mismatch(),
            # BTC fund balance that is not recorded seeds minus
            # recorded gap-default draws: seeding and drawing
            # refuse until it re-derives.
            "insurance_fund_sats_mismatch":
                self._insurance_fund_sats_mismatch(),
            "insurance_fund_cents": self.data["insurance_fund_cents"],
            "insurance_fund_sats": self.data["insurance_fund_sats"],
            "haircuts": self.data["haircuts"],
            "events": len(self.data["events"]),
        }

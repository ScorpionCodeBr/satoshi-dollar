"""Custody and cadence of the signed external head, in emulation.

The signed external head (``guard_policy.py``, 2026-12-18) closed
the consistent rewrite only for a store opened against a head
somebody remembered to export, and its own text named the residue:
"custody of the head file and the guard key, and export cadence,
are external".  Reproducing that residue (2026-12-18) made it
concrete: a guard opened against its pinned head released five
signatures past it, the whole disk -- manifest, store, watermark
-- was rolled back to the pinned state, the guard reopened
believed, and the same statement was signed again.  No export
interval fixes that shape: a timer still leaves every signature
since the last export forgettable, and a clock cannot even say
which acts it forgot.

So the cadence here is not a clock interval.  A :class:`HeadCustodian`
is the off-store witness, and ``GuardNode`` releases no act's
result -- signature included -- until the custodian has accepted
the signed head of the exact manifest that act committed
(``GuardNode._witnessed_transact``).  Staleness is measured in
generations, fail-closed: the custodian accepts exactly one
generation past the last head it witnessed, refuses a rollback
behind it, a fork beside it (same generation, another manifest --
compaction included, which is why compaction under custody is
refused), and a gap over it (generations somebody committed
unwitnessed); the identical head again is the one idempotent
replay, because a retry after a lost answer must not halt a guard
that did nothing wrong.  An idle guard's old head over an unchanged
store is not stale in any sense that matters, and no wall clock is
trusted to say otherwise; receipt times are recorded, never judged.

Keys, exactly.  The head itself is signed by the guard's own key,
because only the guard can state its memory; rotating *that* key
is guard-set rotation: the pinned-set half now stands in
``guard_set_rotation.py`` and meets the witness here -- a custodian
created with the genesis set pinned applies a threshold-authorized
certificate only at the exact generation it last witnessed,
countersigns the rotation into the same receipt chain, and verifies
heads under the successor key only from then on.  Scripts and
vaults still pin the old set on chain; that tail is named there,
not faked here.  What this module adds
is the second key custody actually needs: the witness key, held by
the custodian, refused if it is the guard's key, countersigning a
chained receipt for every accepted head.  Whoever holds the guard
disk alone can no longer move the witness, and whoever holds the
witness alone cannot sign a head the guard never stated.  The
witness key rotates inside the mechanism: the old key signs the
successor at the exact sequence and generation it last witnessed,
the new key proves possession, epochs are sequential and bounded,
and every receipt verifies from the genesis witness key through
the rotation chain -- a retired key signing a new receipt, an
epoch rolled back, or a rotation nobody countersigned is refused
by name.  Secrets live in memory only; the custody file holds
public keys, the latest guard-signed head, its receipt and the
rotations, and is verified whole at load.

What stays external, named and never faked: that the custodian
really runs off the guard's disk under another operator's control
(this is one process and a labelled test key), the operator's
enrollment word that the first store witnessed is the guard's real
memory, recovery of a halted guard, and a rollback of the custody
file itself between processes -- in-session it is caught by the
file's digest, across a restart a rolled-back witness is a custody
failure no code on either disk can see, which is the reason the
witness is somebody else's disk at all.  Receipt history is a
chain of digests, not an archive: only the latest receipt is kept,
so monotonicity is proved and past heads are not replayable from
here.  No mainnet, no real funds, no operators.
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path

import guard_policy as gp   # puts satd-oracle on the path
import bip340
import guard_set_rotation as gsr

__all__ = ["HeadCustodian", "verify_head_receipt", "witness_keys",
           "verify_rotation_receipt", "MAX_CUSTODY_BYTES",
           "MAX_WITNESS_EPOCHS"]

#: Rotations a custody file may carry: a witness key rotated
#: monthly outlives any vault here by years, and a number instead
#: of a file that grows with whoever can append to it.
MAX_WITNESS_EPOCHS = 64
#: One head (~0.5 KB), one receipt, 64 rotations: far under this,
#: refused unread past it.
MAX_CUSTODY_BYTES = 131_072

_RECEIPT_FIELDS = {
    "format", "version", "guard_id", "sequence", "generation",
    "manifest_digest", "statement_digest", "prev_receipt_digest",
    "witness_epoch", "witness_xonly", "at", "signature"}
_ROTATION_FIELDS = {
    "format", "version", "guard_id", "epoch", "old_xonly",
    "new_xonly", "sequence", "generation", "at", "old_signature",
    "new_signature"}
_STATE_FIELDS = {
    "format", "version", "guard_id", "guard_xonly",
    "genesis_witness_xonly", "rotations", "sequence", "latest",
    "receipt"}
_STATE_V2_FIELDS = _STATE_FIELDS | {
    "genesis_set", "set_rotations", "set_rotation_receipts",
    "chain_tip"}
_ROTATION_RECEIPT_FIELDS = {
    "format", "version", "guard_id", "set_epoch",
    "certificate_digest", "sequence", "generation",
    "prev_chain_digest", "witness_epoch", "witness_xonly", "at",
    "signature"}
_NO_PREV = "00" * 32


def _is_xonly(value):
    return gp._is_hex64(value) and bip340._lift_x(
        int(value, 16)) is not None


def _is_signature(value):
    return isinstance(value, str) and len(value) == 128 and all(
        c in "0123456789abcdef" for c in value)


def _body(statement):
    return {k: v for k, v in statement.items() if k != "signature"}


def witness_keys(genesis_xonly, rotations, guard_id):
    """Witness key per epoch, from genesis, or a named refusal.

    Standalone: anyone holding the genesis key can judge the chain
    without the custodian.  Epochs sequential from 1, each rotation
    signed by the key it retires and countersigned by the key it
    installs, sequence never moving backwards -- a retired key, a
    skipped epoch or an unsigned successor closes nothing here.
    """
    if not _is_xonly(genesis_xonly) \
            or not isinstance(rotations, list) \
            or len(rotations) > MAX_WITNESS_EPOCHS:
        raise gp.GuardError("malformed witness rotation chain")
    keys, sequence = [genesis_xonly], 0
    for epoch, rotation in enumerate(rotations, start=1):
        if not isinstance(rotation, dict) \
                or set(rotation) != _ROTATION_FIELDS \
                or rotation.get("format") \
                != "satd-guard-head-witness-rotation" \
                or rotation.get("version") != 1 \
                or rotation.get("guard_id") != guard_id \
                or rotation.get("epoch") != epoch \
                or rotation.get("old_xonly") != keys[-1] \
                or not _is_xonly(rotation.get("new_xonly")) \
                or rotation["new_xonly"] in keys \
                or not gp._is_int(rotation.get("sequence")) \
                or not sequence <= rotation["sequence"] \
                or not (rotation.get("generation") is None
                        or (gp._is_int(rotation["generation"])
                            and rotation["generation"] >= 0)) \
                or not gp._is_int(rotation.get("at")) \
                or rotation["at"] < 0 \
                or not _is_signature(rotation.get("old_signature")) \
                or not _is_signature(rotation.get("new_signature")):
            raise gp.GuardError(
                f"malformed or out-of-order witness rotation at "
                f"epoch {epoch}; refusing the chain whole")
        body = {k: v for k, v in rotation.items()
                if k not in ("old_signature", "new_signature")}
        if not bip340.schnorr_verify(
                bytes.fromhex(keys[-1]),
                gp._digest("SATD-GUARD-HEAD-WITNESS-ROTATION-v1", body),
                bytes.fromhex(rotation["old_signature"])) \
                or not bip340.schnorr_verify(
                    bytes.fromhex(rotation["new_xonly"]),
                    gp._digest(
                        "SATD-GUARD-HEAD-WITNESS-ROTATION-POP-v1", body),
                    bytes.fromhex(rotation["new_signature"])):
            raise gp.GuardError(
                f"witness rotation at epoch {epoch} is not signed by "
                "the retiring key and possessed by its successor; "
                "refusing a successor nobody handed the witness to")
        keys.append(rotation["new_xonly"])
        sequence = rotation["sequence"]
    return keys


def verify_head_receipt(receipt, statement, genesis_xonly, rotations):
    """One receipt against its head and the witness chain, standalone."""
    if not isinstance(receipt, dict) \
            or set(receipt) != _RECEIPT_FIELDS \
            or receipt.get("format") != "satd-guard-head-receipt" \
            or receipt.get("version") != 1 \
            or not gp._is_int(receipt.get("sequence")) \
            or receipt["sequence"] < 1 \
            or not gp._is_int(receipt.get("at")) or receipt["at"] < 0 \
            or not gp._is_hex64(receipt.get("prev_receipt_digest")) \
            or not _is_signature(receipt.get("signature")):
        raise gp.GuardError("malformed head custody receipt")
    keys = witness_keys(genesis_xonly, rotations, statement["guard_id"])
    epoch = receipt.get("witness_epoch")
    if receipt.get("guard_id") != statement["guard_id"] \
            or receipt.get("generation") != statement["generation"] \
            or receipt.get("manifest_digest") \
            != statement["manifest_digest"] \
            or receipt.get("statement_digest") != hashlib.sha256(
                gp._canonical(_body(statement))).hexdigest() \
            or not gp._is_int(epoch) or not 0 <= epoch < len(keys) \
            or receipt.get("witness_xonly") != keys[epoch]:
        raise gp.GuardError(
            "head custody receipt does not meet its head or its "
            "epoch's witness key; refusing it whole")
    if not bip340.schnorr_verify(
            bytes.fromhex(keys[epoch]),
            gp._digest("SATD-GUARD-HEAD-RECEIPT-v1", _body(receipt)),
            bytes.fromhex(receipt["signature"])):
        raise gp.GuardError(
            "head custody receipt signature does not verify under "
            "its epoch's witness key")
    return receipt


def verify_rotation_receipt(receipt, certificate, genesis_xonly,
                            rotations):
    """One rotation receipt against its certificate, standalone.

    The witness countersignature over the exact certificate digest,
    the epoch it installed and the chain digest it stood on: a
    stranger holding the genesis witness key and the genesis guard
    set can judge that this witness, not merely five guards, moved
    the line -- and where in the receipt chain it moved.
    """
    if not isinstance(receipt, dict) \
            or set(receipt) != _ROTATION_RECEIPT_FIELDS \
            or receipt.get("format") != "satd-guard-set-rotation-receipt" \
            or receipt.get("version") != 1 \
            or not gp._is_int(receipt.get("sequence")) \
            or receipt["sequence"] < 1 \
            or not gp._is_int(receipt.get("generation")) \
            or receipt["generation"] < 0 \
            or not gp._is_int(receipt.get("at")) or receipt["at"] < 0 \
            or not gp._is_hex64(receipt.get("prev_chain_digest")) \
            or not _is_signature(receipt.get("signature")):
        raise gp.GuardError("malformed set rotation receipt")
    keys = witness_keys(genesis_xonly, rotations, receipt["guard_id"]) \
        if gp._is_int(receipt.get("guard_id")) else []
    epoch = receipt.get("witness_epoch")
    if receipt.get("set_epoch") != certificate.get("epoch") \
            or receipt.get("certificate_digest") \
            != gsr.certificate_digest(certificate) \
            or not gp._is_int(epoch) or not 0 <= epoch < len(keys) \
            or receipt.get("witness_xonly") != keys[epoch]:
        raise gp.GuardError(
            "set rotation receipt does not meet its certificate or "
            "its epoch's witness key; refusing it whole")
    if not bip340.schnorr_verify(
            bytes.fromhex(keys[epoch]),
            gp._digest("SATD-GUARD-SET-ROTATION-RECEIPT-v1",
                       _body(receipt)),
            bytes.fromhex(receipt["signature"])):
        raise gp.GuardError(
            "set rotation receipt signature does not verify under "
            "its epoch's witness key")
    return receipt


class HeadCustodian:
    """The off-store witness: one guard, monotonic, rotatable.

    ``witness_secret`` is held in memory only (a labelled test key
    in this emulation) and must be the current epoch's key when a
    custody file already stands.  The path must not live inside a
    guard store the caller names through the node -- the node
    refuses a custodian for another guard, and where the operator
    really keeps this file is the named external half.
    ``guard_set`` pins the genesis set at creation and is what lets
    this witness judge a guard-set rotation itself
    (``guard_set_rotation.py``); without it the custodian is the
    earlier form, one guard key for life, declared.  On reopen
    ``guard_xonly`` is the guard's *current* key.
    """

    def __init__(self, path, guard_id, guard_xonly, witness_secret,
                 guard_set=None):
        self._path = Path(path)
        self.guard_id = guard_id
        self._guard_xonly = bytes(guard_xonly)
        self._cached_sets = None
        if guard_id not in range(1, gp.GUARD_COUNT + 1) \
                or not _is_xonly(self._guard_xonly.hex()):
            raise gp.GuardError("custodian names no real guard key")
        genesis = None if guard_set is None else gsr._valid_set(guard_set)
        self._secret = bytes(witness_secret)
        try:
            mine = bip340.pubkey_from_secret(self._secret).hex()
        except ValueError as exc:
            raise gp.GuardError(f"witness secret refused: {exc}") from exc
        if mine == self._guard_xonly.hex():
            raise gp.GuardError(
                "the witness key is the guard's own key; a signer who "
                "witnesses itself closes nothing")
        if self._path.is_symlink():
            raise gp.GuardError("symlink at head custody path")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._locked():
            if self._path.exists():
                self._state, self._file_digest = self._load()
                if self._state["guard_id"] != guard_id \
                        or self.guard_xonly != self._guard_xonly:
                    raise gp.GuardError(
                        "custody file witnesses another guard, or "
                        "this guard at another set epoch; refusing "
                        "to adopt it")
                if genesis is not None and (
                        self._cached_sets is None
                        or genesis != self._state["genesis_set"]):
                    raise gp.GuardError(
                        "custody file was created without this "
                        "genesis set pinned; a set is pinned at "
                        "creation or not at all, never adopted "
                        "over heads already witnessed")
                self._cached_keys = witness_keys(
                    self._state["genesis_witness_xonly"],
                    self._state["rotations"], guard_id)
                if self._keys()[-1] != mine:
                    raise gp.GuardError(
                        "witness secret is not the current epoch's "
                        "key; a retired key witnesses nothing new")
            else:
                if genesis is not None and (
                        genesis[guard_id - 1] != self._guard_xonly.hex()
                        or mine in genesis):
                    raise gp.GuardError(
                        "the pinned genesis set does not seat this "
                        "guard key, or seats the witness; a witness "
                        "inside the set it judges closes nothing")
                self._state = {
                    "format": "satd-guard-head-custody",
                    "version": 1 if genesis is None else 2,
                    "guard_id": guard_id,
                    "guard_xonly": self._guard_xonly.hex(),
                    "genesis_witness_xonly": mine, "rotations": [],
                    "sequence": 0, "latest": None, "receipt": None}
                if genesis is not None:
                    self._state.update(
                        genesis_set=genesis, set_rotations=[],
                        set_rotation_receipts=[], chain_tip=_NO_PREV)
                    self._cached_sets = [genesis]
                self._cached_keys = [mine]
                self._write()

    # -- reading ---------------------------------------------------------
    def _keys(self):
        # Verified whole at load, extended only by a rotation this
        # process signed: re-verifying 64 epochs of pure-Python
        # BIP 340 per act would price custody by its own history.
        return self._cached_keys

    @property
    def path(self):
        return self._path

    @property
    def guard_xonly(self):
        """The guard's current key: the successor's after a rotation."""
        if self._cached_sets is None:
            return bytes.fromhex(self._state["guard_xonly"])
        return bytes.fromhex(
            self._cached_sets[-1][self.guard_id - 1])

    @property
    def set_epoch(self):
        return 0 if self._cached_sets is None \
            else len(self._cached_sets) - 1

    def guard_set_history(self):
        """Verified sets, genesis first, as key tuples; [] unpinned."""
        return [tuple(bytes.fromhex(k) for k in keys)
                for keys in self._cached_sets or []]

    def set_rotations(self):
        return copy.deepcopy(self._state.get("set_rotations", []))

    def set_rotation_receipts(self):
        return copy.deepcopy(
            self._state.get("set_rotation_receipts", []))

    def _head_key(self, generation):
        if self._cached_sets is None:
            return self._state["guard_xonly"]
        return gsr.guard_key_at_generation(
            self._cached_sets, self._state["set_rotations"],
            self.guard_id, generation)

    def verified_latest_statement(self):
        """The latest head under the key that owned its generation.

        After a rotation the latest head may still be the retiring
        key's boundary head; the successor opens its inherited
        store against exactly that, verified, not against a head
        re-signed to look current.
        """
        latest = self.latest_statement()
        if latest is None:
            return None
        return gp.verify_external_head(
            latest, bytes.fromhex(self._head_key(latest["generation"])),
            self.guard_id)

    @property
    def witness_xonly(self):
        return bytes.fromhex(self._keys()[-1])

    @property
    def epoch(self):
        return len(self._state["rotations"])

    def latest_statement(self):
        return copy.deepcopy(self._state["latest"])

    def latest_receipt(self):
        return copy.deepcopy(self._state["receipt"])

    def _load(self):
        info = os.lstat(self._path)
        if self._path.is_symlink() or not self._path.is_file():
            raise gp.GuardError("symlink or non-file at head custody path")
        if info.st_size > MAX_CUSTODY_BYTES:
            raise gp.GuardError(
                f"head custody file exceeds {MAX_CUSTODY_BYTES} bytes; "
                "refusing to read it")
        fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            raw = os.read(fd, MAX_CUSTODY_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_CUSTODY_BYTES:
            raise gp.GuardError("head custody file grew past its ceiling")
        try:
            state = json.loads(raw, object_pairs_hook=gp._no_duplicate_keys)
        except (ValueError, RecursionError) as exc:
            raise gp.GuardError(f"unreadable head custody: {exc}") from exc
        if not isinstance(state, dict) \
                or (set(state), state.get("version")) not in (
                    (_STATE_FIELDS, 1), (_STATE_V2_FIELDS, 2)) \
                or state.get("format") != "satd-guard-head-custody" \
                or not gp._is_int(state.get("sequence")) \
                or state["sequence"] < 0 \
                or (state["latest"] is None) != (state["receipt"] is None) \
                or (state["latest"] is None) != (state["sequence"] == 0):
            raise gp.GuardError("malformed head custody file, whole")
        keys = witness_keys(state["genesis_witness_xonly"],
                            state["rotations"], state["guard_id"]) \
            if gp._is_int(state.get("guard_id")) else None
        if keys is None or any(
                rotation["sequence"] > state["sequence"]
                for rotation in state["rotations"]):
            raise gp.GuardError(
                "head custody rotations stand past its sequence")
        self._cached_sets = self._load_sets(state, keys)
        if state["latest"] is not None:
            head_key = state["guard_xonly"] \
                if self._cached_sets is None or not isinstance(
                    state["latest"], dict) or not gp._is_int(
                        state["latest"].get("generation")) else \
                gsr.guard_key_at_generation(
                    self._cached_sets, state["set_rotations"],
                    state["guard_id"], state["latest"]["generation"])
            gp.verify_external_head(state["latest"],
                                    bytes.fromhex(head_key)
                                    if _is_xonly(head_key)
                                    else b"", state["guard_id"])
            verify_head_receipt(state["receipt"], state["latest"],
                                state["genesis_witness_xonly"],
                                state["rotations"])
            if state["receipt"]["sequence"] != state["sequence"]:
                raise gp.GuardError(
                    "head custody sequence does not meet its receipt")
        if self._cached_sets is not None:
            receipts = state["set_rotation_receipts"]
            tip = _NO_PREV if state["receipt"] is None else hashlib.sha256(
                gp._canonical(receipts[-1] if receipts and receipts[-1][
                    "sequence"] == state["sequence"]
                    else state["receipt"])).hexdigest()
            if state["chain_tip"] != tip:
                raise gp.GuardError(
                    "head custody chain tip does not meet its last "
                    "receipt; refusing a history edited between "
                    "its links")
        return state, hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _load_sets(state, witness):
        """The pinned set chain whole, or None for the unpinned form.

        Certificates verified from genesis, every rotation receipt
        against its certificate and the witness chain, boundaries
        for this guard never past the head actually witnessed: a
        custody file cannot claim a rotation its own latest head
        contradicts.
        """
        if state["version"] == 1:
            return None
        receipts = state["set_rotation_receipts"]
        if not isinstance(receipts, list) \
                or not isinstance(state["set_rotations"], list) \
                or len(receipts) != len(state["set_rotations"]) \
                or not gp._is_hex64(state.get("chain_tip")):
            raise gp.GuardError("malformed set rotation history, whole")
        sets = gsr.verify_rotation_chain(state["genesis_set"],
                                         state["set_rotations"])
        if sets[0][state["guard_id"] - 1] != state["guard_xonly"] \
                or any(k in witness for keys in sets for k in keys):
            raise gp.GuardError(
                "pinned sets do not seat this guard, or seat a "
                "witness key; refusing the custody file whole")
        for certificate, receipt in zip(state["set_rotations"], receipts, strict=True):
            verify_rotation_receipt(receipt, certificate,
                                    state["genesis_witness_xonly"],
                                    state["rotations"])
            boundary = certificate["boundaries"].get(
                str(state["guard_id"]))
            latest = state["latest"]
            if receipt["guard_id"] != state["guard_id"] \
                    or receipt["sequence"] > state["sequence"] \
                    or (boundary is not None
                        and boundary != receipt["generation"]) \
                    or not isinstance(latest, dict) \
                    or not gp._is_int(latest.get("generation")) \
                    or receipt["generation"] > latest["generation"]:
                raise gp.GuardError(
                    "set rotation receipt stands past, or beside, "
                    "the head this witness actually saw")
        return sets

    # -- writing ---------------------------------------------------------
    def _locked(self):
        lock = self._path.with_name(self._path.name + ".lock")
        if lock.is_symlink():
            raise gp.GuardError("symlink at head custody lock path")
        fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)

        class _Lock:
            def __enter__(_self):
                fcntl.flock(fd, fcntl.LOCK_EX)
                return _self

            def __exit__(_self, *exc):
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                return False
        return _Lock()

    def _write(self):
        raw = gp._canonical(self._state)
        if len(raw) > MAX_CUSTODY_BYTES:
            raise gp.GuardError(
                "head custody past its declared ceiling; refusing to "
                "write a file no loader would read back")
        tmp = self._path.with_name(f".{self._path.name}.tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._path)
        fd = os.open(self._path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self._file_digest = hashlib.sha256(raw).hexdigest()

    def _unchanged(self):
        """The file this process last wrote, or a named refusal.

        Cheap and exact: a custody file edited, rolled back or
        advanced by a second custodian mid-session is not the file
        whose state is in memory, and witnessing over it would
        silently pick a history.
        """
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            raise gp.GuardError(
                "head custody file is gone mid-session; refusing to "
                "witness from memory alone") from None
        raw = b""
        if not self._path.is_symlink() \
                and info.st_size <= MAX_CUSTODY_BYTES:
            fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                raw = os.read(fd, MAX_CUSTODY_BYTES + 1)
            finally:
                os.close(fd)
        if hashlib.sha256(raw).hexdigest() != self._file_digest:
            raise gp.GuardError(
                "head custody file moved under this custodian -- "
                "edited, rolled back or advanced elsewhere; refusing "
                "to witness over a history it did not write")

    @staticmethod
    def _now(now):
        if not gp._is_int(now) or now < 0:
            raise gp.GuardError("custody time must be a whole second")
        return now

    # -- the witness -----------------------------------------------------
    def witness(self, statement, *, now):
        """Accept exactly the next generation; return its receipt.

        The guard's signature first, then monotonicity against the
        last head witnessed: behind is a rollback, beside is a
        fork, over a gap is unwitnessed acts, and the identical
        head is the idempotent retry.  The first head is enrollment
        and may stand at any generation -- the operator's word,
        named in ``GuardNode.enroll_head_custody``.
        """
        now = self._now(now)
        statement = gp.verify_external_head(
            copy.deepcopy(statement), self.guard_xonly, self.guard_id)
        with self._locked():
            self._unchanged()
            latest = self._state["latest"]
            if latest is not None:
                generation = statement["generation"]
                if generation < latest["generation"]:
                    raise gp.GuardError(
                        f"head at generation {generation} behind the "
                        f"witnessed head at {latest['generation']}; a "
                        "rollback is refused, never re-witnessed")
                if generation == latest["generation"]:
                    if _body(statement) == _body(latest):
                        return self.latest_receipt()
                    raise gp.GuardError(
                        f"another manifest at witnessed generation "
                        f"{generation}; a forked guard memory is "
                        "refused whole, whichever side is honest")
                if generation > latest["generation"] + 1:
                    raise gp.GuardError(
                        f"head at generation {generation} over a gap "
                        f"past the witnessed {latest['generation']}; "
                        "acts were committed unwitnessed and this "
                        "witness will not bless the gap")
            # Pinned-set custody chains head and rotation receipts
            # through one tip, so the successor's first head stands
            # on the rotation receipt, not beside it.
            prev = self._state["chain_tip"] \
                if self._cached_sets is not None else \
                _NO_PREV if self._state["receipt"] is None else \
                hashlib.sha256(gp._canonical(
                    self._state["receipt"])).hexdigest()
            body = {"format": "satd-guard-head-receipt", "version": 1,
                    "guard_id": self.guard_id,
                    "sequence": self._state["sequence"] + 1,
                    "generation": statement["generation"],
                    "manifest_digest": statement["manifest_digest"],
                    "statement_digest": hashlib.sha256(
                        gp._canonical(_body(statement))).hexdigest(),
                    "prev_receipt_digest": prev,
                    "witness_epoch": self.epoch,
                    "witness_xonly": self._keys()[-1], "at": now}
            receipt = {**body, "signature": bip340.schnorr_sign(
                self._secret,
                gp._digest("SATD-GUARD-HEAD-RECEIPT-v1", body)).hex()}
            before = {k: self._state[k] for k in (
                "sequence", "latest", "receipt", "chain_tip")
                if k in self._state}
            self._state.update(sequence=body["sequence"],
                               latest=statement, receipt=receipt)
            if self._cached_sets is not None:
                self._state["chain_tip"] = hashlib.sha256(
                    gp._canonical(receipt)).hexdigest()
            try:
                self._write()
            except Exception:
                # Memory never claims a witness the file does not
                # hold: the retry must write it, not replay it.
                self._state.update(before)
                raise
            return copy.deepcopy(receipt)

    def rotate_witness_key(self, new_secret, *, now):
        """Hand the witness to a successor key, inside the mechanism.

        The retiring key signs the successor at the sequence and
        generation it last witnessed, the successor proves
        possession, and the guard's key, any earlier witness key
        and an epoch past the ceiling are refused.  Receipts before
        the rotation keep verifying under their own epoch; nothing
        new is witnessed by a retired key.
        """
        now = self._now(now)
        new_secret = bytes(new_secret)
        try:
            new_xonly = bip340.pubkey_from_secret(new_secret).hex()
        except ValueError as exc:
            raise gp.GuardError(f"successor secret refused: {exc}") \
                from exc
        with self._locked():
            self._unchanged()
            keys = self._keys()
            if len(keys) - 1 >= MAX_WITNESS_EPOCHS:
                raise gp.GuardError(
                    f"witness epochs at the declared ceiling "
                    f"{MAX_WITNESS_EPOCHS}; a fresh custodian is the "
                    "operator's deliberate act")
            if new_xonly == self.guard_xonly.hex() or new_xonly in keys \
                    or any(new_xonly in earlier
                           for earlier in self._cached_sets or []):
                raise gp.GuardError(
                    "successor is the guard's key or an earlier "
                    "witness key; rotation to either closes nothing")
            body = {"format": "satd-guard-head-witness-rotation",
                    "version": 1, "guard_id": self.guard_id,
                    "epoch": len(keys), "old_xonly": keys[-1],
                    "new_xonly": new_xonly,
                    "sequence": self._state["sequence"],
                    "generation": None if self._state["latest"] is None
                    else self._state["latest"]["generation"],
                    "at": now}
            rotation = {**body,
                        "old_signature": bip340.schnorr_sign(
                            self._secret, gp._digest(
                                "SATD-GUARD-HEAD-WITNESS-ROTATION-v1",
                                body)).hex(),
                        "new_signature": bip340.schnorr_sign(
                            new_secret, gp._digest(
                                "SATD-GUARD-HEAD-WITNESS-ROTATION-POP-v1",
                                body)).hex()}
            self._state["rotations"].append(rotation)
            try:
                self._write()
            except Exception:
                self._state["rotations"].pop()
                raise
            self._secret = new_secret
            self._cached_keys.append(new_xonly)
            return copy.deepcopy(rotation)

    def rotate_guard_set(self, certificate, *, now):
        """Apply one authorized set rotation at the witnessed line.

        Who chose the successor was settled elsewhere and is the
        author's open decision (``guard_set_rotation.py``); this
        witness judges only what it can verify.  The certificate
        must be the exact next epoch over the current set, signed by
        the threshold of current guards, fresh keys proved held --
        replay, fork, rollback and below-quorum refused by name in
        the chain verifier, replay named here first.  For this
        guard the boundary must equal the last generation witnessed,
        exactly: behind it the old key already signed past the line,
        ahead of it acts could stand unwitnessed under the old key,
        and either way the certificate must be re-authorized over
        the head that actually stands.  The rotation receipt joins
        the head receipts' digest chain, and heads verify under the
        successor key only from here on -- an old-key process still
        running gets no head witnessed and therefore no signature
        released.
        """
        now = self._now(now)
        if self._cached_sets is None:
            raise gp.GuardError(
                "this custodian was created with no genesis set "
                "pinned; it cannot judge a set rotation and will "
                "not adopt one -- a fresh custodian, deliberately")
        certificate = copy.deepcopy(certificate)
        with self._locked():
            self._unchanged()
            latest = self._state["latest"]
            if latest is None:
                raise gp.GuardError(
                    "head custody never enrolled; with no witnessed "
                    "generation there is no boundary to rotate at")
            if isinstance(certificate, dict) and any(
                    gsr.certificate_digest(certificate)
                    == gsr.certificate_digest(earlier)
                    for earlier in self._state["set_rotations"]):
                raise gp.GuardError(
                    "this rotation certificate was already applied; "
                    "a replay moves no line twice")
            new = gsr.verify_next_rotation(
                self._cached_sets, self._state["set_rotations"],
                certificate)
            boundary = certificate["boundaries"].get(str(self.guard_id))
            if boundary is not None and boundary != latest["generation"]:
                side = "behind" if boundary < latest["generation"] \
                    else "ahead of"
                raise gp.GuardError(
                    f"boundary generation {boundary} stands {side} "
                    f"the witnessed head at {latest['generation']}; "
                    "the old key signed past the line, or could "
                    "still sign unwitnessed under it -- quiesce the "
                    "guard and re-authorize over the head that stands")
            if any(key in self._keys() for key in new):
                raise gp.GuardError(
                    "the successor set seats a witness key; a "
                    "witness inside the set it judges closes nothing")
            body = {"format": "satd-guard-set-rotation-receipt",
                    "version": 1, "guard_id": self.guard_id,
                    "set_epoch": certificate["epoch"],
                    "certificate_digest":
                        gsr.certificate_digest(certificate),
                    "sequence": self._state["sequence"],
                    "generation": latest["generation"],
                    "prev_chain_digest": self._state["chain_tip"],
                    "witness_epoch": self.epoch,
                    "witness_xonly": self._keys()[-1], "at": now}
            receipt = {**body, "signature": bip340.schnorr_sign(
                self._secret, gp._digest(
                    "SATD-GUARD-SET-ROTATION-RECEIPT-v1", body)).hex()}
            tip = self._state["chain_tip"]
            self._state["set_rotations"].append(certificate)
            self._state["set_rotation_receipts"].append(receipt)
            self._state["chain_tip"] = hashlib.sha256(
                gp._canonical(receipt)).hexdigest()
            try:
                self._write()
            except Exception:
                self._state["set_rotations"].pop()
                self._state["set_rotation_receipts"].pop()
                self._state["chain_tip"] = tip
                raise
            self._cached_sets.append(new)
            return copy.deepcopy(receipt)

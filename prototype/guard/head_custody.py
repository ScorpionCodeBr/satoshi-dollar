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
is guard-set rotation (scripts, pinned set, vaults), designed
nowhere in this tree yet and not faked here.  What this module adds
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

__all__ = ["HeadCustodian", "verify_head_receipt", "witness_keys",
           "MAX_CUSTODY_BYTES", "MAX_WITNESS_EPOCHS"]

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


class HeadCustodian:
    """The off-store witness: one guard, monotonic, rotatable.

    ``witness_secret`` is held in memory only (a labelled test key
    in this emulation) and must be the current epoch's key when a
    custody file already stands.  The path must not live inside a
    guard store the caller names through the node -- the node
    refuses a custodian for another guard, and where the operator
    really keeps this file is the named external half.
    """

    def __init__(self, path, guard_id, guard_xonly, witness_secret):
        self._path = Path(path)
        self.guard_id = guard_id
        self.guard_xonly = bytes(guard_xonly)
        if guard_id not in range(1, gp.GUARD_COUNT + 1) \
                or not _is_xonly(self.guard_xonly.hex()):
            raise gp.GuardError("custodian names no real guard key")
        self._secret = bytes(witness_secret)
        try:
            mine = bip340.pubkey_from_secret(self._secret).hex()
        except ValueError as exc:
            raise gp.GuardError(f"witness secret refused: {exc}") from exc
        if mine == self.guard_xonly.hex():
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
                        or self._state["guard_xonly"] \
                        != self.guard_xonly.hex():
                    raise gp.GuardError(
                        "custody file witnesses another guard; "
                        "refusing to adopt it")
                self._cached_keys = witness_keys(
                    self._state["genesis_witness_xonly"],
                    self._state["rotations"], guard_id)
                if self._keys()[-1] != mine:
                    raise gp.GuardError(
                        "witness secret is not the current epoch's "
                        "key; a retired key witnesses nothing new")
            else:
                self._state = {
                    "format": "satd-guard-head-custody", "version": 1,
                    "guard_id": guard_id,
                    "guard_xonly": self.guard_xonly.hex(),
                    "genesis_witness_xonly": mine, "rotations": [],
                    "sequence": 0, "latest": None, "receipt": None}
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
        if not isinstance(state, dict) or set(state) != _STATE_FIELDS \
                or state.get("format") != "satd-guard-head-custody" \
                or state.get("version") != 1 \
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
        if state["latest"] is not None:
            gp.verify_external_head(state["latest"],
                                    bytes.fromhex(state["guard_xonly"])
                                    if _is_xonly(state.get("guard_xonly"))
                                    else b"", state["guard_id"])
            verify_head_receipt(state["receipt"], state["latest"],
                                state["genesis_witness_xonly"],
                                state["rotations"])
            if state["receipt"]["sequence"] != state["sequence"]:
                raise gp.GuardError(
                    "head custody sequence does not meet its receipt")
        return state, hashlib.sha256(raw).hexdigest()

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
            prev = _NO_PREV if self._state["receipt"] is None else \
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
            before = {k: self._state[k]
                      for k in ("sequence", "latest", "receipt")}
            self._state.update(sequence=body["sequence"],
                               latest=statement, receipt=receipt)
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
            if new_xonly == self.guard_xonly.hex() or new_xonly in keys:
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

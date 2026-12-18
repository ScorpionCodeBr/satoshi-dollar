"""Guard-set rotation: the mechanism, never the succession decision.

Head custody (``head_custody.py``) rotated the *witness* key and
named the residue plainly: the head is signed by the guard's own
key, and "rotating *that* key is guard-set rotation (scripts,
pinned set, vaults), designed nowhere in this tree yet".  This
module is the pinned-set half of that design, in emulation.

Who decides a successor is the author's open decision and nothing
here decides it.  There is no election, no candidate list, no
recovery council and no default successor in this file: the
mechanism starts only where a successor set already stands
authorized, and "authorized" means exactly one verifiable thing --
at least ``GUARD_THRESHOLD`` (5 of 7) distinct guards of the
*current* set signed the certificate that installs the next one.
How those five came to agree, who proposed the successor, and
whether a lost or compromised guard should be replaced at all are
questions this code cannot see and does not fake.  The same line
holds below quorum: with fewer than five current guards able to
sign, rotation is refused by name, because any code path that
recovered from there would *be* the succession decision, taken by
whoever ran it.  Recovery below quorum stays the author's open
decision, recorded here as a limit, never a flag.

The certificate.  Epochs are sequential from a pinned genesis set;
each certificate names the digest of the set it retires, the whole
successor set (seven distinct curve points), and, for every guard
whose key changes, a boundary generation: the last head generation
the old key may sign, so the new key's first is boundary + 1 and
the two can neither overlap nor leave a gap.  Changed keys prove
possession; unchanged keys are not re-proved, because a rotation
that had to collect all seven could never replace the one guard
who is gone.  A changed key must be fresh -- never present in any
earlier set, at any seat -- so rolling back to an old set, recycling
a retired key, or moving one guard's key to another seat is refused
by construction, not by a list of forbidden certificates.  Replay
and fork die on sequence: a certificate is accepted only as the
exact next epoch over the exact current set digest, so the same
certificate twice, or a second certificate for an epoch already
taken, meets a set it does not name.

What makes the boundary real is the witness, in
``head_custody.py``: a custodian created with the genesis set
pinned applies a certificate only when the boundary for its own
guard equals the last generation it witnessed, exactly -- behind
means the old key already signed past the line, ahead means acts
could stand unwitnessed under it -- countersigns a rotation receipt
into the same digest chain as the head receipts, and from then on
verifies heads under the successor key only.  Because no custodied
act is released before its head is witnessed, an old-key process
still running after the rotation cannot get a signature out: its
head is refused and the act's result is withheld.  A successor key
before the rotation is refused the same way, as another guard's
key.  The successor inherits the same store, pinned by the same
witnessed head, and ``GuardNode`` bridges the decision memory
across epochs: a statement's digest folds in the policy set id, so
reproduced before this slice (2026-12-18) a successor over the
identical store signed the identical act and body a second time,
the digest having moved with the set.  The node now also derives
the digest under every earlier witnessed set and refuses the replay
by name.  Bodies that themselves carry set-dependent bytes (a
vault script naming guard keys) are different bodies, honestly:
the bridge catches the same statement, not a similar one.

Named limits, never faked.  Existing vault scripts pin the old
5-of-7 on chain; rotating the service keys moves no coins, and no
code here can stop whoever holds an old key from signing what an
old script lets that key sign -- vault migration and the old keys'
on-chain tail are designed nowhere yet, and a rotation while old
vaults live keeps the old keys necessary, which is an operational
fact this mechanism states instead of solving.  Five colluding or
compromised current guards can rotate to a set of their choosing:
that is the threshold itself, not a hole in it.  A changed guard
must be quiesced at its boundary, because a certificate whose
boundary the witness has already passed is refused and must be
re-authorized.  Each guard's custodian applies the certificate
separately; nothing here makes seven custodians move at once, so
guards can briefly stand at different epochs, and a coordinator
counting signatures must pin one epoch -- statements carry the
policy set id, which is what makes mixed epochs visible instead of
countable together.  Uncustodied guards get none of this: without
a witness no boundary can be proved, and rotation is not claimed
for them.  Labelled test keys, one process, no operators, no
mainnet, no real funds.
"""

from __future__ import annotations

import copy
import hashlib

import guard_policy as gp   # puts satd-oracle on the path
import bip340

__all__ = ["set_digest", "build_rotation", "verify_rotation_chain",
           "verify_next_rotation", "guard_key_at_generation",
           "certificate_digest", "verify_guard_signature",
           "MAX_SET_EPOCHS"]

#: Rotations a chain may carry.  One certificate is ~1.7 KB; 32 of
#: them beside 64 witness rotations, a head and a receipt stay far
#: inside the custody file's declared 131,072-byte ceiling, and a
#: set rotated monthly outlives any vault here.  A number, refused
#: before any cryptography, instead of a chain priced by whoever
#: can append to it.
MAX_SET_EPOCHS = 32

_CERTIFICATE_FIELDS = {
    "format", "version", "epoch", "prev_set_digest", "new_set",
    "boundaries", "at", "authorizations", "possessions"}
_SIGNATURE_FIELDS = {"guard_id", "signature"}


def _is_xonly(value):
    return gp._is_hex64(value) and bip340._lift_x(
        int(value, 16)) is not None


def _is_signature(value):
    return isinstance(value, str) and len(value) == 128 and all(
        c in "0123456789abcdef" for c in value)


def _valid_set(keys):
    """Seven distinct x-only curve points as hex, or a refusal."""
    if isinstance(keys, (list, tuple)):
        keys = [k.hex() if isinstance(k, (bytes, bytearray)) else k
                for k in keys]
    if not isinstance(keys, list) or len(keys) != gp.GUARD_COUNT \
            or not all(_is_xonly(k) for k in keys) \
            or len(set(keys)) != gp.GUARD_COUNT:
        raise gp.GuardError(
            "a guard set is seven distinct x-only curve points; "
            "refusing this one whole")
    return list(keys)


def set_digest(keys):
    """The digest a certificate names for the set it retires."""
    return gp._digest("SATD-GUARD-SET-ROTATION-SET-v1",
                      _valid_set(keys)).hex()


def certificate_digest(certificate):
    return hashlib.sha256(gp._canonical(certificate)).hexdigest()


def _body(certificate):
    return {k: v for k, v in certificate.items()
            if k not in ("authorizations", "possessions")}


def _authorization_digest(body):
    return gp._digest("SATD-GUARD-SET-ROTATION-v1", body)


def _possession_digest(body, guard_id):
    return gp._digest("SATD-GUARD-SET-ROTATION-POP-v1",
                      {"certificate": body, "guard_id": guard_id})


def build_rotation(current_set, new_set, boundaries, *, epoch, at,
                   authorizer_secrets, successor_secrets):
    """Assemble one certificate from secrets held in memory only.

    An emulation helper, not a ceremony: in any real deployment the
    five authorizations and the successors' proofs of possession
    are made on different machines and only meet as signatures.
    ``authorizer_secrets`` and ``successor_secrets`` map guard id to
    secret; who chose the successor set is settled before this is
    called and is not this function's business.  The result is not
    trusted for having been built here -- every consumer verifies
    it whole.
    """
    current, new = _valid_set(current_set), _valid_set(new_set)
    body = {"format": "satd-guard-set-rotation", "version": 1,
            "epoch": epoch, "prev_set_digest": set_digest(current),
            "new_set": new,
            "boundaries": {str(k): v for k, v in boundaries.items()},
            "at": at}
    return {**body,
            "authorizations": [
                {"guard_id": guard_id,
                 "signature": bip340.schnorr_sign(
                     bytes(secret),
                     _authorization_digest(body)).hex()}
                for guard_id, secret in sorted(
                    authorizer_secrets.items())],
            "possessions": [
                {"guard_id": guard_id,
                 "signature": bip340.schnorr_sign(
                     bytes(secret),
                     _possession_digest(body, guard_id)).hex()}
                for guard_id, secret in sorted(
                    successor_secrets.items())]}


def _signatures(entries, what, epoch):
    """Canonical signature list: sorted, distinct, real seats.

    Count and shape before any cryptography: a caller-priced list
    is refused by its length, never verified entry by entry.
    """
    if not isinstance(entries, list) \
            or len(entries) > gp.GUARD_COUNT \
            or any(not isinstance(e, dict)
                   or set(e) != _SIGNATURE_FIELDS
                   or not gp._is_int(e.get("guard_id"))
                   or e["guard_id"] not in range(1, gp.GUARD_COUNT + 1)
                   or not _is_signature(e.get("signature"))
                   for e in entries) \
            or [e["guard_id"] for e in entries] != sorted(
                {e["guard_id"] for e in entries}):
        raise gp.GuardError(
            f"malformed {what} at set epoch {epoch}; refusing the "
            "certificate whole")
    return entries


def verify_next_rotation(sets, certificates, certificate):
    """One certificate as the exact next epoch, or a named refusal.

    ``sets`` is the verified history, genesis first, ``certificates``
    the certificates that produced it.  Sequence and set digest
    first (replay, fork and rollback all meet a set they do not
    name), then shape, freshness and boundaries, then -- only then
    -- the threshold signatures and proofs of possession.
    """
    epoch = len(sets)
    if epoch > MAX_SET_EPOCHS:
        raise gp.GuardError(
            f"guard-set epochs at the declared ceiling "
            f"{MAX_SET_EPOCHS}; a fresh genesis is the operator's "
            "deliberate act, never an append")
    if not isinstance(certificate, dict) \
            or set(certificate) != _CERTIFICATE_FIELDS \
            or certificate.get("format") != "satd-guard-set-rotation" \
            or certificate.get("version") != 1 \
            or not gp._is_int(certificate.get("epoch")) \
            or not gp._is_int(certificate.get("at")) \
            or certificate["at"] < 0 \
            or not gp._is_hex64(certificate.get("prev_set_digest")):
        raise gp.GuardError(
            "malformed guard-set rotation certificate; refusing it "
            "whole")
    if certificate["epoch"] < epoch:
        raise gp.GuardError(
            f"rotation certificate for epoch {certificate['epoch']} "
            f"over a chain already at epoch {epoch - 1}; a replay, "
            "a fork or a rollback to an earlier set is refused, "
            "never re-applied")
    if certificate["epoch"] > epoch:
        raise gp.GuardError(
            f"rotation certificate for epoch {certificate['epoch']} "
            f"over a gap past epoch {epoch - 1}; sets rotate one "
            "witnessed epoch at a time")
    current = sets[-1]
    if certificate["prev_set_digest"] != set_digest(current):
        raise gp.GuardError(
            "rotation certificate retires a set that is not the "
            "current one; a forked or rolled-back history is "
            "refused whole, whichever side is honest")
    new = _valid_set(certificate["new_set"])
    changed = [i + 1 for i in range(gp.GUARD_COUNT)
               if new[i] != current[i]]
    if not changed:
        raise gp.GuardError(
            "rotation certificate changes no key; an epoch that "
            "rotates nothing only moves the line other proofs "
            "stand on")
    ever = {key for earlier in sets for key in earlier}
    recycled = [i for i in changed if new[i - 1] in ever]
    if recycled:
        raise gp.GuardError(
            f"successor key for guard {recycled[0]} already stood "
            "in an earlier set; a retired key, a seat swap or a "
            "rollback to an old set is refused -- a changed key is "
            "fresh or it is not a rotation")
    boundaries = certificate["boundaries"]
    if not isinstance(boundaries, dict) \
            or set(boundaries) != {str(i) for i in changed} \
            or any(not gp._is_int(v) or v < 0
                   for v in boundaries.values()):
        raise gp.GuardError(
            "rotation boundaries must name exactly the changed "
            "guards, each at a whole generation; without a line "
            "the old and new keys could overlap or leave a gap")
    for earlier in certificates:
        for guard_id, generation in boundaries.items():
            if generation < earlier["boundaries"].get(guard_id, 0):
                raise gp.GuardError(
                    f"boundary for guard {guard_id} stands behind "
                    "an earlier rotation's line; generations a "
                    "successor already owned are never handed back")
    authorizations = _signatures(certificate["authorizations"],
                                 "authorizations", epoch)
    if len(authorizations) < gp.GUARD_THRESHOLD:
        raise gp.GuardError(
            f"rotation authorized by {len(authorizations)} of the "
            f"current guards, below the threshold "
            f"{gp.GUARD_THRESHOLD}; below quorum there is no "
            "mechanism here -- recovery from there is the author's "
            "open decision, and code that invented it would be "
            "taking that decision")
    possessions = _signatures(certificate["possessions"],
                              "possessions", epoch)
    if [e["guard_id"] for e in possessions] != changed:
        raise gp.GuardError(
            "proofs of possession must name exactly the changed "
            "guards; installing a key nobody proved they hold "
            "rotates a guard into a vacancy")
    body = _body(certificate)
    for entry in authorizations:
        if not bip340.schnorr_verify(
                bytes.fromhex(current[entry["guard_id"] - 1]),
                _authorization_digest(body),
                bytes.fromhex(entry["signature"])):
            raise gp.GuardError(
                f"authorization by guard {entry['guard_id']} does "
                "not verify under the current set; a successor "
                "nobody with the threshold signed for is refused")
    for entry in possessions:
        if not bip340.schnorr_verify(
                bytes.fromhex(new[entry["guard_id"] - 1]),
                _possession_digest(body, entry["guard_id"]),
                bytes.fromhex(entry["signature"])):
            raise gp.GuardError(
                f"successor for guard {entry['guard_id']} did not "
                "prove possession of the installed key")
    return new


def verify_rotation_chain(genesis_set, certificates):
    """Every set from genesis, standalone, or a named refusal.

    Anyone holding the pinned genesis set can judge the whole chain
    without a custodian, a guard or a store: that is what makes a
    receipt or a statement verifiable by a stranger instead of
    believed from whoever presents it.
    """
    if not isinstance(certificates, list) \
            or len(certificates) > MAX_SET_EPOCHS:
        raise gp.GuardError(
            f"a rotation chain carries at most {MAX_SET_EPOCHS} "
            "certificates; refusing this one unread past its count")
    sets = [_valid_set(genesis_set)]
    for certificate in certificates:
        sets.append(verify_next_rotation(
            sets, certificates[:len(sets) - 1], certificate))
    return sets


def guard_key_at_generation(sets, certificates, guard_id, generation):
    """The key that owned one guard's head generation, exactly.

    Boundary generations belong to the retiring key, boundary + 1
    to its successor: every generation has exactly one owner, which
    is the no-overlap, no-gap line stated as a function.
    """
    key = sets[0][guard_id - 1]
    for epoch, certificate in enumerate(certificates, start=1):
        boundary = certificate["boundaries"].get(str(guard_id))
        if boundary is None:
            continue
        if generation <= boundary:
            break
        key = sets[epoch][guard_id - 1]
    return key


def verify_guard_signature(sets, epoch, guard_id, statement, signature,
                           *, policy_set_id, current_epoch=None):
    """One guard statement under one epoch's set, standalone.

    The statement must carry the policy set id the caller derived
    for that epoch's set -- mixed epochs are visible, never counted
    together -- and the signature must verify under that epoch's
    key for the seat.  ``current_epoch`` given means a *new* act is
    being judged: a retired epoch's signature, however valid
    historically, is refused by name.  Historical verification
    omits it and says so by doing so.
    """
    if not gp._is_int(epoch) or not 0 <= epoch < len(sets) \
            or guard_id not in range(1, gp.GUARD_COUNT + 1) \
            or not isinstance(statement, dict) \
            or not _is_signature(signature):
        raise gp.GuardError("malformed guard statement or epoch")
    if current_epoch is not None and epoch != current_epoch:
        raise gp.GuardError(
            f"statement signed at set epoch {epoch} over a chain "
            f"at epoch {current_epoch}; a retired set signs "
            "nothing new, and a successor signs nothing early")
    if statement.get("policy_set_id") != policy_set_id:
        raise gp.GuardError(
            "statement carries another policy set id; signatures "
            "from different sets are never counted together")
    if not bip340.schnorr_verify(
            bytes.fromhex(sets[epoch][guard_id - 1]),
            gp.statement_digest(statement), bytes.fromhex(signature)):
        raise gp.GuardError(
            f"statement signature does not verify under guard "
            f"{guard_id}'s epoch {epoch} key")
    return copy.deepcopy(statement)

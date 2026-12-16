"""Identity-key rotation for the pinned authenticated-transport roster.

Post-v1.0 hardening slice. ``auth_transport.py`` pins participant id
-> BIP340 identity public key in a :class:`~auth_transport.Roster`
and binds the roster digest into every handshake transcript, but
until now replacing one participant's identity key meant
re-provisioning the whole roster out of band: a participant whose
key aged, or who simply wanted to rotate on schedule, had no
in-protocol way to hand its id to a fresh key that peers could
verify against the roster they already pin.

This module adds that handover as a *rotation certificate*:

- A certificate names the roster epoch it produces (genesis roster
  is epoch 0; each certificate increments the epoch by exactly
  one), the rotating participant id, its old and new identity
  public keys, the digest of the roster it applies to, and the
  full successor roster (same participant set, exactly one key
  changed) with its recomputed digest.
- It is signed twice over a domain-separated message binding all
  of the above: by the old key (authorization -- the currently
  pinned key consents to be replaced) and by the new key
  (possession -- the successor secret exists and consents to take
  over the id). The two signatures use distinct role tags, so
  neither can be reflected as the other.
- :func:`apply_rotation` verifies a certificate against a pinned
  roster at a known epoch and returns the successor roster; any
  mismatch -- wrong epoch (gap or replay), wrong predecessor
  digest, a successor that changes the participant set or more
  than one key, a new key aliasing another participant, a forged
  or reflected signature -- raises and changes nothing.
- :func:`verify_chain` folds a sequence of certificates from a
  pinned genesis roster, so a late joiner who pins only genesis
  can reach the current roster by verifying the chain, and
  :func:`encode_certificate`/:func:`decode_certificate` give the
  certificate a strict canonical wire form for that distribution.

After applying a rotation, peers pin the successor roster: the
new identity completes handshakes under the same participant id,
and the old identity no longer matches the pin, so its handshakes
fail exactly like an impersonator's. A live endpoint adopts a
certificate between sessions through
``AuthEndpoint.apply_roster_rotation`` (which tracks the current
roster and epoch, refuses adoption while a handshake it started
or answered is in flight or a channel it established is open, and
requires the successor identity to be supplied when the endpoint
itself rotates); :func:`apply_rotation` remains the pure
verification step underneath it.

Honest limits, recorded rather than papered over:

- Rotation proves *continuity*, not legitimacy. Whoever holds the
  old secret can rotate the id to any key they choose, so a
  compromised old key rotates to the attacker just as validly as
  the owner rotates to a fresh key. Recovery from compromise is
  an out-of-band re-pin of a new genesis roster (plus a FROST
  re-DKG if shares may also be exposed), not a certificate.
- A lost old key cannot rotate at all: there is no revocation or
  recovery certificate here, deliberately -- any in-protocol
  recovery path that did not need the old key would also be an
  impersonation path. Member changes (adding/removing a
  participant) are likewise refused; they change the trust set,
  not just a key, and stay a re-provisioning act.
- Two different valid certificates can exist for the same epoch
  (the old key equivocating, or two chains diverging). Each
  verifies against its predecessor, so agreement on *which* chain
  is current -- distribution, ordering, and fork choice -- is
  deployment work, exactly like agreeing on the genesis roster.
  What this module guarantees is that no chain can be forged,
  reordered, replayed, or silently edited: every step is signed
  by both keys it connects and bound to its predecessor digest.
- Nothing here provisions keys: generating the new secret, storing
  it, and destroying the old one remain operational duties, and
  old-key destruction is unprovable, as with reshared shares.
- Endpoint adoption is durable only when the endpoint opts into
  the roster-state store (``roster_state.py``): the genesis
  roster, the full accepted certificate chain, and the epoch are
  persisted atomically before an adoption takes effect in memory,
  and restore re-verifies the chain from genesis, refusing a
  retired identity. Without a store, adoption is in-memory only
  and rolling an endpoint back to saved pre-rotation state
  revives the pre-rotation roster (and identity). With a store
  plus the separate monotonic anchor (``roster_anchor.py``),
  rolling the store file alone back to an older valid state is
  detected on restore and the current chain can be re-imported
  from any honest peer; rolling back both files (or every peer)
  remains undetectable without a truly external witness. The
  identity private key is never persisted by the store.

Custom unaudited prototype cryptography, like the rest of this
package. No token, no deployment, no real funds.
"""

import hashlib
import hmac
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "satd-oracle"))

import bip340 as _bip340  # noqa: E402

from auth_transport import (  # noqa: E402
    AuthTransportError,
    Identity,
    Roster,
)

__all__ = [
    "RosterRotationError",
    "RotationCertificate",
    "create_rotation_certificate",
    "apply_rotation",
    "verify_chain",
    "encode_certificate",
    "decode_certificate",
    "chain_digest",
    "GENESIS_EPOCH",
]

#: Epoch of a freshly pinned roster; each certificate adds one.
GENESIS_EPOCH = 0

_MAGIC = b"SATR"
_VERSION = 1
_CERTIFICATE_TAG = b"SATD-AUTH/roster-rotation-v1"
_CHAIN_TAG = b"SATD-AUTH/roster-chain-v1"
_ROLE_OLD = b"old-key-authorizes"
_ROLE_NEW = b"new-key-accepts"

_MAX_EPOCH = (1 << 64) - 1
# Wire layout (big-endian): magic(4) version(1) epoch(8)
# participant_id(4) old_pubkey(32) new_pubkey(32)
# predecessor_digest(32) successor_digest(32) count(4)
# entries[count]: participant_id(4) pubkey(32), strictly ascending
# old_signature(64) new_signature(64)
_HEADER_LENGTH = 4 + 1 + 8 + 4 + 32 + 32 + 32 + 32 + 4
_ENTRY_LENGTH = 4 + 32
_SIGNATURES_LENGTH = 128


class RosterRotationError(ValueError):
    """A rotation certificate or chain rule was violated.

    Fail closed: no successor roster is produced and the pinned
    roster/epoch the caller holds remain the current ones.
    """


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_epoch(epoch, what="epoch"):
    if not _is_int(epoch) or not 0 <= epoch <= _MAX_EPOCH:
        raise RosterRotationError(
            f"{what} must be an integer in [0, 2^64 - 1]"
        )
    return epoch


def _check_bytes32(value, what):
    if not isinstance(value, bytes) or len(value) != 32:
        raise RosterRotationError(f"{what} must be exactly 32 bytes")
    return value


def _certificate_message(*, epoch, participant_id, old_pubkey,
                         new_pubkey, predecessor_digest,
                         successor_digest, successor_entries, role):
    """32-byte message one side signs; role-tagged against reflection."""
    hasher = hashlib.sha256()
    hasher.update(_CERTIFICATE_TAG)
    hasher.update(b"\x00")
    hasher.update(role)
    hasher.update(b"\x00")
    hasher.update(epoch.to_bytes(8, "big"))
    hasher.update(participant_id.to_bytes(4, "big"))
    hasher.update(old_pubkey)
    hasher.update(new_pubkey)
    hasher.update(predecessor_digest)
    hasher.update(successor_digest)
    hasher.update(len(successor_entries).to_bytes(4, "big"))
    for entry_id, entry_pubkey in successor_entries:
        hasher.update(entry_id.to_bytes(4, "big"))
        hasher.update(entry_pubkey)
    return hasher.digest()


@dataclass(frozen=True)
class RotationCertificate:
    """One participant's identity-key handover, signed by both keys.

    ``successor_entries`` is the full successor roster as
    ``(participant_id, pubkey)`` pairs in ascending id order, so a
    verifier needs nothing beyond the predecessor roster it pins
    and this certificate. Construction validates shape only;
    :func:`apply_rotation` is where signatures and the
    exactly-one-key rule are enforced against a real predecessor.
    """

    epoch: int
    participant_id: int
    old_pubkey: bytes
    new_pubkey: bytes
    predecessor_digest: bytes
    successor_digest: bytes
    successor_entries: tuple
    old_signature: bytes
    new_signature: bytes

    def __post_init__(self):
        _check_epoch(self.epoch, "certificate epoch")
        if self.epoch == GENESIS_EPOCH:
            raise RosterRotationError(
                "certificate epoch must be at least 1; the genesis "
                "roster is pinned, never certified"
            )
        if not _is_int(self.participant_id) or not (
            0 <= self.participant_id <= 0xFFFFFFFF
        ):
            raise RosterRotationError(
                "participant_id must be an integer in [0, 2^32 - 1]"
            )
        _check_bytes32(self.old_pubkey, "old_pubkey")
        _check_bytes32(self.new_pubkey, "new_pubkey")
        _check_bytes32(self.predecessor_digest, "predecessor_digest")
        _check_bytes32(self.successor_digest, "successor_digest")
        if not isinstance(self.successor_entries, tuple) or len(
            self.successor_entries
        ) < 2:
            raise RosterRotationError(
                "successor_entries must be a tuple pinning at least "
                "two participants"
            )
        previous_id = -1
        for entry in self.successor_entries:
            if not (isinstance(entry, tuple) and len(entry) == 2):
                raise RosterRotationError(
                    "successor_entries must hold (participant_id, "
                    "pubkey) pairs"
                )
            entry_id, entry_pubkey = entry
            if not _is_int(entry_id) or not 0 <= entry_id <= 0xFFFFFFFF:
                raise RosterRotationError(
                    "successor entry id must be an integer in "
                    "[0, 2^32 - 1]"
                )
            if entry_id <= previous_id:
                raise RosterRotationError(
                    "successor_entries must be in strictly ascending "
                    "participant id order"
                )
            previous_id = entry_id
            _check_bytes32(entry_pubkey, "successor entry pubkey")
        for name in ("old_signature", "new_signature"):
            signature = getattr(self, name)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise RosterRotationError(f"{name} must be exactly 64 bytes")

    def _message(self, role):
        return _certificate_message(
            epoch=self.epoch,
            participant_id=self.participant_id,
            old_pubkey=self.old_pubkey,
            new_pubkey=self.new_pubkey,
            predecessor_digest=self.predecessor_digest,
            successor_digest=self.successor_digest,
            successor_entries=self.successor_entries,
            role=role,
        )


def create_rotation_certificate(roster, epoch, old_identity,
                                new_identity, aux_rand=None):
    """Certificate rotating one participant's identity key.

    ``roster``/``epoch`` are the currently pinned roster and its
    epoch; ``old_identity`` must be the identity the roster pins
    for its participant id and ``new_identity`` a fresh identity
    for the *same* id with a different key that aliases no other
    participant. ``aux_rand`` (32 bytes) may be injected for
    deterministic tests only and is used for both signatures under
    their distinct role-tagged messages.
    """
    if not isinstance(roster, Roster):
        raise RosterRotationError("roster must be a Roster value")
    _check_epoch(epoch)
    if epoch == _MAX_EPOCH:
        raise RosterRotationError("roster epoch space exhausted")
    for name, identity in (("old_identity", old_identity),
                           ("new_identity", new_identity)):
        if not isinstance(identity, Identity):
            raise RosterRotationError(f"{name} must be an Identity value")
    participant_id = old_identity.participant_id
    if new_identity.participant_id != participant_id:
        raise RosterRotationError(
            "rotation keeps the participant id: new_identity is for "
            f"participant {new_identity.participant_id}, not "
            f"{participant_id}; member changes are re-provisioning, "
            "not rotation"
        )
    if participant_id not in roster:
        raise RosterRotationError(
            f"participant {participant_id} is not in the roster"
        )
    if not hmac.compare_digest(
        roster.pubkey_for(participant_id), old_identity.pubkey
    ):
        raise RosterRotationError(
            "old_identity is not the key the roster pins for "
            f"participant {participant_id}; only the pinned key can "
            "authorize its own replacement"
        )
    if hmac.compare_digest(old_identity.pubkey, new_identity.pubkey):
        raise RosterRotationError(
            "new identity key equals the old key; that is not a rotation"
        )
    for other_id in roster.participant_ids:
        if other_id != participant_id and hmac.compare_digest(
            roster.pubkey_for(other_id), new_identity.pubkey
        ):
            raise RosterRotationError(
                "new identity key aliases participant "
                f"{other_id}; one secret must never be two participants"
            )
    successor_entries = tuple(
        (
            entry_id,
            new_identity.pubkey
            if entry_id == participant_id
            else roster.pubkey_for(entry_id),
        )
        for entry_id in roster.participant_ids
    )
    successor = Roster(dict(successor_entries))
    fields = dict(
        epoch=epoch + 1,
        participant_id=participant_id,
        old_pubkey=old_identity.pubkey,
        new_pubkey=new_identity.pubkey,
        predecessor_digest=roster.digest,
        successor_digest=successor.digest,
        successor_entries=successor_entries,
    )
    return RotationCertificate(
        **fields,
        old_signature=_bip340.schnorr_sign(
            old_identity.secret,
            _certificate_message(role=_ROLE_OLD, **fields),
            aux_rand=aux_rand,
        ),
        new_signature=_bip340.schnorr_sign(
            new_identity.secret,
            _certificate_message(role=_ROLE_NEW, **fields),
            aux_rand=aux_rand,
        ),
    )


def apply_rotation(roster, epoch, certificate):
    """Verify ``certificate`` against the pinned roster; return successor.

    Returns ``(successor_roster, epoch + 1)``. Every rule is
    checked against the predecessor the caller actually pins --
    epoch step, predecessor digest, same participant set, exactly
    the named participant's key changed from the pinned old key to
    the named new key, successor digest recomputed, and both
    signatures -- so a certificate minted for another roster,
    another epoch, or another participant set cannot be replayed
    here. Raises :class:`RosterRotationError` and produces nothing
    on any mismatch.
    """
    if not isinstance(roster, Roster):
        raise RosterRotationError("roster must be a Roster value")
    _check_epoch(epoch)
    if not isinstance(certificate, RotationCertificate):
        raise RosterRotationError(
            "certificate must be a RotationCertificate value"
        )
    if certificate.epoch != epoch + 1:
        raise RosterRotationError(
            f"certificate produces epoch {certificate.epoch} but the "
            f"pinned roster is epoch {epoch}; gaps and replays are "
            "refused"
        )
    if not hmac.compare_digest(
        certificate.predecessor_digest, roster.digest
    ):
        raise RosterRotationError(
            "certificate predecessor digest does not match the "
            "pinned roster; it rotates a different roster"
        )
    participant_id = certificate.participant_id
    if participant_id not in roster:
        raise RosterRotationError(
            f"rotating participant {participant_id} is not in the "
            "pinned roster"
        )
    if not hmac.compare_digest(
        certificate.old_pubkey, roster.pubkey_for(participant_id)
    ):
        raise RosterRotationError(
            "certificate old key is not the key the roster pins for "
            f"participant {participant_id}"
        )
    if hmac.compare_digest(certificate.old_pubkey, certificate.new_pubkey):
        raise RosterRotationError(
            "certificate new key equals the old key; not a rotation"
        )
    successor_ids = tuple(
        entry_id for entry_id, _ in certificate.successor_entries
    )
    if successor_ids != roster.participant_ids:
        raise RosterRotationError(
            "successor roster changes the participant set; member "
            "changes are re-provisioning, not rotation"
        )
    for entry_id, entry_pubkey in certificate.successor_entries:
        expected = (
            certificate.new_pubkey
            if entry_id == participant_id
            else roster.pubkey_for(entry_id)
        )
        if not hmac.compare_digest(entry_pubkey, expected):
            raise RosterRotationError(
                "successor roster changes more than the rotating "
                f"participant's key (participant {entry_id} differs)"
            )
    try:
        successor = Roster(dict(certificate.successor_entries))
    except AuthTransportError as exc:
        # Covers off-curve keys and a new key aliasing another
        # participant (Roster refuses duplicate pins).
        raise RosterRotationError(
            f"successor roster is not a valid roster: {exc}"
        ) from exc
    if not hmac.compare_digest(
        certificate.successor_digest, successor.digest
    ):
        raise RosterRotationError(
            "certificate successor digest does not match the "
            "successor roster it carries"
        )
    if not _bip340.schnorr_verify(
        certificate.old_pubkey,
        certificate._message(_ROLE_OLD),
        certificate.old_signature,
    ):
        raise RosterRotationError(
            "old-key authorization signature does not verify"
        )
    if not _bip340.schnorr_verify(
        certificate.new_pubkey,
        certificate._message(_ROLE_NEW),
        certificate.new_signature,
    ):
        raise RosterRotationError(
            "new-key possession signature does not verify"
        )
    return successor, epoch + 1


def verify_chain(genesis_roster, certificates):
    """Fold ``certificates`` from a pinned genesis roster.

    Returns ``(current_roster, current_epoch)``; an empty chain
    returns the genesis roster at epoch 0. Certificates must be in
    epoch order with no gaps, replays, or reordering -- the first
    invalid step raises and no partial result is returned, so a
    caller either reaches a fully verified roster or keeps the
    one it already pins.
    """
    if not isinstance(genesis_roster, Roster):
        raise RosterRotationError("genesis_roster must be a Roster value")
    roster, epoch = genesis_roster, GENESIS_EPOCH
    for certificate in certificates:
        roster, epoch = apply_rotation(roster, epoch, certificate)
    return roster, epoch


def encode_certificate(certificate):
    """Canonical wire bytes for one certificate (see layout above)."""
    if not isinstance(certificate, RotationCertificate):
        raise RosterRotationError(
            "certificate must be a RotationCertificate value"
        )
    parts = [
        _MAGIC,
        bytes([_VERSION]),
        certificate.epoch.to_bytes(8, "big"),
        certificate.participant_id.to_bytes(4, "big"),
        certificate.old_pubkey,
        certificate.new_pubkey,
        certificate.predecessor_digest,
        certificate.successor_digest,
        len(certificate.successor_entries).to_bytes(4, "big"),
    ]
    for entry_id, entry_pubkey in certificate.successor_entries:
        parts.append(entry_id.to_bytes(4, "big"))
        parts.append(entry_pubkey)
    parts.append(certificate.old_signature)
    parts.append(certificate.new_signature)
    return b"".join(parts)


def decode_certificate(data):
    """Parse canonical wire bytes; refuse anything non-canonical.

    Exact length for the declared entry count (no truncation, no
    trailing bytes), known magic/version, and the shape rules of
    :class:`RotationCertificate`. Decoding does not verify
    signatures or predecessor binding -- that is
    :func:`apply_rotation` against the roster the caller pins.
    """
    if not isinstance(data, bytes):
        raise RosterRotationError("certificate data must be bytes")
    if len(data) < _HEADER_LENGTH + _SIGNATURES_LENGTH:
        raise RosterRotationError("certificate data is truncated")
    if data[:4] != _MAGIC:
        raise RosterRotationError("certificate magic mismatch")
    if data[4] != _VERSION:
        raise RosterRotationError(
            f"unsupported certificate version {data[4]}"
        )
    offset = 5
    epoch = int.from_bytes(data[offset:offset + 8], "big")
    offset += 8
    participant_id = int.from_bytes(data[offset:offset + 4], "big")
    offset += 4
    old_pubkey = data[offset:offset + 32]
    offset += 32
    new_pubkey = data[offset:offset + 32]
    offset += 32
    predecessor_digest = data[offset:offset + 32]
    offset += 32
    successor_digest = data[offset:offset + 32]
    offset += 32
    count = int.from_bytes(data[offset:offset + 4], "big")
    offset += 4
    expected_length = (
        _HEADER_LENGTH + count * _ENTRY_LENGTH + _SIGNATURES_LENGTH
    )
    if len(data) != expected_length:
        raise RosterRotationError(
            "certificate length does not match its entry count "
            "(truncated or trailing bytes refused)"
        )
    entries = []
    for _ in range(count):
        entry_id = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        entries.append((entry_id, data[offset:offset + 32]))
        offset += 32
    return RotationCertificate(
        epoch=epoch,
        participant_id=participant_id,
        old_pubkey=old_pubkey,
        new_pubkey=new_pubkey,
        predecessor_digest=predecessor_digest,
        successor_digest=successor_digest,
        successor_entries=tuple(entries),
        old_signature=data[offset:offset + 64],
        new_signature=data[offset + 64:offset + 128],
    )


def chain_digest(genesis_digest, certificate_wire_bytes):
    """Digest binding a genesis roster to an ordered certificate chain.

    SHA-256 over the domain tag ``SATD-AUTH/roster-chain-v1``, a
    NUL separator, the 32-byte genesis roster digest, the
    certificate count as an 8-byte big-endian integer (the count
    is the epoch the chain produces), and for each certificate in
    order its wire length as a 4-byte big-endian integer followed
    by the canonical wire bytes from :func:`encode_certificate`.
    Two chains from the same genesis therefore share a digest
    only if every certificate matches in order, so a fork at any
    epoch -- not just a different final roster -- changes the
    digest. This is the value the monotonic anchor in
    ``roster_anchor.py`` records beside the epoch and roster
    digest. It is a binding commitment, not a verification:
    callers must still run :func:`verify_chain` before trusting
    the roster a chain produces.
    """
    _check_bytes32(genesis_digest, "genesis_digest")
    if isinstance(certificate_wire_bytes, (bytes, str)) or not isinstance(
        certificate_wire_bytes, (tuple, list)
    ):
        raise RosterRotationError(
            "certificate_wire_bytes must be a tuple or list of "
            "canonical certificate wire bytes"
        )
    hasher = hashlib.sha256()
    hasher.update(_CHAIN_TAG)
    hasher.update(b"\x00")
    hasher.update(genesis_digest)
    hasher.update(len(certificate_wire_bytes).to_bytes(8, "big"))
    for wire in certificate_wire_bytes:
        if not isinstance(wire, bytes) or not wire:
            raise RosterRotationError(
                "each certificate wire value must be non-empty bytes"
            )
        hasher.update(len(wire).to_bytes(4, "big"))
        hasher.update(wire)
    return hasher.digest()

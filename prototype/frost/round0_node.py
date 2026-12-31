"""Deployment configuration and a local supervisor for a Round 0 node.

The named residue this closes, measured before it was built: nothing
validated how a Round 0 oracle was configured, and nothing owned its
process.  Concretely, against the previous tree (1) a
``Round0Oracle`` constructed happily over a roster pinning an
attacker's key under coordinator id 0 -- the transport checks that a
roster is internally consistent, never that it is *the* roster; and
(2) an oracle restarted with a typo'd burn-store path got a fresh
store and signed a second, different proposal for the same session
(both proposals verified: self-equivocation manufactured by a path).
Durable restart (``round0_transport.py``) only helps a process that
is restarted with the same pins and the same files; this module is
what makes "the same" checkable instead of hoped.

The trust anchor is one digest the operator pins out of band.  The
configuration file is untrusted input: strict canonical-shaped JSON
(exact field sets, duplicate keys, floats and non-JSON constants
refused), and its SHA-256 over the canonical bytes must equal the
pinned digest or nothing starts.  There is deliberately no signing
authority and no "mostly pinned" mode -- roster, succession, tier
group parameters, endpoints, file paths and socket policy are all
inside the digest, because a forged file that kept the roster but
moved the burn store would be attack (2) above with better manners.
Any change is a new generation the operator must re-pin, and a
supervisor high-water file then bounds what re-pinning can do:

- a generation below the high-water mark is refused (an old
  configuration does not come back, even re-pinned by mistake), and
  the same generation with a different digest is a fork, refused;
- the identity part -- oracle id, roster, succession, tier group
  parameters -- is immutable for the life of the supervisor state.
  A generation may move endpoints or retune deadlines; it may not
  re-pin who anybody is.  Roster rotation belongs to the rotation
  certificates (``roster_rotation.py``), not to editing a file, and
  wiring those into this node is a named residue below;
- the burn-store and anchor paths are likewise immutable, and once
  a node has started, a missing store or anchor refuses startup
  instead of silently un-burning the signer.

Validation is fail-closed and happens before any socket exists:
the roster must be exactly the succession plus oracles 1..7 (curve
points, distinct, judged by ``auth_transport.Roster``), each tier's
group parameters must construct as ``frost.GroupPublic`` at the v3
threshold over oracles 1..7 and together pass the v3 oracle-set
check, endpoints are one round0 and one signing address per epoch,
all distinct and all loopback (see the limit below), paths are
absolute and distinct with no symlink at any of them, the key file
is owner-only and its identity key is the roster's pinned key for
this oracle and each FROST share passes Feldman verification
against the pinned commitments, and an existing burn store must
open cleanly for this signer against its anchor.  Secrets live only
in the key file, never in the configuration; the supervisor reads
the key file to validate it before spawning, which is acceptable
for one operator's machine and is stated rather than hidden.

The supervisor owns one child process -- this module re-invoked --
running one session job: the job carries only what a session varies
(tier, vault, type, window, this oracle's own closes and sources,
breaker state, clock reading), never a pin, so a hostile or stale
job cannot re-pin anything; at worst it asks for a session the
pinned transport then judges.  The child re-validates the
configuration against the pinned digest itself (the file could
change between the supervisor's check and the spawn), takes a
non-blocking exclusive lock beside the burn store so a second live
copy of the node exits before any socket, and runs
``ReplacingRound0Oracle`` over the configured endpoints.  The
supervisor refuses to start a second copy while one runs, can stop
it, kill it outright (the crash case), and restart it -- restart
safety itself is the durable store's, proved in
``round0_transport.py`` and exercised here across real process
death: a node killed mid-epoch and restarted with a revised candle
re-offers the identical signed proposal, and a node killed after
its FROST participant was minted refuses to mint a second one, so
no nonce pair is ever reused and none is re-rolled for the session.

Version 2 wires peer gossip in, inside the same digest: a listen
address, the configured oracle peers and their addresses, and the
window/quiet/interval numbers, all loopback and distinct from every
epoch endpoint.  Version 1 stays exactly what it was -- no gossip --
so an operator adds gossip as a new generation, never by a file
quietly growing fields.  A version 2 session signs (or restores) its
one durable proposal first, exchanges evidence with its configured
peers over real sockets (``round0_gossip_socket.py``), and then the
liveness policy the protocol module left to the caller, decided
here: **only a complete set is judged from gossip.**  A verified
proposal from every pinned oracle, quiet for the configured
interval, goes through the one ``judge_proposal_set`` path and burns
its acceptance before any coordinator is contacted, so a coordinator
that then relays an omitted or shopped set is refused against the
burned root and recovery is the next pinned epoch; a complete set
that reaches no coherent quorum refuses the session outright rather
than letting a coordinator shop a subset of evidence this node
already holds in full.  An incomplete window burns nothing and the
coordinator path proceeds exactly as version 1 -- a silent oracle
costs completeness, not the session, and the missing ids are logged,
never silent.  A restarted node that already burned still serves
its proposal and acceptance to peers, and never re-judges.
Acceptances converge in that same window: judging happens the
first time the set is complete and quiet, the burned acceptance
enters the store, and the window runs on until a threshold of
verified acceptances of the burned root is in hand and quiet, or
it ends.  What was learned is persisted beside the burn and the
coordinator's offer is judged against the union -- measured
before this, a coordinator hiding one oracle's rival-root
acceptance got its offer accepted, and one presenting 4 of 7
existing acceptances left an oracle unable to tell a quorum
existed; neither edit works on records a node already holds.
Proposals are persisted the same way, on every change inside the
window and not only after it: measured before, a node holding all
seven proposals plus an equivocation proof restarted with one
proposal and no proof, and a set complete but never quiet could
not be re-served by the restart that burned from it.  Restore
re-verifies every record under the pinned keys -- a tampered
price with the unkeyed checksum fixed, a foreign session or a
third claim per oracle refuses construction -- and a store that
cannot be written ends the window loudly.

Automatic restart is the supervisor's, on a named policy
(``run_supervised``; measured before it, a node SIGKILLed with its
proposal durable was still dead three seconds later -- no result,
no new process, nobody whose job it was).  Only a crash restarts:
the child died without the result file it writes atomically for
every outcome it can declare, so a signal, an OOM kill or a fatal
exit is restarted with capped exponential backoff up to a finite
restart cap, and a crash loop then stops and says so instead of
spinning.  A declared failure is never restarted -- the child
already exhausted its own retries and deadlines, and re-running
the identical job would re-read the identical refusal (a second
live copy holding the lock, a minted participant, a set with no
coherent quorum) -- and a result already written wins over a
signal that lands after it.  Every restart is a full ``start``:
configuration, pins, high-water mark and the burn store are
re-validated before any socket, so a store corrupted or lost
between crash and restart is a declared refusal, never a clean
slate, and the single-copy lock plus the durable burns are what
make the restart safe rather than a second signer -- the identical
proposal travels, evidence persisted before the crash is re-served,
and a record a peer learned while the node was down arrives by
re-gossip in the new window.  An operator ``stop`` is intent, not
a crash, and ends supervision even mid-backoff.

A live but stuck node is the watchdog's (``WatchdogPolicy``;
measured before it, a hung supervised child was still running four
seconds later and only a manual SIGKILL let the restart policy
act).  The child checkpoints progress atomically -- token, pid,
advancing sequence, stage, no timestamp -- only from the thread
doing the work: gossip rounds, coordinator waits sliced by
``retry_wait`` (the result wait included, its deadline unchanged),
epoch and connection steps.  No timer thread beats, so a hung main
thread cannot look alive and moving reader threads cannot beat for
it.  The supervisor's monotonic clock is the only clock read; a
previous life's file, a wrong token or pid, a replayed sequence or
a torn write are all "no progress".  The derived stall deadline is
the longest legitimate checkpoint gap in the pinned policy (one
handshake at five io timeouts, a coordinator wait plus a frame each
way, or a gossip interval plus one peer's send) plus 60 seconds of
pure-Python crypto and shared-CPU slack -- 135 seconds at the
default socket policy -- so the derived numbers never kill
legitimate slow work, at the stated price of detecting a hang
minutes, not seconds, later; an explicit deadline is the
operator's own claim.  A stuck child gets SIGTERM, a grace, then
SIGKILL, and re-enters the existing restart policy whole: full
re-validation before any socket, the same finite cap, a hang loop
declared with its watchdog events, operator intent and declared
endings never restarted -- a child that declared a result and then
hangs on the way out is killed after the grace with the declaration
standing.  Killing mid-write is bounded by the atomic writes
already everywhere here (result, progress, burn store): a
checkpoint or declaration is whole or absent, and a store torn or
corrupted anyway refuses the restart instead of starting clean.

Honest limits.  Loopback only, by construction: this is labelled
local emulation, not a live network -- no discovery (pinned roster,
by design), no NAT, no DNS, no independent machines, and a non-loopback endpoint
is refused rather than half-supported.  Gossip peers must configure
each other (an unconfigured pinned oracle is refused inbound), a
set complete but never quiet is judged after the window with its
acceptance reaching no peer in that run -- the durable proposal
and acceptance store beside the burn re-announces both in the
first inventory of the next run -- which supervision now starts
on its own after a crash, though a session whose freshness has
passed is not healed by remembering or restarting it -- gossip proves a quorum in hand, never that no
double acceptance exists anywhere, and gossip cannot relay
evidence into a coordinator: one that omits a proposal every
oracle holds, or withholds the offer entirely, loses the epoch
instead of being forced -- the FROST session itself still needs a
coordinator.  Addresses are static
configuration; how operators agree on them, distribute the pinned
digest, or learn a standby moved is deployment work nothing here
answers.  The high-water file's checksum is unkeyed, so rolling
back supervisor state, burn store and anchor together still
un-commits what they jointly recorded -- the same recorded limit as
the burn store, narrowed, not closed.  Roster-rotation certificates
are not wired into the node, so a rotated roster means a new
deployment state, deliberately.  One job per process and no
scheduler, log rotation or metrics: supervision restarts a
crashed job on the capped policy above, but nothing schedules
the next session or survives the supervisor itself dying -- a
supervisor of the supervisor is the operating system's job, the
restart and watchdog numbers are policy, not measurements, an
explicit stall deadline below the legitimate gaps will kill slow
honest work, a child stuck inside one checkpoint gap shorter than
the deadline (a deadlock the deadlines then end as a declared
failure, say) is the child's own windows' bound, and a same-user
local process that reads the progress token from the child's
environment can forge checkpoints: liveness on one operator's
machine, not a security boundary.  A declared transient failure (a
coordinator unreachable for every pinned epoch) ends the job
rather than being retried on a guess; submitting it again is the
operator's decision.  POSIX only
(``fcntl`` lock).  Pure-Python crypto, not constant-time, not
audited.

Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import secrets
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import attestation_v3  # noqa: E402
import auth_transport as auth  # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import frost  # noqa: E402
import round0_gossip as gossip  # noqa: E402
import round0_gossip_socket as rgs  # noqa: E402
import round0_socket as rs  # noqa: E402
import round0_transport as rt  # noqa: E402
import threshold_policy  # noqa: E402

__all__ = [
    "NodeConfigError", "DeploymentConfig", "GossipConfig",
    "load_config", "config_digest", "NodeSupervisor", "run_node",
    "RestartPolicy", "SupervisionOutcome", "WatchdogPolicy",
]

CONFIG_FORMAT = "satd-round0-deployment"
KEYS_FORMAT = "satd-round0-node-keys"
JOB_FORMAT = "satd-round0-session-job"
_ORACLES = tuple(range(1, 8))
_LOOPBACK = ("127.0.0.1", "::1")
_MAX_FILE = 1 << 20


class NodeConfigError(ValueError):
    """Configuration, keys, job or supervisor state refused; no node."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical(value):
    return json.dumps(value, sort_keys=True,
                      separators=(",", ":")).encode()


def _strict_json(path, what):
    try:
        # Size before a byte is read (measured 2026-12-18: a 32 MiB
        # job was read whole, about 22 ms, only to be refused);
        # the length is re-checked after, for a file that grew.
        if Path(path).stat().st_size > _MAX_FILE:
            raise NodeConfigError(
                f"{what} is larger than {_MAX_FILE} bytes")
        blob = Path(path).read_bytes()
    except NodeConfigError:
        raise
    except OSError as exc:
        raise NodeConfigError(f"unreadable {what}: {exc}") from exc
    if len(blob) > _MAX_FILE:
        raise NodeConfigError(f"{what} is larger than {_MAX_FILE} bytes")

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise NodeConfigError(f"duplicate key {key!r} in {what}")
            out[key] = value
        return out

    def refuse(value):
        raise NodeConfigError(f"{what} carries a float or constant "
                              f"{value!r}; integers only")

    try:
        value = json.loads(blob, object_pairs_hook=no_duplicates,
                           parse_float=refuse, parse_constant=refuse)
    except NodeConfigError:
        raise
    except (ValueError, RecursionError) as exc:
        # RecursionError included, measured 2026-12-31: a file nested
        # 16,000 deep is inside the 1 MiB ceiling and escaped raw.
        raise NodeConfigError(f"malformed {what}: {exc}") from exc
    if not isinstance(value, dict):
        raise NodeConfigError(f"{what} must be a JSON object")
    return value


def _exact(value, fields, what):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise NodeConfigError(
            f"{what} must carry exactly {sorted(fields)}")
    return value


def _hex_bytes(value, length, what):
    if not isinstance(value, str) or len(value) != 2 * length \
            or value != value.lower():
        raise NodeConfigError(f"{what} must be {length} bytes of "
                              "lowercase hex")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise NodeConfigError(f"{what} is not hex") from exc


def config_digest(record):
    """SHA-256 of the canonical configuration: the operator's pin."""
    return hashlib.sha256(
        b"SATD-ROUND0-DEPLOYMENT-v1\x00" + _canonical(record)).hexdigest()


@dataclass(frozen=True)
class GossipConfig:
    """Version 2 peer gossip, all inside the operator's digest."""

    listen: tuple
    peers: dict                 # oracle_id -> (host, port)
    window: float               # seconds, the whole exchange
    quiet: float                # seconds unchanged before early stop
    interval: float             # seconds between inventory rounds


@dataclass(frozen=True)
class DeploymentConfig:
    record: dict
    digest: str
    generation: int
    oracle_id: int
    roster: object              # auth.Roster
    succession: object          # rt.CoordinatorSuccession
    tiers: dict                 # tier -> frost.GroupPublic
    endpoints: tuple            # rs.EpochAddresses per epoch
    paths: dict                 # name -> Path
    policy: object              # rs.SocketPolicy
    identity: object            # auth.Identity, from the key file
    shares: dict                # tier -> frost.Share
    gossip: object = None       # GossipConfig, version 2 only

    @property
    def identity_fingerprint(self):
        """Who everybody is; immutable across generations."""
        record = self.record
        return hashlib.sha256(_canonical({
            name: record[name] for name in
            ("oracle_id", "roster", "succession", "tiers")})).hexdigest()

    @property
    def tier_pubkeys(self):
        return {t: p.group_pubkey for t, p in self.tiers.items()}

    @property
    def identity_pubkeys(self):
        return {i: self.roster.pubkey_for(i) for i in _ORACLES}


def _endpoint(value, what):
    if not isinstance(value, list) or len(value) != 2 \
            or value[0] not in _LOOPBACK \
            or not _is_int(value[1]) or not 1 <= value[1] <= 65535:
        raise NodeConfigError(
            f"{what} must be [loopback host, port]; this node is "
            "labelled local emulation and refuses a live-network "
            "address rather than half-supporting one")
    return (value[0], value[1])


def _load_keys(path, oracle_id, roster, tiers):
    info = os.lstat(path) if path.exists() else None
    if info is None or not stat.S_ISREG(info.st_mode):
        raise NodeConfigError("key file is missing or not a regular file")
    if info.st_mode & 0o077:
        raise NodeConfigError(
            "key file is readable beyond its owner; refusing keys "
            "the machine already shared")
    record = _exact(_strict_json(path, "key file"),
                    {"format", "version", "oracle_id",
                     "identity_secret", "frost_shares"}, "key file")
    if record["format"] != KEYS_FORMAT or record["version"] != 1 \
            or record["oracle_id"] != oracle_id:
        raise NodeConfigError("key file is not this oracle's, version 1")
    try:
        identity = auth.Identity(
            participant_id=oracle_id,
            secret=_hex_bytes(record["identity_secret"], 32,
                              "identity secret"))
    except auth.AuthTransportError as exc:
        raise NodeConfigError(f"identity key refused: {exc}") from exc
    if identity.pubkey != roster.pubkey_for(oracle_id):
        raise NodeConfigError(
            "identity key is not the roster's pinned key for this "
            "oracle; a node that is somebody else does not start")
    raw = _exact(record["frost_shares"], set(tiers), "frost_shares")
    shares = {}
    for tier, public in tiers.items():
        value = int.from_bytes(
            _hex_bytes(raw[tier], 32, f"{tier} share"), "big")
        share = frost.Share(oracle_id, value)
        if not frost.verify_share(share, public.commitments):
            raise NodeConfigError(
                f"{tier} share fails Feldman verification against "
                "the pinned commitments")
        shares[tier] = share
    return identity, shares


def load_config(path, pinned_digest):
    """Validate everything, or raise; no socket exists yet either way."""
    if not isinstance(pinned_digest, str) or len(pinned_digest) != 64:
        raise NodeConfigError("the operator pin must be a SHA-256 hex")
    record = _strict_json(path, "deployment configuration")
    digest = config_digest(record)
    if digest != pinned_digest:
        raise NodeConfigError(
            "configuration digest is not the operator's pin; a "
            "divergent, forged or stale file starts nothing")
    if record.get("format") != CONFIG_FORMAT \
            or record.get("version") not in (1, 2) \
            or isinstance(record.get("version"), bool):
        raise NodeConfigError(
            "not a version 1 or 2 deployment configuration")
    _exact(record, {"format", "version", "generation", "oracle_id",
                    "roster", "succession", "tiers", "endpoints",
                    "paths", "policy"}
           | ({"gossip"} if record["version"] == 2 else set()),
           "configuration")
    generation, oracle_id = record["generation"], record["oracle_id"]
    if not _is_int(generation) or generation < 1:
        raise NodeConfigError("generation must be an integer >= 1")
    if not _is_int(oracle_id) or oracle_id not in _ORACLES:
        raise NodeConfigError("oracle_id must be 1..7")
    try:
        succession = rt.CoordinatorSuccession(record["succession"])
    except (rt.Round0TransportError, TypeError) as exc:
        raise NodeConfigError(f"succession refused: {exc}") from exc
    if not isinstance(record["roster"], dict):
        raise NodeConfigError("roster must be an object")
    pubkeys = {}
    for key, value in record["roster"].items():
        if not key.isdigit() or str(int(key)) != key:
            raise NodeConfigError(f"roster id {key!r} is not canonical")
        pubkeys[int(key)] = _hex_bytes(value, 32, f"roster key {key}")
    if set(pubkeys) != set(_ORACLES) | set(succession.coordinator_ids):
        raise NodeConfigError(
            "roster must pin exactly oracles 1..7 plus the pinned "
            "succession; an extra key is an unmandated identity and "
            "a missing one is a standby nobody pinned")
    try:
        roster = auth.Roster(pubkeys)
    except auth.AuthTransportError as exc:
        raise NodeConfigError(f"roster refused: {exc}") from exc

    raw_tiers = _exact(record["tiers"],
                       set(threshold_policy.V3_TIER_THRESHOLDS), "tiers")
    tiers = {}
    for tier, raw in raw_tiers.items():
        _exact(raw, {"threshold", "participant_ids", "group_pubkey",
                     "commitments", "verification_shares"}, f"tier {tier}")
        if raw["threshold"] != threshold_policy.V3_TIER_THRESHOLDS[tier] \
                or raw["participant_ids"] != list(_ORACLES) \
                or not isinstance(raw["commitments"], list) \
                or not isinstance(raw["verification_shares"], list):
            raise NodeConfigError(
                f"tier {tier} is not the v3 threshold over oracles 1..7")
        try:
            tiers[tier] = frost.GroupPublic(
                threshold=raw["threshold"],
                participant_ids=tuple(raw["participant_ids"]),
                group_pubkey=_hex_bytes(raw["group_pubkey"], 32,
                                        f"{tier} group key"),
                commitments=tuple(
                    _hex_bytes(c, 33, f"{tier} commitment")
                    for c in raw["commitments"]),
                verification_shares=tuple(
                    (pair[0], _hex_bytes(pair[1], 33,
                                         f"{tier} verification share"))
                    for pair in raw["verification_shares"]
                    if isinstance(pair, list) and len(pair) == 2
                    and _is_int(pair[0])))
        except frost.FrostError as exc:
            raise NodeConfigError(f"tier {tier} refused: {exc}") from exc
        if len(tiers[tier].verification_shares) != len(_ORACLES):
            raise NodeConfigError(f"tier {tier} verification shares "
                                  "are malformed")
    try:
        attestation_v3.tier_oracle_set_id_v3(
            {t: p.group_pubkey for t, p in tiers.items()})
    except attestation_v3.AttestationV3Error as exc:
        raise NodeConfigError(f"tier key set refused: {exc}") from exc

    if not isinstance(record["endpoints"], list) \
            or len(record["endpoints"]) != len(succession):
        raise NodeConfigError(
            "one endpoint pair per pinned epoch, no more: there is "
            "no coordinator beyond the succession to address")
    endpoints, seen = [], set()
    for epoch, raw in enumerate(record["endpoints"]):
        _exact(raw, {"round0", "signing"}, f"endpoints[{epoch}]")
        pair = rs.EpochAddresses(
            _endpoint(raw["round0"], f"epoch {epoch} round0"),
            _endpoint(raw["signing"], f"epoch {epoch} signing"))
        for address in (pair.round0, pair.signing):
            if address in seen:
                raise NodeConfigError(
                    f"address {address} serves two roles; phases and "
                    "epochs are not split by hope")
            seen.add(address)
        endpoints.append(pair)

    gossip_config = None
    if record["version"] == 2:
        raw = _exact(record["gossip"],
                     {"listen", "peers", "window_ms", "quiet_ms",
                      "interval_ms"}, "gossip")
        if not isinstance(raw["peers"], dict) or not raw["peers"]:
            raise NodeConfigError(
                "gossip.peers must name at least one oracle; a node "
                "gossipping with nobody is version 1 with decoration")
        peers = {}
        for key, value in raw["peers"].items():
            if not key.isdigit() or str(int(key)) != key \
                    or int(key) not in _ORACLES or int(key) == oracle_id:
                raise NodeConfigError(
                    f"gossip peer {key!r} is not another oracle 1..7; "
                    "coordinators and strangers get no peer channel")
            peers[int(key)] = _endpoint(value, f"gossip peer {key}")
        listen = _endpoint(raw["listen"], "gossip listen")
        for address in (listen, *peers.values()):
            if address in seen:
                raise NodeConfigError(
                    f"address {address} serves two roles; gossip, "
                    "phases and epochs are not split by hope")
            seen.add(address)
        if not all(_is_int(raw[name]) and raw[name] > 0 for name in
                   ("window_ms", "quiet_ms", "interval_ms")):
            raise NodeConfigError(
                "gossip window, quiet and interval must be positive "
                "integer milliseconds")
        if raw["quiet_ms"] > raw["window_ms"] \
                or raw["quiet_ms"] < 4 * raw["interval_ms"] \
                or raw["window_ms"] > rgs.MAX_INVENTORY_ROUNDS \
                * raw["interval_ms"]:
            raise NodeConfigError(
                "gossip numbers refused: quiet inside the window and "
                "spanning four inventory rounds, and the window "
                "inside the honest frame budget "
                "(round0_gossip_socket.py)")
        gossip_config = GossipConfig(
            listen, peers, raw["window_ms"] / 1000,
            raw["quiet_ms"] / 1000, raw["interval_ms"] / 1000)

    raw_paths = _exact(record["paths"],
                       {"burn_store", "burn_anchor", "key_file",
                        "supervisor_state"}, "paths")
    paths = {}
    for name, value in raw_paths.items():
        if not isinstance(value, str) or not Path(value).is_absolute():
            raise NodeConfigError(f"paths.{name} must be absolute; a "
                                  "relative store is a different store "
                                  "per working directory")
        paths[name] = Path(value)
        if paths[name].is_symlink():
            raise NodeConfigError(f"symlink at paths.{name}")
    if len(set(paths.values())) != len(paths):
        raise NodeConfigError("configuration paths must be distinct")

    raw = _exact(record["policy"],
                 {"io_timeout_ms", "phase_deadline_ms", "retry_wait_ms",
                  "max_retransmissions", "max_rejected_frames"}, "policy")
    if not all(_is_int(v) for v in raw.values()):
        raise NodeConfigError("policy numbers must be integers")
    try:
        policy = rs.SocketPolicy(
            io_timeout=raw["io_timeout_ms"] / 1000,
            phase_deadline=raw["phase_deadline_ms"] / 1000,
            retry_wait=raw["retry_wait_ms"] / 1000,
            max_retransmissions=raw["max_retransmissions"],
            max_rejected_frames=raw["max_rejected_frames"])
    except rs.Round0SocketError as exc:
        raise NodeConfigError(f"policy refused: {exc}") from exc

    identity, shares = _load_keys(paths["key_file"], oracle_id,
                                  roster, tiers)
    if paths["burn_store"].exists():
        try:
            burns.EvidenceBurnStore(paths["burn_store"], oracle_id,
                                    anchor_path=paths["burn_anchor"],
                                    create_if_absent=False)
        except burns.BurnStoreError as exc:
            raise NodeConfigError(
                f"burn store refused at startup: {exc}") from exc
    return DeploymentConfig(record, digest, generation, oracle_id,
                            roster, succession, tiers, tuple(endpoints),
                            paths, policy, identity, shares,
                            gossip_config)


# --- supervisor -----------------------------------------------------------------


def _atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, _canonical(value))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


@dataclass(frozen=True)
class RestartPolicy:
    """Capped exponential backoff, a finite number of times.

    Policy numbers, stated so they can be disagreed with: three
    restarts cover a crash, an OOM kill and one bad moment, and a
    node still dying after that is a fault to look at, not a loop
    to feed.  There is no unbounded spelling -- ``max_restarts``
    is a non-negative integer and the backoff is capped -- so a
    crash loop always ends in a declaration.
    """

    max_restarts: int = 3
    initial_backoff: float = 1.0      # seconds before restart 1
    max_backoff: float = 30.0         # seconds, the cap
    multiplier: float = 2.0

    def __post_init__(self):
        if not _is_int(self.max_restarts) or self.max_restarts < 0:
            raise NodeConfigError(
                "max_restarts must be a non-negative integer; an "
                "unbounded restart count is a crash loop by design")
        for name in ("initial_backoff", "max_backoff", "multiplier"):
            value = getattr(self, name)
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                raise NodeConfigError(f"{name} must be finite seconds")
        if self.initial_backoff < 0 \
                or self.max_backoff < self.initial_backoff \
                or self.multiplier < 1:
            raise NodeConfigError(
                "backoff must start non-negative, grow by a "
                "multiplier of at least 1 and cap no lower than it "
                "starts; a shrinking or negative delay is a spin")

    def delay_for(self, restart):
        """Seconds before 1-based ``restart``, capped."""
        return min(float(self.max_backoff),
                   self.initial_backoff
                   * self.multiplier ** (restart - 1))


@dataclass(frozen=True)
class WatchdogPolicy:
    """A live but stuck node, detected by absent progress.

    The child reports progress only from the thread doing the work
    -- gossip rounds, coordinator waits in ``retry_wait`` slices,
    epoch and connection checkpoints -- never from a timer thread,
    so a hung main thread cannot keep beating and reader threads
    still moving cannot beat for it.  ``stall_timeout=None`` (the
    default) derives the deadline from the pinned configuration:
    the longest legitimate gap between checkpoints is one
    handshake (five io timeouts), a coordinator wait plus a frame
    each way, or a gossip interval plus one peer's send, plus 60
    seconds of pure-Python crypto and shared-CPU slack -- 135
    seconds at the default socket policy (io 15, retry 5).  That
    is deliberately slower than a heartbeat purist would like and
    is the price of never killing legitimate slow work on the
    derived numbers; an explicit ``stall_timeout`` is the
    operator's own claim about their machine and can be wrong in
    both directions.  Policy numbers, not measurements.
    """

    stall_timeout: object = None    # seconds, or None to derive
    poll_interval: float = 0.25     # seconds between checks
    kill_grace: float = 5.0         # SIGTERM to SIGKILL, seconds

    def __post_init__(self):
        for name in ("stall_timeout", "poll_interval", "kill_grace"):
            value = getattr(self, name)
            if name == "stall_timeout" and value is None:
                continue
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                raise NodeConfigError(
                    f"{name} must be positive finite seconds"
                    + (" or None" if name == "stall_timeout" else "")
                    + "; a watchdog that never fires, fires at "
                    "once or spins is refused, not offered")
        if self.stall_timeout is not None \
                and self.poll_interval > self.stall_timeout:
            raise NodeConfigError(
                "poll_interval above stall_timeout would detect "
                "every stall late by design")

    def deadline_for(self, config):
        """Seconds without progress that mean stuck, for ``config``."""
        if self.stall_timeout is not None:
            return float(self.stall_timeout)
        policy = config.policy
        gap = max(5 * policy.io_timeout,
                  policy.retry_wait + 2 * policy.io_timeout,
                  (config.gossip.interval + policy.io_timeout)
                  if config.gossip is not None else 0.0)
        return gap + 60.0


@dataclass(frozen=True)
class SupervisionOutcome:
    """How one supervised job ended, and every death on the way.

    ``status`` is ``completed`` (the child's own ok result),
    ``declared_failure`` (its own error result, never restarted),
    ``start_refused`` (re-validation before a spawn refused -- a
    corrupted or lost store, a moved pin), ``crash_loop`` (the
    restart cap spent on deaths with no declaration) or
    ``stopped`` (the operator's intent, not a crash).
    """

    status: str
    attempts: int                 # processes actually spawned
    restarts: int                 # processes spawned after the first
    exit_codes: tuple             # one per spawned process
    delays: tuple                 # backoff actually waited
    pids: tuple
    error: object = None          # the declaration, when there is one
    watchdog_kills: tuple = ()    # one named event per stuck kill



def _read_capped(path):
    """Bytes of a small supervisor file, or None if oversize/unreadable.

    The progress checkpoint and the declared result are both written
    by the child as tiny JSON records, yet they were read whole on
    every poll with no ceiling (measured 2026-12-24: a sparse 64 MiB
    file cost 0.101 s of CPU per _declared_result call, and the
    checkpoint is polled in a loop).  Size is judged by stat before a
    byte is read and re-judged after, for a file that grew, against
    the same _MAX_FILE ceiling _strict_json already declares.
    """
    try:
        if Path(path).stat().st_size > _MAX_FILE:
            return None
        blob = Path(path).read_bytes()
    except (OSError, TypeError, ValueError):
        return None
    return blob if len(blob) <= _MAX_FILE else None


class NodeSupervisor:
    """One node process, started only from a pinned configuration."""

    def __init__(self, config_path, pinned_digest, *, python=None):
        self._config_path = Path(config_path)
        self._pin = pinned_digest
        self._python = python or sys.executable
        self._process = None
        self._log = None
        self._stopping = threading.Event()
        self._config = None           # last validated configuration
        self._progress_path = None
        self._progress_token = None

    @property
    def running(self):
        return self._process is not None and self._process.poll() is None

    @property
    def pid(self):
        return None if self._process is None else self._process.pid

    def _check_high_water(self, config):
        """Old, forked, re-pinned-identity and moved-store refusals.

        Returns the state to record once the store provably exists.
        """
        path = config.paths["supervisor_state"]
        state = {"generation": config.generation,
                 "digest": config.digest,
                 "identity_fingerprint": config.identity_fingerprint,
                 "burn_store": str(config.paths["burn_store"]),
                 "burn_anchor": str(config.paths["burn_anchor"]),
                 "started": True}
        if not path.exists():
            return state
        old = _strict_json(path, "supervisor state")
        body = {k: v for k, v in old.items() if k != "sha256"}
        if set(old) != set(state) | {"sha256"} or old["sha256"] != \
                hashlib.sha256(_canonical(body)).hexdigest():
            raise NodeConfigError(
                "supervisor state does not checksum; a node whose "
                "high-water mark cannot be proved does not start")
        if config.generation < old["generation"]:
            raise NodeConfigError(
                f"configuration generation {config.generation} is "
                f"below the high-water {old['generation']}; an old "
                "configuration does not come back, even re-pinned")
        if config.generation == old["generation"] \
                and config.digest != old["digest"]:
            raise NodeConfigError(
                "same generation, different configuration: a fork, "
                "not a state to silently pick between")
        if config.identity_fingerprint != old["identity_fingerprint"]:
            raise NodeConfigError(
                "the identity part changed across generations; a "
                "generation may move endpoints, never re-pin who "
                "anybody is -- rotation is certificates, not a file")
        for name in ("burn_store", "burn_anchor"):
            if str(config.paths[name]) != old[name]:
                raise NodeConfigError(
                    f"{name} moved across generations; a fresh store "
                    "is a signer that forgot every burn")
            if old["started"] and not config.paths[name].exists():
                raise NodeConfigError(
                    f"{name} is missing after this node already "
                    "started; a lost store must not silently un-burn "
                    "a signer")
        return state

    def start(self, job_path, result_path, *, log_path=None):
        """Validate, record the high-water mark, then spawn.  Or raise."""
        if self.running:
            raise NodeConfigError(
                "a node is already running; a second live copy of "
                "one oracle is refused, not raced")
        config = load_config(self._config_path, self._pin)
        state = self._check_high_water(config)
        # The store (and its anchor) exists before "started" is
        # recorded, so the missing-store refusal can never be
        # manufactured by a spawn that failed first.
        burns.EvidenceBurnStore(config.paths["burn_store"],
                                config.oracle_id,
                                anchor_path=config.paths["burn_anchor"])
        state["sha256"] = hashlib.sha256(_canonical(state)).hexdigest()
        _atomic_json(config.paths["supervisor_state"], state)
        Path(result_path).unlink(missing_ok=True)
        self._config = config
        # One progress file and one token per spawn: a previous
        # life's last checkpoint, or any file not carrying this
        # spawn's token and pid, is not this child's progress.
        self._progress_path = Path(str(result_path) + ".progress")
        self._progress_path.unlink(missing_ok=True)
        self._progress_token = secrets.token_hex(16)
        if hasattr(self._log, "close"):
            self._log.close()
        self._log = open(log_path, "ab") if log_path else subprocess.DEVNULL
        self._stopping.clear()
        self._process = subprocess.Popen(
            [self._python, str(Path(__file__).resolve()),
             "--config", str(self._config_path), "--pin", self._pin,
             "--job", str(job_path), "--result", str(result_path),
             "--progress", str(self._progress_path)],
            stdout=self._log, stderr=self._log,
            env={**os.environ,
                 "SATD_NODE_PROGRESS_TOKEN": self._progress_token})
        return self._process.pid

    def wait(self, timeout=None):
        if self._process is None:
            raise NodeConfigError("no node was started")
        code = self._process.wait(timeout=timeout)
        if hasattr(self._log, "close"):
            self._log.close()
            self._log = None
        return code

    def stop(self, timeout=10.0):
        # Intent, recorded before the signal: a supervised loop
        # must not read the operator's terminate as a crash to
        # heal, and a stop landing mid-backoff wakes the wait.
        self._stopping.set()
        if self.running:
            self._process.terminate()
            try:
                self._process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
        return None if self._process is None else self._process.returncode

    def kill(self):
        """SIGKILL: the crash case, no cleanup handler runs.

        Deliberately not ``stop``: under supervision this death is
        restarted, which is the point of simulating it.
        """
        if self.running:
            self._process.kill()
        return self._process.wait() if self._process else None

    def restart(self, job_path, result_path, *, log_path=None):
        self.stop()
        return self.start(job_path, result_path, log_path=log_path)

    def _progress_seen(self, last_sequence):
        """(sequence, stage) of a newer checkpoint, or None.

        Absent, malformed, a previous life's token, another pid, a
        sequence that did not advance: all "no progress".  No child
        clock is read at all -- the supervisor's monotonic clock and
        an advancing sequence are the whole signal, so a skewed or
        forged timestamp buys nothing.  (A same-user local process
        that reads the token from the child's environment can still
        forge checkpoints; this is liveness on one operator's
        machine, not a security boundary, and is named as such.)
        """
        blob = _read_capped(self._progress_path)
        if blob is None:
            return None
        try:
            value = json.loads(blob)
        except (ValueError, RecursionError):
            # RecursionError included, measured 2026-12-31: deeply
            # nested progress is "no progress", not a crash.
            return None
        if not isinstance(value, dict) \
                or value.get("token") != self._progress_token \
                or value.get("pid") != self.pid \
                or not _is_int(value.get("sequence")) \
                or value["sequence"] <= last_sequence \
                or not isinstance(value.get("stage"), str):
            return None
        return value["sequence"], value["stage"]

    def _wait_watched(self, result_path, watchdog):
        """Reap the child; kill it first if it is live but stuck.

        Returns (exit code, watchdog event or None).  A stuck child
        gets SIGTERM, the grace, then SIGKILL -- a process that
        ignores or never reaches its handlers does not keep the
        identity.  A child that declared a result but then hangs
        on the way out is killed after the same grace, and the
        declaration still wins in the caller, exactly as a signal
        landing after the atomic result always did.
        """
        stall = watchdog.deadline_for(self._config)
        sequence, stage = 0, "spawned"
        last_progress = time.monotonic()
        declared_since = None
        while self._process.poll() is None:
            now = time.monotonic()
            seen = self._progress_seen(sequence)
            if seen is not None:
                sequence, stage = seen
                last_progress = now
            if _declared_result(result_path) is not None:
                declared_since = declared_since or now
                if now - declared_since > watchdog.kill_grace:
                    self._process.kill()
                    return self.wait(), (
                        f"declared a result at {stage!r} but did "
                        f"not exit within {watchdog.kill_grace}s; "
                        "killed, the declaration standing")
            elif now - last_progress > stall \
                    and not self._stopping.is_set():
                self._process.terminate()
                try:
                    code = self._process.wait(
                        timeout=watchdog.kill_grace)
                except subprocess.TimeoutExpired:
                    self._process.kill()
                    code = self._process.wait()
                if hasattr(self._log, "close"):
                    self._log.close()
                    self._log = None
                return code, (
                    f"live but stuck: no progress past checkpoint "
                    f"{sequence} ({stage!r}) for over {stall}s; "
                    "terminated, then killed if it would not go")
            time.sleep(watchdog.poll_interval)
        return self.wait(), None

    def run_supervised(self, job_path, result_path, *, log_path=None,
                       policy=RestartPolicy(), sleep=None,
                       watchdog=WatchdogPolicy()):
        """One job, restarted on crash alone, or a named ending.

        The classification is the child's own atomic result file,
        never an exit-code guess: a result in hand is the ending
        it declares, ok or error, even if a signal landed after
        it was written -- re-running a finished session could only
        meet its own burns -- and no result is a crash, whatever
        the code (signal, OOM, fatal exit), because every outcome
        the child can declare writes one.  ``sleep`` is injectable
        so backoff is checked without waiting it out; the default
        wait wakes at once on an operator ``stop``.
        """
        if not isinstance(policy, RestartPolicy) \
                or sleep is not None and not callable(sleep) \
                or watchdog is not None \
                and not isinstance(watchdog, WatchdogPolicy):
            raise NodeConfigError(
                "policy must be a RestartPolicy, sleep callable "
                "or None and watchdog a WatchdogPolicy or None "
                "(None being the operator's explicit choice to run "
                "unwatched); supervision on an unexamined shape is "
                "refused, not improvised")
        if self.running:
            raise NodeConfigError(
                "a node is already running; supervision owns the "
                "process it starts, not one started around it")
        wait = sleep or self._stopping.wait
        codes, delays, pids, kills = [], [], [], []

        def outcome(status, error=None):
            return SupervisionOutcome(
                status, len(pids), max(0, len(pids) - 1),
                tuple(codes),
                tuple(delays), tuple(pids), error, tuple(kills))

        while True:
            try:
                # A full start every time: pins, high-water mark
                # and the burn store re-validated before any
                # socket, so corruption or loss between crash and
                # restart refuses here instead of starting clean.
                pids.append(self.start(job_path, result_path,
                                       log_path=log_path))
            except NodeConfigError as exc:
                return outcome("start_refused", str(exc))
            if watchdog is None:
                codes.append(self.wait())
            else:
                code, event = self._wait_watched(result_path, watchdog)
                codes.append(code)      # reaped before any restart
                if event is not None:
                    kills.append(event)
            declared = _declared_result(result_path)
            if declared is not None:
                if declared["ok"]:
                    return outcome("completed")
                error = declared.get("error")
                return outcome("declared_failure",
                               error if isinstance(error, str)
                               else "the node declared a failure "
                                    "with no readable reason")
            if self._stopping.is_set():
                return outcome("stopped")
            if len(delays) >= policy.max_restarts:
                return outcome(
                    "crash_loop",
                    f"the node died without declaring an outcome "
                    f"{len(codes)} time(s) (exit codes "
                    f"{tuple(codes)}) and the restart cap of "
                    f"{policy.max_restarts} is spent; it is not "
                    "restarted again -- a fault to look at, not a "
                    "loop to feed"
                    + (f"; watchdog: {list(kills)}" if kills else ""))
            delays.append(policy.delay_for(len(delays) + 1))
            wait(delays[-1])
            if self._stopping.is_set():
                return outcome("stopped")


def _declared_result(path):
    """The child's atomic result, or None for anything else.

    Absent, unreadable, malformed or not the child's shape are all
    "nothing was declared": ``start`` unlinked any stale file, and
    the atomic write means a real declaration is whole or absent.
    """
    blob = _read_capped(path)
    if blob is None:
        return None
    try:
        value = json.loads(blob)
    except (ValueError, RecursionError):
        return None
    if isinstance(value, dict) and isinstance(value.get("ok"), bool):
        return value
    return None


# --- the node process -----------------------------------------------------------


def _load_job(path, config):
    record = _exact(_strict_json(path, "session job"),
                    {"format", "version", "tier", "vault_id",
                     "attestation_type", "twap_start", "twap_end",
                     "closes_cents", "sources", "breaker_active",
                     "now"}, "session job")
    if record["format"] != JOB_FORMAT or record["version"] != 1 \
            or record["tier"] not in config.tiers \
            or not isinstance(record["breaker_active"], bool) \
            or not _is_int(record["now"]) \
            or not isinstance(record["closes_cents"], dict) \
            or not isinstance(record["sources"], list) \
            or not all(isinstance(s, str) for s in record["sources"]):
        raise NodeConfigError("session job is malformed")
    closes = {}
    for key, value in record["closes_cents"].items():
        if not key.isdigit() or not _is_int(value):
            raise NodeConfigError("closes must map timestamps to cents")
        closes[int(key)] = value
    # Session pins come from the configuration, never the job.
    session = rt.Round0Session(
        tier=record["tier"], tier_pubkeys=config.tier_pubkeys,
        vault_id=record["vault_id"],
        attestation_type=record["attestation_type"],
        twap_start=record["twap_start"], twap_end=record["twap_end"],
        identity_pubkeys=config.identity_pubkeys)
    return session, closes, record


class _Progress:
    """The child's checkpoints: atomic, sequenced, throttled.

    Called only from the thread doing the work.  At most one
    fsynced write per 0.25 seconds unless the stage changed, so a
    fast gossip interval cannot turn liveness into disk load; a
    write that fails is dropped rather than ending a session --
    the watchdog then judges a node that cannot write beside its
    own result file, which is a fault either way.  No timestamp:
    the supervisor trusts only its own monotonic clock.
    """

    def __init__(self, path, token):
        self._path, self._token = Path(path), token
        self._sequence, self._stage, self._written = 0, None, 0.0

    def __call__(self, stage):
        now = time.monotonic()
        if stage == self._stage and now - self._written < 0.25:
            return
        self._sequence += 1
        self._stage, self._written = stage, now
        try:
            _atomic_json(self._path,
                         {"token": self._token, "pid": os.getpid(),
                          "sequence": self._sequence, "stage": stage})
        except OSError:
            pass


def _run_gossip(config, session, oracle, closes, sources,
                progress=None):
    """One version 2 window; judge only a complete set (see header).

    Returns the outcome.  A complete set with no coherent quorum
    raises out of ``judge_proposal_set`` and the session ends: this
    node holds every pinned proposal, so a coordinator subset could
    only be a shopped one.  An incomplete window returns with
    nothing burned.
    """
    pinned = config.gossip
    if oracle.proposal is None:
        oracle.sign_proposal(closes, sources)
    # A restart re-serves everything durable -- its own records and
    # every proposal and acceptance verified from peers -- so a set
    # complete but never quiet in the last run is in this run's
    # first inventory, burned acceptance included.
    node = gossip.node_for_oracle(session, config.identity,
                                  config.roster, oracle,
                                  succession=config.succession)

    def judge(store):
        if oracle.acceptance is None:
            oracle.judge_proposal_set(list(store.proposals))
        store.add_acceptance(oracle.acceptance)

    def quorum_in_hand(store):
        burned = oracle.consensus
        return burned is not None and len(store.acceptors_of(
            burned.evidence_root, burned.price_usd_cents)) \
            >= session.threshold

    driver = rgs.SocketGossipNode(
        node, pinned.listen, config.policy,
        interval=pinned.interval, quiet=pinned.quiet, judge=judge,
        acceptance_target=quorum_in_hand, oracle=oracle,
        progress=progress)
    outcome = driver.run(pinned.peers, pinned.window)
    # No backstop call: the driver holds the oracle itself, made
    # the seeded store durable before binding and every change as
    # it landed, and a write failure would have ended the window
    # above.  The offer is later judged against the union, so a
    # coordinator hiding a double acceptance or suppressing records
    # this node holds edits nothing.
    print(f"gossip: complete={outcome.complete} "
          f"missing={list(outcome.missing)} "
          f"connected={list(outcome.connected)} "
          f"banned={list(outcome.banned)} "
          f"equivocators="
          f"{[p.oracle_id for p in node.equivocation_proofs()]} "
          f"judged={outcome.judged} "
          f"acceptances={list(outcome.acceptance_oracle_ids)} "
          f"double={list(node.double_acceptance_oracle_ids())} "
          f"errors={list(outcome.errors)}", file=sys.stderr)
    if outcome.complete and oracle.acceptance is None:
        # Complete but never quiet inside the window: judged and
        # burned exactly as before, but this acceptance reached no
        # peer in this run -- the coordinator path collects it, the
        # log above says judged=False rather than hiding that, and
        # the durable store puts set and acceptance in the first
        # inventory of the next run instead of losing both.
        oracle.judge_proposal_set(list(node.proposals))
    return outcome


def run_node(config_path, pinned_digest, job_path, progress=None):
    """One session, in this process; the verified attestation."""
    beat = progress or (lambda stage: None)
    beat("validating")
    config = load_config(config_path, pinned_digest)
    store = config.paths["burn_store"]
    lock_path = store.with_name(store.name + ".node.lock")
    if lock_path.is_symlink():
        raise NodeConfigError("symlink at the node lock path")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise NodeConfigError(
            "another live copy of this node holds the lock; this "
            "copy exits before any socket") from exc
    try:
        session, closes, job = _load_job(job_path, config)
        oracle = rt.Round0Oracle(
            session, config.identity, config.roster,
            burns.EvidenceBurnStore(
                store, config.oracle_id,
                anchor_path=config.paths["burn_anchor"],
                create_if_absent=False),
            succession=config.succession)
        beat("locked")
        if config.gossip is not None:
            _run_gossip(config, session, oracle, closes,
                        job["sources"], progress=progress)
        beat("coordinator")
        public = config.tiers[session.tier]
        return rs.ReplacingRound0Oracle(
            oracle, config.identity, config.roster, config.policy,
            progress=progress).run(
                config.endpoints, closes_cents=closes,
                sources=job["sources"],
                breaker_active=job["breaker_active"], now=job["now"],
                public=public,
                signer=frost.Signer(public,
                                    config.shares[session.tier]))
    finally:
        os.close(fd)        # the kernel drops the lock; no stale state


def main(argv):
    try:
        args = dict(zip(argv[::2], argv[1::2], strict=True))
    except ValueError:
        args = {}   # odd-length argv: usage error below, not a crash
    if set(args) not in ({"--config", "--pin", "--job", "--result"},
                         {"--config", "--pin", "--job", "--result",
                          "--progress"}):
        print("usage: round0_node.py --config P --pin HEX "
              "--job P --result P [--progress P]", file=sys.stderr)
        return 64
    progress = _Progress(args["--progress"],
                         os.environ.get("SATD_NODE_PROGRESS_TOKEN", "")) \
        if "--progress" in args else None
    try:
        attestation = run_node(args["--config"], args["--pin"],
                               args["--job"], progress=progress)
    except Exception as exc:            # noqa: BLE001 - the result file
        _atomic_json(args["--result"],
                     {"ok": False,
                      "error": f"{type(exc).__name__}: {exc}"})
        return 2
    _atomic_json(args["--result"], {"ok": True,
                                    "attestation": attestation})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

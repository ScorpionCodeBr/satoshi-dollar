"""The window agreement driven over real TCP, one slot end to end.

``window_agreement_transport.py`` wired the agreement to the
authenticated channels and named what was still not built: "a socket
driver for the agreement window (listen/dial cadence, deadlines,
bans), and wiring into ``scheduled_node.run_slot``".  This is that
driver, in the shape ``round0_gossip_socket.py`` measured first, and
:func:`agreement_runner_from_config` is the callable
``ScheduledNode(agreement=...)`` runs before building its job.  No
new wire, no new trust, no parallel protocol: the same mutually
authenticated sequenced channels, the same whole-store records
frames, the same verified store; an address is routing, never
identity, and sender identity is the handshake-derived peer id.

One slot, two declared deadlines:

- **Observation phase.**  Listen, dial the configured higher peers
  (the lower id dials, so honest nodes never race duplicate
  channels), accept configured pinned peers only, and push the whole
  verified store on connect and on every change.  The node decides
  when every oracle's observation is in hand and the store has been
  quiet for ``quiet`` seconds, or at the observation deadline,
  whichever comes first.  Deciding earlier on a merely sufficient
  set is refused as a design: nodes whose quiet clocks differ would
  decide different sets, and the boundary split would return as a
  timing split.  A ``no_observation_quorum`` refusal at the deadline
  is retried on store change until the slot ends (records can still
  land; safety is the single burned acceptance and quorum
  intersection, not the clock); every other refusal is final, and
  the node keeps relaying until the slot ends, because peers may
  still need its store.
- **Acceptance phase.**  The acceptance was burned durably before it
  entered the store (``window_agreement`` owns that rule); the same
  connections carry it.  The slot ends early only with a quorum
  certificate in hand *and* a quiet store -- a node that exits the
  instant it is satisfied cuts the relay path its neighbours'
  acceptances were travelling -- or at the slot deadline.  No
  certificate is a named refusal, never a fallback window.

Hostile and absent peers cost bounded work, measured in the tests:

- caps before work: an agreement frame is at most the 32 KiB wire
  plus channel overhead, and a handshake flight a few hundred
  bytes, so both are refused from the length prefix at those caps
  (``socket_transport.read_framed(max_frame_bytes=...)``; before
  this driver the framing would buffer its ~1 MiB wire maximum for
  a protocol whose frames are kilobytes).  An oversized prefix from
  an authenticated peer bans it for the slot: no honest frame can
  carry it.
- junk, replay and tampering die at the channel and spend the
  per-peer slot budgets the transport already owns; exhaustion
  bans (no redial, no inbound handshake) and counters survive
  reconnection.  A plain socket loss is not a ban: the dialler
  redials, counters intact.
- a slow peer is bounded by ``io_timeout`` per framed read, write
  and handshake flight; a stalled mid-frame read drops that
  connection, not the slot.  Reads wait in ``select``; inbound
  handshake attempts and concurrently pending handshakes are
  capped, so a connection flood is refused work, not threads; the
  recorded-error list is capped too.  An unpinned key never
  completes a handshake, and a pinned oracle this node did not
  configure is refused before the response flight.
- an absent peer costs refused connections at the dial interval;
  the deadlines, not the peer, end the slot.

The outcome is durable and observable: one JSON result per slot,
published without overwriting (hard link) and fsynced before the
driver returns -- status, named reason, the decision fields, the
certificate ids, the verified records themselves (so anyone can
re-verify without trusting this file), who connected, who was
banned, the errors, and measured wall and attributed CPU seconds.
A result already on disk refuses a second run of the slot: one slot,
one outcome, and a crash before the result leaves the burn store,
not this file, as the guard on the acceptance.

Honest limits, labelled exactly.  Loopback TCP on one machine is
emulation, not a live oracle network: no NAT, DNS, wide-area
latency or loss, no independent machines or clocks, no operators,
and the deadline, quiet and cap numbers are policy.  The 60-second
stress budget is *not* proven by this driver: the tests measure the
agreement slot's own wall and per-node CPU on loopback with
pure-Python BIP340, and fetch, wide-area rounds and Round 0 are
outside that number (``WINDOW_AGREEMENT.md`` states what each
measurement covers).  Split views that never converge inside the
deadlines, dispersion outside the boundary band and a missing
certificate are silence; the next slot is the retry.  The scheduled
runner reuses the pinned deployment config's gossip addresses
sequentially -- agreement first, gossip after, same peers -- and
fetches the checked series once to observe; the job build fetches
again, window fixed, revised closes Round 0's to judge.  Identity
provisioning, unkeyed local files and non-constant-time pure-Python
crypto are inherited.  Signet/test design only: no mainnet, no real
funds, no token.
"""

from __future__ import annotations

import json
import math
import os
import select
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import slot_deadlines  # noqa: E402
import socket_transport as st  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement as wa  # noqa: E402
import window_agreement_transport as wat  # noqa: E402

__all__ = [
    "AgreementSocketError", "AgreementSlotOutcome",
    "WindowAgreementSocketDriver", "agreement_runner_from_config",
    "MAX_FRAME_BYTES", "MAX_HANDSHAKE_BYTES",
    "MAX_HANDSHAKE_ATTEMPTS", "MAX_PENDING_HANDSHAKES",
    "MAX_RECORDED_ERRORS", "RESULT_FORMAT",
]

RESULT_FORMAT = "satd-window-agreement-slot"
#: 32 KiB records wire + 49 bytes measured channel overhead, rounded.
MAX_FRAME_BYTES = wat.MAX_WIRE_BYTES + 128
#: Measured flights are 103..207 bytes; this is generous, not flood.
MAX_HANDSHAKE_BYTES = 1024
# Flood policy for one slot, stated as policy (the gossip numbers,
# tightened where a slot is shorter than a gossip window).
MAX_HANDSHAKE_ATTEMPTS = 64
MAX_PENDING_HANDSHAKES = 8
MAX_RECORDED_ERRORS = 128
_ORACLES = tuple(range(1, tp.ORACLE_COUNT + 1))


class AgreementSocketError(RuntimeError):
    """The driver was misconfigured or the slot already ran."""


@dataclass(frozen=True)
class AgreementSlotOutcome:
    """What one slot established, and what it did not."""

    status: str                  # "agreed" or "refused"
    reason: object               # named refusal, or None
    decision: object             # WindowDecision or None
    certificate: tuple           # accepting oracle ids, or ()
    connected: tuple
    banned: tuple
    errors: tuple
    frames_sent: int
    handshake_attempts: int
    wall_seconds: float
    cpu_seconds: float           # this node's attributed crypto/work
    result_path: object


class WindowAgreementSocketDriver:
    """One ``WindowAgreementNode`` served and dialled for one slot.

    The node must already hold its own observation.  The listener
    binds at construction, so ``address`` is concrete (port 0
    included) before peers are configured; ``run`` takes the
    configured peer addresses and the two phase durations, once.
    """

    def __init__(self, node, listen_address, *, result_path,
                 io_timeout=10.0, interval=0.1, quiet=2.0):
        for name, value in (("io_timeout", io_timeout),
                            ("interval", interval), ("quiet", quiet)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) or value <= 0:
                raise AgreementSocketError(
                    f"{name} must be positive seconds")
        if not any(r["oracle_id"] == node.oracle_id
                   for r in node.records("observations")):
            raise AgreementSocketError(
                "the node holds no observation of its own; a slot "
                "driven before observing would relay everyone "
                "else's market and decide on it")
        self._result_path = Path(result_path)
        if self._result_path.exists():
            raise AgreementSocketError(
                f"a slot result already exists at {self._result_path};"
                " one slot, one outcome -- a second run is refused, "
                "not merged")
        self.node = node
        self._io = float(io_timeout)
        self._interval = float(interval)
        self._quiet = float(quiet)
        self._listener = st.listen(listen_address, timeout=self._io)
        self._lock = threading.RLock()
        self._conns = {}             # peer -> (raw socket, connection)
        self._peers = {}
        self._connected = set()
        self._banned = set()
        self._errors = []
        self._attempts = 0
        self._cap_recorded = False
        self._pending = threading.Semaphore(MAX_PENDING_HANDSHAKES)
        self._stop = threading.Event()
        self._ran = False
        self._version = 0            # store changes, for push/quiet
        self._sent_version = {}
        self._last_change = time.monotonic()
        self._frames_sent = 0
        self._cpu = 0.0
        self._pending_reason = None
        self._network_end = None    # set by run; pushes end with it

    @property
    def address(self):
        return self._listener.address

    @contextmanager
    def _timed(self):
        """Attribute this thread's CPU to the node (lock held)."""
        started = time.thread_time()
        try:
            yield
        finally:
            self._cpu += time.thread_time() - started

    def _record(self, what):
        with self._lock:
            if len(self._errors) < MAX_RECORDED_ERRORS:
                self._errors.append(what)

    def _changed(self):
        self._version += 1
        self._last_change = time.monotonic()

    def _drop(self, peer_id, why, *, ban=False):
        entry = self._conns.pop(peer_id, None)
        self._sent_version.pop(peer_id, None)
        self.node.drop_peer(peer_id)
        if ban:
            self._banned.add(peer_id)
        if len(self._errors) < MAX_RECORDED_ERRORS:
            self._errors.append(f"oracle {peer_id}: {why}")
        if entry is not None:
            entry[1].close()

    def _push(self, peer_id):
        """The whole store, if this peer has not seen this version."""
        entry = self._conns.get(peer_id)
        if entry is None \
                or self._sent_version.get(peer_id) == self._version:
            return
        if self._network_end is not None \
                and time.monotonic() >= self._network_end:
            return    # the slot's network half is over; see run
        try:
            with self._timed():
                frame = self.node.records_frame(peer_id)
            if self._network_end is None:
                entry[1].send_frame(frame)
            else:
                # One slow peer holds the lock for an I/O timeout at
                # most, and never past the slot end: six pushes at a
                # full timeout each, begun near the end, used to be
                # an uncharged term after it.
                entry[1].send_frame_before(frame, min(
                    time.monotonic() + self._io, self._network_end))
        except Exception as exc:  # noqa: BLE001 - a lost peer, named
            self._drop(peer_id, f"send failed: {type(exc).__name__}: "
                                f"{exc}")
            return
        self._sent_version[peer_id] = self._version
        self._frames_sent += 1

    def _admit(self, sock, channel):
        peer = channel.peer_id
        with self._lock:
            if peer in self._banned or peer in self._conns \
                    or self._stop.is_set():
                self.node.drop_peer(peer)
                sock.close()
                return False
            conn = st.SocketConnection(sock, channel, timeout=self._io)
            self._conns[peer] = (sock, conn)
            self._connected.add(peer)
            self._push(peer)         # a late peer converges at once
        threading.Thread(target=self._reader, args=(peer, sock, conn),
                         daemon=True).start()
        return True

    # --- handshakes ----------------------------------------------------

    def _dial(self, peer_id, address):
        while not self._stop.is_set():
            with self._lock:
                if peer_id in self._banned:
                    return
                busy = peer_id in self._conns
            if busy:
                self._stop.wait(self._interval)
                continue
            try:
                # Socket first: an absent peer costs a refused
                # connection, not pure-Python handshake crypto.
                sock = st.connect_socket(address, timeout=self._io)
                try:
                    with self._lock, self._timed():
                        pending, hello = self.node.begin_handshake(peer_id)
                    st.write_framed(sock, hello, timeout=self._io)
                    response = st.read_framed(
                        sock, timeout=self._io,
                        max_frame_bytes=MAX_HANDSHAKE_BYTES)
                    with self._lock, self._timed():
                        confirm = self.node.accept_response(pending,
                                                            response)
                    st.write_framed(sock, confirm, timeout=self._io)
                    finished = st.read_framed(
                        sock, timeout=self._io,
                        max_frame_bytes=MAX_HANDSHAKE_BYTES)
                    with self._lock, self._timed():
                        channel = self.node.accept_finished(pending,
                                                            finished)
                except BaseException:
                    sock.close()
                    raise
            except Exception as exc:  # noqa: BLE001 - retried in-window
                if "failed" not in str(exc):
                    self._record(f"dial oracle {peer_id}: "
                                 f"{type(exc).__name__}: {exc}")
                self._stop.wait(max(self._interval, 0.25))
                continue
            self._admit(sock, channel)

    def _accept_one(self, sock):
        try:
            hello = st.read_framed(sock, timeout=self._io,
                                   max_frame_bytes=MAX_HANDSHAKE_BYTES)
            with self._lock, self._timed():
                pending, response = self.node.accept_hello(hello)
                peer = pending.peer_id
                refused = peer not in self._peers or peer in self._banned
            if refused:
                self._record(f"inbound oracle {peer} is not a "
                             "configured, unbanned peer; refused "
                             "before the response flight")
                sock.close()
                return
            st.write_framed(sock, response, timeout=self._io)
            confirm = st.read_framed(sock, timeout=self._io,
                                     max_frame_bytes=MAX_HANDSHAKE_BYTES)
            with self._lock, self._timed():
                channel, finished = self.node.finish_handshake(pending,
                                                               confirm)
            st.write_framed(sock, finished, timeout=self._io)
        except Exception as exc:  # noqa: BLE001 - recorded, slot goes on
            self._record(f"inbound handshake: {type(exc).__name__}: {exc}")
            sock.close()
            return
        finally:
            self._pending.release()
        self._admit(sock, channel)

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                sock = self._listener.accept_socket(timeout=0.2)
            except st.SocketTransportError:
                continue
            with self._lock:
                self._attempts += 1
                over = self._attempts > MAX_HANDSHAKE_ATTEMPTS
            if over or not self._pending.acquire(blocking=False):
                if not self._cap_recorded:
                    self._cap_recorded = True
                    self._record("inbound connections refused: "
                                 "handshake attempt or pending cap "
                                 "for this slot")
                sock.close()
                continue
            threading.Thread(target=self._accept_one, args=(sock,),
                             daemon=True).start()

    def _reader(self, peer_id, sock, conn):
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([sock], [], [], 0.1)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                frame = conn.receive_frame(max_frame_bytes=MAX_FRAME_BYTES)
            except Exception as exc:  # noqa: BLE001 - loss or hostility
                with self._lock:
                    if self._conns.get(peer_id, (None, None))[1] is conn:
                        # An oversized prefix cannot be an honest
                        # frame; a stall, EOF or truncation can be a
                        # dead peer, which may reconnect.
                        self._drop(peer_id, f"socket: {exc}",
                                   ban="body not read" in str(exc))
                return
            with self._lock:
                if self._conns.get(peer_id, (None, None))[1] is not conn:
                    return
            # Not under the lock: handle_frame takes it only to
            # receive, classify and commit, never across a signature
            # verification, so one hostile frame (28 forged records,
            # about 4.2 CPU seconds measured) cannot hold the driver
            # lock for its own CPU or delay the slot's return.
            started = time.thread_time()
            try:
                changed = self.node.handle_frame(peer_id, frame,
                                                 lock=self._lock)
                refusal = None
            except wat.WindowTransportError as exc:
                changed, refusal = exc.store_changed, exc
            with self._lock:
                self._cpu += time.thread_time() - started
                if changed:
                    self._changed()   # even from a dropped sender
                if refusal is not None:
                    if peer_id not in self.node.peers:
                        self._drop(peer_id, f"budget: {refusal}",
                                   ban=True)
                        return
                    self._record(f"oracle {peer_id}: refused frame: "
                                 f"{refusal.reason}")

    # --- the slot ------------------------------------------------------

    def run(self, peer_addresses, *, observation_seconds,
            acceptance_seconds,
            judgment_seconds=(slot_deadlines
                              .AGREEMENT_JUDGMENT_ALLOWANCE_SECONDS)):
        if self._ran:
            raise AgreementSocketError(
                "this driver already ran its slot; budgets and bans "
                "are not reset by running again")
        self._ran = True
        for name, value in (("observation_seconds", observation_seconds),
                            ("acceptance_seconds", acceptance_seconds),
                            ("judgment_seconds", judgment_seconds)):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                raise AgreementSocketError(
                    f"{name} must be positive seconds")
        peers = dict(peer_addresses)
        for peer in peers:
            if isinstance(peer, bool) or not isinstance(peer, int) \
                    or peer not in _ORACLES or peer == self.node.oracle_id:
                raise AgreementSocketError(
                    f"configured peer {peer!r} is not another oracle "
                    "1..7; coordinators and strangers are not peers")
        self._peers = peers
        started = time.monotonic()
        decide_at = started + observation_seconds
        slot_end = decide_at + acceptance_seconds
        # The network half ends at slot_end and the judgment has the
        # allowance the budget charges for it (slot_deadlines.py):
        # before, the loop checked the clock after deciding and
        # certifying, so a judgment -- or six slow pushes -- begun
        # at the end ran past the half by its whole length.
        judgment_end = slot_end + judgment_seconds
        self._network_end = slot_end
        self._last_change = started
        threading.Thread(target=self._accept_loop, daemon=True).start()
        for peer, address in sorted(peers.items()):
            if peer > self.node.oracle_id:
                threading.Thread(target=self._dial, args=(peer, address),
                                 daemon=True).start()
        state = {"decision": None, "certificate": None, "reason": None,
                 "tried": -1, "certified": -1}

        def judge(now, *, final=False):
            """One decide/certificate pass; lock held by the caller."""
            quiet = now - self._last_change >= self._quiet
            observed = {r["oracle_id"] for r in
                        self.node.records("observations")}
            if state["decision"] is None and state["reason"] is None \
                    and (final or now >= decide_at
                         or observed == set(_ORACLES) and quiet) \
                    and self._version != state["tried"]:
                state["tried"] = self._version
                try:
                    with self._timed():
                        state["decision"] = self.node.decide_and_accept()
                    self._changed()   # the acceptance travels
                except wa.AgreementRefusal as exc:
                    if exc.reason != "no_observation_quorum" or final:
                        state["reason"] = exc.reason
                    else:
                        # Retried on change until the slot ends; kept
                        # as the reason if it does.
                        self._pending_reason = exc.reason
            if state["decision"] is not None \
                    and not state["certificate"] \
                    and self._version != state["certified"]:
                state["certified"] = self._version
                try:
                    with self._timed():
                        state["certificate"] = self.node.certificate()
                except wa.AgreementRefusal as exc:
                    self._pending_reason = exc.reason

        settled = False
        try:
            while time.monotonic() < slot_end:
                now = time.monotonic()
                with self._lock:
                    for peer in sorted(self._conns):
                        self._push(peer)
                    judge(now)
                    settled = bool(state["certificate"]) and \
                        time.monotonic() - self._last_change >= self._quiet
                if settled:
                    break
                self._stop.wait(min(self._interval, max(
                    0.0, slot_end - time.monotonic())))
        finally:
            self.close()
        if not settled:
            # Records that landed in the last interval are judged
            # once, with the network already closed, inside the
            # allowance -- not relayed, not waited on again.
            with self._lock:
                judge(time.monotonic(), final=True)
        decision = state["decision"]
        certificate, reason = state["certificate"], state["reason"]
        if decision is not None and certificate \
                and time.monotonic() > judgment_end:
            # Fail-closed: an outcome established after the charged
            # allowance (an evicted memo, a hostile frame that held
            # the lock, a stalled disk) is silence by name, never a
            # window bought with the next term's seconds.  The
            # acceptance, if burned, stays burned.
            status, reason, certificate = (
                "refused", "judgment_overran_slot", ())
        elif decision is not None and certificate:
            status, reason = "agreed", None
        else:
            status = "refused"
            reason = reason or getattr(self, "_pending_reason", None) \
                or "no_window_certificate"
            certificate = ()
        wall = time.monotonic() - started
        with self._lock:
            outcome = AgreementSlotOutcome(
                status=status, reason=reason, decision=decision,
                certificate=tuple(certificate),
                connected=tuple(sorted(self._connected)),
                banned=tuple(sorted(self._banned)),
                errors=tuple(self._errors),
                frames_sent=self._frames_sent,
                handshake_attempts=self._attempts,
                wall_seconds=wall, cpu_seconds=self._cpu,
                result_path=self._result_path)
            self._publish(outcome)
        return outcome

    def _publish(self, outcome):
        decision = outcome.decision
        record = {
            "format": RESULT_FORMAT, "version": 1,
            "oracle_id": self.node.oracle_id,
            "agreement_id": self.node.agreement_id,
            "status": outcome.status, "reason": outcome.reason,
            "decision": None if decision is None else {
                "vault_id": decision.vault_id,
                "twap_end": decision.twap_end,
                "window_seconds": decision.window_seconds,
                "breaker_active": decision.breaker_active,
                "tier": decision.tier,
                "decision_root": decision.decision_root,
                "median_inputs": list(decision.median_inputs)},
            "certificate": list(outcome.certificate),
            # The records themselves: re-verifiable without trusting
            # anything else in this file.
            "observations": self.node.records("observations"),
            "acceptances": self.node.records("acceptances"),
            "connected": list(outcome.connected),
            "banned": list(outcome.banned),
            "errors": list(outcome.errors),
            "frames_sent": outcome.frames_sent,
            "handshake_attempts": outcome.handshake_attempts,
            "wall_seconds": round(outcome.wall_seconds, 3),
            "cpu_seconds": round(outcome.cpu_seconds, 3)}
        self._result_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._result_path.with_name(
            f".{self._result_path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True,
                                    separators=(",", ":")).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, self._result_path)   # never overwrites a slot
        finally:
            tmp.unlink(missing_ok=True)

    def close(self):
        self._stop.set()
        self._listener.close()
        with self._lock:
            for peer in list(self._conns):
                entry = self._conns.pop(peer)
                self.node.drop_peer(peer)
                entry[1].close()


def agreement_runner_from_config(config, work_dir, *, clock, fetch=None,
                                 observation_seconds=(
                                     slot_deadlines
                                     .AGREEMENT_OBSERVATION_SECONDS),
                                 acceptance_seconds=(
                                     slot_deadlines
                                     .AGREEMENT_ACCEPTANCE_SECONDS),
                                 io_timeout=None,
                                 interval=0.1, quiet=2.0):
    """The ``ScheduledNode(agreement=...)`` callable, from the pin.

    Everything identity-shaped comes from the pinned deployment
    config (roster, identity key, tier keys, burn store, gossip
    peers and listen address, reused sequentially); nothing is a
    second configuration to drift.  A config without gossip peers
    refuses here, at construction, not mid-slot.  The durations are
    policy the caller owns: fetch plus these plus Round 0 must fit
    the slot's latest start, which the job build still judges with
    the real clock -- late is a declared failure.
    """
    import attestation_v3
    import evidence_burn_store as burns
    import scheduled_node as sn

    if getattr(config, "gossip", None) is None:
        raise AgreementSocketError(
            "the pinned config carries no gossip peers; the agreement "
            "has nobody to dial and refuses to be configured solo")
    set_id = attestation_v3.tier_oracle_set_id_v3(
        config.tier_pubkeys).hex()
    work_dir = Path(work_dir)

    def run_agreement(slot):
        closes = sn.fetch_slot_closes(slot, clock=clock, fetch=fetch)
        node = wat.WindowAgreementNode(
            config.identity, config.roster, oracle_set_id=set_id,
            vault_id=slot.vault_id, twap_end=slot.twap_end,
            identity_pubkeys=config.identity_pubkeys,
            burn_store=burns.EvidenceBurnStore(
                config.paths["burn_store"], config.oracle_id,
                anchor_path=config.paths["burn_anchor"]))
        node.observe(closes)
        driver = WindowAgreementSocketDriver(
            node, config.gossip.listen,
            result_path=work_dir / f"agreement-{slot.twap_end}.json",
            io_timeout=io_timeout or config.policy.io_timeout,
            interval=interval, quiet=quiet)
        outcome = driver.run(
            config.gossip.peers,
            observation_seconds=observation_seconds,
            acceptance_seconds=acceptance_seconds)
        if outcome.status != "agreed":
            raise wa.AgreementRefusal(
                outcome.reason or "no_window_certificate",
                f"slot {slot.twap_end}: connected "
                f"{list(outcome.connected)}, banned "
                f"{list(outcome.banned)}; result at "
                f"{outcome.result_path}")
        return outcome.decision

    return run_agreement


def main(argv):
    """One agreement slot from the pinned config; the result is a file."""
    try:
        args = dict(zip(argv[::2], argv[1::2], strict=True))
    except ValueError:
        args = {}   # odd-length argv: usage error below, not a crash
    if set(args) != {"--config", "--pin", "--vault", "--dir", "--slot-end",
                     "--observation-seconds", "--acceptance-seconds"} \
            or not args["--slot-end"].isdigit():
        print("usage: window_agreement_socket.py --config P --pin HEX "
              "--vault HEX64 --dir P --slot-end N "
              "--observation-seconds S --acceptance-seconds S",
              file=sys.stderr)
        return 64
    import round0_node
    import session_scheduler as sch

    config = round0_node.load_config(args["--config"], args["--pin"])
    slot = sch.Slot(args["--vault"], int(args["--slot-end"]))
    runner = agreement_runner_from_config(
        config, args["--dir"], clock=lambda: int(time.time()),
        observation_seconds=float(args["--observation-seconds"]),
        acceptance_seconds=float(args["--acceptance-seconds"]))
    try:
        decision = runner(slot)
    except wa.AgreementRefusal as exc:
        print(f"slot {slot.twap_end}: refused ({exc.reason})")
        return 1
    print(f"slot {slot.twap_end}: agreed {decision.window_seconds}s "
          f"{decision.tier} root {decision.decision_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

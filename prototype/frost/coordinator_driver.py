"""One coordinator epoch, driven: phases back to back, no idle gap.

The residue this closes: the coordinator's sequence existed only in
tests, each test its own copy, so nothing in the code promised that
a collect returning is when the next phase starts -- and the slot
arithmetic (``slot_deadlines.py``) sums exactly that timeline, six
phases, four broadcasts and the four collect graces, with an
oracle's waits spanning it (``oracle_wait_seconds``).  A driver
that slept between phases, or a test that did, would spend reserve
no term counted.  Here one function owns the sequence:

    accept oracles -> collect proposals -> send sets
    -> collect acceptances -> send offer
    -> accept signers -> collect commitments -> send round 2
    -> collect partials -> send result

each phase starting when the previous returns, the signing
coordinator's own expiry set to the signing timeline the policy
prices rather than a number beside it, and every phase's measured
duration returned so a caller can see what the epoch actually
spent against what the budget allowed.  Trusted for nothing, as
ever: every record forwarded is one an oracle signed, the offer
is checked by each oracle, and a driver that selects signers
badly costs the epoch, never the record -- selection is the
lowest acceptor ids up to the tier threshold unless the caller
names its own set, which the transport still validates against
the acceptors and the threshold.

Failure is declared, never patched: fewer proposals or acceptances
than the threshold, a signer missing from the signing accept, or
an incomplete FROST round ends the epoch by name, and the oracles'
own replacement driver tries the next pinned coordinator.  A
broadcast failure is one peer's alone, recorded in ``dropped``:
broadcasts run in parallel against one I/O deadline, so a peer
that stops reading or disconnects cannot delay or starve the rest
-- serial sends once let one dead oracle cost the honest rest the
result.  Epoch starts are priced, not aligned: a 2-second skew
allowance counted in the reserve, a refused connect retried inside
it, handshake tails joined in a counted grace
(``slot_deadlines.py``); skew past the allowance, wide area and
independent clocks stay deployment limits no emulation here
measures.  Who runs a
coordinator or a standby, discovery and NAT are not answered here.
Signet/test design only: no mainnet, no real funds, no token.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper",
              _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import auth_transport as auth  # noqa: E402
import coordinator as signing  # noqa: E402
import round0_socket as rs  # noqa: E402
import round0_transport as rt  # noqa: E402
import slot_deadlines  # noqa: E402

__all__ = ["EpochOutcome", "serve_coordinator_epoch"]


@dataclass(frozen=True)
class EpochOutcome:
    """What one driven epoch produced, and what it spent."""

    attestation: dict
    selected_signer_ids: tuple
    acceptor_ids: tuple
    dropped: dict           # phase -> {peer_id: reason}
    phase_seconds: dict     # phase -> measured wall seconds


def serve_coordinator_epoch(server, signing_listener, *, identity,
                            roster, public, expected_oracles,
                            breaker_active, now,
                            selected_signer_ids=None, clock=None):
    """Drive ``server`` through one whole epoch; return its outcome.

    ``server`` is a ``SocketRound0Coordinator`` that has accepted
    nobody yet; its policy prices every phase, grace and the
    signing expiry.  ``now`` is the session instant the offer and
    result are judged at; ``clock`` (wall time by default) owns
    only the signing coordinator's expiry.  The signing server is
    closed before returning; ``server`` stays the caller's.
    """
    if isinstance(expected_oracles, bool) \
            or not isinstance(expected_oracles, int) \
            or expected_oracles <= 0:
        raise rs.Round0SocketError(
            f"expected_oracles {expected_oracles!r} is not a count")
    session = server.coordinator.session
    policy = server._server._policy
    timings, dropped = {}, {}

    def timed(name, step):
        started = time.monotonic()
        try:
            return step()
        finally:
            timings[name] = time.monotonic() - started

    established = timed("accept_oracles",
                        lambda: server.accept_oracles(expected_oracles))
    proposals = timed("proposals",
                      lambda: server.collect_proposals(established))
    dropped["proposals"] = dict(proposals.dropped)
    proposers = tuple(sorted(proposals.delivered))
    if len(proposers) < session.threshold:
        raise rs.Round0SocketError(
            f"{len(proposers)} proposals against a threshold of "
            f"{session.threshold}, dropped {proposals.dropped}; "
            "the epoch ends, no set is invented")
    dropped["send_proposal_sets"] = timed(
        "send_proposal_sets",
        lambda: server.send_proposal_sets(proposers))
    acceptances = timed("acceptances",
                        lambda: server.collect_acceptances(proposers))
    dropped["acceptances"] = dict(acceptances.dropped)
    acceptors = tuple(sorted(acceptances.delivered))
    if len(acceptors) < session.threshold:
        raise rs.Round0SocketError(
            f"{len(acceptors)} acceptances against a threshold of "
            f"{session.threshold}, dropped {acceptances.dropped}; "
            "the epoch ends, no offer is invented")
    selected = (acceptors[:session.threshold]
                if selected_signer_ids is None
                else tuple(selected_signer_ids))
    offer, dropped["send_offer"] = timed("send_offer", lambda: _offer(
        server, selected, acceptors, breaker_active, now))

    wall = time.time if clock is None else clock
    # The signing expiry is the timeline the policy prices for an
    # unselected oracle's wait, minus the result broadcast that
    # ends it: one arithmetic, not a deadline beside the budget.
    span = (slot_deadlines.oracle_wait_seconds(
                "result_unselected", policy.phase_deadline,
                policy.io_timeout)
            - policy.io_timeout)
    sign_server = rs.SocketSigningCoordinator(
        auth.AuthenticatedCoordinator(
            rt.signing_coordinator(session, offer, public,
                                   deadline=wall() + span, clock=wall),
            identity, roster),
        signing_listener, policy)
    try:
        signers = timed("accept_signers",
                        lambda: sign_server.accept_signers(len(selected)))
        if tuple(signers) != tuple(sorted(selected)):
            raise rs.Round0SocketError(
                f"signing accept established {tuple(signers)} against "
                f"the selected {tuple(sorted(selected))}; a FROST "
                "session is not patched mid-flight")
        round2 = timed("commitments",
                       lambda: sign_server.collect_commitments(selected))
        dropped["send_round2"] = timed(
            "send_round2",
            lambda: sign_server.send_round2(round2, selected))
        result = timed("partials",
                       lambda: sign_server.collect_partials(selected))
    finally:
        sign_server.close()
    signature = signing.decode_message(result)["payload"]["signature"]
    attestation = {**offer["unsigned"], "signature": signature}
    dropped["send_result"] = timed("send_result", lambda: server.send_result(
        attestation, acceptors, breaker_active=breaker_active, now=now))
    return EpochOutcome(attestation, tuple(selected), acceptors,
                        dropped, timings)


def _offer(server, selected, acceptors, breaker_active, now):
    offer = server.coordinator.signing_offer(
        list(selected), breaker_active=breaker_active, now=now)
    return offer, server.send_offer(offer, acceptors)

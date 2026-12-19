"""The stress slot's two 60-second halves, measured where code can.

``WINDOW_AGREEMENT.md`` measured the agreement driver and named what
the 60-second stress budget still lacked, exactly: venue fetch time,
wide-area rounds and independent machines, Round 0 after the
agreement, and a seven-node wall on uncontended hardware with a real
BIP340 library.  This module closes the two halves code on one
machine can close -- what a fetch costs once bytes arrive, and what
Round 0 costs one node -- and does the arithmetic against the
published constants, read from the code, never restated by hand.
``SLOT_BUDGET.md`` records one run's numbers and the verdict.

The anatomy, from ``session_scheduler.py``.  A stress slot opens at
``twap_end+60``; its latest start is ``twap_end+120``; freshness ends
at ``twap_end+180``.  So there are two 60-second halves, not one:

- **Before the start** (60 s): fetch the two-hour series, run the
  window agreement, fetch again with the window fixed, build the
  job.  The job build re-reads the clock and a late finish is a
  declared failure, never the long window.
- **The reserve** (60 s, if the start was at the deadline; more if
  earlier): Round 0 -- propose, ingest, judge, accept, certify --
  and then the FROST signing session, which this module does not
  measure and does not pretend Round 0 includes.

What is measured, and how, labelled exactly:

- **Fetch, minus the network.**  Wide-area latency, DNS, TLS and
  venue behaviour are an external limit no emulation here can
  produce, so the network is replaced at the fetcher's own seam
  (``oracle._http_get_json``) with payloads in each venue's real
  shape, and everything after the bytes is the real code: strict
  JSON parse, per-row price/timestamp checks, per-minute medians,
  the exact-grid check, the job build.  Hostile payloads are sized
  at the fetcher's own byte cap.  The timeout arithmetic is read
  from the fetcher's signature and its venue list: the venues are
  fetched *sequentially*, each under one total deadline, and a
  venue that times out is a missing source -- with three venues and
  ``MIN_SOURCES`` three, that slot is silence however fast the rest
  was.  What the budget therefore needs from the network is stated
  as a remainder, not assumed.
- **Round 0, one node per process.**  Seven processes, each doing
  one node's real cryptographic work on real signed records
  (propose; verify six peer proposals at ingest; judge the set,
  which verifies again -- the deployment path re-verifies, and the
  measurement keeps that cost instead of optimizing it away on
  paper; accept; verify the quorum certificate), timed in CPU
  seconds per process so a shared, contended machine and one
  interpreter's GIL cannot masquerade as slot latency.  Wall is
  reported beside it and must not be quoted as a slot time.
  Excluded, named: socket handshakes (one sign and one verify are
  measured as the unit they are built from), gossip quiet timers
  and phase deadlines (policy, in the arithmetic), durable-store
  fsyncs, and FROST signing.
- **Hostile cost at the caps.**  A judgment handed more records
  than its cap, a full cap of distinct forged records, exact
  retransmissions, pathological fields, a deeply nested wire
  frame, an oversized fetcher answer.

Nothing here opens a socket, fetches a venue, deploys anything or
touches real funds.  Keys are test integers.  Signet/test design
only.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import multiprocessing
import os
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _path in (_HERE, _HERE.parent / "keeper", _HERE.parent / "satd-oracle"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import bip340  # noqa: E402
import evidence_burn_store as burns  # noqa: E402
import oracle  # noqa: E402
import price_consensus as pc  # noqa: E402
import round0_socket as rs  # noqa: E402
import scheduled_node as sn  # noqa: E402
import slot_deadlines as sd  # noqa: E402
import session_scheduler as sch  # noqa: E402
import threshold_policy as tp  # noqa: E402
import window_agreement_socket as was  # noqa: E402

__all__ = ["budget_arithmetic", "measure_fetch", "measure_round0",
           "measure_hostile", "measure_memo_and_burn_store", "main"]

_VAULT = "ab" * 32
_SET_ID = "cd" * 32
_SECRETS = {i: (30_000 + i * 389).to_bytes(32, "big")
            for i in range(1, tp.ORACLE_COUNT + 1)}


def _timed(fn):
    """(result, cpu_seconds, wall_seconds) for one call."""
    cpu, wall = time.process_time(), time.perf_counter()
    result = fn()
    return (result, time.process_time() - cpu,
            time.perf_counter() - wall)


def _refusal_ms(fn):
    """Milliseconds (CPU) until ``fn`` refuses; the refusal's name."""
    cpu = time.process_time()
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - the name is the result
        return {"refused": type(exc).__name__,
                "cpu_ms": (time.process_time() - cpu) * 1000}
    return {"refused": None, "cpu_ms": (time.process_time() - cpu) * 1000}


def budget_arithmetic():
    """The published numbers, read from the code that owns them."""
    slot = sch.next_session(_VAULT, 1_796_000_000)
    end = slot.twap_end
    agreement = inspect.signature(
        was.agreement_runner_from_config).parameters
    fetch_timeout = inspect.signature(
        oracle._http_get_json).parameters["timeout"].default
    venues = len(oracle._CANDLE_URLS)
    stress, normal = tp.STRESS_WINDOW_SECONDS, tp.NORMAL_WINDOW_SECONDS
    return {
        "opens_after_end_s": slot.opens_at - end,
        "stress_latest_start_after_end_s": slot.latest_start(stress) - end,
        "stress_freshness_s": tp.STRESS_FRESHNESS_BOUND_SECONDS,
        "normal_latest_start_after_end_s": slot.latest_start(normal) - end,
        "normal_freshness_s": tp.FRESHNESS_BOUND_SECONDS,
        "session_reserve_s": sch.SESSION_RESERVE_SECONDS,
        "before_start_stress_s":
            slot.latest_start(stress) - slot.opens_at,
        "agreement_observation_default_s":
            agreement["observation_seconds"].default,
        "agreement_acceptance_default_s":
            agreement["acceptance_seconds"].default,
        "agreement_quiet_default_s": agreement["quiet"].default,
        "fetch_venues_parallel": venues,
        "fetch_min_sources": oracle.MIN_SOURCES,
        "fetch_default_timeout_per_venue_s": fetch_timeout,
        "stress_fetch_timeout_per_venue_s":
            sd.STRESS_FETCH_TIMEOUT_SECONDS,
        # One deadline for every venue, plus the parse allowance
        # the join itself is bounded by (slot_deadlines.py).
        "fetch_worst_successful_s":
            sd.STRESS_FETCH_TIMEOUT_SECONDS
            + oracle.FETCH_PARSE_ALLOWANCE_SECONDS,
        "deadline_arithmetic": sd.deadline_arithmetic(),
        "fetch_http_byte_cap": oracle._MAX_HTTP_BYTES,
        "fetches_per_slot_with_agreement": 2,
        "max_fetch_rows": sn.MAX_FETCH_ROWS,
        "round0_record_cap_for_roster":
            pc.MAX_RECORDS_PER_ROSTER * tp.ORACLE_COUNT,
        # Pinned per deployment; these are the code defaults a
        # config that copies them would run.
        "socket_phase_deadline_default_s": rs.SocketPolicy().phase_deadline,
        "socket_io_timeout_default_s": rs.SocketPolicy().io_timeout,
    }


# --- fetch, minus the network ------------------------------------------

def _venue_payloads(end, minutes, price=100_000.0):
    """One payload per candle venue, in that venue's real shape.

    Keyed by position in ``oracle._CANDLE_URLS`` so no venue name is
    restated here; a shape that stops matching its fetcher fails the
    measurement loudly instead of timing a refusal.
    """
    stamps = [end - 60 * k for k in range(minutes, 0, -1)]  # open times
    shapes = [
        {"error": [], "result": {"XXBTZUSD": [
            [t, "1", "1", "1", f"{price:.1f}", "1", "1", 1]
            for t in stamps], "last": stamps[-1]}},
        [[t, 1, 1, 1, price, 1] for t in reversed(stamps)],
        {"data": {"pair": "BTC/USD", "ohlc": [
            {"timestamp": str(t), "close": f"{price:.2f}"}
            for t in stamps]}},
    ]
    sources = list(oracle._CANDLE_URLS)
    if len(sources) != len(shapes):
        raise RuntimeError("venue count changed; re-derive the shapes")
    return dict(zip(sources, shapes, strict=True))


def measure_fetch():
    slot = sch.next_session(_VAULT, 1_796_000_000)
    end = slot.twap_end
    minutes = sn.MAX_FETCH_MINUTES
    payloads = _venue_payloads(end, minutes)
    texts = {k: json.dumps(v) for k, v in payloads.items()}
    real_get = oracle._http_get_json
    out = {"payload_bytes": {k: len(v) for k, v in texts.items()},
           "minutes_asked": minutes}
    try:
        # Parse only: the strict loader on each venue's real text.
        out["strict_parse_cpu_ms"] = {
            k: _timed(lambda v=v: oracle._strict_json_loads(v))[1] * 1000
            for k, v in texts.items()}
        # Everything after the bytes, real code: rows, medians.
        by_url = {}
        for source, payload in payloads.items():
            by_url[oracle._CANDLE_URLS[source].split("{")[0]] = payload
        oracle._http_get_json = lambda url, timeout=15: next(
            v for k, v in by_url.items() if url.startswith(k))
        # fetch_candles drops unclosed minutes against the real
        # clock, so the series is built ending at the slot and the
        # cutoff is the slot's, through fetch_candles directly.
        rows, cpu, _ = _timed(lambda: {
            s: oracle.fetch_candles(s, minutes, now=end)
            for s in payloads})
        out["candle_rows_per_venue"] = {k: len(v) for k, v in rows.items()}
        out["all_venues_rows_cpu_ms"] = cpu * 1000
        samples = [(t, 100_000.0) for t in range(end - 7200 + 60,
                                                  end + 60, 60)]
        venues = sorted(payloads)
        evidence = [{"ts": t, "kept": venues} for t, _ in samples]
        fetch = lambda asked: (samples, evidence)  # noqa: E731
        _, cpu, _ = _timed(lambda: sn.fetch_slot_closes(
            slot, clock=lambda: end + 90, fetch=fetch))
        out["exact_grid_check_cpu_ms"] = cpu * 1000
        _, cpu, _ = _timed(lambda: sn.build_roll_check_job(
            slot, clock=lambda: end + 90, fetch=fetch))
        out["job_build_cpu_ms"] = cpu * 1000
        # Hostile: a payload at the byte cap, rows and all; deep
        # nesting; an answer past the row cap.
        row = '[1796000000,1,1,1,100000.0,1],'
        big = "[" + row * (oracle._MAX_HTTP_BYTES // len(row)) + \
            "[1796000000,1,1,1,100000.0,1]]"
        out["hostile_payload_bytes"] = len(big)
        parsed, cpu, _ = _timed(lambda: oracle._strict_json_loads(big))
        out["hostile_parse_rows"] = len(parsed)
        out["hostile_parse_cpu_ms"] = cpu * 1000
        # The row walk behind that parse: repeated stamps refuse,
        # but only after every row was checked.
        source = list(payloads)[1]
        oracle._http_get_json = lambda url, timeout=15: parsed
        out["hostile_row_walk"] = _refusal_ms(
            lambda: oracle.fetch_candles(source, minutes, now=end))
        out["deep_nesting"] = _refusal_ms(
            lambda: oracle._strict_json_loads("[" * 100_000))
        out["oversized_answer"] = _refusal_ms(
            lambda: sn.fetch_slot_closes(
                slot, clock=lambda: end + 90,
                fetch=lambda asked: (samples * 10, evidence)))
    finally:
        oracle._http_get_json = real_get
    return out


# --- Round 0, one node per process --------------------------------------

def _round0_records():
    """Real signed proposals and acceptances for one stress window."""
    slot = sch.next_session(_VAULT, 1_796_000_000)
    end, start = slot.twap_end, slot.twap_end - tp.STRESS_WINDOW_SECONDS
    pubkeys = {i: bip340.pubkey_from_secret(s)
               for i, s in _SECRETS.items()}
    session = pc.session_id_for(
        oracle_set_id=_SET_ID, vault_id=_VAULT,
        attestation_type="roll_check", tier="normal",
        twap_start=start, twap_end=end)
    sources = sorted(tp.KNOWN_SOURCES)[:3]
    proposals = {}
    for i in _SECRETS:
        closes = {t: 10_000_000 + i * 100
                  for t in range(start, end, 60)}
        proposals[i] = pc.make_proposal(
            identity_secret=_SECRETS[i], oracle_id=i,
            session_id=session, closes_cents=closes, sources=sources,
            twap_start=start, twap_end=end)
    threshold = tp.V3_TIER_THRESHOLDS["normal"]
    result = pc.select_consensus(
        list(proposals.values()), session_id=session,
        twap_start=start, twap_end=end, identity_pubkeys=pubkeys,
        threshold=threshold)
    acceptances = [pc.make_acceptance(
        identity_secret=_SECRETS[i], oracle_id=i, result=result)
        for i in _SECRETS]
    return {"start": start, "end": end, "session": session,
            "pubkeys": pubkeys, "proposals": proposals,
            "acceptances": acceptances, "threshold": threshold,
            "sources": sources}


def _one_node(shared, oracle_id, queue):
    stages = {}
    closes = {t: 10_000_000 + oracle_id * 100
              for t in range(shared["start"], shared["end"], 60)}
    _, stages["propose"], _ = _timed(lambda: pc.make_proposal(
        identity_secret=_SECRETS[oracle_id], oracle_id=oracle_id,
        session_id=shared["session"], closes_cents=closes,
        sources=shared["sources"], twap_start=shared["start"],
        twap_end=shared["end"]))
    peers = [p for i, p in shared["proposals"].items() if i != oracle_id]
    ok, stages["ingest_verify_peers"], _ = _timed(lambda: [
        pc.verify_proposal(p, session_id=shared["session"],
                           twap_start=shared["start"],
                           twap_end=shared["end"],
                           identity_pubkeys=shared["pubkeys"])
        for p in peers])
    result, stages["judge"], _ = _timed(lambda: pc.select_consensus(
        list(shared["proposals"].values()),
        session_id=shared["session"], twap_start=shared["start"],
        twap_end=shared["end"], identity_pubkeys=shared["pubkeys"],
        threshold=shared["threshold"]))
    _, stages["accept"], _ = _timed(lambda: pc.make_acceptance(
        identity_secret=_SECRETS[oracle_id], oracle_id=oracle_id,
        result=result))
    cert, stages["verify_certificate"], _ = _timed(
        lambda: pc.verify_quorum_certificate(
            shared["acceptances"], result=result,
            identity_pubkeys=shared["pubkeys"],
            threshold=shared["threshold"]))
    queue.put({"oracle_id": oracle_id, "cpu_s": stages,
               "total_cpu_s": sum(stages.values()),
               "peers_verified": sum(ok), "certificate": list(cert),
               "price_usd_cents": result.price_usd_cents})


def measure_round0():
    shared = _round0_records()
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    wall = time.perf_counter()
    procs = [ctx.Process(target=_one_node, args=(shared, i, queue))
             for i in _SECRETS]
    for p in procs:
        p.start()
    nodes = sorted((queue.get() for _ in procs),
                   key=lambda n: n["oracle_id"])
    for p in procs:
        p.join()
    unit_sign = _timed(lambda: bip340.schnorr_sign(
        _SECRETS[1], b"\x01" * 32))[1]
    sig = bip340.schnorr_sign(_SECRETS[1], b"\x01" * 32)
    unit_verify = _timed(lambda: bip340.schnorr_verify(
        shared["pubkeys"][1], b"\x01" * 32, sig))[1]
    return {"nodes": nodes,
            "all_processes_wall_s": time.perf_counter() - wall,
            "load_average": os.getloadavg(),
            "cpu_count": os.cpu_count(),
            "bip340_sign_cpu_s": unit_sign,
            "bip340_verify_cpu_s": unit_verify,
            "proposal_bytes": len(json.dumps(
                shared["proposals"][1], sort_keys=True))}


def measure_hostile():
    import round0_transport as rt

    shared = _round0_records()
    judge = lambda records: pc.select_consensus(  # noqa: E731
        records, session_id=shared["session"],
        twap_start=shared["start"], twap_end=shared["end"],
        identity_pubkeys=shared["pubkeys"],
        threshold=shared["threshold"])
    honest = list(shared["proposals"].values())
    out = {}
    out["7000_records"] = _refusal_ms(lambda: judge(honest * 1000))
    # A full cap of distinct, well-formed, forged records: the
    # bounded worst case, every one a real verification.
    forged = []
    for k in range(pc.MAX_RECORDS_PER_ROSTER * tp.ORACLE_COUNT):
        record = dict(honest[k % len(honest)])
        record["signature"] = f"{k + 1:0128x}"
        forged.append(record)
    out["full_cap_forged"] = _refusal_ms(lambda: judge(forged))
    # Exact retransmissions at the cap are verified once each.
    _, cpu, _ = _timed(lambda: judge(honest * 4))
    out["cap_of_retransmissions_cpu_s"] = cpu
    pathological = dict(honest[0], price_usd_cents=10 ** 100_000)
    t = time.process_time()
    out["huge_price"] = {
        "refused": not pc.verify_proposal(
            pathological, session_id=shared["session"],
            twap_start=shared["start"], twap_end=shared["end"],
            identity_pubkeys=shared["pubkeys"]),
        "cpu_ms": (time.process_time() - t) * 1000}
    many = dict(honest[0],
                sources=[f"s{i:06d}" for i in range(200_000)])
    t = time.process_time()
    refused = not pc.verify_proposal(
        many, session_id=shared["session"], twap_start=shared["start"],
        twap_end=shared["end"], identity_pubkeys=shared["pubkeys"])
    out["200k_sources"] = {"refused": refused,
                           "cpu_ms": (time.process_time() - t) * 1000}
    out["deep_wire_frame"] = _refusal_ms(
        lambda: rt.decode_round0_message(b"[" * 30_000 + b"]" * 30_000))
    return out


def measure_memo_and_burn_store(directory, history_sessions=(0, 1000, 8760),
                                shared=None):
    """The memoised offer, and one epoch's durable writes, measured.

    The offer's consensus half exactly as ``signing_offer`` runs it
    -- consensus, the certificate, the certificate again inside the
    unsigned fields (the fields' own construction beyond that
    judgment is not re-measured here and is not claimed) -- first
    with no memo, then after the ingest verifications a coordinator
    already paid.  CPU time, so contention is not latency.

    The disk half is wall time, because fsync is waiting: the seven
    durable writes one selected oracle makes in one coordinator
    epoch (epoch, proposal, acceptance burn, judged set, unsigned
    fields, nonce burn, participant minted; peer-evidence saves
    ride gossip, which is outside the reserve), each a whole-store
    rewrite -- load, canonicalise, file fsync, rename, directory
    fsync, and the anchor the same again -- on a fresh store and on
    stores seeded with a stated history of finished sessions.
    Seeding writes the payload in one ``_write`` (the history's own
    cost is not the measurement); every epoch write after it is the
    real public call.  Nothing prunes this store, so the history
    rows are the honest shape of the term, not a hostile input:
    8,760 is a year of hourly sessions.  The caller owns
    ``directory`` and must put it on the disk it wants measured --
    a tmpfs number is not an fsync number.
    """
    shared = shared or _round0_records()
    proposals = list(shared["proposals"].values())
    acceptances = list(shared["acceptances"])

    def offer_consensus(verified=None):
        result = pc.select_consensus(
            proposals, session_id=shared["session"],
            twap_start=shared["start"], twap_end=shared["end"],
            identity_pubkeys=shared["pubkeys"],
            threshold=shared["threshold"], verified=verified)
        for _ in range(2):       # the offer's, then the unsigned fields'
            acceptors = pc.verify_quorum_certificate(
                acceptances, result=result,
                identity_pubkeys=shared["pubkeys"],
                threshold=shared["threshold"], verified=verified)
        return result.evidence_root, acceptors

    (root, acceptors), cold_cpu, _ = _timed(offer_consensus)
    memo = pc.VerifiedSignatures()

    def ingest():
        return ([pc.verify_proposal(
                    r, session_id=shared["session"],
                    twap_start=shared["start"], twap_end=shared["end"],
                    identity_pubkeys=shared["pubkeys"], verified=memo)
                 for r in proposals]
                + [pc.verify_acceptance(
                    r, session_id=shared["session"],
                    identity_pubkeys=shared["pubkeys"], verified=memo)
                   for r in acceptances])

    ingested, ingest_cpu, _ = _timed(ingest)
    (memo_root, memo_acceptors), memo_cpu, _ = _timed(
        lambda: offer_consensus(memo))
    out = {"offer_consensus_unmemoised_cpu_s": cold_cpu,
           "ingest_cpu_s": ingest_cpu, "ingest_all_verified": all(ingested),
           "offer_consensus_memoised_cpu_s": memo_cpu,
           "same_root_and_acceptors": (root, acceptors)
           == (memo_root, memo_acceptors),
           "memo_entries": len(memo), "burn_store": {}}

    own = shared["proposals"][1]
    acceptance = acceptances[0]
    unsigned = {"version": 3, "session_id": shared["session"],
                "evidence_root": root,
                "price_usd_cents": acceptance["price_usd_cents"]}
    finished = {"epoch": 0, "proposal": own,
                "judged_proposals": proposals, "acceptance": acceptance,
                "unsigned": unsigned, "selected": list(acceptors),
                "participant_minted": True}
    directory = Path(directory)
    for history in history_sessions:
        home = directory / f"history-{history}"
        home.mkdir(parents=True, exist_ok=True)
        store = burns.EvidenceBurnStore(
            home / "burns.json", 1, anchor_path=home / "anchor.json")
        if history:
            payload = {name: {} for name in burns._NAMESPACES}
            for k in range(history):
                key = hashlib.sha256(f"past-{k}".encode()).hexdigest()
                payload["round0_sessions"][key] = finished
                payload["acceptances"][key] = {
                    "evidence_root": root,
                    "price_usd_cents": acceptance["price_usd_cents"]}
                payload["nonce_commitments"][hashlib.sha256(
                    f"nonce-{k}".encode()).hexdigest()] = True
            store._write(1, payload)
        session = shared["session"]
        writes = [
            ("epoch", lambda: store.save_round0_session(
                session, {"epoch": 0})),
            ("proposal", lambda: store.save_round0_session(
                session, {"proposal": own})),
            ("acceptance_burn", lambda: store.burn_acceptance(
                session, root, acceptance["price_usd_cents"])),
            ("judged_set", lambda: store.save_round0_session(
                session, {"judged_proposals": proposals,
                          "acceptance": acceptance})),
            ("unsigned", lambda: store.save_round0_session(
                session, {"unsigned": unsigned,
                          "selected": list(acceptors)})),
            ("nonce_burn", lambda: store.burn_nonce_commitment(
                bytes(66))),
            ("minted", lambda: store.save_round0_session(
                session, {"participant_minted": True})),
        ]
        rows = {}
        for name, write in writes:
            _, cpu, wall = _timed(write)
            rows[name] = {"wall_s": wall, "cpu_s": cpu}
        out["burn_store"][history] = {
            "store_bytes": (home / "burns.json").stat().st_size,
            "writes": rows,
            "epoch_wall_s": sum(r["wall_s"] for r in rows.values()),
            "epoch_cpu_s": sum(r["cpu_s"] for r in rows.values())}
    return out


def main():
    print(json.dumps({
        "arithmetic": budget_arithmetic(),
        "fetch": measure_fetch(),
        "round0": measure_round0(),
        "hostile": measure_hostile(),
    }, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

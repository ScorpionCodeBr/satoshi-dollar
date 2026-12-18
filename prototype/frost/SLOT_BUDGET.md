# The stress slot's budget: fetch and Round 0 (2026-12-18)

Labelled emulation, executable as `slot_budget.py` (its header is
the method). `WINDOW_AGREEMENT.md` measured the agreement driver —
5.5–6.8 CPU seconds a node in a five-node ring, roughly 8–10
extrapolated to seven, the one-interpreter wall explicitly not a
slot time — and named what was still missing: venue fetch, wide-area
rounds and independent machines, Round 0 after the agreement, and a
seven-node wall on uncontended hardware with a real BIP340 library.
This note closes the two halves code on one machine can close and
states, with numbers, what does not close. Nothing is deployed, no
venue was fetched, no real funds.

## There are two 60-second halves, not one

Read from the code, not restated: a stress slot opens at
`twap_end+60`, its latest start is `twap_end+120`, freshness ends at
`twap_end+180`. Before the start, 60 seconds must hold fetch,
agreement, a second fetch with the window fixed, and the job build —
late is a declared failure, never the long window. The reserve, 60
seconds if the start was at the deadline, must hold Round 0 and then
the FROST signing session, which is **not** measured here and must
not be read into the Round 0 number.

## Fetch: the code is milliseconds, the timeouts are the budget

The network was replaced at the fetcher's own seam with payloads in
each venue's real shape (136 minutes, 4.9–7.4 KB); everything after
the bytes is the real code. Shared contended machine, CPU time:

- strict JSON parse, all three venues: about 0.2 ms each; every row
  checked (price, timestamp, duplicates, closed minutes): 1.4 ms
  for all three; the exact two-hour grid check 0.6 ms; the whole job
  build 0.8 ms. One fetch's code is roughly 3 ms.
- Hostile, at the fetcher's own 5,000,000-byte cap: 166,667 rows
  parse in 221 ms and the row walk refuses them (repeated stamp) in
  another 94 ms — bounded, about 1.9 CPU seconds if every venue did
  it on both fetches. Deep nesting escapes the strict loader as
  `RecursionError` in 1.7 ms; the fetcher catches `Exception` per
  venue, so it is a missing source, fail-closed. An answer past the
  512-row cap is refused by length in 0.08 ms. Slow-drip bodies and
  redirects were already gated in the fetcher (one total deadline
  per venue, byte cap, pinned URL).

The arithmetic that does **not** close: the three venues are fetched
**sequentially**, 15 seconds of total deadline each, so a worst-case
*successful* fetch is 45 seconds and the slot fetches twice — 90
seconds of timeouts against a 60-second half, before the agreement
runs at all. A venue that actually times out is worse than slow:
three venues, `MIN_SOURCES` three, so any one missing is silence for
that slot however fast the rest was. Stated as the remainder the
network must fit, under declared hypotheses:

- Agreement at its full default deadlines (20 + 15 s): both fetches
  together must finish in 25 s — 12.5 s a fetch, about 4.2 s a venue
  on average, every venue present.
- Agreement on its early exit (all observations in hand, quiet
  timers 2 + 2 s, the seven-node CPU extrapolation 8–10 s, so
  roughly 12–14 s plus wide-area rounds): about 46 s left for both
  fetches minus those rounds — roughly 23 s a fetch.

Either is plausible for healthy venues on a good connection;
neither is proven, because wide-area latency, DNS, TLS and venue
behaviour are an external limit this emulation cannot produce, and
the worst case the code itself permits does not fit. The normal slot
is not the problem: 90 s of worst fetches plus 35 s of agreement
deadlines sit easily inside its 480-second join window.

Named fixes, not done here because they live outside this front or
are policy: fetching the venues in parallel (the fetcher is
`satd-oracle`'s) would make a worst successful fetch 15 s — 30 s of
fetches, which closes with the early-exit agreement and still not
with the full deadlines (65 s); a stress-aware per-venue timeout is
policy with a liveness price, since a timed-out venue is silence,
not a slower slot; a fourth candle venue would end the 3-of-3
fragility. None is smuggled in as done.

## Round 0: about 3.3 CPU seconds a node

Seven processes, one node each, real signed records, the deployment
path's re-verification kept: propose 0.08–0.09 s, verify six peer
proposals at ingest 0.87–0.96 s, judge the set (seven verifications
again) 1.05–1.19 s, accept 0.07–0.09 s, verify the
seven-acceptance certificate 1.01–1.12 s. **Total 3.18–3.32 CPU
seconds a node**, every node the same price and a 1..7 certificate.
One BIP340 sign is 0.08 CPU seconds, one verify 0.14 — the unit
handshakes are built from (a handful of peers plus a coordinator is
roughly another 1–1.5 CPU seconds, arithmetic, not a measurement).
The seven processes took 30.5 s of wall on four shared cores under
other work; that wall is contention, not latency, and must not be
quoted as a slot time. Excluded, named: gossip quiet timers and
phase deadlines (below), durable-store fsyncs, wide-area rounds,
FROST signing.

Against the 60-second reserve, Round 0's code is comfortable — and
the default deadlines are not. The socket policy's default phase
deadline is 60 seconds, the whole reserve, with a 15-second I/O
timeout; the numbers are pinned per deployment, but a config that
copies the defaults lets one silent peer spend the reserve in a
single collect phase, and freshness, not the scheduler, then refuses
the attestation. Deriving phase deadlines from the reserve instead
of defaulting them beside it is the named residue. Gossip's window
and quiet are pinned with no default, so they are at least a choice
someone must make.

## What blows first, in order

1. **Sequential fetch latency, and 3-of-3 venues.** The only term
   whose permitted worst case (90 s) exceeds its half (60 s) by
   itself; one missing venue is silence at any speed.
2. **A silent peer under default phase deadlines** — 60 s in one
   phase, the whole reserve, unless the pinned config tunes it.
3. **Pure-Python BIP340 in the agreement** (8–10 CPU seconds a node
   extrapolated), the largest code term; Round 0's 3.3 s and the
   fetch's 3 ms are not close.

Hostile records no longer belong on that list, after three defects
found and fixed at the origin this round, each regressed in
`tests/test_slot_budget.py`:

- `select_consensus` and `verify_quorum_certificate` walked and
  verified a list of any length — every wire caller bounded its
  store, but the judgment's cost was the caller's to choose. Now
  capped at four records per roster member (28 for seven, exactly
  what a signing offer unioned with a peer store reaches, the same
  cap as the window agreement), refused by length (7,000 records:
  0.1 ms), exact retransmissions verified once (a cap of them:
  1.15 CPU seconds, one honest judging). The bounded worst case is
  28 distinct well-formed forged records: 2.2 CPU seconds, declared.
- `verify_proposal` raised `ValueError` out of a True/False contract
  on a 100,000-digit price (the canonical dump hit the integer
  digit limit), and sorted and serialized 200,000 source names
  (416 ms) or a 5 MB name (87 ms) before the byte cap could refuse
  them. Cents, source count and name length are now refused by
  comparison first (0.02–0.04 ms); the same cents bound in
  `verify_acceptance`.
- `decode_round0_message` let 30,000 nested arrays inside the
  64 KiB cap escape as `RecursionError`, a type no caller was told
  to expect; every other decoder in this tree already refused it by
  name. Now the promised `Round0TransportError`, 1.8 ms.

## Verdict and honest limits

The stress slot closes **conditionally, not by construction**: with
every venue answering in a few seconds, the agreement on its early
exit, phase deadlines tuned below the reserve, and FROST signing
fitting what Round 0 leaves, the measured code (fetch 3 ms,
agreement 8–10 CPU seconds extrapolated, Round 0 3.3) sits well
inside both halves. It does not close at the code's own worst cases,
and the terms that decide it in deployment — wide-area rounds,
venue behaviour, independent machines and clocks, a real BIP340
library, FROST signing time, fsync cost on operator disks — are
external limits or named unmeasured work, not numbers this note
invents. Late is silence in every half, as tested elsewhere; the
risk this budget prices is liveness, never a wrong price.

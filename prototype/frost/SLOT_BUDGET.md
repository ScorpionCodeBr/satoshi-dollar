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

## Closed since: parallel fetch, derived deadlines (2026-12-18, later)

The three named fixes above are built (`slot_deadlines.py` owns the
arithmetic and the venue-absence decision; the parallel fetch is
the fetcher's).  Venues fetch in parallel under one deadline with
a bounded join, at 11 s a venue while a stress start is reachable
— 2 × (11 + 1 parse allowance) + 35 agreement + 1 job build = the
60-second half exactly, against 90 s of sequential timeouts
before — and the unhurried 15 s once only the normal window
remains.  Measured with fake venues at the fetcher's seam, shared
contended machine: three venues delaying 1.0 s each fetch in
1.015 s wall, a hung venue ends the fetch at its join deadline
(1.303 s at a 0.3 s timeout), and 166,667 hostile rows are now
refused by length in 0.053 ms of CPU instead of walked.  The
socket defaults are derived from the reserve (phase 7 s, I/O
1.75 s, retry 1.75 s: six phases -- two handshakes, because a
coordinator serialises seven handshakes' crypto behind its lock
and pricing a handshake as one I/O operation established three
oracles of seven in the real-TCP suite -- plus four sends plus
11 s unallocated = 60; the old defaults summed to 431 s), a
handshake is one total
deadline rather than five flight timeouts, and a phase deadline
bounds the frame read and the retransmission themselves.  Venue
absence was priced and kept at 3-of-3: two venues would attest
one forged venue's price +1.01% wrong silently, while a fourth
venue buys nearly all the availability and none of the wrong
price.  Still outside every number: wide-area latency and venue
behaviour, the agreement judgment's CPU overrun of its own slot
end, gossip's pinned window and a second coordinator epoch (not
in the 60), a 7-second accept phase's presumption that oracles
start together, FROST signing CPU, fsyncs, independent machines
and clocks.  The slot's bounded terms now close by construction;
whether real venues and real networks answer inside them is an
external limit this emulation does not produce.

## Closed since: the judgment's CPU, and the second epoch priced (2026-12-18, later)

The agreement judgment's overrun of its own slot end, named above,
was measured first (shared contended machine, CPU time, pure-Python
BIP340): deciding seven honest observations 1.06 CPU seconds, a
seven-acceptance certificate 1.10, the store cap (14 + 14 records)
2.20 + 2.15, a certificate re-judged on seven store changes 7.45,
28 distinct forged signatures 4.20 — and the driver checked the
clock only after that work, so a judgment begun at the slot end ran
past the 60-second half by its whole length, with up to six slow
pushes at a full I/O timeout each uncharged beside it. Two defects
sat inside the cost: the certificate never deduped (28 exact
retransmissions of one acceptance, 4.29 CPU seconds), and the
observation judgment deduped by (oracle, signature), so a forged
record carrying an honest oracle's copied signature, presented
first, turned the honest record into a retransmission — exactly
five honest observations refused as no quorum, order deciding it.

The fix charges the term instead of naming it. Records are verified
at ingest; the node now memoises the deterministic signature answer
for exactly (key, record digest, signature), bounded, structure and
arithmetic re-checked every judgment, an independent re-verification
free to pass no memo. Measured after: decide and certificate under
a millisecond of CPU each, zero BIP340 calls across five repeated
judgments, same decision root and refusals as the unmemoised
judgment (counted in `tests/test_agreement_cpu_budget.py`, tampered
field/key/signature each verified in full), 28 retransmissions one
verification (0.15 CPU seconds), the forged-copy case deciding the
honest root in any order; the five-node real-TCP ring's attributed
per-node CPU fell from 5.5–6.8 s to 2.4 s a node in the same suite
(contended wall, not a slot time). What remains in a final judgment is one
acceptance signature and its verification, about 0.24 CPU seconds,
plus the durable burn; the budget now charges a 2-second judgment
allowance for it, so the stress fetch timeout is 10 s a venue, not
11 — 2 × (10 + 1) + 35 + 2 + 1 = 60. The driver's network half ends
at the slot end (pushes bounded by it, `send_frame_before`), records
that landed in the last interval are judged once with the network
closed, and an outcome established after the allowance is refused
as `judgment_overran_slot`, never spent.

Still unbounded, named: one in-flight hostile frame can hold the
driver lock for its own verifications (28 distinct forged
signatures, about 4.2 CPU seconds), delaying the driver's return
even though the late outcome is refused; a memo evicted by a flood
of distinct valid signatures makes the judgment pay BIP340 again
and likely miss the allowance, a named refusal; result-file fsync
on operator disks, wide area, venue behaviour and independent
machines stay external.

A second coordinator epoch does not fit the stress reserve and now
says so in code (`policy_fits_reserve(epochs=2)`,
`phase_for_epochs`): one epoch's bounded waits are 49 s plus the
11-second CPU allowance, zero slack, so any failed epoch followed
by a worst-case epoch is over 60, and two worst-case epochs are
109 s — a reserve only an early start (about 49 s before the latest
start) or the normal window has. Fitting two by construction means
a 3.5-second phase, against the one measurement that bears on it (a
2-second handshake deadline established three oracles of seven, the
coordinator serialising seven handshakes' crypto behind its lock).
The stress slot therefore stays one epoch by construction;
coordinator failure late in it is silence and the next slot. Gossip's
pinned window remains outside the 60 on top of this, and FROST
signing CPU is still a hope with a number on it.

## Closed since: the hostile frame, the memo, gossip priced (2026-12-18, later)

The three terms named above, measured first on a shared contended
machine (CPU time, pure-Python BIP340). One frame of 14 forged
records cost 2.27 CPU seconds, all of it under the driver lock in
the socket path. Worse, and not named before: a valid-but-capped
record was verified before the evidence cap was checked and spent
no budget at all -- 10 distinct capped records, 10 verifications,
1.58 CPU seconds, counters unmoved, repeatable for all 256 frames
of a slot. Eight forged signatures evicted an honest positive from
a capacity-8 memo (256 at the real capacity). And the invalid
budget raised mid-frame, so forged records presented first could
abort the honest records behind them.

Now a lock hold contains zero signature verifications: the reader
receives and decodes under the lock, verifies outside it in chunks
of seven, and commits between chunks -- the same 14 forged records
measure 2.14 CPU seconds of frame CPU in 6 lock holds, the longest
0.3 ms. Candidates are ordered fair by (kind, oracle) slot, capped
and same-claim-larger-signature records are refused by comparison
before BIP340 (the capped flood: 0 verifications, 0.00 CPU
seconds), a verification that stores nothing spends a per-peer
per-slot budget, and budgets are judged at the frame's end with the
honest records already stored. Exact bounds: at most 28
verifications a frame, 32 + 28 unproductive a peer a slot plus at
most 28 that store, zero unproductive for an honest peer, and a
forged-first frame still decides the honest root (counted in
`tests/test_hostile_frame_ceiling.py`, real BIP340 for the honest
equivalence). The CPU is still spent in the reader thread under one
GIL -- bounded and off the lock, not free; a final judgment sharing
the interpreter with an in-flight hostile frame is slower, and the
allowance refusal stays the gate.

The memo is partitioned: positives and refusals are separate pools
with a per-pubkey cap in each, so forged records (the only kind a
sender can mint under another key) can never evict a verified
honest answer, and a flooding oracle evicts only its own quota. At
the default 256: positives at most 256 (32 a pubkey), refusals at
most 128 (16 a pubkey), the cross-key guarantee stated for at most
eight pubkeys, which the seven-oracle roster satisfies.

Gossip does not fit the stress reserve and now says so in code, as
the second epoch does (`policy_fits_reserve(gossip_seconds=...)`,
`phase_for_gossip`, `gossip_seconds_that_fit`): the derived
defaults leave exactly zero slack, gossip shortens no worst case in
the coordinator path so it is additive, and a named window is
bought from the phase -- 7 s of gossip a 6-second phase, 14 s a
5-second phase, 28 s a 3-second phase, 49 s refused by arithmetic
-- against the one measurement that bears on short phases (a
2-second handshake deadline established three oracles of seven).
Gossip's window is pinned per deployment with no default, so no
window is invented here to price; the honest choices are an early
start, the normal window, or a shorter phase chosen knowingly.
Still unmeasured and named: FROST signing CPU inside the 11-second
allowance, fsyncs, wide area, independent machines and clocks.

## Closed since: FROST signing CPU inside the allowance (2026-12-18, later)

The last unmeasured code term in the 11-second allowance, measured
with the real participant and coordinator over real wire bytes
(`signing_budget.py` is the harness and the accounting; shared
contended machine, load 8.5–10.1 on four cores, CPU time, five
fresh stress sessions a size, each role's public caches cold as its
own process would be). A selected oracle: median 0.949, max 1.049
CPU seconds at seven selected (signer construction 0.078,
commitment 0.152, round 2 0.554, result signature 0.159); 0.839 /
0.912 at six. The coordinator, never an oracle: commitments 0.003,
all partials 2.564 CPU seconds worst at seven — every partial
verified on receipt and again inside aggregation — the last with
aggregation 1.000 worst.

One term nobody had charged surfaced: the signing offer verifies
the quorum certificate twice, directly and again inside the unsigned
fields' constructor, where Round 0's measurement counted it once.
Charged at its cited maximum, the oracle's worst measured terms are
3.32 + 1.12 + 1.049 = 5.489 of the 11 seconds. The remaining 5.511
is a stated remainder for fsyncs on operator disks, frame
cryptography outside the handshakes, and loading — not proof they
fit; a machine about twice as slow in CPU would spend the allowance
on the measured terms alone, and uncontended operator hardware with
a real BIP340 library remains the deployment measurement owed.

The coordinator fits its phases but not by construction at the
deadline: all partials (2.564) sit inside the 7-second phase and
the last alone (1.000) inside the collect's 1.75-second join grace,
but handlers serialise under the collect lock, so seven partials
landing just before the deadline need 2.564 seconds against that
grace and the tail is dropped as silent — liveness, never a wrong
signature. A common arrival must precede the deadline by 0.814
seconds at these numbers; the named fixes are a collect grace
derived from the handler's priced CPU, or partial verification
outside the lock as the agreement's hostile frames now run. The
same shape applies to any collect handler that verifies signatures;
only signing is priced here.

Hostile signing traffic cannot re-spend the allowance, counted in
`tests/test_signing_cpu_budget.py` as verifications, not timings:
one invalid partial verified once and the session aborted (a flood
afterwards verifies nothing), exact duplicates answered from state,
a participant signing at most once and refusing another round-2
list by byte comparison, wire lists now capped at the seven-signer
oracle set (4,000 commitment entries in one frame validated in
44 ms before), and an over-digit-limit integer refused as
`WireError` instead of escaping as a plain `ValueError`. Repeated
epochs re-spend the offer's certificates, never the signing; the
stress reserve is one epoch anyway. Still unmeasured and named:
fsyncs, wide area, independent machines and clocks, the other
collect handlers' deadline tails.

## Closed since: the collect grace, and the other handlers (2026-12-18, later)

The coordinator's deadline tail, named above, with both named fixes
priced first (shared contended machine, CPU time). Verifying
partials outside the collect lock buys nothing in this code: the
crypto is pure Python under one GIL, and seven partial
verifications in seven threads measured the same CPU as serial
(0.62 against 0.61, 0.66 against 0.63) — the lock was never the
cost, and only a process pool, a new trust and deployment surface,
could parallelise it. Decomposing the tail found the CPU itself
duplicated and misplaced: the session derivation (0.51–0.58 CPU
seconds) sat inside the first partial's handler although it
depends only on the commitments, and aggregation's re-verification
re-paid z_i*G for every partial (about 0.6).

Both are fixed at the origin, no verification dropped: the
derivation is paid when the commitments complete (a degenerate
list now refuses before any round-2 request, naming no signer),
and z_i*G is memoised as the deterministic public point it is, the
comparison still made in full on every call. Seven partials with
aggregation: 2.564 → 1.415 CPU seconds at the sample maximum, the
last alone 1.000 → 0.355; commitments 0.003 → 0.603, the phase
with the slack paying. The collect grace is then derived from each
handler's priced CPU with half again as headroom
(`slot_deadlines.collect_grace_seconds`), the other handlers priced
with it: seven proposals 1.222, seven acceptances 1.138, so at the
derived defaults the graces are proposals 1.833 s, partials
2.123 s, acceptances and commitments the 1.75 s I/O timeout, which
already covered them. Admission does not move — a frame must land
by the wire deadline, a silent peer ends its thread there — and an
invalid partial still aborts on its one verification, so the
hostile pile-up is cheaper than the honest one. A common arrival
at the deadline fits at the measured numbers, and a machine half
again as slow still lands its tail.

Still named, not absorbed: `policy_fits_reserve` never counted any
collect grace, old or new (the excess over the old grace is 0.456 s
a worst epoch); an oracle's wait for the next message is not
synchronised to the coordinator's phase start, and no coordinator
driver exists yet to align them; the handshake accept phase joins
only to its deadline, its serialised crypto tail unpriced;
fsyncs, wide area, independent machines and clocks stay external.

## Closed since: the grace in the sum, waits that span it, a driver (2026-12-18, later still)

`policy_fits_reserve` now counts all four collect graces per epoch,
and so does the derived phase itself. The old claim was worse than
the 0.456 s excess suggested: at the old 7-second defaults the
uncounted graces were 7.456 s, so a worst epoch was 67.456 s against
the 60 it claimed. Counting them makes the phase piecewise linear
(each grace the larger of the I/O timeout and its handler's priced
CPU × 1.5), solved on its piece: phase about 5.978 s, I/O about
1.494 s, graces 1.833 + 1.707 + 1.494 + 2.123 = 7.157 s, the reserve
exactly 60 again, two epochs still 109, and the phase two epochs or
a gossip window would need recomputed in the same arithmetic (two
epochs about 2.562 s — graces do not halve with the phase, which
strengthens the refusal). The price, named: the phase shrank from
7 s, and the one handshake measurement (2 s established three
oracles of seven) does not say 5.978 s holds on an operator's
machine; uncontended operator hardware stays the deployment
measurement owed.

Counting the grace exposed the waiting side. An oracle allowed one
phase for every frame, so it abandoned exactly the pile-up the grace
judges; one that connected first also waited out the rest of the
accept phase; and an unselected oracle waited through the whole
signing — at the old defaults 7 s allowed against a signing the
coordinator may spend 28.4 s on, a liveness defect at any numbers,
hidden by tests with generous deadlines. Each wait is now the
coordinator timeline it spans (`oracle_wait_seconds`: proposal set
about 15.283 s at the defaults, offer 9.179, round 2 14.944, result
9.594 selected / 24.538 unselected), every term already counted once
in the reserve — longer waits overlap counted phases, they add no
uncounted ones. An infinite policy deadline, which the policy
accepted, is now refused.

The coordinator sequence no longer exists only in tests:
`coordinator_driver.serve_coordinator_epoch` runs accept, both
Round 0 collects, offer, signing accept, commitments, round 2,
partials and result back to back, each phase starting when the
previous returns, the signing expiry set from the same priced
timeline, failure declared by name below threshold or with a signer
missing, and every phase's measured duration returned. Proved over
real loopback TCP in `tests/test_coordinator_driver.py`, the
attestation checked independently, selected and unselected oracles
holding the same record.

Still named, not absorbed: epoch start skew — oracles and a
coordinator that begin apart (unsynchronised clocks, a listener
backlog, a late wake) spend part of a wait before the timeline it
spans, and synchronising starts across machines is deployment's;
broadcasts are serial sends counted once, so a peer that stops
reading can block its send for one I/O timeout and delay the peers
behind it; the handshake accept phase joins only to its deadline,
its serialised crypto tail unpriced, now against a shorter phase;
fsyncs, wide area, independent machines and clocks stay external.

## Closed since: skew, serial broadcasts, the handshake tail (2026-12-18, later still)

The three residues named above, measured first (shared contended
machine, load about 3.9–6.8 on four cores, CPU time, real code, one
seven-oracle sample). The coordinator's serialised handshake crypto
is 2.772 CPU seconds for seven (1.198 begin + 1.573 finish, 0.468
the dearest single; an oracle's own side 0.414 at most, parallel on
its own machine). Measuring the broadcasts exposed a larger
uncounted term beside them: building the signing offer after the
acceptances collect — consensus, quorum certificate, the
certificate again inside the unsigned fields — is 3.392 CPU
seconds, against the one I/O timeout (about 1.494 s then) the
oracle's offer wait charged for the build plus the broadcast. Wall
is never under CPU, so that wait was a liveness defect at any
contention. The result's attestation was verified per peer, 1.000
CPU seconds for seven; proposal-set, offer and round-2 frames are
milliseconds for all seven.

Three defects were in the mechanisms, not only the sum. Serial
broadcasts: a send that raised meant the peers after it were never
sent anything — one dead oracle could cost the honest rest the
result — and a peer that stopped reading blocked the rest for an
I/O timeout each, seven times the counted term. The accept phase:
the first `expected` connections were the phase, so seven stalled
strangers spent it whole and no honest oracle was ever accepted;
each handshake thread held a fresh phase from whenever it landed
while the join ended at the wire deadline, so a late handshake was
cut from the answer and could still mutate the connection table
after the phase returned. Skew: a coordinator one second late was a
refused connection and a lost epoch at once.

Now broadcasts build frames serially (channel state is the
adapter's) and send in parallel against one I/O deadline, failures
recorded per peer — measured at the transport seam, seven peers
delaying 0.4 s each broadcast in 0.401 s wall, one never-reading
peer dropped at its 0.3 s deadline with six delivered, an instant
seven in about 1 ms. The result is verified once per exact inputs
(0.146 CPU seconds; tampered field, another instant or the breaker
moving re-verified in full). Admission ends at the accept wire
deadline and a priced grace (2.772 × 1.5 = 4.158 s, both accepts
counted) joins the tail; a hello gets one I/O timeout, junk frees
its slot, admissions are capped at expected plus the junk budget
(500 junk connections: 9 admissions at the test policy, 2 ms), and
nothing mutates the table after the phase returns. A refused
connect is retried inside a 2-second skew allowance — policy, not
a measurement, counted once in the reserve; the hello was never
transmitted, so nothing replays. The offer and result CPU ride
inside the 11-second allowance, named there, and the waits they sit
in charge them with headroom.

The price, named: phase about 4.555 s, I/O about 1.139 s, reserve
exactly 60 again; two worst-case epochs 107 s and a phase of about
1.231 s to fit them, which strengthens that refusal; 14 s of gossip
means about a 2.588-second phase. The 11 is tight in the
conservative sum — oracle 5.489 + offer and result with headroom
about 5.307 = 10.796, though much oracle CPU sits inside phases the
sum also waits out in full — so fsyncs have no proven room in it.
A selected oracle also spends its offer verification (the
certificate twice) before dialling the signing accept, inside a
4.555-second admission window: CPU fits at the measured numbers,
an operator's machine is still the measurement owed. The named cut
not taken: memoising the consensus records' signature answers as
the window agreement does would shrink the 3.392-second offer build
and the oracle's mirror of it.

Still named, not absorbed: skew past 2 s and whether real operators
start inside it; an unauthenticated flood can exhaust the admission
cap before an honest oracle dials (bounded cost, silence, never a
wrong record — proof-of-work or pinned addresses are deployment
choices not taken here); the flights after a deadline handshake
arrival live only in the grace's headroom; whether 4.555 s holds on
operator hardware with a real BIP340 library; fsyncs, wide area,
independent machines and clocks stay external. The bounded terms
close by construction at the measured CPU; that is not a claim a
real slot on real networks closes.

## Closed since: the consensus memo, and fsyncs priced (2026-12-18, later still)

The named cut is taken. The bounded, partitioned BIP340 answer memo
moved below both judgments (`signature_memo.py`; the window agreement
imports the price consensus, so copying it was the only alternative
and two flood partitionings drift), and each actor mints its own —
never the session's, which emulation shares between roles. The key
is exactly (pubkey, digest of the whole unsigned record, signature);
every structural bound still runs on every record, the certificate
is still judged in full inside the unsigned fields, and no memo is
the default, so an independent re-verification inherits nothing.
Coordinator ingest, consensus, both certificates and the oracle's
restore, peer evidence, judgment and offer all pass their actor's
memo. Counted in `tests/test_consensus_memo_fsync.py`, not timed:
after ingest the offer's consensus half makes zero BIP340 calls
(was 21) with the identical result object, acceptors and refusal; a
mutated signature, price, samples hash or pinned key is verified in
full and refused, a refusal is remembered as a refusal, 2,000
distinct invalid signatures across the roster leave the memo at most
14 + 7×16 entries and evict no honest positive, and eviction under
a tiny capacity costs one re-verification, never an answer.

Measured (`slot_budget.measure_memo_and_burn_store`; shared contended
machine, load about 7.3 falling to 2.1 on four cores, CPU time, one
seven-oracle sample): the offer's consensus half — consensus, the
certificate, the certificate again — 3.288 CPU seconds unmemoised,
0.001 after the 2.293 CPU seconds of ingest a coordinator already
paid inside its collects. The unsigned fields' construction beyond
that judgment was not re-measured and is not claimed; the oracle's
mirror saves its second certificate (the 1.12 charged above, all
hits by construction — same list, a line apart), not its first
judgment, which is where its records arrive. No constant moves:
`OFFER_BUILD_CPU_SECONDS` stays 3.392 as the cold-or-evicted ceiling
the oracle's wait must survive (a key's own valid flood can evict
its own quota; forged records cannot touch positives), the 11 and
the 60 stay, and shrinking a wait would buy no reserve anyway.

Fsyncs, finally measured on a real disk (this machine's btrfs, not
tmpfs; wall time, because fsync is waiting, and wall here includes
the contention stated above — the CPU column does not). One selected
oracle makes seven durable writes in one coordinator epoch (epoch,
proposal, acceptance burn, judged set, unsigned fields, nonce burn,
participant minted), each a whole-store rewrite: load, canonicalise,
file fsync, rename, directory fsync, the anchor the same again.
Fresh store, 5,060 bytes: 0.097–0.180 s a write, 0.821 s the epoch,
0.018 of it CPU. Against the conservative sum after the memo —
oracle 5.489 − 1.12 = 4.369, offer and result still charged at their
priced 5.307 with headroom, 1.324 s of the 11 left — a fresh store's
epoch fits on this disk. Progress checkpoints ride the waits, not
the allowance: median 17 ms, max 74 ms over 20, throttled to one per
0.25 s unless the stage changed.

And there the room ends, which is the finding. Nothing prunes the
burn store, and every write rewrites all of it. Seeded with 1,000
finished sessions (4,827,060 bytes) the same seven writes took
9.602 s of wall, 1.212 of CPU — the CPU alone nearly the whole
remainder. At 8,760, a year of hourly sessions (42,245,780 bytes):
82.603 s of wall, 14.018 CPU seconds — over the 11 in CPU before
any disk is consulted, over the 60-second reserve in wall on this
machine. Contention inflates the wall; it does not manufacture the
CPU, and a faster disk does not bound a term that grows with every
session an oracle ever served. So fsync room is proven for a young
store on this disk and disproven as a general claim: the unpruned
whole-file store is a liveness defect with a date on it, declared,
not absorbed. The fix is its own round and is safety work, not
tidying — acceptance and nonce burns may never be forgotten, so what
may be archived (finished session state), what must stay O(1) to
check, and how a rollback anchor covers both has to be designed,
not pruned by appetite.

Still named: that store design; operator disks and hardware (this
VM's btrfs is neither); the unsigned fields' residual beyond the
certificate; the gossip node's own ingest, which still verifies
without a memo (the oracle it feeds now has one); skew past 2 s,
the admission-cap flood, wide area and independent machines and
clocks, as above.

# Window and tier agreement before proposing (2026-12-18)

Labelled emulation of the agreement step in `window_agreement.py`,
closing the protocol half of the residue named in `scheduled_node.py`:
nodes fetch independently, so near a 20% boundary honest nodes could
select different windows or tiers and find no quorum in either
session. The module header is the specification; this note records
the choice, the measured numbers and what remains open. Nothing here
is deployed, no live venue fetch is exercised, no real funds.

## The choice, and why not the alternatives

- **Canonical derivation from a common fixed input — rejected.**
  There is no common input to fix: independent fetching is the
  security property, and pinning one node or venue as canonical
  reintroduces the single trusted source Round 0 refuses.
- **Voting on a named window — rejected.** A record that carries a
  window field lets its signer name any window for any reason; the
  published rule would become advice. Here no record names a window:
  oracles sign the five integer inputs the published rule reads,
  derived inside the constructor from their exact two-hour grid, and
  `stress_twap.select_attested_price` alone decides.
- **Adopted: the Round 0 shape, one step earlier.** Signed
  observations, componentwise lower medians of at least five usable
  observations (an honest majority under at most two Byzantine, so
  every median component lies inside the honest range), the published
  rule on those medians, boundary-band acceptance (a node concedes a
  trigger only if its own move is within one percentage point of 20%,
  exact integers; policy, not a measured revision statistic), one
  durably burned acceptance per slot, and a quorum certificate at the
  tier's own threshold (5 normal, 6 under the breaker, so a stress
  certificate proves the signing quorum exists). Two conflicting
  certificates intersect in at least three oracles; with at most two
  Byzantine and honest single acceptance they cannot both exist.

Regression, measured in the test: three honest nodes at -19.9% and
four at -20.1% built 3600-second and 900-second jobs respectively,
3 and 4 against a threshold of 5 — silence. With agreement: one
900-second decision, seven acceptances, and the 3600 node's job is
the agreed window with its own closes. A decision arriving after the
900-second latest start (+120s) is a declared slot failure, never a
fall back to the long window.

## Measured speed (shared CPU, 2026-12-18, pure-Python BIP340)

Signature verification dominates everything, and the numbers are
stated rather than hidden behind "fast":

- one observation signed: about 0.12-0.21 s; deciding seven
  observations: about 2.2-2.7 s; verifying a seven-acceptance
  certificate: about 1.5-2.3 s; agreed job build with an injected
  series: about 0.4-2.4 ms. One observation is 555 JSON bytes.
- Hostile cost: 7,000 records refused by length in about 0.05 ms
  (cap 28 per phase); a 100,000-digit integer refused by comparison
  in about 0.01 ms, never serialised; a 2 MB signature field refused
  by length in about 0.004 ms. Exact retransmissions are not
  re-verified (28 duplicates of seven records: about 9.4 s before,
  about 1.6 s after, same decision). The bounded worst case is 28
  distinct signed records, roughly 9 s of shared-CPU verification —
  declared, and the reason a deployment needs a real BIP340 library,
  not a smaller quorum.

## Honest limits and open residue

- **Driven over real TCP, and wired into the scheduled node
  (2026-12-18, later rounds).** `window_agreement_transport.py`
  carries observations and acceptances over the same mutually
  authenticated, sequenced channels as Round 0 gossip: pinned
  oracles only, verified store only (at most two records per oracle
  per kind), whole-store frames capped at 32 KiB with every bound
  before the work it bounds, per-peer slot budgets that survive
  reconnection, replay refused by the channel, and a named gate
  (`proposal_outside_agreed_window`). `window_agreement_socket.py`
  is the driver that was still missing: listen, dial configured
  higher peers, accept configured pinned peers only, push the store
  on connect and on change, decide when every observation is in
  hand and quiet or at the observation deadline (never earlier on a
  merely sufficient set -- differing quiet clocks would return the
  boundary split as a timing split), keep the same connections for
  acceptances, and end early only with a certificate *and* a quiet
  store, so an exiting node does not cut its neighbours' relay.
  One durable JSON result per slot (hard link, fsync, the verified
  records inside, re-verifiable without trusting the file); a
  result already on disk refuses a rerun. `ScheduledNode` takes it
  as the `agreement` callable built from the pinned config (gossip
  addresses reused sequentially, burn store, tier set id): a refusal
  is the slot's silence, never the solo window, and the job build
  still fetches again with the window fixed. Tested on loopback:
  five oracles (the smallest honest quorum) in a ring at the
  19.9/20.1% boundary converge to one 900-second root and a
  five-acceptance certificate at every node; an authenticated
  hostile peer (junk, replay, then an oversized length prefix) is
  banned, an 80-connection flood including an unpinned hello and an
  absent peer cost bounded work, and the deadlines -- not the peers
  -- end the slot in named silence. A real defect found on the way:
  the socket framing would buffer its ~1 MiB wire maximum for a
  protocol whose frames are kilobytes; `read_framed` and
  `receive_frame` now take `max_frame_bytes`, refused from the
  prefix at the protocol's own cap (32 KiB + overhead; 1 KiB for
  handshake flights measured at 103-207 bytes). Loopback is labelled
  emulation: no NAT, DNS, wide area, independent machines or
  operators. Valid-looking handshake floods are capped by attempts
  and pending counts, but each still costs a signature verification
  under the node lock; a slow peer's send can hold that lock for one
  io timeout, once, as in gossip.
- **The 60-second stress budget is still unproven in deployment.**
  Measured 2026-12-18, shared contended CPU (load ~3-4 on 4 cores,
  other work running), pure-Python BIP340, five-node ring in one
  process over loopback TCP: per-node attributed driver CPU
  5.5-6.8 s (handshakes, frame verification, decide, certify;
  change-driven pushes, 12-16 frames a node), wall 86.6 s -- that
  wall is five nodes' crypto serialised by one interpreter on a
  contended machine, not latency, and it must not be quoted as a
  slot time. Seven nodes in a ring keep two handshakes a node and
  add four records to verify and re-verify: roughly 8-10 s of CPU a
  node, an extrapolation, not a measurement. Hostile wire: a 5 MB
  prefix refused in about 0.08 ms with no body read, a frame at the
  cap read in about 0.03 ms, a stalled mid-frame peer dropped at
  its 0.3 s test timeout (300 ms measured), the hostile slot above
  ended at its 12 s deadlines with 0.8 s of node CPU. What the
  60-second budget still lacks, exactly: venue fetch time, wide-area
  rounds and independent machines, Round 0 after the agreement, and
  a seven-node end-to-end wall on uncontended hardware with a real
  BIP340 library. Late is silence, as tested.
- Liveness needs five present oracles (six under the breaker)
  converging on one observation set, and honest dispersion inside
  the one-percentage-point band; wider dispersion, split views or a
  missing certificate are silence and the next slot is the retry.
- Componentwise medians can combine values no single node observed
  together; each stays inside the honest range and the band bounds
  concession, but decision inputs are an agreement artefact, not a
  price. The price still comes only from Round 0 in the agreed
  window, so a wrong window was never the risk — lag loss, a stranded
  session or a wrong tier were, and the band bounds each to the
  boundary neighbourhood.
- Identity-key provisioning, unkeyed local burn files, one vault per
  scheduler and non-constant-time pure-Python BIP340 are inherited.

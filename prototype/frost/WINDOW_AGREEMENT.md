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

- **Wired to the authenticated channels (2026-12-18, later round).**
  `window_agreement_transport.py` carries observations and
  acceptances over the same mutually authenticated, sequenced
  channels as Round 0 gossip: pinned oracles only, verified store
  only (at most two records per oracle per kind), whole-store frames
  capped at 32 KiB with every bound before the work it bounds,
  per-peer slot budgets that survive reconnection, replay refused
  by the channel, and a named gate
  (`proposal_outside_agreed_window`) refusing any Round 0 proposal
  whose window or tier is not the agreed one. Tested: seven oracles
  in a ring at the 19.9/20.1% boundary converge to one 900-second
  decision root and a seven-acceptance certificate; a silent oracle
  plus an equivocator still yields one five-acceptance certificate
  with the equivocation in hand; below quorum, forged, other-slot,
  replayed and wrong-agreement records are named refusals; one
  handshake plus records frame runs over real TCP loopback through
  `socket_transport` framing. Still **not** built: a socket driver
  for the agreement window (listen/dial cadence and deadlines, the
  `round0_gossip_socket.py` shape), and `scheduled_node.run_slot`
  running the agreement before building its job — it still fetches
  again at job build (window fixed by the agreement; revised closes
  are Round 0's to judge). The in-memory driver is labelled
  emulation, not a network.
- **The 60-second stress budget is measured locally, unproven in
  deployment.** A 900-second slot opens at +60s and must start by
  +120s; fetch plus agreement plus Round 0 must fit. Measured
  2026-12-18 on shared, contended CPU with pure-Python BIP340:
  per-node agreement CPU 14.3-18.1 s (converge, decide, accept,
  converge, certify; six exchange rounds in a ring), ring handshakes
  16.8 s for seven serialised in one process (about 2.4 s per node
  for its two), serialised seven-node wall 111.2 s — that last
  number is one process playing seven nodes, not latency. So the
  agreement's own local CPU is roughly a third of the budget even
  contended and unoptimised; fetch, wide-area rounds and Round 0
  are **not** in that number and remain unproven. Hostile wire:
  5 MB refused by length, a 30,000-digit integer refused by the
  parser hook in about 0.2 ms, 5,000 records refused by length in
  about 13 ms. Late is silence, as tested.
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

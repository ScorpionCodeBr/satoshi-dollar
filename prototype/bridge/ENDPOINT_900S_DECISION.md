# Council record: the 900-second window, endpoint evidence, and why it stays unwired

2026-12-18. Internal technical decision, taken with numbers and
recorded here; no published constant moved, and nothing in this
record chooses an L2, a wrapped-BTC design, or any direction that
is the author's. Emulation only: no real money, no mainnet, no
deploy, no token.

## The question

The breaker slice wired the 6-of-7 booking tier and refused to gate
the 900-second window on breaker evidence, because the two 20%
triggers are different functions: `delta_hoh` reads hour-over-hour
1-hour TWAP and pauses minting; `delta_intra` reads the within-hour
spot move and selects which price is attested (DECISIONS.md section
3). The named remainder was "signed endpoint evidence plus a
council aggregation rule for `delta_intra`, then the 180-second
stress freshness bound beside it". This slice was asked to supply
the rule and, if the evidence is insufficient to adopt it, to build
the evidence and leave the tier off by registered decision rather
than force a policy. That second branch is what the numbers support.

## What was built

`endpoint_evidence.py` re-derives the endpoints from commitments
the oracles already sign. A Round 0 proposal's `samples_hash` binds
its exact sixty 1-minute closes under the oracle's pinned identity
signature; spot at the end of the hour is the last close of the
current hour, and spot at the start is the last close of the breaker
reference hour every priced record already carries. Evidence is the
opening of those two commitments — the closes themselves — and the
verifier re-hashes them, re-derives each TWAP against the signed
price, and reads the boundary closes itself. No new signing
surface, no stated endpoint, and a close moved one cent after
signing opens nothing.

The aggregation rule, registered:

1. **Paired ratios.** One `end_close / start_close` per oracle, from
   its own two hours. A median start over one set and a median end
   over another would invent a move no oracle attested.
2. **Exactly the certificate intersection.** Both hours are
   re-selected from their signed proposals, both quorum certificates
   re-verified, and closes are required for every oracle in the
   intersection of the selected subsets and for nobody else.
   Omitting a close to shop the median after the certificates exist
   is a refusal, not a smaller quorum; replay across vault, roster,
   type, tier or window verifies as nothing, because the sessions
   are derived, never presented.
3. **At least five paired oracles, lower median, strict line.**
   Under the consensus assumption of at most two Byzantine of seven,
   any five hold at least three honest, and the lower median of
   five, six or seven ratios lies inside the honest range. The
   indicated state is `|ratio - 1| > 1/5` on the exact rational:
   exactly ±20% does not fire, one cent past it does.
4. **No invented coherence constant.** The exact ratio spread is
   reported; a bound is enforced only when a caller supplies one.
   There is no default, because the repository holds no measured
   1-minute cross-venue dispersion to derive one from.

## The three numbers that keep it unwired

All three are recomputed in `tests/test_endpoint_evidence.py` from
the design's own arithmetic, not read back from the module.

**1. The signed band bounds no endpoint.** The 10 bps coherence band
is on a mean of sixty closes. A single close may deviate 6% inside
it, and with compensating closes the boundary close is unbounded at
zero TWAP deviation: the tests open a genuinely signed hour whose
TWAP is the quorum price to the cent and whose last close is one
cent. The median rule contains two such oracles — a calm honest hour
with boundary closes at one cent and at ten times the price still
indicates the honest median — but nothing in the signed data
contains honest disagreement, and honest disagreement is the input
a spread bound would need.

**2. The boundary is worth shopping, and dispersion is unmeasured.**
On the candle grid a linear −20% hour prices the 1-hour TWAP at
539/6 = 89.833% of the start and the 900-second TWAP at 247/3 =
82.333%: the window choice at the exact trigger is 45/539 =
**8.349% of the attested price**. Seven honest ratios spanning
25,000/39 ≈ **641 bps** around the line (0.78 to 0.83) indicate
different windows depending on which five a coordinator gathered
before the certificates burned — a choice the verifier cannot see,
since it can only refuse omission after the fact. The 641 bps example is not
a fantasy scale: the locked crash months measured worst three-venue
1-minute spreads of 7.69% (May 2021) and 5.73% (May 2022), with
disagreement arriving with the crash. What has never been measured
is the quantity the rule needs -- the dispersion of paired
per-oracle boundary ratios, each oracle's close already a
cross-venue median, through stress hours. The locked three-source
minutes can support that measurement; it belongs to the backtest
area and does not exist yet. Choosing a spread bound today would be
inventing it, and wiring without one hands whoever assembles the
session an option worth up to 8.349% at the line.

**3. The intersection is not always live.** A 5-of-7 current hour
and a 5-of-7 reference hour can intersect in **three** oracles;
6-of-7 and 5-of-7 in **four**. Five paired oracles is the minimum
the median argument needs, and a lower median of four is two
Byzantine oracles' to place — so the rule as built refuses ordinary
honest quorums rather than guess. Beside that, data availability:
a hash makes substitution detectable, it does not make closes
available, and no transport in this repository publishes them. An
oracle that withholds its closes withholds the trigger.

## Decision

The 900-second window **stays unwired**. `STRESS_WINDOW_WIRED` is
`False`, the wired price remains the 1-hour TWAP at either booking
tier, and a crash record still prices with its whole lag — named,
not hidden. The evidence and the aggregation rule are built and
tested so that adoption, when it comes, is a measurement and a
format change, not a new design.

What adoption still needs, in order:

1. **Measured endpoint dispersion** — cross-venue 1-minute boundary
   closes through real stress hours, on a locked series with source
   and date — and a spread bound chosen from it, with the calm-hour
   false-positive rate beside it.
2. **A liveness guarantee for five paired oracles**: either a paired
   endpoint session signed as one act, or closes availability plus a
   rule that a price quorum and its reference share five by
   construction. Which one is a council question the dispersion
   numbers should inform.
3. **A record format carrying both prices** — the 3,600-second TWAP
   the breaker reads and the 900-second TWAP the trigger would
   attest, each certificate-checked, with the 180-second stress
   freshness bound enforced beside the shortened window and the
   endpoint digest committed where the reference digest already is.

Until the first item exists, items two and three would be wiring
around an unmeasured constant. The honest remainder is smaller than
it was — the endpoints are signed evidence now, and the rule is
written — and it is still a remainder.

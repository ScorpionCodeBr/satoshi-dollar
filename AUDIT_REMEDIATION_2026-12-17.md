# Audit remediation — 2026-12-17

**Status: remediation implemented in simulation, regtest, and local
emulation, with named wiring gaps (see "What is not closed"). Not
deployed, no token exists, no real funds, no code externally
audited.** The redesigns below are not one running system yet: the
guarded L1 vault, the v3 oracle protocol, and the emulated engine
are each proved at their own level, and the seams between them are
listed exactly instead of being papered over. This record does not
authorize any deployment; that remains a separate express decision
by the owner.

## Method

Two independent audit passes examined the repository at the same
commit: one multi-front pass (mathematics/economics, security and
threat model, internal consistency, spec versus implementation and
tests, legal/regulatory and promise language, extreme cases), with
an adversarial verification round that tried to refute its own
critical and high findings; and one independent document sweep
(28 findings) that also proposed formal remediation constructions.
The two were then reconciled finding by finding against the actual
repository — code, not only prose — because an audit can be wrong,
stale in places, or right about a finding and wrong about its
severity. Where they disagreed, the repository decided.

The owner's instruction for the remediation: value judgment
delegated, implement what is feasible, verify everything before
publishing, and classify every claim honestly. The classification
used throughout this repository from here on:

- **PROVEN** — demonstrated by code, tests, or a rehearsal whose
  evidence is in the repository, within the bounds stated.
- **FEASIBLE AND IMPLEMENTED** — a real construction, implemented
  in simulation, regtest, or local emulation; not a live system.
- **PLAUSIBLE CONJECTURE** — a named, implementable path that has
  not been demonstrated here.
- **IMPOSSIBLE TODAY** — cannot be fixed inside this project with
  what exists now (for example, post-quantum signatures on
  Bitcoin, or making a human judgment autonomous by wording).

## Judgment, plainly

The DLC payout arithmetic was correct; the stablecoin around it did
not close. "v1.0" had meant the design documents and prototypes
finished against their own stated scope — a Signet rehearsal and
local emulation — and the audits showed how much of a fungible
dollar that scope had quietly not included: a secondary holder's
enforceable claim, extinction of the token at settlement, the two
DLC parties spending collateral cooperatively after mint, oracle
price consensus, exits outside the DLC range, a closed fee circuit,
and custody of the insurance fund. Most of these need no attacker.
None of this makes the earlier work worthless — the measured
prototypes are what made the findings checkable — but the public
language promised a finished system's properties, and that language
has been corrected wherever it appeared, without killing the design
goal and without declaring anything resolved ahead of evidence.

Both passes agreed on the core economic and oracle findings. Each
also saw things the other missed, and each overstated something:
severity labels in particular were re-judged for an undeployed
prototype (a non-constant-time Python prototype that holds no keys
of value is a deployment blocker, not a live critical; a dated work
log keeping the test counts it observed is history, not drift).

Value judgments that shaped the fixes, so a reader can disagree with
them knowingly: our own audit's collusion, tails, and unauthenticated
entry-price findings were right and the external pass missed them;
the external pass's fee-circuit, TWAP, subset, and roll-cost findings
were right in direction and mostly in number, but three of its
proposed constructions were rejected on evidence — a global
per-epoch FROST nonce (insecure: one scalar across sessions leaks
the secret), a USD-fixed stability buffer (half-funded at the floor:
it needs 2·gamma·C, not gamma·C), and "multiple disjoint subsets"
for 5-of-7 (no two disjoint 5-subsets of 7 exist; real tolerance of
two failures needs every subset). Its ~275 vB cooperative roll and
~$51,600 minimum vault were a conjecture presented as a measurement;
measured numbers replaced them below. A 300-second TWAP was not
adopted: it buys a measured lag reduction with an unmeasured
manipulation surface.

## The redesign in one paragraph

A vault that backs a token third parties hold cannot be a 2-of-2.
The v2 guarded vault ([prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md))
has an unspendable NUMS internal key and one tapscript leaf —
user + hedge provider + at least 5 of the 7 oracle operators'
individual keys — with every settlement transaction adaptor-
pre-signed by the guards before funding, tails included, the holder
leg paying an escrow rather than the original user, and refunds by
decrementing timelocks. The v3 oracle protocol adds Round 0 price
consensus (signed proposals, evidence root inside the signed bytes),
removes the 4-of-7 tier from the format itself, and authenticates
the entry price. The engine closes the accounting the L1 cannot see:
a pre-funded stability buffer, escrow obligations with pro-rata
socialized loss, single-cycle BULL2, and a secondary-holder forced
redemption queue. Each piece is proved at its own level; they are
not yet wired into one system, and the gap list says where.

### Trust model of the guarded vault, exactly

| Coalition | Can it steal a vault? |
|---|---|
| User + hedge provider (or one person, two keys) | **No.** No guard signature exists over anything but committed, adaptor-locked CETs and the timelocked refund. Bitcoin Core rejected the theft in regtest. |
| The pair + 4 guards | **No.** The leaf requires 5. Core rejected it. |
| 5 guards alone | **No** for a vault (both party signatures missing). **Yes** for escrow settlement proceeds: declared threshold custody, because Bitcoin script cannot see rollup burns without covenants or a ZK bridge. A long CLTV fallback bounds dead-guard loss. |
| 5 guards + user + hedge provider | **Yes**, arbitrarily. Declared. |
| 5 oracle operators (the same people) | Could already attest the floor and direct a v1 vault to the user leg. Reusing the oracle set as guards adds timing and destination freedom to a coalition that already had the money, not a new coalition; a separate guard set would add one. |

Named assumptions: somebody broadcasts the attested CET before the
earliest refund unlocks (maturity + 7 days; a P2A anchor lets anyone
pay the fee); guards verify terms and the signed entry price at
setup instead of blind-signing; guards see every vault's terms, a
privacy cost v1 did not have; the escrow is threshold custody until
covenants or a ZK bridge exist. "No custodian" is therefore still
not a true sentence about the whole system, and this repository no
longer says it is.

## Findings, classification, and state

Suite counts live only in the README tables (enforced by
`scripts/check_docs.py`); evidence below names code and rehearsals,
not restated counts.

| Finding | Class today | State and proof |
|---|---|---|
| Cooperative Taproot key path: user + hedge provider can spend collateral after mint | **PROVEN** (regtest) | Guarded vault v2: NUMS internal key, one leaf (user + HP + >=5 of 7 individual guard keys), guards adaptor-pre-sign all CETs before funding. Bitcoin Core v32.1 regtest, 8/8: pair-only and pair+4-guards theft rejected, wrong-outcome CET rejected, honest CET confirmed. `prototype/satd-vault/src/guarded.rs`, `prototype/regtest/rehearse_guarded.py`. Live guard policy is specified, not a running service. |
| Settlement pays BTC without extinguishing the token | **FEASIBLE AND IMPLEMENTED** (emulation + escrow in regtest) | Holder leg pays escrow, never the original user; `record_l1_settlement_without_roll` books the escrow obligation, redemption burns SATD against it, shortfall enters a pro-rata socialized-loss pool (no first-come race, tested). The engine books attested L1 proof ids; it does not verify Bitcoin transactions. |
| Secondary holder has no enforceable claim; partial redeem has no L1 counterpart | **FEASIBLE AND IMPLEMENTED** (regtest escrow payout; emulation queue) | Escrow paid a secondary holder who was never a party, confirmed by Core. Partial claims are accounting against escrow, not fractional L1 outputs — that is the honest shape, with threshold custody declared. |
| Tails: below 0.5x nothing unlocks, above 2.0x no event type | **PROVEN** (code, tests, regtest) | 603 outcomes: tail-low + 301 core + 300 upper to 8.0x + tail-high; every positive attested price maps to exactly one pre-signed outcome; above 8.0x clamps to the 8.0x split (clamp, not peg). Integer waterfall in `simulate.py::cet_payout_sats`, conservation exact from 0.1x to 10x. |
| Unauthenticated entry price and oracle set; bridge double-mint | Entry price **PROVEN** in code; bridge **PLAUSIBLE CONJECTURE** | Rust `verify_p0` (pinned set, exact P0, fresh window; inflated P0 and self-made set fail) and v3 `verify_entry_price` (pinned canonical set, exact by default). Whoever pins the canonical set is still a real decision. The L1-to-rollup bridge is not a protocol here; double-mint exclusion on a real rollup is not demonstrated. |
| Stability-fee circuit does not close | **FEASIBLE AND IMPLEMENTED** (simulation + emulation; L1 wiring gap named) | Buffer pre-funded in BTC at cycle start, fixed in satoshis, per-cycle negotiated rate (3%/yr is a reference, 0 is legal), subordinated to the holder by waterfall; mint/redeem fees split 50% fund / 30% keeper pool / 20% oracle pool; rolls are free by decision. The buffer is **not yet inside the Rust guarded CETs** — see gap list. |
| No price-consensus protocol; samples not committed | **FEASIBLE AND IMPLEMENTED** (protocol + tests; transport in local emulation) | Round 0 (`prototype/frost/price_consensus.py`): aligned 1-minute candles, identity-signed proposals, 10 bps coherence band (policy, not measured), lower median, evidence root and session id inside the v3 signed bytes, quorum certificate, equivocation proof. `prototype/frost/round0_transport.py` (2026-12-17) carries proposals, the relayed set judged by each oracle, burn-first acceptances and the v3 fields over the authenticated channels, no v2 mode, downgrade refused — in-memory local emulation, those sessions not exercised over TCP. |
| Designated signer sets: "5-of-7" tolerates zero offline designated signers | Combinatorics and decision **PROVEN** in code; wiring **not done** | `subset_coverage.py`: real tolerance of two failures needs all 21 normal + 7 stress grids = 8,428 CETs per vault on the 301-step core grid (one-failure: 3,311). The external audit's global epoch nonce is insecure; a per-vault variant is a conjecture. Combined and decided 2026-12-17 (`prototype/coverage/DECISION.md`): normal tier only, 21 subsets × 603 outcomes, 601 distinct transactions, five guard signatures per point, whole-bundle verifier. Rust/FROST wiring and regtest not done (gap list). |
| 4-of-7 fallback unconditional on L1; 50/50 refund; stress tier is booking policy | **FEASIBLE AND IMPLEMENTED** | v3 format has no 4-of-7 key at all; the real L1 threshold of the guarded leaf is 5-of-7; stress remains a booking rule and is labelled one. Refunds use decrementing timelocks at attested prices (crash refund pays escrow everything, proved in regtest). A refund that cryptographically knows it is the last price: **IMPOSSIBLE TODAY** without covenants. |
| TWAP residual lag, maturity on the 1-hour window, two 20% triggers | Lag **PROVEN** arithmetic; mitigations implemented in policy code | Stress window extended to maturity, stress freshness 180 s, roll checks every 600 s, triggers named `delta_intra` / `delta_hoh`. Two labelled models, never mixed: keeper/audit reference (window ends at -30%, delay falls at 30% of hour-end spot/h) 900 s = 5.085%, +600 s = 9.831%, adopted +180 s = 6.508%; `simulate.py` model (total -30% at settlement, original absolute rate) 900 s + 600 s = 11.11%, adopted 900 s + 180 s = 6.98%, unadopted 300 s + 180 s = 3.78%. Same arithmetic, different anchor and delay rate. |
| Tradable BULL2 reintroduces custody and rewards abandonment | **FEASIBLE AND IMPLEMENTED** (emulation; HP escrow on L1 is a gap) | BULL2 is a single-cycle claim on a locked leg, no uncapped top-up obligation; the HP leg distributes to BULL2 holders of record, so selling and walking away receives 0 (tested). The guarded CET still pays the HP script it is given; an HP-leg escrow output is in the gap list. |
| Forced exit: vault user only, attested clock, no L1 release | **FEASIBLE AND IMPLEMENTED** (emulation only) | Any holder, SATD locked at request, 1,008 Bitcoin blocks, strict FIFO against oldest vaults, loss share applies. L1 inclusion proof and a real rollup testnet exit are not demonstrated; censorship resistance stays a **PLAUSIBLE CONJECTURE** until they are. |
| Insurance fund: custody, unit, slow-decline melt, first-come race, orphan sink | Accounting **FEASIBLE AND IMPLEMENTED**; custody unresolved | Pending SATD fees and a satoshi reserve are separate units, swept explicitly; loss is pro-rata; the sink has named recipients. With free rolls the fund takes 17.50 years to target at zero churn (1.81 years was the counterfactual with charged rolls), so seeding is a real requirement, not a detail. Who holds reserve keys is still open — threshold custody if it exists. |
| Price sources: centralized venues, 2-2 split attests an unfiltered median | Fail-closed **PROVEN** in code; source set **not fixed** | Fewer than three agreeing venues is no price, identically in the oracle and `simulate.py` (the old fallback attested $76,500 with the market at $63,000). Cost stated: three venues present, one outlier, no price. The source-set gate fails today and says so (three reachable centralized venues, one kind). |
| Nonce burn persistence, state rollback, DKG liveness, non-constant-time Python | Burn **FEASIBLE AND IMPLEMENTED**; rest limits | `evidence_burn_store.py`: durable decision burns (one evidence root per session, one outcome per vault/tier), checksum + optional anchor. Rolling back store and anchor together still un-burns; no external monotonic witness. Audited constant-time crypto is a deployment blocker, not done here. |
| Pre-signed fixed fees vs a congested fee market; keeper/oracle pay, stake, slashing | Anchor **PROVEN** in regtest; stake/slashing **PLAUSIBLE CONJECTURE** | P2A anchor output lets anyone CPFP a stale fee. Keeper/oracle fee pools exist in the engine. Trustless slashing without covenants: **IMPOSSIBLE TODAY**; a bond must exceed C per vault and needs a custodian, so it complements guards, never replaces them. |
| Immutable caps that rise on judged evidence | **FEASIBLE AND IMPLEMENTED**, wired to mint 2026-12-17 | `prototype/engine/supply_cap.py` + `token_ledger.activate_vault`: total supply, system accounts included, never passes the tier; rolls and exits are never gated; heights never regress (the unwired machine accepted an adverse event at block 0 and advanced at once); an internally booked loss dirties the clock by itself until a heighted record restarts it. Tier gate only — the stake-coverage gate is separate and this engine cannot check it. "Depeg" input is an attested event, so the machine is only as honest as that attestation. Judged conditions made autonomous by wording: **IMPOSSIBLE TODAY**. |
| L1 roll cost and economic minimum vault | **PROVEN** measurements, labelled | v1 sequential roll 632 vB measured on Signet (base 518 vB); guarded v2 single-transaction roll 339 vB measured in regtest (CET 352, tail-low 309, escrow 254; +~58 vB calculated per top-up input). At 20 sats/vB, $90,000 example, 0.50%/yr budget: minimum vault $118,636 v1 sequential, $97,236 v1 base, $63,635 guarded as measured, $74,523 guarded with one calculated top-up. Guarded figures exclude the not-yet-wired buffer outputs, so they are floors. ~275 vB cooperative v1 remains a **PLAUSIBLE CONJECTURE**, never a default. |
| Monte Carlo: intra-week rolls, Gaussian paths, no backtest | **FEASIBLE AND IMPLEMENTED** (path engine); backtest **data half done** | `simulate_price_path` checks the +-30% trigger at every observation (exact for the observed path), tail math, walk-away as a labelled scenario rule; jump (Merton-style) paths labelled as a model, not data. A real 4h series (2020-01-01 to 2026-12-17, 15,255 bars, provenance enforced by the loader) is replayed in `prototype/backtest/` (2026-12-17): holder loss $0 at closes over 365 legs, worst 7-day window 0.5301x, 21 dead days break the floor at closes, availability the measured failure. Intra-bar extremes, the median/TWAP price, slippage, real hedge-provider behaviour, fee-rate history and snapshot terms remain owed (gap list). |
| Double rounding in step selection; 1-satoshi divergence | **PROVEN**, one rule everywhere | Exact integer distance, midpoint ties to the even step, floor payout, conservation strict — identical in Rust, the oracle, FROST outcome v2, and (integration, 2026-12-17) the CLI ledger, each with boundary tests. Minimum core collateral 662 sats, not 661. |
| Circuit breaker contradiction | **PROVEN** (code) | Fixed in docs, both languages, with a check_docs trap: the breaker pauses minting, never redemption. |
| Post-quantum risk absent | **IMPOSSIBLE TODAY** to fix inside this project | Whitepaper §10.1, both languages; SATD claims no quantum resistance. |
| Status/version drift, promise language, arithmetic slips, fictional layout | **PROVEN** against the repository | Fixed surgically, both languages where applicable. Versions bumped where behaviour changed: `satd-vault` crate 0.2.0, engine store format 3 (older files refuse; no production state exists). No release is claimed. |
| Documentation CI | **FEASIBLE AND IMPLEMENTED** | `scripts/check_docs.py`: anchors, English/Portuguese table parity, README tables as the single source of suite counts, CONTRIBUTING coverage, contradiction traps; dated history exempt by name. |
| Legal/regulatory characterization | **PLAUSIBLE CONJECTURE** at best | No deployment, no offer, no legal advice here; promise language corrected. A real legal review is post-v1.0 and human. |
| External audit, live oracle set, real rollup exit, mainnet | **IMPOSSIBLE TODAY** inside this repository alone | Post-v1.0, express owner decision required. |

## What is not closed

One list, so nobody has to reconstruct it from four fronts:

**Update 2026-12-18 (second parallel round; the items below keep their
history, this paragraph is the current residue map).** Buffered funding
is now gated by the party (U+HP) signature set and the signed initial
refund (envelope field and digest, fail-closed whole-set hook, guard
keys committed, vault leaf re-derived, refund bytes re-derived with all
nine setup signatures, nonce reuse refused; the unbuffered form remains
txid-only and is labelled not verified). Buffered escrow observation
and both-leg distribution exist in labelled emulation, with BULL2 burn
evidence defined and single-use nullifiers across vaults and legs (the
signed-observer seam, keeper/oracle fee scripts and change chaining
remain). Live-vault redeem is wired in the emulated bridge: strict FIFO
compelled settlement only for the shortfall, the split re-derived from
terms and tags for compelled vaults -- voluntary recovery escrow stays
bounded on purpose, so exactness is not claimed for every escrowed coin
-- with the forced-exit reserve untouched; real L1 compulsion, roster
rotation and threshold custody remain open, and no rollup is chosen.
March 2020 hourly TWAP was measured on real one-minute closes from
three sources (source C proved unavailable for 2020, never four): 715
of 744 hours attested, the crash hours refused with ten hours of
blindness, the floor never attested yet five legs at or below 0.5x in
minute medians before they could exit -- saved by the rebound, not the
design. New named flaws not yet fixed: the oracle bootstrap stamps a
candle close with its open time, and the engine/unbuffered redemption
fee can be avoided in 999-cent pieces. No item 1-8 is closed without
qualification; 9-11 remain honest external limits.

**Update 2026-12-18 (later rounds the same day; this paragraph
supersedes the residue sentences above where they conflict, the
items below keep their history).** The two flaws named just above
were fixed first: the oracle bootstrap stamps a candle close at its
close instant (open + 60 s, in-progress and future candles dropped;
historical samples keep their stamps), and one ceiled redeem-fee
formula serves the engine's redeem, forced exit, escrow and FIFO
forced redeem and the unbuffered guard, so 999-cent slicing dodges
nothing (the buffered form keeps its cumulative rational in
satoshis; the two agree on the rate, not to the satoshi; named
limits of that fix -- fund-share floor starvation by slicing,
mint-fee floor cross-ledger, manual close without a maturity gate
-- stand in the engine record). Then four fronts: (1) the
unbuffered funding form is refused by council decision, exact
policy buffer only (`funding/UNBUFFERED_DECISION.md`); the hidden
flaw found was wider than the label -- a shrunken 1,653-sat
canonical buffer, 25.9% of policy and still 602 distinct
transactions, funded before the gate; zero, shrunken and inflated
buffers are now refused by name in the builder and by the
independent verifier's own arithmetic, constants pinned to the
guard and engine sources. The unbuffered Rust form and guard policy
remain proof artifacts, not funded paths; retiring or re-scoping
the unbuffered guard policy is still open. (2) May 2021, May 2022,
June 2022 and November 2022 were measured at the March 2020 TWAP
engine unchanged, three sources, never four: floor never attested
or printed in a minute median in 2,235 trigger legs, 21 of 2,928
hours refused with an 8-hour blind gap in May 2022, and the
15-minute stress window and the breaker never fired in any of the
five crash months (largest attested within-hour move 7.74% against
a line of strictly over 20%; refused hours have no attested move).
Whether 20% is the right line is a design question these numbers
pose with evidence; the line was not moved. The bootstrap-stamp fix
moved no backtest number, because the replay already stamped
closes at the close instant -- re-run at integration, numbers
unchanged. (3) Roster rotation exists in the emulated bridge
(`bridge/engine_rotation.py`): verified 1,008-block timelock read
from the canonical L1, a re-verifiable certificate under a rule
pinned at genesis or absent, the one rule built being quorum
continuity (5 of the outgoing 7 identity keys plus acceptance from
every successor key), vaults keeping their birth roster, books
summed across the switch, theft halt dropping a pending rotation.
Which rule a deployment should pin -- who decides the successor
roster -- and whether any recovery rule should exist below five
signing keys are the author's open decisions, recorded and not
adopted here; building quorum_continuity is a mechanism, not a
philosophical adoption. Under it a set that cannot sign cannot
rotate: births stay stopped, only the price-free exits are
guaranteed. Shard rosters do not rotate, the stress tier and
verified tribunal bonds remain open, and no L2 or wrapped-BTC
direction was touched. (4) The funding builder ran end to end in
Bitcoin Core regtest (`regtest/rehearse_funding_builder.py`, 22/22
checks, Core accepted 3 and rejected 6): funding mined at 264 vB
with the bundle's txid intact, the bundle's own initial refund
spent after its slot-0 locktime. Seams, named: the builder builds
no witness, so input signing is an external wallet act; the guard
adaptor signatures were the labelled hash-tag doubles, because no
producer announces and signs 21 x 603 oracle points yet; no CET
settlement, no CPFP of a stuck funding transaction, no transport
or confirmation tracking. Denominator, declared: the code-only
queue is items 1-8 below, and **0 of 8 is closed without
qualification** -- every item keeps a named remainder in its own
record (producer and announcement provenance, transport beyond
loopback, guard rotation and sighash cryptography, verified bonds,
stress tier, censorship and threshold custody, four-source and
boundary-crossing backtest months, among the rest); no percentage
is claimed beyond that count. Items 9-11 remain honest external
limits, never a denominator. Nothing deployed, no real funds, no
mainnet.


**Update 2026-12-18 (fourth parallel round).** (1) The unbuffered guard
policy is retired, and it was worse than "still open": the buffered
policy node inherited all six unbuffered acts and really signed the
canonical unbuffered setup, BIP 340 verifying under the pinned guard
key -- "the guards will not sign" was false in the guard until this
round, and one existing test asserted that downgrade. One form now,
fail-closed at one chokepoint, including over pre-retirement state;
historical proofs labelled and statically unreachable from policy.
Unbuffered Rust/verifier artifacts remain proof artifacts that sign
and fund nothing. (2) Stress boundaries measured on the locked real
series: the 20% line reads the clock-hour endpoint move (15 minutes
is only the window that would be attested); exactly 1 of 217,978
rolling 60-minute windows crossed it (2021-05-19, -21.85%), the clock
missed it and the sample gate would have refused it anyway. The
measured defect is the variable, not only the height: 53 attested
hours had TWAP lag over 2% and a 5% endpoint line misses 40 of them.
No constant moved; recommendation recorded for council (source
redundancy first, lag variable if anything), calm-month false-positive
rate and manipulation pricing still owed. (3) Combined bridge stress
exercised in labelled emulation (breaker, half-price settlement,
concurrent run, refusal barrage, failed set, rotation, FIFO compulsion,
terminal halt bank run): books exact to the satoshi, no first-mover
advantage, no defect found in two scenarios -- not a search. The
900s/6-of-7 stress tier stays unwired for a now-named structural
reason: the record carries no breaker-at-time evidence. Verified
bonds remain open. (4) CPFP of a stuck funding transaction rehearsed
in Bitcoin Core regtest 13/13: parent frozen at 300 sats/264 vB,
stranger anchor pin replaced, package priced by Core at 50,300
sats/415 vB, funding txid and vault exact and live. Measured
corrections: anchor-only child is 61 bytes and refused tx-size-small;
v3 over a v2 parent is a TRUC violation; and "no RBF" was false under
full-RBF (abort possible, never theft). Funding witness remains a
wallet act by design. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items 9-11
honest external limits. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (fifth parallel round).** (1) Announcement
provenance: the pinned adaptor points are now produced by the gate,
never accepted from a caller -- each operator BIP-340-signs its whole
canonical nonce list (9,045 pairs, bound to vault, set, epoch, P0,
time) and all 12,663 points are re-derived; before this a caller could
pin points from scalars it knew and settle any CET at will. Hidden
flaw named, not yet fixed in its home: the frost v2 nonce-reuse check
compares whole encoded points, so a negated nonce point passes there
(the new gate keys on x and refuses it). Distributed announcement
transport, the Rust producer and an external time anchor remain.
(2) Breaker-at-time evidence wired in the emulated bridge: priced
records v2 carry the signed previous hour, the tier is re-derived and
enforced exactly (breaker: 6-of-7, no mint; calm: 5-of-7; omission and
v1 priced records refused). The 900s window is a different 20%
trigger (intra-hour spot, not hour-over-hour TWAP), so gating it on
breaker evidence would have been a silent policy change; it stays
unwired pending signed endpoint evidence and a council aggregation
rule, and a crash still prices the 1-hour TWAP with its whole lag.
(3) Funding confirmation tracking: broadcast is not alive. Live only
at 6 confirmations re-derived from headers, merkle and raw bytes;
reorg demotes, double-spend abort is terminal, and a stuck funding's
free option on P0 expires at 6 hours (Core regtest 14/14). No minter
calls require_live yet -- the gate exists, the mint wiring does not.
(4) Calm false positives and manipulation shape measured on the locked
real series without inventing a calm-month rate (no calm minutes are
locked): 0 firings of any candidate line in 885 calm attested hours,
exact 4h impossibility bounds for calm months, and a lag-over-1% line
disqualified by attacker choosability (3,345 of 3,346 silent hours),
not by false positives. No constant moved; calm-minute collection and
dollar manipulation cost (no volume or book in the data) still owed,
and a spec table's round 1.00% two-source cap is really 1.0101% up /
0.9901% down, recorded in the backtest area. Denominator unchanged:
**0 of 8 closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits. Nothing deployed, no
real funds, no mainnet.

**Update 2026-12-18 (sixth parallel round).** (1) The negated-nonce
flaw was fixed at its home and in six siblings: frost v2 builder,
strict parser, transport coordinator and scalar checks now key on x /
the canonical scalar (9 regressions failed before, pass after;
103+3 targeted tests). Freshness across announcements remains the
caller's duty. (2) Mint wiring built funding-side: live re-derived at
the birth instant (never a cached verdict), tip freshness, policy
floors, maturity gate, one outpoint one birth read from the ledger
(funding 96 tests). Measured before: broadcast-only mint, the same
outpoint minting twice, 30-day-old evidence answering live. The
emulated bridge `_birth` and rolls remain unwired, and a direct ledger
call still accepts an opaque proof -- named, not papered over.
(3) Signed 900s endpoint evidence and the council aggregation rule
exist in the emulated bridge (two signed samples_hash openings,
paired ratios, exact strict line; 11 tests), and the tier stays
unwired by registered numbers: the 10 bps TWAP band does not bound an
endpoint, window choice at the trigger is worth 8.349%, paired
dispersion is unmeasured, and 5-of-7 intersections can be 3. A crash
still prices the 1-hour TWAP with its whole lag. (4) The two-source
median cap was corrected at the origin everywhere (1.0101% up /
0.9901% down, honest sources equal), the published median tables are
locked to the code by test (backtest 97), and three sibling
divergences were fixed, including a spec row still attesting through
the retired fallback. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items 9-11
honest external limits. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (seventh parallel round).** (1) Live at birth
wired in the emulated bridge: mint and roll re-derive live on the
bridge's own verified chain against the operator's clock (7,200-second
tip policy) and raw mempool evidence, opaque verdicts refused, a
`live_at_birth` certificate in the registry -- measured before, a
1,129-day-old tip minted 100,000 cents whole. Literal wiring to the
funding tracker was refused with numbers
(`prototype/bridge/BIRTH_LIVE_DECISION.md`): disjoint transaction
formats, and eight satoshis apart on the canonical vault
(22,228,623 vs 22,228,615), so calling it would have been fiction.
Residues named: one transaction format under both verifiers, the raw
engine door still accepts an opaque proof, exits gained no wall-clock
gate. (2) Paired endpoint dispersion measured on the locked real
series (`prototype/backtest/ENDPOINT_DISPERSION.md`): no practical
max-minus-min band closes the flip -- any finite band is a Byzantine
veto, quorum shape is what limits shopping; only 1 of 35 rolling
stress windows attests at both ends on three venues, attesting
envelope at most 306 bps rolling, exact caps 408.12/832.90 bps. The
900s tier stays unwired by those numbers; the fourth venue and live
sampling remain unmeasured, and a crash still prices the 1-hour TWAP
with its whole lag. (3) Verified tribunal bonds
(`prototype/engine/verified_bonds.py`): bonds re-derived at every
birth from an emulated tribunal chain, fail-closed -- a typed 1e9-sat
bond nobody locked was accepted before. The wired bridge still
records genesis-pinned `bonds_sats`; that wiring, real contract state
proof and the bond-asset price source remain. (4) Durable Round 0
oracle restart: committed epoch, proposal and participant state in
the mandatory burn store, the nonce commitment finally burned on
this path, restore re-verifying signatures (6 regressions failed
before, pass after -- self-equivocation, forgotten epoch, unburned
nonce, divergent copies). `Round0Oracle` now requires a store with
the state methods; every caller in the tree passes the real
`EvidenceBurnStore`. Labelled local emulation: no live network,
supervisor, discovery, deployment configuration or gossip; rollback
of store plus anchor still un-commits. Denominator unchanged: **0 of
8 closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator.
No new percentage is claimed; "100%" remains only the declared v1.0
scope (design plus prototypes), never a deployable stablecoin. The
author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery rule
below five signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (eighth parallel round).** (1) Verified bonds
wired literally at the bridge birth: version 3 mint/roll records
carry the whole emulated tribunal chain (`tribunal_blocks`), genesis
pins no bond number, the engine verifier re-derives the shard locks
at the operator birth instant, ancestry-checked against the last
accepted tip, converted floored at the re-derived bitcoin price and
the operator's `bond_price_source` attestation, and the certificate
is persisted. Measured before: 10,000,000,000 sats per judge typed
at genesis, 100,000 cents minted against a 1,500,435-sat charge per
judge with no lock anywhere, a bond drained after genesis not even
expressible. Seized, absent, stale, forked or price-shrunk bonds now
refuse fail-closed (6 new tests; bridge 113 by loader). Labelled
emulation: no real contract state proof, no L2 chosen, the bond
price attested, drift seen only at the next birth. (2) The opaque
engine door got a genesis birth-proof regime
(`prototype/engine/birth_proof.py`): pinned secp256k1 verifier keys,
a confirmation floor of six the declaration cannot lower, no off
switch, a signed certificate over exactly the resolved birth,
re-derived and signature-checked by the engine and replayed by
`audit()`, and an unconditional lock nullifier in both regimes --
one proof, one birth. Measured before: an invented string minted
1,000,000 cents, the identical string minted a second vault to
2,000,000, and a roll birthed a successor on another invented
string (engine 237 by loader). Residue named plainly: the regime is
opt-in at genesis, so an undeclared ledger still states the opaque
string; making it mandatory needs the bridge and funding callers to
pin keys at construction and sign after their own live checks, which
is not wired yet. (3) Pinned deployment configuration and a local
node supervisor for Round 0 (`prototype/frost/round0_node.py`): one
operator-pinned digest covers roster, succession, tier parameters,
endpoints, paths and policy, validated fail-closed before any
socket; a high-water file refuses old or forked generations, any
identity or store-path change, and a store lost after starting; the
supervisor owns one child process per session job, SIGKILL
mid-epoch plus a revised candle re-offers the identical proposal
and finishes, and a kill after the durable FROST mint never re-mints
a nonce (5 new tests; frost 502 by loader). Measured before: an
oracle constructed over a roster pinning an attacker's key under
coordinator 0, and a typo'd burn-store path on restart signed a
second different proposal, both verifying. Loopback emulation only:
no discovery, gossip or live network, and joint rollback of state,
store and anchor remains a named limit. (4) The calmest month at
real minutes: December 2022, rank 1 of 83 in the pinned 4h calm
ranking, 44,701 minutes from sources A/B/D with none missing or
contested, 744/744 hours attested; the published 20% line, the
10/7.5/5/3% endpoint lines, lag over 2% and the combined line all
fired 0 times with 0 false positives of 741 no-material hours,
while lag over 1% gave 3 grey firings and stays attacker-choosable
in 740 of 741 silent hours; no constant moved (backtest 112 by
loader). "No calm minutes are locked" is no longer true at the
floor; the quartile edge (January 2026) and the interior are still
owed, and a floor month cannot discriminate endpoint 5% from lag
over 2%. The 900s tier stays unwired by the numbers already
registered. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items 9-11
honest external limits, never a denominator. No new percentage is
claimed; "100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions are unchanged: rollup/L2 and wrapped-BTC direction, and
who decides a roster successor plus any recovery rule below five
signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (ninth parallel round).** (1) A wall-clock gate
on the bridge exits, at the one canonical choke point every exit and
rotation record already passed, with the birth constants themselves
(7,200 seconds either way): escrow, burn, exit lock, forced exit,
compelled redeem and roster rotation. Measured before: with the
operator clock 30 days past the tip and the escrow spent in withheld
blocks, a burn destroyed 10,000 cents for a 99,900-sat instruction, a
no-cancel exit lock locked 10,000 cents behind the spent escrow,
escrow pooled 1,000,000 phantom sats and a compelled redeem 500,500
more; the clock was never read. Every exit rests on an absence a stale
tip cannot prove, freshness binds the tip and never the evidence, and
no exit expires, so the gate delays and never forfeits (9 new tests;
bridge 122 by loader). Residues named: mempool absence on exits, a
clock and node wrong together, the un-wired Phase 1 door, censorship
unchanged. (2) Authenticated peer gossip for Round 0 evidence
(`prototype/frost/round0_gossip.py`): the pinned oracles only, never
coordinators or strangers, sorted-inventory anti-entropy over the
existing mutually authenticated channels, every record verified under
the pinned keys before storage, equivocation and double-acceptance
evidence derived locally, one shared judging path with the burn
included, and completeness explicit instead of silent. Measured
before: a coordinator-relayed set silently missing one of seven signed
proposals recomputed to a different evidence root and a price 250
cents lower, with no channel on which the missing record could arrive,
and an oracle shown one of two signed proposals saw no equivocation
(12 new tests; frost 514 by loader). Labelled local emulation:
in-memory channels in the tests, gossip sockets and node wiring the
next slice, no NAT, DNS or independent machines, the store in-memory
per session, budget numbers policy. (3) The calm quartile edge at real
minutes: January 2026, rank 20 of 83, 44,701 grid minutes with none
missing, insufficient or contested, 744/744 hours attested, 0 false
positives; endpoint over 5% and lag over 2% agreed in all 1,488 calm
hours measured so far, so calm firings do not discriminate the two
candidates at all, while lag over 2% can be induced in 5 edge hours
against 0 feasible flips for endpoint 5%, lag over 1% stays
disqualified by choosability, and no constant moved (backtest 116 by
loader). The 18 interior months (13,272 clock hours), volume or
order-book data for a dollar attack cost and the four-source price
remain owed; two selected endpoints are not a calm-quartile rate.
(4) Funding signs the birth certificate after its own live check: the
minter pins a verifier key at construction and, only after
re-observing, `require_live()`, cross-checking the verdict and tip
freshness, signs the engine certificate over exactly the resolved
birth (frozen outpoint, terms hash, notional, the 22,228,615-sat vault
UTXO, 576 ceiling buffer cents, re-derived depth, mint instant).
Measured before: a ledger that had declared the birth-proof regime
refused the minter's genuinely live six-confirmation canonical vault
outright, supply 0, because no funding caller produced a certificate.
No live or stale evidence signs nothing, both regime mismatches, an
unpinned key and accounts that do not name the terms pubkeys refuse
whole, and a provoked ledger refusal leaks no certificate (funding 114
by loader; engine 237 unchanged). Residue, exact: the bridge caller
does not pin a key or sign yet, so an undeclared ledger still takes an
opaque string; cross-ledger replay measured and pinned by test (the
certificate carries no ledger identity), unbound fee/coverage/oracle,
rolls and key custody named seams. Denominator unchanged: **0 of 8
closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator.
No new percentage is claimed; "100%" remains only the declared v1.0
scope (design plus prototypes), never a deployable stablecoin. The
author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery rule
below five signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (tenth parallel round).** (1) A raw mempool snapshot
on the bridge exits, required at the same one canonical choke point as
the wall-clock gate (`prototype/bridge/EXIT_MEMPOOL_DECISION.md`): the
operator's bounded raw transactions, parsed whole in the producer, any
spend of a pooled escrow outpoint or of the escrow a record is about to
book refusing fail-closed and consuming no sequence, nonce, nullifier
or balance, so the gate delays and never forfeits. Measured before, tip
age zero and a raw escrow spend unconfirmed: a burn destroyed 10,000
cents for a 99,900-satoshi instruction the next block unbacked, booking
pooled 1,000,000 phantom satoshis, a no-cancel lock locked 10,000 cents
behind leaving coins, and a compelled redeem destroyed 50,000 cents and
pooled 500,500 phantom satoshis; no exit method could even be handed a
snapshot. Roster rotation is deliberately not mempool-gated, in writing:
it rests on no coin, and a guard spend must not hold a cancellation
hostage until its timelock runs out (6 new tests; bridge 128 by loader).
Residues named: an omitted or never-seen spend is undetectable, inputs
in this emulation are unsigned so the validated-node boundary does that
work, any confirmed escrow spend still ends pool records because
change-output re-booking is not designed, the un-wired Phase 1 door and
censorship unchanged. (2) Gossip sockets and node wiring
(`prototype/frost/round0_gossip_socket.py`, `round0_node.py` version 2):
real loopback TCP among the configured pinned oracles only, the gossip
listen address, peers and window numbers inside the operator's pinned
digest, version 1 unchanged, and the liveness policy decided in the node
-- only a complete set is judged and burned from gossip, before any
coordinator is contacted, an incomplete window burns nothing and the
coordinator path proceeds with the missing ids logged. A coordinator
relaying proposals 1..6 to nodes that hold all seven gets no acceptance
at all: the price 250 cents lower is unsignable by them and the epoch is
lost instead. One defect measured and fixed on the way: flood counters
reset on re-handshake (6 spent frames came back as 0), which would have
made every budget infinite once reconnects existed; counters are per
peer per session and an exhausted peer is banned for the session (12 new
tests; frost 526 by loader). Labelled local emulation: loopback on one
machine, no NAT, DNS, wide-area latency or independent machines, peers
must configure each other, the store in-memory per session, acceptances
still collected by the coordinator, window numbers policy -- and at
integration one socket test failed once under shared-CPU load before the
file passed 12/12 on rerun, which is what policy windows on a busy
machine are, recorded rather than smoothed over. (3) The interior calm
batch at real minutes, which corrects the ninth round: the six interior
months whose 4h impossibility bound allowed an endpoint-over-5% hour,
named by that rule before any of their minutes were fetched (24 allowed
hours in 4,440 clock hours; same collector, engine and lines, no constant
moved). Three material hours in 5,927 attested calm hours, 0 false
positives of 5,892 no-material hours for every line: endpoint 5% fired 1
and missed 2, lag over 2% and the combined line caught all 3, so calm
firings do discriminate after all -- the floor and edge simply had no
material hour to discriminate with. The batch's one refused hour was its
most violent (ending 2023-08-17 22:00 UTC, -5.15% endpoint to endpoint on
source A, a 10.03% range, six contested minutes leaving fewer than three
agreeing sources): no line is scored on it, and it makes the owed fourth
source concrete in a calm month, not only in crashes. Selected months are
not a calm-quartile rate and must never be divided into one; 12 interior
months (8,832 clock hours) remain unmeasured at minutes, their bounds
still allowing lag-only material hours. The lag/combined recommendation
is a record, not an adoption: no stress constant moved (backtest 121 by
loader). (4) Birth certificate v2 binds the ledger and the fee: the genesis
declaration pins deployment block, verifier keys, floored depth and an
engine-generated nonce, `ledger_id` is re-derived from exactly that on
every verify, the resolved mint fee is bound (zero on rolls), a v1
certificate refuses whole, and the funding minter signs the identity read
from the ledger's own regime state, never a caller string. Measured
before: one signed certificate minted 1,000,000 cents on the ledger it was
signed for and the identical dict another 1,000,000 on a second ledger
pinning the same key, at an unsigned 500 bps fee; the test that pinned
that seam now proves the refusal (engine 240, funding 114 by loader; the
bridge imports no certificate format, checked at integration, and meets
the new serialized regime only through the ledger's own round trip).
Residues named: a genesis cloned entire shares the identity by
construction, coverage and the oracle set remain unbound, the bridge
caller still does not pin a key or sign, funding rolls and key custody
open. Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external limits,
never a denominator. No new percentage is claimed; "100%" remains only
the declared v1.0 scope (design plus prototypes), never a deployable
stablecoin. The author's open decisions are unchanged: rollup/L2 and
wrapped-BTC direction, and who decides a roster successor plus any
recovery rule below five signing keys. Nothing deployed, no real funds,
no mainnet.

**Update 2026-12-18 (eleventh parallel round).** (1) Escrow change
re-booking in the well-defined case only
(`prototype/bridge/CHANGE_REBOOKING_DECISION.md`): one confirmed
pooled coin alone, outputs exactly the outstanding instructions it
executes (nullifier, holder-signed destination and satoshis from the
books, in nullifier order) plus at most one committed change output,
fee capped, parent = executed + change + fee re-proved on every load;
a theft, a redirected or invented instruction or one satoshi moved
books nothing, and the live-tip and mempool gates stay in front.
Measured before: the guards' honest first payout (99,900 satoshis,
500 fee, 899,600 change) stranded every later record on "no longer
unspent" -- the first payout was also the last; after, that execution
re-books exactly 899,600, a second burn pays its floored share and
change of change re-books too (bridge 132 by loader). Residues named:
custody is still the guards (tag scripts, unsigned inputs; a stolen
pool stays frozen until tribunal recovery exists as a path), execution
censorship, one coin at a time (no multi-coin consolidation, batching
or fee bumping), policy fee cap and plain destination id. (2)
Acceptance gossip (`prototype/frost/`): version 2 judging inside the
gossip window, the burned acceptance entering the same window until a
threshold of verified acceptances of the burned root is in hand and
quiet; learned records persisted, re-served after restart, and the
coordinator's offer judged against the union of held and presented
records. Measured before: a coordinator hiding a rival-root acceptance
got its offer accepted, and presenting 4 of 7 left an oracle unable to
tell a quorum existed; both attacks are replayed and refused or healed,
five oracles converge a threshold over real loopback TCP with no
coordinator, and two socket defects under shared-CPU load (a reader
closing a channel mid-mint, one timed-out read cutting a link
permanently) were measured and fixed (frost 530 by loader). Residues
named: loopback on one machine, gossip proves a quorum in hand and
never that no double acceptance exists anywhere, a set complete but
never quiet reaches no peer, the proposal store in-memory per session,
a coordinator withholding the offer still loses the epoch. (3) The
calm interior whole, and the complete calm quartile measured at real
minutes: the 12 interior months outside the batch collected in 4h rank
order under a rule declared before any of their minutes were fetched
(a 429 a hard stop, never retried; none occurred), 8,832 attested of
8,832 clock hours, 0 refused, and 1 material hour the 4h bounds could
not exclude was real (ending 2024-10-15 14:00 UTC, +2.82% endpoint to
endpoint, lag 2.095%). Complete quartile, 20 months: 14,759 attested
of 14,760 clock hours, the one refused hour still the violent 2023-08
one, 4 material hours; endpoint 5% fired 1 and missed 3, endpoint 3%
fired 5 and missed 1, lag over 2% and the combined line caught all 4,
0 false positives on every line, and lag over 1% inducible in 14,684 of
14,686 silent no-material hours -- disqualified on choosability, which
is the price of the lag lines, not false positives (backtest 126 by
loader). A complete descriptive count of dependent hours in one
in-sample quartile of one series, never a probability or a future
rate, and no subset divided into one; three sources, candle closes, the
lag line's zero false positives partly by construction; the fourth
source, live sampler spot, attack cost in dollars and the council
decision remain, and no stress constant moved. (4) Birth certificate
v3 binds coverage and the oracle set: the gate's own derived charge
record (shard, judges, threshold, exposure, coverage and charge
satoshis, price, instants, liability) and the issuing set id and epoch
signed and re-derived in the same atomic booking, signed exposure
required to reach the signed lock, v2 refused whole, and the funding
minter reads both from the ledger and signs them. Measured before: one
v2 certificate over a 22,228,615-satoshi lock, refused at the honest
price, minted 1,000,000 cents at a presenter-typed ten-times price, and
a certificate signed under oracle set A booked under set B after
rotation (engine 252, funding 115 by loader). Limits exact: no oracle
keys here (pinned id and epoch only), the price is the signer's
attestation bounded by the lock, not a venue check, shard bonds at this
gate are attested numbers (the verified-bond door is not this door), a
cloned genesis is that ledger, custody and funding-side rolls remain.
Verification at integration, stated rather than assumed: the new and
directly affected test files green on the integrated tree (escrow
change, acceptance gossip, gossip sockets, birth coverage/oracle, birth
proof, funding birth certificate, stake coverage), the full backtest
suite green in its front before merge, and `check_docs` run; the full
bridge, frost, engine and funding suites, cargo and regtest were not
rerun this round under shared-CPU load -- counts above are by loader.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. No new percentage is claimed; "100%"
remains only the declared v1.0 scope (design plus prototypes), never a
deployable stablecoin. The author's open decisions are unchanged:
rollup/L2 and wrapped-BTC direction, and who decides a roster successor
plus any recovery rule below five signing keys. Nothing deployed, no
real funds, no mainnet.

**Update 2026-12-18 (twelfth parallel round).** (1) Multi-coin escrow
payout (`prototype/bridge/MULTICOIN_PAYOUT_DECISION.md`): version 2
names the exact set of two or more pooled coins, the confirmed
transaction spends exactly those, whole, in outpoint order, outputs
exactly the outstanding instructions it executes plus at most one
change output committed to the set, parents = executed + change + fee
re-proved on every load, a theft books nothing. Measured before: the
pool's aggregate pro-rata could instruct 1,498,500 satoshis against
coins of 1,000,000 each and no one-coin record could pay it, and a fee
inside the cap but paid out of another holder's outstanding instruction
booked whole, drove the pool to -600 satoshis and bricked the store on
its next load; the fee cap now does not scale with the input count and
the fee may only come from satoshis no instruction has claimed (bridge
139 by loader). Residues named: guard threshold custody, execution
censorship, fee bumping, child-pays-for-parent and an external fee
input -- a pool instructed to the last satoshi cannot pay its own fee
from these coins -- and a policy fee cap a real deployment must
re-derive from weight. (2) Durable proposal store (`prototype/frost/`):
verified proposals persisted beside the burn in the same store file, at
most two claims per oracle, claims only growing, a forged, foreign or
oversize record refusing its whole batch, every inventory change
persisted as it lands, restore re-verifying under the pinned keys, one
seeding path re-announcing a complete but never-quiet set whole after
restart, and the single verifier capping a proposal at 4,096 canonical
bytes. Measured before: a node holding all seven proposals plus an
equivocating second record restarted with exactly its own, the
equivocation proof gone (frost 538 by loader). Residues named: loopback
on one machine, nothing restarts a node on its own, a driver without
the persist callback still keeps evidence in memory only, the frame in
flight at a crash is lost, gossip proves a quorum in hand and never
that no double acceptance exists anywhere, a coordinator withholding
the offer still loses the epoch. (3) Birth certificate v4: verified
tribunal bonds are a genesis ledger regime. A ledger declaring
`require_verified_stake_coverage` refuses pinned registration, attested
top-up and withdrawal; every mint or roll re-derives units, outpoints,
tip and satoshi bonds from fresh tribunal evidence in the same atomic
booking, the signed bond-set commitment is re-derived at verify, and
divergence or v3 refuses whole. Measured before: typed shard bonds of
1,000,000,000 satoshis per judge minted 1,000,000 cents under v3
(engine 259, funding 115 by loader). Limits exact: the attested regime
remains named with `verified_bonds: None` and the bridge caller still
declares it, the tribunal chain is labelled emulation, not a contract
state proof, no oracle keys here, no L2 or finality rule chosen,
seizure on a theft proof unmodelled. (4) A suite-coverage front re-ran
the base tree without code changes: engine and funding files green
whole, bridge green through the live-redeem file and interrupted under
shared-CPU load during rotation, so no full-bridge claim is made.
Verification at integration, stated rather than assumed: the new and
directly affected test files green on the integrated tree (escrow
multicoin 7, escrow change 4, proposal store 8, birth verified bonds 7,
birth coverage/oracle 12, birth proof 12, verified bonds 10, stake
coverage 15, funding birth certificate 19, mint wiring 20) and
`check_docs` run; the full bridge, frost, engine and funding suites,
cargo and regtest were not rerun on the integrated tree under shared-CPU
load -- counts above are by loader. Denominator unchanged: **0 of 8
closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator. No
new percentage is claimed; "100%" remains only the declared v1.0 scope
(design plus prototypes), never a deployable stablecoin. The author's
open decisions are unchanged: rollup/L2 and wrapped-BTC direction, and
who decides a roster successor plus any recovery rule below five
signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (thirteenth parallel round).** (1) External fee
input (`prototype/bridge/EXTERNAL_FEE_INPUT_DECISION.md`): version 3
spends the pooled coins in order plus one earmarked fee coin last, its
commitment read from the canonical chain, each side conserving alone
(pool fee zero, a one-satoshi mixed fee or donation refused), the
external fee 1-1,000 satoshis under the same cap, payer change absent
or at least 546 back to the coin's own commitment, the fee outpoint a
nullifier re-proved on replay with reused fee change pinned to its
booked satoshis and commitment. Measured before: a pool instructed to
the last satoshi, paid exactly beside a 5,000-satoshi fee coin, was
refused in both older versions and the coin stayed dead in the books;
it now books exact, external fee 500, 4,500 to the payer (bridge 146
by loader). Residues named: replacement fee bumping and package relay
not emulated (only the bookkeeping half of child-pays-for-parent), the
1,000 cap and 546 dust are pinned policy a deployment re-derives from
weight, consent is the earmark, not a signature, no mixed fee by
design, the live reorg guard on a spent fee coin has no live reorg
test, guard custody and censorship unchanged. (2) Persistence
mandatory (`prototype/frost/`): the persist callback is gone, a socket
gossip node requires its durable oracle by name (same oracle, same
derived session), the store is seeded durable before the bind, evidence
is persisted before any frame carrying it leaves, a write failure
latches and no reply follows it, a broken store refuses construction
and the window. Measured before: without a callback, and with a no-op
one, three proposals plus an equivocation proof restarted as one
proposal and no proof, and the old broken-callback check was vacuous
(it refused on the inventory budget first); no volatile mode exists
(frost 541 by loader). Residues named: the pure in-memory protocol
node remains a working set, never driven by socket without a durable
oracle; the frame in flight at a crash is lost until re-gossip, no
process supervision or self-restart, joint store-and-anchor rollback
unlearns, loopback on one machine, window numbers are policy.
(3) Seizure on a theft proof (`prototype/engine/`), in the verified
regime: vault registration signed by every shard judge over terms
re-derived from the ledger's own charge, the proof re-derived, not
attested -- the emulated L1 revalidated whole, descendant of the
signed tip, the unauthorized spend buried, threshold signatures of
pinned keys over the exact transaction body, one forged or foreign
signature refusing whole -- the contract sentence in bond units
(signers whole, 100 bps bounty floored, compensation capped at the
signed coverage, the rest to mutual reserve, conservation asserted,
shortfall declared), slashed keys frozen forever with live charges
standing against zero in numbers, idempotent, a second theft paid from
reserve, seizure and terminal halt in one atomic step, and a late
theft after the charge was released still heard, as the contract does.
Measured before: no seizure door existed at all, and the attested halt
touched no bond, charge or reserve (engine 266 by loader). Limits
exact: the two seizure prices are dated caller attestations, never
called verified -- they create no unit but move the pool-versus-reserve
split and the shortfall; no collective slashing without script, no SPV
relay, heaviest-chain rule or challenge window, no custody of the
tribunal units, pools recorded without claims, and the bridge caller
does not yet register vaults or present proofs. Verification at
integration, stated rather than assumed: the new and directly affected
files green on the integrated tree (escrow fee input 7, proposal store
11, bond seizure 7, verified bonds 10) and `check_docs` run; the full
bridge, frost and engine suites, cargo and regtest were not rerun on
the integrated tree under shared-CPU load -- counts above are by
loader. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items 9-11
honest external limits, never a denominator. No new percentage is
claimed; "100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions are unchanged: rollup/L2 and wrapped-BTC direction, and who
decides a roster successor plus any recovery rule below five signing
keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (fourteenth parallel round).** (1) Signed fee
consent (`prototype/bridge/EXTERNAL_FEE_INPUT_DECISION.md`): version 4,
the fee coin carries the payer BIP 340 x-only key read from the chain,
never a key presented beside the record, and the signature binds the
genesis fingerprint, the coin outpoint and satoshis, the change
destination, the parents, the executed instructions, the escrow change
and an authorized fee ceiling (the lesser of the signed ceiling and the
pinned cap governs); no txid and no sequence number on purpose, so a
replacement inside the ceiling needs no second signature. The producer
verifies only after chain and books said what the payout is, refuses
whole, and the replay re-proves the signature from the log alone, pinned
to genesis on every load. Version 3 is refused outright, record and log
entry, on this repository's own precedent that keeping an unsigned form
acceptable keeps the omission loophole; measured cost, v3 lived hours in
labelled emulation with no store or fixture carrying it. Measured
before: a third party's earmarked 10,000-satoshi coin, a presenter with
no key signing nothing, booked the full 1,000-satoshi pinned fee whole
(bridge 148 by loader). Residues named: the signature governs the books,
not the emulated chain, whose inputs stay unsigned; fee bumping and
package relay remain the bookkeeping half only; the 1,000 cap and 546
dust are pinned policy a deployment re-derives from weight; consent has
no expiry (revocation is spending the coin), change returns to the same
key, a lost key before signing means the payout does not book, guard
custody and censorship unchanged. (2) Automatic supervision
(`prototype/frost/`): a restart policy over the existing manual node
supervisor, no protocol change. Classification is by the child atomic
result file, never exit code -- no result is a crash, a result in hand
is the declared end even if a signal fell after the write. Only a crash
restarts, under finite capped exponential backoff; a crash loop stops
and declares, declared failure never restarts, an operator stop is
recorded intent before the signal and ends even mid-backoff. Every
restart is a full start: pins, high-water and burn store revalidated
before any socket, a store corrupted between crash and restart refuses
declared with the corrupted bytes intact, never a clean slate, and the
single-copy lock declares a rival instead of contesting it. Proved with
a real process SIGKILLed mid-gossip: the restarted node learned, only
by re-gossip, a record that entered the peer during its downtime, its
durable store held exactly the expected records with its own proposal
unique and identical, and the peer confirmed byte-for-byte re-service
(frost 549 by loader). Measured before: a killed node was still dead
three seconds later, same pid, nothing restarted it. Residues named: no
next-session scheduler, no watchdog for a live but stuck node, the
supervisor does not survive its own death, a transient declared failure
ends the job for the operator to resubmit, joint store-and-anchor
rollback still unlearns, loopback on one machine, the numbers are
policy. (3) Pool claims (`prototype/engine/`), in the verified regime,
in the contract's own shape: beneficiaries and basis-point shares
(1-256 keys, positive, summing exactly to 10,000) inside the terms
every shard judge signs, compensation pro-rata floored on the sentence
total rather than the remainder, so claim order dilutes nobody and a
shortfall stays a shortfall, floor dust to mutual reserve on the last
claim, the bounty pulled per sentence by the presenter key, the reserve
with no claimant. A claim carries no amount field -- it signs the
contract, kind, vault, theft txid and claimant, and the gate re-derives
the entitlement, so an inflated, partial or repeated amount is
inexpressible, not merely refused; claims stay open under the terminal
halt by recorded design, since the seizure itself halts issuance and
blocking claims would abandon exactly the victims; state serializes and
the audit replay re-derives every payment. Measured before: a
166,714,675-unit compensation pool, a 3,334,293 bounty owed to a bare
name and 163,380,392 in reserve, with no claim door at all (engine 275
by loader). Limits exact: a paid balance is engine accounting over
tribunal units it does not move on the tribunal chain -- custody is not
claimed and no bridge joins the two; beneficiaries are static, the
contract's own named simplification; nothing bars a slashed judge from a
signed set or a thief presenting the theft for the one percent, as the
contract does not; pre-claims state is unclaimable rather than inventing
a victim; the seizure prices stay caller attestations and the bridge
caller still does not register vaults, present proofs or carry claims.
Verification at integration, stated rather than assumed: the new and
directly affected files green on the integrated tree between merges
(bridge fee input 9, frost supervision 8, engine pool claims plus bond
seizure 16) and `check_docs` run; the full bridge, frost and engine
suites, cargo and regtest were not rerun on the integrated tree under
shared-CPU load -- counts above are by loader. Denominator unchanged:
**0 of 8 closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator. No
new percentage is claimed; "100%" remains only the declared v1.0 scope
(design plus prototypes), never a deployable stablecoin. The author's
open decisions are unchanged: rollup/L2 and wrapped-BTC direction, and
who decides a roster successor plus any recovery rule below five signing
keys. Nothing deployed, no real funds, no mainnet.


**Update 2026-12-18 (fifteenth parallel round).** (1) Theft wiring
(`prototype/bridge/THEFT_WIRING_DECISION.md`): genesis declares the
verified coverage regime, a shard is registered by the engine from the
tribunal evidence itself, every mint and roll carries that evidence into
the booking with the engine's re-derivation required to equal the
bridge's, no attested top-up, withdrawal or bond number is an argument
anywhere in the path, and the genesis fingerprint moved to v3 so a store
whose ledger took synced numbers is refused, never upgraded by loading
it; on top, three unsequenced doors, because a sequencer that could order
a theft proof could censor it -- registration terms re-derived from the
charge and signed by every shard judge, a proof checked against the
canonical chain this node follows and live against the operator's pinned
clock, then re-derived whole, seized and halted in the engine's one
atomic step and persisted in the same step, and compensation and bounty
claims carrying no amount, open under the terminal halt, all of it
re-derived on restart through the audit replay. Measured before: a wired
vault's 2,000,580-satoshi lock spent and buried six deep, no registration,
proof or claim door at all, the ledger still attested so its own theft
gate refused by name, every 400,000,000-satoshi bond untouched and
issuance NORMAL; after, 800,000,000 units seized from the two signers on a
proof presented past the liability end, 8,000,000 bounty, compensation
capped at the signed 3,000,870, 788,999,130 to mutual reserve, claims paid
once, replay a no-op (bridge 151 by loader). Two places where the obvious
wiring was not honest, with numbers: the gate's single clock made the
published birth boundary an empty intersection (operator at L1+7,200
seconds, a fresh tribunal tip necessarily in [L1+3,600, L1+7,200], the gate
requiring it at or before the L1 tip), so an optional bond-observed
instant bounded to the same window is the minimal engine edit, defaulting
to the old clock; and this emulation presigns nothing, so the authorized
set is judge-signed rather than enumerated at birth, with a spend the
books already booked legitimate -- a roll successor, a booked settlement
-- refused as a theft whatever the set forgot. Residues named:
registration not mandatory at birth, an unbooked legitimate spend outside
the signed set indistinguishable from a theft, seizure prices dated
caller attestations moving only the pool-versus-reserve split, no SPV
relay, challenge window or collective slashing, six emulated confirmations
are not the contract's 144 and 18 days, no custody of tribunal units,
static beneficiaries, whole tribunal chains in the event log with store
and replay unbounded in chain length (response cost measured under shared
CPU: world mint 40.5 s before, 41.1 s after, load noise and not a parity
proof; seizure 0.81 s), guard custody, censorship and the author's
rollup/L2 decision unchanged. (2) Funding-side rolls
(`prototype/funding/roll_tracking.py`, `LiveMinter.roll`): the frozen
cooperative roll is the guard's own `roll_shares`/`roll_transaction`
imported, never a second implementation -- the successor's `p0_cents` is
the roll price, a short holder, a price past 8.0x, a changed notional or
user, underfunding, dust change, an uncapped fee and repeated, dust or
non-P2TR top-ups refused at construction -- tracked on the funding
tracker's shared chain proof, exact bytes and successor, depth derived
from verified headers, inside the six-hour window (an unconfirmed roll is
the funder's free option against the successor price), successor neither
spent nor leaving, a rival spend of the predecessor or a revoked top-up a
conflict, terminal at depth, reorgs demoting and replayed tips refused;
and only after live is re-derived at the roll instant, never a cached
verdict, with the tip fresh and the predecessor read from the ledger and
required to be the vault its signed birth commits to, is a v4 certificate
signed over exactly the resolved successor, fee zero by construction
(there is no fee argument), coverage and verified bonds as the ledger
derives them beside the predecessor's standing charge, one outpoint one
birth, a provoked refusal leaking no certificate in any traceback frame.
Measured before: a genuinely confirmed six-confirmation maturity roll
(22,228,615 sats into a 20,207,832-sat successor at 9,900,000) was refused
outright by a declared ledger because no funding caller existed, the old
vault `ACTIVE` against a lock the chain had already spent, while an
undeclared ledger booked an `ACTIVE` successor for the whole 1,000,000
cents on an invented lock string with no chain at all; after, that roll
books with exposure 20,207,839 sats reaching the lock by 7, charge
15,155,880 beside the predecessor's 16,671,468, verified bonds 45,454,545
sats a judge re-derived from fresh tribunal evidence, twelve not-live or
stale neighbours signing nothing, counted, a mint certificate replayed as
a roll and a pinned-key 500 bps roll fee both dead (funding 131 by loader;
response cost under shared CPU: plan plus bytes 0.49 ms, a 13-block chain
observe 2.91 ms, observe plus 5,000 mempool transactions 2.01 s, linear
with no evidence-size cap, named). Residues named: the attested price,
whether the roll was due, the successor bundle and its CET bytes, entry
attestations and guard signatures are the guard's check, not re-checked
here -- this caller proves the frozen transaction confirmed and the
successor stands, not that anyone was entitled to sign it; the bridge
caller still does not pin a key or sign a birth certificate, a direct roll
on an undeclared ledger still takes an opaque string, no user rotation
(the engine has no such door), key custody this process, top-up prevouts
claimed amounts a sighash and a validating node commit to, a late roll
booking nothing and leaving the operator the alarm, labelled emulation
with no regtest of this caller. (3) Watchdog for a live but stuck node
(`prototype/frost/`): measured before, a supervised child that simply hung
was still running four seconds later -- one spawn, no result, supervision
not returned -- and only a manual SIGKILL let the restart policy act; now
the child checkpoints progress atomically (per-spawn token, pid, advancing
sequence, stage, no timestamp) only from the thread doing the work --
gossip rounds, coordinator waits sliced by retry_wait with the result
deadline unchanged, epoch and connection steps, never a timer thread, so a
hung main thread cannot look alive and moving reader threads cannot beat
for it -- the supervisor reads only its own monotonic clock, a previous
life's file, wrong token or pid, replayed sequence or torn write are all no
progress, and the derived stall deadline is the longest legitimate
checkpoint gap in the pinned policy (one handshake at five io timeouts, a
coordinator wait plus a frame each way, or a gossip interval plus one
peer's send) plus 60 seconds of pure-Python crypto and shared-CPU slack,
135 seconds at the default socket policy, so derived numbers never kill
legitimate slow work at the stated price of detecting a hang in minutes, an
explicit deadline being the operator's own claim; a stuck child gets
SIGTERM, a grace, then SIGKILL and re-enters the existing restart policy
whole -- full re-validation before any socket, the same finite cap, a hang
loop declared, operator intent and declared endings never restarted, a
child that declared then hangs on the way out killed after the grace with
the declaration standing -- proved by a scripted child (hang, finite hang
loop, slow-but-moving never killed, forged/replayed/torn checkpoints,
SIGTERM ignored, declared-then-hung, corrupted store refusing the restart
with its bytes untouched) and a real node frozen with SIGSTOP mid-gossip
while holding the single-copy lock, killed by nobody but the watchdog,
restarted, exactly one proposal across both lives (frost 560 by loader;
200 atomic checkpoints with fsync in 82 ms). Honest residue: loopback on
one machine, no next-session scheduler, the supervisor does not survive
its own death, an explicit stall deadline below the legitimate gaps will
kill slow honest work, a hang inside one checkpoint gap shorter than the
deadline is the child's own deadlines' bound, a same-user local process
reading the token from the child's environment can forge checkpoints
(liveness on one operator's machine, not a security boundary), and the
watchdog numbers are policy, not measurements. Verification at integration,
stated rather than assumed: the new test files green on the integrated tree
between merges (bridge theft wiring 3, funding roll 16 -- after the engine
clock edit had already merged -- frost watchdog 11) and `check_docs` run;
each front also ran its directly affected neighbours before merge; the full
bridge, frost, engine and funding suites, cargo and regtest were not rerun
on the integrated tree under shared-CPU load -- counts above are by loader.
Denominator unchanged: **0 of 8 closed without qualification**, 8 partial
with smaller named remainders; items 9-11 honest external limits, never a
denominator. No new percentage is claimed; "100%" remains only the declared
v1.0 scope (design plus prototypes), never a deployable stablecoin. The
author's open decisions are unchanged: rollup/L2 and wrapped-BTC direction,
and who decides a roster successor plus any recovery rule below five
signing keys. Nothing deployed, no real funds, no mainnet.


**Update 2026-12-18 (sixteenth parallel round).** Response speed and
cadence residues only; no queue item closes here. (1) Bridge chain and
store ceilings (`prototype/bridge/CHAIN_CAP_DECISION.md`): the birth
record capped tribunal blocks at 100,000 but chain validation capped
nothing -- measured before, under shared CPU, a 200,000-item block
validated and was accepted in 6.689 s, a single 20 MB item validated
too, and all four store loaders read the whole file with unguarded
`json.loads`, so deeply nested JSON escaped as `RecursionError` and
malformed or giant-integer JSON as a bare `ValueError`, crashes rather
than the named refusal. Validation itself was already linear in bytes;
the defect was the missing ceiling, so no verification was weakened or
skipped to buy speed. Ceilings now live in `chains.py`, each derived
from a published bound and enforced by lengths alone before hex
decoding or hashing, on the verifier and on the producer alike, so no
producer here mines what no verifier will read: 100,000 blocks for
every emulated chain (the birth record's published tribunal ceiling,
now the single source), 100,000 bytes per item, 10,000 items and
1,000,000 item bytes per block, a 256,000,000-byte store ceiling
refused from `fstat` before reading and before the atomic replace, so
growth leaves the last loadable store standing instead of bricking it,
and JSON depth 64. After: the 200,000-item block refused in 0.0002 s,
the 20 MB item in under 0.0001 s, an over-ceiling chain, block and
store each in at most 0.001 s with the store unread; valid chains,
including chains at the item cap and with 1,000-item blocks, validate
identically and the existing bridge tests pass unmodified (bridge 160
by loader). Limits exact: replay is still whole-chain and linear in
chain length up to the ceiling -- a maximum-length chain in every
birth is bounded now, not cheap, and about ten maximum empty copies
fill the store ceiling, reached by a named refusal with the last
loadable store intact rather than by an OOM; a presenter can still
spend a verifier's time proportional to a ceiling-sized
legitimate-looking chain, and bounding that further is the state-proof
design for cheap replay, not a larger or smaller cap. (2) Funding
evidence caps (`prototype/funding/`): raw-transaction evidence is the
transactions touching the vault's outpoints, a whole-mempool dump
proving no more, completeness being unprovable either way, so policy
caps of 128 transactions and 1,000,000 raw bytes per set (the widest
honest case, a roll, has 19 roles), 4,032 blocks from the pinned
checkpoint (28 days: funding window, seven-day vault, refund horizon,
slack), and consensus 16,666 txids per block and 4,000,000 raw bytes
per transaction, funding and roll trackers alike. Past any cap the
observation is refused whole with state unmoved, never truncated,
because the dropped transaction could be exactly the conflict.
Measured before on shared CPU: 5,000 junk mempool transactions 1.28 s,
20,000 in 5.58 s, one 8.2 MB transaction 4.19 s, a 100,001-txid block
merkle-checked in 1.77 s; after, each refused under a millisecond and
the valid live path unchanged (funding 138 by loader). Honest limit:
chain verification stays linear in the real txid lists inside the
caps, because full lists are the merkle proof -- the caps bound it,
they do not make a 28-day window of full blocks cheap; a total-txid
ceiling or a funding checkpoint is its own slice if the council wants
one, not smuggled in here. (3) FROST next-session scheduler
(`prototype/frost/session_scheduler.py`): supervision restarted a
crashed or stuck job but the operator was the cadence, and the only
window derivation anchored to the minute the caller woke up, so
oracles waking at T+59 and T+61 derived windows 60 seconds apart, two
sessions by construction, and an honest set that woke across a minute
boundary could not meet. The scheduler reuses the published 600-second
per-vault grid rather than reinventing one, opens a slot 60 seconds
after `twap_end`, and cuts starts at freshness minus a 60-second
reserve (+540 normal, +120 stress; on-time-only for stress is
arithmetic, not a softened choice), so nodes inside the join window
derive the identical slot, missed slots are counted and skipped, never
backfilled, and off-grid, unpublished-span, early or late jobs are
refused before any socket -- every extra session is an extra proposal
an oracle can be made to sign -- while settlement, maturity, entry and
default are refused by name, being event times nobody put on a grid.
Durable resolved-slot state recorded only after the callback returns,
atomic and size-capped, corrupted, foreign-vault, oversized or future
state refusing startup instead of resetting; sliced waits that notice
suspends and clock steps; watchdog and restart policy unchanged inside
every slot. Measured on shared CPU: `next_session` about 15-33
microseconds and the same order across a decade-long sleep (missed
slots are arithmetic), `validate_job_window` about 21 microseconds,
10,000 fake-clock slots in 432 ms, a 10 MB state file refused in
0.21 ms by size before a byte is read (57.8 ms when it was read first,
fixed) (frost 577 by loader). Residues named, the next ones included:
wiring the scheduler to the supervisor with a real job builder (no
price data is fetched here, so the builder remains the caller's), one
vault's stream per scheduler with multiplexing colliding slots named
not solved, the scheduler not surviving its own death beyond the state
file, an unkeyed checksum, session duration on a real network
unmeasured so the reserve is policy not a completion guarantee; and
unchanged from earlier rounds, the state proof for cheap bridge
replay, fee bumping and package relay beyond bookkeeping, the bridge
caller still not pinning a key or signing a birth certificate, no SPV
relay or challenge window, and theft registration not mandatory at
birth. Verification at integration, stated rather than assumed:
directed tests green on the integrated tree between merges (bridge
chain caps plus bridge 33, then the verified-bonds file 6 -- the front
had not run it, killed by timeout under shared CPU; at integration it
ran whole, 440.7 s under load, so the bond batches through `add_block`
are inside the new ceilings as measured, not assumed -- funding
confirmation tracking plus funding roll 54, frost scheduler plus
watchdog 28, the timing-shaped failure seen once in a combined run
before merge not reappearing in that same combination here, recorded
rather than silenced and no assertion weakened) and `check_docs` run;
the full bridge, frost, engine and funding suites, birth-certificate,
v2 and CPFP funding files, cargo and regtest were not rerun on the
integrated tree under shared-CPU load -- counts above are by loader.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. These are speed and scheduling residues;
no new percentage is claimed, and "100%" remains only the declared
v1.0 scope (design plus prototypes), never a deployable stablecoin.
The author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery rule
below five signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (seventeenth parallel round).** Cadence, replay
cost and a policy hole; no queue item closes here. (1) FROST
scheduler wired to the supervisor (`prototype/frost/scheduled_node.py`):
the "job builder remains the caller's" residue is closed -- a slot
becomes a job by derivation only, two exact hours of closed 1-minute
median closes from the existing venue fetcher, gaps, contests,
duplicates and thin minutes refused in the reference hour as much as
the attested one, window and breaker from the published selection
rule alone, tier following the breaker (a shortened window is not
the stress tier), and the clock re-read after the fetch so a slot
whose data selects the 900-second window too late is a declared
failure, never a silent fall back to 3600 seconds. One slot, one
durable job, published without overwriting and reused verbatim on a
retry after whole re-validation: rebuilding after a death could
select a different window or tier from revised candles, a second
session for one slot against a possibly burned proposal, so a
malformed or forged existing job refuses the slot unrepaired.
Measured on shared CPU: job build about 0.64 ms with an injected
series, a 1,040,000-row fetcher answer refused by length in about
0.007 ms, and the node's strict JSON reader, which read a 32 MiB
file whole before refusing it (about 22 ms), now stats first (about
0.010 ms) (frost 590 by loader). Honest residue: nodes fetch
independently, so near a 20% boundary honest nodes can select
different windows or tiers and find no quorum in either session --
agreeing the window before proposing is named, not solved, and the
failure direction is silence, never a wrong price; no live venue
fetch is exercised by the tests; one vault per scheduler, unkeyed
local files and the scheduler's own death are inherited. (2) Signed
L1 state checkpoint (`prototype/bridge/state_checkpoint.py`,
`STATE_CHECKPOINT_DECISION.md`): the emulated chain's UTXO set plus
every seen txid at one tip, state-hashed and BIP 340 signed; an
independent verifier pins the key, refuses rollback and signed
forks against a kept floor (descent proved by headers alone), and
replays only the suffix through the whole chain's own
`validate_header`/`validate_block`/`apply_block`, extracted in
`chains.py` so no rule has a second copy; equivalence tested
against replay from the pinned genesis. The qualification is the
point: this is NOT a contract state proof and it is NOT wired to
any live path -- a signature is trust in the key holder, a test
demonstrates exactly that limit, whole-chain replay remains the
authority, and the tribunal chain still arrives whole at every
birth. Measured on shared CPU: 50,011 confirmation-heavy blocks
0.956 s whole against 0.143 s checkpoint plus suffix; small chains
lose to the signature floor (501 blocks: 0.018 s whole against
0.141 s), stated rather than hidden (bridge 169 by loader). (3)
Funding mint policy tightens only (`prototype/funding/mint_wiring.py`):
measured before, `MintPolicy` was caller-built and checked only
`>= 1`, so the published floors were one constructor argument from
gone -- a seven-day tip age signed a genuine birth certificate over
a tip 255,000 seconds old (1,000,000 cents ACTIVE), and one
confirmation beside a seven-day window booked the same supply.
Every bound now refuses past its published figure at construction
(tip skew 7,200 seconds each way, depth 6 to 10^9 mirroring the
engine, six-hour funding window); stricter stays legal and is
tested end to end; refusals name the bounds, never caller integers,
so a 200,000-digit policy refuses in about 3 microseconds by name,
not by formatting cost (funding 143 by loader). Scope correction,
stated plainly: the bridge caller still pins no key and signs no
birth certificate, and theft registration is still not mandatory at
birth -- both live in the bridge and both stay open; an undeclared
ledger still takes an opaque string directly, key custody is this
process. Verification at integration, stated rather than assumed:
the bridge front's `test_engine_wiring` was killed after over six
minutes under shared load and was owed, because the `chains.py`
refactor touches every path -- at integration it ran whole on the
merged tree, 23 tests in 940.5 s under load, OK, with the new
state-checkpoint file 9, the scheduled-node file 13 and the funding
birth-certificate file 24 also green here; front evidence reused
and declared (frost 30 plus 19, bridge 42, funding 45) and
`check_docs` run; the full bridge, frost, engine and funding
suites, cargo and regtest were not rerun on the integrated tree
under shared-CPU load -- counts above are by loader, confirmed at
integration. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items
9-11 honest external limits, never a denominator. No new
percentage is claimed, and "100%" remains only the declared v1.0
scope (design plus prototypes), never a deployable stablecoin. The
author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery
rule below five signing keys. Nothing deployed, no real funds, no
mainnet.

**Update 2026-12-18 (eighteenth parallel round).** Signed birth,
boundary agreement and hostile cost; no queue item closes here.
(1) Bridge birth certificate and mandatory theft registration
(`prototype/bridge/BIRTH_CERTIFICATE_DECISION.md`): measured
before, a genuine wired mint booked 100,000 cents with
`birth_proof` None on a regime that said `required: False`, and
the vault stood unregistered until somebody chose to register
it. Construction now pins `birth_verifier_secret` or there is no
system -- no per-birth key, no rotation method, a key that is
also a judge's, an oracle's or a tier key refused by
x-coordinate -- genesis declares the birth-proof regime at six
confirmations and the verifier enters the v4 fingerprint, so a
store born under another key, or under v3 with none, is refused,
never upgraded by loading it. The v4 certificate is signed only
after the whole checks passed, over the ledger's own derivation,
and the engine re-derives and verifies it independently in the
booking; a refusal hands out no certificate, traceback included.
Every shard judge signs the exact theft terms before the birth
(coverage the gate's own published function of the lock,
3,000,870 sats on the test vault), record version 4 carries
them, and charge and registration book in one atomic step or
neither; the signed tip must be an ancestor of the canonical
chain the birth verified, so a block arriving during the signing
ceremony does not brick an honest birth (signed, two blocks
added, born at eight confirmations). A fork's tip, an underived
coverage, one forged or missing judge, an absent bundle and a
version 3 record each birth nothing and burn nothing. The
qualifications are the point: mandatory in this wired path, not
a universal engine gate -- a raw ledger nobody declared anything
on still takes an opaque string, labelled there, and the funding
minter signs its certificate without registering theft; the
authorized set stays judge-signed, not presigned, so an unbooked
legitimate spend outside it is still indistinguishable from a
theft; the verifier secret lives in this process, test keys
only, no HSM, rotation is a new genesis; six confirmations at
emulation difficulty are not the contract's 144, and one
transaction format across the two callers remains the named
residue. Measured on shared CPU, not a clean pair and stated as
such: whole test-world mint 6.8 s before (load about 2.5), 9.1 s
after (load about 1-2.6); hostile shapes refuse by length or
type before chain work (100,001 authorized txids 0.050 s, a
200,000-digit coverage 0.0003 s); ceilings 10,000 authorized
txids and 256 beneficiaries, an emulation ceiling, not a proof
about production CET counts (bridge 172 by loader). (2) FROST
window and tier agreement (`prototype/frost/window_agreement.py`,
`WINDOW_AGREEMENT.md`), the protocol half of the boundary
residue: no record names a window -- oracles sign the five
integer inputs the published rule reads, componentwise lower
medians of at least five observations keep every component
inside the honest range under at most two Byzantine, the
published rule alone decides, a node concedes a trigger only
within one percentage point of 20% (exact integers, policy, not
a measured revision statistic), one durably burned acceptance
per slot, certificate at the tier's own threshold (5 normal, 6
under the breaker). Regression measured: three honest nodes at
-19.9% and four at -20.1% found no quorum in either window
before; with agreement, one 900-second decision and seven
acceptances, and a late decision is a declared slot failure,
never a fall back to the long window. Measured on shared CPU,
pure-Python BIP 340: deciding seven observations about 2.2-2.7 s,
verifying a seven-acceptance certificate about 1.5-2.3 s, 7,000
records refused by length in about 0.05 ms (cap 28 per phase),
the bounded worst case 28 distinct signed records at roughly
9 s -- declared, and the reason a deployment needs a real
BIP 340 library (frost 601 by loader). Honest residue: NOT wired
to a transport, the scheduled node does not run the agreement
before `run_slot`, and the 60-second stress budget is unproven
in deployment -- local emulation proves nothing about wide-area
rounds or venue latency; wider dispersion, split views or a
missing certificate are silence. (3) Guard and keeper hostile
cost (`prototype/guard/SPEED.md`): ceilings checked before the
work they bound, each locked by a regression that crashed or ran
unbounded before and refuses by name after, honest inputs keeping
their exact earlier results. Measured before/after on shared
CPU: a 300,000-field guard request 66-275 ms and a
3,188,928-byte refusal detail burned into durable state, so one
request bloated every later act -- 0.06 ms after, detail under
200 bytes; mixed-type keys, a fee of `10**5000`, 100,000-deep
JSON, a list attestation type and `now = 10**5000` were crashes,
now named refusals; a 200,000-entry bundle about 1,687 ms of
verification before refusal, 0.04 ms after; an 80 MB state file
about 832 ms read whole on every act, 0.3 ms refusal at
`MAX_STATE_BYTES` = 16,000,000; keeper attestations of 300,000
fields about 678/730 ms, 0.07/0.02 ms after (guard 66, keeper
104 by loader). No regular expression in either module, so no
ReDoS surface. Honest limit, named rather than called fast:
guard state is one JSON file loaded and rewritten whole on every
act, no rotation, compaction or refusal rate limit -- a guard
driven to the ceiling stops signing, it does not forget; one
CET's raw bytes inside the 603 are parsed by the coverage
verifier, whose size ceiling belongs there. Next named
residues: agreement wired into the authenticated channels, the
presigned authorized set, one transaction format across bridge
and funding, per-vault guard storage, and the full bridge suite
still owed on an integrated tree. Verification at integration,
stated rather than assumed: on the merged tree, between merges, the new birth-certificate
file 3 tests OK (103.0 s under shared load), the window-agreement
file 11 OK (68.4 s), the guard speed ceilings 6 OK and the keeper
speed ceilings 5 OK, plus one engine-exits and one rotation test
re-run here, 2 OK (52.5 s), because the wiring changed under both;
`check_docs` run, its only failures the four stale counts in both
languages, corrected from its loader numbers and re-run green.
Front evidence reused and declared: bridge 23 tests green on its
front (exits and rotation only 2 of them), frost 41, keeper 104
and guard 66 complete on their front. The full bridge suite was
NOT run on the integrated tree and is still owed -- the sample
above is not it -- and the full frost, engine and funding suites,
cargo and regtest were not rerun here under shared-CPU load;
counts above are by loader, confirmed at integration.
Denominator unchanged: **0 of 8 closed without qualification**,
8 partial with smaller named remainders; items 9-11 honest
external limits, never a denominator. No new percentage is
claimed, and "100%" remains only the declared v1.0 scope (design
plus prototypes), never a deployable stablecoin. The author's
open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery
rule below five signing keys. Nothing deployed, no real funds,
no mainnet.

**Update 2026-12-18 (nineteenth parallel round).** Presigned set,
agreement over the wire and per-vault guard store; no queue item
closes here. (1) The authorized set is presigned CETs re-derived
at birth (`prototype/bridge/PRESIGNED_SET_DECISION.md`): measured
before, the honest test world itself was born on a bare txid
nothing showed was a transaction, spent this lock or paid anybody
the terms promise -- real signatures filtering a claim. Record
version 5 carries one presigned entry per authorized txid, and
before any chain is hashed the birth re-derives each transaction
from the record's own terms (exposure to the satoshi, the
settlement waterfall now shared unchanged in `cet_terms.py`, this
vault's leg commitments, this outpoint as the only input) and
demands the presented bytes match whole and the rebuilt txids
equal the judge-signed set exactly. Refused by name, nothing
booked, terms re-signed by every judge where a stale signature
could have done the refusing: a bare txid beside one honest CET,
one satoshi moved from holder to hedge provider, another vault's
CET, a price the CET does not settle, a tail carried twice, the
version 4 record, a missing judge, an unpinned fourth signer; a
presigned CET that lands and is presented as a theft is refused
by the signed set, bonds untouched, expected outputs stated from
the arithmetic in the test, never read from the producer. The
qualifications are exact: no adaptor signature (emulated L1
inputs are unsigned; the spendable signature and one transaction
format across the regtest vault, FROST and this module remain the
named residue), no grid completeness (a one-CET set is a true set
and an insufficient grid; which outcomes a production vault must
cover is the grid front's decision, the next named slice), the
continuous settlement path unchanged, rolls and refunds not in
the set, beneficiaries static, seizure prices caller attestations
(bridge 174 by loader). Measured on the front, shared CPU: the
added verification 0.003 s at 3 outcomes, 0.10 s at 603, 1.6 s at
the 10,000 ceiling, linear; 100,000 entries, a 200,000-digit price
and a 100 KB transaction each refused by length or bound under
0.0001 s, caller hex never scanned or decoded. (2) FROST window
agreement wired to the authenticated channels
(`prototype/frost/window_agreement_transport.py`,
`WINDOW_AGREEMENT.md`): observations and acceptances ride the same
pinned, sequenced channels as Round 0 gossip -- verified store
only (at most two records per oracle per kind), whole-store frames
capped at 32 KiB with every bound before the work it bounds,
per-peer slot budgets that survive reconnection, replay refused by
the channel, and a named `proposal_outside_agreed_window` gate
refusing any Round 0 proposal whose window or tier is not the
agreed one. Seven oracles in a ring at the 19.9/20.1% boundary
converge to one 900-second decision and a seven-acceptance
certificate in labelled emulation; a silent oracle plus an
equivocator still yields one five-acceptance certificate with the
equivocation in hand; below quorum, forged, other-slot, replayed
and wrong-agreement records are named refusals; one handshake plus
records frame over real TCP loopback. Still not built, named: a
socket driver for the agreement window and
`scheduled_node.run_slot` running the agreement before building
its job; the in-memory driver is labelled emulation, not a
network (frost 610 by loader). Measured: per-node agreement CPU
14.3-18.1 s on the front and 23.3-33.0 s re-measured at
integration under heavier shared load, pure-Python BIP 340, of the
60-second stress budget -- fetch, wide-area rounds and Round 0 are
not in either number and the deployment budget stays unproven;
hostile wire refused by length or parser hook (5 MB, a
30,000-digit integer about 0.14 ms, 5,000 records about 1.3 ms at
integration). (3) Per-vault guard store (`prototype/guard/SPEED.md`):
one JSON file loaded and rewritten whole on every act is retired --
a small manifest plus one checksummed file per vault, burned
decision, refusal segment and global index marker (bundle content,
funding outpoint, burn nullifier), a write-ahead journal fsynced
before any file moves and re-applied idempotently on open, the
16 MB ceiling per file before the read, v1 migrated whole or not
at all, the manifest alone refused so a one-file backup fails
loudly instead of signing from amnesia. Equivalence is a corpus
run against an independent single-file reference with the retired
scans, same decisions, refusals and final memory act by act
(guard 77 by loader). Measured interleaved on the front, median
of 9: the act flat in vault count (282/254/275 ms at 1/100/1000
vaults against 79.5/101/473 ms for one file) and the lookup
209 ms scan to 0.86 ms marker at 1000 -- read honestly, at small
counts the act is slower, several fsyncs where one file needed
two, and real signing re-derives CET grids and BIP 340 far above
either number. Limits named: deletion or rollback of a whole file
by whoever holds the disk is still invisible (an external
monotonic witness closes it, not this emulation), no compaction,
refusal rate limit or backup tool, one vault's record still grows
with its own burns. Integration found and fixed two stale test
worlds the eighteenth round's mandatory registration had left
behind, neither a production defect and no assertion weakened:
the reordering test prepared its honest first record unconfirmed,
where the judges now sign theft terms at a tip burying the lock
six deep (prepared honestly, order still refused then works), and
the ghost-shard test asked the presenter helper for theft terms no
pinned judges exist to sign (no bundle invented; the birth's
"never pinned" refusal is now asserted by name). Two docstrings
still claiming this emulation presigns nothing were corrected to
the version 5 truth. Next named residues: grid completeness for
the presigned set, the agreement socket driver and scheduled-node
wiring, one transaction format across bridge, funding, regtest
vault and FROST, guard compaction/refusal policy, and the full
bridge suite still owed on an integrated tree. Verification at
integration, stated rather than assumed: on the merged tree the
new window-agreement transport file 9 tests OK (466.3 s under
shared load), the per-vault store 11 OK, guard speed ceilings 6 OK
and guard policy 30 OK (287.0 s), the presigned set 2 OK
(103.2 s), engine wiring 23 run whole -- 21 OK and the two stale
worlds above, fixed and re-run 2 OK (101.8 s) -- plus one engine
exits settlement test OK because the waterfall moved under it;
`check_docs` green after the loader counts above. The full bridge,
frost, engine and funding suites, cargo and regtest were NOT rerun
here under shared-CPU load, and the sample above is not them;
counts are by loader, confirmed at integration. Denominator
unchanged: **0 of 8 closed without qualification**, 8 partial with
smaller named remainders; items 9-11 honest external limits, never
a denominator. No new percentage is claimed, and "100%" remains
only the declared v1.0 scope (design plus prototypes), never a
deployable stablecoin. The author's open decisions are unchanged:
rollup/L2 and wrapped-BTC direction, and who decides a roster
successor plus any recovery rule below five signing keys. Nothing
deployed, no real funds, no mainnet.

**Update 2026-12-18 (twentieth parallel round).** Grid
completeness, the agreement socket driver and a bounded guard
refusal ledger; no queue item closes here, items 2, 3, 5 and 7 keep
smaller named remainders. (1) The presigned set is the whole grid,
or no birth (`prototype/bridge/GRID_COMPLETENESS_DECISION.md`):
measured before, a birth carrying one true CET at the entry price,
signed by every shard judge, was accepted whole, 602 outcomes with
no presigned settlement and an unbooked legitimate exit at any of
them indistinguishable from a theft. Record version 6 (version 5
refused by name) demands the guarded vault's own 603 outcomes --
tail-low, 301 core steps 0.5x-2.0x, 300 upper steps to 8.0x,
tail-high, the Rust constants parsed from the sources in the tests
so a drift in either copy fails a test instead of becoming two
grids -- indices 0..602 exact and in order, each transaction
re-derived from the record's terms and matched byte for byte, the
judge-signed set exactly the distinct txids. The loader re-derives
the grid from stored terms (the store carries no presigned prices
or transactions to trust) and post-hoc theft registration demands
the same grid, so a store born on bare txids or edited down to one
true CET does not resume. Defects fixed on the way: the entry price
itself was unbounded (a 200,000-digit integer reached the terms
hash), a terms set whose 8.0x holder share is zero satoshis would
have presigned a zero-output CET, and the authorized-txid ceiling
tightens from the 10,000 emulation placeholder to the grid's 603.
Measured on the front, shared CPU: the whole honest 603-outcome
verification 0.049 s in isolation; 100,000 entries, a
200,000-digit outcome and a 100 KB transaction each refused under
0.0001 s, the worst honest-shaped cost 0.058 s, declared (bridge
179 by loader, after the integration
regression below). Qualifications exact: no adaptor signature and no
script enforcing who may spend, the guarded vault's selection rule
(`outcome_for_price_v2`) not wired into this module, rolls and
refunds outside the set, no dust rule or fee bumping, the
368-satoshi floor discontinuity pinned by test, and the continuous
settlement path unchanged -- restricting exits to the presigned
grid is the quantisation decision, a pending technical decision
taken whole or not at all, not taken this round; until it is, the
grid narrows the theft ambiguity by exactly the 603 outcomes, not
to zero. (2) The window agreement has its socket driver and its
scheduled slot (`prototype/frost/window_agreement_socket.py`,
`WINDOW_AGREEMENT.md`): listen, dial configured higher peers,
accept configured pinned peers only over the existing authenticated
channels, push the verified store on connect and on change, decide
when every observation is in hand and quiet or at the observation
deadline -- never earlier on a merely sufficient set -- deadlines,
not peers, end the slot, one durable JSON result per slot that a
rerun never overwrites, `ScheduledNode(agreement=...)` running it
before the job build with a refusal as the slot's silence, never
the solo window, and a one-slot CLI. A real defect found: the
socket framing buffered its roughly 1 MiB wire maximum for
protocols whose frames are kilobytes; framing now takes the
protocol's own cap, refused from the length prefix (frost 615 by
loader). Measured on the front, loopback, shared contended CPU,
pure-Python BIP 340: per-node driver CPU 5.5-6.8 s in a five-node
ring; the 86.6 s wall is five nodes' crypto serialised by one
interpreter and must not be quoted as a slot time, and seven nodes
at roughly 8-10 s a node is a labelled extrapolation, not a
measurement. The 60-second deployment budget stays unproven,
exactly: venue fetch, wide-area rounds and independent machines,
Round 0 after the agreement, and uncontended hardware with a real
BIP 340 library are in no number here. Loopback is labelled
emulation: no NAT, DNS, independent operators. (3) Bounded guard
refusal ledger, compaction and manifest pins
(`prototype/guard/SPEED.md`): refusals were one segment file per
refusing act with no ceiling; a refusal is audit, not security
state, so it gets declared ceilings -- 8 verbatim per (act, reason)
bucket, 256 keys then one overflow bucket, exact counts, first and
last time and a digest chain over every refusal -- and a flood of
one reason evicts no other reason's evidence and no decision or
claim. `compact()` absorbs legacy segments crash-safely, audit
first, never rewriting decisions, vaults or markers; the v3
manifest pins file counts and the act-chain head, `snapshot()`
carrying head and refusal summary for an operator to pin elsewhere.
Partial rollback is named at audit; a same-count rollback of one
file between audits and manifest-plus-store rollback stay named
limits (per-file pins, and the external monotonic witness,
respectively), no backup tool, no time-based rate limit by recorded
decision. A real defect fell out: two vaults changed in one act
claiming one bundle passed the disk check, reached the journal and
refused in apply -- a store unopenable for good, reproduced before
the fix; claims are now judged against each other before the
journal (guard 90 by loader, the whole guard suite green on the
front). Measured: 300 same-reason refusals, +102,215 bytes and +300
files before, +571 bytes and +0 files after, the ledger then
stable; a refusing act pays the small ledger, signing never does.
Next named residues: one transaction format across bridge, funding,
regtest vault and FROST with a spendable adaptor signature, the
quantisation decision and the outcome-selection wiring, the
deployment budget's missing halves, per-file guard pins and a
backup tool. Integration verification on the merged tree (2026-12-18, shared
contended CPU): guard whole suite 90/90; bridge grid completeness
5/5 and presigned set 2/2; frost agreement socket 5/5 (five-node
loopback ring per-node CPU 5.4-6.4 s this run, GIL-serialised wall
115.2 s, not a slot time; hostile prefix caps under 1 ms). The full
bridge suite (179 by loader) and full frost suite (615 by loader)
were NOT rerun whole on the merged tree: the bridge run was stopped
at 9 passing tests in about six minutes under contention and is
claimed as nothing more. One defect found and fixed in the
integration adversarial pass, with regression: a 5,000-digit vout
in a record outpoint reached int() and crashed with a plain
ValueError past every CetRefused handler; the outpoint is now
bounded to what the chain decoder accepts (lowercase hex txid,
vout at most 10,000) before any conversion. Denominator unchanged: **0 of
8 closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator.
No new percentage is claimed, and "100%" remains only the declared
v1.0 scope (design plus prototypes), never a deployable stablecoin.
The author's open decisions are unchanged: rollup/L2 and
wrapped-BTC direction, and who decides a roster successor plus any
recovery rule below five signing keys. Nothing deployed, no real
funds, no mainnet.

**Update 2026-12-18 (twenty-first parallel round).** The
quantization decision taken whole, per-file guard pins with a backup
tool, roll-execution lag and slippage measured, and the stress slot
budget's fetch and Round 0 halves; no queue item closes here, items
2, 3, 5, 7 and 8 keep smaller named remainders. (1) The attested
price selects a presigned outcome, or no compelled exit
(`prototype/bridge/QUANTIZATION_DECISION.md`): measured before, at a
price between grid steps the continuous waterfall nobody presigned
booked whole and the committed 1.0x CET was refused as a lying split
-- the grid narrowed the theft ambiguity on paper while the
legitimate exit walked around it. `outcome_for_price` imports the
guarded vault's own selection mirror (AUD-12 exact distance, ties to
even, strict tails, positive u64 cents, a 200,000-digit price
refused by bit length), checks the answer names this module's grid,
and `redeem_live` books only the selected outcome's transaction
byte for byte, the log naming the outcome beside the attested price;
stores written before the decision replay as the continuous
settlements they were. The cost is measured, not rounded away:
canonical worst shortfall 496 cents and worst excess 500 against par
at the attested price, about 0.5% of the mint at the floor, books
always at the attested price because grid-price accounting lies in
both tails; the 368-satoshi floor discontinuity stands. Exact
qualifications: recovery (`fund_escrow`) stays bounded, deliberately
not quantized, so compulsion is exactly the presigned grid and an
unbooked continuous spend presented through recovery is still only
bounded; no adaptor signature, rolls and refunds outside the set, no
dust rule or fee bumping; and one mismatch named, not absorbed --
any positive loss makes the engine release the stability buffer to
the holder in cents while the presigned CET paid the buffer satoshis
to the hedge provider and the fund, routine now that quantization
makes such losses ordinary, and reconciling the two is the next
named slice. Measured on the front, shared CPU: selection 1.49 ms
interior, 0.76 ms tail, the whole presigned settlement 1.14 ms, a
prebuilt 200,000-digit price refused in 1.17 ms, none of it
arithmetic on the hostile integer (bridge 193 by loader). (2)
Per-file guard pins, watermark and the backup tool
(`prototype/guard/SPEED.md`, `guard_backup.py`): every state file
pinned by the hash of its exact bytes in 256 shards the v4 manifest
pins, opening verifies every pin whole and fail-closed (size ceiling,
then pin, then JSON -- a hostile plant costs one hash, never a
parser), acts verify what they touch so corruption stays contained.
Reproduced before: the unkeyed per-file checksum believed an edited
and re-checksummed record, and a same-count rollback of one file was
invisible; both are named now, and a watermark advanced inside every
commit refuses manifest and store rolled back together. Pre-pin state
upgrades trust-on-first-use once, corruption refused rather than
pinned; compaction moves through the journal. Backup is built under
the lock from exactly the pinned files, restore verified whole
before the target is touched and swapped through a marker the next
open finishes; where a watermark stands only the exact backup
restores -- older, newer and divergent refused, no force flag -- and
a fresh disk takes an externally pinned head or generation floor as
its witness, named in the report. Honest limits: pins are unkeyed,
so files, shards, manifest and watermark rewritten consistently
open, and only a head pinned outside the guard's disk closes that; a
fresh restore with no external head is the operator's word; no
declared ceiling on the number of files, backup and restore linear
in it with an fsync per file. Measured on the front, tmpfs under
heavy shared load: 1,000 vaults, open 0.3 ms before -- it read
nothing -- against about 500-900 ms of whole-store audit, an act
flat in the store (about 4.2 ms at 100 vaults, 4.9 ms at 1,000), a
1 MB 500,000-deep JSON plant refused by its pin, never parsed (guard
103 by loader, the whole guard suite green on the front). (3)
Roll-execution lag and slippage on the pinned series
(`prototype/backtest/roll_execution_backtest.py`, item 8; lag 0 at
0 bps pinned leg for leg against the published 365-leg chain before
any new number is believed, every basis point a declared hypothesis,
never a market cost -- the snapshot has no volume, depth or book, so
liquidity itself stays open): at 4h closes no entry is holder-short
through 23 bars of delay, the first break at 24 bars in March 2020
by $18.68 on $10,000, clean exact lags after it being luck, not
tolerance; inside the bars there is no such margin, one bar of delay
marking 22 entries under the floor at an intra-bar low, which is one
venue's worst trade and no measured holder loss. Adverse roll-price
deviation shorts the hedge provider long before the holder (1,252 bps
tolerated at lag 0, 471 against the worst close of a one-day delay;
10 bps systematic costs the HP about $1,055 a year on a $10,000 vault
against a fee share near $240, and 50 bps at 24 bars ends the
published chain in March 2020); external hedge execution is cheaper
because a roll sells no collateral, and still 50 bps of it exceeds
the fee share. Unmeasured, named: liquidity at size, any real
distribution of delay or successor availability, the design's TWAP
decision plus execution lag combined, a cleared rate (backtest 141
by loader). (4) The stress slot budget's missing halves
(`prototype/frost/SLOT_BUDGET.md`, `slot_budget.py`): there are two
60-second halves, not one, read from the code. One fetch's code is
roughly 3 ms and hostile payloads at the fetcher's own cap are
bounded, but the three venues are fetched sequentially at 15 seconds
of total deadline each and the slot fetches twice -- 90 seconds of
permitted timeouts against a 60-second half, and 3-of-3 venues means
one missing is silence at any speed; Round 0 is 3.18-3.32 CPU seconds
a node in seven processes, comfortable against the reserve, while
the default 60-second phase deadline lets one silent peer spend the
whole reserve in a single phase. The slot therefore closes
conditionally, not by construction; parallel fetch, a stress-aware
per-venue timeout with its liveness price, and phase deadlines
derived from the reserve are the named fixes, none smuggled in as
done, and wide-area rounds, venue behaviour, independent machines,
FROST signing time and a real BIP 340 library stay outside every
number here. Three hostile-record defects found and fixed at the
origin, each regressed: consensus judgments walked a list of any
length (now capped at four records per roster member, refused by
length, the bounded worst case 2.2 CPU seconds declared), a
100,000-digit price escaped `verify_proposal` as a plain ValueError
and 200,000 source names were sorted before the byte cap, and 30,000
nested arrays inside the 64 KiB cap escaped the Round 0 decoder as
RecursionError (frost 621 by loader). Next named residues: the
engine's buffer-cents mismatch against the presigned CET's satoshis,
parallel fetch and stress-aware timeouts with phase deadlines derived
from the reserve, one transaction format across bridge, funding,
regtest vault and FROST with a spendable adaptor signature, the full
bridge and frost suites on an uncontended tree, a guard head pinned
outside the guard's disk, and the TWAP-plus-execution lag sum.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, the four branches disjoint by module and merged
sequentially with no conflict): the quantization's real semantic
risk run whole rather than assumed -- grid-birth 1/1, the presigned
set 2/2, live-redeem FIFO 3/3 plus the compelled exit open under
breaker, failed set and halt 1/1 (503.5 s under contention), and
the new quantization file itself 14/14; directed, frost slot budget
6/6, guard pins and backup 13/13, roll-execution backtest 15/15;
`check_docs` green after the loader counts above (bridge 193, guard
103, frost 621, backtest 141, counted by the loader, not summed by
hand). No integration defect was found. The full bridge, frost,
engine and funding suites, cargo and regtest were NOT rerun whole
here -- the fronts' own evidence stands as theirs (the whole guard
suite green on its front among it), and the sample above is not
those suites. Denominator unchanged: **0 of 8 closed
without qualification**, 8 partial with smaller named remainders;
items 9-11 honest external limits, never a denominator. No new
percentage is claimed, and "100%" remains only the declared v1.0
scope (design plus prototypes), never a deployable stablecoin. The
author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster successor plus any recovery rule
below five signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (twenty-second parallel round).** The buffer
satoshis decide, parallel venue fetch with slot deadlines derived
from the slot, a signed external guard head with a store file
ceiling, and TWAP decision time stacked on execution lag; no queue
item closes here, items 1, 3, 5, 7 and 8 keep smaller named
remainders. (1) The buffer satoshis decide, not the sign of the loss
(`prototype/bridge/BUFFER_SATS_DECISION.md`, bridge and engine):
measured before on the canonical vault (mint 100,000 cents, a
580-satoshi buffer sized at 58 entry cents), the mismatch the
quantization decision named was one of four -- a 100-cent
quantization loss released all 58 entry cents to the holder while
the presigned CET had paid 464 satoshis to the hedge provider and
116 to the fund; no loss counted the buffer fee twice, once to the
wrong people (BULL2 holders paid the combined output and the books
added 47 claimable hedge-provider cents and 11 fund cents on top);
the floor step spent all 58 entry cents though only 368 buffer
satoshis were paid; and one cent below the floor invented
hedge-provider and fund claims on coins the holder holds. No
threshold on the loss fixes it, the two varying independently.
`cet_terms.buffer_sats_disposition` re-derives where every buffer
satoshi of a verified split went from the waterfall's own algebra
-- the network fee borne by the buffer first, a zero unpaid buffer
meaning the fee fell on the hedge-provider leg -- conservation
exact at every one of the 603 outcomes over five terms, a divergent
CET refused by name in the bridge and again in the engine, which
re-checks the disposition it is handed, hostile integers refused
by bound before any product. Satoshis are the authority, cents a
floored valuation at the attested price with the under-four-cents
residual named in the record; a fee paid on chain is distributed,
never claimable again, a BULL2 buyer gets the leg (100,878 cents in
the canonical loss case) while the hedge provider keeps the fee
(46), the fund's share is a sats-paid claim, a defaulted vault's
old guess is reversed by name, and prior accrual against a
presigned set refuses -- an accrual wiring must decide that before
it accrues a day. Exact qualifications: recovery (`fund_escrow`) is
not reconciled, its buffer cents remaining the old bounded
inference, pinned by test and never presented as the CET's story,
old stores replaying as written; the engine still verifies no
chain, internal consistency not provenance; an unearned whole-cycle
buffer, dust, fee bumping and the fund claim's sweep wiring are
unchanged. Measured on the front, shared CPU: one disposition
0.047 ms, all 603 outcomes 35.3 ms, the settlement with the record
1.120 ms against 1.022 ms for the legacy inference, a 200,000-digit
buffer and price refused in 0.296 ms (bridge 208 by loader, engine
275 unchanged in count). (2) Parallel fetch and derived deadlines
(`prototype/frost/SLOT_BUDGET.md`, `slot_deadlines.py`): venues fetch
in parallel under one deadline with a bounded join, at 11 s a venue
while a stress start is reachable -- 2 x (11 + 1 parse allowance) +
35 agreement + 1 job build = the 60-second half exactly, against
90 s of sequential timeouts -- and the unhurried 15 s once only the
normal window remains; three venues delaying 1.0 s each fetch in
1.015 s wall at the fetcher's seam, a hung venue ends at its join
deadline, 166,667 hostile rows refused by length in 0.053 ms of CPU
instead of walked. Socket defaults are derived from the reserve
(phase 7 s, I/O 1.75 s, retry 1.75 s: six phases, two of them
handshakes after the real-TCP suite refused a handshake priced as
one I/O operation, plus four sends plus 11 s unallocated = 60; the
old defaults summed to 431 s), a handshake is one total deadline,
and a phase bounds its frame read and retransmission. Venue absence
was priced and kept at 3-of-3: two venues would attest one forged
venue's price +1.01% wrong silently, while a fourth venue buys
nearly all the availability and none of the wrong price. Still
outside every number: wide-area latency and venue behaviour, the
agreement judgment's CPU overrun of its own slot end, gossip's
pinned window and a second coordinator epoch, a 7-second accept
phase's presumption that oracles start together, FROST signing CPU,
fsyncs, independent machines and clocks -- the slot's bounded terms
close by construction, real venues answering inside them is an
external limit (frost 634, oracle 84, by loader). (3) The signed
external head and the file ceiling (`prototype/guard/SPEED.md`):
reproducing the unkeyed-pins limit made it worse than the sentence
that named it -- a vault record edited, re-checksummed, its pin
shard and the manifest updated together reopened believed with
generation, act-chain head and watermark byte-identical, so even a
bare head witnessed outside the disk would have believed the
rewrite. `export_external_head` signs with the guard's own BIP 340
key a digest of the whole audited manifest, pin-shard hashes
included, into a 526-byte statement meant to live off the disk,
auditing every pin first and refusing a path inside the store;
opening pinned refuses by name the consistent rewrite, rollback
behind the pin, a store past a stale or replayed head, and forged,
edited, other-guard, truncated, deep, oversized or missing heads.
The match is exact, a head proving no ancestry: legitimate acts
past the exported head refuse until the operator re-exports,
dropping the pin deliberate and never a fallback, unpinned
behaviour declared unchanged, custody of head and key and export
cadence external, the backup tool's bare `--expect-head` keeping
the measured weakness. `MAX_STORE_FILES` = 256 shards x 1,024 =
262,144 pinned files, refused by counting directory entries with an
early stop at open, again on the pins, and at commit; inside the
ceiling the open audit stays linear by design, now bounded.
Measured on the front under heavy parallel load: 1,000 vaults, open
about 1,089 ms unpinned against 1,787 ms pinned, the difference one
pure-Python BIP 340 verification paid once per process; a 5 MB head
file refused unread in under 0.1 ms by the 4,096-byte ceiling
(guard 111 by loader, the whole guard suite green on the front).
The guard README's stale state-rollback paragraph, which still told
the operator to pin the bare head, was corrected at integration.
(4) TWAP time stacked on execution lag
(`prototype/backtest/twap_execution_stack_backtest.py`, item 8; a
declared TIME hypothesis on the same pinned 4h series, never a TWAP
replay, constants imported from the keeper and pinned by test):
every stack without a refusal is under one bar -- v3 stress
1,230-1,680 s, v3 normal 3,000 to 4,800 s, Phase 1 hourly 6,000 to
7,800 s -- so all six hypotheses quantize to the identical scan and
the first holder loss moves from execution lag 24 bars to 23, the
same March 2020 leg ($18.68 short on $10,000), a 4h sampling
artifact, not a ranking of the TWAP. In continuous hours the clock
spends about one hour of a 92-hour close margin (90.667h remaining
at v3 normal full, the whole half-vs-full, stress-vs-normal,
v3-vs-Phase 1 argument worth under two hours), while refusal
add-ons are another order: +8h leaves 82.667h, +24h leaves 66.667h.
Inside the bars there was never margin to spend (the v3 full stack
alone rides a bar whose low is under the floor for 22 of 15,212
entries, exposure, never a measured loss), and deciding at the
intra-bar touch helps the exposure, not the close margin on the leg
that binds. Unmeasured, named: the TWAP PRICE channel combined with
execution delay -- settling at a TWAP above spot, 17.65% of peg in
the whitepaper's reference hour, larger in a fast crash than the
clock, the measured TWAP months having executed instantly at the
attested price -- liquidity and successor availability, any real
distribution of refusal gaps or delay, and a fourth source
(backtest 151 by loader). Next named residues: recovery's buffer
inference and the accrual incompatibility, one transaction format
across bridge, funding, regtest vault and FROST with a spendable
adaptor signature, the agreement judgment's CPU overrun and a second
coordinator epoch inside the slot, head custody and cadence in
operations, the TWAP price channel combined with execution delay,
and the full bridge and frost suites on an uncontended tree.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, the four branches disjoint by module except the
engine the bridge front touched, merged sequentially with no
conflict, compileall and directed tests between merges): the new
buffer-satoshis file whole, 15/15, its live-world compelled exit
included; frost slot deadlines 13/13 and slot budget 6/6; guard
external head 8/8; TWAP-stack backtest 10/10; the engine files the
buffer books touch, fee sink 14/14 and token ledger 35/35; and the
whole oracle suite 84/84, the parallel fetch having touched it
(first run under a group-writable TMPDIR failed 25 by the oracle's
own store-ancestor refusal, an environment fact reproduced and
named, green whole under a sticky temporary directory);
`check_docs` green after the loader counts above (bridge 208, frost
634, guard 111, backtest 151, engine 275, oracle 84, counted by the
loader, not summed by hand). The only integration defect found was
documentation: the guard README's stale bare-head advice, corrected
above. The full bridge, frost, engine and funding suites, cargo and
regtest were NOT rerun whole here -- the fronts' own evidence stands
as theirs (the whole guard suite green on its front among it), and
the sample above is not those suites. Denominator unchanged: **0 of 8 closed without
qualification**, 8 partial with smaller named remainders; items
9-11 honest external limits, never a denominator. No new percentage
is claimed, and "100%" remains only the declared v1.0 scope (design
plus prototypes), never a deployable stablecoin. The author's open
decisions are unchanged: rollup/L2 and wrapped-BTC direction, and
who decides a roster successor plus any recovery rule below five
signing keys. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-18 (twenty-third parallel round).** Recovery books
observed coins, judgment CPU is charged to the slot, the guard head
gets custody, and the TWAP price channel meets execution delay.
(1) Recovery buffer (items 1/7, partial; `bridge/RECOVERY_BUFFER_DECISION.md`):
which satoshis of one unsegregated lock were the buffer is
unobservable, so `fund_escrow` now books the verified observation
whole -- funded buffer satoshis, three observed destinations,
attested price, attributed to nobody -- and creates no claim from it.
Measured before on the canonical vault: a no-loss spend with no
hedge-provider output invented 47 claimable hedge-provider cents and
an 11-cent fund claim; three accrued days then that spend merged 24
earned cents with 34 invented, all claimable from a lock that no
longer exists. Now claims created 0, prior accrual frozen exact as
unresolved (canonical 20/4, unattributed 34), an amount claimed
before the spend stays distributed, a prior haircut guess is reversed
by name, presigned-and-recovered at once refuses, and a hand-edited
recovery satoshi fails the load. Unresolved is not resolved: releasing
a frozen claim needs a recovery/tribunal rule naming its coins, beside
the presigned fund claim's missing sweep; the engine still verifies no
chain (bridge 219 by loader).
(2) FROST CPU budget (item 3, partial; `frost/SLOT_BUDGET.md`): the
judgment overrun measured (store cap about 2.20+2.15 CPU seconds, 28
distinct forged signatures 4.20, clock checked only after the work),
with two dedup defects inside it -- the certificate never deduped, and
a forged record carrying an honest oracle's copied signature, presented
first, could turn the honest record into a retransmission, order
deciding quorum. Records are verified at ingest and the deterministic
signature answer memoised for exactly (key, record digest, signature),
bounded, structure and arithmetic re-checked every judgment; decide and
certificate under a millisecond of CPU each after, same root and
refusals as unmemoised, the forged-copy case deciding the honest root
in any order. A 2-second judgment allowance is charged (stress fetch
10 s a venue, 2x(10+1)+35+2+1=60), pushes bounded by the slot end, a
late outcome refused as `judgment_overran_slot`. A second coordinator
epoch is priced in code and does not fit the stress reserve: two
worst-case epochs 109 s against 60, so the stress slot stays one epoch
by construction. Still named: one in-flight hostile frame can hold the
driver lock for its own verifications, memo eviction by flood, gossip's
window outside the 60, FROST signing CPU, wide area (frost 644 by loader).
(3) Guard head custody (item 5, partial; `guard/head_custody.py`):
five signatures released past a pinned head survived a whole rollback
and the same statement signed again, so cadence is every act, not a
timer. A custodied guard releases no result, signature included, until
the off-store witness accepted the signed head of the exact manifest
that act committed, exactly one generation past its last; rollback,
same-generation fork and unwitnessed gap refused by name, the identical
head the one idempotent replay, a failed witness withholding the
signature, a crash in that window halting fail-closed. The witness key,
never the guard's, rotates inside the mechanism with chained receipts
verifiable standalone (epochs bounded at 64). Price measured: three
pure-Python BIP 340 operations an act, no store-size term, custody
roughly tripling a signing act in this emulation and opt-in. Guard-set
rotation of the guard's own key is designed nowhere here yet; the
custodian really running off-disk under another operator, enrollment
and halted-guard recovery stay external (guard 119 by loader).
(4) TWAP price channel with execution delay (item 8, partial): all 25
locked minute months, crash and calm never pooled, delays declared
hypotheses, decomposition exact (staleness times the real spot move
after the window). Attested staleness was single digits conditional on
attesting (crash worst instant leg 0.9497; the 50 refused hours ran
0.8800 to 1.1039 as a labelled diagnostic; the stress window attested
on zero clock hours, so its benefit is not in these numbers, and a
sustained -30% hour remains a model, not refuted). Past the freshness
bounds the delay is unhedged exposure and dwarfs the TWAP: crash worst
0.8287 at 1h, 0.5272 at 24h, in-delay worst 0.7730 at 1h; calm 0.9138
at 24h. Liquidity sized, not invented: every manifest close-only,
cross-venue dispersion median about 13 bps crash against 4 calm, no
book, no volume, no real delay distribution. No constant moved; the
measured money argues for bounding the execution gap, not touching the
TWAP window on this evidence (backtest 162 by loader).
Next named residues: releasing unresolved accrued claims and the fund
sweep; gossip inside the reserve and a ceiling on hostile-frame
verifications; guard-set rotation; liquidity with a book and a fourth
source; one transaction format across bridge, funding, regtest vault
and FROST; and the full suites on an uncontended tree.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four branches disjoint by module except the engine the
bridge front touched, merged sequentially with no conflict, directed
tests between merges): recovery buffer 11/11, plus the buffer-satoshis
ReplayAndWorldTests the front had not run, 2/2; frost agreement CPU
budget 10/10 and slot files 19/19; guard head custody 8/8; TWAP price
channel 11/11; `check_docs` loader counts bridge 219, frost 644, guard
119, backtest 162, engine 275. The full bridge, frost, engine, funding
and backtest suites, cargo and regtest were NOT rerun whole here -- the
fronts' own evidence stands as theirs (the guard area 119/119 on its
front among it), and the sample above is not those suites. Denominator
unchanged: **0 of 8 closed without qualification**, 8 partial with
smaller named remainders; items 9-11 honest external limits, never a
denominator. No new percentage is claimed, and "100%" remains only the
declared v1.0 scope (design plus prototypes), never a deployable
stablecoin. The author's open decisions are unchanged: rollup/L2 and
wrapped-BTC direction, and who decides a roster successor plus any
recovery rule below five signing keys. Nothing deployed, no real funds,
no mainnet.

**Update 2026-12-18 (twenty-fourth parallel round).** The fund coins
reach the reserve, a hostile frame leaves the driver lock, the guard
set can rotate at the witnessed line, and the transaction formats are
measured against each other.
(1) Fund sweep (items 1/7, partial; `bridge/FUND_SWEEP_DECISION.md`):
a compelled canonical vault paid a 116-satoshi fund coin and an
11-cent claim while the reserve stayed 0, and no operation moved
either -- the one sweep burned pending SATD, an asset that coin never
was. Coins are now derived from the exit log, never presented
(recovery, legacy and zero-fund tails make no coin); 1-64 coins are
checked in one chain pass and swept by a confirmed transaction
spending exactly those coins alone into one reserve output committed
to the exact set, fee capped at 1,000 satoshis, the engine re-judging
the presigned leg, the whole open claim and conservation to the
satoshi (canonical 116+116, fee 32, 200 in reserve, holder pool
untouched). Replay re-proves every sweep at load. Dust is said
plainly: one coin does not pay a CET-sized fee, batching is the
point. Releasing the frozen unresolved accrual stays named with exact
reasons -- cents without named coins, no verdict threshold, share or
price rule exists, and release would take holder or hedge-provider
satoshis at a price someone must choose; the mechanism a deciding
slice needs is specified, and a test pins the accrual frozen against
this sweep (bridge 227 by loader).
(2) Hostile-frame ceiling (item 3, partial; `frost/SLOT_BUDGET.md`):
14 forged records held the driver lock for 2.27 CPU seconds, and two
defects worse than named -- valid-but-capped records were verified
before the cap and spent no budget at all, repeatable for all 256
frames of a slot, and an invalid-budget refusal raised mid-frame so
forged-first could abort honest records behind it. The lock now
contains zero signature verifications (verify outside in fair chunks,
commit between), capped records refused by comparison before crypto,
budgets judged at frame end with honest records already stored:
at most 28 verifications a frame, 60 unproductive a peer a slot, a
forged-first frame deciding the identical honest root even with the
budget exhausted; lock hold 2.27 CPU s to a 0.3 ms maximum. The
signature memo is partitioned by answer and key, so forged records
can never evict a verified honest answer. Gossip is priced in code
and does not fit the 60 at derived defaults (zero slack; 28 s of
gossip leaves a 3-second phase, 49 s or more refused by arithmetic)
-- a priced refusal like the second epoch, no window invented.
FROST signing CPU, one shared interpreter and wide area stay named
(frost 652 by loader).
(3) Guard-set rotation (item 5, partial; `guard/guard_set_rotation.py`):
reproduced first, a successor key over the identical store signed the
identical act again, because the statement digest folds in the set
id. Mechanism only: a certificate of at least 5 of the 7 current
guards over the exact current set, whole successor set, boundary
generation per changed guard, fresh keys never in any earlier set,
replay/fork/gap/rollback refused by name; the custodian applies it
only at the last witnessed generation and chains the rotation receipt
into the same digest chain, decision memory bridged over every
witnessed set so the reproduced double-signing is refused by name.
Who chooses a successor and recovery below quorum remain the author's
open decisions, below-quorum refused with no recovery flag; vault
scripts still pin the old set on chain, so rotating service keys moves
no coins and old keys stay necessary while old vaults live -- vault
migration is designed nowhere yet (guard 127 by loader).
(4) Transaction-format parity (cross-cutting, partial;
`prototype/txformat/`): not one format -- wire bytes with 9 parsers,
bridge emulation canonical JSON, PSBT inside Rust only, and FROST with
no transaction serialization at all. An independent oracle pins the
agreements on real bytes (funding, CET, refund, roll, CPFP child and
the Rust-printed CETs field-for-field identical in all importable
parsers; trailing bytes refused everywhere; hostile count claims
refuse in hundredths of a millisecond with no allocation by the claim)
and names eleven divergences as tests asserting current behaviour, so
a fix breaks them on purpose. High: the tribunal reader accepts
non-canonical varints and reports the canonical txid for bent bytes,
and the anchor-CPFP verifier blesses a non-canonical child end to end
under a txid no node relays. Medium: any non-zero segwit flag, the CLI
refusing the witnessed anchor child, duplicate outpoints and kin
refused only by the CLI, and the bridge item id in internal byte order
against display order everywhere else. No module was fixed from this
front and no adoption invented; unifying bridge JSON with wire bytes
is a design decision stated, not made (txformat 23).
Next named residues: D1/D2 non-canonical varints in their owning
modules, then D4/D8 layering and D11 before any bridge-to-wire work;
the frozen accrual's verdict rule; FROST signing CPU inside the
allowance; vault migration at guard rotation; liquidity with a book
and a fourth source; the full suites on an uncontended tree.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four branches disjoint except the engine the bridge
front touched, merged sequentially with no conflict): fund sweep 8/8,
hostile-frame ceiling 8/8, guard-set rotation 8/8, txformat parity
23/23; loader counts bridge 227, frost 652, guard 127, txformat 23
(newly counted). The full bridge, frost, engine, guard and backtest
suites, cargo, regtest and a whole check_docs run were NOT rerun here
under contention -- the fronts' own evidence stands as theirs, and the
sample above is not those suites. Denominator unchanged: **0 of 8
closed without qualification**, 8 partial with smaller named
remainders; items 9-11 honest external limits, never a denominator.
No new percentage is claimed, and "100%" remains only the declared
v1.0 scope (design plus prototypes), never a deployable stablecoin.
The author's open decisions are unchanged: rollup/L2 and wrapped-BTC
direction, and who decides a roster or guard successor plus any
recovery rule below quorum. Nothing deployed, no real funds, no
mainnet.

**Update 2026-12-18 (twenty-fifth parallel round).** The transaction
parsers are canonical at their owners, the bridge id boundary is
guarded without flipping stored ids, FROST signing CPU is priced
inside the stress allowance, and vaults have a migration shape at a
guard rotation.
(1) Canonical transaction parsers (cross-cutting, partial;
`prototype/txformat/TX_FORMAT.md` D1-D8): the tribunal reader
(`btc_proof`) refuses non-canonical varints, any segwit flag but
exactly 1, counts the bytes present cannot hold (bounded before any
loop), duplicate outpoints, superfluous witness and values outside
the money supply, all as named `ValueError`s instead of
struct/overflow crashes -- with canonicity enforced, re-encoding is
the identity on parsed bytes and no txid is reassigned. The
anchor-CPFP verifier's inline reader is canonical at every varint
position, so bent bytes refuse end to end; the confirmation tracker
owns the same consensus shape, so chain evidence cannot name a
transaction no block can contain. D4 settled by layering, not a hole:
one declared, exactly-empty P2A anchor input (`--anchor-input`),
every other input still signed, `--expect-txid` still binding the
hex, the node still judging whether the coin is an anchor; undeclared
still refuses. Coinbase shape and version stay caller policy on
purpose (the tribunal needs coinbases; version is relay policy), and
`btc_proof`'s signed version is a named wart. Residues asserted, not
hidden: the frozen-form parsers (`verify_funding`, `guard_crypto`,
`buffered_coverage`) still accept outputless, duplicate and
over-supply bytes and the last's reader alone the long-form varint
(exact-byte equality downstream saves its verifier), D6 marker
misread, D9 witness-commitment length, D10 size caps and encoder
ranges, and `assemble_child_witness` splicing by offset unparsed.
The seven parity tests the fixes broke on purpose were updated with
the table in the same round; parity green after, hostile claims still
refusing inside their bounds, an uncontended re-measurement owed.
(2) Bridge id order (item 7, partial;
`bridge/ID_ORDER_DECISION.md`): stored item ids do not flip -- they
sit inside hashed transaction inputs, judge-signed authorized sets,
nullifiers and checkpoints, so a flip breaks every existing chain
and signature while canonical JSON still names no Bitcoin
transaction. `BridgeItemId` and `DisplayOrderId` are distinct types
with explicit conversion and a labelled data form; a display-order
copy, typed, smuggled or bare, is refused by name as a byte-order
mismatch instead of the silent `None` measured before, identical to
an absent transaction. Measured, shared machine: typed id, conversion
and labelled round trip hundredths of a millisecond, `proof_for`
still one linear scan (about 0.50-0.52 ms on a 201-block chain, the
reversal check one string compare an item, no second hash), hostile
lengths refused before hashing. Bridge-to-wire unification remains
stated, not taken -- no L2 chosen, that direction is the author's.
(3) FROST signing CPU (item 3, partial; `frost/SLOT_BUDGET.md`,
`signing_budget.py`): the last unmeasured code term in the 11-second
stress reserve allowance, measured with the real participant and
coordinator over real wire bytes (CPU time, five fresh stress
sessions a size, cold public caches a role, shared contended
machine). A selected oracle spends at most 1.049 CPU seconds signing
at seven selected, the coordinator 2.564 on all partials. A term
nobody had charged surfaced -- the offer verifies the quorum
certificate twice -- and charged at its cited maximum the oracle's
worst measured terms are 5.489 of 11 seconds, the remaining 5.511 a
stated remainder for fsyncs, frame cryptography and loading, not
proof they fit; a machine about twice as slow spends the allowance on
the measured terms alone. The coordinator fits its phase but not the
collect grace if every partial lands at the deadline: handlers
serialise under the collect lock, a common arrival must precede the
deadline by 0.814 seconds at these numbers, the tail dropped as
silent -- liveness, never a wrong signature; the named fixes are a
collect grace derived from the handler's priced CPU, or partial
verification outside the lock. Hostile bounds counted as
verifications, not timings; wire lists capped at the oracle set and
over-digit-limit integers refused as `WireError`. Fsyncs, wide area,
independent machines and clocks, a real BIP 340 library and the other
collect handlers' deadline tails stay named.
(4) Vault migration at a rotation (item 5, partial;
`guard/vault_migration.py`, labelled emulation): the scripts decide
the shape -- the vault leaf is five guards and both parties, so no
quorum moves a live vault alone and no early re-lock spends the
outpoint 603 pre-signed CETs stand on. Vaults migrate at the natural
roll or settle into honestly old escrows; escrows are swept by the
old quorum preserving satoshis and the original fallback clock. The
inventory is signed by five of the old epoch, attesters overlapping
setup signers so the quorum is proved alive even past two changed
seats; below quorum refused by name with no flag, chained receipts,
exact conservation, retirement only at zero. Measured CPU on a
contended machine: inventory attestation about 736 ms, a migration
roll about 1,049 ms, an escrow sweep about 748 ms -- per act the price
is its quorum, pure-Python BIP 340 throughout; a 4,097-coin inventory,
10,000 signatures and a 5,000-digit integer refused together in about
0.5 ms, and the quorum verified before any Taproot tweak so an
unauthenticated list cannot price the process at 4,096 derivations
(a genuinely signed inventory near that ceiling is honestly minutes
of pure-Python curve work, linear, once an epoch). No sighashes,
transaction bytes or custodied decision-memory wiring claimed; who
chooses a successor and below-quorum recovery remain the author's
open decisions.
Next named residues: D6/D9/D10 and the frozen-form D5/D8 (plus the
buffered reader's long-form varint), `assemble_child_witness` by
offset; the collect-grace fix at the 0.814-second bound and the other
handlers' tails; guard migration wired into custodied decision
memory; the frozen accrual's verdict rule; liquidity with a book and
a fourth source; uncontended re-measurement, the full suites and
regtest.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four disjoint branches merged sequentially with no
conflict, targeted tests between merges): canonical btc_proof plus
tracker layering 8/8, anchor broadcast 5/5, funding CPFP 13/13,
bridge id order 13/13, FROST signing budget 10/10 (42 s wall
contended), guard vault migration 5/5 (170 s wall, 27 s CPU), and the
updated txformat parity suite 23/23. The full bridge, frost, engine,
guard, funding, CLI and backtest suites, cargo, regtest and a whole
check_docs run (started, stopped unfinished under contention;
README counts updated by the fronts' new-test diff) were NOT
rerun here under contention -- the fronts' own evidence stands as
theirs, and the sample above is not those suites. Denominator
unchanged: **0 of 8 closed without qualification**, 8 partial with
smaller named remainders; items 9-11 honest external limits, never a
denominator. No new percentage is claimed, and "100%" remains only
the declared v1.0 scope (design plus prototypes), never a deployable
stablecoin. The author's open decisions are unchanged: rollup/L2 and
wrapped-BTC direction, and who decides a roster or guard successor
plus any recovery rule below quorum. Nothing deployed, no real funds,
no mainnet.

**Update 2026-12-18 (twenty-sixth parallel round).** The frozen-form
parsers are strict with caps declared by layer, the FROST collect
grace is derived from each handler's priced CPU, migration acts are
burned into custodied decision memory, and the frozen accrual is
quantified with a rule-agnostic mechanism -- its rule not chosen
here, because that decision is the author's.
(1) Frozen transaction parsers (cross-cutting, partial;
`prototype/txformat/TX_FORMAT.md` D6/D9/D10 and the frozen D5/D8
residues): `verify_funding`, `guard_crypto` and `buffered_coverage`
refuse the segwit marker by name instead of misreading it, empty
and outputless bytes, duplicate outpoints and values outside the
money supply per output and summed; the buffered reader's long-form
varint is canonical now; the witness commitment is 38 bytes or more
with exactly bytes 6..38 everywhere, Python and contract alike;
`assemble_child_witness` parses before it splices instead of
trusting offsets. D10 closed by layer, not one number: frozen form,
CPFP verifier and assembler output 100,000 bytes (the broadcast
gate's cap, lossless, since witness serialization is never shorter),
chain evidence (`btc_proof`, tracker) 4,000,000 (block weight; a
theft transaction owes the design no shape), the reference oracle
uncapped on purpose as the yardstick, Solidity bounded by gas and
stated so. Refusal by name before parse or hash work, exactly at
each cap still parsing; all six compact-size encoders write the
8-byte form. Measured, shared machine: a 150,064-byte hostile
script refuses unparsed in 0.0010-0.0013 ms, a 4.1 MB blob 12.3 ms
of parsing and hashing before against 0.0013 ms of length check
after. Residues named: `btc_proof`'s signed version, rehearsal
splices, the tracker discarding the witness, bridge-to-wire
unification not decided, an uncontended re-measurement owed.
(2) Collect grace derived (item 3, partial; `frost/SLOT_BUDGET.md`):
verification outside the collect lock was priced and refused --
pure Python under one GIL, seven threads the same CPU as serial --
and the duplicate and misplaced CPU cut instead, no verification
dropped: session derivation paid at the commitments (a degenerate
list refusing before any round-2 request, naming no signer),
z_i*G memoized as the deterministic public point it is, the
comparison still made in full. Seven partials with aggregation
2.564 to 1.415 CPU seconds at the sample maximum; every handler
priced, the grace derived as the larger of the I/O timeout and
half again the handler's CPU -- partials 2.123 s, proposals
1.833 s, acceptances and commitments the 1.75 s I/O timeout that
already covered them. Admission does not move, an invalid partial
still aborts on its one verification, and the 0.814-second
pre-deadline bound of the last round is 0.0 at the measured
numbers: a common arrival at the deadline fits, liveness only,
never a wrong signature. Still named: `policy_fits_reserve` never
counted any collect grace (0.456 s excess a worst epoch), an
oracle's wait unsynchronized to the coordinator's phase with no
coordinator driver yet, the handshake accept tail unpriced, fsyncs
and wide area external.
(3) Migration in custodied memory (item 5, partial;
`guard/custodied_migration.py`, labeled emulation): each
quorum-signed migration act burned as one immutable decision slot
plus a content marker in the successor guard's store, released
only once the head witness accepts it -- the node signs the head,
never the act; a retired key records nothing; restart re-verifies
every quorum and re-proves every receipt from the pin-audited
store, no cached ledger trusted; below quorum refused by name
with no flag; a declared 65,536-act ceiling. Measured CPU,
contended machine, pure-Python BIP 340: a migration roll about
1,354 ms, rebuilding a four-act drain at restart about 4,558 ms,
linear in acts, per-act cost not growing with acts already burned;
a 4,097-coin hostile inventory refused by count before any
derivation, about 303 ms end to end, nearly all of it burning the
refusal itself through the witnessed path. Residues named: the
buffered successor bundle and re-derived values, transaction
bytes, sighashes and regtest, a second rotation mid-drain,
custodian coordination, birth without proof; who chooses a
successor and below-quorum recovery remain the author's.
(4) Frozen accrual quantified, not decided (items 1/7, partial;
`bridge/FROZEN_ACCRUAL_VERDICT.md`, `accrual_verdict.py`): the
technical questions answered with numbers -- a cents-par claim
pays a recovery claimant better in a crash than presigned ever
pays (480 satoshis wanted against 368 of room at half price, 960
against 0 at quarter), a release price is a free timing option
(480 against 120 on one claim), entry-price satoshis never move
(240, as 200/40); five candidate sources priced, the reserve at
2.07 vaults' fund coins a recovery. Who bears an unsegregated
spend is the author's economic decision, presented with a
recommendation (deterministic, entry price capped by the
waterfall, holder-senior, the HP coin where it exists, the residue
written off) and not adopted. The mechanism every candidate needs
is built default-free: a policy missing one field refuses, payouts
re-derive from the frozen record, coins conserve to the satoshi,
a claim closes once, restart re-verifies; not wired to sequence,
store, engine or custody, because the source is the unchosen half.
Urgency is bounded: the wired bridge never accrues, so the
decision is needed before accrual is wired, not before anything
else. The same front fixed a pre-existing defect on the base:
`engine/verified_bonds.py` loaded `bridge/chains.py` without
registering it in `sys.modules`, so every fresh import of the
wired bridge died in the dataclasses lookup -- five lines,
declared, and the one funding test that errored on the base
passes on the merged tree (below).
Next named residues: `policy_fits_reserve` counting the grace and
a coordinator driver aligning phases; the buffered successor
bundle, migration bytes and regtest; `btc_proof`'s signed version,
rehearsal splices and the tracker's discarded witness; liquidity
with a book and a fourth source; uncontended re-measurement, the
full suites and regtest. The frozen accrual's wiring waits on the
author's rule, below.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four disjoint branches merged sequentially with no
conflict, targeted tests between merges): txformat parity 24/24;
the funding test that errored on the base in the dataclasses lookup
(`test_verified_bonds_rederived_at_the_roll`, reproduced on the base
first) 1/1 after the `sys.modules` fix; accrual verdict 10/10;
collect grace 10/10; custodied migration 6/6 (223 s wall, 49 s
CPU); and the real-TCP round-0 socket suite the FROST front had not
run, 7/7 (379 s wall contended), so the changed collect signature
is proved over real sockets too; a whole check_docs run green
(220 links, every README count against the loader in both
languages, 0 failures) after it caught and this integration fixed
one pre-existing omission, the txformat suite missing from
CONTRIBUTING. The full bridge, frost, engine,
guard, funding, CLI and backtest suites, cargo, regtest, the
bridge recovery-buffer and fund-sweep neighbors, guard-set
rotation and head custody were NOT rerun to completion here under
contention -- the fronts' own evidence stands as theirs, and the
sample above is not those suites.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. No new percentage is claimed, and
"100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions: rollup/L2 and wrapped-BTC direction; who decides a
roster or guard successor plus any recovery rule below quorum;
and, new this round, the frozen accrual's rule and source --
material ready with numbers and a recommendation in
`bridge/FROZEN_ACCRUAL_VERDICT.md`, needed before accrual is
wired, nothing else stopped on it. Nothing deployed, no real
funds, no mainnet.

**Update 2026-12-18 (twenty-seventh parallel round).** The collect
grace is counted in the reserve it used to escape, the transaction
version is signed int32 everywhere, the buffered successor bundle
and exact migration bytes are verified inside custodied acts, and
liquidity finally has a book -- a calm one, said so.
(1) Grace in the sum, waits that span it, a coordinator driver
(item 3, partial; `frost/SLOT_BUDGET.md`): the old claim was worse
than the 0.456 s excess suggested -- at the old 7-second defaults
the uncounted graces were 7.456 s, a worst epoch 67.456 s against
the 60 claimed. Counting all four graces, solved on its piece:
phase about 5.978 s, I/O about 1.494 s, graces 7.157 s, reserve
exactly 60 again, two epochs still 109 (graces do not halve with
the phase, which strengthens the refusal). The 7 s / 1.75 s figures
in earlier rounds above are dated records of what was claimed then;
the README tables now carry the correction. Counting the grace
exposed a liveness defect at any numbers: an unselected oracle
allowed 7 s against a signing the coordinator may spend 28.4 s on.
Each wait is now the coordinator timeline it spans, every term
counted once in the reserve; an infinite policy deadline is
refused. `coordinator_driver.serve_coordinator_epoch` runs the
whole epoch back to back, failure declared by name, proved over
real loopback TCP on its branch. Still named: epoch-start skew,
serial broadcasts counted once, the handshake accept tail unpriced
against a shorter phase, whether 5.978 s holds on an operator's
machine, fsyncs and wide area external.
(2) Signed version, rehearsals parse first, tracker keeps witness
(cross-cutting, partial; `txformat/TX_FORMAT.md` D7): `btc_proof`
was not the wart -- consensus serializes `nVersion` as signed
int32 and the CLI gate already read it so; the unsigned readers
moved, in Python and Solidity, pinned at -1, -2^31, 2^31-1, 0, 1,
2, 3, txid unmoved, acceptable versions still caller policy. Both
rehearsal witness builders parse with the strict frozen-form reader
first (honest bytes byte-identical); the tracker keeps one witness
stack per input, kept explicitly not verified -- witness attribution
stays the tribunal's commitment-checked business. A signed read
costs nothing measurable; a 1,003,066-byte witness parses in
1.6-4.7 ms contended, bounded by the 4,000,000-byte cap. Still
open: bridge-to-wire unification, a decision no round has taken.
(3) Buffered successor bundle and exact migration bytes (item 5,
partial; `guard/buffered_migration.py`, labeled emulation): a
current-set buffered guard verifies the successor whole through its
own acts -- old terms bound to the inventoried coin so an unbuffered
coin cannot migrate as buffered, attested price to the cent, last
the 21 x 603 bundle and 603 CET bytes spending output 0 of the
exact roll; two exact-bytes acts re-derive every script and share
and re-parse strict, capped at 4,096 bytes before parsing; a restart
re-proves quorum, clocks, conservation and bytes, and says it does
not re-verify bundle entries the store does not hold. About 691 ms
CPU whole, hostile bundle or 1 MB transaction refused in about
0.1 ms by declared ceilings. Still named: tapscript sighashes,
witnesses and regtest (recorded then as "no Bitcoin node here,
checked" -- false, corrected 2026-12-18 later round: Bitcoin
Core v32.1.0 is present at `~/.local/bin/bitcoind`, outside the
`PATH` the earlier check searched, so regtest is a viable named
round, never unavailable), adaptor
verification, trigger rolls, settlement bytes past the observer
seam, a second rotation mid-drain, custodian coordination.
(4) A book, and a fourth present source (item 8, partial;
`backtest/LIQUIDITY_AND_FOURTH_SOURCE.md`): one provenance-gated
real order-book snapshot per design venue (2026-12-19 UTC,
sequential seconds, fees excluded, never consolidated) -- 100
correlated mints single-digit bps on every venue in calm
conditions, 1,000 mints through one door 22-24 bps to 15-77% by
venue, capped depth a lower bound never a total (the first run
printed equal totals; fixed and pinned). Crash-minute depth stays
unmeasured and named; a calm instant must never be quoted as a
crash cost. Source E, not C and not adopted, through the same
oracle and gates in March 2020: 713 minute samples rescued and 7
lost, 18 of 29 refused hours rescued and none lost, attested price
moved median 2.14 bps; real traded volume a scale, never slippage.
No constant, source set or accrual rule changed.
Next named residues: epoch-start skew, serial broadcasts and the
accept tail; migration sighashes, witnesses and regtest;
bridge-to-wire unification; crash-minute depth and roll-execution
lag; uncontended re-measurement and the full suites.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four disjoint branches merged sequentially with no
conflict, targeted tests between merges): collect grace 10/10,
slot deadlines 13/13, txformat parity 26/26, buffered migration
2/2 (138 s wall contended), liquidity book 13/13. The coordinator
driver's real-TCP tests, the full suites, cargo, regtest, contract
tests and a whole check_docs run (started, stopped at a 300-second
timeout unfinished under contention; README counts updated by the
fronts' new-test diff: frost +5, guard +2, txformat 24 to 26,
backtest +13) were NOT rerun to completion here -- the fronts' own
evidence stands as theirs, and the sample above is not those suites.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. No new percentage is claimed, and
"100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions, none blocking other work: the frozen accrual's rule and
source (needed before accrual is wired); rollup/L2 and wrapped-BTC
direction; who decides a roster or guard successor plus any
recovery rule below quorum; and whether source E is adopted,
replaces C, or stays a measurement. Nothing deployed, no real
funds, no mainnet.

**Update 2026-12-18 (twenty-eighth parallel round).** Skew,
broadcasts and the handshake tail are priced and the offer build is
charged, migration sighashes and witnesses exist with the top-up
signed too, the bridge-to-wire decision is finally taken as a
verified correspondence, and crash execution has a volume bound --
with the crash book itself proved unidentifiable from this data.
(1) Skew once, broadcasts in parallel, tail priced, offer charged
(item 3, partial; `frost/SLOT_BUDGET.md`): a 2-second start-skew
allowance, policy not measurement, counted once in the reserve, a
refused connect retried inside it (the hello was never transmitted,
so nothing replays). Broadcasts build frames serially and send in
parallel against one absolute I/O deadline, failures per peer --
before, a send that raised meant the peers after it were never sent
anything, so one dead oracle could cost the honest rest the result,
and a peer that stopped reading blocked the rest an I/O timeout
each. Admission ends at the accept wire deadline and a priced grace
(2.772 CPU seconds of serialised handshake crypto for seven, times
1.5, 4.158 s, both accepts counted) joins the tail; junk frees its
slot, admissions are capped, and nothing mutates the connection
table after the phase returns -- the ghost mutation is gone.
Measuring this exposed a larger uncounted term: building the signing
offer is 3.392 CPU seconds against the one I/O timeout its wait
charged for build plus broadcast, a liveness defect at any
contention, now charged with headroom; the result is verified once
per exact inputs. Phase about 4.555 s, I/O about 1.139 s, reserve
exactly 60 again; the 11-second allowance is tight in the
conservative sum, so fsyncs have no proven room in it, declared
rather than absorbed. Still named: skew past 2 s, an unauthenticated
flood exhausting the admission cap before an honest oracle dials
(bounded cost, silence, never a wrong record), the consensus
signature memoisation cut not taken, operator hardware, fsyncs, wide
area, independent machines and clocks.
(2) Migration sighashes and witnesses (item 5, partial;
`guard/migration_sighash.py`, labeled emulation): the exact bytes hid
an unsigned input -- a migration is the old coin plus declared P2TR
top-ups, so five guards and both parties never made a spendable
transaction, and the default sighash commits to every prevout, so a
top-up mis-stated by one satoshi would have killed the guards'
signatures on chain while every policy check passed. One BIP-342
tapscript sighash for the coin and one BIP-341 key-path sighash per
top-up, the new code pinned to the official BIP-341 wallet test
vectors (published sighash, witness and control blocks -- an
independent oracle, not this repository agreeing with itself); a
witness is assembled or accepted only when every input verifies,
top-up owner included, and the tracker's parser reads the bytes
back. The roll witnesses to 525 vbytes, its 1,000-sat fee 1.904
sat/vbyte, a size judgment the ledger's basis-point cap never made.
Correction, dated: the previous round recorded "no Bitcoin node
here, checked" -- false. Bitcoin Core v32.1.0 is present at
`~/.local/bin/bitcoind`, outside the `PATH` that check searched; the
record above is corrected in place, and regtest migration execution
is a viable named next round, not unavailable. Still named: no guard
act produces these signatures yet (sighash signing under decision
memory is the coordination round), script-path top-ups,
chain-verified prevouts, script execution, sigop budget and relay,
a second rotation mid-drain.
(3) Bridge to wire: checked correspondence, never synthesis
(cross-cutting, partial; DECISIONS 6,
`txformat/BRIDGE_WIRE_DECISION.md`): the decision three rounds
repeated is taken by the council rule with numbers, no author
decision inside it. Synthesizing wire from the emulation JSON would
invent 10 fields and drop 10 on the funding vector -- a txid naming
a transaction nobody built -- and is refused outright, the adapter
containing no wire encoder, pinned by test. `bridge_wire.py` verifies
a book against strict wire, or derives the book from the wire so its
satoshis cannot be presented at all; parents already verified or
explicitly seeded are the teeth, registration only after every field
agreed. Proved on the real producers and cross-checked against a
different parser, but with tests, not a production caller yet -- not
wired, said so. The economic shapes already diverge and no encoding
fixes that: today's 3-output bridge CET against the 5-output wire
settlement refuses by name, pinned as evidence. Defects fixed at the
owner in `bridge/chains.py` `decode_tx`, the one reader that capped
nothing: declared size ceiling, `"v": true`, NaN and other non-JSON
constants, and recursion depth, all refused by name before they cost.
Still named: economic-shape alignment, a production caller, the
commitment's wire home.
(4) Crash execution bounded, the book unidentifiable (item 8,
partial; `backtest/CRASH_EXECUTION_LAG.md`): the lag an order makes
for itself, on real March 2020 minute volume from source E, committed
snapshots only -- a hindsight lower bound at a stated participation
cap, drift measured, spread, impact and fees unmeasured on top, drift
never called slippage. One vault started an hour late, worst 0.8061,
hurt more than a hundred vaults starting at once (worst 0.9548); a
thousand correlated vaults is where size bites, worst 0.9013, 54
below 0.95. The crash book is not identifiable from closes and
volume, proved constructively: two books consistent with the same
minute cost 0 and 4,999.5 bps to sell the same coins, and no
arithmetic on this snapshot can prefer either. A document defect
travels fixed: the liquidity record's dollar volumes are close-marked,
not dollars that traded. Source E is not adopted, no constant moved.
Still named: crash depth, spread and impact from book or trade-level
data, other venues' volume, a measured operational delay.
Next named residues: regtest migration execution, now viable on the
node that is present; guard sighash signing under decision memory;
bridge economic-shape alignment and a production caller for the
correspondence; the consensus signature memoisation cut; proven
fsync room; uncontended re-measurement and the full suites.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four disjoint branches merged sequentially with no
conflict, targeted tests between merges): skew, broadcast and tail
11/11, and the two heavy coordinator-replacement tests the front had
given an explicit accept deadline without rerunning were rerun here
and passed, 2/2 in 224 s; migration sighash 8/8; the whole txformat
suite 39/39; crash execution lag 13/13. README counts by the
unittest loader in fresh interpreters (frost 688, guard 148,
txformat 39, backtest 188, bridge unchanged at 250), and the whole
`scripts/check_docs.py` finished this round -- 203 s contended, 0
failures, 0 warnings, every count in both languages confirmed,
which also closes the previous round's unfinished check. The full frost, guard and backtest suites, cargo,
regtest and contract tests were NOT rerun here -- the fronts' own
evidence stands as theirs, and the sample above is not those suites.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. No new percentage is claimed, and
"100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions, unchanged and none blocking other work: the frozen
accrual's rule and source (needed before accrual is wired);
rollup/L2 and wrapped-BTC direction; who decides a roster or guard
successor plus any recovery rule below quorum; and whether source E
is adopted, replaces C, or stays a measurement. Nothing deployed, no
real funds, no mainnet.

**Update 2026-12-18 (twenty-ninth parallel round).** Consensus
signatures are memoised per actor and fsync room is refuted as a
general claim, the migration ran in real Core regtest, guards now
sign under decision memory, and the bridge booking door is wired
with shape alignment priced -- and left to the author, because it
has named losers.
(1) Memoisation and the burn store (item 3, partial;
`frost/signature_memo.py`, `frost/SLOT_BUDGET.md`): the bounded,
partitioned BIP340 memo was extracted below both judgments rather
than copied; one memo per actor, never the session's, default no
memo, exact key (pubkey, whole unsigned record digest, signature),
structural limits and certificate judgment always whole. Equivalence
counted, not timed: after ingest the offer's consensus half makes 0
BIP340 calls against 21, identical result and refusals; mutations
verified whole and refused; a refusal is remembered as a refusal; a
flood of 2,000 distinct invalid signatures leaves the memo bounded
and evicts no honest positive. Measured contended: offer 3.288 CPU
seconds to 0.001 s after ingest already paid; no constant changed
(60, 11, offer build 3.392 -- the priced cold ceiling the oracle's
wait must survive). The round's finding: seven real durable writes
cost 0.821 s wall on a fresh store (fits, 1.324 s of the 11 to
spare), 9.602 s at 1,000 sessions, 82.603 s at 8,760 hourly sessions
-- above the 11 in CPU alone, above the 60 reserve in wall. Nothing
prunes the burn store and every write rewrites it whole: fsync room
proved only for a young store on this disk, refuted in general, a
dated liveness defect declared, not absorbed. Fixing it is its own
safety round (burns must never be forgotten; what may be archived,
plus the rollback anchor, needs design).
(2) Migration in Core regtest (item 5, partial;
`regtest/rehearse_migration_sighash.py`): the Python guard's own
acts, coins created on real regtest and verified by `gettxout`
before the untouched ledger, plan and witness assembly ran. Core
v32.1.0, 14/14: roll mined at exactly 525 vB, 1,000-sat fee, outputs
and scripts exact, successor live; escrow sweep mined at 312 vB with
the CLTV fallback sibling executed by Core; five refusals, including
the top-up mis-stated by one satoshi with all signatures over it,
unsigned top-up, four guards, and 1,000 sats moved after signing. No
defect in `migration_sighash.py`. Plain-signed test keys prove the
transactions, not the guard act -- which is (3). Hand-made blocks,
no fee market, script-path top-ups and a second rotation mid-drain
remain named.
(3) Signing under decision memory (item 5, partial;
`guard/migration_signing.py`, labeled emulation): no sighash
parameter exists; the body is re-judged and the sighash re-derived.
Memory is keyed per input outpoint -- coin and every top-up, one
immutable decision each, burned in the commit that releases the
signature -- because digest-keyed memory would sign two conflicting
migrations, and a one-satoshi top-up mutation has byte-identical
transaction bytes, so bytes-keyed memory would sign the second
sighash too; both reproduced. Equivocation, restart, stale process,
top-up reuse, guarded-coin top-up (a free denial if burned),
corrupt and oversized memory all refused; five real acts assemble
and verify through the independent witness path. Named defect: a
replaced guard has no witnessed signing path -- a rotation replacing
five or more seats would leave no custodied quorum for old coins;
retained-key witnessed memory is the next round. Burn-first lock-in
stated: fee-rate and owner judgment must precede the act.
(4) Booking door wired, shape priced (cross-cutting, partial;
`txformat/BRIDGE_SHAPE_ALIGNMENT.md`): proved from code that no
bridge path received wire, so a narrow typed door now sits on the
real booking paths -- `verify_lock` and through it `mint` and the
engine claim, and `fund_escrow` -- verifying strict wire field by
field before any mutation, seeded or verified parents only, no
synthesis, encoder-free adapter pin intact, registry in memory and
fail-closed. Honest label: door wired and proved, no upstream
supplier yet; birth is not wire-verified. Alignment over all 603
outcomes: the 240-sat anchor is paid by the HP in 601, the buffer at
0.5x, the holder in tail-low -- redistribution with a named loser
per region, the author's decision, options A (wire is the economic
truth, recommended) / B / C with sub-decisions in the document. Two
findings travel: the bridge's fixed fee 212 is under 0.5 sat/vB for
the real signed 438 vB buffered CET, and a hidden minimum vault size
(wire refuses a holder output of 330 sats or less; the bridge books
it).
Next named residues: burn-store design (archiving, O(1) writes,
rollback anchor); retained-key witnessed memory; upstream wire
supplier and registry persistence; gossip ingest memo; uncontended
re-measurement and the full suites.
Integration verification on the merged tree (2026-12-18, shared
contended CPU, four disjoint branches merged sequentially with no
conflict; separate interpreters per suite, as module names collide
across suites): bridge caller 6/6, consensus memo and fsync 5/5,
migration signing 6/6. The regtest rehearsal was not rerun at
integration (the front's 14/14 against Core stands as theirs), and
the full frost, guard, bridge and backtest suites, cargo and
contract tests were NOT rerun here. README counts updated by the
fronts' new-test diff (frost 688 to 693, guard 148 to 154, txformat
39 to 45) and confirmed by the whole `scripts/check_docs.py` -- 0 failures, 0 warnings, every count in both languages.
Denominator unchanged: **0 of 8 closed without qualification**, 8
partial with smaller named remainders; items 9-11 honest external
limits, never a denominator. No new percentage is claimed, and
"100%" remains only the declared v1.0 scope (design plus
prototypes), never a deployable stablecoin. The author's open
decisions, none blocking other work: the frozen accrual's rule and
source; rollup/L2 and wrapped-BTC direction; who decides a roster or
guard successor plus any recovery rule below quorum; whether source
E is adopted, replaces C, or stays a measurement; and now, with
numbers in `BRIDGE_SHAPE_ALIGNMENT.md`, bridge economic-shape
alignment (option A recommended), its anchor, fee and minimum-vault
sub-decisions. Nothing deployed, no real funds, no mainnet.

**Update 2026-12-24 (thirtieth round, first after the quota pause
of 2026-12-19 to 2026-12-24).** The frozen accrual's rule is no
longer an open decision: the author adopted the recommendation
whole on 2026-12-19 (DECISIONS.md section 7), and this round
implemented it. `accrual_verdict.py` gains `adopted_policy()` /
`adopted_policy_for(claim)` -- an explicit policy a caller must
name, never a default (the generic mechanism still refuses any
policy missing a field): deterministic, entry price capped at the
waterfall room, holder-senior, source the hedge-provider output
where it exists, a shortage split pro-rata with the residue
written off by name, the reserve rejected as a source, and the
write-off branch closing a claim whose hedge-provider coin is
gone; a buyer of that output inherits at most the adopted quote,
capped and known at entry. Five new tests pin the exact policy and
its payouts on the canonical vault (200/40 fee-free; half price
pays 240, never the cents-par 480; holders short 100,000 reserved
first, 83/17 paid, 140 named unpaid; coin gone closes only as a
write-off naming the whole 240). Speed measured on shared CPU
(load ~1.5): adopted quote 0.114 ms, verdict booked 0.315 ms,
one-entry restart re-verified 0.290 ms. Verification: accrual
suite 15/15, fund-sweep neighbours 8/8, `scripts/check_docs.py`
green (235 links, 0 failures) after it caught the bridge count
250 -> 255 in both READMEs; the full bridge suite was started and
its run was lost to a runtime restart with no confirmed result --
NOT rerun in this round, declared, not assumed. Origin had also
advanced eight commits during the pause (pull requests #1-#4:
CI/pyproject portability, strict zip, a stress matrix, /tmp and
default-argument fixes); local main fast-forwarded to 667924e
before this round's work, no conflict. Denominator unchanged:
**0 of 8 closed without qualification**, 8 partial -- the accrual
rule is decided and implemented, but a release is still not wired
to the system sequence, store, engine or custody, which is the
named remainder. The author's remaining open decisions: rollup/L2
and wrapped-BTC direction; roster/guard successor and below-quorum
recovery; source E; bridge shape alignment. Nothing deployed, no
real funds, no mainnet.

1. **Stability buffer and HP-leg escrow: transaction half built and
   regtest-proved (2026-12-17); wiring remains.** Rust
   `satd-vault/src/buffered.rs`: 2C + buffer in one joint UTXO, five
   outputs per CET (holder escrow, HP-leg escrow for BULL2 holders of
   record, HP fee, fund share, anchor), buffer inside the signed entry
   attestation and outcome messages, dust folded to the holder and
   reported, tail-low subordinating the buffer at a declared 5,153-sat
   floor discontinuity on the canonical vault, refund and
   computed-amount multi-input roll shapes, weights re-measured on
   signed transactions (438 vB CET, 525 vB roll), Bitcoin Core regtest
   7/7, full Rust suite green at integration. Distinct transactions:
   **602 buffered against 601 unbuffered** — both true, per form
   (tail-low no longer equals the floor step). The multi-input roll
   itself was rehearsed in Core regtest the same day
   (`prototype/regtest/rehearse_buffered_roll.py`, 20/20): real funder
   key-path signatures over `sighash_buffered_roll_topup`, the +10%
   roll mined at 525 vB and its successor settled through an
   adaptor-locked CET, a 0.4999x three-input roll at 497 vB with the
   dust fund share in the change, and Core refusing the dummy top-up
   witness, a one-satoshi mis-stated prevout, the buffer moved to the
   change after signing, and the pair with fewer than five guards.
   The driver plain-signs guards, so that proves the transaction, not
   the policy. That policy was built 2026-12-18
   (`prototype/guard/buffered_guard.py`, item 5): the buffer is policy
   (300 bps/yr for seven days, 6,393 sats canonical), inside the Rust
   buffered `P0` signature beside the exact v3 entry, escrows
   re-derived and the fund pinned, exactly 602 distinct transactions
   as a setup admissibility gate -- an 8,760-sat pre-signed fee at
   20 sats/vB eats the canonical buffer and is refused -- the whole
   21 x 603 bundle plus 603 CET bytes, refund clamped only above
   8.0x, and the multi-input roll at an attested price with the
   successor verified whole against output 0 of the re-derived roll
   and change only to the successor HP of record. Still open, named:
   fund custody (item 9), holder- and HP-leg-escrow observation and
   distribution (BULL2 burn evidence undefined), guard-set rotation
   at the roll, chain verification of top-up prevouts, sighash and
   adaptor cryptography in the guard itself, the v3 message carrying
   the buffer (two attestations until then), engine
   cents-versus-satoshis buffer reconciliation, and minimum-vault
   figures re-derived from the new weights.
   This item is partial, not closed. The funding/coverage verifiers were
   rebuilt against the buffered bundle the same day (items 2 and 4):
   `coverage/buffered_coverage.py` checks 21 x 603 plus the 603 CET
   transactions byte for byte against the Rust form, with 602 distinct
   as an admissibility gate -- a pre-signed fee that eats the buffer,
   or a buffer that folds as dust, collapses the form to 601 and is
   refused, not funded smaller.
2. **Subset coverage decided and enumerated; wiring not done.**
   The tailed price was computed first
   (`subset_coverage.guarded_tailed_plan`, objects not bytes, seven
   guard signatures per point): both tiers at full coverage are 28
   grids, 16,884 signed outcomes and 118,188 guard adaptor
   signatures per vault; normal alone 21 grids and 12,663;
   one-failure both tiers 11 grids. The council decision the same
   day ([prototype/coverage/DECISION.md](prototype/coverage/DECISION.md))
   then chose, with enumerated numbers: a guarded CET is
   adaptor-locked to the normal 5-of-7 tier only, all 21 subsets,
   all 603 outcomes, exactly five guard signatures per point --
   a stress CET grid buys no L1 security (the normal grid exists
   for every funded vault), transactions never multiply (601
   distinct CETs; the tails pay the grid ends, which also corrected
   the pricing menu's party signatures from 2 x 603 to 2 x 601 at
   integration), and a pre-signed signature needs nobody live.
   Where the two modules price the same shape they agree exactly.
   `combined_coverage.py` enumerates the whole set, binds tier and
   subset into outcome message v3, and verifies a bundle whole,
   refusing missing subsets or tails, duplicates, off-grid
   outcomes and reused points. Still open, named in DECISION.md:
   porting the v3 message into Rust and the FROST outcome path. The
   regtest rehearsal was run 2026-12-18
   (`prototype/regtest/rehearse_subset_tail.py`, Bitcoin Core 32.1.0,
   26/26): non-designated subset (2, 4, 5, 6, 7), real FROST v3
   message, grid 151, tail-low at 0.40x and tail-high at 9.0x
   clamped to the 8.0x split confirmed exact, 4 accepted (including
   the declared live-guard-outside-the-setup-set control) and 11
   refused by Core; trusted-dealer test group and three entries, not
   a whole bundle, so distributed DKG, announcement provenance and
   the Rust producer remain. Cryptographic verification of every guard signature
   was built the same day (`coverage/guard_crypto.py`): musig2
   single-key adaptor equation over the real BIP-342 CET sighash,
   announced points pinned per (subset, outcome) -- the equation
   alone cannot see a whole entry swapped between subsets -- Rust
   vectors as the independent oracle, a whole honest buffered
   bundle (12,663 entries, 63,315 signatures) verified and
   measured, and the real funding hook. Still open: announcement
   provenance (FROST v3 wiring), the Rust producer and its signing
   time, the unbuffered envelope carrying txids only, and
   refund/roll outside. The party (U+HP) signatures were built
   2026-12-18 (`coverage/party_signatures.py`): plain BIP-340
   `SIGHASH_DEFAULT`, one pair per distinct transaction (602
   buffered, 601 unbuffered) over the real BIP-342 sighash,
   Rust-vector locked, 65-byte `NONE`/`SINGLE` sighash types and
   reused nonces refused; the funding envelope field and hook are
   the main remainder (item 4). This item is not closed.
3. **v3 transport over real loopback TCP; not a live network.** Round 0
   proposals on the proposer's own authenticated channel, the
   relayed set judged by each oracle (silent exclusion refused),
   burn-first acceptances, the signing offer re-derived and
   compared field for field, the distributed FROST session bound
   to the v3 message hash and Round 0 session id, the result
   verified whole (`prototype/frost/round0_transport.py`,
   2026-12-17). No v2 compatibility mode: downgrade is refused,
   not negotiated, and no deployed v2 fleet exists. Limits,
   stated in the module. The same day those sessions ran end to end
   over real loopback TCP (`round0_socket.py`): proposals, set,
   acceptances, offer, FROST signing and result, phase deadlines
   dropping silent, slow or disconnecting peers without stalling the
   quorum, retry as identical-frame retransmission only (never
   re-signing, never re-burning), and tampered, duplicated,
   truncated, cross-session and v2 bytes refused on the wire. Still
   open, named: loopback threads are not a live oracle network (no
   discovery, NAT or WAN latency; roles are threads, not processes),
   deadline numbers are policy not measurements, retry does not
   recover a tampered coordinator-to-oracle frame except through
   the next epoch, and
   the 10 bps coherence band remains policy, not measured venue
   behaviour. Coordinator replacement was built the same day:
   pinned ordered succession (epoch = position of the authenticated
   identity, never a wire claim), monotone epochs, no state transfer
   between coordinators, identical signed records re-framed, one
   FROST participant per session, split brain fail-closed -- proved
   on real loopback TCP against dead, silent, malicious and returning
   coordinators. Deployment configuration (who runs standbys, key
   custody, identical order), gossip and oracle-process restart
   mid-session remain open. Partial, not closed.
4. **v2 funding builder built for both forms (2026-12-17).** `prototype/funding/`, labelled emulation:
   freeze the canonical joint funding transaction (SegWit-only inputs
   so the txid cannot move, final sequences so no opt-in RBF is offered (measured 2026-12-18: a full-RBF mempool still accepts a party double-spending its own input -- abort, never theft; confirmation settles), P2A anchor as the surviving CPFP path), verify the whole
   21 x 603 bundle through the coverage oracle imported, not
   reimplemented, publish digest-checked, then fund; independent
   byte-level re-verification, replay registry claimed before
   broadcast, uncertain broadcasts never blindly retried, migration at
   the roll only. The buffered form was wired the same day through
   its own whole-bundle verifier, and the blanket `buffer_sats != 0`
   refusal is gone: a buffered vault commits its four settlement
   scripts and declared CET fee in the signed terms hash, the envelope
   must carry the 603 CET transactions themselves (txids alone are
   refused), the published digest commits the CET bytes, and the joint
   output pays 2C + buffer with the issuer pre-funding the buffer.
   Also open: the funding envelope field, digest and hook for the
   party (U+HP) signature set built 2026-12-18
   (`coverage/party_signatures.py`) -- the format verifies whole,
   but this builder does not yet require it before funding -- refund
   contents (txid only, both forms), the txid-only unbuffered
   envelope, escrow script derivation in Rust, the Rust producer,
   real announcement provenance for the guard cryptography now
   verified (item 2), and a regtest rehearsal of this builder.
   Partial, not closed.
5. **Live guard policy executable in emulation; still not a running
   service.** `prototype/guard/` (2026-12-17) is a guard node with its
   own key and durable, burn-first state that signs or refuses every
   live act re-deriving it: setup terms (terms rebuilt, entry price
   exact under the pinned v3 set, vault/escrow/HP scripts re-derived
   from the guard set, 603 CET splits recomputed, fees capped), the
   whole 21 x 603 bundle before funding, sequential daily refund
   slots that cannot be burned early at a clamped attested split, a
   cooperative roll only when due with the successor verified whole
   and amounts exact to the satoshi, and escrow distribution
   sats-native pro-rata against single-use burn evidence, refused
   inside the CLTV fallback margin. Seven instances, real BIP 340
   signatures over re-derived statements, five of seven counted: two
   offline completes, three offline cannot, the pair's theft shapes
   refused by every honest guard. Open policy numbers (7 slots,
   180-day fallback, fee caps, canonical roll amounts, sats-native
   escrow) are decided with reasons there. Still open, so this item
   is partial: no transport, operators, keeper or oracle set;
   signatures are over policy statements, not tapscript sighashes;
   adaptor-signature cryptography is the coverage/Rust gate;
   settlement and burn evidence are not yet connected to the bridge
   emulation (item 7). The buffered form joined this guard
   2026-12-18 (`buffered_guard.py`, item 1): setup, whole bundle,
   refund and multi-input roll re-derived, the buffer as policy and
   inside the signed entry, a fee that eats the buffer refused at
   setup, successor whole at an attested price. Still open there:
   buffered escrow observation and distribution (BULL2 burn evidence
   undefined), guard-set rotation at the roll, chain verification of
   top-up prevouts, the v3 buffer port, and transport; scripts in
   the unbuffered path are not yet pinned byte-for-byte against a
   Rust run; a guard offline during a roll has no state catch-up.
6. **Supply cap and stake gate wired under a declared regime
   (2026-12-17); the regime is not yet the only one.** The autonomous
   tier refuses a mint past it, and the engine now charges mint and
   roll against disjoint bonded shards by the tribunal contract's
   summed rule (ceil(coverage / threshold) per judge, one bond
   promised once, equal passes, one satoshi over refused),
   parity-pinned by test to both the Solidity source and the security
   profile; exposure is the whole lock, 2C plus buffer, at a dated
   price attestation refused when stale, future or backwards; a roll
   after a crash is charged beside its predecessor; bonds do not leave
   from under live coverage. A never-validated roll cycle (negative
   days, negative buffer) was reproduced and fixed. In the raw engine the
   regime is still declared at genesis or absent; the wired emulated
   path built the same day (`prototype/bridge/engine_wiring.py`, item
   7) is where bridge records carrying shard, price and oracle set
   make it mandatory for mint and roll, with no flag. Shard bonds are
   still pinned numbers, not verified tribunal locks; depeg is an
   attested event. Pause, oracle rotation and the incident halt became
   one explicit state machine the same day (`issuance_state.py`): the
   section 5.4 breaker stops mint only with no silent timeout, a failed
   oracle set stops mint and roll until a timelocked, audit-noted
   rotation atomically switches the issuing set, and an attested
   tribunal verdict halts issuance terminally with exits open and no
   resume method, all under strictly sequenced, replay-safe events
   persisted with the ledger. The verdict remains an attestation, not
   verification -- its guarantee is the asymmetry (it only stops
   births, never exits). That asymmetry was tested against engine
   balances 2026-12-18 (`bridge/engine_exits.py`, item 7): escrow,
   burns and forced exit stay open under the breaker, a failed set
   and the terminal halt. Roster rotation, verified tribunal bonds
   and the stress tier remain. Partial, not closed.
7. **Bridge protocol demonstrated in rollup-agnostic emulation
   (2026-12-17); mint and roll wired to the engine, no L2 chosen.** `prototype/bridge/`:
   verified L1 inclusion instead of attested proof ids (pinned
   genesis, canonical-chain tracking, Merkle branch, confirmations,
   lock commitment, unspent outpoint); permanent outpoint and vault
   nullifiers exclude double mint across replay, restart and reorg
   re-inclusion; escrow booked only from verified L1 outputs;
   (account, nonce) burn nullifier with exact pro-rata conservation
   and no first-come advantage; forced-exit lock-and-window over 1008
   L1 blocks. No rollup or L2 is chosen here — that direction is the
   author's decision, untouched. Wired the same day for births
   (`engine_wiring.py`): one sequenced record per mint or roll, the
   lock verified instead of an attested proof id and its satoshis
   equal to 2C plus buffer at the price to the satoshi, the price
   re-derived from signed Round 0 proposals and a quorum certificate
   under the pinned roster and the existing coherence band (fresh at
   funding, refused over an hour old at the tip), every judge of the
   named shard consenting by pinned key to the whole body, the oracle
   set derived from the pinned tier keys and required to be the
   current one, strict sequence with refusals burning no nullifier,
   a roll required to spend its predecessor's outpoint, SATD booked
   in the engine only, and bridge, engine and sequence in one atomic
   store (the engine store needed no migration). In that path stake
   coverage and the oracle set are mandatory, not opt-in; the raw
   engine and the Phase 1 bridge keep their undeclared attested
   regimes and are not covered paths. Exits followed 2026-12-18
   (`engine_exits.py`, a subclass; wiring, bridge and engine
   untouched): escrow only from a settlement spending the verified
   lock whole, obligation equal to the engine's remaining notional,
   satoshis from the outputs priced into cent books at a re-derived
   Round 0 price fresh when L1 settled, holder leg capped at par,
   shortfall socialised; holder-signed burn batches against real
   balances, permanent (account, nonce) nullifiers, floored pro-rata
   on net cents with largest-remainder exactness; forced exit
   reserving its obligation against later burns and paying the same
   pool share after 1,008 blocks; one sequence, one atomic version 2
   store, exits open under breaker, failed set and terminal halt.
   Still open: funded escrow only (a direct redeem or compelled
   settlement of a live vault and FIFO are not wired), the
   settlement split bounded rather than re-derived from tag scripts,
   signed transfers, rotation to a new pinned roster (a failed set
   stops births there), the stress window and tier, verified
   tribunal bonds, record and lock censorship, deep-reorg bounds,
   and threshold custody of escrow proceeds. No L2 is chosen.
   Partial, not closed.
8. **Historical backtest: data half closed, limits named.**
   [prototype/backtest/HISTORICAL_BACKTEST.md](prototype/backtest/HISTORICAL_BACKTEST.md)
   (2026-12-17): a real 4h spot series, 2020-01-01 to 2026-12-17,
   15,255 bars, provenance manifest enforced by the loader (hash
   pinned, source, collection date, one declared missing bar,
   nothing filled), the existing path engine replayed unchanged.
   Holder loss $0 at closes over 365 legs, worst rolling 7-day
   window 0.5301x (5.20% of further fall to the floor), 21 dead
   days break the floor at closes, bear-year hedge-provider losses
   measured (a 1-8% fee band does not clear them; break-even
   211%/yr for 2022), the unseeded fund at 6.61% of mint after
   6.96 years and $6.90 at the 2020-03 crash: availability, not
   the peg at closes, is the measured failure mode. Still owed,
   named there: whether the design's hourly four-source TWAP trigger
   would have fired in time in 2020-03 (intra-bar extremes are now
   measured at 4h on one venue, the OHLC twin of the pinned series
   with every close verified identical: with the trigger checked at
   4h closes the 0.5x floor was never touched in 15,213 possible
   entries, worst 0.5249x, but the escape was one bar wide, and
   keeper-dead the floor was gone through -- 38 legs, worst 0.4142x --
   where closes saw nothing; a 4h low is not a TWAP attestation, so
   this is not a measured holder loss), the design's own four-source
   median/TWAP hourly price instead of one venue's 4h USDT closes,
   roll-execution lag, slippage and liquidity, a cleared stability
   rate, real hedge-provider behaviour, fee-rate history, and
   redistribution terms for the snapshot. One mostly-rising past
   path proves no future one.
9. **Fund custody, seeding, and source set.** The reserve needs keys
   (threshold custody if it exists) and a seed — 17.50 years at zero
   churn with free rolls. Price sources are still centralized venues;
   the gate that says so fails today.
10. **Economics that no code closes.** In a deep bear market no fee in
    a 1-8% band necessarily clears; the honest outcome is settlement,
    not a successor. Weekly L1 rolls make small vaults uneconomic
    (minimums above); batching is not designed here. TWAP lag in a fast
    crash is shrunk, not removed, and is not insured.
11. **Deployment blockers, unchanged**: no external audit, no
    constant-time audited crypto, no live oracle/guard set, no legal
    review, no post-quantum path on Bitcoin, no mainnet anything.

## What was verified

Verification run at integration is recorded in the commit that lands
this file, with exact commands; suite counts are in the README tables
only. The standing commands are in [CONTRIBUTING.md](CONTRIBUTING.md):
every Python suite, `cargo test` for the Rust vault,
`python3 scripts/check_docs.py`, `python3 simulate.py --quick`, and
the guarded regtest rehearsal
(`prototype/regtest/rehearse_guarded.py`, Bitcoin Core regtest).
Anything not run in a given round must be said in that round, not
assumed from this list.

## Honest state

"v1.0" was a scope statement about documents and prototypes, and the
audits showed the fungible dollar was not inside that scope. After
this remediation the design closes further and in named places: the
collusion hole and the tails are proved in regtest, price consensus
and the fee circuit exist as tested protocol and accounting, and the
holder's claim has an escrow shape instead of a sentence. It is still
not a deployable stablecoin, not one wired system, not externally
audited, and not trustless — five guards custody escrow proceeds,
five oracle operators plus the pair can take a vault, and the price
still comes from centralized venues. No percentage is claimed for
"the stablecoin", because no honest denominator for one exists in
this repository; the table and the gap list are the state.

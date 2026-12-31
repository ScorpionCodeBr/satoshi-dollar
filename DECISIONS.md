# Decision record — rollup, BULL2, oracle lag

Decided 2026-12-15 by technical delegation from the project owner.
Every decision below is reversible by the owner at any time before
Phase 2 deployment; nothing here deploys anything, moves funds, or
touches mainnet. The same decisions were recorded for the sibling
SFD design (satoshi-forex-dex) on the same date, so both projects
share one rollup target and one oracle-lag rule. Phase 1 (Signet
prototype) is unchanged by all three decisions.

## 1. Rollup: Citrea (Phase 2 target)

**Decision.** Phase 2 targets Citrea, the EVM-equivalent ZK rollup
settling on Bitcoin, over Alpen Strata and over a custom BitVM2
rollup. The rollup-agnostic engine interface (DLC_ORACLE_SPEC.md
§9) is kept, so this choice decides the bridge proof and the
deployment target, not the DLC math, and switching later remains
possible before launch.

**Why, by maturity and verifiability (state checked 2026-12-15).**

- Citrea has run on Bitcoin mainnet since 2026-01-27, with its
  BitVM2 bridge (Clementine, 1-of-N honesty: one honest signer,
  watchtower, and challenger) operating in production since then —
  roughly eleven months of live operation by this decision date.
  Its bridge code is open source and its proving stack was upgraded
  in production in November 2026 without a network halt, which is
  evidence the system can be maintained, not only launched.
- Alpen Strata reached a public Signet testnet (Testnet III) in
  July 2026 and mainnet support only around November 2026. Its
  bridge design (garbled-circuit verifier) is newer, has less
  production history, and had less external review as of this
  decision. It remains the fallback candidate, not the target.
- A custom BitVM2 rollup is rejected: it would make this project
  the author and auditor of its own bridge, the largest possible
  audit surface for the part of the system that holds no vault BTC.

**Fit with this design.** The rollup holds accounting only — SATD
balances, vault state, the insurance fund — and never vault BTC,
which stays in L1 DLCs (spec §9). Two known Citrea constraints are
therefore acceptable, and are recorded rather than discovered
later:

- The bridge moves BTC in fixed 10 BTC denominations (as of
  September 2026 documentation). That would be disqualifying if
  vault collateral had to bridge; it does not. Bridged BTC is
  needed only as the rollup gas asset, acquired in bulk by
  operators, never per vault or per user.
- Sequencer censorship: the design requires a forced exit to L1
  within 7 days (whitepaper §2, spec §9 `force_exit`; audit note
  2026-12-17: what is emulated is the vault user only, executable
  *after* a 7-day attested-clock window, with no L1 release by
  itself — the requirement stands, the wording "within" was ahead
  of the evidence. See AUDIT_REMEDIATION_2026-12-17.md). Before any
  Phase 2 deployment with value, the forced-exit path on the
  target rollup must be demonstrated on testnet, not assumed from
  documentation. If it cannot be demonstrated, this decision
  reopens and Alpen Strata is re-evaluated first.

**Re-evaluation gates (any one reopens the decision):** a bridge
incident or halt on the target; forced exit not demonstrable on
testnet; bridge denomination or operator set changing for the
worse; the fallback reaching a full year of mainnet operation with
independent review before this project deploys.

## 2. BULL2: tradable token (Phase 2)

**Decision.** BULL2 is a tradable token, not internal accounting
only. Phase 1 is unchanged: the hedge provider's position stays an
accounting entry on Signet (PHASE1_PLAN.md scope); tradability
starts only with the Phase 2 rollup deployment.

**Why.** The hedge provider's problem is path risk, not expected
return (whitepaper §7, Finding 4): the mean year is profitable,
yet 34.9% of hedge providers at some point lose more than their
entire initial US$ 10,000 lock, gross top-ups average 430% of
initial capital over 52 rolls, and the median hedge provider needs
about US$ 6,600 of spare capital ready at the worst point of the
year. A position only a reserve-backed operator can hold caps
SATD supply at exactly the moment — a deep bear market — when
minting needs hedge providers most. The whitepaper already names
the two escapes: recruit reserve-backed hedge providers, or a
BULL2 market that spreads the position across many holders. This
decision takes the second; the first remains welcome but is no
longer load-bearing.

**Design constraints that come with the decision.**

- BULL2 is a transferable claim on the hedge-provider leg's
  economics, settled each roll cycle. Transferring the token does
  not transfer the DLC counterparty keys: the hedge provider of
  record keeps the top-up and roll obligations toward the vault,
  so a token transfer can never strand a vault mid-cycle.
- No redemption promise beyond the vault mechanics themselves:
  BULL2 value is whatever the hedge leg pays at settlement, minus
  the fees already in the design. It is a 2x long BTC position
  with the path risk quantified above, not a yield product, and
  must never be marketed as one.
- Issuance is 1:1 against funded vaults only, minted and burned
  with the vault lifecycle on the rollup; no BULL2 exists without
  a corresponding funded hedge leg.

## 3. Oracle lag: 15-minute TWAP in stress hours

**Decision.** For Phase 2, the attested price uses the 1-hour TWAP
normally, and the TWAP of the last 15 minutes of the hour when the
1-hour move exceeds 20% (strictly greater; exactly -20% does not
fire it). This is candidate (a) of whitepaper §5.4 / spec §11.6.
It applies to settlement and roll-check attestations alike, so the
early-roll trigger (spec §6.1) is also evaluated on the
shortened-window price in a stress hour. The circuit breaker
reading is pinned at the same time: "BTC moves >20% in 1 hour"
(spec §5.4, whitepaper §5.6) means hour-over-hour TWAP against the
previous hour's TWAP, not within-window — under the within-window
reading the breaker is a ±40%/h device that stays silent through
the -30%/h crash hour this design treats as its central stress
case. Phase 1 keeps the plain 1-hour TWAP (spec §5.6–§5.7 rules
unchanged); this rule arrives with the Phase 2 threshold oracle,
together with the attestation-format change it needs (the signed
window length becomes part of what verifiers check, instead of
the fixed 3600 seconds of v0.1).

**Why this option, from the quantified candidates** (whitepaper
§5.4, verified in `simulate.py`, 13 tests). On a -30% crash hour,
user loss versus peg: 1-hour TWAP baseline 17.65%; 15-minute TWAP
in stress 5.08% (9.83% even with the maximum 10-minute freshness
delay, against 21.76% baseline); window-end spot 0.00% if the spot
is honest; refuse-and-re-attest 17.65% again if the crash
continues. The spot option (b) is rejected despite the best
number: its trigger fires exactly during the large moves when
distorting a spot print is most profitable, and a +21.43%
distortion makes it worse than the baseline it replaces.
Re-attestation (c) is a bet on mean reversion, not a fix. The
15-minute window keeps a TWAP's manipulation resistance — moving
it still costs sustained capital — while removing most of the lag
loss. It also mitigates roll-trigger lag (spec §5.7): in a
sustained fast crash the plain-TWAP roll trigger can only fire
after spot has passed the 0.50× DLC floor, while the
shortened-window attestation crosses the ±30% trigger earlier.

**What does not change.** The insurance fund still does not cover
staleness (spec §5.6) — the decision shrinks the staleness loss,
it does not insure it. The 10-minute attestation freshness bound
stays. Settlement still happens at the attested price; no rule
here lets anyone settle at a price the oracle set did not sign.

## 4. Phase 1 criterion 1: smaller-notional acceptance (2026-12-16)

**Decision.** The owner accepted the complete smaller-notional
($5 mint) Signet live leg — funding, manual roll, successor
settle, both vaults SETTLED, on-chain splits matching the CET
grid exactly (PHASE1_PLAN.md §8) — as satisfying the intent of
Phase 1 exit criterion 1, and authorized the project to
continue on that basis.

**Honest limit.** The canonical $10,000 chain (11,111,111 sats
per side) has run only on regtest; no canonical-notional Signet
run is claimed anywhere in this repository. Obtaining that
volume of test coins is faucet-scale and outside the project's
control, so under the only-us-and-code rule it is a recorded
post-v1.0 limit, not a gate. If faucet coins ever arrive at
that scale, running the canonical chain remains welcome
evidence, not a debt.

## 5. Audit remediation (2026-12-17)

Two independent audit passes found that the design as written did
not yet close as a fungible dollar (holder claim, token extinction
at settlement, cooperative key-path collusion, oracle price
consensus and designated signers, range tails, fee circuit, fund
custody, among others). The owner delegated the value judgment and
ordered implementing what is feasible, classifying every claim as
proven, feasible and implemented in simulation/regtest, plausible
conjecture, or impossible today. The record, including where a
decision above needs a mechanism it did not yet have (tradable
BULL2) or a literal gap closed (maturity attestations), is
[AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md).
Nothing there deploys anything or touches real funds.
**Decisions here that revise sections above, explicitly:**

- **BULL2 (revises §2 in shape, not in tradability).** Tradable only
  as a single-cycle claim on a locked HP leg, distributed to holders
  of record at settlement; no uncapped top-up obligation travels with
  it, and the stability-fee entitlement stays with the hedge provider
  of record. Implemented in emulation; the HP-leg escrow output on L1
  is a named gap.
- **Oracle lag (revises §3).** The 900-second stress window includes
  maturity attestations, stress freshness is 180 seconds (the §3
  10-minute bound no longer governs stress settlement), roll checks
  run every 600 seconds, and the two 20% triggers are named
  `delta_intra` and `delta_hoh`. A 300-second window was rejected:
  measured lag reduction, unmeasured manipulation surface.
- **Rolls are fee-free.** The question §6.5 of the whitepaper left
  open is decided; charged readings are counterfactuals, and the
  insurance fund's real build time at zero churn is 17.50 years, so
  seeding is required.
- **No 4-of-7 tier in v3, fail-closed price sources, guarded vault
  for third-party backing.** The 2-of-2 remains the bilateral
  prototype only; escrow proceeds are declared threshold custody.
- §1 (rollup target) and §4 (smaller-notional acceptance) are
  unchanged. Nothing here deploys anything; the gap list in the
  remediation record governs what may be claimed.

## 2026-12-17 — Security is the product

Owner's decision, verbatim in substance: the best product is security.
Full coverage of everything theft can reach is the default and only
profile; posted stake is a supply cap in satoshis; issuance stops rather
than issue uncovered; partial coverage is not a tier. The epoch-cap
saving was tested against a patient coalition and refused. Chosen shape:
13-of-15 judges, disjoint shards, EXAMPLE stake fee 17.308%/yr (6.923%
with risky EXAMPLE yield), charged to the minter if to anyone. A coverage
gate does not create a tribunal: slashing theft itself remains the open
construction. Record: [prototype/remediation/SECURITY_PROFILE.md](prototype/remediation/SECURITY_PROFILE.md).

## 6. Bridge to wire: checked correspondence, never synthesis (2026-12-18)

Internal technical decision, council rule, numbers in
[prototype/txformat/BRIDGE_WIRE_DECISION.md](prototype/txformat/BRIDGE_WIRE_DECISION.md).
The bridge emulation's canonical JSON is a permanent emulation
boundary; Bitcoin wire bytes are the only authority where real
wire exists; the seam verifies a book against strict wire or
derives the book from it, through a bijective registry whose only
trust boundary is an explicitly seeded external coin. Wire is
never synthesized from JSON (10 invented and 10 dropped fields on
the funding vector, a txid naming a transaction nobody built), the
emulation is not taught wire bytes (of the three chains on the
JSON shape exactly one is Bitcoin-shaped, and the real producers
already exist), and stored bridge ids do not move. The first slice
verifies funding, CET, CPFP child and refund pairs from producer
terms and refuses today's bridge CET against today's wire
settlement by name (3 outputs against 5, no anchor); aligning the
economic shapes, a production caller, registry persistence, script
derivation per role and the commitment home are the named
remainder. No author decision is inside this one: the rollup/L2
and wrapped-BTC direction, real money, and the frozen accrual rule
are untouched.

## 7. Frozen accrual: the recommendation adopted (2026-12-19)

Author's decision, paraphrased without names: adopt the SATD
recommendation in
[prototype/bridge/FROZEN_ACCRUAL_VERDICT.md](prototype/bridge/FROZEN_ACCRUAL_VERDICT.md)
whole. The rule for the ~240-satoshi frozen fee is fixed in advance
and deterministic: the holder receives first (holder-senior, the
shortfall reserved before any accrued satoshi moves); the fee is
taken from the debtor's coin — the hedge-provider output — where
it exists, priced at entry and capped at the waterfall room, so it
never pays better than the presigned path; an impossible residue
is written off as a known loss, named, not owed by anyone else;
the reserve does not pay (rejected); a buyer of the hedge-provider
output may inherit the capped frozen fee, known at entry.
Implemented 2026-12-24 as `adopted_policy` /
`adopted_policy_for` in `prototype/bridge/accrual_verdict.py`
(an explicit policy, not a default), pinned by tests. Wired the
same day into that book's own release sequence as
`release_adopted` / `adopted_verdict`: branch, source coin,
payouts, fee and change are all re-derived from the claim and the
adopted policy, the caller naming only genesis, destinations and
the verdict instant, booked once in order and re-verified on
restart. Wired later the same day (round 52) into the exit store
and the engine books as `engine_accrual.WiredAccrualEngine`: the
claim is read from the engine's own records (ledger recovery
record, vault record, birth registry, booked escrow entry), the
verdict book persists in the same atomic store (version 4) and is
cross-checked against the engine books on every load. Custody of
the spent coin was wired later the same day (round 53) as a
custody log in the same store (version 5): the payout the verdict
orders is executed as a verified instruction whose outputs are
re-derived from the booked verdict alone, booked once and
re-derived on every load; custody itself remains the guard
threshold and no satoshi moves on any chain. The hedge-provider
destination was bound to the record's own key later the same day
(round 54): a release must name, as the hp destination, the x-only
key the vault record itself carries as `hp_of_record`, and every
load cross-checks the stored claim's hedge provider against the
ledger's vault record and the verdict's hp destination against
that key, a re-sealed book naming another provider or paying
another key refusing whole. The fund destination was bound later
the same day (round 55): a release must name, as the fund
destination, the fund leg commitment the CET terms derive for
that vault -- the commitment every presigned fund leg of that
vault carries -- and every load cross-checks the stored verdict's
fund destination against that commitment, a re-sealed book paying
the fund's share anywhere else refusing whole. The binding names
the fund's commitment, not a custodian: who can spend a fund coin
remains the whitepaper's open item. The change destination was
bound later the same day (round 56): a release must name, as the
change destination, the hedge provider of record's own key --
the change is the remainder of the debtor's own coin, the
holders' shortfall reserve reserved inside it included, so it
returns to the source coin's owner of record -- and every load
cross-checks the stored verdict's change destination against
that key, a re-sealed book paying the change anywhere else
refusing whole. No destination of the adopted release is
caller-named any more. The destinations were then removed from
the wired release's call altogether (round 57, 2026-12-25): the
caller names a vault and the verdict instant only, and the
release derives the hp destination and the change destination
from the vault record's own key and the fund destination from
the vault's fund leg commitment -- a wrong destination is no
longer a refusal a hurried caller can trigger by mistyping the
values the system already knows, it is unrepresentable at that
door; the load cross-checks on a stored verdict are unchanged.
Nothing here deploys anything.

# Bonded judges — economics, wrapped variant, hybrid tribunal

Can SATD's guards be made to hold skin in the game, Ethereum-style, and
would wrapping the bitcoin onto a contract chain solve custody instead?
This directory answers with executable arithmetic and a labelled
simulation, not with adjectives. No real money, no mainnet, no deployed
contract. Example parameters are labelled EXAMPLE in the code; observed
chain prices carry their dates in `chain_costs.py`.

- `economics.py` — what a coalition can take, the stake that exceeds it,
  capital per $1 by architecture, who pays, price-fall coverage.
- `wrapped.py` — simulation (not a chain): bond registry, bonded-custodian
  wrapped token, unbonded custodial contrast, hybrid tribunal core.
- `security_profile.py` — the default profile: full-coverage issuance gate, patient-coalition test, design frontier.
- `chain_costs.py` — measured gas units times observed prices, operations
  per user per year, reliability facts with dates.
- `contracts/` — local contracts, compiled and tested locally: the
  earlier core-rules contract with real signature recovery, and the
  theft tribunal — `BitcoinSPV` (headers, proof of work, retarget,
  txid and wtxid trees, coinbase witness commitment, raw-transaction
  parsing), `HeaderRelay`, and `TheftTribunal`, which slashes the
  signing judges of an out-of-set guarded-vault spend on a Bitcoin
  SPV proof. See [../remediation/THEFT_TRIBUNAL.md](../remediation/THEFT_TRIBUNAL.md)
  and the end-to-end `../regtest/rehearse_tribunal.py`. It proves
  nothing about a real bridge, and the escrow's authorized set is
  still missing.
- `tribunal_costs.py` — the tribunal's bond capital (one bond, foreign
  asset, adverse-move margin), measured rehearsal gas against dated
  prices, and the deadline inequalities.

Run: `python3 -m unittest discover -s prototype/judges/tests` and, for the
contract, `forge test --gas-report` inside `prototype/judges/contracts/`.

## The sizing fact

In guarded vault v2 the five guards who custody escrow are also the oracle
set. So the sizing case is not "escrow proceeds" (at most par): five of
them can attest the floor, the whole vault pays the escrow they custody,
and they take it — no user or hedge provider needed. At entry price that
is **2x supply**. Pre-signed CETs cannot be halted and an attestation can
be released early, so the default assumption is that all supply is
reachable in one epoch; staggered maturities only help if epoch keys
really rotate and old keys really die.

EXAMPLE, $1,000,000 supply, safety factor 1.5, price at entry: gain
$2,000,000, stake **$600,000 per judge**, $4,200,000 for seven (only the
five thieves can be slashed, so redundancy is paid for). Shared stake
does not amortize: the gain grows with supply, so stake per dollar is
constant at every scale, and a posted stake *is* a supply cap.

## Capital locked per $1 of SATD

Vault collateral is 2.00 in every row (user C + hedge provider C), so the
comparison is custody and judging, not different stablecoins. Stake fee
at an EXAMPLE 5%/yr cost of capital, before any yield on the stake asset.

| Architecture | Locked / $1 | Stake fee / yr | Who can steal |
|---|---:|---:|---|
| Guarded v2, unbonded | 2.00 | 0% | 5 guards; reputation and law are the bond |
| Bitcoin-native bonded judges | 6.20 | 21.0% | 5 guards, against stake — but theft and one false price are not script-decidable on Bitcoin today; only equivocation is self-proving |
| Custodial wrapped | 2.00 | 0% | the custodian, alone, everything, no recourse |
| Bonded-custodian wrapped (150% bond) | 5.00 | 15.0% | a custodian, its shard only, against its bond |
| Hybrid tribunal (bitcoin stays, stake elsewhere) | 6.20 | 21.0% | 5 guards, against stake a contract can actually slash on objective proof |

Safety factor 1.0 still costs 14.0%/yr in the judge designs. A 1%/yr fee
budget would need net cost of capital under 0.24%/yr. **Full bonding of
the whole supply, at honest ratios, is not affordable as a fee.** That is
the result, and no chain choice changes it. The levers that do:

- **Cap what one epoch can reach.** Real epoch caps with rotating keys —
  if a coalition can reach 1/7 of supply, total stake falls to 0.60x and
  the example fee to 3.0%/yr. Every word of the condition is load-bearing;
  a cap routable by attesting early is not a cap.
- **Yield-bearing stake.** An EXAMPLE 3% yield against 5% cost cuts the
  full-bonding fee from 21.0% to 8.4%/yr. Still large, no longer absurd.
- **Partial bond, honestly named**: insurance and a deterrent that raises
  the price of collusion, never marketed as full coverage.
- Separating oracles from guards does **not** save total capital if both
  sets are fully bonded (each can reach about 1x); it buys separation of
  duties, which may be worth it for other reasons.

Equivocation-only slashing deserves its own warning: one judge
double-signing steals nothing alone, the pivotal fifth judge can be
bribed up to the whole gain, and a coalition that signs the false
statement **once** never equivocates. It is a complement, not a price on
theft.

## When bitcoin falls

Bitcoin stake against a bitcoin vault is price-invariant *within* a cycle
(fixed satoshis on both sides) — "the stake falls exactly when needed" is
false there. It becomes true *after re-rolls*: the liability is dollars,
new vaults lock twice the satoshis after a 50% fall, and untopped
coverage halves (1.5 becomes 0.75: theft pays). Choose one: procyclical
top-ups in a crash, a supply cap denominated in satoshis so the dollar
cap floats down with the price, or silent decay. The second needs nobody's
heroism. Stake in another asset can fall harder than bitcoin in a general
crash; the model prices that case instead of assuming it away.

## Gas, chains, and what actually decides

Measured gas (local contract, successful calls, plus intrinsic): transfer
53,352; mint 141,216; lock bond 91,676; slash 131,675 (a floor — no
Bitcoin proof inside). Observed prices, read 2026-12-17: Ethereum L1 daily
average 1.216 gwei on 2026-12-16 (8.321 on the busy 2026-12-04), ETH
$1,441; 2021 averaged 92.01 gwei, and 2021-05-12 was 281.83 gwei at ETH
$3,811.29. So a mint costs about $0.25 at December 2026 L1 prices, $1.69
on the busy day, $18.72 at 2021 gas priced in today's ETH, and $151.69 on
that real 2021 day. **Ethereum L1 is not expensive now; it was, by two
orders of magnitude, and a design should survive both regimes.**

Counts matter more than prices. A tribunal is not where money lives:
holders have **zero** contract operations in a normal year; a judge has
about 53 (one bond lock, one batched committed-set root per weekly epoch
for all vaults together); evidence appears only in an incident year.
Even at 2021 gas, all seven judges' tribunal year is about $3,338 against
$210,000 a year to pay for the EXAMPLE stake itself. Wrapped-full is the
opposite shape: every transfer is a contract operation, so an EXAMPLE
100-transfer holder year is about $9.44 at December 2026 L1 prices and
about $715 at 2021 gas. **Gas can decide where daily payments live. It
cannot decide whether bonded judges are affordable; capital decided that.**

Reliability, one line each (dates in `chain_costs.py`):
Ethereum L1 has no halt in the record cited, and a slash defending a large
bond can outbid a fee spike. The largest L2s are Stage 1 with a single
centralized sequencer — cents or less (typical swap about $0.003–$0.03,
2026-11-25..27), forced inclusion in hours to about a day, canonical
optimistic exit about 7 days, contracts changeable under a security
council with limited notice. Solana is cheapest (median about $0.0003 on
2026-12-17), had eight outages totalling about 64.5 hours through
2024-02-06 and no acknowledged halt since, with about 658 staked
validators and a Nakamoto coefficient of 18 on 2026-11-23 — better than
its reputation, more concentrated than Ethereum, and its halts have been
hours. Bitcoin rolls are 339 vB measured: about $0.30 at 2026-12-17 fees,
$6.10 at this repository's stress example.

## Judgement: tribunal, or everything on the contract chain?

**Backing on Bitcoin, contract chain only as tribunal and bond registry**
is the stronger shape. It keeps the regtest-proved guarded vault, bonds
the set already trusted instead of inventing a custodian who holds the
bitcoin, and puts the contract chain in the path of exceptions only —
where its fees are trivial and its delays survivable if unbonding and
evidence windows are measured in weeks. Because tribunal transactions are
so few, L1 is affordable even at 2021 gas; an L2 tribunal saves almost
nothing in absolute money and pays for it with a sequencer, a security
council, and a 7-day canonical exit. An L2 becomes the right home if and
when the token's *daily life* is there for users — then the tribunal
should sit beside it, with week-long windows, and not before.

**Everything on L2 with bonded wrapped bitcoin** is cheaper in locked
capital (5.00 against 6.20, because sharded custody pays no redundancy
tax) and gives users one fast, cheap place. The price is structural: a
custodian set that really holds the bitcoin, continuous bridge proofs for
mint and redemption, fungible tokens sharing one shard's loss, and the
token's life under a sequencer and a council. Custodial wrapped without a
bond is cheapest and is rejected by the project's own premise: one party
can take everything and the remedy is a court.

None of this rescues full bonding's fee, and the owner decided that is
acceptable: the best product is security. `security_profile.py` is the
governing gate — no issuance beyond full coverage of live exposure, stake
as a supply cap in satoshis, disjoint shards, halt and full compensation
on adjudicated theft. The epoch-cap saving was tested against a patient
coalition and refused; see
[../remediation/SECURITY_PROFILE.md](../remediation/SECURITY_PROFILE.md).
A tribunal that can slash objective evidence now exists as a local
prototype for the guarded vault, rehearsed against Core
([../remediation/THEFT_TRIBUNAL.md](../remediation/THEFT_TRIBUNAL.md));
its consent now refuses summed coverage above the bond (1x registered
coverage; the profile's margin, disjointness and incident halt remain
unwired), while the escrow's authorized set and a challenge phase do
not exist, and "the price was false" still needs a price source
somebody trusts.

## Limits

Simulation and local contracts only; the Bitcoin SPV verifier judges
guarded-vault spends in regtest, no zero-knowledge proof verifier and
no escrow authorized set; custodied value and prices in the simulation
arrive as attested numbers (the
oracle problem is named, not solved); coverage enforced at mint and on
revaluation, not continuously; one compensation incident at a time in the
contract; custody release there is declared, not proven; chain liveness
is assumed inside week-long windows, never proven by a simulation; rollup
transfer fees for the native design are unmeasured and therefore unpriced.

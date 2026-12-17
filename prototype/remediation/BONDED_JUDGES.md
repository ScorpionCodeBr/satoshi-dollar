# Bonded judges — stake and slashing for the guard set (2026-12-17)

Code: `prototype/satd-vault/src/bond.rs` (Bitcoin-native bond),
`prototype/regtest/rehearse_bond.py` (Bitcoin Core regtest proof),
[`prototype/judges`](../judges) (economics, wrapped and tribunal
simulation, chain costs, a local contract). Regtest and local
simulation only; no mainnet, no real money, no deployed contract, no
token. Labels: **PROVEN** (code + test, Core where stated) ·
**FEASIBLE-IMPLEMENTED** (simulation or local contract) ·
**PLAUSIBLE CONJECTURE** (designed, not built) · **IMPOSSIBLE TODAY**.

## The order, and the method

The guarded vault v2 ([GUARDED_VAULT.md](GUARDED_VAULT.md)) declares
one custodial place: five of seven guards can act alone over escrow.
The owner's order was the Ethereum method applied to that place: only
judges with skin in the game may judge, and judges who steal are
slashed. Wrapped bitcoin was allowed into the comparison only if
overcollateralized and slashable — not custodial paper — with three
worries to check rather than assume: contract-chain gas is expensive,
the cheap fast chain looks unreliable, and a layer 2 might be the
answer.

Method: build what Bitcoin can enforce today and prove it in Core;
price the stake from what a coalition can actually take; simulate the
wrapped and tribunal variants; measure contract gas locally and
multiply by dated observed prices; and read the late-2026 state of
rollups, wrapped bitcoin and chain reliability from public trackers
and secondary summaries (read 2026-12-17; figures keep their dates,
and networks are described by profile, not by brand). Every number
below is either measured here, dated observation, or labelled
EXAMPLE. The short answer: equivocation slashing on Bitcoin is real
and proved; theft slashing needs a tribunal — built later the same
day for the guarded vault and rehearsed end to end in
[THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md), while the escrow's authorized
set, and with it the coalition's elegant road, remains open; and full
bonding at honest ratios costs more than any chain choice can save.

## The Bitcoin-native construction — PROVEN in regtest

Primitives are Taproot, Schnorr and CLTV, all active on Bitcoin. No
covenant, no new opcode, no smart contract.

**Who may judge.** A judge holds three keys that never merge: the
guard key from v2, a stake key that owns the bond, and a duty key
`D` used only for signed duty statements. Key separation is enforced
in code, so extracting `D` hands over one bond and nothing else — no
vault leaf, no escrow leaf, no price attestation. Eligibility is a
gate, not a vote: a valid, slashable bond of at least the required
amount, the epoch inside the duty period, and a registered nonce
commitment for every duty kind of that epoch. No stake, insufficient
stake, expired duties and unregistered epochs are refused by the
same door.

**The bond.** One Taproot output, NUMS internal key (no key path),
two leaves. The slash leaf wants `D` plus at least five of the six
*other* judges' stake keys. Before funding is even broadcast — a
segwit txid is known once the transaction is built — at least five
others pre-sign *the* slashing transaction: bond to a fixed
compensation script plus a pay-to-anchor output, minus a declared
fee. The pre-signatures are published with the bond record and
verified before the judge is eligible, so punishment later needs
nobody live, nobody honest and nobody's permission; the anchor lets
whoever presents the proof bump a fee that went stale. The expiry
leaf is `<registry_root> DROP <term_end> CLTV DROP <stake> CHECKSIG`.

**Term and challenge.** Duties end at least one challenge window
before expiry, minimum seven days enforced in code, so evidence has
time to land before the judge can walk away. After `term_end` both
leaves are valid and it is a race, not a wall: somebody must watch,
the same named assumption v2 already carries.

**Duties and the fault that is provable.** Duties are extractable
one-time Schnorr (EOTS). A slot is one epoch and one kind — price
proposal, price acceptance, epoch checkpoint — and every kind is
epoch-global, because a pre-registered nonce can only guard a
decision unique in its slot. At bonding the judge registers one
nonce commitment per slot; the commitment set's root sits inside the
expiry leaf, so the bond scriptPubKey itself commits the nonces and
they cannot be swapped under the same bond. Verifiers reject any
statement under an unregistered nonce. Two different messages in one
slot give anyone the duty secret by arithmetic; the same message
twice is the identical signature and gives nothing. The proof is the
two statements — no tribunal vote, no witness, no price source.

**Destination.** The compensation script is fixed by the
pre-signatures and must **not** be spendable by the coalition being
deterred. Paying slashed bonds into the same five-of-seven escrow the
guards control would be circular: five colluding judges could
self-slash a member's bond and pay it back to themselves. A burn, or
custody under different keys, does not have this hole. Script cannot
check who controls an arbitrary scriptPubKey, so this is a deployment
rule, named here. There is no presenter bounty: a fixed transaction
cannot pay an unknown presenter, and an anyone-can-spend bounty is
claimable by the miner who confirms it.

**Honest exit.** After the term, the stake key withdraws the whole
bond minus fee. An honest judge must never sign a second, different
statement in a slot — not a correction, not a retry after a crash,
not from a backup signer. The in-process signer refuses; durable
single-signer state is the operator's job, and nonce secrets are as
sensitive as `D` itself.

**What Core judged.** 98 Rust tests pass in the crate, and the
regtest rehearsal passed all six of its cases: Core rejects a slash
without the duty key, a slash with only four others, a redirected
slash (the five pre-signatures become invalid non-empty signatures,
which BIP-342 rejects outright), and withdrawal before the CLTV; it
accepts slashing completed with the *extracted* duty key and nobody
live (283 vB), and honest withdrawal after the CLTV (147 vB).
Thresholds, exactly: no coalition of five can spend a bond
arbitrarily — five without the owner lack `D`, five with the owner
hold only four of the six other keys. Six judges can live-sign
anything; the bond restrains individuals and the v2-sized coalition,
not a six-of-seven supermajority.

## Exactly what punishment reaches — and what it does not

| Fault | Bitcoin-native bond | Why |
|---|---|---|
| Equivocation: two conflicting signed statements in one slot | **Slashed, permissionlessly** | EOTS extraction; the evidence is the key |
| One consistently false price | **Not slashable** | "False" needs a price source somebody trusts; script has none. Median rules and removal are the answer |
| Silence | **Not slashed** | A judge who signs nothing keeps the bond to expiry; liveness is selection and payment. A small liveness penalty is conceivable off-script, not built |
| Direct escrow theft by five of seven | **Detectable, not automatically slashable** | Bitcoin script cannot see the theft transaction, and the thief signs the escrow leaf with a fresh nonce under the guard key, so nothing extracts |
| A coalition that signs the false statement once | **Not reached** | It never equivocates. One judge double-signing steals nothing alone, and the pivotal fifth judge can be bribed up to the whole gain |

That last row is the honest center of this document. The bond makes
the conflicting paper trail a theft usually needs objectively
punishable, and puts priced skin behind every seat. It is deterrence
with one automatic trigger, not a general court. Slashing theft
itself needs a layer that can adjudicate "this spend violated the
committed set" — a dispute/fraud-proof construction on Bitcoin
(conjecture, not a deployed primitive) or a contract tribunal
elsewhere (below).

## Sizing: capital decides before chains do

The five guards who custody escrow are also the oracle set, so the
sizing case is not escrow proceeds: five can attest the floor, the
whole vault pays the escrow they custody, and they take it — **2x
supply** at entry price. Pre-signed settlements cannot be halted and
an attestation can be released early, so the default is that all
supply is reachable in one epoch. EXAMPLE, $1,000,000 supply, safety
factor 1.5: gain $2,000,000, stake **$600,000 per judge**,
$4,200,000 for seven, because only the five thieves can be slashed
and redundancy is paid for. Shared stake does not amortize — the gain
grows with supply, so stake per dollar is constant at every scale,
and a posted stake *is* a supply cap.

Vault collateral is 2.00 per $1 in every row; the comparison is
custody and judging. Stake fee at an EXAMPLE 5%/yr cost of capital,
before any yield on the stake asset. Arithmetic and tests:
[`prototype/judges`](../judges).

| Architecture | Locked / $1 | Stake fee / yr | Who can steal |
|---|---:|---:|---|
| Guarded v2, unbonded | 2.00 | 0% | 5 guards; reputation and law are the bond |
| Bitcoin-native bonded judges | 6.20 | 21.0% | 5 guards, against stake only equivocation can trigger today |
| Custodial wrapped | 2.00 | 0% | the custodian, alone, everything, no recourse |
| Bonded-custodian wrapped, 150% bond | 5.00 | 15.0% | a custodian, its shard only, against its bond |
| Hybrid tribunal | 6.20 | 21.0% | 5 guards, against stake a contract could slash on objective proof |

**Full bonding of the whole supply, at honest ratios, is not
affordable as a fee**, and no chain choice changes it. The levers
that do: real epoch exposure caps with rotating keys (reaching 1/7
of supply cuts the example fee to 3.0%/yr — every word of the
condition load-bearing, since a cap routable by attesting early is
not a cap); yield-bearing stake (EXAMPLE 3% yield against 5% cost
cuts 21.0% to 8.4%/yr); and a partial bond honestly named as
insurance and deterrent, never marketed as full coverage. When
bitcoin falls, bitcoin stake against a bitcoin vault is
price-invariant within a cycle and decays after re-rolls — new vaults
lock twice the satoshis after a 50% fall, so untopped coverage
halves. A supply cap denominated in satoshis, floating down with the
price, needs nobody's heroism in a crash.

## Three architectures, and where a tribunal would live

**Custodial wrapped — rejected by the project's own premise.** It is
also what the market actually is: in November 2026 about 87% of
wrapped bitcoin sat with two custodians, the bonded/decentralized
wrapper totalled only some three to four thousand BTC with minting
reported paused since 2026-10-30, and on the fast chain below about
5,964 BTC in early December 2026 was 98–99% custodial or federated,
with under 70 BTC non-custodial in the cited set. One party can take
everything and the remedy is a court. Where the same group runs the
sequencer and the custody, the failures correlate exactly when
independence was the point.

**Bonded-custodian wrapped — FEASIBLE-IMPLEMENTED as simulation and
local contract.** Cheaper in locked capital (5.00 against 6.20,
because sharded custody pays no redundancy tax) and one fast place
for users. The price is structural: a custodian set that really
holds the bitcoin, continuous bridge proofs for mint and redemption,
fungible tokens sharing one shard's loss, and the token's daily life
under a sequencer and a council. Custodied value still arrives as an
attested number in our simulation; the Bitcoin proof verifier that
now exists here ([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md)) judges vault
spends, and does not turn a custodian's attestation into a proof.

**Hybrid tribunal — backing stays on Bitcoin, the contract chain
judges exceptions.** It keeps the regtest-proved vault, bonds the set
already trusted instead of inventing a custodian, and puts the
contract in the path of exceptions only. The design that slashes
*theft* is: the authorized transaction set committed before funding,
then a Bitcoin SPV inclusion proof showing a spend outside the
committed set, slashing the signers the witness names. That is
objective evidence a contract can check without trusting a price —
and for the guarded vault it is now **IMPLEMENTED** and rehearsed
against Core ([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md): SPV verifier,
header relay with retarget, measured gas, signing judges slashed and
silent judges untouched). For the *escrow* it stays a **PLAUSIBLE
CONJECTURE**, for a different reason than before: the verifier exists,
but the escrow's authorized payout set depends on a holder snapshot
nobody can yet commit trustlessly. "The price was false" remains
unslashable everywhere without a trusted price source.

**Gas, counted before it is feared.** Measured locally: transfer
53,352 gas, mint 141,216, lock bond 91,676. Observed Ethereum L1:
2026 averaged under 1 gwei (daily median 0.304; 1.216 on 2026-12-16,
8.321 on the busy 2026-12-04), 2025 about 2–3.5, 2021 about 92–105.
L1 is not expensive now; it was, by two orders of magnitude, and a
design should survive both regimes. Counts decide: holders have zero
tribunal operations in a normal year. A judge's bond lifecycle alone
is four to six transactions a year; anchoring one batched
committed-set root per weekly epoch — which the objective-theft
design needs, for all vaults together — makes it about 53. Even so,
at 2021 gas all seven judges' tribunal year is about $3,338 against
$210,000 a year to pay for the EXAMPLE stake itself, and a layer 2
saves cents to a few dollars per judge per year at 2026 prices.
Wrapped-full is the opposite shape: every transfer is a contract
operation, so an EXAMPLE 100-transfer holder year is about $9.44 at
December 2026 L1 prices and about $715 at 2021 gas. **Gas can decide
where daily payments live. It cannot decide whether bonded judges
are affordable; capital decided that.**

**Layer 2, late 2026, without the brochure.** No major rollup is
Stage 2; the largest optimistic rollups are Stage 1, each with a
single centralized sequencer and a security-council multisig of
roughly 8–13 people at a 75%-or-higher threshold that can upgrade
instantly in an emergency — in the worst case freeze or take is
possible, whatever the intent. Regular upgrade timelocks run up to
about 17 days on the best profile and are absent on others. Forced
inclusion takes 12 hours to about a day, canonical optimistic exit
about 7 days, so any tribunal deadline there must exceed roughly
10–14 days. Live ZK rollups are mostly Stage 0, often without forced
inclusion at all. For a tribunal, the optimistic Stage 1 profile
beats live ZK today — and L1 beats both, because the transactions
are too few for the saving to buy a sequencer, a council and a 7-day
exit.

**The fast chain.** Solana had eight outages through 2024-02-06 and
no acknowledged halt since, with about 658 staked validators and a
Nakamoto coefficient of 18 in November 2026 — better than its
reputation, more concentrated than Ethereum, its halts measured in
hours, and median fees around $0.0003 on 2026-12-17. It is a credible
home for cheap daily payments. It changes nothing above: its wrapped
bitcoin is almost entirely custodial, and a tribunal there saves
money the tribunal was never going to spend.

## Recommendation

**Backing on Bitcoin, bonded judges now, contract tribunal on L1 —
the SPV verifier is built and rehearsed as a local prototype
([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md)), which is not a deployment; a
layer 2 only if the token's
daily life moves there for users, with week-long windows, and not
before.** The native bond is worth adopting for what it provably is —
priced seats and permissionless punishment of conflicting statements
— and, by the owner's decision the same day ("the best product is
security"), sized for **full coverage of everything theft can reach**,
with posted stake as a supply cap and no partial default. The epoch-cap
saving proposed here did not survive a patient-coalition test; the
governing profile, the refused tricks and the honest price are in
[SECURITY_PROFILE.md](SECURITY_PROFILE.md). The tribunal is the only road found
to slashing theft itself; a Bitcoin inclusion proof is now verified
in a contract here and the vault theft punished in rehearsal, while
the escrow and the challenge phase stay labelled conjecture or gap
in that document; the summed-coverage gate is in the contract at 1x
registered coverage, the profile's margin and halt still unwired. Custodial
wrapped bitcoin stays rejected at any gas price.

## Classification

| Claim | Label |
|---|---|
| EOTS equivocation extracts the duty key; Core accepts the slash with nobody live and rejects the four attacks above | **PROVEN** |
| Eligibility gate, registry root in the script, challenge window, key separation | **PROVEN** in code and tests |
| Stake sizing, capital per $1, price-fall coverage, chain-cost arithmetic | **FEASIBLE-IMPLEMENTED** (executable arithmetic; EXAMPLE parameters labelled) |
| Bonded wrapped and tribunal core rules, pro-rata compensation | **FEASIBLE-IMPLEMENTED** (simulation + local contract; no Bitcoin proof inside) |
| SPV tribunal slashing an out-of-set guarded-vault spend | **IMPLEMENTED** — [THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md), Core regtest + local chain, gas measured |
| SPV tribunal slashing an out-of-set escrow spend | **PLAUSIBLE CONJECTURE** — verifier built; no trustless authorized payout set |
| Epoch caps that truly bound a coalition (rotating keys, dead old keys, no early attestation) | **PLAUSIBLE CONJECTURE** |
| Bitcoin script slashing theft, a false price, or silence by itself | **IMPOSSIBLE TODAY** — script cannot see other transactions or a price |
| Full-supply bonding at a fee users would pay, without caps or yield | **IMPOSSIBLE TODAY** at the stated ratios — arithmetic, not engineering |

## Integration gaps, named

1. **The EOTS duty layer does not yet replace the live signatures.**
   Price consensus in the frost prototype still signs ordinary
   BIP-340 statements; until proposals, acceptances and checkpoints
   are EOTS statements verified against a pinned bond, equivocation
   in the running protocol extracts nothing.
2. **Epoch-global duties versus per-vault sessions.** EOTS guards
   decisions unique per epoch; the protocol also runs per-vault
   sessions unknown at bonding time. Which decisions are promoted to
   epoch-global checkpoints, and what a checkpoint hash commits, is
   undecided — and the checkpoint does not cryptographically bind
   the escrow leaf.
3. **Compensation custody is a rule, not a mechanism.** Who holds
   slashed bonds, under which keys, and how victims are paid
   pro-rata on Bitcoin is unspecified; the simulation does it only
   inside a contract.
4. **The SPV verifier exists; the escrow's set does not.** The
   tribunal now slashes Bitcoin facts for the guarded vault
   ([THEFT_TRIBUNAL.md](THEFT_TRIBUNAL.md)); escrow theft stays
   detectable rather than punishable until a holder snapshot can be
   committed trustlessly, and the tribunal's bond is not wired to the
   coverage gate or the duty layer.
5. **Stake is not wired into mint.** No code path yet refuses a mint
   that would push supply past what posted bonds cover, in satoshis
   or otherwise; `check_eligible` takes the required amount from its
   caller and invents no number.
6. **Canonical bond pinning** is the same open set-pinning question
   as the guard set in v2; the registry root removes equivocation
   about a pinned bond's commitments, not about which bond is pinned.
7. **Operations**: durable single-signer state, nonce-secret custody
   and erasure, watchtowers inside the challenge window, bond
   renewal and top-ups — none built, all load-bearing.

Nothing here is deployed, audited externally, or a product. The
escrow is still threshold custody; it is now threshold custody whose
seats can be made to cost money, with one fault punished by
arithmetic and the rest stated plainly.

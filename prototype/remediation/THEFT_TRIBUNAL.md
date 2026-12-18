# The theft tribunal — formal design, economics, attacks (2026-12-17)

Companions: [GUARDED_VAULT.md](GUARDED_VAULT.md) (the vault),
[BONDED_JUDGES.md](BONDED_JUDGES.md) (the bitcoin-native bond, and the
sentence this document exists to retire: "theft slashing needs a
tribunal that does not exist yet"),
[SECURITY_PROFILE.md](SECURITY_PROFILE.md) (full coverage, or nothing).
Economics executable in
[`prototype/judges/tribunal_costs.py`](../judges/tribunal_costs.py),
tested in the judges suite. The contracts are
[`BitcoinSPV.sol`](../judges/contracts/src/BitcoinSPV.sol),
[`HeaderRelay.sol`](../judges/contracts/src/HeaderRelay.sol) and
[`TheftTribunal.sol`](../judges/contracts/src/TheftTribunal.sol); the
end-to-end rehearsal is
[`rehearse_tribunal.py`](../regtest/rehearse_tribunal.py), which ran
**30/30 PASS on 2026-12-17** (rerun with the challenge phase; 26/26
before it) — a real coalition theft in Core regtest, lodged by a
stranger, early finalize and a challenge of the still-heaviest chain
refused, sentenced after the window by somebody else, signing judges slashed, silent
judges untouched, victims paid to the wei (section 8). Regtest and a
local contract chain only; no mainnet, no real money, nothing
deployed, no token. Labels: **PROVEN** (code + test, Core where
stated) · **IMPLEMENTED** (regtest + local contract) ·
**CONJECTURE** (designed, not built) · **IMPOSSIBLE TODAY**.

## The idea in one paragraph, and its price in the next

A tribunal that judges intent needs judges. This one judges set
membership. Before a guarded vault is funded, every transaction that
may ever legitimately spend it already exists — 603 pre-signed
settlements and the refund — and each one's txid is already fixed,
because witness data is not part of a txid. Commit the sorted set of
those txids in a contract, under bonds the contract can actually
seize, and theft becomes an arithmetic statement anyone can prove:
*a confirmed transaction spent the registered outpoint, and its txid
is not in the committed set.* No price source, no vote, no testimony.
The witness names who signed; the contract takes their bonds, pays
the presenter, compensates the beneficiaries.

The price, before any enthusiasm: the bond must live on the tribunal
chain, in an asset that is not bitcoin, so the price-invariant
17.308%/yr of the security profile becomes 24.725%/yr if coverage
must survive a 30% adverse move in the bond asset against bitcoin
(EXAMPLE 5% cost of capital throughout). The tribunal also does not
reach the coalition's best road — one false price, signed once,
settling through a perfectly authorized transaction into an escrow
whose authorized set nobody can yet commit trustlessly. What it
closes is real and was previously open: the direct unauthorized
spend, punished automatically. What it does not close is named
below, act by act, because a court that overclaims its jurisdiction
is marketing.

## 1. Theft, defined executably — and everything outside the court

**Definition.** For a registered, active vault with outpoint `O` and
authorized root `R` committed before funding: a theft is a Bitcoin
transaction `T` such that (i) `T` spends `O`, (ii) `T` is included
in the relay's heaviest chain at depth at least the confirmation
requirement (§5), and (iii) `txid(T)` is proved a non-member of the
sorted set under `R` by adjacent predecessor/successor leaves.
Strict liability, deliberately: destination, motive and emergency
are not inputs. A rescue spend co-signed live to save funds from a
bug or a compromised key is, to this contract, theft — the cost of
a court with no discretion is that there is no discretion. Anyone
unwilling to pay that cost wants a committee, and should say so.

| Act | Provable? | Proof / why not | Who presents, by when | Consequence |
|---|---|---|---|---|
| Vault spent outside the committed set (needs user + hedge provider + ≥5 guards live; pair alone and guards alone cannot, Core-proved in v2) | **Yes — the core case** | Raw tx, SPV inclusion (txid tree), witness binding (wtxid tree + coinbase commitment), sorted-tree non-membership | Anyone; bounty-paid; after 144 confirmations, before bonds can leave (§5) | Signing judges slashed in full, bounty, pro-rata compensation, remainder reserved |
| Payment to an unauthorized destination / wrong amounts / shaved satoshi | **Yes, subsumed** | Any change to outputs, amounts, locktime, sequences or inputs changes the txid; there is no "mostly authorized" transaction | As above | As above |
| Spend before its time, out-of-set | **Yes, subsumed** | Non-membership does not consult a clock | As above | As above |
| Refund before its locktime | **Impossible, not adjudicated** | Core rejects a non-final transaction early; the tribunal is never asked | — | — |
| Authorized settlement released early, or at a false price signed once | **No — outside** | CETs carry locktime 0 in the current code (`cet_tx_v2`); an early or false attestation completes a committed txid. "False" and "early" need a price and a clock somebody trusts | — | Median rules, removal, law. The coalition's best road stays open; §6 |
| Escrow spent by 5 guards alone | **Not yet — the hard open case** | The generic registered-UTXO mechanism applies, but the authorized payout set depends on who holds the token at distribution: a holder snapshot with no trustless commitment today. Registering a snapshot the guards themselves propose lets them register the theft as authorized | — | Threshold custody still, until a rollup/burn proof or a challenged-snapshot construction exists (§6, CONJECTURE) |
| Cooperative roll; daily refund update | **Would read as theft** | Both are live policy acts in v2, unknown at funding, therefore out-of-set by construction | — | Tribunal-registered vaults forgo them, or amendments exist (§2). Unresolved production gap, not a detail |
| Equivocation: two conflicting duty statements in one slot | **Yes on Bitcoin; designed, not built, here** | Bitcoin-native EOTS extraction, Core-proved (BONDED_JUDGES.md). The built TheftTribunal has no equivocation function; two contract-verifiable duty signatures over one slot is the designed replacement (§4, CONJECTURE) | Anyone, for the native bond | Native bond taken; the one-bond court is not code-complete until the duty layer is rewired |
| Silence: no attestation, no distribution, dead guards | **No — outside** | Absence is not an inclusion proof; a contract cannot distinguish refusal, crash and censorship | — | Pre-signed refund, CLTV fallback, selection and payment |
| Censorship by miners (settlement or proof delayed) | **No — outside** | No transaction exists to include in a proof | — | Anchor/CPFP fees, long windows (§5); sustained majority censorship is a Bitcoin assumption failing, not a SATD bug |
| Censorship of the proof on the tribunal chain | **No — outside, priced in** | The court cannot hear a case it never receives | — | 14-day inclusion margin inside a 45-day unbonding (§5) |
| Theft below confirmation depth; theft erased by reorg | **Not yet / no** | Depth is the finality substitute; below it the contract must refuse, above a deeper reorg it can be wrong (§6) | — | Wait; residual risk named |
| Key compromise, honestly reported | **Indistinguishable** | A valid signature is a valid signature | — | Slashed. Insurance and key custody are the judge's problem, priced into the seat |

Two consequences deserve emphasis. First, **the pair is not bonded**:
user and hedge provider must co-sign a vault theft, keep whatever the
coalition pays them, and lose no bond. Deterrence therefore has to
hold at coalition level — judges lose 1.5× reachable (after margins,
§4) against a gain of 1× reachable, so bribing the judges whole
costs more than the vault contains, *if* slashing is near-certain
and coverage has not drifted. Every qualifier in that sentence is
load-bearing. Second, **beneficiaries move**: the prototype registers
beneficiaries and shares at funding, but the token trades, and the
victims of a theft are the holders at theft time. Static
beneficiaries are a prototype simplification; production compensation
needs the same holder snapshot the escrow needs, or pays a pool whose
distribution reintroduces the trust. Named, not solved.

## 2. Registration before funding — the order is the security

Committed before the vault holds a satoshi: the exact outpoint
(funding txid and vout — known once the segwit funding transaction is
built, which also means no fee-bumping replacement afterwards; a
changed funding transaction is a different, unregistered vault), the
authorized-set root (603 CET txids + refund txid(s), sorted, with
sentinels), the judge set and each judge's witness slot and expected
leaf, beneficiaries and shares, the coverage amount, and the
deadlines. Bonds lock first; each judge then confirms the vault
individually; only then is it active, only then may it be funded,
only then may supply be minted against it.

Why the order cannot be relaxed. Registering after funding lets the
coalition spend first and register never. Registering without each
judge's confirmation lets anyone enrol a judge into liability over a
root they never inspected — liability by consent is not courtesy, it
is what makes the bond seizable without a vote. And the root alone
proves nothing about its contents: a root over a set that quietly
contains a theft transaction, or omits half the CETs, verifies
perfectly. Before confirming, each judge must rebuild the bundle
from the terms and check the root against it — the same
never-blind-sign rule v2 already imposes — and beneficiaries (or
their watchers) must do the same before funding, because the
contract cannot know what the 603 transactions *should* have been.
The coverage amount has the same property: the contract enforces the
number registered, not its adequacy; adequacy is checked by the
parties, in the open, before money moves.

**Amendments are the unsolved edge.** A live roll or refund update is
a transaction that cannot be in the original set. Any authority that
can add a txid can add a theft, so amendment power must be strictly
harder to assemble than theft power: unanimity of judges still lets
a unanimous coalition authorize what a strict set would have
slashed; unanimity plus a public delay plus a veto by any judge or
beneficiary watcher is the plausible shape (CONJECTURE, not built),
and it taxes the weekly roll with days of delay and a denial-of-
service surface. The prototype's honest position: **strict set, no
amendments** — tribunal vaults settle by CET or refund and are
re-issued, and the convenience v2 bought with live policy is given
back until an amendment construction is proved. The built contract
has no amendment path at all — no admin, no upgrade key, no pause, no
function that edits a registration. The same outpoint may be
registered again as a new vault, deliberately: a uniqueness rule
would let a squatter block a real vault forever with a root no judge
consents to, and re-registration with fresh consents is also the only
honest answer to a vault still unspent as its liability end
approaches (section 5). Liability still begins only at consent, so
judges are the filter either way.

## 3. Attribution — the witness names the signers

The txid proves *what* was spent and cannot prove *who* signed:
witness data is excluded from the txid by design. Attribution
therefore rides the second tree. The coinbase witness commitment
binds the block's wtxid tree; the theft transaction's wtxid —
computed over the full serialization, witness included — is proved
into that tree; the witness the contract parses is then the witness
the miners committed, not one the presenter composed.

Inside it, the guarded leaf is unusually cooperative. Individual
keys under CHECKSIGADD, one slot per guard (witness
`[HP, U, G7..G1, script, control]` in the current code), clean-stack
rules fixing the stack shape, and the tapscript rule that a non-empty
invalid signature fails the whole spend: on a valid chain, a
non-empty slot means that key signed *this* sighash — which binds
inputs, outputs, amounts, locktime and leaf — or the key is
compromised. A signature harvested from a CET, a refund or another
vault fits no other sighash. Empty slot, did not sign, untouched.
That is the entire trial.

Three qualifications, none cosmetic. (i) **SPV is not consensus.**
The contract checks proof of work, linkage and Merkle trees; it does
not execute Bitcoin script or verify Schnorr signatures. Attribution
is sound under the assumption that the heaviest chain is a valid
chain — a forged fork with real work could carry garbage in an
honest judge's slot. §6 prices that assumption; it is the standard
SPV assumption, stated, not hidden. (ii) **Shape must be pinned.**
Registration stores the expected leaf and slot mapping so a different
spend path cannot fake attribution; the taproot annex, if present,
must be parsed, not treated as confusion — otherwise thieves add an
annex precisely to force the fallback. The built parser does exactly
this: a last witness item starting `0x50` is set aside as the annex
before measuring, and attribution then requires the registered stack
length exactly (11 for the vault), the registered leaf script by
plain sha256, a control block of at least 33 bytes, every judge slot
either empty or a 64/65-byte signature, and at least the registered
threshold of signers. Any other shape — wrong length, wrong leaf, a
slot that is neither signature nor empty, too few signers — is not
guessed at; it falls to the collective fallback. A contract test
shows an annex cannot force collective slashing. (iii) **The collective fallback is unjust by design.** If
a confirmed unauthorized spend cannot be attributed, the vault's
whole judge set is slashed — never nobody. That keeps deterrence
closed (unattributability must not be an escape hatch thieves can
manufacture) at a declared price: honest judges can be harmed by a
coalition's spite or used as hostages in a bribery negotiation, and
the seat must be priced knowing it. The fallback should be reachable
only through genuinely unknown shapes, and every shape Core accepts
for this leaf that the parser rejects is a bug with victims.

## 4. The bond — one, on the tribunal chain, and what that costs

A contract cannot seize bitcoin. It cannot sign for a Taproot leaf,
it cannot compel the five other judges whose pre-signatures the
native bond holds, and any bridge that let it move BTC would be a
custodian or a threshold committee — the thing being policed, wearing
a badge. So the seizable bond lives where the court lives, in that
chain's native asset: no issuer, no freeze switch, no custodian —
and no price invariance. A dollar-denominated bond was considered
and refused as the main leg: it fixes holder compensation but its
deterrence decays exactly when bitcoin rallies and the vault is worth
most, and it installs an issuer inside the judges' collateral.
Custodial wrapped bitcoin stays refused for the reasons already
recorded; bonded wrapped bitcoin as bond asset is circular.

**One bond or two? One.** The bitcoin-native bond punishes
equivocation; the tribunal can punish equivocation too, more simply:
two contract-verifiable duty signatures over one slot with different
messages, no key extraction needed, provided the protocol rule is
that a duty statement without its tribunal-key co-signature is not a
statement at all — verifiers reject it, exactly as they reject an
unregistered EOTS nonce today. What is given up is real: equivocation
punishment stops being bitcoin-native and inherits the tribunal
chain's liveness and censorship profile. What two full bonds would
cost settles it:

| Design (13-of-15, safety 1.5, EXAMPLE 5%/yr capital) | Stake fee / yr |
|---|---:|
| Bitcoin bond (security profile; theft not collectible) | 17.308% |
| One tribunal bond, no adverse-move margin | 17.308% — and uncovered the first time the ratio moves |
| One tribunal bond, survives 20% adverse move | 21.635% |
| **One tribunal bond, survives 30% adverse move** | **24.725%** |
| One tribunal bond, survives 50% adverse move | 34.615% |
| Two full bonds, tribunal leg survives 30% | 42.033% |
| One tribunal bond, 5-of-7, survives 30% | 30.000% |

"Adverse move" is the bond asset falling against bitcoin between the
coverage check and the slash — either leg moving counts, only the
ratio matters. This is not a theoretical tail: the tribunal chain's
asset was reported up 14.1% on 2026-12-17 alone ($1,502.82 at 17:24
UTC, from a $1,360.46 close the day before; public market-data feed).
A 14.1% move the other way turns 1.5x coverage into 1.289x in a day;
at 33.3% the margin is exactly gone and theft breaks even even when
slashing is certain. Nor may the 1.5 simply absorb this: the 1.5
prices bribes, external profit and slashing certainty
(SECURITY_PROFILE.md), and spending it on exchange-rate drift leaves
those unpriced. So yes, plainly: **the tribunal makes the honest
number worse — 17.3% becomes about 24.7% at a 30% margin — because
17.3% was the price of coverage nobody could collect.** Collectible
is dearer than declared. The margin itself is a policy choice this
document does not smuggle in as engineering; 30% is the worked
example, and the table shows the frontier.

Re-checking coverage without importing a trusted price into the
court: the theft proof itself needs no price, ever — that is the
design's spine and it stays. Prices enter only at the edges, and
should enter as seldom as possible. Vault cycles are short, so the
clean shape is: coverage fixed in bond-asset units at registration
(checked by the parties before funding, section 2), margin sized for
the cycle plus the proof window, no continuous oracle; new
registrations refused while a judge's free bond is short; top-ups
demanded between cycles, not by a feed at 3 a.m. A live on-chain
price feed for mid-cycle top-up calls is possible (CONJECTURE here)
and buys a smaller margin at the price of a manipulable input that
can halt issuance or force top-ups — never one that can slash. If
built, that boundary is absolute: **prices may gate entry; only
Bitcoin facts may punish.**

Bond accounting, production invariants (prototype gaps marked): one
global bond per judge across vaults, coverage summed over everything
live the judge's keys can reach, issuance halted when short — the
security profile's gate, with the tribunal as its collector. On
adjudicated theft: thieves' bonds taken whole, presenter bounty
capped and paid, victims compensated pro-rata without a race, and
the remainder **reserved, not released**, until every vault those
keys could reach is terminal and past its proof window — the patient
coalition's second theft is paid from the reserve, as the security
profile already tests in simulation.

What the built contract does, and the difference left visible: one
global bond per judge in the contract, consent per vault, one
incident per vault, bounty paid before compensation (a proof nobody
is paid to present compensates nobody; the safety margin absorbs a
small bounty), compensation capped at the registered coverage and
fixed at slash time so nobody races, and the excess kept in a mutual
reserve that pays later incidents — a contract test pays the patient
coalition's second vault from it, and the rehearsal reserved 69 of
100 seized. The first gap named here is closed (2026-12-17,
maintenance): **the summed-coverage gate is in the contract**. It was
reproduced before it was fixed — a bond of 100 consented to two live
vaults of 80 coverage each, 160 promised on 100 standing, because
consent checked one vault's floor and never the sum. Now every
consent commits a charge of ceil(coverage / minJudgeSigners) against
the bond, and a consent that would take the sum above the bond is
refused: equal passes, one wei over does not. The threshold share,
not the whole coverage, because at least that many judges must sign
a theft (or the whole set is slashed collectively), so the thieves'
charges always sum to at least the coverage — the security profile's
sizing, in which only the thieves can be slashed; charging every
judge the full coverage would multiply the capital by the threshold
and price a different product. Release is never early. Without an
incident a charge stands until the vault's liability end has passed,
the same clock that lets the bond itself leave, and anyone may then
clear it; a vault that merely looks finished frees nothing, because
this contract cannot see an honest settlement and a charge released
on appearances is a bond promised twice while a theft proof for the
first vault could still land and be paid. The price is named:
capital stays committed for the whole liability window even after an
honest cycle, so cycles must be sized with that overlap counted. An
adjudicated vault needs no call: the sentence releases that vault's
charge for every judge, since one incident per vault means no second
proof for it can ever be heard — the honest get the capacity back at
once, and the slashed keep their charges for other live vaults on
the books, the honest statement that those vaults now stand on the
reserve. No partial withdrawal exists, and the whole bond cannot
leave under live coverage; topping up is how capacity grows. What
this gate is not, plainly: it enforces 1x the registered coverage in
bond-asset units, with no price anywhere. The security profile's
full gate — the 1.5 safety margin, disjoint shards, issuance halted
on an incident, exposure in satoshis through the real mint path —
still exists in simulation and is not wired to this contract; bonds
sitting exactly at this gate leave a second vault's victims the
first theft's bounty short (a contract test pays 24.5 of 25), price
drift between registration and theft is unpriced here, and nothing
halts new consents after an incident. Two gaps remain against the
invariants above. First, **the reserve has no exit**: no release function
exists, so reserve money that no later incident needs is locked
forever — safe, and not a production answer. Second, a slashed address
never judges again in this contract, which is identity-thin by
construction: the same person with a fresh key is a selection
problem, not a contract one.

## 5. Deadlines — three inequalities, with slack, and a challenge phase

One set of numbers, stated the same way by the contract's comments,
this document and `tribunal_costs.py`, because earlier drafts of the
three disagreed and a court with three calendars has none. The
contract takes its parameters from its deployer; these are the
recommended ones. **144 Bitcoin confirmations** before a proof is
heard — about a day at target interval; six confirmations is a
payments convention, and this contract's slash is irreversible, so
it buys depth it can afford because nothing honest is waiting on
speed. **An 18-day challenge window** (built 2026-12-17, below).
**45-day unbonding**, and a per-vault liability end at least that far
past the vault's last live day, as the second clock: the bond leaves
only after both, because either alone is a door.

The challenge phase, exactly as built. `proveTheft` checks every
Bitcoin fact and **lodges** the case — presenter, theft txid,
attribution, and the relay tip the proof stood on — moving no bond.
The named judges are frozen while the case stands: no withdrawal, no
coverage release for that vault, no new consent, whatever clocks have
been served, so a liability end passing during the window is not a
door. Anyone may relay a heavier chain and call `challengeTheft`; if
the lodged tip is provably no longer on the heaviest chain the case
is dismissed with every bond intact and no incident recorded, and the
fork proof cannot simply be lodged again, because lodging re-checks
confirmations from scratch. After the window anyone may
`finalizeTheft`; the bounty is owed to the presenter who lodged the
proof, pulled rather than pushed, so a presenter whose wallet can no
longer receive cannot block a sentence. Finalize itself refuses a
case whose chain provably lost wherever the walk can still tell —
negligence is not a second door to slashing on a fork. If the walk
can no longer tell, the window was the defense and it has been
served; that residual is the optimistic premise, named. A case is
never stuck: after the window it can always be challenged or
finalized, by the judges themselves if nobody else bothers.

Questions after lodging are asked about the **lodged tip**, fresh at
lodging, never about the theft block. That is the design point that
makes the window fit: a late proof lodged near the edge of the
relay's 4,032-block walk still gets its full window, where re-asking
the theft block's depth at sentence time would have made late proofs
unfinalizable — thieves winning by aging.

The relay bounds the windows from the other side — it walks at most
4,032 blocks back from its tip. Hence three inequalities, executable
in `tribunal_costs.py`, every term padded, equality refused at every
end:

```
lodging  = confirmations (padded) + detection + censorship
         = 3                     + 2         + 14         = 19 days
19 days  <  21 days   (4,032 blocks even when they come fast)
16 days  <  18 days   <  21 days
         response (2 + 14) inside the window, window inside the walk
45 days  >  42 days   (4,032 blocks even when they come slow)
```

Confirmations are blocks, not days: 144 blocks at a slow stretch,
plus relay catch-up, is budgeted as 3 days, never equated to one.
Detection is 2 days because watchers are paid by bounty, not assumed
instantaneous or altruistic. Censorship gets 14 days because the
proof must land on a chain whose block producers may be pressured,
during exactly the week attention is hostile; on a layer 2 this term
grows (forced inclusion hours to a day, canonical exit about 7 days,
councils that can upgrade — read 2026-12-17, BONDED_JUDGES.md), which
is one more reason the court sits on the base chain, and why a
7-day window is refused by the test: a challenge phase shorter than
the censorship it must survive is a challenge phase in name only.
The 45 is not ceremony: 4,032 slow blocks can outlast a 30-day delay,
which an earlier draft recommended and the test refuses, along with
equality at 42. A vault still unspent as its liability end approaches
must be re-registered and re-consented before it expires, never
simply outlived — judges whose liability lapses over a live UTXO are
judges who can leave first and steal second.

What the window costs, plainly: victims of a real theft wait 18 more
days for compensation immediate slashing paid at once, accused judges
are frozen for it, and a valid SPV proof on a fork that later loses
freezes honest judges for the window — expensive to mount at real
difficulty, and bounded, but real. What it buys: a stale relay plus a
mined fork is no longer enough. The fork must still be the heaviest
chain the relay holds after everyone has had 18 days to feed it the
honest one, so the attack now needs sustained censorship of header
relay on top of the mining. The relay kept current remains paid
infrastructure (section 7), no longer the only thing standing between
a stale tip and an irreversible slash. Reorgs deeper than 144 blocks
are not "handled" by either shape; they are the residual assumption,
and section 6 says what they cost. The rehearsal runs 6
confirmations, a 7-day unbonding, a 2-day window and a 60-day
liability so one run can cross them; those are rehearsal parameters,
never security parameters, and the script says so where they are set.

## 6. Attacks on the court itself

| Attack | Defense, or the limit named |
|---|---|
| Forged proof: invented tx, fake Merkle paths, non-membership against the wrong root | Hash checks all the way down; the rehearsal showed rejection, each on its own merit before the real sentence: one flipped Merkle sibling refused, one changed witness byte refused against the coinbase commitment, the honest CET's closest forged non-membership pair refused, a proof below depth refused, the same proof twice refused, and no bond moved for any of them. The interesting forgery is not cryptographic, it is the stale relay below |
| **Stale relay + mined fork** — nobody relayed honest headers for weeks; attacker mines a lower-work fork containing a fake "theft" (invalid script and all: SPV does not check), and it is the heaviest chain the contract knows | The sharpest attack in this document, and since 2026-12-17 a defended one in code: the proof lodges and moves no bond, the 18-day window (section 5) lets anyone relay the honest heavier chain, and the case then dismisses with every bond intact — tested end to end in the contract suite, fork mined, case lodged, honest chain relayed, finalize refused, dismissal clean, fork proof unrelodgeable. What the attacker needs now is the mining **plus** keeping honest headers out of the relay for the whole window. Residuals, named: if nobody relays anything for 18 days the fork sentences; if the walk can no longer reach the lodged tip, the window served is the defense; relay kept current stays paid infrastructure (section 7) |
| Poisoned checkpoint: the relay's starting height/hash/difficulty is wrong or malicious | Trusted setup, once, in public, verifiable by anyone against any Bitcoin node before a satoshi is bonded. A checkpoint nobody checked is a back door with good manners. Difficulty retarget rules are enforced from the checkpoint, or a fork would walk difficulty down over retarget periods: the full 2,016-block retarget is implemented and unit-tested (retarget vectors, and a boundary test where old bits, a clock at or below median time past, and a timestamp over two hours into the future are each refused and only the retargeted bits accepted); pinned bits only on the no-retarget regtest path. Not implemented, named in the code: the testnet minimum-difficulty exception and block-version signalling, and a mid-period checkpoint trusts one more constructor number, the period's starting timestamp |
| Deep reorg after slashing (>144 blocks) | **Limit.** The bond is gone and Bitcoin changed its mind. No contract can un-slash into a reorged past; 144 blocks of depth make it a bet against Bitcoin's own finality, sized openly; the challenge window narrows it — a reorg inside the window dismisses the case — and does not close it |
| Majority mining: censor the settlement, or mine the theft and suppress the honest chain | **Limit, inherited.** SATD assumes Bitcoin works; a sustained majority is that assumption failing everywhere at once, not a tribunal defect to patch |
| Late proof: theft found after unbonding | Windows in section 5, bounty so somebody is looking, reserve until all reachable vaults are terminal. A theft nobody proves inside the relay's 4,032-block walk cannot be proved here at all, however long the bond stands — a watcher market that failed; the bounty must be sized so it does not (section 7) |
| Judge exits first, steals second | No exit from under live coverage; unbonding delay exceeds the full proof pipeline; keys that can still sign are keys whose bond still stands |
| Coalition + watcher collusion: pay the watchers to sleep | Permissionless presentation: the bribe must buy *everyone*, forever, against a standing bounty. The defense is the bounty's size and the proof's public reproducibility, not watcher virtue |
| Proof censored on the tribunal chain | 14-day margin, base chain not a sequencer, bounty high enough to pay crisis gas. Sustained base-chain censorship beyond the margin is a named limit |
| Gas griefing: spam cases, giant witnesses, relay flooding | Invalid proofs cost their presenter gas and change no state; one incident per vault; bounded parsing and ancestor walks in the built code: Merkle proofs at most 30 deep, sorted-set proofs at most 32, the ancestor walk at most 4,032, at most 32 judges and 256 beneficiaries per vault, stack length at most 64, canonical varints only, no trailing bytes. Relay spam is paid for by the spammer and only ever adds work-checked headers |
| Annex / shape games to force collective slashing | Annex set aside before measuring, tested so it cannot force the fallback (section 3); fallback only for shapes the registration did not describe. Residual spite risk declared |
| **Second theft with nothing left to lose**: slashed judges still hold keys over other vaults and escrow | The keys cannot be un-held. Defenses are accounting, not magic: remainder reserved, issuance halted, shard frozen, no resume — reconstitution is a new system with new keys (SECURITY_PROFILE.md). If the first theft plus drift consumed the whole bond, the second is uncovered: **limit**, and the reason coverage is summed over everything reachable, never per vault |
| **False price once, then escrow** — the coalition simply declines to commit the provable crime | **Open, and the headline limit.** The tribunal closes the direct spend; a rational coalition attests the floor, settles through a committed CET, and takes the escrow the tribunal cannot yet see. Until the escrow's authorized set can be committed — trustless holder/burn proof, or a published snapshot under delay and holder veto (CONJECTURE) — the tribunal raises the price of the crude theft and leaves the elegant one priced by reputation, law and the equivocation bond. Anyone selling this document as "theft solved" is lying with our letterhead |
| Bribery of the pivotal judge, external profit (shorts, competitors) | The 1.5 margin and near-certain slashing are the whole answer; external profit larger than the margin is a limit of every bonded system, this one included |

## 7. What running the court costs, and who pays

Gas units are measured, prices are dated, and the two are never
confused. Observed: Ethereum L1 gas 0.305 gwei with ETH $1,441.81
on 2026-12-17 about 14:40 UTC (public tracker, own RPC reading;
other trackers the same day read 0.063-0.97 gwei base fee at
different hours — the day itself moved by an order of magnitude, and
ETH closed the day reported +14.1%). Regimes already recorded in
`chain_costs.py`: 1.216 gwei daily average 2026-12-16, 8.321 on
2026-12-04, 92.01 average daily median in 2021, 281.83 gwei on
2021-05-12 at ETH $3,811.29. A design that only works in the cheap
regime is a bet; one rejected only in the dear regime may be rejected
for a memory. Both are priced.

Measured transaction gas, the end-to-end rehearsal of 2026-12-17
(local chain, optimizer on, 7 judges, 3 beneficiaries; the shapes are
stated in `tribunal_costs.MEASURED_GAS`, and a 13-of-15 registration
was not measured and will cost more; reruns move these by calldata
zero bytes and storage shape — the proof re-measured 604,081 on the
integration rerun — so they are measurements of a run, not constants):

| Operation | Gas | Note |
|---|---:|---|
| Lock bond, each judge | 49,677 | |
| Register vault | 915,384 | first of two vaults in the recorded run |
| Confirm vault, each judge | up to 130,288 | the activating consent is the dearest |
| Submit headers | 111,080 per header | in a batch of ten; storage dominates |
| Prove theft, attributed | 604,054 | at 12 confirmations, sentence included |
| Claim compensation | up to 91,260 | per beneficiary |
| Request unbonding / withdraw | 51,586 / 33,688 | |
| Deploy relay / tribunal, once | 1,469,246 / 3,687,226 | |

That table predates the summed-coverage gate. The rehearsal rerun
with the gate (2026-12-17, 26/26 PASS again, same bonds and coverage:
a charge of 6 per vault against a bond of 20) measured the first
consent at 175,609 gas, the attributed proof at 664,706 and tribunal
deployment at 3,924,464 — the gate's storage, paid where it should
be, at consent and sentence. The dollar examples below still
multiply the earlier table and therefore understate consent and
proof by roughly a tenth to a third; the standing costs that decide
the section, relay and capital, did not move. The challenge-phase
rerun the same day (30/30) measured lodging at 578,160 gas and
finalizing at 490,030, deployment 4,713,016: two exception
transactions where there was one, about 1.07 million gas together
against 664,706 immediate — the window's gas price, paid once per
incident and bounty-sized like the proof, while the standing costs
again did not move.

The proof at the recommended 144 confirmations was not measured; the
relay's ancestor walk adds roughly one cold storage read (~2,100 gas)
per extra block of depth, so about 881,000 gas by arithmetic on top of
the measurement, labeled as arithmetic. Even so: $0.39 at the
2026-12-17 spot, $1.54 at 2026-12-16 prices, $10.57 on the busy
December day, $116.84 at 2021 gas priced in 2026 ETH, $946.59 on the
actual 2021-05-12. A theft proof is once per incident and bounty-paid;
the proof itself is noise against a bond worth slashing in every
regime. Relay catch-up is not: a week of headers nobody submitted
costs about $14,846 at 2021-average gas and about $120,270 at
2021-05-12 prices, which is why the bounty must be sized against the
stress column plus catch-up, not the spot column — theft is exactly
when gas is expensive, and an unprofitable proof is a proof nobody
presents (`bounty_covers_proof`, tested) — and why the relay is fed
standing, below, instead of in a crisis.

The honest correction to "exceptions only": **two costs are standing,
not exceptional, and the measured units make both worse than this
document's earlier EXAMPLE figures.** (i) The header relay: every
Bitcoin header, 52,560 a year, however batched, or the stale-relay
attack of section 6 ripens. At the measured 111,080 gas per header
that is about $2,567/yr at spot, $10,230 at 2026-12-16 prices,
$70,005 at busy-December prices, and about $774,000/yr at 2021 gas —
shared by all vaults, trivial now, and in the dear regime a fixed
cost only scale can carry (below). Storing less per header, batching
harder, or eventually optimistic checkpoints (CONJECTURE) are the
arguments this number makes. Paid by: a keeper from protocol fees, or
by presenters catching up before a proof — the second is cheaper and
exactly what makes the relay stale, so the first is the design.
(ii) Registration: per vault, per cycle, plus a confirmation per
judge. EXAMPLE, 100 vaults on weekly cycles at the measured 5-of-7
shape, dearest consent counted for every judge as an upper bound:
about $4,179/yr at spot, $113,940 at busy-December prices, and about
$1,260,000/yr at 2021 gas. Frequencies, not unit prices, are the
danger: batch registration under one root and one confirmation per
judge per batch is a production requirement, not an optimization
(CONJECTURE until built), and longer cycles trade against the
adverse-move margin of section 4.

Who pays what: the minter registers (it is the minter's coverage
being sold); judges lock bonds and confirm, recovered through the
stake fee; the keeper relays, from fees; the presenter fronts proof
gas and is made whole plus bounty from the slashed bond; claimants
pay their own claim, pro-rata and unhurried. Holders in a normal
year: zero tribunal transactions. Against all of it stands the bond
itself — on the security profile's EXAMPLE $1,000,000 of supply, the
30%-margined tribunal stake fee is about $247,000/yr at EXAMPLE 5%
capital. And here the measurement corrects an earlier comfort: in a
2021 gas regime the standing relay alone, about $774,000/yr, exceeds
that entire stake fee at that supply. Gas does not decide whether
bonded judges are affordable at scale — capital does, section 4 is
the bill — but at small supply in a dear regime the court's fixed
costs decide first, and a tribunal launched small into expensive gas
is a relay bill with a stablecoin attached.

## 8. Classification — what is proved, and what is not yet

| Claim | Label |
|---|---|
| Guarded leaf: pair alone and guards alone cannot spend the vault; 5-of-7 + pair can | **PROVEN** in Core regtest (GUARDED_VAULT.md, 8/8) |
| EOTS equivocation slashing on Bitcoin | **PROVEN** in Core regtest (BONDED_JUDGES.md) |
| Authorized txids are fixed before funding; witness excluded from txid; sorted-tree non-membership | **PROVEN** as construction (Bitcoin rules + tree arithmetic) and verified in the contract: 602 distinct txids under the root (603 CET outcomes, the tails duplicating the end grid splits, plus the refund), non-membership and member-refusal tested in the contract suite and again against Core in both rehearsals |
| SPV verifier: headers, proof of work, retarget, txid and wtxid trees, coinbase commitment, raw-tx and witness parsing | **IMPLEMENTED**: `BitcoinSPV`, `HeaderRelay`, `TheftTribunal`; the contract suite passes 45 of 45 (7 SPV, 5 relay, 23 tribunal, 10 earlier bonded-tribunal), including a real Core block parsed and proved, retarget vectors and boundary, lighter fork never becoming tip, collective fallback, annex, patient-coalition reserve. The Bitcoin half alone (`rehearse_tribunal_btc.py`) passes 25 of 25 against Core v32.1 |
| End to end: real guarded vault funded in regtest, coalition theft confirmed, proof presented, signing judges slashed, non-signers untouched, bounty and compensation paid | **IMPLEMENTED, 30/30 PASS on the challenge-phase rerun, 2026-12-17** (26/26 immediate before it) (`rehearse_tribunal.py`, one run, in the design's order): bonds locked, each vault registered and consented to by all seven judges while Core had never seen its funding transaction, only then funded; one vault settled by committed CET; four guards rejected by Core, user + provider + guards 0,2,3,5,6 accepted by Core paying themselves; twelve confirmations relayed; a presenter who is not a judge lodged it, early finalize and challenging the still-heaviest chain were refused, and a stranger finalized after the rehearsal window (lodge 578,160 + finalize 490,030 gas on the rerun); 100 test units seized from the five signers in full, silent judges 1 and 4 untouched to the wei, bounty 1, beneficiaries 15 + 9 + 6 = the full 30 of coverage, 69 reserved, contract balance accounting for every unit. Rehearsal parameters (6 confirmations required, 7-day unbonding), never security parameters |
| Negatives: legitimate CET cannot be proved theft; forged proof fails; honest judge cannot be slashed; early unbonding fails | **IMPLEMENTED, same run, each separately**: honest CET with the closest forged pair refused; flipped Merkle sibling refused; one changed witness byte refused; proof below depth refused; repeated proof refused; no bond moved for any refused proof; withdrawal before the delay refused, delay served but liability live refused again, honest judge leaving whole after both clocks |
| Gas per operation | **IMPLEMENTED** as measurement: section 7's table, from the rehearsal's real transactions; the 144-confirmation proof is arithmetic on top of it, labeled |
| Bond, margin, relay and deadline arithmetic | **IMPLEMENTED** as executable arithmetic (`tribunal_costs.py`, tested in the judges suite; EXAMPLE parameters labeled) |
| One-bond equivocation by tribunal-key duty signatures | **CONJECTURE** — designed in section 4, duty layer not rewired |
| Amendment path for rolls/refund updates (unanimity + delay + veto); batch registration; optimistic checkpoints; mid-cycle top-up feed | **CONJECTURE** |
| Escrow tribunal via challenged snapshot; holder-snapshot compensation | **CONJECTURE** — the headline open case |
| Challenge-phase (two-step) slashing | **IMPLEMENTED** 2026-12-17 — lodged proof against the relay tip it stood on, 18-day recommended window with the three inequalities executable, bonds frozen while a case stands, heavier chain dismisses, finalize refuses a provably lost chain, bounty pulled by the presenter (sections 5-6). Residual: 18 days of total relay silence, or a walk that can no longer tell, sentences on the window served |
| Summed-coverage gate in this contract: consent charges ceil(coverage / threshold), the sum never above the bond, release never before the liability end or the sentence | **IMPLEMENTED** — reproduced first (a bond of 100 took 160 of live coverage), then refused at the wei; 1x registered coverage only, the profile's margin, disjointness and incident halt still unwired (section 4) |
| Reserve release; batch registration measured at 13-of-15 | **CONJECTURE / gap named** — the reserve has no exit (section 4) |
| Slashing one false price, silence, or miner censorship; a contract seizing bitcoin; finality against a >144-block reorg; full coverage at a fee the market has ever paid for safety alone | **IMPOSSIBLE TODAY** |

Nothing here is deployed, externally audited, or a product. The
rehearsal closed, and the tribunal converts one sentence in this
repository from "detectable, not punishable" to "punished by
arithmetic" — the direct unauthorized spend, by named signers,
against a bond that finally can be taken. The escrow, the false
price, the moving beneficiaries and the price of the bond remain
exactly as open as this document leaves them. Security is the
product; this is one more of its walls, with the missing walls
labeled on the same page.

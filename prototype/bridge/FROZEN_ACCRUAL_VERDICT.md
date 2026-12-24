# The frozen accrual's verdict: numbers, a recommendation, a mechanism

Material and mechanism, 2026-12-18. **No release rule was adopted
in this file as written; the author adopted its recommendation
whole on 2026-12-19** (DECISIONS.md section 7; implemented
2026-12-24 as `adopted_policy` / `adopted_policy_for` in
`accrual_verdict.py`, with the adoption section at the end of this
file). The body below is the pre-decision material, unchanged. The residue `RECOVERY_BUFFER_DECISION.md` and
`FUND_SWEEP_DECISION.md` named — a recovery freezes the still-open
stability-fee claims exact, and "no verdict threshold, no share rule
and no price rule for accrual exists anywhere in the design" — turns
out to be two questions with different owners. The price, seniority
and determinism questions have technical answers the code already
implies, quantified below. Who bears the loss of an unsegregated
spend is an economic decision, and any new power for judges a
philosophical one; those are the author's, presented with numbers
and a recommendation, not decided. What is implemented
(`accrual_verdict.py`) is the rule-agnostic mechanism every candidate
needs, with no default policy anywhere in it.

One framing fact first, because it bounds the urgency: the wired
bridge never accrues, and the engine's ordinary `claim_fee_sink`
distributes cents with the L1 payout outside the emulation. A frozen
accrual today exists only when a direct engine caller accrued days.
This decision is therefore needed *before accrual is wired*, not
behind live money — but wiring accrual first and deciding later would
create claimants under an unstated rule, which is how the invented
47 cents of the recovery slice happened.

## The canonical claim

Mint 100,000 cents, entry 10,000,000 cents per bitcoin, lock
2,000,580 satoshis, a 580-satoshi buffer sized at 58 entry cents,
300 bps annual over a 7-day cycle. Three accrued days freeze 24
cents (20 hedge provider, 4 fund); a whole cycle accrues 57 (46/11).
The claim is cents; the buffer that pre-funded it was satoshis; the
recovery's only coins are the holders' escrow (the wired door refuses
an escrow above par at the attested price), at most one
hedge-provider output, and a network fee already gone.

## The price is technical: the waterfall already answered it

The presigned waterfall (`cet_terms.cet_split_sats`) pays the buffer
in satoshis, subordinated to the holder, however the price moved:
holder first at `floor(M/P1)`, the buffer only out of the room left,
a fifth of the paid buffer to the fund. Measured on the canonical
vault, three days frozen:

| Recovery price | Waterfall room, whole buffer | Entry price / buffer fraction | Recovery-price cents-par |
|---|---:|---:|---:|
| 2× entry | 580 | 240 (200/40) | 120 |
| entry | 580 | 240 | 240 |
| ½ entry | 368 | 240 | 480 |
| ¼ entry | 0 | 240 | 960 |

A cents-par price pays a recovery claimant **better in a crash than
settling presigned ever pays**: at half price three days want 480
satoshis against 368 of room for the whole cycle, a whole cycle's 57
cents want 1,140 — twice the buffer that ever existed — and at
quarter price 960 against a waterfall that pays the buffer nothing
because the holders are short 1,999,632 satoshis. That is also an
incentive, not only an inconsistency: a coalition that can produce a
non-presigned spend gains by producing it when bitcoin is cheap, and
the gain comes out of whoever the source rule names. A release-time
price is worse in a different way: the same claim is 480 satoshis at
a half-price attestation and 120 at a double-price one, so whoever
chooses the day chooses the amount — a free timing option for the
claimant who waits, or for the payer who forces. The entry price and
the buffer's own fraction agree to the satoshi canonically (200/40;
in general they differ only by the lock's ceiling satoshis, measured
at most 1 satoshi on the odd terms tested), never exceed the coins
pre-funded, and leave the claimant bearing exactly the bitcoin price
risk the presigned CET already leaves them. A `waterfall_room` cap on
top states "never better than presigned" as a bound: the crash's 480
trims to 368 (307/61 pro-rata), and a quarter-price claim to zero.

Seniority is likewise already in the design. Holders short 100,000
satoshis beside a 100,100 hedge-provider coin: a holder-senior rule
reserves the 100,000 and pays accrual 100 (83/17 pro-rata); a
non-senior one pays the whole 240 ahead of short holders, reversing
the waterfall's order at the exact moment it matters. And a senior
escrow source can never pay at all in the wired path, because an
escrow above par is refused at booking — there is no "excess" to
skim, only holders' par or their shortfall.

Determinism too: every candidate below is a function of the frozen
record, the terms and named coins. A judge verdict is only needed if
the rule is meant to be case-by-case. The pinned shard judges
consented to theft liability; expanding them to fee verdicts is a new
power, and measurably not free (below). A deterministic rule needs
no signature and no new coalition.

## Who pays is the author's: the candidates in satoshis

Canonical three-day claim, 240 satoshis at the entry price (200 hedge
provider, 40 fund). One design fact cuts across the table: every
guarded-vault spend needs user + hedge provider + at least five
guards (`GUARDED_VAULT.md`), so a non-presigned spend is a coalition
the hedge provider signed, a presigned refund, or theft by that
coalition. The hedge provider consented to the outputs that omitted
their fee; the fund signed nothing, ever. The bridge emulation has
unsigned inputs and cannot prove which case a booked recovery was.

1. **Write-off (claimants bear it).** Hedge provider loses 200,
   fund 40, nobody else moves; the claim closes named instead of
   frozen forever. Simplest, no custody, no new power, and honest
   about the hedge provider's signature. Cost: the fund's unconsented
   fifth is confiscated by rule, hedge providers price recovery risk
   into the fee they demand, and a coalition can erase the fund's
   share vault by vault at 40 satoshis a time — small per vault,
   systematic if recoveries are routine.
2. **The hedge-provider output, holder-senior (BULL2 bears it).**
   The canonical recovery coin is 1,000,368 satoshis booked whole to
   BULL2 as 100,036 cents; 240 is 0.024% of it, and the waterfall
   says the buffer was senior to that leg anyway. If the hedge
   provider still holds BULL2 they net-lose only the fund's 40; if
   they sold, the buyer pays for a fee the books had already frozen
   when the leg was booked whole — retroactive unless the rule is
   stated before BULL2 trades. Pays nothing when the fee or a thief
   took the coin (the canonical no-output recovery), and the coin's
   custody is not defined yet: BULL2's enforceable claim is open in
   the whitepaper, the bridge does not track that output's spends,
   and a reserve of the holders' shortfall in the change is not a
   restoration of short holders.
3. **The holders' escrow pool (all holders bear it).** 240 of a
   1,000,000-satoshi pool is 0.024%, 24 cents of par, shared
   pro-rata by holders of *other* vaults too, since the pool is
   pooled. Always liquid, which is its only virtue: it pays a
   subordinated fee out of the senior leg, deepens a loss the
   socialised pool already records, and rewards a coalition for
   omitting the fee output, because holders refill it.
4. **The insurance reserve (past funds bear it).** One compelled
   vault's fund coin is 116 satoshis, so one canonical recovery
   costs 2.07 vaults' fund contributions (the hedge provider's 200
   alone is 1.72); the fund's own 40 paid from the reserve is
   circular, a fee spent moving the fund's money to the fund. This
   is real insurance and the only candidate that makes the hedge
   provider whole when the coins are gone — which may be worth its
   price for hedge-provider recruitment — but reserve spending is
   not built, the reserve is sized for holder loss, and every
   recovery becomes a claim on it whether honest or manufactured.
5. **The judges' bonds (the tribunal bears it).** Coverage is 1.5×
   exposure, so 240 satoshis is trivial beside a bond — when the
   spend was theft, where the bond already owes the holders'
   shortfall and accrual is a rounding line of that verdict. When
   the spend was an honest recovery, slashing judges for it teaches
   them to refuse recoveries. This candidate is really "theft
   verdicts include the frozen accrual", which needs the tribunal
   redistribution no slice has built, and decides nothing for
   honest spends.

Dust, stated plainly: the fund's share is 40 satoshis against a
212-satoshi presigned CET fee. Any per-vault on-chain release can
spend more in fee than the fund receives; batching or accumulation
is part of any real wiring, whatever rule is chosen, and the
mechanism's fee ceiling is the policy's to state.

## Recommendation, not adoption

Deterministic; entry-price satoshis capped at the waterfall room;
holder-senior; source the hedge-provider output where it exists;
the residual written off by name; no escrow, no reserve, no new judge
power; theft verdicts, when built, may add the frozen accrual to what
bonds owe. It is the only candidate that never pays better than
presigned, never touches the senior leg, never invents a coalition,
and closes every claim whole — paid, partly paid with the unpaid
satoshis named, or written off. Its honest costs: a recovery whose
coin is gone pays the claimants nothing, the fund's fifth dies with
it, and it cannot be wired until the hedge-provider output's custody
is defined. If hedge-provider recruitment matters more than that
purity, candidate 4 is the coherent alternative, priced above at
about two vaults' fund contributions per recovered vault. The
decision the author owns is exactly that trade, plus whether BULL2
buyers may bear a fee frozen before they bought.

## The mechanism implemented

`accrual_verdict.py`, rule-agnostic and default-free: a policy
missing one field — rule id, price rule, source, cap, shortage,
seniority, fee ceiling, price age, authority — is refused rather
than completed. The claim is read from the engine's recovery record
and the pinned terms, id-bound so a hand-edited cent is a different
claim; nothing frozen, a presigned record, or claims past what
accrued refuse whole. `quote_release` re-derives every satoshi
(desired, cap, holder reserve, payouts, unpaid) for any stated
policy; a release price must be one attestation inside the policy's
age bound, future and stale refused. A verdict names its sequence,
genesis, claim, policy whole, coins, payouts, three destinations,
fee and change; the payouts must equal the policy's own arithmetic,
coins conserve to the satoshi, the hedge-provider coin is derived
from the recovery record and never presented, a write-off names no
coins, authority is deterministic (a signature beside it refuses) or
a stated threshold of distinct judge keys signing the whole body.
The book closes a claim and a vault once, nullifies source coins,
refuses gaps and foreign geneses, and a restart replays every entry
through the same checks, so a hand-edited store fails at load.

Adversarial, all refused whole and atomically: double release, a
coin reused on another vault, another recovery's verdict, a payout
one satoshi typed, change off by one, fee past the ceiling, a
sequence gap, the wrong hedge-provider coin or amount, a source that
paid nothing, a missing policy field, an unnamed rule, below-threshold
and stranger and wrong-key signatures, a destination redirected after
signing, two judges sharing one key, future and stale prices, a
200,000-digit fee, 100,000 coins, 100,001 stored entries.

## Speed, measured on shared CPU (load ~0.4-0.5, declared)

One quote 0.294 ms; the waterfall room 0.109 ms; a deterministic
verdict booked 1.039 ms; a one-entry restart re-verified 1.603 ms.
A 2-of-3 judge verdict costs 1,280 ms, and the number is the
repository's pure-Python BIP 340 verifier, not this module — the
same price every signed record here pays, and one more measured
reason a deterministic rule is the recommendation. Hostile: a
prebuilt 200,000-digit fee refuses by bound in 0.252 ms, a
100,001-entry store by length in 0.002 ms, a 100,000-coin list in
0.061 ms, none of it arithmetic on the hostile integer or a walk
past a bound. Nullifiers are sets, so a restart is linear in its
entries, never the square. No unbounded path: 64 coins, 32 judges,
100,000 entries, satoshis bounded by the coins that can exist,
prices u64, cents by the books' amount bound.

## What this is not, exact

- **No rule is chosen and nothing is wired.** Not the system
  sequence, not the exit store, not the engine books, not custody:
  which coins a release spends is the unchosen half, and wiring a
  guessed source would choose it. The book's sequence is its own,
  labelled as such. Until the author decides who bears the spend,
  frozen amounts stay exact, frozen and unreleased, exactly as the
  fund sweep pinned them.
- **The mechanism verifies no chain.** The hedge-provider coin is
  derived from the record; a pool, reserve or bond coin must be
  proved by the caller books to exist, be that source's and have
  been spent as the verdict says. The hedge provider's destination
  is signed, but no book can yet prove it is the hedge provider of
  record's key. A holder-senior reserve keeps the shortfall out of
  the accrual's hands; it does not pay short holders back.
- **Accrual itself is still unwired**, the ordinary fee claim still
  distributes cents with no coin, the unearned-buffer and refund
  shapes are untouched, and the author's rollup/L2 and wrapped-BTC
  decision is untouched. Emulation, rollup-agnostic.

No real money, no mainnet, no deploy, no token. Test keys only.

## Adoption (author's decision, 2026-12-19; implemented 2026-12-24)

The author adopted the recommendation above whole, with one point
stated explicitly: a buyer of the hedge-provider output may inherit
the frozen fee, because under this rule the fee is capped and known
at entry. The adopted rule, fixed in advance and deterministic:
entry-price satoshis capped at the waterfall room; holder-senior,
the holders' shortfall reserved before any accrued satoshi moves;
the source is the hedge-provider output — the debtor's own coin —
where it exists; a shortage is split pro-rata and the unpaid
residue is written off by name as a known loss; the reserve does
not pay (candidate 4 rejected), and neither do the escrow pool or
the judges' bonds; no new judge power. Where the hedge-provider
coin is gone, the same rule closes the claim as a write-off naming
every unpaid satoshi. The verdict layer pays no network fee (the
recovery record already booked its own); any on-chain batch fee
belongs to the wiring that spends real coins, which still does not
exist.

Implemented as `adopted_policy()` / `adopted_policy_for(claim)` in
`accrual_verdict.py` — an explicit policy a caller must name, not a
default: the generic mechanism still refuses any policy missing a
field, exactly as before. Pinned by tests on the canonical vault:
the exact policy dict; the canonical claim pays 200/40 fee-free
with the rest as change; at half price it pays the entry-price 240,
never the cents-par 480 and never past the waterfall room, at every
price tested (¼×–10× entry); holders short 100,000 satoshis are
reserved first, 100 satoshis split 83/17 pro-rata and the other 140
named unpaid; a recovery whose hedge-provider coin is gone closes
only as a write-off naming the whole 240. Speed, measured
2026-12-24 on shared CPU (load ~1.5): one adopted quote 0.114 ms
CPU, one adopted verdict booked 0.315 ms, a one-entry restart
re-verified 0.290 ms — the adopted branch adds no path the generic
mechanism did not already price. Still not wired to the system
sequence, store, engine or custody: which coins a release spends
on a real chain remains the wiring slice, now with its rule
decided instead of guessed.

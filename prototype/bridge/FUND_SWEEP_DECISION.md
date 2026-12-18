# The fund sweep: coins the chain already paid, into the reserve

Decision, 2026-12-18. Half of the residue
`RECOVERY_BUFFER_DECISION.md` named: "the fund's sats-paid claim
from the presigned door, which still has no sweep wiring." The
other half — releasing a recovery's frozen unresolved accrual —
stays named below, with the exact reasons a sweep must not become
a tribunal by accident.

## Measured before, canonical vault

Mint 100,000 cents, entry 10,000,000, lock 2,000,580 satoshis, a
compelled core settlement: the CET paid the fund 116 satoshis as
its own output, the engine booked an 11-cent sats-paid claim, the
BTC reserve stood at zero, the pending SATD fund balance stood at
zero, and no operation in the bridge or the engine could move
either number. The only sweep that existed, `sweep_fund_to_btc`,
burns pending SATD fees at an attested price — a different asset,
and this coin never was pending SATD. Every compelled vault added
one more stranded coin and one more claim no reserve would ever
hold, so the insurance reserve the buffer's fifth exists to fund
was structurally empty on the wired path.

## What a fund coin is, derived and never presented

The exit log already proves the coin. A booked compelled
settlement whose buffer record re-derives from its split and whose
CET paid the fund a positive leg made exactly one fund output:
escrow at output zero, the hedge provider's combined leg when
positive, the fund last (`cet_terms.cet_outputs`, zero legs
omitted). `unswept_fund_coins` derives those coins from the log
alone, in outpoint order. A recovery makes none — its lock was
spent unsegregated and no fund output exists — a legacy entry
with no buffer record makes none, however its inferred cents
read, and a tail that paid the fund nothing makes none. No claim
is invented at any point: the coin is an output a verified
transaction already paid, at the satoshis that output held.

## The sweep, exact

One sequenced record names one to 64 unswept fund coins in
outpoint order and nothing else; satoshis, vaults and the fee are
read from the log and the canonical chain. Each coin must still
carry the fund script, its vault's commitment and its exact
satoshis on the chain that made it (one pass over the chain for
the whole set, never one scan per coin), and the confirmed
transaction — six confirmations, live tip, operator mempool —
must spend exactly those coins, whole and alone, into one reserve
output under its own script, committed to the exact coin set,
unspent and mempool-clear. The difference is the network fee,
under the escrow payout's pinned 1,000-satoshi cap for the same
reason: an uncapped difference is theft to miners in instalments.
Coins are reserve plus fee to the satoshi; the engine credits
`reserve_btc_sats` the output that exists, closes each vault's
sats-paid claim whole (cents were a valuation, the satoshis are
the authority, the fee is named in satoshis), and nullifies the
coin in the vault record, the exit log and every replay. Canonical
pair: 116 + 116 satoshis, a 32-satoshi fee, 200 into the reserve,
22 claim cents closed, the holders' pool untouched to the
satoshi and still paying burns afterwards.

Refused whole, by name, consuming no sequence: a holder's escrow
or a hedge provider's leg named as a fund coin, a stranger, a
coin already swept, a repeat, an unordered or unbounded set, a
foreign input beside the coins, a coin hiding unnamed, a second
output, a foreign script, a subset's commitment, a fee past the
cap (pinned on a vault a hundred times canonical, whose coin can
pay one), a reserve already spent or leaving in the mempool, and
a hand-edited log entry — other satoshis, another vault, the
hedge provider's outpoint, a reserve one satoshi large, a double
sweep, a legacy entry dressed with a sweep. The engine re-judges
everything its books can: one presigned fund leg per vault at the
exact satoshis its buffer record paid, claim open whole, never
swept before, conservation, bounds before arithmetic. No escrow
coin is required unspent: the fund's coins are not the holders',
and a stolen pool must not freeze the reserve that insures it.

Dust, stated plainly: the canonical fund coin is 116 satoshis,
under one 212-satoshi pre-signed CET fee. Alone it cannot pay a
CET-sized fee; batching is the point of the record, larger vaults
make larger coins, and an external fee coin beside a sweep — the
escrow payout's signed-consent path — is not wired here. The cap
is emulation policy, not a fee market, re-derived from weight in
a real deployment, exactly as the payout cap already says.

## Speed, measured on shared CPU (load ~1-6, declared)

Engine sweep about 0.4-0.7 ms including its atomic copy; replay of
a settlement plus its sweep under 0.4 ms, the same order as the
settlement alone — load noise dominates the difference, so the
claim is only that the record costs nothing measurable beside the
chain validation every record already pays. A prebuilt
200,000-digit coin and a prebuilt 100,000-coin list refuse by
bound in about 1-2 ms and under 1 ms respectively, none of it
arithmetic on the hostile integer or a walk of the list past its
length; a 64-coin reserve commitment about 0.3-0.4 ms. No new
unbounded path: 64 coins, bounded outpoints, satoshis bounded by
the coins that can exist, one chain pass for the set.

## What this is not, exact

- **Unresolved accrual is still unresolved, and this slice says
  why it is not a sweep.** A frozen claim is cents (canonical:
  20 hedge-provider, 4 fund) with no named coins: the recovery's
  only outputs are the holders' pooled escrow and at most one
  hedge-provider output, so releasing it means taking satoshis
  from holders or from the hedge provider, at a cents-to-satoshis
  price somebody must choose, under an authority this bridge does
  not define — the pinned shard judges consent to births and sign
  theft terms, but no verdict threshold, no share rule and no
  price rule for accrual exists anywhere in the design, and
  custody would need a pooled-escrow spend shape the change
  re-booking deliberately refuses (only issued instructions plus
  committed change book). Inventing that threshold, price and
  share inside a sweep would be an economic and authority
  decision dressed as plumbing. The mechanism it needs, named for
  the slice that decides it: a verdict signed by a defined judge
  threshold over the genesis, vault, exact coins, exact satoshis
  per claimant and the price that turned cents into satoshis,
  verified at booking and replay like the fee consent, spending
  only coins the verdict names, the frozen record closed whole or
  not at all. Until the author or the council record decides who
  may sign that and at what price, the frozen amounts stay exact,
  frozen and unreleased — pinned by test against this sweep.
- **The SATD fee accounts are a different sweep, still unwired.**
  Redeem fees leave SATD in the fund, keeper and oracle accounts
  whose backing stays in the escrow pool; no key signs for them
  here, and consolidating presigned fund coins does not touch
  them. Spending the reserve — an insurance payout — is likewise
  not built: a reserve coin spent elsewhere simply never books,
  and these books would not notice, the same custody boundary
  every leg here states.
- **Custody stays the guard threshold.** Tag scripts, unsigned
  inputs: this books a confirmed consolidation that is exact, it
  cannot make guards sign one, which coins batch together is
  their choice, and a fund coin spent to anywhere else leaves its
  claim open and its coin unswept in these books until a tribunal
  path exists. The engine still verifies no chain; a direct
  attested caller can present any outpoint for a vault's exact
  fund leg, once — internal consistency, not provenance.

No real money, no mainnet, no deploy, no token. Test keys only.

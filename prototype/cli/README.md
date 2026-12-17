# SATD Phase 1 CLI and local ledger (PHASE1_PLAN.md WP4 + WP6)

Python, standard library only. `satd.py` drives one vault through the
spec section 2 state machine; `ledger.py` is the local rollup stub of
spec section 9. The ledger is accounting only: it never holds BTC,
never broadcasts, and mints no token.

Signet only. No mainnet, no token, no real funds.

## Commands

```
python3 satd.py --ledger satd-ledger.json propose \
    --user-pubkey <33-byte compressed hex> \
    --hp-pubkey <33-byte compressed hex> \
    --oracle-pubkey <32-byte x-only hex> \
    [--mint-cents 1000000] [--p0-cents 9000000]
python3 satd.py fund <vault_id> --user-txid <txid> --hp-txid <txid> \
    [--mode signet|offline-fixture]
python3 satd.py activate <vault_id>
python3 satd.py accrue-stability-fee <vault_id> --days N
python3 satd.py settle <vault_id> --attestation att.json \
    --oracle-pubkey <hex> [--cet-txid <txid>]
python3 satd.py roll <vault_id> --attestation att.json \
    --oracle-pubkey <hex> [--hp-available-topup-sats N] \
    [--new-user-txid <txid> --new-hp-txid <txid> --mode ...]
python3 satd.py redeem <vault_id> --attestation att.json \
    --oracle-pubkey <hex>
python3 satd.py seed-fund --sats N [--note "..."]
python3 satd.py gap-default <vault_id> --attestation att.json \
    --oracle-pubkey <hex>
python3 satd.py cancel <vault_id> [--refund-txid <txid>] \
    [--refund-evidence evidence.json] [--reason "..."]
python3 satd.py status [vault_id]
python3 satd.py --signet-source public-api broadcast \
    --raw-hex <signed raw tx hex> --expect-txid <verified txid>
python3 satd.py --signet-source public-api signet-balance \
    [--require-sats N] <tb1... address> [<tb1... address> ...]
python3 satd.py --signet-source public-api signet-tip
python3 satd.py --signet-source public-api signet-tx \
    [--require-confirmations N] \
    [--expect-payment FROM:TO:MIN_SATS] <txid> [<txid> ...]
```

`broadcast` is the one network-writing command (WP5): it submits
an already-signed raw Signet transaction through the explicit
`--signet-source` (`node`: `bitcoin-cli sendrawtransaction`;
`public-api`: `POST /tx` on the pinned public Signet API), but
only when the hex parses as a signed non-coinbase transaction
whose computed txid equals `--expect-txid` -- the txid the Rust
gates verified -- so a wrong or unsigned paste refuses before
anything leaves the machine. A tx the source already knows is
reported (`already_known: true`), never silently rebroadcast;
the source's answer must name the same txid, and a transport
failure after submission is an uncertain outcome to check by
txid, not a clean failure to retry. It loads and mutates no
ledger; `fund`/`settle` still book only from read-back evidence.

`signet-balance` is the WP5 readiness read (RUNBOOK section 5
step 1): each address's chain/mempool balance and UTXO list from
the pinned public Signet API, cross-checked (the UTXOs must sum
exactly to the reported balance; the answer must name the
requested address), with `confirmed_utxo_sats` -- confirmed and
not mempool-spent -- as the spendable figure. Addresses are
checksum-verified Signet segwit (`tb1q`/`tb1p`) before any
request; mainnet/regtest refuse. Every address is validated
and duplicates refuse before any request -- the same wallet
named twice must not pass readiness for the wallet never
read. `--require-sats N` prints every
balance, then refuses unless each address holds at least N
confirmed sats (collateral plus funding fee per side). Public
API only, chosen explicitly: the local node cannot sync, so a
node balance would be a stale zero. No ledger is loaded.

`signet-tip` is the WP5 chain-clock read (RUNBOOK section 5
step 2): `{height, hash, block_timestamp, mediantime, now}`
from the pinned public API, the pair the refund locktime is
derived from. Tip height, tip hash, and that hash's block must
agree (same height, fresh not-future timestamp), and the
height is re-read last so a block arriving mid-read refuses
for a rerun. Public API only, chosen explicitly: a locktime
derived from the local node's block-0 height is already past
on the real chain, so the joint refund would be spendable as
soon as funding confirms. No ledger is loaded.

`signet-tx` is the WP5 confirmation read (RUNBOOK section 5
steps 1, 3, 4): each txid's state from the pinned public API
-- `known` / `confirmed` / `confirmations` (derived from
block height against the tip), block height/hash/time
cross-checked against that block's own record, fee and vsize
so a stuck mempool tx shows its fee rate. The three states
stay distinct: confirmed, mempool at 0 confirmations, and
not known to the API at all (never broadcast, dropped, or a
wrong txid), which must never read as a wait. Every txid is
validated and duplicates refuse before any request -- one
funding txid named twice must not pass the funding-pair
wait for the side never checked.
`--require-confirmations N` prints every status, then
refuses unless each tx is known with at least N
confirmations. `--expect-payment FROM:TO:MIN_SATS` (one txid
only) additionally verifies the WP1 test payment itself:
every input spends FROM, every output pays TO or returns
FROM change, TO receives at least MIN_SATS, and inputs minus
outputs reproduces the reported fee -- confirmation alone
proves some tx confirmed (a coinbase paying a stranger
satisfies it), and the test payment has no ledger booking
behind it. Public API only, chosen explicitly: on the
unsynced local node a confirmed tx would read as unknown.
No ledger is loaded.

States are exactly the spec section 2 machine
(`PROPOSED -> FUNDED -> ACTIVE -> SETTLING -> SETTLED`, with
`ROLLING -> SETTLED` plus a new vault on a roll, and `CANCELLED` /
`DEFAULTED` as the other terminals). Any other transition is
rejected and leaves the ledger unchanged. Every transition is logged
in the ledger JSON with the vault id, the attestation that caused it
(when one did), and the transaction ids known at that point.

## What the numbers are

- Collateral per side `floor(M_cents / P0_cents * 1e8)` satoshis
  (spec section 3): 11,111,111 sats for the canonical $10,000 at
  $90,000.
- Settlement pays the nearest 0.5% CET step (spec section 4.3), with
  the same integer math as `prototype/satd-vault/src/cet.rs`
  (round-half-up user share, HP takes the remainder, so
  user + HP == total always). The five section 8 rows reproduce
  exactly in the tests.
- `activate` mints M minus the 0.10% mint fee; `redeem` charges the
  0.10% redeem fee; 50% of each goes to the insurance fund, as does
  20% of the stability fee (300 bps annual, accrued via
  `accrue-stability-fee` for whole days already elapsed
  since activation, period recorded on the entry). The fund balance is fee-income
  accounting in USD cents; converting it to BTC through the redeem
  path (spec section 7) is not modelled in Phase 1.
- Exits are trigger-gated (spec section 6.1): `settle` needs a
  `maturity` attestation at or after `maturity_at`, `roll` needs
  the ±30% trigger or maturity, `redeem` is the user's anytime
  exit on a `settlement` attestation, and a `roll_check` or
  `default` attestation settles nothing. A WP5 manual settle/roll
  at a smaller move must be labelled `--manual`; the trigger
  (`maturity` / `roll_trigger` / `user_redeem` / `manual`) is
  recorded with every settlement.
- `roll` settles at the attested P1, opens the new vault at
  `P0_new = P1`, and records the HP top-up or withdrawal in satoshis
  (+30% example: HP withdraws 5,127,993 sats net of the 212-sat CET fee; -30%: HP tops up
  9,524,021 sats including that fee). If the HP cannot top up, the roll fails closed:
  the vault settles, no new vault opens, and the user's SATD is
  marked redeemable immediately (spec section 6.2). No roll fee is
  charged, and the zero is recorded explicitly: whether a roll
  charges the mint and/or redeem fee is open question 11.7, priced in
  whitepaper section 6.5 but not decided.
- `gap-default` (WP6) is the failure path: a `default` attestation
  below the DLC floor (its price domain is disjoint from settlement's,
  spec section 5.3) moves the vault to `DEFAULTED`; the floor payout
  gives the user the vault total minus the agreed CET fee and the
  HP 0, the shortfall (owed minus that payout, in satoshis at the
  attested price) is paid from
  the BTC insurance fund first, and any remainder is recorded as
  `haircut_bps` (rounded up, exact satoshis alongside) in `status`.
  `seed-fund` credits that fund balance explicitly, with a note, so a
  demo seed can never pass as fee income. Per $10,000 vault at $90,000
  with the fund at its 10.5% target (1,166,667 sats), gaps to $42,750 /
  $40,000 / $30,000 leave haircuts of 2 / 645 / 2,984 bps — the
  `simulate.py` $10,000,000-supply rows scaled by 1/1000.

## Funding modes — read this before trusting a run

- `--mode signet` (default): confirmations and the funding output
  are read back from the chain, and each funding output is
  re-read as still unspent (mempool spends included). The source
  is the operator's explicit `--signet-source` (global flag,
  before the subcommand): `node` (default) reads the local
  Signet node with `bitcoin-cli getrawtransaction`/`gettxout`
  (the transaction must be in a wallet or the node needs
  txindex, and confirmations need a synced node); `public-api`
  reads the pinned public Signet APIs
  (`https://blockstream.info/signet/api`, then
  `https://mempool.space/signet/api` only when the first is
  transport-unreachable — a definite HTTP answer refuses in
  place: `/tx/<txid>`, `/blocks/tip/height`,
  `/tx/<txid>/outspend/<vout>`) for a
  machine whose node cannot sync — premise check 2026-12-14:
  the local node sits at block 0, so a real confirmed Signet tx
  was invisible to `fund`, and WP5 would have stayed unbookable
  even after faucet coins arrive. The public API is a
  third-party service, acceptable for the Phase 1 prototype
  only; redirects are refused, the answer must name the
  requested txid, and every evidence gate below applies
  identically either way. The source is never silently
  substituted. Both funding transactions need at least 1 confirmation
  before `activate`, and each must contain exactly one output
  paying the collateral to the vault's bound funding address
  (below), still unspent at funding and again at activation. A
  confirmed transaction paying anywhere else — including a wallet
  one party controls alone — is refused, and so is a lock a CET, a
  refund, or a conflicting spend already took: minting against a
  spent output would issue SATD backed by nothing.
- `--mode offline-fixture`: no chain is involved at all. Transaction
  ids must start with `fixture-`, and the ledger records the mode, so
  a fixture run can never be mistaken for a Signet run. It exists so
  the lifecycle can be exercised before faucet coins arrive; it
  proves the state machine and the math, nothing on-chain. The
  on-chain proof is WP5 and still needs faucet coins.

## Funding binding and txid uniqueness (2026-12-12 premise check)

`propose` validates both party keys as real curve points, rejects
identical user/HP keys (a 2-of-2 with one key is a 1-of-1), and
derives the vault's Signet P2TR funding address in pure Python
(`vault_address.py`: BIP 327 MuSig2 KeyAgg with the second-key rule,
BIP 341 TapTweak, BIP 350 bech32m — pinned byte-for-byte against the
Rust `satd-vault` for the secret-1/2 test keys, aggregate
`023b46d262...`, address `tb1p405nwnn...`). The address is recorded on
the vault and re-derived at `fund` time, so a tampered record cannot
redirect the lock. One txid backs exactly one role in exactly one
vault: the same transaction cannot fund both sides, fund a second
vault, or reappear as a CET txid, and a roll's successor funding is
pre-validated before the old vault settles. `status` flags
`duplicate_txids` and `unbound_vaults` in pre-guard or hand-edited
state. Before these guards, one fixture txid booked for both sides
of two vaults minted 999,000 cents of SATD twice against no lock.

The funding-model divergence recorded here earlier is resolved
(2026-12-12): the Rust builder spends both C outputs in one
two-input CET (`cet_tx_two_inputs`), matching spec section 3.

## CET-evidence binding (2026-12-12 premise check)

Funding was bound, settlement was not: a Signet-funded vault
settled against any well-formed `--cet-txid`, or none, so the
ledger could charge the redeem fee, draw the insurance fund, or
open a roll successor against a CET that does not exist or pays
anyone any split. Now the recorded funding mode decides, never a
caller flag. A Signet vault settles/redeems/rolls/gap-defaults
only against CET evidence read back from the chain (`--cet-txid`
required): >= 1 confirmation, inputs exactly the two funding
outpoints, user paid exactly the CET payout at the user payout
address (derived from the recorded user key, printed by
`propose`, cross-pinned against `tx.rs`), HP paid at most its
share at the HP payout address with the difference recorded as
`fee_sats` (a missing HP output is accepted only at the floor,
where the HP share is 0). A fixture vault accepts only
`fixture-` CET ids, so a fixture run can never record a
Signet-looking settlement. `status` flags
`settled_without_cet_evidence_vaults` in pre-guard or hand-edited
state. The evidence fee must equal the agreed exit fee recorded at
propose time (`cet_fee_sats`, default 212; joint refund
`refund_fee_per_side_sats`, default 106 — `--cet-fee-sats` /
`--refund-fee-per-side-sats` on `propose`): before this gate
(2026-12-13) only a non-negative implied fee was required, so a
spend paying the user 331 sats and burning 22,221,891 as "miner
fee", and a zero-fee spend, both settled clean. Roll successors
inherit the agreed fees. The defaults are also floors (premise
check 2026-12-14): a merely nonzero fee is as dead as a zero
fee, so `propose` refuses a CET fee under 212 sats or a refund
fee under 106 sats per side — the 212 vB signed exits at the
1 sat/vB minimum relay fee — and a hand-edited below-floor
record is flagged in `status`, never settled against.

## Funding-record re-derivation (2026-12-13 premise check)

The state field and the funding record were trusted as recorded:
editing a PROPOSED vault to FUNDED minted against no lock, and
downgrading a Signet-funded vault's mode to offline-fixture
redeemed it with no CET evidence. The mode decides the
CET-evidence and verification-clock gates, so it is now
re-derived, never declared: a vault past PROPOSED must carry
exactly the funding record its single PROPOSED -> FUNDED event
booked (mode, both txids, bound address, outputs paying exactly
the collateral to the derived funding address, no txid booked
elsewhere) before activation, fee accrual, settlement, roll, or
a fund draw. `status` flags `funding_mismatch_vaults`. Honest
limit: rewriting the record and the event together still passes;
that is what the node evidence at fund time is for.

## Activation-record re-derivation (2026-12-13 premise check)

Activation was trusted as recorded: editing a FUNDED vault to
ACTIVE — nothing minted, no mint fee, no FUNDED -> ACTIVE event —
redeemed the full CET payout for SATD that was never minted, and
the fee-income fund balance was whatever the record said. A vault
past FUNDED now needs exactly the activation its single FUNDED ->
ACTIVE event booked (minted = mint minus the 0.10% fee, that fee
first in the fee list at its 50% fund share; later entries only
stability fees at their 20% share — periods contiguous in whole
days from activation, each amount exactly the cumulative formula
for its period — and at most one exact redeem
fee, last, on a user-redeem settlement) before fee accrual,
settlement, roll, or a fund draw, and the minted amount and fee
list must still be empty before activation. The fund balance in
cents must equal the sum of the booked fee shares before any
operation charges another fee into it. `status` flags
`activation_mismatch_vaults` and `insurance_fund_cents_mismatch`.
Honest limit: rewriting the record and the event together still
passes.

## Proposal-window gate (2026-12-13 premise check)

The spec section 2 24 h proposal timeout was enforced nowhere:
a vault proposed 30 days in the past funded and activated
today and settled at the maturity trigger the same day —
stale-P0 collateral, no hedge period run, no stability fee —
with `status()` clean. Funding now must confirm within 24 h of
`created_at` and activation land at/after funding and before
maturity, on the mode's clock (wall time for Signet, rehearsal
only for offline-fixture; CLI `fund`/`activate` take `--now`
for fixture rehearsals). An expired proposal is cancelled and
re-proposed at a fresh entry price. Premise check 2026-12-14:
the window was judged at booking, so a Signet lock confirmed
inside the window but booked after it (WP5 co-signs, broadcasts,
waits, then books) refused, leaving a plain PROPOSED cancel to
book CANCELLED over 2C locked on-chain. Signet funding evidence
now carries each funding block's timestamp (`block_time`, read
from the node/public API) and the window judges those, miner
skew up to 2 h allowed; a late booking is labelled
`confirmed-funding`, a block confirmed after the window still
refuses as stale-P0, and the roll successor inherits the rule.
Edited funding block timestamps / activation event timestamps
outside those windows flag
`funding_mismatch_vaults` / `activation_mismatch_vaults`, and
non-integer mint/price/`created_at` terms are refused at
proposal instead of truncating into a self-mismatching record.

## Stability-fee period gate (2026-12-13 premise check)

`accrue_stability_fee` took a bare declared day count with no
clock and no record: a just-activated $10,000 vault accrued
7 days twice and then 36,500 days — a $30,000 fee, $6,007.30
of it booked to the insurance fund — with `status()` clean.
Accrual now charges only whole days already elapsed, periods
run contiguously from the activation event and are recorded
on the fee entry (`days`, `accrued_from`, `accrued_through`),
the amount is the cumulative formula minus what earlier
periods charged (splitting an accrual cannot change the
total), and `now` follows the verification-clock rule (wall
time for Signet, rehearsal only for offline-fixture). A
stability entry with no recorded period — the pre-guard
shape — flags `activation_mismatch_vaults`.

## Settlement-record re-derivation (2026-12-13 premise check)

The settlement record and the BTC insurance-fund balance were
trusted as recorded: editing an ACTIVE vault to SETTLED presented
a completed exit with no attestation, transition, or CET; editing
a redeemed vault's CET split paid the user the whole vault; and
inflating `insurance_fund_sats` paid a gap shortfall from phantom
sats and recorded a near-zero haircut. A terminal vault now needs
the exact event path and attestation its writer booked (signature
re-verified against the pinned oracle key at the event time), the
exact CET or gap-default math, CET evidence bound to the funding
outpoints and payout addresses under the fee waterfall, and — for
a roll — exactly the successor (or fail-closed record) the roll
opened; a claimed `rolled_from` lineage must be the successor that
roll opened, with the same parties, oracle, and mint at the
attested roll price. Before settlement the settlement record and
redeemable flag must still be empty. The BTC fund balance must
equal the recorded seeds minus the recorded gap-default draws,
with every haircut record matching its vault's draw, before
another seed is credited or draw is paid. `status` flags
`settlement_mismatch_vaults` and `insurance_fund_sats_mismatch`.
Honest limit: rewriting the record, events, attestation, and
evidence together with a valid oracle signature still passes; that
is what the node evidence at settlement time is for.

## Roll successor dry-run (2026-12-13 premise check)

A roll's successor funding was pre-validated only for txid reuse
and output address/amount. Reproduced: zero confirmations, an
unknown mode, a fixture txid without the prefix, a missing or
extra `new_funding` key, and a bad vout each failed inside
`fund()` after the old vault had settled — successor PROPOSED,
SATD neither rolled nor marked redeemable; a non-integer
`hp_available_topup_sats` was compared only after the
transitions, and a successor id collision failed in `propose()`
the same way. `roll` now dry-runs the real
propose/fund/activate on a clone of the ledger before any
transition, so the check cannot drift from the code it guards,
and the successor funding mode must match the old vault's: a
Signet vault never rolls into an offline-fixture successor
minted against no lock, nor a fixture into a claimed Signet
one. A refusal leaves the old vault ACTIVE. `fund` also refuses
non-string txids and bool/float confirmations instead of
truncating them on store or crashing the comparison.

## Writer-boundary strictness (2026-12-13 premise check)

The evidence and seed writers could book records their own
re-derivation condemned, or crash raw. Reproduced: CET evidence
with bool confirmations (`True == 1`) settled a Signet vault and
stored a record `status()` then flagged as a settlement
mismatch; a bool `vout` matched the vout-1 funding outpoint and
passed even the checker; extra evidence/input/output keys were
silently dropped; non-dict evidence, inputs, or outputs and a
non-string CET txid raised `AttributeError`/`TypeError` instead
of refusing. The insurance-fund seed truncated bool/float sats
to 1, and a non-string note or negative/float `now` booked a
seed its own checker flagged, freezing the fund against every
later seed and draw. Evidence is now exact-shape
(`{confirmations, inputs, outputs}`, exact `{txid, vout}` /
`{address, sats}` entries, strict integer types — the stored
record's checker applies the same strictness to hand-edited
state), and the seed takes only a positive integer satoshi
amount within the money supply, a string note, and a
non-negative integer time. Every refusal is a `LedgerError`
with the state unchanged.

## Cancel / joint-refund booking (2026-12-13 premise check)

`Ledger.cancel` had the joint-refund gate but `satd.py` had no
`cancel` command, so the operator could neither cancel an expired
proposal nor book a funded vault's broadcast joint refund — the
exit existed only as a library call. `cancel` now routes by the
recorded state/mode, never a caller flag: a PROPOSED vault cancels
plainly (a refund claim attached to it is refused); a Signet
FUNDED/ACTIVE vault at/after maturity + 7 days cancels only against
`--refund-txid` evidence read back from the node (a
`--refund-evidence` file is refused, never substituted for the
broadcast transaction); a fixture FUNDED/ACTIVE vault takes
`--refund-evidence evidence.json` (`{confirmations, inputs,
outputs}`, read strictly — duplicate keys refuse). The refund
evidence is required in both modes: a bare `fixture-` refund txid
previously booked both collaterals returned with `status` clean,
because fixture CET evidence is optional colour on an exit the
attestation proves, while a refund has no attestation — the
evidence is the exit proof. A pre-guard evidence-free refund record
now flags `refund_mismatch_vaults`. Update 2026-12-14: the same
booking now exists from ACTIVE — the joint refund is co-signed for
the live vault (dead-oracle exit), but cancel accepted it only from
FUNDED, so a refund confirming after activation stranded the ledger
ACTIVE, audit-clean, with SATD outstanding over a spent lock. An
ACTIVE vault takes the identical unlock/evidence gate (Signet
evidence from the node only), its mint/fee accounting re-derives
after cancellation, and a hand-edited ACTIVE -> CANCELLED without
refund evidence flags `refund_mismatch_vaults`.

## Identity/state gate (2026-12-14 premise check)

The checkers flag a record with no writer state or a non-string
`vault_id`, but operations indexed `vault["state"]` / used
`vault_id` as a dict key before any checker ran: an empty record,
a deleted state, or a `vault_id` edited to a JSON array crashed
`fund`/`activate`/`settle`/`cancel` with `KeyError`/`TypeError`
instead of the `LedgerError` refusal the CLI reports, and cancel
wrote an event naming the edited identity. A record with no known
state now refuses every write cleanly (`status()` keeps flagging
it; no exit is invented over an unknown lock), the shape checker
flags a non-string `vault_id` instead of raising, and cancel
stays the safe exit for an identity-edited record, booking its
event under the addressed dict key while the record stays flagged
unaudited.

## Non-finite JSON number gate (2026-12-14 premise check)

`parse_constant` refuses only the literal `Infinity`/`NaN`
tokens; `1e999` is valid JSON syntax that overflows float to
inf, so the ledger, evidence and public-API parsers loaded it
silently -- a ledger with `insurance_fund_cents: 1e999` made
`status` print the invalid JSON token `Infinity` and `save()`
crash with a raw `ValueError`. Every JSON read now refuses a
non-finite float, matching the oracle's exchange parser. The
node read-back also parses strictly now: duplicate keys refuse
instead of last-wins (a tx answering `confirmations` 0 then 6
read as 6).

## Oversized-integer gate (2026-12-14 premise check)

Plain-text numbers were converted with unbounded
`int()`/`Decimal`: a 5000-digit tip height from the public
API or `--expect-payment` floor crashed `int()` itself past
Python's 4300-digit conversion limit, a node output value of
`"1e999999"` crashed with `decimal.Overflow`, and `"1e5000"`
converted to an int that then crashed printing the status.
Digit counts are now bounded before conversion (tip height
10 digits, payment floor the 16-digit money supply, leading
zeros normalized), and an output value outside 0..money
supply refuses as malformed evidence before any int
conversion.

## CLI record-shape gate (2026-12-14 premise check)

The helpers that read the vault record before the ledger
judges it (`_cet_args`, `_refund_args`, `_funding_unspent`,
`_expected_funding`) assumed writer shapes: `funding` edited
to a string/array crashed settle/cancel with
`AttributeError` (cancel is the safe exit for a bad record),
a Signet funding record missing its txids/outputs crashed
activate with `KeyError`/`TypeError` before any node read,
and a missing/text/past-u64 mint or collateral was carried
into the funding-evidence comparison — a past-u64 mint
derived a per-side lock past the money supply. Non-object
funding now has no mode and the ledger judges it (cancel's
plain exit preserved); malformed Signet outpoints and
expected funding refuse with `LedgerError` before any node
read.

Every command loads the ledger, mutates it, and saves, so two
commands started together (a double-run, cron plus manual,
settle racing cancel) used to both load the same state, both
report success, and the second save silently erased the first
booking. `save()` now holds an advisory `flock` on
`<ledger>.lock` (created 0600, never followed through a
symlink, never unlinked — an empty `.lock` file beside the
ledger is expected) across check-and-replace and refuses when
the file changed since it was loaded; the stale command
reloads and retries instead of overwriting. Without `fcntl`
(non-POSIX) saving refuses rather than writing unlocked.

The ledger and lock files also carry filesystem
aliasing/replacement resistance (parity with the engine and
frost durable stores, reimplemented locally): a hard-linked or
symlinked alias of the ledger would carry a different
`<alias>.lock` and fork the ledger at the atomic-replace
write, so a hard-linked, symlinked, non-regular, or
foreign-owned ledger or lock file refuses on load and on save
(before any lock file is created for an alias name), as does a
group/other-writable non-sticky parent or ancestor directory
or one owned by neither the effective user nor root (sticky
1777 stays allowed; mode 0700 for the ledger directory is the
recommendation). Save re-checks the directory chain, the held
lock inode, and the ledger file before the temp write and
again before the rename, so aliasing appearing mid-save
refuses byte-identically. Honest limits: `flock` is advisory
(cooperating processes only; same-user direct edit and NFS are
not excluded), check-then-use races remain, a sticky directory
still allows squatting denial of service on not-yet-created
names, and a stale copy/hard link left by an atomic-replace
write is an older valid ledger whose restore is
indistinguishable from a backup restore.

## Tests

```
cd prototype/cli
python3 -m unittest discover -s tests -v   # no network; counts live in the root README table
```

Test keys in the tests are the integers 1, 2, 3 as secrets — public,
worthless, and never to be used anywhere else.

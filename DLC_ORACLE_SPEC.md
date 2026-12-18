# DLC / Oracle Interface Specification (SATD)

**Status:** Interface spec, originally v0.1 for Phase 1; large parts are implemented in the Phase 1/Phase 2 prototypes (Signet rehearsal, local emulation), none deployed, none externally audited. Under audit remediation since 2026-12-17 — where this spec and [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) disagree, the remediation record is the newer statement.
**v2/v3 redesign (2026-12-17), normative where it conflicts with the sections below.** The sections below specify the v1 bilateral vault and v2 attestation as built; they remain accurate for that prototype and are **not** sufficient for a token third parties hold. The redesign rules live, with code, in: [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md) (guarded leaf, NUMS key, 603 tailed outcomes, escrow, decrementing-timelock refunds, authenticated entry price, measured weights, integration gaps); `prototype/frost/price_consensus.py` and `attestation_v3.py` (Round 0 consensus, evidence root in the signed bytes, two tiers only — no 4-of-7 key exists in v3, entry-price verification); `prototype/frost/subset_coverage.py` and [prototype/coverage/DECISION.md](prototype/coverage/DECISION.md) (designated subsets do not tolerate offline signers; decided 2026-12-17: guarded CETs lock to the normal 5-of-7 tier only, all 21 subsets x 603 outcomes, 601 distinct transactions, five guard signatures per point -- the stress tier gets no CET grid, superseding section 5.1's grid-per-tier text below for the guarded vault; wiring not done); `prototype/frost/round0_transport.py` (Round 0 and v3 fields over the authenticated channels, no v2 mode, local in-memory emulation only); `prototype/keeper/stress_twap.py` and `threshold_policy.py` (`delta_intra` vs `delta_hoh`, 900 s stress window including maturity, 180 s stress freshness, 600 s roll checks, stress as booking policy, not an L1 lock); `simulate.py::cet_payout_sats` (integer waterfall, pre-funded buffer, tails, conservation) and the engine (escrow obligation, pro-rata loss, single-cycle BULL2, holder forced redemption). One integer rule everywhere: floor payout, exact-distance step selection, midpoint ties to the even step. Price sources fail closed below three agreeing venues. What is not wired between these pieces is listed in [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md); do not read this spec as a closed system.
**Companion docs:** [WHITEPAPER.md](WHITEPAPER.md) (design), [simulate.py](simulate.py) (verified math).
**Language:** American English.

## 0. Purpose and scope

This document pins down the interfaces between the three pieces of SATD so that
each can be built and tested independently:

1. **DLC vault** — Bitcoin L1, Taproot 2-of-2 (user + hedge provider).
2. **Oracle set** — 5-of-7 FROST threshold signatures over a 1-hour TWAP.
3. **Rollup engine** — mint / redeem / roll accounting (rollup target decided
   2026-12-15, DECISIONS.md §1; this spec stays rollup-agnostic on purpose).

The two questions this spec once left open were decided on 2026-12-15
(DECISIONS.md §1-§2): the rollup target, and BULL2 tradable from a Phase 2
deployment. The interfaces below were written to work under either answer;
the 2026-12-17 audits found that tradable BULL2 in fact needs an enforceable
claim this spec does not yet give it (see the remediation record). Where BULL2 appears, it is named as an
accounting entry; a tradable token is a wrapper around the same entry.

All payout numbers in this spec are taken from `simulate.py`, which reproduces
them. No number here is asserted without a simulation run behind it.

---

## 1. Notation and units

| Symbol | Meaning | Unit |
|---|---|---|
| `M` | SATD minted against one vault | USD (1 SATD = $1.00) |
| `P0` | Entry price, oracle TWAP at mint | USD per BTC |
| `P1` | Settlement / roll price, oracle TWAP | USD per BTC |
| `C` | Collateral locked per side, `C = M / P0` | BTC (satoshis on-chain) |
| `T` | Total locked, `T = 2C` | BTC |
| `r` | Price ratio, `r = P1 / P0` | dimensionless |
| `fee_mint`, `fee_redeem` | Mint / redeem fee | 0.10% of `M` each (v0.1) |
| `apy` | Stability fee | 1–8% APY, default 3% (v0.1) |

**Money on-chain is satoshis, always integers.** All BTC amounts in this spec
are computed in satoshis with integer division. There is no dust remainder
that "stays in the vault" or is "swept to the insurance fund": a Bitcoin
transaction conserves exactly, so for every CET step k,
`U_out(k) + H_out(k) + effective_fee(k) == 2 * C_sats`, and any rounding
difference is inside one of those three terms by construction (the hedge
provider's output is the subtraction `T - user - fee`, so it absorbs it).
An earlier dust clause here and in I2 described something physically
impossible in a UTXO and is removed. Which side the rounding favors, and
the observed 1-satoshi difference between a floored collateral
(8,547,008 sats at $117,000) and a regtest CET user output (8,547,009),
are arithmetic-unification items in the 2026-12-17 remediation; the
conservation identity above is not negotiable either way. No floating point on-chain, ever. The
Python simulation uses floats for readability; an implementation must use
integer satoshi arithmetic and reproduce the simulation rows in §8 within
1 satoshi.

**Prices are integers in USD cents** (e.g. $90,000.00 = `9000000` cents).
TWAP values are rounded to the nearest cent.

**Timestamps are Unix seconds (UTC).**

---

## 2. Vault lifecycle (state machine)

A vault moves through exactly these states. There is no other path.

```
PROPOSED -> FUNDED -> ACTIVE -> SETTLING -> SETTLED
                |          |          |
                |          +-> ROLLING -> ACTIVE (new P0, new vault id)
                |          |          |
                +----------+-> CANCELLED (joint refund, maturity + 7d)
                                      +-> DEFAULTED (gap crash, fund pays)
```

| State | Meaning | Exit condition |
|---|---|---|
| `PROPOSED` | Terms agreed (see §3), funding tx not yet confirmed | Funding tx confirms within 24 h of `created_at`, or 24 h timeout -> `CANCELLED` (an expired proposal is re-proposed at a fresh `P0`, never funded; prototype premise check 2026-12-13: the timeout was enforced nowhere, so a vault proposed 30 days in the past funded, activated, and settled at the maturity trigger the same day, stale-`P0` collateral and no hedge period run — `Ledger.fund`/`activate` proposal-window gate, funding/activation event timestamps re-derived) |
| `FUNDED` | Both sides locked `C` BTC in the Taproot address; lock proof submitted to the rollup | Rollup verifies lock proof -> `ACTIVE` |
| `ACTIVE` | Vault live; SATD minted; roll clock running | Maturity (7 days), ±30% roll trigger, or user redeems -> `SETTLING` / `ROLLING`; no attestation by maturity + 7 days -> joint refund -> `CANCELLED` (dead-oracle exit, §4.3) |
| `SETTLING` | Oracle attestation requested for price `P1` | Valid 5-of-7 attestation -> payout CET broadcast -> `SETTLED` |
| `ROLLING` | Settlement done; new vault opens at `P0_new = P1` | New vault `FUNDED` -> `ACTIVE`; old vault -> `SETTLED` |
| `SETTLED` | Payout executed; vault closed | Terminal |
| `CANCELLED` | Funding timed out or one side never locked | Terminal; any partial lock refunded by timeout path. A `FUNDED` or `ACTIVE` vault (both sides locked) cancels only through the joint refund at/after maturity + 7 days, evidence-bound like a CET (both funding outpoints spent, each side back `C` minus its fee share); cancelling it earlier or without refund evidence books a terminal exit while the lock sits untouched (prototype premise check 2026-12-13: `Ledger.cancel` gate + `_refund_mismatches`, flagged as `refund_mismatch_vaults`; the CLI `cancel` command books it — Signet evidence read back from the node only, fixture evidence from file, evidence required in both modes since a refund has no attestation to carry the exit). The `ACTIVE` leg is prototype premise check 2026-12-14: the refund is co-signed for the live vault, but booking existed only from `FUNDED`, so a confirmed dead-oracle refund stranded the ledger `ACTIVE` with SATD outstanding over a spent lock; mint/fee accounting re-derives after an `ACTIVE` cancellation |
| `DEFAULTED` | Gap crash: vault total < `M` at settlement | Insurance fund covers shortfall (§7); remainder is a pro-rata haircut; terminal |

**Invariants (must hold in every state):**

- I1. The vault address can only spend via a CET signed with a valid oracle
  attestation, or via the refund/timeout path after its timelock.
- I2. Strict conservation, in satoshis, for every exit transaction:
  `user_out + hp_out + effective_fee == 2 * C_sats` (a folded dust output
  moves its satoshis into the fee term, it does not vanish). No satoshi
  is swept anywhere the transaction does not pay. The payout never
  creates or destroys BTC.
- I3. The user payout is `M / P1` BTC for any `P1` inside `[0.5 * P0, 2.0 * P0]`.
  Outside the range the vault must already have rolled or defaulted — it must
  never settle a price outside the range.
- I4. A vault in `ACTIVE` has exactly one live roll clock: maturity at
  `created_at + 604800` s (7 days) or the ±30% trigger, whichever comes first.
- I5. The circuit breaker never pauses redemption or settlement; it
  pauses minting only, for 1 hour, under the raised threshold (§5.4).
  Mint may also pause when hedge-provider liquidity is exhausted. (An
  earlier I5 said the opposite of §5.4 and of the keeper/engine code;
  corrected 2026-12-17.) This is a protocol rule, not a liveness
  guarantee against oracle failure, fee congestion, or censorship.

---

## 3. Vault setup — `VaultTerms`

The terms are agreed off-chain, then committed on-chain in the funding
transaction. Both sides sign the terms before either locks funds.

| Field | Type | Value / rule (v0.1) |
|---|---|---|
| `vault_id` | 32-byte hash | `sha256(user_pubkey ‖ hp_pubkey ‖ P0 ‖ M ‖ created_at)` |
| `user_pubkey` | 32-byte x-only Taproot key | User's key |
| `hp_pubkey` | 32-byte x-only Taproot key | Hedge provider's key |
| `M` | uint64 | SATD minted, in USD cents (e.g. $10,000 = `1000000`) |
| `P0` | uint64 | Entry price, USD cents (e.g. $90,000 = `9000000`) |
| `C_sats` | uint64 | `floor(M_cents / P0_cents * 1e8)` satoshis per side |
| `maturity_at` | uint64 Unix s | `created_at + 604800` (7 days) |
| `roll_trigger_bps` | uint16 | `3000` (±30%) |
| `range_low_bps` | uint16 | `5000` (0.5x floor) |
| `range_high_bps` | uint16 | `20000` (2.0x cap) |
| `oracle_set_id` | 32-byte hash | Identifies the 7-oracle set; in Phase 2 it commits to the three tier aggregate keys (normal/stress/fallback, §5.1), in Phase 1 to the single oracle key |
| `refund_locktime` | uint32 | Block height estimating `maturity_at + 7 days` (§4.3 timeout); one height shared by the joint refund and both partial-funding refunds, derived and validated as below |
| `stability_fee_bps_annual` | uint16 | Default `300` (3% APY); 100–800 allowed |
| `mint_fee_bps` | uint16 | `10` (0.10%) |
| `redeem_fee_bps` | uint16 | `10` (0.10%) |

**Setup flow:**

1. User requests a mint of `M` SATD. The rollup matches the cheapest
   available hedge provider (or the user picks one).
2. Both sides fetch `P0` from the oracle TWAP endpoint (§5.2) and sign the
   `VaultTerms`. Neither side may change `P0` after signing.
3. Both sides construct (but do not yet broadcast) their funding
   transactions, so the two funding outpoints are known, then co-sign
   and cross-verify the full exit set against those outpoints: all
   301 CETs (§4.2), the joint timeout refund (§4.3), and one
   partial-funding refund per side (below). Only then does each side
   broadcast its funding transaction, sending `C_sats` to the Taproot
   2-of-2 address derived from `user_pubkey` + `hp_pubkey` (MuSig2
   aggregate key; see §4.1). Funding first and co-signing after would
   strand the lock in the 2-of-2 if the counterparty then refuses.
   Each funding transaction is fixed before co-signing — output 0
   exactly `C_sats` to the vault address, explicit fee, no opt-in RBF offered (full-RBF mempools may still replace; confirmation settles)
   signalling — the counterparty verifies the unsigned transaction
   against the agreed inputs/change/fee, and the finalized
   transaction is verified again before broadcast: any rebuild
   (different inputs, change, or fee) changes the txid, and the
   pre-signed exit set spends the old outpoint, leaving the
   broadcast lock with no unilateral exit. The two funding
   transactions are also checked as a pair, before co-signing
   and again before broadcast: they must spend disjoint wallet
   UTXOs, because two funding transactions spending one UTXO
   each verify in isolation (different change or fee, different
   txids) yet only one can ever confirm, stranding the funded
   side until the refund locktime. (Prototype:
   `side_funding_psbt` / `verify_side_funding_psbt` /
   `verify_final_side_funding_tx` / `verify_funding_psbt_pair` /
   `verify_final_funding_tx_pair` in
   `prototype/satd-vault/src/tx.rs`; the gates prove the agreed
   shape and signatures, not that the inputs exist or are
   unspent.)
4. The rollup verifies both funding transactions are confirmed (1 confirmation
   on Signet for Phase 1; 6 on mainnet later) and mints `M` SATD minus the
   mint fee. State: `ACTIVE`.

**Terms are re-derived, never trusted.** `vault_id`, `C_sats`,
`maturity_at`, the fee/range constants, and the funding and payout
addresses are pure functions of the primitive fields (party and oracle
keys, `M`, `P0`, `created_at`). A party receiving terms — or reading
them back from storage — must recompute every derived field and
refuse any disagreement before funding, co-signing, minting,
settling, rolling, or drawing the insurance fund: an edited
`C_sats` a tenth of the true value otherwise funds and mints the
full `M` against a tenth of the lock, with every downstream check
(funding amount, CET split, refund amount) comparing against the
edited record and passing. Collateral below 661 sats per side is
refused at proposal, since the cap CET's user share (about `C / 2`)
would sit at or below the 330-sat P2TR dust limit and could never
relay; an entry price past `u64::MAX / 2` is refused too, since
its 2.0x cap grid price would overflow u64 cents and the 301-CET
grid could not be built whole (premise check 2026-12-15: the Rust
terms refused that price, but the Python ledger judged only the
u64 encoding, so mint and `P0` both at `u64::MAX` proposed and
audited clean at 1e8 sats per side — a vault no signer could
build). Party keys that are not compressed secp256k1 points are
refused at the same boundary (premise check 2026-12-15: the Rust
terms judged only the shared-x rule, so a non-point or
bad-prefix key constructed and validated clean while the Python
ledger refused it at proposal — again a vault no funding output
or signer could build). (Prototype: `VaultTerms::validate` in
`prototype/satd-vault/src/terms.rs`, enforced by every transaction
builder and verification gate in `tx.rs`; `Ledger._terms_mismatches`
in `prototype/cli/ledger.py`, enforced before
fund/activate/settle/roll/gap-default and flagged in `status` as
`terms_mismatch_vaults`; cancelling a bad record stays allowed.)

**Proposal window:** funding must confirm within 24 h of
`created_at` and activation land at/after funding and before
`maturity_at`, on the clock the funding mode allows — wall time
for a real (Signet) funding, a rehearsal clock only for an
offline fixture. The window judges each funding block's
timestamp (miner skew up to 2 h allowed at both edges), not the
booking: a lock confirmed inside the window but booked after it
is labelled `confirmed-funding` (premise check 2026-12-14:
judging the booking refused an in-window lock and left a plain
PROPOSED cancel booking CANCELLED over 2C locked on-chain),
while a funding block confirmed after the window refuses as
stale-`P0`. Backdating either step would move maturity into the
past and mint against a hedge that never ran. The recorded
funding block timestamps and activation event timestamp must
re-derive inside those windows. Terms are integer
cents/seconds: a float mint truncated on store while collateral
derived from the untruncated value is refused at proposal.

**Unspent funding outputs:** booking a funding, and again minting
at activation, requires each side's funding output proven still
unspent at that moment (prototype: `gettxout` with mempool
inclusion, so a mempool CET/refund already counts as spent). A
confirmed funding transaction alone does not prove the lock is
still there — it reports identically after a CET, a refund, or a
conflicting spend has taken the output — and minting against a
spent lock issues SATD backed by nothing. The stored funding
record carries the unspent proof and the activation event records
the mint-time re-check; editing either away is flagged, never
clean.

**Failure modes at setup:** if only one side funds within 24 h, the funded
side reclaims its lock after `refund_locktime` via its **partial-funding
refund**: a single-input transaction, co-signed at setup (step 3), that
spends only that side's funding output and returns `C_sats` minus its fee
to that side. The joint refund and every CET spend both funding outputs,
so with one side missing neither can ever confirm — without the partial
refund a lone lock would sit in the 2-of-2 forever if the counterparty
disappears. Both partial refunds carry the same `refund_locktime` as the
joint refund, so they never unwind a live vault earlier than the timeout
path already could. That shared height is derived from the current
height and wall-clock time to estimate an unlock at `maturity_at +
7 days` (§4.3), rounded up at the 600-second target interval, and both
signing and pre-funding verification refuse a height that is already
past, estimates to unlock before `maturity_at + 7 days`, or estimates
more than 48 hours past it — an arbitrary nonzero height is not
accepted, because a past height makes the refund (each side back its
`C`, whatever the price did) valid immediately and lets the losing
side unwind instead of settling, while a far-future height locks both
collaterals far past the timeout if the oracle dies. (Prototype:
`VaultTerms::refund_locktime_height` / `validate_refund_locktime` in
`prototype/satd-vault/src/terms.rs` / `tx.rs`, enforced by the refund
sign/verify gates; completion at or after the locktime does not
re-check the window.) The vault goes to `CANCELLED`. No SATD is minted until
both sides are confirmed. (Prototype: `partial_refund_tx` /
`sign_partial_refund_tx` / `verify_signed_partial_refund` /
`complete_signed_partial_refund` in `prototype/satd-vault/src/tx.rs`;
111 vB signed for the canonical vault, rehearsed on regtest.)

---

## 4. DLC vault — on-chain interface

### 4.1 Funding address

- Taproot output with a MuSig2 aggregate key of `user_pubkey` and
  `hp_pubkey`. Key-path spend requires both signatures; script-path spend is
  the CET set (§4.2).
- The aggregate key is computed with standard MuSig2 key aggregation
  (BIP 327). Both parties verify the aggregate key matches the terms before
  funding.

### 4.2 Contract Execution Transactions (CETs)

For each settlement price the oracle might attest, the parties pre-sign a
CET **before funding**. A CET spends **both** funding outputs — the
user's `C_sats` UTXO and the HP's `C_sats` UTXO at the §4.1 address
(§3: each side funds in its own transaction) — as its two inputs, in
that order, and pays:

- `user_payout_sats = floor(M / P1 * 1e8)` to the user's address.
- `hp_payout_sats = T_sats - user_payout_sats` to the HP's address.

**CET fee waterfall (prototype decision, 2026-12-13):** the miner fee
comes out of the HP share first, so on every step where that share can
carry it the user is paid exactly `user_payout_sats`. At the floor step
the HP share is 0; capping the fee there produced a zero-fee CET with a
zero-value HP output that no node relays, locking the user's collateral
until the refund timelock. So an HP remainder at or below the P2TR dust
limit (330 sats) is omitted as an output and folded into the fee, and
any fee beyond the whole HP share comes out of the user's share: the
floor CET pays the user `T_sats - fee` in a single output (169 vB
signed for the canonical vault, vs 212 vB for two-output CETs) and
relays. The ledger's CET-evidence check mirrors the same waterfall, so
a split no pre-signed CET could produce is refused at settlement. The
agreed fee itself must clear the minimum relay fee for the signed
size — 1 sat/vB (Bitcoin Core's default `minrelaytxfee`) over
212 vB for the CET grid and the joint refund (in total), 111 vB
for each partial refund, and the estimated signed size for each
side's funding transaction. A merely nonzero fee is as dead as a
zero fee (premise check 2026-12-14: a 1-sat CET fee passed every
gate), so the prototype refuses a below-floor fee at propose, at
co-signing, at the pre-funding receiving gates, and on
stored-setup decode, never only at completion when funding is
already locked against it. The floor is not a fee quote: a
busier mempool can still delay confirmation. The agreed
fees are terms, recorded per vault at propose time in the ledger
(`cet_fee_sats`, `refund_fee_per_side_sats`; defaults 212 and 106,
the signed 212 vB exits at 1 sat/vB, which are also the floors),
and settlement/refund
evidence must carry exactly the agreed fee (effective, dust fold
included): premise check 2026-12-13, the ledger required only a
non-negative implied fee, so a spend paying the user 331 sats and
burning 22,221,891 as "miner fee" — and a zero-fee spend — both
settled clean. A roll successor inherits the agreed fees.

The payout function is the only logic the CETs encode:

```
user_payout(P1) = M / P1            (BTC)
hp_payout(P1)   = 2C - M / P1       (BTC)
```

**CET granularity (v0.1):** prices are quantized in 0.5% steps of `P0`
across the full range `[0.5 * P0, 2.0 * P0]`. That is 301 CETs per vault
(0.50x, 0.505x, …, 2.00x). The oracle attestation rounds `P1` to the nearest
quantized step. The rounding error is bounded by construction, but the
bound is price-dependent, not a flat 0.25% as v0.1 first stated: the
steps are absolute fractions of `P0` (a fixed $450 at the 0.5% step),
so the relative error is `(step / 2) / (P_q / P0)` — 0.50% at the floor
step, 0.25% at the peg, 0.125% at the cap. The mean absolute error over
a uniformly distributed settlement price is 0.116%. Nearest rounding is
symmetric (zero-mean); floor rounding would be one-sided in the user's
favour and twice as large (up to 1.00% at the floor, paid by the HP),
so nearest rounding is the rule. The sub-satoshi `floor()` in the
payout loses less than 0.000005% on a $10,000 mint — negligible.
Finer granularity (0.1%, 1,501 CETs) is a Phase 2 optimization, not a
correctness requirement; 0.25% steps (601 CETs, worst 0.25% at the
floor) are the cheap way to buy back headroom if Phase 4's 1% depeg
budget is measured at settlement. All bounds are verified by
`simulate.py` (CET quantization section) and `tests/test_simulate.py`
(`TestCETQuantization`).

**Adaptor signatures:** each CET input is signed with an adaptor
signature — one per input, because the BIP-341 sighash commits to
the input index, so the two inputs have different sighashes under
the same aggregate key. Both are encrypted under the same
*outcome adaptor point* for that CET's price step `m`:
`T(m) = R + e(m)*P`, where `P` is the oracle set's aggregate public
key, `R` is the oracle's pre-announced event nonce point for this
vault, and `e(m)` is the BIP-340 challenge
`H("BIP0340/challenge", R_x || P_x || m)` over the outcome message
`m = SHA-256("SATD-DLC-OUTCOME-v1" || vault_id || step || price_bps)`.
The oracle attests by publishing its BIP-340 signature `(R_x, s)`
over `m`; since `s*G = T(m)`, that one scalar adapts both inputs —
and no other step's CET. Encrypting under `P` itself (the first
prototype's scheme, corrected 2026-12-13) would have required
revealing the oracle's long-term secret to settle, unlocking every
CET of every vault on that key; that is not a DLC and must not be
used. The oracle must announce a fresh nonce per vault event and
attest at most one outcome with it: two attestations under one
nonce leak the oracle secret. The receiving side enforces this
before funding a new vault against the setups it already holds
(`verify_presigned_setup_against_existing`): a distinct vault id,
a nonce point no held setup uses, and funding outpoints no held
setup spends — a roll successor copying its predecessor's
announcement, or two vaults claiming one funding output, refuse
while funding can still be withheld. Each input's MuSig2 signing session
needs its own fresh nonce per signer: reusing a secret nonce
across the two input sighashes leaks the signer's key. This is the
standard DLC construction: the oracle never holds funds and cannot
move them; it only unlocks the one CET matching the price it
signed. Implemented in `prototype/satd-vault/src/oracle.rs`
(single-oracle Phase 1 form; threshold FROST attestation is the
Phase 2+ generalization of the same equations).

### 4.3 Settlement flow

1. At maturity, roll trigger, or user redemption, the rollup requests an
   attestation for the current TWAP price `P1` (§5.3).
2. The oracle set publishes a signed attestation. The matching CET (nearest
   0.5% step) becomes spendable.
3. Either party (or the rollup's keeper) broadcasts the CET. The vault pays
   out exactly as §4.2 specifies. State: `SETTLED`.
4. On a roll, the new vault is funded from the settlement outputs in the same
   flow (§6), and the HP withdraws or tops up the difference. The successor's
   terms are agreed at the attestation and booked with that agreed
   `created_at` (`roll --successor-created-at`), never stamped with the later
   booking time: its funding transactions and co-signed exit set are built
   before either funding broadcast, while booking waits for the old CET plus
   both new funding transactions to confirm, so a booking-time stamp would
   give the successor a different `vault_id` (which binds `created_at`) and a
   maturity/refund unlock later than its co-signed refund by the whole
   confirmation wait (premise check 2026-12-14). The agreed time is bounded —
   at/after the attestation's `twap_end` (`P0_new = P1` exists only then), not
   after booking, and its funding confirming inside the 24 h proposal
   window (a late booking over in-window blocks is `confirmed-funding`);
   older terms are re-agreed and the refund re-signed, never booked
   expired. The lineage audit judges the same window by the successor's
   funding blocks, never by booking time alone (premise check
   2026-12-14: it did, so a late roll over in-window successor funding
   settled the old vault, saved the successor, and then refused to fund
   it as a lineage mismatch — SATD neither rolled nor redeemable, the
   successor unfundable, the roll unretryable).

**Timeout:** if no valid attestation arrives within 24 h of maturity, the
fallback in §5.5 applies (4-of-7 after a 48-hour timelock, settlement only).
If still no attestation after 7 days, either party may spend via the refund
path, splitting `T` 50/50 — a last resort that bounds the damage of a dead
oracle set to a fair split, not a theft. The per-side partial-funding
refunds (§3) unlock at the same height and reclaim each side's own `C`
independently, so a side can exit even if the other funding output is
already spent or never existed.

**Completed-exit gate.** Whoever broadcasts an exit — a party, a
keeper, or an operator reloading a stored finalized transaction
after a restart — first verifies the broadcast-ready transaction
itself, with no secrets (`verify_completed_cet`,
`verify_completed_refund`, `verify_completed_partial_refund` in
the Phase 1 prototype): the witness-stripped transaction must
equal the exit rebuilt from the agreed terms, funding outpoints
(in order), prevouts, step/locktime and fees, the fee must be
nonzero, and every witness must be exactly one 64-byte key-path
signature (`SIGHASH_DEFAULT`; a 65th sighash byte refuses)
verifying over its input sighash under the tweaked aggregate key.
A neighbouring step, a one-satoshi move, an earlier locktime, a
final sequence disabling `nLockTime`, or an unsigned, half-signed
or corrupted copy refuses before broadcast or ledger recording.
The gate proves the transaction is the agreed exit with valid
witnesses; that the oracle attested the CET's step remains the
§5.3/outcome verification's job.

---

## 5. Oracle interface

### 5.1 Oracle set

- **7 independent oracles**, different organizations, infrastructure, and
  jurisdictions. Public identities and public keys.
- **Threshold tiers (Phase 2 design, recorded 2026-12-15; reversible
  before Phase 2 deployment).** Three tiers, each its **own FROST group
  key** from a separate DKG over the same 7 oracles: **normal 5-of-7**,
  **stress 6-of-7** (§5.4), **fallback 4-of-7** (§5.5). The vault terms
  pin all three tier public keys via the `oracle_set_id` commitment
  (§3), so a vault's exits are bound to exactly these keys at funding.
  Each tier has its own pre-signed CET grid (3 × 301 CETs per vault;
  setup cost triples, still only one CET touches the chain) and its own
  outcome nonce announcement per vault (§5.3): an outcome nonce is
  never reused across tiers, and one nonce attests at most once ever.
  Fallback-grid CETs carry `nLockTime = maturity_at + 72h` (§5.5), so
  the fallback tier cannot confirm early even if 4 oracles collude.
  **Superseded for the guarded vault (2026-12-17, council decision in
  `prototype/coverage/DECISION.md`):** v3 has no 4-of-7 key at all,
  and a guarded CET is adaptor-locked to the normal 5-of-7 tier only
  -- all 21 signer subsets, all 603 tailed outcomes, 601 distinct
  transactions, exactly five guard adaptor signatures per point. A
  stress CET grid buys no L1 security, because the normal grid exists
  for every funded vault (the enforceability limit below, taken to
  its conclusion); the 6-of-7 stress tier keeps signing price
  evidence as a booking rule and gets no CET grid. The grid-per-tier
  text above remains accurate for the v2 prototype as built. Rust/
  FROST wiring and a regtest rehearsal from a non-designated subset
  are not done; see the remediation record, gap 2.
- **`oracle_set_id` v2 construction (recorded 2026-12-15, from the
  local prototype below).** The id is the SHA-256 of the exact
  preimage `"SATD-ORACLE-SET/v2" || 0x00 || "normal" || 0x00 || 5 ||
  7 || normal_pubkey || "stress" || 0x00 || 6 || 7 || stress_pubkey
  || "fallback" || 0x00 || 4 || 7 || fallback_pubkey`, where each
  threshold and the oracle count are single bytes and each pubkey is
  the 32-byte BIP340 x-only tier group key, tiers in that fixed
  order. The domain tag separates it from every other SATD hash,
  including the Phase 1 id (a bare SHA-256 of the single oracle key,
  unchanged). Swapping two tier keys changes the id, and duplicate
  tier keys are refused — two tiers sharing a key would make the
  tiers indistinguishable. The id commits to the three keys, their
  thresholds, and the set size, not to participant identities,
  verification shares, or CET grids: a verifier still needs the
  actual pinned tier keys from the vault terms, and checks the
  attestation's id against them before verifying the signature.
  Implemented as `tier_oracle_set_id` in
  `prototype/frost/attestation_v2.py`, with tests pinning the exact
  preimage.
- **Why one key per tier.** A FROST aggregate signature verifies under
  one group key and reveals nothing about how many signers produced it:
  with a single aggregate key nobody can prove an attestation met
  5-of-7 rather than 4-of-7, or 6-of-7 rather than 5-of-7, so a
  reported required threshold would be unverifiable and the fallback
  unenforceable. The tier is therefore proven by **which group key
  verifies the signature**, never by a claimed signer count: the v2
  attestation (§5.3) carries no trusted `signer_count` field.
  Rejected alternatives: a single key at t=4 with published partial
  signatures (4 colluding oracles bypass every tier, since the
  aggregate alone unlocks the CET); dropping the normal grid so every
  exit needs 6-of-7 (a liveness regression — two unavailable oracles
  strand every vault).
- **Honest enforceability limit.** The fallback locktime is
  cryptographic; the stress tier is not symmetric. The normal 5-of-7
  grid exists for every funded vault, so 5 colluding oracles could
  still confirm a normal-grid CET on L1 during a circuit breaker. The
  breaker cryptographically cannot raise the L1 threshold of an
  already-funded vault: requiring the stress tier is a booking/policy
  requirement for honest operation, whose hard effects are the mint
  pause and rollup booking rejection plus audit evidence (§5.4).
- **Per-outcome FROST sessions (recorded 2026-12-15, from the local
  prototype below).** FROST binding factors depend on the message, so
  the group nonce `R` differs per message: a threshold outcome
  attestation needs a fresh nonce pair per signer per outcome step,
  and the pre-funding announcement must therefore commit to the
  per-step group nonce `R_m` (or to the per-signer commitment sets
  from which each `R_m` derives), not to a single event nonce as in
  Phase 1. A nonce pair must never sign two outcomes — two partials
  under one pair leak the signer's share, the same burn rule as
  Phase 1 (§5.3) — and §5.3 price-evidence signing must use separate
  fresh nonce pairs, never ones committed for an outcome step.
  Phase 1 rules are unchanged. `prototype/frost/` is the local proof
  of this threshold math and its BIP340 compatibility (aggregate
  signatures verify under the tier group key and their scalar adapts
  a CET like Phase 1). It now also prototypes the DKG this section
  requires (`prototype/frost/dkg.py`, recorded 2026-12-15): each of
  the 7 oracles contributes its own polynomial with Feldman
  commitments and a proof of knowledge of its constant term, shares
  are verified against the sender's commitments, faulty
  contributions abort naming the participant, and no party ever
  holds the group secret; each tier runs a separate DKG.
  `prototype/frost/dkg_transport.py` prototypes the DKG session
  layer over wire bytes: a strict canonical codec binding session
  id, tier, threshold, participant count, and a participant-set
  digest over the participant ids and their transport public keys;
  round 1 proofs of knowledge verified on receipt; round 2 shares
  encrypted to the recipient's transport key (ephemeral ECDH,
  HKDF-SHA256, encrypt-then-MAC -- a custom unaudited composition)
  so the coordinator routes ciphertext it cannot decrypt and
  retains only share hashes; identifiable abort on equivocation or
  an invalid round 1; replayed/misbound junk rejected without
  disturbing the session; deadline expiry naming missing
  participants; and a participant endpoint that validates the
  transcript (including its own published commitment) before
  producing shares. It is still not the production DKG: sender
  authentication is prototyped in `prototype/frost/auth_transport.py`
  over an emulated in-memory relay (below) and now wired into this
  DKG session layer (handshake-derived sender id for every message;
  share bytes delivered sender-to-recipient over peer channels, the
  coordinator recording authenticated submissions by hash only), but
  production needs mTLS/Noise or an audited equivalent with
  provisioned identity keys; complaint adjudication
  (`dkg.ComplaintSession`: public complaint, dealer reveal
  checked against its Feldman commitments, reveal caps, false
  complainants recorded, faulty dealers named) is wired over
  this transport -- broadcasts judged at the coordinator and
  independently at every endpoint, carried sender-to-peer over
  the authenticated channels with a coordinator copy, and
  all-participant verdict-digest agreement before finalization
  (each participant broadcasts a digest binding the session, the
  round 1 commitments set, and the adjudication transcript it
  judged; an endpoint finalizes only when every digest equals
  its own, so selective broadcast delivery blocks everyone
  fail-closed instead of splitting verdicts) -- but agreement
  proves the same transcript view, not private delivery: a valid
  reveal proves the dealer can produce the promised share rather
  than what it sent privately, a participant withholding its
  verdict digest blocks finalization for everyone
  (abort/restart is the griefing bound; no dropout recovery),
  session state is in-memory, and
  production requires an audited FROST
  implementation (RFC 9591 ciphersuite) with its DKG and real
  transport.
- **Signing-session coordination (recorded 2026-12-15, from the
  local prototype).** `prototype/frost/coordinator.py` prototypes
  the session layer between the signing math and a transport: a
  strict canonical wire format (commitment, round-2 request,
  partial, result; each message binds session id, tier, group
  pubkey, and the 32-byte message hash; duplicate keys, unknown
  fields, floats, bad hex, and trailing data fail closed), a
  coordinator state machine for one fixed selected signer set
  (collecting commitments, then partials, then complete, aborted,
  or expired), a domain-separated commitment-list digest computed
  identically by coordinator and participants, and a participant
  endpoint that validates the round-2 request -- binding, digest,
  and its own published commitment -- before signing, so a forged
  request is refused without burning the nonce pair. Policy:
  replayed, misbound, misattributed, or malformed messages are
  rejected without disturbing the session (unauthenticated junk
  must not abort an honest session), while an authenticated
  selected signer equivocating inside the session, or submitting a
  partial that fails verification, aborts it naming the signer
  (identifiable abort); exact duplicates are idempotent; a deadline
  expires the session naming missing signers, and recovery is a
  fresh session with fresh nonce pairs. The coordinator holds only
  public data and partials, never shares or nonce secrets: it is a
  single point for liveness, not safety -- it cannot forge, but it
  can stall or censor a session, which is why participants verify
  the round-2 digest themselves. Honest limit: the coordinator
  itself is coordination over an abstract authenticated transport,
  not a network protocol -- sender authentication is prototyped
  below over an emulated relay, and real network deployment plus
  durable session state remain deployment work, and the code is
  custom and unaudited.
- **Authenticated transport (recorded 2026-12-15, from the local
  prototype).** `prototype/frost/auth_transport.py` builds the
  transport the session layers above assumed, over an emulated
  in-memory pipe (labelled emulation, not sockets/TLS/Noise):
  long-term BIP340 identity keypairs pinned per participant id in a
  roster (coordinator 0, signers 1..7) with a roster digest; a
  four-flight mutual-authentication handshake (hello, response,
  confirm, finished) where each side signs the handshake transcript
  -- binding roster digest, fresh context id, both ids in
  initiator/responder roles, and both ephemeral ECDH keys -- and
  verifies the peer against the pinned roster key for the claimed
  id, so claiming another signer's id or presenting a valid key not
  pinned for that id fails the handshake and there is no
  unauthenticated fallback; directional HKDF-SHA256 channel keys
  bound to the transcript; sequenced encrypt-then-MAC frames
  (verify before decrypt) failing closed on replay, duplication,
  reordering, tampering, truncation, and cross-channel/cross-session
  injection without disturbing the channel; and sender identity
  derived from the handshake (`channel.peer_id`; frames carry no
  sender field), wired into the signing coordinator and the DKG
  session layer by adapters that leave their semantics unchanged
  and proven on a full normal 5-of-7 signing session and a full
  normal 5-of-7 DKG through an adversarial emulated relay
  (drop/duplicate/hold/tamper), including impersonators claiming a
  selected signer or a DKG participant, an authenticated
  non-participant refused DKG channels, and relay replay/tamper of
  partials and DKG frames. In the DKG wiring each participant holds
  a channel to the DKG coordinator (round 1 and share submissions
  in, transcript out) and a channel to each fellow participant,
  and share bytes travel sender-to-recipient over the peer channel
  so the recipient's authenticated sender id is the sender's
  handshake identity, never the wire-claimed sender id or the
  coordinator vouching for a forwarded share. The same channels now
  also carry the section 5.3 price-evidence signing round
  (`AuthenticatedEvidenceCoordinator` /
  `AuthenticatedEvidenceParticipant`): the coordinator and every
  selected signer independently prepare the exact unsigned
  attestation from the same fields and derive the session message
  hash from it, each signer holds only its own share and sends its
  commitment and partial only on its own authenticated channel,
  only selected signers get registered channels (impersonators fail
  the handshake; authenticated non-selected peers are refused
  registration), and the coordinator -- public data and partials
  only -- cannot substitute or forge a partial for a signer who did
  not send it; the assembled attestation is byte-identical to the
  in-process signer's for the same fields and nonce pairs and
  verifies through the unchanged section 5.3 verifier. Honest
  limits: custom
  unaudited composition in pure Python (not constant-time);
  loopback-proven TCP socket framing now carries the signing,
  DKG (complaint/reveal and verdict-digest broadcasts included),
  evidence, and outcome adapters in tests -- an evidence
  commitment frame and an outcome partial frame each additionally
  proven byte-flipped in transit, rejected fail-closed, and
  accepted on honest retransmission -- while production
  connection management (TLS/Noise, provisioning;
  reconnection only as manual primitives -- `reconnect()` of a
  closed connect-created connection, plus the opt-in bounded
  caller-driven `reconnect_with_backoff(...)` retrying it with
  a deterministic capped exponential delay schedule -- fresh
  handshake to the same pinned peer on every attempt (an
  impersonator just fails it each time), nothing resent
  automatically, no background thread, no automatic
  reconnection on send/receive failure,
  pooling only as the opt-in caller-driven `SocketConnectionPool`
  (bounded idle connections per pinned peer, optional idle expiry,
  exclusive checkout; closed/buffered-message/expired connections
  discarded, never pooled; no background thread, and a health-check
  ping on checkout only when the caller opts in with
  `health_check_timeout` -- each idle candidate is then pinged
  before handout and discarded/replaced on failure or on buffering
  an application message, but the peer must be servicing
  `receive_message()`/`ping()` to pong, so a busy-but-alive peer can
  false-positive and lose its healthy idle connection; without the
  opt-in liveness is unproven and a stale connection may fail
  fail-closed on first use for the caller to discard and retry; no
  automatic reconnection or replacement of a checked-out
  connection; borrowers share one
  authenticated session -- sequences, session keys, retained last
  frame, and counters carry over -- so pool only within one
  trust/application context), no session resumption/replay;
  heartbeat only as a manual `ping()`
  primitive -- authenticated ping/pong, the peer must be
  servicing `receive_message()` / `ping()` to pong, no
  automatic/background heartbeat, no liveness guarantee) is
  deployment work, as are
  identity-key provisioning and revocation (rotation
  certificates signed by both keys are adopted by endpoints only
  between sessions and, with the durable roster-state store and
  separately kept monotonic anchor attached, persist before
  taking effect with rollback/fork detection and peer chain
  recovery, every application adapter running on that durable
  endpoint under an enforced in-process one-live-adapter claim
  (released by the adapter's `close()` or by dropping it),
  with the durable store/anchor files owned cross-process
  from open/create until the endpoint/store/anchor is closed
  or dropped or the process exits, so a second process
  opening them fails closed; advisory flock, so cooperating
  processes only, no direct-edit or NFS/multi-host exclusion);
  but a compromised identity key
  is that participant until a rotation is adopted, and
  provisioning, revocation,
  and agreement on the current rotation chain are deployment
  work); both coordinators remain
  single points
  for liveness, not safety, and DKG verdict-digest agreement is
  all-participant, so a withheld digest blocks finalization
  (abort/restart; no dropout recovery).
- **Key rotation:** a new oracle set means a new `oracle_set_id` (new
  tier keys included) and new vaults only. Existing vaults keep the set
  they were created with. Rotation is a material change and requires a
  fresh audit note (whitepaper §12, Phase 5).

### 5.2 Price computation (each oracle, independently)

1. Fetch spot BTC/USD from **four large spot exchanges, labelled sources A–D in these documents** (company names are kept out of the prose; the exact public endpoints and code identifiers are in the oracle prototype, since code has to call something real).
2. Take the median of the available sources. Discard any source more than 1%
   from the median for that round.
3. Compute the **1-hour TWAP**: time-weighted average of the median price,
   sampled at least once per minute (60+ samples). A 1-minute spot spike
   cannot move the TWAP materially. The density is a signing gate, not a
   hope (premise check 2026-12-13: linear interpolation let two endpoint
   samples attest the crash-hour $76,500 and a 25-minute hole attest
   $82,125, both as "1-hour TWAPs" — the service now refuses to sign
   with fewer than 60 distinct samples in the window or any sample gap
   over 120 seconds, one missed minute tolerated). The sample set
   must also be unambiguous (premise check 2026-12-13: density
   counted distinct timestamps, but the trapezoid ran through both
   prices at a repeated timestamp, so one appended row at twice the
   price moved a flat $90,000 hour to $90,750 — more than one 0.5%
   CET step; the sample loader also coerced bool/float timestamps,
   string prices, NaN, and duplicated JSON keys). A repeated
   timestamp, a non-integer timestamp, or a non-finite/non-positive
   price in the signing input is refused, never coerced. The
   exchange payloads themselves are parsed the same way (premise
   check 2026-12-13: plain `json.loads` kept the last of duplicated
   keys and accepted NaN/Infinity, `float()` turned `true` into a
   $1.00 source and `"nan"` into NaN, `int()` truncated float candle
   timestamps, and a repeated candle timestamp kept whichever close
   came last; a NaN source also poisoned the median into attesting
   NaN through the discard fallback). Each source must answer in
   its own BTC/USD shape with a finite positive price and integer
   timestamps, one close per timestamp; anything else is a missing
   source under the 3-of-4 rule, never a coerced price. The public
   attestation/announcement files verify under the same strict
   parsing, so the file a reader inspects is the file that verifies.
   The transport is bound the same way (premise check 2026-12-14:
   the fetcher followed redirects, so a 30x from a venue to another
   host serving a plausible BTC/USD shape attested as that venue —
   reproduced with a redirected Source B fetch accepted at $1.00 —
   and one `read()` under a per-recv socket timeout let a
   slow-drip body hold the producer far past the nominal timeout).
   A venue fetch refuses redirects, requires the final URL to be
   exactly the pinned venue URL with status 200 and a JSON content
   type, and reads in chunks under one total deadline and the
   byte cap; a redirecting, slow, or oversize venue is a missing
   source under the 3-of-4 rule.
4. Round to the nearest USD cent. That is the attested price.

Each oracle publishes its four source prices and its TWAP inputs alongside
its signature, so anyone can recompute and check it.

**Discard corner (measured, not assumed).** The discard rule can empty
the set: when the sample splits 2-2 with the clusters more than
2.0202% apart, measured from the lower cluster (exactly 2% still
attests), the median sits
between the clusters and every source is more than 1% from it, so the
rule discards all four. Defined 2026-12-17, identically in the oracle
and `simulate.py`: fewer than three agreeing venues is **no price**
(fail closed), never the old unfiltered-median fallback. The live case
is two frozen sources in a crash: true price $63,000, two sources stuck
at $90,000 — the old fallback attested $76,500 (21.43% above the true
price); now the round refuses, at a stated liveness cost.
One frozen source is harmless (0.00% drag). Robustness of the rule as
specified (verified by `simulate.py`: `median_price`,
`attested_median`, `source_drag_frac`; 12 tests): one bad source cannot
move the median at all, for any size of push; two have a drag
supremum of 1.0101% up / 0.9901% down, honest sources equal --
`t/(1-t)` and `t/(1+t)` at tolerance `t`, corrected 2026-12-18 from
the round 1.00% this paragraph used to print, which was only the +2%
example (at exactly +2% they sit 0.99% from the moved median). Four
sources present, the bad pair is pushed twice the drag (+2.0202% /
-1.9802%); three present, the push is the drag. The exactly
constructed boundary is refused by the float comparison in both
implementations, unequal bad sources never beat the cap, and past it
the round refuses: two sources pushed -2% are no price, not a lower
one. An honest spread moves the cap and is not measured here. Three
own the median outright, the drag is the full push, and the discard
fires on the honest source instead. With honest sources spread
$89,000 / $90,000 / $91,000, the old rule amplified a small push
(middle source +0.56%, +0.84% attested from two survivors); two
survivors is now no price. Every row of this spec's median table and the
whitepaper's is re-derived against the code by
`prototype/backtest/tests/test_spec_median_table.py`.
See whitepaper §5.7.

### 5.3 Attestation message format

Canonical JSON, keys sorted, no whitespace. The FROST signature covers the
SHA-256 of this exact byte string.

```json
{
  "version": 1,
  "oracle_set_id": "<hex 32 bytes>",
  "vault_id": "<hex 32 bytes>",
  "attestation_type": "settlement | roll_check | maturity | default",
  "price_usd_cents": 9000000,
  "twap_window_seconds": 3600,
  "twap_start": 1796000000,
  "twap_end": 1796003600,
  "sources": ["binance", "coinbase", "kraken", "bitstamp"],
  "signature": "<hex FROST aggregate Schnorr signature>"
}
```

| Field | Rule |
|---|---|
| `version` | `1` for v0.1. Bump on any format change; old versions are rejected. |
| `oracle_set_id` | Must match the vault's terms (§3). |
| `vault_id` | Must match the vault being settled. |
| `attestation_type` | `settlement` (redeem/roll), `roll_check` (hourly trigger check), `maturity` (7-day settlement), `default` (gap crash below the floor; authorizes the §7 fund draw, never a CET). |
| `price_usd_cents` | TWAP price, integer cents, inside `[0.5 * P0, 2.0 * P0]` or the attestation is invalid — except `default`, which must attest a price strictly below `0.5 * P0`. The two price domains are disjoint, so neither type can be replayed as the other. In integer cents the floor is the CET grid's step-0 price, `(P0 + 1) // 2` (round-half-up, §4.2): at an odd-cent P0 the cent `P0 // 2` is strictly below `0.5 * P0` and has no CET, so it belongs to the `default` domain — premise check 2026-12-14, the Phase 1 signer and verifier used `P0 // 2` as the inclusive settlement floor, signing settlement evidence at a price no CET settles while `default` refused the same cent, so neither path could book. |
| `twap_window_seconds` | `3600` for v0.1. |
| `twap_start` / `twap_end` | Must span exactly the window and end no more than 10 minutes before signing. |
| `sources` | At least 3 distinct of the 4 sources must be present, no duplicates; a missing source is logged, not fatal. (Premise check 2026-12-13: one source listed three times passed as "3 of 4", and a declared 60-second or 24-hour `twap_window_seconds` passed because the verifier only matched the span to the declared length — the verifier now requires the 3600-second spec window and distinct sources, and the builder refuses to sign anything else. Premise check 2026-12-14: the Phase 1 service signed a hardcoded source list whatever the TWAP samples came from, including rows with no provenance at all — each sample row must now carry provenance with at least 3 known sources present, and the signed list is the intersection over the window, so a source missing for part of the hour is never signed. Premise check 2026-12-14: provenance was judged by shape, never arithmetic — a live sample row recording every source at $90,000 with `median_usd` $50,000 loaded and would sign a $50,000 TWAP its own evidence contradicts; the loader now re-derives each row: a non-fallback live row's median must equal the median of its recorded kept prices, kept prices cannot spread wider than the 1% discard lets survivors spread, and fallback requires all four sources present with none kept.) |
| `signature` | FROST aggregate signature over the SHA-256 of the message with the `signature` field removed. |

**Verification (rollup + any observer):** recompute the message hash, verify
the aggregate signature against the set's aggregate public key, check the
price is inside the vault range, check the TWAP window is fresh. All four
checks must pass before a CET is broadcast. Freshness — and the §6.1
maturity trigger — are decided against wall time, never a caller-declared
verification time (premise check 2026-12-13: a Signet-funded vault settled
on a 3-day-old attestation replayed with `now=twap_end`, and another
settled fee-free a week before maturity with `now=maturity_at`; the Phase 1
ledger now accepts a rehearsal clock far from wall time only for
offline-fixture vaults and records which clock verified each settlement).
Freshness gates the broadcast, not the booking: once the CET has
confirmed on Signet, the ledger books it against the attestation it was
broadcast under even if the confirmation wait carried booking past the
10-minute bound (premise check 2026-12-14: judging freshness at booking
made the attest → broadcast → wait-for-confirmation → settle sequence
unbookable whenever confirmation took over ~10 minutes, stranding the
ledger while the lock had already paid out). Every other check still
applies, the CET evidence must verify exactly (funding outpoints, split,
agreed fee, ≥ 1 confirmation), and the record is labelled
`confirmed-cet` so the audit distinguishes it from a fresh booking.

**Price attestation vs outcome attestation.** The §5.3 message above is
price *evidence*; by itself it unlocks no CET. What unlocks a CET is the
§4.2 outcome attestation, a second signed object: before funding, the
oracle set announces a fresh event nonce point `R` for the vault
(`{version, vault_id, oracle_pubkey, nonce_point}` in the Phase 1
single-oracle form), the parties adaptor-sign every CET under
`T(m) = R + e(m)*P`, and at settlement the set publishes its BIP-340
signature over the outcome message of the nearest CET step to the §5.3
price. That signature's scalar adapts exactly that step's CET. The two
objects are published together (price evidence + outcome signature) and
both are verified before broadcast: the four §5.3 checks, plus the
outcome checks — vault/key/nonce match the pre-funding announcement, the
step is the nearest grid step of the attested price, the outcome message
recomputes, and `s*G == T(m)`. Implemented in
`prototype/satd-oracle/` (`announce` / `attest-outcome` /
`verify-outcome`, cross-checked byte for byte against
`satd-vault/src/oracle.rs`); the threshold FROST form is the Phase 2+
generalization of the same equations. One hard consequence: an outcome
nonce attests **at most once, ever** — a second outcome under one `R`
leaks the oracle secret. So the §5.4 "conflicting attestations" row can
re-issue §5.3 price evidence, but it can never re-attest an outcome for
CETs already pre-signed under the burned `R`; a conflicting outcome
signature is proof of oracle compromise and routes the vault to the
§5.5 fallback / refund path, not to a fresh attestation. The Phase 1
service enforces this by burning the event state durably (fsynced,
mode 0600) before releasing the signature, and by loading that state
strictly — a hand-edited or duplicate-key state that tries to
un-burn the event refuses instead of attesting. The
load-sign-burn sequence also runs under a per-event advisory lock
(`flock` on `<vault-id>.lock` beside the event state): two
`attest-outcome` processes started together otherwise both load
the announced state and both sign, which is exactly the two
signatures under one nonce that leak the secret (reproduced
2026-12-14, 30/30 concurrent pairs); under the lock the second
process waits, sees the burn, and re-releases the identical
outcome or refuses. The burn record
also stores the released signature (public), re-verified in full on
load, so a crash or evidence-write failure after the burn is
recoverable by re-releasing the identical outcome — never a new
signature, and a substituted recorded signature refuses. (Fail
closed where it matters: a leaked oracle secret is unrecoverable;
a lost evidence file no longer strands the vault on its refund.)

**Attestation v2 (Phase 2 threshold oracle; v1 above is Phase 1 and
unchanged).** V2 adds the signed threshold tier and the signed TWAP
window length the stress rule needs (`DECISIONS.md` §3, §11.6), and
removes the v1 fallback marking. Same canonical JSON and signing rule.

```json
{
  "version": 2,
  "oracle_set_id": "<hex 32 bytes>",
  "vault_id": "<hex 32 bytes>",
  "attestation_type": "settlement | roll_check | maturity | default",
  "threshold_tier": "normal | stress | fallback",
  "price_usd_cents": 9000000,
  "twap_window_seconds": 3600,
  "twap_start": 1796000000,
  "twap_end": 1796003600,
  "sources": ["binance", "coinbase", "kraken", "bitstamp"],
  "signature": "<hex FROST aggregate Schnorr signature>"
}
```

| Field | Rule (v2; v1 rules carry over unless stated) |
|---|---|
| `version` | `2`. A v2 verifier rejects v1 and vice versa; Phase 1 keeps signing v1. |
| `threshold_tier` | `normal` (5-of-7), `stress` (6-of-7), or `fallback` (4-of-7), each its own FROST group key (§5.1). The tier is proven by which pinned tier key verifies `signature`; there is no `signer_count` field and one present is rejected — a claimed count proves nothing under an aggregate signature. |
| `fallback` | Removed. The v1 `"fallback": true` boolean (§5.5) does not exist in v2; `threshold_tier: "fallback"` carries it, and a `fallback` field in v2 is rejected. |
| `twap_window_seconds` | `3600` or `900`. The 900-second stress window is allowed only for `settlement` and `roll_check` (`DECISIONS.md` §3 read literally); `maturity` and `default` stay at 3600. Whether a maturity exit in a stress hour should also shorten is an open note (§11.6), not silently extended. Fallback tier is always 3600 (§5.5). |
| `twap_start` / `twap_end` | Span exactly the declared window; `twap_end` not in the future and no more than 600 seconds before verification. |
| `price_usd_cents` | Positive integer cents (bool is not int); price domains as v1. |
| `sources` | At least 3 distinct known of the 4, no duplicates, no unknown names. |
| schema | Strict: unknown fields rejected, ids 64-hex, `signature` 128-hex. |

**V2 verification** selects the key by tier: recompute the message hash
and verify the aggregate signature under the pinned public key of the
declared `threshold_tier` — a signature verifying under any other tier
key does not meet the attestation's tier. The tier/state policy (breaker
requires stress to book, §5.4; fallback opens only at
`maturity_at + 72h` with no quorum in the first 24h and settles only,
§5.5; stress accepted with or without a breaker so a stronger
attestation never strands a vault) is implemented as a pure module,
`prototype/keeper/threshold_policy.py`, with tests; it does no
signature verification and returns which tier key must verify. The
full wiring is prototyped in `prototype/frost/attestation_v2.py`
(recorded 2026-12-15): the signer derives `oracle_set_id` from the
three tier keys (§5.1 construction), refuses before signing anything
the policy or verifier would refuse — including signing a tier label
with another tier's setup — and the verifier runs the policy, checks
`oracle_set_id` against the pinned tier keys (plus the vault id and
the price domain against `P0` when supplied), then BIP340-verifies
under only the declared tier's pinned key, failing closed with a
named reason on malformed attestations. The in-process signer
over a collected setup remains the local path; the distributed
evidence signer is now wired over the §5.1 authenticated channels
(recorded 2026-12-15): each selected signer holds only its own
share, independently prepares the exact unsigned attestation, and
sends its commitment and partial only on its own
handshake-authenticated channel, only selected signers get
registered channels, and the coordinator cannot substitute or
forge a partial for a signer who did not send it — proven
byte-identical to the in-process signer for the same fields and
nonce pairs, through an adversarial emulated relay and over
loopback TCP sockets (loopback-proven framing only, not a real
network deployment -- no TLS/Noise, reconnection only as
manual primitives (`reconnect()` of a closed connect-created
connection, plus the opt-in bounded caller-driven
`reconnect_with_backoff(...)` retrying it with a deterministic
capped exponential delay schedule; fresh handshake to the same
pinned peer on every attempt, an impersonator just failing it
each time, nothing resent automatically; no background thread,
no automatic reconnection on send/receive failure,
pooling only as the opt-in caller-driven `SocketConnectionPool`
(bounded idle connections per pinned peer, optional idle expiry,
exclusive checkout; closed/buffered-message/expired connections
discarded, never pooled; no background thread, and a health-check ping
on checkout only when the caller opts in with `health_check_timeout` --
each idle candidate is then pinged before handout and
discarded/replaced on failure or on buffering an application message,
but the peer must be servicing `receive_message()`/`ping()` to pong, so
a busy-but-alive peer can false-positive and lose its healthy idle
connection; without the opt-in liveness is unproven and a stale
connection may fail fail-closed on first use for the caller to discard
and retry; no automatic reconnection or replacement of a checked-out
connection; borrowers share one authenticated session
-- sequences, session keys, retained last frame, and counters carry
over -- so pool only within one trust/application context), no session
resumption/replay),
heartbeat only as a
manual `ping()` primitive (authenticated ping/pong, the peer
must be servicing `receive_message()` / `ping()` to pong; no
automatic/background heartbeat, no liveness guarantee),
retransmission only as a manual last-frame
primitive (`resend_last_frame()`; no ACK/NACK protocol, no
automatic retransmission, no multi-frame buffer); custom unaudited
composition; identity provisioning/revocation and agreement on
the current rotation chain are deployment work, rotation
certificates being adopted by endpoints only between sessions
and in memory only; the coordinator is liveness only). It remains
price evidence only (the outcome attestation above remains
separate, with its designated-set liveness tradeoff unchanged),
not wired into Phase 1 signing.

**Outcome attestation v2 (Phase 2 threshold form; recorded
2026-12-15, from the local prototype below).** Each tier announces
its outcome sessions per vault before funding
(`prototype/frost/outcome_v2.py`): because FROST binding factors
commit to the exact commitment list, the per-step group nonce
`R_m` is only derivable pre-funding for a fixed signer set, so the
announcement designates exactly the tier threshold of signers
(normal 5, stress 6, fallback 4 of the 7), commits fresh
hiding+binding nonce pairs for those signers per CET step
`m = 0..300`, and publishes each step's `R_m` and adaptor point
`T(m) = R_m + e*P_tier` together with the `oracle_set_id`, tier,
vault id, and `P0` it binds; the tier's CET grid is adaptor-signed
under the `T(m)` before funding. Honest consequence: price
evidence keeps any-`t`-of-7 flexibility, but only the designated
set can sign that tier's outcome — an unavailable designated signer
strands that tier's grid (another tier's grid or the refund path
remains), and production must choose between this liveness trade,
subset-indexed announcements/CET grids (21 normal, 7 stress, 35
fallback subsets), or another threshold-DLC construction. The v2
outcome message is
`SHA-256("SATD-DLC-OUTCOME-v2" || 0x00 || oracle_set_id || tier ||
0x00 || vault_id || P0_be64 || step_be32 || price_bps_be32)`: the
Phase 1 v1 bytes bind neither tier, oracle set, nor `P0`, so reusing
them would make one message the outcome of all three tier grids and
of any set serving the vault, with tier separation resting only on
the keys differing; Phase 2 grids are new objects, so v2 adds the
bindings and keeps the §4.2 adaptor equations identical
(`e = H("BIP0340/challenge", R_x || P_tier_x || message)`,
`s*G == T(m)`). Grid and nearest-step math are Phase 1's exactly
(round-half-up grid prices, one cent past either grid end has no
CET; premise check 2026-12-15: the shared formula rounds twice —
price to bps, then bps to step — so the effective step boundary
sits up to 0.5 bp of `P0` below the price midpoint between steps,
e.g. at `P0 = $90,000` step 101 already settles from $90,220.50,
not the $90,225 midpoint. Mirrored deliberately so the outcome step
matches the CET the vault/ledger select; removing the bias is a
coordinated Phase 1 + Rust change). Signing requires price evidence that
passes v2 verification for the same tier, vault, and `P0` under the
caller's breaker/maturity/quorum state; `default` evidence has no
CET step and never produces an outcome. Two burns apply: a step's
nonce pairs sign at most once ever (recorded before partials are
produced; a failed aggregation leaves the step burned without a
release), and once an outcome is released for a tier/vault a
different outcome is refused as conflicting (§5.4) while the
identical outcome re-releases byte-identically without re-signing.
Both burns persist durably when the caller opts into the prototype's
per-announcement burn store (`burn_store_path` at announcement,
restore after restart): a checksum-enveloped, mode-0600 file holding
only the announcement fingerprint, the burned steps, and the
released outcome (never nonce pairs or shares), written atomically
and fsynced — the nonce burn before any partial exists, the release
record before the outcome is returned — with the whole
load-check-burn-sign-release sequence under an advisory file lock
and the store re-read under it, so racing signers cannot both
produce partials and a restart re-releases byte-identically without
nonce pairs, refuses conflicting outcomes, and keeps a step burned
without a release burned. Corrupt, truncated, checksum-mismatched,
foreign-announcement, or missing stores fail closed; a recorded
release is re-validated against the announcement on load
(structure, binding, nearest step, announced `R_m`/`T(m)`,
`s*G == T(m)`, and the tier signature when the tier key is known)
and full-verified against freshly verified evidence before any
re-release. Honest limits: the checksum is tamper detection, not
authentication — a writer who recomputes it or restores an older
valid store can roll burns back undetectably from the file alone
(no signed state or external anchor in this emulation; store
directory write access is part of the security boundary, as in
Phase 1) — a crash between the burn and release writes strands
that step burned with no outcome to re-release, and without the
opt-in store burns remain in-memory only, so a deployment must opt
in per announcement. Verification re-verifies the evidence, binds
oracle set/tier/vault/`P0`/designated set, checks the step is the
nearest grid step of the attested price, recomputes the announced
`R_m`/`T(m)` from the step's commitments, BIP340-verifies under
only the tier key, and checks `s*G == T(m)`; a relabelled tier,
wrong step, or tampered `R`/`s` rejects. The fallback outcome
records `cet_locktime = maturity_at + 72h` (§5.5), enforced by the
fallback CET's `nLockTime`, not by the signature; the stress tier
remains a booking/policy rule, not an L1 gate (§5.1). The distributed
form is now wired over the §5.1 authenticated channels (recorded
2026-12-15, `AuthenticatedOutcomeCoordinator` /
`AuthenticatedOutcomeParticipant` in
`prototype/frost/auth_transport.py`): each designated signer holds
only its own share and per-step nonce pairs and publishes only
commitments, the coordinator (public data only, no share or nonce
pair) aggregates the identical announcement, every designated
participant independently verifies the price evidence (tier match,
v2 verification, `default` refused, step derivation) before
burning its step — durably first with its opt-in per-signer burn
store — and partials travel only on handshake-authenticated
channels with sender identity from the handshake, verified on
receipt with identifiable abort; identical re-release,
conflicting-outcome refusal, and burned-step-never-re-signs hold
per participant, and the outcome is byte-identical to the
in-process signer's for the same announcement, evidence, and nonce
pairs. Honest limits: the in-process signer over collected shares
remains the local path; the transport is proven over an
adversarial emulated relay and loopback TCP sockets (loopback
only -- no TLS/Noise, reconnection only as manual primitives
(`reconnect()` of a closed connect-created connection, plus
the opt-in bounded caller-driven `reconnect_with_backoff(...)`
retrying it with a deterministic capped exponential delay
schedule; fresh handshake to the same pinned peer on every
attempt, an impersonator just failing it each time, nothing
resent automatically; no background thread, no automatic
reconnection on send/receive failure,
pooling only as the opt-in caller-driven `SocketConnectionPool`
(bounded idle connections per pinned peer, optional idle expiry,
exclusive checkout; closed/buffered-message/expired connections
discarded, never pooled; no background thread, and a health-check ping
on checkout only when the caller opts in with `health_check_timeout` --
each idle candidate is then pinged before handout and
discarded/replaced on failure or on buffering an application message,
but the peer must be servicing `receive_message()`/`ping()` to pong, so
a busy-but-alive peer can false-positive and lose its healthy idle
connection; without the opt-in liveness is unproven and a stale
connection may fail fail-closed on first use for the caller to discard
and retry; no automatic reconnection or replacement of a checked-out
connection; borrowers share one authenticated session
-- sequences, session keys, retained last frame, and counters carry
over -- so pool only within one trust/application context), no session
resumption/replay),
heartbeat only as a
manual `ping()` primitive (authenticated ping/pong, the peer
must be servicing `receive_message()` / `ping()` to pong; no
automatic/background heartbeat, no liveness guarantee),
retransmission only as a manual last-frame primitive
(`resend_last_frame()`; no
ACK/NACK protocol, no automatic retransmission, no
multi-frame buffer),
custom unaudited composition, identity
provisioning/revocation and agreement on the current rotation
chain are deployment work, rotation certificates being adopted
by endpoints only between sessions and persisted durably with
anchor-guarded rollback detection when the endpoint opts in,
the adapters running on that durable endpoint under an
enforced in-process one-live-adapter claim plus cross-process
ownership of the durable store/anchor files (advisory flock
from open/create until close/drop/process exit), the coordinator
is liveness only); burns are durable only via the
opt-in store above; the signing request carries the policy inputs
each participant verifies evidence against, which a deployment
participant must check against its own authoritative vault state
and wall clock; and it is not wired into Phase 1 signing.

### 5.4 Circuit breaker (automatic, no human in the loop)

| Condition | Action |
|---|---|
| BTC moves >20% in 1 hour (TWAP) | Minting pauses automatically for 1 hour; settlement requires 6-of-7 instead of 5-of-7 |
| Fewer than 5 oracles sign within 24 h of maturity | Fallback (§5.5) after a 48-hour timelock, settlement only |
| Attested price outside the vault range | Attestation rejected; vault does not settle; roll/default flow applies |
| Two conflicting valid attestations for the same vault | Both are rejected; the conflict is published as an incident and a fresh attestation is requested. A set that keeps conflicting is treated as failed and the §5.5 fallback applies |

**Which "20% in 1 hour (TWAP)" means (measured, not assumed).** The
breaker reads a TWAP, not the spot price, and this spec does not pin
which comparison it reads. Two readings, 2x apart (verified by
`simulate.py`: `breaker_twap_move_within_window`,
`breaker_spot_move_needed`, `breaker_fires_within_window`,
`hour_over_hour_twap_move`, `breaker_fires_hour_over_hour`; 8 tests):
(a) within-window — the hour's TWAP against the window-start price;
the TWAP moves half the spot move, so the breaker needs a sustained
spot move beyond ±40% in the hour, and a -30%/h crash never fires it;
(b) hour-over-hour — this hour's TWAP against the previous hour's;
consecutive TWAPs differ by the full hourly move, so the breaker fires
at |m| > 20%, but only at the second hourly check. The "20%" in the
headline is reading (b); under reading (a) the breaker is a ±40%/h
device. Firing changes nothing about the settlement itself — it pauses
minting and raises the threshold; the user still settles at the TWAP.
The Phase 1 oracle service (PHASE1_PLAN.md WP3) must record which
reading it implements in its runbook so the two are never confused in
an incident. The rule itself is unchanged in v0.1. See whitepaper
§5.6.

**Stress-tier booking rule (Phase 2, §5.1/§5.3).** While the breaker is
active, `settlement`, `roll_check`, `maturity`, and `default`
attestations must carry the stress tier (6-of-7 group key) to book on
the rollup; a normal-tier attestation is rejected for booking, and the
fallback tier books only when §5.5 has opened and only for settlement.
Without a breaker, normal or stress both book — stress is stronger and
must never strand a vault. This is a booking/policy requirement, not an
L1 guarantee: the normal grid of an already-funded vault remains
spendable by 5 colluding oracles during a breaker, and the breaker's
hard effects are the mint pause and booking rejection plus audit
evidence (§5.1 enforceability limit). The rule is implemented in
`prototype/keeper/threshold_policy.py`.

### 5.5 Fallback settlement

If fewer than 5 oracles sign within 24 h after maturity:

1. A 48-hour timelock starts (publicly visible on the rollup).
2. After the timelock — at `maturity_at + 72h`, and only if no quorum
   signed within the first 24 h; a quorum in that window means the
   fallback never opens for the vault — a **4-of-7** attestation under
   the fallback tier key (§5.1) is accepted. Settlement only: never to
   mint new vaults, and never `roll_check`, `maturity`, or `default`.
   The fallback attestation attests the plain 1-hour TWAP (3600-second
   window); the 900-second stress window does not apply.
3. In v2 the fallback attestation is marked
   `attestation_type: settlement` with `threshold_tier: "fallback"`
   (§5.3; the v1 `"fallback": true` marking is Phase 1 only), and the
   reason is published.
4. Fallback-grid CETs carry `nLockTime = maturity_at + 72h` (24-hour
   quorum wait + 48-hour timelock), so the fallback tier cannot confirm
   on L1 before the timelock expires even if 4 oracles collude — unlike
   the stress tier, this bound is cryptographic, not policy (§5.1).

### 5.6 TWAP lag and staleness (quantified, whitepaper §5.3)

The 1-hour TWAP (§5.2) lags a genuine fast move, and the lag is a real
loss: the CET pays at the attested TWAP while the BTC the user receives is
worth the true price at settlement. For a linear move across the window the
TWAP is the midpoint, so a drop of fraction `m` costs the user `m / (2 - m)`
of the peg. Verified by `simulate.py` (`twap_of_linear_move`,
`settle_at_attested`, `twap_lag_user_frac`):

| Move in 1 hour | TWAP | User receives | Loss vs peg |
|---|---|---|---|
| -5% | $87,750 | $9,743.59 | 2.56% |
| -10% | $85,500 | $9,473.68 | 5.26% |
| -20% | $81,000 | $8,888.89 | 11.11% |
| -30% | $76,500 | $8,235.29 | 17.65% |
| +30% | $103,500 | $11,304.35 | -13.04% (gain; the HP pays it) |

Delay after the window makes it worse: the CET payout is fixed at the
attested price while the true price keeps moving. After a -30% crash hour
(attested $76,500), a true price of $59,850 at settlement (the §5.3
10-minute freshness bound, at the same -30%/h rate) costs the user 21.76%;
$56,700 costs 25.88%; $44,100 costs 42.35%; $31,500 costs 58.82%. The
fallback path (§5.5) can leave settlement stuck for 72 hours; a further
-30% in that window costs the user 42.35%.

The insurance fund (§7) does **not** cover staleness: at the attested
price the vault total is worth more than the SATD minted, so the fund's
trigger never fires. The user's staleness loss is a separate risk from a
gap crash, and the v0.1 rule stays the 1-hour TWAP — the cost is disclosed,
not hidden. Mitigation candidates are quantified in whitepaper §5.4 and
open question §11.6, for Phase 2.

### 5.7 Roll-trigger lag: the TWAP roll cannot fire before the floor in a fast crash

The early roll (§6.1) is checked hourly against the 1-hour TWAP, not the
spot price, and the TWAP lags the spot by half the move so far. In a
sustained linear move at `m` per hour the TWAP crosses the ±30% trigger
after `2 × 0.30 / |m|` hours — and the spot price at that moment is
always 0.40 × `P0` in a crash (1.60 × `P0` in a pump), whatever the rate,
because the TWAP is the midpoint of the move so far. The DLC floor
(0.50 × `P0`) is hit after `0.50 / |m|` hours, always before the trigger:

| Sustained move | TWAP crosses ±30% | Spot at trigger | Floor (0.50×) hit |
|---|---|---|---|
| -30%/h | 2.00 h | 0.40× ($36,000) | 1.67 h — floor first |
| -50%/h | 1.20 h | 0.40× ($36,000) | 1.00 h — floor first |
| -60%/h | 1.00 h | 0.40× ($36,000) | 0.83 h — floor first |
| -80%/h | 0.75 h | 0.40× ($36,000) | 0.62 h — floor first |
| +30%/h | 2.00 h | 1.60× ($144,000) | cap (2.00×) at 3.33 h — roll first |

The failure mode is speed, not size: a slow crash rolls in time, a fast
one does not. Hour-by-hour roll checks (price linear inside each hour,
compounding across hours; settlement at the TWAP, marked at the true spot):

| Move | Roll fires | TWAP at roll | Spot at roll | User | HP |
|---|---|---|---|---|---|
| -30%/h | Hour 2 | $53,550 (-40.5%) | $44,100 (0.49×, below floor) | $8,235.29 | $1,564.71 (-84.4%) |
| -15%/h | Hour 3 | $60,148 (-33.2%) | $55,271 (0.61×) | $9,189.19 | $3,093.31 (-69.1%) |
| -10%/h | Hour 4 | $62,330 (-30.7%) | $59,049 (0.66×) | $9,473.68 | $3,648.32 (-63.5%) |
| +30%/h | Hour 2 | $134,550 (+49.5%) | $152,100 (1.69×, below cap) | $11,304.35 | $22,495.65 (+125.0%) |

Two consequences. First, the whitepaper §4.4 claim that the vault
"rolls long before the floor is reached" holds only for slow moves; in a
sustained fast crash the roll still fires at the next hourly check, but
settled at the TWAP while the spot is below the floor — the user's loss
is staleness (§5.6), not a fund shortfall, because the CET payout is
fixed by the attested TWAP, which stays inside the DLC range. Second,
this is a second reason the spot-trigger candidate (§11.6 (b)) matters:
it fires when the spot move reaches 18.18%, i.e. after 0.61 h of a
-30%/h crash, before the floor at 1.67 h. That is quantified evidence
for the Phase 2 decision, not the decision itself — the v0.1 rule stays
the 1-hour TWAP.

Verified by `simulate.py` (`roll_twap_crossing_hours`,
`price_at_twap_roll_crossing`, `floor_crossing_hours`,
`cap_crossing_hours`, `floor_before_twap_roll`, `roll_lag_path`) and
covered by 11 tests in `tests/test_simulate.py`.

---

## 6. Rollover interface

### 6.1 Triggers

| Trigger | Check | Action |
|---|---|---|
| Maturity | `now >= maturity_at` | Settle at `P1` = TWAP, open new vault at `P0_new = P1` |
| Early roll | Hourly `roll_check` attestation with `|P / P0 - 1| >= 0.30` | Same as maturity, immediately — but see §5.7: in a sustained fast crash the spot price reaches the DLC floor before the TWAP trigger can fire, so the roll settles at the TWAP with the spot already below the floor |
| User redeem | User burns SATD | Settle at `P1` = TWAP; no new vault |

The trigger is part of the authorization, enforced by the ledger
(premise check 2026-12-13: it was not — a routine hourly `roll_check`
attestation settled a vault fee-free one hour after creation, and a
+1% move rolled it on day zero). The attestation type must match the
exit: `settle` is the maturity exit and needs a `maturity`
attestation at or after `maturity_at` (settling early fee-free would
let either side unwind the hedge at a moment of its choosing and
evade the redeem fee); `roll` needs the ±30% trigger (a `roll_check`
or `settlement` attestation at `|P1/P0 − 1| ≥ 0.30`) or maturity;
`redeem` is the user's anytime exit on a `settlement` attestation;
`default` authorizes only the §7 fund draw. Every settlement records
its trigger (`maturity`, `roll_trigger`, `user_redeem`, or `manual`).
Phase 1 exception, explicit and recorded: a WP5 acceptance settle or
roll at a smaller move must be labelled `manual` (CLI `--manual`) —
a manual settle still needs a `settlement` attestation, a manual roll
takes either type a roll already takes (`roll_check` or `settlement`;
requiring `settlement` stranded the live WP5 roll, which attested
`roll_check`, with its CET confirmed but unbookable, 2026-12-15), and
the label lands in the settlement record so a manual exit can never
pass as a trigger exit after the fact.

### 6.2 Roll execution (atomic where the rollup allows it)

1. Settle the old vault at `P1` (§4.3). User keeps `M / P1` BTC; HP keeps
   the rest.
2. Open the new vault at `P0_new = P1`. Each side locks `M / P1` BTC.
3. The HP's balance difference is settled in the same flow: if the HP is owed
   more than `M / P1` it withdraws the excess; if less, it tops up from its
   own funds. The difference is computed on what the CET actually pays the
   HP, net of the agreed CET fee waterfall (§4.2), never on the gross split:
   at the default 212-sat fee a −30% roll tops up 9,524,021 sats (not the
   gross 9,523,809) and a +30% roll withdraws 5,127,993 sats (premise check
   2026-12-14: on the gross split an HP declaring exactly the recorded need
   still came up one CET fee short of the new lock). A roll fails closed if the HP cannot top up: the vault settles
   and does not reopen, and the user's SATD is redeemable immediately. The
   top-up is uncapped in a sustained downtrend — each -30% leg costs the HP
   60% of the leg notional (US$ 6,000 per US$ 10,000 vault); see the
   quantified roll chain in whitepaper §6.4 and `simulate.py` (`roll_chain`).
   "Cannot top up" includes "will not": a rational HP walks away below a
   BTC log drift of about -34%/yr (whitepaper §7.5, `hp_walkaway_threshold`),
   keeping its US$ 4,000 payout instead of injecting US$ 6,000 — the
   fail-closed roll is the design's answer to that, not the stability fee.
4. The new vault inherits the same `M`, the same fee schedule, and a fresh
   7-day clock. `vault_id` is new; the old vault id is recorded as
   `rolled_from` for audit.

   Whether a roll charges a fee is NOT specified here and is an open
   question (§11.7): the fee schedule is inherited, but no rule says the
   mint fee (0.10%) is charged again on the new vault, or the redeem fee
   on the old one. The three readings — free, mint-only, mint+redeem —
   are priced in whitepaper §6.5 and `simulate.py` (`roll_fee_frac`,
   `thirty_day_cost`, `user_value_after_rolls`, `holding_cost_apy`,
   `fund_income_with_roll_fees`, `roll_onchain_cost_usd`,
   `hp_walkaway_threshold_with_roll_fees`; 15 tests): the §7.4 table
   ($44.66 per 30 days) holds only under the free reading; under
   mint+redeem the 30-day cost is $130.37 and the holder loses 9.89%
   of the peg a year to roll fees alone. Measured L1 rolls (2026-12-17): v1 sequential 632 vB
   ($11.38 at 20 sats/vB, 5.93% of $10,000 a year), guarded v2 339 vB
   in regtest ($6.10, 3.18%, a floor until buffer outputs are wired);
   ~370 vB was a superseded budget estimate and ~275 vB is a
   conjecture. Protocol rolls are fee-free by decision; who pays the
   L1 fee must still be stated in the vault terms.

**Verified example** (from `simulate.py`, whitepaper §6.2): mint $10,000 at
$90,000; BTC $117,000 (+30%) on day 5 triggers a roll; user keeps 0.085470
BTC ($10,000), HP keeps 0.136752 BTC ($16,000), HP withdraws 0.051282 BTC
($6,000) profit; new vault at $117,000 with each side locking 0.085470 BTC.
A second roll at $81,000 (-30.8%) leaves the user at $10,000 and the HP at
$3,846 (-61.5% on that leg, i.e. 2x the -30.8% move).

### 6.3 Auto-roll authorization

At mint, the user may authorize auto-roll (a signed standing instruction to
the rollup contract). Without it, each roll needs a fresh user signature, and
a vault that hits maturity without authorization settles instead of rolling —
the user is paid out and must mint again. Auto-roll never changes `M`, the
fee schedule, or the oracle set.

---

## 7. Insurance fund interface

- **Target:** 10.5% of SATD supply, held in BTC in a separate reserve
  vault — not a DLC vault. A DLC needs a counterparty and the fund has
  none; the fund is plain BTC, spent only on an oracle-attested default
  (adversarial review C2). Its spend condition is the oracle attestation
  of the gap price plus the rollup's proof of the shortfall (§2).
- **Funding:** 50% of mint/redeem fees + 20% of the stability fee, until the
  target is reached. The stability fee charges only for time already
  elapsed: accrual periods run contiguously in whole days from vault
  activation, each period is recorded, and no period may end in the
  future — a declared day count with no elapsed time behind it books
  no fee and no fund income. Fee income accrues in SATD on the rollup and is
  converted to BTC by redeeming that SATD for BTC through the normal
  redeem path (whitepaper §7.2); the BTC is swept into the fund vault.
  Fee income alone is slow: 0.60–1.80% of supply per year, so 5.8–17.5
  years to build the 10.5% target from zero (whitepaper §8.1,
  `fund_annual_income_frac` / `years_to_fund_target` in `simulate.py`).
  The fund must therefore be seeded to its target before the supply cap
  rises above US$ 100,000.
- **Draw:** only on `DEFAULTED` (gap crash, §2). The rollup computes the
  shortfall as `max(0, M - 2 * M * (P1 / P0))` and pays from the fund
  first, in BTC marked at the settlement price P1 — the fund's USD value
  at payout is its BTC times P1, not its entry-price value.
- **Exhaustion:** any remaining shortfall is a pro-rata haircut on redemption,
  recorded as `haircut_bps` on the rollup and applied at redeem time until
  new fees rebuild the fund. In the Phase 1 ledger `haircut_bps` is rounded
  up (so the recorded figure never understates the haircut) and the exact
  remainder in satoshis is recorded alongside it.

**Phase 1 status (WP6, 2026-12-11):** the draw path is implemented on the
local ledger (`prototype/cli/ledger.py::gap_default`, CLI `seed-fund` +
`gap-default`): a `default` attestation below the floor moves the vault
`ACTIVE -> SETTLING -> DEFAULTED`, the fund pays the shortfall in satoshis
first, and the remainder is recorded as `haircut_bps`. On one $10,000 vault
at $90,000 with the fund seeded at its 10.5% target (1,166,667 sats), gaps
to $42,750 / $40,000 / $30,000 pay 1,166,667 sats from the fund and leave
haircuts of 2 / 645 / 2,984 bps (ceil) — the $10,000,000-supply rows below
scaled by 1/1000, cross-checked against `simulate.py` in the tests. The
shortfall is owed minus the floor CET payout (vault total minus the
agreed 212-sat CET fee), so at $42,750 it is 1,169,803 sats and the
remainder 3,136 sats; the bps figures are unchanged. This is
ledger accounting only; no BTC moved.

**Verified numbers** (from `simulate.py`, whitepaper §8): per $10,000 vault
minted at $90,000, the 10.5% BTC fund (11.67 BTC per $10,000,000 supply)
covers a gap crash down to $42,755 (-52.5%); at $42,750 it pays $498,750
against a $500,000 shortfall (0.01% haircut). On a $10,000,000 supply, a
gap to $40,000 leaves a 6.44% haircut after the fund pays, and a gap to
$30,000 leaves a 29.83% haircut. The v0.1 5% figure is corrected here:
a 5% fund held in BTC breaks even only at $43,902 and leaves a 2.63%
haircut at $42,750, 8.89% at $40,000, 31.67% at $30,000 — the old numbers
(0% / 6.11% / 28.33%) treated the fund as constant dollars.

---

## 8. Test vectors (all verified by `simulate.py`)

Run `python3 simulate.py` to reproduce every row. An implementation must
reproduce these in integer satoshi arithmetic within 1 satoshi.

| Case | P0 | P1 | User BTC | HP BTC | HP return |
|---|---|---|---|---|---|
| -10% | $90,000 | $81,000 | 0.123457 | 0.098765 | -20.0% |
| +10% | $90,000 | $99,000 | 0.101010 | 0.121212 | +20.0% |
| -50% (floor) | $90,000 | $45,000 | 0.222222 | 0.000000 | -100.0% |
| +100% (cap) | $90,000 | $180,000 | 0.055556 | 0.166667 | +200.0% |
| +30% (roll trigger) | $90,000 | $117,000 | 0.085470 | 0.136752 | +60.0% |

Roll chain: $90,000 -> $117,000 -> $81,000 leaves the user at $10,000 after
both legs; HP ends at $3,846. Sideways $90,000 -> $99,000 -> $81,000 ->
$90,000 leaves both sides at $10,000. Fees on $10,000 / 30 days: mint $10.00
+ stability (3% APY) $24.66 + redeem $10.00 = **$44.66**.

Gap crash (shortfall = `M * (1 - 2 * P1 / P0)` below the floor):

| P1 | Vault total | Shortfall | % of supply |
|---|---|---|---|
| $45,000 | $10,000 | $0 | 0.00% |
| $42,750 | $9,500 | $500 | 5.00% |
| $40,000 | $8,889 | $1,111 | 11.11% |
| $30,000 | $6,667 | $3,333 | 33.33% |

Oracle staleness (§5.6; mint $10,000 at P0 $90,000, crash hour attests
TWAP $76,500, payout fixed at the attested price):

| True price at settlement | User USD | User loss vs peg |
|---|---|---|
| $63,000 (no further move) | $8,235.29 | 17.65% |
| $59,850 (10-min freshness bound) | $7,823.53 | 21.76% |
| $56,700 (-10% more) | $7,411.76 | 25.88% |
| $44,100 (-30% more; 72h fallback path) | $5,764.71 | 42.35% |
| $31,500 (-50% more) | $4,117.65 | 58.82% |

Pump mirror: attested $103,500, true $117,000 → user $11,304.35 (gain
13.04%), HP $14,695.65. Staleness is not a fund event: `shortfall` at the
attested $76,500 is $0, so the insurance fund never pays for it.

Staleness mitigations (§11.6; same -30% crash hour, $90,000 → $63,000):

| Rule | Attested price | User USD | User loss vs peg |
|---|---|---|---|
| Baseline: 1-hour TWAP | $76,500 | $8,235.29 | 17.65% |
| (a) 15-minute TWAP | $66,375 | $9,491.53 | 5.08% |
| (b) Window-end spot | $63,000 | $10,000.00 | 0.00% |
| (c) Re-attest, crash continues | $53,550 (fresh window) | $8,235.29 | 17.65% |
| (c) Re-attest, price flat | $63,000 (fresh window) | $10,000.00 | 0.00% |
| (c) Re-attest, full recovery | $76,500 (fresh window) | $11,764.71 | -17.65% (gain) |

With the 10-minute freshness delay (true $59,850): baseline 21.76%,
(a) 9.83%, (b) 5.00%, (c) continuing crash 21.76%. (a) fires only when
the 1-hour move exceeds 20% — at exactly -20% the user keeps the baseline
11.11% loss. (b) fires when |spot − TWAP| / TWAP > 10%, i.e. a 1-hour move
beyond 18.18%; a spot distorted by +5% costs the user 4.76%, by +10%
9.09%, and +21.43% is the break-even against the baseline. None of the
three is decided in v0.1; the vectors are the Phase 2 decision's input.

Circuit breaker (§5.4; threshold 20%, strict `>`; honest price $90,000):

| Spot move in 1 hour | Within-window TWAP move | Breaker (a) | Hour-over-hour TWAP move | Breaker (b) |
|---|---|---|---|---|
| -30% | -15% | silent | -30% | fires (hour 2) |
| -40% | -20% | silent | -40% | fires |
| -41% | -20.5% | fires | -41% | fires |
| +30% | +15% | silent | +30% | fires (hour 2) |
| +50% | +25% | fires | +50% | fires |

The within-window reading needs a spot move beyond ±40% in the hour
(`breaker_spot_move_needed` = 2 × threshold). A -30%/h crash never
fires it; the hour-over-hour reading fires at the second hourly check
(TWAP $76,500 → $53,550 = -30.00%).

Median of sources (§5.2; honest price $90,000; 1% discard, strict `>`):

| Bad sources | Push | Attested price | Drag | Discard |
|---|---|---|---|---|
| 1 of 4 | +5% | $90,000 | 0.00% | pushed source discarded |
| 2 of 4 | +2% | $90,900 | +1.00% | nothing discarded |
| 2 of 4 | -2% | no price | — | fail closed (old fallback $89,100) |
| 2 of 4 | +5% | no price | — | fail closed (old fallback $92,250) |
| 3 of 4 | +2% | $91,800 | +2.00% | honest source discarded |
| 3 of 4 | +5% | $94,500 | +5.00% | honest source discarded |

Frozen sources, crash to a true $63,000: one frozen at $90,000 →
attested $63,000 (0.00% drag); two frozen → 2-2 split, discard empties
the set and, since 2026-12-17, there is no price (old fallback $76,500, +21.43%). Honest spread $89,000 /
$90,000 / $91,000, middle source pushed +0.56% → two survivors, no
price (old rule: +0.84% attested).

---

## 9. Rollup engine interface (rollup-agnostic)

The rollup holds accounting only — no BTC. Its contract exposes, at minimum:

| Function | Inputs | Effect |
|---|---|---|
| `propose_vault(terms)` | `VaultTerms` (§3) | Creates a vault in `PROPOSED` |
| `confirm_funding(vault_id, tx_proof)` | Vault id + L1 tx proof | `FUNDED` after both sides confirmed |
| `activate(vault_id)` | Lock proof verified | Mints `M` SATD minus mint fee; `ACTIVE` |
| `request_attestation(vault_id, type)` | Vault id, attestation type | Asks the oracle set for a §5.3 message |
| `settle(vault_id, attestation)` | Vault id + signed attestation | Verifies (§5.3), broadcasts CET, pays out; `SETTLED` |
| `roll(vault_id, attestation)` | Vault id + signed attestation | `settle` + open new vault (§6.2); `ROLLING` -> `ACTIVE` |
| `redeem(amount, vault_id)` | SATD amount, vault id | Burns SATD, settles at TWAP, pays `M / P` BTC minus redeem fee |
| `force_exit(vault_id, proof)` | Vault id + BitVM2/ZK proof of DLC ownership | L1 escape if the sequencer censors; 7-day window |
| `draw_insurance(vault_id, shortfall)` | Vault id, shortfall | Pays from the fund (§7); records any haircut |

**What the rollup must never be able to do:** move vault BTC without a valid
oracle attestation; change `M`, `P0`, fees, or the oracle set of a live vault;
pause redemption or settlement at all (the §5.4 breaker pauses minting only); mint SATD without a
verified L1 lock proof. These are enforced by making the contract immutable
at deployment — no admin key, no upgrade proxy (whitepaper §2, principle 4).

**Phase 2 emulated engine status (2026-12-15).** The accounting above now
exists as an emulation in `prototype/engine/`: SATD balances,
per-vault BULL2 series issued 1:1 against funded vaults and burned with
the vault lifecycle (transfer never moves `hp_of_record` or its
obligations, per DECISIONS.md), mint/redeem/stability fee splitting into
the insurance fund and a fee sink (§7 shares, fund share redirected to
the sink once the fund reaches its 10.5% target), fee-sink
distribution of the stability fee's sink share to the vault's hedge
provider of record (the HP's pay, whitepaper §7.4; claimable in any
vault state, never by BULL2 holders; the mint/redeem sink share has
no recipient specified and stays undistributed protocol balance),
partial and full redeem, presenter-burn close, roll with SATD untouched and the BULL2
series swapped, gap-default haircut (ceil) with fund draws, the §5.4
breaker as an attested input event that pauses minting only, and the
`force_exit` escape emulated: the vault user records a request, the
7-day window runs without freezing the vault (a full redeem or close
during it clears the request as moot; a roll transfers it to the
successor with the same deadline), and execution after the deadline
has exactly the economics of a full redeem of the remaining gross, so
it is a censorship escape, never a fee dodge. A bridge syncs Phase 1
vault records into the engine, user actions (transfers, redeem,
close, fee-sink claim, forced exit) require signed intents with
per-account nonce replay protection, and a durable single-writer store persists the
integrated state -- bridge, ledger, and nonce state in one atomic
envelope -- fail-closed, so a spent intent cannot be replayed after
a restart (a version-1 store file, which never persisted nonces, is
refused rather than loaded with reset nonces). An append-only event log re-derives the full state
under `audit()`, and rejected operations leave state unchanged. Limits,
stated plainly: this is emulation, not a Citrea deployment;
sequencer-side inputs (activation, roll, stability fee, haircut,
breaker) are still trusted-sequencer calls; a lock proof is an opaque
attestation id, not a verified L1 proof; forced-exit timestamps are
attested values under a monotonic clock, not L1 block time, and the BTC
payout still needs the oracle attestation and L1 DLC settlement; the
fund balance is SATD-denominated accounting, not the BTC reserve of
§7; the mint/redeem fee-sink share remains undistributed protocol
balance because no recipient is specified for it; and the roll fee
reading (§11.7) remains open, so the engine charges no
roll fee and records that rather than assuming one.

---

## 10. Phase 1 subset (Signet prototype)

Phase 1 builds the smallest end-to-end slice of this spec, on Bitcoin
Signet, with no real value. The build sequence — work packages, acceptance
tests, risks, and measurable exit criteria — is in
[PHASE1_PLAN.md](PHASE1_PLAN.md). The subset itself:

1. **Single oracle** (not 5-of-7) signing §5.3 attestations with a plain
   Schnorr signature. The message format is identical, so the threshold set
   drops in later without changing the vault or rollup code.
2. **One vault, manual roll.** `propose_vault` -> `confirm_funding` ->
   `activate` -> `settle` -> `roll`, driven by a CLI, not the rollup contract.
3. **301 CETs** at 0.5% steps, adaptor signatures via `rust-dlc` (or an
   equivalent DLC library — library choice is an implementation decision, not
   a design decision).
4. **Test vectors from §8** as the acceptance test: the prototype must
   reproduce every row on Signet before Phase 2 starts.
5. **No rollup yet.** The rollup engine (§9) is stubbed by the CLI and a
   local ledger; the real rollup integration is Phase 2, after the rollup
   choice is made.

**Exit criteria for Phase 1:** a full mint -> settle -> roll cycle executes on
Signet with the §8 test vectors reproduced on-chain, and the insurance-fund
draw path is demonstrated on a simulated gap crash.

---

## 11. Open questions (not decided by this spec)

1. **Rollup choice — DECIDED 2026-12-15** (DECISIONS.md §1, with
   re-evaluation gates). Kept here only so old references resolve.
2. **BULL2 tradable — DECIDED 2026-12-15** (DECISIONS.md §2), but the
   2026-12-17 audits showed a tradable token needs an enforceable claim
   against the hedge provider of record that wrapping the §4.2 payout
   does not by itself provide; that mechanism, not the decision, is the
   open item (remediation record).
3. **DLC library** (`rust-dlc` vs a new implementation) — implementation
   decision for Phase 1; pick the one with the best-maintained adaptor
   signature support and test it against §8.
4. **CET granularity** — 0.5% (301 CETs) in v0.1, worst error 0.50% at
   the floor step (§4.2, whitepaper §5.5); 0.25% (601 CETs, worst 0.25%)
   or 0.1% (1,501 CETs) are Phase 2 options if the 1% depeg budget is
   measured at settlement.
5. **Keeper incentives** — who pays to broadcast CETs, and how much. The
   payout math does not depend on it, but a vault with no keeper stalls.
   Candidate: a small share of the mint fee funds a keeper bond.
6. **Oracle staleness rule** — the 1-hour TWAP lags a genuine fast move
   (§5.6): -30% in one hour costs the user 17.65% even with instant
   settlement, and a 72-hour fallback delay with a further -30% costs
   42.35%. The insurance fund does not cover it. The three candidates
   are quantified in WHITEPAPER.md §5.4 and `simulate.py`
   (`twap_window`, `short_twap_user_frac`, `spot_trigger_move`,
   `spot_distortion_user_frac`, `reattest_user_frac`; 13 tests), on the
   same -30% crash hour ($90,000 → $63,000, linear; baseline loss
   17.65%):
   (a) a 15-minute TWAP when the 1-hour move exceeds the 20%
   circuit-breaker threshold — the TWAP of the last 15 minutes of the
   hour ($66,375) cuts the loss to 5.08% (-25%: 4.00%; -40%: 7.69%),
   and to 9.83% with the maximum 10-minute freshness delay (baseline
   21.76%). The trigger is strict: exactly -20% does not fire it.
   The cost is manipulation resistance: a 15-minute window needs less
   capital to move than a 1-hour window, so the rule only shortens
   the window in stress hours.
   (b) settle at the window-end spot when it differs from the TWAP by
   more than 10% — the trigger fires for a 1-hour move beyond 18.18%
   (gap `m / (2 - m)`). On a genuine move the lag is gone (user keeps
   $10,000; 5.00% with the 10-minute delay). The cost is spot risk:
   a spot distorted by fraction `δ` transfers `1 - 1 / (1 + δ)` of
   value between user and HP (+5% costs 4.76%, +10% costs 9.09%,
   -5% pays the user 5.26%); an attacker needs a distortion above
   +21.43% for (b) to be worse than the 1-hour TWAP in a -30% crash
   hour. The trigger only fires during a big move, which is exactly
   when distorting the spot is most profitable, so (b) needs a spot
   source that cannot be moved cheaply under stress. New evidence
   (§5.7, roll-trigger lag): (b) also fixes the downside roll — it
   fires at a 18.18% spot move, 0.61 h into a -30%/h crash, before
   the floor at 1.67 h, while the TWAP roll fires only after the
   floor. This strengthens (b)'s case for Phase 2; it does not
   decide it.
   (c) refuse a stale attestation and re-attest a fresh window —
   if the crash continues at -30%/h the fresh TWAP is $53,550 and
   the user still loses 17.65%, one hour later; if the price goes
   flat the user is made whole; if it fully recovers the user gains
   17.65%. (c) is a bet on mean reversion, not a fix for a sustained
   move.
   Ranking (instant settlement, -30% hour): (b) 0.00% < (a) 5.08% <
   baseline 17.65% = (c) continuing crash; with the 10-minute delay:
   (b) 5.00% < (a) 9.83% < baseline 21.76% = (c) continuing crash.
   Decision taken 2026-12-15 (DECISIONS.md §3): candidate (a) — the
   15-minute TWAP when the 1-hour move exceeds 20% (strict), for
   settlement and roll-check attestations alike — and the circuit
   breaker reading is pinned hour-over-hour (this hour's 1-hour TWAP
   against the previous hour's; §5.4), a different comparison from the
   within-hour move that shortens the window. The selection engine is
   implemented as a pure Phase 2 module,
   `prototype/keeper/stress_twap.py`, with tests; it is not wired into
   signing. Phase 1 is unchanged: the v0.1 attestation still attests
   the plain 1-hour TWAP with `twap_window_seconds` fixed at 3600
   (§5.3), and the Phase 1 attestation service (PHASE1_PLAN.md WP3)
   must still log the 15-minute TWAP alongside the 1-hour TWAP. The
   attestation-format change the rule needs is now specified as
   attestation v2 (§5.3): the signed window length (3600 or 900) and
   the signed `threshold_tier` (normal/stress/fallback, one FROST group
   key per tier, §5.1) become part of what verifiers check, and the
   tier/state policy is implemented as a pure module,
   `prototype/keeper/threshold_policy.py`, with tests. It is not wired
   into Phase 1 signing. Open note: `DECISIONS.md` §3 grants the
   900-second window to settlement and roll-check attestations; a
   maturity exit during a stress hour therefore still attests the
   1-hour TWAP under the literal reading — whether maturity should
   shorten too is undecided and must not be extended silently.
7. **Roll fees — reading and payer** — the spec never says whether a
   roll charges the mint fee, the redeem fee, both, or neither, and
   the whitepaper §7.4 table (one mint + one redeem per 30 days) is
   only true if rolls are free. The three readings are quantified in
   WHITEPAPER.md §6.5 and `simulate.py`: a 7-day clock
   means ~52 rolls a year at any volatility up to 80% (Monte Carlo,
   2,000 paths; early rolls add <1/yr even at 120% vol), so under
   "mint+redeem" the holder pays 10.43%/yr in roll fees and loses
   9.89% of the peg a year, and the fund reaches its 10.5% target in
   1.81 years instead of 17.50 — the same fees that bleed the holder
   build the fund. The L1 cost is separate and undecided too: ~370
   vB per roll (1 CET + 1 funding tx), $6.66 at 20 sats/vB, 3.47% of
   notional a year. Phase 2 must pick a reading and a payer together
   and state both in the token terms; not decided here.

---

## Appendix — message size and cost notes (estimates, not guarantees)

- One §5.3 attestation: ~500 bytes JSON, one FROST aggregate signature.
- One vault setup: 301 CETs pre-signed off-chain in Phase 1 (3 × 301 in Phase 2, one grid per threshold tier, §5.1); only the funding tx and
  the one executed CET touch the chain.
- On-chain footprint per vault: 2 funding outputs (one `C_sats` per
  side, §3) + 1 CET spend with 2 inputs. Measured on the Phase 1
  prototype (2026-12-12): the two-input CET is 178 vB unsigned /
  212 vB signed. The roll opens a new vault, so a vault that rolls
  weekly costs ~2 on-chain transactions per week plus the new
  funding outputs.
- These are design estimates for budgeting testnet work, not fee quotes.

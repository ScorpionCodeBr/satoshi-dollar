# Phase 1 Implementation Plan — DLC Prototype on Signet (SATD)

**Status:** Plan v0.1 — not started, no code written, no testnet activity yet.
**Companion docs:** [WHITEPAPER.md](WHITEPAPER.md) (design), [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (interfaces, Phase 1 subset in §10), [simulate.py](simulate.py) (verified math).
**Language:** American English.

## 0. Purpose

This plan turns the Phase 1 subset of the interface spec
([DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) §10) into a buildable sequence of
work packages. Phase 1 is the smallest end-to-end slice of SATD: one DLC
vault on Bitcoin Signet, one oracle, manual roll, no real value. It exists to
prove the payout math on a real Bitcoin test network before any rollup,
threshold oracle, or real money is involved.

Every dollar and BTC figure in this plan comes from `simulate.py`. Run
`python3 simulate.py` to reproduce them; no figure here is asserted without a
simulation run behind it (see §9).

## 1. What Phase 1 proves

Three claims, each with a concrete on-chain check:

1. **The payout math executes on Bitcoin.** A vault funded on Signet settles
   exactly as the simulation predicts: mint $10,000 (notional) at entry
   price `P0`, settle at `P1`, and the on-chain split matches
   `user = M / P1`, `HP = 2C - M / P1` in integer satoshis, within 1 satoshi
   of the simulated values (§8 test vectors).
2. **Only the oracle unlocks the right CET.** The vault spends through the
   CET matching the attested price, and no other CET is spendable. An
   attestation for a price outside `[0.5x, 2.0x]` of `P0` is rejected and the
   vault does not settle.
3. **A roll works end to end.** A vault that hits the ±30% trigger settles
   and a new vault opens at the settlement price, with the hedge provider's
   top-up/withdrawal settled in the same flow (§6.2 of the spec).

A fourth demonstration, on the local ledger rather than on-chain: the
insurance-fund draw path on a simulated gap crash (fund pays first, remainder
is a recorded haircut — spec §7).

## 2. Scope

**In scope:**

- One vault, one mint, manual roll, manual settle/redeem — driven by a CLI.
- Single-oracle attestations in the §5.3 message format, signed with a plain
  Schnorr signature (the 5-of-7 FROST set drops in during Phase 2 without
  changing the vault or the message format).
- 301 CETs at 0.5% steps across `[0.5x, 2.0x]` of `P0`, with adaptor
  signatures keyed to the oracle key. Quantization bound verified:
  worst 0.50% at the floor step, 0.25% at the peg (spec §4.2,
  whitepaper §5.5) — the spec's old flat "at most 0.25%" claim was
  wrong below the peg and is corrected there.
- A local ledger stub standing in for the rollup engine (spec §9): it records
  vault state, mints/releases the notional SATD accounting, and tracks the
  insurance fund. It holds no BTC and is replaced by the real rollup in
  Phase 2.
- Acceptance tests that reproduce every §8 test vector on Signet.

**Out of scope (explicitly not Phase 1):**

- The rollup choice (Alpen Strata vs Citrea vs custom BitVM2 rollup) — a
  decision for the project lead; Phase 1 has no rollup.
- Whether BULL2 is a tradable token or internal accounting only — a decision
  for the project lead; Phase 1 treats the hedge provider's position as an accounting
  entry, exactly as the spec does.
- Threshold (5-of-7 FROST) oracle, auto-roll, mint/redeem on a rollup,
  public testnet, bug bounty, audit, formal verification, mainnet — all
  Phase 2 or later.
- Finer CET granularity (0.1%, 1,501 CETs) — a Phase 2 optimization.
- Keeper incentives — spec §11, open question 5. Phase 1 broadcasts CETs
  from the operator's own wallet; who pays keepers in production is decided
  later.
- Any real BTC, any real funds, any mainnet transaction.

## 3. Prerequisites and tooling

| Need | Choice for Phase 1 | Why |
|---|---|---|
| Bitcoin test network | Signet (default public Signet) | Same Taproot/MuSig2/Schnorr rules as mainnet; blocks are fast and free; the standard network for DLC prototypes. |
| Node | `bitcoind` in Signet mode, or a public Signet RPC endpoint | Funding and CET transactions must be observable and broadcastable. A local node is preferred; a public endpoint is acceptable for the prototype. |
| Test coins | Signet faucet | Vaults need real (valueless) test BTC. Faucet availability is a schedule risk (§7). |
| DLC library | `rust-dlc` (candidate) | The maintained DLC implementation with adaptor-signature support. Library choice is an implementation decision (spec §11.3), not a design decision: if `rust-dlc` cannot produce the §8 vectors within 1 satoshi, evaluate an alternative before writing a custom DLC stack. |
| Language | Rust for the vault/oracle code; Python (stdlib only) for the CLI driver and the local ledger | Rust matches the DLC library ecosystem; the CLI and ledger stay in Python so they reuse `simulate.py` directly as the reference implementation of the payout math. |
| Oracle price source | Binance, Coinbase, Kraken, Bitstamp spot APIs (median, 1-hour TWAP, §5.2) | Same four sources as the production oracle set, so the Phase 1 price feed is already the Phase 2 feed with one signer instead of seven. |
| Keys | Fresh testnet keys, generated locally, never reused on mainnet | Phase 1 keys must never hold real value. |

**Reference amounts for the prototype run.** The acceptance run uses the
whitepaper's canonical example so its results compare directly with the
simulation: mint **$10,000 notional at BTC $90,000** (or the live TWAP at run
time, with the vectors recomputed from that entry price). Each side locks
**0.111111 BTC**; total locked **0.222222 BTC**. On Signet these are test
coins; the dollar figures are notional accounting only.

## 4. Repository layout

New code lives under `prototype/`, separate from the design docs and the
simulation, so the spec and `simulate.py` stay the unchanging reference:

```
prototype/
  Cargo.toml                 # Rust workspace: vault + oracle
  vault/                     # CET generation, MuSig2 funding, settlement
    src/
      terms.rs               # VaultTerms (§3)
      cet.rs                 # 301 CETs, adaptor signatures (§4.2)
      settle.rs              # CET selection + broadcast (§4.3)
  oracle/                    # single-oracle attestation service
    src/
      twap.rs                # 1h TWAP from the 4 sources (§5.2)
      attest.rs              # §5.3 message format + Schnorr signature
  cli/                       # Python driver + local ledger (rollup stub)
    satd.py                  # propose / fund / activate / settle / roll / redeem
    ledger.py                # local vault-state + insurance-fund ledger (§9 stub)
    vectors.py               # loads the §8 test vectors from simulate.py
  tests/
    test_vectors.py          # acceptance tests: every §8 row on Signet
    test_gap_crash.py        # insurance-fund draw on a simulated gap crash
  RUNBOOK.md                 # step-by-step operator runbook (WP7)
```

## 5. Work packages

### WP1 — Signet environment

Set up the test network plumbing and prove coins can move.

**Preparation (done 2026-12-09, no Signet activity yet).** The environment
check ran on the build machine (`python3 scripts/check_signet_env.py`,
4 tests in `tests/test_signet_env.py`): Python 3.12.3 present;
`bitcoind`, `bitcoin-cli`, `cargo`, and `rustc` all absent — WP1 cannot
execute here yet. Install steps, faucet and key rules, and the
acceptance checklist are recorded in
[`prototype/WP1_ENVIRONMENT.md`](prototype/WP1_ENVIRONMENT.md) so the
builder who runs WP1 does not re-discover the starting state. Re-run
the check after installing and confirm all four tools report present
before requesting faucet coins.

1. Run `bitcoind` in Signet mode (or connect to a public Signet RPC).
2. Generate fresh user and hedge-provider testnet keys; fund both from the
   Signet faucet.
3. Send a test transaction between the two wallets and confirm it.

**Acceptance:** both wallets hold faucet coins; a plain payment confirms on
Signet; the operator can inspect any transaction with the node RPC.

### WP2 — Vault terms and CET generation

Implement spec §3 and §4.2 in Rust.

1. `VaultTerms` struct with every field of the §3 table
   (`vault_id = sha256(user_pubkey ‖ hp_pubkey ‖ P0 ‖ M ‖ created_at)`,
   `C_sats = floor(M_cents / P0_cents * 1e8)`, maturity `created_at +
   604800`, roll trigger 3,000 bps, range 5,000–20,000 bps, fees 10 bps
   mint/redeem, stability fee 300 bps annual default).
2. MuSig2 aggregate key for the Taproot 2-of-2 funding address (§4.1).
3. Generate the 301 CETs at 0.5% steps across `[0.5x, 2.0x]` of `P0`,
   each pre-signed with an adaptor signature keyed to the oracle key.
4. Unit tests: for the canonical example ($10,000 at $90,000) every CET's
   split matches `simulate.py`'s `settle()` within 1 satoshi.

**Acceptance:** all 301 CETs generated offline; the five §8 settlement rows
reproduce exactly — −10% → user 0.123457 BTC / HP 0.098765 BTC; +10% →
0.101010 / 0.121212; −50% floor → 0.222222 / 0.000000; +100% cap →
0.055556 / 0.166667; +30% → 0.085470 / 0.136752. CETs for prices outside
the range do not exist.

### WP3 — Single-oracle attestation service

Implement spec §5.2 and §5.3 with one signer.

1. Fetch spot BTC/USD from Binance, Coinbase, Kraken, Bitstamp; median of
   available sources; discard any source more than 1% from the median.
2. Compute the 1-hour TWAP (60+ one-minute samples), rounded to the nearest
   cent.
3. Emit the §5.3 attestation JSON (canonical, keys sorted, no whitespace)
   with `attestation_type` `settlement`, `roll_check`, or `maturity`, and
   sign its SHA-256 with a plain Schnorr signature under the oracle key.
4. Reject (do not sign) any price outside the vault's `[0.5x, 2.0x]` range
   and any TWAP window that does not end within 10 minutes of signing.

**Acceptance:** the service produces a valid attestation for the live TWAP;
an independent verifier (the CLI) recomputes the hash, checks the
signature against the oracle public key, checks the price is inside the
vault range, and checks the TWAP window is fresh — all four checks from
§5.3 — before any CET is broadcast. The §8 staleness vectors are part of
the acceptance set: the service must reproduce the attested TWAP for the
-30% crash hour ($76,500) and the verifier must confirm the payout it
implies ($8,235.29 to the user at a true $63,000), so the lag the design
discloses is the lag the code produces. The service also computes and
logs the 15-minute TWAP alongside the 1-hour TWAP on every attestation
(spec §11.6, candidate (a)) — it is not used for settlement in Phase 1,
but the Phase 2 staleness decision must be made from real attestation
data, not only from the simulation, so both numbers must exist in the
Signet run's logs. The service logs the same evidence for the two
measurements added in 2026-12-09: the four source prices, the attested
median, and every discard decision (spec §5.2, whitepaper §5.7), and it
records in the runbook which circuit-breaker reading it implements —
within-window or hour-over-hour (spec §5.4, whitepaper §5.6) — so the
two are never confused in an incident.

### WP4 — CLI lifecycle driver and local ledger

Implement the Phase 1 subset of spec §9 as a Python CLI plus a local ledger.

1. Commands: `propose`, `fund`, `activate`, `settle`, `roll`, `redeem`,
   `status`. Each command moves the vault through exactly the states in the
   §2 state machine (`PROPOSED → FUNDED → ACTIVE → SETTLING → SETTLED`,
   with `ROLLING → ACTIVE` on a roll); no other transition is possible.
2. `fund` verifies both funding transactions are confirmed (1 confirmation
   on Signet) before `activate` mints the notional SATD minus the 0.10%
   mint fee.
3. `roll` settles the old vault at the attested `P1`, opens the new vault at
   `P0_new = P1`, and settles the hedge provider's difference in the same
   flow: withdraw on a rise, top up on a fall. If the HP cannot top up, the
   roll fails closed — the vault settles and does not reopen, and the user's
   SATD is redeemable immediately (spec §6.2).
4. The local ledger records vault state, fees, the insurance fund balance
   (50% of mint/redeem fees + 20% of the stability fee), and any haircut.
   It is accounting only; it never holds BTC.

**Acceptance:** a full manual cycle runs from the CLI with no hand-edited
state: propose → fund → activate → settle → roll → settle. Every state
transition is logged with the vault id, the attestation, and the Signet
transaction id.

### WP5 — End-to-end acceptance run on Signet

Execute the canonical scenario live and compare against the simulation.

1. Mint $10,000 notional at the live TWAP entry price; fund both sides;
   activate.
2. Wait for (or simulate by choosing a settlement time when) the price has
   moved, then settle at the attested TWAP and verify the on-chain split
   against `simulate.py` within 1 satoshi.
3. Execute a roll at the ±30% trigger (or a manual roll at a smaller move
   for the first run, clearly labeled as a manual roll, not a trigger
   roll): verify the new vault opens at `P0_new = P1`, each side locks
   `M / P1` BTC, and the HP's withdrawal/top-up matches the simulation.
   Reference numbers for a +30% roll from $90,000: new vault at $117,000,
   each side locks 0.085470 BTC, HP withdraws 0.051282 BTC ($6,000 profit).
4. Run the two-leg roll chain ($90,000 → $117,000 → $81,000) and verify the
   HP's net P&L of **−$153.85** on $10,000 notional (injected $16,153.85,
   withdrew $6,000) — the chain P&L is the sum of per-leg 2x returns, not
   2x the total move.

**Acceptance:** the §8 test-vector rows reproduce on Signet; the roll chain
reproduces; every Signet transaction id is recorded in `RUNBOOK.md` with the
expected vs actual split.

### WP6 — Gap-crash and insurance-fund draw demonstration

Demonstrate the failure path that the fund exists for, on the local ledger
with a crafted attestation (no real crash is needed or wanted).

1. Craft an attestation for a price below the DLC floor (e.g. $42,750,
   −52.5% from $90,000) and run the settlement through the ledger.
2. Verify the shortfall math: at $42,750 the vault total is $9,500 and the
   shortfall is **$500 — exactly 5.00% of supply**, which the 5% fund covers
   in full (fund break-even price $42,750, from `fund_break_even_price`).
3. Repeat at $40,000 (shortfall $1,111, 11.11%) and $30,000 (shortfall
   $3,333, 33.33%) on a $10,000,000-supply ledger with a $500,000 fund:
   the fund pays first and the remainder is recorded as a pro-rata haircut
   — 6.11% at $40,000, 28.33% at $30,000.
4. Verify the vault enters `DEFAULTED`, not `SETTLED`, and the haircut is
   recorded as `haircut_bps` on the ledger.

**Acceptance:** the fund-draw path executes end to end on the ledger; the
three gap-crash rows match `simulate.py` exactly; the haircut is visible in
the ledger output, not hidden.

### WP7 — Runbook, handover, and Phase 2 notes

Write down everything an independent builder needs to repeat WP5 and WP6.

1. `prototype/RUNBOOK.md`: prerequisites, key generation, faucet steps,
   every CLI command in order, expected output at each step, and the
   observed Signet transaction ids from the acceptance run.
2. A "known limitations" section: single oracle (not 5-of-7), manual roll,
   local ledger instead of a rollup, no keeper, no audit.
3. A Phase 2 handover note: what changes when the rollup choice is made
   (the §9 engine replaces the CLI/ledger; the vault and oracle code do not
   change), and what the FROST threshold set needs (the §5.3 format is
   already threshold-ready — only the signer changes). The note also
   records the whitepaper §7.5 HP-economics findings as a Phase 2 input:
   the 1–8% stability-fee band does not hold HPs in a deep bear (break-even
   fee +18.9% APY at a −50% log drift; HPs walk away below about −34%
   drift/yr), so Phase 2 must decide whether to widen the band, recruit
   reserve-backed HPs, or accept mint pauses in bear years — and the
   Signet run cannot test this, because its single HP is the team.

**Acceptance:** a builder who did not write the code can repeat the
acceptance run from the runbook alone; the handover note names the exact
files that Phase 2 will replace.

## 6. Sequencing and effort

Work packages run in order; WP2 and WP3 are independent of each other and
can proceed in parallel once WP1 is done. WP4 needs WP2 and WP3. WP5 needs
WP4. WP6 needs WP4. WP7 is written as the work lands and finished last.

| Package | Depends on | Rough size (planning estimate, not a commitment) |
|---|---|---|
| WP1 Signet environment | — | Half a day |
| WP2 Vault terms + CETs | WP1 | Largest package; adaptor signatures are the hard part |
| WP3 Oracle service | WP1 | One day |
| WP4 CLI + ledger | WP2, WP3 | Two days |
| WP5 Acceptance run | WP4 | One day plus Signet confirmation waits |
| WP6 Gap-crash demo | WP4 | Half a day |
| WP7 Runbook + handover | WP1–WP6 | Half a day |

Sizes are rough planning estimates for a single builder who already knows
Rust and Bitcoin transaction construction. The honest uncertainty is WP2:
if `rust-dlc`'s adaptor-signature support does not reproduce the §8 vectors
within 1 satoshi, WP2 grows — that is the first thing to test, before
building the CLI around it.

## 7. Risks and mitigations

| Risk | Effect | Mitigation |
|---|---|---|
| `rust-dlc` is unmaintained or its adaptor signatures do not match the §8 vectors | WP2 stalls; a custom DLC stack is a large job | Test the library against the §8 vectors first, before any CLI work. If it fails, evaluate alternatives (including a minimal hand-rolled CET builder for the 301 fixed payouts) and report before proceeding. |
| Signet faucet is dry or rate-limited | WP1/WP5 cannot fund vaults | Request coins early; keep a small reserve of test coins; note that faucet availability is outside SATD's control. |
| Oracle price source outage (one of the four exchanges) | TWAP degrades | §5.2 already handles it: median of available sources, at least 3 of 4 required. A missing source is logged, not fatal. |
| CET count / transaction size | 301 pre-signed CETs are heavy to manage off-chain | Only the funding tx and the one executed CET touch the chain. Off-chain CET storage is a solved bookkeeping problem, not a consensus problem. |
| Operator key handling on a shared machine | Testnet keys leak (valueless, but bad practice) | Fresh keys, local generation, never reused on mainnet, documented in the runbook. |
| Signet reorganizations | A funding tx confirmation is undone | 1 confirmation is the Phase 1 rule (spec §3); the acceptance run records confirmation depth, and any reorg is logged as an incident, not silently retried. |

## 8. Exit criteria (Phase 1 is done when all of these hold)

From spec §10, made measurable:

1. A full mint → settle → roll cycle executes on Signet, driven by the CLI,
   with the §8 test vectors reproduced on-chain within 1 satoshi.
2. The insurance-fund draw path is demonstrated on a simulated gap crash
   (WP6), with the fund payment and the haircut recorded on the ledger.
3. `RUNBOOK.md` lets an independent builder repeat the acceptance run.
4. No real BTC moved at any point; no mainnet transaction exists; no token
   was created.
5. All code and docs are in the repo, tests pass, and the batch is ready for
   review — Phase 2 starts only after these criteria are met and the rollup
   decision is made.

## 9. Verification note

Every number in this plan was reproduced from `simulate.py` before writing:

- Settlement rows: `settle(10000, 90000, P1)` for `P1` in 81,000 / 99,000 /
  45,000 / 180,000 / 117,000.
- Roll chain: `roll_chain(10000, 90000, [117000, 81000])` → HP net P&L
  −$153.85, injected $16,153.85, withdrew $6,000.
- Fees: mint $10.00 + stability (3% APY, 30 days) $24.66 + redeem $10.00 =
  **$44.66** on $10,000.
- Fund break-even: `fund_break_even_price(90000, 0.05)` = **$42,750**;
  `shortfall(10000, 90000, 42750)` = **$500** (5.00% of supply).
- Roll cost: `maturity_rolls_per_year()` = **52.14**; `rolls_per_year_mc(0.8)`
  mean 52.00, max 53 (2,000 paths) — the maturity clock dominates, early
  rolls add <1/yr even at 120% vol (mean 52.84, max 56). `thirty_day_cost`
  reproduces the whitepaper §7.4 table under the free reading (**$44.66**)
  and gives **$87.51** under mint-only and **$130.37** under mint+redeem;
  `user_value_after_rolls(10000, 52, "both")` = **$9,011.31** (-9.89%);
  `holding_cost_apy` 3.00% / 8.21% / 13.43% APY; `fund_income_with_roll_fees`
  0.60% / 3.21% / 5.81% of supply/yr (5% target in 8.33 / 1.56 / 0.86 yr);
  `roll_onchain_cost_usd(20, 90000)` = **$6.66**/roll, $347.27/yr (3.47%);
  `hp_walkaway_threshold_with_roll_fees(0.80)` -33.5% / -30.9% / -28.3%/yr.
  The ~370 vB/roll on-chain sizes are WP2 budgeting estimates, to be
  replaced by measured sizes in WP2/WP5.
- Collateral: `10000 / 90000` = 0.111111 BTC per side, 0.222222 BTC total.
- Roll trigger: `needs_roll(90000, 117000)` is true at +30%.
- Circuit breaker: `breaker_twap_move_within_window(-0.30)` = -15% (the
  within-window reading never fires in a -30%/h crash);
  `breaker_spot_move_needed()` = 0.40; `hour_over_hour_twap_move(-0.30)`
  = -0.30 (the hour-over-hour reading fires at the second hourly check).
- Median of sources: `attested_median([90000, 90000, 91800, 91800])` =
  $90,900 (+1.00%, nothing discarded); `attested_median([90000, 90000,
  94500, 94500])` = $92,250 (+2.50%, discard emptied, fallback);
  `attested_median([63000, 63000, 90000, 90000])` = $76,500 (two frozen
  sources, +21.43% vs the true price).
- WP1 environment: `python3 scripts/check_signet_env.py` reports Python
  3.12.3 present and `bitcoind`, `bitcoin-cli`, `cargo`, `rustc` missing
  on the build machine (see `prototype/WP1_ENVIRONMENT.md`).

Re-run with `python3 simulate.py` and `python3 -m unittest discover -s tests`.
An implementation must reproduce the §8 rows in integer satoshi arithmetic
within 1 satoshi; the Python simulation uses floats for readability and is
the reference, not the implementation.

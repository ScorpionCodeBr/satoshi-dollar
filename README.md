# Satoshi Dollar (SATD)

**A dollar backed by bitcoin — with no bank, no custodian, no wrapped BTC, and no company in control.**

1 SATD = $1.00. The BTC never leaves Bitcoin. The hedge is peer-to-peer. The rules are immutable code.

> **Status: v1.0 design + prototypes complete — not deployed, not audited, no token exists, no real funds.**
> Phase 1 ran end to end on Signet with test coins; Phase 2 (threshold oracle, emulated rollup engine, keeper) is local emulation. Audit, any deployment, and real funds are post-v1.0 and require a separate express decision by the owner. Do not send funds to any address claiming to be SATD.

Portuguese version: [README.pt-BR.md](README.pt-BR.md) · Full design: [WHITEPAPER.md](WHITEPAPER.md) · [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md)

## What is SATD?

SATD is a dollar stablecoin backed 1:1 in value by bitcoin. You lock BTC, you mint dollars. You burn dollars, you get BTC back. There is no fiat reserve, no bank account, and no issuer holding your funds.

Most BTC-backed dollars keep one trusted point: a bridge federation, a custodian, or a centralized exchange doing the hedge. SATD is designed to remove all three.

## How it works — three pieces

1. **DLC vault on Bitcoin L1.** You lock BTC in a Taproot 2-of-2 address (you + a hedge provider). No wrapped BTC, no bridge. Only an oracle signature can release the correct split.
2. **A DLC hedge, not a perp on a centralized exchange.** The hedge provider locks the same amount of BTC. If BTC falls, it pays you. If BTC rises, you pay it. Both sides are fully collateralized — the provider is effectively a 2x long BTC position, issued as the **BULL2** token.
3. **Issuance on a ZK rollup anchored to Bitcoin, with immutable contracts.** Mint, redeem, rollover, and peg arbitrage are permissionless code. No admin key, no upgrade proxy, no governance vote that can freeze redemptions. If the rollup sequencer censors you, you can force-exit to L1 via a BitVM2 proof within 7 days.

The oracle is the last trust point, and it is minimized, not hidden: **5-of-7 independent oracles** must sign the same price (FROST threshold Schnorr), using a 1-hour TWAP of Binance, Coinbase, Kraken, and Bitstamp spot prices.

## Worked example — verified by simulation

Mint **$10,000 SATD at BTC $90,000**:

- You lock **0.111111 BTC**. The hedge provider locks **0.111111 BTC**. Total locked: 0.222222 BTC ($20,000).
- BTC falls 10% to **$81,000**: you keep **0.123457 BTC = $10,000**. The provider keeps 0.098765 BTC = $8,000 (**-20%**).
- BTC rises 10% to **$99,000**: you keep **0.101010 BTC = $10,000**. The provider keeps 0.121212 BTC = $12,000 (**+20%**).
- BTC falls 50% to **$45,000**: you keep all 0.222222 BTC = $10,000. The provider gets $0.
- BTC rises 100% to **$180,000**: you keep 0.055556 BTC = $10,000. The provider gets $30,000 (+200%).

You stay at $10,000 inside the DLC range of [0.5x, 2.0x] the entry price. The vault rolls every 7 days, or early at ±30%, so it never waits until the edge. In a sideways market (BTC $90,000 → $99,000 → $81,000 → $90,000), you stay at $10,000 with no volatility decay.

## Fees

For $10,000 over 30 days:

| Fee | Rate | Cost |
|---|---|---|
| Mint | 0.10% | $10.00 |
| Stability fee to the hedge provider | 3.00% APY (default; 1–8% algorithmic) | $24.66 |
| Redeem | 0.10% | $10.00 |
| **Total** | | **$44.66** |

An insurance fund targets 10.5% of supply in BTC, funded from fees, to cover gap crashes. If it is ever exhausted, any remaining shortfall is shared pro-rata by holders at redemption — a transparent haircut, stated up front, not a hidden bailout.

Two findings from the multi-roll simulation (§6.4, §8.1 of the whitepaper): in a sustained downtrend the hedge provider must top up US$ 6,000 per -30% leg on a US$ 10,000 vault — uncapped, US$ 28,000 injected after three legs for a net P&L of -US$ 18,000 — and the fund takes 5.8–17.5 years to build from fee income alone, so it must be seeded to its 10.5% target before the supply cap rises above US$ 100,000.

## Honest limits

SATD is **trust-minimized, not 100% trustless**. That claim would be false for any dollar peg, because the dollar price is external data. The residual trust is:

- **5-of-7 oracle collusion** — five independent oracles signing the same false price could steal up to the DLC range.
- **A critical bug** in the DLC, ZK rollup, or BitVM2 code.

There is also no live deployment, no audit, and no guarantee the numbers hold in production. Supply is phased in immutable caps — $100k, then $1M, then $10M — only after audits and clean operating history. See [WHITEPAPER.md](WHITEPAPER.md) §10–§12 for risks and the roadmap.

## Run the simulation

The payout math in the whitepaper (§4.3, §5.2, §5.3, §5.4, §5.5, §5.6, §5.7, §6.2, §6.3, §6.4, §6.5, §7.4, §7.5, §8, §8.1) is verified by `simulate.py` and covered by a test suite in `tests/test_simulate.py` (124 tests, standard library only; Python 3.10 or newer). No network calls, no real funds. The same five §8 settlement rows are also reproduced in integer satoshis by the Rust prototype (`prototype/satd-vault`, 82 tests) — see [PHASE1_PLAN.md](PHASE1_PLAN.md) WP2.

```bash
python3 simulate.py --quick   # first look, about a second
python3 simulate.py           # full Monte Carlo reference run
python3 -m unittest discover -s tests -v
```

It prints the settlement table ($81k / $99k / $45k / $180k / $117k), the two-leg rollover ($90k → $117k → $81k), the sideways 30-day path, and the $44.66 fee total — all matching the whitepaper. It also prints the gap-crash table from §8: the 10.5% insurance fund in BTC covers a gap crash down to $42,755 (-52.5%) from a $90,000 entry; a gap to $40,000 leaves a 6.44% haircut after the fund pays, and a gap to $30,000 leaves a 29.83% haircut. The multi-roll chain from §6.4 (three -30% legs: HP injects $28,000, net P&L -$18,000) and the fund build-up/refill table from §8.1 (10.5% target in 5.83–17.50 years, depending on churn) are printed too. The staleness-mitigation comparison from §5.4 is printed as well: on a -30% crash hour the 15-minute TWAP cuts the user's loss from 17.65% to 5.08%, the window-end spot to 0.00%, and re-attestation only helps if the price stops falling or recovers. Two more findings are printed: the circuit-breaker lag from §5.6 (the 20% breaker reads a TWAP, so the within-window reading needs a ±40% spot move in the hour and never fires in a -30%/h crash, while the hour-over-hour reading fires at the second hourly check) and the median robustness from §5.7 (one bad price source cannot move the attested median at all, two can drag it 1.00% without tripping the 1% discard, three own it outright, and a 2-2 frozen-source split empties the discard set and falls back to the unfiltered median, $76,500 in the crash case). A third finding is printed: the roll cost from §6.5 — the design never says whether a roll charges a fee, and the $44.66 §7.4 table holds only if rolls are free; under mint+redeem the 30-day cost is $130.37, the holder loses 9.89% of the peg a year to roll fees, the fund reaches its 10.5% target in 1.81 years instead of 17.50, and the L1 cost alone is $6.66 per roll at 20 sats/vB (3.47% of notional a year).

## Repository

| File | What it is |
|---|---|
| [WHITEPAPER.md](WHITEPAPER.md) | Full design, American English |
| [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) | Full design, Portuguese |
| [README.md](README.md) | This file |
| [README.pt-BR.md](README.pt-BR.md) | This file, Portuguese |
| [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) | DLC / oracle interface spec: vault terms, CETs, attestation format, rollup engine, Phase 1 subset |
| [PHASE1_PLAN.md](PHASE1_PLAN.md) | Phase 1 implementation plan: Signet DLC prototype, work packages WP1–WP7, acceptance tests, exit criteria |
| [simulate.py](simulate.py) | DLC vault simulation (verified) |
| [tests/test_simulate.py](tests/test_simulate.py) | Test suite for the payout, roll-chain, fee, insurance-fund, oracle-staleness, staleness-mitigation, roll-trigger-lag, CET-quantization, hedge-provider-economics, circuit-breaker-lag, median-robustness, and roll-cost math (124 tests) |
| [tests/test_signet_env.py](tests/test_signet_env.py) | Test suite for the WP1 environment check (5 tests) |
| [tests/test_check_docs.py](tests/test_check_docs.py) | Test suite for the documentation consistency check: every Python suite's and the Rust vault's claimed test count is enforced in both README languages, and every repository markdown file is link-checked (8 tests) |
| [prototype/satd-vault](prototype/satd-vault) | Rust crate (WP2): `VaultTerms`, the 301-CET payout grid in integer satoshis, MuSig2 key aggregation, adaptor signatures, and the hand-rolled CET transaction builder with the real BIP-341 sighash (82 tests) |
| [prototype/RUST_DLC_EVALUATION.md](prototype/RUST_DLC_EVALUATION.md) | rust-dlc 0.8 evaluation: builds as `dlc`, does not build as `dlc-manager` on current stable Rust, and its CET machinery is ECDSA-based, not the spec's Taproot/Schnorr design |
| [scripts/check_signet_env.py](scripts/check_signet_env.py) | WP1 environment check: reports which Signet prerequisites are present on the machine |
| [prototype/WP1_ENVIRONMENT.md](prototype/WP1_ENVIRONMENT.md) | WP1 preparation: environment-check result, install steps, faucet and key rules |
| [DECISIONS.md](DECISIONS.md) | Decision record 2026-12-15: rollup, BULL2, oracle lag |
| [OPERATIONS.md](OPERATIONS.md) | Operator runbook: component map, verified test commands, persistence/backup/restore, incident playbooks, key rules, pre-mainnet checklist (post-v1.0) |
| [prototype/frost](prototype/frost) | Phase 2 threshold oracle prototype: FROST signing (normal 5-of-7 / stress 6-of-7 / fallback 4-of-7 tier keys), per-tier DKG with complaint adjudication wired over the transport (dealer-reveal evidence, reveal caps, broadcasts judged at the coordinator and every endpoint, all-participant verdict-digest agreement before finalization) and a transport/session layer (encrypted round 2 shares, coordinator that cannot decrypt them), signing-session coordinator, attestation v2 price evidence and per-tier outcome attestation (pre-funding nonce announcements, CET adaptor points, opt-in durable burn stores) both wired over authenticated channels where each signer holds only its own share, now carried over loopback-proven TCP socket framing (length-prefixed, deadlines, fail-closed; not production transport), with full signing, DKG (complaint/reveal and verdict-digest broadcasts included), evidence, and outcome sessions driven over loopback sockets in tests plus proactive resharing (zero-constant delta polynomials, complaint disqualification with a reveal cap, same group key) wired over the authenticated peer channels with transcript-digest agreement before derivation, plus identity-key roster rotation certificates signed by both keys, chained from a pinned genesis roster and adopted by live endpoints only between sessions, optionally persisted durably with the chain re-verified from genesis on restore and guarded by a separately kept monotonic anchor that detects state-file rollback and recovers via peer chain import, with every application adapter running on that durable rotated endpoint (432 tests, unaudited) |
| [prototype/cli](prototype/cli) | Phase 1 CLI and local ledger: drives one vault through propose/fund/activate/settle/roll/redeem against a local JSON ledger, Signet only, accounting only — it never holds BTC and mints no token (174 tests) |
| [prototype/satd-oracle](prototype/satd-oracle) | Phase 1 single-oracle attestation tooling: announcement and attestation records for the Signet rehearsal (80 tests) |
| [prototype/keeper](prototype/keeper) | Phase 2 keeper policy prototype: threshold-tier attestation policy, stress-TWAP selection, auto-roll checks (96 tests) |
| [prototype/engine](prototype/engine) | Phase 2 emulated rollup engine: SATD balances, tradable per-vault BULL2 series, fee splitting with fee-sink distribution of the stability fee to the hedge provider, insurance fund, haircuts, rolls, circuit breaker, and the 7-day forced-exit escape in integer cents with an auditable event log, plus a bridge that syncs Phase 1 vault records into the engine, durable single-writer persistence, and signed user intents with replay protection persisted atomically with the ledger (160 tests, emulation only, no deployment) |
| [LICENSE](LICENSE) | MIT |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [SECURITY.md](SECURITY.md) | How to report vulnerabilities |

## Decisions

- **Rollup:** decided 2026-12-15 by technical delegation (reversible by the owner) — Citrea as the Phase 2 target, Alpen Strata as fallback, custom BitVM2 rejected; see [DECISIONS.md](DECISIONS.md).
- **BULL2:** decided 2026-12-15 — tradable token from the Phase 2 rollup deployment; Phase 1 stays accounting-only.
- **Oracle lag:** decided 2026-12-15 — 15-minute TWAP when the 1-hour move exceeds 20%, circuit breaker read hour-over-hour; Phase 1 keeps the plain 1-hour TWAP.
- **Build order:** DLC prototype on Signet first, then threshold-oracle testnet, then audit and guarded mainnet.

## Disclaimer

This is a design and prototype repository, not an investment offer and not financial or legal advice. SATD does not exist as a deployed token. The design has not been audited. Numbers are simulations on stated assumptions, not guarantees. Never send funds to any address claiming to be SATD.

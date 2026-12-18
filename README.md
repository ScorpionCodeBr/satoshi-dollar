# Satoshi Dollar (SATD)

**A design for a dollar backed by bitcoin — aiming at no bank, no custodian, no wrapped BTC, and no company in control. That is the goal, not a proven property today (see Status and Honest limits).**

**Security is the product** (owner's decision, 2026-12-17): no SATD may be born without full coverage of everything theft can reach; posted stake is a supply cap, partial coverage is not a tier, and growing slowly beats issuing uncovered — [prototype/remediation/SECURITY_PROFILE.md](prototype/remediation/SECURITY_PROFILE.md).

The target is 1 SATD = $1.00 — a target the math supports only inside stated bounds, never a guarantee. The BTC is designed never to leave Bitcoin, the hedge is peer-to-peer, and the rules are meant to be immutable code.

> **Status: design + prototypes, audit remediation implemented with named gaps (2026-12-17) — not deployed, no token exists, no real funds.**
> What "v1.0" meant here, exactly: the design documents and the Phase 1/Phase 2 prototypes were finished against their own stated scope (Signet rehearsal with test coins; threshold oracle, emulated rollup engine, and keeper in local emulation). It never meant a deployable or externally audited stablecoin. Two independent audit passes on 2026-12-17 then showed that the design as written does **not** yet close as a fungible dollar: among other findings, a secondary holder has no enforceable claim on a vault's L1 leg, settlement does not extinguish the corresponding token, the two DLC parties together can spend the collateral through the cooperative key path, price consensus among the oracles is unspecified, and the tails outside the DLC range have no L1 exit. Remediation of those findings is recorded in [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md), with each claim classified as proven, feasible and implemented in simulation/regtest, plausible conjecture, or impossible today. Deployment, external audit, a live oracle set, and real funds remain post-v1.0 and require a separate express decision by the owner. Do not send funds to any address claiming to be SATD.
>
> **Remediation outcome (2026-12-17), evidence-bounded.** The collusion hole and the tails are closed in a redesigned **guarded vault**, proved on Bitcoin Core regtest: no spendable key path, one script leaf needing user + hedge provider + at least 5 of 7 guard keys, every settlement (603 outcomes, tails included) adaptor-pre-signed before funding, the holder leg paying an escrow that paid a secondary holder in the rehearsal — see [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md). Price consensus (Round 0), an authenticated entry price, no 4-of-7 tier, fail-closed price sources, a pre-funded stability buffer, free rolls, pro-rata socialized loss, single-cycle BULL2, and a holder forced-redemption queue are implemented as tested protocol, simulation, or emulation. **Not closed:** those pieces are not yet wired into one system (buffer and HP escrow are not in the Rust CETs, subset coverage is decided and enumerated but its Rust/FROST wiring and regtest are not done, v3 transport runs only in local in-memory emulation, no v2 funding builder, no bridge protocol, fund custody open; a historical backtest now exists on a real 2020–2026 4h series — holder whole at every close, availability the measured failure, intra-bar extremes and the design's own median/TWAP price still owed — see [prototype/backtest/HISTORICAL_BACKTEST.md](prototype/backtest/HISTORICAL_BACKTEST.md)), escrow proceeds are threshold custody, and nothing is externally audited or deployed. The full table and gap list are in the remediation record.

Portuguese version: [README.pt-BR.md](README.pt-BR.md) · Full design: [WHITEPAPER.md](WHITEPAPER.md) · [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md)

## What is SATD?

SATD is a design for a dollar stablecoin backed 1:1 in value by bitcoin only inside the DLC range [0.5x, 2.0x] the entry price, and only when the oracle attests in time and the roll or settlement actually lands. Outside that range, or when those steps fail, holders can take a haircut or be left without a peg settlement — the guarded-vault tails are proved in regtest but not yet wired into one system (see Status and Honest limits). In the design, you lock BTC, you mint dollars; you burn dollars, you get BTC back, with no fiat reserve, no bank account, and no issuer holding your funds — while the insurance fund's key custody is still an open piece, so "no custodian" is not true of the whole system today.

Most BTC-backed dollars keep one trusted point: a bridge federation, a custodian, or a centralized exchange doing the hedge. SATD is designed to remove all three.

## How it works — three pieces

1. **DLC vault on Bitcoin L1.** You lock BTC in a Taproot 2-of-2 address (you + a hedge provider). No wrapped BTC, no bridge. A pre-signed settlement transaction (CET) needs an oracle attestation to release the correct split — but as originally specified the two parties together could also spend the collateral cooperatively through the Taproot key path, which is exactly the collusion hole the 2026-12-17 audit flagged. The v2 guarded vault closes it in regtest — unspendable NUMS key, one leaf requiring user + hedge provider + at least 5 of 7 guard keys, all settlements adaptor-pre-signed — and Bitcoin Core rejected the pair's theft; the live guard service, funding builder, and wiring to the engine do not exist yet ([prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md)).
2. **A DLC hedge, not a perp on a centralized exchange.** The hedge provider locks the same amount of BTC. If BTC falls, it pays you. If BTC rises, you pay it. Both sides are fully collateralized — the provider is effectively a 2x long BTC position, issued as the **BULL2** token.
3. **Issuance on a ZK rollup anchored to Bitcoin, with immutable contracts.** Mint, redeem, rollover, and peg arbitrage are designed as permissionless code, with no admin key, no upgrade proxy, and no governance vote that can freeze redemptions — specified properties of a system that is not deployed, not properties demonstrated today. Forced exit to L1 under sequencer censorship is a design requirement, not a working feature: the remediation added a holder-accessible, block-clocked (1,008 blocks), FIFO forced-redemption queue in emulation, but L1 inclusion proof and a real rollup exit are undemonstrated; censorship resistance remains a plausible conjecture, not a property.

The oracle is the last trust point, and it is minimized, not hidden: **5-of-7 independent oracles** must sign the same price (FROST threshold Schnorr), using a 1-hour TWAP of spot prices from four large spot exchanges (sources A–D in these documents; the exact public endpoints are in the oracle prototype code, since code has to call something real).

## Worked example — verified by simulation

Mint **$10,000 SATD at BTC $90,000**:

- You lock **0.111111 BTC**. The hedge provider locks **0.111111 BTC**. Total locked: 0.222222 BTC ($20,000).
- BTC falls 10% to **$81,000**: you keep **0.123457 BTC = $10,000**. The provider keeps 0.098765 BTC = $8,000 (**-20%**).
- BTC rises 10% to **$99,000**: you keep **0.101010 BTC = $10,000**. The provider keeps 0.121212 BTC = $12,000 (**+20%**).
- BTC falls 50% to **$45,000**: you keep all 0.222222 BTC = $10,000. The provider gets $0.
- BTC rises 100% to **$180,000**: you keep 0.055556 BTC = $10,000. The provider gets $30,000 (+200%).

In the simulated payout, you stay at $10,000 inside the DLC range of [0.5x, 2.0x] the entry price. Rolls are scheduled every 7 days, or early at ±30%, to avoid the edge — a schedule, not a guarantee: a price gap, fee-market congestion, or an absent hedge provider can still carry a vault to or past the edge before a roll lands. In the simulated sideways market (BTC $90,000 → $99,000 → $81,000 → $90,000), you stay at $10,000 with no volatility decay.

## Fees

For $10,000 over 30 days:

| Fee | Rate | Cost |
|---|---|---|
| Mint | 0.10% | $10.00 |
| Stability fee to the hedge provider | 3.00% APY reference only — negotiated per cycle, pre-funded in a BTC buffer, 0 is legal | $24.66 |
| Redeem | 0.10% | $10.00 |
| **Total** | | **$44.66** |

An insurance fund targets 10.5% of supply in BTC, funded from fees, to cover gap crashes. If it is ever exhausted, any remaining shortfall is shared pro-rata by holders at redemption — a transparent haircut, stated up front, not a hidden bailout.

Two findings from the multi-roll simulation (§6.4, §8.1 of the whitepaper): in a sustained downtrend the hedge provider must top up US$ 6,000 per -30% leg on a US$ 10,000 vault — uncapped, US$ 28,000 injected after three legs for a net P&L of -US$ 18,000 — and the fund takes 5.8–17.5 years to build from fee income alone, so it must be seeded to its 10.5% target before the supply cap rises above US$ 100,000.

## Honest limits

SATD is **trust-minimized, not 100% trustless**. That claim would be false for any dollar peg, because the dollar price is external data. The residual trust is:

- **Oracle collusion or failure** — a threshold of oracles signing the same false price could steal up to the DLC range; as specified, the designated-signer outcome grid also tolerates fewer offline oracles than "5-of-7" suggests, and how seven oracles agree on identical price bytes was unspecified.
- **The fungibility gap** — a CET pays fixed addresses of the original parties. Without an enforceable mechanism linking token burn to the L1 payout, a secondary holder's claim and the extinction of settled tokens are accounting, not Bitcoin enforcement.
- **Tails, lag, and liveness** — gap moves outside [0.5x, 2.0x], TWAP lag in a fast crash, hedge-provider walk-away, insurance-fund exhaustion, fee-market congestion, and sequencer censorship can each break the peg or strand an exit with no attacker and no bug.
- **Custody that is not yet designed away** — who holds the insurance fund's keys, and what a tradable BULL2 holder can enforce against the hedge provider of record, are open; "no custodian" is not true of those pieces today.
- **A critical bug** in the DLC, ZK rollup, or BitVM2 code — none of it externally audited — and, on a decades horizon, a cryptographically relevant quantum computer (whitepaper §10.1).

There is also no live deployment, no audit, and no guarantee the numbers hold in production. Supply caps that rise ($100k, then $1M, then $10M) only after audits and clean operating history contradict plain immutability unless the advance conditions are themselves autonomous, on-chain-verifiable code — that state machine is feasible but not implemented, and human judgments ("clean history", a post-mortem) cannot be made autonomous by wording. See [WHITEPAPER.md](WHITEPAPER.md) §10–§12 for risks and the roadmap.

## Run the simulation

The payout math in the whitepaper (§4.3, §5.2, §5.3, §5.4, §5.5, §5.6, §5.7, §6.2, §6.3, §6.4, §6.5, §7.4, §7.5, §8, §8.1) is verified by `simulate.py` and covered by a test suite in `tests/test_simulate.py` (133 tests, standard library only; Python 3.10 or newer). No network calls, no real funds. The same five §8 settlement rows are also reproduced in integer satoshis by the Rust prototype (`prototype/satd-vault`, 98 tests) — see [PHASE1_PLAN.md](PHASE1_PLAN.md) WP2.

```bash
python3 simulate.py --quick   # first look, about a second
python3 simulate.py           # full Monte Carlo reference run
python3 -m unittest discover -s tests -v
```

It prints the settlement table ($81k / $99k / $45k / $180k / $117k), the two-leg rollover ($90k → $117k → $81k), the sideways 30-day path, and the $44.66 fee total — all matching the whitepaper. It also prints the gap-crash table from §8: the 10.5% insurance fund in BTC covers a gap crash down to $42,755 (-52.5%) from a $90,000 entry; a gap to $40,000 leaves a 6.44% haircut after the fund pays, and a gap to $30,000 leaves a 29.83% haircut. The multi-roll chain from §6.4 (three -30% legs: HP injects $28,000, net P&L -$18,000) and the fund build-up/refill table from §8.1 (10.5% target in 5.83–17.50 years, depending on churn) are printed too. The staleness-mitigation comparison from §5.4 is printed as well: on a -30% crash hour the 15-minute TWAP cuts the user's loss from 17.65% to 5.08%, the window-end spot to 0.00%, and re-attestation only helps if the price stops falling or recovers. Two more findings are printed: the circuit-breaker lag from §5.6 (the 20% breaker reads a TWAP, so the within-window reading needs a ±40% spot move in the hour and never fires in a -30%/h crash, while the hour-over-hour reading fires at the second hourly check) and the median robustness from §5.7 (one bad price source cannot move the attested median at all, two can drag it 1.00% without tripping the 1% discard, three own it outright, and a 2-2 frozen-source split now produces no price at all, fail closed — the old fallback attested $76,500 in the crash case). A third finding is printed: the roll cost from §6.5 — rolls are free by decision (2026-12-17), which is what the $44.66 §7.4 table assumes; the charged readings are counterfactuals (mint+redeem: $130.37 per 30 days, fund target in 1.81 years instead of the real 17.50 at zero churn). Measured L1 rolls: v1 sequential 632 vB ($11.38 at 20 sats/vB, minimum economic vault $118,636 at a 0.50%/yr budget), guarded v2 339 vB in regtest ($6.10, minimum $63,635, a floor until buffer outputs are wired); ~275 vB remains a conjecture.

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
| [tests/test_simulate.py](tests/test_simulate.py) | Test suite for the payout, roll-chain, fee, insurance-fund, oracle-staleness, staleness-mitigation, roll-trigger-lag, CET-quantization, hedge-provider-economics, circuit-breaker-lag, median-robustness, and roll-cost math (133 tests) |
| [tests/test_signet_env.py](tests/test_signet_env.py) | Test suite for the WP1 environment check (5 tests) |
| [tests/test_check_docs.py](tests/test_check_docs.py) | Test suite for the documentation consistency check: every Python suite's and the Rust vault's claimed test count is enforced in both README languages, anchors, English/Portuguese table parity, narrative-count and corrected-contradiction traps are checked too (13 tests) |
| [prototype/satd-vault](prototype/satd-vault) | Rust crate (WP2): `VaultTerms`, the 301-CET payout grid in integer satoshis, MuSig2 key aggregation, adaptor signatures, and the hand-rolled CET transaction builder with the real BIP-341 sighash, plus the v2 guarded vault (NUMS key, 5-of-7 guard leaf, 603 tailed outcomes, escrow, decrementing-timelock refunds) proved in Bitcoin Core regtest, plus the bonded-judges bond (EOTS duty statements, pre-signed equivocation slashing, CLTV expiry) also proved in regtest (98 tests) |
| [prototype/RUST_DLC_EVALUATION.md](prototype/RUST_DLC_EVALUATION.md) | rust-dlc 0.8 evaluation: builds as `dlc`, does not build as `dlc-manager` on current stable Rust, and its CET machinery is ECDSA-based, not the spec's Taproot/Schnorr design |
| [scripts/check_signet_env.py](scripts/check_signet_env.py) | WP1 environment check: reports which Signet prerequisites are present on the machine |
| [scripts/check_docs.py](scripts/check_docs.py) | Documentation consistency check: relative links and #fragment anchors, README test counts as the single source, English/Portuguese table parity, required documents linked |
| [prototype/WP1_ENVIRONMENT.md](prototype/WP1_ENVIRONMENT.md) | WP1 preparation: environment-check result, install steps, faucet and key rules |
| [DECISIONS.md](DECISIONS.md) | Decision record 2026-12-15: rollup, BULL2, oracle lag |
| [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) | Audit remediation record (2026-12-17): findings, classification (proven / feasible and implemented / plausible conjecture / impossible today), and state |
| [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md) | Guarded vault v2 design: anti-collusion leaf, trust model, tails, refunds, measured weights, and the named integration gaps |
| [prototype/remediation/BONDED_JUDGES.md](prototype/remediation/BONDED_JUDGES.md) | Bonded judges (2026-12-17): stake and permissionless equivocation slashing on Bitcoin, proved in regtest; exactly what punishment reaches (theft and a false price do not), stake sizing, custodial versus bonded wrapped versus hybrid tribunal, L1/L2/fast-chain costs, and the named integration gaps |
| [prototype/remediation/SECURITY_PROFILE.md](prototype/remediation/SECURITY_PROFILE.md) | Security is the product (2026-12-17): no SATD without full coverage of everything theft can reach, stake as a supply cap, the epoch-cap mirage refused by a patient-coalition test, 13-of-15 disjoint shards at an EXAMPLE 17.308%/yr stake fee (6.923% with risky EXAMPLE yield), dated market comparables, and what the project refuses to do to look cheaper |
| [prototype/remediation/THEFT_TRIBUNAL.md](prototype/remediation/THEFT_TRIBUNAL.md) | The theft tribunal (2026-12-17): theft as set membership — the authorized txids committed before funding, a Bitcoin SPV proof of an out-of-set spend, the witness naming the signers; rehearsed end to end in Core regtest plus a local chain (signing judges slashed, silent judges untouched, victims paid to the wei), measured gas, and the honest price (one tribunal-chain bond, EXAMPLE 24.725%/yr at a 30% margin) and limits (false price still outside, an 18-day challenge window in which a heavier honest chain dismisses a lodged fork, escrow still outside) |
| [prototype/judges](prototype/judges) | Bonded-judge economics and variants: what a coalition can take and the stake that exceeds it, capital per $1 by architecture, bonded-custodian wrapped and hybrid-tribunal simulation, measured contract gas against dated observed prices, local contracts including the Bitcoin SPV verifier, header relay and theft tribunal, the tribunal's measured gas and deadline arithmetic, plus the full-coverage security gate (61 tests) |
| [prototype/backtest](prototype/backtest) | Historical backtest (2026-12-17): the vault cycle replayed unchanged on a real, provenance-gated 4h series, 2020-01-01 to 2026-12-17 (15,255 bars, hash pinned, one declared missing bar); holder loss $0 at closes over 365 legs, worst 7-day window 0.5301x, three dead weeks break the floor, bear-year hedge-provider economics measured, availability the measured failure mode — intra-bar extremes, one-venue USDT closes instead of the median/TWAP, slippage, real hedge-provider behaviour, fee-rate history and snapshot redistribution terms named as still owed (20 tests) |
| [prototype/coverage](prototype/coverage) | Combined subset coverage (2026-12-17): council decision with enumerated numbers — guarded CETs adaptor-locked to the normal 5-of-7 tier only, all 21 subsets × 603 tailed outcomes, 601 distinct transactions, five guard signatures per point, whole-bundle verifier refusing missing subsets/tails, duplicates and reused points; Rust/FROST wiring and regtest remain open, named (22 tests) |
| [prototype/guard](prototype/guard) | Live guard policy as executable emulation (2026-12-17, gap 5, partial): one guard node with its own key and durable burn-first state signs or refuses every live act re-deriving it — setup terms and exact entry price under the pinned set, scripts re-derived, 603 CET splits, the whole 21 x 603 bundle, sequential daily refund slots that cannot be burned early, a cooperative roll only when due with the successor whole and amounts exact to the satoshi, sats-native pro-rata escrow distribution against single-use burn evidence; seven instances, real BIP 340 over re-derived statements, five of seven counted, attacks refused by every honest guard; no transport or real operators, statement signatures not Taproot sighashes, adaptor crypto and buffer outputs still Rust wiring, observer-signed evidence until the bridge (28 tests) |
| [OPERATIONS.md](OPERATIONS.md) | Operator runbook: component map, verified test commands, persistence/backup/restore, incident playbooks, key rules, pre-mainnet checklist (post-v1.0) |
| [prototype/frost](prototype/frost) | Phase 2 threshold oracle prototype: FROST signing (normal 5-of-7 / stress 6-of-7 / fallback 4-of-7 tier keys), per-tier DKG with complaint adjudication wired over the transport (dealer-reveal evidence, reveal caps, broadcasts judged at the coordinator and every endpoint, all-participant verdict-digest agreement before finalization) and a transport/session layer (encrypted round 2 shares, coordinator that cannot decrypt them), signing-session coordinator, attestation v2 price evidence and per-tier outcome attestation (pre-funding nonce announcements, CET adaptor points, opt-in durable burn stores) both wired over authenticated channels where each signer holds only its own share, now carried over loopback-proven TCP socket framing (length-prefixed, deadlines, fail-closed; not production transport), with full signing, DKG (complaint/reveal and verdict-digest broadcasts included), evidence, and outcome sessions driven over loopback sockets in tests plus proactive resharing (zero-constant delta polynomials, complaint disqualification with a reveal cap, same group key) wired over the authenticated peer channels with transcript-digest agreement before derivation, plus identity-key roster rotation certificates signed by both keys, chained from a pinned genesis roster and adopted by live endpoints only between sessions, optionally persisted durably with the chain re-verified from genesis on restore and guarded by a separately kept monotonic anchor that detects state-file rollback and recovers via peer chain import, with every application adapter running on that durable rotated endpoint, plus Round 0 and the v3 fields over the authenticated channels with no v2 mode and downgrade refused (local in-memory emulation; those sessions not exercised over TCP) (463 tests, unaudited) |
| [prototype/cli](prototype/cli) | Phase 1 CLI and local ledger: drives one vault through propose/fund/activate/settle/roll/redeem against a local JSON ledger, Signet only, accounting only — it never holds BTC and mints no token (175 tests) |
| [prototype/satd-oracle](prototype/satd-oracle) | Phase 1 single-oracle attestation tooling: announcement and attestation records for the Signet rehearsal (81 tests) |
| [prototype/keeper](prototype/keeper) | Phase 2 keeper policy prototype: threshold-tier attestation policy, stress-TWAP selection, auto-roll checks (99 tests) |
| [prototype/engine](prototype/engine) | Phase 2 emulated rollup engine: SATD balances, tradable per-vault BULL2 series, fee splitting with fee-sink distribution of the stability fee to the hedge provider, insurance fund, haircuts, rolls, circuit breaker, and the 7-day forced-exit escape in integer cents with an auditable event log, plus a bridge that syncs Phase 1 vault records into the engine, durable single-writer persistence, and signed user intents with replay protection persisted atomically with the ledger (175 tests, emulation only, no deployment) |
| [LICENSE](LICENSE) | MIT |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [SECURITY.md](SECURITY.md) | How to report vulnerabilities |
| [CHANGELOG.md](CHANGELOG.md) | Change history: design, simulation, Signet, and local emulation, by date |

## Decisions

- **Rollup:** decided 2026-12-15 by technical delegation (reversible by the owner) — Citrea as the Phase 2 target, Alpen Strata as fallback, custom BitVM2 rejected; see [DECISIONS.md](DECISIONS.md).
- **BULL2:** decided 2026-12-15 — tradable token from the Phase 2 rollup deployment; Phase 1 stays accounting-only.
- **Oracle lag:** decided 2026-12-15 — 15-minute TWAP when the 1-hour move exceeds 20%, circuit breaker read hour-over-hour; Phase 1 keeps the plain 1-hour TWAP.
- **Build order:** DLC prototype on Signet first, then threshold-oracle testnet, then audit and guarded mainnet.

## Disclaimer

This is a design and prototype repository, not an investment offer and not financial or legal advice. SATD does not exist as a deployed token. The design has not been audited. Numbers are simulations on stated assumptions, not guarantees. Never send funds to any address claiming to be SATD.

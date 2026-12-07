# Satoshi Dollar (SATD) — A Trust-Minimized Bitcoin-Backed Dollar

**Working name:** Satoshi Dollar
**Token:** SATD — 1 SATD = US$ 1.00
**Hedge-provider token:** BULL2 — a 2x long BTC position
**Status:** Design v0.1 — not deployed, no code audited, no mainnet launch
**Language:** American English. Portuguese version: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md).

## Abstract

SATD is a dollar stablecoin backed 1:1 in value by bitcoin, with no bank, no custodian, no wrapped BTC, no centralized exchange, and no governance token with admin powers.

It combines three pieces that already exist separately:

1. **DLC (Discreet Log Contract) on Bitcoin L1** — the BTC never leaves Bitcoin. It is locked in a Taproot 2-of-2 address (user + hedge provider). Only an oracle signature can release the correct split.
2. **A DLC hedge, not a perp on a CEX** — the hedge counterparty also locks BTC. If BTC falls, it pays the minter. If BTC rises, the minter pays it. Both sides are fully collateralized.
3. **Issuance on a ZK rollup anchored to Bitcoin, with immutable contracts** — mint/redeem, peg arbitrage, and liquidation are permissionless code. No admin key, no upgrade proxy, no pause controlled by a company. A censored user can force-exit to L1 via a BitVM2 proof.

The residual trust is explicit and minimal: a 5-of-7 threshold oracle set, and correctness of the DLC / ZK / BitVM code. There is no single custodian, bridge federation, or exchange that can steal or freeze the collateral.

100% trustless in the mathematical sense does not exist for a dollar peg, because the dollar price is external data. SATD is trust-minimized: it only breaks if a majority of independent oracles collude on the same price, or if there is a critical bug in audited code.

---

## 1. The problem

Existing BTC-backed dollars all keep one trusted point:

| Model | Example | Trusted point |
|---|---|---|
| Overcollateralized on a sidechain | DOC (Money on Chain), DLLR (Sovryn) on Rootstock | PowPeg bridge federation (9 pegnatories) + oracle |
| Delta-neutral, CEX hedge | USDe (Ethena), USDh (Hermetica) | Exchange + custodian + issuer; USDh mint is KYC-gated |
| Pure algorithmic, no collateral | UST (Terra) | Confidence only — collapsed in a death spiral |

SATD removes the bridge, the custodian, and the CEX. The BTC stays on L1, the hedge is peer-to-peer in a DLC, and issuance is immutable code on a rollup.

## 2. Design principles

1. **BTC never leaves L1.** No wBTC, tBTC, rBTC, or any wrapped token in the core path.
2. **No single party can move collateral alone.** Every payout needs the oracle attestation.
3. **Both sides of the hedge are fully collateralized.** No credit, no undercollateralized counterparty.
4. **No governance.** Parameters are fixed at deployment. No token vote can change collateral rules, mint a bailout, or freeze redemptions.
5. **Redemption is always open.** Mint can pause if there is no hedge liquidity. Redeem never pauses, except for a short automatic circuit breaker after an extreme oracle move.
6. **Failure is transparent and pro-rata.** If the insurance fund is exhausted in a gap crash, holders share the haircut proportionally. No hidden bailout, no promise of full backing beyond the math in this paper.

## 3. Architecture — three layers

```
User wallet (BTC L1)
   |
   | locks BTC in DLC vault (Taproot 2-of-2)
   v
DLC Vault — Bitcoin L1
  - User locks C BTC, Hedge Provider locks C BTC
  - Oracle set signs price P1 at maturity / roll
  - Payout split is deterministic from P0, P1, C
   |
   | ZK proof of lock (BitVM2-anchored bridge, proof only, no custody)
   v
ZK Rollup (EVM-equivalent, e.g. Alpen Strata / Citrea style)
  - SATD mint / redeem / rollover engine (immutable)
  - BULL2 accounting for hedge providers
  - Insurance fund accounting
   |
   v
SATD token (on the rollup, bridgeable only by burning on the rollup
and proving it on L1 — the rollup never holds user BTC)
```

### 3.1 Why a rollup, and why it does not reintroduce custody

The rollup holds **no BTC**. It only holds accounting: who minted how much SATD against which DLC vault. The BTC is on L1 in the DLC.

If the rollup sequencer censors a user, the user submits a forced-exit transaction on L1 with a BitVM2 / ZK proof of their DLC ownership. The exit window is 7 days. This is the same trust model as a ZK rollup on Ethereum, anchored to Bitcoin security instead.

If the rollup code has a bug, the L1 DLC still cannot be stolen by the rollup operator alone — a payout still needs the oracle signature and the DLC script conditions.

## 4. The DLC vault — the core primitive

### 4.1 Setup

A user wants to mint `M` SATD (in USD).

- Entry price `P0` = BTC/USD at mint, from the oracle TWAP.
- User locks `C = M / P0` BTC.
- A hedge provider (HP) locks the same `C` BTC.
- Total locked `T = 2C` BTC, worth `2M` USD at entry.
- Maturity / roll cycle: 7 days. Early roll if price moves 30% from `P0` (see §6).

The HP is not a custodian. Its BTC is locked in the same 2-of-2 Taproot address. It cannot withdraw early, and neither can the user.

### 4.2 Payout at settlement

At price `P1`, the user must end with exactly `M` USD worth of BTC, and the HP gets the rest:

```
User BTC  = M / P1
HP BTC    = T - M / P1 = 2C - M / P1
User USD  = M  (by construction, for any P1 in range)
HP USD    = T * P1 - M
```

The HP payoff is a **2x long BTC position**:

```
HP return = (P1 / P0 - 1) * 2
```

Check: +10% BTC → HP +20%. -10% BTC → HP -20%. +100% BTC → HP +200%. -50% BTC → HP -100% (zero).

This is the incentive: the HP is a leveraged-long speculator. It provides the hedge because it wants 2x BTC exposure, plus a stability fee (see §7). It is the same role as BPro in Money on Chain, made explicit as a token: **BULL2**.

### 4.3 Worked example — verified by simulation

Mint **US$ 10,000 SATD at P0 = US$ 90,000**.

User locks 0.111111 BTC, HP locks 0.111111 BTC. Total 0.222222 BTC = US$ 20,000.

| BTC price P1 | Move | User gets | HP gets | HP return |
|---|---|---|---|---|
| US$ 81,000 | -10% | 0.123457 BTC = US$ 10,000 | 0.098765 BTC = US$ 8,000 | -20.0% |
| US$ 99,000 | +10% | 0.101010 BTC = US$ 10,000 | 0.121212 BTC = US$ 12,000 | +20.0% |
| US$ 45,000 | -50% | 0.222222 BTC = US$ 10,000 | 0.000000 BTC = US$ 0 | -100.0% |
| US$ 180,000 | +100% | 0.055556 BTC = US$ 10,000 | 0.166667 BTC = US$ 30,000 | +200.0% |
| US$ 117,000 | +30% | 0.085470 BTC = US$ 10,000 | 0.136752 BTC = US$ 16,000 | +60.0% |

The user is always US$ 10,000 inside the range. The HP absorbs all volatility, leveraged 2x.

Simulation: `simulate.py` in this folder reproduces every row above.

### 4.4 Range and why a roll is needed

The DLC payoff is defined only inside `[0.5 * P0, 2.0 * P0]`. Outside that range the formula would give the HP a negative amount, which is impossible.

Example: at US$ 30,000 (-66.7%), total locked is worth only US$ 6,667, even if the HP gets zero. The user would be short US$ 3,333.

That is why there is an early roll at ±30% and an insurance fund (§6, §8). The vault never waits until the edge. It rolls long before the floor or cap is reached, resetting `P0` to the current price.

## 5. Oracle — the last trust point, minimized

### 5.1 Threshold, not a single oracle

- **7 independent oracles**, run by different organizations, on different infrastructure and jurisdictions.
- **5-of-7 threshold Schnorr signature (FROST).** A single oracle cannot sign a price alone. Five must sign the same price to produce one aggregate signature the DLC accepts.
- **Price source:** median of Binance, Coinbase, Kraken, and Bitstamp spot BTC/USD. Each oracle computes it independently. Any source more than 1% from the median is discarded for that round.
- **TWAP:** 1-hour time-weighted average for settlement and roll prices. A 1-minute spot spike cannot trigger a roll or a liquidation.
- **Cadence:** settlement price every 7 days at a fixed UTC time; roll-check price every 1 hour for the ±30% trigger.

### 5.2 Dispute and circuit breaker

- If BTC moves more than 20% in 1 hour, minting pauses automatically for 1 hour and settlement requires 6-of-7 signatures instead of 5-of-7.
- If fewer than 5 oracles sign within 24 hours after maturity, a fallback 4-of-7 is allowed only after a 48-hour timelock, and only to settle (never to mint new vaults).
- Oracle identities, keys, and price feeds are public. Anyone can verify a signature against the published price.

Residual risk, stated plainly: if 5 of 7 oracles collude on a false price, they can steal the difference up to the DLC range. That is the trust assumption. It is strictly weaker than trusting one custodian, one bridge federation, or one exchange, but it is not zero.

## 6. Rollover

### 6.1 Normal roll — every 7 days

At maturity, the old DLC settles at `P1`. The user keeps `M / P1` BTC. The HP keeps the rest. A new DLC is opened immediately at `P0_new = P1`, with each side locking `M / P1` BTC. The user does not need to send a new transaction if they authorize auto-roll at mint; the roll is executed by the rollup contract using the settled funds.

### 6.2 Early roll — at ±30%

If the hourly TWAP moves 30% from `P0` in either direction, the vault rolls early, using the same settlement math.

Worked rollover, continuing the US$ 10,000 example:

- Day 0: mint at US$ 90,000. Each locks 0.111111 BTC.
- Day 5: BTC US$ 117,000 (+30%). Trigger. User keeps 0.085470 BTC (US$ 10,000). HP keeps 0.136752 BTC (US$ 16,000).
- New DLC at US$ 117,000: each locks 0.085470 BTC. HP withdraws its profit: 0.051282 BTC (US$ 6,000).
- Day 7: BTC falls to US$ 81,000 (-30.8% from US$ 117,000). Trigger again. Total locked 0.170940 BTC = US$ 13,846. User keeps 0.123457 BTC (US$ 10,000). HP keeps 0.047483 BTC (US$ 3,846), a -61.5% return on the new leg, which is 2x the -30.8% move.

The user stays at US$ 10,000 through both rolls (minus fees). The HP's 2x leverage compounds per leg, exactly as a leveraged position should.

### 6.3 Sideways market — no decay for the user

BTC US$ 90,000 → 99,000 → 81,000 → 90,000 over 30 days, never triggering a roll (all moves <30% from entry):

| Price | User value | HP value |
|---|---|---|
| US$ 90,000 | US$ 10,000 | US$ 10,000 |
| US$ 99,000 | US$ 10,000 | US$ 12,000 |
| US$ 81,000 | US$ 10,000 | US$ 8,000 |
| US$ 90,000 | US$ 10,000 | US$ 10,000 |

Unlike a daily-rebalanced inverse token (see BTCDOWN), the stablecoin user has no volatility decay. The HP ends flat if BTC ends flat, plus the stability fee it earned.

## 7. Mint, redeem, peg, and fees

### 7.1 Mint

1. User sends BTC to a new DLC vault and selects an HP from the open liquidity pool (or the protocol matches the cheapest HP).
2. The ZK rollup verifies the L1 lock proof.
3. The rollup mints `M` SATD to the user, minus the mint fee.

### 7.2 Redeem

1. User burns `M` SATD on the rollup.
2. The vault closes at the current oracle TWAP `P`.
3. The user receives `M / P` BTC on L1, minus the redeem fee. The HP receives the rest.
4. Redemption is always in BTC, never in fiat USD. SATD is a claim on BTC worth US$ 1, not a claim on a bank dollar.

### 7.3 Peg arbitrage (no peg stability module needed)

- If SATD trades at US$ 0.99 on a DEX, anyone can buy it cheap and redeem it for US$ 1.00 of BTC. Profit US$ 0.01 per SATD.
- If SATD trades at US$ 1.01, anyone can mint new SATD for US$ 1.00 of BTC and sell it for US$ 1.01.
- This arbitrage is permissionless and does not depend on the issuer. It is the same mechanism that holds DAI and Liquity's LUSD near peg, without a centralized stability pool.

### 7.4 Fees — worked cost for US$ 10,000 over 30 days

| Fee | Rate | On US$ 10,000 / 30 days |
|---|---|---|
| Mint fee | 0.10% | US$ 10.00 |
| Stability fee to HP | 3.00% APY | US$ 24.66 |
| Redeem fee | 0.10% | US$ 10.00 |
| **Total** | | **US$ 44.66** |

The stability fee is the HP's base pay for providing the hedge even when BTC is flat. It is algorithmic: if HP liquidity is scarce, it rises (up to 8% APY); if HP liquidity is abundant, it falls (floor 1% APY). It is paid in SATD from mint fees and from a small share of the HP's upside on roll, not printed from nothing.

## 8. Insurance fund

- **Target:** 5% of SATD supply, held in BTC in a separate DLC vault with the same oracle set.
- **Funded by:** 50% of mint/redeem fees + 20% of the stability fee, until the target is reached.
- **Used only when:** a gap move exceeds the roll trigger before a roll can execute — for example a flash crash of more than 50% inside one hour, with the oracle TWAP still settling — and the vault's total BTC is worth less than the SATD minted against it.
- **If the fund is exhausted:** remaining shortfall is shared pro-rata by SATD holders at redemption (a transparent haircut). There is no bailout promise. This is stated in the token terms, not hidden.

Example: supply US$ 10,000,000, fund US$ 500,000. A gap crash leaves a US$ 200,000 shortfall. The fund pays it. SATD stays at US$ 1.00. If the shortfall were US$ 700,000, the fund pays US$ 500,000 and the remaining US$ 200,000 is a 2% haircut on redemption until new fees rebuild the fund.

## 9. Parameters (v0.1)

| Parameter | Value | Why |
|---|---|---|
| Collateral per side | 100% of minted value | Total locked 200%, user capital-efficient at 1:1 |
| DLC range | [0.5x, 2.0x] P0 | HP zero at -50%, user still whole; cap at +100% |
| Roll cycle | 7 days | Short enough to limit oracle drift, long enough to limit fees |
| Early-roll trigger | ±30% from P0 | Well inside the range, leaves 20 points of buffer to the floor |
| Oracle threshold | 5-of-7 FROST, 6-of-7 in stress | No single oracle can lie; stress needs a supermajority |
| Oracle TWAP | 1 hour | Kills single-spike manipulation |
| Mint / redeem fee | 0.10% each | Pays insurance fund + HP |
| Stability fee | 1–8% APY, default 3% | Algorithmic by HP liquidity |
| Insurance target | 5% of supply | Covers a gap crash up to ~5% of supply |
| Forced-exit window | 7 days | L2 censorship escape to L1 |
| Supply caps (phased) | US$ 100k → US$ 1M → US$ 10M | See roadmap; caps are in immutable code per phase |

## 10. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| 5-of-7 oracle collusion | Low, but the core residual risk | Independent oracles, public keys/feeds, 6-of-7 in stress, dispute pause |
| Flash crash >50% in <1h, before roll | Low | ±30% early roll, 1h TWAP, 5% insurance fund, pro-rata haircut as last resort |
| HP liquidity dries up (no one wants 2x long in a bear market) | Medium | Stability fee rises to 8% APY automatically; mint pauses, redeem stays open |
| DLC / Taproot implementation bug | Medium | Rust DLC library, 2 independent audits, formal verification of payout math, bug bounty, phased caps |
| ZK rollup / BitVM2 bug or sequencer censorship | Medium | Forced exit to L1 in 7 days; rollup holds no BTC; DLC still needs oracle signature |
| SATD depegs on secondary markets if redeem is slow | Low | Redeem is on-chain and permissionless; arbitrage in §7.3; redeem fee is only 0.10% |
| Regulatory | Uncertain | No fiat, no bank, no issuer holding user funds; mint/redeem is a smart-contract interaction. Legal review needed per jurisdiction before any public launch. This paper is not legal advice. |

## 11. Comparison

| | SATD (this design) | DOC / DLLR | USDe | BTD (Alpen, announced) |
|---|---|---|---|---|
| BTC leaves L1? | No | Yes, to Rootstock via PowPeg | Yes, to CEX/custodian | No (ZK rollup) |
| Custodian? | No | Bridge federation | Yes, custodians + CEX | No |
| Hedge venue | DLC peer-to-peer | Overcollateralization, no hedge | CEX perp | Overcollateralization |
| Capital efficiency | 1:1 user (200% total) | 150–200% user | 1:1 | ~110–150% user |
| Governance / admin | None, immutable | DAO token | Company | None, immutable |
| Oracle trust | 5-of-7 threshold | Oracle + federation | Company + CEX | Oracle + ZK bridge |
| Live in production? | No — design only | Yes, small TVL | Yes, large | No — testnet |

## 12. Roadmap (proposed)

- **Phase 0 — Spec + simulation (now):** this whitepaper + `simulate.py`. No funds, no testnet.
- **Phase 1 — DLC prototype on Signet:** single-oracle DLC, manual roll, 1 vault, no real value. Prove the payout math on Bitcoin testnet.
- **Phase 2 — Threshold oracle + rollup testnet:** 5-of-7 FROST oracle, auto-roll, mint/redeem on a ZK rollup testnet. Public testnet, bug bounty.
- **Phase 3 — Audit + guarded mainnet:** 2 independent audits + formal verification of the payout formula. Supply cap US$ 100,000 in immutable code. Real BTC, real users, limited.
- **Phase 4 — Scale only on evidence:** 6 months with no insurance-fund draw and no depeg >1% for >1 hour → cap US$ 1,000,000. Another 6 months clean → cap US$ 10,000,000. Any insurance draw pauses scaling until a public post-mortem.
- **Phase 5 — No further scaling without a second audit** after any material change to oracle set, rollup, or DLC library.

## 13. Open decisions (for the project lead)

1. **Name / ticker:** SATD is the working name. Alternatives: DLUSD, Satoshi Dollar.
2. **Rollup choice:** Alpen Strata vs Citrea vs a custom BitVM2 rollup. Alpen is closest to the BTD design; Citrea is live on testnet longer. This choice decides the bridge proof, not the DLC math.
3. **HP token:** should BULL2 be a tradable token (like a 2x long ETF) or internal accounting only? Tradable brings more HP liquidity, but also a second token to maintain.
4. **Build or publish as a proposal first?** The BTCDOWN pattern was: whitepaper + code in public, invite contributors. The same pattern fits here, but with phased caps and audits before any real BTC.

---

## Appendix — formulas

```
C  = M / P0            user lock and HP lock (BTC)
T  = 2C                total locked (BTC)
User(P1) = M / P1      BTC to user at settlement
HP(P1)   = T - M / P1  BTC to HP at settlement
HP return = 2 * (P1 / P0 - 1)
Roll trigger: |P / P0 - 1| >= 0.30
Range: 0.5 * P0 <= P1 <= 2.0 * P0
Stability fee (30d): M * 0.03 * 30 / 365
```

## Disclaimer

This is a design document, not an investment offer and not financial or legal advice. SATD does not exist as a deployed token. No funds should be sent to any address claiming to be SATD. The design has not been audited. The numbers are simulations on the stated assumptions, not guarantees.

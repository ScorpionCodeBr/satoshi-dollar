# Satoshi Dollar (SATD) — A Trust-Minimized Bitcoin-Backed Dollar

**Working name:** Satoshi Dollar
**Token:** SATD — target 1 SATD = US$ 1.00, only inside the bounds stated in this paper; not a guarantee
**Hedge-provider token:** BULL2 — a 2x long BTC position
**Status:** Design + prototypes, audit remediation implemented with named gaps (2026-12-17) — not deployed, no code externally audited, no token, no mainnet launch. "v1.0" named the design documents and prototypes finished against their own stated scope; it never meant a deployable stablecoin, and the 2026-12-17 audits showed the fungible-dollar design did not yet close. See [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md).
**Remediation outcome (2026-12-17).** Where the body below and this paragraph disagree, this paragraph and [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) are newer. The 2-of-2 vault is superseded for any token third parties hold by the guarded vault ([prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md)): unspendable NUMS key, user + hedge provider + at least 5 of 7 guard keys, 603 adaptor-pre-signed outcomes including both tails, holder escrow, decrementing-timelock refunds — proved on Bitcoin Core regtest, with escrow proceeds as declared threshold custody. The oracle gains Round 0 price consensus, an authenticated entry price, no 4-of-7 tier, fail-closed sources, a 900-second stress window including maturity, and 180-second stress freshness (lag in the reference crash: 6.508% in the keeper model, 6.98% in the `simulate.py` model; both labelled in the record). The fee circuit is a pre-funded BTC stability buffer, free rolls, and 50/30/20 mint-redeem fee split; loss is pro-rata, BULL2 is single-cycle, and any holder can queue a block-clocked forced redemption in emulation. Measured rolls: 632 vB v1 sequential, 339 vB guarded (a floor until buffer outputs are wired). **Not one wired system yet**: buffer/HP escrow in the Rust CETs, v3 transport, subset coverage, v2 funding builder, bridge protocol, historical backtest, and fund custody are open, listed exactly in the record. Nothing is deployed, externally audited, or trustless.
**Language:** American English. Portuguese version: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md).

## Abstract

SATD is a design for a dollar stablecoin backed 1:1 in value by bitcoin inside stated bounds, aiming at no bank, no custodian, no wrapped BTC, no centralized exchange, and no governance token with admin powers. Several of those aims are not yet properties: the insurance fund's key custody and a tradable BULL2 holder's enforceable claim are unresolved, and this abstract says so rather than borrowing the finished system's language.

It combines three pieces that already exist separately:

1. **DLC (Discreet Log Contract) on Bitcoin L1** — the BTC never leaves Bitcoin. It is locked in a Taproot 2-of-2 address (user + hedge provider). A pre-signed CET needs an oracle attestation to release the correct split; as originally specified, however, the two parties together could also spend cooperatively through the Taproot key path — the collusion hole found in 2026-12-17. An unspendable internal key (script paths only) is a feasible close on Bitcoin today; the remediation record states what was actually implemented and proved.
2. **A DLC hedge, not a perp on a CEX** — the hedge counterparty also locks BTC. If BTC falls, it pays the minter. If BTC rises, the minter pays it. Both sides are fully collateralized.
3. **Issuance on a ZK rollup anchored to Bitcoin, with immutable contracts** — mint/redeem, peg arbitrage, and liquidation are designed as permissionless code, with no admin key, no upgrade proxy, and no pause controlled by a company — specified properties of an undeployed system, not demonstrated ones. Forced exit under censorship is a requirement, not a demonstrated feature: the emulation covers only the original vault user, after a 7-day attested-clock window, with no L1 release by itself. A holder-accessible, L1-block-anchored queue is the named feasible path, still to be demonstrated.

The residual trust is explicit and minimal: a 5-of-7 threshold oracle set, and correctness of the DLC / ZK / BitVM code. There is no single bridge federation or exchange in the vault path; whether anyone can steal or freeze value depends on the unresolved pieces named below (key-path collusion, fund keys, holder claim), not on this sentence.

100% trustless in the mathematical sense does not exist for a dollar peg, because the dollar price is external data. SATD is trust-minimized by intent, and the honest list of ways it can break is longer than collusion and bugs — most entries need no attacker at all: oracle collusion; oracle failure or non-convergence (how seven oracles agree on identical price bytes, and how many designated signers may be offline); the two DLC parties spending collateral cooperatively through the Taproot key path after mint; a fungible token whose holder has no enforceable claim on a fixed-address CET, and settlement that does not extinguish the token; TWAP lag in a fast move; gap moves outside the DLC range, where the original grid had no L1 exit; hedge-provider walk-away in a deep bear market; insurance-fund exhaustion and its still-unspecified key custody; fee-market congestion against pre-signed transactions; rollup sequencer censorship without a demonstrated holder exit; unaudited-code bugs (no code here is externally audited, so "audited code" names nothing that exists); and, on a decades horizon, a cryptographically relevant quantum computer (§10.1). The 2026-12-17 audit remediation record ([AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md)) classifies each of these as proven, feasible and implemented in simulation/regtest, plausible conjecture, or impossible today. Nothing in this paper should be read as a promise that 1 SATD will equal US$ 1.00 outside the bounds its own math states.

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
2. **No single party can move collateral alone.** Every *pre-signed* payout needs the oracle attestation; the two parties together are the exception the original text missed (cooperative key path), and removing that path is a remediation item, not an assumption.
3. **Both sides of the hedge are fully collateralized.** No credit, no undercollateralized counterparty.
4. **No governance — as a goal with a named contradiction.** Parameters are meant to be fixed at deployment, with no token vote able to change collateral rules, mint a bailout, or freeze redemptions. But supply caps that rise after audits and clean history, pauses pending a post-mortem, and oracle rotation are human judgments; either their advance conditions become autonomous on-chain-verifiable code (feasible, not implemented) or a limited, timelocked safety power is declared. Claiming both plain immutability and judged progression is false, and this paper no longer does.
5. **Redemption is never paused by the circuit breaker.** The breaker pauses *minting* only, for 1 hour, while settlements and redemptions stay open under the raised threshold (§5.2; spec §5.4; the keeper and engine code implement exactly this). Mint can also pause if there is no hedge liquidity. An earlier wording here and in spec invariant I5 said the opposite; it was wrong and is corrected. Honest bound: "never paused" is a protocol rule, not a liveness guarantee — oracle failure, fee congestion, or sequencer censorship can still delay an exit in practice.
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

If the rollup sequencer censors a user, the design *requires* a forced-exit path on L1 with a BitVM2 / ZK proof. What exists today is emulation: only the original vault user, executable after (not within) a 7-day window on an attested clock, releasing no L1 BTC by itself, and nothing for a secondary holder. The feasible path is a public forced-redeem queue anchored to L1 block height with proof of balance inclusion; until demonstrated on a real rollup testnet it is a plausible conjecture, and censorship resistance must not be claimed.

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

In the v0.1 vault the two sides outside the range are not symmetric: below the floor a `default` attestation authorizes the insurance-fund draw and the remaining pro-rata haircut (§8; spec §7), while above the cap there is no settlement CET and no default path — an attestation there is invalid (spec I3), leaving only the timelocked joint refund at maturity + 7 days, which returns each side its own lock and does not honor the dollar split. The 2026-12-17 guarded vault closes the tails with its own pre-signed outcomes, tails included (see [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md) and [prototype/remediation/GUARDED_VAULT.md](prototype/remediation/GUARDED_VAULT.md)); it is not yet wired into one system. Either way, `simulate.py` must not extrapolate the v0.1 formula: `settle()` and the attested price in `settle_at_attested()` raise outside `[0.5 * P0, 2.0 * P0]` (boundaries inclusive), instead of paying the HP negative BTC below the floor or a never-signed CET above the cap.

That is why there is an early roll at ±30% and an insurance fund (§6, §8). In a slow move the vault rolls long before the floor or cap is reached, resetting `P0` to the current price. In a sustained *fast* crash that is not true: the hourly roll check reads the 1-hour TWAP, which lags the spot price so far that the floor is reached before the TWAP trigger can fire — quantified in §6.2 (roll-trigger lag). The roll still fires at the next hourly check, settled at the TWAP; the user is paid at the TWAP while the BTC is worth the lower spot price, so the loss is staleness (§5.3), not a fund shortfall.

## 5. Oracle — the last trust point, minimized

### 5.1 Threshold, not a single oracle

- **7 independent oracles**, run by different organizations, on different infrastructure and jurisdictions.
- **5-of-7 threshold Schnorr signature (FROST).** A single oracle cannot sign a price alone. Five must sign the same price to produce one aggregate signature the DLC accepts.
- **Price source:** median of spot BTC/USD from four large spot exchanges (sources A–D; exact public endpoints in the oracle prototype code). Each oracle computes it independently. Any source more than 1% from the median is discarded for that round.
- **TWAP:** 1-hour time-weighted average for settlement and roll prices. A 1-minute spot spike cannot trigger a roll or a liquidation.
- **Cadence:** settlement price every 7 days at a fixed UTC time; roll-check price every 1 hour for the ±30% trigger.

### 5.2 Dispute and circuit breaker

- If BTC moves more than 20% in 1 hour, minting pauses automatically for 1 hour and settlement requires 6-of-7 signatures instead of 5-of-7.
- If fewer than 5 oracles sign within 24 hours after maturity, a fallback 4-of-7 is allowed only after a 48-hour timelock, and only to settle (never to mint new vaults).
- Oracle identities, keys, and price feeds are public. Anyone can verify a signature against the published price.

Residual risk, stated plainly: if 5 of 7 oracles collude on a false price, they can steal the difference up to the DLC range. That is the trust assumption. It is strictly weaker than trusting one custodian, one bridge federation, or one exchange, but it is not zero.

### 5.3 TWAP lag and attestation staleness (quantified)

The 1-hour TWAP kills single-spike manipulation, but it lags a genuine fast move — and the lag is a real loss, not a rounding error. The CET pays at the attested TWAP while the BTC the user receives is worth the true price at settlement. For a linear move across the window, the TWAP is the midpoint, so a drop of fraction `m` costs the user `m / (2 - m)` of the peg:

| Move in 1 hour | TWAP | User receives | Loss vs peg |
|---|---|---|---|
| -5% | $87,750 | $9,743.59 | 2.56% |
| -10% | $85,500 | $9,473.68 | 5.26% |
| -20% | $81,000 | $8,888.89 | 11.11% |
| -30% | $76,500 | $8,235.29 | 17.65% |
| +30% | $103,500 | $11,304.35 | -13.04% (gain; the HP pays it) |

A delay after the window makes it worse, because the CET payout is fixed at the attested price while the true price keeps moving. After a -30% crash hour (attested $76,500):

| True price at settlement | User receives | Loss vs peg |
|---|---|---|
| $63,000 (no further move) | $8,235.29 | 17.65% |
| $59,850 (10 min more at the same rate) | $7,823.53 | 21.76% |
| $56,700 (-10% more) | $7,411.76 | 25.88% |
| $44,100 (-30% more) | $5,764.71 | 42.35% |
| $31,500 (-50% more) | $4,117.65 | 58.82% |

Two consequences, stated plainly:

1. **Even the spec's own freshness bound costs money.** An attestation may be signed up to 10 minutes after its TWAP window ends (spec §5.3). In a -30%/h crash that maximum allowed staleness adds 4.12 points of user loss (17.65% → 21.76%).
2. **The insurance fund does not cover staleness.** The fund pays only when the vault total, measured at the settlement (attested) price, is worth less than the SATD minted (§8). At an attested $76,500 the vault total is worth $17,000 against $10,000 minted, so the fund's trigger never fires — the user's $4,235.29 loss at a true $44,100 is a staleness loss, not a gap loss. The worst case is the §5.2 fallback path: no 5-of-7 attestation within 24 hours, then a 48-hour timelock, means settlement can be stuck for 72 hours while the price keeps moving; a further -30% in that window costs the user 42.35%.

### 5.4 Staleness mitigations — quantified; (a) decided 2026-12-15

The three candidates from spec §11.6, modeled on the same -30% crash hour ($90,000 → $63,000, linear). Baseline (1-hour TWAP, instant settlement): the user loses 17.65%. Candidate (a) was decided on 2026-12-15 (DECISIONS.md §3) for Phase 2 settlement and roll-check attestations; Phase 1 keeps the plain 1-hour TWAP. The 2026-12-17 audits add that the literal decision left *maturity* attestations on the 1-hour window and that a 9.83% residual loss at maximum freshness delay remains — see the remediation record for what was changed. This section is the evidence that decision was made from.

**(a) 15-minute TWAP when the 1-hour move exceeds 20%.** The attested price is the TWAP of the last 15 minutes of the hour — the midpoint of $69,750 and $63,000, i.e. $66,375 for the -30% hour. The trigger is strict: a move of exactly -20% does *not* fire it.

| Move in 1 hour | 15-min TWAP | User receives | Loss vs peg | Baseline (1h TWAP) |
|---|---|---|---|---|
| -20% (does not fire) | — | $8,888.89 | 11.11% | 11.11% |
| -25% | $70,312.50 | $9,600.00 | 4.00% | 14.29% |
| -30% | $66,375.00 | $9,491.53 | 5.08% | 17.65% |
| -40% | $58,500.00 | $9,230.77 | 7.69% | 25.00% |

With the spec's maximum 10-minute freshness delay (true price $59,850), (a) costs the user 9.83% instead of the baseline 21.76%. The trade-off is honest: a 15-minute TWAP is easier to manipulate than a 1-hour TWAP — a shorter window needs less capital to move — so the rule only shortens the window in stress hours, when the move already exceeds 20%.

**(b) Window-end spot when |spot − TWAP| / TWAP > 10%.** For a linear move of fraction `m` the spot–TWAP gap is `m / (2 − m)`, so the trigger fires for a 1-hour move beyond 18.18%. On a genuine move, settling at the spot removes the lag entirely: the -30% hour settles at $63,000 and the user keeps exactly $10,000. With the 10-minute delay the user loses only 5.00% — the delay move itself, nothing more. The price of that: (b) converts TWAP-lag risk into spot-distortion risk. If the attested spot is pushed off the true price by a fraction `δ`, the user keeps `1 / (1 + δ)` of the peg — a +5% distortion costs 4.76%, +10% costs 9.09%, and a spot pushed *down* 5% pays the user 5.26% at the HP's expense. An attacker would need to distort the spot by more than +21.43% at the window end for (b) to be worse than the 1-hour TWAP baseline in a -30% crash hour. But note the asymmetry: the trigger only fires during a big move, which is exactly when distorting the spot is most profitable — (b) must be paired with a spot source the attacker cannot move cheaply, or the 21.43% headroom is the wrong number to trust.

**(c) Refuse a stale attestation and re-attest a fresh window.** The cost is the delay, and the delay does not buy what it seems to. If the crash continues at -30%/h for the second hour, the fresh TWAP is $53,550 and the user loses 17.65% — the *same* loss, one hour later. If the price goes flat at $63,000 the user is made whole ($10,000); if it fully recovers to $90,000 the user gains 17.65% ($11,764.71), the mirror of the lag. With a further 10-minute delay on a continuing crash, (c) costs 21.76%, identical to the baseline. In short, (c) is a bet on mean reversion, not a fix for a sustained move: it helps only when the move was a spike.

| Rule, -30% crash hour, instant settlement | User receives | Loss vs peg |
|---|---|---|
| Baseline: 1-hour TWAP | $8,235.29 | 17.65% |
| (a) 15-minute TWAP | $9,491.53 | 5.08% |
| (b) Window-end spot | $10,000.00 | 0.00% |
| (c) Re-attest, crash continues | $8,235.29 | 17.65% |
| (c) Re-attest, price flat | $10,000.00 | 0.00% |
| (c) Re-attest, full recovery | $11,764.71 | -17.65% (gain) |

With the maximum 10-minute freshness delay the same ranking holds: baseline 21.76%, (a) 9.83%, (b) 5.00%, (c) continuing crash 21.76%. The ranking is the Phase 2 decision's input, not the decision: (a) is the conservative improvement, (b) is the strongest if the spot source can be trusted under stress, (c) is only worth having if the design is willing to bet that fast moves revert.

All numbers verified by `simulate.py` (`twap_window`, `short_twap_user_frac`, `short_twap_applies`, `spot_trigger_move`, `spot_distortion_user_frac`, `reattest_user_frac`, `settle_at_attested`) and covered by 13 tests in `tests/test_simulate.py` (plus the 9 staleness tests of §5.3).


### 5.5 CET quantization — a second, much smaller rounding

On top of the TWAP lag, settlement rounds the attested price to the nearest CET — prices are quantized in 0.5% steps of `P0` (spec §4.2), 301 CETs per vault. The steps are absolute fractions of `P0`, so the relative error grows as the price falls: the worst-case loss is `(step / 2) / (P_q / P0)` — 0.50% at the floor step, 0.25% at the peg, 0.125% at the cap. The v0.1 spec first stated a flat "at most 0.25%"; that holds only at the peg and is corrected in spec §4.2. The mean absolute error over a uniformly distributed settlement price is 0.116%, and nearest rounding is symmetric (zero-mean). Floor rounding would be one-sided in the user's favour and twice as large (up to 1.00% at the floor, paid by the HP), so nearest rounding stays the rule. The sub-satoshi `floor()` in the payout loses less than 0.000005% on a $10,000 mint — negligible.

Scale: quantization is second-order next to the 17.65% TWAP lag, but 0.50% is half of Phase 4's 1% depeg budget. If depegs are measured at settlement, 0.25% steps (601 CETs, worst 0.25% at the floor) are the cheap way to buy the headroom back — a Phase 2 option, not decided here.

| Step | CETs | Worst error, floor | Worst error, peg | Worst error, cap | Mean error over range |
|---|---|---|---|---|---|
| 0.1% | 1,501 | 0.10% | 0.05% | 0.025% | 0.023% |
| 0.25% | 601 | 0.25% | 0.125% | 0.0625% | 0.058% |
| 0.5% (v0.1) | 301 | 0.50% | 0.25% | 0.125% | 0.116% |
| 1% | 151 | 1.00% | 0.50% | 0.25% | 0.231% |
| 2% | 76 | 2.00% | 1.00% | 0.50% | 0.462% |

All numbers verified by `simulate.py` (CET quantization section: `cet_count`, `quantized_price`, `cet_user_frac`, `cet_max_error_frac`, `cet_mean_abs_error_frac`, `cet_range_mean_abs_error_frac`, `satoshi_floor_loss_frac`) and covered by 11 tests in `tests/test_simulate.py` (`TestCETQuantization`).

### 5.6 Circuit-breaker lag — the 20% breaker reads a TWAP

§5.2's breaker fires when "BTC moves more than 20% in 1 hour (TWAP)". The parenthetical matters, because a TWAP move is not a spot move — and the spec does not pin which comparison the breaker reads. Two readings, 2x apart:

- **(a) Within-window:** the hour's TWAP against the price at the window start. For a linear move of fraction `m` the TWAP is the midpoint, so it moves `m / 2`: the breaker needs a sustained spot move beyond ±40% in the hour. A -30%/h crash moves the TWAP only -15%, so the breaker never fires during it — minting does not pause and settlement stays 5-of-7 while the user is losing 17.65%.
- **(b) Hour-over-hour:** this hour's TWAP against the previous hour's TWAP. Under a sustained linear move both TWAPs are midpoints of adjacent legs, so consecutive TWAPs differ by the full hourly move `m`: the breaker fires at `|m| > 20%` — but only at the second hourly check, since the first hour has no previous TWAP to compare against (against a flat pre-crash TWAP it reads -15%).

| Spot move in 1 hour | Within-window TWAP move | Breaker (a) | Hour-over-hour TWAP move | Breaker (b) |
|---|---|---|---|---|
| -30% | -15% | silent | -30% | fires (hour 2) |
| -40% | -20% | silent (strict >) | -40% | fires |
| -41% | -20.5% | fires | -41% | fires |
| +30% | +15% | silent | +30% | fires (hour 2) |
| +50% | +25% | fires | +50% | fires |

Two consequences, stated plainly:

1. **The "20%" in the headline is the hour-over-hour reading.** Under the within-window reading the breaker is a ±40%/h device, and the -30%/h crash hour — this paper's central stress case — never triggers it.
2. **Firing changes nothing about the settlement.** It pauses minting for an hour and raises the threshold to 6-of-7; the user still settles at the TWAP and still loses the staleness amount. The breaker protects future minters, not the vault being settled.

The reading was pinned on 2026-12-15 (DECISIONS.md §3): hour-over-hour (b) for the circuit breaker, while the within-hour move is the separate trigger that shortens the TWAP window in §5.4. Two different 20% comparisons, and they must never share one symbol. Phase 1 keeps the plain 1-hour TWAP.

All numbers verified by `simulate.py` (`breaker_twap_move_within_window`, `breaker_spot_move_needed`, `breaker_fires_within_window`, `hour_over_hour_twap_move`, `breaker_fires_hour_over_hour`) and covered by 8 tests in `tests/test_simulate.py` (`TestCircuitBreakerLag`).

### 5.7 Median robustness — what one bad price source can and cannot do

Each oracle takes the median of the four spot sources and discards any source more than 1% from that median (spec §5.2). The median is robust, but how robust depends on how many sources are bad. Honest price $90,000:

| Bad sources | Push | Attested price | Drag | Discard |
|---|---|---|---|---|
| 1 of 4 | +5% | $90,000 | 0.00% | pushed source discarded |
| 2 of 4 | +2% | $90,900 | +1.00% | nothing discarded (0.99% from median) |
| 2 of 4 | +5% | **no price** | — | fewer than three agree, fail closed (old fallback: $92,250) |
| 3 of 4 | +2% | $91,800 | +2.00% | honest source discarded instead |
| 3 of 4 | +5% | $94,500 | +5.00% | honest source discarded instead |

Why one bad source cannot move the median: with four sources the median is the mean of the middle two, and a single pushed source is an extreme, never one of the middle two — whatever the size of the push. With three sources present a large push leaves two survivors and the fail-closed rule refuses. Two bad sources have a drag supremum of **1.0101% up / 0.9901% down** — not the round 1.00% an earlier version of this section printed, which was only the +2% example in the table (at exactly +2% they sit 0.99% from the moved median and survive). With tolerance `t` the cap is `t/(1-t)` up and `t/(1+t)` down, honest sources equal: the median may move until an honest print sits exactly `t` from it. Four sources present, the bad pair must be pushed twice the drag (+2.0202% / -1.9802%); three present, the push is the drag itself. It is a supremum, not a maximum — the exactly constructed boundary is refused by the float comparison in both implementations — and unequal bad sources never beat it. Past it the round refuses instead of moving further: two sources pushed -2% put the median at $89,100, where the same $900 gap is 1.01% of the lower median, so fewer than three venues agree and there is no price (the old fallback attested $89,100). An honest spread moves the cap and is not measured by this table. Three bad sources own the median outright: the drag is the full push, and the discard fires on the honest source instead.

Two more cases, from the same rule:

- **Frozen source in a crash.** True price $63,000, one source frozen at $90,000: attested $63,000, 0.00% drag — the median ignores it. Two frozen sources: a 2-2 split, the median ($76,500) sits between the clusters, every source is 17.65% from it, and since 2026-12-17 that round produces **no price** (the old fallback attested $76,500, 21.43% above the true price).
- **Honest spread, small push.** $89,000 / $90,000 / $91,000, middle pushed +0.56%: the old rule attested +0.84% from two survivors; two survivors is now no price.

Headline: the price feed tolerates a minority of bad sources, not a majority — the same shape as the 5-of-7 oracle trust assumption. One bad source is free; two cost up to 1.0101% up / 0.9901% down, honest sources equal (or no price, past the boundary); three cost whatever they claim. The empty-set corner is defined since 2026-12-17: fail closed, identically in the oracle and the simulation, at a stated liveness cost (three venues present, one outlier: no price).

All numbers verified by `simulate.py` (`median_price`, `attested_median`, `source_drag_frac`) and covered by 12 tests in `tests/test_simulate.py` (`TestMedianRobustness`); the cap, its boundary in both implementations, and every row of this table and the spec's are re-derived and locked by `prototype/backtest/tests/test_spec_median_table.py` (2026-12-18).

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

#### Roll-trigger lag — the TWAP roll vs the floor

The worked example above moves 30% over days, so the hourly TWAP check sees it in time. In a sustained *fast* move it does not. The TWAP over the window starting at the move is the midpoint of the move so far, so it crosses the ±30% trigger only when the spot price has moved ±60%: the trigger fires after `2 × 0.30 / |m|` hours of a sustained linear move at `m` per hour, and the spot price at that moment is always 0.40 × `P0` in a crash (1.60 × `P0` in a pump), whatever the rate. The DLC floor (0.50 × `P0`) is hit after `0.50 / |m|` hours — always before the trigger, at any crash rate. A -30%/h crash needs 2.00 h for the TWAP to cross -30%, but hits the floor after 1.67 h; a -80%/h crash needs 0.75 h and hits the floor after 0.62 h. The upside is asymmetric: the cap (2.00 × `P0`) is hit after `1.00 / m` hours, after the trigger, so a pump always rolls before the cap.

Hour-by-hour roll checks (price linear inside each hour, compounding across hours):

| Move | Roll fires | TWAP at roll | Spot at roll | User | HP |
|---|---|---|---|---|---|
| -30%/h | Hour 2 | $53,550 (-40.5%) | $44,100 (0.49×, below floor) | $8,235.29 | $1,564.71 (-84.4%) |
| -15%/h | Hour 3 | $60,148 (-33.2%) | $55,271 (0.61×) | $9,189.19 | $3,093.31 (-69.1%) |
| -10%/h | Hour 4 | $62,330 (-30.7%) | $59,049 (0.66×) | $9,473.68 | $3,648.32 (-63.5%) |
| +30%/h | Hour 2 | $134,550 (+49.5%) | $152,100 (1.69×, below cap) | $11,304.35 | $22,495.65 (+125.0%) |

The failure mode is speed, not size: a slow crash rolls in time, a fast one rolls after the floor. Note the per-hour user fraction is the same every hour for a constant rate — the delayed roll shows up in the HP balance and in how far below the floor the spot has travelled. This is a second reason the spot-trigger candidate (§5.4 (b)) matters: it fires when the spot move reaches 18.18%, i.e. after 0.61 h of a -30%/h crash, before the floor at 1.67 h. That is quantified evidence for the Phase 2 decision, not the decision itself — the v0.1 rule stays the 1-hour TWAP.

All numbers verified by `simulate.py` (`roll_twap_crossing_hours`, `price_at_twap_roll_crossing`, `floor_crossing_hours`, `cap_crossing_hours`, `floor_before_twap_roll`, `roll_lag_path`) and covered by 11 tests in `tests/test_simulate.py`.

### 6.3 Sideways market — no decay for the user

BTC US$ 90,000 → 99,000 → 81,000 → 90,000 over 30 days, never triggering a roll (all moves <30% from entry):

| Price | User value | HP value |
|---|---|---|
| US$ 90,000 | US$ 10,000 | US$ 10,000 |
| US$ 99,000 | US$ 10,000 | US$ 12,000 |
| US$ 81,000 | US$ 10,000 | US$ 8,000 |
| US$ 90,000 | US$ 10,000 | US$ 10,000 |

Unlike a daily-rebalanced inverse token (see BTCDOWN), the stablecoin user has no volatility decay. The HP ends flat if BTC ends flat, plus the stability fee it earned.

### 6.4 HP top-up obligation across rolls — verified by simulation

A roll does not just reset the price — it resets the HP's capital. After every leg, each side must lock `M / P1` BTC in the new vault. If the HP's payout is smaller than the new lock, the HP must top up the difference from its own funds; if larger, it withdraws the profit. The top-up is therefore **uncapped in a sustained downtrend**: each -30% leg costs the HP a fixed 60% of the leg notional, and the HP must keep injecting fresh capital to keep the vault alive.

Sustained downtrend, three -30% legs (BTC US$ 90,000 → 63,000 → 44,100 → 30,870, -65.7% total), US$ 10,000 vault:

| Leg | BTC price | HP payout | HP top-up | HP injected so far |
|---|---|---|---|---|
| 1 | US$ 63,000 (-30%) | US$ 4,000 | US$ 6,000 | US$ 16,000 |
| 2 | US$ 44,100 (-30%) | US$ 4,000 | US$ 6,000 | US$ 22,000 |
| 3 | US$ 30,870 (-30%) | US$ 4,000 | US$ 6,000 | US$ 28,000 |

The user stays at US$ 10,000 through all three legs. The HP injected US$ 28,000 in total, holds US$ 10,000 in the vault, and its net P&L is **-US$ 18,000 (-180% of its initial US$ 10,000 capital, -64.3% of total injected)**. A plain 2x long from US$ 90,000 to US$ 30,870 would have been liquidated at -50%; the roll structure keeps the HP alive, but only while it keeps funding the top-ups.

The chain P&L is the **sum of the per-leg 2x returns on a fixed US$ 10,000 notional, not 2x the total move**. Down then up — US$ 90,000 → 63,000 → 81,900 (BTC -9.0% total) — leaves the HP flat (net P&L US$ 0): it tops up US$ 6,000 on the down leg and withdraws US$ 6,000 on the up leg. A continuous 2x long would be -18% on the same path. The roll resets the leverage base at every leg, which is what makes the HP's loss per leg a fixed US$ 6,000 in either direction.

Consequence, already in the interface spec ([DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) §6.2): **a roll fails closed if the HP cannot top up**. The vault settles, does not reopen, and the user's SATD is redeemable immediately. Minting of new vaults pauses until a hedge provider with enough capital posts collateral. This is a liveness limit on minting, not a solvency risk for existing holders — the user is still made whole at settlement.

### 6.5 Roll cost — the fee the design never prices — verified by simulation

The whitepaper §7.4 table prices one mint and one redeem per 30 days. But the maturity clock is 7 days, so a holder who stays 30 days goes through ~4.3 rolls and a holder who stays a year through ~52 — and neither the whitepaper nor the spec ever says whether a roll charges a fee. The spec says only that the new vault "inherits the same `M`, the same fee schedule" (§6.2) — a schedule, not a charge. Three readings, priced on the same US$ 10,000 vault:

| Reading | Fee per roll | 30-day cost (§7.4 basis) | Annual roll cost | User after 52 rolls (if user pays) | Holding cost / yr |
|---|---|---|---|---|---|
| (a) Free roll | 0 | US$ 44.66 | 0.00% | US$ 10,000.00 | 3.00% APY |
| (b) Mint fee on the new vault | 0.10% | US$ 87.51 | 5.21% | US$ 9,493.04 | 8.21% APY |
| (c) Redeem + mint | 0.20% | US$ 130.37 | 10.43% | US$ 9,011.31 | 13.43% APY |

The §7.4 table is only true under reading (a). Under (c) the 30-day cost is 2.9x the table, and a holder who pays the roll fee loses 9.89% of the peg in a year to roll fees alone, before the 3% stability fee — the "stable" coin bleeds a tenth of its value a year. The roll count is not the escape hatch: a Monte Carlo of daily log returns (2,000 paths) finds ~52 rolls a year at any volatility up to 80% (mean 52.00, max 53) and 52.84 at 120% vol — the maturity clock dominates, early rolls add less than one a year even in a wild market. (Daily closes understate intraday crossings slightly, so these are lower bounds on the early-roll rate.)

Who pays is equally undecided, and the two natural payers bound the damage. If the **user** pays, the fee compounds off the user's balance (`M * (1 - f)^N`). If the **HP** pays, it comes straight off the HP's expected return in §7.5 and moves the walk-away threshold up: at 80% volatility the drift below which a rational HP walks away moves from **−33.5%/yr** (free rolls) to **−30.9%** under (b) and **−28.3%** under (c). Either way the cost is real — the only question is whose balance sheet it lands on.

The same fees that bleed the holder build the insurance fund, because the fund takes 50% of mint/redeem fees. At zero churn the fund grows 0.60% of supply a year under (a) — 17.50 years to the 10.5% target — but 3.21%/yr under (b) (3.27 years) and 5.81%/yr under (c) (1.81 years). The trade-off is one number, not two: charging roll fees buys a funded insurance fund in under two years (1.81 years under (c), not under one — an earlier sentence here carried over the old 5% target's arithmetic) and charges the holder up to 13.43% a year for it; free rolls keep holding cheap and leave the fund dependent on the seed (§8.1).

On top of the protocol fees, rolls touch L1. Measured, not budgeted (2026-12-17): the v1 sequential roll actually executed on Signet is **632 vB** (212 vB CET + two 210 vB funding transactions; base 518 vB) — the old ~370 vB WP2 estimate missed a funding transaction — and the guarded v2 single-transaction roll is **339 vB** in regtest, a floor until the stability-buffer outputs are wired. At 20 sats/vB and $90,000 that is $11.38 vs $6.10 per roll, 5.93% vs 3.18% of a $10,000 vault a year; minimum economic vaults at a 0.50%/yr budget are $118,636 and $63,635. ~275 vB for a cooperative v1 shape remains a conjecture. The roll cadence, not the fee schedule, is the binding cost driver.

Decided 2026-12-17: protocol rolls are fee-free (reading (a)); the charged readings above are counterfactuals kept because they price the decision. Who pays the L1 fee must still be stated in the vault terms — an HP cannot price the hedge until it knows whether it pays it.

Run `python3 simulate.py` to reproduce this section, or `python3 -m unittest discover -s tests -v` for the full test suite.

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

### 7.5 Hedge-provider economics — Monte Carlo, verified by simulation

The fee is the HP's *stated* pay, but the HP's real return is the 2x position itself. The question the design has to answer honestly is: **does anyone want this job?** The simulation runs one HP vault for a year of weekly rolls (52 legs, each a fresh US$ 10,000 notional at 2x), with weekly log returns drawn from N(μ/52, σ²/52) at σ = 80% annual volatility, 20,000 paths, seed 20261209, in `simulate.py` (`hp_year_paths`). The HP's outside option is holding US$ 10,000 of BTC 1x for the year. The 3% APY stability fee accrues weekly on the notional. Two modelling notes: weekly steps ignore the intra-week ±30% roll trigger — a trigger only *splits* a leg, so annual totals are exact and drawdown statistics are slightly conservative; and the HP is assumed to always top up inside the year, with the walk-away decision analysed separately below.

| BTC log drift / yr | HP mean | HP median | HP p10 | HP p90 | Hold mean | Hold median | Paths ever below -100% | HP beats hold | Gross top-ups / yr | Peak extra capital (mean / median) | Break-even fee |
|---|---|---|---|---|---|---|---|---|---|---|---|
| -50% | -32.6% | -33.6% | -234.6% | +172.8% | -16.7% | -39.3% | 55.7% | 51.4% | 478% | 133% / 115% | +18.9% APY |
| -20% | +27.4% | +26.3% | -175.8% | +233.9% | +12.4% | -18.1% | 43.1% | 64.7% | 449% | 103% / 83% | -12.0% APY |
| 0% | +67.6% | +66.5% | -136.4% | +274.9% | +37.3% | +0.0% | 34.9% | 72.7% | 430% | 86% / 66% | -27.3% APY |
| +20% | +107.9% | +106.8% | -96.9% | +316.0% | +67.7% | +22.2% | 27.7% | 78.1% | 412% | 72% / 52% | -37.2% APY |
| +50% | +168.7% | +167.6% | -37.3% | +378.0% | +126.4% | +64.9% | 18.8% | 81.6% | 386% | 55% / 36% | -39.3% APY |

Monte Carlo means agree with the closed forms within 0.4 points (HP mean ex-fee = 2 × 52 × (exp(μ_w + σ_w²/2) − 1); hold mean = exp(μ + σ²/2) − 1), so the table is the analytic expectation plus the distribution around it — the distribution is the point.

**Finding 1 — the HP is a volatility harvester, not a yield earner.** Each weekly roll re-opens the vault at a fixed US$ 10,000 notional: after a down leg the HP tops up (buys the dip), after an up leg it withdraws (sells the rally). That weekly buy-low-sell-high is worth about σ²/2 per year in expected log terms, doubled by the 2x leverage. In a flat year the HP expects **+67.6%** against **+37.3%** for holding BTC 1x, and beats holding on 72.7% of paths — *even at a zero stability fee*. The break-even fee is negative in every flat-to-up scenario (−27.3% in a flat year): the fee is not what makes the job pay. The job pays because the roll structure harvests volatility.

**Finding 2 — the fee cannot save a bear market.** In a −50% log-drift year the fee that would equalise the HP's mean return with holding is **+18.9% APY**, above the design's 8% cap. The 1–8% band is nearly irrelevant to the HP's decision in either direction: it is unneeded in flat-to-up years and insufficient in a deep bear year. The honest statement is that HP liquidity is a *market-regime* resource, not a fee-tunable one.

**Finding 3 — the walk-away threshold.** At a roll after a −30% leg, the HP keeps a US$ 4,000 payout or injects US$ 6,000 to continue. A risk-neutral HP continues only while the expected 1-year P&L of a fresh vault is positive, which holds while BTC's log drift stays above **−33.5%/yr at the 3% fee** and **−36.0%/yr at the 8% cap** (closed form μ* = 52 × (ln(1 − fee/104) − σ²/104); the Monte Carlo brackets it: mean P&L negative at −35%, positive at −30%). The fee band buys only ~2.5 points of drift tolerance. Below about −34% drift, rational HPs walk at the first −30% roll — and the design's answer is the one already in §6.4: the vault settles, the user is made whole, mint pauses, redeem stays open. That is the real fallback, not the fee.

**Finding 4 — path risk: the HP needs deep pockets.** The mean is flattering; the path is brutal. Even in a flat year, **34.9%** of HPs at some point lose more than their entire initial US$ 10,000 (cumulative P&L below −US$ 10,000), the 10th percentile year is **−136.4%**, and gross top-ups average **430% of initial capital** (US$ 43,000 on a US$ 10,000 vault) over 52 rolls. The typical HP must have about **US$ 6,600 of spare capital** (median peak extra capital) beyond its initial lock ready to inject at the worst point of the year — US$ 8,600 on average. A small HP with exactly US$ 10,000 and no reserve gets stopped out by the path, not by the expectation. HP recruitment is therefore a *capital* problem, not a fee problem: the design needs HPs with reserves, or a BULL2 market that spreads the position across many holders (decided 2026-12-15: BULL2 tradable, §13).

Run `python3 simulate.py` to reproduce this table, or `python3 -m unittest discover -s tests -v` for the full test suite.

## 8. Insurance fund

- **Target:** 10.5% of SATD supply, held in BTC in a separate reserve vault. The fund is **not** a DLC vault: a DLC needs a counterparty, and the fund has none — it is a reserve of plain BTC, spent only on an oracle-attested default (spec §7).
- **Funded by:** 50% of mint/redeem fees + 20% of the stability fee, until the target is reached. Fee income accrues in SATD on the rollup and is converted to BTC by redeeming that SATD for BTC through the normal redeem path (§7.2); the BTC is swept into the fund vault.
- **Used only when:** a gap move exceeds the roll trigger before a roll can execute — for example a flash crash of more than 50% inside one hour, with the oracle TWAP still settling — and the vault's total BTC is worth less than the SATD minted against it.
- **If the fund is exhausted:** remaining shortfall is shared pro-rata by SATD holders at redemption (a transparent haircut). There is no bailout promise. This is stated in the token terms, not hidden.

**Correction (adversarial review, 2026-12-09, finding C2).** v0.1 stated the 5% fund "exactly covers a gap crash down to US$ 42,750" — that treated the fund as a constant US$ 500,000. But the fund is held in BTC, so in the crash it insures against, its own value falls in proportion to the price: a fund of BTC worth 5% of supply at entry is worth only 2.375% of supply at US$ 42,750, and pays US$ 237,500 against a US$ 500,000 shortfall. The fund's coverage is `fund_frac * (P1 / P0)` against a shortfall of `1 - 2 * (P1 / P0)`, so a 5% BTC fund breaks even only at US$ 43,902, and fully covering a gap to US$ 42,750 needs 10.53% of supply in BTC at entry prices. The target is therefore **10.5% of supply**, not 5% — and every fund number in this section, §8.1, §9, §10, §12, and the spec is restated on that basis. The old numbers are kept below as the corrected comparison, so the error stays visible.

Example: supply US$ 10,000,000, fund 10.5% in BTC at entry (11.67 BTC, US$ 1,050,000 at US$ 90,000). A gap crash to US$ 42,750 leaves a US$ 500,000 shortfall; the fund pays US$ 498,750 (its BTC marked at US$ 42,750) and the remaining US$ 1,250 is a 0.01% haircut. A gap to US$ 40,000 leaves a US$ 1,111,111 shortfall; the fund pays US$ 466,667 and the remaining US$ 644,444 is a 6.44% haircut until new fees rebuild the fund.

### Gap-crash table — verified by simulation

A gap crash jumps below the DLC floor before a roll can execute, so the shortfall is real: the vault's total BTC is worth less than the SATD minted against it. Per US$ 10,000 vault minted at US$ 90,000, with a fund of 10.5% of supply in BTC at entry:

| BTC price P1 | Move | Vault total | Shortfall | Fund pays (BTC marked at P1) | Haircut |
|---|---|---|---|---|---|
| US$ 45,000 | -50.0% | US$ 10,000 | US$ 0 | US$ 0 | 0.00% |
| US$ 42,750 | -52.5% | US$ 9,500 | US$ 500 | US$ 499 | 0.01% |
| US$ 40,000 | -55.6% | US$ 8,889 | US$ 1,111 | US$ 467 | 6.44% |
| US$ 30,000 | -66.7% | US$ 6,667 | US$ 3,333 | US$ 350 | 29.83% |

For comparison, the v0.1 5% fund, correctly modelled in BTC (5.56 BTC per US$ 10,000,000 supply): at US$ 42,750 it pays US$ 237,500 and leaves a 2.63% haircut (the paper claimed 0%); at US$ 40,000 it pays US$ 222,222 and leaves 8.89% (claimed 6.11%); at US$ 30,000 it pays US$ 166,667 and leaves 31.67% (claimed 28.33%). Its break-even price is US$ 43,902, not US$ 42,750. The shortfall fraction is `1 - 2 * (P1 / P0)`, so it grows twice as fast as the price falls below the floor — and the fund's own value shrinks at the same rate, which is why the target had to roughly double. The fund is a buffer for moderate gaps, not a guarantee against an extreme one: fully covering a gap to US$ 30,000 would need a fund of 100% of supply in BTC. This is why the ±30% early roll and the 1-hour TWAP matter: the vault should never sit at the floor waiting for a gap.

### 8.1 Fund build-up and refill speed — verified by simulation

The fund starts at zero. Its income is 20% of the stability fee (3% APY default) plus 50% of the mint and redeem fees (0.10% each) on turnover. That is slow money: on a US$ 10,000,000 supply, the fund grows **0.60% of supply per year with no turnover, 0.70% with the whole supply turning over once a year, 1.10% at 5x annual churn, and 1.80% at monthly full turnover (12x churn)**.

| Annual churn (supply minted AND redeemed) | Fund income | Years to reach the 10.5% target from zero |
|---|---|---|
| 0x (no turnover) | 0.60% of supply / yr (US$ 60,000) | 17.50 |
| 1x | 0.70% / yr (US$ 70,000) | 15.00 |
| 5x | 1.10% / yr (US$ 110,000) | 9.55 |
| 12x (monthly full turnover) | 1.80% / yr (US$ 180,000) | 5.83 |

A draw is equally slow to refill. After a US$ 200,000 draw (fund US$ 1,050,000 → US$ 850,000 on a US$ 10,000,000 supply), refilling the US$ 200,000 takes **3.33 years at zero churn, 2.86 at 1x, 1.82 at 5x, and 1.11 at 12x**.

Design consequence: **the fund must be seeded to its 10.5% target before the supply cap rises above US$ 100,000** (see §12, Phase 3). Launching at the US$ 100,000 cap with an empty fund would leave the first holders with no gap-crash buffer for years. Seeding can come from the launch allocation (e.g. the founding hedge providers post the first 10.5% as part of their collateral) or from holding the cap at US$ 100,000 until fee income builds the fund — the mechanism is a Phase 3 decision, but the requirement is in the design now: no cap raise without a full fund.

Run `python3 simulate.py` to reproduce this table, or `python3 -m unittest discover -s tests -v` for the full test suite.

## 9. Parameters (v0.1)

| Parameter | Value | Why |
|---|---|---|
| Collateral per side | 100% of minted value | Total locked 200%, user capital-efficient at 1:1 |
| DLC range | [0.5x, 2.0x] P0 | HP zero at -50%, user still whole; cap at +100% |
| Roll cycle | 7 days | Short enough to limit oracle drift; "long enough to limit fees" holds only if rolls are fee-free — see §6.5 |
| Early-roll trigger | ±30% from P0 | Well inside the range, leaves 20 points of buffer to the floor |
| Oracle threshold | 5-of-7 FROST, 6-of-7 in stress | No single oracle can lie; stress needs a supermajority |
| Oracle TWAP | 1 hour | Kills single-spike manipulation |
| Attestation freshness | TWAP window ends ≤10 min before signing | Bounds staleness; even the max costs +4.12 points of user loss in a -30%/h crash (§5.3) |
| Circuit breaker | >20% in 1h (TWAP) | Reads the TWAP: the within-window reading needs a ±40% spot move in the hour, the hour-over-hour reading needs ±20% — pinned 2026-12-15: hour-over-hour for the breaker, within-hour only to shorten the TWAP (§5.6, DECISIONS.md §3) |
| Oracle price source | Median of 4, discard >1% from median | 1 bad source: 0.00% drag; 2: up to 1.0101% up / 0.9901% down, honest sources equal; 3: the full push; a 2-2 split empties the discard set (§5.7) |
| Mint / redeem fee | 0.10% each | Pays insurance fund + HP |
| Stability fee | 1–8% APY, default 3% | Algorithmic by HP liquidity — but §7.5 shows the band barely moves HP participation: it is unneeded in flat-to-up years and insufficient in a deep bear |
| HP walk-away threshold | ≈ −34% BTC log drift/yr at 3% fee (−36% at 8%) | Below it a rational HP keeps the US$ 4,000 payout at a −30% roll instead of injecting US$ 6,000 (§7.5) |
| Insurance target | 10.5% of supply (BTC at entry price) | Covers a gap crash to US$ 42,755 (-52.5%) from entry; a 5% BTC fund would break even only at US$ 43,902 and leave a 2.63% haircut at US$ 42,750 |
| Insurance fund seeding | 10.5% of supply before cap rises above US$ 100k | Fee income alone takes 5.8–17.5 years to build the fund (see §8.1) |
| Forced-exit window | 7 days (requirement) | Emulated for the vault user only, after the window, attested clock; holder-accessible L1-anchored exit not demonstrated |
| Supply caps (phased) | US$ 100k → US$ 1M → US$ 10M | Contradicts plain immutability unless advance conditions are autonomous on-chain code; feasible, not implemented (§2.4) |

## 10. Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| 5-of-7 oracle collusion | Low, but the core residual risk | Independent oracles, public keys/feeds, 6-of-7 in stress, dispute pause |
| Oracle attestation stale / TWAP lag in a fast move | Medium | Quantified in §5.3–§5.4: -30% in 1h costs the user 17.65% even with instant settlement; a 72h fallback delay with a further -30% costs 42.35%. The insurance fund does not cover staleness. Mitigation candidates quantified in §5.4 — (a) 15-min TWAP cuts the loss to 5.08%, (b) window-end spot to 0.00% if the spot is honest, (c) re-attestation only helps if the move reverts — (a) decided 2026-12-15 for Phase 2 (DECISIONS.md §3), maturity and residual lag under 2026-12-17 remediation. Roll-trigger lag (§6.2): in a sustained fast crash the TWAP roll fires only after spot passes the 0.50× floor (spot 0.40× at the trigger, any rate); slow crashes roll in time. Candidate (b) would fire first (0.61 h into a -30%/h crash vs the floor at 1.67 h) — evidence for Phase 2, not decided. Circuit-breaker reading (§5.6): under the within-window reading a -30%/h crash never fires the breaker, so minting does not pause and settlement stays 5-of-7. |
| Oracle source split (2-2) / median discard empties | Low | Median + 1% discard empties the set when the sample splits 2-2 with the clusters more than 2.0202% apart, measured from the lower cluster (exactly 2% still attests); since 2026-12-17 that is no price, fail closed (the old fallback attested +21.43% in the two-frozen-sources crash case, §5.7); the residual risk is liveness, not a contested settlement. |
| Flash crash >50% in <1h, before roll | Low | ±30% early roll, 1h TWAP, 10.5% insurance fund, pro-rata haircut as last resort |
| HP liquidity dries up (no one wants 2x long in a bear market) | Medium | Quantified in §7.5: the 1–8% fee band is nearly irrelevant — the break-even fee is negative in flat-to-up years (HP beats holding at zero fee) but +18.9% APY in a −50% drift year, above the 8% cap. HPs walk away below about −34% log drift/yr (−36% at the 8% cap). The real fallback is the design's: vault settles, user made whole, mint pauses, redeem stays open |
| HP cannot top up at a roll in a sustained downtrend | Medium | Roll fails closed: vault settles, user redeemable immediately; mint pauses until a funded HP posts collateral (§6.4). Each -30% leg costs the HP US$ 6,000 per US$ 10,000 vault, uncapped |
| Insurance fund starts empty at launch | Medium | Fund seeded to its 10.5% target before the cap rises above US$ 100,000 (§8.1); fee income alone needs 5.8–17.5 years |
| DLC / Taproot implementation bug | Medium | Rust DLC library, 2 independent audits, formal verification of payout math, bug bounty, phased caps |
| ZK rollup / BitVM2 bug or sequencer censorship | Medium | Forced exit is a requirement, not demonstrated for holders (see §3.1); rollup holds no BTC; a CET still needs an oracle attestation |
| SATD depegs on secondary markets if redeem is slow | Low | Redeem is on-chain and permissionless; arbitrage in §7.3; redeem fee is only 0.10% |
| Regulatory | Uncertain | No fiat, no bank, no issuer holding user funds; mint/redeem is a smart-contract interaction. Legal review needed per jurisdiction before any public launch. This paper is not legal advice. |

### 10.1 Post-quantum risk — honest and short

A cryptographically relevant quantum computer (CRQC) running Shor's algorithm breaks Schnorr/Taproot, FROST, and classical ZK proofs. SATD's vaults expose a Taproot key on L1, so a CRQC would threaten the backing itself, exactly as it threatens every exposed Bitcoin key — SATD is not special here, and pretending otherwise in either direction would be theater. Classification: **impossible to fix inside this project today** (no post-quantum signature scheme is active on Bitcoin; a migration depends on a future Bitcoin soft fork and on post-quantum proof systems maturing). Feasible mitigations that only shrink exposure, and must not be sold as a fix: short vault lifetimes with fresh keys per roll (each vault key lives about 7 days, though the funds roll into a new exposed key), and keeping the design's key and proof choices replaceable at the spec level so a future fork can be adopted. If a credible CRQC timeline ever becomes shorter than a vault cycle plus an orderly wind-down, the correct response is to stop minting and wind down, not to patch around Shor.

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

- **Phase 0 — Spec + simulation (done):** this whitepaper + `simulate.py`.
- **Audit remediation (2026-12-17, current):** two independent audit passes found that the fungible-dollar design did not yet close; remediation and its evidence-bounded classification live in [AUDIT_REMEDIATION_2026-12-17.md](AUDIT_REMEDIATION_2026-12-17.md). No deployment follows from it automatically.
- **Phase 1 — DLC prototype on Signet:** single-oracle DLC, manual roll, 1 vault, no real value. Prove the payout math on Bitcoin testnet. Interfaces are pinned in [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (vault terms, CETs, oracle attestation format, rollup engine, Phase 1 subset in §10); the build sequence is in [PHASE1_PLAN.md](PHASE1_PLAN.md) (work packages WP1–WP7, acceptance tests, exit criteria).
- **Phase 2 — Threshold oracle + rollup testnet:** 5-of-7 FROST oracle, auto-roll, mint/redeem on a ZK rollup testnet. Oracle staleness rule decided from the §5.4 quantified options. HP fee calibration decided from §7.5: the 1–8% band does not hold HPs in a deep bear, so Phase 2 decides whether to widen the band, recruit reserve-backed HPs, or accept mint pauses in bear years (BULL2 tradability decided 2026-12-15: tradable from Phase 2 deployment, DECISIONS.md §2). Public testnet, bug bounty.
- **Phase 3 — Audit + guarded mainnet:** 2 independent audits + formal verification of the payout formula. Supply cap US$ 100,000 in immutable code. Real BTC, real users, limited. The insurance fund is seeded to its 10.5% target before the cap rises above US$ 100,000 (§8.1).
- **Phase 4 — Scale only on evidence:** 6 months with no insurance-fund draw and no depeg >1% for >1 hour → cap US$ 1,000,000. Another 6 months clean → cap US$ 10,000,000. Any insurance draw pauses scaling until a public post-mortem.
- **Phase 5 — No further scaling without a second audit** after any material change to oracle set, rollup, or DLC library.

## 13. Decisions (recorded; formerly open)

Decided 2026-12-15 and recorded in [DECISIONS.md](DECISIONS.md);
each is reversible by the owner before Phase 2 deployment, and
none of them deploys anything or touches real funds:

1. **Name / ticker:** Satoshi Dollar (SATD) is the name in use.
2. **Rollup choice: Citrea** as the Phase 2 target (Alpen Strata
   fallback; custom BitVM2 rollup rejected). This decides the
   bridge proof, not the DLC math. Re-evaluation gates are in
   DECISIONS.md §1.
3. **HP token: BULL2 is tradable** from the Phase 2 deployment
   (Phase 1 stays accounting-only), under the constraints in
   DECISIONS.md §2 — transfer never moves DLC counterparty
   obligations, and it must never be marketed as a yield product.
4. **Oracle lag:** 15-minute TWAP in stress hours (DECISIONS.md §3).
5. **Build in public:** whitepaper + code published, contributors
   invited, with phased caps and audits before any real BTC.
6. **Phase 1 criterion 1:** the smaller-notional Signet leg was
   accepted by the owner on 2026-12-16 as satisfying its intent
   (DECISIONS.md §4); the canonical-notional Signet run is a
   recorded post-v1.0 limit, not a gate.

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

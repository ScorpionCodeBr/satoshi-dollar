# Adversarial Review — Satoshi Dollar (SATD) v0.1

**Date:** 2026-12-09
**Reviewer role:** adversarial — tasked with breaking the design, not praising it.
**Scope read:** `WHITEPAPER.md`, `DLC_ORACLE_SPEC.md`, `PHASE1_PLAN.md`, `README.md`, `SECURITY.md`, `simulate.py`, `tests/test_simulate.py`.
**Verification run:** `python3 simulate.py` reproduces every whitepaper row; `python3 -m unittest discover -s tests` → **73 tests, all passing (15.5 s)**. No arithmetic bug was found in the payout math itself. The flaws below are in the models, assumptions, and missing mechanisms — which is worse, because the test suite verifies the simulation against the paper and the paper cites the simulation: a closed loop. The insurance-fund error (§C2) survived precisely because of that loop.

---

## Verdict

The DLC payout math is correct and the paper is unusually honest about its own weak points — it quantifies the TWAP lag, the roll-trigger lag, the HP walk-away, and the fund build-up time instead of hiding them. That honesty is the design's best feature. It does not save the thesis. As specified in v0.1, **SATD does not hold its peg in the exact scenario a stablecoin exists for (a fast crash), its insurance fund covers roughly half of what it claims, its early-roll defense provably cannot fire before the floor in a fast crash, and its oracle — the single trust point — has no price-consensus protocol and no incentives.** The paper's headline claims ("the user stays at US$ 10,000", "the fund exactly covers a gap to US$ 42,750", "it only breaks if a majority of oracles collude or there is a critical bug in audited code") are false or overstated on the paper's own numbers. The design is a strong Phase 0 analysis document. It is not yet a credible stablecoin design. Four fixes are non-negotiable before Phase 1 money or reputation goes in: decide the staleness rule now, fix the fund math and mechanics, specify the oracle consensus and incentives, and resolve who pays the stability fee.

---

## Critical findings

### C1. The peg does not hold in a fast crash — by the paper's own numbers

**Refs:** WHITEPAPER.md §5.3, §5.4, §6.2; DLC_ORACLE_SPEC.md §5.6, §5.7.

A −30% BTC move in one hour costs the user **17.65%** with instant settlement and **21.76%** at the spec's own maximum 10-minute freshness delay. A 72-hour fallback delay with a further −30% costs **42.35%**. These are not attacker scenarios and not bugs: they are the v0.1 rule (1-hour TWAP) operating as designed. The arbitrage of §7.3 cannot repair it, because redemption settles at the same stale TWAP — the secondary price will track the attested (stale) value, not US$ 1.00. The headline worked examples (§4.3, §6.2, §6.3: "the user stays at US$ 10,000 through both rolls") are true only in slow markets, and the paper never puts that qualifier on them where they are stated.

The mitigations are quantified (§5.4) and then explicitly **not decided**: "the v0.1 rule stays the 1-hour TWAP". Shipping a stablecoin whose specified settlement rule depegs it by 18–42% in a crash, with the fix deferred to Phase 2, is shipping a broken peg with a footnote.

**Attack that succeeds:** no attacker needed. A genuine fast crash — March 12, 2020 saw BTC fall ~51% intraday — depegs SATD by double digits for hours, and the depeg is *correct behavior* under the spec.

### C2. The insurance fund covers roughly half of what it claims — the fund is BTC, the math assumes dollars

**Refs:** WHITEPAPER.md §8, §8.1, §9; DLC_ORACLE_SPEC.md §7; `simulate.py` `apply_insurance_fund`, `fund_break_even_price`.

The fund is "held in BTC in a separate DLC vault" (WHITEPAPER §8; SPEC §7). But `apply_insurance_fund` and `fund_break_even_price` treat the fund as a **constant USD amount**. In a gap crash the fund's BTC is worth proportionally less, exactly when it is needed — the fund is perfectly correlated with the loss it insures. Recomputed with the fund in BTC (verified numerically):

| Gap to | Paper claims | Corrected (fund in BTC) |
|---|---|---|
| US$ 42,750 (−52.5%) | fund covers in full, haircut 0% | fund worth US$ 237,500 of US$ 500,000 shortfall → **haircut 2.63%** |
| US$ 40,000 (−55.6%) | haircut 6.11% | **haircut 8.89%** |
| US$ 30,000 (−66.7%) | haircut 28.33% | **haircut 31.67%** |
| Break-even price | US$ 42,750 | **US$ 43,902** (solve 0.05·r = 1 − 2r → r = 1/2.05) |

To truly cover a −52.5% gap with a BTC-denominated fund, the target must be **~10.5% of supply**, not 5% (0.05/0.475). The §9 table entry "5% of supply — covers a gap crash up to ~5% of supply" is wrong.

Compounding it, the fund's payout mechanics are unspecified: a DLC vault needs a counterparty. If the fund is the "user" side of its own DLC its USD value would be preserved — but then an HP must lock equal BTC for the fund, an additional capital requirement that appears nowhere, and that HP faces the same walk-away problem. If the fund is just BTC in a vault, the numbers above apply. The spec says neither. Also unspecified: how fee income (collected in SATD?) becomes BTC in the fund's vault. If the fund holds SATD, the fund is haircut by the same event it insures — circular.

**Attack that succeeds:** a gap crash to US$ 40,000 haircuts holders 8.89% while the paper promises 6.11%. The error is in the exact scenario the fund exists for.

### C3. The early-roll defense provably cannot fire before the floor in a fast crash

**Refs:** WHITEPAPER.md §4.4, §6.2; DLC_ORACLE_SPEC.md §5.7, §6.1.

The ±30% early roll is checked hourly against the 1-hour TWAP. In a sustained linear crash the TWAP crosses −30% only when spot has moved −60% (spot 0.40× P0), while the floor (0.50×) is hit earlier — at **any** crash rate. The paper proves this itself (§6.2, SPEC §5.7) and then contradicts itself in §4.4: "the vault rolls long before the floor is reached". That sentence is true only for slow moves, and it is stated without qualification in the section that introduces the range. The primary defense against the floor is dead in exactly the fast-crash case, and the secondary defense (the fund) is miscalculated (C2), and the tertiary defense (staleness loss) is borne by the user (C1). All three layers fail together in the same scenario.

### C4. The oracle has no price-consensus protocol — FROST cannot sign a price five oracles computed independently

**Refs:** DLC_ORACLE_SPEC.md §5.1–§5.3; WHITEPAPER.md §5.1.

A FROST aggregate signature signs **one exact message** — the price in integer cents. Five independent oracles sampling four exchanges at slightly different times will compute slightly different TWAPs. The spec contains no leader, proposer, tolerance band, rounding-to-consensus, or dispute protocol for converging on a single price. This is not an implementation detail; without it, the 5-of-7 threshold cannot produce an attestation at all in normal operation, or oracles must copy one oracle's number — which collapses "independent computation" into trust in the proposer.

Related: the attestation signs only the price, not the TWAP inputs, so an outside verifier **cannot** recompute the TWAP from the attestation; "anyone can verify a signature against the published price" (WHITEPAPER §5.1) is true only for the signature, not for the price's correctness. The inputs are published alongside, off-chain, uncommitted.

---

## Major findings

### M1. The stability fee's funding does not close — the payer is nobody identifiable

**Refs:** WHITEPAPER.md §7.4 vs §4.2, §7.2, §7.5; `simulate.py` `hp_year_paths`, `hp_mean_return_closed_form`.

§7.4 charges the user a stability fee (US$ 24.66 per US$ 10,000 per 30 days; total cost US$ 44.66). But the payout math (§4.2) and redemption (§7.2) deduct **nothing** except the 0.10% redeem fee: the user receives exactly `M / P1` BTC. So either the user does not pay the fee (and the §7.4 cost table is fiction), or the user's SATD balance decays 3%/yr (and SATD is not 1:1 redeemable, contradicting the peg math). The paper's own funding sentence makes it worse: the fee "is paid in SATD from mint fees and from a small share of the HP's upside on roll, not printed from nothing." Mint fees at 1× churn are US$ 10,000/yr on a US$ 10,000,000 supply; the stability fee owed at 3% APY is **US$ 300,000/yr** — a 15–30× gap. And if the fee comes from the HP's upside, the HP is paying itself: the +3% APY added to the HP's return in the Monte Carlo is phantom income. The HP economics of §7.5 — the paper's most sophisticated section — rest on a fee whose source is arithmetically impossible as specified.

### M2. Oracles have no incentives, no stake, no slashing — and the fallback lowers the bar under attack

**Refs:** WHITEPAPER.md §5, §10; DLC_ORACLE_SPEC.md §5.4, §5.5.

Nowhere do the docs say who pays the 7 oracles, why they stay online, or what they lose by lying or going silent. Collusion is analyzed as if it were free. The fallback makes it worse: after 24 h without 5 signatures, a 48-hour timelock, then **4-of-7** is accepted for settlement. Settlement is exactly the theft vector (a false settlement price steals the difference), so the threshold drops from 5 to 4 precisely when the set is degraded. Attack chain: DDoS 3 honest oracles for 24 h, wait out the 48 h timelock, and settle a false price with 4 colluding signers — an attacker who controls 4 of 7 can steal, where the normal rule would require 5. The conflicting-attestation rule (§5.4: "a set that keeps conflicting is treated as failed") has no enforcement mechanism — an immutable contract cannot "treat a set as failed".

### M3. Hedge providers walk away in bear markets — mint freezes when dollars are most wanted

**Refs:** WHITEPAPER.md §7.5, §6.4; SPEC §6.2.

Below ~−34% BTC log drift/yr a rational HP keeps its US$ 4,000 payout at a −30% roll instead of injecting US$ 6,000 to continue. BTC's 2022 log drift was ≈ **−106%/yr** (US$ 47,700 → US$ 16,500). Under the paper's own model, mint would have been paused for essentially all of 2022 — the year people most wanted to exit BTC into dollars. The design's answer ("vault settles, user made whole, mint pauses") protects existing holders and concedes the product cannot grow in a bear market. Unanalyzed: HP concentration. The Monte Carlo shows a typical HP needs ~US$ 6,600 of spare capital per US$ 10,000 vault (median peak extra capital); if BULL2 is internal-only, HPs are a handful of large players, and one large HP walking can halt mint system-wide. All HPs walk simultaneously (correlated exit), which the Monte Carlo — one HP in isolation — never models.

### M4. The Monte Carlo is not a backtest, and its "annual totals are exact" claim is false

**Refs:** WHITEPAPER.md §7.5; `simulate.py` `hp_year_paths`.

Counterexample, US$ 10,000 vault, one week, price US$ 90,000 → US$ 63,000 → US$ 90,000: unsplit HP P&L is **US$ 0**; split at the −30% roll trigger it is **+$2,571** (−60% then +85.7% on a reset notional). Splitting a leg changes the notional base mid-week, so annual totals are **not** exact — the paper's justification for ignoring intra-week rolls is mathematically false. Direction of bias: the MC understates HP returns in whipsaw regimes and understates top-up frequency and peak capital needs. Further: weekly Gaussian log returns ignore jumps and fat tails (a −50% week has ~zero probability in the MC at σ_w ≈ 11%, but BTC has done it in reality); and the MC's HP never walks away, so the −50%-drift row ("HP mean −32.6%") describes an HP that keeps injecting into a losing position for a year — forced participation, not a rational agent. There is **no backtest on real BTC history anywhere in the repo** — no March 2020, no 2021, no 2022. A historical backtest is the cheapest credibility the project can buy and it has not been done.

### M5. The 50/50 refund path transfers value to the hedge provider in a crash

**Refs:** DLC_ORACLE_SPEC.md §4.3, §5.5.

"If still no attestation after 7 days, either party may spend via the refund path, splitting `T` 50/50 — a last resort that bounds the damage of a dead oracle set to a fair split, not a theft." It is not fair. In a −60% crash the vault holds US$ 8,000 against US$ 10,000 owed to the user; 50/50 gives the user **US$ 4,000** and the HP **US$ 4,000** — the HP, who should get zero, extracts US$ 4,000 from the user precisely when the user is impaired. Attack chain: DDoS the oracles for 7 days during a crash, then trigger the refund path. The refund also confuses two mechanisms under one name: a refund-timelock for never-funded vaults (block height) and a 7-day no-attestation split (Unix time).

### M6. Immutable contracts vs phased caps is an unresolved contradiction

**Refs:** WHITEPAPER.md §2 (principle 4), §12; DLC_ORACLE_SPEC.md §9.

Caps rise US$ 100k → US$ 1M → US$ 10M "in immutable code per phase". A cap in immutable code can only rise by deploying a **new** contract — which means a new SATD token contract and a migration of holders (fungibility, migration risk, and who coordinates it are never addressed), or an upgrade path that contradicts "no admin key, no upgrade proxy". Similarly, "Phase 5 — no further scaling without a second audit" and oracle-set rotation "requires a fresh audit note" imply a deciding party the "no governance" principle denies. The BitVM2 forced exit (7 days) is cited as the censorship remedy, but BitVM2 is not production-ready and the sequencer — who runs it, how it is chosen, what it can censor — is never analyzed. A rollup bug can mint unbacked SATD; immutability does not prevent the bug, it prevents fixing it.

### M7. Quantum exposure is never mentioned once

**Refs:** entire repo (grep for "quantum": zero hits).

The L1 vault is a Taproot 2-of-2 MuSig2 aggregate key, exposed on-chain in the funding output. A cryptographically relevant quantum computer breaks Schnorr/Taproot via Shor and steals both sides' BTC — the backing itself. The FROST oracle keys and the rollup's ZK proofs are likewise classically secure only. For a design whose pitch is "BTC never leaves L1" and whose horizon is decades, the absence of any quantum section — threat, mitigation (P2WSH vaults, key rotation, PQC soft-fork dependency), or even acknowledgment — is a material omission. (The sibling Satoshi Mirror project documented exactly this gap; SATD does not.)

### M8. The abstract's breakage conditions are a subset of the real ones

**Ref:** WHITEPAPER.md Abstract.

"It only breaks if a majority of independent oracles collude on the same price, or if there is a critical bug in audited code." False on the paper's own contents. It also breaks with **no collusion and no bug**: TWAP lag in a fast crash (C1), HP walk-away (M3), fund shortfall (C2), roll-trigger lag (C3). And the code is **not audited at all yet** — "audited code" does not exist, so the second condition is vacuous today. The honest breakage list is: oracle collusion, oracle failure/liveness, TWAP lag, HP exit, fund exhaustion, rollup/BitVM2 failure, quantum, and unaudited-code bugs.

### M9. "Redemption is always open" is false under oracle failure

**Refs:** WHITEPAPER.md §2 (principle 5); DLC_ORACLE_SPEC.md §2 (invariant I5), §5.5, §4.3.

Redemption needs a settlement attestation. If the oracle set is dead, redemption is blocked for 24 h + 48 h timelock (fallback), and then only via the 50/50 refund path after 7 days. The circuit breaker also pauses redemption. A user redeeming during an oracle outage in a crash waits days and then takes the refund-path haircut (M5). "Redeem never pauses, except for a short automatic circuit breaker" understates the liveness dependency by an order of magnitude.

### M10. BULL2 tradability is load-bearing and undecided either way

**Refs:** WHITEPAPER.md §13 (Q3), §7.5; DLC_ORACLE_SPEC.md §11.2.

If BULL2 is tradable, it needs a NAV/market mechanism for a per-vault, weekly-rolling 2x position — nothing in the docs defines how BULL2 is priced, minted, or redeemed, and a BULL2 trading at a discount to its intrinsic HP value breaks HP incentives. If BULL2 is internal accounting only, HPs are a few large players with no exit — concentration risk (M3) with no secondary market to spread it. The decision is deferred while the entire hedge side of the design depends on it.

---

## Minor findings

- **m1. CET quantization eats half the Phase 4 depeg budget.** Worst error 0.50% at the floor step vs a 1% depeg budget (WHITEPAPER §5.5). The cheap fix (0.25% steps, 601 CETs) is noted but not adopted.
- **m2. On-chain fees are ignored entirely.** The US$ 44.66 cost table (§7.4) contains no Bitcoin network fees, yet every roll is 2+ on-chain transactions and a weekly-rolling vault is ~100+ transactions/year — and fees spike exactly in crashes, when rolls cluster.
- **m3. 301 CETs per vault, a new vault per roll.** Operational and storage burden at scale is unquantified (SPEC §4.2, Appendix).
- **m4. The median-of-4 oracle rule is ambiguous and circular.** Discard any source ">1% from the median" — but the median is computed including the outlier; with 4 sources the median is the mean of the middle two, so two sources moving together move the median. All four sources are US centralized-exchange spot APIs: correlated jurisdiction, outage, and halt risk; no non-CEX source (SPEC §5.2).
- **m5. No minimum mint, no dust analysis.** `C_sats = floor(...)` (SPEC §3); small mints and the 1-sat dust rule are unanalyzed. `vault_id` has no domain separation. Two different "refund path" mechanisms share a name (SPEC §3 vs §4.3).
- **m6. Comparison-table framing.** "1:1 user (200% total)" vs DOC/DLLR "150–200% user" (WHITEPAPER §11): total system collateral is 200% in both cases. The HP's 100% is real capital that must be compensated, and the compensation (the volatility harvest of §7.5) comes from BTC's expected appreciation — it is not free.
- **m7. The verification loop is self-referential.** Tests check the simulation against the paper; the paper cites the simulation as verification. No independent check (historical backtest, second implementation) exists. C2 survived because of this.

---

## Attacks that succeed

| Attack / scenario | Cost to attacker | Result |
|---|---|---|
| Genuine fast crash, −30% in 1 h | Zero — no attacker | User loses 17.65% (21.76% max staleness); peg breaks by design |
| Genuine fast crash + 72 h oracle delay | Zero | User loses 42.35% |
| Gap crash to US$ 40,000 | Zero | Haircut 8.89%, not the promised 6.11% |
| Gap crash to US$ 30,000 | Zero | Haircut 31.67%, not 28.33% |
| DDoS 3 honest oracles 24 h + 48 h timelock, control 4 of 7 | 4 colluding oracles + DDoS | False settlement price; threshold dropped 5 → 4 by the fallback |
| DDoS oracles 7 days during a crash | DDoS only | 50/50 refund path: HP extracts value the user is owed |
| Bear market (2022 analog, −106% log drift) | Zero | Rational HPs walk; mint frozen for the year |
| Oracle set goes silent, user needs to redeem | Zero | Redemption blocked days, then refund-path haircut |
| Quantum computer (future) | CRQC | Both sides' vault BTC stolen via exposed Taproot key |

## Attacks that fail (and why)

- **Stealing vault BTC without an oracle attestation.** CETs need the oracle's adaptor signature; key-path spend needs both parties. The DLC core is sound — *if* the oracle set is honest and live.
- **One oracle lying alone.** 5-of-7 FROST: a single oracle cannot produce a valid attestation. True, modulo C4 (the missing consensus protocol).
- **HP changing the payout split at settlement.** The split is deterministic from the attested price; the HP cannot alter it. True inside the range.
- **Rollup operator stealing L1 BTC.** The rollup holds no BTC and a payout still needs the oracle signature and the DLC script conditions. True — but the operator *can* mint unbacked SATD if the lock-proof verification is buggy (M6).
- **Replaying an attestation on another vault.** Attestations are bound to `vault_id` and `oracle_set_id`. True.
- **Forging a message by re-signing with a retained key.** Not applicable here — SATD has no DKIM-style server signature; the equivalent attack (oracle key compromise) is exactly the 5-of-7 assumption.

## What must change before the thesis is credible

1. **Decide the staleness rule now.** Do not ship v0.1 on the 1-hour TWAP with a known 17.65% crash depeg. Adopt at minimum (a) the 15-minute TWAP in stress hours (loss 5.08%) or (b) the window-end spot trigger (loss 0% if the spot is honest) — and say which, with the manipulation analysis that justifies it.
2. **Fix the fund.** Model the fund in BTC, retarget to ~10.5% of supply (or hedge the fund's BTC through its own DLC with a named, funded counterparty), specify the fund's payout mechanics end to end — counterparty, how fee income becomes fund BTC — and correct every fund number in the whitepaper, spec, simulation, and tests.
3. **Specify the oracle.** A price-consensus protocol (proposer/tolerance/rounding), oracle compensation, stake, and slashing. Remove or redesign the 4-of-7 fallback so the threshold never drops for settlement; at minimum require the fallback attestation to survive a public challenge period.
4. **Close the fee loop.** State exactly who pays the stability fee, when, and from what; reconcile §7.4 with the payout math; re-run the Monte Carlo with the fee actually deducted from the payer.
5. **Backtest on real history.** Replace or supplement the Gaussian Monte Carlo with a backtest on actual BTC prices (March 2020, 2021, 2022 bear market). Fix the false "annual totals are exact" claim and model HP walk-away inside the simulation.
6. **Fix the refund path.** Split by the last attested price (or user-priority payout), not 50/50 — and close the DDoS-then-refund attack chain.
7. **Decide the rollup and the cap-migration story.** Name the rollup, the sequencer, and how phased caps work without breaking fungibility or contradicting immutability. Add a quantum section with mitigations.
8. **Fix the abstract.** List the honest breakage conditions (C1, C2, C3, M3, M7, unaudited code) instead of the two-condition claim.

---

## Resumo em português

O cálculo do DLC está correto e os 73 testes passam — mas os problemas estão nos modelos e nas premissas, não na aritmética. Veredito: **a tese ainda não é crível como stablecoin**. As quatro falhas críticas: (1) numa queda rápida de −30% em 1 hora o usuário perde 17,65% (21,76% com o atraso máximo) — o peg quebra por desenho, sem atacante e sem bug; (2) o fundo de seguro é calculado como se fosse em dólares, mas é guardado em BTC: ele cobre só cerca da metade do prometido (num gap até US$ 40 mil o haircut é 8,89%, não 6,11%; para cobrir de verdade seriam ~10,5% da oferta, não 5%); (3) o roll antecipado de ±30% comprovadamente não consegue disparar antes do piso (0,50×) numa queda rápida — a defesa primária chega tarde sempre; (4) o oráculo não tem protocolo de consenso de preço — cinco oráculos calculando TWAPs independentes não chegam ao mesmo valor em centavos para assinar via FROST. Além disso: ninguém paga os oráculos e não há stake/punição; a taxa de estabilidade não fecha (o usuário é cobrado na tabela mas nada é descontado no pagamento); em 2022 (deriva de −106%/ano) nenhum provedor racional forneceria hedge e a cunhagem ficaria parada o ano inteiro; o caminho de reembolso 50/50 transfere valor ao provedor justamente na queda; e o risco quântico (chave Taproot exposta na cadeia) não é mencionado nenhuma vez. O que precisa mudar antes de qualquer dinheiro real: decidir a regra de staleness agora, corrigir a matemática e a mecânica do fundo, especificar consenso e incentivos do oráculo, fechar o circuito da taxa, e fazer backtest com a história real do BTC em vez de Monte Carlo gaussiano.

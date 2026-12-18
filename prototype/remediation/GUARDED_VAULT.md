# Guarded vault v2 — anti-collusion design (audit 2026-12-17)

Front C (L1 vault / Rust / collusion and tails). Code:
`prototype/satd-vault/src/guarded.rs`; Bitcoin Core regtest proof:
`prototype/regtest/rehearse_guarded.py`. Regtest/signet only, no
mainnet, no real money. Classification labels used throughout:
**PROVEN** (code + test, Core where stated) · **FEASIBLE-IMPLEMENTED**
(simulation/regtest) · **PLAUSIBLE CONJECTURE** (not proven) ·
**IMPOSSIBLE TODAY** (one line).

## The problem (B-01, confirmed in code)

The v1 vault is a MuSig2 2-of-2 key-path Taproot output
(`tx.rs`: "key-path-only Taproot outputs: no script tree"). As a
bilateral DLC it is sound. As backing for a token third parties hold,
the two people who owe the money hold both keys: one person with two
keys (or a colluding pair) locks 2C, mints M, sells it, and signs any
spend at all. Pre-signed adaptor CETs never restrain the signers
themselves. The external audit (AUD-01..28) does not raise this, nor
the missing tails, nor unauthenticated P0; on these points our own
audit is right and the external one is incomplete.

"No covenants" closes one road, not the problem. What is actually
needed is: *no spend is valid unless somebody the pair does not
control signed that exact transaction, and that somebody only ever
signs the committed set.* Schnorr already binds outputs, amounts and
locktime. Bitcoin has had every primitive for this since Taproot.

## Chosen design — PROVEN in regtest

1. **NUMS internal key** (hash-to-curve over a public string,
   re-derivable by anyone): the key path is unspendable, full stop.
2. **One tapscript leaf**:
   `<G1> CHECKSIG <G2> CHECKSIGADD … <G7> CHECKSIGADD <5>
   GREATERTHANOREQUAL VERIFY <U> CHECKSIGVERIFY <HP> CHECKSIG`,
   where G1..G7 are the seven oracle operators' *individual* keys.
   Every spend needs user + HP + at least five guards. Individual
   keys, not a threshold protocol: any five of seven, no DKG, no
   designated subset (B-08 does not recur), individual accountability.
   One leaf deliberately: a CLTV refund leaf would restrain nobody —
   the pair lacks guard signatures on any leaf, a full coalition
   could use the settlement leaf anyway. Restrictions live in the
   pre-signed transactions, where Schnorr enforces them.
3. **Setup, before funding**: user and HP plain-sign all 603 CETs and
   the refund; each guard *adaptor*-signs every CET under that
   outcome's oracle adaptor point, plain-signing only the refund.
   Guards must rebuild every transaction from the terms and verify
   the signed P0 (B-03) — never blind-sign a sighash. The whole
   bundle is verified, then published, then funded (one joint 2C
   UTXO). Signing CETs in clear is the fatal variant: colluders would
   broadcast the favourable one. The adaptor encryption is exactly
   what makes publication safe — only the attested outcome completes.
4. **Settlement needs nobody live.** The attestation scalar adapts
   any five published guard signatures; any holder or keeper
   broadcasts. Guard refusal after setup cannot strand funds. A P2A
   anchor output (240 sats) lets anyone CPFP a stale pre-signed fee.
5. **User leg pays an escrow**, not the original user (A-02/B-04):
   NUMS + (5-of-7 guards) leaf + (CLTV long fallback to the original
   user) leaf. Holders are paid from escrow against burn evidence.
6. **Live guard signing is only two declared policy acts**: refund
   updates (at an attested price) and the cooperative roll (new
   bundle verifies whole, P0 attested, amounts are the attested split
   rolled forward). Everything else is pre-signed.

### Trust model, exactly

| Coalition | Can it steal a vault? |
|---|---|
| User + HP (or one person, two keys) | **No.** No guard signature exists over anything but committed CETs (adaptor-locked) and the timelocked refund. Core rejects the theft. |
| Pair + 4 guards | **No.** Leaf requires 5. Core rejects it. |
| 5 guards alone | **No** (vault): both party signatures are missing. **Yes** (escrow proceeds only): threshold custody, labelled below. |
| 5 guards + user + HP | **Yes**, arbitrarily. Declared. |
| 5 oracle operators (same people) | Could already attest the floor and direct the whole vault to the user leg in v1. |

The last two rows are the point: **reusing the oracle set as guards
adds almost no marginal trust.** A coalition that can attest any price
already had the money; co-signing adds timing and destination freedom,
not a new coalition. A separate guard set would add a genuinely new
coalition and is worse, unless the goal is separating duties at that
price.

Honest costs and assumptions: (i) the escrow is threshold custody of
settlement proceeds — script cannot see rollup burns without
covenants or a ZK bridge; the CLTV fallback bounds dead-guard loss,
live guards must distribute well before it; (ii) somebody must
broadcast the attested CET before the earliest refund unlocks
(maturity + 7 days) — the Lightning watchtower assumption, named,
with a week of window and an anchor to pay for it; (iii) setup is
heavier: 603 CETs × 9 signers ≈ 5,427 signatures, ~274 KB of guard
adaptor signatures per vault, published; (iv) CET is 352 vB measured
(5 guards + anchor) against 212 vB v1 — but the single-transaction
guarded roll is **339 vB measured** against the v1 sequential roll's
632 vB, so the weekly path is cheaper, not dearer; a top-up input
adds ~58 vB (calculated, P2TR input, not measured); (v) guards see
every vault's terms at setup — a privacy cost v1 did not have.

### Regtest proof (Bitcoin Core v32.1, `rehearse_guarded.py`, 8/8)

Core rejects: pair-only theft (OP_VERIFY), pair + 4 guards theft
(OP_VERIFY), CET completed with the wrong outcome (invalid Schnorr),
crash refund before locktime (non-final). Core accepts and confirms:
honest 5-of-7 CET (352 vB), escrow paying a secondary holder who was
never a party (254 vB), 0.40x tail-low CET (309 vB), the same refund
after its locktime. This is script execution by Core, not a model.

## Alternatives, judged

- **(a) NUMS + script leaves alone**: necessary, not sufficient. A
  leaf requiring only the pair's signatures lets the pair sign a new
  transaction at any time; script cannot constrain outputs today.
- **(b) Threshold co-signer**: chosen, in the individual-key
  CHECKSIGADD form above. The FROST-group-key variant was rejected:
  it needs threshold adaptor signing (not in the codebase), a DKG,
  and reintroduces designated subsets, for a smaller witness.
  **PLAUSIBLE CONJECTURE** that FROST adaptor co-signing works and
  saves ~110 vB; not implemented, not claimed.
- **(c) Ephemeral setup key, adaptor-sign and destroy**: strictly
  worse. Deletion is unverifiable; MPC shares must also be deleted.
  One unverifiable act of trust replaces five-of-seven public keys.
- **(d) Bond / slashing alone**: the account does not close. The pair
  locks 2C of its own money, sells M ≈ C of token, steals 2C back:
  profit ≈ C per vault ($10,000 on the canonical vault), so a bond
  must exceed C *per vault* — doubling locked capital — and slashing
  it without covenants requires a threshold custodian of the bond,
  i.e. the guards again, except now they also custody a bond and
  must be trusted to slash themselves' counterparties. Detection is
  public but recovery is not. Useful complement for oracle
  equivocation; not a substitute. **FEASIBLE** as complement,
  **IMPOSSIBLE TODAY** as trustless slashing.
- **(e) Pre-signed trees / PTLC / chained DLC**: same signer problem —
  pre-signing restrains nobody who holds the keys. **BitVM2**:
  PLAUSIBLE CONJECTURE for a trust-minimized bridge/escrow in
  principle; no implementation here, dispute costs and operator set
  are their own trust model. **CTV/CSFS covenants**: IMPOSSIBLE TODAY
  (not active); if activated, the leaf collapses to a covenant over
  the committed CET set and the guards can retire — the design should
  say so as its own exit ramp.

## Tails (F-01/F-02) — PROVEN

603 outcomes: tail-low + 301 core (0.5x–2.0x, 50 bps) + 300 upper
(2.02x–8.0x, 200 bps; half-step at 2.0x is 0.50% of price, the core
grid's own worst case, less above) + tail-high. Every attested price
p > 0 maps to exactly one pre-signed outcome; below 0.5x pays the
floor split (HP zero), above 8.0x the 8.0x split — clamp, not peg,
declared. The insurance shortfall is computed against the confirmed
tail-low payout, never a hypothetical one. Asymmetry is mathematics:
below 0.5x the HP share would go negative; above 2.0x nothing breaks.
Minimum v2 collateral 2,648 sats/side (8.0x user share clears dust).
Authority note for the simulation front: grid, selection and payout
rules are `guarded::grid_v2_bps / outcome_for_price_v2` and
`cet::nearest_step / settle_sats`; simulate those, do not re-derive.

## Refund (AUD-04.2) — FEASIBLE-IMPLEMENTED, limits named

A pre-signed refund is static and an old one can never be revoked, so
"last attested price" cannot be enforced directly — an attacker would
keep the most favourable old refund. What works is
**decrementing timelocks** (Poon–Dryja): each daily update, guard-
co-signed at the attested price, unlocks one day earlier than every
previous refund; the initial P0 refund (50/50 by construction)
unlocks last, the earliest is still maturity + 7 days. An honest
holder/keeper broadcasts the newest first; stale refunds are dead
before they unlock. Limits: finite updates, guard liveness per update
(dead guards leave the last update standing), and somebody must
broadcast in the window. A crash refund at 0.40x pays the escrow
everything and the HP nothing — proven in regtest — instead of 50/50.
**IMPOSSIBLE TODAY**: a refund that cryptographically knows it is the
last price (no CET expiry without covenants; see B-05).

## Authenticated P0 (B-03) — PROVEN (Rust gate)

`GuardSet` pins the seven guard keys + oracle group key; `set_id`
hashes them into every outcome message and the P0 attestation.
`verify_p0` requires the oracle group's BIP-340 signature over
(set, parties, notional, exact P0, window end, creation), window
ending ≤600 s before creation. Inflated P0, self-made oracle and
stale window all fail in tests. Remaining, for the contract front:
the verifier must pin accepted `set_id`s — Rust cannot pin its own
caller.

## Integer rules (AUD-12/AUD-13) — PROVEN, parity contract

One rule, every implementation, bit for bit:

- **Payout**: `user = min(2C, floor(M_cents·10^8 / p_cents))`,
  `hp = 2C − user`. Floor everywhere, because `C_sats` is a floor;
  round-half-up paid 8,547,009 at $117,000 while the successor
  re-locked 8,547,008. No satoshi is "swept to the fund": the
  remainder is HP money by subtraction. Conservation is strict in the
  transaction: `user_out + hp_out + anchor + effective_fee = 2C`
  (dust HP folded into the effective fee).
- **Step selection**: exact integer distance `|p1·10000 − P0·bps(k)|`,
  no price→bps→step double rounding (which moved the step-101
  boundary at P0=$90,000 from $90,225.00 to $90,220.50); exact
  midpoint ties to the **even** index.
- **Grid price in cents**: `floor((P0·bps + 5000)/10000)` (unchanged).
- Boundary moved honestly: minimum core collateral is now 662 sats,
  not 661 (floor cap share at 661 is exactly the 330-sat dust limit).

## Keys, quantum, roll cost (AUD-20/AUD-18/AUD-09)

AUD-20 **PROVEN**: BIP-32 `m/86'/0'/vault'/roll` child keys per roll
(`roll_child_secret`), so party addresses do not link a lineage;
guards stay public and fixed by design. Oracle/keeper payment and
bonds are economics for another front; the bond account above bounds
what they can and cannot do.

AUD-18 text for the root docs (no code can fix this today): "Vault,
escrow and guard keys are Taproot/Schnorr. A cryptographically
relevant quantum computer breaks them all, and FROST with them;
seven-day vaults and per-roll keys shorten each key's exposure but
the guard keys and any long-lived escrow are permanent targets, and
rotation only helps if it happens before the machine exists.
Post-quantum migration is coupled to a Bitcoin soft fork that does
not exist; SATD claims no quantum resistance." **IMPOSSIBLE TODAY**:
PQC signatures on Bitcoin.

AUD-09 **measured, not estimated**: guarded CET 352 vB, tail-low
309 vB, escrow payout 254 vB, single-transaction cooperative roll
339 vB (one change output; +~58 vB calculated per top-up P2TR input).
At 20 sats/vB and $90,000 the roll is $6.10, 3.18%/yr of a $10,000
vault at 52.14 rolls — against $11.38 / 5.93% for the v1 sequential
roll the external audit measured. The economic minimum vault is the
simulation front's number to set from these weights; no weight in
this document is invented.

## What is NOT closed

- Live guard policy (roll/refund-update verification, escrow burn
  evidence) is specified, not implemented as a running service.
- The rollup bridge (B-02) and burn proof format the escrow checks
  are other fronts'; the escrow leaf is ready for whatever evidence
  they define, but evidence checking is off-chain guard policy.
- FROST adaptor co-signing, BitVM2 escrow, covenant exit ramp:
  conjectures/impossible today, labelled above.
- v1 code paths remain for the bilateral prototype; nothing here
  retrofits a funded v1 vault — migration is at the roll, into v2.
- No independent audit, no mainnet, deterministic test keys only.

## Integration gaps (2026-12-17, named, not wired)

This document and the economics front describe two levels of one
design, not one closed system. Exactly what separates them:

- **Stability buffer and HP-leg escrow — WIRED 2026-12-17**
  (`prototype/satd-vault/src/buffered.rs`, regtest
  `prototype/regtest/rehearse_buffered.py`, 7/7 in Bitcoin Core).
  `BufferedTerms` locks one joint `2C + buffer` UTXO; the buffer
  satoshis are inside the signed entry attestation and every outcome
  message (own domains, so v2 signatures never replay). One integer
  waterfall, bit-for-bit `simulate.py::cet_payout_sats` before dust
  (pinned against Python-printed vectors), with fee + anchor as the
  network cost. A CET pays five outputs when shares clear dust:
  holder escrow, HP-leg escrow (`hp_leg_escrow_output`: 5-of-7
  guards, CLTV fallback to the hedge provider of record; BULL2
  holders of record are paid from it, proved in regtest), HP fee to
  the hedge provider of record, fund share, anchor. The four P2TR
  scripts must be pairwise distinct; the fund script is an input,
  because reserve custody (item 9) is still open — the output is
  wired, no custodian invented. Dust rule, decided and tested: a
  share at or below 330 sats folds into the holder leg, reported,
  never into the fee (the unbuffered dust-HP fold paid miners; the
  wired builder also re-derives the outcome whole, where
  `cet_tx_v2` checks conservation only). Measured consequence: the
  fund share clears dust only at `buffer_paid >= 1,655` sats, i.e.
  per-side collateral at least 2,874,810 sats at the reference
  3%/yr 7-day rate — smaller vaults pay the fund nothing on-chain.
  Tail-low pays the holder the whole net (buffer subordinated; a
  single pre-signed tail cannot know the price), at a declared
  discontinuity: 5,153 sats on the canonical vault at a 1,000-sat
  fee between the floor step and one cent below it. Priced steps
  below 0.5x would remove it and change the 603-outcome coverage
  decision, so it is named, not smuggled. Distinct CET transactions
  are now **602**, not 601 (tail-low no longer equals the floor
  step; tail-high still equals 8.0x) — any authorized-txid set for
  a buffered vault must enumerate these. All 603 CETs enumerated in
  the tests conserve in the built transactions (shapes: 601 with
  five outputs, floor four, tail-low two). Refund at an attested
  price uses the same waterfall. Engine divergence named: the
  emulated engine books the buffer in US cents, the locked buffer
  is satoshis fixed at cycle start; reconciling them is the bridge
  front's work.
- **Roll shape — builder wired and regtest-proved, policy open.** The
  old single-input roll cannot carry the buffer: the holder leg is
  exactly the successor collateral, the old HP leg belongs to the
  old BULL2 holders, and the successor buffer is new money, so
  `roll_tx_buffered` takes top-up inputs and computes every amount
  from both terms and the attested price (successor vault, HP-leg
  escrow, HP fee, fund, change; dust shares stay in the change,
  reported). It refuses a short holder, a successor not priced at
  the attested price, repeated/non-P2TR top-ups, underfunding and
  dust change; slightly below the floor the buffer can still close
  a roll. The vault-input sighash commits to all prevouts
  (`sighash_buffered_roll`; the one-prevout `sighash_v2` is wrong
  the moment a top-up exists), and each top-up's key-path sighash is
  `sighash_buffered_roll_topup` (secret-free; input 0, a short
  prevout list and an index past the inputs refused by name).
  **Rehearsed in Bitcoin Core regtest 2026-12-17**
  (`prototype/regtest/rehearse_buffered_roll.py`, 20/20, amounts
  recomputed independently in the harness before anything is
  funded): Core refused the 64-byte dummy top-up witness the weight
  test had used, guards signing a top-up mis-stated by one satoshi,
  the successor's buffer moved to the change after signing, and the
  pair alone or with four guards; it mined the +10% roll (any five
  guards, successor 20,207,832 sats, HP leg 12,121,212, HP fee
  5,115, fund 1,278, change, 1,000-sat fee) and read it back exact,
  then settled that successor through an adaptor-locked buffered CET
  under its fresh keys — output 0 is the guarded leaf at exactly
  2C2 + buffer2, not an amount at a dead script — and mined a
  0.4999x three-input roll (two top-up owners) where the buffer
  covers a holder owed past 2C and the 290-sat dust fund share stays
  in the change with the fee still 1,000. Builder checks in the same
  run, labelled as such: underfunded by one satoshi, dust change, a
  512,205-sat fee the top-up does not cover, and a short holder are
  refused, and that fat fee with the top-up raised leaves the
  successor satoshi-identical — the fee cannot eat the buffer,
  because the top-up is what pays it. Still open, exactly: the
  buffered guard policy check (item 5 — the rehearsal driver
  plain-signs guards over the builder's roll, with no successor
  bundle verified whole, no entry attestation, and a scenario price
  rather than an attested one), guard-set rotation at the roll, and
  a live keeper or funder wallet doing any of this. The builder also
  does not pin the change script (the rehearsal pays the successor
  HP): pinning it to the funder of record, and refusing a change
  output at the vault, escrow or fund script, belongs to that same
  policy check, and no guard should sign a roll whose change
  destination it has not re-derived.
- **Weights re-measured, not estimated** (canonical vault, five
  guard signatures, 1,000-sat fee): five-output CET **438 vB**
  (was 352 unbuffered), tail-low **309 vB**, crash refund 309 vB,
  peg refund 438 vB, HP-leg escrow payout **254 vB** (Core), roll
  with one P2TR top-up and change **525 vB** (first measured with a
  64-byte dummy top-up witness, then confirmed by Core with the real
  funder signature, 2026-12-17; the 0.4999x roll with two top-ups,
  no HP leg and no fund output is **497 vB**, Core and Rust agreeing).
  The 339 vB unbuffered roll is superseded for any
  wired vault: minimum-vault figures must be re-derived from 525 vB
  rolls and 438 vB settlements, and the 2,874,810-sat fund-dust
  floor above binds before some of them.
- **Oracle subsets and tiers.** The regtest proof adaptor-locked CETs
  to one oracle key and one 603-outcome grid. A FROST outcome point
  depends on the exact signer subset (`prototype/frost/
  subset_coverage.py`: 21 + 7 grids on the 301-step core), so combining
  threshold attestation, tails, and guards multiplies setup again and
  needs a decision on which tier's outcome each CET locks to.
  Individual guard keys remove designated subsets for co-signing only.
- **Entry price, two gates.** Rust `verify_p0` (pinned group key,
  window at most 600 s old) and v3 `verify_entry_price` (pinned
  canonical two-tier set, Round 0 evidence) are compatible in intent
  and not yet one check; the wired system must run the v3 check and
  bind its result into what guards sign.
- **Funding builder.** Spends are implemented; building the joint
  funding transaction after whole-bundle verification and publication
  is specified above, not implemented.

None of this weakens what Core proved about the leaf, the tails, and
the escrow; it bounds what may be claimed from it.

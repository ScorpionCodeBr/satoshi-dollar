# SATD Signet prototype — Rust workspace (PHASE1_PLAN.md)

Phase 1 is the smallest end-to-end slice of SATD: one DLC vault on
Bitcoin Signet, one oracle, manual roll, no real value. This workspace
holds the Rust vault code plus the Python oracle service (WP3) and CLI
driver with local ledger (WP4), reusing `simulate.py` as the reference
implementation.

Signet only. No mainnet transaction, no real BTC, no token.

## Layout

```
prototype/
  Cargo.toml                 # workspace
  satd-vault/                # WP2: vault terms, CET payouts, MuSig2 keys
    src/
      lib.rs
      oracle.rs              # outcome-bound adaptor points T(m)=R+e(m)*P, attestation
      terms.rs               # VaultTerms (spec section 3)
      cet.rs                 # 301-CET payout grid (spec section 4.2)
      keys.rs                # MuSig2 aggregation (spec section 4.1)
      adaptor.rs             # Schnorr adaptor signatures (spec section 4.2)
      tx.rs                  # funding output + CET transactions + BIP-341 sighash (spec section 4.2)
  cli/                       # WP4: CLI lifecycle driver + local ledger (Python)
    satd.py                  # propose / fund / activate / settle / roll / redeem / status
    ledger.py                # spec section 2 state machine + fee/fund accounting
    vault_address.py         # MuSig2/Taproot funding + payout address derivation (WP4/WP5 binding)
    tests/test_cli.py        # counts: README table
  satd-oracle/               # WP3: single-oracle attestation service (Python)
    bip340.py                # pure-Python BIP340 Schnorr sign/verify
    oracle.py                # fetchers, median/discard, TWAP, price + outcome attestation, breaker
    attest.py                # CLI: keygen, sample, bootstrap, attest, verify, announce, attest-outcome, verify-outcome
    tests/test_oracle.py     # counts: README table
    RUNBOOK.md               # WP3 runbook (breaker reading, keys, live run)
  RUNBOOK.md                 # WP7 operator runbook (repeat WP5/WP6; WP5 txid table filled from the 2026-12-15 Signet run)
  RUST_DLC_EVALUATION.md     # rust-dlc 0.8 evaluation (WP2, plan section 7 risk 1)
  WP1_ENVIRONMENT.md         # Signet environment record (WP1)
  SIGNET_ENV_SETUP.md        # dated field log of the first env survey
  tools/                     # SOCKS5 bridge (HTTPS only; cannot carry P2P)
```

## Status (2026-12-11)

- **WP1 environment: green, node not syncing.** All tools present
  (`bitcoind`/`bitcoin-cli` 32.1.0, `cargo`/`rustc` 1.100.1); node
  running, Signet, block 0, 0 peers (structural egress block — see
  `WP1_ENVIRONMENT.md` section 5); wallets `satd-user` / `satd-hp`
  loaded, balances 0. **Faucet coins are the WP1 blocker:** the
  Turnstile captcha on the alt faucet failed 5 times on 2026-12-10
  and Mutinynet needs a GitHub sign-in; do not retry the automated
  attempts. See `WP1_ENVIRONMENT.md` section 7.
- **WP2 steps 1–2 done, step 3 prototyped.** `VaultTerms` (integer
  satoshis, `vault_id = sha256(...)`) and the 301-CET payout grid
  reproduce the five section 8 settlement rows within 1 satoshi of
  `simulate.py`; MuSig2 aggregation is order-independent and rejects
  empty key sets. **Adaptor signatures prototyped 2026-12-10** in
  `satd-vault/src/adaptor.rs` (6 tests, 18 Rust tests total): both
  parties adaptor-sign one CET (the +10% row) under the MuSig2
  aggregate key, encrypted under the oracle point; the adaptor
  signature verifies, adapting with the oracle secret yields a valid
  Schnorr signature, and the pair reveals the oracle secret. The
  signed message is the prototype CET message (SHA-256 of the
  canonical CET encoding) — the next step is the hand-rolled CET
  builder that signs the real BIP-341 sighash (see
  `RUST_DLC_EVALUATION.md` addendum).
- **WP2 step 4 done 2026-12-10 (this run).** `satd-vault/src/tx.rs`
  (12 tests, 31 Rust tests total): the hand-rolled CET builder on
  `rust-bitcoin` 0.32 — P2TR funding output to the Taproot-tweaked
  MuSig2 aggregate key (Signet `tb1p…` address), CET transactions
  spending it with the §8 payouts, and the real BIP-341 sighash
  (key-path spend, `SIGHASH_DEFAULT`) as the adaptor-signed message.
  The sighash is verified two ways — the `bitcoin` crate's
  `SighashCache` and a hand-built BIP 341 preimage from the
  transaction's consensus serialization — and they agree; the
  adaptor round trip runs over the real sighash under the tweaked
  aggregate key, and the adapted signature is a valid key-path
  witness for the CET. The tweak is computed three ways (manual
  tagged-hash, `bitcoin` crate, `musig2` taproot tweak) and all three
  agree, pinned to the BIP 341 wallet test vector. Fee rule
  (prototype decision): the CET pays the user exactly the §8 payout
  and the miner fee comes out of the HP's share, so with fee 0 the
  CET reproduces the §8 rows exactly. Measured CET size: **137 vB
  unsigned, 154 vB signed** (1 key-path input, 2 P2TR outputs) —
  the plan's ~370 vB/roll estimate now has its CET leg measured; the
  funding leg is still estimated until a funding transaction is
  built from real Signet UTXOs. Fixture fix found by this step:
  the `HP_PK` test constant was not a curve point at all (its
  x-coordinate is a quadratic non-residue) — corrected to the real
  2G and pinned by a regression test that derives both test keys
  from secrets 1 and 2.

- **WP3 oracle service: done 2026-12-11** (`satd-oracle/`, Python
  stdlib only, 25 tests). Pure-Python BIP340 Schnorr, cross-checked
  against the Rust `secp256k1` 0.31 crate (reproduces BIP340 test
  vector 0 exactly). Median + 1% discard with the empty-set fallback,
  trapezoid 1-hour TWAP, canonical §5.3 attestation with all four
  verifier checks, circuit breaker reading (b) hour-over-hour (see
  `satd-oracle/RUNBOOK.md` §3). First live attestation: 1-hour TWAP
  **$46,620.23**, 15-minute TWAP $46,543.61, all four checks pass
  (`satd-oracle/runs/attestation-2026-12-11T061400Z.json`). §8
  staleness vectors reproduce exactly: crash-hour TWAP $76,500,
  15-minute TWAP $66,375, implied payout $8,235.29 at a true $63,000.
  Source A is region-blocked, so live attestations stand on Source B +
  Source C + Source D.
- **WP4 CLI + ledger: done 2026-12-11** (`cli/`, Python stdlib only,
  15 tests). The spec section 2 state machine with no other
  transitions, nearest-CET settlement reproducing the five section 8
  rows exactly, roll top-up/withdrawal in satoshis (+30%: HP withdraws
  5,127,993 sats net of the 212-sat CET fee; -30%: HP tops up 9,524,021 sats including that fee) with the
  fail-closed path, and mint/redeem/stability fee accounting with the
  insurance-fund shares. No roll fee is charged (open question 11.7
  stays undecided). Funding confirmations are read from the local
  Signet node in `--mode signet`; the tests use a clearly labelled
  `--mode offline-fixture` whose `fixture-` txids can never pass as
  Signet transactions. Next: WP5 on Signet once faucet coins arrive;
  the funding transaction still needs faucet coins.
- **WP6 gap-crash demo: done 2026-12-11** (`cli/` + `satd-oracle/`,
  20 CLI tests, 26 oracle tests). A new `default` attestation type
  attests a gap price strictly below the DLC floor (disjoint from the
  settlement price domain, so neither replays as the other); the
  ledger moves the vault to `DEFAULTED`, pays the shortfall from the
  BTC insurance fund first, and records the remainder as
  `haircut_bps` (ceil, exact satoshis alongside). Per $10,000 vault
  at $90,000 with the fund at its 10.5% target (1,166,667 sats):
  gaps to $42,750 / $40,000 / $30,000 leave haircuts of 2 / 645 /
  2,984 bps (0.0125% / 6.44% / 29.83% exact), matching
  `simulate.py`'s $10,000,000-supply rows scaled by 1/1000. CLI:
  `seed-fund` + `gap-default`. Ledger accounting only; no BTC moved.
- **Two-input CET done 2026-12-12.** Spec §3 funds each side in its
  own transaction (two `C` UTXOs at the vault address), but the CET
  builder only spent one joint `2C` output — WP5 could not have
  settled. `tx.rs` now builds and adaptor-signs the two-input CET
  (`cet_tx_two_inputs`, `sign_cet_tx_adaptor_two_inputs`; 5 new
  tests, 36 Rust total, clippy clean): §8 split exact at fee 0,
  guards against a shared outpoint / unequal sides / joint prevout /
  foreign scriptPubKey, per-input sighashes cross-checked against
  the hand-built BIP 341 preimage, one oracle secret adapts both
  inputs, and four distinct nonce seeds are enforced (nonce reuse
  across the two sighashes would leak a signer's key). Measured
  178 vB unsigned / 212 vB signed. WP5 remains blocked only on
  faucet coins (both wallets 0 BTC, re-checked 2026-12-12).
- **WP7 runbook: drafted 2026-12-11** (`RUNBOOK.md`). Repeatable
  procedure for everything except WP5: environment check, test suites
  with observed counts (119 + 20 CLI + 26 oracle + 31 Rust), oracle
  operation, a deterministic offline-fixture walkthrough run while
  writing it (+10% §8 row: user 10,101,010 / HP 12,121,212 sats; WP6
  gap-default haircut 2 bps), known limitations, and the Phase 2
  handover naming the files Phase 2 replaces (`cli/satd.py`,
  `cli/ledger.py`). The WP5 expected-vs-actual txid table is empty
  until faucet coins arrive — WP5 is the only Phase 1 package left.
- **Outcome-bound adaptor points: corrected 2026-12-13**
  (`satd-vault/src/oracle.rs`, 39 Rust tests). The prototype had
  encrypted every CET under the oracle's long-term public key, so
  settling would have meant revealing the oracle secret — unlocking
  all 301 CETs of every vault on that key. Now the oracle announces
  an event nonce point `R`, each CET is encrypted under
  `T(m) = R + e(m)*P` for its price step, and only the BIP-340
  attestation scalar for that step adapts it; a neighbouring step's
  attestation and the raw oracle secret both adapt nothing (tested,
  and the regtest rehearsal's negative control re-ran under the new
  scheme, 39/39). Earlier dated entries below that say "adapting
  with the oracle secret" describe the superseded scheme.
- **WP3/WP5 oracle join: done 2026-12-13.** The Python oracle
  service announces the event nonce `R` per vault before funding
  (`attest.py announce`; one event per vault, nonce secret outside
  the repo), attests the nearest CET step's outcome message with
  that nonce (`attest-outcome`, §5.3 price attestation published
  alongside), and verifies outcomes against the announcement
  (`verify-outcome`). The event is burned before the signature is
  released: a second outcome under one nonce leaks the oracle
  secret, so it is refused always. Byte-for-byte cross-check
  against `satd-vault/src/oracle.rs` (canonical vector, step 120);
  32 oracle tests. WP5 still needs faucet coins.
- **WP5 regtest rehearsal: done 2026-12-12, full roll chain
  2026-12-13** (`regtest/rehearse_wp5.py` +
  `satd-vault/examples/regtest_cet.rs`). The full WP5 on-chain leg
  on a throwaway local regtest node: vault 1 at $90,000 (both sides
  lock C = 11,111,111 sats in confirmed transactions), the two-input
  +30% CET adaptor-signed, adapted, broadcast, mined, verified output
  by output (user 8,547,009; HP 13,675,213 − 212 fee), a wrong-oracle
  adaptation rejected by consensus validation; both sides re-lock
  from their payout outputs into vault 2 at $117,000 (HP withdraws
  5,127,793 sats), vault 2 settles at an attested $81,000 on the
  $80,730 CET grid step (user 12,386,969 = $10,033.44 — the §4.2
  quantization error measured on-chain), both sides re-lock into
  vault 3 at $81,000 (HP tops up 7,639,144 sats). 39/39 checks; HP
  net P&L −$188.19 = simulate.py exact-price −$153.85 − $33.44
  quantization − $0.90 fees. Regtest only — Signet WP5 still needs
  faucet coins.
- **Whole-grid CET pre-signing gate: done 2026-12-13**
  (`satd-vault/src/tx.rs`, 45 Rust tests). All 301 CETs (both
  inputs, each under its own outcome point) are pre-signed and
  verified before funding; `verify_presigned_cets` lets the
  counterparty re-check the received set with no secret keys
  (grid order, rebuilt transactions, waterfall fee, announcement
  points, both signatures) before broadcasting its funding
  transaction.
- **CET completion: done 2026-12-13** (`satd-vault/src/tx.rs`
  `complete_presigned_cet`, 47 Rust tests). Adapting a pre-signed
  CET with the attestation scalar and attaching both key-path
  witnesses existed only as ad-hoc regtest-example code; the
  library now completes fail-closed — grid payout, rebuilt
  transaction, announcement point and both adaptor signatures are
  re-checked, each adapted signature must verify over its input
  sighash under the tweaked aggregate key (a neighbouring step's
  attestation or the oracle's long-term secret is refused), and a
  CET that would not relay (zero fee, dust output) is refused
  instead of handed to the operator dead. The +10% CET completes
  at 212 vB, user 10,101,010 / HP 12,121,012 sats at a 200-sat
  fee. WP5 itself still needs faucet coins.
- **Floor-CET fee waterfall: done 2026-12-13** (`tx.rs`
  `cet_outputs`/`cet_fee_sats`, ledger `_cet_waterfall`). The fee
  comes from the HP share first; a dust HP remainder is omitted
  and folded into the fee; any fee beyond the whole HP share
  comes from the user's share. The floor CET (HP share 0) now
  completes as one user output of 2C − fee (169 vB) instead of a
  zero-fee CET with a zero-value output that could never relay,
  and all 301 grid CETs relay. Ledger CET-evidence checking
  mirrors the waterfall exactly.
- **Refund rehearsed under consensus: done 2026-12-13**
  (`regtest/rehearse_wp5.py` refund leg + `regtest_cet refund`).
  The dead-oracle timeout refund (§4.3/§5.5) ran on the regtest
  node against vault 3's funding UTXOs: non-final before its
  locktime, accepted at the locktime, confirms returning each
  side 12,345,573 sats (C3 − 106-sat fee share, 212 vB).
  Rehearsal now 45/45 checks. WP5 itself still needs faucet coins.
- **Received-refund verification: done 2026-12-13**
  (`satd-vault/src/tx.rs` `verify_signed_refund` +
  `complete_signed_refund`, 49 Rust tests). The CET set had a
  counterparty check before funding; the refund did not, so
  signatures over a different transaction (earlier locktime, or
  both collaterals to one side) would only surface when
  broadcasting after the oracle died. The received refund is now
  re-verified with no secret keys — agreed locktime/fees, rebuilt
  transaction over the two agreed funding outpoints, both
  signatures — and completion attaches witnesses only after that
  check, refusing a zero-fee refund. WP5 itself still needs
  faucet coins.
- **CET outpoint binding: done 2026-12-13** (`satd-vault/src/tx.rs`
  `verify_presigned_cets` + `complete_presigned_cet`, 49 Rust
  tests). The refund gate bound its agreed funding outpoints, the
  CET gate did not: both CET functions rebuilt the transaction
  from the received set's own inputs, so a grid pre-signed over
  foreign outpoints (another vault's funding outputs at the same
  recurring address) verified and completed — funding broadcast
  against it could never settle by CET. Both now take the two
  agreed funding outpoints in order and rebuild from those;
  foreign, swapped, or one-side-foreign outpoints are refused.
  WP5 itself still needs faucet coins.
- **Terms binding: done 2026-12-13** (`satd-vault/src/tx.rs`
  `vault_internal_key` / `vault_funding_script` /
  `vault_funding_address`, 50 Rust tests). Funding outputs took a
  caller-supplied internal key, so a foreign single-party key
  locked `C` to someone else at the right amount; the CET/refund
  builders only required both prevouts to share one script; and
  the direct CET signers signed under whatever secrets they
  were handed (all reproduced). Funding and the vault address
  now derive from the terms alone, builders check each prevout
  against the derived aggregate script, and the CET signers
  refuse foreign or role-swapped secrets pre-signing. WP5
  itself still needs faucet coins.
- **Partial-funding refund: done 2026-12-13** (`satd-vault/src/tx.rs`
  `partial_refund_tx` / `sign_partial_refund_tx` /
  `verify_signed_partial_refund` /
  `complete_signed_partial_refund`, 52 Rust tests). Spec section
  3's one-side-never-funds failure had no exit: the joint refund
  and every CET spend both funding UTXOs, so a lone lock could
  never be reclaimed. Each side now co-signs a single-input
  partial refund at setup — its own outpoint only, `C` minus fee
  back to itself, same locktime as the joint refund, 111 vB
  signed — with the same fail-closed verify/complete gates.
  Regtest rehearsal covers the lone-lock leg: 52/52 checks. WP5
  itself still needs faucet coins.

- **Terms re-derivation: done 2026-12-13**
  (`satd-vault/src/terms.rs` `VaultTerms::validate` +
  `cli/ledger.py` `_terms_mismatches`, 56 Rust / 40 CLI tests).
  Every gate bound its inputs to the terms, but the terms were
  trusted as recorded: editing the ledger's collateral/total down
  10x funded and activated a full $10,000 mint against a tenth of
  the lock, unflagged (reproduced), and the Rust struct's public
  fields allowed the same. Derived fields now re-derive from the
  primitives before funding, signing, verification, activation,
  settlement, roll, or a fund draw in both implementations;
  `status()` flags `terms_mismatch_vaults`; collateral below the
  661-sat minimum (≤660 sats/side, whose cap CET user share would
  be at or below the 330-sat P2TR dust limit) is refused at
  proposal. WP5 itself still needs
  faucet coins.
- **Trigger gate: done 2026-12-13** (`cli/ledger.py`
  `_require_trigger`, 45 CLI tests). No gate checked why a vault
  may leave ACTIVE: a routine hourly `roll_check` attestation
  settled a vault fee-free one hour after creation and a +1% move
  rolled it on day zero (both reproduced). `settle` now needs a
  `maturity` attestation at or after `maturity_at`, `roll` needs
  the ±30% trigger or maturity, `redeem` stays the anytime user
  exit, and the WP5 manual settle/roll survives only as an
  explicit recorded label (`--manual`, trigger `manual`). Spec
  §6.1 records the rule. WP5 itself still needs faucet coins.
- **Refund locktime bound: done 2026-12-13**
  (`satd-vault/src/terms.rs` `refund_locktime_height` +
  `satd-vault/src/tx.rs` `validate_refund_locktime`, 54 Rust
  tests). The refund locktime was any nonzero caller-chosen
  height — height 1 signed and completed, a refund valid
  immediately, letting the losing side unwind at `C` per side
  instead of settling. The shared joint/partial locktime is now
  derived to estimate an unlock at maturity + 7 days (spec
  §4.3) and the sign/verify gates refuse past, early, or
  far-future heights. WP5 itself still needs faucet coins.
- **TWAP sample-density gate: done 2026-12-13**
  (`satd-oracle/oracle.py` `require_twap_density`). Spec §5.2
  requires 60+ samples in the hour, but interpolation let two
  endpoint samples attest $76,500 and a 25-minute hole attest
  $82,125 as 1-hour TWAPs. Both signing paths now refuse fewer
  than 60 distinct samples or any gap over 120s. 39 oracle tests.
  WP5 itself still needs faucet coins.
- **TWAP sample-set strictness: done 2026-12-13**
  (`satd-oracle/oracle.py` `require_twap_density` +
  `satd-oracle/attest.py` `_load_samples`). Density counted
  distinct timestamps, but the trapezoid ran through both prices
  at a repeated timestamp: one appended row at twice the price
  moved a flat $90,000 hour to $90,750 with the gate green, and
  the loader coerced bool/float timestamps, string prices, NaN,
  and duplicated JSON keys. Repeated timestamps and malformed
  samples are now refused at signing, never coerced. 42 oracle
  tests. WP5 itself still needs faucet coins.
- **Verifier malformed-input refusal: done 2026-12-13**
  (`satd-oracle/oracle.py` `verify_attestation` +
  `verify_outcome_attestation`, `cli/ledger.py`
  `_verify_attestation`). The verifiers raised on malformed input
  instead of refusing it: a non-object attestation raised
  `AttributeError` and unhashable source entries (`[["coinbase"]]`,
  `[None, None]`) raised `TypeError` — and the ledger re-verifies
  recorded attestations inside `status()`, so hand-edited state
  froze every transition and the status report rather than being
  flagged. Malformed input is now a failure string; the field
  sets are exact (an extra field is unaudited signed content),
  `version: true` no longer passes as version 1, and the outcome
  verifier binds the recorded P0 to the vault P0. 44 oracle tests.
  WP5 itself still needs faucet coins.
- **Funding-record re-derivation: done 2026-12-13**
  (`cli/ledger.py` `_funding_mismatches`, 55 CLI tests). The state
  field and funding record were trusted as recorded: editing a
  PROPOSED vault to FUNDED minted $9,990 against no lock, and
  downgrading a Signet-funded vault's mode to offline-fixture
  redeemed it with no CET evidence while the lock sat untouched
  (both reproduced, neither flagged). A vault past PROPOSED now
  needs exactly the funding record its single PROPOSED -> FUNDED
  event booked -- mode, both txids, bound address, outputs paying
  exactly the collateral -- before activation, fee accrual,
  settlement, roll, or a fund draw; `status()` flags
  `funding_mismatch_vaults`. WP5 itself still needs faucet coins.
- **Activation-record re-derivation: done 2026-12-13**
  (`cli/ledger.py` `_activation_mismatches`, 61 CLI tests).
  Activation was trusted as recorded: editing a FUNDED vault to
  ACTIVE (nothing minted, no mint fee, no activation event)
  redeemed the full CET payout unflagged, and the fee-income fund
  balance was whatever the record said (both reproduced). A vault
  past FUNDED now needs exactly the mint/fee accounting its
  single FUNDED -> ACTIVE event booked, and the fund balance in
  cents must equal the sum of booked fee shares before another
  fee is charged; `status()` flags
  `activation_mismatch_vaults` and
  `insurance_fund_cents_mismatch`. WP5 itself still needs faucet
  coins.
- **Settlement-record re-derivation: done 2026-12-13**
  (`cli/ledger.py` `_settlement_mismatches`, 68 CLI tests). The
  settlement record and BTC insurance-fund balance were trusted
  as recorded: editing an ACTIVE vault to SETTLED presented a
  completed exit with no attestation or CET, editing a redeemed
  CET split paid the user the whole vault, and inflating
  `insurance_fund_sats` paid a gap shortfall from phantom sats
  (all reproduced, none flagged). A terminal vault now needs
  the exact event path and pinned-oracle attestation its writer
  booked (signature re-verified at the event time), the exact
  CET/gap math, bound CET evidence, and -- for a roll -- exactly
  the successor or fail-closed record it opened; a claimed
  `rolled_from` lineage must be the successor that roll opened.
  The BTC fund balance must equal recorded seeds minus recorded
  gap draws before another seed or draw. `status()` flags
  `settlement_mismatch_vaults` and
  `insurance_fund_sats_mismatch`. WP5 itself still needs faucet
  coins.
- **Cancel/refund gate: done 2026-12-13** (`cli/ledger.py`
  `cancel` + `_refund_mismatches`, 72 CLI tests). `cancel()` was
  unguarded: a FUNDED vault -- both collaterals locked --
  cancelled in the second it funded, no refund transaction, no
  timeout, `status()` clean. PROPOSED still cancels freely
  (funding timeout / bad record, claiming no refund); FUNDED
  cancels only at/after maturity + 7 days against joint-refund
  evidence (both funding outpoints, each side C minus an equal
  per-side fee share -- 11,111,005 sats a side at the 212-sat
  refund fee), Signet evidence node-read and wall-clocked like
  a CET. The recorded refund re-derives; a pre-guard FUNDED
  cancellation without evidence is flagged
  `refund_mismatch_vaults`. WP5 itself still needs faucet coins.
- **Stability-fee period gate: done 2026-12-13**
  (`cli/ledger.py` `accrue_stability_fee`, 76 CLI tests). The
  day count was a bare caller declaration with no clock and no
  record: a just-activated $10,000 vault accrued 7 days twice
  and then 36,500 days -- a $30,000 fee, $6,007.30 of it to
  the insurance fund -- with `status()` clean. Accrual now
  charges only whole days already elapsed, periods run
  contiguously from activation and are recorded on the entry,
  amounts re-derive from the cumulative formula, and a
  period-less pre-guard entry flags
  `activation_mismatch_vaults`. WP5 itself still needs faucet
  coins.
- **Proposal-window gate: done 2026-12-13** (`cli/ledger.py`
  `fund`/`activate`, 81 CLI tests). The spec section 2 24 h
  proposal timeout was enforced nowhere: a vault proposed
  30 days in the past funded, activated, and settled at the
  maturity trigger the same day, `status()` clean. Funding now
  lands within 24 h of `created_at`, activation at/after
  funding and before maturity, wall-clock for Signet and
  rehearsal-only for fixtures; edited event timestamps outside
  the windows flag the funding/activation mismatch lists, and
  non-integer terms are refused at proposal. WP5 itself still
  needs faucet coins.
- **Roll successor dry-run: done 2026-12-13** (`cli/ledger.py`
  `roll`/`fund`, 82 CLI tests). Successor funding was
  pre-validated only for txid reuse and output address/amount,
  so zero confirmations, a mode-downgraded successor, a
  missing/extra `new_funding` key, a bad vout, a successor id
  collision, or a non-integer top-up declaration failed after
  the old vault had settled, leaving SATD neither rolled nor
  redeemable. The roll now dry-runs the real
  propose/fund/activate on a clone before any transition, and
  the successor mode must match the old vault's. WP5 itself
  still needs faucet coins.
- **Writer-boundary strictness: done 2026-12-13** (`cli/ledger.py`
  CET evidence + fund seed, 84 CLI tests). Bool confirmations
  settled a Signet vault into a record its own checker flagged,
  a bool `vout` matched the vout-1 funding outpoint, extra
  evidence keys were dropped silently, malformed evidence
  crashed raw, and the fund seed truncated bool/float sats or
  booked a self-flagging seed that froze the fund. Evidence is
  now exact-shape with strict integer types and the seed takes
  only a positive integer amount, string note, and
  non-negative integer time; refusals leave the state
  unchanged. WP5 itself still needs faucet coins.
- **File-loader strictness: done 2026-12-13** (`cli/ledger.py`
  `_load_ledger_file`, `cli/satd.py` `_load_attestation`,
  87 CLI tests). Plain `json.load` kept the last of two
  `"vaults"` objects silently, crashed raw on non-object or
  missing-key files, operated version 999 (and `true`) as
  version 1, loaded `NaN` balances, and settled an attestation
  file at the last of duplicate price keys. Both loaders now
  refuse duplicate keys at any depth and non-JSON constants;
  the ledger loader requires the exact writer top-level shape
  (pre-WP6 files still load) and version exactly integer 1,
  reported as a clean CLI rejection. WP5 itself still needs
  faucet coins.
- **Exact-shape record gate: done 2026-12-13** (`cli/ledger.py`
  `_VAULT_FIELDS` / `_EVENT_FIELDS`, 89 CLI tests). Every
  re-derivation audit checks the fields it knows, so a
  hand-added `beneficiary`/`private_key` on a vault, an
  `operator_note` on an event, an orphan event, or a record
  filed under the wrong dict key passed all audits with
  `status()` clean and fees still accruing; a non-object
  record crashed `status()`. Records now count only in writer
  shape (pre-guard fields may be absent, extra ones never),
  `status()` flags `unaudited_field_vaults` /
  `unaudited_events`, operations refuse while unaudited
  content stands, and cancel stays the flagged safe exit.
  WP5 itself still needs faucet coins.
- **Zero-fee exit gate: done 2026-12-13** (`satd-vault/src/tx.rs`
  setup signing/verification/params gates, 69 Rust tests). The
  completion gates refused a zero fee, but signing, receiving
  verification, storage, and the two-party session accepted one,
  so funding could be broadcast against a CET grid, joint
  refund, or partial refund that can never relay. All setup
  gates now refuse a zero exit fee before funding (one side
  carrying the whole joint-refund fee is allowed); low-level
  builders keep fee 0 for the section 8 rows. WP5 itself still
  needs faucet coins.
- **Oracle keygen overwrite gate: done 2026-12-13**
  (`satd-oracle/attest.py` `cmd_keygen` / `_load_key`, 45 oracle
  tests). The runbooks said keygen runs once, but nothing
  enforced it: a second run silently replaced the oracle key,
  orphaning every vault that pinned the old key and every
  announcement made under it. Keygen now refuses when a key
  file exists (even malformed — destroying it is a manual
  operator decision), creates it exclusively at mode 0600 with
  an in-range secret validated before writing, and the loader
  refuses anything but exactly the object keygen writes.
  WP5 itself still needs faucet coins.
- **Oracle event-state gate: done 2026-12-13**
  (`satd-oracle/attest.py` `_load_event` / `_write_event`, 46
  oracle tests). The burn stopping a second outcome under one
  nonce was loaded with a plain `json.load` reading only
  `status`: a burned state with `"status": "attested"` first
  and `"status": "announced"` second loaded last-wins as
  announced, un-burning the event for a second attestation
  under the same nonce (which leaks the oracle secret;
  reproduced). The loader now refuses anything but exactly
  the writer's state, bound to the vault, the oracle key, and
  a nonce secret deriving the announced point; announce
  creates the state exclusively and every event write is
  fsynced at mode 0600 before it takes the event's name.
  WP5 itself still needs faucet coins.
- **Exchange-feed strictness: done 2026-12-13**
  (`satd-oracle/oracle.py` `_http_get_json` / `fetch_spot` /
  `fetch_candles` / `attested_median`, `satd-oracle/attest.py`
  `_load_json_file`, 52 oracle tests). The exchange payloads
  feeding the median were plain `json.loads` plus
  `float()`/`int()` coercion: duplicated keys kept the last
  value, NaN/Infinity parsed, `true` became a $1.00 source,
  `"nan"` became NaN and poisoned the median into attesting
  NaN through the discard fallback, float candle timestamps
  truncated, and a repeated candle timestamp kept whichever
  close came last (all reproduced). Payloads now parse
  strictly, each source must answer in its own BTC/USD shape
  with a finite positive price and integer timestamps, one
  close per timestamp; a malformed source is a missing source
  under the 3-of-4 rule, never a coerced price. `verify` /
  `verify-outcome` load their public files strictly too.
  WP5 itself still needs faucet coins.
- **Cross-vault setup gate: done 2026-12-13**
  (`satd-vault/src/tx.rs`
  `verify_presigned_setup_against_existing`, 70 Rust tests).
  Every receiving gate judged one setup in isolation, so a roll
  successor copying its predecessor's oracle announcement passed
  them all — settling both vaults would publish two attestation
  scalars under one nonce and recover the oracle secret (or the
  event-state burn strands the successor), and a funding
  outpoint offered to two vaults verified twice while only one
  vault's exits could confirm. A new setup must now be a
  distinct vault, under a nonce point no held setup uses,
  spending funding outpoints no held setup spends, with every
  held set re-verified. WP5 itself still needs faucet coins.
- **Completed-exit gates: done 2026-12-13**
  (`satd-vault/src/tx.rs` `verify_completed_cet` /
  `verify_completed_refund` / `verify_completed_partial_refund`,
  71 Rust tests). The broadcast-ready CET/refund itself had no
  receiving gate — one completed by a keeper or reloaded after
  a restart went to broadcast on trust. Each completed exit now
  re-derives exactly from the agreed terms, outpoints, prevouts,
  step/locktime and nonzero fees, witness-stripped, with every
  witness one 64-byte `SIGHASH_DEFAULT` signature verifying
  under the tweaked aggregate key. WP5 itself still needs
  faucet coins.
- **Unspent-funding gate: done 2026-12-13** (`cli/ledger.py`
  `fund`/`activate`, `cli/satd.py` `_require_unspent`, 91 CLI
  tests). Funding evidence came from `getrawtransaction` alone,
  which reports a funding transaction identically whether its
  vault output still sits locked or was already spent, so
  fund + activate minted $9,990 against collateral that had
  left the vault. Evidence must now prove each output unspent
  (`gettxout`, mempool included), and activation re-proves
  both at mint time. WP5 itself still needs faucet coins.
- **Cancel CLI + refund-evidence gate: done 2026-12-13**
  (`cli/satd.py` `cancel`, `cli/ledger.py`, 96 CLI tests).
  `Ledger.cancel` had the joint-refund gate but the CLI had no
  `cancel` command — an expired proposal could not be cancelled
  and a FUNDED vault's broadcast joint refund could not be booked
  by the operator — and a bare `fixture-` refund txid with no
  evidence booked both collaterals returned, `status` clean.
  `cancel` routes by recorded state/mode (PROPOSED plain; Signet
  FUNDED evidence from the node only, evidence file refused;
  fixture FUNDED from a strictly-read evidence file) and refund
  evidence is required in both modes. WP5 itself still needs
  faucet coins.
- **Stability-fee CLI: done 2026-12-14** (`cli/satd.py`
  `accrue-stability-fee`, 97 CLI tests).
  `Ledger.accrue_stability_fee` had its elapsed-time period gate
  but no CLI command, so the operator could not book the
  stability fee or its 20% insurance-fund share through the
  lifecycle driver at all. The command routes to the ledger
  (clock rule unchanged: `--now` rehearsal-only for fixture
  vaults, wall time for Signet) and prints the fee and fund
  balance; re-accruing an elapsed period, zero days, and a
  period ending after `now` refuse with state unchanged. WP5
  itself still needs faucet coins.
- **Agreed-exit-fee gate: done 2026-12-13** (`cli/ledger.py`
  `propose`/`_verify_cet_evidence`, 92 CLI tests). The ledger
  recorded no agreed exit fees and required only a non-negative
  implied fee, so evidence paying the user 331 sats and burning
  22,221,891 as "miner fee" settled clean, a zero-fee spend settled
  too, and a gap default booked 645 bps while the user received
  ~5% of what was owed. Agreed fees are now vault terms (defaults
  212-sat CET, 106/side refund), inherited by roll successors, and
  evidence must carry exactly the agreed fee; gap shortfall is
  charged against the floor payout, fee included. WP5 itself still
  needs faucet coins.
- **Exchange-transport gate: done 2026-12-14**
  (`satd-oracle/oracle.py` `_http_get_json` / `_NoRedirectHandler`,
  53 oracle tests). Payload parsing was strict but the transport
  followed redirects — a 30x to another host serving a plausible
  shape attested as the venue (reproduced: redirected Source B
  accepted $1.00) — and one `read()` under a per-recv timeout let
  a slow-drip body hold the producer past the nominal timeout.
  Venue fetches now refuse redirects, require the final URL to be
  exactly the pinned venue URL (200, JSON content type, HTTPS),
  and read in chunks under one total deadline and the byte cap;
  live-checked 2026-12-14, the three reachable venues answer at
  the requested URL with no redirect. WP5 itself still needs
  faucet coins.
- **Oracle recovery gate: done 2026-12-14**
  (`satd-oracle/attest.py` burn record + re-release, 55 oracle
  tests). The burn stored only step + price and the signature
  lived solely in the runs/ evidence written after the burn —
  an evidence-write failure crashed after the burn, the
  signature was never printed, and every retry refused as
  already attested (reproduced), stranding the vault on its
  refund; a lost announcement file had no recovery either. The
  burn now records P0 and the released signature (public),
  re-verified in full on load; `announce` re-prints the
  recorded announcement (never a new nonce) and
  `attest-outcome` re-releases the identical outcome (a
  different price/P0 refuses as a second outcome). Evidence
  files are written exclusively. WP5 itself still needs
  faucet coins.
- **Samples-write gate: done 2026-12-14**
  (`satd-oracle/attest.py` `sample` / `bootstrap`, 56 oracle
  tests). The samples file is the TWAP evidence the signed
  source list is derived from, but both writers used plain
  `open()`: a symlink planted at `samples.jsonl` was followed —
  bootstrap truncated the link's target, sample appended a JSON
  row into it (both reproduced) — and a crash mid-bootstrap
  destroyed the previous samples. Append now refuses a symlink
  (`O_NOFOLLOW`) and fsyncs; bootstrap serializes first,
  writes an exclusive fsynced temp file, and renames it over
  the samples path, replacing a planted link itself. WP5
  itself still needs faucet coins.
- **CLI boundary gate: done 2026-12-14**
  (`cli/satd.py` loaders / hex arguments / node read-back,
  `cli/ledger.py` loader, 104 CLI tests). The ledger refused
  cleanly but its boundary did not: mistyped pubkey hex,
  deeply nested or arbitrarily large evidence files, a
  missing/timing-out `bitcoin-cli`, and non-JSON/non-object
  or malformed node output all ended in tracebacks
  (reproduced). Evidence reads are now bounded (1 MB) and
  refuse deep nesting; hex arguments, node failures, and
  malformed node shapes (confirmations, inputs/outputs,
  output index, sub-satoshi values) refuse as `LedgerError`
  before any transition runs. WP5 itself still needs
  faucet coins.

- **Oracle boundary gate: done 2026-12-14**
  (`satd-oracle/attest.py` loaders, 57 oracle tests). The CLI
  boundary was hardened, the oracle's was not: deeply nested
  or arbitrarily large evidence files crashed `verify` with
  `RecursionError` / unbounded reads, invalid UTF-8 and deep
  sample rows tracebacked, and the secret files (oracle key,
  event nonce state) loaded through symlinks and
  world-readable — a symlinked key silently swapped the
  pinned oracle identity (all reproduced). JSON reads are
  bounded (1 MB) and refuse deep nesting; secret files must
  be regular, non-symlink, mode-0600 files; sample rows are
  bounded binary lines decoded strictly. WP5 itself still
  needs faucet coins.

- **Network gate: done 2026-12-14**
  (`satd-vault/src/tx.rs` `hrp_for`, `cli/vault_address.py`
  `bech32m_segwit_address`, 105 CLI / 71 Rust tests). Phase 1
  is Signet only and the example CLI refused other networks,
  but the libraries did not: Rust `funding_address` returned
  the vault's `bc1p...` mainnet address (a test pinned it)
  and accepted testnet/testnet4, and the Python bech32m
  helper minted any hrp, version-0 programs under bech32m
  encoding, and empty/short programs (all reproduced). The
  scriptPubKey is network-independent, so the mainnet form
  is one hrp swap from the Signet form. Rust now addresses
  Signet and regtest only; Python accepts exactly `tb`,
  witness version 1, and a 32-byte program. WP5 itself still
  needs faucet coins.
- **Net-split reporting gate: done 2026-12-14**
  (`satd-vault/examples/regtest_cet.rs`, regtest rehearsal
  55/55 checks). The rehearsal builder printed the CET split by
  re-doing the fee arithmetic beside the transaction
  (`hp_sats - fee_sats`): at the floor CET the HP share is 0, so
  it panicked on underflow after printing half its output
  (reproduced at $45,000), and a dust HP remainder folded into
  the fee was reported as paid to the HP with the requested fee
  instead of the effective one. Printed user/HP/fee now come
  from the built transaction's outputs (floor: user 22,222,010,
  HP 0, fee 212, 169 vB; dust fold: effective fee 220,022 on a
  219,800 request), refund/partial-refund splits likewise, and
  every subcommand takes exact arguments — a mistyped
  `--wrong-outcome` refuses instead of silently building the
  good CET. WP5 itself still needs faucet coins.
- **Public-API evidence source: done 2026-12-14**
  (`cli/satd.py` `--signet-source`, 111 CLI tests). Signet
  evidence could only be read from the local node, which cannot
  sync on this machine (block 0, 0 peers), so a real confirmed
  Signet tx was invisible to `fund`/`settle` (reproduced live
  against a tip-block tx) — WP5 would have stayed unbookable
  even after faucet coins arrive. `--signet-source public-api`
  (explicit, never a silent fallback; `node` stays the default)
  reads the same evidence from the pinned public Signet API
  (`/tx/<txid>`, `/blocks/tip/height`, `/outspend/<vout>`) with
  the oracle transport's gates: redirects refused, final URL
  pinned, one total deadline, byte cap, duplicate JSON keys
  refused, the answer must name the requested txid (the node
  answer is now held to that too), confirmations derived from
  block height vs tip. Live-checked against a real tip-block
  tx and an unknown txid (clean HTTP 404 refusal). WP5 itself
  still needs faucet coins.
- **Broadcast gate: done 2026-12-14** (`cli/satd.py broadcast`,
  115 CLI tests). WP5's submission step had no tool -- the
  runbook's "broadcast both funding transactions" / "broadcast
  the CET" was a manual paste checked only after confirmation.
  `broadcast --raw-hex <hex> --expect-txid <txid>` parses the
  wire format strictly (canonical varints, no trailing bytes,
  non-coinbase, every input carrying signature material, values
  within the money supply), computes the txid from the stripped
  serialization, and refuses before any network call unless it
  equals the txid the Rust gates verified; a tx the source
  already knows is reported, never silently rebroadcast, the
  answer must name the same txid, and a post-submission
  transport failure is an uncertain outcome to check by txid.
  No ledger is loaded or mutated. WP5 itself still needs
  faucet coins; no broadcast has been made.
- **Signet-balance readiness gate: done 2026-12-14**
  (`cli/satd.py signet-balance`, 119 CLI tests). WP5 step 1 --
  confirm both wallets actually hold Signet coins, verified
  on-chain, not assumed -- was a manual curl whose answer
  nothing checked; a mistyped or mainnet address would read
  back a plausible zero. The command checksum-verifies each
  address as Signet segwit (mainnet/regtest refuse before any
  request), reads balance + UTXOs from the pinned public API
  under the evidence transport gates, refuses unless the UTXOs
  sum exactly to the reported balance and the answer names the
  requested address, and judges readiness on confirmed unspent
  sats (`--require-sats` per address, collateral plus funding
  fee). Public API only, explicit: a node balance here would be
  a stale-chain zero. Live-checked: both WP5 wallets 0/0 with
  the readiness refusal naming both shortfalls, and a funded
  address spent entirely in the mempool cross-checking exactly.
  WP5 itself still needs faucet coins.
- **Chain-clock gate: done 2026-12-14** (`cli/satd.py
  signet-tip`, 122 CLI tests). WP5 setup derives the refund
  locktime from `(current_height, now)` and every Rust gate
  validates against the height it is handed, but no tool read
  that height -- a manual curl nothing checked, or the local
  node's block 0, from which the locktime is already past on
  the real chain and the joint refund spendable as soon as
  funding confirms. `signet-tip` samples `now`, cross-checks
  tip height / tip hash / that hash's block (same height,
  fresh not-future timestamp), and re-reads the height so a
  block arriving mid-read refuses for a rerun. Public API
  only, explicit. Live-checked: height 335111, block
  timestamp 143 s before `now`, both WP5 wallets 0/0. WP5
  itself still needs faucet coins.
- **Confirmation gate: done 2026-12-14** (`cli/satd.py
  signet-tx`, 125 CLI tests). After `broadcast`, WP5's "wait
  for >= 1 confirmation" (test payment, funding pair, CET)
  had no tool -- a manual curl, or retrying `fund`/`settle`
  until the evidence gate stops refusing; neither
  distinguishes confirmed, mempool 0-conf, and not known to
  the API at all (never broadcast, dropped, wrong txid),
  and the last waits forever if read as the second.
  `signet-tx` reports all three states per txid, derives
  confirmations from block height against the tip,
  cross-checks the block record, carries fee/vsize, and
  `--require-confirmations N` refuses naming each shortfall,
  unknown as unknown. Public API only, explicit.
  Live-checked: tip block 335113's coinbase at 1
  confirmation, an all-zero txid unknown, both WP5 wallets
  0/0. WP5 itself still needs faucet coins.
- **Minimum-relay-fee gate: done 2026-12-14** (`tx.rs` +
  `cli/ledger.py`, 71 Rust + 125 CLI tests). The exit gates
  refused only a zero fee, so a 1-sat CET fee on the 212 vB
  two-input CET (and a 1-sat-per-side joint refund) passed
  propose, co-signing and every receiving gate -- funding
  locked against exits no default-policy node relays
  (minimum relay fee 1 sat/vB; the pinned public Signet API
  reported `minimumFee: 1` live). Every Phase 1 transaction
  now refuses a fee below 1 sat/vB for its signed size: CET
  grid and joint refund 212 sats total, each partial refund
  111, each side's funding transaction its estimated signed
  size. Ledger floors are the propose defaults (212 / 106
  per side); a hand-edited below-floor record is flagged.
  The floor is not a fee quote. Both WP5 wallets re-checked
  0/0; WP5 itself still needs faucet coins.
- **Test-payment gate: done 2026-12-14** (`cli/satd.py
  signet-tx --expect-payment`, 126 CLI tests). WP1 acceptance
  was booked from a bare `--require-confirmations 1` read,
  which proves only that some transaction confirmed --
  reproduced with a coinbase paying a stranger, and live: tip
  block 335119's coinbase passes confirmation and now refuses
  as a payment. Unlike the funding pair and the CET, the test
  payment has no ledger booking re-verifying its outputs, so
  a wrong txid in the runbook table would record acceptance
  that never happened. `--expect-payment FROM:TO:MIN_SATS`
  verifies one tx as the plain payment: every input spends
  FROM, every output pays TO or returns FROM change, TO
  receives at least MIN_SATS, inputs minus outputs reproduces
  the reported fee; coinbase, co-funded, third-party-output,
  reverse-direction, and short payments report unverified
  with reasons. Both WP5 wallets re-checked 0/0; WP5 itself
  still needs faucet coins.
- **Pair-distinctness gate: done 2026-12-14** (`cli/satd.py`,
  128 CLI tests). The WP5 pair reads judged each argument
  independently, so a pasted-twice argument passed for the
  side never read -- the funded user wallet named twice
  passed `signet-balance --require-sats` with the HP wallet
  unread, one confirmed funding txid named twice passed the
  `signet-tx` funding-pair wait with the other side
  unchecked (both reproduced). Both commands now validate
  every address/txid and refuse duplicates before any
  request. Both WP5 wallets re-checked 0/0; WP5 itself
  still needs faucet coins.

- **CET signer relay-fee gate: done 2026-12-14**
  (`satd-vault/src/tx.rs` `sign_cet_tx_adaptor_two_inputs`,
  72 Rust tests). The minimum-relay gate covered the CET grid
  presign and completion, but the two-input signer itself --
  the path the WP5 builder (`regtest_cet cet`) broadcasts from
  directly, with no completion step behind it -- still signed
  a 0-sat and a 1-sat CET for the 212 vB shape (both
  reproduced), while the refund builders refused the same
  fees. The signer now refuses an effective fee (request plus
  any dust HP remainder the waterfall folds in) below
  1 sat/vB for the signed size; the unsigned builder stays
  fee-agnostic so the section 8 rows remain reproducible.
  The pinned public Signet API timed out this round, so the
  WP5 wallets were not re-checked; WP5 itself still needs
  faucet coins.

- **Non-finite JSON number gate: done 2026-12-14**
  (`cli/ledger.py`, `cli/satd.py`, `satd-oracle/attest.py`,
  147 CLI tests, 58 oracle tests). `parse_constant` refused
  only the literal `Infinity`/`NaN` tokens; `1e999` is valid
  JSON syntax overflowing float to inf, and the ledger,
  evidence, public-API, oracle-file and sample parsers all
  loaded it (reproduced: `status` printed the invalid token
  `Infinity`, `save()` crashed with a raw `ValueError`). Every
  JSON read now refuses a non-finite float, as the oracle's
  exchange parser already did; the node read-back additionally
  refuses duplicate keys instead of last-wins. The pinned
  public Signet API timed out again this round, so the WP5
  wallets were not re-checked; WP5 still needs faucet coins.

- **Oversized-integer gate: done 2026-12-14**
  (`cli/satd.py`, 148 CLI tests). Plain-text numbers were
  converted with unbounded `int()`/`Decimal`: a 5000-digit
  tip height or `--expect-payment` floor crashed `int()`
  itself past Python's 4300-digit limit, and a node output
  value of `"1e999999"` crashed with `decimal.Overflow`
  (all reproduced). Digit counts are bounded before
  conversion and an output value outside 0..money supply
  refuses as malformed evidence. The pinned public Signet
  API timed out again this round, so the WP5 wallets were
  not re-checked; WP5 still needs faucet coins.

- **CLI record-shape gate: done 2026-12-14**
  (`cli/satd.py`, 150 CLI tests). The CLI helpers that read
  the vault record before the ledger judges it assumed writer
  shapes: `funding` edited to a string/array crashed
  settle/cancel with `AttributeError`, a Signet funding record
  missing its txids/outputs crashed activate with
  `KeyError`/`TypeError`, and a missing/text/past-u64 mint or
  collateral was carried into the funding-evidence comparison
  (all reproduced). Non-object funding now has no mode and
  the ledger judges it (cancel's plain exit preserved);
  malformed Signet outpoints and expected funding refuse
  cleanly before any node read. The pinned public Signet API
  timed out again this round, so the WP5 wallets were not
  re-checked; WP5 still needs faucet coins.

- **Oracle outcome-lock gate: done 2026-12-14**
  (`satd-oracle/attest.py`, 59 oracle tests). The event burn
  refused a second outcome only sequentially: two
  `attest-outcome` processes started together (a double-run,
  cron plus manual) both loaded the announced state, both
  signed at different prices — two signatures under one nonce,
  which leaks the oracle secret — and both burned and released
  (reproduced 30/30 concurrent pairs). Announce and
  attest-outcome now hold a per-event advisory `flock`
  (`<vault-id>.lock` beside the event state, 0600, never
  followed through a symlink, never unlinked) across the
  whole load-sign-burn sequence; the second process waits,
  sees the burn, and re-releases the identical outcome or
  refuses. Without `fcntl` signing refuses rather than
  running unlocked. WP5 still needs faucet coins.

- **Single-vault status gate: done 2026-12-14**
  (`cli/ledger.py`, 153 CLI tests). Aggregate `status`
  re-derives every audit flag, but `status <vault_id>`
  returned the raw record -- a live reference, no flags --
  so a hand-edited settlement split (user_sats edited to
  the whole vault total) printed as clean evidence for the
  one vault the operator checked, while the aggregate
  flagged it (reproduced). Single-vault status now returns
  a copy carrying an `audit` verdict from the same
  checkers the aggregate lists use; a planted `audit`
  field is flagged and overwritten, never trusted. WP5
  still needs faucet coins.

- **Key-separation + reorg-confirmation + breaker-window
  gates: done 2026-12-14** (`cli/ledger.py`,
  `cli/vault_address.py`, `cli/satd.py`, `satd-vault`
  `terms.rs`, `satd-oracle/attest.py`/`oracle.py`; 154 CLI
  tests, 60 oracle tests, 72 Rust tests). A negation pair
  (same x, opposite parity) proposed as a clean 2-of-2
  although one secret controls both halves and both payout
  addresses coincide, and an oracle key equal to a party's
  x let that party attest its own price; separation is now
  by x-coordinate in Python and Rust. `activate` re-proved
  locks unspent but not confirmed, so a reorged-out funding
  tx (0 confirmations, still unspent in mempool reads)
  minted against an unconfirmed lock on both evidence
  sources; `_require_unspent` now refuses below 1
  confirmation. The breaker reading (a) was fed the oldest
  sample's price instead of the window-start price (-25%
  firing logged as -3.57% silent); it now uses the
  interpolated `oracle.price_at`. WP5 still needs faucet
  coins.

- **WP5 live leg + WP7: done 2026-12-15** (smaller notional,
  manual labels). Faucet coins funded both wallets with 20,000
  sats each; a $5 mint at P0 $45,333.70 (C = 11,029 sats/side)
  funded and activated on Signet (block 335229), rolled manually
  via the sequential variant (old CET and successor funding
  confirmed block 335239, successor ACTIVE at P0 $44,755.53,
  C = 11,171 sats/side), and the successor settled by CET
  confirmed in block 335245 — both vaults SETTLED, ledger status
  clean, every txid and split in `RUNBOOK.md` §5. The canonical
  $10,000 §8 chain remains regtest-only: it needs 11,111,111
  sats per side against roughly 18,000 held. Phase 1 exit
  criteria are assessed in `PHASE1_PLAN.md` §8 — all met,
  criterion 1 by the owner's 2026-12-16 acceptance of the
  smaller-notional leg (DECISIONS.md §4); rollup/BULL2/oracle-lag
  decisions recorded in DECISIONS.md. 161 CLI + 66 oracle + 119 root
  Python tests and 74 Rust tests pass, `simulate.py` exit 0.
- **Oracle nonce-equals-key refusal: done 2026-12-15.** Premise
  finding: the Python oracle accepted an event nonce point equal
  to the oracle key (R == P) in announce/attest/verify, while the
  Rust side already refused it — with R == P the published scalar
  is s = d'*(1+e), so anyone recovers the oracle secret as
  s/(1+e). `announce_event` (covering `attest_outcome` and the
  CLI redraw loop), `verify_outcome_attestation`, and the event
  state loader now all refuse it, including the negated secret
  n-d with the same x-only key. 66 oracle tests.
- **Rust oracle nonce-equals-key refusal: done 2026-12-15.**
  Premise finding: the tx gates refused R == P, but the Rust
  oracle module's own `attest` still signed under it (and
  `adaptor_point` still derived a point for a degenerate
  announcement, reachable directly by the regtest CET builder
  with an external announcement). `attest` and `adaptor_point`
  now refuse R == P, including the negated secret n-x, matching
  the Python oracle. 74 Rust tests.
- **Python BIP340 primitive degenerate-input refusal: done
  2026-12-15.** Premise finding: the oracle layer and the Rust
  primitive refuse R == P, but the Python primitives underneath
  (`schnorr_sign_with_nonce`, `adaptor_point`) still signed under
  it and derived a point for it, so a direct caller bypassed
  every gate above; a zero challenge published s = k, the nonce
  secret itself, and collapsed the adaptor point to R, where the
  Rust challenge refuses a zero scalar; and `compressed_pubkey`
  aliased out-of-range secrets (n + 1 derived the key of 1)
  instead of validating like `pubkey_from_secret`. All three
  now refuse, including the negated secret n-d. 67 oracle tests.

- **Payout-math degenerate-price refusal: done 2026-12-15.**
  Premise finding: the split primitives underneath every gate
  still mishandled degenerate prices for a direct caller — Rust
  `settle_sats` divided by a zero price (panic), `cet_for_price`
  on edited terms with a zero entry price divided by `p0_cents`,
  and an entry price past `u64::MAX / 2` truncated the 2.0x cap
  grid price through an `as u64` cast into a plausible wrong
  price; the Python ledger helpers divided by zero the same way
  and a negative price/notional produced a negative user share
  with the HP share above the vault total (conservation held, so
  nothing flagged it). `settle_sats` now returns `None` at price
  0, unrepresentable grid prices yield no CET, `VaultTerms`
  refuses an entry price whose cap grid price overflows u64
  cents, `verify_presigned_cets` checks the grid is whole before
  zipping (a short grid would leave the tail of a received set
  unverified), and the Python helpers refuse degenerate inputs.
  75 Rust / 162 CLI tests.
- **Shared-x key aggregation refusal: done 2026-12-15.** Premise
  finding: `VaultTerms` and the Python `aggregate_pubkey` refuse
  party keys sharing an x-coordinate (identical or a negation
  pair — one secret controls both halves of the 2-of-2), but the
  Rust primitives underneath did not: `aggregate_keys` aggregated
  a key with itself (a test pinned that as acceptable) and with
  its negation, `tweaked_aggregate_pubkey` built its MuSig2
  context directly, and `sign_cet_adaptor` signed the vault's CET
  message under whatever secrets it was handed — one secret in
  both roles, role-swapped, or foreign. `aggregate_keys` now
  refuses any shared x-coordinate, the tweaked context runs the
  same check, and `sign_cet_adaptor` requires valid terms and
  the terms' own party secrets in role order, matching
  `tx::check_signers`. 77 Rust tests.
- **Non-grid payout signer refusal: done 2026-12-15.** Premise
  finding: `verify_presigned_cets`, `complete_presigned_cet` and
  `verify_completed_cet` refuse a payout that is not exactly a
  grid step of the terms, but the direct CET signers
  (`sign_cet_adaptor`, `sign_cet_tx_adaptor`,
  `sign_cet_tx_adaptor_two_inputs`) took any payout struct that
  conserved against the funding value — step 120's outcome point
  over a floor split (user takes the whole vault) signed fine, so
  that step's attestation would release a different split than
  the one it attested, and the WP5 builder broadcasts what the
  two-input signer returns with no completion gate behind it.
  All three signers now require the payout to re-derive from the
  terms at its own step (`cet::payout_is_grid_step`).

- Single-input CET signer relay-fee gate (premise check
  2026-12-15): the two-input signer refused a below-relay fee
  since 2026-12-14, but `sign_cet_tx_adaptor` still signed a
  0-sat CET for the 154 vB signed shape — a signed exit no
  default-policy node relays, whichever input shape carries it.
  It now requires the effective fee (request plus any dust HP
  remainder folded in) to clear 1 sat/vB for the signed size;
  the unsigned `cet_tx` builder stays fee-agnostic so the §8
  rows remain reproducible. 80 Rust tests.

- Direct-signer nonce-seed gate (premise check 2026-12-15): the
  grid presign and the two-party session refused a zero master
  seed, but every direct signer (`sign_cet_adaptor`,
  `sign_cet_tx_adaptor`, the two-input CET and joint-refund
  signers, `sign_partial_refund_tx`) accepted one. SecNonce
  derivation takes only the seed and the public key, so a known
  seed makes the secret nonce computable by anyone and the
  partial signature leaks the signer's secret key. All direct
  signers now require nonzero, distinct seeds
  (`tx::require_nonce_seeds`). 81 Rust tests.

- Cap-grid entry-price gate in the ledger (premise check
  2026-12-15): Rust `VaultTerms` refuses an entry price past
  `u64::MAX / 2`, whose 2.0x cap grid price overflows u64 cents,
  but the Python ledger judged only the u64 terms encoding —
  mint and `P0` both at `u64::MAX` proposed and audited clean at
  1e8 sats/side, a vault whose terms and 301-CET grid the Rust
  signer can never build whole. `Ledger.propose` now refuses
  `P0 > u64::MAX / 2` (`MAX_P0_CENTS`, boundary `P0 =
  u64::MAX / 2` still proposes at 2e8 sats/side) and
  `_terms_mismatches` flags a hand-edited record past the bound.
  174 CLI tests.

- Party-key point gate in the terms (premise check 2026-12-15):
  `VaultTerms::new`/`validate` judged only the shared-x rule, so
  terms carrying a non-point key (the 2026-12-10 fixture bug's
  quadratic non-residue x) or a bad prefix byte constructed and
  validated clean — grid, vault id, and outcome messages derive,
  but no funding output, aggregate, or signer can ever be built,
  while the Python ledger refuses the same keys at `propose`.
  Both boundaries now parse each party key as a compressed
  secp256k1 point (`terms::check_party_keys`), and
  `payout_script_pubkey` parses the compressed key whole before
  dropping its prefix, matching Python `payout_address`.
  82 Rust tests.

## Build and test

```bash
cd prototype
cargo test --offline   # counts: README table; dependencies are in the local cargo cache
cargo clippy --offline --all-targets
cargo fmt --check
```

Builds that pull new crates must set `CARGO_TARGET_DIR` under `$HOME`:
`/tmp` is a 512 MB tmpfs and a dependency-heavy build exhausts it
(see `RUST_DLC_EVALUATION.md`). `/usr/local/bin` is ephemeral on this
VM — installs live in `$HOME` (`~/.local/bin`,
`~/workspace/.toolchain/bin`, `~/.cargo/bin`).

## Numbers

Every figure in this workspace comes from `simulate.py` (run
`python3 simulate.py` in the repo root). The Rust code uses integer
satoshis; the Python simulation uses floats and is the reference, not
the implementation. The five section 8 rows, in satoshis:

| P1 | User | HP |
|---|---|---|
| $81,000 (−10%) | 12,345,679 | 9,876,543 |
| $99,000 (+10%) | 10,101,010 | 12,121,212 |
| $45,000 (−50%, floor) | 22,222,222 | 0 |
| $180,000 (+100%, cap) | 5,555,556 | 16,666,666 |
| $117,000 (+30%) | 8,547,009 | 13,675,213 |

Each side locks 11,111,111 sats at entry ($10,000 at $90,000); total
22,222,222 sats. The CET grid is 301 steps at 0.5% across
[0.5x, 2.0x]; the nearest CET is within half a step of the price —
0.25% at the peg, 0.50% at the floor (whitepaper section 5.5).

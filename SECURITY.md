# Security Policy

## Status: prototype stage, not audited, no real funds

Satoshi Dollar (SATD) is a **design, a simulation, and prototypes**.
There is no deployed token, no mainnet contract, and no audit has
been performed. What exists in this repo:

- `simulate.py` — the payout/fee math, verified against the
  whitepaper, standard library only, no network calls.
- A Phase 1 DLC prototype exercised on Bitcoin **Signet** with test
  coins only (see `PHASE1_PLAN.md`); Signet coins have no value.
- Phase 2 prototypes that run locally and deploy nothing: a FROST
  threshold-oracle prototype (`prototype/frost`), a keeper policy
  prototype (`prototype/keeper`), and an emulated rollup accounting
  engine (`prototype/engine`, integer cents, in-memory/persisted
  locally). The emulated engine is accounting emulation, not a
  rollup deployment.

Do not treat any part of this repo as production-ready code, and do
not send funds to any address claiming to be SATD. No SATD token
exists anywhere.

## How to report a vulnerability

If you find a flaw in the design (DLC payout math, oracle threshold,
rollover logic, insurance fund, peg arbitrage), in `simulate.py`, or
in any prototype:

- **Do not open a public issue** for anything that could be
  exploited if this design is ever deployed.
- Open a **private security advisory** on GitHub (Security tab →
  Report a vulnerability) with:
  1. A description of the flaw and which section of `WHITEPAPER.md`
     or which prototype file it affects.
  2. A concrete example showing the loss or the broken invariant:
     for design math, entry price, settlement price, and amounts;
     for prototype code, a minimal reproduction (inputs, sequence of
     operations, observed vs. expected state).
  3. Your proposed fix, if you have one.
- If private advisories are not available on the repo, open an issue
  titled "Security: private report requested" with no exploit
  details, and a maintainer will contact you to receive the details
  privately.

We will acknowledge receipt, assess the report, and publish a fix
and a public note once it is understood. There is no bug bounty
program at this stage.

## What is in scope

- The DLC vault payout and rollover formulas (`WHITEPAPER.md` §4,
  §6, Appendix).
- The oracle threshold and circuit-breaker design (§5), including
  the FROST threshold tiers, DKG, attestation formats, and nonce
  handling in `prototype/frost`.
- The mint / redeem / peg arbitrage logic (§7) and its emulated
  implementation in `prototype/engine` (fee splitting, insurance
  fund, haircuts, rolls, forced exit, signed intents, persistence).
- The insurance fund and phased supply caps (§8, §9, §12).
- The keeper policy in `prototype/keeper` (threshold-tier
  attestation policy, stress TWAP, auto-roll checks).
- `simulate.py` — any case where its output does not match the
  whitepaper.
- Any path that lets prototype code accept forged, replayed, or
  stale oracle evidence, resurrect a spent signature/nonce, or
  silently roll back ledger state.

## Out of scope

- Any address, website, token, or social media account claiming to
  be SATD. Those are scams: SATD does not exist as a token. Report
  them to the platform where they appear.
- Third-party projects mentioned for comparison (DOC, DLLR, USDe,
  USDh, BTD). Report issues to their own maintainers.
- Signet test coins and faucet behavior; they carry no value.

## Key-handling rules for contributors

- Never commit private keys, seeds, key shares, or nonce material.
  Test fixtures must use obviously synthetic keys generated inside
  the test, never keys that ever held value on any network.
- Threshold shares are designed so no participant ever holds another
  participant's share; code or tests that co-locate shares must be
  labelled as in-process emulation, never presented as distributed
  security.
- A spent signing nonce must never be reusable after a restart;
  persistence of nonce burns is part of the security model, not an
  optimization.

## Deployment safeguards (required before any real BTC)

Before any real BTC is involved, the roadmap requires: the Signet
DLC prototype (done at small notional, test coins only), a
threshold-oracle testnet, two independent audits plus formal
verification of the payout formula, and phased supply caps in
immutable code ($100k → $1M → $10M), with scaling paused after any
insurance-fund draw until a public post-mortem. See `WHITEPAPER.md`
§12 and `OPERATIONS.md` for the readiness checklist. None of the
audit/mainnet items are done, and none are implied by the
prototypes in this repo.

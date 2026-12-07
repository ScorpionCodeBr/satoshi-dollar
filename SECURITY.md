# Security Policy

## Status: design stage, not audited

Satoshi Dollar (SATD) is a **design document and a simulation**. There is no deployed token, no mainnet contract, no testnet holding real value, and no audit has been performed. Do not treat any part of this repo as production-ready code, and do not send funds to any address claiming to be SATD.

## How to report a vulnerability

If you find a flaw in the design (DLC payout math, oracle threshold, rollover logic, insurance fund, peg arbitrage) or in `simulate.py`:

- **Do not open a public issue** for anything that could be exploited if this design is ever deployed.
- Open a **private security advisory** on GitHub (Security tab → Report a vulnerability) with:
  1. A description of the flaw and which section of `WHITEPAPER.md` it affects.
  2. A concrete numeric example (entry price, settlement price, amounts) showing the loss or the broken invariant.
  3. Your proposed fix, if you have one.
- If private advisories are not available on the repo, open an issue titled "Security: private report requested" with no exploit details, and a maintainer will contact you to receive the details privately.

We will acknowledge receipt, assess the report, and publish a fix and a public note once it is understood. There is no bug bounty program at this stage.

## What is in scope

- The DLC vault payout and rollover formulas (`WHITEPAPER.md` §4, §6, Appendix).
- The oracle threshold and circuit-breaker design (§5).
- The mint / redeem / peg arbitrage logic (§7).
- The insurance fund and phased supply caps (§8, §9, §12).
- `simulate.py` — any case where its output does not match the whitepaper.

## Out of scope

- Any address, website, token, or social media account claiming to be SATD. Those are scams: SATD does not exist as a token. Report them to the platform where they appear.
- Third-party projects mentioned for comparison (DOC, DLLR, USDe, USDh, BTD). Report issues to their own maintainers.

## Deployment safeguards (planned, not yet implemented)

Before any real BTC is involved, the roadmap requires: a DLC prototype on Signet with no real value, a threshold-oracle testnet, two independent audits plus formal verification of the payout formula, and phased supply caps in immutable code ($100k → $1M → $10M), with scaling paused after any insurance-fund draw until a public post-mortem. See `WHITEPAPER.md` §12.

# Contributing to Satoshi Dollar (SATD)

Thank you for your interest. SATD is a design-and-prototype project: there is no deployed token, no mainnet, and no real funds involved (the Phase 1 prototype ran on Bitcoin Signet with valueless test coins; the Phase 2 prototypes run locally and deploy nothing). Contributions at this stage are about making the design correct, honest, and verifiable.

## What is most useful now

- **Check the math.** Reproduce the DLC payout, rollover, and fee numbers in `WHITEPAPER.md` (§4.3, §6.2, §6.3, §7.4) and report any mismatch.
- **Challenge the trust assumptions.** The oracle design (§5) and the rollup / BitVM2 bridge (§3.1) are the weakest points. Concrete attacks or better constructions are welcome.
- **Improve the simulation.** Extend `simulate.py` with new price paths (gap crashes, oracle delays, HP liquidity droughts), as long as every new number is reproducible from the script output.
- **Fix the docs.** Typos, unclear explanations, and translation drift between `WHITEPAPER.md` and `WHITEPAPER.pt-BR.md` (and between `README.md` and `README.pt-BR.md`).

## How to contribute

1. Open an issue first for anything larger than a typo, describing the problem and the proposed change.
2. Fork the repo, make your change on a branch, and open a pull request against `main`.
3. Keep the public docs in American English. If you change the English whitepaper or README, update the Portuguese version (`WHITEPAPER.pt-BR.md` / `README.pt-BR.md`) in the same pull request.
4. Do not change numbers, parameters, or payout logic without showing the recomputed simulation output that supports the change.

## Running the simulation

No dependencies beyond Python 3. No network calls, no real funds.

```bash
python3 simulate.py
```

Expected output: the settlement table ($81k / $99k / $45k / $180k / $117k), the two-leg rollover ($90k → $117k → $81k), the sideways 30-day path, and the $44.66 fee total — all matching the whitepaper. If your change alters any printed number, say so explicitly in the pull request and explain why.

## Running the tests

Standard library only; no network calls, no real funds. Run the
suite for every area your change touches (all of them for
cross-cutting changes):

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s prototype/engine/tests -v
python3 -m unittest discover -s prototype/keeper/tests -v
python3 -m unittest discover -s prototype/frost/tests -v
python3 -m unittest discover -s prototype/cli/tests -v
python3 -m unittest discover -s prototype/satd-oracle/tests -v
python3 -m unittest discover -s prototype/judges/tests -v
python3 -m unittest discover -s prototype/backtest/tests -v
python3 -m unittest discover -s prototype/coverage/tests -v
python3 -m unittest discover -s prototype/funding/tests -v
python3 -m unittest discover -s prototype/bridge/tests -v
python3 -m unittest discover -s prototype/guard/tests -v
python3 -m unittest discover -s prototype/txformat/tests -v
python3 scripts/check_docs.py
```

Test counts live in exactly one place — the component tables of
`README.md` and `README.pt-BR.md`, enforced by `scripts/check_docs.py`.
Do not restate a suite count in narrative text, runbooks, or command
comments; dated historical records (CHANGELOG, PHASE1_PLAN work log,
the 2026-12-09 adversarial review) keep the counts they observed.

The Rust prototype (`prototype/satd-vault`) has its own suite
(`cargo test` under `prototype/`); see `PHASE1_PLAN.md`. New behavior needs a test; a bug fix needs a
regression test that fails without the fix. Emulated components
must stay labelled as emulation in code and docs — never present
in-process or offline-fixture behavior as distributed or on-chain
security.

## Ground rules

- **No real funds, ever, at this stage.** Do not send BTC or any other asset to any address claiming to be SATD. Do not ask others to.
- **No promises.** Do not claim SATD is live, audited, trustless, or guaranteed to hold its peg. It is trust-minimized by design, with the residual risks stated in `WHITEPAPER.md` §10.
- **No financial or legal advice** in issues or pull requests.
- Be direct and specific. A short, checked correction beats a long, unverified proposal.

## Code of conduct

Be respectful and assume good faith. Disagreement about the design is expected — keep it about the math and the trust model, with numbers attached.

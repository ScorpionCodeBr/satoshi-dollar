# WP1 Environment — Signet preparation (PHASE1_PLAN.md WP1)

**Status:** Preparation only. WP1 has not executed: no Signet node has run,
no keys have been generated, no faucet coins have been requested, no
transaction has been sent. This file records the starting state so the
builder who runs WP1 does not re-discover it.

## Environment check — run 2026-12-09

`python3 scripts/check_signet_env.py` on this machine:

| Prerequisite | Present? |
|---|---|
| `python3` 3.12.3 | Yes |
| `bitcoind` | No |
| `bitcoin-cli` | No |
| `cargo` / `rustc` | No |

WP1 cannot execute here yet. The check is re-runnable at any time
(`python3 scripts/check_signet_env.py`); it exits 0 and reports what is
missing rather than failing.

## What must be installed first

1. **Bitcoin Core** (provides `bitcoind` + `bitcoin-cli`). Install from the
   project's own release artefacts and verify the release signatures
   before running anything. Start it in Signet mode (`-signet`); do not
   point it at mainnet for any step of Phase 1.
2. **Rust toolchain** via `rustup` (`cargo` + `rustc`). Needed from WP2 on
   (vault/CET code); WP1 itself only needs `bitcoind` + `bitcoin-cli`, but
   installing the toolchain now avoids a second setup round.
3. Re-run `scripts/check_signet_env.py` and confirm all four tools report
   present before requesting faucet coins.

## WP1 steps (from PHASE1_PLAN.md §5, WP1)

1. Run `bitcoind` in Signet mode (or connect to a public Signet RPC).
   A local node is preferred; a public endpoint is acceptable for the
   prototype.
2. Generate fresh user and hedge-provider testnet keys, locally. Fresh
   testnet keys, never reused on mainnet, never holding real value.
   Record only the public keys and addresses in the runbook — never a
   private key, seed phrase, or wallet file.
3. Fund both wallets from the Signet faucet. Faucet availability is a
   schedule risk outside SATD's control (plan §7): request coins early
   and keep a small reserve of test coins.
4. Send a test transaction between the two wallets and confirm it.

**Acceptance (plan §5, WP1):** both wallets hold faucet coins; a plain
payment confirms on Signet; the operator can inspect any transaction
with the node RPC.

## Rules for every WP1 action

- Signet only. No mainnet transaction exists at any point in Phase 1.
- Test coins only. No real BTC, no real funds.
- No private key material in the repo, in chat, or in any log. Public
  keys and transaction ids are the only key-related artefacts that may
  be recorded.
- If the faucet is dry or rate-limited, that is reported as a blocker
  with the faucet's own message — the run does not silently substitute
  another network or real funds.

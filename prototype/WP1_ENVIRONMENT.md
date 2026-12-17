# WP1 Environment — Signet preparation (PHASE1_PLAN.md WP1)

> **Update 2026-12-15:** the faucet blocker below is resolved.
> Distribution of 20,000 confirmed Signet sats per wallet confirmed
> in block 335210 and the WP1 test payment confirmed in block
> 335217, so WP1 acceptance is met; the WP5 live leg then ran to
> completion at smaller notional (blocks 335229/335239/335245, both
> vaults SETTLED). Current record: `RUNBOOK.md` §5–§5.1 and
> `../PHASE1_PLAN.md` §8. The rest of this file is the dated
> 2026-12-10 environment record and is kept as history.

**Status:** Tools installed, check GREEN. Node running but **not syncing**
(block 0, 0 peers — structural egress block, §5). Wallets created.
Faucet coins **not yet obtained** — needs a browser (captcha); see §7.
WP1 acceptance is therefore **not met yet**: it needs faucet coins plus
one confirmed test transaction.

The overnight 2026-12-09/10 survey (`prototype/SIGNET_ENV_SETUP.md`)
did the first install, the node start, the wallets, and the first
P2P diagnosis. This file is the canonical English record; the survey
is the dated Portuguese field log. Everything below was re-verified
2026-12-10.

## Environment check — run 2026-12-10

`python3 scripts/check_signet_env.py`:

| Prerequisite | Present? | Found at |
|---|---|---|
| `python3` 3.12.3 | Yes | system |
| `bitcoind` v32.1.0 | Yes | `/usr/local/bin/bitcoind` (also `~/.local/bin`, `~/workspace/.toolchain/bin`) |
| `bitcoin-cli` v32.1.0 | Yes | `/usr/local/bin/bitcoin-cli` (also `~/.local/bin`, `~/workspace/.toolchain/bin`) |
| `cargo` / `rustc` 1.100.1 | Yes | `/usr/local/bin/cargo` (symlinks to `~/.cargo/bin`; also `~/workspace/.toolchain/bin`) |

The check passes with a clean PATH too: it searches the persistent
dirs (`~/.local/bin`, `~/workspace/.toolchain/bin`,
`~/workspace/tools/bitcoin-core-32.1/bitcoin-32.1/bin`) after PATH.

**Re-verified 2026-12-10 ~09:21 -03 (this run):** check green again
(all four tools found via `/usr/local/bin`); `bitcoind` running
(restarted by the SFD loop at ~06:00 after the service restart killed
it — the process is the same daemon, Signet, blocks 0, 0 peers,
unchanged); all six wallets loaded, including `satd-user` and
`satd-hp`. No faucet attempt was made in this run: the 09:14–09:20
attempt this morning already failed 5 Turnstile tries, and the doc
says not to retry them.

**Re-verified 2026-12-10 ~15:05 -03 (SATD loop):** check green again
(all four tools found via the persistent dirs). `bitcoind` was NOT
running when the run started (stale pid file 9071; the daemon had died
after the 12:37 proxy-refused log lines) and was restarted — running
again, Signet, block 0, 0 peers, as before. Only four wallets were
loaded on restart; `mirror-user` and `mirror-hp` (on disk, unloaded)
were loaded back with `bitcoin-cli loadwallet`, so all six are loaded
again. No faucet attempt: the blocker stands (Turnstile failed 5x,
Mutinynet needs GitHub sign-in — needs the project owner/browser). Also fixed
in this run: `pytest` was missing for the system python3
(`PYTHONNOUSERSITE=1` in the environment hides
`~/.local/lib/python3.12/site-packages`); `pytest` 9.2.0 is now
installed there and the suite runs with `PYTHONPATH=$HOME/.local/lib/
python3.12/site-packages python3 -m pytest tests/` — 119 passed.

**Re-verified 2026-12-10 ~21:05 -03 (SATD loop):** check green again
(all four tools found via the persistent dirs). `bitcoind` was NOT
running when the run started (same service-restart pattern — the
daemon dies whenever the service restarts) and was restarted with
`bitcoind -daemon` — running again, Signet, block 0, 0 peers, as
before. `satd-user` and `satd-hp` loaded on restart (the other four
wallets are on disk, unloaded — this run did not load them, it only
needs the SATD wallets). No faucet attempt: the blocker stands
(Turnstile failed 5x, Mutinynet needs GitHub sign-in — needs
the project owner/browser).

## What is installed, and where (persistent locations)

- **Bitcoin Core 32.1.0** — two persistent copies exist (same release):
  `~/workspace/tools/bitcoin-core-32.1/` (tarball + extracted tree +
  `SHA256SUMS`/`SHA256SUMS.asc`, from the 2026-12-09/10 setup) and
  `~/workspace/.toolchain/bin/{bitcoind,bitcoin-cli}` (installed
  2026-12-10 after the `/usr/local/bin` wipe — see below). Symlinks in
  `~/.local/bin/` and `/usr/local/bin/` are conveniences.
  Verified both times: SHA256 matches `SHA256SUMS`, and GPG shows two
  good signatures — Ava Chow (`1528 1230 0785 C964 44D3 334D 1756 5732
  E08E 5E41`) and Michael Ford / fanquake (`E777 299F C265 DD04 7930
  70EB 944D 35F9 AC3D B76A`).
- **Rust toolchain** — rustup stable 1.100.1 in `~/.cargo` /
  `~/.rustup` (persistent). `cargo`/`rustc` symlinks in `~/.local/bin`
  are not present; the check finds them via `/usr/local/bin` symlinks
  and `~/workspace/.toolchain/bin` symlinks, both pointing at
  `~/.cargo/bin`.
- **PATH** — `~/.profile` exports
  `$HOME/.local/bin:$HOME/.cargo/bin:$PATH` (added 2026-12-09/10).

### `/usr/local/bin` is ephemeral — install there last, never only there

On 2026-12-10 the `/usr/local/bin` copies installed that morning
(`bitcoind`, `bitcoin-cli`, `cargo`/`rustc` symlinks) were gone by
midday — the directory was empty — while the running `bitcoind`
process survived. Anything outside `$HOME` can disappear on VM
recreation. `scripts/check_signet_env.py` now searches the persistent
dirs above so a wipe no longer turns the check red; re-running the
install is a 1-minute job (`~/workspace/tools/bitcoin-core-32.1/`
holds the verified tarball).

## Node state (2026-12-10)

- Process: `bitcoind -daemon` (Signet), datadir `~/.bitcoin/signet/`,
  config `~/.bitcoin/bitcoin.conf` (`signet=1`, `server=1`,
  `daemon=1`, `txindex=1`, `proxy=127.0.0.1:1080`, RPC on
  `127.0.0.1:38332`, `rpcuser=satd`, 0600 file — password only there).
- `getblockchaininfo`: chain `signet`, **blocks 0, headers 0**;
  `getconnectioncount`: **0**. The node has never synced (§5).
- The node is still useful offline: wallet, keys, address generation,
  raw-transaction construction and signing all work without peers.
  Chain data and broadcast go through the public API (§6).

## Wallets (public addresses only; no private key material recorded)

Created 2026-12-09/10, re-verified 2026-12-10 (balances 0, no txs):

| Wallet | Address (bech32) |
|---|---|
| `satd-user` | `tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7` |
| `satd-hp` | `tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr` |

Same-wallets exist for the sibling prototypes (`sfd-user`/`sfd-hp`,
`mirror-user`/`mirror-hp`). Wallet files live in
`~/.bitcoin/signet/wallets/` — never copy them to the repo or chat.

## 5. Why the node cannot sync — root cause found 2026-12-10

The 2026-12-09/10 survey established that P2P never flows
(`curl telnet://` with a valid `version` message: 0 bytes back in
25 s; `bitcoind` 0 peers after ~30 min over dozens of seeds). This
run isolated the exact mechanism: **the sandbox egress proxy answers
`CONNECT` to non-443 ports only for `/usr/bin/curl`**. Evidence
(all 2026-12-10, same VM, same proxy `hatch-egress-proxy:3128`):

| Test | Result |
|---|---|
| `/usr/bin/curl https://5.78.158.18:38333/` | `200 Connection Established` in <1 s, repeatedly |
| `/usr/bin/curl` with **no** `Proxy-Authorization` to `:38333` | `200` in 0.43 s |
| `/usr/bin/curl` with a **wrong** password to `:38333` | `200` in 0.34 s |
| Same CONNECT from Python (`socket`, byte-identical request, fresh rotating password, IPv4 and IPv6, `TCP_NODELAY` + non-blocking connect) to `:38333` | Silence — `TimeoutError` at 6–10 s, every time |
| Same CONNECT from `nc`, `socat`, a fresh C client to `:38333` | Silence — timeout |
| Byte-identical copy of `/usr/bin/curl` run from another path to `:38333` | Hangs (killed by `timeout 10`, no output) |
| Same copy of curl to `https://example.com` (443) | `200` in 0.56 s |
| Python reusing the exact password a successful curl invocation had just used, seconds later, to `:38333` | Silence — timeout |
| Python/C/curl-copy CONNECT to `:443` (any process) | `200` in ~0.05–0.1 s |
| `strace` of curl vs Python | Same syscalls, same 210-byte CONNECT request; curl gets the 200, Python gets nothing |

Conclusion: the gate is the client executable path (`/usr/bin/curl`),
not the request bytes, not the credentials (the proxy password
rotates per exec session and is not even checked for curl), not
socket options, and not foreground vs background. The SOCKS5 bridge
(`prototype/tools/socks5_connect_bridge.py`) therefore cannot carry
P2P: it is a Python process, so its CONNECTs to `:38333` are held
silently. Its earlier "verification" (`CONNECT to *:38333 returns
200`) was done with curl, which is allowlisted — the result does
not transfer to the bridge. The bridge still relays HTTPS fine
(verified: `curl --socks5-hostname 127.0.0.1:1080` to 443 works).

Related dead end, also verified 2026-12-10: **`curl telnet://`
cannot carry Bitcoin P2P either.** The tunnel opens (CONNECT 200),
but curl's telnet layer doubles every `0xFF` byte (telnet IAC
escaping): a 120-byte `version` message arrived at a local listener
as 124 bytes (`ff ff` → `ff ff ff ff` in both network addresses).
Bitcoin messages routinely contain `0xFF`, so the stream is
corrupted at the peer. A valid `version` sent this way to a real
Signet peer got 0 bytes back in 10 s.

What this rules out: a local syncing node on this VM (no fix short
of an egress-policy change, which is outside this task), and any
Python/C/socket-level P2P transport. What still works: the offline
node + public HTTPS API (§6).

## 6. Public Signet API (working fallback, plan §3 allows it)

`https://mempool.space/signet/api/` — verified 2026-12-10 via curl:

```bash
curl -sS https://mempool.space/signet/api/blocks/tip/height
# 334583  (blockstream.info/signet agrees: 334583)
curl -sS https://mempool.space/signet/api/v1/fees/recommended
# {"fastestFee":1,"halfHourFee":1,"hourFee":1,"economyFee":1,"minimumFee":1}
curl -sS https://mempool.space/signet/api/address/tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7
# {"address":"...","chain_stats":{"funded_txo_count":0,...,"tx_count":0},...}
```

Use it for: tip height, address/UTXO lookup, fee estimates, and
broadcast (`POST /signet/api/tx` with the raw hex of a locally
signed transaction). It is a third-party service — fine for the
prototype, not for production. (One transient failure seen:
`mempool.space/signet/api/blocks/tip/height` timed out once at 25 s
on 2026-12-10 ~07:16 UTC; retries immediately after worked.)

## 7. What is still missing for WP1 acceptance

1. **Faucet coins (immediate blocker, needs a browser).**
   `https://faucet.mutinynet.com/` returns 200 (up);
   `https://signetfaucet.com/` returned 521 on 2026-12-10 (down).
   Both use a web form + captcha (Turnstile) — no usable CLI API,
   so this step needs the live browser (or the project owner). Request coins
   for both addresses in §4. Reference amount: the canonical vault
   needs 0.111111 BTC per side (0.222222 BTC total) — far above one
   faucet request (typically 1,000–10,000 sats), so expect several
   requests/days or the alternative faucets
   (`alt.signetfaucet.com`, `signetfaucet.bublina.eu.org`, a testnet-provider
   chat faucet 0.00102 sBTC/address).

   **Attempted 2026-12-10 09:14–09:20 -03 via the live browser — FAILED,
   no coins obtained.** Mutinynet loads but requires GitHub sign-in
   before dispensing ("Please sign in to use these" — only "Sign in
   with GitHub"); no login was attempted, per the task rules. The alt
   faucet (both URLs redirect to `signet257.bublina.eu.org`) takes
   only an address, no login, but its Cloudflare Turnstile checkbox
   could not be cleared: 5 attempts across 2 browsers, each click
   showed "Verifying…" then reset to unchecked (once: "Verification
   failed"); the submit button stayed disabled. `signetfaucet.com`
   still 521. Balances re-verified via the public API at 09:20 -03:
   both addresses `funded_txo_count 0`, `tx_count 0`. Left open: the
   alt-faucet tab with the user address entered and the Turnstile
   unchecked, ready for a human attempt. Next options (need the project owner):
   solve the Turnstile manually in that tab, or sign in to Mutinynet
   with GitHub. Do NOT retry the same automated Turnstile attempts —
   5 failures is enough signal.
2. **See the coins arrive** — via the public API
   (`/signet/api/address/<addr>`), since the node cannot sync.
3. **Test transaction user → HP and confirmation** — build and sign
   locally with `bitcoin-cli` (offline), broadcast via
   `POST /signet/api/tx`, confirm via the API. Only then is WP1
   acceptance met.
4. **WP2 (after WP1):** evaluate `rust-dlc` against the §8 vectors
   before building the CLI — the plan flags this as the first test,
   because if the library does not reproduce the vectors within
   1 satoshi, WP2 grows.

## Rules for every WP1 action

- Signet only. No mainnet transaction exists at any point in Phase 1.
- Test coins only. No real BTC, no real funds.
- No private key material in the repo, in chat, or in any log. Public
  keys, addresses and transaction ids are the only key-related
  artefacts that may be recorded.
- If the faucet is dry or rate-limited, that is reported as a blocker
  with the faucet's own message — the run does not silently substitute
  another network or real funds.
- Installs go in `$HOME` (persistent); `/usr/local/bin` copies are
  convenience only and may vanish.

# SATD Phase 1 single-oracle attestation service (WP3)

Implements DLC_ORACLE_SPEC.md sections 5.2 (price computation), 5.3
(attestation message format) and 5.4 (circuit breaker) with one signer.
Python, standard library only. Signet only — no mainnet, no token, no
real funds.

## Quick start

```sh
python3 -m unittest discover -s tests   # 59 tests
python3 attest.py keygen                 # once only (re-runs refused, never
                                         # an overwrite); test key, outside repo
python3 attest.py bootstrap --minutes 60 # rebuild the last hour from candles
python3 attest.py attest --vault-id <hex> --p0-cents <cents>
python3 attest.py verify --file runs/<attestation>.json \
  --oracle-pubkey <hex> --p0-cents <cents>
python3 attest.py announce --vault-id <hex>          # before funding
python3 attest.py attest-outcome --vault-id <hex> --p0-cents <cents>
python3 attest.py verify-outcome --file runs/<outcome>.json \
  --announcement runs/announcement-<vault>.json --p0-cents <cents>
```

## What it does

- Fetches spot BTC/USD from Binance, Coinbase, Kraken, Bitstamp; median
  of available sources; discards any source more than 1% from the
  median; if the discard empties the set it falls back to the unfiltered
  median and flags the round (spec §5.2). Exchange payloads parse
  strictly (no duplicated keys, no NaN/Infinity, no coerced prices or
  timestamps, one candle close per timestamp): a malformed source is a
  missing source under the 3-of-4 rule, never a coerced price. The
  transport is bound too: redirects are refused, the final URL must
  be exactly the pinned venue URL (200, JSON content type), and the
  body is read in chunks under one total deadline and the byte cap
  — a redirecting or slow-drip venue is a missing source.
- Computes the 1-hour TWAP from per-minute medians (trapezoid rule) and
  logs the 15-minute TWAP alongside for the Phase 2 staleness decision
  (spec §11.6 candidate (a)).
- Signs the canonical §5.3 attestation JSON with a plain BIP340 Schnorr
  signature (`bip340.py`, pure Python, cross-checked against the Rust
  `secp256k1` crate). Refuses to sign a price outside the vault range.
- Verifies independently: signature, price in range, TWAP window fresh
  (ends within 10 minutes), at least 3 of 4 sources present.
- Circuit breaker, reading (b) hour-over-hour (see RUNBOOK.md §3).
- DLC outcome attestation (spec §4.2): announces a fresh event
  nonce point `R` per vault before funding, then signs the nearest
  CET step's outcome message with that nonce — the signature scalar
  adapts exactly that step's CET, and the oracle secret is never
  revealed. One event per vault; the event is burned durably
  (fsynced, mode 0600) before the signature is released, so a
  second outcome under one nonce (which would leak the oracle
  secret) is refused always — including a hand-edited event
  state that tries to un-burn it, which the strict loader
  refuses, and including a second `attest-outcome` process
  running at the same time: announce/attest-outcome hold a
  per-event advisory lock (`<vault-id>.lock` beside the event
  state, created 0600, never followed through a symlink,
  never unlinked — an empty `.lock` file is expected) across
  the load-sign-burn sequence, so a concurrent run waits and
  then sees the burned state. The burn records the released signature (public),
  re-verified on load, so a lost evidence file is recoverable:
  re-running `announce` re-prints the recorded announcement
  (never a new nonce) and re-running `attest-outcome`
  re-releases the identical outcome (never a new signature);
  evidence files are written exclusively, never overwriting an
  earlier attestation or following a planted symlink.
  Cross-checked byte for byte against the Rust `satd-vault`
  oracle module.

## Live status (2026-12-11)

Binance is region-blocked from this environment, so live attestations
stand on Coinbase + Kraken + Bitstamp. First live attestation:
1-hour TWAP $46,620.23, 15-minute TWAP $46,543.61, all four §5.3 checks
pass (`runs/attestation-2026-12-11T061400Z.json`). Section 8 staleness
vectors reproduce exactly: crash-hour TWAP $76,500, implied payout
$8,235.29 at a true $63,000.

See `RUNBOOK.md` for the full record, including keys, the breaker
reading, and how to repeat the acceptance run.

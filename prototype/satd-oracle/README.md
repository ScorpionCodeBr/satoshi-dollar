# SATD Phase 1 single-oracle attestation service (WP3)

Implements DLC_ORACLE_SPEC.md sections 5.2 (price computation), 5.3
(attestation message format) and 5.4 (circuit breaker) with one signer.
Python, standard library only. Signet only — no mainnet, no token, no
real funds.

## Quick start

```sh
python3 -m unittest discover -s tests   # counts live in the root README table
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

- Fetches spot BTC/USD from Source A, Source B, Source C, Source D; median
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
  (spec §11.6 candidate (a)). Bootstrapped candle closes are stamped
  at their close instant (open + 60s, unclosed minutes dropped),
  matching live samples stamped at observation; the committed
  pre-fix `samples.jsonl`/`runs/` evidence is open-stamped and kept
  as recorded (RUNBOOK.md §2).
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
- The durable stores (oracle key, per-vault event state and
  its lock, `samples.jsonl` and its lock) carry filesystem
  aliasing/replacement resistance at the same floor as the
  frost/engine/CLI durable stores: a hard-linked, symlinked,
  non-regular, or foreign-owned store or lock file refuses
  before the lock is created or opened (an alias name carries
  a different lock and could sign two outcomes under one
  nonce, or keep an un-burned copy alive past the burn), as
  does a group/other-writable non-sticky or foreign-owned
  parent or ancestor directory (sticky 1777 stays allowed;
  mode 0700 for the key/event directories is the
  recommendation, and directories the tool itself creates are
  made 0700). Loads read only the checked descriptor, and
  writes re-verify the directory chain, the held lock inode,
  and the store inode before they land, so tampering
  appearing mid-command refuses byte-identically. Keep each
  store under exactly one name, owned by the operator's
  effective user, and copy (never hard-link) it for backups.
  Honest limits: `flock` is advisory (same-user direct edit
  and NFS/multi-host sharing are not excluded),
  check-then-use races remain, sticky-directory squatting can
  deny service on not-yet-created names, restoring a stale
  copy is indistinguishable from restoring a backup, and the
  public `runs/` evidence files are written exclusively but
  are not store-checked (the burn record is the authority).

## Live status (2026-12-11)

Source A is region-blocked from this environment, so live attestations
stand on Source B + Source C + Source D. First live attestation:
1-hour TWAP $46,620.23, 15-minute TWAP $46,543.61, all four §5.3 checks
pass (`runs/attestation-2026-12-11T061400Z.json`). Section 8 staleness
vectors reproduce exactly: crash-hour TWAP $76,500, implied payout
$8,235.29 at a true $63,000.

See `RUNBOOK.md` for the full record, including keys, the breaker
reading, and how to repeat the acceptance run.

## Audit remediation 2026-12-17

- Venue disagreement fails closed (AUD-15): a 2-2 split or fewer than
  three sane venues raises `SourceDisagreementError` — no sample, no
  candle close, no price — instead of attesting the unfiltered
  median (+21.43% in the frozen-venues crash case).
- `SOURCE_REGISTRY` / `source_set_gate`: the heterogeneous venue set
  is a configuration structure with a stated gate (5 reachable, 2
  kinds) that the current three reachable CEXs fail. No DEX/on-chain
  feed is listed until a fetcher exists and its manipulation cost is
  measured.
- CET step selection is direct in integer cents (AUD-12), ties
  round-half-to-even in the step index; see `oracle.nearest_cet_step`
  for the exact rule the Rust vault must mirror.

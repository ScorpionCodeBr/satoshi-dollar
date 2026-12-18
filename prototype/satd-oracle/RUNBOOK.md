# SATD Phase 1 oracle service — runbook (WP3)

Single-oracle attestation service (PHASE1_PLAN.md WP3; DLC_ORACLE_SPEC.md
§5.2–§5.4). One signer in Phase 1; the §5.3 attestation format is already
threshold-ready — only the signer changes when the FROST 5-of-7 set
replaces it. Signet only. No mainnet, no token, no real funds. The oracle
never holds funds and cannot move them.

## 1. What was built (2026-12-11)

`prototype/satd-oracle/` (Python, standard library only):

| File | Contents |
|---|---|
| `bip340.py` | Pure-Python BIP340 Schnorr sign/verify (no third-party secp256k1 library is available here). Cross-checked against the Rust `secp256k1` 0.31 crate — reproduces the official BIP340 test vector 0 exactly (see §4). |
| `oracle.py` | Spot fetchers (4 sources), median + 1% discard with the empty-set fallback, trapezoid TWAP, canonical §5.3 attestation build/verify (all four checks), circuit breaker (both readings), `vault_id` in the same encoding as `satd-vault::VaultTerms`. |
| `attest.py` | CLI: `keygen`, `sample`, `bootstrap`, `attest`, `verify`. |
| `tests/test_oracle.py` | 57 unit tests, all passing (`python3 -m unittest discover -s tests`). |
| `samples.jsonl` | Live per-minute median samples (bootstrapped, see §2). |
| `runs/attestation-2026-12-11T061400Z.json` | First live attestation (see §6). |

## 2. How the live TWAP is built

- Steady state: `python3 attest.py sample` once a minute appends the
  median of the four live spot sources to `samples.jsonl`.
- Bootstrap (until the sampler has run an hour): `attest.py bootstrap`
  rebuilds the last hour from public 1-minute candle closes (Source C,
  Source B, Source D). It fetches 90 minutes and takes the **latest
  fully covered 60-minute window** (`latest_full_window`), because the
  feeds rarely line up at the edges — one source lags a few minutes.
  The bootstrap is labelled `source: candle-bootstrap` in the samples
  file; it is real exchange data, not synthetic prices. A window
  ending more than 10 minutes ago, or in the future, refuses before
  touching the file — stale candles never replace good live samples
  with a window no attestation could sign. Likewise `sample` refuses
  when a row already sits at or after the current second, so two runs
  in one second cannot append a duplicate timestamp the loader would
  refuse forever (2026-12-14). That gate is locked, not just
  sequential: `sample`/`bootstrap` hold an advisory flock on
  `samples.jsonl.lock` (0600, never unlinked; an empty lock file
  beside the samples is expected) across check-and-write, and the
  signing commands hold it across their load — two concurrent
  `sample` runs used to both pass the gate and append the same
  timestamp, poisoning the file for every later signing
  (reproduced 2026-12-14).
- Candle closes are stamped at their close instant, open + 60s,
  and a minute that has not closed yet never enters (2026-12-18).
  Every venue labels a candle by its open time, and the bootstrap
  used to keep that stamp on the close: a signed [start, end]
  window actually held the closes observed in (start, end + 60],
  the in-progress candle's partial close could be the window's
  last point, and the 10-minute freshness bound was judged on a
  stamp 60s older than the newest price signed. A live `sample`
  row is stamped at its observation instant, so close-stamping is
  what makes bootstrapped and live rows one series; a close is
  still the last trade of its minute, not a spot sample taken at
  the boundary. Historical limit, not rewritten: the committed
  `samples.jsonl` and the `runs/` attestations predate the fix, so
  their bootstrap rows are open-stamped and their signed windows
  sit 60s earlier than the closes inside them. The loader cannot
  tell a pre-fix bootstrap row from a current one (same
  `candle-bootstrap` label), so rebuild `samples.jsonl` with
  `bootstrap` after upgrading instead of signing a file written
  before the fix — in practice the freshness bound already
  refuses any pre-fix file more than 10 minutes old.
- Every sample row carries source provenance (live rows: kept
  prices under `sources` plus `discarded` names; bootstrap rows:
  present names under `sources`). Signing derives the attested
  `sources` list as the intersection over the window and refuses
  rows without provenance or with fewer than 3 sources present —
  rebuild a legacy `samples.jsonl` with `bootstrap`/`sample`
  rather than editing provenance in by hand (2026-12-14).
  The loader also re-derives each row's arithmetic: a live row's
  `median_usd` must equal the median of the kept source prices
  recorded beside it, kept prices cannot spread wider than the
  1% discard rule allows, and `fallback: true` requires all four
  sources present with none kept — a row whose median contradicts
  its own recorded prices refuses instead of signing (2026-12-14).
- The TWAP is the trapezoid rule over the per-minute medians, so a
  linear move's TWAP is its midpoint — the §8 vector reproduces
  exactly ($90,000 → $63,000 attests $76,500; 15-minute TWAP $66,375).

## 3. Circuit breaker — which reading this service implements

Spec §5.4 does not pin which comparison the "20% in 1 hour (TWAP)"
breaker reads. This service implements reading **(b) hour-over-hour**:
this hour's TWAP against the previous hour's TWAP; it fires at |m| > 20%
(strict), but only at the second hourly check. Reading (a)
within-window (this hour's TWAP against the window-start price) is
computed and logged alongside on every attestation, so the two are never
confused in an incident. A -30%/h crash: (a) -15% silent, (b) -30% fires
at hour 2. Firing pauses minting and raises the threshold; it changes
nothing about settlement itself — the user still settles at the TWAP.

## 4. Keys

- `python3 attest.py keygen` generates the single-oracle test key, once.
  The secret lives at `~/.config/satd-oracle/oracle_key.json` (mode 0600),
  **outside the repo** — it is never committed. A second run is refused
  and never overwrites, even a malformed key file: vaults pin this key
  and announcements are made under it, so replacing it would orphan
  their pre-signed CETs (premise check 2026-12-13). The loader likewise
  refuses a key file that is not exactly the object keygen writes.
  Test key only.
- The oracle set id is `sha256(oracle public key)` (spec §3 requires a
  32-byte hash identifying the set and its aggregate key; the single
  signer is identified by the hash of its one public key).
- BIP340 cross-check: a scratch Rust binary using `secp256k1` 0.31
  (`/tmp/bip340ref`, not in the repo) signs the same secrets/messages;
  the Python implementation reproduces its pubkeys and signatures
  exactly, including BIP340 test vector 0
  (secret `...03`, message `0x00*32`, signature `e907831f...536c0`).
  The two vectors are pinned as tests in `tests/test_oracle.py`.

## 5. Live source status (2026-12-11)

- **Source A: region-blocked.** The spot endpoint returns "Service
  unavailable from a restricted location". The service logs Source A as
  missing on every round; the spec's 3-of-4 rule means the attestation
  still stands on Source B + Source C + Source D. Do not retry Source A
  automatically — it is the same region block that stops the simulator's
  futures funding rate.
- Source B, Source C, Source D spot + candle endpoints all answer.
- The first live attestation lists only the three reachable sources.

## 6. First live attestation (2026-12-11 ~03:14 -03)

Demo vault minted at the live TWAP (entry price = attested TWAP):
P0 $46,620.23, M $10,000, vault id
`1f41bdedfece99b213eec0b77c0f02a451b3f618fcf3e7e79a430c1d5030f6ae`
(test keys: user/hp secrets 1 and 2, as in `satd-vault` tests).

- 1-hour TWAP: **$46,620.23** (61 per-minute medians, 1796966040..1796969640)
- 15-minute TWAP: **$46,543.61** — logged for the Phase 2 staleness
  decision (spec §11.6 candidate (a)); not used for settlement.
- Circuit breaker: `null` — only one hour of samples exists, so there
  is no previous hour to compare. On live data with two hours, the
  previous hour's TWAP was $46,807.25, hour-over-hour move -0.40%,
  breaker silent (cross-checked against `simulate.py`).
- Self-verification: all four §5.3 checks pass; re-verified with the
  standalone `verify` command against the oracle public key
  `bcddff77e7c33fb69748df4ebd617a550ec6dba242bf587a8fbbfd6b47d1d43a`.
- File: `runs/attestation-2026-12-11T061400Z.json`.

## 7. Section 8 staleness vectors (reproduced, not just asserted)

Crafted crash hour, linear $90,000 → $63,000, 61 one-minute samples
(test data, clearly labelled — the live service never uses crafted
prices):

- Attested 1-hour TWAP **$76,500** (spec: $76,500); 15-minute TWAP
  **$66,375** (spec §11.6 (a): $66,375).
- Attestation for the canonical §8 vault (P0 $90,000, M $10,000)
  verifies clean at the window end.
- Implied payout at a true $63,000: user **$8,235.29**, loss **17.65%**
  (spec: $8,235.29, 17.65%) — via `simulate.settle_at_attested`.
- Breaker on the crash: (a) -15% silent, (b) -30% fires at hour 2.

## 8. What WP3 does NOT do (WP4/WP5)

- No vault lifecycle: the CLI driver and local ledger are WP4.
- No Signet transaction is built or broadcast here; the attestation is
  the input WP4's `settle`/`roll` commands will verify before any CET
  is broadcast.
- No faucet coins were obtained in this run; the WP1 blocker (faucet
  coins for the funding transaction) is unchanged and still needs
  the project owner/browser — the Turnstile captcha failed 5x on 2026-12-10 and
  must not be retried automatically.

## 9. Repeat the acceptance run

```sh
cd prototype/satd-oracle
python3 -m unittest discover -s tests          # must pass; counts live in the root README table
python3 attest.py keygen                        # once; key stays outside the repo
python3 attest.py bootstrap --minutes 60        # or run `sample` once a minute
python3 attest.py attest --vault-id <hex> --p0-cents <cents>
python3 attest.py verify --file runs/<attestation>.json \
  --oracle-pubkey <hex> --p0-cents <cents>
```

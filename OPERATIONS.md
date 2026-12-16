# SATD Operations — Operator Runbook

How to run, verify, back up, and recover the two things that exist
today: the **Phase 1 Signet prototype** (one DLC vault, one oracle,
manual roll) and the **Phase 2 emulated system** (threshold-oracle,
keeper, and rollup-engine prototypes running in process). This file
is the operations layer over the component docs; it does not replace
them.

> **Status: design and prototypes only — not deployed, not audited,
> no token exists, no real funds.** Phase 1 runs on Bitcoin Signet
> with valueless test coins. Phase 2 is emulation: library code and
> tests, no rollup deployment, no contract, no network service.
> Nothing in this runbook authorizes mainnet, real BTC, or real
> money. Do not send funds to any address claiming to be SATD.

Companion docs: [README.md](README.md) (overview),
[WHITEPAPER.md](WHITEPAPER.md) (design),
[DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (interfaces; cited below as
"spec §N"), [DECISIONS.md](DECISIONS.md) (rollup target, BULL2,
oracle lag), [PHASE1_PLAN.md](PHASE1_PLAN.md) (WP1–WP7),
[prototype/RUNBOOK.md](prototype/RUNBOOK.md) (step-by-step Phase 1
acceptance procedure), [SECURITY.md](SECURITY.md) (vulnerability
reporting), [CHANGELOG.md](CHANGELOG.md) (what landed when).
`scripts/check_docs.py` verifies doc links and claimed test counts.

Two operating principles run through everything below:

1. **Fail closed, never guess around a refusal.** Every component
   here refuses malformed, stale, tampered, or out-of-policy input
   and leaves state unchanged. A refusal is information: record it,
   check state, fix the cause. Never hand-edit a state file, a
   ledger, or an attestation to force a transition.
2. **Exits never pause.** Minting can pause (circuit breaker, no
   hedge liquidity); redemption, settlement, roll, and forced exit
   keep working in every incident below. Any procedure that would
   strand a user to protect the system is the wrong procedure.

## 1. Component map

| Component | Path | Role | State it owns |
|---|---|---|---|
| Simulation | [simulate.py](simulate.py), [tests/test_simulate.py](tests/test_simulate.py) | Reference payout/fee/fund math; every number in the docs reproduces from it | None (pure functions) |
| Phase 1 vault (Rust) | [prototype/satd-vault](prototype/satd-vault) | Vault terms, 301-CET grid, MuSig2 aggregation, adaptor signatures, CET/refund transaction builders with the real BIP-341 sighash | None at rest; exit sets are built and verified before funding |
| Phase 1 oracle | [prototype/satd-oracle](prototype/satd-oracle) ([RUNBOOK](prototype/satd-oracle/RUNBOOK.md)) | Single-signer TWAP attestation service: samples, median/discard, price + outcome attestations, event announcement and burn | Oracle secret and per-vault event state, outside the repo, mode 0600; samples and run evidence in the component directory |
| Phase 1 CLI + ledger | [prototype/cli](prototype/cli) ([README](prototype/cli/README.md)) | Vault lifecycle driver and local accounting ledger (rollup stub): propose/fund/activate/settle/roll/redeem, fees, insurance fund, gap default | One ledger JSON file plus its `<ledger>.lock` save lock |
| Regtest rehearsal | [prototype/regtest](prototype/regtest) | The WP5 on-chain leg on a throwaway local regtest node, test keys only | Throwaway datadir, deleted afterwards |
| Phase 2 engine | [prototype/engine](prototype/engine) ([README](prototype/engine/README.md)) | Emulated rollup accounting: SATD balances, per-vault BULL2 series, fees, insurance fund, haircuts, rolls, circuit breaker, 7-day forced exit, signed user intents, Phase 1 bridge, durable store | One `engine_store.py` envelope file plus its `<path>.lock` (see §4) |
| Phase 2 keeper | [prototype/keeper](prototype/keeper) ([README](prototype/keeper/README.md)) | Deterministic decision functions: auto-roll, stress-TWAP selection, threshold-tier policy | None (pure functions of vault, attestation, clock, breaker state) |
| Phase 2 threshold oracle | [prototype/frost](prototype/frost) ([README](prototype/frost/README.md)) | FROST signing for the three tiers (normal 5-of-7, stress 6-of-7, fallback 4-of-7), DKG, signing-session coordination, attestation v2, per-tier outcome attestation with durable nonce burns, authenticated transport over an emulated relay | Signer shares and nonce pairs (in process; see §7), optional per-announcement burn-store files |

How they fit together:

- **Phase 1:** the CLI proposes a vault; the oracle announces its
  event nonce before funding; both sides lock BTC on Signet in a
  Taproot 2-of-2; the whole exit set (301 CETs, joint refund,
  partial refunds) is co-signed and cross-verified *before* either
  funding transaction is broadcast; settlement adapts exactly one
  CET with the oracle's outcome attestation; the ledger books only
  against evidence read back from the chain source. The full
  sequence, with the recorded Signet run, is
  [prototype/RUNBOOK.md](prototype/RUNBOOK.md) §5.
- **Phase 2 (emulated):** the keeper judges attestations and roll
  triggers; the frost components produce tier attestations and
  outcome signatures; the engine books mint/redeem/roll/haircut/
  breaker/forced-exit accounting and persists it through the store.
  The bridge (`prototype/engine/vault_bridge.py`) syncs Phase 1
  ledger records into the engine, so the two phases can be run
  against each other. There is no daemon, no socket service, and no
  deployment target running: Phase 2 operation today means calling
  these libraries and running their tests.

## 2. Verify before you operate

Run the suite for every area you are about to touch; run all of them
after any change that crosses components. All commands run from the
repo root unless shown otherwise. Python suites are standard library
only and need no network. If any suite fails, stop and fix that
first — do not run a vault procedure on a red tree.

```bash
# Reference math (exit 0; prints the whitepaper tables)
python3 simulate.py

# Simulation + WP1 environment-check tests
python3 -m unittest discover -s tests -v

# Phase 1 CLI + ledger
python3 -m unittest discover -s prototype/cli/tests -v

# Phase 1 single-oracle service
python3 -m unittest discover -s prototype/satd-oracle/tests -v

# Phase 2 emulated engine (ledger, bridge, store, signed intents)
python3 -m unittest discover -s prototype/engine/tests -v

# Phase 2 keeper policy
python3 -m unittest discover -s prototype/keeper/tests -v

# Phase 2 threshold oracle (pure-Python curve arithmetic; this suite
# takes several minutes — budget for it, do not skip it)
python3 -m unittest discover -s prototype/frost/tests -v

# Phase 1 Rust vault crate (offline; dependencies from the local
# cargo cache)
cd prototype && cargo test --offline && cd ..
```

Environment and rehearsal checks, when the procedure needs them:

```bash
# WP1 prerequisites: Python, bitcoind, bitcoin-cli, cargo, rustc
python3 scripts/check_signet_env.py

# WP5 on-chain leg rehearsed on a throwaway regtest node
# (needs bitcoind/bitcoin-cli; test keys only, no Signet, no funds)
python3 prototype/regtest/rehearse_wp5.py
```

Notes an operator needs before trusting a green run:

- Test counts drift as suites grow; the pass/fail result is the
  signal, not a count quoted in a doc. Component READMEs record the
  count at their last update.
- `simulate.py` is the numeric reference. If a procedure's expected
  split disagrees with it, the procedure is wrong until proven
  otherwise.
- A green offline-fixture run proves the state machine and the math,
  never the chain leg. Fixture transaction ids start with
  `fixture-` and the ledger records the mode; a fixture run must
  never be reported as a Signet run.

## 3. Day-to-day operation

### 3.1 Phase 1 (Signet prototype)

Follow [prototype/RUNBOOK.md](prototype/RUNBOOK.md); it is the
step-by-step procedure and records the completed smaller-notional
Signet run. The operator invariants that must never be bent:

- Check the environment first (`scripts/check_signet_env.py`); it
  must be green before any vault work.
- Exit set before funding: all 301 CETs, the joint timeout refund,
  and both partial-funding refunds are co-signed and cross-verified
  under the oracle announcement for the key pinned at `propose`,
  before either funding transaction is broadcast. Funding first can
  strand the lock in the 2-of-2.
- Chain evidence is read back through the CLI's gated commands
  (`signet-balance`, `signet-tip`, `signet-tx`, `broadcast` in
  `prototype/cli/satd.py`), never a manual curl and never by
  retrying a booking command until it stops refusing — that cannot
  tell a mempool wait from a transaction the source does not know.
- Broadcast only on a fresh attestation (TWAP window ends within
  10 minutes of signing). If confirmation carries booking past that
  bound, book against the attestation the CET was broadcast under
  (labelled `confirmed-cet`); do not re-attest at a moved price.
- A rejected transition leaves the ledger unchanged. Read the error,
  check `status`, fix the cause. The empty `<ledger>.lock` file
  beside the ledger is the save lock; leave it in place.
- Signet only, fresh testnet keys, never reused on mainnet. The
  deterministic walkthrough keys (secrets 1, 2, 3) are public and
  worthless; they must never hold value anywhere.

### 3.2 Phase 2 (emulated system)

There is no service to start. Operating the emulated system means
driving the libraries through their supported entry points:

- **Engine mutations go through the store.**
  `EngineStore.open(path)` loads or starts fresh;
  `store.transact(fn)` is the only supported mutation path and
  `store.submit_intent(intent, signature_hex)` is the supported
  path for signed user intents. Both persist atomically before
  returning (see §4). Calling the ledger directly, or
  `store.intents.submit` outside a transaction, bypasses durability
  or replay protection and is refused or rejected at the transact
  boundary — treat any such refusal as a bug in the caller, not an
  obstacle to route around.
- **Sequencer-side inputs are attested, not admin switches.**
  Activation, roll, stability-fee accrual, haircut/insurance draw,
  and the circuit breaker enter as bridge/oracle-attested inputs
  (`record_breaker(active, attestation_id)` names its attestation).
  There is deliberately no unauthenticated pause, no balance
  editing, and no mint without activation against a funded-lock id.
- **Keeper decisions are pure functions.** `auto_roll.decide(...)`
  returns `NOOP`, `ROLL`, `SETTLE_AT_MATURITY`, `PAUSED_BREAKER`,
  `ROUTE_TO_DEFAULT`, or `REJECT` with a reason;
  `stress_twap.select_attested_price(...)` selects the 1-hour or
  15-minute TWAP and reports breaker state separately;
  `threshold_policy.validate_attestation_v2(...)` judges tier policy
  and names the tier key the caller must verify under. The operator
  acts on the decision; the keeper holds no state to back up.
- **Oracle signing is per-tier and evidence-first.** Each tier
  (normal 5-of-7, stress 6-of-7, fallback 4-of-7) is its own FROST
  group key; the tier is proven by which pinned key verifies the
  signature, never by a claimed signer count. Signers refuse
  anything the verifier or keeper policy would refuse, and outcome
  signing runs only on price evidence that passes verification for
  the same tier, vault, and `P0`. See
  [prototype/frost/README.md](prototype/frost/README.md) for the
  session, DKG, and transport pieces and their limits.

## 4. State persistence, backup, and restore

### 4.1 Engine store (Phase 2)

`prototype/engine/engine_store.py` persists the integrated bridge +
engine state **together with** the signed-intent nonce state in one
JSON envelope, under one checksum, written by one atomic rename —
so a restart can never pair a current ledger with reset nonces and
resurrect a spent signed intent.

Envelope (exactly five keys):

- `format`: `"satd-engine-store"`;
- `version`: `2` (version 1 files, which never persisted nonces,
  are refused rather than migrated — loading one would reset
  nonces and re-open replay);
- `generation`: a positive integer, incremented by exactly one per
  persisted change (a fresh store is generation 0 and has no state
  file yet; a no-change transaction writes nothing and does not
  move the generation);
- `payload`: exactly `{"bridge": ..., "signed_intents": ...}`, the
  nonce state bound to the ledger by a fingerprint;
- `sha256`: checksum over the canonical serialization of generation
  + payload. This is corruption/tamper *detection*, not
  authentication: anyone with write access can recompute it. The
  event-log audit and nonce fingerprint still constrain a forged
  file to self-consistent states, but signed state or an external
  anchor is what would prevent substitution (post-v1.0, §9).

Write path: temp file in the same directory, fsync, atomic rename
over the state path, directory fsync — all before `transact`
returns, so a transaction is acknowledged only once durable. File
mode is 0600. A failed save restores the in-memory snapshot, leaves
the previous generation on disk, and raises. The store holds an
exclusive non-blocking `flock` on `<path>.lock` for its lifetime (a
second opener fails immediately; `close()` releases it; the empty
lock file remains by design) and refuses a symlink at the state
path before loading and before saving. It also refuses filesystem
aliasing/replacement, at the same floor as the frost durable
stores (§6.6): a hard-linked state or lock file (an alias name
carries a different lock and could open the same ledger
concurrently, then fork it at the first atomic-replace write), a
state or lock file owned by a uid other than the operator's
effective user (a squatted lock inode is its owner's to
unlink/replace at will), and a parent or ancestor directory
writable by group/others without the sticky bit or owned by
neither the effective user nor root (the state tree could be
replaced despite the 0600 files). A sticky 1777 directory is
allowed; mode 0700 for the state directory is recommended. The
directory chain, the held lock inode, and the state file are
re-verified on every save, so an alias, foreign owner, unsafe
directory, or replaced/unlinked lock appearing mid-lifetime
refuses the write byte-identically. If an open or save refuses
on one of these checks, fix the filesystem posture the error
names (remove the extra hard link, clear or chown the
foreign-owned file, tighten the directory) — never work around
it by opening an alias name.

Load path is fail-closed: exact shape and types, duplicate-key and
float rejection, checksum verification, restore through
`VaultBridge.from_dict` (whose event-log audit must reproduce the
payload exactly) and nonce restore (fingerprint must match the
ledger; nonce values canonical). Any corruption, truncation,
tampering, or wrong version raises `StoreError` and leaves the file
untouched. The store never silently starts empty and never falls
back to an older state: silently rolling back a money ledger is the
failure mode this design exists to prevent.

### 4.2 Backup procedure

The generation counter is the operator's rollback detector, and it
only helps a caller who remembers the last generation seen. Treat
that record as part of the backup:

1. **Record the generation outside the state file** after every
   operating session (and ideally after every persisted change):
   read `store.generation` from the open store, or the `generation`
   field of the envelope, and log it somewhere the state file's
   directory cannot rewrite.
2. **Copy while quiesced.** Close the store first (releasing the
   lock), then copy the state file. Atomic rename means a live copy
   is always some whole generation, but only a quiesced copy is
   guaranteed to be the generation you recorded.
3. **Name backups by generation** (for example
   `engine-state.gen-<generation>.json`) and keep the recorded
   generation with them. A backup whose generation you do not know
   cannot be distinguished from a rollback.
4. **Verify the copy by opening it** — opening runs the full
   fail-closed load (checksum, audit replay, nonce fingerprint).
   Open the copy, not the original, so verification never holds the
   live lock:

   ```bash
   python3 - <<'PY'
   import sys
   sys.path.insert(0, "prototype/engine")
   sys.path.insert(0, "prototype/cli")
   sys.path.insert(0, "prototype/satd-oracle")
   from engine_store import EngineStore

   with EngineStore.open("path/to/backup-copy.json") as store:
       print("generation:", store.generation)
       print("audit:", store.bridge.ledger.audit())
   PY
   ```

   Expect the generation you recorded and `audit: True`. Anything
   else means the backup is not the state you think it is; do not
   promote it.
5. Back up the other state files on the same schedule: the Phase 1
   ledger JSON, the oracle event state and key file (outside the
   repo — back them up as secrets, §7), and any outcome burn-store
   files. A ledger backup without its burn records can re-sign
   under a burned nonce; see §6.6.

State is not encrypted. It holds no secrets (account ids are public
keys), but the 0600 mode is the only confidentiality boundary;
store backups accordingly.

### 4.3 Restore procedure

1. Stop all writers. Confirm no process holds the store (a second
   opener failing on the lock means someone does).
2. Preserve the current state file as-is, even if corrupt — it is
   incident evidence (§6.5). Never overwrite it in place with the
   backup until the cause is understood.
3. Compare generations: the backup's generation must be **at least**
   the last generation recorded outside the file. Restoring an
   older valid file is undetectable from the file alone, and the
   older file carries older nonces — signed intents spent after
   that generation would replay against it. If only an older backup
   exists, that is an operator decision to make explicitly, knowing
   replay protection restarts from that generation; record it as an
   incident, and treat every intent spent after the backup
   generation as potentially resubmittable.
4. Place the verified backup at the state path as a regular file
   (never a symlink — the store refuses one), mode 0600, owned by
   the operator's effective user, under exactly one name (copy
   it, do not hard-link it: a hard-linked state file is refused,
   as is one under a group/other-writable non-sticky directory),
   then open it and confirm generation and `audit()` before
   resuming writes.
5. Reconcile against the Phase 1 ledger before operating:
   `vault_bridge.reconcile(record)` is read-only and reports every
   divergence as a string. A clean restore reconciles clean; a
   divergence after restore means the two ledgers disagree about
   history and must be understood before any new sync.

### 4.4 Phase 1 state files

- **CLI ledger:** one JSON file; saves are atomic (temp file,
  fsync, rename, directory fsync) under the `<ledger>.lock`
  advisory lock, mode 0600 for a new ledger. The ledger and
  lock files carry the same filesystem aliasing/replacement
  resistance as the engine store (§4.1): a hard-linked,
  symlinked, non-regular, or foreign-owned ledger or lock
  file refuses on load and on save (an alias name would carry
  a different lock and fork the ledger at the rename), as
  does a group/other-writable non-sticky parent or ancestor
  directory or one owned by neither the effective user nor
  root (sticky 1777 stays allowed; mode 0700 for the ledger
  directory is the recommendation) — keep the ledger under
  exactly one name, owned by the operator's effective user,
  and copy (never hard-link) it for backups. A command refused
  because the ledger "changed since it was loaded" means another
  writer booked first (or the file was edited): check `status`,
  then rerun so the command judges current state. `status`
  re-derives every record and flags mismatches (terms, funding,
  activation, settlement, refund, unaudited fields, fund balances);
  a flagged vault is an incident, not a rounding difference.
  Back up by copying the ledger while no CLI command is running;
  restore by putting the copy back and checking `status` is clean
  before the next transition. There is no generation counter here —
  the event history inside the file and `status` re-derivation are
  the integrity check, so keep dated copies and never edit one.
- **Oracle key and event state:** outside the repo
  (`~/.config/satd-oracle/`, mode 0600). Keygen runs once and
  refuses to overwrite, even a malformed key file — destroying it
  is a manual operator decision, because vaults pin the key and
  announcements are made under it. The per-vault event state is
  the burn record (§6.6); back it up with the key, as a secret.
  The key file, the event state, and its per-event lock carry
  the same filesystem aliasing/replacement resistance as the
  engine store (§4.1): a hard-linked, symlinked, non-regular,
  or foreign-owned key/event/lock file refuses before the lock
  is created or opened (an alias name would carry a different
  lock and could sign two outcomes under one nonce — leaking
  the oracle secret — or keep an un-burned copy of the
  announced state alive past the burn's atomic replace), as
  does a group/other-writable non-sticky parent or ancestor
  directory or one owned by neither the effective user nor
  root (sticky 1777 stays allowed; mode 0700 for the key/event
  directories is the recommendation, and directories the tool
  itself creates are made 0700 — a pre-existing directory with
  unsafe posture refuses for the operator to tighten by hand,
  it is not silently chmodded). Loads read only the checked
  descriptor, and the announce/burn writes re-verify the
  directory chain, the held lock inode, and the event inode
  before they land, so tampering appearing mid-command refuses
  byte-identically and releases no signature. Keep each file
  under exactly one name, owned by the operator's effective
  user, and copy (never hard-link) it for backups; if a command
  refuses on one of these checks, fix the filesystem posture
  the error names — never work around it through an alias.
- **Samples and run evidence** (`prototype/satd-oracle/samples.jsonl`,
  `runs/`): the TWAP evidence attestations are derived from. Losing
  samples means re-bootstrapping the hour; losing a run evidence
  file is recoverable for outcomes (the burn record re-releases
  the identical signature) but the evidence trail should be kept.
  `samples.jsonl` and its `<samples>.lock` carry the same
  aliasing/replacement resistance (a symlinked samples name
  now refuses `bootstrap` too, instead of the rename replacing
  the link: remove the alias by hand, then re-bootstrap), with
  the append/replace writes re-verifying chain, held lock, and
  samples inode before they land. The public `runs/` evidence
  files are written exclusively but are not store-checked —
  they are copies; the burn record is the authority. Honest
  limits for all of these stores: `flock` is advisory
  (same-user direct edit and NFS/multi-host sharing are not
  excluded), check-then-use races remain, sticky-directory
  squatting can deny service on not-yet-created names, and
  restoring a stale copy is indistinguishable from restoring
  a backup.

## 5. Monitoring signals

There is no metrics service, alerting stack, or dashboard in this
repo; monitoring today means reading the signals the components
already emit, on a schedule the operator chooses. The load-bearing
signals:

### 5.1 Engine event log and `audit()`

Every accepted engine operation appends one event
(`{"seq": N, "type": ...}`) to an append-only log; rejected
operations are atomic and append nothing. `audit()` replays the log
from empty and must reproduce every balance, supply, vault record,
breaker state, pending forced-exit request, and the clock exactly,
returning `True` or raising `AuditError` naming the mismatched
fields. Run it after every restore, after any incident, and
whenever state is handed between operators. An audit failure is a
stop-everything signal (§6.5).

Event types to watch, and what each one means operationally:

| Event | Signal |
|---|---|
| `activate_vault` | New mint against a funded-lock id; supply up by the vault notional. Unexpected activations while the breaker is active should be impossible — activation rejects then. |
| `record_breaker` | Breaker state change, with its `attestation_id`. Every change must name a real attestation; an unexplained flip is an incident (§6.1). |
| `apply_haircut` / `draw_insurance` | Gap-default accounting: fund draw and recorded `haircut_bps` (§6.3). Any occurrence pauses scaling post-v1.0 until a public post-mortem (§9). |
| `request_force_exit` / `cancel_force_exit` / `execute_force_exit` | Censorship-escape lifecycle with `requested_at` and `deadline` (§6.4). A pending request approaching its deadline unexecuted needs operator attention; execution closes the vault. |
| `roll_vault` | Successor vault opened, BULL2 series swapped, fee recorded as explicitly zero (roll-fee reading open, spec §11.7). |
| `redeem` / `close_vault` | Exits. `close_reason` distinguishes maturity/manual close from `force_exit`. Redeem/close proceeding during a breaker is correct behavior, not an anomaly. |
| `accrue_stability_fee` / `claim_fee_sink` | Fee income and HP-of-record claims. The sink balance must always equal HP-claimable plus undistributed protocol amounts. |
| `transfer_satd` / `transfer_bull2` | Holder movements. BULL2 transfers never move the DLC counterparty role or the fee entitlement. |

Derived gauges worth recording each session: total supply, fund
balance against its 10.5%-of-supply target (while at/above target,
the fund share of new fees redirects to the sink), breaker state,
pending forced exits with deadlines, vaults by state, any vault
with `haircut_bps > 0`, store generation (§4.2), and the signed-
intent nonce high-water per account if intents are in use.

### 5.2 Phase 1 ledger `status`

`python3 prototype/cli/satd.py status [vault_id]` re-derives every
record from its events. Clean means no mismatch flags. Any of
`terms_mismatch_vaults`, `funding_mismatch_vaults`,
`activation_mismatch_vaults`, `settlement_mismatch_vaults`,
`refund_mismatch_vaults`, `unaudited_field_vaults`,
`unaudited_events`, `duplicate_txids`, `unbound_vaults`,
`oracle_unpinned_vaults`, `settled_without_cet_evidence_vaults`, or
a fund-balance mismatch flag means recorded state no longer
re-derives: stop transitions on the flagged vaults (cancel stays
available as the safe exit where the ledger allows it) and treat it
as §6.5.

### 5.3 Oracle and keeper signals

- **Sources:** every attestation logs its source list; at least 3
  distinct of the 4 sources are required, a missing source is
  logged, never fabricated, and below 3 the oracle does not attest.
  A source repeatedly discarded by the 1% median rule, or a
  discard set that empties (2-2 split falling back to the
  unfiltered median, spec §5.2), is a feed-integrity signal to
  record, not to override.
- **Freshness:** TWAP window end vs signing time; the bound is
  10 minutes (600 seconds). Repeated freshness refusals mean the
  sampler or the clock is broken (§6.2).
- **Both TWAPs:** the 1-hour and 15-minute TWAPs are logged on
  every Phase 1 attestation so the Phase 2 staleness rule
  (DECISIONS.md §3) is judged from real data. A widening gap
  between them is the stress signal the 900-second window exists
  for.
- **Breaker reading:** hour-over-hour TWAP (reading (b)), fires at
  |move| > 20% at the second hourly check. The within-window
  reading is logged alongside, never used; confusing the two in an
  incident is the known failure mode (spec §5.4).
- **Keeper decisions:** a stream of `REJECT` with the same reason,
  `PAUSED_BREAKER` persisting past its pause, or
  `ROUTE_TO_DEFAULT` outside a genuine gap crash each indicate a
  policy/input mismatch to diagnose before acting.
- **Bridge reconciliation:** `reconcile` divergences between the
  Phase 1 ledger and the engine (including the two recorded,
  expected divergences: Phase 1 successor mint fee vs engine
  zero roll fee, and the BTC-denominated Phase 1 fund draw not
  mirrored into the SATD-cent engine fund). New divergence kinds
  are incidents; the recorded ones are documentation.

## 6. Incident playbooks

Each playbook states how the incident presents, what to do, what
not to do, and what ends it. The universal rules: preserve state
files and evidence as-is, record refusals verbatim, never hand-edit
state to force a transition, and keep exits open.

### 6.1 Circuit breaker active

**What it is.** The hour-over-hour 1-hour TWAP moved more than 20%
(DECISIONS.md §3, spec §5.4). Effects, and only these: minting
pauses (engine activation rejects; keeper returns
`PAUSED_BREAKER` when nothing else is due), and booking requires
the stress tier (6-of-7) for `settlement`, `roll_check`,
`maturity`, and `default` attestations. Redemption, transfers,
rolls, closes, and forced exit keep working; a due roll or
maturity settlement is never replaced by a breaker pause.

**Do:**

1. Confirm the reading: this hour's TWAP vs the previous hour's,
   |move| > 20%, firing at the second hourly check. A -30%/h crash
   hour does **not** fire it in the first hour (that hour's TWAP is
   only -15% against the previous hour); if it fired in hour one,
   someone implemented the within-window reading — record that as
   the incident.
2. Record the breaker in the engine only from its attestation
   (`record_breaker` with the attestation id), and check the event
   log shows exactly one `record_breaker` per state change.
3. Route all booking through the stress tier while it is active.
   A normal-tier attestation rejecting for booking is correct
   behavior; re-attest at 6-of-7, do not override the policy.
4. In stress hours, expect the 900-second (15-minute) TWAP for
   `settlement`/`roll_check` attestations (Phase 2 rule; Phase 1
   keeps the plain 1-hour TWAP). The two 20% triggers are different
   comparisons — within-hour move selects the window,
   hour-over-hour move fires the breaker — do not conflate them.
5. Tell users minting is paused and exits are open. That is the
   whole user-facing impact.

**Do not:** pause redemption "to be safe"; settle at a price no
tier signed; treat the breaker as an L1 guarantee — the normal
5-of-7 CET grid of an already-funded vault remains spendable by 5
colluding oracles during a breaker, and the breaker's hard effects
are the mint pause and booking rejection plus audit evidence
(spec §5.1).

**Ends when:** an hourly check no longer shows a >20%
hour-over-hour move and the breaker state is recorded inactive
from its attestation. Minting resumes; no catch-up procedure is
needed or permitted.

### 6.2 Oracle attestation staleness, source failure, and fallback tiers

**Stale attestation.** The TWAP window must end within 10 minutes
(600 seconds) of signing; the keeper rejects older attestations
(`stale_attestation`) and windows ending in the future. Do not
settle on a stale attestation and do not widen the bound in an
incident: staleness is a quantified user loss (spec §5.6), and the
insurance fund does not cover it. Diagnose the sampler/clock,
re-sample or re-bootstrap the hour (`attest.py sample` /
`bootstrap --minutes 60`), and attest fresh. One exception, Phase 1
only: a CET already broadcast on a fresh attestation books against
that attestation after confirmation even if booking is past the
bound (`confirmed-cet`) — re-attesting at a moved price would
mismatch the confirmed split and strand the ledger.

**Source failure.** At least 3 distinct of the 4 sources must be
present; a missing or malformed source is logged as missing, never
coerced, redirected to, or fabricated. Below 3, do not attest.
Venue fetches never follow redirects and must answer from exactly
the pinned URL; a redirecting or slow venue is a missing source.
If the median discard empties the set (2-2 split), the fallback
attests the unfiltered median and the round is flagged — record
it, and treat repeated occurrences as feed manipulation or a
frozen source until shown otherwise.

**Conflicting attestations.** Two conflicting valid attestations
for the same vault are both rejected; publish the conflict as an
incident and request a fresh attestation. A set that keeps
conflicting is treated as failed and the fallback path applies
(spec §5.3/§5.5). Never pick the convenient one.

**Tier liveness.** Price evidence can be signed by any `t` of 7;
outcome signing cannot — each tier's announcement designates
exactly `t` signers (binding factors commit to the exact
commitment list), so an unavailable designated signer strands that
tier's grid. Recovery order: another tier's grid (stress if the
breaker requires it, normal otherwise), then the fallback tier
when it opens, then the refund path. A stalled/aborted/expired
signing session recovers with a **fresh session and fresh nonce
pairs**, never reuse of a published commitment. An invalid partial
or equivocation aborts naming the signer (identifiable abort) —
record the identity, exclude and investigate that signer; do not
retry the same session hoping for a different partial.

**Fallback tier (4-of-7).** Opens only at `maturity_at + 72h`
(24-hour quorum wait + 48-hour timelock) and only if no quorum
signed within the first 24 hours after maturity — a quorum in that
window means fallback never opens for the vault. Settlement only:
never mint, never `roll_check`/`maturity`/`default`, plain
1-hour TWAP (no 900-second window), reason published.
Fallback-grid CETs carry `nLockTime = maturity_at + 72h`, so they
cannot confirm early even under collusion. Operator duties: start
the clock at maturity, publish that the timelock is running, keep
trying for a 5-of-7 (or 6-of-7 under breaker) quorum during the
wait, and warn holders that settlement stuck for 72 hours in a
falling market is a real, quantified loss the fund does not cover.

### 6.3 Insurance fund draw and haircut (gap crash)

**What it is.** A gap crash takes the vault total below the minted
notional at the settlement price (below the 0.5x DLC floor). This
is the only loss the insurance fund covers; staleness (§6.2) is
not a fund event. The keeper never settles a gap crash itself —
it returns `ROUTE_TO_DEFAULT`.

**Do:**

1. Confirm it is a gap, not staleness: a `default` attestation
   strictly below the floor (the type is disjoint from
   `settlement`, so neither replays as the other; a settlement
   attestation cannot default a vault and a default attestation
   at/above the floor rejects).
2. Book the draw fund-first, remainder as a recorded pro-rata
   haircut. Engine: `apply_haircut(vault_id, haircut_bps,
   fund_draw_cents)` moves an ACTIVE vault to DEFAULTED, burns the
   draw from the fund account, and records `haircut_bps` (ceil, so
   the recorded figure never understates the loss);
   `draw_insurance` covers further draws on a DEFAULTED vault.
   Phase 1 ledger: `seed-fund` + `gap-default` (worked rows in
   [prototype/RUNBOOK.md](prototype/RUNBOOK.md) §4: fund at its
   10.5% target, gaps to $42,750 / $40,000 / $30,000 leave
   haircuts of 2 / 645 / 2,984 bps on the canonical vault).
   A draw exceeding the fund balance rejects atomically — the
   shortfall beyond the fund is haircut, never a negative fund.
3. Publish the numbers: shortfall, fund paid, remaining shortfall,
   haircut bps, and the fund balance after. The haircut applies at
   redemption (ceil) until new fees rebuild the fund; holders
   share it pro-rata. There is no bailout promise to soften this
   with.
4. Keep redemption open throughout, haircut included. Forced exit
   economics include the same haircut — it is an escape from
   censorship, not from the haircut.
5. Record the incident for the post-v1.0 scaling rule: any
   insurance draw pauses cap increases until a public post-mortem
   (§9).

**Do not:** seed the fund silently to make the haircut disappear
(Phase 1 seeds are explicit, with a note, so a demo seed can never
pass as fee income); reclassify a staleness loss as a gap to reach
the fund; promise holders recovery beyond the recorded math.

**Ends when:** the draw and haircut are booked, published, and
reconcile clean. The fund then rebuilds from fee shares (50% of
mint/redeem fees, 20% of the stability fee, redirecting to the
sink while at/above the 10.5% target). Note the unit boundary:
the engine fund is SATD-cent accounting; the spec fund holds BTC
and the conversion is not modeled — do not present engine fund
balances as BTC reserves.

### 6.4 Forced exit (sequencer censorship escape)

**What it is.** The vault user — the DLC party; a SATD holder who
is not the vault user holds fungible SATD and has no claim on this
vault's leg — records a request, which opens a 7-day window
without freezing the vault, and executes after the deadline.
Execution has exactly the economics of a full redeem of the
remaining gross notional (same 10 bps fee, same split, same ceil
haircut); the BULL2 series burns with holder claims recorded and
the vault closes with reason `force_exit`. The circuit breaker
never blocks requesting, cancelling, or executing. All three
actions are signed user intents.

**Do:**

1. Accept and record the request with its deadline
   (`request_force_exit` event: `requested_at`, `deadline`). A
   pending request is not an emergency by itself; it is a clock.
2. During the window, normal operation continues: partial redeems
   proceed and leave the request pending; a full redeem or close
   clears it as moot; a roll transfers it to the successor vault
   with the same deadline — rolling must never defeat or reset
   the window, and the operator must not roll *in order to* delay
   an exit.
3. At/after the deadline, execute on request
   (`execute_force_exit`); execution before the deadline rejects.
   Record the exit claim and close the vault.
4. Be explicit about what execution does not do: no BTC moves in
   the engine. The BTC payout still needs the oracle attestation
   and the L1 DLC settlement. In this emulation the timestamps are
   attested values under a monotonic ledger clock, not L1 block
   time — a lying clock defeats the window here, and L1 anchoring
   is what makes it real (post-v1.0, §9).

**Do not:** require the requester to prove censorship beyond the
window itself; charge anything beyond the redeem economics;
cancel someone else's request (cancellation is the requester's
signed intent).

**Ends when:** the exit executes, or a full redeem/close makes it
moot, or the requester cancels. All three outcomes are events;
verify the log shows exactly one of them.

### 6.5 Corrupt or tampered state file

Applies to the engine store, the Phase 1 ledger, oracle event
state, and outcome burn stores. All four fail closed the same way:
refuse, leave the file untouched, never start empty, never fall
back silently.

**Do:**

1. Stop writers. Preserve the corrupt file byte-for-byte as
   evidence; copy it aside before touching anything.
2. Read the refusal. `StoreError` distinguishes checksum failure,
   wrong format/version, shape violations, audit-replay failure,
   and nonce-fingerprint mismatch; ledger `status` flags name the
   mismatched records. The kind of failure is the first diagnostic:
   truncation suggests a crash or copy error, a valid checksum over
   wrong state suggests a writer with access recomputed it, an
   audit failure over a checksummed file suggests substituted
   history.
3. Check the mundane causes first: wrong path, a symlink where a
   regular file belongs (refused by design), a version 1 engine
   file (refused, not migrated), a second process holding the lock,
   a backup restored over the live file.
4. Restore only through §4.3: verified backup, generation at least
   the last recorded, reconcile clean, `audit()` true before
   resuming writes. For the Phase 1 ledger, restore a dated copy
   and require clean `status`. For a burn store, see §6.6 — a
   missing or corrupt burn record is never replaced with an empty
   one.
5. If no intact backup at the recorded generation exists, say so
   plainly and treat recovery as an explicit operator decision
   with the rollback consequences in §4.3 (replayable intents,
   forgotten settlements) recorded as an incident. Reconstructing
   state by hand-editing JSON is forbidden: every loader here
   re-derives state from events/records precisely so hand edits
   fail.

**Do not:** delete the file to "start fresh" (that is the silent
rollback the store exists to prevent); recompute a checksum to
make a file load; copy a state file from another vault/set/
announcement (foreign files refuse by fingerprint binding — that
refusal is the protection working).

### 6.6 Signer nonce burn and recovery

Nonce reuse is the catastrophic signer failure: two partial
signatures under one FROST nonce pair leak the signer's share;
two outcome attestations under one Phase 1 event nonce leak the
oracle secret. The burn rules exist so recovery never requires
re-signing under burned material. There are two distinct burns;
do not conflate them:

- **Nonce burn** (per tier/vault/step, or per Phase 1 event): the
  step's nonce pairs sign at most once ever. With the durable
  burn store, the burn is fsynced *before* any partial exists.
- **Release burn** (per announcement/event): once an outcome is
  released, a different outcome is refused forever; the identical
  outcome re-releases byte-identically (after fresh evidence
  verification), with the release record fsynced before the
  outcome is returned.

**Recovery cases:**

1. **Crash after release, evidence lost.** Re-request the identical
   outcome: it re-releases byte-identically from the burn record
   (Phase 1: `attest-outcome` re-releases the recorded signature;
   `announce` re-prints the recorded announcement, never a new
   nonce). A different price/`P0`/step refuses — that refusal is
   the secret staying secret.
2. **Crash between burn and release.** The step stays burned with
   no outcome to re-release. This is a deliberate fail-closed
   liveness cost: that tier's grid is stranded, and recovery is
   another tier's grid, the fallback tier when it opens, or the
   refund path — never re-signing the burned step.
3. **Restart.** With the opt-in durable burn store
   (`burn_store_path` / `restore_outcome_v2_state`), burns survive:
   re-release works, conflicts refuse, burned-unreleased stays
   burned. Restoring requires the store file to exist; a missing
   store refuses rather than starting empty and un-burning every
   step. Recover the file from backup (§4.2) or treat the grid as
   stranded per case 2. Without the store, burns are in-memory
   only: a restarted participant must never be re-supplied the
   same nonce pairs without its burn record.
4. **Concurrent signers.** Signing runs under an advisory lock with
   the store re-read under it; racing identical requests sign
   exactly once and racing conflicting requests produce exactly
   one outcome. If you observe two outcomes, stop signing
   immediately — that is a share/secret compromise, not a race to
   retry.
5. **Price-evidence sessions.** A `Signer` object is one session:
   it consumes its nonce pair and refuses a second use. Recovery
   from any aborted session is a fresh session with fresh pairs;
   evidence pairs are never shared with an outcome session.
   Price-evidence nonce freshness across restarts is the
   deployment's duty — there is no durable burn store for it yet.
6. **Suspected reuse or share exposure.** Treat the share (FROST)
   or oracle secret (Phase 1) as compromised: stop signing with
   it, publish the incident, and rotate by running a fresh DKG /
   fresh oracle key for *new* vaults. Existing vaults pin the old
   keys; their exits are the remaining tiers, fallback, and
   refund. Never generate a replacement key over an existing key
   file to "fix" it — keygen refusal is protecting pinned vaults.

### 6.7 Hedge provider cannot top up (roll fail-closed)

At a roll after a down leg the HP must inject fresh collateral;
the simulation quantifies this as uncapped (whitepaper §6.4/§7.5).
If the HP cannot top up, the roll fails closed: the vault settles,
does not reopen, and the user's SATD is redeemable immediately
(spec §6.2). The successor funding is dry-run before any
transition, so a refusal leaves the old vault ACTIVE rather than
half-rolled. Operator duties: never book a successor against
unconfirmed or insufficient top-up, never strand SATD in a settled
vault without the redeemable flag, and record the walk-away —
mint pauses for lack of hedge liquidity are a designed state,
redeem staying open is the invariant.

## 7. Key handling

- **No secret ever enters the repo.** Oracle secrets, event nonce
  secrets, FROST shares, nonce pairs, DKG polynomials, transport
  secrets, and wallet keys live outside the repo tree, mode 0600,
  never in chat, issues, logs, or shared files. Public material
  (announcements, attestations, commitments, group keys,
  `oracle_set_id`) is publishable and should be published — it is
  the audit trail.
- **Shares are never co-located.** Each FROST signer holds only
  its own share and its own nonce pairs; the coordinator holds
  public data and partials only and cannot decrypt DKG shares or
  forge a partial. The in-process collected-setup signer and the
  dealer setup exist for tests and comparison — the dealer knows
  the group secret, so never use it for keys that protect value,
  and never collect all shares in one process outside a test.
  Seeded/injected DKG or transport material is test-only: anyone
  holding the seed can recompute every share.
- **DKG over dealer.** Production key generation is the DKG (no
  party ever holds the group secret), one DKG per tier, tier
  group-key collisions refused. A failed DKG restarts from scratch
  with fresh polynomials and ephemeral keys; it never proceeds
  with a subset of contributions, and identifiable abort names
  the faulty participant.
- **Identity keys are pinned.** Transport identity is a roster of
  pinned public keys (coordinator 0, signers 1..7); sender identity
  comes from the handshake, never from a caller-supplied field,
  and there is no unauthenticated fallback. A compromised identity
  key *is* that participant until the roster changes — roster
  changes are operator ceremonies, recorded and published, never
  silent edits. Rotation certificates signed by both keys exist
  in the prototype and endpoints adopt them only between
  sessions; with the durable roster-state store attached, each
  adopted certificate persists atomically before it takes effect
  and restore re-verifies the whole chain from genesis (a
  retired key cannot resurrect an endpoint), and the separately
  kept monotonic anchor detects a rolled-back or forked store,
  with recovery by importing the current chain from an honest
  peer. Every application adapter takes that durable endpoint
  directly (`endpoint=`), so sessions run under the adopted
  rotation; a quarantined endpoint refuses adapter construction
  until it recovers. One live adapter per endpoint is enforced
  by an in-process endpoint claim taken at adapter construction
  (a second adapter on the same endpoint refuses while the
  first is live, rotation adoption and chain import refuse
  while a claim is live -- even before any handshake -- and the
  adapter's `close()` or dropping it releases the claim;
  `close()` does not close channels, and using an adapter after
  `close()` is caller error). Cross-process exclusion sits at
  the durable files: opening/creating the store or anchor
  takes ownership of that file (advisory flock on
  `<state>.owner.lock`, held for the object's lifetime), so a
  second process opening the same files fails closed before
  reading or writing; ownership is released by closing the
  endpoint/store/anchor, dropping the last owning object, or
  process exit/crash (no stale lock), while an adapter's
  `close()` ends only its in-process claim between sessions.
  Filesystem aliasing/replacement is refused before ownership
  is taken and again on every write: a hard-linked
  state/anchor/lock file (`st_nlink != 1`, an alias carrying a
  different owner lock over the same inode), a
  state/anchor/lock file owned by a uid other than the
  process's effective user, exactly (root-owned files are not
  exempt: a squatted lock inode is the squatter's to
  unlink/replace at will, sticky bit or not, and cannot be
  `fchmod`-ed to 0600 by this process, so it refuses with the
  package's fail-closed error, never adopted), a parent or
  ancestor directory writable by group/others without the
  sticky bit (another local user could replace the mode-0600
  files, or rename the whole state tree aside and substitute
  their own), and a parent or ancestor directory owned by
  neither the process's effective user nor root (mode bits do
  not bind a directory's owner) fail closed; keep durable
  state in a mode-0700 directory owned by this user under
  ancestors only this user (or root) owns and only this user
  can write (a sticky 1777 directory like `/tmp`, owned by
  root, is allowed at any level, since only an entry's owner
  or the trusted directory owner may unlink/rename it there,
  but names are visible and not-yet-created names can be
  squatted -- denial of service only, cleared by the
  operator). The flock is advisory: cooperating processes
  only, no direct-edit (same user), check-then-use race,
  stale-copy, or NFS/multi-host exclusion. The outcome burn
  store and its `<store>.lock` file carry the same filesystem
  resistance on every lock acquisition and load/write (see the
  burn-records bullet below).
  Provisioning, revocation, and agreement on which rotation
  chain is current remain deployment work
  (post-v1.0, §9), as does a truly external witness against
  rolling back both durable files.
- **Phase 1 keys.** Fresh testnet keys, generated locally, never
  reused on mainnet. The oracle key is generated once
  (`attest.py keygen`), stored outside the repo at mode 0600, and
  keygen refuses to overwrite even a malformed file. Test keys
  that ever touch a shared machine are burned for any other
  purpose. MuSig2 nonce seeds for CET signing must be distinct per
  input — reuse across sighashes leaks a signer's secret — and
  the builders refuse equal seeds; never work around that refusal.
- **Signed-intent keys** are user keys (`"pk:" + compressed pubkey`
  accounts, ECDSA/secp256k1, low-s). The operator never holds user
  keys; a rejected intent consumes no nonce and may be retried,
  a spent nonce never replays (§4.1). The prototype crypto is pure
  Python with no side-channel hardening — test keys only.
- **Burn records are key material's other half.** A share backup
  without its burn store can re-sign under burned nonces (§6.6).
  Back them up together, restore them together, and treat store
  directory write access as part of the security boundary: the
  burn-store checksum detects tampering but does not authenticate,
  and restoring an older valid store rolls burns back
  undetectably from the file alone. The store and its
  `<store>.lock` file carry the same filesystem
  aliasing/replacement resistance as the durable roster state
  above, checked on every lock acquisition (the gate every
  attach, load, write, and signing sequence passes through) and
  again on the load/write paths: a hard-linked store or lock
  file (`st_nlink != 1` -- an alias name carries a different
  `.lock` over the same burn record), a store or lock file
  owned by a uid other than the process's effective user,
  exactly (root-owned files are not exempt: a squatted lock
  inode is the squatter's to unlink/replace at will, sticky bit
  or not, and cannot be `fchmod`-ed to 0600 by this process, so
  it refuses with `OutcomeV2Error`, never adopted), a parent or
  ancestor directory writable by group/others without the
  sticky bit (another local user could replace the mode-0600
  burn record and roll burns back, or rename the whole tree
  aside and substitute their own), and a parent or ancestor
  directory owned by neither the process's effective user nor
  root (mode bits do not bind a directory's owner) all fail
  closed, byte-identical and creating nothing; keep each burn
  store in a mode-0700 directory owned by this user under
  ancestors only this user (or root) owns and only this user
  can write (a sticky 1777 directory like `/tmp`, owned by
  root, is allowed at any level, since only an entry's owner
  or the trusted directory owner may unlink/rename it there,
  but names are visible and not-yet-created names can be
  squatted -- denial of service only, cleared by the
  operator). The flock is advisory: cooperating processes
  only, no direct-edit (same user), check-then-use race,
  stale hard-link/copy after an atomic-replace write (a stale
  copy is indistinguishable from a restored backup -- the
  rollback limit above), or NFS/multi-host exclusion.

## 8. What operation cannot do today (honest limits)

- No deployment exists to operate: no rollup contract, no token,
  no keeper network or incentives (spec §11 open question 5), no
  public testnet, no alerting. Phase 2 components are emulations
  with labelled limits in their READMEs — in-process or
  offline-fixture behavior must never be presented as distributed
  or on-chain security.
- The engine's `lock_proof_id` is an attestation id over the
  Phase 1 record, not a verified L1 lock proof; the bridge trusts
  the Phase 1 record's audit verdict and reads no chain.
  Sequencer-side inputs are trusted calls. Forced-exit timestamps
  are attested, not L1-anchored.
- The threshold oracle's transport is an emulated in-memory relay
  with a custom unaudited composition; DKG complaint adjudication
  (`dkg.ComplaintSession`: dealer-reveal evidence, reveal caps,
  false complaints recorded, faulty dealers named) is wired over
  the transport -- complaint/reveal broadcasts judged at the
  coordinator and independently at every endpoint, and
  all-participant verdict-digest agreement gating finalization
  on every participant having judged the same adjudication
  transcript, so selective broadcast delivery blocks everyone
  fail-closed instead of splitting verdicts -- but agreement
  proves the same transcript view, not private delivery: a
  valid reveal proves the dealer can produce the promised
  share, not what it sent privately, and a participant
  withholding its verdict digest blocks finalization for
  everyone (abort/restart is the griefing bound; no dropout
  recovery). Coordinators are single points for liveness, not
  safety.
- Open design readings stay open in operation: roll fee
  (spec §11.7 — rolls charge zero and record it explicitly),
  mint/redeem fee-sink recipient (undistributed protocol balance,
  no recipient invented), HP liquidity in a deep bear (the 1–8%
  stability-fee band does not hold HPs below roughly -34% drift;
  the fallback is settle-and-pause-mint, §6.7).

## 9. Pre-mainnet readiness checklist (post-v1.0)

Everything in this section is **post-v1.0**: it depends on external
actors (auditors, regulators, real users, live markets) and is
therefore a recorded limit on deployment, never a gate on the
prototype work above. Nothing here is done, and no item may be
checked off by assertion — each needs its evidence published.
Sources: [WHITEPAPER.md](WHITEPAPER.md) §12,
[SECURITY.md](SECURITY.md), [DECISIONS.md](DECISIONS.md).

**Audit and verification**

- [ ] Two independent audits of the DLC, oracle, and rollup code,
      plus formal verification of the payout formula.
- [ ] Public bug bounty running before real value; vulnerability
      intake per [SECURITY.md](SECURITY.md) (private advisory, no
      public exploit issues).
- [ ] Audited FROST implementation (RFC 9591 ciphersuite) with its
      DKG, constant-time arithmetic, and reviewed nonce generation
      replacing the pure-Python prototype; audited transport
      (mTLS/Noise or equivalent) with identity provisioning,
      rotation, and revocation procedures, including the DKG
      complaint round in the audited implementation.
- [ ] Forced exit demonstrated on the target rollup's testnet, not
      assumed from documentation; if it cannot be demonstrated,
      the rollup decision reopens (DECISIONS.md §1). L1 anchoring
      of the forced-exit request so the 7-day window is real.
- [ ] Verified L1 lock proofs at activation (replacing the
      attestation id), signed engine state or an external anchor
      (replacing checksum-only integrity), and a BTC-denominated
      insurance fund with the fee-conversion path modeled and
      audited.
- [ ] Open readings decided and implemented: roll fee, fee-sink
      recipient, keeper incentives, designated-signer liveness
      tradeoff for outcome grids, price-evidence nonce freshness
      across restarts.

**Legal and regulatory**

- [ ] Legal review per jurisdiction before any public launch
      (whitepaper §10: no fiat, no bank, no issuer holding user
      funds — and still uncertain; this repo is not legal advice).
- [ ] Token terms stating the haircut rule, the oracle trust
      assumption (5-of-7 collusion), and the no-bailout rule in
      plain language, matching the code exactly.

**Guarded launch and caps (immutable code)**

- [ ] Supply cap **US$ 100,000** in immutable code for the first
      mainnet phase; no admin key, no upgrade proxy, no
      company-controlled pause.
- [ ] Insurance fund seeded to its 10.5%-of-supply target **before**
      the cap rises above US$ 100,000 — fee income alone needs
      5.8–17.5 years, so an unseeded launch leaves first holders
      without a gap buffer (whitepaper §8.1).
- [ ] Cap **US$ 1,000,000** only after 6 months with no
      insurance-fund draw and no depeg >1% for >1 hour; cap
      **US$ 10,000,000** only after another 6 clean months.
- [ ] Any insurance-fund draw pauses scaling until a public
      post-mortem is published.
- [ ] No scaling beyond that without a second audit after any
      material change to the oracle set, rollup, or DLC library.
- [ ] Hedge-provider liquidity proven at each cap (reserve-backed
      HPs and/or a BULL2 market), including the top-up obligation
      in a sustained downtrend — supply must not depend on HPs who
      walk away in the first deep bear.

Until every box above is checked with published evidence, the
operating posture stays exactly what this runbook describes:
Signet and emulation, test keys, no real funds.

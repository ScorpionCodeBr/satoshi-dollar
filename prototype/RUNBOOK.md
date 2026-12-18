# SATD Phase 1 — Operator Runbook (PHASE1_PLAN.md WP7)

Step-by-step procedure to repeat the Phase 1 acceptance work: one DLC
vault, one oracle, manual roll, no real value. Written so a builder who
did not write the code can repeat it from this file alone.

**Status 2026-12-16:** WP1–WP7 are done; the Phase 1 exit checklist
is §9 — all criteria met, criterion 1 by the owner's recorded
acceptance of the smaller-notional leg (DECISIONS.md §4;
canonical-notional chain regtest-only, a post-v1.0 limit). WP5 ran
2026-12-14/15: both wallets hold 20,000 confirmed
Signet sats each (distribution tx
`ae84d4d20491b1736d1bd938610ab491ffc6730b59edce96a423ae98e384fccf`,
block 335210) and the WP1 test payment confirmed. The vault leg
is under way at a smaller notional sized to those balances: a $5
vault at P0 $45,333.70 (C = 11,029 sats/side) was proposed, the
oracle announced its event, the refund exit set was pre-signed,
and both funding transactions were broadcast on 2026-12-15 (see
§5 table); both funding transactions confirmed in block 335229
(6 confirmations at tip 335234, gated `signet-tx` read), the
ledger booked them (`fund --mode signet`, both outputs verified
unspent) and `activate` minted 500 cents of SATD on the ledger
(mint fee rounds to 0 cents at this notional), so the vault is
ACTIVE on Signet. The manual roll then ran sequentially (§5 step
5 variant (a)): a fresh `roll_check` attestation at TWAP
$44,755.53 (−1.28% from P0) unlocked CET step 97, the CET
broadcast and confirmed in block 335239 paying 11,197 sats to
the user and 10,649 to the HP (212-sat fee), and successor
funding built from those confirmed payouts plus wallet change
was broadcast after the successor exit set was pre-signed and
confirmed in block 335239 (5 confirmations at tip 335243, gated
`signet-tx` read); the ledger then booked the roll
(`roll --manual`, trigger `manual`, verification clock
`confirmed-cet`): the old vault is SETTLED and the successor
(`9f247260…df3ce`, P0 $44,755.53, C = 11,171 sats/side) is
ACTIVE with 500 cents minted, HP top-up 522 sats recorded.
Booking first exposed a gate bug: a manual roll required a
`settlement` attestation, but the live roll attested
`roll_check`, so the confirmed CET was unbookable; a manual
roll now takes either type a roll already takes. The successor
then settled as the roll-chain second leg (labelled manual):
a fresh `settlement` attestation at TWAP $44,494.81 unlocked
CET step 99 (grid $44,531.75), the CET broadcast and confirmed
in block 335245 paying 11,228 sats to the user and 10,902 to
the HP (212-sat fee from the HP share), and `settle --manual`
booked it against the confirmed CET (verification clock
`confirmed-cet`); both vaults are SETTLED and ledger status
re-derivation is clean. That completes the WP5 live leg at the
smaller notional the faucet balances allow; the canonical
$10,000 chain remains regtest-rehearsed only. Table rows
are filled only from the real Signet run.

Signet only. No mainnet transaction, no real BTC, no token, no real
funds at any step. Human-readable text in American English. Every
number below comes from `simulate.py` or from a command actually run;
reproduce with the commands shown.

Companion docs: [../PHASE1_PLAN.md](../PHASE1_PLAN.md) (work packages
WP1–WP7), [../DLC_ORACLE_SPEC.md](../DLC_ORACLE_SPEC.md) (interfaces),
[WP1_ENVIRONMENT.md](WP1_ENVIRONMENT.md) (environment record),
[satd-oracle/RUNBOOK.md](satd-oracle/RUNBOOK.md) (oracle details),
[cli/README.md](cli/README.md) (CLI reference).

## 1. Prerequisites

| Need | Phase 1 choice |
|---|---|
| Python | 3.12+ (standard library only for oracle + CLI) |
| Bitcoin node | `bitcoind` in Signet mode, or a public Signet RPC/API |
| Rust | `cargo` / `rustc` for `satd-vault` (offline build) |
| Test coins | Signet faucet (WP5 only; §5) |
| Keys | Fresh testnet keys, generated locally, never reused on mainnet |

Check the environment first; it must be green before anything else:

```bash
cd <repo root>
python3 scripts/check_signet_env.py
# SATD Signet environment (PHASE1_PLAN.md WP1)
#   python3: 3.12.3 (present)
#   bitcoind: present (...)
#   bitcoin-cli: present (...)
#   cargo: present (...)
#   rustc: present (...)
#   All WP1 tools present.
```

Known environment facts on the original build machine (details in
WP1_ENVIRONMENT.md): the local node runs Signet at block 0 with 0 peers
— sandbox egress blocks Bitcoin P2P, so it cannot sync; it is still
useful offline for wallets, keys, and signing, and chain data/broadcast
go through the public Signet API (`https://mempool.space/signet/api/`).
Installs must live under `$HOME` (`~/.local/bin`,
`~/workspace/.toolchain/bin`): `/usr/local/bin` is ephemeral on this VM.
If `cargo` is not on `PATH`, add the toolchain dir first:
`export PATH="$HOME/workspace/.toolchain/bin:$HOME/.local/bin:$PATH"`.

## 2. Verify the reference numbers and test suites

Run all of these before any vault work. Expected results are the ones
observed on 2026-12-14 (counts re-verified; the walkthrough in
section 4 is pinned by the CLI suite).

```bash
python3 simulate.py            # exit 0; last line: "All rows match
                               # WHITEPAPER.md sections 4.3, ... 8, 8.1."
python3 -m unittest discover -s tests # must pass; counts live in the README table
cd prototype/cli        && python3 -m unittest discover -s tests # must pass; counts live in the README table
cd ../satd-oracle       && python3 -m unittest discover -s tests # must pass; counts live in the README table
cd ..                   && cargo test --offline # must pass; counts live in the README table
```

The five spec §8 settlement rows (canonical vault: mint $10,000 at
P0 $90,000; each side locks 11,111,111 sats, total 22,222,222 sats)
must reproduce in integer satoshis, within 1 satoshi of `simulate.py`:

| P1 | User sats | HP sats |
|---|---|---|
| $81,000 (−10%) | 12,345,679 | 9,876,543 |
| $99,000 (+10%) | 10,101,010 | 12,121,212 |
| $45,000 (−50%, floor) | 22,222,222 | 0 |
| $180,000 (+100%, cap) | 5,555,556 | 16,666,666 |
| $117,000 (+30%) | 8,547,009 | 13,675,213 |

If any suite fails, stop and fix that first; do not proceed to a vault
run on a red tree.

## 3. Oracle: key, samples, attestation

Full detail in [satd-oracle/RUNBOOK.md](satd-oracle/RUNBOOK.md). Short
version:

```bash
cd prototype/satd-oracle
python3 attest.py keygen                  # once only — re-runs are refused,
                                          # never an overwrite; secret OUTSIDE repo
                                          # (~/.config/satd-oracle/, mode 0600)
python3 attest.py bootstrap --minutes 60  # rebuild last hour from candles,
                                          # or run `sample` once a minute
python3 attest.py attest --vault-id <hex> --p0-cents <cents>
python3 attest.py verify --file runs/<attestation>.json \
  --oracle-pubkey <hex> --p0-cents <cents>
```

Rules that must never be bent:

- The oracle secret never enters the repo, chat, or any shared file.
- Attestations sign the canonical §5.3 JSON; the verifier checks all
  four: signature, price inside the vault's [0.5x, 2.0x] range, TWAP
  window fresh (ends within 10 minutes), at least 3 of 4 sources.
- Circuit breaker is reading **(b) hour-over-hour** (this hour's TWAP
  vs the previous hour's; fires at |move| > 20%, at the second hourly
  check). Reading (a) within-window is logged alongside, never used.
- Source A is region-blocked from this environment; live attestations
  stand on Source B + Source C + Source D. Log the missing source; do
  not retry Source A automatically and do not fabricate its price.
- Venue fetches never follow redirects: the answer must come from
  exactly the pinned venue URL (200, JSON content type) inside one
  total deadline and the byte cap. A redirecting or slow venue is
  a missing source under the 3-of-4 rule, never a followed price.
- The 15-minute TWAP is logged on every attestation for the Phase 2
  staleness decision (spec §11.6); it is never used for settlement.
- First live attestation on record (2026-12-11): 1-hour TWAP
  $46,620.23, 15-minute TWAP $46,543.61, all four checks pass
  (`satd-oracle/runs/attestation-2026-12-11T061400Z.json`).

## 4. Vault lifecycle on the local ledger (offline fixture)

This exercises the full state machine and math with no chain involved.
It proves WP4/WP6, **not** WP5: `--mode offline-fixture` transaction
ids must start with `fixture-`, the ledger records the mode, and a
fixture run can never pass as a Signet run.

Test keys below are the integers 1, 2, 3 as secrets — public,
worthless, for this walkthrough only, never anywhere else. Their
public keys and the resulting vault id are deterministic:

- user (secret 1): `0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798`
- HP (secret 2): `02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5`
- oracle (secret 3, x-only): `f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9`
- vault id for mint $10,000, P0 $90,000, created_at 1796000000:
  `5f1088fbf97c975895b2dce427e5c59875a5003ff9b295c6266bf4ef07e75519`

```bash
cd prototype/cli
U=0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
H=02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5
O=f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9
V=5f1088fbf97c975895b2dce427e5c59875a5003ff9b295c6266bf4ef07e75519

python3 satd.py --ledger /tmp/satd-ledger.json propose \
    --user-pubkey $U --hp-pubkey $H --oracle-pubkey $O \
    --mint-cents 1000000 --p0-cents 9000000 --created-at 1796000000
# expect: "state": "PROPOSED", "collateral_sats_per_side": 11111111,
#         "total_sats": 22222222, "vault_id": "$V"

python3 satd.py --ledger /tmp/satd-ledger.json fund $V \
    --user-txid fixture-user --hp-txid fixture-hp --mode offline-fixture \
    --now 1796000000
# expect: "state": "FUNDED"
# --now is the rehearsal clock, and it is not optional here: the
# deterministic created_at above is in the past for any later run,
# so without it fund judges the 24 h proposal window (spec
# section 2) against wall time and refuses, and activate then
# refuses a vault whose maturity has also passed. A Signet vault
# never takes a rehearsal clock; this walkthrough is fixture-only.

python3 satd.py --ledger /tmp/satd-ledger.json activate $V \
    --now 1796000000
# expect: "state": "ACTIVE", "satd_minted_cents": 999000
#         ($10,000 minus the 0.10% mint fee; 50% of the fee to the fund)
```

Settlement needs a signed attestation for this vault. In a real run it
comes from §3 (`attest.py attest`); for the deterministic walkthrough,
craft one with the test oracle key (labelled test data — the live
service never uses crafted prices):

```bash
cd ../..   # repo root
python3 - <<'PY'
import sys, json
sys.path.insert(0, 'prototype/satd-oracle')
import bip340, oracle
secret3 = (3).to_bytes(32, 'big')
oracle_pk = bip340.pubkey_from_secret(secret3)
vid = '5f1088fbf97c975895b2dce427e5c59875a5003ff9b295c6266bf4ef07e75519'
att = oracle.build_attestation(
    oracle_secret=secret3,
    oracle_set_id_hex=oracle.oracle_set_id(oracle_pk).hex(),
    vault_id_hex=vid, attestation_type='settlement',
    price_cents=9900000,            # $99,000, the +10% §8 row
    twap_start=1796000000, twap_end=1796003600,
    sources=['binance', 'coinbase', 'kraken', 'bitstamp'])
json.dump(att, open('/tmp/settle-99000.json', 'w'))
PY
cd prototype/cli
python3 satd.py --ledger /tmp/satd-ledger.json settle $V \
    --attestation /tmp/settle-99000.json --oracle-pubkey $O \
    --now 1796003600 --manual
# --manual labels this pre-maturity fixture settle (spec section
# 6.1 trigger gate); a maturity settle needs a maturity
# attestation at/after maturity_at and no flag. --now is a
# rehearsal clock: accepted only for offline-fixture vaults like
# this walkthrough; a Signet-funded vault verifies freshness and
# maturity against wall time (spec section 5.3)
# expect: "state": "SETTLED" and cet user_sats 10101010, hp_sats 12121212
#         (the +10% §8 row exactly)
```

Other lifecycle commands (see [cli/README.md](cli/README.md) for the
full reference): `roll` settles at the attested P1 and opens a new
vault at P0_new = P1, recording the HP difference in satoshis (+30%:
HP withdraws 5,127,993 sats net of the 212-sat CET fee; −30%: HP tops up 9,524,021 sats including that fee) and
failing closed — vault settles, no new vault, SATD redeemable
immediately — if the HP cannot top up. No roll fee is charged; whether
a roll charges mint/redeem fees is open question 11.7, undecided, and
the recorded zero must stay explicit. `redeem` charges the 0.10%
redeem fee (50% to the fund). `status [vault_id]` prints the ledger
state; every transition is logged with vault id, attestation, and the
transaction ids known at that point. `cancel` exits a vault that
never settled: a PROPOSED vault cancels plainly (expired
proposal; a refund claim attached to it is refused), and a FUNDED
or ACTIVE vault at/after maturity + 7 days cancels only through the joint
refund — `--refund-txid <txid>` with the evidence read back from
the node on Signet, or `--refund-txid fixture-...`
`--refund-evidence evidence.json` (`{confirmations, inputs,
outputs}`) on a fixture vault; a bare refund txid with no evidence
books nothing. The ACTIVE leg is the dead-oracle exit: if no
attestation arrives, the co-signed joint refund confirms and
`cancel --refund-txid <txid>` books it (Signet evidence read back
from the node) instead of stranding the ledger ACTIVE with SATD
outstanding over a spent lock. Any transition outside the spec
§2 state machine is rejected and leaves the ledger unchanged — if a
command is rejected, read the error, do not hand-edit the ledger JSON.

### Gap-crash / insurance-fund draw (WP6)

On a fresh ledger, repeat propose → fund → activate as above, then:

```bash
python3 satd.py --ledger /tmp/satd-ledger2.json seed-fund \
    --sats 1166667 --note "WP6 demo seed: 10.5% target"
# expect: {"insurance_fund_sats": 1166667}
```

Craft a `default` attestation at $42,750 (same snippet as above with
`attestation_type='default'`, `price_cents=4275000`), then:

```bash
python3 satd.py --ledger /tmp/satd-ledger2.json gap-default $V \
    --attestation /tmp/gap-42750.json --oracle-pubkey $O \
    --now 1796003600
# expect: state DEFAULTED; detail shortfall_sats 1169803,
#         fund_paid_sats 1166667, remaining_shortfall_sats 3136,
#         haircut_bps 2, hp_sats 0, user_sats 23388677
#         (shortfall includes the agreed 212-sat CET fee: the user
#         receives the floor payout 22222010, not the gross total)
```

Reference rows (fund at the 10.5% BTC target, per $10,000 vault at
$90,000; percentages match `simulate.py`'s $10,000,000-supply rows):
gap to $42,750 → haircut 2 bps (0.0125% exact); $40,000 → 645 bps
(6.44%); $30,000 → 2,984 bps (29.83%). Guards: a settlement attestation
cannot default a vault, a default attestation at/above the floor is
rejected, a tampered attestation is rejected, and state/fund are
unchanged on every rejection. This is ledger accounting only; no BTC
moves.

## 5. WP5 — on-chain acceptance run on Signet (live leg complete 2026-12-15, smaller notional)

Do not start this section until both wallets actually hold Signet
coins, verified on-chain (public API address lookup), not assumed.

Funded 2026-12-14: distribution tx
`ae84d4d20491b1736d1bd938610ab491ffc6730b59edce96a423ae98e384fccf`
confirmed in block 335210, 20,000 sats to each WP5 wallet (verified
2026-12-15 with the gated `signet-balance` read: 20,000 confirmed
UTXO sats per side, tip 335216). Reference amount: the canonical
vault needs 0.111111 BTC per side (0.222222 BTC total), far above
these balances — the first run is smaller-notional, clearly labelled
as such with vectors recomputed. Chain reads/broadcast go through
the pinned public APIs (blockstream.info first, mempool.space
fallback on transport failure only): mempool.space timed out
repeatedly from this machine on 2026-12-14/15.

Smaller-notional first run (the expected shape): size the mint to
the confirmed balance, never the other way round. Collateral per
side is `C = floor(mint_cents * 1e8 / p0_cents)` sats; pick
`mint_cents` at the live entry price so `C` plus the funding fee
(and, on the user side, the WP1 test payment) stays inside the
confirmed balance — e.g. an $8 mint (800 cents) at $90,000 locks
8,888 sats/side. Pass the same sizing to both tools and check
they name the same vault before broadcasting anything:
`regtest_cet address signet <p0> <p1> --mint-cents <mint>
--created-at <now>` prints `vault_id`/`mint_cents`/`created_at`,
and the ledger `propose` with those exact `--mint-cents`,
`--p0-cents`, `--created-at` values must print the identical
`vault_id` and `collateral_sats_per_side`. The builder defaults
($10,000 mint, created_at 1_700_000_000) are the regtest
rehearsal terms only — a Signet vault built on them funds years
after its 24 h proposal window and the ledger refuses it as
stale-P0. Every later builder command (`cet`, `refund`,
`partial-refund`) takes the same `--mint-cents`/`--created-at`
pair; omitting it rebuilds the canonical vault, not yours.

Once coins exist, in order:

1. Confirm both wallet balances with the gated readiness read
   (never a manual curl -- a mistyped or mainnet address reads
   back a plausible zero):
   `python3 prototype/cli/satd.py --signet-source public-api
   signet-balance --require-sats <collateral + funding fee>
   tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7
   tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr`
   (canonical vault: 11,111,111 sats collateral per side plus the
   funding fee; readiness counts confirmed unspent sats only,
   the UTXO list must sum exactly to the reported balance, and
   a duplicated address refuses before any request -- the same
   wallet named twice never passes for the wallet not read).
   Then one plain user → HP test payment confirming on Signet
   (WP1 acceptance), its confirmation read with the gated
   confirmation command (never a manual curl, and never
   retrying a booking command until it stops refusing — that
   cannot tell a mempool wait from a tx the API does not know
   at all, which waits forever):
   `python3 prototype/cli/satd.py --signet-source public-api
   signet-tx --require-confirmations 1
   --expect-payment
   tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr:<test-payment sats>
   <txid>` prints the tx's state (`known` / `confirmed` /
   `confirmations`, block height/hash/time cross-checked
   against that block's record, fee and vsize so a stuck tx
   shows its fee rate) and refuses unless it is known with at
   least that many confirmations *and* is verified as the
   plain user -> HP payment: every input spends the user
   address, every output pays the HP or returns user change,
   the HP total reaches the stated floor, and inputs minus
   outputs reproduces the reported fee. Confirmation alone
   proves some tx confirmed -- a coinbase paying a stranger
   satisfies it -- and this payment has no ledger booking
   behind it, so never record WP1 acceptance from a bare
   confirmation read. An unknown txid refuses as unknown
   (never broadcast, dropped, or wrong txid), not as a wait.
   The same read without `--expect-payment`, both txids in
   one call, is the funding-pair wait in step 3 and the CET
   wait in step 4 (fund/settle verify those outputs). Record
   the txid below.
2. Propose the vault at the live TWAP entry price (or the canonical
   $90,000 with vectors recomputed from the actual entry price);
   build the P2TR funding output to the Taproot-tweaked MuSig2
   aggregate key (`prototype/satd-vault/src/tx.rs`). Construct both
   funding transactions from real Signet UTXOs with
   `side_funding_psbt` (output 0 exactly `C` to the vault script,
   explicit fee, no opt-in RBF offered (full-RBF mempools may still replace; confirmation settles)) and have the counterparty verify each
   handed-over PSBT with `verify_side_funding_psbt` against inputs
   taken from the chain view, never copied from the PSBT, and gate
   the two PSBTs as a pair with `verify_funding_psbt_pair` — the
   sides must spend disjoint wallet UTXOs, since two funding
   transactions spending one UTXO each verify alone yet only one
   can confirm. A wallet
   rebuild after co-signing would change the txid and strand the
   funding output with no pre-signed exit. Do **not** broadcast
   yet: with the two funding outpoints known, co-sign and
   cross-verify the whole exit set first — under the oracle
   announcement for the oracle key pinned at `propose`, never an
   announcement the counterparty hands over unchecked: pass that
   pinned key as `expected_oracle_xonly` to the CET
   pre-sign/verify/complete gates, in `VaultSetupParams`, and to
   `decode_presigned_setup` when reloading a stored set. An
   announcement under any other key (the HP's own key, a stale
   oracle key) refuses at every gate — co-signing under it would
   let that key's holder attest the settlement step alone, or
   strand the lock until the refund. All 301 CETs
   (`presign_all_cets_two_inputs` / `verify_presigned_cets`), the
   joint timeout refund (`sign_refund_tx_two_inputs` /
   `verify_signed_refund`), and one partial-funding refund per side
   (`sign_partial_refund_tx` / `verify_signed_partial_refund`, the
   exit if the counterparty never funds; same locktime as the
   joint refund). Derive that one `refund_locktime` height from
   the current Signet height and wall-clock time
   (`VaultTerms::refund_locktime_height`), read as one
   cross-checked pair with the gated chain-clock command
   (never a manual curl, and never the local node's height --
   block 0 here derives a locktime already past on the real
   chain, making the refund spendable as soon as funding
   confirms): `python3 prototype/cli/satd.py --signet-source
   public-api signet-tip` prints `{height, hash,
   block_timestamp, mediantime, now}` after cross-checking tip
   height, tip hash, and that hash's block. It estimates an unlock
   at maturity + 7 days (spec §4.3), and the sign/verify gates
   refuse a past, early, or far-future height — never pick a
   height by hand. Only then sign each funding transaction in its
   own wallet, gate the finalized pair with
   `verify_final_funding_tx_pair` (disjoint inputs re-checked;
   per side it is `verify_final_side_funding_tx`, returning the
   funding outpoint the exit set was co-signed against; a
   redirected change, fee shave, RBF sequence, or weaker-sighash
   signature is refused), and broadcast both funding
   transactions with the CLI's gated broadcast (never a manual
   paste): `python3 prototype/cli/satd.py --signet-source
   public-api broadcast --raw-hex <hex> --expect-txid <txid
   from verify_final_funding_tx_pair>` -- it refuses unless the
   hex computes exactly that txid, and reports an already-known
   tx instead of rebroadcasting it.
   Funding first would strand the lock in the 2-of-2 if co-signing
   then fails or is refused. CET fee rule (waterfall, spec §4.2): the
   miner fee comes out of the HP share first — the user is paid
   exactly the §8 payout wherever that share can carry the fee — a
   dust HP remainder is omitted and folded into the fee, and any
   fee beyond the whole HP share comes from the user's share, so
   the floor CET pays 2C − fee in one output (169 vB) and relays;
   the CET to broadcast is the two-input
   form spending both funding UTXOs (`cet_tx_two_inputs`), measured
   178 vB unsigned / 212 vB signed, adaptor-signed per input with
   four distinct nonce seeds. Every agreed fee must clear the
   1 sat/vB minimum relay fee for its signed size — CET grid and
   joint refund 212 sats total, each partial refund 111, each
   funding transaction its estimated signed size — and the
   builder/sign/verify gates refuse a merely nonzero fee below
   that floor; agree fees at or above it, higher if the mempool
   is busy (the floor is not a fee quote).
3. Wait for both funding transactions to confirm with the
   gated `signet-tx --require-confirmations 1 <user-txid>
   <hp-txid>` read (step 1) — one side confirmed and the
   other unknown is a dropped/wrong tx to diagnose, not a
   wait, and the same txid named twice refuses before any
   request instead of passing for both sides. Then `fund` with `--mode signet` and, on this machine,
   `--signet-source public-api` before the subcommand
   (confirmations and funding output read from the pinned public
   Signet API, each funding output re-read as still unspent via
   `/outspend` with mempool inclusion — the local node cannot
   sync, §1, so `--signet-source node`, the default, cannot see
   a real Signet tx here; on a synced node use `node` and
   `bitcoin-cli getrawtransaction`/`gettxout` instead; both funding txs need ≥1 confirmation and
   exactly one output each paying the collateral to the vault's
   bound funding address — printed by `propose`, re-derived by the
   ledger — and that output must not already be spent by a CET, a
   refund, or a conflicting spend, or funding is refused), then
   `activate` (which re-proves both outputs unspent at mint time).
   The 24 h proposal window judges each funding block's timestamp,
   not the booking: a lock confirmed inside the window books after
   it as `confirmed-funding` (never cancel a PROPOSED vault whose
   funding already confirmed -- that would book CANCELLED over a
   live lock), while a funding block confirmed after the window
   refuses as stale-P0, so do not broadcast funding near the
   deadline (funding is no-RBF) and exit a late lock through the
   refund path instead. The funding-model divergence recorded
   here earlier is resolved (2026-12-12): the Rust builder now
   spends both C outputs in one two-input CET, matching spec §3 —
   no joint funding transaction is needed.
4. Attest the live TWAP (§3) and the outcome (`attest.py
   attest-outcome`, §3), build the CET under that external
   announcement/attestation -- `regtest_cet cet <p0> <p1>
   <user_txid> <user_vout> <hp_txid> <hp_vout> <fee>
   --oracle-xonly <announcement oracle_pubkey>
   --oracle-nonce-xonly <announcement nonce_point>
   --attestation <outcome signature> --mint-cents <mint>
   --created-at <created>`; the builder verifies the attestation
   over this vault/step outcome message before signing and
   refuses any other vault/step/key/nonce, so the CET it prints
   is the one the oracle unlocked, never the test-oracle CET --
   broadcast the CET with the same
   gated `broadcast` command (`--expect-txid` from the completed
   CET gate), wait for >= 1 confirmation with the gated
   `signet-tx --require-confirmations 1 <cet-txid>` read
   (step 1), then `settle` with the attestation and the CET txid
   (`--cet-txid`, required for a Signet-funded vault, same
   `--signet-source` as step 3): the CLI reads
   the CET back from that source and the ledger refuses it unless it
   spends exactly the two funding outpoints and pays exactly the
   fee-waterfall split of the CET shares at the payout addresses
   printed by `propose` (implied fee must reproduce the outputs).
   Broadcast only on a fresh attestation (the 10-minute bound is
   the pre-broadcast check), but do not re-attest if confirmation
   carries booking past that bound: the confirmed CET books
   against the attestation it was broadcast under, labelled
   `confirmed-cet` -- a fresh attestation at a moved price would
   mismatch the confirmed split and strand the ledger.
   Verify the on-chain split against
   `simulate.py` within 1 satoshi.
5. Execute a roll (manual roll at a smaller move for the first run,
   labelled manual with `--manual`, not trigger; the ledger refuses
   an unlabelled below-trigger roll): new vault at P0_new = P1, each side
   locks M / P1 BTC, HP withdrawal/top-up matches the simulation.
   Sequence, in order: attest P1; agree the successor terms at
   that moment and record the epoch second — it is the
   successor's `created_at`, bound into its vault_id, maturity,
   and refund locktime; build both successor funding
   transactions and co-sign/cross-verify its whole exit set
   exactly as in step 2 (never broadcast successor funding
   before its exits exist); broadcast the old vault's CET and
   both successor funding transactions with the gated
   `broadcast`; wait for all three to confirm with the gated
   `signet-tx --require-confirmations 1` read; then book with
   `roll --cet-txid <old CET> --new-user-txid <txid>
   --new-hp-txid <txid> --successor-created-at <agreed epoch>`
   (same `--signet-source` as step 3). Booking without
   `--successor-created-at` stamps the successor with the
   booking time, which cannot match the exit set co-signed
   before the confirmation waits; successor funding confirmed
   inside its 24 h proposal window books after it as
   `confirmed-funding`, but terms whose funding confirmed after
   the window refuse — re-agree them and re-sign the successor
   refund at a fresh `created_at` instead of booking expired
   terms. Funding-source constraint (found 2026-12-15, before
   the live roll): the sequence above assumes each wallet can
   fund the successor before the old CET pays out. In the
   smaller-notional live run it cannot — after funding, the
   wallets hold only their change (user 7,271 sats, HP 8,571)
   against a successor collateral of about C = 11,029 sats per
   side at an unchanged price, so successor funding cannot be
   built from the change alone, and the CET payout outputs do
   not exist on chain yet to spend. Two honest variants:
   (a) sequential — broadcast the CET first, wait for its
   confirmation, then build successor funding from the
   confirmed payout plus change (the user payout is M / P1,
   exactly the successor collateral, so the change input
   carries the funding fee; the HP payout plus change covers
   its side unless the price fell far, in which case the HP
   top-up is external coins, as in the simulation), co-sign
   the successor exit set, broadcast, and book with the same
   `--successor-created-at` — the successor funding blocks
   must still land inside the 24 h proposal window from that
   epoch, which a same-day CET confirmation leaves ample room
   for; the cost is an unhedged gap between CET confirmation
   and successor funding confirmation, acceptable for the
   labelled manual first roll and recorded as such, never
   presented as an atomic roll. (b) chained — successor
   funding spends the unconfirmed CET payout output; the
   builder and verify gates take prevouts from the chain
   view, so this needs gate support for a prevout taken from
   the completed CET itself before it can be used. Until (b)
   exists, use (a) whenever change alone cannot fund the
   successor, and check that arithmetic before attesting —
   discovering it after the CET broadcast strands the roll
   mid-sequence.
   Reference: +30% from $90,000 → new vault at $117,000, each side
   0.085470 BTC, HP withdraws 0.051282 BTC. Two-leg chain
   $90,000 → $117,000 → $81,000: `simulate.py` exact-price HP net
   P&L −$153.85 on $10,000 notional (injected $16,153.85, withdrew
   $6,000), but on-chain the $81,000 attestation settles on the
   $80,730 CET grid step, so expect ≈ −$188.19 at 1 sat/vB
   (−$153.85 − $33.44 quantization − $0.90 HP-borne fees; regtest
   rehearsal 2026-12-13, `prototype/regtest/`).
6. Fill the table below from the actual run. Expected vs actual split
   for every transaction; any Signet reorg is logged as an incident,
   never silently retried.

| Step | Expected | Actual txid | Actual split / notes |
|---|---|---|---|
| WP1 test payment user → HP | confirms, ≥1 conf | `6a84bdc18b88b28e4413b23c501fa074c7b2227ba8620bb8bacc80814ee856fe` | broadcast 2026-12-15, confirmed in block 335217 (5 confirmations at tip 335221, gated `signet-tx --expect-payment` read); 1,000 sats user → HP, 18,700 change, 300-sat fee, 141 vB. Balances after: user 18,700, HP 21,000 confirmed sats |
| Funding (user side) | 11,111,111 sats to P2TR vault output (canonical) | `c7bedcd651264ccf6bd97bea3d515002522911fa27c42802f0a1aed8be60055c` | smaller-notional run: $5 mint at P0 $45,333.70 (1h TWAP), C = 11,029 sats to `tb1p405nwnnqu3gcl77xrxcde0vw26jc5ffae540a50cm6cffcxxstkqnrc39g`, 7,271 change, 400-sat fee, 153 vB; broadcast 2026-12-15, confirmed in block 335229 (block_time 1797307691; 6 confirmations at tip 335234); booked and activated 2026-12-15, vault ACTIVE, 500 cents minted. Vault `4e07cb6b1b3c4390a53258f41e27254e077803f7aca1c6cef8151817a18cde09`, created_at 1797305867; oracle announcement recorded before funding; joint refund `fc7a6806…5aabd1` (locktime 337243) and both partial refunds pre-signed and gate-verified before broadcast |
| Funding (HP side) | 11,111,111 sats to P2TR vault output (canonical) | `27f600e9e7da1d9a35efd56c651b4e378ca40eba06dff0d3a42659709ed5968f` | same vault: 11,029 sats to the vault output, 8,571 change, 400-sat fee, 153 vB; broadcast 2026-12-15, confirmed in block 335229 (6 confirmations at tip 335234) |
| Settlement CET | §8 row for attested P1, within 1 sat | `f1100b84f231e389ed2f5aff08fd9da2aa2c91b13e8b5575b5c832df66567567` | manual-roll CET, sequential variant (§5 step 5a): fresh samples bootstrap (61 medians, coinbase/kraken/bitstamp), `roll_check` TWAP $44,755.53 vs P0 $45,333.70 (−1.28%, below the 30% trigger, labelled manual), outcome attestation for CET step 97 (grid $44,653.69, 9,850 bps) under the pre-funding announcement; CET built with the external-oracle gate, 212 vB, 212-sat fee from the HP share, user 11,197 sats / HP 10,649 sats (total 22,058 = 2C); broadcast 2026-12-15 inside the 10-minute freshness bound, confirmed in block 335239 (block_time 1797311243, gated `signet-tx` read) |
| Roll: new funding + HP top-up/withdrawal | M / P1 per side; HP diff per §4 | user `80e242f01f40453d4e6713a04a8b296096d26acdef868205ba91861512026da0`, HP `b56f5fa17c56c7cc515e56796ed4f2a5c2f36f50097fb70ef2aea79229729a95` | successor vault `9f247260d5d95e625b5fc48dd3bcc712f818ea8b422fe6e845616a2c28bdf3ce`, P0_new $44,755.53, mint 500 cents, created_at 1797311215 (agreed at attestation, for `--successor-created-at`), C = 11,171 sats/side; oracle announced before successor funding; exit set pre-signed and gate-verified before broadcast (joint refund `d0548216f676c373f6317f0b636e68e8963cd62fa7519b57cb0c87913af22637`, locktime 337255, 11,065/side; partials `fb82e102…2a920` / `8980b77a…5715`, 11,060 each); each funding tx spends the confirmed CET payout plus the wallet change (user 11,197+7,271, change back 6,897; HP 10,649+8,571, change back 7,649; 400-sat fee, 210 vB each), broadcast 2026-12-15, both confirmed in block 335239 (block_time 1797311243; 5 confirmations at tip 335243, gated `signet-tx` read); ledger `roll --manual --successor-created-at 1797311215` booked 2026-12-15 inside the successor's 24 h proposal window — old vault SETTLED (trigger `manual`, clock `confirmed-cet`), successor ACTIVE, 500 cents minted, HP top-up 522 sats (11,171 − 10,649) recorded, status re-derivation clean (no mismatch vaults) |
| Roll-chain second leg | HP net P&L ≈ −$188.19 at 1 sat/vB (quantized; exact-price −$153.85) — canonical $10,000 chain, regtest only | `741abf6e5fdcfab5a32f80cb5bdf0470104faf7bcf78be0e64831f13adad1cf8` | smaller-notional live second leg, labelled manual settle of the successor: fresh samples bootstrap (61 medians, coinbase/kraken/bitstamp), `settlement` TWAP $44,494.81 vs successor P0 $44,755.53 (−0.58%), outcome attestation for CET step 99 (grid $44,531.75, 9,950 bps) under the pre-funding successor announcement; CET built with the external-oracle gate, 212 vB, 212-sat fee from the HP share, user 11,228 sats / HP 10,902 sats paid (gross HP share 11,114; total 22,342 = 2C); broadcast 2026-12-15 inside the 10-minute freshness bound, confirmed in block 335245 (block_time 1797315697, gated `signet-tx` read); ledger `settle --manual` booked against the confirmed CET (trigger `manual`, clock `confirmed-cet`, 2 confirmations at booking) — successor SETTLED, both vaults SETTLED, status re-derivation clean. WP5 live leg complete at smaller notional; canonical chain stays regtest-only |

### 5.1 WP5 acceptance record (2026-12-14/15, smaller notional)

The live leg that actually ran, in sequence. Amounts are Signet test
satoshis; dollar figures are notional accounting. Txids and splits are
in the table above; this is the order they happened in and what each
step proved.

1. **Distribution, block 335210.** Both wallets received 20,000
   confirmed sats each. This sized everything after it: the canonical
   vault needs 11,111,111 sats per side, so the live run used a $5
   mint (500 cents) instead, clearly labelled smaller-notional.
2. **WP1 test payment, block 335217.** 1,000 sats user → HP, 18,700
   change, 300-sat fee. Balances after: user 18,700, HP 21,000.
3. **Propose + announce + pre-sign exits (before any funding
   broadcast).** Vault `4e07cb6b…8cde09` at P0 $45,333.70 (1-hour
   TWAP, Source B + Source C + Source D; Source A region-blocked),
   C = 11,029 sats/side. The oracle announced its event
   (`satd-oracle/runs/announcement-4e07cb6b….json`) and the whole
   exit set — all 301 CETs, the joint timeout refund (locktime
   height 337243), one partial refund per side — was co-signed and
   gate-verified against the two funding outpoints before funding
   was broadcast (§5 step 2 order).
4. **Funding, block 335229.** Both funding transactions confirmed
   (11,029 sats each to the vault output, 400-sat fee each). The
   ledger booked them (`fund --mode signet`, outputs verified
   unspent) and `activate` minted 500 cents (mint fee rounds to
   0 cents at this notional). Vault ACTIVE.
5. **Manual roll, block 335239 (sequential variant, §5 step 5a).**
   Fresh `roll_check` attestation, TWAP $44,755.53 (−1.28% from P0,
   below the ±30% trigger, labelled manual with `--manual`).
   Outcome attestation for CET step 97 (grid $44,653.69); CET paid
   user 11,197 / HP 10,649 sats (212-sat fee from the HP share;
   total 22,058 = 2C) and confirmed. Successor terms agreed at the
   attestation moment (`9f247260…df3ce`, P0_new $44,755.53,
   C = 11,171 sats/side, created_at 1797311215), successor oracle
   announcement recorded and its exit set pre-signed before
   successor funding was broadcast; each successor funding
   transaction spent the confirmed CET payout plus wallet change
   and confirmed in the same block 335239. `roll --manual
   --successor-created-at 1797311215` booked it: old vault SETTLED
   (trigger `manual`, verification clock `confirmed-cet`),
   successor ACTIVE with 500 cents minted, HP top-up 522 sats
   (11,171 − 10,649) recorded. The unhedged gap between CET
   confirmation and successor funding confirmation is part of the
   record; this was not an atomic roll.
6. **Second leg, block 335245 (labelled manual settle).** Fresh
   `settlement` attestation, TWAP $44,494.81 (−0.58% from successor
   P0); outcome attestation for CET step 99 (grid $44,531.75); CET
   paid user 11,228 / HP 10,902 sats (gross HP share 11,114,
   212-sat fee; total 22,342 = 2C) and confirmed. `settle --manual`
   booked it against the confirmed CET. Both vaults SETTLED, ledger
   status re-derivation clean.

What this record does **not** show: the canonical $10,000 chain
(11,111,111 sats per side, the §8 rows and the two-leg roll chain
with quantized HP net P&L ≈ −$188.19) has run only on regtest
(`prototype/regtest/rehearse_wp5.py`) and offline. No ±30% trigger
roll, maturity settle, redeem, refund, or gap default has executed
on Signet; those paths are unit-tested and regtest-rehearsed only.

#### Verifying each step from repo artifacts

Every claim above is checkable without trusting this file. Chain
reads go through the gated CLI commands (pinned public Signet API on
this machine; `--signet-source node` on a synced node), never a
manual curl:

```bash
# Wallet readiness / current balances (confirmed unspent sats only)
python3 prototype/cli/satd.py --signet-source public-api \
  signet-balance tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7 \
                 tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr

# WP1 test payment: confirmation AND plain user -> HP payment shape
python3 prototype/cli/satd.py --signet-source public-api \
  signet-tx --require-confirmations 1 \
  --expect-payment tb1q67kkpw78au6636408pckl7zyw03326t4z9xyx7:tb1qenu33gghr3pmh604kdmq9xgmqhczpvmal5d9jr:1000 \
  6a84bdc18b88b28e4413b23c501fa074c7b2227ba8620bb8bacc80814ee856fe

# Funding pair, roll CET + successor funding, second-leg CET:
# one gated read per group, txids from the §5 table
python3 prototype/cli/satd.py --signet-source public-api \
  signet-tx --require-confirmations 1 <txid> [<txid> ...]
# each read prints known/confirmed/confirmations, block height/hash/
# time cross-checked against that block, fee and vsize

# Oracle artifacts committed with the run (announcements,
# attestations, outcome attestations under prototype/satd-oracle/runs/)
cd prototype/satd-oracle
python3 attest.py verify-outcome \
  --file runs/outcome-4e07cb6b1b3c4390-2026-12-15T050618Z.json \
  --announcement runs/announcement-4e07cb6b1b3c4390a53258f41e27254e077803f7aca1c6cef8151817a18cde09.json \
  --p0-cents 4533370
python3 attest.py verify-outcome \
  --file runs/outcome-9f247260d5d95e62-2026-12-15T060608Z.json \
  --announcement runs/announcement-9f247260d5d95e625b5fc48dd3bcc712f818ea8b422fe6e845616a2c28bdf3ce.json \
  --p0-cents 4475553
# price attestations: attest.py verify --file runs/<attestation>.json
#   --oracle-pubkey <pinned key from the announcement> --p0-cents <cents>

# Reference math and the canonical chain (offline / regtest)
python3 simulate.py
python3 prototype/regtest/rehearse_wp5.py   # canonical $10,000 chain
```

The ledger side is verified by re-derivation, not by reading the
JSON: `python3 prototype/cli/satd.py --ledger <ledger file> status`
re-derives terms, funding, settlement, and fee records and flags any
mismatch vault; the run booked clean (no mismatch vaults). The
vault terms themselves cross-check between the two implementations:
ledger `propose` and `regtest_cet address signet <p0> <p1>
--mint-cents <mint> --created-at <created>` must print the identical
`vault_id`, funding address, and `collateral_sats_per_side` (§5,
smaller-notional sizing).

## 6. Known limitations (Phase 1, by design)

- **Single oracle**, not the 5-of-7 FROST threshold set. One signer can
  attest a wrong price; Phase 1 proves mechanics, not oracle security.
- **Manual roll**, manual settle/redeem, operator broadcasts CETs from
  their own wallet. No keeper network; keeper incentives are spec §11
  open question 5.
- **Local ledger instead of a rollup.** It is accounting only, holds no
  BTC, mints no token, and is replaced wholesale in Phase 2.
- **No audit, no formal verification, no bug bounty.** Nothing here may
  hold real value.
- CET grid is 301 steps at 0.5% across [0.5x, 2.0x]; nearest-CET
  quantization is up to 0.25% at the peg and 0.50% at the floor
  (whitepaper §5.5). Finer granularity is Phase 2.
- The insurance fund's fee income is tracked in USD cents in the
  ledger; converting it to BTC through the redeem path (spec §7) is
  not modelled in Phase 1. The WP6 seed is explicit (`seed-fund` with
  a note) so a demo seed can never pass as fee income.
- `rust-dlc` 0.8 was evaluated and not used: `dlc` is
  ECDSA/channel-oriented and `dlc-manager` does not build on
  rustc 1.100.1; the adaptor prototype is hand-rolled on the `musig2`
  adaptor module (see RUST_DLC_EVALUATION.md).
- Local node cannot sync on this VM (egress block, §1); public API is
  a third-party dependency acceptable for the prototype only.

## 7. Phase 2 handover

What changes, and exactly which files it touches:

- **Rollup (decided 2026-12-15, `../DECISIONS.md`: Citrea is the
  Phase 2 target; reversible by the project owner before
  deployment).** The spec §9 engine replaces the CLI/ledger:
  `prototype/cli/satd.py` and `prototype/cli/ledger.py` are the files
  Phase 2 retires. The vault code (`prototype/satd-vault/`) and the
  oracle message format do not change.
- **BULL2 (decided 2026-12-15, `../DECISIONS.md`: tradable token
  from the Phase 2 deployment; reversible before deployment).**
  Phase 1 treats the HP position as an accounting entry and no
  BULL2 exists yet.
- **FROST 5-of-7 oracle.** The §5.3 attestation format is already
  threshold-ready; only the signer changes
  (`prototype/satd-oracle/attest.py` key handling and the signing call
  in `oracle.py`). Verifiers, vault, and CETs are untouched.
- **Staleness decision (spec §11.6)** must be made from the logged
  1-hour vs 15-minute TWAP pairs in real attestation runs, not only
  from the simulation.
- **Roll fee (spec §11.7)** must be decided before any production
  costing: 30-day holding cost is $44.66 (free rolls) vs $87.51
  (mint-only) vs $130.37 (mint+redeem) on $10,000, from `simulate.py`.
- **HP economics (whitepaper §7.5) is a Phase 2 input, not a Signet
  result:** the 1–8% stability-fee band does not hold HPs in a deep
  bear (break-even fee +18.9% APY at −50% log drift; HPs walk away
  below about −34% drift/yr). Phase 2 must widen the band, recruit
  reserve-backed HPs, or accept mint pauses in bear years. The Signet
  run cannot test this: its single HP is the team.
- The rollup/BULL2 decisions are recorded (`../DECISIONS.md`), and
  criterion 1 was closed by the owner's acceptance on 2026-12-16
  (§9 below, PHASE1_PLAN.md §8, DECISIONS.md §4).

## 8. Incident notes

- A rejected CLI transition or attestation is information, not an
  obstacle to route around: record the error, check state with
  `status`, and never hand-edit ledger JSON to force a transition.
- A command refused because the ledger "changed since it was
  loaded" means another writer booked first (or the file was
  edited): check state with `status`, then rerun the command so
  it judges the current state. The empty `<ledger>.lock` file
  beside the ledger is the save lock; leave it in place.
- If a funding confirmation is undone by a reorg, log it here with
  both txids and depths; do not silently rebroadcast.
- If an exchange source is down, the attestation logs it missing
  (3-of-4 minimum). Below 3 sources, do not attest.
- Test keys that ever touch a shared machine are burned for any other
  purpose. They must never hold real value.

### 8.1 Faucet empty or rate-limited

Symptom: `signet-balance --require-sats <collateral + funding fee>`
refuses, or a faucet request returns nothing / a daily-limit message.

- This is a schedule blocker, not a code failure. Record the
  faucet's own message and the date; do not silently substitute
  another network, mainnet coins, or real funds — ever.
- Size the run to the confirmed balance, never the other way round
  (§5, smaller-notional sizing): a smaller mint at the live P0 with
  vectors recomputed is the honest fallback, labelled as such. The
  2026-12-15 live leg is exactly this case ($5 mint on 20,000
  sats/wallet).
- Keep a reserve: do not spend the last sats on test payments before
  the vault leg is funded; check the arithmetic (collateral +
  funding fee per side, plus successor collateral if rolling
  sequentially) before attesting anything.
- Known faucet constraints from WP1 (WP1_ENVIRONMENT.md §7): web
  form + captcha, no CLI API, per-request amounts (1,000–10,000
  sats) orders of magnitude below the canonical 11,111,111
  sats/side. Accumulating canonical-notional coins is faucet-scale
  and outside this project's control; say so instead of promising a
  date.

### 8.2 Transaction stuck or unknown

First distinguish the three states with the gated read — they need
different responses, and retrying a booking command until it stops
refusing cannot tell them apart:

```bash
python3 prototype/cli/satd.py --signet-source public-api \
  signet-tx --require-confirmations 1 <txid> [<txid> ...]
```

- **Unknown txid** (refused as unknown): never broadcast, dropped,
  or the wrong txid. Do not wait. Re-check the txid against the
  `broadcast --expect-txid` value, then rebroadcast the same raw
  hex through the gated `broadcast` command if it was never
  accepted; it reports an already-known tx instead of
  rebroadcasting.
- **Known, 0 confirmations**: a mempool wait. The read prints fee
  and vsize, so check the fee rate against the 1 sat/vB relay floor
  (§5 step 2); Signet blocks can also simply be slow (the
  2026-12-15 funding pair sat ~15 minutes at tip 335228). Funding
  transactions are no-RBF by design — a stuck funding tx cannot be
  fee-bumped by replacement, and rebuilding it would change the
  txid and strand the pre-signed exit set. Wait, or abandon the
  proposal before either side confirms and re-propose at a fresh
  P0 (the 24 h proposal window judges the funding block's
  timestamp; a late-confirmed lock exits through the refund path,
  §5 step 3).
- **One side confirmed, the other unknown/dropped**: diagnose, do
  not book. The confirmed side's exit is its pre-signed
  partial-funding refund (same locktime as the joint refund);
  booking `fund` against one side only is refused by the ledger
  and must stay refused.
- **Reorg** (a confirmed tx loses its confirmation): log both
  txids and depths here as an incident; do not silently rebroadcast
  or re-book. Re-verify with `signet-tx` once the chain settles;
  the ledger's evidence gates re-read the chain, so a booking
  against a reorged-out CET refuses instead of booking a phantom
  settlement.

### 8.3 Oracle attestation mismatch

Symptom: `attest.py verify` / `verify-outcome` refuses, the CET
builder refuses the attestation, or the ledger refuses
settle/roll/redeem against it.

- Read which check failed; each has a different fix and none is
  "edit the JSON":
  - **Stale TWAP window** (ends more than 10 minutes before
    signing/broadcast): re-sample and re-attest before broadcast.
    After a CET has confirmed, do **not** re-attest — the confirmed
    CET books against the attestation it was broadcast under,
    labelled `confirmed-cet` (§5 step 4). A fresh attestation at a
    moved price mismatching the confirmed split is the failure this
    rule exists to prevent.
  - **Price outside [0.5x, 2.0x] of P0**: no CET exists there; the
    vault does not settle by CET. Below the floor this is the
    gap-crash path (WP6 `default` attestation + insurance-fund
    draw, §4), not a settlement.
  - **Wrong vault / step / oracle key / nonce**: the outcome
    attestation is bound to the announcement recorded before
    funding and to the oracle key pinned at `propose`. An
    attestation under any other key or nonce is refused at every
    gate by design — never co-sign or book against an announcement
    a counterparty hands over unchecked (§5 step 2).
  - **Below 3 distinct sources, duplicated sources, non-spec TWAP
    window, sparse samples**: the service refuses to sign and the
    verifier refuses to accept. Fix the sampling (`attest.py
    bootstrap` / `sample`), never lower the bar; a missing source
    (e.g. Source A region-blocked) is logged, not fabricated.
  - **Second outcome under one announcement**: refused always —
    the event is burned before the signature is released, because a
    second outcome under one nonce would leak the oracle secret.
    If the first outcome was released, that step is the settlement;
    there is no re-attestation to a different step for that vault.
- If no valid attestation can be produced at all (oracle down),
  the vault's exit is the co-signed joint refund at maturity +
  7 days, booked with `cancel --refund-txid <txid>` (§4). That is
  slow by design; it is not a reason to accept a mismatched
  attestation.

### 8.4 CET not spendable

Symptom: the completed CET is refused by the builder gate, by
`broadcast`, or by the network, or a neighbouring step's CET will
not adapt.

- **Neighbouring step / wrong attestation**: expected behaviour,
  not a bug. Only the attested step's outcome point adapts its CET;
  a neighbouring step's attestation and the oracle's long-term
  secret adapt nothing (regtest negative control:
  `testmempoolaccept` rejects with an invalid Schnorr signature).
  Rebuild with `regtest_cet cet … --oracle-xonly …
  --oracle-nonce-xonly … --attestation …` for the attested step
  (§5 step 4); the builder verifies the attestation over this
  vault/step outcome message before signing.
- **Zero fee or dust output**: the completion gate refuses a CET
  that would not relay as built. Agree a fee at or above the
  1 sat/vB floor for the signed size (212 sats for the two-input
  CET) and rebuild; the fee waterfall (HP share first, dust HP
  remainder folded into the fee, remainder from the user share at
  the floor) is spec §4.2 — do not hand-adjust outputs, the ledger
  evidence check requires the implied fee to reproduce the
  observed outputs exactly.
- **Inputs already spent** (funding outpoints consumed by a refund
  or a conflicting spend): the CET can never confirm. Do not book
  settlement; the ledger refuses CET evidence that does not spend
  exactly the two funding outpoints. Diagnose what spent them
  (`signet-tx` on the funding txids, then the spender) and record
  it as an incident.
- **CET confirmed but booking refuses**: check the attestation
  type against the trigger (a manual roll takes `roll_check` or
  `settlement`; maturity settle needs a `maturity` attestation),
  the `--successor-created-at` epoch on a roll, and the 24 h
  proposal window judged by block timestamps (§5 steps 3–5). The
  2026-12-15 manual-roll booking exposed exactly this class of
  gate bug; the fix was in the gate, pinned by a test — never a
  hand-edit of the ledger.

## 9. Phase 1 exit-criteria checklist

Criteria are PHASE1_PLAN.md §8 (from spec §10). Verdicts are as of
2026-12-16, after the WP5 live leg and the owner's criterion-1
acceptance; each names its evidence. A
criterion is marked met only where the evidence is in the repo.

| # | Criterion | Verdict | Evidence |
|---|---|---|---|
| 1 | Full mint → settle → roll cycle on Signet, CLI-driven, §8 test vectors reproduced on-chain within 1 satoshi | **Met by owner acceptance (2026-12-16)** | Mint → manual roll → settle executed on Signet (blocks 335229/335239/335245, both vaults SETTLED, §5.1) with on-chain splits matching the CET grid exactly — but at a $5 mint with manual labels. The canonical $10,000 §8 rows are reproduced within 1 satoshi offline (`simulate.py`, §2 table) and on regtest (`prototype/regtest/rehearse_wp5.py`), not on Signet. Literal canonical closure would need 11,111,111 sats/side of Signet coins (faucet-scale, §8.1); on 2026-12-16 the owner accepted the smaller-notional leg as satisfying the criterion's intent (DECISIONS.md §4). No canonical-notional Signet run is claimed |
| 2 | Insurance-fund draw demonstrated on a simulated gap crash, fund payment and haircut recorded | **Met** | WP6 (§4): $42,750 → fund pays 1,166,667 sats, remainder 3,136 sats, `haircut_bps` 2, vault `DEFAULTED`; $40,000 / $30,000 rows 645 / 2,984 bps; guards tested (settlement attestation cannot default, tampered attestation rejected, state unchanged on rejection) |
| 3 | RUNBOOK.md lets an independent builder repeat the acceptance run | **Met** | This file: prerequisites and environment check (§1), suite commands with expected results (§2), oracle procedure (§3), deterministic offline walkthrough (§4), Signet procedure with the actual txids/splits and verification commands (§5–§5.1), failure/recovery (§8), limitations and handover (§6–§7) |
| 4 | No real BTC moved; no mainnet transaction; no token created | **Met** | Signet test coins only at every step (§5.1 record); local ledger accounting only, holds no BTC (§6); BULL2 exists only as a Phase 2 decision (`../DECISIONS.md`) |
| 5 | All code and docs in the repo, tests pass, batch ready for review; Phase 2 only after criteria met and rollup decision made | **Met** | Test suites and counts in §2 (re-verify before relying on them); rollup/BULL2 decisions recorded in `../DECISIONS.md` (Citrea target, BULL2 tradable from Phase 2 deployment). Phase 2 prototyping has begun locally (threshold oracle, PHASE1_PLAN.md §8 update) — nothing deployed, no token, no real funds; canonical-notional Signet is a recorded post-v1.0 limit |

Phase 1 is closed. The one honest limit, stated plainly: the
canonical-notional chain ran only on regtest. On 2026-12-16 the
owner accepted the smaller-notional Signet leg as satisfying
criterion 1's intent (DECISIONS.md §4); a canonical Signet run
would need faucet-scale test coins and is a post-v1.0 limit, not
a gate.

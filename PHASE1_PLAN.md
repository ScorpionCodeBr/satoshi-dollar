# Phase 1 Implementation Plan — DLC Prototype on Signet (SATD)

**Status (2026-12-16): WP1–WP7 done; all Phase 1 exit criteria
met. Criterion 1 was met at smaller notional on Signet and
accepted by the owner as satisfying its intent (see §8).** WP1 environment green (tools
installed; local node at block 0, 0 peers — structural egress block,
chain reads/broadcast through the pinned public Signet API) and its
acceptance met on Signet: distribution of 20,000 confirmed sats per
wallet in block 335210, WP1 test payment confirmed in block 335217.
WP2 done (vault terms, 301-CET grid, MuSig2 aggregation,
outcome-bound adaptor signatures, hand-rolled two-input CET builder
with the real BIP-341 sighash, refund/partial-refund exits,
whole-grid pre-signing gates — see WP2). WP3 done 2026-12-11
(single-oracle attestation service, Python stdlib only: live 1-hour
TWAP $46,620.23 attested and verified, §8 staleness vectors
reproduce exactly — crash-hour TWAP $76,500, implied payout
$8,235.29; Source A region-blocked, attestations stand on Source B +
Source C + Source D), later joined to the outcome-announcement flow
(2026-12-13). WP4 done 2026-12-11 (CLI + local ledger, Python
stdlib only: the spec §2 state machine with no other transitions,
nearest-CET settlement reproducing the five §8 rows exactly, roll
top-up/withdrawal in satoshis with the fail-closed path,
mint/redeem/stability fee accounting with the insurance-fund
shares, and no roll fee charged — open question 11.7 stays
undecided). WP5 live leg complete 2026-12-15 at a smaller notional
sized to the faucet balances ($5 mint at P0 $45,333.70,
C = 11,029 sats/side): both funding transactions confirmed in
block 335229, ledger booked them and activated the vault (500 cents
minted, mint fee rounds to 0 at this notional), manual roll
confirmed in block 335239 (successor ACTIVE), second-leg manual
settle confirmed in block 335245 — both vaults SETTLED, ledger
status re-derivation clean (acceptance record: `prototype/RUNBOOK.md`
§5–§5.1). WP6 (gap-crash demo on the ledger) done 2026-12-11. WP7
(runbook) complete at the smaller notional, including failure/
recovery procedures and the exit-criteria checklist
(`prototype/RUNBOOK.md` §8–§9). What remains open is exit
criterion 1 at canonical notional: the $10,000 §8 chain
(11,111,111 sats/side) is regtest-rehearsed only, and closing it
literally needs faucet-scale Signet coins or the project owner's
acceptance of the smaller-notional leg (§8). Rollup/BULL2 decisions
are recorded in DECISIONS.md (Citrea target; BULL2 tradable from
the Phase 2 deployment). Signet test coins only; no token, no real
funds.
**Companion docs:** [WHITEPAPER.md](WHITEPAPER.md) (design), [DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) (interfaces, Phase 1 subset in §10), [simulate.py](simulate.py) (verified math).
**Language:** American English.

## 0. Purpose

This plan turns the Phase 1 subset of the interface spec
([DLC_ORACLE_SPEC.md](DLC_ORACLE_SPEC.md) §10) into a buildable sequence of
work packages. Phase 1 is the smallest end-to-end slice of SATD: one DLC
vault on Bitcoin Signet, one oracle, manual roll, no real value. It exists to
prove the payout math on a real Bitcoin test network before any rollup,
threshold oracle, or real money is involved.

Every dollar and BTC figure in this plan comes from `simulate.py`. Run
`python3 simulate.py` to reproduce them; no figure here is asserted without a
simulation run behind it (see §9).

## 1. What Phase 1 proves

Three claims, each with a concrete on-chain check:

1. **The payout math executes on Bitcoin.** A vault funded on Signet settles
   exactly as the simulation predicts: mint $10,000 (notional) at entry
   price `P0`, settle at `P1`, and the on-chain split matches
   `user = M / P1`, `HP = 2C - M / P1` in integer satoshis, within 1 satoshi
   of the simulated values (§8 test vectors).
2. **Only the oracle unlocks the right CET.** The vault spends through the
   CET matching the attested price, and no other CET is spendable. An
   attestation for a price outside `[0.5x, 2.0x]` of `P0` is rejected and the
   vault does not settle.
3. **A roll works end to end.** A vault that hits the ±30% trigger settles
   and a new vault opens at the settlement price, with the hedge provider's
   top-up/withdrawal settled in the same flow (§6.2 of the spec).

A fourth demonstration, on the local ledger rather than on-chain: the
insurance-fund draw path on a simulated gap crash (fund pays first, remainder
is a recorded haircut — spec §7).

## 2. Scope

**In scope:**

- One vault, one mint, manual roll, manual settle/redeem — driven by a CLI.
- Single-oracle attestations in the §5.3 message format, signed with a plain
  Schnorr signature (the 5-of-7 FROST set drops in during Phase 2 without
  changing the vault or the message format).
- 301 CETs at 0.5% steps across `[0.5x, 2.0x]` of `P0`, with adaptor
  signatures keyed to the oracle key. Quantization bound verified:
  worst 0.50% at the floor step, 0.25% at the peg (spec §4.2,
  whitepaper §5.5) — the spec's old flat "at most 0.25%" claim was
  wrong below the peg and is corrected there.
- A local ledger stub standing in for the rollup engine (spec §9): it records
  vault state, mints/releases the notional SATD accounting, and tracks the
  insurance fund. It holds no BTC and is replaced by the real rollup in
  Phase 2.
- Acceptance tests that reproduce every §8 test vector on Signet.

**Out of scope (explicitly not Phase 1):**

- The rollup choice (Alpen Strata vs Citrea vs custom BitVM2 rollup) — a
  decision for the project owner; Phase 1 has no rollup.
- Whether BULL2 is a tradable token or internal accounting only — a decision
  for the project owner; Phase 1 treats the hedge provider's position as an accounting
  entry, exactly as the spec does.
- Threshold (5-of-7 FROST) oracle, auto-roll, mint/redeem on a rollup,
  public testnet, bug bounty, audit, formal verification, mainnet — all
  Phase 2 or later.
- Finer CET granularity (0.1%, 1,501 CETs) — a Phase 2 optimization.
- Keeper incentives — spec §11, open question 5. Phase 1 broadcasts CETs
  from the operator's own wallet; who pays keepers in production is decided
  later.
- Any real BTC, any real funds, any mainnet transaction.

## 3. Prerequisites and tooling

| Need | Choice for Phase 1 | Why |
|---|---|---|
| Bitcoin test network | Signet (default public Signet) | Same Taproot/MuSig2/Schnorr rules as mainnet; blocks are fast and free; the standard network for DLC prototypes. |
| Node | `bitcoind` in Signet mode, or a public Signet RPC endpoint | Funding and CET transactions must be observable and broadcastable. A local node is preferred; a public endpoint is acceptable for the prototype. |
| Test coins | Signet faucet | Vaults need real (valueless) test BTC. Faucet availability is a schedule risk (§7). |
| DLC library | `rust-dlc` (candidate) | The maintained DLC implementation with adaptor-signature support. Library choice is an implementation decision (spec §11.3), not a design decision: if `rust-dlc` cannot produce the §8 vectors within 1 satoshi, evaluate an alternative before writing a custom DLC stack. |
| Language | Rust for the vault/oracle code; Python (stdlib only) for the CLI driver and the local ledger | Rust matches the DLC library ecosystem; the CLI and ledger stay in Python so they reuse `simulate.py` directly as the reference implementation of the payout math. |
| Oracle price source | Source A, Source B, Source C, Source D spot APIs (median, 1-hour TWAP, §5.2) | Same four sources as the production oracle set, so the Phase 1 price feed is already the Phase 2 feed with one signer instead of seven. |
| Keys | Fresh testnet keys, generated locally, never reused on mainnet | Phase 1 keys must never hold real value. |

**Reference amounts for the prototype run.** The acceptance run uses the
whitepaper's canonical example so its results compare directly with the
simulation: mint **$10,000 notional at BTC $90,000** (or the live TWAP at run
time, with the vectors recomputed from that entry price). Each side locks
**0.111111 BTC**; total locked **0.222222 BTC**. On Signet these are test
coins; the dollar figures are notional accounting only.

## 4. Repository layout

New code lives under `prototype/`, separate from the design docs and the
simulation, so the spec and `simulate.py` stay the unchanging reference:

```
prototype/
  Cargo.toml / Cargo.lock   # Rust workspace
  satd-vault/src/           # terms.rs, cet.rs, keys.rs, adaptor.rs,
                            # oracle.rs, tx.rs (VaultTerms, CET grid,
                            # MuSig2, adaptor signatures, CET tx builder)
  satd-oracle/              # Phase 1 single-oracle attestation (Python):
                            # attest.py, oracle.py, bip340.py, tests/
  cli/                      # satd.py, ledger.py, vault_address.py, tests/
  regtest/                  # rehearse_wp5.py and its README
  engine/ keeper/ frost/    # Phase 2 prototypes (local emulation)
  tools/                    # socks5_connect_bridge.py
  README.md RUNBOOK.md RUST_DLC_EVALUATION.md SIGNET_ENV_SETUP.md
  WP1_ENVIRONMENT.md
```

(An earlier version of this section listed a planned layout —
`prototype/vault/`, `prototype/oracle/src/`, `cli/vectors.py`,
`prototype/tests/` — that was never what got built. Corrected
2026-12-17 to the verified tree; the dated work log below keeps its
own historical references.)

## 5. Work packages

### WP1 — Signet environment

Set up the test network plumbing and prove coins can move.

**Preparation (done 2026-12-09, no Signet activity yet).** The environment
check ran on the build machine (`python3 scripts/check_signet_env.py`,
4 tests in `tests/test_signet_env.py`): Python 3.12.3 present;
`bitcoind`, `bitcoin-cli`, `cargo`, and `rustc` all absent — WP1 cannot
execute here yet. Install steps, faucet and key rules, and the
acceptance checklist are recorded in
[`prototype/WP1_ENVIRONMENT.md`](prototype/WP1_ENVIRONMENT.md) so the
builder who runs WP1 does not re-discover the starting state. Re-run
the check after installing and confirm all four tools report present
before requesting faucet coins.

1. Run `bitcoind` in Signet mode (or connect to a public Signet RPC).
2. Generate fresh user and hedge-provider testnet keys; fund both from the
   Signet faucet.
3. Send a test transaction between the two wallets and confirm it.

**Acceptance:** both wallets hold faucet coins; a plain payment confirms on
Signet; the operator can inspect any transaction with the node RPC.

### WP2 — Vault terms and CET generation

**Status 2026-12-10:** steps 1–4 done in `prototype/satd-vault` (31 Rust tests, clippy clean):
`VaultTerms` in integer satoshis, the 301-CET grid, MuSig2 aggregation.
The five §8 rows reproduce within 1 satoshi of `simulate.py` (see §9).
**Adaptor signatures (step 3, second half) prototyped 2026-12-10:**
`rust-dlc` 0.8 was evaluated first, per §7 risk 1 — the `dlc` crate
builds but is ECDSA/channel-oriented, and `dlc-manager` 0.8.0 does not
build on rustc 1.100.1 (`lightning` 0.0.125 fails, E0277). Full findings
in [`prototype/RUST_DLC_EVALUATION.md`](prototype/RUST_DLC_EVALUATION.md).
The `musig2` 0.4 adaptor module was then prototyped against a single CET
(the +10% §8 row: user 10,101,010 / HP 12,121,212 sats) in
`prototype/satd-vault/src/adaptor.rs` (6 tests): both parties adaptor-sign
under the MuSig2 aggregate key, the adaptor signature verifies against
the oracle point, adapting with the oracle secret yields a valid Schnorr
signature, and the pair reveals the oracle secret. The signed message is
the prototype CET message (SHA-256 of the canonical CET encoding), not
yet the BIP-341 sighash of a real CET transaction — that is the next
step: a hand-rolled CET builder on `rust-bitcoin` for the funding and
CET transactions.
**CET builder (step 4) done 2026-12-10:** `prototype/satd-vault/src/tx.rs`
(12 tests) builds the P2TR funding output to the Taproot-tweaked MuSig2
aggregate key, the CET transactions spending it, and the real BIP-341
sighash (key-path spend, `SIGHASH_DEFAULT`) that the adaptor signatures
now sign — verified two ways (the `bitcoin` crate's `SighashCache` and a
hand-built BIP 341 preimage, agreeing exactly), with the full adaptor
round trip over the real sighash under the tweaked aggregate key. The
tweak is computed three ways (manual tagged-hash, `bitcoin` crate,
`musig2` taproot tweak) and all three agree, pinned to the BIP 341
wallet test vector. Fee rule (prototype decision, recorded for WP5):
the CET pays the user exactly the §8 payout and the miner fee comes out
of the HP's share, so with fee 0 the CET reproduces the §8 rows exactly.
Measured CET size: 137 vB unsigned, 154 vB signed. Fixture fix found by
this step: the `HP_PK` test constant was not a curve point at all (its
x-coordinate is a quadratic non-residue) — corrected to the real 2G and
pinned by a regression test deriving both test keys from secrets 1 and 2.
Next: the funding transaction from real Signet UTXOs (needs faucet coins),
then WP3 oracle service.

Implement spec §3 and §4.2 in Rust.

1. `VaultTerms` struct with every field of the §3 table
   (`vault_id = sha256(user_pubkey ‖ hp_pubkey ‖ P0 ‖ M ‖ created_at)`,
   `C_sats = floor(M_cents / P0_cents * 1e8)`, maturity `created_at +
   604800`, roll trigger 3,000 bps, range 5,000–20,000 bps, fees 10 bps
   mint/redeem, stability fee 300 bps annual default).
2. MuSig2 aggregate key for the Taproot 2-of-2 funding address (§4.1).
3. Generate the 301 CETs at 0.5% steps across `[0.5x, 2.0x]` of `P0`,
   each pre-signed with an adaptor signature keyed to the oracle key.
4. Unit tests: for the canonical example ($10,000 at $90,000) every CET's
   split matches `simulate.py`'s `settle()` within 1 satoshi.

**Acceptance:** all 301 CETs generated offline; the five §8 settlement rows
reproduce exactly — −10% → user 0.123457 BTC / HP 0.098765 BTC; +10% →
0.101010 / 0.121212; −50% floor → 0.222222 / 0.000000; +100% cap →
0.055556 / 0.166667; +30% → 0.085470 / 0.136752. CETs for prices outside
the range do not exist.

**Outcome-bound adaptor correction, 2026-12-13 (premise check).**
The prototype encrypted every CET under the oracle's long-term
public key, so settling meant revealing the oracle secret itself —
unlocking all 301 CETs of every vault on that key. That is not a
DLC. `satd-vault/src/oracle.rs` now implements the standard
construction: the oracle announces an event nonce point `R` before
funding, each CET is encrypted under the outcome point
`T(m) = R + e(m)*P` for its price step `m`, and the oracle's
BIP-340 attestation signature scalar `s` (with `s*G = T(m)`) adapts
exactly that step's CET. Signers never receive any oracle secret;
the signing APIs take the adaptor point, adaptation takes the
attestation scalar. Tests (39 Rust, clippy clean) prove the
attestation is a valid BIP-340 signature under libsecp256k1
verification, a neighbouring step's attestation adapts nothing, and
the raw oracle secret adapts nothing. The regtest roll-chain
rehearsal re-ran 39/39 under the new scheme, its negative control
now a neighbouring-step attestation rejected by consensus. Spec
section 4.2 corrected to match. Remaining oracle-integration gap:
the WP3 attestation service still signs its section 5.3 JSON
message with a fresh nonce per attestation; wiring it to announce
`R` per vault and attest the outcome message is the next WP3/WP5
join, still behind faucet coins for the Signet run itself.
**WP3/WP5 join done 2026-12-13:** the Python oracle service now
announces `R` per vault (`attest.py announce`, one event per vault,
nonce secret outside the repo at mode 0600), attests the nearest
CET step's outcome message with that nonce (`attest-outcome`,
publishing the §5.3 price attestation alongside; a crafted
rehearsal price is labelled as such and carries no TWAP evidence),
and verifies outcome attestations against the announcement
(`verify-outcome`: vault/key/nonce match, nearest step, BIP-340
valid, `s*G == T(m)`). The event is burned before the signature is
released — a second outcome under one nonce would leak the oracle
secret, so it is refused always (spec §5.3 now states this and its
consequence for the §5.4 conflict row). Cross-checked byte for
byte against the Rust crate (canonical terms, oracle secret 3,
nonce secret 4, step 120: same vault id, outcome message, adaptor
point and signature); 32 oracle tests. WP5 itself still needs
faucet coins.

### WP3 — Single-oracle attestation service

Implement spec §5.2 and §5.3 with one signer.

1. Fetch spot BTC/USD from Source A, Source B, Source C, Source D; median of
   available sources; discard any source more than 1% from the median.
2. Compute the 1-hour TWAP (60+ one-minute samples), rounded to the nearest
   cent.
3. Emit the §5.3 attestation JSON (canonical, keys sorted, no whitespace)
   with `attestation_type` `settlement`, `roll_check`, or `maturity`, and
   sign its SHA-256 with a plain Schnorr signature under the oracle key.
4. Reject (do not sign) any price outside the vault's `[0.5x, 2.0x]` range
   and any TWAP window that does not end within 10 minutes of signing.

**Acceptance:** the service produces a valid attestation for the live TWAP;
an independent verifier (the CLI) recomputes the hash, checks the
signature against the oracle public key, checks the price is inside the
vault range, and checks the TWAP window is fresh — all four checks from
§5.3 — before any CET is broadcast. The §8 staleness vectors are part of
the acceptance set: the service must reproduce the attested TWAP for the
-30% crash hour ($76,500) and the verifier must confirm the payout it
implies ($8,235.29 to the user at a true $63,000), so the lag the design
discloses is the lag the code produces. The service also computes and
logs the 15-minute TWAP alongside the 1-hour TWAP on every attestation
(spec §11.6, candidate (a)) — it is not used for settlement in Phase 1,
but the Phase 2 staleness decision must be made from real attestation
data, not only from the simulation, so both numbers must exist in the
Signet run's logs. The service logs the same evidence for the two
measurements added in 2026-12-09: the four source prices, the attested
median, and every discard decision (spec §5.2, whitepaper §5.7), and it
records in the runbook which circuit-breaker reading it implements —
within-window or hour-over-hour (spec §5.4, whitepaper §5.6) — so the
two are never confused in an incident.

### WP4 — CLI lifecycle driver and local ledger

Implement the Phase 1 subset of spec §9 as a Python CLI plus a local ledger.

1. Commands: `propose`, `fund`, `activate`, `settle`, `roll`, `redeem`,
   `status`. Each command moves the vault through exactly the states in the
   §2 state machine (`PROPOSED → FUNDED → ACTIVE → SETTLING → SETTLED`,
   with `ROLLING → ACTIVE` on a roll); no other transition is possible.
2. `fund` verifies both funding transactions are confirmed (1 confirmation
   on Signet) before `activate` mints the notional SATD minus the 0.10%
   mint fee.
3. `roll` settles the old vault at the attested `P1`, opens the new vault at
   `P0_new = P1`, and settles the hedge provider's difference in the same
   flow: withdraw on a rise, top up on a fall. If the HP cannot top up, the
   roll fails closed — the vault settles and does not reopen, and the user's
   SATD is redeemable immediately (spec §6.2).
4. The local ledger records vault state, fees, the insurance fund balance
   (50% of mint/redeem fees + 20% of the stability fee), and any haircut.
   It is accounting only; it never holds BTC.

**Acceptance:** a full manual cycle runs from the CLI with no hand-edited
state: propose → fund → activate → settle → roll → settle. Every state
transition is logged with the vault id, the attestation, and the Signet
transaction id.

**Status 2026-12-11: done locally** (`prototype/cli/`, 15 tests, all
passing; see `prototype/cli/README.md`). The cycle runs across vaults
(settle one vault; roll a second into a third and settle it — a settled
vault cannot also roll). Funding verification reads confirmations from
the local Signet node in `--mode signet`; until faucet coins exist the
tests and demo use `--mode offline-fixture`, whose `fixture-` txids and
recorded mode can never pass as Signet transactions. That mode proves
the state machine and the math only — the on-chain leg of this
acceptance criterion is WP5. Settlement pays the nearest 0.5% CET step
with the same integer math as `satd-vault` (the five §8 rows reproduce
exactly); a roll records the HP difference in satoshis (+30%: withdraw
5,127,993 sats net of the 212-sat CET fee; −30%: top up 9,524,021 sats including that fee) and fails closed when the
HP cannot top up. No roll fee is charged (open question 11.7).

**Funding-binding guards, 2026-12-12 (premise check on the WP5
bottleneck, width frozen):** funding was booked on a bare txid — the
same txid could fund both sides and a second vault (minting twice
against one lock), signet mode checked only a confirmation count,
never that the tx paid this vault, and identical or non-point keys
proposed fine. Now `propose` validates the keys and derives/records
the bound Signet P2TR funding address (`prototype/cli/vault_address.py`,
BIP 327 KeyAgg + BIP 341 tweak + BIP 350 bech32m, golden-pinned
against `satd-vault` tx.rs: secret-1/2 keys -> `tb1p405nwnn...`);
`fund` re-derives it, requires signet output evidence (exactly one
output of exactly the collateral to that address, read from the
node by the CLI), and enforces one-txid-one-role-one-vault across
funding and CET txids; roll successor funding is pre-validated
before the old vault settles; `status` flags `duplicate_txids` /
`unbound_vaults`. CLI suite 20 -> 26 tests. Recorded divergence for
WP5: spec section 3's two funding transactions (two C outputs) vs
the Rust CET builder's single 2C funding output — WP5 needs a joint
funding tx or a two-input CET built before it can settle; not
decided here. **Resolved 2026-12-12 (same day, next loop):** the
two-input CET is built (`cet_tx_two_inputs` +
`sign_cet_tx_adaptor_two_inputs` in `tx.rs`, 5 new tests, 36 Rust
total, clippy clean). It spends [user C UTXO, HP C UTXO] at the one
vault address and pays the section 8 split (fee from the HP share);
guards reject a shared outpoint, unequal sides, a joint 2C prevout,
and a prevout paying elsewhere. Each input gets its own adaptor
signature (the BIP-341 sighash commits to the input index; both
sighashes cross-checked against the hand-built preimage, and one
oracle secret adapts both — the other input's signature does not
verify). Four distinct nonce seeds are required and identical
seeds are rejected: reusing a MuSig2 nonce across the two sighashes
would leak a signer's secret key. Measured size 178 vB unsigned /
212 vB signed — the CET WP5 broadcasts; the single-input 137/154 vB
figures describe the joint-output shape only. Spec section 4.2 and
the appendix footprint now state the two-input shape. WP5's only
remaining blocker is faucet coins (wallets re-checked 2026-12-12:
0.00000000 BTC each, node restarted, block 0).

**Oracle-key pinning, 2026-12-12 (premise check on the WP5
bottleneck, width frozen):** the oracle key was recorded at propose
time but never checked — settle/redeem/roll/gap-default verified the
attestation against whichever `--oracle-pubkey` the caller handed in,
and `oracle_set_id` is only a field inside the signed JSON, so a fresh
key could copy the vault's set id, sign a fake price, and pin itself
(reproduced: forged settlement at the $45,000 floor accepted, user
takes all 22,222,222 sats in the ledger). The on-chain CET still
needed the real oracle secret, but ledger settlement, rolls, and the
insurance-fund draw did not. Now `_verify_attestation` requires the
supplied key to equal the key bound at propose time (whose hash must
match the recorded set id), verifies against the pinned key, and
refuses unpinned/tampered records state-unchanged; `status` flags
`oracle_unpinned_vaults`. CLI suite 26 -> 29 tests.

**CET-evidence binding, 2026-12-12 (premise check on the WP5
bottleneck, width frozen):** funding evidence was bound to the vault
address, but settlement booked any well-formed `--cet-txid` — or
none — so a Signet-funded vault settled in the ledger (redeem fee
charged, insurance fund drawable on a gap default, roll successor
opened) against a CET that may not exist, may spend other UTXOs, or
may pay anyone any split, while the real lock sat untouched
(reproduced: bogus txid `ef`x32 accepted, vault SETTLED at the +10%
row). Now the recorded funding mode decides, never a caller flag:
Signet vaults settle/redeem/roll/gap-default only against node-read
CET evidence (>= 1 confirmation, exactly the two funding outpoints
as inputs, user paid exactly the CET payout at the payout address
derived from the recorded user key, HP at most its share at the HP
payout address with the difference recorded as the miner fee; a
missing HP output only at the floor, HP share 0), and fixture
vaults accept only `fixture-` CET ids. Payout addresses are
recorded at propose time, re-derived at verification, and
cross-pinned between `vault_address.py` and `tx.rs` for the
secret-1/2 keys; `status` flags
`settled_without_cet_evidence_vaults`. CLI suite 29 -> 35 tests.

### WP5 — End-to-end acceptance run on Signet

Execute the canonical scenario live and compare against the simulation.

1. Mint $10,000 notional at the live TWAP entry price; fund both sides;
   activate.
2. Wait for (or simulate by choosing a settlement time when) the price has
   moved, then settle at the attested TWAP and verify the on-chain split
   against `simulate.py` within 1 satoshi.
3. Execute a roll at the ±30% trigger (or a manual roll at a smaller move
   for the first run, clearly labeled as a manual roll, not a trigger
   roll): verify the new vault opens at `P0_new = P1`, each side locks
   `M / P1` BTC, and the HP's withdrawal/top-up matches the simulation.
   Reference numbers for a +30% roll from $90,000: new vault at $117,000,
   each side locks 0.085470 BTC, HP withdraws 0.051282 BTC ($6,000 profit).
4. Run the two-leg roll chain ($90,000 → $117,000 → $81,000) and verify the
   HP's net P&L against the **quantized** expectation, not the
   exact-price figure: `simulate.py`'s `roll_chain` gives **−$153.85**
   on $10,000 notional (injected $16,153.85, withdrew $6,000) at exact
   prices, but on-chain the second leg attests $81,000 and settles on
   the nearest CET grid step, $80,730, paying the user 12,386,969 sats
   ($10,033.44 at $81,000) — a $33.44 quantization transfer from the HP
   (spec §4.2) — and the HP also bears the CET and relock fees. At
   1 sat/vB the rehearsed chain nets **−$188.19** = −$153.85 −
   $33.44 quantization − $0.90 HP-borne fees (residual $0.0028). The
   chain P&L is the sum of per-leg 2x returns, not 2x the total move.

**Acceptance:** the §8 test-vector rows reproduce on Signet; the roll chain
reproduces; every Signet transaction id is recorded in `RUNBOOK.md` with the
expected vs actual split.

**Regtest rehearsal DONE 2026-12-12, extended to the full roll chain
2026-12-13** (`prototype/regtest/rehearse_wp5.py` +
`prototype/satd-vault/examples/regtest_cet.rs`, test keys 1/2/3 only):
the exact WP5 on-chain leg on a throwaway local regtest node — vault 1
at $90,000 (each side locks C = 11,111,111 sats in its own confirmed
transaction), the two-input CET for the +30% roll trigger
adaptor-signed under the outcome point, adapted with the attestation
scalar, broadcast, mined, and
checked output by output (user 8,547,009; HP 13,675,213 minus the
212-sat fee; 212 vB); negative control: the same CET adapted with a
neighbouring-step attestation is rejected by `testmempoolaccept` (Invalid
Schnorr signature). Both sides then re-lock from their CET payout
outputs into vault 2 at $117,000 (C2 = 8,547,008 sats; HP withdraws
5,127,793 sats as change), vault 2 settles at an attested $81,000 on
the $80,730 grid step (user 12,386,969; HP 4,707,047 minus fee), and
both sides re-lock into vault 3 at $81,000 (C3 = 12,345,679 sats; HP
tops up 7,639,144 sats). 39/39 checks passed; HP net P&L −$188.19
decomposes as in step 4 above. Same keys every leg means the same
vault funding address every leg (the MuSig2 aggregate is a pure
function of the party keys) — the legs are linked on-chain, and fresh
keys per vault are a Phase 2 privacy question, not a Phase 1
correctness issue (funding/CET evidence binds outpoints, not addresses
alone). This proves the transaction shapes, witnesses, and roll
satoshi flows under real consensus rules; it proves nothing about
Signet — WP5 itself still needs faucet coins, and the same builder
produces the CET for the real Signet funding outpoints when they
arrive.

**Refund transaction DONE 2026-12-13** (`satd-vault/src/tx.rs`
`refund_tx_two_inputs` + `sign_refund_tx_two_inputs`, plain MuSig2
co-signing in `adaptor.rs`): the spec's timeout path (section 4.3,
7 days without attestation; section 5.5) had no transaction behind
it — a dead oracle would have locked both collaterals in the 2-of-2
forever. The refund spends both funding UTXOs and returns each side
its `C` minus an explicit per-side fee share (the 50/50 split),
co-signed at setup with no oracle secret; `nLockTime` is the
caller-chosen `refund_locktime` height (zero refused — an
immediately-valid refund would unwind the vault before maturity),
input sequences are ENABLE_LOCKTIME_NO_RBF (final sequence would
disable the locktime), and the sighashes commit to the locktime so
neither party can move it earlier (tested). Dust outputs refused
(P2TR 330 sats). Signed refund measures 212 vB, same shape as the
two-input CET. 42 Rust tests (was 39), clippy + fmt clean. WP5
itself still needs faucet coins (wallets re-checked 2026-12-13:
0 sats both sides).

**Whole-grid CET pre-signing gate DONE 2026-12-13**
(`satd-vault/src/tx.rs` `presign_all_cets_two_inputs` +
`verify_presigned_cets`): until now the crate signed one CET at a
time and nothing proved the other 300 existed or verified — after
funding, a party refusing to co-sign a missing CET leaves only the
refund timelock. The gate pre-signs all 301 steps (both inputs,
each under its own outcome point), verifies every adaptor
signature before returning, and the counterparty re-verifies the
received set with no secret keys (exact grid order, each
transaction rebuilt from terms/prevouts/capped fee, announcement
points, both signatures) before broadcasting funding. Signer keys
must match the terms and both prevouts must pay the vault
aggregate address; zero/equal master nonce seeds and a degenerate
announcement (nonce = oracle key) are refused; per-signing nonce
seeds derive from the master seed bound to vault, step and input.
Fee capped at the HP share per CET, so the floor CET (HP share 0)
carries fee 0 and a zero-value HP output — it will not relay
as-is; who pays at the floor is a recorded open WP5 question, not
decided here. Floor/+10%/cap CETs adapt with their own attestation
in tests; a neighbouring step's attestation adapts nothing.
45 Rust tests (was 42), clippy + fmt clean. WP5 itself still
needs faucet coins.

**CET completion DONE 2026-12-13** (`satd-vault/src/tx.rs`
`complete_presigned_cet`): adapting a pre-signed CET with the
attestation scalar and attaching both key-path witnesses existed
only as ad-hoc code in the regtest example, with nothing checking
the result before broadcast. The library now completes fail-closed:
the payout must be exactly a grid step, the transaction must equal
the CET rebuilt from terms/prevouts/fee (tampered payout or fee, or
an already-witnessed transaction, is refused), the adaptor point
must be the announcement's point for that outcome and both adaptor
signatures must verify, and each adapted signature must verify over
its input sighash under the Taproot-tweaked aggregate key — a
neighbouring step's attestation or the oracle's long-term secret
adapts to an invalid signature and is refused. A CET that would not
relay as built (zero fee or a dust output — the floor CET, fee
capped to 0 with a zero-value HP output) is refused here rather
than handed to the operator dead; who pays at the floor stays the
recorded open question. The +10% CET completes at 212 vB (user
10,101,010; HP 12,121,212 minus the 200-sat fee). 47 Rust tests
(was 45), clippy + fmt clean. WP5 itself still needs faucet coins
(node restarted 2026-12-13, wallets re-checked: 0 sats both sides).

**Refund rehearsed under consensus 2026-12-13**
(`prototype/regtest/rehearse_wp5.py` refund leg +
`regtest_cet refund`): the timeout refund existed only as library
code and unit tests; the rehearsal now runs it on the regtest node
against vault 3's live funding UTXOs (C3 = 12,345,679 sats/side).
Co-signed at setup with no oracle secret, locktime 5 blocks out:
`testmempoolaccept` rejects it as `non-final` before the locktime,
accepts it at the locktime, and it confirms returning each side
12,345,573 sats (C3 minus the 106-sat per-side fee share, 212 vB).
Rehearsal is now 45/45 checks. This proves the dead-oracle exit
under real consensus rules; WP5 itself still needs faucet coins.

**Received-refund verification DONE 2026-12-13**
(`satd-vault/src/tx.rs` `SignedRefund` + `verify_signed_refund` +
`complete_signed_refund`): the CET set had a counterparty check
before funding, the refund did not — a party could hand over
signatures over a different transaction (an earlier locktime, or
outputs paying itself both collaterals) and the receiver would
learn only when broadcasting after the oracle died, with the
funding already locked in the 2-of-2. The co-signed refund is now
a typed value recording locktime and per-side fee shares;
`verify_signed_refund` re-checks it with no secret keys (agreed
locktime/fees, transaction equal to the refund rebuilt from the
terms and the two agreed funding outpoints in order — tampered
outputs, redirected payout script, final sequences that would
disable the locktime, or pre-attached witnesses all fail — and
both signatures over their input sighashes under the tweaked
aggregate key; swapped-input and foreign-locktime signatures
refused). `complete_signed_refund` attaches the witnesses only
after that verification and refuses a zero-fee refund that would
not relay; the regtest example completes through it. Signing now
also enforces the terms' party keys and the vault funding script
and verifies its own signatures, as the CET pre-signing gate
does. 49 Rust tests (was 47), clippy + fmt clean, rehearsal still
45/45. WP5 itself still needs faucet coins (wallets re-checked
2026-12-13: 0 sats both sides, node at Signet block 0).

**Floor-CET fee waterfall DONE 2026-12-13** (`satd-vault/src/tx.rs`
`cet_outputs`/`cet_fee_sats` + `prototype/cli/ledger.py`
`_cet_waterfall`): the recorded open WP5 question — who pays the CET
fee at the floor, where the HP share is 0 and the capped-fee CET
carried fee 0 with a zero-value HP output no node relays — is closed
as a prototype decision. Fee waterfall: HP share first (user paid the
exact §8 payout wherever that share can carry the fee), a dust HP
remainder (≤330 sats) omitted and folded into the fee, any fee beyond
the whole HP share from the user's share. The floor CET now completes
as a single user output of `2C - fee` (canonical: 22,222,010 sats at a
212-sat fee, 169 vB signed vs 212 vB two-output); every one of the 301
pre-signed CETs relays (nonzero fee, no dust output, conservation
checked per step). The ledger evidence check mirrors the waterfall:
the implied fee must reproduce the observed outputs exactly, so the
floor split books and a fee taken from the user while the HP share
could carry it is refused. Spec §4.2 records the rule. WP5 itself
still needs faucet coins.

**CET outpoint binding DONE 2026-12-13** (`satd-vault/src/tx.rs`
`verify_presigned_cets` + `complete_presigned_cet`): the refund
gate bound its agreed funding outpoints, the CET gate did not —
both CET functions rebuilt the transaction from the received
set's own inputs, so any internally consistent set verified,
including one pre-signed over foreign outpoints that will never
be this vault's funding UTXOs (reproduced: a grid over
`cc…:7`/`dd…:9` verified and its +10% CET completed). The same
vault address recurs whenever the party keys do, so another
vault's funding outputs are plausible-looking inputs; funding
broadcast against such a set could never settle by CET, leaving
only the refund timelock. Both functions now take the two agreed
funding outpoints (in order, mirroring `verify_signed_refund`)
and rebuild from those: foreign, swapped, or one-side-foreign
outpoints are refused at verification and at completion. 49 Rust
tests, clippy + fmt clean, 119+35+32 Python tests, `simulate.py`
exit 0, rehearsal still 45/45. WP5 itself still needs faucet
coins (node restarted 2026-12-13, Signet block 0, wallets
re-checked: 0 sats both sides).

**Terms binding DONE 2026-12-13** (`satd-vault/src/tx.rs`
`vault_internal_key` / `vault_funding_script` /
`vault_funding_address`): the gates above bound outpoints,
payouts and signatures, but the funding output itself trusted a
caller-supplied internal key — a foreign single-party key locked
`C` to someone else at exactly the right amount (reproduced), the
CET/refund builders only required both prevouts to share one
script (two foreign-script prevouts built fine), and the direct
CET signers signed under whatever secrets they were handed
(foreign and role-swapped secrets produced well-formed adaptor
signatures under the wrong aggregate). Funding outputs and the
vault address now derive from the terms alone (recorded party
keys parsed as points, identical keys refused); every CET/refund
builder checks each prevout against the aggregate script derived
from the party keys; and both direct CET signers refuse foreign
or role-swapped secrets pre-signing, as the refund signer and
the pre-signing gate already did. 50 Rust tests, clippy + fmt
clean. WP5 itself still needs faucet coins (wallets re-checked
2026-12-13: 0 sats both sides, node at Signet block 0).

**Partial-funding refund DONE 2026-12-13** (`satd-vault/src/tx.rs`
`partial_refund_tx` / `sign_partial_refund_tx` /
`verify_signed_partial_refund` / `complete_signed_partial_refund`,
`VaultSide`): spec section 3's setup failure mode — only one side
funds — had no transaction behind it. The joint refund and all
301 CETs spend both funding UTXOs, so with the HP side missing
none of them can ever confirm and the funded side's `C` would sit
in the 2-of-2 forever if the counterparty disappears. Each side
now also co-signs a single-input partial refund at setup (before
either funding tx is broadcast; spec section 3 step 3 now states
the order explicitly): spends only its own funding outpoint,
returns `C` minus its fee to its payout address, same
`refund_locktime` as the joint refund so it never unwinds a live
vault earlier than the timeout path could. Verify/complete
mirror the joint refund's fail-closed gates (side, outpoint,
locktime, fee, output script/amount, sequence, witness shape,
signature; zero fee refused at completion). 111 vB signed.
Regtest rehearsal gained the lone-lock leg (user locks C3, HP
never funds, partial refund non-final before locktime, confirms
after returning C3 − 200 sats): 52/52 checks. 52 Rust tests,
clippy + fmt clean. WP5 itself still needs faucet coins.

**Refund locktime bound to maturity + 7 days DONE 2026-12-13**
(`satd-vault/src/terms.rs` `refund_locktime_height` +
`satd-vault/src/tx.rs` `validate_refund_locktime`, enforced by the
joint and partial refund sign/verify gates): the locktime was any
nonzero caller-chosen height — reproduced with height 1 signing and
completing, a refund valid immediately, so the losing side could
unwind at `C` per side instead of settling; a far-future height was
the mirror failure, locking both collaterals far past the timeout
if the oracle dies. The spec's two readings are reconciled: one
shared height for the joint and both partial refunds (a partial
unlocking earlier could unwind a live vault), derived from the
current height and wall-clock time to estimate an unlock at
maturity + 7 days (section 4.3), rounded up at the 600-second
target interval; signing and pre-funding verification refuse a
past height, an estimate before maturity + 7 days, or an estimate
more than 48 hours past it. Completion at or after the locktime
does not re-check the window. Stale terms (unlock already passed)
are refused at derivation. Regtest rehearsal passes its compressed
clock explicitly (five blocks standing in for the 14 days).
54 Rust tests, clippy + fmt clean. WP5 itself still needs faucet
coins (wallets re-checked 2026-12-13: 0 sats both sides).

**Terms re-derivation DONE 2026-12-13** (`satd-vault/src/terms.rs`
`VaultTerms::validate`, enforced at the `tx.rs` choke points;
`prototype/cli/ledger.py` `_terms_mismatches`/`_require_terms`):
every gate bound its inputs to the terms, but the terms themselves
were trusted as recorded — reproduced in the ledger, editing
`collateral_sats_per_side` and `total_sats` down 10x funded against
Signet evidence matching the edited amount and activated a full
$10,000 mint against a tenth of the lock, with `status()` flagging
nothing; the Rust struct's public fields allowed the same edit.
Derived fields (vault id, collateral, total, maturity, fee/range
constants, funding/payout addresses, oracle pin) now re-derive
from the primitives before funding, signing, verification,
activation, settlement, roll, or an insurance-fund draw, in both
implementations; `status()` flags `terms_mismatch_vaults`, and
cancelling a bad record stays allowed. Proposal also refuses
dust collateral (≤330 sats a side — the funding output could
never relay) and collateral beyond the money supply, and a roll
whose successor lock would be dust fails closed like an HP that
cannot top up. 56 Rust tests, 40 CLI tests. WP5 itself still needs
faucet coins (node restarted 2026-12-13, Signet block 0, wallets
re-checked: 0 sats both sides).

**Trigger gate DONE 2026-12-13** (`prototype/cli/ledger.py`
`_require_trigger` + attestation-type binding in
`_verify_attestation`; spec section 6.1): every gate bound its
inputs to the terms, but no gate checked *why* a vault may leave
ACTIVE — reproduced, a routine hourly `roll_check` attestation
settled a vault fee-free one hour after creation (evading the
redeem fee and unwinding the hedge at the caller's chosen moment),
and a +1% move rolled it on day zero, re-centring the range. Now
`settle` needs a `maturity` attestation at or after `maturity_at`,
`roll` needs the +/-30% trigger (`roll_check`/`settlement`) or
maturity, `redeem` stays the user's anytime exit on a `settlement`
attestation, and `default` authorizes only the fund draw; every
settlement records its trigger. The WP5 manual settle/roll at a
smaller move survives only as an explicit, recorded label (CLI
`--manual`, trigger `manual` in the settlement record), never as a
silent default. 45 CLI tests (was 40). WP5 itself still needs
faucet coins (node at Signet block 0, wallets re-checked
2026-12-13: 0 sats both sides).

**Attestation window/source gate DONE 2026-12-13**
(`prototype/satd-oracle/oracle.py` `verify_attestation` +
`build_attestation`; spec section 5.3): the four checks bound the
price, signature, freshness and source count, but trusted two
declared fields — reproduced, a signed 60-second TWAP window (a
near-spot price with none of the 1-hour window's manipulation
resistance), a signed 24-hour window (a day-stale average), and
one source listed three times as "3 of 4" all passed every check,
because the verifier only required the span to match whatever
`twap_window_seconds` the attestation declared and counted list
entries, not distinct sources. The verifier now requires the
spec window exactly (3600s for v0.1) and at least 3 distinct
sources with no duplicates; the builder refuses to sign a
non-spec window, a span mismatch, or a duplicated/short/unknown
source list, so the service cannot issue what the verifier must
refuse. 35 oracle tests (was 32), 119 Python + 45 CLI + 56 Rust
tests, `simulate.py` exit 0. WP5 itself still needs faucet coins.

**TWAP sample-density gate DONE 2026-12-13**
(`prototype/satd-oracle/oracle.py` `require_twap_density`, called by
both signing paths in `attest.py`; spec section 5.2): the spec
requires sampling at least once per minute (60+ samples), but
nothing enforced it — reproduced, two endpoint samples attested the
crash-hour $76,500 exactly and a 25-minute hole attested $82,125,
both signed as 1-hour TWAPs, because `twap()` interpolates linearly
across any gap; whoever controls the endpoints controls the price.
Both `attest` and `attest-outcome` now refuse to sign with fewer
than 60 distinct samples in the window or any gap over 120 seconds
(one missed minute tolerated for sampler jitter); duplicated rows
cannot inflate the count. 39 oracle tests (was 35). WP5 itself
still needs faucet coins.

**TWAP sample-set strictness DONE 2026-12-13**
(`prototype/satd-oracle/oracle.py` `require_twap_density` +
`prototype/satd-oracle/attest.py` `_load_samples`; spec section
5.2): density counted distinct timestamps, but `twap()`
trapezoided through both prices at a repeated timestamp —
reproduced, one appended row at twice the price moved a flat
$90,000 hour to $90,750, more than one 0.5% CET step, with the
density gate green; the loader also coerced a bool timestamp to
1, truncated a float timestamp, accepted a string price, NaN,
and duplicated JSON keys keeping the last value. The signing
gate now refuses any repeated timestamp, non-integer timestamp,
or non-finite/non-positive price in the sample set, and the
loader reads each row exactly as written or refuses to sign.
42 oracle tests (was 39). WP5 itself still needs faucet coins
(wallets re-checked 2026-12-13: 0 sats both sides, node
restarted, Signet block 0, 0 peers).

**Verifier malformed-input refusal DONE 2026-12-13**
(`prototype/satd-oracle/oracle.py` `verify_attestation` +
`verify_outcome_attestation`, `prototype/cli/ledger.py`
`_verify_attestation`; spec section 5.3): the verifiers raised on
malformed input instead of refusing it — reproduced, a non-object
attestation raised `AttributeError` and unhashable source entries
(`[["coinbase"]]`, `[None, None]`) raised `TypeError` out of
`verify_attestation`. The ledger re-verifies recorded
attestations inside `status()`, which must flag hand-edited state
and never crash on it, so one edited settlement record froze
every transition and the status report. Malformed input is now a
failure string like every other rejection; the attestation,
outcome, and announcement field sets are exact (an extra field
is unaudited signed content no check reads), `version: true` no
longer passes as version 1, ids must be lowercase hex, and the
outcome verifier binds the recorded `p0_usd_cents` to the vault
P0. 44 oracle tests (was 42), 84 CLI + 119 Python tests,
simulate.py exit 0. WP5 itself still needs faucet coins (wallets
re-checked 2026-12-13: 0 sats both sides, node Signet block 0,
0 peers).

**Stability-fee period gate DONE 2026-12-13**
(`prototype/cli/ledger.py` `accrue_stability_fee` +
`_activation_mismatches`; spec section 7): the accrual day count
was a bare caller declaration with no clock and no record —
reproduced, a just-activated $10,000 vault accrued 7 days twice
and then 36,500 days, booking a $30,000 fee with $6,007.30 to
the insurance fund, `status()` clean. Accrual now charges only
whole days already elapsed since activation, periods run
contiguously from the activation event and are recorded on the
fee entry, each amount re-derives from the cumulative 300 bps
formula (splitting an accrual cannot change the total), `now`
follows the verification-clock rule, and a period-less pre-guard
entry flags `activation_mismatch_vaults`. 76 CLI tests (was 72).
WP5 itself still needs faucet coins (wallets re-checked
2026-12-13: 0 sats both sides, node at Signet block 0).

**Proposal-window gate DONE 2026-12-13**
(`prototype/cli/ledger.py` `fund`/`activate`/`propose` +
`_funding_mismatches`/`_activation_mismatches`; spec sections
2-3): the 24 h proposal timeout was enforced nowhere —
reproduced, a vault proposed 30 days in the past funded and
activated today and settled at the maturity trigger the same
day, stale-P0 collateral with no hedge period run, `status()`
clean; a float mint also truncated into a record that failed
its own terms re-derivation. Funding now lands within 24 h of
`created_at`, activation at/after funding and before maturity,
wall-clock for Signet and rehearsal-only for offline-fixture
(CLI `fund`/`activate --now`); an expired proposal is cancelled
and re-proposed at a fresh P0. Edited funding/activation event
timestamps outside the windows flag the mismatch lists;
non-integer terms are refused at proposal. Aged Signet vaults
in tests now enter as historical records, since live
fund/activate refuse a backdated clock. 81 CLI tests (was 76).
WP5 itself still needs faucet coins.

**Roll successor dry-run DONE 2026-12-13**
(`prototype/cli/ledger.py` `roll`/`fund`): successor funding was
pre-validated only for txid reuse and output address/amount, so
zero/bool confirmations, an unknown or mode-downgraded successor
(Signet rolling into an offline-fixture successor minted against
no lock), a fixture txid without the prefix, a missing/extra
`new_funding` key, a bad vout, a successor id collision, or a
non-integer `hp_available_topup_sats` (compared only after the
transitions) failed inside `fund()`/`propose()` after the old
vault had settled — successor PROPOSED or absent, SATD neither
rolled nor marked redeemable (all reproduced). `roll` now
dry-runs the real propose/fund/activate on a clone before any
transition (successor mode must match the old vault's), so a
refusal leaves the old vault ACTIVE; `fund` refuses non-string
txids and bool/float confirmations instead of truncating or
crashing. 82 CLI tests (was 81). WP5 itself still needs faucet
coins (wallets re-checked 2026-12-13: 0 sats both sides, node
at Signet block 0, 0 peers).

**Writer-boundary strictness DONE 2026-12-13**
(`prototype/cli/ledger.py` `_verify_cet_evidence` /
`seed_insurance_fund_sats`): the evidence and seed writers could
book records their own re-derivation condemned, or crash raw —
CET evidence with bool confirmations (`True == 1`) settled a
Signet vault into a record `status()` flagged as a settlement
mismatch, a bool `vout` matched the vout-1 funding outpoint
through the checker itself, extra evidence/input/output keys
were silently dropped, and non-dict evidence/inputs/outputs or
a non-string CET txid raised `AttributeError`/`TypeError`
instead of refusing; the fund seed truncated bool/float sats
to 1 and a non-string note or negative/float `now` booked a
seed its own checker flagged, freezing the fund (all
reproduced). Evidence is now exact-shape with strict integer
types (checker included, for hand-edited state), and the seed
takes only a positive integer amount within the money supply,
a string note, and a non-negative integer time; every refusal
is a `LedgerError`, state unchanged. 84 CLI tests (was 82).
WP5 itself still needs faucet coins (wallets re-checked
2026-12-13: 0 sats both sides, node at Signet block 0).

**Ledger/attestation file-loader strictness DONE 2026-12-13**
(`prototype/cli/ledger.py` `_load_ledger_file`,
`prototype/cli/satd.py` `_load_attestation`): both files were
read with plain `json.load` — a ledger file carrying two
`"vaults"` objects loaded with the second silently replacing
the first (the file an auditor reads is not the state operated
on, and `status()` cannot flag what the parser discarded), a
non-object file crashed with `AttributeError`, a file missing
`"vaults"` loaded and crashed `status()` with `KeyError`,
version 999 — and `true`, which equals 1 — operated as version
1, `NaN` fund balances loaded, and an attestation file with
duplicate price keys settled at the last one (all reproduced).
Both loaders now refuse duplicate keys at any depth and
non-JSON constants; the ledger loader also requires the exact
writer top-level shape (WP6 trio all-or-none, so pre-WP6 files
still load), version exactly integer 1, and object/array
container types, every refusal a `LedgerError` the CLI reports
as a clean rejection instead of a traceback. Values `status()`
can flag are still flagged there, not refused at load. 87 CLI
tests (was 84), 44 oracle + 119 Python tests, `simulate.py`
exit 0. WP5 itself still needs faucet coins (node restarted
2026-12-13, Signet block 0, 0 peers, wallets re-checked:
0 sats both sides).

**Two-party setup co-signing DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `begin_vault_signing` /
`VaultSigningSession::sign` / `aggregate_vault_signatures`):
premise finding — `presign_all_cets_two_inputs` +
`sign_refund_tx_two_inputs` + `sign_partial_refund_tx` held both
party secrets in one process, so the real setup exchange
(neither side holds the other's secret) had no code path, only
receiving gates for a set signed somehow. Each party now
sessions with only its own secret (role, announcement parity,
funding scripts, refund locktime window, and every transaction
validated before nonces exist; zero seed refused), exchanges
606 public nonces (both inputs of all 301 CETs, both joint
refund inputs, both partial refunds), and partial-signs
against the counterparty's nonces with every sighash/outcome
point re-derived from the agreed `VaultSetupParams`; `sign`
consumes the session, copied/repeated/truncated/garbage nonce
sets refused. Secret-free aggregation verifies every partial
by party and signing index (forged/misattributed refused),
then passes the result through `verify_presigned_cets`,
`verify_signed_refund`, and both
`verify_signed_partial_refund` gates; the attested +10% CET
(212 vB), joint refund, and both partial refunds complete
from the exchanged set. 59 Rust tests (was 56), clippy + fmt
clean, `simulate.py` exit 0. WP5 itself still needs faucet
coins.

**Setup wire/storage encoding DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `encode/decode_vault_pubnonces`,
`encode/decode_vault_partial_signatures`,
`encode/decode_presigned_setup`): premise finding — the
two-party exchange's nonces, partials, and aggregated
pre-signed set existed only as in-process values, so the flow
could not cross between machines and the CET grid could not be
persisted before funding (a restart after funding loses every
CET and refund, leaving only the timelock with nothing
co-signed to spend it). Exact-length `SAT1` binary bound to
vault id and party role (nonces 40,034 B, partials 19,430 B,
stored setup 39,615 B; DLC-spec message shape adapted to
MuSig2/Schnorr and the two-input vault, not wire-compatible
with the ECDSA spec); wrong vault/role, kind confusion,
truncation/trailing bytes, invalid/repeated nonces, and zero
or out-of-range partial scalars refused. The stored setup
keeps only the 602 adaptor signatures, the joint-refund and
partial-refund signatures, and the public rebuild parameters
(announcement, funding outpoints, fees, locktime, setup
clock); decode rebuilds from the terms and returns only after
`verify_presigned_cets` + `verify_signed_refund` + both
partial-refund gates accept (swapped/corrupted signatures and
fee/locktime/outpoint/announcement header tampering refused at
load). Whole exchange tested bytes-only; attested +10% CET
(212 vB), joint refund, and both partial refunds complete
from the reloaded set. 61 Rust tests (was 59). WP5 itself
still needs faucet coins (node Signet block 0, `satd-user` /
`satd-hp` re-checked 2026-12-13: 0 sats both sides).

**Per-side funding transaction builder + gates DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `side_funding_psbt` /
`verify_side_funding_psbt` / `verify_final_side_funding_tx`):
premise finding — the runbook constructs both funding
transactions, co-signs the exit set against their outpoints, and
only then broadcasts, but no code built or checked a funding
transaction, so a wallet rebuild after co-signing (different
inputs, change, or fee) would change the txid and strand the
broadcast `C` output with no pre-signed CET or refund spending
it. Each side's funding transaction is now built as a BIP 174
PSBT before co-signing: output 0 exactly `C` to the vault script
derived from the terms alone, explicit non-zero fee, final
sequence (no opt-in RBF offered (full-RBF mempools may still replace; confirmation settles)), change exact and above dust, duplicate/short/
vault-locked inputs refused. The counterparty verifies the
handed-over PSBT secret-free by exact re-derivation (redirected
change, 1-sat shave, extra output, RBF, inflated witness UTXO,
weaker sighash type, unknown fields refused), and the finalized
transaction is gated again before broadcast — witness-stripped
equality with the agreed transaction plus every witness verified
spending its agreed UTXO under a full-commitment sighash
(P2WPKH BIP 143 low-S, P2TR BIP 341; weaker sighash byte, P2WSH,
unsigned, foreign pubkey refused) — returning the funding
outpoint (txid, vout 0) the exit set and the ledger evidence
must match. Honest limit: agreed inputs are public claims; the
gates cannot prove UTXOs exist or are unspent. 66 Rust tests
(was 61). WP5 itself still needs faucet coins (`satd-user` /
`satd-hp` re-checked 2026-12-13: 0 sats both sides).

**Funding pair gates DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `SideFundingPlan` /
`verify_funding_psbt_pair` / `verify_final_funding_tx_pair`):
premise finding — each side's funding transaction was gated
only in isolation, so both sides spending the same wallet UTXO
passed every gate (different change or fee gives different
txids, so the CET builder's same-outpoint guard never fires),
yet only one funding transaction could ever confirm and the
funded side would sit locked until the refund locktime
(maturity + 7 days) with the vault never activating. The pair
gates run before co-signing (unsigned PSBTs) and again before
broadcast (finalized transactions): disjoint wallet inputs
across the sides (partial overlap refused), each side passing
its existing gate against its own plan, distinct funding
outpoints returned in (user, HP) order. Reproduced in tests:
the shared-UTXO PSBT and final transaction each verify alone,
both pair gates refuse. 68 Rust tests (was 66). WP5 itself
still needs faucet coins.

**Exact-shape record gate DONE 2026-12-13**
(`prototype/cli/ledger.py` `_VAULT_FIELDS` / `_EVENT_FIELDS` /
`_require_exact_shape`): premise finding — every re-derivation
audit checks the fields it knows, so a field no writer writes
passed all of them: a hand-added `beneficiary`/`private_key`
on a vault record and an `operator_note` on an event left
`status()` clean and the vault still accrued its stability
fee, an orphan event for a nonexistent vault and a vault
record filed under a different dict key than its `vault_id`
did the same, and a non-object or empty vault record crashed
`status()` instead of being flagged (all reproduced). Records
now count only in writer shape — a vault may lack pre-guard
fields (the other audits flag those), never carry extra ones,
and must sit under its own `vault_id` key; an event is exact
writer shape naming a held vault. `status()` flags
`unaudited_field_vaults` / `unaudited_events` without
crashing; fund/activate/accrue/settle/redeem/roll/gap-default
refuse while unaudited content stands, and cancel stays the
flagged safe exit (a FUNDED record with unaudited content
cannot claim a refund). 89 CLI tests (was 87). WP5 itself
still needs faucet coins (node Signet block 0, `satd-user` /
`satd-hp` re-checked 2026-12-13: 0 sats both sides).

**Zero-fee exit gate DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `VaultSetupParams::validate` /
`presign_all_cets_two_inputs` / `verify_presigned_cets` /
`sign_refund_tx_two_inputs` / `verify_signed_refund` /
`sign_partial_refund_tx` / `verify_signed_partial_refund`):
premise finding — the completion gates refused a zero fee (it
would not relay), but every earlier gate accepted one: a setup
with a zero CET, joint-refund, or partial-refund fee co-signed,
verified, stored, and could be funded against exits that can
never relay, leaving the timelock — or, for a lone lock, nothing
— as the only way out (reproduced: the test suite itself asserted
zero-fee refunds sign and verify). The funding PSBT builder
already refused a zero fee before broadcast; the exits now do
the same at signing, at the pre-funding receiving gates, and in
`VaultSetupParams::validate`, which also covers session start,
aggregation, storage encode, and stored-set decode. One side
carrying the whole joint-refund fee still relays and is allowed.
Low-level builders keep fee 0 so the section 8 rows reproduce
exactly. 69 Rust tests (was 68). WP5 itself still needs faucet
coins.

**Oracle keygen overwrite gate DONE 2026-12-13**
(`prototype/satd-oracle/attest.py` `cmd_keygen` / `_load_key`):
premise finding — the runbooks say `keygen` runs once, but
nothing enforced it, so a second run silently replaced the
oracle key (reproduced: two runs, two different public keys),
orphaning every vault that pinned the old key at propose time
and every announcement made under it; their CETs can then
never adapt and collateral waits for the refund locktime.
`keygen` now refuses when a key file exists — even a malformed
one, since destroying it is an operator decision made by hand
— creates the file exclusively (`O_EXCL`, mode 0600, directory
0700) with an in-range secret drawn and validated before
writing, and `_load_key` refuses anything but exactly the
`{"secret_hex": ...}` object keygen writes (duplicate keys,
extra fields, non-64-hex or out-of-range secrets refuse
cleanly, never a traceback, never echoing the secret).
45 oracle tests (was 44). WP5 itself still needs faucet coins.

**Oracle event-state gate DONE 2026-12-13**
(`prototype/satd-oracle/attest.py` `_load_event` / `_write_event` /
`cmd_announce` / `cmd_attest_outcome`): premise finding — the burn
that stops a second outcome under one nonce was only as strong as
a plain `json.load` of the event file, and only `status` was read:
a hand-edited burned state carrying `"status": "attested"` first
and `"status": "announced"` second loaded last-wins as announced,
the burn was undone, and a second outcome attested under the same
nonce (reproduced end to end; two signatures under one nonce leak
the oracle secret). Extra fields, a copied announcement for
another vault, and a nonce secret not deriving the announced
point also passed the loader, malformed files crashed with a
traceback, the burn write was neither fsynced nor created mode
0600 (a crash could resurrect the announced state after the
signature was released), and announce overwrote through a
predictable temp path. The loader now refuses anything but
exactly the writer's state for its status (strict JSON, no
duplicate keys), bound to this vault and the loaded oracle key,
with the nonce secret in range and deriving the announced point;
announce creates the state exclusively (`os.link`, dangling
symlink counts as existing) and every event write is a 0600 temp
file fsynced before it takes the event's name, directory fsynced
after. 46 oracle tests (was 45). WP5 itself still needs faucet
coins (node restarted 2026-12-13, Signet block 0, `satd-user` /
`satd-hp` re-checked: 0 sats both sides).

**Exchange-feed strictness DONE 2026-12-13**
(`prototype/satd-oracle/oracle.py` `_http_get_json` /
`fetch_spot` / `fetch_candles` / `attested_median`,
`prototype/satd-oracle/attest.py` `_load_json_file`): premise
finding — every local signing input had been hardened, but the
exchange payloads that feed the median were still plain
`json.loads` plus `float()`/`int()` coercion: duplicated keys kept
the last value (a payload showing one price, settling at another),
NaN/Infinity parsed, `true` became a $1.00 source, `"nan"` became
NaN (which then poisoned the median — discard kept nothing, the
fallback attested NaN), float candle timestamps truncated, and a
repeated candle timestamp kept whichever close came last in
`dict()` (all reproduced). Payloads now parse strictly (duplicate
keys, non-finite constants/numbers, and oversize bodies refuse),
each source must answer in its own BTC/USD shape (wrong-pair and
Source C error payloads refuse) with a finite positive price in the
number-or-decimal-string shapes exchanges send, integer candle
timestamps, and one close per timestamp; a malformed source is a
missing source under the 3-of-4 rule. `attested_median` refuses
non-finite/bool/non-positive source prices itself, sample/evidence
writers refuse NaN (`allow_nan=False`), and `verify` /
`verify-outcome` load their public files strictly instead of
last-wins. 52 oracle tests (was 46). WP5 itself still needs faucet
coins (environment check green 2026-12-13; node Signet block 0,
`satd-user` / `satd-hp` re-checked: 0 sats both sides).

**Cross-vault setup gate DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs`
`verify_presigned_setup_against_existing`): premise finding —
every receiving gate judged one pre-signed setup in isolation,
so a roll successor announced under its predecessor's oracle
nonce point passed them all: settling both vaults publishes two
attestation scalars under one nonce with different challenges
(the outcome message binds the vault id) and recovers the
oracle secret, or the oracle's event-state burn refuses the
second attestation and strands the successor on its refund
locktime; a funding outpoint offered to two vaults verified
twice while only one vault's exits could ever confirm. Before
funding a new vault, the candidate must now be a distinct vault
id, announced under a nonce point no held setup uses (under any
oracle key — a copied point may mean someone else holds its
secret), spending funding outpoints no held setup spends; held
setups are checked against each other and every set is
re-verified, so a setup hand-edited after decode refuses here.
70 Rust tests (was 69). WP5 itself still needs faucet coins
(environment check green 2026-12-13; node Signet block 0,
`satd-user` / `satd-hp` re-checked: 0 sats both sides).

**Completed-exit gates DONE 2026-12-13**
(`prototype/satd-vault/src/tx.rs` `verify_completed_cet` /
`verify_completed_refund` / `verify_completed_partial_refund`):
premise finding — every exit was verified while being built or
completed locally, but the broadcast-ready transaction itself
had no receiving gate, unlike the finalized funding transaction:
a CET or refund completed by a keeper or the counterparty, or
reloaded from storage after a restart, went to broadcast (and
the ledger) on trust, so a neighbouring step, a one-satoshi
shave, an earlier locktime, a final sequence disabling
`nLockTime`, or a half-signed copy was only caught by consensus
rejecting it — or, for the ledger, not caught at all. Each
completed exit must now re-derive exactly from the agreed
terms, funding outpoints in order, prevouts, step/locktime and
fees (nonzero), witness-stripped, with every witness exactly
one 64-byte `SIGHASH_DEFAULT` key-path signature verifying
under the tweaked aggregate key; a 65-byte witness carrying a
weaker sighash byte refuses. The gate proves the agreed exit
with valid witnesses, not that the oracle attested the step —
that stays the attestation check's job. 71 Rust tests (was 70).
WP5 itself still needs faucet coins (environment check green
2026-12-13).

**Unspent-funding gate DONE 2026-12-13** (`prototype/cli/ledger.py`
`fund`/`activate`, `prototype/cli/satd.py` `_require_unspent`):
premise finding — funding evidence was read from
`getrawtransaction` alone, which reports a funding transaction
identically whether its vault output still sits locked or was
already spent (a CET or refund confirmed, or a conflicting spend),
so `fund()` + `activate()` minted the full $9,990 against
collateral that had already left the vault, `status()` clean
(reproduced). Funding evidence must now be exactly
`{address, sats, vout, unspent}` with `unspent` exactly `True`,
read back via `gettxout` with mempool inclusion (a mempool spend
already counts); activation of a Signet vault re-proves both
outputs unspent at mint time and records the proof in the
activation event, so a spend between fund and activate mints
nothing. A roll successor carries the proof its `fund()` just
gated in the same call. Editing the stored proof away flags
`funding_mismatch_vaults`. 91 CLI tests (was 89). WP5 itself still
needs faucet coins (environment check green 2026-12-13; node
Signet block 0, `satd-user` / `satd-hp` re-checked: 0 sats both
sides).

**Cancel CLI + refund-evidence gate DONE 2026-12-13**
(`prototype/cli/satd.py` `cancel`/`_refund_args`,
`prototype/cli/ledger.py` `cancel`/`_cet_evidence_mismatches`):
premise finding — `Ledger.cancel` had the joint-refund gate but
the CLI had no `cancel` command, so an expired proposal could not
be cancelled and a FUNDED vault's broadcast joint refund could not
be booked by the operator; and a fixture FUNDED cancel with a bare
`fixture-` refund txid and no evidence booked both collaterals
returned with `status()` clean (fixture CET evidence is optional
because the attestation carries that exit; a refund has no
attestation). `cancel` now routes by recorded state/mode — PROPOSED
plain, Signet FUNDED evidence from the node only (an evidence file
is refused), fixture FUNDED from a strictly-read evidence file —
and refund evidence is required in both modes, with pre-guard
evidence-free refund records flagged `refund_mismatch_vaults`.
96 CLI tests (was 92). WP5 itself still needs faucet coins
(`satd-user` / `satd-hp` re-checked 2026-12-13: 0 sats both sides,
public Signet API; chain tip 335074).

**Agreed-exit-fee gate DONE 2026-12-13** (`prototype/cli/ledger.py`
`propose`/`_verify_cet_evidence`/`_cet_evidence_mismatches`,
`prototype/cli/satd.py` `--cet-fee-sats` /
`--refund-fee-per-side-sats`): premise finding — the Rust setup
treats exit fees as agreed parameters (`VaultSetupParams`), but the
ledger recorded none and required only a non-negative implied fee,
so CET evidence paying the user 331 sats and burning 22,221,891 as
"miner fee" settled clean at +10%, a zero-fee spend settled too, and
a gap default booked a 645 bps haircut while the user received
1,166,998 of 25,000,000 sats owed (all reproduced). The agreed fees
are now vault terms recorded at propose time (defaults 212-sat CET,
106/side refund — the signed 212 vB exits at 1 sat/vB), validated
positive and dust-leaving, inherited by roll successors, and
evidence must carry exactly the agreed fee (effective, dust fold
included) at settlement and in re-derivation; a record with no
agreed fee bound is flagged, never settled. Gap-default accounting
now charges the shortfall against the floor payout (total minus
fee). 92 CLI tests (was 91). WP5 itself still needs faucet coins.

**Exchange-transport gate DONE 2026-12-14**
(`prototype/satd-oracle/oracle.py` `_http_get_json` /
`_NoRedirectHandler`, spec section 5.2): the payload parsing was
strict, but the transport was not — `urlopen` followed redirects,
so a 30x from a venue to another host serving a plausible BTC/USD
shape attested as that venue (reproduced: a redirected Source B
fetch accepted $1.00), and a single `read()` under a per-recv
socket timeout let a slow-drip body hold the oracle producer far
past the nominal 15-second timeout. Venue fetches now refuse
redirects, require the final URL to be exactly the pinned venue
URL (status 200, JSON content type, HTTPS only), and read in
chunks under one total deadline and the 5 MB cap, with invalid
UTF-8 refused; a redirecting or slow venue is a missing source
under the 3-of-4 rule. Live-checked 2026-12-14: Source B, Source C
and Source D spot and candle answers are 200 at the requested
URL (at most ~57 KB, no redirects), Source A still region-blocked
(HTTP 451). 53 oracle tests (was 52). WP5 itself still needs
faucet coins (environment check green 2026-12-14; `satd-user` /
`satd-hp` re-checked via two public Signet APIs: 0 sats both
sides, both endpoints agreeing).

**Stability-fee CLI DONE 2026-12-14**
(`prototype/cli/satd.py` `accrue-stability-fee`): the ledger's
`accrue_stability_fee` — with its elapsed-time period gate — had
no CLI command, so the operator could not book the stability fee
or its 20% insurance-fund share through the lifecycle driver at
all; the fee existed only as a library call (the same shape as
the earlier missing `cancel`). `accrue-stability-fee <vault_id>
--days N [--now T]` now routes to it, the clock rule staying the
ledger's (`--now` is a rehearsal clock for offline-fixture
vaults only, wall time for Signet), and prints the fee and the
fund balance. 97 CLI tests (was 96): the 7-day $10,000 vector
books 575 cents, 115 to the fund (615 with the mint share), and
re-accruing the same period, a zero-day accrual, and a period
ending after `now` are all refused with state unchanged. WP5
itself still needs faucet coins (environment check green
2026-12-14; node restarted, `satd-user` / `satd-hp` loaded,
balances 0).

**Signed-sources provenance gate DONE 2026-12-14**
(`prototype/satd-oracle/attest.py`, spec section 5.3): `attest`
and `attest-outcome` signed a hardcoded source list
(coinbase/kraken/bitstamp) whatever the samples actually came
from — reproduced: 61 sample rows with no provenance at all
loaded and would sign as "3 of 4 present". Every sample row must
now carry provenance with at least 3 known sources present (live
rows: kept prices under `sources` plus `discarded` names;
bootstrap rows: present names under `sources`, now written by
`bootstrap` from the per-minute evidence, which also records
kept/discarded/fallback), and the signed list is the
intersection over the TWAP window — a source missing for part of
the hour is not signed, and rotation leaving fewer than 3 in
common refuses even if each minute had 3. Legacy rows without
provenance (including the tracked 2026-12-11 `samples.jsonl`)
refuse: rebuild with `bootstrap` or `sample`, never invent
provenance. 54 oracle tests (was 53). WP5 itself still needs
faucet coins.

**Sample-median re-derivation gate DONE 2026-12-14**
(`prototype/satd-oracle/attest.py`, spec section 5.3): premise
finding — sample provenance was judged by shape, never by
arithmetic. A live row whose every recorded source price was
$90,000 with `median_usd` $50,000 loaded, and the signer would
attest a $50,000 TWAP — inside the vault range, so no downstream
gate catches it — from evidence that contradicts it (reproduced:
61 such rows, TWAP $50,000; a bad merge or column mix-up signs a
near-floor CET instead of the at-P0 step). The loader now
re-derives the one shape each writer produces: a non-fallback
live row's `median_usd` must equal the median of the kept source
prices recorded in the same row (exact float equality; the
writer stores the computed float through a JSON round-trip),
kept prices cannot spread wider than the 1% discard rule lets
survivors spread (1.01/0.99), a non-fallback row must keep at
least one source, and a fallback row must record all four
sources present with none kept (with three present the median
source always survives, so fallback is impossible). A fallback
row's median and a bootstrap row's median stay unverifiable —
discarded prices and bootstrap source prices are not recorded —
format limits, not internal contradictions. The provenance
test's live fixture itself carried the inconsistency (kept
$90,000/$90,010, median written $90,000 instead of $90,005) and
is corrected. 63 oracle tests (cases added in place), 160 CLI,
119 root, `simulate.py` exit 0. WP5 itself still needs the
faucet coins in both wallets.

**Ledger-save gate DONE 2026-12-14**
(`prototype/cli/ledger.py` `Ledger.save`): premise finding — the
ledger is the WP5 evidence record, but its save wrote through the
predictable `<path>.tmp` with a plain `open()`, so a symlink planted
there was followed: the save overwrote the link's target and the
ledger path itself became that symlink (reproduced); and with no
fsync, a crash after a booked transition could resurrect the
previous ledger or an empty file — the same failure the oracle
event-state gate closed for the nonce burn. Save now writes an
exclusive temp file in the ledger's own directory (mode 0600 for a
new ledger, the existing ledger's mode preserved on rewrite),
fsyncs it before it takes the ledger's name, fsyncs the directory
after, removes the temp on any failure, and refuses NaN/Infinity
instead of writing a file the strict loader would reject. 100 CLI
tests (was 97). WP5 itself still needs faucet coins (environment
check green 2026-12-14; `satd-user` / `satd-hp` re-checked via two
public Signet APIs: 0 sats both sides, both endpoints agreeing).

**Oracle recovery gate DONE 2026-12-14**
(`prototype/satd-oracle/attest.py` burn record + `announce` /
`attest-outcome` re-release): the burn stored only step + price
and the signature lived solely in the runs/ evidence written
after the burn — reproduced, an evidence-write failure crashed
with a traceback after the burn, the signature was never
printed, and every retry refused as already attested, stranding
the vault on its refund for want of a signature already made; a
lost announcement file likewise had no recovery. The burn now
records P0 and the released signature (public), the strict
loader re-verifies the recorded outcome in full (nearest step,
message, BIP340, `s*G == T(m)`) so a substituted signature
refuses, re-running `announce` re-prints the recorded
announcement (never a new nonce) and `attest-outcome`
re-releases the identical outcome (a different price/P0 is a
second outcome and refuses; a pre-2026-12-14 burn record loads
as burned with nothing to re-release). Evidence files
(attestation/announcement/outcome) are written exclusively —
no planted-symlink follow, no same-second overwrite. 55 oracle
tests (was 54; the oracle README count, stale at 53, is
corrected). WP5 itself still needs faucet coins
(environment check green 2026-12-14; node at Signet block 0,
`satd-user` / `satd-hp` loaded; public-API balance re-check
timed out this run, so no fresh balance claim).

**Samples-write gate DONE 2026-12-14**
(`prototype/satd-oracle/attest.py` `sample` / `bootstrap`):
premise finding — the samples file is the TWAP evidence the
signed source list is derived from, but `sample` appended and
`bootstrap` rewrote it with plain `open()`, so a symlink planted
at `samples.jsonl` was followed: bootstrap truncated the link's
target outright and sample appended a JSON row into it (both
reproduced); a crash mid-bootstrap also destroyed the previous
samples, leaving a partial file. Append now refuses a symlink
(`O_NOFOLLOW`) and fsyncs the row before reporting success;
bootstrap serializes all rows first (a non-finite price refuses
with the old file intact), writes an exclusive temp file in the
same directory (existing mode preserved), fsyncs it, renames it
over the samples path — replacing a planted link itself, never
its target — and fsyncs the directory. 56 oracle tests (was
55). WP5 itself still needs faucet coins (environment check
green 2026-12-14; node at Signet block 0, `satd-user` /
`satd-hp` balances re-checked via the local node: 0 sats both
sides).

**CLI boundary gate DONE 2026-12-14**
(`prototype/cli/satd.py` loaders / hex arguments / node
read-back, `prototype/cli/ledger.py` loader): premise finding —
the ledger's refusals were clean, but the CLI boundary around
them was not: a mistyped `--user-pubkey` raised `ValueError`
out of `main()`, a deeply nested attestation raised
`RecursionError` past the refusal handler, a 20 MB attestation
was read whole into memory before any check, a missing or
timing-out `bitcoin-cli` raised `FileNotFoundError` /
`TimeoutExpired` in the middle of the WP5 funding/settlement
read-back, and non-JSON or non-object node stdout raised
`JSONDecodeError` / `AttributeError` (all reproduced).
Evidence files (attestation, refund evidence) now read
boundedly (1 MB cap, ~1000x the honest size) and refuse deep
nesting; pubkey hex arguments refuse as `--user-pubkey is not
valid hex`; node failures and malformed node shapes
(confirmations, `vin`/`vout`, output index, bool/text/
sub-satoshi/non-finite values — never truncated into a split)
refuse as `LedgerError`, so every boundary failure reaches
the operator as the runbook's `rejected:` line with no
transition run. 104 CLI tests (was 100). WP5 itself still
needs faucet coins (environment check green 2026-12-14; node
restarted, Signet block 0, `satd-user` / `satd-hp` loaded,
balances 0 sats both sides locally and via the public Signet
API at tip 335091).

**Oracle boundary gate DONE 2026-12-14**
(`prototype/satd-oracle/attest.py` `_read_json_bounded` /
`_load_key` / `_load_event` / `_load_json_file` /
`_load_samples_with_sources`): premise finding — the SATD CLI
boundary was hardened last round, but the oracle's was not:
every loader used plain `json.load` on the open file, so a
deeply nested attestation crashed `verify` with
`RecursionError`, an arbitrarily large evidence file was read
whole into memory before any check, invalid UTF-8 and deep
rows in `samples.jsonl` tracebacked instead of refusing, and
the secret files (oracle key, event nonce state) loaded
through symlinks and world-readable — a symlinked key
silently swapped the oracle identity vaults pinned (all
reproduced). JSON reads are now bounded (1 MB, ~1000x the
honest size) with deep nesting refused cleanly; secret files
must be regular files reached without a symlink
(`O_NOFOLLOW`) with no group/other permission bits, exactly
as `keygen`/`announce` write them; sample rows are read as
bounded binary lines (64 KB per row, 64 MB whole file, ~200
days of per-minute samples) decoded strictly, every failure
refusing with its line number. 57 oracle tests (was 56). WP5
itself still needs faucet coins (environment check green
2026-12-14; node at Signet block 0, `satd-user` / `satd-hp`
loaded, balances 0 sats both sides).

**Network gate DONE 2026-12-14**
(`prototype/satd-vault/src/tx.rs` `hrp_for` /
`prototype/cli/vault_address.py` `bech32m_segwit_address`):
premise finding — Phase 1 is Signet only (section 2: no real
BTC, no mainnet transaction), and the example CLI refused
every network but regtest/signet, but the libraries under it
did not: Rust `funding_address(internal, Network::Bitcoin)`
returned the vault's `bc1p...` mainnet address (a test even
pinned it), testnet/testnet4 were accepted too, and the
Python bech32m helper minted any hrp, a version-0 program
under bech32m encoding (version 0 is bech32), and
empty/short programs — all plausible-looking strings
(reproduced). The scriptPubKey is network-independent, so
the mainnet form is one hrp swap from the Signet form;
handing an operator that string invites locking real BTC
behind the unaudited 2-of-2. Rust now addresses Signet and
regtest (the local rehearsal) only and refuses
Bitcoin/Testnet/Testnet4 at `funding_address` /
`vault_funding_address`; the BIP 341 vector is pinned by
its scriptPubKey instead of its mainnet address. Python
accepts exactly hrp `tb`, witness version 1 (not `True`),
and a 32-byte program. 105 CLI tests (was 104), 71 Rust
tests. WP5 itself still needs faucet coins (environment
check green 2026-12-14; node at Signet block 0,
`satd-user` / `satd-hp` loaded, balances 0 sats both sides).

**Chain-clock gate DONE 2026-12-14**
(`prototype/cli/satd.py` `signet-tip`): premise finding — WP5
setup derives the refund locktime from `(current_height, now)`
(`VaultTerms::refund_locktime_height`) and every Rust sign/verify
gate validates the locktime against the `current_height` it is
handed, but no tool read that height: the runbook said "derive
from the current Signet height", leaving a manual curl nothing
checked — or the local node's height (block 0 here), from which
the derived locktime is already past on the real chain and the
joint refund is spendable as soon as funding confirms, so either
side unwinds instead of settling. `signet-tip` (pinned public
API only, explicit `--signet-source public-api`; the node source
refuses) samples `now` before the requests and cross-checks the
tip height, the tip hash, and that hash's block against each
other — the block must name the hash and the same height, with a
fresh (≤2 days), not-future (≤2 hours, the consensus bound)
timestamp — then re-reads the height, so a block arriving
mid-read refuses for a rerun instead of pairing a height with a
`now` from before it existed. Live-checked 2026-12-14: height
335111, block timestamp 143 s before `now`; both WP5 wallets
re-checked 0/0. 122 CLI tests (was 119). WP5 itself still needs
faucet coins.

**Confirmation gate DONE 2026-12-14**
(`prototype/cli/satd.py` `signet-tx`): premise finding — after
`broadcast`, WP5 says "wait for >= 1 confirmation" (WP1 test
payment, funding pair, CET) but no tool read that state: a
manual curl nothing checked, or retrying `fund`/`settle` until
the evidence gate stops refusing. Neither distinguishes
confirmed, mempool at 0 confirmations, and not known to the
API at all (never broadcast, dropped for a low fee, or a
wrong txid pasted) — the last waits forever if read as the
second. `signet-tx` (pinned public API only, explicit
`--signet-source public-api`; the node source refuses, since
a confirmed tx reads as unknown on the unsynced node)
reports all three states per txid, derives confirmations
from block height against the tip, cross-checks a confirmed
tx's block hash/height/time against that block's own record,
refuses an unconfirmed answer carrying block fields or a
block above the tip, and carries fee/vsize so a stuck tx
shows its fee rate; `--require-confirmations N` prints every
status, then refuses naming each shortfall, unknown as
unknown. Live-checked 2026-12-14: tip block 335113's
coinbase at 1 confirmation with its block record agreeing,
an all-zero txid reported unknown and refusing the
requirement as unknown; both WP5 wallets re-checked 0/0.
125 CLI tests (was 122). WP5 itself still needs faucet coins.

**Minimum-relay-fee gate DONE 2026-12-14** (`satd-vault/src/tx.rs`
+ `prototype/cli/ledger.py`): premise finding — the exit gates
refused only a *zero* fee, so an agreed CET fee of 1 sat on the
212 vB two-input CET and a 1-sat-per-side joint refund passed
`propose`, co-signing and every receiving gate; funding could be
locked against exits no default-policy node relays (minimum
relay fee 1 sat/vB; the pinned public Signet API reported
`minimumFee: 1` live). Every Phase 1 transaction now refuses a
fee below 1 sat/vB for its signed size: CET grid and joint
refund 212 sats total, each partial refund 111, each side's
funding transaction its estimated signed size (P2WPKH/P2TR
witness estimates; a many-small-UTXO funding at a one-input fee
refuses instead of stranding the co-signed txid with no opt-in RBF offered (full-RBF mempools may still replace; confirmation settles)).
The ledger floors are the propose defaults (212 / 106 per side),
and a hand-edited below-floor record is flagged, never settled
against. The floor is not a fee quote — a busier mempool can
still delay confirmation. 71 Rust + 125 CLI tests; both WP5
wallets re-checked 0/0. WP5 itself still needs faucet coins.

**Test-payment gate DONE 2026-12-14**
(`prototype/cli/satd.py` `signet-tx --expect-payment`):
premise finding — WP1 acceptance (RUNBOOK §5 step 1) was
booked from a bare `--require-confirmations 1` read, which
proves only that some transaction confirmed; reproduced with
a coinbase paying a stranger, and live-checked: tip block
335119's coinbase passes confirmation and now refuses as a
payment. The funding pair and CET are safe (fund/settle
re-verify outputs), but the test payment has no ledger
booking, so a wrong txid in the runbook table would record
acceptance that never happened. `--expect-payment
FROM:TO:MIN_SATS` (one txid, checksum-verified Signet
addresses, sender != recipient) verifies the plain payment:
every input spends FROM, every output pays TO or returns
FROM change, TO receives at least MIN_SATS, and inputs minus
outputs reproduces the reported fee exactly; coinbase,
co-funded, third-party/unaddressed-output, reverse, and
short payments report unverified with reasons, malformed or
arithmetically inconsistent answers refuse. 126 CLI tests
(was 125); both WP5 wallets re-checked 0/0. WP5 itself still
needs faucet coins.

**Pair-distinctness gate DONE 2026-12-14**
(`prototype/cli/satd.py` `_require_distinct`): premise
finding — the two WP5 pair reads judged each argument
independently, so a pasted-twice argument passed for the
side never read: the funded user wallet named twice passed
`signet-balance --require-sats` readiness with the HP wallet
unread, and one confirmed funding txid named twice passed
the `signet-tx --require-confirmations 1` funding-pair wait
with the other side's transaction unchecked — exactly where
a paste error hides an unfunded wallet or a dropped funding
tx (both reproduced). Both commands now validate every
address/txid and refuse any duplicate, naming the repeated
value, before any request. 128 CLI tests (was 126); both
WP5 wallets re-checked 0/0, tip height 335125. WP5 itself
still needs faucet coins.

**Confirmed-CET booking gate DONE 2026-12-14**
(`prototype/cli/ledger.py` `_verify_attestation`): premise
finding — WP5 step 4 is attest → broadcast CET → wait ≥ 1
confirmation → settle, but the 10-minute attestation freshness
bound (spec §5.3) was judged at booking time, and the
confirmation wait alone averages one 600-second block interval,
so a CET broadcast on a fresh attestation and confirmed 30
minutes after `twap_end` could never be booked (reproduced):
the ledger stayed ACTIVE while the lock had already paid out,
and re-attesting at a moved price mismatches the confirmed
split. Freshness is the pre-broadcast check; a Signet vault
carrying CET evidence now books past the bound with every other
check intact (signature, type, vault binding, window shape,
sources, price domain, not-future, rehearsal-clock refusal),
the evidence still verified exactly before any transition, and
the record labelled `confirmed-cet` — `status()` re-derives it
the same way and flags the label on a fresh booking, a fixture
vault, or a record without evidence. Settle/redeem, gap-default
and roll all take the same path; no evidence or bad evidence
still refuses. 134 CLI tests (was 128); both WP5 wallets
re-checked 0/0, tip height 335130. WP5 itself still needs
faucet coins.

**Successor-terms gate DONE 2026-12-14**
(`prototype/cli/ledger.py` `roll`, CLI `--successor-created-at`):
premise finding — the roll successor was stamped with the
booking time, but its funding transactions and co-signed exit
set (301 CETs, joint/partial refunds, refund locktime from its
maturity) must be built before either funding broadcast, and
booking waits for the old CET plus both new funding
transactions to confirm, so terms agreed at the attestation
never matched the ledger successor (reproduced at a 300-second
wait): a different `vault_id` (`created_at` is bound into it)
and a maturity/refund unlock later than the co-signed refund
by the whole confirmation wait. The agreed `created_at` is now
booked as given, bounded to `[twap_end, booking]` inside the
24 h proposal window — older terms refuse untouched (the roll
retries with re-agreed terms and a re-signed refund, the
confirmed-CET path included), and `status()` re-derives the
same bounds plus the recorded `successor_created_at` instead
of the old ±2-second lineage check. 138 CLI tests (was 134);
both WP5 wallets re-checked 0/0, tip height 335134. WP5 itself
still needs faucet coins.

**Runbook walkthrough gate DONE 2026-12-14**
(`prototype/RUNBOOK.md` sections 2 and 4, CLI test
`TestRunbookWalkthrough`): premise finding — the section 4
deterministic walkthrough proposes at `created_at` 1796000000
but its `fund`/`activate` lines carried no `--now`, so after
the proposal-window and maturity gates landed, `fund` judged
the 24 h window against wall time and refused (reproduced),
and `activate` refused the already-matured vault: the
documented acceptance sequence could not reach ACTIVE on any
later date, while its settle/gap-default lines already carried
their rehearsal clocks. Both lines now carry
`--now 1796000000` with the reason stated, a CLI test executes
the documented sequence end to end (propose → fund → activate
→ manual settle at the +10% §8 row, and the WP6 seed →
gap-default row, numbers unchanged), and the runbook text plus
the stated CLI test counts are pinned to the suite so the docs
cannot drift from a sequence that runs. Section 2's stale
suite counts were re-verified the same way (CLI 36 → 140,
oracle 26 → 57, Rust 36 → 71; `tests/` 119 confirmed). 140 CLI tests (was
138); both WP5 wallets re-checked 0/0, tip height 335140.
WP5 itself still needs faucet coins.

**U64 terms gate DONE 2026-12-14** (CLI `ledger.py` propose /
terms re-derivation, oracle `vault_id`): premise finding — mint,
entry price and `created_at` are big-endian u64 in the vault-id
preimage (spec section 3, Rust `VaultTerms`), but only their sign
was judged, so a term at or above 2**64 crashed `propose()` with a
raw `OverflowError` from `to_bytes` (reproduced), and a hand-edited
record carrying one crashed `status()` — whose terms checker
promises never to raise and to flag edited records instead. Terms
outside u64, and a `created_at` whose maturity (`created_at +
604800`) leaves u64 as Rust's `checked_add` refuses, now refuse at
propose with `LedgerError` and flag as terms mismatches in
`status()`; `oracle.vault_id` itself refuses non-u64 terms with
`ValueError`. 141 CLI tests (was 140); both WP5 wallets re-checked
0/0, tip height 335141. WP5 itself still needs faucet coins.

**Unhashable-record + outcome-evidence gates DONE 2026-12-14**
(CLI `ledger.py` checkers / writer boundary, `satd.py`
attestation loader, oracle `attest.py verify`): premise findings
— (1) every checker promises never to raise so `status()` flags
hand-edited state, but a JSON array/object where a string
belongs (valid JSON, so the strict loader accepts the file)
crashed `status()` with `TypeError` instead of being flagged
(reproduced for state, `rolled_from`, event `vault_id`, funding
and CET txids, haircut `vault_id`, and non-string pubkeys
crashing `bytes.fromhex`): the audit that is the WP5 evidence
record died on exactly the edited record it exists to flag.
Checkers now flag those values; `propose` `rolled_from`,
`gap_default` attestation, and vault-id arguments refuse
non-string/non-object input with `LedgerError`. (2) The
attestation loader unwrapped only the `attest` wrapper key
(`attestation`), but `attest-outcome` — the WP5 settlement
path that burns the event nonce and releases the CET scalar —
nests the price attestation under `price_attestation`, so
`settle`/`roll`/`gap-default` handed the whole evidence
wrapper to the ledger and refused it after the nonce burn (and,
in step 4, after the CET broadcast), stranding the ledger
ACTIVE while a fresh attest at a moved price mismatches the
confirmed split. Both loaders now unwrap exactly one of the
two keys, refuse a file carrying both as ambiguous, and refuse
a null `price_attestation` (crafted-price / re-released outcome
evidence) cleanly. 143 CLI tests (was 141); both WP5 wallets
re-checked 0/0, tip height 335143. WP5 itself still needs
faucet coins.

**Fee-kind unhashable gate DONE 2026-12-14** (CLI `ledger.py`
activation checker): premise finding — the unhashable-record
gate above missed one dict-key lookup: a fee entry whose
`kind` is a JSON array/object (valid JSON, so the strict
loader accepts the file) crashed `status()` with `TypeError`
at `kind not in shares`, and every operation gating on the
activation checker (accrue/settle/roll/gap-default) died with
the same traceback instead of refusing (reproduced for both
shapes, on settled, redeemed, and gap-defaulted records by
mutating every leaf of each ledger to an array/object — the
fee kind was the only crash left). A non-string kind now
flags as an activation mismatch in `status()` and refuses
with `LedgerError`, state unchanged. 143 CLI tests (count
unchanged; the unhashable-record test now covers fee kind);
both WP5 wallets re-checked 0/0, tip height 335146. WP5
itself still needs faucet coins.

**Identity/state gate DONE 2026-12-14** (CLI `ledger.py` writer
boundary): premise finding — the checkers flag a record with no
writer state or a non-string `vault_id`, but operations indexed
`vault["state"]` / used `vault_id` as a dict key before any
checker ran, so an empty record, a deleted state, or a
`vault_id` edited to a JSON array/object crashed
fund/activate/settle/cancel with `KeyError`/`TypeError` instead
of refusing (reproduced by mutating every leaf of PROPOSED,
FUNDED, and ACTIVE ledgers through every operation — these were
the only crashes left, and no refusal mutated state), and cancel
wrote an event naming the edited identity. A record with no
known state now refuses every write with `LedgerError`,
state unchanged (`status()` keeps flagging it; no exit is
invented over an unknown lock), the shape checker flags a
non-string `vault_id` instead of raising, and cancel stays the
safe exit for an identity-edited record, booking its event
under the addressed dict key while the record stays flagged
unaudited. 146 CLI tests (was 144); both WP5 wallets re-checked
0/0, tip height 335153. WP5 itself still needs faucet coins.

**Non-finite JSON number gate DONE 2026-12-14** (CLI
`ledger.py`/`satd.py`, oracle `attest.py`): premise finding —
`parse_constant` refuses only the literal `Infinity`/`NaN`
tokens, while `1e999` is valid JSON syntax that overflows
float to inf, so the ledger, evidence, public-API, oracle-file
and sample parsers all loaded it silently (reproduced: a ledger
with `insurance_fund_cents: 1e999` made `status` print the
invalid JSON token `Infinity` and `save()` crash with a raw
`ValueError`). Every JSON read now refuses a non-finite float,
matching the oracle's exchange parser; the node read-back also
refuses duplicate keys instead of last-wins (a tx answering
`confirmations` 0 then 6 read as 6). 147 CLI tests (was 146),
58 oracle tests (was 57); the pinned public Signet API timed
out again, so the WP5 wallets were not re-checked. WP5 itself
still needs faucet coins.

**Oversized-integer gate DONE 2026-12-14** (CLI `satd.py`):
premise finding — the plain-text numbers were converted with
unbounded `int()`/`Decimal`, so a 5000-digit tip height from
the public API or `--expect-payment` floor crashed `int()`
itself past Python's 4300-digit conversion limit, and a node
output value of `"1e999999"` crashed with `decimal.Overflow`
(only `InvalidOperation` was caught) while `"1e5000"`
converted to an int that then crashed printing the status
(all reproduced). Digit counts are now bounded before
conversion (tip height 10 digits, payment floor the 16-digit
money supply, leading zeros normalized), and an output value
outside 0..money supply refuses as malformed evidence before
any int conversion — the bound the oracle's exchange parsers
already applied. 148 CLI tests (was 147); the pinned public
Signet API timed out again, so the WP5 wallets were not
re-checked. WP5 itself still needs faucet coins.

**CLI record-shape gate DONE 2026-12-14** (CLI `satd.py`):
premise finding — the ledger checkers flag a hand-edited record
and its operations refuse cleanly, but the CLI helpers that read
the record first (`_cet_args`, `_refund_args`,
`_funding_unspent`, `_expected_funding`) assumed writer shapes:
`funding` edited to a string/array crashed settle/cancel with
`AttributeError` (cancel is the safe exit for a bad record), a
Signet funding record missing its txids/outputs crashed
activate with `KeyError`/`TypeError` before any node read, and
a missing/text/past-u64 mint or collateral was carried into
the funding-evidence comparison (a past-u64 mint derived a
per-side lock past the money supply; all reproduced). The
helpers now judge the fields they read: non-object funding has
no mode and the ledger judges it (cancel's plain exit
preserved), malformed Signet outpoints and expected funding
refuse with `LedgerError` before any node read. 150 CLI tests
(was 148); the pinned public Signet API timed out again, so
the WP5 wallets were not re-checked. WP5 itself still needs
faucet coins.

**Oracle outcome-lock gate DONE 2026-12-14** (oracle
`attest.py`): premise finding — the event burn refused a second
outcome only sequentially. Two `attest-outcome` processes
started together (a double-run, cron plus manual) both loaded
the announced state, both signed at different prices — two
signatures under one nonce, which leaks the oracle secret — and
both burned and released (reproduced 30/30 concurrent pairs).
Announce and attest-outcome now hold a per-event advisory
`flock` (`<vault-id>.lock` beside the event state, created
0600, never followed through a symlink, never unlinked —
unlinking would let a waiter and a newcomer lock different
inodes) across the whole load-sign-burn sequence; the second
process waits, loads the burned state, and re-releases the
identical outcome or refuses. A planted symlink at the lock
path refuses before signing with the event still announced;
without `fcntl` (non-POSIX) signing refuses rather than
running unlocked. 59 oracle tests (was 58). WP5 itself still
needs faucet coins.

**Ledger lost-update gate DONE 2026-12-14** (CLI `ledger.py`):
premise finding — the oracle outcome lock closed concurrent
signing, but every CLI command still loaded the ledger,
mutated it, and saved with no exclusion between processes:
two commands started together (a double-run, cron plus
manual, settle racing cancel) both loaded the same state,
both reported success, and the second save silently erased
the first booking (reproduced: fund seeds of 500 and 700 sats
on a 1,000-sat fund both succeeded and left 1,700, not
2,200). `save()` now holds an advisory `flock` on
`<ledger>.lock` (created 0600, never followed through a
symlink, never unlinked) across check-and-replace and
refuses when the file's digest no longer matches the bytes
the state was loaded from — including a ledger another
writer created after this one loaded "no file" — so the
stale command reloads and retries instead of overwriting;
the lock is held only for the save, never across node/API
reads, and without `fcntl` saving refuses rather than
writing unlocked. A planted symlink at the lock path refuses
before any write. 151 CLI tests (was 150); the pinned public
Signet API timed out again, so the WP5 wallets were not
re-checked. WP5 itself still needs faucet coins.

**Single-vault status gate DONE 2026-12-14** (CLI `ledger.py`):
the aggregate `status` re-derives every audit flag, but
`status <vault_id>` returned the raw record -- a live
reference with no flags at all -- so the operator checking
one WP5 vault saw a hand-edited settlement split (user_sats
edited to the whole 22,222,222-sat total) printed as clean
evidence while the aggregate flagged the same vault
(reproduced), and mutating the returned dict edited the
ledger itself. Single-vault status now returns a copy of
the record carrying an `audit` verdict (`clean`, `flags`,
`duplicate_txids`, `ledger_flags`) re-derived by the same
checkers the aggregate lists use -- one `_vault_audit`
helper feeds both, so the verdicts cannot drift -- and a
hand-planted `audit` field is flagged as unaudited content
and overwritten, never trusted. 153 CLI tests (was 151).
WP5 itself still needs faucet coins.

**Key-separation + reorg-confirmation + breaker-window gates DONE
2026-12-14** (CLI `ledger.py`/`vault_address.py`/`satd.py`, Rust
`terms.rs`, oracle `attest.py`/`oracle.py`): three premise
findings. (1) Distinct party keys were judged by byte equality,
so a negation pair (same x, opposite parity; secrets d and n-d)
proposed as a clean 2-of-2 -- one holder controls both MuSig2
halves and both payout addresses coincide, since payout
derivation drops the prefix (reproduced) -- and an oracle key
equal to a party's x let that party attest its own settlement
price. Separation is now by x-coordinate at propose, in the
terms re-derivation, and in Rust `VaultTerms::new`/`validate`.
(2) `activate` re-proved the funding locks unspent but never
re-checked confirmations: a reorg dropping a funding tx back
to the mempool still reads unspent at 0 confirmations from
`gettxout` (mempool included) and `spent=false` from the
public-API outspend, which also discarded the tx-level
confirmations -- the mint booked against an unconfirmed,
double-spendable lock (both sources reproduced).
`_require_unspent` now refuses below 1 confirmation (missing
or malformed field included) and the public-API output read
carries confirmations in the node shape. (3) The circuit
breaker's within-window reading (a) was fed the oldest
sample's price, which the breaker branch's own condition
places at least one full window before this window's start,
so the logged move was measured against a price from two or
more windows back (reproduced: -25% firing read as -3.57%
silent). Reading (a) now uses the interpolated price at the
window start (`oracle.price_at`, shared with `twap`). 154 CLI
tests (was 153), 60 oracle tests (was 59), 72 Rust tests. The
pinned public Signet API timed out again, so the WP5 wallets
were not re-checked. WP5 itself still needs faucet coins.


**Broadcast structural gate DONE 2026-12-14** (CLI `satd.py`
`_raw_tx_txid`): premise finding — the pre-broadcast parser
claimed a strict wire-format parse, but three consensus-/relay-
invalid shapes passed it and were refused only by the network,
after submission: a duplicated input outpoint (the two-input
CET with one side's funding outpoint pasted twice -- the same
coin spent twice in one tx), segwit serialization with every
witness empty (superfluous witness record, BIP 144, even when
scriptSigs carry the authorization), and version 0 (negative
and above-3 versions likewise). All three now refuse before
any network read, with the duplicated outpoint named; the
witness stack is tracked as a stack, so a stack holding one
empty item still counts as no signature material. 154 CLI
tests (count unchanged; the broadcast malformed-hex test now
covers the three shapes). The pinned public Signet API timed
out again, so the WP5 wallets were not re-checked. WP5 itself
still needs faucet coins.

**Oracle-announcement pin gate DONE 2026-12-14** (Rust
`satd-vault/src/tx.rs`, RUNBOOK §5 step 2): premise finding —
the ledger pins the oracle key at `propose` and settlement
attests under that key, but no Rust gate ever received it:
`VaultSetupParams` and the CET pre-sign/verify/complete gates
judged only that the announcement's nonce differed from its
oracle key, and `decode_presigned_setup` verified a stored set
against the announcement in its own header. An announcement
supplied by the counterparty, from the wrong file, or under a
stale key passed every gate (reproduced: an announcement whose
oracle key is the HP's own key pre-signed, verified and
completed the cap CET under an attestation only the HP could
make; a foreign oracle's announcement instead strands the lock
until the refund, since the real oracle's attestation adapts
nothing). Every gate now takes the pinned oracle x-only key —
`expected_oracle_xonly` on `presign_all_cets_two_inputs`,
`verify_presigned_cets`, `complete_presigned_cet` and
`decode_presigned_setup`, and as a `VaultSetupParams` field the
setup session, aggregation and storage gates all judge — and
refuses an announcement under any other key, a degenerate
nonce, or a pinned key equal to a party's x. 73 Rust tests
(was 72). WP5 itself still needs faucet coins.


Active-vault refund booking (2026-12-14 premise check):
the joint refund is co-signed at setup for the live vault
(dead-oracle exit, spec section 4.3), but `Ledger.cancel`
accepted it only from FUNDED — once WP5 activates and mints, a
refund confirming at maturity + 7 days had no ledger transition
(settle/roll/redeem need an attestation that will never exist),
so the ledger stayed ACTIVE, audit-clean, with 999,000 cents of
SATD recorded outstanding over collateral already spent
(reproduced; the identical evidence from FUNDED booked clean).
ACTIVE -> CANCELLED now takes the same gate as FUNDED (unlock,
refund txid, evidence spending both funding outpoints with the
equal per-side fee split, wall clock on Signet / rehearsal clock
on fixture, plain flagged exit only for a record that does not
re-derive); `_refund_mismatches` accepts the ACTIVE cancel event,
a cancelled-after-activation vault re-derives its mint/fee
accounting in full, and the CLI reads Signet refund evidence from
the node for ACTIVE as for FUNDED (it previously fell into the
fixture evidence-file branch). 156 CLI tests (was 154). WP5 itself
still needs faucet coins.

**Odd-cent floor gate DONE 2026-12-14** (oracle `oracle.py`
`vault_floor_cents`, `attest.py` signing gate, spec §5.3):
premise finding — the attestation price domains were judged
against `p0 // 2`, but the CET grid's step-0 price rounds half
up, `(p0 + 1) // 2`; the two differ exactly at an odd-cent P0,
where `p0 // 2` is strictly below 0.5 * P0 and no CET settles
it. At P0 = 9,000,001 cents a settlement attestation at
4,500,000 verified clean (and the signer would sign it)
although attest-outcome and the ledger both refuse that price,
while a `default` attestation at the same cent was refused as
not below the floor — the cent belonged to neither domain, so
neither settlement nor the gap-default fund draw could book.
The floor is now the grid floor in signer and verifier alike,
so the domains partition the integer prices (default below,
settlement at or above); even-cent P0 is unchanged. 61 oracle
tests (was 60), 156 CLI tests, 119 root tests, simulate.py
exit 0, env check green; the pinned public Signet API answered
this round and both WP5 wallets still hold 0 sats. WP5 itself
still needs faucet coins.

**Confirmed-successor lineage gate DONE 2026-12-14**
(`prototype/cli/ledger.py` `_settlement_mismatches`/`fund`,
spec §4): premise finding — `roll()` books a late successor
whose Signet funding confirmed inside the 24 h proposal
window (`confirmed-funding`), but the lineage auditor judged
that window by booking time alone, so `fund()` refused the
successor the writer had just opened — after the old vault
had settled and `propose()` had saved (reproduced: successor
terms 100,000 s before booking, both funding blocks
in-window). SATD was neither rolled nor redeemable, the
successor could never fund, and the roll could not retry;
the dry-run clone cannot catch it because it proposes
without `rolled_from`. The auditor now mirrors the writer —
in-window funding `block_time`s (recorded, or the pending
evidence `fund()` is booking) book late clean, a block past
window + miner skew still refuses untouched. 157 CLI tests
(was 156), 61 oracle tests, 119 root tests, simulate.py
exit 0, env check green; both WP5 wallets re-checked 0/0
this round. WP5 itself still needs faucet coins.

**Single-option gate DONE 2026-12-14** (CLI `satd.py`, oracle
`attest.py`): premise finding — argparse is last-wins, so
`seed-fund --sats 100 --sats 700` booked 700 and the
unambiguous abbreviation `--sat 50` booked too (both
reproduced): the command a reviewer reads in the transcript
could name one amount, price, attestation file or oracle key
first and silently act on another, the same ambiguity the
duplicate-JSON-key gates refuse in evidence files. Both CLIs
now parse through a `_Parser` whose options are single-use
(a repeat, `--opt=value` form and `--manual` included,
refuses at parse time before the ledger is loaded or any key
is read) with abbreviations off, so every option has exactly
one spelling and one value. 160 CLI tests (was 159), 63
oracle tests (was 62); Signet tip height 335196 via the
pinned public API. WP5 itself still needs faucet coins.

**Smaller-notional builder gate DONE 2026-12-14**
(`satd-vault/examples/regtest_cet.rs`, regtest rehearsal):
premise finding — the builder hard-coded the canonical terms
($10,000 mint, created_at 1_700_000_000), so the only vault it
could build locks 11,111,111 sats/side (far above one faucet
drip per side) and funds years after its 24 h proposal window,
which the ledger refuses as stale-P0: WP5 could never book even
with coins in both wallets. Every command now takes
`--mint-cents`/`--created-at` (defaults stay the canonical
rehearsal terms), `address` prints the vault_id/mint/created_at
the ledger `propose` must match (verified identical for an $8
mint at $90,000: C = 8,888 sats/side), and arguments take the
canonical spelling the Python CLIs already enforce — Rust
`parse::<u64>()` accepted `+9000000`/`09000000`, `Txid` accepted
uppercase hex, and a repeated sizing option would last-win
(all reproduced, now refused). Rehearsal checks the small terms
and the three refusals. WP5 itself still needs the faucet coins
in both wallets (re-checked 0/0 this round).

**WP5 vault funding broadcast on Signet 2026-12-15** (smaller
notional, labelled as such): oracle samples refreshed by candle
bootstrap (61 per-minute medians, coinbase/kraken/bitstamp;
Source A region-blocked), 1-hour TWAP $45,333.70. Vault proposed
at P0 4,533,370 cents, mint 500 cents ($5), created_at
1797305867, C = 11,029 sats/side, vault_id
`4e07cb6b1b3c4390a53258f41e27254e077803f7aca1c6cef8151817a18cde09`,
funding address `tb1p405nwnnqu3gcl77xrxcde0vw26jc5ffae540a50cm6cffcxxstkqnrc39g`
— ledger `propose` and `regtest_cet address signet` agree on
vault_id, address, collateral and both payout addresses. The
real oracle announced the event before funding
(`prototype/satd-oracle/runs/announcement-4e07cb6b….json`, oracle
key pinned at propose). Exit set pre-signed and gate-verified
before broadcast: joint refund
`fc7a68062728c7ac7e1242e1520559a578a8c039e95533d7ee79edbf715aabd1`
(locktime height 337243 = tip 335227 + 2,016 blocks, maturity
+ 7 days; 10,923 sats/side after the 106-sat fee share) and one
partial refund per side (user
`465948cd060fffc155ac613b8fe28e874a20627e7b0810083f8a48fbb83152b5`,
HP `4e28da1c1a459d736c44583f63b06b3987adbb1415c7d4c30ffbf5a92abd9cb0`,
10,829 sats each after a 200-sat fee). Both funding transactions
signed in their own wallets (output 0 exactly C to the vault
script, 400-sat fee, 153 vB, change back to the funding wallet)
and broadcast through the gated CLI: user
`c7bedcd651264ccf6bd97bea3d515002522911fa27c42802f0a1aed8be60055c`
(change 7,271 sats), HP
`27f600e9e7da1d9a35efd56c651b4e378ca40eba06dff0d3a42659709ed5968f`
(change 8,571 sats). At the last gated read both were known in
the mempool with 0 confirmations (tip 335228, no new block for
~15 minutes); booking (`fund --mode signet`), `activate`,
attestation, CET broadcast and the manual roll are the next
round's steps, in that order, once both confirm. 119 root +
161 CLI + 65 oracle tests pass, `simulate.py` exit 0, env check
green. Signet test coins only; no token, no real funds.

**WP5 roll funding-source constraint 2026-12-15** (found while
both funding transactions sat unconfirmed at tip 335228):
RUNBOOK step 5 built successor funding before broadcasting
the old CET, but in the live smaller-notional run each wallet
holds only its change after funding (user 7,271 sats, HP
8,571) against successor collateral of about 11,029 sats per
side at an unchanged price, and the CET payout outputs do
not exist on chain yet. The runbook now records the
sequential variant (CET confirms first, successor funding
built from confirmed payout plus change, booked with the
same `--successor-created-at` inside its 24 h proposal
window, unhedged gap labelled, never presented as atomic)
and the chained variant's missing gate support (prevout
taken from the completed CET itself). Check the arithmetic
before attesting. Funding confirmation, booking and
activation remain the next on-chain steps.

**WP5 manual roll on Signet 2026-12-15** (sequential variant,
labelled manual): both funding transactions confirmed in block
335229, the ledger booked them (`fund --mode signet`, outputs
verified unspent) and `activate` minted 500 cents, vault ACTIVE.
Fresh candle bootstrap (61 medians, coinbase/kraken/bitstamp)
gave a 1-hour TWAP of $44,755.53; the `roll_check` attestation
(−1.28% from P0 $45,333.70, below the 30% trigger) and the
outcome attestation for CET step 97 (grid $44,653.69) were
signed under the announcement recorded before funding. The CET
(`f1100b84f231e389ed2f5aff08fd9da2aa2c91b13e8b5575b5c832df66567567`,
212 vB, 212-sat fee from the HP share) paid the user 11,197
sats and the HP 10,649 sats and confirmed in block 335239.
Successor terms were agreed at the attestation moment
(created_at 1797311215, P0_new $44,755.53, mint 500 cents,
C = 11,171 sats/side, vault
`9f247260d5d95e625b5fc48dd3bcc712f818ea8b422fe6e845616a2c28bdf3ce`);
the oracle announced the successor event and its exit set was
pre-signed and gate-verified (joint refund locktime 337255)
before successor funding was broadcast. Each successor funding
transaction spends the confirmed CET payout plus the wallet
change (400-sat fee, 210 vB): user
`80e242f01f40453d4e6713a04a8b296096d26acdef868205ba91861512026da0`,
HP `b56f5fa17c56c7cc515e56796ed4f2a5c2f36f50097fb70ef2aea79229729a95`.
Both successor funding transactions confirmed in block 335239
(5 confirmations at tip 335243, gated `signet-tx` read), and
the roll was booked with `roll --manual --cet-txid …
--new-user-txid … --new-hp-txid … --successor-created-at
1797311215` inside the successor's 24 h proposal window: old
vault SETTLED (trigger `manual`, verification clock
`confirmed-cet`), successor ACTIVE at P0 $44,755.53 with 500
cents minted and an HP top-up of 522 sats recorded; ledger
status re-derivation is clean. Booking exposed a gate bug —
a manual roll required a `settlement` attestation while the
live roll attested `roll_check`, stranding the confirmed CET
unbookable — fixed so a manual roll takes either type a roll
already takes (`roll_check` or `settlement`), pinned by test.
The unhedged gap between CET confirmation and successor
funding confirmation is recorded as such, never presented as
an atomic roll. Signet test coins only; no token, no real
funds. WP5's manual-roll leg is complete; what remains of
WP5 is the roll-chain second leg / settle-or-redeem exit of
the successor vault.

**WP5 second leg on Signet 2026-12-15** (labelled manual
settle of the successor): fresh candle bootstrap (61 medians,
coinbase/kraken/bitstamp) gave a 1-hour TWAP of $44,494.81;
the `settlement` attestation (−0.58% from successor P0
$44,755.53) and the outcome attestation for CET step 99 (grid
$44,531.75, 9,950 bps) were signed under the successor
announcement recorded before its funding. The CET
(`741abf6e5fdcfab5a32f80cb5bdf0470104faf7bcf78be0e64831f13adad1cf8`,
212 vB, 212-sat fee from the HP share) paid the user 11,228
sats and the HP 10,902 sats (gross HP share 11,114; total
22,342 = 2C) and confirmed in block 335245 (block_time
1797315697, gated `signet-tx` read). `settle --manual` booked
it against the confirmed CET (trigger `manual`, verification
clock `confirmed-cet`): the successor is SETTLED, both vaults
are SETTLED, and ledger status re-derivation is clean. That
completes the WP5 live leg at the smaller notional the faucet
balances allow ($5 mint, manual labels); the canonical
$10,000 two-leg chain remains regtest-rehearsed only, and its
quantized HP net P&L expectation (−$188.19) is unchanged.
Signet test coins only; no token, no real funds.

### WP6 — Gap-crash and insurance-fund draw demonstration

Demonstrate the failure path that the fund exists for, on the local ledger
with a crafted attestation (no real crash is needed or wanted).

1. Craft an attestation for a price below the DLC floor (e.g. $42,750,
   −52.5% from $90,000) and run the settlement through the ledger.
2. Verify the shortfall math: at $42,750 the vault total is $9,500 and the
   shortfall is **$500 — exactly 5.00% of supply**. The 10.5% BTC fund
   (11.67 BTC on a $10,000,000-supply ledger) pays $498,750 at that price
   and leaves a $1,250 (0.01%) haircut — the v0.1 claim that a 5% fund
   covers it in full treated the fund as constant dollars (adversarial
   review C2; corrected break-even price for a 5% BTC fund is $43,902,
   from `fund_break_even_price_btc`).
3. Repeat at $40,000 (shortfall $1,111, 11.11%) and $30,000 (shortfall
   $3,333, 33.33%) on a $10,000,000-supply ledger with the 10.5% BTC
   fund (11.67 BTC): the fund pays first and the remainder is recorded
   as a pro-rata haircut — 6.44% at $40,000, 29.83% at $30,000.
4. Verify the vault enters `DEFAULTED`, not `SETTLED`, and the haircut is
   recorded as `haircut_bps` on the ledger.

**Acceptance:** the fund-draw path executes end to end on the ledger; the
three gap-crash rows match `simulate.py` exactly; the haircut is visible in
the ledger output, not hidden.

**Status 2026-12-11: done locally** (`prototype/cli/`, 20 tests then,
26 since the 2026-12-12 funding-binding guards below; oracle 26
tests). The demo runs per vault — one $10,000 vault at
$90,000, fund seeded at that vault's 10.5% BTC target (1,166,667 sats) —
so the amounts are 1/1000 of the $10,000,000-supply rows above and the
percentages are identical; the tests cross-check the USD split against
`simulate.py` on the $10,000,000 ledger within a cent per vault of
integer-satoshi rounding. Results (updated 2026-12-13: the shortfall
includes the agreed 212-sat CET fee, since the user receives the
floor payout, not the gross total): at $42,750 the shortfall is
1,169,803 sats, the fund pays 1,166,667 sats ($498.75), remainder
3,136 sats, `haircut_bps` 2; at $40,000 shortfall 2,777,990 sats,
remainder 1,611,323 sats, `haircut_bps` 645 (6.44%); at $30,000
shortfall 11,111,323 sats, remainder 9,944,656 sats, `haircut_bps`
2,984 (29.83%). The vault enters `DEFAULTED`, the HP gets 0, the user
gets the floor payout plus the fund payment, and the haircut is in
`status` output.
A new `default` attestation type carries the gap price: its price domain
(strictly below the floor) is disjoint from settlement's, so neither can
be replayed as the other (spec §5.3). Guards tested: settlement
attestation cannot default, default attestation at/above the floor is
rejected, tampered attestation rejected, state and fund unchanged on
every rejection; an empty fund records the full haircut (501 bps at
$42,750 — ceil of the exact 500.0001 bps). Ledger accounting only; no
BTC moved, nothing on Signet.

### WP7 — Runbook, handover, and Phase 2 notes

Write down everything an independent builder needs to repeat WP5 and WP6.

1. `prototype/RUNBOOK.md`: prerequisites, key generation, faucet steps,
   every CLI command in order, expected output at each step, and the
   observed Signet transaction ids from the acceptance run.
2. A "known limitations" section: single oracle (not 5-of-7), manual roll,
   local ledger instead of a rollup, no keeper, no audit.
3. A Phase 2 handover note: what changes when the rollup choice is made
   (the §9 engine replaces the CLI/ledger; the vault and oracle code do not
   change), and what the FROST threshold set needs (the §5.3 format is
   already threshold-ready — only the signer changes). The note also
   records the whitepaper §7.5 HP-economics findings as a Phase 2 input:
   the 1–8% stability-fee band does not hold HPs in a deep bear (break-even
   fee +18.9% APY at a −50% log drift; HPs walk away below about −34%
   drift/yr), so Phase 2 must decide whether to widen the band, recruit
   reserve-backed HPs, or accept mint pauses in bear years — and the
   Signet run cannot test this, because its single HP is the team.

**Acceptance:** a builder who did not write the code can repeat the
acceptance run from the runbook alone; the handover note names the exact
files that Phase 2 will replace.

**Status 2026-12-11: drafted locally** (`prototype/RUNBOOK.md`).
Prerequisites and the green environment check, the full test-suite
commands with observed counts (119 Python + 20 CLI + 26 oracle + 31
Rust, `simulate.py` exit 0), oracle key/sample/attest/verify with the
breaker reading and the Source A region block, a deterministic
offline-fixture walkthrough (test keys 1/2/3, vault
`5f1088fb…e75519`) whose propose/fund/activate/settle outputs were run
while writing it — settlement at $99,000 pays user 10,101,010 / HP
12,121,212 sats, the +10% §8 row — plus the WP6 gap-default walkthrough
(seed 1,166,667 sats, gap $42,750, haircut 2 bps). The WP5 section is a
checklist with an empty expected-vs-actual txid table: it cannot be
completed until faucet coins arrive, so WP7 acceptance is met for
everything except repeating WP5 itself. Known limitations and the
Phase 2 handover (files replaced: `prototype/cli/satd.py` +
`ledger.py`; FROST changes only the signer; §11.6/§11.7 and the §7.5
HP-economics input) are recorded in the runbook §6–§7. Remaining
Phase 1: WP5 only, blocked on faucet coins (human Turnstile or
Mutinynet GitHub sign-in).

**Update 2026-12-15: WP7 complete at the smaller notional.** Faucet
coins arrived (20,000 sats per wallet, distribution confirmed in
block 335210) and the WP5 live leg ran end to end on Signet at a
$5 mint with manual labels: funding confirmed block 335229,
manual-roll CET and successor funding confirmed block 335239,
successor settle CET confirmed block 335245, both vaults SETTLED
with clean ledger status re-derivation (runbook §5 table, filled
with actual txids and splits). The runbook now records the full
repeatable procedure including the sequential-roll funding-source
variant the live run actually used. What WP7 cannot claim: the
canonical $10,000 chain (11,111,111 sats per side) has still only
run on regtest — the Signet wallets hold roughly 18,000 sats per
side after the live leg, three orders of magnitude short, and
closing that gap is faucet-scale, outside this project's control.
Whether the smaller-notional live leg satisfies the intent of
exit criterion 1 (§8) or the canonical run remains required was
the project owner's call. **Decision (2026-12-16): the owner
accepted the smaller-notional live leg as satisfying criterion
1's intent** and authorized the project to continue on that
basis. Honest record: the canonical $10,000 chain has still
only run on regtest; no canonical-notional Signet run is
claimed. Closing that gap literally would need faucet-scale
test coins (11,111,111 sats per side), an external dependency
outside this project's control; under the project's
only-us-and-code rule it is recorded as a post-v1.0 limit, not
a gate.

## 6. Sequencing and effort

Work packages run in order; WP2 and WP3 are independent of each other and
can proceed in parallel once WP1 is done. WP4 needs WP2 and WP3. WP5 needs
WP4. WP6 needs WP4. WP7 is written as the work lands and finished last.

| Package | Depends on | Rough size (planning estimate, not a commitment) |
|---|---|---|
| WP1 Signet environment | — | Half a day |
| WP2 Vault terms + CETs | WP1 | Largest package; adaptor signatures are the hard part |
| WP3 Oracle service | WP1 | One day |
| WP4 CLI + ledger | WP2, WP3 | Two days |
| WP5 Acceptance run | WP4 | One day plus Signet confirmation waits |
| WP6 Gap-crash demo | WP4 | Half a day |
| WP7 Runbook + handover | WP1–WP6 | Half a day |

Sizes are rough planning estimates for a single builder who already knows
Rust and Bitcoin transaction construction. The honest uncertainty is WP2:
if `rust-dlc`'s adaptor-signature support does not reproduce the §8 vectors
within 1 satoshi, WP2 grows — that is the first thing to test, before
building the CLI around it.

## 7. Risks and mitigations

| Risk | Effect | Mitigation |
|---|---|---|
| `rust-dlc` is unmaintained or its adaptor signatures do not match the §8 vectors | WP2 stalls; a custom DLC stack is a large job | Test the library against the §8 vectors first, before any CLI work. If it fails, evaluate alternatives (including a minimal hand-rolled CET builder for the 301 fixed payouts) and report before proceeding. |
| Signet faucet is dry or rate-limited | WP1/WP5 cannot fund vaults | Request coins early; keep a small reserve of test coins; note that faucet availability is outside SATD's control. |
| Oracle price source outage (one of the four exchanges) | TWAP degrades | §5.2 already handles it: median of available sources, at least 3 of 4 required. A missing source is logged, not fatal. |
| CET count / transaction size | 301 pre-signed CETs are heavy to manage off-chain | Only the funding tx and the one executed CET touch the chain. Off-chain CET storage is a solved bookkeeping problem, not a consensus problem. |
| Operator key handling on a shared machine | Testnet keys leak (valueless, but bad practice) | Fresh keys, local generation, never reused on mainnet, documented in the runbook. |
| Signet reorganizations | A funding tx confirmation is undone | 1 confirmation is the Phase 1 rule (spec §3); the acceptance run records confirmation depth, and any reorg is logged as an incident, not silently retried. |

## 8. Exit criteria (Phase 1 is done when all of these hold)

From spec §10, made measurable:

1. A full mint → settle → roll cycle executes on Signet, driven by the CLI,
   with the §8 test vectors reproduced on-chain within 1 satoshi.
2. The insurance-fund draw path is demonstrated on a simulated gap crash
   (WP6), with the fund payment and the haircut recorded on the ledger.
3. `RUNBOOK.md` lets an independent builder repeat the acceptance run.
4. No real BTC moved at any point; no mainnet transaction exists; no token
   was created.
5. All code and docs are in the repo, tests pass, and the batch is ready for
   review — Phase 2 starts only after these criteria are met and the rollup
   decision is made.

**Assessment 2026-12-15** (after the WP5 live leg; test counts
re-verified this date: 119 root + 161 CLI + 65 oracle Python tests
and 73 Rust tests pass, `simulate.py` exit 0, environment check
green):

1. **Met by owner acceptance (2026-12-16).** A full mint → manual roll → settle cycle
   executed on Signet driven by the CLI (blocks 335229/335239/
   335245, both vaults SETTLED), with on-chain splits matching the
   CET grid exactly. But at a $5 mint with manual labels, not the
   canonical $10,000 §8 chain, which remains regtest-rehearsed
   only; the §8 rows are reproduced within 1 satoshi offline and
   on regtest, not on Signet. Closing this literally needs
   11,111,111 sats per side of Signet coins.
2. **Met** (WP6, ledger-recorded fund payment and haircut).
3. **Met** (runbook §5 table filled from the actual run; the
   sequential-roll variant is documented as executed).
4. **Met** (Signet test coins only; no token, no mainnet).
5. **Met** (counts above; batch pushed and ready for review).

Phase 2 no longer waits on either: the rollup/BULL2/oracle-lag
decisions are recorded in DECISIONS.md, and on 2026-12-16 the
owner accepted the smaller-notional leg as satisfying
criterion 1's intent (canonical-notional Signet remains a
post-v1.0 limit, not a gate).

**Phase 2 update 2026-12-15.** The rollup/BULL2 decisions are
recorded in DECISIONS.md (Citrea target, BULL2 tradable from the
Phase 2 deployment; both reversible by the owner before deployment).
The threshold-oracle slice is prototyped locally (authenticated
channels, now also carried over loopback-proven TCP framing; no
production network deployment):
tier policy (`prototype/keeper/threshold_policy.py`, normal 5-of-7 /
stress 6-of-7 / fallback 4-of-7, each tier its own FROST group key),
FROST signing and per-tier DKG (`prototype/frost/frost.py`,
`dkg.py`), attestation v2 price evidence wired end to end
(`prototype/frost/attestation_v2.py`: `oracle_set_id` commitment to
the three tier keys, signer refusals, policy + tier-key
verification), and threshold outcome attestation per tier
(`prototype/frost/outcome_v2.py`: pre-funding announcement of a
designated signer set with per-step nonce commitments, group nonces
`R_m`, and adaptor points `T(m)` for the full 301-step grid;
outcome signing only on verified same-tier price evidence, never
for `default`; per-step nonce burn plus per-announcement release
burn with identical re-release, both persistable in an opt-in
per-announcement durable burn store (checksum envelope, mode 0600,
fsynced burn before partials and release record before return,
advisory lock across load-check-burn-sign-release, fail-closed
load; checksum-not-authentication/rollback and the stranded
burned-step crash window recorded as honest limits in
`prototype/frost/README.md`); fail-closed verification including
`s*G == T(m)`), and a transport-agnostic signing-session coordinator
(`prototype/frost/coordinator.py`: strict canonical wire codec
binding session/tier/group/message hash, coordinator state machine
with commitment-list digest, identifiable abort on equivocation or
invalid partial, rejection of replayed/misbound junk without
disturbing the session, deadline expiry naming missing signers, and
a participant endpoint that refuses a forged round-2 request
without burning its nonce pair), and a transport-agnostic DKG
session layer (`prototype/frost/dkg_transport.py`: strict canonical
wire codec binding session/tier/threshold/participant set, round 2
shares encrypted to the recipient's transport key so the
coordinator routes ciphertext it cannot decrypt and retains only
share hashes, round 1 proofs verified on receipt, identifiable
abort on equivocation or an invalid round 1, rejection of
replayed/misbound junk without disturbing the session, deadline
expiry naming missing participants, and a participant endpoint that
refuses a forged transcript without burning or revealing shares), and
the authenticated transport itself over an emulated in-memory relay
(`prototype/frost/auth_transport.py`: pinned BIP340 identity roster,
four-flight mutual-authentication handshake signing a transcript
bound to roster digest/context/both ids/both ephemeral keys and
verified against the pinned key for the claimed id — impersonation
fails, no unauthenticated fallback — directional HKDF channel keys,
sequenced encrypt-then-MAC frames failing closed on
replay/reorder/tamper/truncation/cross-session injection, sender id
derived from the handshake, and full normal 5-of-7 signing and DKG
sessions driven over those channels through an adversarial relay
that drops/duplicates/holds/tampers frames; the DKG adapter gives
each participant a coordinator channel plus peer channels, with
share bytes delivered sender-to-recipient so sender identity is
handshake-derived, never wire-claimed or coordinator-vouched; and
the attestation v2 evidence signer wired over the same channels --
coordinator and every selected signer independently prepare the
exact unsigned attestation, each signer holds only its own share
and sends its commitment/partial only on its own authenticated
channel, only selected signers get registered channels, the
coordinator cannot substitute or forge a partial for a signer who
did not send it, and the result is byte-identical to the
in-process collected-setup signer for the same fields and nonce
pairs; and threshold outcome signing wired over the same channels
-- each designated signer holds only its own share and per-step
nonce pairs and publishes only commitments, the coordinator
(public data only) aggregates the identical announcement, every
designated participant independently verifies the price evidence
before burning its step (durably first with its opt-in per-signer
burn store), partials are verified on receipt with identifiable
abort, identical re-release and conflicting-outcome refusal hold
per participant, and the outcome is byte-identical to the
in-process signer's for the same announcement, evidence, and
nonce pairs), and a real TCP socket transport for those channels
(`prototype/frost/socket_transport.py`: 4-byte length-prefixed
framing with a strict maximum frame size refused from the prefix
alone, exact reads/writes over partial/coalesced segments,
whole-frame deadlines, fail-closed teardown on EOF/truncation/
oversized length/timeout, no plaintext fallback, sender identity
still handshake-derived; loopback-proven including a full normal
5-of-7 signing session over sockets and a byte-flipping/replaying
proxy, and full normal 5-of-7 DKG (complaint/reveal and
verdict-digest broadcasts included), evidence, and outcome
sessions driven over sockets through the same connection
wrapping, with a complaint, an evidence commitment, and an
outcome partial frame each byte-flipped in transit by the proxy,
rejected fail-closed, and accepted on honest retransmission).
Spec: DLC_ORACLE_SPEC.md §5.1/§5.3. Honest limits
recorded there and in `prototype/frost/README.md`: designated-set
outcome liveness (only the announced `t` signers can sign a tier's
outcome), durable outcome burns only via the opt-in burn store
(per-announcement in-process, per-signer in the outcome adapter;
in-memory otherwise) and in-memory session state, outcome policy
inputs carried by the signing request (a deployment participant
must check them against its own authoritative state), authenticated transport
over loopback-proven TCP framing but no production network
deployment (no TLS/Noise, reconnection only as manual
primitives -- `reconnect()` of a closed connect-created
connection, plus the opt-in bounded caller-driven
`reconnect_with_backoff(...)` retrying it with a deterministic
capped exponential delay schedule -- fresh handshake to the
same pinned peer on every attempt (an impersonator just fails
it each time), nothing resent automatically, no background
thread, no automatic reconnection on send/receive failure,
pooling only as the opt-in caller-driven `SocketConnectionPool`
(bounded idle connections per pinned peer, optional idle expiry,
exclusive checkout; closed/buffered-message/expired connections
discarded, never pooled; no background thread, and a health-check ping
on checkout only when the caller opts in with `health_check_timeout` --
each idle candidate is then pinged before handout and
discarded/replaced on failure or on buffering an application message,
but the peer must be servicing `receive_message()`/`ping()` to pong, so
a busy-but-alive peer can false-positive and lose its healthy idle
connection; without the opt-in liveness is unproven and a stale
connection may fail fail-closed on first use for the caller to discard
and retry; no automatic reconnection or replacement of a checked-out
connection; borrowers share one authenticated session
-- sequences, session keys, retained last frame, and counters carry
over -- so pool only within one trust/application context), no session
resumption/replay;
heartbeat only as a manual
`ping()` primitive -- authenticated ping/pong, the peer must be
servicing `receive_message()` / `ping()` to pong, no
automatic/background heartbeat, no liveness guarantee -- or
junk-frame limiting
beyond the frame-size cap and deadlines
except two opt-in limits -- a consecutive-rejected-frame budget
(`max_consecutive_rejected_frames`) and a sliding time-window
rate limit (`rejected_frame_rate_limit=(max_rejected_frames,
window_seconds)`), both defaulting to unlimited;
retransmission only as a manual last-frame primitive
(`resend_last_frame()` -- no ACK/NACK protocol, no automatic
retransmission, no multi-frame buffer);
custom unaudited composition), identity-key
provisioning/rotation/revocation is deployment work (the coordinators are single
points for liveness, not safety — they cannot forge, substitute
a partial/outcome, or decrypt, but can stall or censor a session;
a false bad-share claim in the
DKG remains unadjudicated), custom
unaudited crypto, stress tier as booking/policy rule, fallback
locktime enforced by the CET `nLockTime`. Nothing is deployed, no
token exists, and no real funds are involved; the canonical-notional
Signet leg above remains open.

## 9. Verification note

Every number in this plan was reproduced from `simulate.py` before writing:

- Settlement rows: `settle(10000, 90000, P1)` for `P1` in 81,000 / 99,000 /
  45,000 / 180,000 / 117,000.
- Roll chain: `roll_chain(10000, 90000, [117000, 81000])` → HP net P&L
  −$153.85, injected $16,153.85, withdrew $6,000.
- Fees: mint $10.00 + stability (3% APY, 30 days) $24.66 + redeem $10.00 =
  **$44.66** on $10,000.
- Fund break-even: `fund_break_even_price_btc(90000, 0.105)` = **$42,755**;
  `fund_break_even_price_btc(90000, 0.05)` = **$43,902** (the v0.1
  constant-dollar figure $42,750 is corrected in whitepaper §8, review C2);
  `shortfall(10000, 90000, 42750)` = **$500** (5.00% of supply).
- Roll cost: `maturity_rolls_per_year()` = **52.14**; `rolls_per_year_mc(0.8)`
  mean 52.00, max 53 (2,000 paths) — the maturity clock dominates, early
  rolls add <1/yr even at 120% vol (mean 52.84, max 56). `thirty_day_cost`
  reproduces the whitepaper §7.4 table under the free reading (**$44.66**)
  and gives **$87.51** under mint-only and **$130.37** under mint+redeem;
  `user_value_after_rolls(10000, 52, "both")` = **$9,011.31** (-9.89%);
  `holding_cost_apy` 3.00% / 8.21% / 13.43% APY; `fund_income_with_roll_fees`
  0.60% / 3.21% / 5.81% of supply/yr (10.5% target in 17.50 / 3.27 / 1.81 yr);
  `roll_onchain_cost_usd(20, 90000)` = **$6.66**/roll, $347.27/yr (3.47%);
  `hp_walkaway_threshold_with_roll_fees(0.80)` -33.5% / -30.9% / -28.3%/yr.
  The ~370 vB/roll on-chain size is a WP2 budgeting estimate: the CET
  leg is now measured at **212 vB signed** for the two-input CET
  WP5 broadcasts (178 vB unsigned, 2026-12-12; the single-input
  joint-output CET measured 154/137 vB on 2026-12-10), so the
  estimate stands only for the funding leg, which needs real
  Signet UTXOs to measure (WP5). At 20 sats/vB the
  measured CET leg costs ~4,240 sats (~$3.82 at $90,000), not the
  ~$6.66/roll the §6.5 table charges for a whole roll — the table
  still holds as a roll total until the funding leg is measured.
- Collateral: `10000 / 90000` = 0.111111 BTC per side, 0.222222 BTC total.
- Roll trigger: `needs_roll(90000, 117000)` is true at +30%.
- Circuit breaker: `breaker_twap_move_within_window(-0.30)` = -15% (the
  within-window reading never fires in a -30%/h crash);
  `breaker_spot_move_needed()` = 0.40; `hour_over_hour_twap_move(-0.30)`
  = -0.30 (the hour-over-hour reading fires at the second hourly check).
- Median of sources: `attested_median([90000, 90000, 91800, 91800])` =
  $90,900 (+1.00%, nothing discarded); `attested_median([90000, 90000,
  94500, 94500])` = $92,250 (+2.50%, discard emptied, fallback);
  `attested_median([63000, 63000, 90000, 90000])` = $76,500 (two frozen
  sources, +21.43% vs the true price).
- WP1 environment: `python3 scripts/check_signet_env.py` reports Python
  3.12.3 present and `bitcoind`, `bitcoin-cli`, `cargo`, `rustc` missing
  on the build machine (see `prototype/WP1_ENVIRONMENT.md`). **Update
  2026-12-10:** all four tools are now present (Bitcoin Core 32.1.0,
  Rust 1.100.1); the node runs at block 0 with 0 peers and the
  `satd-user` / `satd-hp` wallets are loaded — WP1 acceptance still
  needs faucet coins plus one confirmed test transaction.
- Rust vault math (`prototype/satd-vault`, 31 tests, `cargo test
  --offline`, clippy clean, 2026-12-10): the five §8 rows in integer
  satoshis — (−10%) 12,345,679 / 9,876,543; (+10%) 10,101,010 /
  12,121,212; (floor) 22,222,222 / 0; (cap) 5,555,556 / 16,666,666;
  (+30%) 8,547,009 / 13,675,213 — each within 1 satoshi of the
  `simulate.py` float values (largest difference 0.68 sat); all 301
  CETs conserve (`user + hp == 22,222,222`) and decrease monotonically
  with price; no CET exists outside [0.5x, 2.0x]; the nearest CET is
  within half a step of the price (0.25% at the peg, 0.50% at the
  floor — the whitepaper §5.5 worst case, reproduced from the Rust
  side). CET builder (`src/tx.rs`, 12 tests): the P2TR funding output
  and the CET transactions on `rust-bitcoin` 0.32; the BIP-341 sighash
  (key-path spend, `SIGHASH_DEFAULT`) computed two ways — the
  `bitcoin` crate's `SighashCache` and a hand-built preimage from the
  transaction's consensus serialization — agreeing exactly; the
  adaptor round trip over the real sighash under the Taproot-tweaked
  aggregate key, with the adapted signature a valid key-path witness;
  the tweak computed three ways (manual tagged-hash, `bitcoin` crate,
  `musig2` taproot tweak) and agreeing, pinned to the BIP 341 wallet
  test vector; the fee comes out of the HP's share, so fee-0 CETs
  reproduce the §8 rows exactly; measured CET size 137 vB unsigned,
  154 vB signed. Fixture fix in the same batch: the `HP_PK` test
  constant was not a curve point (its x-coordinate is a quadratic
  non-residue) — corrected to the real 2G and pinned by a regression
  test deriving both test keys from secrets 1 and 2.

Re-run with `python3 simulate.py` and `python3 -m unittest discover -s tests`.
An implementation must reproduce the §8 rows in integer satoshi arithmetic
within 1 satoshi; the Python simulation uses floats for readability and is
the reference, not the implementation.

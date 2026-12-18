# Guarded funding v2 — freeze, verify whole, publish, fund

Gap item 4 of `AUDIT_REMEDIATION_2026-12-17.md`, in labelled local
emulation. No mainnet, no real funds, no network: publication and
broadcast are injected objects. A regtest rehearsal of this builder
ran on 2026-12-18 (`prototype/regtest/rehearse_funding_builder.py`,
22/22 checks, Core accepted 3 and rejected 6): funding mined at
264 vB with the bundle's txid intact and the bundle's own initial
refund spent after its locktime. Its seams stay named there: the
builder builds no witness (input signing is an external wallet
act), and the guard adaptor signatures were the labelled hash-tag
doubles, so no vault whose guard adaptors nobody cryptographically
checked is claimed safe to fund.

## The order, and why "freeze" comes first

Every pre-signed CET and refund spends the funding outpoint, so the
funding transaction's txid must exist before the first guard
signature. The specified "bundle verified whole, then published, then
funded" therefore runs as a state machine with no shortcut states:

1. **Frozen** — the unsigned joint transaction is built canonically
   (user inputs, then hedge-provider inputs, each sorted by outpoint;
   vault at vout 0 paying exactly `2C + buffer` in one UTXO, the
   buffer the exact policy amount for the collateral (below) — the
   issuer pre-funds the buffer with the
   lock, so the user side owes `C + buffer`; change per side, omitted only
   when exactly zero and refused when dust; a 240-sat P2A anchor
   last). SegWit inputs only, so witnesses cannot move the txid.
   Sequences are final — no RBF offered, because a replacement would
   orphan the whole bundle, though a full-RBF mempool still lets a
   party double-spend its own input and abort the vault (measured,
   Core v32.1; abort, never steal). The anchor is the fee-bump path
   that survives
   freezing — anyone can CPFP a stale fee without changing the txid,
   which matters because the vault output deliberately cannot be
   spent cooperatively. Fee and anchor are split by a fixed rule
   (user pays the odd satoshi), so both parties re-derive the same
   bytes whatever order they listed inputs in.
2. **Bundle verified** — bound to that txid, vout 0 and the terms
   hash both parties signed; all 21 subsets x 603 outcomes and the
   603 CET transactions byte for byte through
   `coverage/buffered_coverage.py` (imported, not reimplemented),
   602 distinct, with the named txids required to be exactly the
   verified set; every guard adaptor signature through an injected
   cryptographic verifier. No verifier injected means refusal, not a
   weaker check. Before the guard loop, also the parties and the
   initial refund
   whole (2026-12-18): the seven guard keys are committed in the
   terms hash and the funded script must re-derive as their guarded
   leaf; `coverage/party_signatures.py`, imported, verifies the
   user and HP plain BIP-340 pair on every one of the 602 distinct
   CETs (1,204 signatures over the real tapscript sighashes); and
   the initial refund is re-derived byte for byte — Rust
   `refund_tx_buffered` at `P0`, declared fee, slot 0 of the
   decrementing schedule under seven daily updates (maturity + 14
   days) — with all nine setup signatures (seven guards, user, HP)
   required and any refund nonce reused from a CET signature
   refused. The published digest commits the party set and the
   refund bytes and signatures. Before this hook a buffered bundle
   with no party signatures and a garbage refund txid funded: the
   leaf needs both parties on every spend, so that vault settled
   nothing.
3. **Published** — the receipt must name the verified digest.
   Republishing the same bundle is idempotent; publishing a
   different one is not a state the machine has.
4. **Funded** — `verify_funding.py`, which imports nothing from the
   builder, re-parses the exact bytes and re-derives vault id,
   collateral, contributions, change, anchor and fee from plain-data
   terms; the vault id is claimed in a replay registry *before*
   broadcast; the broadcaster must return the frozen txid. An
   unknown broadcast outcome leaves `funding_uncertain` and refuses
   blind retries.

Migration is at the roll only: a funded v1 vault is never
retrofitted, and the successor needs an attested price and a new
vault id. The v1 cooperative spend itself is the bilateral
prototype's transaction; it is not built here.

Measured by running the code (canonical terms, `C = 11,111,111` sats
per side, the 6,393-sat policy buffer, two inputs, both changes,
2,001-sat fee): vault 22,228,615 sats at
vout 0, user change alone shrunk by the buffer, 603 CETs verified
602 distinct (shapes 2/4/5 outputs = 1/1/601), 1,204 party
signatures and the initial refund (11,111,111 / 11,109,871 / 5,115 /
1,278 / 240 sats, the Rust peg vector, 9 signatures) before funding.

## What is not closed

- **Real guard cryptography is a hook.** Rust `verify_guard_adaptor`
  per signature, and the bundle builder that calls it, remain gap
  item 2. Tests inject labelled hash-tag doubles; they prove the gate
  rejects missing, swapped and forged blobs, not that a Schnorr
  signature was checked.
- **The unbuffered form is refused, by council decision**
  (2026-12-18, `UNBUFFERED_DECISION.md`, with the numbers). It funded
  on 601 garbage txids under an honest label; verifying it whole
  would build a second transaction form the guards will not sign
  (exact policy buffer only), the engine will not mint against
  (underfunded cycle refused), and that pays the hedge provider and
  the fund exactly zero. The terms gate requires the buffer to equal
  the policy amount (300 bps/yr, seven days, ceiling): zero refused,
  and so is the shrunken 1,653-sat canonical buffer — 25.9% of
  policy, still 602 distinct transactions, accepted before the gate
  — or an inflated one. The independent verifier refuses the same
  declarations by its own arithmetic. The unbuffered Rust form and
  guard policy remain proof artifacts; nothing here funds them.
- **Refund updates and the roll are not setup objects here.** The
  initial refund is whole; updates are live guard acts at attested
  prices after funding, the cooperative roll is built at roll time,
  and no producer signs any of this yet.
- **The vault script is proved, never supplied.** It must re-derive
  as the NUMS + guard leaf of the pinned
  keys. The buffered settlement scripts are still pairwise-distinct
  P2TR committed in the terms hash, escrow derivation being Rust's.
- **Buffer wired, with an admissibility gate** (2026-12-17): the old
  `buffer_sats != 0` refusal is gone because
  `coverage/buffered_coverage.py` now checks the buffered bundle
  whole against the Rust form (603 CETs, 602 distinct, outputs exact
  to the satoshi, dust folded and reported). Terms that collapse
  below 602 distinct transactions — a pre-signed CET fee that eats
  the buffer, a vault whose steps or dust folds collide — are
  refused with the count named, never funded on a smaller
  expectation. One declared pre-signed CET fee for all 603; the
  anchor and CPFP are the fee-market path.
- **Confirmation tracking is done; broadcast is not alive**
  (2026-12-18, `confirmation_tracking.py`, 31 emulation tests plus
  `regtest/rehearse_confirmation_tracking.py`, 14/14 against Core
  v32.1). `fund()` ends `funded` on a broadcaster's word and now says
  `live: False` in its return, because either party can still revoke
  its own input alone under full RBF. The tracker trusts no
  `confirmations` field: headers from a pinned checkpoint, linkage,
  policy bits, proof of work and merkle roots recomputed, heights
  derived, the raw funding bytes witness-stripped and required equal
  to the frozen transaction with vout 0 exact. Live only at 6
  confirmations inside a six-hour funding window (an unconfirmed
  vault is a free option against `P0`; late is `confirmed_too_late`,
  never minted against), output unspent. Measured in regtest: stuck
  0-conf, stranger's anchor pin, honest CPFP package, 5 of 6 refused
  at the gate, 6 live with Core's count and the 22,228,615-sat UTXO
  agreeing, the funding block invalidated under seven empty blocks
  (live demoted to `reorged_out`, alarmed), re-mined to depth and
  live again, and a second vault killed by a party's full-RBF
  double-spend into terminal `aborted_double_spend`. Residue, exact:
  the source must be the operator's own full node (omission of a
  known conflict is undetectable), difficulty adjustment is policy
  bits per height, not validated retargets, header times carry
  consensus slack. (The mint wiring that residue named is the next
  bullet.)
- **Mint wiring and the signed birth certificate are done, funding
  half** (2026-12-18, `mint_wiring.py`). `LiveMinter` re-observes the
  evidence and calls `require_live()` itself at the mint instant --
  no verdict, state string or cached live is an argument -- adds tip
  freshness (two hours each way), floors under the tracker's policy,
  no birth at or after maturity, everything about the vault derived
  from the frozen plan, and one outpoint one birth read from the
  ledger. Measured then: a ledger that had declared the engine's
  birth-proof regime refused this minter's genuinely live
  six-confirmation canonical vault outright, supply 0, because no
  funding caller produced a certificate. A minter now pins a verifier
  key at construction and, only after that live check passes whole,
  signs the engine's certificate over exactly the resolved birth
  (frozen outpoint, terms hash and notional, the vault UTXO's exact
  22,228,615 satoshis canonical, 576 ceiling buffer cents passed
  explicitly, re-derived depth, mint instant); no live or stale
  evidence signs nothing, counted in tests, a ledger refusal hands
  out no certificate, both regime mismatches and an unpinned key
  refuse by name, and signed accounts must name the terms' pubkeys
  (`pk:` or `xonly:`), never a caller-typed label. Residue, exact:
  the bridge caller does not pin a key or sign yet, so an undeclared
  ledger still takes an opaque string;
  key custody is this process, test keys only, no HSM or signing
  service. (Since: format v2 bound the genesis ledger identity and
  the resolved fee, and v3, 2026-12-18, the gate-derived coverage
  record and the issuing oracle set and epoch -- this minter reads
  both from the ledger and signs them, exposure required to reach
  the frozen lock's satoshis; the price stays the operator's
  co-signed attestation, not a venue check.) The mint policy tightens
  only since 2026-12-18: it was caller-built and checked only >= 1,
  and measured, a seven-day tip age signed a genuine certificate over
  a tip 255,000 seconds old while `min_confirmations=1` booked
  1,000,000 cents on one confirmation; every bound now refuses past
  its published figure at construction, hostile integers included.
  Theft registration is still not mandatory at birth and the bridge
  caller still signs nothing -- other areas' residues, unchanged.
- **Funding-side rolls are done, same guarantees as the mint**
  (2026-12-18, `roll_tracking.py` plus `LiveMinter.roll`). Measured
  before: a genuinely confirmed six-confirmation maturity roll
  (22,228,615 sats into a 20,207,832-sat successor at 9,900,000)
  was refused outright by a declared ledger, no funding caller
  existing, while an undeclared ledger booked an `ACTIVE` successor
  on an invented lock string with no chain at all. The frozen roll
  is the guard's own `roll_shares`/`roll_transaction` imported,
  never a second implementation -- short holder, past 8.0x, changed
  notional or user, underfunding, dust change and an uncapped fee
  refused at construction -- and the tracker mirrors the funding
  one on the shared chain proof: exact bytes, depth derived from
  headers, inside the six-hour window (an unconfirmed roll is the
  funder's free option), successor unspent, a rival spend of the
  predecessor or a revoked top-up a conflict, terminal at depth,
  reorgs and replayed tips refused. Only then is a v4 certificate
  signed over exactly the resolved successor, fee zero by
  construction, coverage and verified bonds as the ledger derives
  them beside the predecessor's charge; no live signs nothing,
  counted, and a provoked refusal leaks no certificate. Residue,
  exact: the attested price, whether the roll was due, the successor
  bundle and guard signatures are the guard's check, not re-checked
  here; the bridge caller still does not sign; no user rotation
  (the engine has no such door); key custody unchanged; evidence
  size capped since 2026-12-18 (below).
- Evidence caps, funding and roll trackers alike (2026-12-18).
  Raw-transaction evidence is the transactions touching the vault's
  outpoints -- a whole-mempool dump proves no more, completeness
  being unprovable either way -- capped by policy at 128
  transactions and 1,000,000 raw bytes per set (the widest honest
  case, a roll, has 19 roles; a standard transaction weighs at most
  400,000 units), 4,032 blocks from the pinned checkpoint (28 days:
  funding window, seven-day vault, refund horizon, slack), and by
  consensus 16,666 txids per block and 4,000,000 raw bytes per
  transaction. Past any cap the observation is refused whole and
  fast, state unmoved, never truncated -- the dropped transaction
  could be the conflict. Measured before, shared CPU: 5,000 junk
  mempool transactions 1.28 s, 20,000 in 5.58 s, one 8.2 MB
  transaction 4.19 s, a 100,001-txid block merkle-checked in 1.77 s;
  after, each is refused in milliseconds and the valid live path is
  unchanged. Honest limit: chain verification stays linear in the
  real txid lists inside the caps, because full lists are the
  merkle proof; the caps bound it, they do not make a 28-day window
  of full blocks cheap.
- Entry-price attestation (`verify_p0` / v3) and UTXO existence
  before broadcast are not done. The builder's regtest rehearsal
  ran (above) with its seams: no witness in the builder, guard
  adaptors labelled doubles, no CET settlement. The stuck-funding
  bump is done and spent in regtest (`funding_cpfp.py`,
  `regtest/rehearse_funding_cpfp.py`, 13/13): a 300-sat parent
  (264 vB, 1.14 sat/vB) pinned by a stranger's final-sequence
  anchor-only child, the honest 151-vB child (bumper's own coin,
  50,000-sat fee, RBF-signalling, v2 — Core refuses v3 here as
  TRUC-violation) replacing the pin, package 50,300 sats over 415 vB,
  parent and child in one block, txid and 22,228,615-sat vault exact.
  Residue, exact: only the anchor-only pin was replaced (a large or
  descendant-chained pin is untested), the parent was above minimum
  relay (below it, package submission/relay is untested), no live fee
  market, and input signing is still a wallet act — the builder emits
  non-witness bytes plus witness assembly, never keys.

## Run

```sh
python3 -m unittest discover -s prototype/funding/tests
```

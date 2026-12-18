# Guarded funding v2 — freeze, verify whole, publish, fund

Gap item 4 of `AUDIT_REMEDIATION_2026-12-17.md`, in labelled local
emulation. No mainnet, no real funds, no network: publication and
broadcast are injected objects, and no regtest rehearsal of this
builder has run (the guarded spends were proved in regtest
separately).

## The order, and why "freeze" comes first

Every pre-signed CET and refund spends the funding outpoint, so the
funding transaction's txid must exist before the first guard
signature. The specified "bundle verified whole, then published, then
funded" therefore runs as a state machine with no shortcut states:

1. **Frozen** — the unsigned joint transaction is built canonically
   (user inputs, then hedge-provider inputs, each sorted by outpoint;
   vault at vout 0 paying exactly `2C`, or `2C + buffer` in one UTXO
   for a buffered vault — the issuer pre-funds the buffer with the
   lock, so the user side owes `C + buffer`; change per side, omitted only
   when exactly zero and refused when dust; a 240-sat P2A anchor
   last). SegWit inputs only, so witnesses cannot move the txid.
   Sequences are final: no RBF, because a replacement would orphan
   the whole bundle. The anchor is the fee-bump path that survives
   freezing — anyone can CPFP a stale fee without changing the txid,
   which matters because the vault output deliberately cannot be
   spent cooperatively. Fee and anchor are split by a fixed rule
   (user pays the odd satoshi), so both parties re-derive the same
   bytes whatever order they listed inputs in.
2. **Bundle verified** — bound to that txid, vout 0 and the terms
   hash both parties signed; all 21 subsets x 603 outcomes through
   `prototype/coverage/combined_coverage.verify_bundle` (imported,
   not reimplemented); unbuffered, 601 distinct CET txids; buffered,
   the 603 CET transactions byte for byte through
   `coverage/buffered_coverage.py`, 602 distinct, with the named
   txids required to be exactly the verified set; every guard
   adaptor signature through an injected cryptographic verifier. No
   verifier injected means refusal, not a weaker check. Buffered,
   before the guard loop, also the parties and the initial refund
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
per side, two inputs, both changes, 2,001-sat fee): 234 bytes of
non-witness serialization, vault 22,222,222 sats at vout 0, anchor
240 sats last. That is not a vsize — no witness is built here, so no
weight is claimed. Buffered, same
terms plus the 6,393-sat canonical buffer: vault 22,228,615 sats at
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
- **The unbuffered form is txid-only, and labelled so.** No CET
  bytes in that envelope and no Python unbuffered byte verifier yet,
  so its party signatures and refund cannot be checked; presented
  there they are refused rather than carried unchecked, and the
  summary says `not_verified_unbuffered_txid_only` / `txid_only`.
  That path proves the state machine in emulation, never that an
  unbuffered vault is safe to fund. Closing it: the unbuffered CET
  form re-derived in Python (Rust `cet_tx_v2`, escrow and HP scripts
  in the terms), then this same hook.
- **Refund updates and the roll are not setup objects here.** The
  initial refund is whole; updates are live guard acts at attested
  prices after funding, the cooperative roll is built at roll time,
  and no producer signs any of this yet.
- **The vault script is proved buffered, supplied unbuffered.**
  Buffered, it must re-derive as the NUMS + guard leaf of the pinned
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
- Entry-price attestation (`verify_p0` / v3), UTXO existence,
  confirmation tracking, stuck-funding policy beyond the anchor, and
  a regtest rehearsal of this builder are not done.

## Run

```sh
python3 -m unittest discover -s prototype/funding/tests
```

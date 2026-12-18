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
   txids required to be exactly the verified set; at least one
   distinct refund; every guard signature through an injected
   cryptographic verifier. No verifier injected means refusal, not a
   weaker check.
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
602 distinct (shapes 2/4/5 outputs = 1/1/601) before funding.

## What is not closed

- **Real guard cryptography is a hook.** Rust `verify_guard_adaptor`
  per signature, and the bundle builder that calls it, remain gap
  item 2. Tests inject labelled hash-tag doubles; they prove the gate
  rejects missing, swapped and forged blobs, not that a Schnorr
  signature was checked.
- **Unbuffered CET and all refund contents are bound by txid, not
  re-derived here.** Buffered CETs are re-derived whole; a refund is
  a txid in both forms, its contents not in the bundle check. The
  residual trust is exactly the item-2 verifier.
- **The vault script is supplied, not derived.** It must be P2TR and
  is committed in the signed terms hash, but proving it is the NUMS
  + guard leaf is Rust `guarded.rs`. The same holds for the buffered
  settlement scripts: pairwise-distinct P2TR, committed in the terms
  hash with the declared CET fee, but escrow derivation is Rust's.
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

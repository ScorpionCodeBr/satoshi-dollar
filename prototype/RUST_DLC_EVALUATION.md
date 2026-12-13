# rust-dlc evaluation for WP2 (PHASE1_PLAN.md section 7, risk 1)

**Date:** 2026-12-10. **Toolchain:** rustc/cargo 1.100.1 (stable).
**Method:** two scratch probe crates in `/tmp` (not in the repo),
each depending on the published crate and built with `cargo build`.
crates.io is reachable from this machine through the egress proxy.

## Verdict

**rust-dlc does not build end to end on the current stable Rust here,
and its CET machinery does not match the spec's Taproot design anyway.**
The vault payout math in `satd-vault` is library-independent and is
done (see `prototype/README.md`); the adaptor-signature binding — the
second half of WP2 step 3 — needs the alternative below, not rust-dlc.
No library choice is made here: the plan requires reporting before
proceeding, and this file is that report.

## What was tested

| Crate | Version locked | Result |
|---|---|---|
| `dlc` | 0.8.0 | Builds. `cargo build` finished in ~37 s. |
| `dlc-manager` | 0.8.0 | **Does not build** (see below). |
| `dlc-messages` | 0.8.0 | Pulled in by the `dlc-manager` probe; the build fails in its dependency `lightning` before the manager itself is reached. |

## `dlc` 0.8.0 builds, but it is the wrong shape for SATD

Its public API is DLC-*channel* oriented (`create_settle_transaction`,
`sign_cet`, `create_and_sign_punish_*`, buffer/settle descriptors).
`sign_cet` takes an `EcdsaAdaptorSignature`: the CET machinery is
**ECDSA adaptor signatures** (the pre-Taproot DLC design). SATD's spec
section 4.1 is Taproot MuSig2 funding with **Schnorr** adaptor
signatures, so even a working `dlc` build would not produce the
spec's CETs without adaptation. The offer/accept flow and the
`ContractDescriptor` types live in `dlc-manager` / `dlc-messages`,
not in this crate. Dependencies: `bitcoin` 0.32.2, `secp256k1-zkp`
0.11, `miniscript` 12.2 — a different secp lineage from `satd-vault`
(`secp256k1` 0.31 + `musig2` 0.4); the two can coexist in one
workspace, but their key/signature types do not mix.

## `dlc-manager` 0.8.0 does not build on rustc 1.100.1

```
error[E0277]: the trait bound `!: Readable` is not satisfied
  --> lightning-0.0.125/src/util/ser_macros.rs:373
```

`dlc-manager` depends on `lightning` 0.0.125, which fails to compile
on rustc 1.100.1: the `!` (never) type no longer satisfies the
`Readable` bound in the crate's TLV-decoding macro. The compiler note
points to Rust issue #148922 (a type-inference change). This is a
toolchain incompatibility in a transitive dependency, not a SATD bug.
Reproduced twice: once in `/tmp` (which also ran out of space — see
below) and once with `CARGO_TARGET_DIR` under `$HOME`, where disk was
not a factor.

## Environment note: `/tmp` is a 512 MB tmpfs

The first `dlc-manager` probe also failed with `No space left on
device` while archiving `miniscript`: `/tmp` is a 512 MB tmpfs and
was 98% full with the two probe target dirs (229 MB + 267 MB). Cargo
target directories for dependency-heavy builds must live under
`$HOME` (e.g. `CARGO_TARGET_DIR=$HOME/.cargo-target/<name>`), never
in `/tmp`. The probe target dirs have been deleted; the probe
`Cargo.toml`/`Cargo.lock` files were in `/tmp` too and are not kept —
the versions above are the record.

## Alternatives (evidence, not a decision)

1. **`musig2` 0.4 `adaptor` module (leading candidate).** Schnorr
   adaptor signatures (`sign_solo_adaptor`, `verify_single_adaptor`,
   `AdaptorSignature`, `aggregate_partial_signatures`) in the crate
   `satd-vault` already depends on. It matches the spec's Taproot /
   Schnorr design directly, builds here (12 tests pass), and needs no
   second secp lineage. Open question, to be tested next: whether its
   adaptor API covers the 301-CET pre-signing flow (one adaptor
   signature per CET, each keyed to the oracle key) cleanly, or
   whether the CET transactions need hand-rolled construction around
   it.
2. **Hand-rolled CET builder on `rust-bitcoin` 0.32.** The payout math
   is already done in integer satoshis (`satd-vault::cet`); a minimal
   builder would construct the funding and CET transactions and sign
   them with `musig2` adaptor signatures. More code, no dependency
   risk, full control of the Taproot layout.
3. **Pin an older Rust toolchain for `dlc-manager`.** Untested:
   only stable 1.100.1 is installed here (`rustup` is not on PATH),
   so an older toolchain would have to be installed first, and the
   ECDSA-vs-Schnorr mismatch above would remain.

## Addendum 2026-12-10 — the `musig2` adaptor prototype works

The recommended next step was done in `satd-vault/src/adaptor.rs`
(6 tests, 18 Rust tests total, clippy clean, `cargo fmt` clean).
One Schnorr adaptor signature was prototyped with the `musig2` 0.4
adaptor module against a single CET — the +10% section 8 row (step
120, 11,000 bps, user 10,101,010 / HP 12,121,212 sats) — and the
full flow verifies:

- Both parties adaptor-sign under the MuSig2 aggregate key (each
  partial signature verified before aggregation, so a bad partial
  fails with the signer identified).
- The aggregate adaptor signature verifies against the aggregate key,
  the CET message, and the oracle adaptor point `T = t*G` (which is
  exactly the oracle's public key).
- Adapting with the oracle secret `t` yields a valid BIP-340 Schnorr
  signature over the same message under the same key; the adaptor
  signature itself does NOT verify as a plain signature (it is
  encrypted until the oracle speaks).
- The (adaptor, adapted) pair reveals `t` — the attestation is public
  once the CET is spent. Adapting with a wrong secret produces a
  signature that does not verify; `reveal_secret` then recovers the
  wrong secret actually used, not the oracle secret.
- The adaptor signature binds the CET message: it does not verify
  against the −10% CET's message, a message whose payout moved by
  1 satoshi, or a different oracle key. Different nonce seeds give
  different, equally valid adaptor signatures.

Two findings from writing it: (1) `Scalar::from_slice` rejects the
zero scalar, so the zero-adapt test helper uses `MaybeScalar::Zero`;
(2) `musig2::verify_single` takes the signature by value
(`LiftedSignature`, not a reference).

What this does NOT yet prove: the signed message is the prototype
CET message — SHA-256 over the canonical CET encoding
(`vault_id || step || price_bps || user_sats || hp_sats`) — not the
BIP-341 Taproot sighash of a real CET transaction spending the
funding output. The adaptor math is identical for any 32-byte
message, so the crypto flow is validated; binding it to real
transactions is the next WP2 step: a hand-rolled CET builder on
`rust-bitcoin` 0.32 (evaluation option 2) that constructs the
funding and CET transactions and feeds the real sighash into this
module. No library choice beyond `musig2` is needed for that step.

## Recommended next step — done 2026-12-10 (see addendum above)

Prototype **one** Schnorr adaptor signature with the `musig2`
adaptor module against a single CET (the +10% row: user 10,101,010 /
HP 12,121,212 sats): adaptor-sign the CET, verify it with the oracle
key, and confirm the adapted signature spends the funding output.
Done — the adaptor flow verifies end to end on the prototype CET
message. What remains is the hand-rolled CET builder (option 2)
that signs the real BIP-341 sighash of a CET spending the funding
output; that is the next WP2 step, not a library decision.

**Update 2026-12-10 (this run): the CET builder is done**
(`prototype/satd-vault/src/tx.rs`, 12 tests, 31 Rust tests total).
The funding output (P2TR to the Taproot-tweaked MuSig2 aggregate
key) and the CET transactions are built on `rust-bitcoin` 0.32, and
the adaptor signatures now sign the real BIP-341 sighash (key-path
spend, `SIGHASH_DEFAULT`), verified two ways — the `bitcoin` crate's
`SighashCache` and a hand-built preimage — with the full adaptor
round trip over the sighash under the tweaked aggregate key. The
"What this does NOT yet prove" gap above is closed: the signed
message is now the sighash of a real CET transaction. What remains
is the funding transaction from real Signet UTXOs (needs faucet
coins), then the WP3 oracle service.

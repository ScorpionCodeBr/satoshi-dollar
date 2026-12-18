# Combined subset coverage

The design half of gap 2 in
[AUDIT_REMEDIATION_2026-12-17.md](../../AUDIT_REMEDIATION_2026-12-17.md):
a guarded CET is adaptor-locked to the normal 5-of-7 tier only, over
all 21 signer subsets and all 603 tailed outcomes (601 distinct
transactions), with exactly five guard adaptor signatures per point.
The decision, its enumerated numbers, the rejected alternatives and
what remains unwired are in [DECISION.md](DECISION.md).

- `combined_coverage.py` — grid mirrored from Rust, whole committed
  set, tier-and-subset-bound outcome message v3, bundle verifier.
- `buffered_coverage.py` — the BUFFERED whole-bundle verifier
  (2026-12-17, items 1/2/4): the same 21 x 603 adaptor set plus the
  603 CET transactions themselves, re-derived byte for byte from the
  Rust form (`satd-vault/src/buffered.rs`: one `2C + buffer` UTXO, up
  to five outputs, dust folded to the holder and reported, tail-low
  subordinating the buffer), **602 distinct** enforced — a pre-signed
  fee that eats the buffer or a vault whose steps collide is refused
  with the count named. Tests parse the constants and payout vectors
  out of `buffered.rs` and check the rest from the bytes. Refunds and
  the roll are not in this bundle check.
- `guard_crypto.py` — the signature cryptography (2026-12-17, item
  2): every guard adaptor signature verified for real over its CET's
  BIP-342 tapscript sighash under the re-derived guarded leaf, the
  musig2 equation, with the announced adaptor point pinned per
  (subset, outcome) — the equation alone cannot see a whole entry
  moved between subsets, so the pin is required, not optional. The
  buffered bundle is wired whole, including the funding session's
  `guard_signature_verifier` hook; the equation, sighash and leaf are
  locked to bytes printed by the Rust
  (`satd-vault/examples/guard_crypto_vector.rs`), and adapted
  signatures pass the repo's BIP-340 verifier. Still open, named in
  the module: announced-point provenance (the FROST v3 wiring) and
  refund updates. The unbuffered funding form was refused by council
  decision (`funding/UNBUFFERED_DECISION.md`), not left txid-only.
  The parties' CET signatures closed
  2026-12-18, below.
- `party_signatures.py` — the user and HP plain CET signatures
  (2026-12-18, items 2/4): format and real verification. Plain
  BIP-340 `SIGHASH_DEFAULT` over each CET's BIP-342 tapscript
  sighash under the guarded leaf (adaptor encryption is the guards',
  per the design), one pair per **distinct transaction** keyed by
  txid — **602 buffered, 601 unbuffered**, exact shared-outcome
  groups enforced — with a context digest over form, leaf, vault,
  amount and the 603 CETs, a canonical wire form and digest, and
  refusal of missing/extra/swapped/tampered/wrong-key signatures,
  65-byte sighash types (`NONE`/`SINGLE` are reusable over
  uncommitted outputs) and reused signature nonces. Locked to
  Rust-printed sighashes and plain signatures in both forms and the
  BIP-340 vector 0; the whole 602 x 2 set is verified in the tests.
  Wired 2026-12-18 into `prototype/funding`: a buffered vault does
  not fund without this whole set and the signed initial refund.
  Still open: the Rust producer, refund updates and the roll. The
  unbuffered shape is a proof artifact since the funding refusal
  (`funding/UNBUFFERED_DECISION.md`).
- `announcement_provenance.py` — verifiable provenance for the
  announced points (2026-12-18, item 2): the pin `guard_crypto.py`
  required is now produced, never accepted from a caller. Each of
  the seven operators BIP-340-signs, with its pinned identity key,
  one statement over the digest of its whole canonical nonce list
  (15 subsets x 603 = 9,045 FROST pairs) bound to vault, v3 set id,
  roster epoch, `P0` and announcement time; the gate derives the
  set id from the pinned tier keys, refuses substituted, partial,
  reordered, unpinned, replayed (vault/epoch/`P0`/set), late,
  backdated, future, stale and nonce-reused announcements (reuse
  keyed on x-coordinate, so the negated point the v2 byte check
  cannot see is refused too), then re-derives every point with the
  frost module's own binding factors, group nonce and adaptor
  construction over the v3 outcome message, and wires the result
  into the buffered funding hook with no point injection left.
  Graded by real `frost` signing sessions (trusted-dealer test
  group, labelled) whose scalars land exactly on the derived
  points; whole gate measured 2026-12-18 at 251.6 s CPU for 12,663
  derivations in stdlib Python (`measure_announcement_provenance.py`),
  a prototype upper bound. Still open, named in the module: the
  distributed producer and transport, the Rust bundle builder and
  its signing time, proof of nonce possession (liveness only),
  external time anchoring, cross-vault nonce freshness.
- `measure_guard_crypto.py` — one whole bundle of real signatures,
  built and verified, with measured times.
- `measure_setup.py` — the setup numbers, enumerated.
- `tests/` — `python3 -m unittest discover -s prototype/coverage/tests`
  from the repository root.

Rust/FROST wiring and a regtest rehearsal from a non-designated subset
remain open, named in DECISION.md. Signet/test design only: no
mainnet, no real funds, no token.

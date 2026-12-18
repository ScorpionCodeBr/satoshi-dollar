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
  out of `buffered.rs` and check the rest from the bytes. Signature
  cryptography is still Rust's (item 2); refunds and the roll are not
  in this bundle check.
- `measure_setup.py` — the setup numbers, enumerated.
- `tests/` — `python3 -m unittest discover -s prototype/coverage/tests`
  from the repository root.

Rust/FROST wiring and a regtest rehearsal from a non-designated subset
remain open, named in DECISION.md. Signet/test design only: no
mainnet, no real funds, no token.

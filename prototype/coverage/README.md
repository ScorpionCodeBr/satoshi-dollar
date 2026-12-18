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
- `measure_setup.py` — the setup numbers, enumerated.
- `tests/` — `python3 -m unittest discover -s prototype/coverage/tests`
  from the repository root.

Rust/FROST wiring and a regtest rehearsal from a non-designated subset
remain open, named in DECISION.md. Signet/test design only: no
mainnet, no real funds, no token.

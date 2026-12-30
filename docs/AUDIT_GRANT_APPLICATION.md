# Copy-Paste Open-Source Security Audit Grant Application (`Satoshi Dollar`)

**Target Programs (Free / Non-Profit):** [OpenSats](https://opensats.org/apply) · [Vinteum (LATAM/Brazil)](https://vinteum.org/) · [OSTIF](https://ostif.org/)

- **Project:** `Satoshi Dollar` (`https://github.com/ScorpionCodeBr/satoshi-dollar`) — MIT License, Release `v0.1.0-design`
- **Summary:** Bitcoin-backed synthetic dollar protocol with Taproot/MuSig2 Rust vault prototype (`prototype/satd-vault/`), DLC oracle specification (`DLC_ORACLE_SPEC.md`), 158 test files, documented audit remediation (`AUDIT_REMEDIATION_2026-12-17.md`), and automated RustSec/Bandit pre-audit CI (0 advisories).
- **Requested Support:** Independent cryptographic review of Taproot/MuSig2 vault transitions, DLC oracle quorum attestation, and liquidation invariants prior to public Bitcoin testnet deployment.
- **Reproducibility:** `pytest` + `cargo test --manifest-path prototype/Cargo.toml` + `.github/workflows/security-audit.yml` (all green).

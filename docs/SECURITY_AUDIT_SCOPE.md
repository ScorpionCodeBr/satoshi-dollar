# External Security Audit Scope — Satoshi Dollar (`v0.1.0-design`)

## 1. Automated Pre-Audit Coverage
- **RustSec advisory scan (`prototype/Cargo.lock`):** automated via `.github/workflows/security-audit.yml`.
- **Full simulation & vault suite:** 158 test files verified in CI + `AUDIT_REMEDIATION_2026-12-17.md`.
- **Python static security scan:** `bandit -lll simulate.py`.

## 2. In-Scope Artifacts for Independent Auditors
- `prototype/satd-vault/` — Rust Taproot / MuSig2 vault and covenant/DLC logic.
- `DLC_ORACLE_SPEC.md` & `simulate.py` — oracle threshold attestation, liquidation auctions, and solvency invariants.

## 3. Open-Source Bitcoin Audit Grant Pathways
- **[OpenSats](https://opensats.org/apply)**, **[Vinteum](https://vinteum.org/)**, **[Brink](https://brink.dev/)**, **[Spiral](https://spiral.xyz/)**, and **[OSTIF](https://ostif.org/)**.

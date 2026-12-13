//! Vault terms (spec section 3, PHASE1_PLAN.md WP2 step 1).
//!
//! One vault locks the same collateral `C` from the user and from the
//! hedge provider (HP), so the vault total is `2 * C` satoshis. The
//! user mints `M` notional SATD (in cents) at entry price `P0` (in
//! cents per BTC). At settlement price `P1` the user receives
//! `M / P1` BTC and the HP keeps the rest.
//!
//! All amounts are integers: prices and notional in US cents, collateral
//! in satoshis. `C_sats = floor(M_cents / P0_cents * 1e8)` per the plan.

use sha2::{Digest, Sha256};

/// One week, in seconds (spec section 3: maturity `created_at + 604800`).
pub const MATURITY_SECONDS: u64 = 604_800;

/// Early-roll trigger: 3,000 bps = 30% (spec section 6.2).
pub const ROLL_TRIGGER_BPS: u32 = 3_000;

/// DLC range: 5,000 bps (0.5x) to 20,000 bps (2.0x) of `P0`.
pub const RANGE_MIN_BPS: u32 = 5_000;
pub const RANGE_MAX_BPS: u32 = 20_000;

/// Mint/redeem fee: 10 bps = 0.10% (spec section 3).
pub const FEE_BPS: u32 = 10;

/// Stability fee: 300 bps annual default = 3% APY (spec section 3).
pub const STABILITY_FEE_BPS_ANNUAL: u32 = 300;

/// Satoshis per BTC.
pub const SATS_PER_BTC: u64 = 100_000_000;

/// Vault terms: every field of the spec section 3 table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultTerms {
    /// `sha256(user_pubkey || hp_pubkey || P0 || M || created_at)`,
    /// each integer big-endian u64, pubkeys 33-byte compressed.
    pub vault_id: [u8; 32],
    /// User public key, 33-byte compressed secp256k1.
    pub user_pubkey: [u8; 33],
    /// Hedge-provider public key, 33-byte compressed secp256k1.
    pub hp_pubkey: [u8; 33],
    /// Entry price, US cents per BTC (e.g. $90,000 = 9_000_000).
    pub p0_cents: u64,
    /// Notional minted, US cents (e.g. $10,000 = 1_000_000).
    pub mint_cents: u64,
    /// Collateral per side, satoshis: `floor(M / P0 * 1e8)`.
    pub collateral_sats: u64,
    /// Unix creation time, seconds.
    pub created_at: u64,
    /// Maturity: `created_at + 604800`.
    pub maturity: u64,
}

impl VaultTerms {
    /// Build terms from the two parties' compressed pubkeys, entry price,
    /// notional, and creation time. Returns an error on a zero price or
    /// a zero notional; collateral of 0 sats is allowed (dust-sized mint)
    /// but the caller should reject it before funding.
    pub fn new(
        user_pubkey: [u8; 33],
        hp_pubkey: [u8; 33],
        p0_cents: u64,
        mint_cents: u64,
        created_at: u64,
    ) -> Result<Self, &'static str> {
        if p0_cents == 0 {
            return Err("entry price must be non-zero");
        }
        if mint_cents == 0 {
            return Err("notional must be non-zero");
        }
        let collateral_sats = (mint_cents as u128 * SATS_PER_BTC as u128 / p0_cents as u128) as u64;
        let mut hasher = Sha256::new();
        hasher.update(user_pubkey);
        hasher.update(hp_pubkey);
        hasher.update(p0_cents.to_be_bytes());
        hasher.update(mint_cents.to_be_bytes());
        hasher.update(created_at.to_be_bytes());
        let vault_id: [u8; 32] = hasher.finalize().into();
        Ok(Self {
            vault_id,
            user_pubkey,
            hp_pubkey,
            p0_cents,
            mint_cents,
            collateral_sats,
            created_at,
            maturity: created_at + MATURITY_SECONDS,
        })
    }

    /// Total BTC locked in the vault, satoshis: `2 * C`.
    pub fn total_sats(&self) -> u64 {
        2 * self.collateral_sats
    }

    /// The vault id as lowercase hex (for logs and the runbook).
    pub fn vault_id_hex(&self) -> String {
        self.vault_id.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Fixed test keys: compressed pubkeys of secrets 1 and 2 (generator multiples).
    pub const USER_PK: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];
    // 2G. The previous value of this constant
    // (02c6047f9441ed7d6d30459fe2a4b8bc7278221831933c760ea8fed2ba356d8f03)
    // was not a curve point at all — its x-coordinate is a quadratic
    // non-residue mod p — so it only ever worked as opaque bytes in
    // the vault-id hash. It was caught when `tx::payout_script_pubkey`
    // first parsed the key as x-only (2026-12-10): the correct 2G is
    // verified here by the `hp_pk_is_really_2g` test below, which
    // derives it from secret 2.
    pub const HP_PK: [u8; 33] = [
        0x02, 0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x40, 0x6e, 0x95, 0xc0,
        0x7c, 0xd8, 0x5c, 0x77, 0x8e, 0x4b, 0x8c, 0xef, 0x3c, 0xa7, 0xab, 0xac, 0x09, 0xb9, 0x5c,
        0x70, 0x9e, 0xe5,
    ];

    /// Canonical example: $10,000 at $90,000 (whitepaper section 3).
    pub fn canonical_terms() -> VaultTerms {
        VaultTerms::new(USER_PK, HP_PK, 9_000_000, 1_000_000, 1_700_000_000)
            .expect("canonical terms are valid")
    }

    #[test]
    fn fixed_test_keys_are_really_secrets_1_and_2() {
        // Regression test for the 2026-12-10 HP_PK fix: the constants
        // must be the compressed pubkeys of secrets 1 and 2, not just
        // plausible-looking hex. The vault-id hash never parsed them,
        // so the wrong value passed every test until `tx.rs` parsed
        // the keys as x-only.
        use secp256k1::{PublicKey, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        for (byte, expected) in [(1u8, USER_PK), (2u8, HP_PK)] {
            let mut b = [0u8; 32];
            b[31] = byte;
            let sk = SecretKey::from_byte_array(b).expect("valid test secret");
            let pk = PublicKey::from_secret_key(&secp, &sk);
            assert_eq!(pk.serialize(), expected, "secret {byte}");
        }
    }

    #[test]
    fn canonical_collateral_is_11111111_sats_per_side() {
        let t = canonical_terms();
        // floor(10_000 / 90_000 * 1e8) = floor(11_111_111.11) = 11_111_111.
        assert_eq!(t.collateral_sats, 11_111_111);
        assert_eq!(t.total_sats(), 22_222_222);
    }

    #[test]
    fn maturity_is_created_at_plus_one_week() {
        let t = canonical_terms();
        assert_eq!(t.maturity, 1_700_000_000 + 604_800);
    }

    #[test]
    fn vault_id_is_deterministic_and_price_sensitive() {
        let a = canonical_terms();
        let b = canonical_terms();
        assert_eq!(a.vault_id, b.vault_id);
        // A different entry price must give a different vault id.
        let c = VaultTerms::new(USER_PK, HP_PK, 9_000_100, 1_000_000, 1_700_000_000)
            .expect("valid terms");
        assert_ne!(a.vault_id, c.vault_id);
        // Swapping the parties must give a different vault id.
        let d = VaultTerms::new(HP_PK, USER_PK, 9_000_000, 1_000_000, 1_700_000_000)
            .expect("valid terms");
        assert_ne!(a.vault_id, d.vault_id);
        assert_eq!(a.vault_id_hex().len(), 64);
    }

    #[test]
    fn zero_price_or_notional_is_rejected() {
        assert!(VaultTerms::new(USER_PK, HP_PK, 0, 1_000_000, 1_700_000_000).is_err());
        assert!(VaultTerms::new(USER_PK, HP_PK, 9_000_000, 0, 1_700_000_000).is_err());
    }
}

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

use secp256k1::PublicKey;
use sha2::{Digest, Sha256};

/// One week, in seconds (spec section 3: maturity `created_at + 604800`).
pub const MATURITY_SECONDS: u64 = 604_800;

/// Refund delay after maturity, in seconds (spec section 4.3: if
/// still no attestation 7 days after maturity, either party may
/// spend via the refund path). The joint refund and both
/// partial-funding refunds share this one unlock time: a partial
/// refund unlocking earlier could unwind a live, fully funded
/// vault, so the later of the spec's two refund readings governs
/// (section 3's `maturity_at + 48 h` is the never-funded case,
/// section 4.3's maturity + 7 days the funded timeout; one shared
/// locktime must satisfy the funded case).
pub const REFUND_AFTER_MATURITY_SECONDS: u64 = 604_800;

/// How far past the refund unlock time an agreed locktime height
/// may estimate to, in seconds: 48 hours of operator slack for
/// height/clock estimation, not an open-ended lock.
pub const REFUND_LOCKTIME_MAX_DELAY_SECONDS: u64 = 172_800;

/// Target block interval, in seconds, used only to translate
/// between wall-clock unlock times and locktime heights.
pub const BLOCK_TARGET_SECONDS: u64 = 600;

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

/// Dust limit for a P2TR output, satoshis. A funding output at or
/// below it is non-standard and does not relay, so a vault whose
/// per-side collateral is dust can never fund.
pub const P2TR_DUST_SATS: u64 = 330;

/// Smallest per-side collateral whose whole CET grid can relay.
/// The binding output is not the funding output (`C` itself) but
/// the cap CET's user share: at the 2.0x cap the user is owed
/// `floor(M / 2P0)` (AUD-13 floor arithmetic), about `C / 2`, and `cet_outputs`
/// refuses a user output at or below dust at any fee. That share
/// clears dust exactly when `C >= 662`: with floor payouts
/// (AUD-13) `C = 661` puts the cap share at floor(661.x / 2) = 330,
/// the dust limit itself -- the boundary moved one satoshi when
/// round-half-up left. `C >= 662` puts it at 331 or more. Premise check 2026-12-15:
/// terms and the ledger's `propose` refused only `C <= 330`, so a
/// 500-sat vault validated, proposed, and funded cleanly while
/// its cap CET (user 250 sats) could never be built — the grid
/// cannot be pre-signed whole, and a settlement at the cap has
/// no relayable exit, only the refund timelock returning `C`
/// per side instead of the cap split.
pub const MIN_COLLATERAL_SATS: u64 = 2 * (P2TR_DUST_SATS + 1);

/// Largest per-side collateral: the vault total `2 * C` cannot
/// exceed the 21M BTC money supply.
pub const MAX_COLLATERAL_SATS: u64 = 21_000_000 * SATS_PER_BTC / 2;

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

/// `floor(M_cents / P0_cents * 1e8)`, in u128 so a huge notional
/// at a tiny price cannot truncate into a plausible collateral.
fn collateral_for(mint_cents: u64, p0_cents: u64) -> u128 {
    mint_cents as u128 * SATS_PER_BTC as u128 / p0_cents as u128
}

fn derive_vault_id(
    user_pubkey: &[u8; 33],
    hp_pubkey: &[u8; 33],
    p0_cents: u64,
    mint_cents: u64,
    created_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(user_pubkey);
    hasher.update(hp_pubkey);
    hasher.update(p0_cents.to_be_bytes());
    hasher.update(mint_cents.to_be_bytes());
    hasher.update(created_at.to_be_bytes());
    hasher.finalize().into()
}

/// Both party keys must be real compressed secp256k1 points with
/// distinct x-coordinates. Premise check 2026-12-15: `new` and
/// `validate` judged only the shared-x rule, so terms carrying a
/// non-point key (the 2026-12-10 fixture bug's quadratic
/// non-residue x) or a bad prefix byte constructed and validated
/// clean — a vault whose grid, outcome messages, and vault id all
/// derive, but which no funding output, aggregate, or signer can
/// ever build, while the Python ledger's `propose` refuses the
/// same keys at the door. The terms boundary refuses them here,
/// where every other unbuildable-terms bound already lives.
fn check_party_keys(user_pubkey: &[u8; 33], hp_pubkey: &[u8; 33]) -> Result<(), &'static str> {
    PublicKey::from_slice(user_pubkey)
        .map_err(|_| "user pubkey is not a compressed secp256k1 point")?;
    PublicKey::from_slice(hp_pubkey)
        .map_err(|_| "HP pubkey is not a compressed secp256k1 point")?;
    if user_pubkey[1..] == hp_pubkey[1..] {
        return Err("user and HP keys share an x-coordinate (identical or negation pair); one secret controls both halves of the 2-of-2");
    }
    Ok(())
}

impl VaultTerms {
    /// Build terms from the two parties' compressed pubkeys, entry
    /// price, notional, and creation time. Returns an error on a
    /// zero price or notional, party keys that are not compressed
    /// secp256k1 points or share an x-coordinate (identical or a
    /// negation pair -- one secret controls both halves of the
    /// 2-of-2, premise check 2026-12-14), collateral
    /// below `MIN_COLLATERAL_SATS` (the cap CET's user share would
    /// be dust and could never relay), or collateral beyond the
    /// money supply.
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
        if p0_cents > u64::MAX / 2 {
            // The cap CET sits at 2.0x the entry price; past this
            // bound its grid price is not a u64 number of cents
            // and the grid cannot be built whole (premise check
            // 2026-12-15). No real BTC price is near $9e16.
            return Err("entry price is too large: the 2.0x cap grid price overflows u64 cents");
        }
        if mint_cents == 0 {
            return Err("notional must be non-zero");
        }
        check_party_keys(&user_pubkey, &hp_pubkey)?;
        let collateral = collateral_for(mint_cents, p0_cents);
        if collateral < MIN_COLLATERAL_SATS as u128 {
            return Err("collateral per side is too small: the cap CET user share (about C/2) would be at or below the P2TR dust limit, so the cap CET could never relay");
        }
        if collateral > MAX_COLLATERAL_SATS as u128 {
            return Err("collateral per side exceeds half the 21M BTC money supply");
        }
        Ok(Self {
            vault_id: derive_vault_id(&user_pubkey, &hp_pubkey, p0_cents, mint_cents, created_at),
            user_pubkey,
            hp_pubkey,
            p0_cents,
            mint_cents,
            collateral_sats: collateral as u64,
            created_at,
            maturity: created_at
                .checked_add(MATURITY_SECONDS)
                .ok_or("creation time overflows maturity")?,
        })
    }

    /// Re-derive every derived field from the primitive ones (party
    /// keys, entry price, notional, creation time) and refuse any
    /// disagreement. The fields are public, so terms received from a
    /// counterparty — or read back from storage — can carry an
    /// edited collateral, maturity, or vault id that every later
    /// gate would otherwise trust: funding outputs, CET payouts,
    /// refund amounts, and the outcome message all read these
    /// fields (reproduced 2026-12-13: collateral divided by 10
    /// still built funding outputs and verified a CET set, minting
    /// the full notional against a tenth of the lock). Every
    /// transaction builder and verification gate in `tx.rs` runs
    /// this first; the pure payout math in `cet.rs` assumes it has.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.p0_cents == 0 {
            return Err("entry price must be non-zero");
        }
        if self.p0_cents > u64::MAX / 2 {
            return Err("entry price is too large: the 2.0x cap grid price overflows u64 cents");
        }
        if self.mint_cents == 0 {
            return Err("notional must be non-zero");
        }
        check_party_keys(&self.user_pubkey, &self.hp_pubkey)?;
        let collateral = collateral_for(self.mint_cents, self.p0_cents);
        if collateral < MIN_COLLATERAL_SATS as u128 {
            return Err("collateral per side is too small: the cap CET user share (about C/2) would be at or below the P2TR dust limit, so the cap CET could never relay");
        }
        if collateral > MAX_COLLATERAL_SATS as u128 {
            return Err("collateral per side exceeds half the 21M BTC money supply");
        }
        if self.collateral_sats as u128 != collateral {
            return Err("collateral_sats does not re-derive from mint and entry price");
        }
        match self.created_at.checked_add(MATURITY_SECONDS) {
            Some(maturity) if maturity == self.maturity => {}
            _ => return Err("maturity does not re-derive as created_at + 604800"),
        }
        if self.vault_id
            != derive_vault_id(
                &self.user_pubkey,
                &self.hp_pubkey,
                self.p0_cents,
                self.mint_cents,
                self.created_at,
            )
        {
            return Err(
                "vault_id does not re-derive from keys, price, notional, and creation time",
            );
        }
        Ok(())
    }

    /// Total BTC locked in the vault, satoshis: `2 * C`.
    pub fn total_sats(&self) -> u64 {
        2 * self.collateral_sats
    }

    /// Wall-clock time at which the refund path unlocks:
    /// maturity + 7 days (spec section 4.3).
    pub fn refund_unlock_at(&self) -> u64 {
        self.maturity.saturating_add(REFUND_AFTER_MATURITY_SECONDS)
    }

    /// Derive the refund locktime height from the current chain
    /// height and wall-clock time: enough target-interval blocks
    /// to reach `refund_unlock_at`, rounded up so the estimate
    /// never unlocks early. Refuses stale terms (the unlock time
    /// already passed — a vault proposed now would be refundable
    /// immediately) and heights outside the locktime-height range.
    pub fn refund_locktime_height(
        &self,
        current_height: u32,
        now: u64,
    ) -> Result<u32, &'static str> {
        let unlock_at = self.refund_unlock_at();
        if now >= unlock_at {
            return Err(
                "terms are stale: the refund unlock time already passed, so a refund would be valid immediately",
            );
        }
        let blocks_ahead = (unlock_at - now).div_ceil(BLOCK_TARGET_SECONDS);
        let height = (current_height as u64)
            .checked_add(blocks_ahead)
            .ok_or("refund locktime height overflows")?;
        if height >= 500_000_000 {
            return Err("refund locktime height is outside the height-locktime range");
        }
        Ok(height as u32)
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
    fn refund_locktime_derives_from_maturity_plus_seven_days() {
        let t = canonical_terms();
        // created 1_700_000_000, maturity +7d, refund unlock +7d
        // more: 14 days = 2,016 target-interval blocks from creation.
        assert_eq!(t.refund_unlock_at(), 1_700_000_000 + 1_209_600);
        assert_eq!(
            t.refund_locktime_height(397_984, 1_700_000_000),
            Ok(400_000)
        );
        // One second before a whole block boundary rounds up, never
        // down into an early unlock.
        assert_eq!(
            t.refund_locktime_height(397_984, 1_700_000_001),
            Ok(400_000)
        );
        // At or after the unlock time the terms are stale.
        assert!(t
            .refund_locktime_height(400_000, t.refund_unlock_at())
            .is_err());
        assert!(t
            .refund_locktime_height(400_000, t.refund_unlock_at() + 1)
            .is_err());
    }

    #[test]
    fn zero_price_or_notional_is_rejected() {
        assert!(VaultTerms::new(USER_PK, HP_PK, 0, 1_000_000, 1_700_000_000).is_err());
        assert!(VaultTerms::new(USER_PK, HP_PK, 9_000_000, 0, 1_700_000_000).is_err());
    }

    #[test]
    fn edited_terms_do_not_validate() {
        // Premise check 2026-12-13: the fields are public, so a
        // received or stored record can carry edited derived
        // values. Collateral divided by 10 built funding outputs
        // at the edited amount while the notional stayed $10,000 —
        // a 10x undercollateralized mint no gate flagged. Every
        // derived field must re-derive from the primitives.
        let t = canonical_terms();
        assert!(t.validate().is_ok());
        let mut edited = t.clone();
        edited.collateral_sats /= 10;
        assert!(edited.validate().is_err(), "collateral /10");
        let mut edited = t.clone();
        edited.mint_cents *= 10;
        assert!(edited.validate().is_err(), "mint x10");
        let mut edited = t.clone();
        edited.p0_cents /= 10;
        assert!(edited.validate().is_err(), "entry price /10");
        let mut edited = t.clone();
        edited.maturity += 604_800;
        assert!(edited.validate().is_err(), "maturity +7d");
        let mut edited = t.clone();
        edited.created_at += 1;
        assert!(edited.validate().is_err(), "created_at +1");
        let mut edited = t.clone();
        edited.vault_id[0] ^= 1;
        assert!(edited.validate().is_err(), "vault_id flipped");
        let mut edited = t.clone();
        edited.hp_pubkey = edited.user_pubkey;
        assert!(edited.validate().is_err(), "identical keys");
        // Negation pair: same x, opposite parity prefix. The
        // secrets are d and n-d, so one holder controls both
        // halves of the 2-of-2 and both payout addresses (which
        // drop the prefix) coincide; byte equality judged the
        // pair distinct (premise check 2026-12-14).
        let mut edited = t.clone();
        edited.hp_pubkey = edited.user_pubkey;
        edited.hp_pubkey[0] ^= 1;
        assert!(edited.validate().is_err(), "negation pair");
        assert!(
            VaultTerms::new(edited.user_pubkey, edited.hp_pubkey, 9_000_000, 1_000_000, 1_700_000_000)
                .is_err(),
            "negation pair at construction"
        );
    }

    #[test]
    fn party_keys_must_be_compressed_points() {
        // Premise check 2026-12-15: construction and `validate`
        // judged only the shared-x rule, so a non-point key or a
        // bad prefix byte built terms that validated clean — grid,
        // vault id, and outcome messages all derive, but no
        // funding output, aggregate, or signer can ever be built
        // from them, while the Python ledger refuses the same
        // keys at `propose`. Both boundaries refuse here.
        // The 2026-12-10 fixture bug: x is a quadratic
        // non-residue, so this is not a curve point at all.
        let non_point: [u8; 33] = [
            0x02, 0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x9f, 0xe2, 0xa4,
            0xb8, 0xbc, 0x72, 0x78, 0x22, 0x18, 0x31, 0x93, 0x3c, 0x76, 0x0e, 0xa8, 0xfe, 0xd2,
            0xba, 0x35, 0x6d, 0x8f, 0x03,
        ];
        assert_eq!(
            VaultTerms::new(USER_PK, non_point, 9_000_000, 1_000_000, 1_700_000_000),
            Err("HP pubkey is not a compressed secp256k1 point")
        );
        assert_eq!(
            VaultTerms::new(non_point, HP_PK, 9_000_000, 1_000_000, 1_700_000_000),
            Err("user pubkey is not a compressed secp256k1 point")
        );
        // A valid x under a non-compressed prefix is not a key
        // either, whichever party carries it.
        for prefix in [0x00u8, 0x04, 0x06, 0xff] {
            let mut bad_prefix = USER_PK;
            bad_prefix[0] = prefix;
            assert!(
                VaultTerms::new(bad_prefix, HP_PK, 9_000_000, 1_000_000, 1_700_000_000).is_err(),
                "prefix {prefix:#04x} at construction"
            );
        }
        // An edited record carrying a non-point key refuses in
        // `validate` on the key itself, not only on the vault-id
        // mismatch the edit also creates.
        let mut edited = canonical_terms();
        edited.hp_pubkey = non_point;
        assert_eq!(
            edited.validate(),
            Err("HP pubkey is not a compressed secp256k1 point")
        );
        // The payout derivation refuses the same inputs the
        // Python `payout_address` refuses (bad prefix included),
        // instead of judging the x-coordinate alone.
        let mut bad_prefix = USER_PK;
        bad_prefix[0] = 0x04;
        assert!(crate::tx::payout_script_pubkey(&bad_prefix).is_err());
        assert!(crate::tx::payout_script_pubkey(&non_point).is_err());
        assert!(crate::tx::payout_script_pubkey(&USER_PK).is_ok());
        assert!(canonical_terms().validate().is_ok());
    }

    #[test]
    fn dust_or_impossible_collateral_is_rejected() {
        // $0.10 at $90,000 locks 111 sats a side: below the P2TR
        // dust limit, so the funding output could never relay.
        assert!(VaultTerms::new(USER_PK, HP_PK, 9_000_000, 10, 1_700_000_000).is_err());
        // Premise check 2026-12-15: collateral above dust is not
        // enough. $0.45 at $90,000 locks 500 sats a side -- the
        // funding output relays, but the cap CET's user share is
        // 250 sats, at or below dust, so `cet_outputs` refuses
        // that CET at any fee and the grid cannot be pre-signed
        // whole. The exact boundary is C = 662 (cap share 331);
        // at C = 661 the floor cap share is exactly the 330-sat dust
        // limit. P0 = $1,000,000 makes mint cents equal sats.
        assert!(VaultTerms::new(USER_PK, HP_PK, 9_000_000, 45, 1_700_000_000).is_err());
        assert!(VaultTerms::new(USER_PK, HP_PK, 100_000_000, 661, 1_700_000_000).is_err());
        let smallest =
            VaultTerms::new(USER_PK, HP_PK, 100_000_000, 662, 1_700_000_000).expect("C = 662");
        assert_eq!(smallest.collateral_sats, MIN_COLLATERAL_SATS);
        assert!(smallest.validate().is_ok());
        let cap = crate::cet::cet_payout(&smallest, 300).expect("cap CET");
        assert_eq!(cap.user_sats, P2TR_DUST_SATS + 1);
        // Edited terms re-deriving to a too-small collateral
        // refuse in `validate` too, not only at construction.
        let mut edited = smallest.clone();
        edited.mint_cents = 661;
        assert!(edited.validate().is_err(), "edited to C = 661");
        // A notional whose collateral exceeds the money supply
        // must not truncate through the u128 -> u64 cast into a
        // plausible-looking lock.
        assert!(VaultTerms::new(USER_PK, HP_PK, 1, u64::MAX, 1_700_000_000).is_err());
        // An entry price past u64::MAX / 2 has a representable
        // collateral (mint and price both at the ceiling lock
        // 1e8 sats a side) but its 2.0x cap grid price overflows
        // u64 cents, so the 301-CET grid cannot be built whole
        // (premise check 2026-12-15).
        assert!(VaultTerms::new(USER_PK, HP_PK, u64::MAX, u64::MAX, 1_700_000_000).is_err());
        let mut edited = canonical_terms();
        edited.p0_cents = u64::MAX;
        assert!(edited.validate().is_err(), "cap-overflow entry price");
        assert!(
            VaultTerms::new(USER_PK, HP_PK, 9_000_000, 1_000_000, 1_700_000_000)
                .expect("canonical")
                .validate()
                .is_ok()
        );
    }
}

//! MuSig2 key aggregation for the Taproot 2-of-2 funding address
//! (spec section 4.1, PHASE1_PLAN.md WP2 step 2).
//!
//! Wrapper around the `musig2` 0.4 crate (BIP 327). Two findings from
//! the sibling Satoshi Mirror prototype apply here and are encoded in
//! the wrapper, not left to callers:
//!
//! 1. The crate does NOT sort keys before aggregating: the same two keys
//!    in opposite orders aggregate to different keys. This wrapper sorts
//!    by compressed bytes first, so aggregation is order-independent.
//! 2. The crate PANICS on an empty key set (`assert!` in
//!    `KeyAggContext::new`). This wrapper rejects an empty set with an
//!    error instead.
//!
//! The aggregated key is the Taproot internal key; the Taproot tweak
//! (BIP 341) is a later WP2 step and is not applied here.

use musig2::{errors::KeyAggError as MusigKeyAggError, KeyAggContext};
use secp256k1::PublicKey;

/// Error aggregating keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAggError {
    /// No keys were supplied.
    EmptyKeySet,
    /// The underlying crate rejected the keys.
    InvalidKeys(String),
}

impl std::fmt::Display for KeyAggError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyAggError::EmptyKeySet => write!(f, "cannot aggregate an empty key set"),
            KeyAggError::InvalidKeys(e) => write!(f, "key aggregation failed: {e}"),
        }
    }
}

impl std::error::Error for KeyAggError {}

/// Aggregate public keys into one MuSig2 key, order-independently.
///
/// The keys are sorted by compressed bytes before aggregation, so
/// `aggregate_keys([A, B]) == aggregate_keys([B, A])`. Returns the
/// 33-byte compressed aggregated public key.
pub fn aggregate_keys(pubkeys: &[PublicKey]) -> Result<[u8; 33], KeyAggError> {
    if pubkeys.is_empty() {
        return Err(KeyAggError::EmptyKeySet);
    }
    let mut sorted: Vec<PublicKey> = pubkeys.to_vec();
    sorted.sort_by_key(|k| k.serialize());
    let ctx = KeyAggContext::new(sorted)
        .map_err(|e: MusigKeyAggError| KeyAggError::InvalidKeys(format!("{e:?}")))?;
    let agg: PublicKey = ctx.aggregated_pubkey();
    Ok(agg.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn pubkey_of(secret_byte: u8) -> PublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_byte_array({
            let mut b = [0u8; 32];
            b[31] = secret_byte;
            b
        })
        .expect("valid test secret");
        PublicKey::from_secret_key(&secp, &sk)
    }

    #[test]
    fn aggregation_is_order_independent_and_deterministic() {
        let a = pubkey_of(1);
        let b = pubkey_of(2);
        let ab = aggregate_keys(&[a, b]).expect("two keys aggregate");
        let ba = aggregate_keys(&[b, a]).expect("two keys aggregate");
        assert_eq!(ab, ba);
        assert_eq!(ab, aggregate_keys(&[a, b]).expect("deterministic"));
        // The aggregate is a new key, not either input.
        assert_ne!(ab, a.serialize());
        assert_ne!(ab, b.serialize());
    }

    #[test]
    fn empty_key_set_is_an_error_not_a_panic() {
        assert_eq!(aggregate_keys(&[]), Err(KeyAggError::EmptyKeySet));
    }

    #[test]
    fn duplicate_keys_aggregate_without_panicking() {
        // Two copies of the same key: the crate accepts them (both signers
        // must then contribute). The wrapper only guarantees no panic and
        // determinism here.
        let a = pubkey_of(1);
        let agg = aggregate_keys(&[a, a]).expect("duplicates aggregate");
        assert_eq!(agg, aggregate_keys(&[a, a]).expect("deterministic"));
    }
}

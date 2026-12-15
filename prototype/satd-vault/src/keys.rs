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
//! 3. The crate happily aggregates a key with itself or with its
//!    negation. Either way one secret controls every share of the
//!    aggregate — a 2-of-2 in name only (premise check 2026-12-15:
//!    `VaultTerms` and the Python `aggregate_pubkey` already refuse
//!    a shared x-coordinate, but a direct caller of this wrapper,
//!    of `tx::aggregate_internal_key`, or of the raw CET builders
//!    bypassed both). This wrapper refuses any shared x-coordinate.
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
    /// Two keys share an x-coordinate (identical or a negation
    /// pair): one secret controls both shares of the aggregate.
    SharedXCoordinate,
    /// The underlying crate rejected the keys.
    InvalidKeys(String),
}

impl std::fmt::Display for KeyAggError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyAggError::EmptyKeySet => write!(f, "cannot aggregate an empty key set"),
            KeyAggError::SharedXCoordinate => write!(
                f,
                "keys share an x-coordinate (identical or negation pair); \
                 one secret controls both shares of the aggregate"
            ),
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
/// Refuse a key set in which two keys share an x-coordinate —
/// identical keys or a negation pair (same x, opposite parity).
/// The secrets are then `d` and `d` or `d` and `n - d`, so whoever
/// holds one holds every share and the aggregate is a 1-of-1
/// wearing a 2-of-2's clothes. Every `KeyAggContext` construction
/// in this crate runs this first (`aggregate_keys` here, the
/// adaptor signer, and the tweaked context in `tx.rs`).
pub(crate) fn check_no_shared_x(pubkeys: &[PublicKey]) -> Result<(), KeyAggError> {
    let mut xs: Vec<[u8; 32]> = pubkeys
        .iter()
        .map(|k| {
            k.serialize()[1..]
                .try_into()
                .expect("33-byte key minus prefix")
        })
        .collect();
    xs.sort();
    if xs.windows(2).any(|w| w[0] == w[1]) {
        return Err(KeyAggError::SharedXCoordinate);
    }
    Ok(())
}

pub fn aggregate_keys(pubkeys: &[PublicKey]) -> Result<[u8; 33], KeyAggError> {
    if pubkeys.is_empty() {
        return Err(KeyAggError::EmptyKeySet);
    }
    check_no_shared_x(pubkeys)?;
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
    fn shared_x_coordinate_is_refused() {
        // Premise check 2026-12-15: the crate aggregates a key with
        // itself (this test previously pinned that as acceptable)
        // and with its negation. Both are one secret holding every
        // share of the aggregate — the vault is a 2-of-2 of two
        // parties, so both refuse, in any position of a larger set.
        let a = pubkey_of(1);
        assert_eq!(
            aggregate_keys(&[a, a]),
            Err(KeyAggError::SharedXCoordinate),
            "identical keys"
        );
        // Negation of secret 1 is secret n - 1: same x, odd parity.
        let neg_a = PublicKey::from_slice(&{
            let mut b = a.serialize();
            b[0] ^= 1;
            b
        })
        .expect("negated key is a point");
        assert_ne!(a.serialize(), neg_a.serialize());
        assert_eq!(a.serialize()[1..], neg_a.serialize()[1..]);
        assert_eq!(
            aggregate_keys(&[a, neg_a]),
            Err(KeyAggError::SharedXCoordinate),
            "negation pair"
        );
        assert_eq!(
            aggregate_keys(&[pubkey_of(2), a, neg_a]),
            Err(KeyAggError::SharedXCoordinate),
            "negation pair inside a larger set"
        );
        // Distinct keys still aggregate.
        assert!(aggregate_keys(&[a, pubkey_of(2)]).is_ok());
    }
}

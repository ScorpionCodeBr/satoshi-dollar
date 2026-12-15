//! Outcome-bound oracle adaptor points (standard DLC construction).
//!
//! The first prototype encrypted every CET under the oracle's
//! long-term public key `P = x*G`, so settling meant revealing the
//! oracle secret `x` itself — which would unlock all 301 CETs of
//! every vault using that key and compromise the oracle forever.
//! That is not a DLC. This module implements the standard
//! construction instead:
//!
//! 1. Before funding, the oracle announces an event nonce point
//!    `R = k*G` (x-only, BIP-340 even-y lift) alongside its public
//!    key `P`. The nonce secret `k` stays with the oracle.
//! 2. For each CET outcome message `m` (one quantized price step of
//!    one vault, see [`outcome_message`]), the adaptor point is
//!    `T(m) = R + e(m)*P`, where `e(m)` is the BIP-340 challenge
//!    `H("BIP0340/challenge", R_x || P_x || m)`.
//! 3. The oracle attests by publishing its BIP-340 signature
//!    `(R_x, s)` over `m`, where `s = k + e(m)*x` (with BIP-340
//!    parity adjustments). Then `s*G = T(m)`, so `s` — and only
//!    `s` — adapts the CET for that outcome. The oracle secret `x`
//!    is never revealed, and an attestation for one price step
//!    adapts no other step's CET.
//!
//! Signing two different outcomes with the same announced nonce
//! would leak `x` (two equations, two unknowns `k` and `x`) — that
//! is the DLC accountability property, and why the oracle must use
//! a fresh nonce per vault event and attest at most one outcome.

use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use crate::cet::CetPayout;
use crate::terms::VaultTerms;

/// secp256k1 group order `n`, big-endian.
const ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// What the oracle publishes before a vault is funded: its x-only
/// public key and the x-only nonce point for this vault's event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleAnnouncement {
    pub oracle_xonly: [u8; 32],
    pub nonce_xonly: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleError {
    /// An x-only key or nonce in the announcement is not a curve point.
    InvalidPoint(String),
    /// The challenge or attestation scalar degenerated (zero).
    DegenerateScalar,
    /// The event nonce point equals the oracle key (R == P):
    /// attesting would publish s = x'*(1+e), and anyone could
    /// recover the oracle's effective secret as s/(1+e).
    NonceEqualsOracleKey,
}

impl std::fmt::Display for OracleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OracleError::InvalidPoint(e) => write!(f, "invalid oracle point: {e}"),
            OracleError::DegenerateScalar => write!(f, "degenerate oracle scalar"),
            OracleError::NonceEqualsOracleKey => write!(
                f,
                "oracle announcement nonce equals the oracle key; \
                 attesting under it would leak the oracle secret"
            ),
        }
    }
}

impl std::error::Error for OracleError {}

/// The outcome message the oracle attests for one CET:
/// `SHA-256("SATD-DLC-OUTCOME-v1" || vault_id || step_be32 ||
/// price_bps_be32)`. Binding the vault id means an attestation for
/// one vault adapts no CET of another vault at the same price.
pub fn outcome_message(terms: &VaultTerms, payout: &CetPayout) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"SATD-DLC-OUTCOME-v1");
    hasher.update(terms.vault_id);
    hasher.update(payout.step.to_be_bytes());
    hasher.update(payout.price_bps.to_be_bytes());
    hasher.finalize().into()
}

fn xonly_of(sk: &SecretKey) -> [u8; 32] {
    let pk = PublicKey::from_secret_key(&Secp256k1::new(), sk);
    pk.serialize()[1..].try_into().expect("33-byte key")
}

/// Announce an event: the oracle's x-only key plus a fresh nonce
/// point. The caller (the oracle) must keep `nonce_sk` secret,
/// never reuse it for another event, and attest at most one
/// outcome with it.
pub fn announce(oracle_sk: &SecretKey, nonce_sk: &SecretKey) -> OracleAnnouncement {
    OracleAnnouncement {
        oracle_xonly: xonly_of(oracle_sk),
        nonce_xonly: xonly_of(nonce_sk),
    }
}

/// BIP-340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// Reduce a 32-byte hash modulo the group order. The hash is below
/// `2^256 < 2n`, so one conditional subtraction suffices.
fn scalar_from_hash(hash: [u8; 32]) -> Result<Scalar, OracleError> {
    let mut bytes = hash;
    if bytes >= ORDER {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = bytes[i] as i16 - ORDER[i] as i16 - borrow;
            if v < 0 {
                bytes[i] = (v + 256) as u8;
                borrow = 1;
            } else {
                bytes[i] = v as u8;
                borrow = 0;
            }
        }
    }
    Scalar::from_slice(&bytes).map_err(|_| OracleError::DegenerateScalar)
}

/// The BIP-340 challenge `e = H(R_x || P_x || m) mod n`.
fn challenge(announcement: &OracleAnnouncement, message: &[u8; 32]) -> Result<Scalar, OracleError> {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(&announcement.nonce_xonly);
    buf[32..64].copy_from_slice(&announcement.oracle_xonly);
    buf[64..].copy_from_slice(message);
    scalar_from_hash(tagged_hash("BIP0340/challenge", &buf))
}

impl OracleAnnouncement {
    /// The adaptor point `T(m) = R + e(m)*P` for one outcome
    /// message, compressed (33 bytes). CETs for this outcome are
    /// adaptor-signed under this point; only the oracle's
    /// attestation signature scalar for `m` adapts them.
    pub fn adaptor_point(&self, message: &[u8; 32]) -> Result<[u8; 33], OracleError> {
        // Premise check 2026-12-15: the tx gates refuse R == P,
        // but a direct caller (e.g. the regtest CET builder with
        // an external announcement) reached this point unchecked,
        // and `attest` below signed under it. A degenerate
        // announcement yields no adaptor point and no attestation
        // here either, matching the Python oracle. Comparing
        // x-only points also catches the negated secret n-x.
        if self.nonce_xonly == self.oracle_xonly {
            return Err(OracleError::NonceEqualsOracleKey);
        }
        let r = Point::lift_x(self.nonce_xonly)
            .map_err(|e| OracleError::InvalidPoint(format!("nonce: {e:?}")))?;
        let p = Point::lift_x(self.oracle_xonly)
            .map_err(|e| OracleError::InvalidPoint(format!("oracle key: {e:?}")))?;
        let e = challenge(self, message)?;
        match r + p * e {
            MaybePoint::Valid(t) => Ok(t.serialize()),
            MaybePoint::Infinity => Err(OracleError::DegenerateScalar),
        }
    }
}

/// The effective BIP-340 secret: negated when its public key has
/// odd y, so it matches the even-y lift of the x-only key.
fn effective_secret(sk: &SecretKey) -> Scalar {
    let scalar: Scalar = (*sk).into();
    if scalar.base_point_mul().has_even_y() {
        scalar
    } else {
        -scalar
    }
}

/// Attest one outcome: the oracle's BIP-340 signature `(R_x, s)`
/// over `message`, using the announced nonce. Publishing this
/// signature adapts exactly the CETs encrypted under
/// `announcement.adaptor_point(message)` — see
/// [`adaptation_secret`]. The oracle secret itself is not revealed.
pub fn attest(
    oracle_sk: &SecretKey,
    nonce_sk: &SecretKey,
    message: &[u8; 32],
) -> Result<[u8; 64], OracleError> {
    let announcement = announce(oracle_sk, nonce_sk);
    if announcement.nonce_xonly == announcement.oracle_xonly {
        return Err(OracleError::NonceEqualsOracleKey);
    }
    let e = challenge(&announcement, message)?;
    let k = effective_secret(nonce_sk);
    let x = effective_secret(oracle_sk);
    let s = match k + e * x {
        MaybeScalar::Valid(s) => s,
        MaybeScalar::Zero => return Err(OracleError::DegenerateScalar),
    };
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&announcement.nonce_xonly);
    sig[32..].copy_from_slice(&s.serialize());
    Ok(sig)
}

/// The adaptation secret carried by an attestation signature: its
/// `s` scalar. Feeding this to `adapt_cet_signature` turns the
/// matching outcome's CET adaptor signatures into valid witnesses.
pub fn adaptation_secret(attestation: &[u8; 64]) -> [u8; 32] {
    attestation[32..].try_into().expect("64-byte signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cet::cet_payout;
    use crate::terms::tests::canonical_terms;

    fn secret(byte: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = byte;
        SecretKey::from_byte_array(b).expect("valid test secret")
    }

    #[test]
    fn attestation_is_a_valid_bip340_signature() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let message = outcome_message(&terms, &payout);
        let sig = attest(&secret(3), &secret(4), &message).expect("attests");
        // Cross-check with libsecp256k1's BIP-340 verification under
        // the oracle's x-only key: the attestation is an ordinary
        // Schnorr signature, not a bespoke format.
        let secp = Secp256k1::new();
        let announcement = announce(&secret(3), &secret(4));
        let xonly = secp256k1::XOnlyPublicKey::from_byte_array(announcement.oracle_xonly)
            .expect("valid x-only key");
        let signature = secp256k1::schnorr::Signature::from_byte_array(sig);
        secp.verify_schnorr(&signature, &message, &xonly)
            .expect("attestation verifies as BIP-340");
        // And it does not verify for a different outcome.
        let other = outcome_message(&terms, &cet_payout(&terms, 121).expect("step 121"));
        assert!(secp.verify_schnorr(&signature, &other, &xonly).is_err());
    }

    #[test]
    fn adaptation_secret_matches_only_its_outcome_point() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let message = outcome_message(&terms, &payout);
        let announcement = announce(&secret(3), &secret(4));
        let sig = attest(&secret(3), &secret(4), &message).expect("attests");
        let s: Scalar = Scalar::from_slice(&adaptation_secret(&sig)).expect("s is a valid scalar");
        // s*G is exactly the adaptor point for this outcome...
        assert_eq!(
            s.base_point_mul().serialize(),
            announcement.adaptor_point(&message).expect("point")
        );
        // ...and not the point for the neighbouring step, nor the
        // oracle's long-term public key (the old, broken scheme).
        let other = outcome_message(&terms, &cet_payout(&terms, 121).expect("step 121"));
        assert_ne!(
            s.base_point_mul().serialize(),
            announcement.adaptor_point(&other).expect("point")
        );
        let oracle_pk = PublicKey::from_secret_key(&Secp256k1::new(), &secret(3));
        assert_ne!(s.base_point_mul().serialize(), oracle_pk.serialize());
        assert_ne!(adaptation_secret(&sig), secret(3).secret_bytes());
    }

    #[test]
    fn outcome_message_binds_vault_and_step() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let m = outcome_message(&terms, &payout);
        assert_eq!(m, outcome_message(&terms, &payout));
        let next = cet_payout(&terms, 121).expect("step 121");
        assert_ne!(m, outcome_message(&terms, &next));
        let other_terms = VaultTerms::new(
            crate::terms::tests::USER_PK,
            crate::terms::tests::HP_PK,
            10_000_000,
            1_000_000,
            1_700_000_000,
        )
        .expect("valid terms");
        assert_ne!(m, outcome_message(&other_terms, &payout));
    }

    #[test]
    fn attest_refuses_nonce_equal_to_oracle_key() {
        // Premise check 2026-12-15: the Python oracle and the tx
        // gates refuse R == P, but this module's own `attest`
        // signed anyway — the published scalar is then
        // s = x'*(1+e), so anyone recovers the oracle's effective
        // secret as s/(1+e). The negated secret n-x has the same
        // x-only key and must refuse too.
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let message = outcome_message(&terms, &payout);
        assert!(attest(&secret(3), &secret(3), &message).is_err());
        let mut negated = ORDER;
        negated[31] -= 3; // n - 3, no borrow past the last byte
        let negated = SecretKey::from_byte_array(negated).expect("n-3 is valid");
        assert!(attest(&secret(3), &negated, &message).is_err());
        // And a degenerate announcement yields no adaptor point,
        // so a direct caller cannot pre-sign CETs under it either.
        assert!(announce(&secret(3), &secret(3))
            .adaptor_point(&message)
            .is_err());
        assert!(announce(&secret(3), &negated)
            .adaptor_point(&message)
            .is_err());
        // A fresh nonce still attests.
        assert!(attest(&secret(3), &secret(4), &message).is_ok());
    }
}

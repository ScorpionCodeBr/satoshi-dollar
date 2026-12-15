//! Schnorr adaptor signatures for CET pre-signing
//! (PHASE1_PLAN.md WP2 step 3, second half).
//!
//! Each CET is pre-signed by the user and the hedge provider (HP) under
//! their MuSig2 aggregate key, encrypted under the outcome adaptor
//! point `T(m) = R + e(m)*P` for that CET's price step `m` (see
//! `crate::oracle`). The adaptor signature verifies against `T(m)` but
//! is NOT a valid Schnorr signature: it only becomes spendable when
//! the oracle attests outcome `m`, publishing a BIP-340 signature
//! whose scalar `s` satisfies `s*G = T(m)`. Anyone holding the adaptor
//! signature can then adapt it into a valid signature over the CET.
//! That is the DLC binding: the CET can only be spent after the
//! oracle speaks, only for the price step it attested, and the
//! oracle's long-term secret is never revealed.
//!
//! This module proves the crypto flow with the `musig2` 0.4 crate the
//! vault already depends on (see `prototype/RUST_DLC_EVALUATION.md`:
//! rust-dlc 0.8 is ECDSA/channel-oriented and does not build end to
//! end here, so the Schnorr adaptor prototype goes on `musig2`).
//! The message signed here is the prototype CET message: SHA-256 over
//! the canonical CET encoding (vault id, grid step, grid price, both
//! payouts). The adaptor math is identical for any 32-byte message;
//! the production message is the BIP-341 Taproot sighash of the CET
//! transaction spending the funding output — that is now built in
//! `crate::tx`, which signs the real sighash under the Taproot-tweaked
//! aggregate key via `sign_adaptor_with_context` below. Tests pin the
//! +10% section 8 row (user 10,101,010 / HP 12,121,212 sats).
//!
//! Nonces: the caller supplies a 32-byte seed per signer per signing
//! session. Tests use fixed seeds so the flow is reproducible; a
//! production signer MUST use fresh OS randomness for every session —
//! reusing a MuSig2 secret nonce across two different messages leaks
//! the signer's secret key.

use musig2::{
    adaptor::{
        aggregate_partial_signatures, sign_partial, verify_partial as verify_partial_adaptor,
        verify_single as verify_adaptor,
    },
    aggregate_partial_signatures as aggregate_plain,
    secp::{MaybeScalar, Point, Scalar},
    sign_partial as sign_partial_plain, verify_partial as verify_partial_plain, AdaptorSignature,
    AggNonce, KeyAggContext, LiftedSignature, PartialSignature, SecNonce,
};
use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use crate::cet::{payout_is_grid_step, CetPayout};
use crate::terms::VaultTerms;

/// Error signing or verifying a CET adaptor signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptorError {
    /// The keys could not be aggregated (e.g. an invalid pubkey).
    InvalidKeys(String),
    /// A partial or aggregate adaptor signature could not be created.
    SigningFailed(String),
    /// A signature did not verify.
    VerificationFailed(String),
}

impl std::fmt::Display for AdaptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdaptorError::InvalidKeys(e) => write!(f, "key aggregation failed: {e}"),
            AdaptorError::SigningFailed(e) => write!(f, "adaptor signing failed: {e}"),
            AdaptorError::VerificationFailed(e) => write!(f, "adaptor verification failed: {e}"),
        }
    }
}

impl std::error::Error for AdaptorError {}

/// The prototype CET message: SHA-256 over the canonical CET encoding.
///
/// `SHA-256(vault_id || step_be32 || price_bps_be32 || user_sats_be64
/// || hp_sats_be64)`. The vault id already binds the parties, `P0`,
/// the notional, and the creation time, so the message binds the whole
/// CET: a signature for one CET verifies for no other step, price, or
/// payout. Production replaces this with the BIP-341 sighash of the
/// CET transaction (see the module docs).
pub fn cet_message(terms: &VaultTerms, payout: &CetPayout) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(terms.vault_id);
    hasher.update(payout.step.to_be_bytes());
    hasher.update(payout.price_bps.to_be_bytes());
    hasher.update(payout.user_sats.to_be_bytes());
    hasher.update(payout.hp_sats.to_be_bytes());
    hasher.finalize().into()
}

/// Adaptor-sign one CET with both vault parties.
///
/// Both parties sign the CET message under the MuSig2 aggregate key,
/// encrypted under `adaptor_point` — the outcome point
/// `T(m) = R + e(m)*P` for this CET's price step, derived from the
/// oracle's announcement (see `crate::oracle`). The signers never
/// see any oracle secret. Returns the aggregate adaptor signature.
/// Each partial signature is verified before aggregation, so a bad
/// partial fails here instead of producing a bad aggregate.
///
/// The aggregate key here is the *untweaked* MuSig2 key: this signs
/// the prototype CET message (SHA-256 of the canonical CET encoding),
/// not a spendable transaction. To sign the real BIP-341 sighash of a
/// CET transaction, use `crate::tx::sign_cet_tx_adaptor`, which builds
/// the Taproot-tweaked context and signs the sighash.
pub fn sign_cet_adaptor(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    adaptor_point: &[u8; 33],
    terms: &VaultTerms,
    payout: &CetPayout,
    user_nonce_seed: [u8; 32],
    hp_nonce_seed: [u8; 32],
) -> Result<AdaptorSignature, AdaptorError> {
    // The signers must be the terms' two parties, in role order —
    // the same gate `tx::check_signers` applies to the real CET
    // signer (premise check 2026-12-15: this entry point built its
    // own KeyAggContext from whatever secrets it was handed, so
    // one secret in both roles, a negation pair, or two foreign
    // secrets produced a perfectly formed adaptor signature over
    // the vault's CET message under an aggregate the vault does
    // not have). `terms.validate()` also refuses edited terms and
    // party keys sharing an x-coordinate.
    terms
        .validate()
        .map_err(|e| AdaptorError::InvalidKeys(format!("vault terms do not re-derive: {e}")))?;
    let secp = secp256k1::Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    if user_pk.serialize() != terms.user_pubkey || hp_pk.serialize() != terms.hp_pubkey {
        return Err(AdaptorError::InvalidKeys(
            "signer keys do not match the vault terms' party keys".into(),
        ));
    }
    // The payout must be exactly the grid step it claims
    // (premise check 2026-12-15): the adaptor point binds the
    // step, so signing an edited split under it would let that
    // step's attestation release a different split.
    // Zero or shared nonce seeds refuse, as in the tx signers:
    // SecNonce derivation takes only seed + public key, so a
    // known seed makes the secret nonce computable by anyone and
    // the partial leaks the signer's secret key.
    if user_nonce_seed == [0u8; 32]
        || hp_nonce_seed == [0u8; 32]
        || user_nonce_seed == hp_nonce_seed
    {
        return Err(AdaptorError::SigningFailed(
            "nonce seeds must be nonzero, distinct secret randomness".into(),
        ));
    }
    if !payout_is_grid_step(terms, payout) {
        return Err(AdaptorError::InvalidKeys(format!(
            "step {} payout is not a grid step of these terms",
            payout.step
        )));
    }
    let message = cet_message(terms, payout);
    let adaptor_point = Point::from_slice(adaptor_point)
        .map_err(|e| AdaptorError::InvalidKeys(format!("adaptor point: {e:?}")))?;

    // Sort the parties by compressed pubkey, as `aggregate_keys` does,
    // and keep each secret and nonce seed with its own pubkey.
    let mut signers = [
        (*user_sk, user_pk, user_nonce_seed),
        (*hp_sk, hp_pk, hp_nonce_seed),
    ];
    signers.sort_by_key(|(_, pk, _)| pk.serialize());

    let ctx = KeyAggContext::new(signers.iter().map(|(_, pk, _)| *pk))
        .map_err(|e| AdaptorError::InvalidKeys(format!("{e:?}")))?;

    sign_adaptor_with_context(&ctx, &signers, adaptor_point, message)
}

/// Sign one 32-byte message with adaptor signatures under a
/// pre-built `KeyAggContext`.
///
/// The context carries any Taproot tweak: pass the plain aggregate
/// context to sign the prototype CET message, or the context from
/// `KeyAggContext::with_unspendable_taproot_tweak` to sign the real
/// BIP-341 sighash of a CET transaction under the tweaked output key
/// (see `crate::tx::sign_cet_tx_adaptor`). The context's tweak
/// accumulator and parity are applied to each signer's secret
/// internally by `musig2`, so callers pass the plain secrets.
///
/// `signers` must be in the same order as the keys the context was
/// built from. Each partial signature is verified before aggregation.
pub(crate) fn sign_adaptor_with_context(
    ctx: &KeyAggContext,
    signers: &[(SecretKey, PublicKey, [u8; 32])],
    adaptor_point: Point,
    message: [u8; 32],
) -> Result<AdaptorSignature, AdaptorError> {
    let secnonces: Vec<SecNonce> = signers
        .iter()
        .map(|(_, pk, seed)| SecNonce::build_with_pubkey(*seed, *pk).build())
        .collect();
    let pubnonces: Vec<_> = secnonces.iter().map(SecNonce::public_nonce).collect();
    let aggnonce = AggNonce::sum(&pubnonces);

    let mut partials = Vec::with_capacity(signers.len());
    for ((sk, pk, _), secnonce) in signers.iter().zip(secnonces) {
        let scalar: Scalar = (*sk).into();
        let pubnonce = secnonce.public_nonce();
        let partial: PartialSignature =
            sign_partial(ctx, scalar, secnonce, &aggnonce, adaptor_point, message)
                .map_err(|e| AdaptorError::SigningFailed(format!("{e:?}")))?;
        // Verify our own partial before aggregating: a bad partial is
        // caught here, with the signer identified, instead of surfacing
        // as a bad aggregate.
        verify_partial_adaptor(
            ctx,
            partial,
            &aggnonce,
            adaptor_point,
            *pk,
            &pubnonce,
            message,
        )
        .map_err(|e| AdaptorError::SigningFailed(format!("partial rejected: {e:?}")))?;
        partials.push(partial);
    }

    aggregate_partial_signatures(ctx, &aggnonce, adaptor_point, partials, message)
        .map_err(|e| AdaptorError::SigningFailed(format!("{e:?}")))
}

/// Plain MuSig2 co-signing of one 32-byte message under a pre-built
/// `KeyAggContext` — no adaptor point, no oracle. This is the refund
/// path (spec section 4.3 timeout / section 5.5): both parties
/// pre-sign the timelocked refund at setup, so a dead oracle cannot
/// lock the collateral forever. The signature is valid immediately;
/// only the transaction's `nLockTime` delays its broadcast, which is
/// why the refund locktime must be chosen at setup and can never be
/// moved earlier by either party (the sighash commits to it).
///
/// `signers` must be in the same order as the keys the context was
/// built from. Each partial signature is verified before aggregation.
pub(crate) fn sign_plain_with_context(
    ctx: &KeyAggContext,
    signers: &[(SecretKey, PublicKey, [u8; 32])],
    message: [u8; 32],
) -> Result<LiftedSignature, AdaptorError> {
    let secnonces: Vec<SecNonce> = signers
        .iter()
        .map(|(_, pk, seed)| SecNonce::build_with_pubkey(*seed, *pk).build())
        .collect();
    let pubnonces: Vec<_> = secnonces.iter().map(SecNonce::public_nonce).collect();
    let aggnonce = AggNonce::sum(&pubnonces);

    let mut partials = Vec::with_capacity(signers.len());
    for ((sk, pk, _), secnonce) in signers.iter().zip(secnonces) {
        let scalar: Scalar = (*sk).into();
        let pubnonce = secnonce.public_nonce();
        let partial: PartialSignature =
            sign_partial_plain(ctx, scalar, secnonce, &aggnonce, message)
                .map_err(|e| AdaptorError::SigningFailed(format!("{e:?}")))?;
        verify_partial_plain(ctx, partial, &aggnonce, *pk, &pubnonce, message)
            .map_err(|e| AdaptorError::SigningFailed(format!("partial rejected: {e:?}")))?;
        partials.push(partial);
    }

    aggregate_plain::<_, LiftedSignature>(ctx, &aggnonce, partials, message)
        .map_err(|e| AdaptorError::SigningFailed(format!("{e:?}")))
}

/// Verify an aggregate adaptor signature for a CET.
///
/// Checks the signature against the MuSig2 aggregate key, the CET
/// message, and the outcome adaptor point. A signature that already
/// had the attestation scalar adapted into it fails here by design —
/// it is no longer an adaptor signature (see `verify_cet_signature`).
pub fn verify_cet_adaptor(
    agg_pubkey: &PublicKey,
    sig: &AdaptorSignature,
    message: &[u8; 32],
    adaptor_point: &[u8; 33],
) -> Result<(), AdaptorError> {
    let agg_point: Point = (*agg_pubkey).into();
    let adaptor_point = Point::from_slice(adaptor_point)
        .map_err(|e| AdaptorError::VerificationFailed(format!("adaptor point: {e:?}")))?;
    verify_adaptor(agg_point, sig, message, adaptor_point)
        .map_err(|e| AdaptorError::VerificationFailed(format!("{e:?}")))
}

/// Adapt an adaptor signature with an attestation scalar `s` (the
/// `s` half of the oracle's BIP-340 attestation signature for this
/// CET's outcome; see `crate::oracle::adaptation_secret`).
///
/// Returns the valid Schnorr signature over the CET message under the
/// aggregate key. Adapting with any other scalar — an attestation for
/// a different price step, or the oracle's long-term secret — yields
/// a signature that does not verify.
pub fn adapt_cet_signature(
    sig: &AdaptorSignature,
    adaptation_secret: &[u8; 32],
) -> Option<LiftedSignature> {
    let s = Scalar::from_slice(adaptation_secret).ok()?;
    sig.adapt::<LiftedSignature>(s)
}

/// Verify a fully adapted CET signature: a plain BIP-340 Schnorr
/// signature over the CET message under the aggregate key.
pub fn verify_cet_signature(
    agg_pubkey: &PublicKey,
    sig: &LiftedSignature,
    message: &[u8; 32],
) -> Result<(), AdaptorError> {
    let agg_point: Point = (*agg_pubkey).into();
    musig2::verify_single(agg_point, *sig, message)
        .map_err(|e| AdaptorError::VerificationFailed(format!("{e:?}")))
}

/// Recover the adaptation scalar from an adaptor signature and its
/// adapted form. Anyone who sees both learns `s` — which is exactly
/// the point: the attestation is public once used, and `s` unlocks
/// only this outcome's CETs, never the oracle's long-term secret.
/// Returns `None` when the two signatures are unrelated.
pub fn reveal_adaptation_secret(
    adaptor_sig: &AdaptorSignature,
    adapted_sig: &LiftedSignature,
) -> Option<[u8; 32]> {
    let revealed: MaybeScalar = adaptor_sig.reveal_secret(adapted_sig)?;
    match revealed {
        MaybeScalar::Valid(s) => Some(s.serialize()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cet::cet_payout;
    use crate::keys::aggregate_keys;
    use crate::terms::tests::canonical_terms;
    use secp256k1::Secp256k1;

    fn secret(byte: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = byte;
        SecretKey::from_byte_array(b).expect("valid test secret")
    }

    fn pubkey_of(sk: &SecretKey) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), sk)
    }

    /// Test oracle: long-term secret 3, event nonce secret 5. The
    /// signers only ever receive the outcome adaptor point.
    fn outcome_point(terms: &VaultTerms, payout: &CetPayout) -> [u8; 33] {
        crate::oracle::announce(&secret(3), &secret(5))
            .adaptor_point(&crate::oracle::outcome_message(terms, payout))
            .expect("outcome point")
    }

    fn attestation_secret(terms: &VaultTerms, payout: &CetPayout) -> [u8; 32] {
        let sig = crate::oracle::attest(
            &secret(3),
            &secret(5),
            &crate::oracle::outcome_message(terms, payout),
        )
        .expect("oracle attests");
        crate::oracle::adaptation_secret(&sig)
    }

    /// The +10% section 8 CET: step 120 (11,000 bps), user 10,101,010 /
    /// HP 12,121,212 sats. Signs it, verifies the adaptor signature,
    /// adapts it with the oracle attestation, and verifies the resulting
    /// Schnorr signature — the full WP2 step 3 flow for one CET.
    #[test]
    fn plus_ten_percent_cet_adaptor_round_trip() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        assert_eq!(payout.price_bps, 11_000);
        assert_eq!(payout.price_cents, 9_900_000);
        assert_eq!((payout.user_sats, payout.hp_sats), (10_101_010, 12_121_212));

        let user_sk = secret(1);
        let hp_sk = secret(2);
        let oracle_sk = secret(3);
        let message = cet_message(&terms, &payout);

        let sig = sign_cet_adaptor(
            &user_sk,
            &hp_sk,
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("adaptor signing works");

        let agg_bytes =
            aggregate_keys(&[pubkey_of(&user_sk), pubkey_of(&hp_sk)]).expect("keys aggregate");
        let agg_pk = PublicKey::from_slice(&agg_bytes).expect("valid aggregate key");
        let point = outcome_point(&terms, &payout);

        // The adaptor signature verifies against the aggregate key, the
        // CET message, and the outcome adaptor point — which is NOT
        // the oracle's long-term public key.
        assert_ne!(point, pubkey_of(&oracle_sk).serialize());
        verify_cet_adaptor(&agg_pk, &sig, &message, &point).expect("adaptor verifies");

        // Adapting with the attestation scalar yields a valid Schnorr
        // signature over the same message under the same key.
        let s = attestation_secret(&terms, &payout);
        let adapted = adapt_cet_signature(&sig, &s).expect("adapts with the attestation");
        verify_cet_signature(&agg_pk, &adapted, &message).expect("adapted signature verifies");

        // The pair (adaptor, adapted) reveals the attestation scalar —
        // public once the CET is spent — but never the oracle secret.
        assert_eq!(reveal_adaptation_secret(&sig, &adapted), Some(s));
        assert_ne!(s, oracle_sk.secret_bytes());
    }

    #[test]
    fn adaptor_signature_is_not_a_valid_plain_signature() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let sig = sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("signs");
        let agg_bytes =
            aggregate_keys(&[pubkey_of(&secret(1)), pubkey_of(&secret(2))]).expect("aggregates");
        let agg_pk = PublicKey::from_slice(&agg_bytes).expect("valid aggregate key");
        let message = cet_message(&terms, &payout);
        // Encrypted under the outcome point: BIP-340 verification must
        // fail until the attestation scalar is adapted in.
        assert!(verify_cet_signature(&agg_pk, &sig_to_lifted(&sig), &message).is_err());
    }

    /// The adaptor signature itself is not a `LiftedSignature`; this
    /// helper adapts with the zero scalar (a no-op adapt) only so the
    /// test above can feed the raw adaptor bytes to plain verification.
    /// The zero-adapted form still fails BIP-340 verification because
    /// the oracle point is not in it.
    fn sig_to_lifted(sig: &AdaptorSignature) -> LiftedSignature {
        sig.adapt::<LiftedSignature>(MaybeScalar::Zero)
            .expect("zero adapt succeeds on a valid adaptor signature")
    }

    #[test]
    fn wrong_outcome_attestation_does_not_adapt() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let sig = sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("signs");
        let agg_bytes =
            aggregate_keys(&[pubkey_of(&secret(1)), pubkey_of(&secret(2))]).expect("aggregates");
        let agg_pk = PublicKey::from_slice(&agg_bytes).expect("valid aggregate key");
        let message = cet_message(&terms, &payout);
        // An attestation for the neighbouring price step adapts
        // nothing here: the resulting signature does not verify.
        let neighbour = cet_payout(&terms, 121).expect("step 121 exists");
        let wrong_s = attestation_secret(&terms, &neighbour);
        let wrong = adapt_cet_signature(&sig, &wrong_s).expect("adapt returns a signature");
        assert!(verify_cet_signature(&agg_pk, &wrong, &message).is_err());
        // Neither does the oracle's long-term secret itself — the old
        // scheme's adaptation secret is useless now.
        let raw = adapt_cet_signature(&sig, &secret(3).secret_bytes())
            .expect("adapt returns a signature");
        assert!(verify_cet_signature(&agg_pk, &raw, &message).is_err());
        // `reveal_secret` recovers whatever scalar relates the pair —
        // here the wrong attestation scalar that was actually used.
        assert_eq!(reveal_adaptation_secret(&sig, &wrong), Some(wrong_s));
        assert_ne!(
            reveal_adaptation_secret(&sig, &wrong),
            Some(attestation_secret(&terms, &payout))
        );
    }

    #[test]
    fn adaptor_signature_binds_the_cet_message() {
        let terms = canonical_terms();
        let payout_10 = cet_payout(&terms, 120).expect("+10% CET");
        let payout_minus_10 = cet_payout(&terms, 80).expect("-10% CET");
        assert_eq!(
            (payout_minus_10.user_sats, payout_minus_10.hp_sats),
            (12_345_679, 9_876_543)
        );
        let sig = sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout_10),
            &terms,
            &payout_10,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("signs");
        let agg_bytes =
            aggregate_keys(&[pubkey_of(&secret(1)), pubkey_of(&secret(2))]).expect("aggregates");
        let agg_pk = PublicKey::from_slice(&agg_bytes).expect("valid aggregate key");
        let point = outcome_point(&terms, &payout_10);
        // The +10% signature does not verify against the -10% message,
        // nor against a message whose payout moved by a single satoshi.
        let other_message = cet_message(&terms, &payout_minus_10);
        assert!(verify_cet_adaptor(&agg_pk, &sig, &other_message, &point).is_err());
        let mut moved = payout_10;
        moved.user_sats += 1;
        moved.hp_sats -= 1;
        let moved_message = cet_message(&terms, &moved);
        assert_ne!(moved_message, cet_message(&terms, &payout_10));
        assert!(verify_cet_adaptor(&agg_pk, &sig, &moved_message, &point).is_err());
        // And the neighbouring step's outcome point does not verify
        // either.
        let neighbour = cet_payout(&terms, 121).expect("step 121 exists");
        assert!(verify_cet_adaptor(
            &agg_pk,
            &sig,
            &cet_message(&terms, &payout_10),
            &outcome_point(&terms, &neighbour)
        )
        .is_err());
    }

    #[test]
    fn cet_message_binds_all_payout_fields() {
        let terms = canonical_terms();
        let base = cet_payout(&terms, 120).expect("step 120 exists");
        let m0 = cet_message(&terms, &base);
        // Deterministic: same inputs, same message.
        assert_eq!(m0, cet_message(&terms, &base));
        // Each field moves the message.
        let mut step = base;
        step.step += 1;
        assert_ne!(m0, cet_message(&terms, &step));
        let mut price = base;
        price.price_bps += 50;
        assert_ne!(m0, cet_message(&terms, &price));
        let mut hp = base;
        hp.hp_sats += 1;
        assert_ne!(m0, cet_message(&terms, &hp));
        // A different vault (different P0) has different messages even
        // for the same step.
        let other_terms = VaultTerms::new(
            crate::terms::tests::USER_PK,
            crate::terms::tests::HP_PK,
            10_000_000,
            1_000_000,
            1_700_000_000,
        )
        .expect("valid terms");
        assert_ne!(m0, cet_message(&other_terms, &base));
    }

    #[test]
    fn signers_must_be_the_terms_parties() {
        // Premise check 2026-12-15: this signer built its context
        // from whatever secrets it was handed, so one secret in
        // both roles (or two foreign secrets) signed the vault's
        // CET message under an aggregate the vault does not have.
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let point = outcome_point(&terms, &payout);
        for (user_sk, hp_sk, why) in [
            (secret(1), secret(1), "one secret in both roles"),
            (secret(2), secret(1), "role-swapped secrets"),
            (secret(7), secret(8), "foreign secrets"),
        ] {
            assert!(
                sign_cet_adaptor(
                    &user_sk,
                    &hp_sk,
                    &point,
                    &terms,
                    &payout,
                    [0x11; 32],
                    [0x22; 32],
                )
                .is_err(),
                "{why}"
            );
        }
        // Edited terms refuse even with the right signers.
        let mut edited = terms.clone();
        edited.collateral_sats /= 10;
        assert!(sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &point,
            &edited,
            &payout,
            [0x11; 32],
            [0x22; 32],
        )
        .is_err());
    }

    #[test]
    fn payout_must_be_a_grid_step_of_the_terms() {
        // Premise check 2026-12-15: the verify/complete gates
        // refuse a payout that is not exactly a grid step of the
        // terms, but this signer took any payout struct — step
        // 120's outcome point over a floor split (user takes the
        // whole vault) signed fine, so an oracle attestation of
        // +10% would release the -50% split. The payout must
        // re-derive from the terms at its own step.
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let point = outcome_point(&terms, &payout);
        let mut floor_split = payout;
        floor_split.user_sats = terms.total_sats();
        floor_split.hp_sats = 0;
        let mut moved = payout;
        moved.user_sats += 1;
        moved.hp_sats -= 1;
        let mut relabelled = payout;
        relabelled.price_bps = 5_000;
        let mut off_grid = payout;
        off_grid.step = 301;
        for bad in [floor_split, moved, relabelled, off_grid] {
            assert!(
                sign_cet_adaptor(
                    &secret(1),
                    &secret(2),
                    &point,
                    &terms,
                    &bad,
                    [0x11; 32],
                    [0x22; 32],
                )
                .is_err(),
                "non-grid payout {bad:?} must refuse"
            );
        }
    }

    #[test]
    fn different_nonce_seeds_still_verify() {
        let terms = canonical_terms();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let agg_bytes =
            aggregate_keys(&[pubkey_of(&secret(1)), pubkey_of(&secret(2))]).expect("aggregates");
        let agg_pk = PublicKey::from_slice(&agg_bytes).expect("valid aggregate key");
        let point = outcome_point(&terms, &payout);
        let message = cet_message(&terms, &payout);
        let a = sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("signs with seed set A");
        let b = sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            [0x33; 32],
            [0x44; 32],
        )
        .expect("signs with seed set B");
        // Different nonces, different adaptor signatures, both valid.
        assert_ne!(a, b);
        verify_cet_adaptor(&agg_pk, &a, &message, &point).expect("A verifies");
        verify_cet_adaptor(&agg_pk, &b, &message, &point).expect("B verifies");
    }
}

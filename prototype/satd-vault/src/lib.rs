//! SATD Phase 1 vault crate (PHASE1_PLAN.md WP2).
//!
//! Integer-satoshi implementation of the vault terms (spec section 3)
//! and the CET payout grid (spec section 4.2). The Python simulation
//! (`simulate.py`) is the reference: every payout here must match
//! `settle()` within 1 satoshi. All money math is integer arithmetic
//! in cents (prices, notional) and satoshis (collateral); no floats.
//!
//! Signet only. No mainnet transaction, no real BTC, no token.

pub mod adaptor;
pub mod buffered;
pub mod bond;
pub mod cet;
pub mod guarded;
pub mod keys;
pub mod oracle;
pub mod terms;
pub mod tx;

pub use adaptor::{
    adapt_cet_signature, cet_message, reveal_adaptation_secret, sign_cet_adaptor,
    verify_cet_adaptor, verify_cet_signature, AdaptorError,
};
pub use cet::{cet_payout, CetPayout, CET_COUNT, CET_STEP_BPS};
pub use keys::{aggregate_keys, KeyAggError};
pub use oracle::{
    adaptation_secret, announce, attest, outcome_message, OracleAnnouncement, OracleError,
};
pub use terms::{
    VaultTerms, BLOCK_TARGET_SECONDS, MAX_COLLATERAL_SATS, MIN_COLLATERAL_SATS, P2TR_DUST_SATS,
    RANGE_MAX_BPS, RANGE_MIN_BPS, REFUND_AFTER_MATURITY_SECONDS, REFUND_LOCKTIME_MAX_DELAY_SECONDS,
};
pub use tx::{
    aggregate_internal_key, aggregate_vault_signatures, begin_vault_signing, cet_fee_sats,
    cet_sighash, cet_sighash_input, cet_tx, cet_tx_two_inputs, complete_presigned_cet,
    complete_signed_partial_refund, complete_signed_refund, decode_presigned_setup,
    decode_vault_partial_signatures, decode_vault_pubnonces, encode_presigned_setup,
    encode_vault_partial_signatures, encode_vault_pubnonces, funding_address, funding_txout,
    partial_refund_tx, payout_script_pubkey, presign_all_cets_two_inputs, refund_tx_two_inputs,
    side_funding_psbt, side_funding_txout, sign_cet_tx_adaptor, sign_cet_tx_adaptor_two_inputs,
    sign_partial_refund_tx, sign_refund_tx_two_inputs, tap_tweak, taproot_output_key,
    taproot_output_key_manual, tweaked_aggregate_pubkey, validate_refund_locktime,
    vault_funding_address, vault_funding_script, vault_internal_key, verify_completed_cet,
    verify_completed_partial_refund, verify_completed_refund, verify_final_funding_tx_pair,
    verify_final_side_funding_tx, verify_funding_psbt_pair, verify_presigned_cets,
    verify_presigned_setup_against_existing, verify_side_funding_psbt,
    verify_signed_partial_refund, verify_signed_refund, FundingInput, PresignedCet, PresignedSetup,
    SideFundingPlan, SignedPartialRefund, SignedRefund, TxError, VaultPartialSignatures,
    VaultPubNonces, VaultSetupParams, VaultSide, VaultSigningSession, MIN_RELAY_FEE_SAT_PER_VB,
    PARTIAL_REFUND_SIGNED_VSIZE, SETUP_SIGNING_COUNT, TWO_INPUT_EXIT_SIGNED_VSIZE,
};

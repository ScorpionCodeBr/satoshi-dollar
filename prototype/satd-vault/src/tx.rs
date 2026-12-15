//! Hand-rolled CET transaction builder (PHASE1_PLAN.md WP2 step 4).
//!
//! Builds the funding output and the CET transactions on `rust-bitcoin`
//! and computes the real BIP-341 Taproot sighash that the adaptor
//! signatures sign. This replaces the prototype CET message
//! (`adaptor::cet_message`, SHA-256 of the canonical CET encoding)
//! with the sighash of an actual transaction spending the funding
//! output — the signature the CET needs on Signet.
//!
//! Vaults are key-path-only Taproot outputs: no script tree, so the
//! BIP 341 tweak is `hash_TapTweak(internal_key)` and the output key
//! is `internal + tweak*G`. The tweak is computed three independent
//! ways and the tests require them to agree:
//!
//! * the `bitcoin` crate's `TaprootSpendInfo` (library path),
//! * a manual tagged-hash + `secp256k1` tweak-add (reference path),
//! * `musig2`'s `KeyAggContext::with_unspendable_taproot_tweak`
//!   (signing path — the context the adaptor signatures are made
//!   under, so the key that signs is the key that spends).
//!
//! All three are also pinned against the BIP 341 wallet test vector
//! for the key-path-only case (bitcoin/bips
//! `bip-0341/wallet-test-vectors.json`, first entry).
//!
//! Fee rule (prototype decision, recorded for the plan): the miner
//! fee comes out of the HP's share first, so on every step where the
//! HP share can carry it the CET pays the user exactly the §8 payout
//! (`user = M / P1` within 1 satoshi). At the floor step the HP share
//! is 0 — capping the fee there produced a zero-fee CET with a
//! zero-value HP output that no node relays, leaving the user's whole
//! collateral locked until the refund timelock. So the waterfall
//! continues: an HP remainder at or below the P2TR dust limit is
//! omitted as an output and folded into the fee, and any fee the HP
//! share cannot carry comes out of the user's share. The floor CET
//! therefore pays the user `2C - fee` in a single output and relays.
//! With `fee_sats = 0` the outputs reproduce the §8 rows (the HP
//! output omitted only when its share is dust).
//!
//! Funding shape (spec section 3): each side sends its own `C_sats`
//! to the same Taproot vault address in its own transaction, so a
//! funded vault is TWO UTXOs of `C` each at one scriptPubKey — not
//! one joint `2C` output. The CET that settles it therefore spends
//! both inputs (`cet_tx_two_inputs`), and each input needs its own
//! adaptor signature: the BIP-341 sighash commits to the input
//! index, so the two sighashes differ even though both inputs are
//! spent by the same aggregate key. Both adaptor signatures are
//! encrypted under the same oracle point, so one attestation adapts
//! both. The single-input `cet_tx` remains for the joint-output
//! shape and its pinned size measurements; WP5 uses the two-input
//! form, matching the ledger's two funding transactions.
//!
//! Signet only. No mainnet transaction, no real BTC, no token.

use bitcoin::address::KnownHrp;
use bitcoin::hashes::{hash160, Hash};
use bitcoin::key::UntweakedPublicKey;
use bitcoin::psbt::Psbt;
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::{absolute::LockTime, transaction::Version};
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use musig2::adaptor::{
    aggregate_partial_signatures as aggregate_adaptor_partials,
    sign_partial as sign_partial_adaptor, verify_partial as verify_partial_adaptor,
};
use musig2::secp::{MaybeScalar, Point, Scalar};
use musig2::{
    aggregate_partial_signatures as aggregate_plain_partials, sign_partial as sign_partial_plain,
    verify_partial as verify_partial_plain, AdaptorSignature, AggNonce, BinaryEncoding,
    KeyAggContext, LiftedSignature, PartialSignature, PubNonce, SecNonce,
};
use secp256k1::{PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::adaptor::{
    adapt_cet_signature, sign_adaptor_with_context, sign_plain_with_context, verify_cet_adaptor,
    verify_cet_signature, AdaptorError,
};
use crate::cet::{all_cets, payout_is_grid_step, CetPayout, CET_COUNT};
use crate::oracle::{outcome_message, OracleAnnouncement};
use crate::terms::{
    VaultTerms, BLOCK_TARGET_SECONDS, P2TR_DUST_SATS, REFUND_LOCKTIME_MAX_DELAY_SECONDS,
};

/// Error building a CET transaction or its sighash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    /// The keys could not be aggregated or tweaked.
    InvalidKeys(String),
    /// The CET transaction could not be built (bad payout, fee, or outpoint).
    InvalidTransaction(String),
    /// Adaptor signing of the sighash failed.
    SigningFailed(String),
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxError::InvalidKeys(e) => write!(f, "key error: {e}"),
            TxError::InvalidTransaction(e) => write!(f, "invalid CET transaction: {e}"),
            TxError::SigningFailed(e) => write!(f, "adaptor signing failed: {e}"),
        }
    }
}

impl std::error::Error for TxError {}

/// Minimum relay fee rate every Phase 1 transaction must carry:
/// Bitcoin Core's default `minrelaytxfee` (1 sat/vB; the pinned
/// public Signet API likewise reported `minimumFee: 1` when this
/// gate was added, 2026-12-14). Premise check that day: the exit
/// gates refused only a *zero* fee, so an agreed CET fee of 1 sat
/// on the 212 vB two-input CET (0.005 sat/vB) — and a 2-sat joint
/// refund — passed propose, co-signing and every receiving gate,
/// and funding could be locked against exits no default-policy
/// node relays. Nonzero is not relayable; the fee must cover the
/// signed size at this rate. This is a floor, not a fee quote:
/// a busier mempool can still delay confirmation, and the agreed
/// fee is chosen at setup for an exit broadcast later.
pub const MIN_RELAY_FEE_SAT_PER_VB: u64 = 1;
/// Signed vsize of the two-input, two-output CET and of the joint
/// refund (measured in tests). The single-output floor CET is
/// 169 vB, so a grid fee covering 212 vB relays at every step.
pub const TWO_INPUT_EXIT_SIGNED_VSIZE: u64 = 212;
/// Signed vsize of a partial-funding refund (one P2TR input, one
/// P2TR output; measured in tests).
pub const PARTIAL_REFUND_SIGNED_VSIZE: u64 = 111;

/// Refuse a fee below `MIN_RELAY_FEE_SAT_PER_VB` for a transaction
/// of `signed_vsize` vB. `what` names the transaction in the
/// refusal, which states the fee, the size and the floor so the
/// operator can fix the agreed fee instead of guessing.
fn require_min_relay_fee(what: &str, fee_sats: u64, signed_vsize: u64) -> Result<(), TxError> {
    let floor = signed_vsize * MIN_RELAY_FEE_SAT_PER_VB;
    if fee_sats < floor {
        return Err(TxError::InvalidTransaction(format!(
            "{what} carries a {fee_sats}-sat fee for a {signed_vsize} vB signed \
             transaction, below the {MIN_RELAY_FEE_SAT_PER_VB} sat/vB minimum relay \
             fee ({floor} sats); it will not relay — agree a fee of at least \
             {floor} sats before funding is broadcast against a dead exit"
        )));
    }
    Ok(())
}

/// Refuse a zero or repeated MuSig2 nonce seed. SecNonce
/// derivation takes only the seed and the signer's public key, so
/// a known seed (zero above all) makes the secret nonce computable
/// by anyone, and the partial signature then leaks the signer's
/// secret key; a repeated seed reuses a nonce across signings,
/// which leaks it too. The grid presign and the two-party session
/// already refused a zero master seed; premise check 2026-12-15
/// found every direct signer still accepted one.
fn require_nonce_seeds(seeds: &[[u8; 32]]) -> Result<(), TxError> {
    for (i, seed) in seeds.iter().enumerate() {
        if *seed == [0u8; 32] {
            return Err(TxError::SigningFailed(
                "nonce seeds must be nonzero secret randomness: a known seed makes the MuSig2 secret nonce computable and leaks the signer's secret key"
                    .into(),
            ));
        }
        if seeds[i + 1..].contains(seed) {
            return Err(TxError::SigningFailed(
                "nonce seeds must all differ: reusing a MuSig2 nonce across signings leaks the signer's secret key"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Estimated signed vsize of an unsigned transaction whose inputs
/// will carry `witness_bytes` of witness each (stack count and
/// item lengths included): stripped size at 4 weight units per
/// byte, plus the 2-byte segwit marker/flag, plus the witnesses.
/// Exact for the witness shapes Phase 1 signs (P2TR key-path
/// 66 bytes, P2WPKH at most 108); a lower bound for anything else.
fn estimated_signed_vsize(tx: &Transaction, witness_bytes: &[u64]) -> u64 {
    let stripped = tx.base_size() as u64;
    let weight = stripped * 4 + 2 + witness_bytes.iter().sum::<u64>();
    weight.div_ceil(4)
}

impl From<AdaptorError> for TxError {
    fn from(e: AdaptorError) -> Self {
        match e {
            AdaptorError::InvalidKeys(msg) => TxError::InvalidKeys(msg),
            AdaptorError::SigningFailed(msg) => TxError::SigningFailed(msg),
            AdaptorError::VerificationFailed(msg) => TxError::SigningFailed(msg),
        }
    }
}

/// BIP 340/341 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub(crate) fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// BIP 341 TapTweak for a key-path-only vault (no script tree):
/// `hash_TapTweak(internal_key_bytes)`.
pub fn tap_tweak(internal_xonly: &[u8; 32]) -> [u8; 32] {
    tagged_hash("TapTweak", internal_xonly)
}

/// Taproot output key computed manually: `internal + tweak*G`, via
/// secp256k1 0.31. Independent of the `bitcoin` crate — the tests
/// cross-check it against the crate's `TaprootSpendInfo` and the
/// BIP 341 wallet test vector.
pub fn taproot_output_key_manual(
    secp: &Secp256k1<secp256k1::All>,
    internal: &XOnlyPublicKey,
) -> Result<XOnlyPublicKey, TxError> {
    let tweak = tap_tweak(&internal.serialize());
    // secp256k1 0.31's Scalar (the `add_tweak` below takes it); the
    // `musig2` Scalar imported above is a different type.
    let scalar = secp256k1::Scalar::from_be_bytes(tweak)
        .map_err(|e| format!("tap tweak is not a valid scalar: {e}"))
        .map_err(TxError::InvalidKeys)?;
    let (tweaked, _parity) = internal
        .add_tweak(secp, &scalar)
        .map_err(|e| format!("taproot tweak failed: {e}"))
        .map_err(TxError::InvalidKeys)?;
    Ok(tweaked)
}

/// Convert our secp256k1 0.31 x-only key into the `bitcoin` crate's
/// untweaked key. The crates pin different secp256k1 versions (0.31
/// vs 0.29), so the conversion goes through the 32-byte x-only
/// serialization — an x-only key is just its 32-byte x coordinate
/// in both versions.
pub fn to_untweaked(key: &XOnlyPublicKey) -> Result<UntweakedPublicKey, TxError> {
    // secp256k1 0.29 (the `bitcoin` crate's version) parses x-only
    // keys with `from_slice`; 0.31 renamed it `from_byte_array`.
    UntweakedPublicKey::from_slice(&key.serialize())
        .map_err(|e| format!("untweaked key conversion failed: {e}"))
        .map_err(TxError::InvalidKeys)
}

/// Taproot output key via the `bitcoin` crate (key-path-only, no
/// script tree), returned as our secp256k1 0.31 x-only key.
pub fn taproot_output_key(internal: &XOnlyPublicKey) -> Result<XOnlyPublicKey, TxError> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let untweaked = to_untweaked(internal)?;
    let info = TaprootSpendInfo::new_key_spend(&secp, untweaked, None);
    let tweaked = info.output_key().to_x_only_public_key();
    XOnlyPublicKey::from_byte_array(tweaked.serialize())
        .map_err(|e| format!("tweaked key conversion failed: {e}"))
        .map_err(TxError::InvalidKeys)
}

/// The vault's Taproot internal key: the x-only form of the MuSig2
/// aggregate of the two parties' keys (order-independent, as in
/// `keys::aggregate_keys`). The parity byte of the compressed aggregate
/// is dropped — a Taproot internal key is x-only by definition.
pub fn aggregate_internal_key(
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
) -> Result<XOnlyPublicKey, TxError> {
    let agg = crate::keys::aggregate_keys(&[*user_pk, *hp_pk])
        .map_err(|e| TxError::InvalidKeys(e.to_string()))?;
    XOnlyPublicKey::from_byte_array(agg[1..].try_into().expect("33-byte key minus prefix"))
        .map_err(|e| TxError::InvalidKeys(format!("aggregate key is not x-only: {e}")))
}

/// Human-readable part for a Phase 1 network. Signet is the only
/// public network this prototype may address; regtest exists for
/// the local WP5 rehearsal. Mainnet and the testnets are refused
/// here, at the library boundary, not only in the example CLI:
/// the scriptPubKey is network-independent, so a `bc1p...` form of
/// a vault address is one hrp swap away, and handing an operator
/// a mainnet address for an unaudited 2-of-2 prototype invites
/// locking real BTC behind it (Phase 1: Signet only, no real
/// funds — PHASE1_PLAN.md section 2).
fn hrp_for(network: Network) -> Result<KnownHrp, TxError> {
    match network {
        Network::Signet => Ok(KnownHrp::Testnets),
        Network::Regtest => Ok(KnownHrp::Regtest),
        other => Err(TxError::InvalidTransaction(format!(
            "network {other:?} refused: Phase 1 addresses Signet \
             (regtest rehearsal only), never mainnet or testnet"
        ))),
    }
}

/// Bech32m P2TR funding address for a vault internal key.
/// `network` must be Signet (Phase 1) or regtest (local
/// rehearsal); every other network is refused (see `hrp_for`).
pub fn funding_address(internal: &XOnlyPublicKey, network: Network) -> Result<Address, TxError> {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let untweaked = to_untweaked(internal)?;
    Ok(Address::p2tr(&secp, untweaked, None, hrp_for(network)?))
}

/// P2TR scriptPubKey for a key-path-only output keyed to `internal`.
/// The witness program is network-independent; only the address hrp
/// changes between networks.
pub fn p2tr_script_pubkey(internal: &XOnlyPublicKey) -> Result<ScriptBuf, TxError> {
    Ok(funding_address(internal, Network::Signet)?.script_pubkey())
}

/// Parse the two party keys recorded in the terms. Terms are a
/// plain struct, so a hand-built or edited record can carry bytes
/// that are not curve points; every derivation from terms goes
/// through here and fails closed instead of hashing them onward.
fn terms_party_keys(terms: &VaultTerms) -> Result<(PublicKey, PublicKey), TxError> {
    // Terms are re-derived, never trusted: an edited collateral,
    // maturity, or vault id in a received record must fail here,
    // before any funding output or address is built from it.
    terms
        .validate()
        .map_err(|e| TxError::InvalidTransaction(format!("vault terms do not re-derive: {e}")))?;
    let user_pk = PublicKey::from_slice(&terms.user_pubkey)
        .map_err(|e| TxError::InvalidKeys(format!("terms user key is not a point: {e}")))?;
    let hp_pk = PublicKey::from_slice(&terms.hp_pubkey)
        .map_err(|e| TxError::InvalidKeys(format!("terms HP key is not a point: {e}")))?;
    if user_pk == hp_pk {
        return Err(TxError::InvalidKeys(
            "terms user and HP keys are the same key; the vault is a 2-of-2 of two parties".into(),
        ));
    }
    Ok((user_pk, hp_pk))
}

/// The vault's Taproot internal key derived from the terms alone:
/// the MuSig2 aggregate of the recorded user and HP keys. Funding
/// outputs and addresses are derived this way, never from a
/// caller-supplied internal key — a foreign or single-party key
/// handed in here would lock the collateral to someone else while
/// the amount still looked right (reproduced 2026-12-13).
pub fn vault_internal_key(terms: &VaultTerms) -> Result<XOnlyPublicKey, TxError> {
    let (user_pk, hp_pk) = terms_party_keys(terms)?;
    aggregate_internal_key(&user_pk, &hp_pk)
}

/// The one scriptPubKey this vault's funding outputs must pay,
/// derived from the terms alone.
pub fn vault_funding_script(terms: &VaultTerms) -> Result<ScriptBuf, TxError> {
    p2tr_script_pubkey(&vault_internal_key(terms)?)
}

/// The vault's funding address on `network`, derived from the
/// terms alone (see `vault_internal_key`).
pub fn vault_funding_address(terms: &VaultTerms, network: Network) -> Result<Address, TxError> {
    funding_address(&vault_internal_key(terms)?, network)
}

/// One side's funding output: `C` sats locked to the Taproot output
/// key of the vault's aggregate internal key, derived from the
/// terms alone. Spec section 3 has each side send exactly this
/// output, in its own transaction, to the same vault address — the
/// funded vault is two of these.
pub fn side_funding_txout(terms: &VaultTerms) -> Result<TxOut, TxError> {
    Ok(TxOut {
        value: Amount::from_sat(terms.collateral_sats),
        script_pubkey: vault_funding_script(terms)?,
    })
}

/// The joint funding output: the whole vault total (`2 * C` sats)
/// locked to the Taproot output key of the vault's aggregate
/// internal key, derived from the terms alone. This is NOT the
/// spec section 3 shape (two `C` outputs, see
/// `side_funding_txout`); it is kept for the single-input CET and
/// its pinned measurements.
pub fn funding_txout(terms: &VaultTerms) -> Result<TxOut, TxError> {
    Ok(TxOut {
        value: Amount::from_sat(terms.total_sats()),
        script_pubkey: vault_funding_script(terms)?,
    })
}

/// One wallet UTXO offered as a side's funding input: the outpoint
/// it spends and the output being spent (value + scriptPubKey). The
/// pair is what a BIP 174 PSBT carries as `witness_utxo`, so the
/// funding wallet can verify what it is signing without chain access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingInput {
    /// The UTXO being spent.
    pub outpoint: OutPoint,
    /// The spent output (value + scriptPubKey).
    pub txout: TxOut,
}

/// Bitcoin Core's default dust threshold for a change output, in
/// satoshis (relay policy at the 3 sat/vB dust relay fee, not a
/// consensus rule): P2WPKH 294, P2WSH/P2TR 330, P2PKH 546, P2SH 540.
/// `None` for a non-standard script — change must go to a standard
/// wallet output whose relayability this builder can judge.
fn dust_threshold_sats(script: &ScriptBuf) -> Option<u64> {
    if script.is_p2wpkh() {
        Some(294)
    } else if script.is_p2wsh() || script.is_p2tr() {
        Some(330)
    } else if script.is_p2pkh() {
        Some(546)
    } else if script.is_p2sh() {
        Some(540)
    } else {
        None
    }
}

/// One side's funding arithmetic: the side must cover its own
/// collateral `C` plus its own explicit fee, and whatever is left
/// is its change. Dust change is refused rather than built: a
/// change output below the relay dust threshold makes the whole
/// funding transaction non-relayable, and folding it into the fee
/// silently would change the fee the side stated; the caller
/// adjusts the input selection or the fee instead. An input at the
/// vault script is refused: that output is locked to the 2-of-2
/// aggregate key, so counting it as one side's wallet coin would
/// fund the vault with collateral already locked in a vault.
fn funding_change_sats(
    side: VaultSide,
    inputs: &[FundingInput],
    terms: &VaultTerms,
    fee_sats: u64,
    change_script: &ScriptBuf,
    funding_script: &ScriptBuf,
) -> Result<u64, TxError> {
    let label = side.label();
    if inputs.is_empty() {
        return Err(TxError::InvalidTransaction(format!(
            "{label} side offers no funding inputs"
        )));
    }
    let mut total: u64 = 0;
    for input in inputs {
        if !input.txout.script_pubkey.is_witness_program() {
            return Err(TxError::InvalidTransaction(format!(
                "{label} input {} is not a SegWit output; the funding \
                 PSBT carries witness UTXOs only",
                input.outpoint
            )));
        }
        if input.txout.script_pubkey == *funding_script {
            return Err(TxError::InvalidTransaction(format!(
                "{label} input {} already pays the vault funding \
                 script; locked 2-of-2 collateral is not a wallet coin",
                input.outpoint
            )));
        }
        if input.txout.value.to_sat() == 0 {
            return Err(TxError::InvalidTransaction(format!(
                "{label} input {} is worth 0 sats",
                input.outpoint
            )));
        }
        total = total
            .checked_add(input.txout.value.to_sat())
            .ok_or_else(|| TxError::InvalidTransaction(format!("{label} inputs overflow")))?;
    }
    let needed = terms
        .collateral_sats
        .checked_add(fee_sats)
        .ok_or_else(|| TxError::InvalidTransaction(format!("{label} collateral + fee overflow")))?;
    if total < needed {
        return Err(TxError::InvalidTransaction(format!(
            "{label} inputs total {total} sats, below its collateral \
             {} + fee {fee_sats} = {needed}",
            terms.collateral_sats
        )));
    }
    let change = total - needed;
    if change > 0 {
        if change_script == funding_script {
            return Err(TxError::InvalidTransaction(format!(
                "{label} change script is the vault funding script; \
                 change would lock into the vault key as a second, \
                 unaccounted output"
            )));
        }
        match dust_threshold_sats(change_script) {
            None => {
                return Err(TxError::InvalidTransaction(format!(
                    "{label} change script is not a standard wallet output"
                )))
            }
            Some(dust) if change < dust => {
                return Err(TxError::InvalidTransaction(format!(
                    "{label} change {change} sats is below the {dust}-sat \
                     dust threshold for its script; adjust the inputs \
                     or the fee"
                )))
            }
            _ => {}
        }
    }
    Ok(change)
}

/// Build one side's unsigned funding transaction as a BIP 174 PSBT
/// (spec section 3, PHASE1_PLAN.md WP5): that side's inputs, output
/// 0 exactly `C` sats to the vault script derived from the terms
/// alone, then the side's change output when it has change.
///
/// Premise check 2026-12-13: the runbook says to construct both
/// funding transactions, co-sign the whole exit set against their
/// outpoints, and only then broadcast — but no code built or
/// checked a funding transaction, so the wallet was free to rebuild
/// it (different inputs, change, or fee) after co-signing. Any such
/// rebuild changes the txid, and the pre-signed CET grid, joint
/// refund, and partial refunds all spend the old outpoint: the
/// broadcast funding output would have no unilateral exit at all.
/// This builder fixes the shape before co-signing — output 0 is the
/// funding outpoint every exit spends, inputs carry final sequence
/// (no RBF: a replacement would invalidate the exit set the same
/// way), the fee is the side's explicit stated choice (never zero:
/// a zero-fee funding transaction would not relay), and each input
/// carries its `witness_utxo` for the wallet. It signs and
/// broadcasts nothing; `verify_side_funding_psbt` gates the copy
/// handed to the counterparty and `verify_final_side_funding_tx`
/// gates the finalized transaction before broadcast.
pub fn side_funding_psbt(
    terms: &VaultTerms,
    side: VaultSide,
    inputs: &[FundingInput],
    change_script: &ScriptBuf,
    fee_sats: u64,
) -> Result<Psbt, TxError> {
    // Terms are re-derived (inside `side_funding_txout`), never
    // trusted: an edited collateral must fail before any funding
    // output is built from it.
    let funding = side_funding_txout(terms)?;
    if terms.collateral_sats == 0 {
        return Err(TxError::InvalidTransaction(
            "collateral is 0 sats; mint too small to fund".to_string(),
        ));
    }
    // The same UTXO offered twice would be counted twice toward
    // the collateral and produce a transaction that spends it
    // twice — invalid on chain, while the side looks funded.
    let mut seen: Vec<OutPoint> = Vec::new();
    for input in inputs {
        if seen.contains(&input.outpoint) {
            return Err(TxError::InvalidTransaction(format!(
                "{} funding input {} is offered more than once",
                side.label(),
                input.outpoint
            )));
        }
        seen.push(input.outpoint);
    }
    let change = funding_change_sats(
        side,
        inputs,
        terms,
        fee_sats,
        change_script,
        &funding.script_pubkey,
    )?;
    let mut output = vec![funding];
    if change > 0 {
        output.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: change_script.clone(),
        });
    }
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|input| TxIn {
                previous_output: input.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Default::default(),
            })
            .collect(),
        output,
    };
    // The explicit fee must relay the transaction as signed, not
    // merely be nonzero: a side funding from many small faucet
    // UTXOs at a fee picked for one input builds a transaction
    // under the minimum relay rate, with no RBF sequence to bump
    // it (Sequence::MAX above) and the exit set already co-signed
    // against its txid. Witness estimates: P2WPKH at most 108
    // bytes (72-byte signature item + 33-byte pubkey item + stack
    // count), P2TR key-path 66; any other witness program counts
    // only its stack-count byte here (a lower bound — the final
    // gate refuses those inputs as unsupported anyway).
    let witness_bytes: Vec<u64> = inputs
        .iter()
        .map(|input| {
            if input.txout.script_pubkey.is_p2wpkh() {
                108
            } else if input.txout.script_pubkey.is_p2tr() {
                66
            } else {
                1
            }
        })
        .collect();
    require_min_relay_fee(
        &format!("{} funding transaction", side.label()),
        fee_sats,
        estimated_signed_vsize(&tx, &witness_bytes),
    )?;
    let mut psbt = Psbt::from_unsigned_tx(tx)
        .map_err(|e| TxError::InvalidTransaction(format!("funding PSBT failed: {e}")))?;
    for (psbt_input, input) in psbt.inputs.iter_mut().zip(inputs.iter()) {
        psbt_input.witness_utxo = Some(input.txout.clone());
    }
    // Conservation, checked the way a signer checks it: the PSBT's
    // own fee (inputs minus outputs, from the witness UTXOs) must
    // equal the stated fee exactly.
    let fee = psbt
        .fee()
        .map_err(|e| TxError::InvalidTransaction(format!("funding PSBT fee failed: {e}")))?
        .to_sat();
    if fee != fee_sats {
        return Err(TxError::InvalidTransaction(format!(
            "funding PSBT fee {fee} != stated fee {fee_sats}"
        )));
    }
    Ok(psbt)
}

/// The counterparty's gate for one side's funding PSBT, mirroring
/// `verify_presigned_cets` for the CET set: each side builds its
/// own funding transaction and hands the other the PSBT (its txid
/// and output 0 are what the exit set is co-signed against), and
/// until now nothing checked that handed-over copy — a redirected
/// change output, a one-satoshi shave folded into the fee, an
/// extra output, an RBF-signalling sequence, or a `SIGHASH_SINGLE`
/// type asking the wallet to sign something weaker than the whole
/// transaction would all pass unchallenged, and any of them moves
/// the txid off the outpoint the exits spend.
///
/// With no secrets, the expected PSBT is re-derived from the agreed
/// terms, side, inputs, change script, and fee (the same builder
/// the sender used, so every builder refusal applies here too) and
/// the received PSBT must equal it exactly: same unsigned
/// transaction, each input map carrying only the agreed
/// `witness_utxo`, output maps empty, no global fields beyond the
/// unsigned transaction. A field this gate does not understand
/// (partial signature, sighash type, redeem/witness script,
/// derivation path, proprietary or unknown key-value) is refused
/// rather than ignored, so this is a pre-signing gate: verify the
/// unsigned PSBT, then the owning wallet signs its own copy.
///
/// Honest limit: the agreed inputs are public claims. The gate
/// proves the PSBT spends exactly the UTXOs, amounts, and scripts
/// the caller supplied — it cannot prove those UTXOs exist or are
/// unspent. The counterparty must take the funding side's inputs
/// from the chain view, never copy them out of the received PSBT,
/// or the check is vacuous for amounts. The transaction itself is
/// side-agnostic (both sides lock the same `C` to the same
/// script); which side funded is bound by the agreed inputs, and
/// the ledger refuses one txid booked as both sides.
pub fn verify_side_funding_psbt(
    psbt: &Psbt,
    terms: &VaultTerms,
    side: VaultSide,
    inputs: &[FundingInput],
    change_script: &ScriptBuf,
    fee_sats: u64,
) -> Result<(), TxError> {
    let expected = side_funding_psbt(terms, side, inputs, change_script, fee_sats)?;
    if psbt.version != expected.version
        || !psbt.xpub.is_empty()
        || !psbt.proprietary.is_empty()
        || !psbt.unknown.is_empty()
    {
        return Err(TxError::InvalidTransaction(
            "funding PSBT carries global fields beyond the unsigned \
             transaction (version, xpubs, proprietary or unknown \
             key-values)"
                .to_string(),
        ));
    }
    if psbt.unsigned_tx != expected.unsigned_tx {
        return Err(TxError::InvalidTransaction(
            "funding PSBT unsigned transaction is not the agreed \
             funding transaction (inputs, sequences, funding output, \
             change, or fee differ)"
                .to_string(),
        ));
    }
    if psbt.inputs.len() != expected.inputs.len() {
        return Err(TxError::InvalidTransaction(format!(
            "funding PSBT carries {} input maps for {} agreed inputs",
            psbt.inputs.len(),
            expected.inputs.len()
        )));
    }
    for (index, (received, agreed)) in psbt.inputs.iter().zip(expected.inputs.iter()).enumerate() {
        if received.witness_utxo != agreed.witness_utxo {
            return Err(TxError::InvalidTransaction(format!(
                "funding PSBT input {index} witness UTXO is not the \
                 agreed spent output"
            )));
        }
        if received != agreed {
            return Err(TxError::InvalidTransaction(format!(
                "funding PSBT input {index} carries fields beyond \
                 its witness UTXO (partial signature, sighash type, \
                 scripts, derivations, or unknown key-values); \
                 verify the unsigned PSBT before any wallet signs"
            )));
        }
    }
    if psbt.outputs.len() != expected.outputs.len()
        || psbt
            .outputs
            .iter()
            .any(|output| *output != Default::default())
    {
        return Err(TxError::InvalidTransaction(
            "funding PSBT output maps are not empty (scripts, \
             derivations, or unknown key-values the parties never \
             agreed)"
                .to_string(),
        ));
    }
    Ok(())
}

/// The pre-broadcast gate for one side's finalized funding
/// transaction, closing the flow `side_funding_psbt` opens: the
/// transaction that actually gets broadcast comes back from the
/// wallet's signing/finalizing step, and until now nothing checked
/// that return path. A redirected change output, a satoshi shaved
/// into the fee, an RBF sequence, or a signature made over a
/// different transaction would either fund an outpoint no
/// pre-signed exit spends (the txid excludes witnesses, so any
/// change to inputs/outputs/sequences breaks it) or fail only at
/// broadcast, after both parties believe funding is done.
///
/// With no secrets, the agreed unsigned transaction is re-derived
/// through `side_funding_psbt` (every builder refusal applies) and
/// the received transaction, witnesses stripped, must equal it
/// exactly. Every input must then carry a witness that actually
/// spends its agreed UTXO under a full-commitment sighash: P2WPKH
/// inputs (the WP1 wallets' `tb1q...` shape) need exactly
/// `[DER signature || 0x01, compressed pubkey]`, the pubkey hashing
/// to the spent program, the signature low-S and verifying over
/// the BIP 143 sighash; P2TR inputs need exactly one 64-byte
/// `SIGHASH_DEFAULT` signature verifying over the BIP 341 sighash
/// under the spent output key. A weaker sighash byte is refused by
/// name even when the signature verifies, because it does not
/// commit to the whole funding transaction. Any other witness
/// program (P2WSH, future versions) is refused as unsupported
/// rather than waved through unverified. On success it returns
/// the funding outpoint (this txid, vout 0) — the exact outpoint
/// the CET grid and refunds must be co-signed against, and the one
/// the ledger's funding evidence must later report.
///
/// Honest limit, same as `verify_side_funding_psbt`: this proves
/// the final transaction spends exactly the agreed UTXOs into the
/// agreed outputs with valid signatures; it cannot prove the UTXOs
/// exist or are unspent. Broadcasts nothing.
pub fn verify_final_side_funding_tx(
    tx: &Transaction,
    terms: &VaultTerms,
    side: VaultSide,
    inputs: &[FundingInput],
    change_script: &ScriptBuf,
    fee_sats: u64,
) -> Result<OutPoint, TxError> {
    let expected = side_funding_psbt(terms, side, inputs, change_script, fee_sats)?.unsigned_tx;
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness = Default::default();
    }
    if stripped != expected {
        return Err(TxError::InvalidTransaction(
            "final funding transaction is not the agreed funding \
             transaction (inputs, sequences, funding output, change, \
             or fee differ); its txid is not the outpoint the CET set \
             and refunds were pre-signed against"
                .to_string(),
        ));
    }
    let prevouts: Vec<TxOut> = inputs.iter().map(|input| input.txout.clone()).collect();
    let secp = Secp256k1::new();
    let mut cache = SighashCache::new(tx);
    for (index, prevout) in prevouts.iter().enumerate() {
        let witness = &tx.input[index].witness;
        let script = &prevout.script_pubkey;
        if script.is_p2wpkh() {
            if witness.len() != 2 {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} is P2WPKH but its \
                     witness is not exactly [signature, pubkey]"
                )));
            }
            let (sig_item, pubkey_item) = (&witness[0], &witness[1]);
            if sig_item.last() != Some(&0x01) {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} signature does not \
                     carry SIGHASH_ALL (0x01); a weaker sighash does \
                     not commit to the whole funding transaction"
                )));
            }
            let pubkey = PublicKey::from_slice(pubkey_item).map_err(|e| {
                TxError::InvalidTransaction(format!(
                    "final funding input {index} witness pubkey is not \
                     a compressed public key: {e}"
                ))
            })?;
            if pubkey.serialize().as_slice() != pubkey_item {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} witness pubkey is not \
                     in compressed form"
                )));
            }
            let program = &script.as_bytes()[2..22];
            if hash160::Hash::hash(pubkey_item).to_byte_array().as_slice() != program {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} witness pubkey does \
                     not hash to the spent P2WPKH program"
                )));
            }
            let sig = secp256k1::ecdsa::Signature::from_der(&sig_item[..sig_item.len() - 1])
                .map_err(|e| {
                    TxError::InvalidTransaction(format!(
                        "final funding input {index} signature is not \
                         DER: {e}"
                    ))
                })?;
            let mut normalized = sig;
            normalized.normalize_s();
            if normalized != sig {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} signature is not \
                     low-S (non-standard, would not relay)"
                )));
            }
            let sighash = cache
                .p2wpkh_signature_hash(index, script, prevout.value, EcdsaSighashType::All)
                .map_err(|e| {
                    TxError::InvalidTransaction(format!(
                        "final funding input {index} BIP 143 sighash \
                         failed: {e}"
                    ))
                })?;
            secp.verify_ecdsa(
                secp256k1::Message::from_digest(*sighash.as_ref()),
                &sig,
                &pubkey,
            )
            .map_err(|e| {
                TxError::SigningFailed(format!(
                    "final funding input {index} signature does not \
                     verify over the agreed transaction: {e}"
                ))
            })?;
        } else if script.is_p2tr() {
            if witness.len() != 1 || witness[0].len() != 64 {
                return Err(TxError::InvalidTransaction(format!(
                    "final funding input {index} is P2TR but its \
                     witness is not exactly one 64-byte \
                     SIGHASH_DEFAULT signature"
                )));
            }
            let output_key = XOnlyPublicKey::from_byte_array(
                script.as_bytes()[2..34]
                    .try_into()
                    .expect("P2TR program is 32 bytes"),
            )
            .map_err(|e| {
                TxError::InvalidTransaction(format!(
                    "final funding input {index} P2TR program is not \
                     an x-only key: {e}"
                ))
            })?;
            let sighash = cache
                .taproot_key_spend_signature_hash(
                    index,
                    &Prevouts::All(&prevouts),
                    TapSighashType::Default,
                )
                .map_err(|e| {
                    TxError::InvalidTransaction(format!(
                        "final funding input {index} BIP 341 sighash \
                         failed: {e}"
                    ))
                })?;
            let sig_bytes: [u8; 64] = witness[0][..]
                .try_into()
                .expect("witness item length checked above");
            secp.verify_schnorr(
                &secp256k1::schnorr::Signature::from_byte_array(sig_bytes),
                sighash.as_ref(),
                &output_key,
            )
            .map_err(|e| {
                TxError::SigningFailed(format!(
                    "final funding input {index} signature does not \
                     verify over the agreed transaction: {e}"
                ))
            })?;
        } else {
            return Err(TxError::InvalidTransaction(format!(
                "final funding input {index} spends a witness program \
                 this gate cannot verify (only P2WPKH and P2TR key-path \
                 are supported); refusing to wave it through"
            )));
        }
    }
    Ok(OutPoint::new(tx.compute_txid(), 0))
}

/// One side's agreed funding plan: the wallet inputs it spends,
/// where its change goes, and its explicit fee. The pair gates
/// below take one plan per side so the two funding transactions
/// are checked against each other, not only in isolation.
#[derive(Debug, Clone, Copy)]
pub struct SideFundingPlan<'a> {
    pub inputs: &'a [FundingInput],
    pub change_script: &'a ScriptBuf,
    pub fee_sats: u64,
}

/// The two sides must spend disjoint wallet UTXOs. Each funding
/// transaction verifies in isolation even when both spend the
/// same UTXO — different change or fee gives different txids, so
/// the CET builder's same-outpoint guard never fires — yet only
/// one of the two can ever confirm. Co-signing the exit set
/// against both outpoints would strand whichever side does fund
/// until the refund locktime (maturity + 7 days), with the vault
/// never activating. A shared input is refused before any
/// co-signing or broadcast, whichever pair gate runs first.
fn ensure_disjoint_funding_inputs(
    user: &SideFundingPlan<'_>,
    hp: &SideFundingPlan<'_>,
) -> Result<(), TxError> {
    for input in user.inputs {
        if hp
            .inputs
            .iter()
            .any(|other| other.outpoint == input.outpoint)
        {
            return Err(TxError::InvalidTransaction(format!(
                "user and HP funding both spend wallet UTXO {}; \
                 only one funding transaction could ever confirm, \
                 so the exit set must not be co-signed against both",
                input.outpoint
            )));
        }
    }
    Ok(())
}

/// The pair gate for the two unsigned funding PSBTs, run before
/// co-signing: each PSBT passes `verify_side_funding_psbt`
/// against its own side's plan, the plans spend disjoint wallet
/// UTXOs, and the two funding outpoints differ. Returns the
/// (user, HP) funding outpoints the exit set is co-signed
/// against.
pub fn verify_funding_psbt_pair(
    user_psbt: &Psbt,
    hp_psbt: &Psbt,
    terms: &VaultTerms,
    user: &SideFundingPlan<'_>,
    hp: &SideFundingPlan<'_>,
) -> Result<(OutPoint, OutPoint), TxError> {
    ensure_disjoint_funding_inputs(user, hp)?;
    verify_side_funding_psbt(
        user_psbt,
        terms,
        VaultSide::User,
        user.inputs,
        user.change_script,
        user.fee_sats,
    )?;
    verify_side_funding_psbt(
        hp_psbt,
        terms,
        VaultSide::Hp,
        hp.inputs,
        hp.change_script,
        hp.fee_sats,
    )?;
    let outpoints = (
        OutPoint::new(user_psbt.unsigned_tx.compute_txid(), 0),
        OutPoint::new(hp_psbt.unsigned_tx.compute_txid(), 0),
    );
    if outpoints.0 == outpoints.1 {
        return Err(TxError::InvalidTransaction(
            "user and HP funding are the same outpoint; each side \
             funds its own UTXO"
                .to_string(),
        ));
    }
    Ok(outpoints)
}

/// The pair gate for the two finalized funding transactions, run
/// before broadcast: disjoint wallet inputs (checked again here,
/// since this gate is the last one before the transactions leave
/// the machine), each transaction passes
/// `verify_final_side_funding_tx` against its own side's plan,
/// and the funding outpoints differ. Returns the (user, HP)
/// funding outpoints the ledger evidence must later report.
pub fn verify_final_funding_tx_pair(
    user_tx: &Transaction,
    hp_tx: &Transaction,
    terms: &VaultTerms,
    user: &SideFundingPlan<'_>,
    hp: &SideFundingPlan<'_>,
) -> Result<(OutPoint, OutPoint), TxError> {
    ensure_disjoint_funding_inputs(user, hp)?;
    let user_outpoint = verify_final_side_funding_tx(
        user_tx,
        terms,
        VaultSide::User,
        user.inputs,
        user.change_script,
        user.fee_sats,
    )?;
    let hp_outpoint = verify_final_side_funding_tx(
        hp_tx,
        terms,
        VaultSide::Hp,
        hp.inputs,
        hp.change_script,
        hp.fee_sats,
    )?;
    if user_outpoint == hp_outpoint {
        return Err(TxError::InvalidTransaction(
            "user and HP funding are the same outpoint; each side \
             funds its own UTXO"
                .to_string(),
        ));
    }
    Ok((user_outpoint, hp_outpoint))
}

/// P2TR scriptPubKey paying one party's share to that party alone:
/// a key-path-only output tweaked from the party's own compressed
/// pubkey. The party spends it with its own key; the vault does not
/// need to know how.
pub fn payout_script_pubkey(party_pubkey: &[u8; 33]) -> Result<ScriptBuf, TxError> {
    // Parse the compressed key whole before dropping its prefix
    // (premise check 2026-12-15): judging only the x-coordinate
    // built a payout script for a 0x04-prefixed non-key, which
    // the Python `payout_address` refuses — the two derivations
    // are cross-pinned, so they must refuse the same inputs.
    let parsed = PublicKey::from_slice(party_pubkey)
        .map_err(|e| TxError::InvalidKeys(format!("party key is not a compressed point: {e}")))?;
    let xonly: [u8; 32] = parsed.serialize()[1..]
        .try_into()
        .expect("33-byte key minus prefix");
    let internal = XOnlyPublicKey::from_byte_array(xonly)
        .map_err(|e| TxError::InvalidKeys(format!("party key is not x-only: {e}")))?;
    p2tr_script_pubkey(&internal)
}

/// The funding script for the two payout party keys: the P2TR
/// script of their MuSig2 aggregate. CET/refund builders check
/// every prevout against this, not merely against each other —
/// two prevouts at one foreign script are mutually consistent
/// and still not this vault (reproduced 2026-12-13).
fn expected_funding_script_for(
    user_pubkey: &[u8; 33],
    hp_pubkey: &[u8; 33],
) -> Result<ScriptBuf, TxError> {
    let user_pk = PublicKey::from_slice(user_pubkey)
        .map_err(|e| TxError::InvalidKeys(format!("user key is not a point: {e}")))?;
    let hp_pk = PublicKey::from_slice(hp_pubkey)
        .map_err(|e| TxError::InvalidKeys(format!("HP key is not a point: {e}")))?;
    if user_pk == hp_pk {
        return Err(TxError::InvalidKeys(
            "user and HP keys are the same key; the vault is a 2-of-2 of two parties".into(),
        ));
    }
    p2tr_script_pubkey(&aggregate_internal_key(&user_pk, &hp_pk)?)
}

/// Build one CET: spends the funding output and pays the settlement
/// split under the fee waterfall (see the module docs): fee from the
/// HP share first, a dust HP remainder omitted and folded into the
/// fee, any remaining fee from the user's share. With `fee_sats = 0`
/// the outputs reproduce the §8 rows exactly.
///
/// The transaction is version 2, locktime 0, one input with final
/// sequence (no relative locktime, no RBF signalling). It is unsigned:
/// the witness is filled in by adapting the pre-signed adaptor
/// signature once the oracle attests (see `sign_cet_tx_adaptor`).
pub fn cet_tx(
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    payout: &CetPayout,
    user_pubkey: &[u8; 33],
    hp_pubkey: &[u8; 33],
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    if funding_txout.script_pubkey != expected_funding_script_for(user_pubkey, hp_pubkey)? {
        return Err(TxError::InvalidTransaction(
            "funding output does not pay the vault aggregate address for these party keys".into(),
        ));
    }
    let input_value = funding_txout.value.to_sat();
    if payout.user_sats + payout.hp_sats != input_value {
        return Err(TxError::InvalidTransaction(format!(
            "CET payout {} + {} != funding value {input_value}",
            payout.user_sats, payout.hp_sats
        )));
    }
    Ok(Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: funding_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Default::default(),
        }],
        output: cet_outputs(payout, user_pubkey, hp_pubkey, fee_sats)?,
    })
}

/// The fee a CET actually carries for a requested `fee_sats` under
/// the waterfall: the request, plus a dust HP remainder folded in
/// when the HP output is omitted. Idempotent — feeding the effective
/// fee back as the request rebuilds the same outputs, which is what
/// `complete_presigned_cet` relies on.
pub fn cet_fee_sats(payout: &CetPayout, fee_sats: u64) -> u64 {
    let hp_after = payout.hp_sats.saturating_sub(fee_sats);
    if hp_after <= P2TR_DUST_SATS {
        fee_sats.saturating_add(hp_after)
    } else {
        fee_sats
    }
}

fn cet_outputs(
    payout: &CetPayout,
    user_pubkey: &[u8; 33],
    hp_pubkey: &[u8; 33],
    fee_sats: u64,
) -> Result<Vec<TxOut>, TxError> {
    // Waterfall (module docs): HP share first; a dust HP remainder
    // is omitted and folded into the fee; the rest of the fee comes
    // out of the user's share. The user output must stay above dust
    // or the CET cannot relay at all.
    let from_hp = fee_sats.min(payout.hp_sats);
    let mut hp_after = payout.hp_sats - from_hp;
    // Only fee beyond the whole HP share touches the user; a folded
    // dust remainder is HP money becoming fee, not a user charge.
    let from_user = fee_sats.saturating_sub(payout.hp_sats);
    if hp_after <= P2TR_DUST_SATS {
        hp_after = 0;
    }
    if from_user >= payout.user_sats || payout.user_sats - from_user <= P2TR_DUST_SATS {
        return Err(TxError::InvalidTransaction(format!(
            "fee {fee_sats} leaves the user output at or below the P2TR dust limit {P2TR_DUST_SATS}"
        )));
    }
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(payout.user_sats - from_user),
        script_pubkey: payout_script_pubkey(user_pubkey)?,
    }];
    if hp_after > 0 {
        outputs.push(TxOut {
            value: Amount::from_sat(hp_after),
            script_pubkey: payout_script_pubkey(hp_pubkey)?,
        });
    }
    Ok(outputs)
}

/// Build one CET spending BOTH funding outputs (spec sections 3
/// and 4.2): the user's `C` UTXO and the HP's `C` UTXO, both at the
/// vault address, paying the same settlement split as `cet_tx`.
///
/// Guards, all fail-closed: the two outpoints must differ (one UTXO
/// cannot fund both sides), both prevouts must pay the vault
/// aggregate script derived from the two party keys (not merely
/// the same script as each other — a CET signed by the vault
/// aggregate key cannot spend anything else), each prevout must be
/// exactly half the payout total (each side locked `C`, so neither
/// side can be under- or over-funded against the split), and the
/// payout must conserve. Input order is [user funding, HP funding]
/// and is part of the sighash, so it must match the order the
/// adaptor signatures were made for.
#[allow(clippy::too_many_arguments)]
pub fn cet_tx_two_inputs(
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    payout: &CetPayout,
    user_pubkey: &[u8; 33],
    hp_pubkey: &[u8; 33],
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    if user_funding_outpoint == hp_funding_outpoint {
        return Err(TxError::InvalidTransaction(
            "user and HP funding are the same outpoint; each side funds its own UTXO".into(),
        ));
    }
    let expected_script = expected_funding_script_for(user_pubkey, hp_pubkey)?;
    if funding_txouts
        .iter()
        .any(|o| o.script_pubkey != expected_script)
    {
        return Err(TxError::InvalidTransaction(
            "funding outputs do not pay the vault aggregate address for these party keys".into(),
        ));
    }
    let total = payout.user_sats + payout.hp_sats;
    for (side, txout) in ["user", "HP"].iter().zip(funding_txouts.iter()) {
        if txout.value.to_sat() * 2 != total {
            return Err(TxError::InvalidTransaction(format!(
                "{side} funding {} sats is not half the CET total {total}; each side locks C",
                txout.value.to_sat()
            )));
        }
    }
    Ok(Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: [user_funding_outpoint, hp_funding_outpoint]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Default::default(),
            })
            .collect(),
        output: cet_outputs(payout, user_pubkey, hp_pubkey, fee_sats)?,
    })
}

/// The BIP-341 Taproot sighash of a CET spending the funding output:
/// key-path spend, `SIGHASH_DEFAULT`, input 0. This is the message
/// the adaptor signatures sign — the CET can only be spent once the
/// oracle attests the price its payouts encode.
pub fn cet_sighash(tx: &Transaction, funding_txout: &TxOut) -> Result<[u8; 32], TxError> {
    cet_sighash_input(tx, &[funding_txout], 0)
}

/// The BIP-341 Taproot sighash for one input of a CET, given every
/// prevout the CET spends (BIP 341 commits to all of them, plus the
/// input index — so the two inputs of a two-input CET have
/// different sighashes and need different signatures).
pub fn cet_sighash_input(
    tx: &Transaction,
    funding_txouts: &[&TxOut],
    input_index: usize,
) -> Result<[u8; 32], TxError> {
    if funding_txouts.len() != tx.input.len() {
        return Err(TxError::InvalidTransaction(format!(
            "sighash needs {} prevouts, got {}",
            tx.input.len(),
            funding_txouts.len()
        )));
    }
    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_key_spend_signature_hash(
            input_index,
            &Prevouts::All(funding_txouts),
            TapSighashType::Default,
        )
        .map_err(|e| TxError::InvalidTransaction(format!("sighash failed: {e}")))?;
    Ok(*sighash.as_byte_array())
}

/// The tweaked MuSig2 aggregate key: the key that spends the funding
/// output (the Taproot output key), as a 33-byte compressed pubkey.
/// Built from the same sorted keys as `keys::aggregate_keys`, with
/// the key-path-only Taproot tweak applied through `musig2` — the
/// tweak accumulator and parity are carried by the context, so the
/// signers' plain secrets sign under this key (see
/// `sign_cet_tx_adaptor`).
pub fn tweaked_aggregate_pubkey(
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
) -> Result<[u8; 33], TxError> {
    let ctx = tweaked_key_agg_context(user_pk, hp_pk)?;
    let agg: PublicKey = ctx.aggregated_pubkey();
    Ok(agg.serialize())
}

/// The `KeyAggContext` the CET adaptor signatures are made under:
/// the two parties' keys, sorted as in `keys::aggregate_keys`, with
/// the key-path-only (empty-merkle-root) Taproot tweak applied.
fn tweaked_key_agg_context(
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
) -> Result<KeyAggContext, TxError> {
    // Same shared-x refusal as `keys::aggregate_keys`: this context
    // is built directly, so without it a duplicate or negation
    // pair handed to `tweaked_aggregate_pubkey` aggregated into a
    // 1-of-1 spending key for the funding output (premise check
    // 2026-12-15).
    crate::keys::check_no_shared_x(&[*user_pk, *hp_pk])
        .map_err(|e| TxError::InvalidKeys(e.to_string()))?;
    let mut sorted = [*user_pk, *hp_pk];
    sorted.sort_by_key(|k| k.serialize());
    let ctx = KeyAggContext::new(sorted)
        .map_err(|e| TxError::InvalidKeys(format!("key aggregation failed: {e:?}")))?;
    ctx.with_unspendable_taproot_tweak()
        .map_err(|e| TxError::InvalidKeys(format!("taproot tweak failed: {e:?}")))
}

/// Adaptor-sign a CET transaction with both vault parties.
///
/// Builds the CET (see `cet_tx`), computes its real BIP-341 sighash,
/// and adaptor-signs that sighash under the Taproot-tweaked aggregate
/// key, encrypted under `adaptor_point` — the outcome point
/// `T(m) = R + e(m)*P` for this CET's price step (see
/// `crate::oracle`). Returns the unsigned CET and the aggregate
/// adaptor signature: adapting it with the oracle's attestation
/// scalar for that outcome yields a valid Schnorr signature over the
/// sighash under the tweaked aggregate key — a valid key-path witness
/// for the CET. No oracle secret reaches the signers.
///
/// The effective fee (the request plus any dust HP remainder the
/// waterfall folds in) must clear the minimum relay fee for the
/// signed size, as in `sign_cet_tx_adaptor_two_inputs`. Premise
/// check 2026-12-15: the two-input signer gained that gate on
/// 2026-12-14, but this signer still signed a 0-sat CET for the
/// 154 vB signed shape — a signed exit no default-policy node
/// relays is a dead exit, whichever input shape carries it. The
/// unsigned `cet_tx` builder stays fee-agnostic so the section 8
/// rows and sighash vectors remain reproducible.
#[allow(clippy::too_many_arguments)]
pub fn sign_cet_tx_adaptor(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    adaptor_point: &[u8; 33],
    terms: &VaultTerms,
    payout: &CetPayout,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    fee_sats: u64,
    user_nonce_seed: [u8; 32],
    hp_nonce_seed: [u8; 32],
) -> Result<(Transaction, AdaptorSignature), TxError> {
    require_nonce_seeds(&[user_nonce_seed, hp_nonce_seed])?;
    check_signers(terms, user_sk, hp_sk, &[funding_txout])?;
    check_grid_payout(terms, payout)?;
    let tx = cet_tx(
        funding_outpoint,
        funding_txout,
        payout,
        &terms.user_pubkey,
        &terms.hp_pubkey,
        fee_sats,
    )?;
    require_min_relay_fee(
        "CET",
        cet_fee_sats(payout, fee_sats),
        estimated_signed_vsize(&tx, &[66]),
    )?;
    let sighash = cet_sighash(&tx, funding_txout)?;
    let sig = sign_sighash_adaptor(
        user_sk,
        hp_sk,
        adaptor_point,
        sighash,
        user_nonce_seed,
        hp_nonce_seed,
    )?;
    Ok((tx, sig))
}

/// Adaptor-sign the two-input CET (spec sections 3 and 4.2) with
/// both vault parties: one adaptor signature per input, both
/// encrypted under the same outcome adaptor point, so the single
/// attestation scalar adapts both into the two key-path witnesses.
///
/// Nonce seeds: FOUR distinct seeds, one per signer per input.
/// Reusing a MuSig2 secret nonce across two different messages
/// leaks the signer's secret key, and the two input sighashes are
/// different messages — so identical seeds anywhere in the four are
/// rejected, not merely discouraged. Production seeds must be fresh
/// OS randomness per signing session (see `crate::adaptor`).
///
/// The effective fee (the request plus any dust HP remainder the
/// waterfall folds in) must clear the minimum relay fee for the
/// signed size, as in `complete_presigned_cet`. Premise check
/// 2026-12-14: the grid presign and completion gates enforced
/// this, but this signer — the path the WP5 builder
/// (`regtest_cet cet`) broadcasts from directly, with no
/// completion step behind it — signed a 0-sat and a 1-sat CET
/// for the 212 vB two-input shape, while the refund builders
/// refused the same fees. A signed exit no default-policy node
/// relays is a dead exit; refuse it at signing, not at broadcast.
/// The unsigned `cet_tx_two_inputs` builder stays fee-agnostic so
/// the section 8 rows and sighash vectors remain reproducible.
#[allow(clippy::too_many_arguments)]
pub fn sign_cet_tx_adaptor_two_inputs(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    adaptor_point: &[u8; 33],
    terms: &VaultTerms,
    payout: &CetPayout,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    fee_sats: u64,
    user_nonce_seeds: [[u8; 32]; 2],
    hp_nonce_seeds: [[u8; 32]; 2],
) -> Result<(Transaction, [AdaptorSignature; 2]), TxError> {
    require_nonce_seeds(&[
        user_nonce_seeds[0],
        user_nonce_seeds[1],
        hp_nonce_seeds[0],
        hp_nonce_seeds[1],
    ])?;
    check_signers(terms, user_sk, hp_sk, &funding_txouts)?;
    check_grid_payout(terms, payout)?;
    let tx = cet_tx_two_inputs(
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        payout,
        &terms.user_pubkey,
        &terms.hp_pubkey,
        fee_sats,
    )?;
    require_min_relay_fee(
        "CET",
        cet_fee_sats(payout, fee_sats),
        estimated_signed_vsize(&tx, &[66, 66]),
    )?;
    let mut sigs = Vec::with_capacity(2);
    for input_index in 0..2 {
        let sighash = cet_sighash_input(&tx, &funding_txouts, input_index)?;
        sigs.push(sign_sighash_adaptor(
            user_sk,
            hp_sk,
            adaptor_point,
            sighash,
            user_nonce_seeds[input_index],
            hp_nonce_seeds[input_index],
        )?);
    }
    Ok((tx, [sigs[0], sigs[1]]))
}

/// Validate an agreed refund locktime height against the terms
/// and the current chain clock, before any refund is co-signed or
/// accepted. Until now the locktime was any nonzero caller-chosen
/// height: a locktime in the past (reproduced with height 1) signs
/// and completes fine, and the refund — each side back its `C`,
/// whatever the price did — is valid immediately, so the losing
/// side unwinds the vault instead of settling. A locktime far in
/// the future is the mirror failure: a dead oracle locks both
/// collaterals for years. The agreed height must estimate, at the
/// target block interval, to an unlock in
/// `[maturity + 7 days, maturity + 7 days + 48 h]` (spec section
/// 4.3; derivation in `VaultTerms::refund_locktime_height`), and
/// must still be in the future. Block intervals vary, so the
/// wall-clock unlock can drift either way — the height is the
/// commitment, this gate only refuses heights that cannot mean
/// the agreed timeout.
pub fn validate_refund_locktime(
    terms: &VaultTerms,
    refund_locktime: u32,
    current_height: u32,
    now: u64,
) -> Result<(), TxError> {
    terms
        .validate()
        .map_err(|e| TxError::InvalidTransaction(format!("vault terms do not re-derive: {e}")))?;
    if refund_locktime == 0 {
        return Err(TxError::InvalidTransaction(
            "refund locktime must be nonzero: an immediately-valid refund unwinds the vault before maturity"
                .into(),
        ));
    }
    if refund_locktime <= current_height {
        return Err(TxError::InvalidTransaction(format!(
            "refund locktime {refund_locktime} is not past the current height {current_height}: the refund would already be valid and either side could unwind the vault instead of settling"
        )));
    }
    let estimated_unlock =
        now as u128 + (refund_locktime - current_height) as u128 * BLOCK_TARGET_SECONDS as u128;
    let unlock_at = terms.refund_unlock_at() as u128;
    if estimated_unlock < unlock_at {
        return Err(TxError::InvalidTransaction(format!(
            "refund locktime {refund_locktime} estimates to unlock before maturity + 7 days: the refund could unwind the vault before the spec section 4.3 timeout"
        )));
    }
    if estimated_unlock > unlock_at + REFUND_LOCKTIME_MAX_DELAY_SECONDS as u128 {
        return Err(TxError::InvalidTransaction(format!(
            "refund locktime {refund_locktime} estimates to unlock more than 48 hours past maturity + 7 days: a dead oracle would lock both collaterals far past the timeout"
        )));
    }
    Ok(())
}

/// Build the refund transaction (spec section 4.3 timeout, section
/// 5.5): spends BOTH funding outputs and returns each side its own
/// `C` minus an explicit per-side fee share — the 50/50 split of
/// `T = 2C`, since each side locked exactly `C`. Plain MuSig2
/// co-signed at setup (see `sign_refund_tx_two_inputs`), no oracle
/// involved: if no attestation ever arrives, either party broadcasts
/// this after `refund_locktime` and both collaterals come back.
///
/// `refund_locktime` is a block height (spec section 3's
/// `refund_locktime` field; Phase 1 sets it past maturity + 7 days).
/// Zero is refused: a refund valid immediately would let either
/// party unwind the vault before maturity, defeating the DLC. Input
/// sequences are `0xFFFFFFFE` (ENABLE_LOCKTIME) — the final sequence
/// `0xFFFFFFFF` would disable `nLockTime` entirely.
///
/// Guards mirror `cet_tx_two_inputs`, all fail-closed: distinct
/// outpoints, one shared vault scriptPubKey, each prevout exactly
/// `C`, and each refund output above the P2TR dust limit.
#[allow(clippy::too_many_arguments)]
pub fn refund_tx_two_inputs(
    terms: &VaultTerms,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    refund_locktime: u32,
    user_fee_sats: u64,
    hp_fee_sats: u64,
) -> Result<Transaction, TxError> {
    if refund_locktime == 0 {
        return Err(TxError::InvalidTransaction(
            "refund locktime must be nonzero: an immediately-valid refund unwinds the vault before maturity"
                .into(),
        ));
    }
    if user_funding_outpoint == hp_funding_outpoint {
        return Err(TxError::InvalidTransaction(
            "user and HP funding are the same outpoint; each side funds its own UTXO".into(),
        ));
    }
    let expected_script = vault_funding_script(terms)?;
    if funding_txouts
        .iter()
        .any(|o| o.script_pubkey != expected_script)
    {
        return Err(TxError::InvalidTransaction(
            "funding outputs do not pay the vault aggregate address derived from the terms".into(),
        ));
    }
    for (side, txout) in ["user", "HP"].iter().zip(funding_txouts.iter()) {
        if txout.value.to_sat() != terms.collateral_sats {
            return Err(TxError::InvalidTransaction(format!(
                "{side} funding {} sats is not the collateral C {}; the refund returns C per side",
                txout.value.to_sat(),
                terms.collateral_sats
            )));
        }
    }
    let mut output = Vec::with_capacity(2);
    for (side, fee, pubkey) in [
        ("user", user_fee_sats, &terms.user_pubkey),
        ("HP", hp_fee_sats, &terms.hp_pubkey),
    ] {
        let refund_sats = terms
            .collateral_sats
            .checked_sub(fee)
            .filter(|sats| *sats > P2TR_DUST_SATS)
            .ok_or_else(|| {
                TxError::InvalidTransaction(format!(
                    "{side} refund fee {fee} leaves at most the P2TR dust limit {P2TR_DUST_SATS} of C {}",
                    terms.collateral_sats
                ))
            })?;
        output.push(TxOut {
            value: Amount::from_sat(refund_sats),
            script_pubkey: payout_script_pubkey(pubkey)?,
        });
    }
    Ok(Transaction {
        version: Version(2),
        lock_time: LockTime::from_height(refund_locktime)
            .map_err(|e| TxError::InvalidTransaction(format!("refund locktime: {e}")))?,
        input: [user_funding_outpoint, hp_funding_outpoint]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                // ENABLE_LOCKTIME: final sequence would disable nLockTime.
                sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                witness: Default::default(),
            })
            .collect(),
        output,
    })
}

/// The co-signed timeout refund: the unsigned two-input
/// transaction, one plain MuSig2 signature per input under the
/// Taproot-tweaked aggregate key, and the locktime and per-side
/// fee shares the signatures commit to. The receiving party
/// re-checks all of it with `verify_signed_refund` before funding
/// and attaches the witnesses with `complete_signed_refund` when
/// the refund path is taken.
#[derive(Debug, Clone)]
pub struct SignedRefund {
    pub tx: Transaction,
    pub signatures: [musig2::LiftedSignature; 2],
    pub locktime: u32,
    pub user_fee_sats: u64,
    pub hp_fee_sats: u64,
}

/// Co-sign the refund transaction with both vault parties: one plain
/// MuSig2 signature per input under the Taproot-tweaked aggregate
/// key, valid at setup with no oracle secret. The sighashes commit
/// to `refund_locktime`, so neither party can move the refund
/// earlier after setup. Four distinct nonce seeds, as in
/// `sign_cet_tx_adaptor_two_inputs`. The signer keys must be the
/// terms' party keys and both prevouts must pay the vault aggregate
/// address (as in `presign_all_cets_two_inputs`), and both
/// signatures are verified before returning.
#[allow(clippy::too_many_arguments)]
pub fn sign_refund_tx_two_inputs(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    terms: &VaultTerms,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    refund_locktime: u32,
    user_fee_sats: u64,
    hp_fee_sats: u64,
    current_height: u32,
    now: u64,
    user_nonce_seeds: [[u8; 32]; 2],
    hp_nonce_seeds: [[u8; 32]; 2],
) -> Result<SignedRefund, TxError> {
    require_min_relay_fee(
        "joint refund",
        user_fee_sats.saturating_add(hp_fee_sats),
        TWO_INPUT_EXIT_SIGNED_VSIZE,
    )?;
    require_nonce_seeds(&[
        user_nonce_seeds[0],
        user_nonce_seeds[1],
        hp_nonce_seeds[0],
        hp_nonce_seeds[1],
    ])?;
    validate_refund_locktime(terms, refund_locktime, current_height, now)?;
    let tx = refund_tx_two_inputs(
        terms,
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        refund_locktime,
        user_fee_sats,
        hp_fee_sats,
    )?;
    let secp = Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    check_party_keys(terms, &user_pk, &hp_pk, &funding_txouts)?;
    let ctx = tweaked_key_agg_context(&user_pk, &hp_pk)?;
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(&user_pk, &hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    let mut sigs = Vec::with_capacity(2);
    for input_index in 0..2 {
        let sighash = cet_sighash_input(&tx, &funding_txouts, input_index)?;
        let mut signers = [
            (*user_sk, user_pk, user_nonce_seeds[input_index]),
            (*hp_sk, hp_pk, hp_nonce_seeds[input_index]),
        ];
        signers.sort_by_key(|(_, pk, _)| pk.serialize());
        let sig = sign_plain_with_context(&ctx, &signers, sighash)?;
        verify_cet_signature(&tweaked_pk, &sig, &sighash).map_err(|e| {
            TxError::SigningFailed(format!(
                "refund input {input_index} signature does not verify: {e}"
            ))
        })?;
        sigs.push(sig);
    }
    Ok(SignedRefund {
        tx,
        signatures: [sigs[0], sigs[1]],
        locktime: refund_locktime,
        user_fee_sats,
        hp_fee_sats,
    })
}

/// Independently verify a received co-signed refund before funding
/// — the counterparty check, mirroring `verify_presigned_cets`.
/// No secret keys: the recorded locktime and fee shares must equal
/// the agreed ones, the transaction must equal the refund rebuilt
/// from the terms, the two agreed funding outpoints (in order) and
/// those fees — so a refund paying anyone else, returning less
/// than `C` minus the agreed fee share, carrying an earlier
/// locktime, final sequences that would disable the locktime, or
/// witnesses already attached fails — and both signatures must
/// verify over their input sighashes under the Taproot-tweaked
/// aggregate key.
///
/// This gate is what makes the dead-oracle exit real: without it a
/// party could hand over signatures over a different transaction
/// (an earlier locktime, or outputs paying itself both collaterals)
/// and the receiver would learn only when broadcasting after the
/// oracle died — with the funding already locked in the 2-of-2.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_refund(
    refund: &SignedRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    expected_locktime: u32,
    expected_user_fee_sats: u64,
    expected_hp_fee_sats: u64,
    current_height: u32,
    now: u64,
) -> Result<(), TxError> {
    // The agreed locktime itself must mean the spec section 4.3
    // timeout, not merely match what was signed: both parties
    // agreeing on height 1 would otherwise verify.
    validate_refund_locktime(terms, expected_locktime, current_height, now)?;
    require_min_relay_fee(
        "joint refund",
        expected_user_fee_sats.saturating_add(expected_hp_fee_sats),
        TWO_INPUT_EXIT_SIGNED_VSIZE,
    )?;
    verify_signed_refund_inner(
        refund,
        terms,
        user_pk,
        hp_pk,
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        expected_locktime,
        expected_user_fee_sats,
        expected_hp_fee_sats,
    )
}

/// The received-refund check without the locktime-window gate:
/// completion happens at or after the locktime, when the window
/// check would refuse the very refund it exists to release. The
/// window is enforced at signing and at pre-funding verification.
#[allow(clippy::too_many_arguments)]
fn verify_signed_refund_inner(
    refund: &SignedRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    expected_locktime: u32,
    expected_user_fee_sats: u64,
    expected_hp_fee_sats: u64,
) -> Result<(), TxError> {
    check_party_keys(terms, user_pk, hp_pk, &funding_txouts)?;
    if refund.locktime != expected_locktime
        || refund.user_fee_sats != expected_user_fee_sats
        || refund.hp_fee_sats != expected_hp_fee_sats
    {
        return Err(TxError::InvalidTransaction(format!(
            "refund records locktime {} and fees {}/{} sats, agreed {expected_locktime} and {expected_user_fee_sats}/{expected_hp_fee_sats}",
            refund.locktime, refund.user_fee_sats, refund.hp_fee_sats
        )));
    }
    let rebuilt = refund_tx_two_inputs(
        terms,
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        expected_locktime,
        expected_user_fee_sats,
        expected_hp_fee_sats,
    )?;
    if refund.tx != rebuilt {
        return Err(TxError::InvalidTransaction(
            "refund transaction does not match the rebuilt refund (outpoints, locktime, sequences, outputs or witnesses differ)"
                .into(),
        ));
    }
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(user_pk, hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    for (input_index, sig) in refund.signatures.iter().enumerate() {
        let sighash = cet_sighash_input(&refund.tx, &funding_txouts, input_index)?;
        verify_cet_signature(&tweaked_pk, sig, &sighash).map_err(|e| {
            TxError::SigningFailed(format!(
                "refund input {input_index} signature does not verify: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Complete a co-signed refund into the broadcast-ready transaction
/// when the timeout path is taken (spec sections 4.3/5.5): verify
/// it exactly as `verify_signed_refund` does, refuse a zero total
/// fee (it would not relay), and attach each signature as that
/// input's key-path witness. Until now attaching the witnesses was
/// ad-hoc caller code with nothing re-checked first. Broadcasting
/// — only at or after the locktime height — is the caller's step;
/// nothing here touches the network.
#[allow(clippy::too_many_arguments)]
pub fn complete_signed_refund(
    refund: &SignedRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    expected_locktime: u32,
    expected_user_fee_sats: u64,
    expected_hp_fee_sats: u64,
) -> Result<Transaction, TxError> {
    verify_signed_refund_inner(
        refund,
        terms,
        user_pk,
        hp_pk,
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        expected_locktime,
        expected_user_fee_sats,
        expected_hp_fee_sats,
    )?;
    require_min_relay_fee(
        "joint refund",
        expected_user_fee_sats.saturating_add(expected_hp_fee_sats),
        TWO_INPUT_EXIT_SIGNED_VSIZE,
    )?;
    let mut tx = refund.tx.clone();
    for (input_index, sig) in refund.signatures.iter().enumerate() {
        let sig_bytes: [u8; 64] =
            secp256k1::schnorr::Signature::from(sig.compact()).to_byte_array();
        tx.input[input_index].witness = bitcoin::Witness::from_slice(&[sig_bytes]);
    }
    Ok(tx)
}

/// Which side of the vault a transaction or refund belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSide {
    User,
    Hp,
}

impl VaultSide {
    fn label(self) -> &'static str {
        match self {
            VaultSide::User => "user",
            VaultSide::Hp => "HP",
        }
    }

    fn pubkey(self, terms: &VaultTerms) -> &[u8; 33] {
        match self {
            VaultSide::User => &terms.user_pubkey,
            VaultSide::Hp => &terms.hp_pubkey,
        }
    }
}

/// Build one side's partial-funding refund (spec section 3 failure
/// mode): spends ONLY that side's funding output and returns its
/// `C` minus an explicit fee to that side's payout address, valid
/// only at or after `refund_locktime`.
///
/// Why this exists alongside the two-input refund: if only one
/// side ever funds, the joint refund and every CET spend a second
/// funding UTXO that does not exist, so neither can ever confirm —
/// the funded side's collateral would sit in the 2-of-2 forever if
/// the counterparty then disappears or refuses to co-sign. Both
/// partial refunds are therefore co-signed at setup, before either
/// funding transaction is broadcast, at the SAME locktime as the
/// joint refund: a partial refund can never unwind a live vault
/// earlier than the joint timeout path already could, and after
/// that height each side can reclaim its own lock even if the
/// other side's UTXO is gone. The funded side bears the whole fee
/// of its own refund (there is no counterparty output to split
/// with); that is the price of the counterparty never funding.
///
/// Guards mirror `refund_tx_two_inputs`, fail-closed: nonzero
/// locktime, the prevout pays the vault aggregate script derived
/// from the terms and is exactly `C`, and the refund output stays
/// above the P2TR dust limit.
pub fn partial_refund_tx(
    terms: &VaultTerms,
    side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    refund_locktime: u32,
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    if refund_locktime == 0 {
        return Err(TxError::InvalidTransaction(
            "refund locktime must be nonzero: an immediately-valid refund unwinds the vault before maturity"
                .into(),
        ));
    }
    if funding_txout.script_pubkey != vault_funding_script(terms)? {
        return Err(TxError::InvalidTransaction(
            "funding output does not pay the vault aggregate address derived from the terms".into(),
        ));
    }
    if funding_txout.value.to_sat() != terms.collateral_sats {
        return Err(TxError::InvalidTransaction(format!(
            "{} funding {} sats is not the collateral C {}; the partial refund returns C",
            side.label(),
            funding_txout.value.to_sat(),
            terms.collateral_sats
        )));
    }
    let refund_sats = terms
        .collateral_sats
        .checked_sub(fee_sats)
        .filter(|sats| *sats > P2TR_DUST_SATS)
        .ok_or_else(|| {
            TxError::InvalidTransaction(format!(
                "{} partial refund fee {fee_sats} leaves at most the P2TR dust limit {P2TR_DUST_SATS} of C {}",
                side.label(),
                terms.collateral_sats
            ))
        })?;
    Ok(Transaction {
        version: Version(2),
        lock_time: LockTime::from_height(refund_locktime)
            .map_err(|e| TxError::InvalidTransaction(format!("refund locktime: {e}")))?,
        input: vec![TxIn {
            previous_output: funding_outpoint,
            script_sig: ScriptBuf::new(),
            // ENABLE_LOCKTIME: final sequence would disable nLockTime.
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Default::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(refund_sats),
            script_pubkey: payout_script_pubkey(side.pubkey(terms))?,
        }],
    })
}

/// A co-signed partial-funding refund: the unsigned single-input
/// transaction, its plain MuSig2 signature under the
/// Taproot-tweaked aggregate key, and the side, locktime and fee
/// the signature commits to. Verified with
/// `verify_signed_partial_refund` before funding; completed with
/// `complete_signed_partial_refund` when the counterparty never
/// funded (or the joint path is otherwise unavailable).
#[derive(Debug, Clone)]
pub struct SignedPartialRefund {
    pub tx: Transaction,
    pub signature: musig2::LiftedSignature,
    pub side: VaultSide,
    pub locktime: u32,
    pub fee_sats: u64,
}

/// Co-sign one side's partial refund with both vault parties at
/// setup, before either funding transaction is broadcast — after
/// funding, a counterparty who never funded has no reason to sign
/// and the lock is stranded. Signer keys must be the terms' party
/// keys in role order, the prevout must pay the vault script, the
/// two nonce seeds must differ, and the signature is verified
/// before returning.
#[allow(clippy::too_many_arguments)]
pub fn sign_partial_refund_tx(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    terms: &VaultTerms,
    side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    refund_locktime: u32,
    fee_sats: u64,
    current_height: u32,
    now: u64,
    user_nonce_seed: [u8; 32],
    hp_nonce_seed: [u8; 32],
) -> Result<SignedPartialRefund, TxError> {
    require_min_relay_fee("partial refund", fee_sats, PARTIAL_REFUND_SIGNED_VSIZE)?;
    require_nonce_seeds(&[user_nonce_seed, hp_nonce_seed])?;
    validate_refund_locktime(terms, refund_locktime, current_height, now)?;
    let tx = partial_refund_tx(
        terms,
        side,
        funding_outpoint,
        funding_txout,
        refund_locktime,
        fee_sats,
    )?;
    let secp = Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    check_party_keys(terms, &user_pk, &hp_pk, &[funding_txout])?;
    let ctx = tweaked_key_agg_context(&user_pk, &hp_pk)?;
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(&user_pk, &hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    let sighash = cet_sighash_input(&tx, &[funding_txout], 0)?;
    let mut signers = [
        (*user_sk, user_pk, user_nonce_seed),
        (*hp_sk, hp_pk, hp_nonce_seed),
    ];
    signers.sort_by_key(|(_, pk, _)| pk.serialize());
    let sig = sign_plain_with_context(&ctx, &signers, sighash)?;
    verify_cet_signature(&tweaked_pk, &sig, &sighash).map_err(|e| {
        TxError::SigningFailed(format!("partial refund signature does not verify: {e}"))
    })?;
    Ok(SignedPartialRefund {
        tx,
        signature: sig,
        side,
        locktime: refund_locktime,
        fee_sats,
    })
}

/// Independently verify a received co-signed partial refund before
/// funding, mirroring `verify_signed_refund`. No secret keys: the
/// recorded side, locktime and fee must equal the agreed ones, the
/// transaction must equal the partial refund rebuilt from the
/// terms, the agreed funding outpoint and that fee — so a refund
/// for the other side, paying anyone else, returning less than
/// `C` minus the agreed fee, carrying an earlier locktime, a
/// final sequence, or a witness already attached fails — and the
/// signature must verify over the input sighash under the
/// Taproot-tweaked aggregate key.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_partial_refund(
    refund: &SignedPartialRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    expected_side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    expected_locktime: u32,
    expected_fee_sats: u64,
    current_height: u32,
    now: u64,
) -> Result<(), TxError> {
    validate_refund_locktime(terms, expected_locktime, current_height, now)?;
    require_min_relay_fee(
        "partial refund",
        expected_fee_sats,
        PARTIAL_REFUND_SIGNED_VSIZE,
    )?;
    verify_signed_partial_refund_inner(
        refund,
        terms,
        user_pk,
        hp_pk,
        expected_side,
        funding_outpoint,
        funding_txout,
        expected_locktime,
        expected_fee_sats,
    )
}

/// The received-partial-refund check without the locktime-window
/// gate, for completion at or after the locktime (see
/// `verify_signed_refund_inner`).
#[allow(clippy::too_many_arguments)]
fn verify_signed_partial_refund_inner(
    refund: &SignedPartialRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    expected_side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    expected_locktime: u32,
    expected_fee_sats: u64,
) -> Result<(), TxError> {
    check_party_keys(terms, user_pk, hp_pk, &[funding_txout])?;
    if refund.side != expected_side
        || refund.locktime != expected_locktime
        || refund.fee_sats != expected_fee_sats
    {
        return Err(TxError::InvalidTransaction(format!(
            "partial refund records side {:?}, locktime {} and fee {} sats, agreed {expected_side:?}, {expected_locktime} and {expected_fee_sats}",
            refund.side, refund.locktime, refund.fee_sats
        )));
    }
    let rebuilt = partial_refund_tx(
        terms,
        expected_side,
        funding_outpoint,
        funding_txout,
        expected_locktime,
        expected_fee_sats,
    )?;
    if refund.tx != rebuilt {
        return Err(TxError::InvalidTransaction(
            "partial refund transaction does not match the rebuilt partial refund (outpoint, locktime, sequence, output or witness differs)"
                .into(),
        ));
    }
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(user_pk, hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    let sighash = cet_sighash_input(&refund.tx, &[funding_txout], 0)?;
    verify_cet_signature(&tweaked_pk, &refund.signature, &sighash).map_err(|e| {
        TxError::SigningFailed(format!("partial refund signature does not verify: {e}"))
    })?;
    Ok(())
}

/// Complete a co-signed partial refund into the broadcast-ready
/// transaction: verify it exactly as `verify_signed_partial_refund`
/// does, refuse a zero fee (it would not relay), and attach the
/// signature as the input's key-path witness. Broadcasting — only
/// at or after the locktime height — is the caller's step.
#[allow(clippy::too_many_arguments)]
pub fn complete_signed_partial_refund(
    refund: &SignedPartialRefund,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    expected_side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    expected_locktime: u32,
    expected_fee_sats: u64,
) -> Result<Transaction, TxError> {
    verify_signed_partial_refund_inner(
        refund,
        terms,
        user_pk,
        hp_pk,
        expected_side,
        funding_outpoint,
        funding_txout,
        expected_locktime,
        expected_fee_sats,
    )?;
    require_min_relay_fee(
        "partial refund",
        expected_fee_sats,
        PARTIAL_REFUND_SIGNED_VSIZE,
    )?;
    let mut tx = refund.tx.clone();
    let sig_bytes: [u8; 64] =
        secp256k1::schnorr::Signature::from(refund.signature.compact()).to_byte_array();
    tx.input[0].witness = bitcoin::Witness::from_slice(&[sig_bytes]);
    Ok(tx)
}

/// One pre-signed CET of the whole grid: the unsigned two-input
/// transaction, one adaptor signature per input (both encrypted
/// under this step's outcome point), that point, and the fee
/// actually taken from the HP share (see `presign_all_cets_two_inputs`).
#[derive(Debug, Clone)]
pub struct PresignedCet {
    pub payout: CetPayout,
    pub tx: Transaction,
    pub adaptor_sigs: [AdaptorSignature; 2],
    pub adaptor_point: [u8; 33],
    pub fee_sats: u64,
}

/// The funding script both prevouts must pay: the P2TR script of
/// the two signers' aggregate internal key. A CET signed by that
/// aggregate can spend nothing else, so a funding output paying
/// any other script would strand the vault on the refund timelock.
fn expected_funding_script(user_pk: &PublicKey, hp_pk: &PublicKey) -> Result<ScriptBuf, TxError> {
    p2tr_script_pubkey(&aggregate_internal_key(user_pk, hp_pk)?)
}

fn check_party_keys(
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    funding_txouts: &[&TxOut],
) -> Result<(), TxError> {
    terms
        .validate()
        .map_err(|e| TxError::InvalidTransaction(format!("vault terms do not re-derive: {e}")))?;
    if terms.user_pubkey != user_pk.serialize() || terms.hp_pubkey != hp_pk.serialize() {
        return Err(TxError::InvalidKeys(
            "signer keys do not match the vault terms' party keys".into(),
        ));
    }
    let expected = expected_funding_script(user_pk, hp_pk)?;
    if funding_txouts.iter().any(|o| o.script_pubkey != expected) {
        return Err(TxError::InvalidTransaction(
            "funding outputs do not pay the vault aggregate address".into(),
        ));
    }
    Ok(())
}

/// The signer secrets must be exactly the terms' party keys, in
/// role order, and every funding prevout must pay the vault
/// script. The direct CET signers enforce this themselves (as
/// the refund signer and the pre-signing gate already did): a
/// foreign or role-swapped secret otherwise produced a perfectly
/// formed adaptor signature under the wrong aggregate, over
/// prevouts that aggregate cannot spend (reproduced 2026-12-13).
/// The payout a CET signer is asked to sign must be exactly the
/// grid step of the terms it claims to be. Premise check
/// 2026-12-15: the verify/complete gates already refused a
/// non-grid payout, but the direct signers only required the
/// split to conserve against the funding value, so step 120's
/// outcome point over a floor split (user takes the whole
/// vault) signed fine — that step's attestation would release
/// a different split than the one it attested, and the WP5
/// builder broadcasts what the two-input signer returns with
/// no completion gate behind it.
fn check_grid_payout(terms: &VaultTerms, payout: &CetPayout) -> Result<(), TxError> {
    if payout_is_grid_step(terms, payout) {
        Ok(())
    } else {
        Err(TxError::InvalidTransaction(format!(
            "step {} payout is not a grid step of these terms",
            payout.step
        )))
    }
}

fn check_signers(
    terms: &VaultTerms,
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    funding_txouts: &[&TxOut],
) -> Result<(), TxError> {
    let secp = Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    check_party_keys(terms, &user_pk, &hp_pk, funding_txouts)
}

/// The announcement must be the pinned oracle's, for this vault.
///
/// Premise check 2026-12-14: the ledger pins the oracle key at
/// `propose` and settlement attests under that key, but no Rust
/// gate ever received it -- `VaultSetupParams` and the CET
/// pre-sign/verify/complete gates judged only that the
/// announcement's nonce differed from its oracle key. An
/// announcement supplied by the counterparty, from the wrong
/// file, or under an old key therefore passed every gate
/// (reproduced: an announcement whose oracle key is the HP's own
/// key pre-signed, verified and completed the cap CET under an
/// attestation only the HP could make, draining the vault; a
/// foreign oracle's announcement instead strands the lock until
/// the refund, since the real oracle's attestation adapts
/// nothing). Every gate now takes the oracle x-only key pinned
/// for the vault -- the same key the ledger recorded at
/// `propose` -- and refuses an announcement under any other key,
/// a degenerate nonce, or a pinned key that is a party's own x
/// (that party could attest its own settlement price).
fn check_announcement(
    announcement: &OracleAnnouncement,
    expected_oracle_xonly: &[u8; 32],
    terms: &VaultTerms,
) -> Result<(), TxError> {
    if announcement.oracle_xonly == announcement.nonce_xonly {
        return Err(TxError::InvalidKeys(
            "oracle announcement nonce equals the oracle key; use a fresh nonce".into(),
        ));
    }
    if announcement.oracle_xonly != *expected_oracle_xonly {
        return Err(TxError::InvalidKeys(
            "oracle announcement is not under the oracle key pinned for this vault;              refusing to co-sign exits only another key can unlock"
                .into(),
        ));
    }
    if expected_oracle_xonly.as_slice() == &terms.user_pubkey[1..]
        || expected_oracle_xonly.as_slice() == &terms.hp_pubkey[1..]
    {
        return Err(TxError::InvalidKeys(
            "pinned oracle key equals a party key; that party could attest its own              settlement price"
                .into(),
        ));
    }
    Ok(())
}

/// Pre-sign the whole CET grid — all 301 steps, both inputs —
/// before funding, and verify every adaptor signature before
/// returning.
///
/// This is the setup gate WP5 cannot skip: once either funding
/// transaction is broadcast, a party that has not yet co-signed a
/// CET can refuse, and the other side's only exit is the refund
/// timelock (7 days past maturity). Until now the crate could sign
/// one CET at a time and nothing proved the other 300 existed or
/// verified. Here a missing, mis-priced or bad-signature CET fails
/// at setup, while walking away is still free. The receiving party
/// re-checks the set independently with `verify_presigned_cets`
/// before broadcasting its funding transaction.
///
/// Each step is encrypted under its own outcome point
/// `T(m) = R + e(m)*P` from the oracle's announcement, so the
/// attestation scalar for the settled step adapts that CET's two
/// input signatures and no other step's. An announcement whose
/// nonce key equals the oracle key is refused: the nonce must be
/// fresh per vault event (see `crate::oracle`).
///
/// Nonce seeds: one secret master seed per signer, fresh per
/// vault; the per-signing seed is
/// `SHA-256(domain || seed || vault_id || step || input_index)`,
/// so no MuSig2 secret nonce repeats across the 602 signings
/// (reuse across messages leaks the signer's key). Zero or equal
/// master seeds are refused — a predictable seed makes the nonce
/// predictable, which leaks the key from a single partial.
///
/// Fee: the waterfall in the module docs — HP share first, dust HP
/// remainder omitted and folded in, any remainder from the user's
/// share, so the floor CET (HP share 0) pays `2C - fee_sats` to the
/// user in one output and relays. The effective fee actually taken
/// is recorded per CET in `PresignedCet::fee_sats`.
#[allow(clippy::too_many_arguments)]
pub fn presign_all_cets_two_inputs(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    announcement: &OracleAnnouncement,
    expected_oracle_xonly: &[u8; 32],
    terms: &VaultTerms,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    fee_sats: u64,
    user_seed: [u8; 32],
    hp_seed: [u8; 32],
) -> Result<Vec<PresignedCet>, TxError> {
    require_min_relay_fee("CET grid", fee_sats, TWO_INPUT_EXIT_SIGNED_VSIZE)?;
    if user_seed == [0u8; 32] || hp_seed == [0u8; 32] || user_seed == hp_seed {
        return Err(TxError::SigningFailed(
            "master nonce seeds must be nonzero, distinct secret randomness".into(),
        ));
    }
    check_announcement(announcement, expected_oracle_xonly, terms)?;
    let secp = Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    check_party_keys(terms, &user_pk, &hp_pk, &funding_txouts)?;
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(&user_pk, &hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;

    let derive_seed = |seed: &[u8; 32], step: u32, input_index: u32| -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"SATD-CET-NONCE-SEED-v1");
        hasher.update(seed);
        hasher.update(terms.vault_id);
        hasher.update(step.to_be_bytes());
        hasher.update(input_index.to_be_bytes());
        hasher.finalize().into()
    };

    let mut presigned = Vec::with_capacity(CET_COUNT);
    for payout in all_cets(terms) {
        let adaptor_point = announcement
            .adaptor_point(&outcome_message(terms, &payout))
            .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", payout.step)))?;
        let fee = cet_fee_sats(&payout, fee_sats);
        let (tx, adaptor_sigs) = sign_cet_tx_adaptor_two_inputs(
            user_sk,
            hp_sk,
            &adaptor_point,
            terms,
            &payout,
            user_funding_outpoint,
            hp_funding_outpoint,
            funding_txouts,
            fee_sats,
            [
                derive_seed(&user_seed, payout.step, 0),
                derive_seed(&user_seed, payout.step, 1),
            ],
            [
                derive_seed(&hp_seed, payout.step, 0),
                derive_seed(&hp_seed, payout.step, 1),
            ],
        )?;
        for (input_index, sig) in adaptor_sigs.iter().enumerate() {
            let sighash = cet_sighash_input(&tx, &funding_txouts, input_index)?;
            verify_cet_adaptor(&tweaked_pk, sig, &sighash, &adaptor_point).map_err(|e| {
                TxError::SigningFailed(format!(
                    "step {} input {input_index} adaptor signature does not verify: {e}",
                    payout.step
                ))
            })?;
        }
        presigned.push(PresignedCet {
            payout,
            tx,
            adaptor_sigs,
            adaptor_point,
            fee_sats: fee,
        });
    }
    if presigned.len() != CET_COUNT {
        return Err(TxError::SigningFailed(format!(
            "pre-signed {} CETs, the grid has {CET_COUNT}",
            presigned.len()
        )));
    }
    Ok(presigned)
}

/// Independently verify a received whole-grid pre-signed set
/// before funding — the counterparty check. No secret keys: the
/// set must contain exactly the 301 grid steps in order, each
/// transaction must equal the CET rebuilt from the terms, the
/// two agreed funding outpoints (in order), the funding prevouts
/// and the waterfall fee (a tampered payout or fee fails), each
/// adaptor point must be the announcement's point for that step's
/// outcome message, and both adaptor signatures must verify
/// against the Taproot-tweaked aggregate key and their input
/// sighashes. Anything else is refused, so funding is never
/// broadcast against a set that cannot settle some outcome.
///
/// The agreed outpoints are an input, not read back from the
/// received transactions: rebuilding from the set's own inputs
/// would verify any internally consistent set, including one
/// pre-signed over foreign outpoints that will never be this
/// vault's funding UTXOs (the same vault address recurs whenever
/// the party keys do, so another vault's funding outputs are
/// plausible-looking inputs). Such a set would pass, funding
/// would be broadcast, and no CET could spend the actual lock —
/// the refund timelock would be the only exit. This mirrors
/// `verify_signed_refund`, which binds its outpoints the same way.
#[allow(clippy::too_many_arguments)]
pub fn verify_presigned_cets(
    presigned: &[PresignedCet],
    announcement: &OracleAnnouncement,
    expected_oracle_xonly: &[u8; 32],
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    fee_sats: u64,
) -> Result<(), TxError> {
    require_min_relay_fee("CET grid", fee_sats, TWO_INPUT_EXIT_SIGNED_VSIZE)?;
    check_announcement(announcement, expected_oracle_xonly, terms)?;
    check_party_keys(terms, user_pk, hp_pk, &funding_txouts)?;
    if presigned.len() != CET_COUNT {
        return Err(TxError::InvalidTransaction(format!(
            "pre-signed set has {} CETs, the grid has {CET_COUNT}",
            presigned.len()
        )));
    }
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(user_pk, hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    // The grid itself must be whole before zipping: edited terms
    // whose grid prices are unrepresentable yield fewer than 301
    // payouts, and `zip` would silently leave the tail of a
    // 301-long received set unverified (premise check
    // 2026-12-15). Validated terms always build all 301.
    let grid = all_cets(terms);
    if grid.len() != CET_COUNT {
        return Err(TxError::InvalidTransaction(format!(
            "terms build {} grid CETs, the grid has {CET_COUNT}; \
             the entry price does not admit a whole grid",
            grid.len()
        )));
    }
    for (expected, cet) in grid.iter().zip(presigned.iter()) {
        if cet.payout != *expected {
            return Err(TxError::InvalidTransaction(format!(
                "pre-signed CET step {} is not grid step {}",
                cet.payout.step, expected.step
            )));
        }
        let fee = cet_fee_sats(expected, fee_sats);
        if cet.fee_sats != fee {
            return Err(TxError::InvalidTransaction(format!(
                "step {} fee {} is not the waterfall fee {fee}",
                expected.step, cet.fee_sats
            )));
        }
        if cet.tx.input.len() != 2 {
            return Err(TxError::InvalidTransaction(format!(
                "step {} CET has {} inputs, expected 2",
                expected.step,
                cet.tx.input.len()
            )));
        }
        let rebuilt = cet_tx_two_inputs(
            user_funding_outpoint,
            hp_funding_outpoint,
            funding_txouts,
            expected,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            fee_sats,
        )?;
        if cet.tx != rebuilt {
            return Err(TxError::InvalidTransaction(format!(
                "step {} CET transaction does not match the rebuilt CET \
                 (agreed funding outpoints, outputs or witnesses differ)",
                expected.step
            )));
        }
        let point = announcement
            .adaptor_point(&outcome_message(terms, expected))
            .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", expected.step)))?;
        if cet.adaptor_point != point {
            return Err(TxError::InvalidTransaction(format!(
                "step {} adaptor point is not the announcement's outcome point",
                expected.step
            )));
        }
        for (input_index, sig) in cet.adaptor_sigs.iter().enumerate() {
            let sighash = cet_sighash_input(&cet.tx, &funding_txouts, input_index)?;
            verify_cet_adaptor(&tweaked_pk, sig, &sighash, &point).map_err(|e| {
                TxError::SigningFailed(format!(
                    "step {} input {input_index} adaptor signature does not verify: {e}",
                    expected.step
                ))
            })?;
        }
    }
    Ok(())
}

/// Complete one pre-signed CET into the broadcast-ready transaction
/// once the oracle attests its outcome: adapt both input adaptor
/// signatures with the attestation scalar (`crate::oracle::
/// adaptation_secret` of the attestation signature) and attach each
/// adapted signature as that input's key-path witness.
///
/// This is the settlement step WP5 broadcasts. Until now it existed
/// only as ad-hoc code in the regtest example, with nothing checking
/// the result before it went to the network. Here completion is
/// fail-closed, in order:
///
/// * the announcement is non-degenerate and the party keys and
///   funding scripts match the terms (as in `verify_presigned_cets`);
/// * the payout is exactly a grid step of these terms and the
///   transaction equals
///   the CET rebuilt from terms, the two agreed funding outpoints
///   (in order), prevouts and fee — so a tampered payout, fee, a
///   CET pre-signed over foreign outpoints (another vault's
///   funding outputs at the same address), or an
///   already-witnessed transaction is refused rather than
///   completed into a spend of the wrong lock;
/// * the adaptor point is the announcement's point for this step's
///   outcome message, and both adaptor signatures verify against it;
/// * the CET is relayable as built: a nonzero fee and every output
///   above the P2TR dust limit. Under the fee waterfall the floor
///   CET completes as a single user output of `2C - fee`; a set
///   pre-signed with a zero requested fee is still refused here
///   rather than handed to the operator dead;
/// * each adapted signature verifies as a plain BIP-340 signature
///   over its input sighash under the Taproot-tweaked aggregate
///   key. An attestation for a neighbouring step, the oracle's
///   long-term secret, or any other scalar adapts to a signature
///   that fails this check, so a wrong outcome can never produce a
///   broadcastable CET through this path.
///
/// Returns the completed transaction (212 vB for the canonical
/// vault: two key-path inputs, two P2TR outputs; the floor CET has
/// one output and measures 169 vB). Broadcasting is the caller's
/// step; nothing here touches the network.
#[allow(clippy::too_many_arguments)]
pub fn complete_presigned_cet(
    cet: &PresignedCet,
    announcement: &OracleAnnouncement,
    expected_oracle_xonly: &[u8; 32],
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    adaptation_secret: &[u8; 32],
) -> Result<Transaction, TxError> {
    check_announcement(announcement, expected_oracle_xonly, terms)?;
    check_party_keys(terms, user_pk, hp_pk, &funding_txouts)?;
    let expected = all_cets(terms)
        .into_iter()
        .find(|p| p.step == cet.payout.step)
        .filter(|p| *p == cet.payout)
        .ok_or_else(|| {
            TxError::InvalidTransaction(format!(
                "step {} payout is not a grid step of these terms",
                cet.payout.step
            ))
        })?;
    if cet.tx.input.len() != 2 {
        return Err(TxError::InvalidTransaction(format!(
            "step {} CET has {} inputs, expected 2",
            expected.step,
            cet.tx.input.len()
        )));
    }
    let rebuilt = cet_tx_two_inputs(
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        &expected,
        &terms.user_pubkey,
        &terms.hp_pubkey,
        cet.fee_sats,
    )?;
    if cet.tx != rebuilt {
        return Err(TxError::InvalidTransaction(format!(
            "step {} CET transaction does not match the rebuilt CET \
             (agreed funding outpoints, outputs or witnesses differ)",
            expected.step
        )));
    }
    require_min_relay_fee(
        &format!("step {} CET", expected.step),
        cet.fee_sats,
        estimated_signed_vsize(&cet.tx, &[66, 66]),
    )?;
    for output in cet.tx.output.iter() {
        if output.value.to_sat() <= P2TR_DUST_SATS {
            return Err(TxError::InvalidTransaction(format!(
                "step {} output {} sats is at or below the P2TR dust limit {P2TR_DUST_SATS}; it will not relay",
                expected.step,
                output.value.to_sat()
            )));
        }
    }
    let point = announcement
        .adaptor_point(&outcome_message(terms, &expected))
        .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", expected.step)))?;
    if cet.adaptor_point != point {
        return Err(TxError::InvalidTransaction(format!(
            "step {} adaptor point is not the announcement's outcome point",
            expected.step
        )));
    }
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(user_pk, hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    let mut tx = cet.tx.clone();
    for (input_index, sig) in cet.adaptor_sigs.iter().enumerate() {
        let sighash = cet_sighash_input(&cet.tx, &funding_txouts, input_index)?;
        verify_cet_adaptor(&tweaked_pk, sig, &sighash, &point).map_err(|e| {
            TxError::SigningFailed(format!(
                "step {} input {input_index} adaptor signature does not verify: {e}",
                expected.step
            ))
        })?;
        let adapted = adapt_cet_signature(sig, adaptation_secret).ok_or_else(|| {
            TxError::SigningFailed(format!(
                "step {} input {input_index} adaptor signature did not adapt",
                expected.step
            ))
        })?;
        verify_cet_signature(&tweaked_pk, &adapted, &sighash).map_err(|e| {
            TxError::SigningFailed(format!(
                "step {} input {input_index} adapted signature does not verify — wrong attestation outcome: {e}",
                expected.step
            ))
        })?;
        let sig_bytes: [u8; 64] =
            secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array();
        tx.input[input_index].witness = bitcoin::Witness::from_slice(&[sig_bytes]);
    }
    Ok(tx)
}

/// Shared core of the completed-exit gates below: a broadcast-ready
/// exit transaction received from a keeper, the counterparty, or
/// local storage after a restart must be exactly the agreed exit
/// with valid witnesses — nothing else reaches broadcast or the
/// ledger. The witness-stripped transaction must equal the rebuilt
/// exit (outpoints in order, locktime, sequences, scriptSigs,
/// outputs), and every witness must be exactly one 64-byte key-path
/// signature (`SIGHASH_DEFAULT`; a 65th sighash byte, e.g. a weaker
/// sighash type, is refused) verifying over its input sighash under
/// the Taproot-tweaked aggregate key. No secrets are needed.
fn verify_completed_exit(
    tx: &Transaction,
    rebuilt: &Transaction,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    funding_txouts: &[&TxOut],
    label: &str,
) -> Result<(), TxError> {
    let mut stripped = tx.clone();
    for input in stripped.input.iter_mut() {
        input.witness = bitcoin::Witness::new();
    }
    if stripped != *rebuilt {
        return Err(TxError::InvalidTransaction(format!(
            "completed {label} does not match the rebuilt {label} (outpoints, locktime, sequences, scriptSigs or outputs differ)"
        )));
    }
    let tweaked_pk = PublicKey::from_slice(&tweaked_aggregate_pubkey(user_pk, hp_pk)?)
        .map_err(|e| TxError::InvalidKeys(format!("bad tweaked aggregate key: {e}")))?;
    for (input_index, input) in tx.input.iter().enumerate() {
        if input.witness.len() != 1 || input.witness[0].len() != 64 {
            return Err(TxError::InvalidTransaction(format!(
                "completed {label} input {input_index} witness is not one 64-byte key-path signature"
            )));
        }
        let sig = LiftedSignature::from_bytes(&input.witness[0]).map_err(|e| {
            TxError::SigningFailed(format!(
                "completed {label} input {input_index} witness is not a signature: {e:?}"
            ))
        })?;
        let sighash = cet_sighash_input(tx, funding_txouts, input_index)?;
        verify_cet_signature(&tweaked_pk, &sig, &sighash).map_err(|e| {
            TxError::SigningFailed(format!(
                "completed {label} input {input_index} signature does not verify: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Verify a completed (broadcast-ready) CET received from whoever
/// completed it, before broadcasting it or recording the settlement:
/// the payout must be exactly a grid step of these terms, the
/// effective waterfall fee must be nonzero and match the agreed
/// requested fee, and the transaction must pass
/// `verify_completed_exit` against the CET rebuilt from the terms,
/// the two agreed funding outpoints (in order), prevouts and fee.
/// A neighbouring step, a one-satoshi payout move, a redirected or
/// dust output, swapped inputs, an unsigned or half-signed copy, a
/// corrupted witness, or a 65-byte witness carrying a weaker sighash
/// byte all refuse. This proves the transaction is the agreed CET
/// for the expected step with valid witnesses; that the oracle
/// attested that step is the attestation check's job, not this
/// gate's.
#[allow(clippy::too_many_arguments)]
pub fn verify_completed_cet(
    tx: &Transaction,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    expected_payout: &CetPayout,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    fee_sats: u64,
) -> Result<(), TxError> {
    check_party_keys(terms, user_pk, hp_pk, &funding_txouts)?;
    let expected = all_cets(terms)
        .into_iter()
        .find(|p| p.step == expected_payout.step)
        .filter(|p| p == expected_payout)
        .ok_or_else(|| {
            TxError::InvalidTransaction(format!(
                "step {} payout is not a grid step of these terms",
                expected_payout.step
            ))
        })?;
    require_min_relay_fee(
        &format!("step {} CET", expected.step),
        cet_fee_sats(&expected, fee_sats),
        tx.vsize() as u64,
    )?;
    let rebuilt = cet_tx_two_inputs(
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        &expected,
        &terms.user_pubkey,
        &terms.hp_pubkey,
        fee_sats,
    )?;
    verify_completed_exit(
        tx,
        &rebuilt,
        user_pk,
        hp_pk,
        &[funding_txouts[0], funding_txouts[1]],
        "CET",
    )
}

/// Verify a completed (broadcast-ready) joint refund received from
/// whoever completed it, before broadcasting it: the agreed total
/// fee must be nonzero, and the transaction must pass
/// `verify_completed_exit` against the refund rebuilt from the
/// terms, the two agreed funding outpoints (in order), prevouts,
/// locktime and per-side fee shares. An earlier locktime, a final
/// sequence disabling `nLockTime`, a one-satoshi shave or redirect,
/// an unsigned or corrupted witness, or a 65-byte witness all
/// refuse. No locktime-window check runs here: completion happens
/// at or after the locktime, and the window was enforced at signing
/// and pre-funding verification; broadcasting only at or after the
/// locktime height remains the caller's step.
#[allow(clippy::too_many_arguments)]
pub fn verify_completed_refund(
    tx: &Transaction,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    user_funding_outpoint: OutPoint,
    hp_funding_outpoint: OutPoint,
    funding_txouts: [&TxOut; 2],
    expected_locktime: u32,
    expected_user_fee_sats: u64,
    expected_hp_fee_sats: u64,
) -> Result<(), TxError> {
    check_party_keys(terms, user_pk, hp_pk, &funding_txouts)?;
    require_min_relay_fee(
        "joint refund",
        expected_user_fee_sats.saturating_add(expected_hp_fee_sats),
        TWO_INPUT_EXIT_SIGNED_VSIZE,
    )?;
    let rebuilt = refund_tx_two_inputs(
        terms,
        user_funding_outpoint,
        hp_funding_outpoint,
        funding_txouts,
        expected_locktime,
        expected_user_fee_sats,
        expected_hp_fee_sats,
    )?;
    verify_completed_exit(
        tx,
        &rebuilt,
        user_pk,
        hp_pk,
        &[funding_txouts[0], funding_txouts[1]],
        "refund",
    )
}

/// Verify a completed (broadcast-ready) partial-funding refund
/// received from whoever completed it, before broadcasting it: the
/// agreed fee must be nonzero, and the transaction must pass
/// `verify_completed_exit` against the partial refund rebuilt from
/// the terms, the expected side, the agreed funding outpoint,
/// prevout, locktime and fee. The other side's refund, an earlier
/// locktime, a final sequence, a shave or redirect, an unsigned or
/// corrupted witness, or a 65-byte witness all refuse. As with the
/// joint refund, no locktime-window check runs at completion.
#[allow(clippy::too_many_arguments)]
pub fn verify_completed_partial_refund(
    tx: &Transaction,
    terms: &VaultTerms,
    user_pk: &PublicKey,
    hp_pk: &PublicKey,
    expected_side: VaultSide,
    funding_outpoint: OutPoint,
    funding_txout: &TxOut,
    expected_locktime: u32,
    expected_fee_sats: u64,
) -> Result<(), TxError> {
    check_party_keys(terms, user_pk, hp_pk, &[funding_txout])?;
    require_min_relay_fee(
        "partial refund",
        expected_fee_sats,
        PARTIAL_REFUND_SIGNED_VSIZE,
    )?;
    let rebuilt = partial_refund_tx(
        terms,
        expected_side,
        funding_outpoint,
        funding_txout,
        expected_locktime,
        expected_fee_sats,
    )?;
    verify_completed_exit(
        tx,
        &rebuilt,
        user_pk,
        hp_pk,
        &[funding_txout],
        "partial refund",
    )
}

/// Signings in one vault-setup exchange, per party: both inputs of
/// all 301 CETs, both inputs of the joint refund, and the two
/// partial-funding refunds (user side, then HP side).
pub const SETUP_SIGNING_COUNT: usize = CET_COUNT * 2 + 4;

/// One party's public nonces for the setup exchange, in signing
/// order: CET step 0 input 0, step 0 input 1, ..., step 300
/// input 1, joint refund inputs 0 and 1, user partial refund,
/// HP partial refund. Sent to the counterparty; contains no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPubNonces {
    pub nonces: Vec<[u8; 66]>,
}

/// One party's partial signatures for the setup exchange, in the
/// same order as `VaultPubNonces`. Sent to the counterparty (or a
/// coordinator) for `aggregate_vault_signatures`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPartialSignatures {
    pub partials: Vec<[u8; 32]>,
}

/// The agreed setup parameters both sessions and the aggregator
/// bind to. Every sighash and outcome point is re-derived from
/// these, never taken from counterparty bytes.
#[derive(Debug, Clone)]
pub struct VaultSetupParams {
    pub announcement: OracleAnnouncement,
    /// The oracle x-only key pinned for this vault at `propose`
    /// (the ledger's recorded key). `announcement` must be under
    /// exactly this key; see `check_announcement`.
    pub expected_oracle_xonly: [u8; 32],
    pub terms: VaultTerms,
    pub user_funding_outpoint: OutPoint,
    pub hp_funding_outpoint: OutPoint,
    pub user_funding_txout: TxOut,
    pub hp_funding_txout: TxOut,
    pub cet_fee_sats: u64,
    pub refund_locktime: u32,
    pub refund_user_fee_sats: u64,
    pub refund_hp_fee_sats: u64,
    pub partial_refund_user_fee_sats: u64,
    pub partial_refund_hp_fee_sats: u64,
    pub current_height: u32,
    pub now: u64,
}

/// One setup signing: sighash plus outcome adaptor point for CET
/// jobs (`None` for the plain refund jobs).
type SigningJob = ([u8; 32], Option<[u8; 33]>);

impl VaultSetupParams {
    fn funding_txouts(&self) -> [&TxOut; 2] {
        [&self.user_funding_txout, &self.hp_funding_txout]
    }

    fn party_keys(&self) -> Result<(PublicKey, PublicKey), TxError> {
        let user_pk = PublicKey::from_slice(&self.terms.user_pubkey)
            .map_err(|e| TxError::InvalidKeys(format!("terms user key: {e}")))?;
        let hp_pk = PublicKey::from_slice(&self.terms.hp_pubkey)
            .map_err(|e| TxError::InvalidKeys(format!("terms HP key: {e}")))?;
        Ok((user_pk, hp_pk))
    }

    /// Everything that must hold before any nonce exists: a
    /// non-degenerate announcement, party keys and funding scripts
    /// matching the terms, the refund locktime meaning the spec
    /// section 4.3 timeout, and every transaction of the exchange
    /// buildable under the agreed fees.
    fn validate(&self) -> Result<(PublicKey, PublicKey), TxError> {
        // Every exit of the exchange must relay as signed, at or
        // above the minimum relay fee rate for its signed size —
        // a merely nonzero fee (1 sat on a 212 vB CET) is as dead
        // as a zero fee. The completion gates refuse it too, but
        // by then funding is locked in the 2-of-2 and the dead
        // exit is the only one there is; refuse here, before any
        // nonce exists (and on decode, before a stored dead set
        // is trusted).
        for (what, fee, vsize) in [
            ("CET grid", self.cet_fee_sats, TWO_INPUT_EXIT_SIGNED_VSIZE),
            (
                "joint refund",
                self.refund_user_fee_sats
                    .saturating_add(self.refund_hp_fee_sats),
                TWO_INPUT_EXIT_SIGNED_VSIZE,
            ),
            (
                "user partial refund",
                self.partial_refund_user_fee_sats,
                PARTIAL_REFUND_SIGNED_VSIZE,
            ),
            (
                "HP partial refund",
                self.partial_refund_hp_fee_sats,
                PARTIAL_REFUND_SIGNED_VSIZE,
            ),
        ] {
            require_min_relay_fee(what, fee, vsize)?;
        }
        check_announcement(&self.announcement, &self.expected_oracle_xonly, &self.terms)?;
        let (user_pk, hp_pk) = self.party_keys()?;
        check_party_keys(&self.terms, &user_pk, &hp_pk, &self.funding_txouts())?;
        validate_refund_locktime(
            &self.terms,
            self.refund_locktime,
            self.current_height,
            self.now,
        )?;
        refund_tx_two_inputs(
            &self.terms,
            self.user_funding_outpoint,
            self.hp_funding_outpoint,
            self.funding_txouts(),
            self.refund_locktime,
            self.refund_user_fee_sats,
            self.refund_hp_fee_sats,
        )?;
        partial_refund_tx(
            &self.terms,
            VaultSide::User,
            self.user_funding_outpoint,
            &self.user_funding_txout,
            self.refund_locktime,
            self.partial_refund_user_fee_sats,
        )?;
        partial_refund_tx(
            &self.terms,
            VaultSide::Hp,
            self.hp_funding_outpoint,
            &self.hp_funding_txout,
            self.refund_locktime,
            self.partial_refund_hp_fee_sats,
        )?;
        Ok((user_pk, hp_pk))
    }

    /// The 606 (sighash, adaptor point) jobs in signing order.
    /// CET jobs carry their step's outcome point; refund jobs are
    /// plain (`None`).
    fn signing_jobs(&self) -> Result<Vec<SigningJob>, TxError> {
        let mut jobs = Vec::with_capacity(SETUP_SIGNING_COUNT);
        for payout in all_cets(&self.terms) {
            let tx = cet_tx_two_inputs(
                self.user_funding_outpoint,
                self.hp_funding_outpoint,
                self.funding_txouts(),
                &payout,
                &self.terms.user_pubkey,
                &self.terms.hp_pubkey,
                self.cet_fee_sats,
            )?;
            let point = self
                .announcement
                .adaptor_point(&outcome_message(&self.terms, &payout))
                .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", payout.step)))?;
            for input_index in 0..2 {
                jobs.push((
                    cet_sighash_input(&tx, &self.funding_txouts(), input_index)?,
                    Some(point),
                ));
            }
        }
        let refund = refund_tx_two_inputs(
            &self.terms,
            self.user_funding_outpoint,
            self.hp_funding_outpoint,
            self.funding_txouts(),
            self.refund_locktime,
            self.refund_user_fee_sats,
            self.refund_hp_fee_sats,
        )?;
        for input_index in 0..2 {
            jobs.push((
                cet_sighash_input(&refund, &self.funding_txouts(), input_index)?,
                None,
            ));
        }
        for (side, outpoint, txout, fee) in [
            (
                VaultSide::User,
                self.user_funding_outpoint,
                &self.user_funding_txout,
                self.partial_refund_user_fee_sats,
            ),
            (
                VaultSide::Hp,
                self.hp_funding_outpoint,
                &self.hp_funding_txout,
                self.partial_refund_hp_fee_sats,
            ),
        ] {
            let tx = partial_refund_tx(
                &self.terms,
                side,
                outpoint,
                txout,
                self.refund_locktime,
                fee,
            )?;
            jobs.push((cet_sighash_input(&tx, &[txout], 0)?, None));
        }
        Ok(jobs)
    }
}

/// Parse and sanity-check a received public-nonce set: exactly the
/// 606 setup signings, every nonce a valid pair of points, and no
/// nonce repeated inside the set (a repeated public nonce across
/// two messages is the classic MuSig2 key-leak shape; refuse to
/// sign or aggregate next to it rather than help complete it).
fn parse_pubnonces(nonces: &VaultPubNonces, whose: &str) -> Result<Vec<PubNonce>, TxError> {
    if nonces.nonces.len() != SETUP_SIGNING_COUNT {
        return Err(TxError::InvalidTransaction(format!(
            "{whose} public nonces hold {} nonces, the setup exchange needs {SETUP_SIGNING_COUNT}",
            nonces.nonces.len()
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut parsed = Vec::with_capacity(nonces.nonces.len());
    for (index, bytes) in nonces.nonces.iter().enumerate() {
        if !seen.insert(*bytes) {
            return Err(TxError::InvalidKeys(format!(
                "{whose} public nonce at signing {index} repeats an earlier nonce"
            )));
        }
        parsed.push(PubNonce::from_bytes(bytes).map_err(|e| {
            TxError::InvalidKeys(format!(
                "{whose} public nonce at signing {index} is invalid: {e}"
            ))
        })?);
    }
    Ok(parsed)
}

/// One party's half of the vault-setup co-signing: the real
/// two-party flow the both-secrets helpers
/// (`presign_all_cets_two_inputs`, `sign_refund_tx_two_inputs`,
/// `sign_partial_refund_tx`) shortcut by holding both party
/// secrets in one process. In the real setup neither side ever
/// holds the other's secret, so until now the setup exchange had
/// no code path at all — only the receiving gates
/// (`verify_presigned_cets`, `verify_signed_refund`,
/// `verify_signed_partial_refund`) assumed a set signed somehow.
///
/// Flow: each party calls `begin_vault_signing` with only its own
/// secret and sends the returned `VaultPubNonces` to the other;
/// each then calls `sign` with the counterparty's public nonces
/// and sends back its `VaultPartialSignatures`; either side (or a
/// coordinator holding neither key) calls
/// `aggregate_vault_signatures` to obtain the pre-signed CET grid,
/// the co-signed joint refund, and both partial refunds, already
/// passed through the secret-free receiving gates.
///
/// The session is bound at creation to the agreed
/// `VaultSetupParams`: `sign` re-derives every sighash and outcome
/// point from those, so a counterparty cannot get this party to
/// partial-sign a different split, fee, or refund by handing it
/// different bytes — the only counterparty input is public
/// nonces, and a copied or repeated nonce is refused. `sign`
/// consumes the session, so its secret nonces can never sign
/// twice. The seed must still be fresh secret randomness per
/// vault/session: restarting a session with the same seed against
/// a different counterparty nonce set would reuse secret nonces
/// across different aggregate nonces.
pub struct VaultSigningSession {
    party: VaultSide,
    sk: SecretKey,
    params: VaultSetupParams,
    secnonces: Vec<SecNonce>,
    own_pubnonces: VaultPubNonces,
}

/// Begin one party's vault-setup signing session (see
/// `VaultSigningSession`). Returns the session and the public
/// nonces to send to the counterparty. The secret must be the
/// terms' key for the claimed role and the parameters must pass
/// `VaultSetupParams::validate` — all checked before any nonce is
/// generated, so a session that exists is bound to an agreed,
/// signable setup. A zero seed is refused: a predictable seed
/// makes the nonces predictable, which leaks the key from a
/// single partial.
pub fn begin_vault_signing(
    party: VaultSide,
    sk: &SecretKey,
    params: VaultSetupParams,
    seed: [u8; 32],
) -> Result<(VaultSigningSession, VaultPubNonces), TxError> {
    if seed == [0u8; 32] {
        return Err(TxError::SigningFailed(
            "master nonce seed must be nonzero secret randomness".into(),
        ));
    }
    params.validate()?;
    let own_pk = PublicKey::from_secret_key(&Secp256k1::new(), sk);
    if own_pk.serialize() != *party.pubkey(&params.terms) {
        return Err(TxError::InvalidKeys(format!(
            "{} secret does not match the {} key in the terms",
            party.label(),
            party.label()
        )));
    }
    let mut secnonces = Vec::with_capacity(SETUP_SIGNING_COUNT);
    let mut pubnonces = Vec::with_capacity(SETUP_SIGNING_COUNT);
    for index in 0..SETUP_SIGNING_COUNT {
        let mut hasher = Sha256::new();
        hasher.update(b"SATD-SETUP-NONCE-SEED-v1");
        hasher.update(seed);
        hasher.update(params.terms.vault_id);
        hasher.update((index as u32).to_be_bytes());
        let derived: [u8; 32] = hasher.finalize().into();
        let secnonce = SecNonce::build_with_pubkey(derived, own_pk).build();
        pubnonces.push(secnonce.public_nonce().serialize());
        secnonces.push(secnonce);
    }
    let own_pubnonces = VaultPubNonces { nonces: pubnonces };
    let session = VaultSigningSession {
        party,
        sk: *sk,
        params,
        secnonces,
        own_pubnonces: own_pubnonces.clone(),
    };
    Ok((session, own_pubnonces))
}

impl VaultSigningSession {
    /// This party's public nonces, as sent to the counterparty.
    pub fn pubnonces(&self) -> VaultPubNonces {
        self.own_pubnonces.clone()
    }

    /// Produce this party's partial signatures against the
    /// counterparty's public nonces, consuming the session (its
    /// secret nonces sign exactly once). Every sighash and oracle
    /// outcome point is re-derived from the parameters the session
    /// was bound to at creation; the counterparty's nonces must be
    /// the full 606-signing set, valid, unrepeated, and not a copy
    /// of this party's own. Each partial is verified before it is
    /// returned, so a bad partial fails here, named by signing
    /// index.
    pub fn sign(self, counterparty: &VaultPubNonces) -> Result<VaultPartialSignatures, TxError> {
        let counter = parse_pubnonces(counterparty, "counterparty")?;
        let own_set: std::collections::HashSet<[u8; 66]> =
            self.own_pubnonces.nonces.iter().copied().collect();
        for (index, bytes) in counterparty.nonces.iter().enumerate() {
            if own_set.contains(bytes) {
                return Err(TxError::InvalidKeys(format!(
                    "counterparty public nonce at signing {index} copies this party's own nonce"
                )));
            }
        }
        let (user_pk, hp_pk) = self.params.validate()?;
        let own_pk = match self.party {
            VaultSide::User => user_pk,
            VaultSide::Hp => hp_pk,
        };
        let ctx = tweaked_key_agg_context(&user_pk, &hp_pk)?;
        let scalar: Scalar = self.sk.into();
        let jobs = self.params.signing_jobs()?;
        let mut partials = Vec::with_capacity(jobs.len());
        for (index, ((sighash, point), (secnonce, counter_nonce))) in jobs
            .into_iter()
            .zip(self.secnonces.into_iter().zip(counter.iter()))
            .enumerate()
        {
            let own_nonce = secnonce.public_nonce();
            let aggnonce = AggNonce::sum([&own_nonce, counter_nonce]);
            let partial: PartialSignature = match point {
                Some(point_bytes) => {
                    let adaptor_point = Point::from_slice(&point_bytes).map_err(|e| {
                        TxError::InvalidKeys(format!("bad adaptor point at signing {index}: {e:?}"))
                    })?;
                    let partial = sign_partial_adaptor(
                        &ctx,
                        scalar,
                        secnonce,
                        &aggnonce,
                        adaptor_point,
                        sighash,
                    )
                    .map_err(|e| {
                        TxError::SigningFailed(format!(
                            "partial signing failed at signing {index}: {e:?}"
                        ))
                    })?;
                    verify_partial_adaptor(
                        &ctx,
                        partial,
                        &aggnonce,
                        adaptor_point,
                        own_pk,
                        &own_nonce,
                        sighash,
                    )
                    .map_err(|e| {
                        TxError::SigningFailed(format!(
                            "own partial rejected at signing {index}: {e:?}"
                        ))
                    })?;
                    partial
                }
                None => {
                    let partial = sign_partial_plain(&ctx, scalar, secnonce, &aggnonce, sighash)
                        .map_err(|e| {
                            TxError::SigningFailed(format!(
                                "partial signing failed at signing {index}: {e:?}"
                            ))
                        })?;
                    verify_partial_plain(&ctx, partial, &aggnonce, own_pk, &own_nonce, sighash)
                        .map_err(|e| {
                            TxError::SigningFailed(format!(
                                "own partial rejected at signing {index}: {e:?}"
                            ))
                        })?;
                    partial
                }
            };
            partials.push(partial.serialize());
        }
        Ok(VaultPartialSignatures { partials })
    }
}

/// Aggregate both parties' partial signatures into the pre-signed
/// CET grid, the co-signed joint refund, and both partial
/// refunds — with no secrets at all, so either party (or a
/// coordinator holding neither key) can run it. Every partial is
/// verified against its party's key and public nonce before
/// aggregation, so a forged or misattributed partial is refused
/// by party and signing index instead of surfacing as a bad
/// aggregate; the two nonce sets must be complete, unrepeated,
/// and disjoint. The result is passed through
/// `verify_presigned_cets`, `verify_signed_refund`, and
/// `verify_signed_partial_refund` (both sides) before it is
/// returned: what comes back is exactly the set the receiving
/// gates accept, ready to hold before either funding transaction
/// is broadcast.
pub fn aggregate_vault_signatures(
    params: &VaultSetupParams,
    user_pubnonces: &VaultPubNonces,
    hp_pubnonces: &VaultPubNonces,
    user_partials: &VaultPartialSignatures,
    hp_partials: &VaultPartialSignatures,
) -> Result<(Vec<PresignedCet>, SignedRefund, [SignedPartialRefund; 2]), TxError> {
    let (user_pk, hp_pk) = params.validate()?;
    let user_nonces = parse_pubnonces(user_pubnonces, "user")?;
    let hp_nonces = parse_pubnonces(hp_pubnonces, "HP")?;
    let user_set: std::collections::HashSet<[u8; 66]> =
        user_pubnonces.nonces.iter().copied().collect();
    for bytes in hp_pubnonces.nonces.iter() {
        if user_set.contains(bytes) {
            return Err(TxError::InvalidKeys(
                "HP public nonce copies a user public nonce".into(),
            ));
        }
    }
    for (whose, partials) in [("user", user_partials), ("HP", hp_partials)] {
        if partials.partials.len() != SETUP_SIGNING_COUNT {
            return Err(TxError::InvalidTransaction(format!(
                "{whose} partial signatures hold {} partials, the setup exchange needs {SETUP_SIGNING_COUNT}",
                partials.partials.len()
            )));
        }
    }
    let ctx = tweaked_key_agg_context(&user_pk, &hp_pk)?;
    let jobs = params.signing_jobs()?;
    // Aggregate every signing first, in order; the structures
    // below only slice the verified aggregates.
    let mut adaptor_sigs: Vec<AdaptorSignature> = Vec::with_capacity(CET_COUNT * 2);
    let mut plain_sigs: Vec<LiftedSignature> = Vec::with_capacity(4);
    for (index, (sighash, point)) in jobs.into_iter().enumerate() {
        let aggnonce = AggNonce::sum([&user_nonces[index], &hp_nonces[index]]);
        let mut partials = Vec::with_capacity(2);
        for (whose, pk, nonce, bytes) in [
            (
                "user",
                user_pk,
                &user_nonces[index],
                &user_partials.partials[index],
            ),
            ("HP", hp_pk, &hp_nonces[index], &hp_partials.partials[index]),
        ] {
            let partial: PartialSignature = MaybeScalar::from_slice(bytes).map_err(|e| {
                TxError::InvalidKeys(format!(
                    "{whose} partial signature at signing {index} is invalid: {e}"
                ))
            })?;
            match point {
                Some(point_bytes) => {
                    let adaptor_point = Point::from_slice(&point_bytes).map_err(|e| {
                        TxError::InvalidKeys(format!("bad adaptor point at signing {index}: {e:?}"))
                    })?;
                    verify_partial_adaptor(
                        &ctx,
                        partial,
                        &aggnonce,
                        adaptor_point,
                        pk,
                        nonce,
                        sighash,
                    )
                    .map_err(|e| {
                        TxError::SigningFailed(format!(
                            "{whose} partial rejected at signing {index}: {e:?}"
                        ))
                    })?;
                }
                None => {
                    verify_partial_plain(&ctx, partial, &aggnonce, pk, nonce, sighash).map_err(
                        |e| {
                            TxError::SigningFailed(format!(
                                "{whose} partial rejected at signing {index}: {e:?}"
                            ))
                        },
                    )?;
                }
            }
            partials.push(partial);
        }
        match point {
            Some(point_bytes) => {
                let adaptor_point = Point::from_slice(&point_bytes).map_err(|e| {
                    TxError::InvalidKeys(format!("bad adaptor point at signing {index}: {e:?}"))
                })?;
                adaptor_sigs.push(
                    aggregate_adaptor_partials(&ctx, &aggnonce, adaptor_point, partials, sighash)
                        .map_err(|e| {
                        TxError::SigningFailed(format!(
                            "aggregation failed at signing {index}: {e:?}"
                        ))
                    })?,
                );
            }
            None => {
                plain_sigs.push(
                    aggregate_plain_partials::<_, LiftedSignature>(
                        &ctx, &aggnonce, partials, sighash,
                    )
                    .map_err(|e| {
                        TxError::SigningFailed(format!(
                            "aggregation failed at signing {index}: {e:?}"
                        ))
                    })?,
                );
            }
        }
    }

    let mut presigned = Vec::with_capacity(CET_COUNT);
    for (i, payout) in all_cets(&params.terms).into_iter().enumerate() {
        let tx = cet_tx_two_inputs(
            params.user_funding_outpoint,
            params.hp_funding_outpoint,
            params.funding_txouts(),
            &payout,
            &params.terms.user_pubkey,
            &params.terms.hp_pubkey,
            params.cet_fee_sats,
        )?;
        let point = params
            .announcement
            .adaptor_point(&outcome_message(&params.terms, &payout))
            .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", payout.step)))?;
        presigned.push(PresignedCet {
            payout,
            tx,
            adaptor_sigs: [adaptor_sigs[2 * i], adaptor_sigs[2 * i + 1]],
            adaptor_point: point,
            fee_sats: cet_fee_sats(&payout, params.cet_fee_sats),
        });
    }
    let refund = SignedRefund {
        tx: refund_tx_two_inputs(
            &params.terms,
            params.user_funding_outpoint,
            params.hp_funding_outpoint,
            params.funding_txouts(),
            params.refund_locktime,
            params.refund_user_fee_sats,
            params.refund_hp_fee_sats,
        )?,
        signatures: [plain_sigs[0], plain_sigs[1]],
        locktime: params.refund_locktime,
        user_fee_sats: params.refund_user_fee_sats,
        hp_fee_sats: params.refund_hp_fee_sats,
    };
    let partial_refunds = [
        SignedPartialRefund {
            tx: partial_refund_tx(
                &params.terms,
                VaultSide::User,
                params.user_funding_outpoint,
                &params.user_funding_txout,
                params.refund_locktime,
                params.partial_refund_user_fee_sats,
            )?,
            signature: plain_sigs[2],
            side: VaultSide::User,
            locktime: params.refund_locktime,
            fee_sats: params.partial_refund_user_fee_sats,
        },
        SignedPartialRefund {
            tx: partial_refund_tx(
                &params.terms,
                VaultSide::Hp,
                params.hp_funding_outpoint,
                &params.hp_funding_txout,
                params.refund_locktime,
                params.partial_refund_hp_fee_sats,
            )?,
            signature: plain_sigs[3],
            side: VaultSide::Hp,
            locktime: params.refund_locktime,
            fee_sats: params.partial_refund_hp_fee_sats,
        },
    ];

    verify_presigned_cets(
        &presigned,
        &params.announcement,
        &params.expected_oracle_xonly,
        &params.terms,
        &user_pk,
        &hp_pk,
        params.user_funding_outpoint,
        params.hp_funding_outpoint,
        params.funding_txouts(),
        params.cet_fee_sats,
    )?;
    verify_signed_refund(
        &refund,
        &params.terms,
        &user_pk,
        &hp_pk,
        params.user_funding_outpoint,
        params.hp_funding_outpoint,
        params.funding_txouts(),
        params.refund_locktime,
        params.refund_user_fee_sats,
        params.refund_hp_fee_sats,
        params.current_height,
        params.now,
    )?;
    for (partial, side, outpoint, txout, fee) in [
        (
            &partial_refunds[0],
            VaultSide::User,
            params.user_funding_outpoint,
            &params.user_funding_txout,
            params.partial_refund_user_fee_sats,
        ),
        (
            &partial_refunds[1],
            VaultSide::Hp,
            params.hp_funding_outpoint,
            &params.hp_funding_txout,
            params.partial_refund_hp_fee_sats,
        ),
    ] {
        verify_signed_partial_refund(
            partial,
            &params.terms,
            &user_pk,
            &hp_pk,
            side,
            outpoint,
            txout,
            params.refund_locktime,
            fee,
            params.current_height,
            params.now,
        )?;
    }
    Ok((presigned, refund, partial_refunds))
}

/// Wire/storage encoding for the vault-setup exchange,
/// 2026-12-13: until now `VaultPubNonces`,
/// `VaultPartialSignatures`, and the aggregated pre-signed set
/// existed only as in-process values, so the two-party flow could
/// not actually cross between machines, and the pre-signed CET
/// grid could not be persisted before the funding transactions
/// are broadcast — a process restart after funding would lose
/// every CET and both refunds, leaving only the refund timelock
/// with no co-signed transaction to spend it. This is the same
/// shape the DLC specification's contract messages use (the
/// accept/sign messages carry one adaptor signature per CET plus
/// the refund signature, the receiver rebuilds the transaction
/// set from the agreed terms, and funding must not broadcast
/// before a valid sign message is held), adapted to this
/// prototype's MuSig2/Schnorr adaptor signatures and two-input
/// vault; it is not wire-compatible with the ECDSA-based DLC
/// specification.
///
/// Format (all integers big-endian, txids in consensus/internal
/// byte order, exact length, no optional or trailing fields):
/// magic `SAT1`, one kind byte (1 = public nonces, 2 = partial
/// signatures, 3 = pre-signed setup), then a header binding the
/// bytes to one vault (and, for kinds 1-2, one party role), then
/// fixed-size records in signing order. Decoding is fail-closed:
/// wrong magic/kind, another vault's id, the other party's role
/// byte, a truncated or over-long buffer, an invalid or repeated
/// public nonce, and a zero or out-of-range partial scalar are
/// all refused by name. Kind 3 stores only what cannot be
/// re-derived — the 602 CET adaptor signatures (65 bytes each),
/// the two joint-refund signatures, and the two partial-refund
/// signatures (64 bytes each) — plus the public parameters
/// needed to rebuild (oracle announcement, both funding
/// outpoints, CET fee, refund locktime and fee shares, and the
/// setup clock the locktime window was judged against: the
/// signatures bind the locktime itself, so a tampered clock
/// alone cannot move the refund, and a tampered locktime fails
/// signature verification). Payouts, transactions, adaptor
/// points, and funding prevouts are rebuilt from the terms, and
/// the decoded set is returned only after `verify_presigned_cets`,
/// `verify_signed_refund`, and both
/// `verify_signed_partial_refund` gates accept it, so a corrupted
/// or swapped stored signature is refused at load, not at
/// settlement. The encoding carries no secret material.
const SETUP_MAGIC: &[u8; 4] = b"SAT1";
const SETUP_KIND_PUBNONCES: u8 = 1;
const SETUP_KIND_PARTIALS: u8 = 2;
const SETUP_KIND_PRESIGNED: u8 = 3;
/// Magic + kind + vault id + party role.
const SETUP_PARTY_HEADER_LEN: usize = 38;
/// Kind-3 header: magic/kind/vault id, announcement (2 x-only
/// keys), both funding outpoints (txid + vout), CET fee, refund
/// locktime, four refund fee shares, setup height and time.
const SETUP_PRESIGNED_HEADER_LEN: usize = 229;

fn side_tag(party: VaultSide) -> u8 {
    match party {
        VaultSide::User => 0,
        VaultSide::Hp => 1,
    }
}

fn check_terms_for_setup(terms: &VaultTerms) -> Result<(), TxError> {
    terms
        .validate()
        .map_err(|e| TxError::InvalidTransaction(format!("vault terms do not re-derive: {e}")))
}

fn setup_party_header(kind: u8, party: VaultSide, terms: &VaultTerms) -> Vec<u8> {
    let mut out = Vec::with_capacity(SETUP_PARTY_HEADER_LEN);
    out.extend_from_slice(SETUP_MAGIC);
    out.push(kind);
    out.extend_from_slice(&terms.vault_id);
    out.push(side_tag(party));
    out
}

fn check_setup_party_header(
    bytes: &[u8],
    kind: u8,
    what: &str,
    party: VaultSide,
    terms: &VaultTerms,
    expected_len: usize,
) -> Result<(), TxError> {
    if bytes.len() != expected_len {
        return Err(TxError::InvalidTransaction(format!(
            "{what} message is {} bytes, the exact encoding is {expected_len}",
            bytes.len()
        )));
    }
    if &bytes[..4] != SETUP_MAGIC {
        return Err(TxError::InvalidTransaction(format!(
            "{what} message does not start with the SAT1 magic"
        )));
    }
    if bytes[4] != kind {
        return Err(TxError::InvalidTransaction(format!(
            "{what} message carries kind byte {}, expected {kind}",
            bytes[4]
        )));
    }
    check_terms_for_setup(terms)?;
    if bytes[5..37] != terms.vault_id {
        return Err(TxError::InvalidTransaction(format!(
            "{what} message is bound to a different vault id"
        )));
    }
    if bytes[37] != side_tag(party) {
        return Err(TxError::InvalidTransaction(format!(
            "{what} message is bound to the other party's role, not the {}",
            party.label()
        )));
    }
    Ok(())
}

/// Encode one party's public nonces (the round-1 setup message)
/// for transport or storage, bound to this vault and party role.
/// Refuses a nonce set `sign`/`aggregate_vault_signatures` would
/// refuse (wrong count, invalid or repeated nonce) rather than
/// encoding garbage for the counterparty to reject.
pub fn encode_vault_pubnonces(
    party: VaultSide,
    terms: &VaultTerms,
    nonces: &VaultPubNonces,
) -> Result<Vec<u8>, TxError> {
    check_terms_for_setup(terms)?;
    parse_pubnonces(nonces, party.label())?;
    let mut out = setup_party_header(SETUP_KIND_PUBNONCES, party, terms);
    for nonce in &nonces.nonces {
        out.extend_from_slice(nonce);
    }
    Ok(out)
}

/// Decode a received round-1 message. The caller states which
/// vault and which party it expects; bytes bound to another
/// vault or role, or carrying an invalid/repeated nonce, are
/// refused before they can reach `VaultSigningSession::sign`.
pub fn decode_vault_pubnonces(
    bytes: &[u8],
    party: VaultSide,
    terms: &VaultTerms,
) -> Result<VaultPubNonces, TxError> {
    let expected_len = SETUP_PARTY_HEADER_LEN + SETUP_SIGNING_COUNT * 66;
    check_setup_party_header(
        bytes,
        SETUP_KIND_PUBNONCES,
        "public-nonce",
        party,
        terms,
        expected_len,
    )?;
    let mut nonces = Vec::with_capacity(SETUP_SIGNING_COUNT);
    for i in 0..SETUP_SIGNING_COUNT {
        let start = SETUP_PARTY_HEADER_LEN + i * 66;
        nonces.push(
            bytes[start..start + 66]
                .try_into()
                .expect("66-byte nonce slice"),
        );
    }
    let nonces = VaultPubNonces { nonces };
    parse_pubnonces(&nonces, party.label())?;
    Ok(nonces)
}

fn check_partial_scalars(
    party: VaultSide,
    partials: &VaultPartialSignatures,
) -> Result<(), TxError> {
    if partials.partials.len() != SETUP_SIGNING_COUNT {
        return Err(TxError::InvalidTransaction(format!(
            "{} partial signatures hold {} partials, the setup exchange needs {SETUP_SIGNING_COUNT}",
            party.label(),
            partials.partials.len()
        )));
    }
    for (index, bytes) in partials.partials.iter().enumerate() {
        match MaybeScalar::from_slice(bytes) {
            Ok(MaybeScalar::Valid(_)) => {}
            Ok(MaybeScalar::Zero) => {
                return Err(TxError::InvalidKeys(format!(
                    "{} partial signature at signing {index} is the zero scalar",
                    party.label()
                )));
            }
            Err(e) => {
                return Err(TxError::InvalidKeys(format!(
                    "{} partial signature at signing {index} is invalid: {e}",
                    party.label()
                )));
            }
        }
    }
    Ok(())
}

/// Encode one party's partial signatures (the round-2 setup
/// message), bound to this vault and party role.
pub fn encode_vault_partial_signatures(
    party: VaultSide,
    terms: &VaultTerms,
    partials: &VaultPartialSignatures,
) -> Result<Vec<u8>, TxError> {
    check_terms_for_setup(terms)?;
    check_partial_scalars(party, partials)?;
    let mut out = setup_party_header(SETUP_KIND_PARTIALS, party, terms);
    for partial in &partials.partials {
        out.extend_from_slice(partial);
    }
    Ok(out)
}

/// Decode a received round-2 message, with the same binding and
/// fail-closed checks as `decode_vault_pubnonces`. A decoded
/// partial is only a well-formed nonzero scalar; that it is this
/// party's signature over the agreed transactions is still
/// proven by `aggregate_vault_signatures` before anything is
/// accepted.
pub fn decode_vault_partial_signatures(
    bytes: &[u8],
    party: VaultSide,
    terms: &VaultTerms,
) -> Result<VaultPartialSignatures, TxError> {
    let expected_len = SETUP_PARTY_HEADER_LEN + SETUP_SIGNING_COUNT * 32;
    check_setup_party_header(
        bytes,
        SETUP_KIND_PARTIALS,
        "partial-signature",
        party,
        terms,
        expected_len,
    )?;
    let mut partials = Vec::with_capacity(SETUP_SIGNING_COUNT);
    for i in 0..SETUP_SIGNING_COUNT {
        let start = SETUP_PARTY_HEADER_LEN + i * 32;
        partials.push(
            bytes[start..start + 32]
                .try_into()
                .expect("32-byte partial slice"),
        );
    }
    let partials = VaultPartialSignatures { partials };
    check_partial_scalars(party, &partials)?;
    Ok(partials)
}

/// A decoded pre-signed setup (kind 3): the agreed parameters
/// and the verified CET grid, joint refund, and partial refunds
/// rebuilt from them, ready for `complete_presigned_cet` /
/// `complete_signed_refund` / `complete_signed_partial_refund`
/// at settlement or timeout.
#[derive(Debug, Clone)]
pub struct PresignedSetup {
    pub params: VaultSetupParams,
    pub presigned: Vec<PresignedCet>,
    pub refund: SignedRefund,
    pub partial_refunds: [SignedPartialRefund; 2],
}

/// The secret-free receiving gates over a whole setup set, as
/// `aggregate_vault_signatures` runs them before returning.
fn verify_setup_set(
    params: &VaultSetupParams,
    presigned: &[PresignedCet],
    refund: &SignedRefund,
    partial_refunds: &[SignedPartialRefund; 2],
) -> Result<(), TxError> {
    let (user_pk, hp_pk) = params.party_keys()?;
    verify_presigned_cets(
        presigned,
        &params.announcement,
        &params.expected_oracle_xonly,
        &params.terms,
        &user_pk,
        &hp_pk,
        params.user_funding_outpoint,
        params.hp_funding_outpoint,
        params.funding_txouts(),
        params.cet_fee_sats,
    )?;
    verify_signed_refund(
        refund,
        &params.terms,
        &user_pk,
        &hp_pk,
        params.user_funding_outpoint,
        params.hp_funding_outpoint,
        params.funding_txouts(),
        params.refund_locktime,
        params.refund_user_fee_sats,
        params.refund_hp_fee_sats,
        params.current_height,
        params.now,
    )?;
    for (partial, side, outpoint, txout, fee) in [
        (
            &partial_refunds[0],
            VaultSide::User,
            params.user_funding_outpoint,
            &params.user_funding_txout,
            params.partial_refund_user_fee_sats,
        ),
        (
            &partial_refunds[1],
            VaultSide::Hp,
            params.hp_funding_outpoint,
            &params.hp_funding_txout,
            params.partial_refund_hp_fee_sats,
        ),
    ] {
        verify_signed_partial_refund(
            partial,
            &params.terms,
            &user_pk,
            &hp_pk,
            side,
            outpoint,
            txout,
            params.refund_locktime,
            fee,
            params.current_height,
            params.now,
        )?;
    }
    Ok(())
}

/// Encode the aggregated pre-signed setup for storage (or for
/// handing the whole set to the counterparty) before either
/// funding transaction is broadcast. The set is verified first:
/// an unverified grid or refund signature is refused rather
/// than persisted as if it were the agreed exit. Both funding
/// prevouts must be the terms-derived side funding output, the
/// only prevout the decoder rebuilds.
pub fn encode_presigned_setup(
    params: &VaultSetupParams,
    presigned: &[PresignedCet],
    refund: &SignedRefund,
    partial_refunds: &[SignedPartialRefund; 2],
) -> Result<Vec<u8>, TxError> {
    params.validate()?;
    let side_txout = side_funding_txout(&params.terms)?;
    if params.user_funding_txout != side_txout || params.hp_funding_txout != side_txout {
        return Err(TxError::InvalidTransaction(
            "funding prevouts are not the terms-derived side funding output; the stored setup rebuilds that prevout"
                .into(),
        ));
    }
    verify_setup_set(params, presigned, refund, partial_refunds)?;
    let mut out = Vec::with_capacity(SETUP_PRESIGNED_HEADER_LEN + CET_COUNT * 2 * 65 + 4 * 64);
    out.extend_from_slice(SETUP_MAGIC);
    out.push(SETUP_KIND_PRESIGNED);
    out.extend_from_slice(&params.terms.vault_id);
    out.extend_from_slice(&params.announcement.oracle_xonly);
    out.extend_from_slice(&params.announcement.nonce_xonly);
    for outpoint in [params.user_funding_outpoint, params.hp_funding_outpoint] {
        out.extend_from_slice(&outpoint.txid.to_byte_array());
        out.extend_from_slice(&outpoint.vout.to_be_bytes());
    }
    out.extend_from_slice(&params.cet_fee_sats.to_be_bytes());
    out.extend_from_slice(&params.refund_locktime.to_be_bytes());
    out.extend_from_slice(&params.refund_user_fee_sats.to_be_bytes());
    out.extend_from_slice(&params.refund_hp_fee_sats.to_be_bytes());
    out.extend_from_slice(&params.partial_refund_user_fee_sats.to_be_bytes());
    out.extend_from_slice(&params.partial_refund_hp_fee_sats.to_be_bytes());
    out.extend_from_slice(&params.current_height.to_be_bytes());
    out.extend_from_slice(&params.now.to_be_bytes());
    debug_assert_eq!(out.len(), SETUP_PRESIGNED_HEADER_LEN);
    for cet in presigned {
        for sig in &cet.adaptor_sigs {
            out.extend_from_slice(&sig.to_bytes());
        }
    }
    for sig in &refund.signatures {
        out.extend_from_slice(&sig.to_bytes());
    }
    for partial in partial_refunds {
        out.extend_from_slice(&partial.signature.to_bytes());
    }
    Ok(out)
}

/// Decode a stored pre-signed setup for this vault. Everything
/// re-derivable is rebuilt from the terms and the header
/// parameters, and the result is returned only after the
/// secret-free receiving gates accept the whole grid, the joint
/// refund, and both partial refunds: a swapped, corrupted, or
/// foreign signature, a tampered fee/locktime/outpoint/
/// announcement in the header, and a truncated or over-long
/// buffer are all refused here, while the funding transactions
/// can still be withheld — not at settlement, when the CET is
/// the only exit.
pub fn decode_presigned_setup(
    bytes: &[u8],
    terms: &VaultTerms,
    expected_oracle_xonly: &[u8; 32],
) -> Result<PresignedSetup, TxError> {
    let expected_len = SETUP_PRESIGNED_HEADER_LEN + CET_COUNT * 2 * 65 + 4 * 64;
    if bytes.len() != expected_len {
        return Err(TxError::InvalidTransaction(format!(
            "pre-signed setup is {} bytes, the exact encoding is {expected_len}",
            bytes.len()
        )));
    }
    if &bytes[..4] != SETUP_MAGIC {
        return Err(TxError::InvalidTransaction(
            "pre-signed setup does not start with the SAT1 magic".into(),
        ));
    }
    if bytes[4] != SETUP_KIND_PRESIGNED {
        return Err(TxError::InvalidTransaction(format!(
            "pre-signed setup carries kind byte {}, expected {SETUP_KIND_PRESIGNED}",
            bytes[4]
        )));
    }
    check_terms_for_setup(terms)?;
    if bytes[5..37] != terms.vault_id {
        return Err(TxError::InvalidTransaction(
            "pre-signed setup is bound to a different vault id".into(),
        ));
    }
    let announcement = OracleAnnouncement {
        oracle_xonly: bytes[37..69].try_into().expect("32-byte oracle key slice"),
        nonce_xonly: bytes[69..101].try_into().expect("32-byte nonce key slice"),
    };
    for (what, xonly) in [
        ("oracle key", announcement.oracle_xonly),
        ("oracle nonce key", announcement.nonce_xonly),
    ] {
        XOnlyPublicKey::from_byte_array(xonly).map_err(|e| {
            TxError::InvalidKeys(format!("stored {what} is not a curve point: {e}"))
        })?;
    }
    let read_outpoint = |start: usize| -> OutPoint {
        OutPoint {
            txid: bitcoin::Txid::from_byte_array(
                bytes[start..start + 32]
                    .try_into()
                    .expect("32-byte txid slice"),
            ),
            vout: u32::from_be_bytes(
                bytes[start + 32..start + 36]
                    .try_into()
                    .expect("4-byte vout slice"),
            ),
        }
    };
    let read_u64 = |start: usize| -> u64 {
        u64::from_be_bytes(bytes[start..start + 8].try_into().expect("8-byte slice"))
    };
    let read_u32 = |start: usize| -> u32 {
        u32::from_be_bytes(bytes[start..start + 4].try_into().expect("4-byte slice"))
    };
    let side_txout = side_funding_txout(terms)?;
    let params = VaultSetupParams {
        announcement,
        expected_oracle_xonly: *expected_oracle_xonly,
        terms: terms.clone(),
        user_funding_outpoint: read_outpoint(101),
        hp_funding_outpoint: read_outpoint(137),
        user_funding_txout: side_txout.clone(),
        hp_funding_txout: side_txout,
        cet_fee_sats: read_u64(173),
        refund_locktime: read_u32(181),
        refund_user_fee_sats: read_u64(185),
        refund_hp_fee_sats: read_u64(193),
        partial_refund_user_fee_sats: read_u64(201),
        partial_refund_hp_fee_sats: read_u64(209),
        current_height: read_u32(217),
        now: read_u64(221),
    };
    params.validate()?;

    let mut presigned = Vec::with_capacity(CET_COUNT);
    for (i, payout) in all_cets(terms).into_iter().enumerate() {
        let tx = cet_tx_two_inputs(
            params.user_funding_outpoint,
            params.hp_funding_outpoint,
            params.funding_txouts(),
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            params.cet_fee_sats,
        )?;
        let adaptor_point = announcement
            .adaptor_point(&outcome_message(terms, &payout))
            .map_err(|e| TxError::InvalidKeys(format!("step {}: {e}", payout.step)))?;
        let mut adaptor_sigs = Vec::with_capacity(2);
        for input_index in 0..2 {
            let start = SETUP_PRESIGNED_HEADER_LEN + (2 * i + input_index) * 65;
            adaptor_sigs.push(
                AdaptorSignature::from_bytes(&bytes[start..start + 65]).map_err(|e| {
                    TxError::InvalidKeys(format!(
                        "stored adaptor signature at step {} input {input_index} is malformed: {e:?}",
                        payout.step
                    ))
                })?,
            );
        }
        presigned.push(PresignedCet {
            payout,
            tx,
            adaptor_sigs: [adaptor_sigs[0], adaptor_sigs[1]],
            adaptor_point,
            fee_sats: cet_fee_sats(&payout, params.cet_fee_sats),
        });
    }
    let plain_sig = |index: usize, what: &str| -> Result<LiftedSignature, TxError> {
        let start = SETUP_PRESIGNED_HEADER_LEN + CET_COUNT * 2 * 65 + index * 64;
        LiftedSignature::from_bytes(&bytes[start..start + 64]).map_err(|e| {
            TxError::InvalidKeys(format!("stored {what} signature is malformed: {e:?}"))
        })
    };
    let refund = SignedRefund {
        tx: refund_tx_two_inputs(
            terms,
            params.user_funding_outpoint,
            params.hp_funding_outpoint,
            params.funding_txouts(),
            params.refund_locktime,
            params.refund_user_fee_sats,
            params.refund_hp_fee_sats,
        )?,
        signatures: [
            plain_sig(0, "joint refund input 0")?,
            plain_sig(1, "joint refund input 1")?,
        ],
        locktime: params.refund_locktime,
        user_fee_sats: params.refund_user_fee_sats,
        hp_fee_sats: params.refund_hp_fee_sats,
    };
    let partial_refunds = [
        SignedPartialRefund {
            tx: partial_refund_tx(
                terms,
                VaultSide::User,
                params.user_funding_outpoint,
                &params.user_funding_txout,
                params.refund_locktime,
                params.partial_refund_user_fee_sats,
            )?,
            signature: plain_sig(2, "user partial refund")?,
            side: VaultSide::User,
            locktime: params.refund_locktime,
            fee_sats: params.partial_refund_user_fee_sats,
        },
        SignedPartialRefund {
            tx: partial_refund_tx(
                terms,
                VaultSide::Hp,
                params.hp_funding_outpoint,
                &params.hp_funding_txout,
                params.refund_locktime,
                params.partial_refund_hp_fee_sats,
            )?,
            signature: plain_sig(3, "HP partial refund")?,
            side: VaultSide::Hp,
            locktime: params.refund_locktime,
            fee_sats: params.partial_refund_hp_fee_sats,
        },
    ];
    verify_setup_set(&params, &presigned, &refund, &partial_refunds)?;
    Ok(PresignedSetup {
        params,
        presigned,
        refund,
        partial_refunds,
    })
}

/// Cross-vault setup gate, run before funding a new vault (a roll
/// successor above all) while earlier vaults' pre-signed setups
/// are still held. Every receiving gate so far judges one setup
/// in isolation, so a successor announced under the predecessor's
/// oracle nonce point verified cleanly on its own: settling both
/// vaults then publishes two attestation scalars under one nonce
/// with different challenges (the outcome message binds the vault
/// id), which recovers the oracle secret — or the oracle's
/// event-state burn refuses the second attestation and strands
/// the successor on its refund locktime. A funding outpoint
/// offered to two vaults is the same shape on the money side:
/// both grids verify, only one vault's exits can ever confirm.
/// The candidate must therefore be a distinct vault, announced
/// under a nonce point no held setup uses (under any oracle key:
/// a copied nonce point means someone else may hold its secret,
/// and an attestation under it leaks this oracle's secret to
/// them), spending funding outpoints no held setup spends. The
/// held setups are checked against each other too, and every set
/// is re-verified, so a setup hand-edited after decode is refused
/// here rather than trusted from its earlier load.
pub fn verify_presigned_setup_against_existing(
    candidate: &PresignedSetup,
    existing: &[PresignedSetup],
) -> Result<(), TxError> {
    let all: Vec<&PresignedSetup> = std::iter::once(candidate).chain(existing).collect();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            if a.params.terms.vault_id == b.params.terms.vault_id {
                return Err(TxError::InvalidTransaction(
                    "two pre-signed setups claim the same vault id; a vault is set up once".into(),
                ));
            }
            if a.params.announcement.nonce_xonly == b.params.announcement.nonce_xonly {
                return Err(TxError::InvalidKeys(
                    "two vaults are announced under one oracle nonce point; settling both \
                     leaks the oracle secret, so each vault needs a fresh announcement"
                        .into(),
                ));
            }
            for outpoint in [a.params.user_funding_outpoint, a.params.hp_funding_outpoint] {
                if outpoint == b.params.user_funding_outpoint
                    || outpoint == b.params.hp_funding_outpoint
                {
                    return Err(TxError::InvalidTransaction(
                        "two vaults spend one funding outpoint; only one vault's exits \
                         could ever confirm"
                            .into(),
                    ));
                }
            }
        }
    }
    for setup in all {
        setup.params.validate()?;
        verify_setup_set(
            &setup.params,
            &setup.presigned,
            &setup.refund,
            &setup.partial_refunds,
        )?;
    }
    Ok(())
}

/// Adaptor-sign one sighash under the Taproot-tweaked aggregate key.
fn sign_sighash_adaptor(
    user_sk: &SecretKey,
    hp_sk: &SecretKey,
    adaptor_point: &[u8; 33],
    sighash: [u8; 32],
    user_nonce_seed: [u8; 32],
    hp_nonce_seed: [u8; 32],
) -> Result<AdaptorSignature, TxError> {
    let secp = Secp256k1::new();
    let user_pk = PublicKey::from_secret_key(&secp, user_sk);
    let hp_pk = PublicKey::from_secret_key(&secp, hp_sk);
    let adaptor_point = Point::from_slice(adaptor_point)
        .map_err(|e| TxError::SigningFailed(format!("adaptor point: {e:?}")))?;

    // Sort the parties by compressed pubkey, as `aggregate_keys` does,
    // and keep each secret and nonce seed with its own pubkey.
    let mut signers = [
        (*user_sk, user_pk, user_nonce_seed),
        (*hp_sk, hp_pk, hp_nonce_seed),
    ];
    signers.sort_by_key(|(_, pk, _)| pk.serialize());

    let ctx = tweaked_key_agg_context(&user_pk, &hp_pk)?;
    Ok(sign_adaptor_with_context(
        &ctx,
        &signers,
        adaptor_point,
        sighash,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cet::cet_payout;
    use crate::terms::tests::canonical_terms;
    use bitcoin::consensus::encode::serialize;
    use bitcoin::hashes::sha256d;
    use bitcoin::Txid;
    use secp256k1::Secp256k1;
    use std::str::FromStr;

    /// Chain clock at canonical setup: terms created at
    /// 1_700_000_000, refund locktime 400_000 is maturity + 7 days
    /// = 2,016 target-interval blocks later.
    const SETUP_HEIGHT: u32 = 397_984;
    const SETUP_NOW: u64 = 1_700_000_000;

    fn secret(byte: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = byte;
        SecretKey::from_byte_array(b).expect("valid test secret")
    }

    /// Test oracle outcome point (long-term secret 3, nonce secret 5).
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

    /// The oracle key pinned for the canonical vault (secret 3).
    fn pinned_oracle_xonly() -> [u8; 32] {
        crate::oracle::announce(&secret(3), &secret(5)).oracle_xonly
    }

    fn pubkey_of(sk: &SecretKey) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), sk)
    }

    #[test]
    fn shared_x_party_keys_refuse_at_every_aggregate_entry_point() {
        // Premise check 2026-12-15: terms-based paths already
        // refused a shared x-coordinate, but the raw-key entry
        // points did not — `aggregate_internal_key` aggregated a
        // duplicate/negation pair through `aggregate_keys`, and
        // `tweaked_aggregate_pubkey` built its context directly,
        // so one secret held the funding output's spending key.
        let user_pk = pubkey_of(&secret(1));
        let neg_user_pk = PublicKey::from_slice(&{
            let mut b = user_pk.serialize();
            b[0] ^= 1;
            b
        })
        .expect("negated key is a point");
        for hp_pk in [user_pk, neg_user_pk] {
            assert!(aggregate_internal_key(&user_pk, &hp_pk).is_err());
            assert!(tweaked_aggregate_pubkey(&user_pk, &hp_pk).is_err());
            assert!(expected_funding_script(&user_pk, &hp_pk).is_err());
        }
        // The canonical distinct pair still derives.
        let hp_pk = pubkey_of(&secret(2));
        assert!(aggregate_internal_key(&user_pk, &hp_pk).is_ok());
        assert!(tweaked_aggregate_pubkey(&user_pk, &hp_pk).is_ok());
    }

    fn xonly_from_hex(s: &str) -> XOnlyPublicKey {
        let bytes: [u8; 32] = hex::decode(s)
            .expect("fixed hex")
            .try_into()
            .expect("32 bytes");
        XOnlyPublicKey::from_byte_array(bytes).expect("fixed x-only key")
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s)
            .expect("fixed hex")
            .try_into()
            .expect("32 bytes")
    }

    /// BIP 341 wallet test vector, first entry (key-path-only,
    /// `scriptTree: null`). Source: bitcoin/bips
    /// `bip-0341/wallet-test-vectors.json`.
    const VECTOR_INTERNAL: &str =
        "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d";
    const VECTOR_TWEAK: &str = "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70";
    const VECTOR_TWEAKED: &str = "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";
    const VECTOR_SCRIPT_PUBKEY: &str =
        "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";

    /// Canonical funding outpoint for the tests: a fixed fake txid
    /// (the CETs here are built offline and never broadcast).
    fn funding_outpoint() -> OutPoint {
        OutPoint::new(
            Txid::from_raw_hash(sha256d::Hash::from_byte_array([0xab; 32])),
            0,
        )
    }

    /// The +10% §8 CET as a transaction: fee 0, so the outputs are
    /// exactly the §8 row (user 10,101,010 / HP 12,121,212 sats).
    fn plus_ten_percent_cet() -> (Transaction, TxOut) {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding output works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let tx = cet_tx(
            funding_outpoint(),
            &funding,
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("CET builds");
        (tx, funding)
    }

    /// Independent BIP 341 sighash: the tagged hash "TapSighash" over
    /// the preimage the BIP specifies for a key-path spend with
    /// SIGHASH_DEFAULT, built from the transaction's consensus
    /// serialization — no sighash code from the `bitcoin` crate is
    /// used, so agreement with `cet_sighash` cross-checks the crate.
    fn manual_taproot_sighash(tx: &Transaction, prevout: &TxOut) -> [u8; 32] {
        manual_taproot_sighash_input(tx, &[prevout], 0)
    }

    fn manual_taproot_sighash_input(
        tx: &Transaction,
        spent: &[&TxOut],
        input_index: usize,
    ) -> [u8; 32] {
        let mut preimage = Vec::new();
        preimage.push(0u8); // epoch
        preimage.push(0u8); // hash_type = SIGHASH_DEFAULT
        preimage.extend_from_slice(&serialize(&tx.version));
        preimage.extend_from_slice(&serialize(&tx.lock_time));
        // sha_prevouts: SHA256 of the concatenation of all input outpoints.
        let mut prevouts = Vec::new();
        for input in &tx.input {
            prevouts.extend_from_slice(&serialize(&input.previous_output));
        }
        preimage.extend_from_slice(&Sha256::digest(&prevouts));
        // sha_amounts: SHA256 of the concatenation of all spent amounts.
        let mut amounts = Vec::new();
        for prevout in spent {
            amounts.extend_from_slice(&serialize(&prevout.value));
        }
        preimage.extend_from_slice(&Sha256::digest(&amounts));
        // sha_scriptpubkeys: SHA256 of the concatenation of all spent
        // scriptPubKeys, each serialized as a script (compact-size prefix).
        let mut spks = Vec::new();
        for prevout in spent {
            spks.extend_from_slice(&serialize(&prevout.script_pubkey));
        }
        preimage.extend_from_slice(&Sha256::digest(&spks));
        // sha_sequences: SHA256 of the concatenation of all input sequences.
        let mut seqs = Vec::new();
        for input in &tx.input {
            seqs.extend_from_slice(&serialize(&input.sequence));
        }
        preimage.extend_from_slice(&Sha256::digest(&seqs));
        // sha_outputs: SHA256 of the concatenation of all outputs.
        let mut outputs = Vec::new();
        for output in &tx.output {
            outputs.extend_from_slice(&serialize(output));
        }
        preimage.extend_from_slice(&Sha256::digest(&outputs));
        preimage.push(0u8); // spend_type: key-path, no annex
        preimage.extend_from_slice(&(input_index as u32).to_le_bytes()); // input index
        tagged_hash("TapSighash", &preimage)
    }

    #[test]
    fn bip341_key_path_only_vector() {
        let internal = xonly_from_hex(VECTOR_INTERNAL);

        // The tweak itself reproduces the vector's intermediary value.
        assert_eq!(tap_tweak(&internal.serialize()), hex32(VECTOR_TWEAK));

        // Both tweak implementations reproduce the vector's output key.
        let expected = xonly_from_hex(VECTOR_TWEAKED);
        let secp = Secp256k1::new();
        assert_eq!(
            taproot_output_key_manual(&secp, &internal).expect("manual tweak works"),
            expected,
            "manual tweak must match the BIP 341 vector"
        );
        assert_eq!(
            taproot_output_key(&internal).expect("bitcoin-crate tweak works"),
            expected,
            "bitcoin-crate tweak must match the BIP 341 vector"
        );

        // The scriptPubKey reproduces the vector. The vector's
        // address is mainnet form; Phase 1 refuses to derive it
        // (network gate), and the scriptPubKey — the part that
        // commits to the output key — is network-independent.
        let script = p2tr_script_pubkey(&internal).expect("script works");
        assert_eq!(
            hex::encode(script.as_bytes()),
            VECTOR_SCRIPT_PUBKEY,
            "scriptPubKey is OP_1 <32-byte output key>"
        );
        assert!(
            funding_address(&internal, Network::Bitcoin).is_err(),
            "mainnet address derivation is refused in Phase 1"
        );
    }

    #[test]
    fn all_three_tweak_paths_agree_on_the_musig_aggregate() {
        let user_pk = pubkey_of(&secret(1));
        let hp_pk = pubkey_of(&secret(2));
        let internal = aggregate_internal_key(&user_pk, &hp_pk).expect("aggregate works");

        // Manual and bitcoin-crate tweaks agree.
        let secp = Secp256k1::new();
        let manual = taproot_output_key_manual(&secp, &internal).expect("manual tweak works");
        let via_crate = taproot_output_key(&internal).expect("bitcoin-crate tweak works");
        assert_eq!(manual, via_crate, "manual and crate tweaks must agree");
        assert_ne!(manual, internal, "tweaking must change the key");

        // The musig2 tweaked aggregate is the same output key: the
        // signing context spends exactly the funding output built here.
        let tweaked_bytes = tweaked_aggregate_pubkey(&user_pk, &hp_pk).expect("tweak works");
        assert_eq!(
            &tweaked_bytes[1..],
            manual.serialize(),
            "musig2 tweaked aggregate must equal the Taproot output key"
        );
        // And the funding scriptPubKey commits to that same key.
        let funding = funding_txout(&canonical_terms()).expect("funding works");
        assert_eq!(
            hex::encode(funding.script_pubkey.as_bytes()),
            format!("5120{}", hex::encode(manual.serialize())),
            "funding output is OP_1 <tweaked output key>"
        );
    }

    #[test]
    fn funding_address_is_signet_bech32m_and_round_trips() {
        let internal = aggregate_internal_key(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
            .expect("aggregate works");
        let signet = funding_address(&internal, Network::Signet).expect("address works");
        let signet_str = signet.to_string();
        assert!(
            signet_str.starts_with("tb1p"),
            "Signet P2TR address starts tb1p"
        );
        assert_eq!(signet_str.len(), 62, "bech32m P2TR address is 62 chars");
        // Golden pinned byte-for-byte against the Python ledger's
        // derivation (prototype/cli/vault_address.py, premise check
        // 2026-12-12): secret-1/secret-2 keys aggregate to
        // 023b46d262... and fund at this address in both languages.
        assert_eq!(
            signet_str, "tb1p405nwnnqu3gcl77xrxcde0vw26jc5ffae540a50cm6cffcxxstkqnrc39g",
            "funding address golden (Python vault_address.py)"
        );

        // Network gate: the scriptPubKey is network-independent,
        // so the mainnet/testnet forms differ only in the hrp —
        // which is exactly why the library refuses to derive
        // them. Signet and the regtest rehearsal are the only
        // networks Phase 1 addresses.
        for refused in [Network::Bitcoin, Network::Testnet, Network::Testnet4] {
            assert!(
                funding_address(&internal, refused).is_err(),
                "{refused:?} address derivation is refused"
            );
            assert!(
                vault_funding_address(&canonical_terms(), refused).is_err(),
                "{refused:?} vault address derivation is refused"
            );
        }
        let regtest = funding_address(&internal, Network::Regtest).expect("regtest works");
        assert!(regtest.to_string().starts_with("bcrt1p"));
        assert_eq!(
            signet.script_pubkey().as_bytes(),
            regtest.script_pubkey().as_bytes(),
            "the witness program is network-independent; only the hrp changes"
        );

        // The address parses back to the same scriptPubKey.
        let parsed = Address::from_str(&signet_str)
            .expect("address parses")
            .assume_checked();
        assert_eq!(parsed.script_pubkey(), signet.script_pubkey());

        // The scriptPubKey is a v1 witness program: OP_1 + 32 bytes.
        let spk = signet.script_pubkey();
        assert_eq!(spk.as_bytes()[0], 0x51, "OP_1");
        assert_eq!(spk.as_bytes()[1], 0x20, "32-byte push");
        assert_eq!(spk.as_bytes().len(), 34);
    }

    #[test]
    fn cet_tx_plus_ten_percent_row_matches_section_8() {
        let terms = canonical_terms();
        let (tx, funding) = plus_ten_percent_cet();

        assert_eq!(tx.version, Version(2));
        assert_eq!(tx.lock_time, LockTime::ZERO);
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, funding_outpoint());
        assert_eq!(tx.input[0].sequence, Sequence::MAX);
        assert!(tx.input[0].script_sig.is_empty());
        assert!(tx.input[0].witness.is_empty());

        // Fee 0: the outputs are exactly the §8 row.
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010);
        assert_eq!(tx.output[1].value.to_sat(), 12_121_212);
        // Conservation: outputs sum to the funding value.
        let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(out_sum, funding.value.to_sat());
        assert_eq!(out_sum, terms.total_sats());

        // The payout outputs are P2TR to each party's own key.
        assert_eq!(
            tx.output[0].script_pubkey,
            payout_script_pubkey(&terms.user_pubkey).expect("user payout output works")
        );
        assert_eq!(
            tx.output[1].script_pubkey,
            payout_script_pubkey(&terms.hp_pubkey).expect("hp payout output works")
        );
        // Cross-pinned against the Python ledger's payout_address
        // (prototype/cli/vault_address.py) for the secret-1/2 keys:
        // tb1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5ssk79hv2
        // tb1pet7ep3czdu9k4wvdlz2fp5p8x2yp7t6ttyqg2c6cmh0lgeuu9lasvfnc28
        // The ledger verifies CET evidence against those addresses,
        // so the two derivations must never drift apart.
        assert_eq!(
            hex::encode(tx.output[0].script_pubkey.as_bytes()),
            "5120da4710964f7852695de2da025290e24af6d8c281de5a0b902b7135fd9fd74d21"
        );
        assert_eq!(
            hex::encode(tx.output[1].script_pubkey.as_bytes()),
            "5120cafd90c7026f0b6ab98df89490d02732881f2f4b5900856358dddff4679c2ffb"
        );
    }

    #[test]
    fn cet_tx_fee_comes_from_the_hp_share() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");

        // A 1,000-sat fee leaves the user's output untouched.
        let tx = cet_tx(
            funding_outpoint(),
            &funding,
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            1_000,
        )
        .expect("CET builds with a fee");
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010);
        assert_eq!(tx.output[1].value.to_sat(), 12_121_212 - 1_000);
        let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(out_sum + 1_000, funding.value.to_sat());
    }

    #[test]
    fn cet_tx_waterfall_fee_and_bad_payout() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");

        // A fee above the HP share waterfalls into the user's
        // share: HP output omitted, user pays the 1-sat excess.
        let tx = cet_tx(
            funding_outpoint(),
            &funding,
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            12_121_213,
        )
        .expect("waterfall CET builds");
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010 - 1);
        // A fee that would leave the user output at dust is refused.
        assert!(cet_tx(
            funding_outpoint(),
            &funding,
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            12_121_212 + 10_101_010 - 330,
        )
        .is_err());
        // A payout that does not sum to the funding value is rejected.
        let mut bad = payout;
        bad.user_sats += 1;
        assert!(cet_tx(
            funding_outpoint(),
            &funding,
            &bad,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .is_err());
    }

    #[test]
    fn all_five_section_8_cets_conserve() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        // Steps for the five §8 rows: -10% (80), +10% (120), floor (0),
        // cap (300), +30% (160).
        for step in [80u32, 120, 0, 300, 160] {
            let payout = cet_payout(&terms, step).expect("step exists");
            let tx = cet_tx(
                funding_outpoint(),
                &funding,
                &payout,
                &terms.user_pubkey,
                &terms.hp_pubkey,
                0,
            )
            .expect("CET builds");
            assert_eq!(tx.output[0].value.to_sat(), payout.user_sats);
            if payout.hp_sats > P2TR_DUST_SATS {
                assert_eq!(tx.output[1].value.to_sat(), payout.hp_sats);
            } else {
                // Floor row: HP share 0, no HP output at all.
                assert_eq!(tx.output.len(), 1, "step {step}");
            }
            let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(out_sum, terms.total_sats(), "step {step}");
        }
    }

    #[test]
    fn sighash_matches_the_manual_bip341_preimage() {
        let (tx, funding) = plus_ten_percent_cet();
        let via_crate = cet_sighash(&tx, &funding).expect("sighash works");
        let manual = manual_taproot_sighash(&tx, &funding);
        assert_eq!(
            via_crate, manual,
            "the bitcoin crate's sighash must equal the hand-built BIP 341 preimage"
        );
        // Deterministic: same transaction, same sighash.
        assert_eq!(
            via_crate,
            cet_sighash(&tx, &funding).expect("sighash works")
        );
    }

    #[test]
    fn sighash_binds_the_cet_payouts_fee_and_funding_outpoint() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let (base_tx, _) = plus_ten_percent_cet();
        let base = cet_sighash(&base_tx, &funding).expect("sighash works");

        // A different CET step (different payouts) has a different sighash.
        let other_payout = cet_payout(&terms, 80).expect("-10% CET");
        let other_tx = cet_tx(
            funding_outpoint(),
            &funding,
            &other_payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("CET builds");
        assert_ne!(
            base,
            cet_sighash(&other_tx, &funding).expect("sighash works")
        );

        // The same CET with a fee has a different sighash.
        let fee_tx = cet_tx(
            funding_outpoint(),
            &funding,
            &cet_payout(&terms, 120).expect("step 120 exists"),
            &terms.user_pubkey,
            &terms.hp_pubkey,
            1_000,
        )
        .expect("CET builds");
        assert_ne!(base, cet_sighash(&fee_tx, &funding).expect("sighash works"));

        // The same CET spending a different funding outpoint differs.
        let moved = cet_tx(
            OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([0xcd; 32])),
                1,
            ),
            &funding,
            &cet_payout(&terms, 120).expect("step 120 exists"),
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("CET builds");
        assert_ne!(base, cet_sighash(&moved, &funding).expect("sighash works"));
    }

    #[test]
    fn adaptor_round_trip_on_the_real_sighash() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");

        let (tx, sig) = sign_cet_tx_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            &funding,
            154,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("adaptor signing works");
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010);
        assert_eq!(tx.output[1].value.to_sat(), 12_121_212 - 154);

        let sighash = cet_sighash(&tx, &funding).expect("sighash works");
        let tweaked_bytes =
            tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key works");
        let tweaked_pk = PublicKey::from_slice(&tweaked_bytes).expect("valid tweaked key");
        let point = outcome_point(&terms, &payout);

        // The adaptor signature verifies against the tweaked aggregate
        // key (the Taproot output key), the real sighash, and the
        // outcome adaptor point.
        crate::adaptor::verify_cet_adaptor(&tweaked_pk, &sig, &sighash, &point)
            .expect("adaptor verifies over the sighash");

        // Adapting with the attestation scalar yields a valid Schnorr
        // signature over the sighash under the tweaked key — a valid
        // key-path witness for the CET.
        let s = attestation_secret(&terms, &payout);
        let adapted =
            crate::adaptor::adapt_cet_signature(&sig, &s).expect("adapts with the attestation");
        crate::adaptor::verify_cet_signature(&tweaked_pk, &adapted, &sighash)
            .expect("adapted signature verifies over the sighash");

        // The pair reveals the attestation scalar, never the oracle
        // long-term secret.
        assert_eq!(
            crate::adaptor::reveal_adaptation_secret(&sig, &adapted),
            Some(s)
        );
        assert_ne!(s, secret(3).secret_bytes());
    }

    #[test]
    fn wrong_outcome_attestation_does_not_adapt_the_real_sighash() {
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let (tx, sig) = sign_cet_tx_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            &funding,
            154,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("signs");
        let sighash = cet_sighash(&tx, &funding).expect("sighash works");
        let tweaked_bytes =
            tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key works");
        let tweaked_pk = PublicKey::from_slice(&tweaked_bytes).expect("valid tweaked key");
        // Adapting with a neighbouring step's attestation scalar
        // produces a signature that does not verify over the sighash
        // under the tweaked key.
        let neighbour = cet_payout(&terms, 121).expect("step 121 exists");
        let wrong =
            crate::adaptor::adapt_cet_signature(&sig, &attestation_secret(&terms, &neighbour))
                .expect("adapt returns a signature");
        assert!(crate::adaptor::verify_cet_signature(&tweaked_pk, &wrong, &sighash).is_err());
    }

    #[test]
    fn cet_size_is_measured_for_the_roll_cost_estimate() {
        // The plan's ~370 vB/roll on-chain estimate (§9) is a budget
        // figure; the CET leg is now measured, not estimated. This
        // test builds the +10% CET, adaptor-signs it, adapts the
        // signature with the attestation scalar, and attaches the resulting
        // Schnorr signature as the key-path witness — so the signed
        // size is a real measurement of a spendable CET, not a
        // formula. The bands pin the shape: a future change to the
        // CET (extra inputs, different outputs) shows up here.
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let (mut tx, sig) = sign_cet_tx_adaptor(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            &funding,
            154,
            [0x11; 32],
            [0x22; 32],
        )
        .expect("adaptor signing works");

        let unsigned_vsize = tx.vsize();
        assert_eq!(
            unsigned_vsize, 137,
            "unsigned CET vsize must stay 137 vB (1 key-path input, 2 P2TR outputs)"
        );

        let adapted =
            crate::adaptor::adapt_cet_signature(&sig, &attestation_secret(&terms, &payout))
                .expect("adapts with the attestation");
        let sig_bytes: [u8; 64] =
            secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array();
        tx.input[0].witness = bitcoin::Witness::from_slice(&[sig_bytes]);

        let signed_vsize = tx.vsize();
        assert_eq!(
            signed_vsize, 154,
            "signed CET vsize must stay 154 vB (137 + 17 for the key-path witness)"
        );
        // The signed CET is one key-path input + two P2TR outputs;
        // the witness costs 17 vB over the unsigned form.
        assert_eq!(signed_vsize - unsigned_vsize, 17);
    }

    fn hp_funding_outpoint() -> OutPoint {
        OutPoint::new(
            Txid::from_raw_hash(sha256d::Hash::from_byte_array([0xcd; 32])),
            1,
        )
    }

    /// The two side funding outputs of the canonical vault: C each,
    /// same vault scriptPubKey, summing to the joint total.
    fn side_fundings() -> (TxOut, TxOut) {
        let terms = canonical_terms();
        let side = side_funding_txout(&terms).expect("side funding works");
        assert_eq!(side.value.to_sat(), terms.collateral_sats);
        assert_eq!(side.value.to_sat(), 11_111_111);
        assert_eq!(
            side.script_pubkey,
            funding_txout(&terms)
                .expect("joint funding works")
                .script_pubkey,
            "both shapes pay the one vault address"
        );
        (side.clone(), side)
    }

    #[test]
    fn two_input_cet_plus_ten_percent_row_matches_section_8() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let tx = cet_tx_two_inputs(
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("two-input CET builds");
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.input[0].previous_output, funding_outpoint());
        assert_eq!(tx.input[1].previous_output, hp_funding_outpoint());
        // Fee 0: outputs are exactly the +10% section 8 row, and the
        // two C inputs conserve against them.
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010);
        assert_eq!(tx.output[1].value.to_sat(), 12_121_212);
        let in_sum = user_funding.value.to_sat() + hp_funding.value.to_sat();
        let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(in_sum, terms.total_sats());
        assert_eq!(out_sum, in_sum);
    }

    #[test]
    fn two_input_cet_rejects_bad_funding() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let build = |u_op, h_op, u: &TxOut, h: &TxOut| {
            cet_tx_two_inputs(
                u_op,
                h_op,
                [u, h],
                &payout,
                &terms.user_pubkey,
                &terms.hp_pubkey,
                0,
            )
        };
        // Same UTXO for both sides.
        assert!(build(
            funding_outpoint(),
            funding_outpoint(),
            &user_funding,
            &hp_funding
        )
        .is_err());
        // Unequal sides summing to the total (one side under-funded).
        let mut short = user_funding.clone();
        short.value = Amount::from_sat(short.value.to_sat() - 1);
        let mut over = hp_funding.clone();
        over.value = Amount::from_sat(over.value.to_sat() + 1);
        assert!(build(funding_outpoint(), hp_funding_outpoint(), &short, &over).is_err());
        // Joint 2C output plus a C output: not two C sides.
        let joint = funding_txout(&terms).expect("joint funding works");
        assert!(build(
            funding_outpoint(),
            hp_funding_outpoint(),
            &joint,
            &hp_funding
        )
        .is_err());
        // A prevout paying somewhere else (not the vault address).
        let mut elsewhere = hp_funding.clone();
        elsewhere.script_pubkey =
            payout_script_pubkey(&terms.hp_pubkey).expect("payout script works");
        assert!(build(
            funding_outpoint(),
            hp_funding_outpoint(),
            &user_funding,
            &elsewhere
        )
        .is_err());
    }

    #[test]
    fn funding_and_signing_are_bound_to_the_terms() {
        // Premise check 2026-12-13: funding outputs took a
        // caller-supplied internal key, so a foreign single-party
        // key locked C to someone else at the right amount; the
        // CET builder only required both prevouts to share one
        // script, so two foreign-script prevouts built fine; and
        // the direct CET signers signed under whatever secrets
        // they were handed. All three reproduced before the fix.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");

        // Funding derives from the terms alone and lands on the
        // golden vault address (Python ledger cross-pin).
        assert_eq!(
            vault_funding_address(&terms, Network::Signet)
                .expect("vault address derives")
                .to_string(),
            "tb1p405nwnnqu3gcl77xrxcde0vw26jc5ffae540a50cm6cffcxxstkqnrc39g"
        );
        assert_eq!(
            user_funding.script_pubkey,
            vault_funding_script(&terms).expect("vault script derives")
        );
        // Terms whose party keys are one key, or not points, fail.
        let mut same_key = terms.clone();
        same_key.hp_pubkey = same_key.user_pubkey;
        assert!(side_funding_txout(&same_key).is_err());
        let mut bad_key = terms.clone();
        // The 2026-12-10 fixture bug: x is a quadratic non-residue,
        // so this is not a curve point at all.
        bad_key.hp_pubkey = [
            0x02, 0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x9f, 0xe2, 0xa4,
            0xb8, 0xbc, 0x72, 0x78, 0x22, 0x18, 0x31, 0x93, 0x3c, 0x76, 0x0e, 0xa8, 0xfe, 0xd2,
            0xba, 0x35, 0x6d, 0x8f, 0x03,
        ];
        assert!(side_funding_txout(&bad_key).is_err());

        // Edited derived fields are refused everywhere, not
        // trusted: collateral /10 (a 10x undercollateralized mint
        // at the same notional), maturity moved, vault id flipped.
        // Funding, signing, and the refund-locktime gate all
        // re-derive the terms first (premise check 2026-12-13).
        let mut edited = terms.clone();
        edited.collateral_sats /= 10;
        assert!(side_funding_txout(&edited).is_err());
        assert!(funding_txout(&edited).is_err());
        assert!(sign_cet_tx_adaptor_two_inputs(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &edited,
            &payout,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            0,
            [[0x11; 32], [0x12; 32]],
            [[0x22; 32], [0x23; 32]],
        )
        .is_err());
        let mut edited = terms.clone();
        edited.maturity += 604_800;
        assert!(validate_refund_locktime(&edited, 400_000, 397_984, 1_700_000_000).is_err());
        let mut edited = terms.clone();
        edited.vault_id[0] ^= 1;
        assert!(vault_funding_address(&edited, Network::Signet).is_err());

        // Two prevouts at one foreign script (secrets 9 and 10):
        // mutually consistent, not this vault — CET and refund
        // builders both refuse. (Secret 9 in both roles was the
        // old fixture; that aggregate itself now refuses as a
        // shared x-coordinate, premise check 2026-12-15.)
        let foreign_internal =
            aggregate_internal_key(&pubkey_of(&secret(9)), &pubkey_of(&secret(10)))
                .expect("foreign aggregate works");
        let mut foreign = user_funding.clone();
        foreign.script_pubkey =
            p2tr_script_pubkey(&foreign_internal).expect("foreign script works");
        assert!(cet_tx_two_inputs(
            funding_outpoint(),
            hp_funding_outpoint(),
            [&foreign, &foreign],
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .is_err());
        assert!(refund_tx_two_inputs(
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&foreign, &foreign],
            400_000,
            500,
            500,
        )
        .is_err());
        let joint_foreign = TxOut {
            value: Amount::from_sat(terms.total_sats()),
            script_pubkey: foreign.script_pubkey.clone(),
        };
        assert!(cet_tx(
            funding_outpoint(),
            &joint_foreign,
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .is_err());

        // Foreign and role-swapped signer secrets are refused
        // pre-signing, single- and two-input alike.
        let point = outcome_point(&terms, &payout);
        for (user_sk, hp_sk) in [(secret(9), secret(2)), (secret(2), secret(1))] {
            assert!(sign_cet_tx_adaptor_two_inputs(
                &user_sk,
                &hp_sk,
                &point,
                &terms,
                &payout,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                0,
                [[0x11; 32], [0x12; 32]],
                [[0x22; 32], [0x23; 32]],
            )
            .is_err());
            assert!(sign_cet_tx_adaptor(
                &user_sk,
                &hp_sk,
                &point,
                &terms,
                &payout,
                funding_outpoint(),
                &funding_txout(&terms).expect("joint funding works"),
                0,
                [0x11; 32],
                [0x22; 32],
            )
            .is_err());
        }
    }

    #[test]
    fn two_input_sighashes_differ_and_match_manual_preimage() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let tx = cet_tx_two_inputs(
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("two-input CET builds");
        let prevouts = [&user_funding, &hp_funding];
        let sighashes: Vec<[u8; 32]> = (0..2)
            .map(|i| cet_sighash_input(&tx, &prevouts, i).expect("sighash works"))
            .collect();
        // Same key, same outputs — but the input index is committed,
        // so each input needs its own signature.
        assert_ne!(sighashes[0], sighashes[1]);
        for (i, sighash) in sighashes.iter().enumerate() {
            assert_eq!(
                *sighash,
                manual_taproot_sighash_input(&tx, &prevouts, i),
                "crate sighash must equal hand-built BIP 341 preimage for input {i}"
            );
        }
        // Wrong prevout count fails closed.
        assert!(cet_sighash_input(&tx, &[&user_funding], 0).is_err());
    }

    #[test]
    fn two_input_adaptor_round_trip_and_size() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let (mut tx, sigs) = sign_cet_tx_adaptor_two_inputs(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
            [[0x11; 32], [0x12; 32]],
            [[0x22; 32], [0x23; 32]],
        )
        .expect("two-input adaptor signing works");
        let prevouts = [&user_funding, &hp_funding];
        let tweaked_bytes =
            tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key works");
        let tweaked_pk = PublicKey::from_slice(&tweaked_bytes).expect("valid tweaked key");
        let point = outcome_point(&terms, &payout);

        let unsigned_vsize = tx.vsize();
        for i in 0..2 {
            let sighash = cet_sighash_input(&tx, &prevouts, i).expect("sighash works");
            crate::adaptor::verify_cet_adaptor(&tweaked_pk, &sigs[i], &sighash, &point)
                .expect("adaptor verifies for its input");
            // The other input's signature does not verify here.
            let other = cet_sighash_input(&tx, &prevouts, 1 - i).expect("sighash works");
            assert!(
                crate::adaptor::verify_cet_adaptor(&tweaked_pk, &sigs[i], &other, &point).is_err(),
                "input {i} signature must not verify for the other input"
            );
            // One attestation scalar adapts both inputs.
            let adapted =
                crate::adaptor::adapt_cet_signature(&sigs[i], &attestation_secret(&terms, &payout))
                    .expect("adapts with the attestation");
            crate::adaptor::verify_cet_signature(&tweaked_pk, &adapted, &sighash)
                .expect("adapted signature verifies for its input");
            let sig_bytes: [u8; 64] =
                secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array();
            tx.input[i].witness = bitcoin::Witness::from_slice(&[sig_bytes]);
        }
        // Measured, pinned: two key-path inputs + two P2TR outputs.
        // This is the CET WP5 will broadcast; the single-input
        // 137/154 vB figures do not describe it.
        assert_eq!(unsigned_vsize, 178, "unsigned two-input CET vsize");
        assert_eq!(tx.vsize(), 212, "signed two-input CET vsize");
    }

    #[test]
    fn cet_signers_refuse_a_non_grid_payout() {
        // Premise check 2026-12-15: verify_presigned_cets,
        // complete_presigned_cet and verify_completed_cet all
        // refuse a payout that is not exactly a grid step of the
        // terms, but the direct signers took any payout struct
        // that conserved against the funding value — step 120's
        // outcome point over a floor split (user takes the whole
        // vault, HP nothing) signed fine in both shapes, so an
        // oracle attestation of +10% would release the -50%
        // split, and the WP5 builder broadcasts what the
        // two-input signer returns with no completion gate
        // behind it. Both signers now require the payout to
        // re-derive from the terms at its own step.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let point = outcome_point(&terms, &payout);
        let mut floor_split = payout;
        floor_split.user_sats = terms.total_sats();
        floor_split.hp_sats = 0;
        let mut moved = payout;
        moved.user_sats += 1;
        moved.hp_sats -= 1;
        let mut off_grid = payout;
        off_grid.step = 301;
        for bad in [floor_split, moved, off_grid] {
            assert!(
                sign_cet_tx_adaptor_two_inputs(
                    &secret(1),
                    &secret(2),
                    &point,
                    &terms,
                    &bad,
                    funding_outpoint(),
                    hp_funding_outpoint(),
                    [&user_funding, &hp_funding],
                    212,
                    [[0x11; 32], [0x12; 32]],
                    [[0x22; 32], [0x23; 32]],
                )
                .is_err(),
                "two-input signer must refuse non-grid payout {bad:?}"
            );
            assert!(
                sign_cet_tx_adaptor(
                    &secret(1),
                    &secret(2),
                    &point,
                    &terms,
                    &bad,
                    funding_outpoint(),
                    &funding_txout(&terms).expect("joint funding works"),
                    212,
                    [0x11; 32],
                    [0x22; 32],
                )
                .is_err(),
                "single-input signer must refuse non-grid payout {bad:?}"
            );
        }
    }

    #[test]
    fn two_input_signer_refuses_below_relay_fee() {
        // The WP5 builder broadcasts what this signer returns with
        // no completion gate behind it, so a fee the grid presign
        // would refuse must refuse here too: 211 sats on the
        // 212 vB two-output CET, and 0 at the floor (169 vB,
        // HP share already 0, so the waterfall folds in nothing).
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        for (step, fee) in [(120, 0), (120, 211), (0, 0), (0, 168)] {
            let payout = cet_payout(&terms, step).expect("step exists");
            assert!(
                sign_cet_tx_adaptor_two_inputs(
                    &secret(1),
                    &secret(2),
                    &outcome_point(&terms, &payout),
                    &terms,
                    &payout,
                    funding_outpoint(),
                    hp_funding_outpoint(),
                    [&user_funding, &hp_funding],
                    fee,
                    [[0x11; 32], [0x12; 32]],
                    [[0x22; 32], [0x23; 32]],
                )
                .is_err(),
                "step {step} fee {fee} must refuse"
            );
        }
    }

    #[test]
    fn single_input_signer_refuses_below_relay_fee() {
        // Mirror of the two-input gate: this signer returns a CET
        // a caller can adapt and broadcast with no completion step
        // behind it, so a fee below 1 sat/vB for the signed shape
        // must refuse here too — 153 sats on the 154 vB two-output
        // CET, and 0/110 at the floor (111 vB, HP share already 0,
        // so the waterfall folds in nothing).
        let terms = canonical_terms();
        let funding = funding_txout(&terms).expect("funding works");
        for (step, fee) in [(120, 0), (120, 153), (0, 0), (0, 110)] {
            let payout = cet_payout(&terms, step).expect("step exists");
            assert!(
                sign_cet_tx_adaptor(
                    &secret(1),
                    &secret(2),
                    &outcome_point(&terms, &payout),
                    &terms,
                    &payout,
                    funding_outpoint(),
                    &funding,
                    fee,
                    [0x11; 32],
                    [0x22; 32],
                )
                .is_err(),
                "step {step} fee {fee} must refuse"
            );
        }
    }

    #[test]
    fn two_input_signer_rejects_reused_nonce_seeds() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        // Same user seed for both inputs: nonce reuse across two
        // different sighashes would leak the user's secret key.
        assert!(sign_cet_tx_adaptor_two_inputs(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            0,
            [[0x11; 32], [0x11; 32]],
            [[0x22; 32], [0x23; 32]],
        )
        .is_err());
        // A seed shared between the two signers is rejected too.
        assert!(sign_cet_tx_adaptor_two_inputs(
            &secret(1),
            &secret(2),
            &outcome_point(&terms, &payout),
            &terms,
            &payout,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            0,
            [[0x11; 32], [0x12; 32]],
            [[0x11; 32], [0x23; 32]],
        )
        .is_err());
    }

    #[test]
    fn direct_signers_reject_zero_or_shared_nonce_seeds() {
        // Premise check 2026-12-15: the grid presign and the
        // two-party session refused a zero master seed, but every
        // direct signer accepted one. SecNonce derivation takes
        // only the seed and the public key, so a known (zero) seed
        // makes the secret nonce computable by anyone and the
        // partial signature leaks the signer's secret key.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let payout = cet_payout(&terms, 120).expect("step 120 exists");
        let point = outcome_point(&terms, &payout);
        // Single-input CET signer: zero and shared seeds.
        for (u, h) in [
            ([0u8; 32], [0x22; 32]),
            ([0x11; 32], [0u8; 32]),
            ([0x11; 32], [0x11; 32]),
        ] {
            assert!(sign_cet_tx_adaptor(
                &secret(1),
                &secret(2),
                &point,
                &terms,
                &payout,
                funding_outpoint(),
                &funding_txout(&terms).expect("joint funding"),
                212,
                u,
                h,
            )
            .is_err());
        }
        // Two-input CET signer: a zero among four distinct seeds.
        assert!(sign_cet_tx_adaptor_two_inputs(
            &secret(1),
            &secret(2),
            &point,
            &terms,
            &payout,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
            [[0u8; 32], [0x12; 32]],
            [[0x21; 32], [0x22; 32]],
        )
        .is_err());
        // Joint refund signer: same.
        assert!(sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            500,
            500,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0u8; 32], [0x42; 32]],
        )
        .is_err());
        // Prototype CET-message adaptor signer: same refusal.
        assert!(crate::adaptor::sign_cet_adaptor(
            &secret(1),
            &secret(2),
            &point,
            &terms,
            &payout,
            [0u8; 32],
            [0x22; 32],
        )
        .is_err());
        // Partial refund signer: zero seed (shared already refused).
        assert!(sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0u8; 32],
            [0x61; 32],
        )
        .is_err());
    }

    #[test]
    fn refund_returns_c_per_side_and_signs_without_oracle() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let refund = sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            500,
            500,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .expect("refund signs at setup, no oracle");
        // Each side reclaims C minus its fee share: the 50/50 split.
        assert_eq!(refund.tx.output[0].value.to_sat(), 11_111_111 - 500);
        assert_eq!(refund.tx.output[1].value.to_sat(), 11_111_111 - 500);
        assert_eq!(refund.tx.lock_time, LockTime::from_height(400_000).unwrap());
        assert_eq!(refund.locktime, 400_000);
        for input in &refund.tx.input {
            assert_eq!(input.sequence, Sequence::ENABLE_LOCKTIME_NO_RBF);
        }
        // Both signatures verify under the tweaked aggregate key.
        let tweaked_bytes =
            tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key works");
        let tweaked_pk = PublicKey::from_slice(&tweaked_bytes).expect("valid tweaked key");
        for (i, sig) in refund.signatures.iter().enumerate() {
            let sighash =
                cet_sighash_input(&refund.tx, &[&user_funding, &hp_funding], i).expect("sighash");
            crate::adaptor::verify_cet_signature(&tweaked_pk, sig, &sighash)
                .expect("refund signature verifies");
        }
        // Completion attaches both witnesses: 2 key-path inputs,
        // 2 P2TR outputs, 212 vB.
        let completed = complete_signed_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            500,
            500,
        )
        .expect("refund completes");
        assert_eq!(completed.vsize(), 212);
        assert!(completed.input.iter().all(|i| i.witness.len() == 1));
    }

    #[test]
    fn refund_locktime_is_bound_by_the_signatures() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let refund = sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .expect("refund signs");
        // Moving the locktime earlier invalidates both signatures:
        // neither party can unwind before the agreed height.
        let mut early = refund.tx.clone();
        early.lock_time = LockTime::from_height(399_999).unwrap();
        let tweaked_bytes =
            tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key works");
        let tweaked_pk = PublicKey::from_slice(&tweaked_bytes).expect("valid tweaked key");
        for (i, sig) in refund.signatures.iter().enumerate() {
            let sighash =
                cet_sighash_input(&early, &[&user_funding, &hp_funding], i).expect("sighash");
            assert!(crate::adaptor::verify_cet_signature(&tweaked_pk, sig, &sighash).is_err());
        }
    }

    #[test]
    fn refund_rejects_bad_terms() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let build = |locktime: u32, u_fee: u64, h_fee: u64| {
            refund_tx_two_inputs(
                &terms,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                locktime,
                u_fee,
                h_fee,
            )
        };
        // Zero locktime: immediately valid, refused.
        assert!(build(0, 0, 0).is_err());
        // Fee eating the whole collateral, or leaving dust.
        assert!(build(400_000, 11_111_111, 0).is_err());
        assert!(build(400_000, 0, 11_111_111 - 330).is_err());
        assert!(build(400_000, 11_111_111 - 331, 0).is_ok());
        // Same outpoint for both sides.
        assert!(refund_tx_two_inputs(
            &terms,
            funding_outpoint(),
            funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            0,
            0,
        )
        .is_err());
        // A prevout that is not exactly C.
        let mut short = user_funding.clone();
        short.value = Amount::from_sat(short.value.to_sat() - 1);
        assert!(refund_tx_two_inputs(
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&short, &hp_funding],
            400_000,
            0,
            0,
        )
        .is_err());
        // Reused nonce seed across inputs.
        assert!(sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            0,
            0,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x31; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .is_err());
    }

    fn signed_canonical_refund(locktime: u32, fee: u64) -> SignedRefund {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            locktime,
            fee,
            fee,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .expect("refund signs")
    }

    #[test]
    fn received_refund_verifies_with_no_secrets_and_tampering_fails() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let refund = signed_canonical_refund(400_000, 106);
        let verify = |r: &SignedRefund, locktime: u32, fee: u64| {
            verify_signed_refund(
                r,
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                locktime,
                fee,
                fee,
                SETUP_HEIGHT,
                SETUP_NOW,
            )
        };
        verify(&refund, 400_000, 106).expect("received refund verifies");
        // Agreed terms differ from what was signed: refused.
        assert!(verify(&refund, 399_999, 106).is_err());
        assert!(verify(&refund, 400_000, 105).is_err());
        // Earlier locktime in the transaction itself.
        let mut early = refund.clone();
        early.tx.lock_time = LockTime::from_height(1).unwrap();
        assert!(verify(&early, 400_000, 106).is_err());
        // One satoshi moved from the user output to the HP output.
        let mut skimmed = refund.clone();
        skimmed.tx.output[0].value = Amount::from_sat(11_111_111 - 107);
        skimmed.tx.output[1].value = Amount::from_sat(11_111_111 - 105);
        assert!(verify(&skimmed, 400_000, 106).is_err());
        // User output redirected to the HP payout script.
        let mut redirected = refund.clone();
        redirected.tx.output[0].script_pubkey = redirected.tx.output[1].script_pubkey.clone();
        assert!(verify(&redirected, 400_000, 106).is_err());
        // Final sequences would disable the locktime.
        let mut final_seq = refund.clone();
        for input in &mut final_seq.tx.input {
            input.sequence = Sequence::MAX;
        }
        assert!(verify(&final_seq, 400_000, 106).is_err());
        // Signatures swapped between inputs (sighashes differ).
        let mut swapped = refund.clone();
        swapped.signatures.swap(0, 1);
        assert!(verify(&swapped, 400_000, 106).is_err());
        // Signatures from a refund with a different locktime.
        let mut foreign = refund.clone();
        foreign.signatures = signed_canonical_refund(400_001, 106).signatures;
        assert!(verify(&foreign, 400_000, 106).is_err());
        // Witnesses already attached: not the received shape.
        let mut witnessed = refund.clone();
        witnessed.tx.input[0].witness = bitcoin::Witness::from_slice(&[[7u8; 64]]);
        assert!(verify(&witnessed, 400_000, 106).is_err());
        // Wrong agreed funding outpoint.
        assert!(verify_signed_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            hp_funding_outpoint(),
            funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            SETUP_NOW,
        )
        .is_err());
        // Party key that is not in the terms.
        assert!(verify_signed_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(3)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            SETUP_NOW,
        )
        .is_err());
    }

    #[test]
    fn refund_signing_and_completion_are_fail_closed() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        // A signer who is not a party in the terms cannot co-sign.
        assert!(sign_refund_tx_two_inputs(
            &secret(1),
            &secret(3),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .is_err());
        // Prevouts paying some other script cannot be refunded
        // under the vault aggregate key.
        let mut elsewhere = user_funding.clone();
        elsewhere.script_pubkey = payout_script_pubkey(&terms.user_pubkey).expect("payout script");
        assert!(sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&elsewhere, &elsewhere],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x31; 32], [0x32; 32]],
            [[0x41; 32], [0x42; 32]],
        )
        .is_err());
        // A zero-fee refund will not relay, so it is refused at
        // signing and at the pre-funding receiving gate — not only
        // at completion, when funding is already locked against it.
        assert!(sign_refund_tx_two_inputs(
            &secret(1),
            &secret(2),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            0,
            0,
            SETUP_HEIGHT,
            SETUP_NOW,
            [[0x33; 32], [0x34; 32]],
            [[0x43; 32], [0x44; 32]],
        )
        .is_err());
        let signed = signed_canonical_refund(400_000, 106);
        assert!(verify_signed_refund(
            &signed,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            0,
            0,
            SETUP_HEIGHT,
            SETUP_NOW,
        )
        .is_err());
        assert!(complete_signed_refund(
            &signed,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            0,
            0,
        )
        .is_err());
    }

    #[test]
    fn refund_locktime_must_mean_maturity_plus_seven_days() {
        // The hole this closes: any nonzero locktime used to sign,
        // so height 1 produced a refund valid immediately — the
        // losing side unwinds at C per side instead of settling.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let sign = |locktime: u32, current_height: u32, now: u64| {
            sign_refund_tx_two_inputs(
                &secret(1),
                &secret(2),
                &terms,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                locktime,
                106,
                106,
                current_height,
                now,
                [[0x31; 32], [0x32; 32]],
                [[0x41; 32], [0x42; 32]],
            )
        };
        // Past / present heights: already valid, refused.
        assert!(sign(1, SETUP_HEIGHT, SETUP_NOW).is_err());
        assert!(sign(SETUP_HEIGHT, SETUP_HEIGHT, SETUP_NOW).is_err());
        // Future but before maturity + 7 days (one block early,
        // and at maturity itself): refused.
        assert!(sign(399_999, SETUP_HEIGHT, SETUP_NOW).is_err());
        assert!(sign(SETUP_HEIGHT + 1_008, SETUP_HEIGHT, SETUP_NOW).is_err());
        // Exactly maturity + 7 days, and the 48-hour slack edge
        // (288 blocks later): accepted.
        assert!(sign(400_000, SETUP_HEIGHT, SETUP_NOW).is_ok());
        assert!(sign(400_288, SETUP_HEIGHT, SETUP_NOW).is_ok());
        // Past the slack: a dead oracle would lock collateral far
        // beyond the timeout, refused.
        assert!(sign(400_289, SETUP_HEIGHT, SETUP_NOW).is_err());
        assert!(sign(499_999_999, SETUP_HEIGHT, SETUP_NOW).is_err());
        // The derived height is the accepted one.
        assert_eq!(
            terms.refund_locktime_height(SETUP_HEIGHT, SETUP_NOW),
            Ok(400_000)
        );
        // Verification enforces the same window on the agreed
        // locktime, even for a validly signed refund: agreeing on
        // an early height together does not verify.
        let refund = signed_canonical_refund(400_000, 106);
        assert!(verify_signed_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
            SETUP_HEIGHT,
            // Clock a week later: 400_000 now estimates before
            // maturity + 7 days from this `now`... it is the same
            // height, so the estimate lands a week past the
            // window and is refused as too late.
            SETUP_NOW + 604_800,
        )
        .is_err());
        // Partial refunds share the window.
        assert!(sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            1,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x61; 32],
        )
        .is_err());
    }

    #[test]
    fn partial_refund_reclaims_a_lone_lock() {
        // Spec section 3 failure mode: only the user funds. The
        // joint refund and every CET spend the HP funding UTXO
        // that never existed, so the partial refund — co-signed at
        // setup — is the only exit for the user's C.
        let terms = canonical_terms();
        let (user_funding, _hp_funding) = side_fundings();
        let refund = sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x61; 32],
        )
        .expect("partial refund co-signs at setup");
        assert_eq!(refund.tx.input.len(), 1);
        assert_eq!(refund.tx.input[0].previous_output, funding_outpoint());
        assert_eq!(
            refund.tx.input[0].sequence,
            Sequence::ENABLE_LOCKTIME_NO_RBF
        );
        assert_eq!(refund.tx.lock_time, LockTime::from_height(400_000).unwrap());
        assert_eq!(refund.tx.output.len(), 1);
        assert_eq!(refund.tx.output[0].value.to_sat(), 11_111_111 - 200);
        assert_eq!(
            refund.tx.output[0].script_pubkey,
            payout_script_pubkey(&terms.user_pubkey).expect("user payout script")
        );
        // The HP side's partial refund pays the HP, not the user.
        let (_u, hp_funding) = side_fundings();
        let hp_refund = sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::Hp,
            hp_funding_outpoint(),
            &hp_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x52; 32],
            [0x62; 32],
        )
        .expect("HP partial refund co-signs");
        assert_eq!(
            hp_refund.tx.output[0].script_pubkey,
            payout_script_pubkey(&terms.hp_pubkey).expect("HP payout script")
        );
        // Completion attaches the one key-path witness.
        let completed = complete_signed_partial_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
        )
        .expect("partial refund completes");
        assert_eq!(completed.input[0].witness.len(), 1);
        // 1 P2TR input, 1 P2TR output.
        assert_eq!(completed.vsize(), 111);
    }

    #[test]
    fn partial_refund_verification_is_fail_closed() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let refund = sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x61; 32],
        )
        .expect("partial refund signs");
        let verify = |r: &SignedPartialRefund, side, locktime, fee| {
            verify_signed_partial_refund(
                r,
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                side,
                funding_outpoint(),
                &user_funding,
                locktime,
                fee,
                SETUP_HEIGHT,
                SETUP_NOW,
            )
        };
        verify(&refund, VaultSide::User, 400_000, 200).expect("honest partial refund verifies");
        // Wrong side / locktime / fee agreed values.
        assert!(verify(&refund, VaultSide::Hp, 400_000, 200).is_err());
        assert!(verify(&refund, VaultSide::User, 399_999, 200).is_err());
        assert!(verify(&refund, VaultSide::User, 400_000, 201).is_err());
        // Output skimmed by 1 sat (fee quietly larger).
        let mut skimmed = refund.clone();
        skimmed.tx.output[0].value = Amount::from_sat(11_111_111 - 201);
        assert!(verify(&skimmed, VaultSide::User, 400_000, 200).is_err());
        // Output redirected to the HP payout script.
        let mut redirected = refund.clone();
        redirected.tx.output[0].script_pubkey =
            payout_script_pubkey(&terms.hp_pubkey).expect("HP payout script");
        assert!(verify(&redirected, VaultSide::User, 400_000, 200).is_err());
        // Earlier locktime in the transaction itself.
        let mut early = refund.clone();
        early.tx.lock_time = LockTime::from_height(399_999).unwrap();
        assert!(verify(&early, VaultSide::User, 400_000, 200).is_err());
        // Final sequence would disable the locktime.
        let mut final_seq = refund.clone();
        final_seq.tx.input[0].sequence = Sequence::MAX;
        assert!(verify(&final_seq, VaultSide::User, 400_000, 200).is_err());
        // Witness already attached: not the received shape.
        let mut witnessed = refund.clone();
        witnessed.tx.input[0].witness = bitcoin::Witness::from_slice(&[[7u8; 64]]);
        assert!(verify(&witnessed, VaultSide::User, 400_000, 200).is_err());
        // Foreign funding outpoint.
        assert!(verify_signed_partial_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            VaultSide::User,
            hp_funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
        )
        .is_err());
        // Builder guards: zero locktime, dust-leaving fee, short
        // prevout, prevout paying another script.
        assert!(partial_refund_tx(
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            0,
            200,
        )
        .is_err());
        assert!(partial_refund_tx(
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            11_111_111 - 330,
        )
        .is_err());
        let mut short = user_funding.clone();
        short.value = Amount::from_sat(short.value.to_sat() - 1);
        assert!(partial_refund_tx(
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &short,
            400_000,
            200,
        )
        .is_err());
        let mut elsewhere = hp_funding.clone();
        elsewhere.script_pubkey = payout_script_pubkey(&terms.hp_pubkey).expect("payout script");
        assert!(partial_refund_tx(
            &terms,
            VaultSide::Hp,
            hp_funding_outpoint(),
            &elsewhere,
            400_000,
            200,
        )
        .is_err());
        // Signing guards: foreign signer, role-swapped secrets,
        // shared nonce seed.
        assert!(sign_partial_refund_tx(
            &secret(1),
            &secret(3),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x61; 32],
        )
        .is_err());
        assert!(sign_partial_refund_tx(
            &secret(2),
            &secret(1),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x61; 32],
        )
        .is_err());
        assert!(sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x51; 32],
            [0x51; 32],
        )
        .is_err());
        // A zero-fee partial refund will not relay, so signing and
        // the pre-funding receiving gate refuse it — not only
        // completion, when the lone lock is already stranded.
        assert!(sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            0,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x53; 32],
            [0x63; 32],
        )
        .is_err());
        let signed = sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            200,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x53; 32],
            [0x63; 32],
        )
        .expect("partial refund signs");
        assert!(verify_signed_partial_refund(
            &signed,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            0,
            SETUP_HEIGHT,
            SETUP_NOW,
        )
        .is_err());
        assert!(complete_signed_partial_refund(
            &signed,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            0,
        )
        .is_err());
    }

    fn presign_canonical_grid(fee_sats: u64) -> Vec<PresignedCet> {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        presign_all_cets_two_inputs(
            &secret(1),
            &secret(2),
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            fee_sats,
            [0x51; 32],
            [0x52; 32],
        )
        .expect("whole grid pre-signs")
    }

    #[test]
    fn whole_grid_presigns_verifies_and_only_the_attested_step_adapts() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let presigned = presign_canonical_grid(212);
        assert_eq!(presigned.len(), CET_COUNT);
        for (i, cet) in presigned.iter().enumerate() {
            assert_eq!(cet.payout.step, i as u32);
            assert_eq!(cet.fee_sats, cet_fee_sats(&cet.payout, 212));
            assert_eq!(cet.tx.input.len(), 2);
            // Every CET in the grid relays: nonzero fee, no dust
            // or zero-value output, outputs + fee conserve 2C.
            assert!(cet.fee_sats > 0);
            let paid: u64 = cet.tx.output.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(
                paid + cet.fee_sats,
                cet.payout.user_sats + cet.payout.hp_sats
            );
            assert!(cet
                .tx
                .output
                .iter()
                .all(|o| o.value.to_sat() > P2TR_DUST_SATS));
        }
        // Floor CET: HP share 0, so the waterfall takes the fee
        // from the user's share and omits the HP output — one
        // output of 2C - 212 that relays, instead of a zero-fee
        // CET with a zero-value output that never could.
        assert_eq!(presigned[0].fee_sats, 212);
        assert_eq!(presigned[0].tx.output.len(), 1);
        assert_eq!(
            presigned[0].tx.output[0].value.to_sat(),
            presigned[0].payout.user_sats - 212
        );
        assert_eq!(presigned[120].fee_sats, 212);
        assert_eq!(
            presigned[120].tx.output[0].value.to_sat(),
            presigned[120].payout.user_sats
        );

        // The counterparty check passes with no secret keys.
        verify_presigned_cets(
            &presigned,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
        )
        .expect("received set verifies");

        // Floor, +10% and cap CETs adapt with their own attestation
        // into valid witnesses under the tweaked aggregate key; a
        // neighbouring step's attestation adapts nothing.
        let tweaked_pk = PublicKey::from_slice(
            &tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key"),
        )
        .expect("valid tweaked key");
        for step in [0usize, 120, 300] {
            let cet = &presigned[step];
            let s = attestation_secret(&terms, &cet.payout);
            for (input_index, sig) in cet.adaptor_sigs.iter().enumerate() {
                let sighash =
                    cet_sighash_input(&cet.tx, &[&user_funding, &hp_funding], input_index)
                        .expect("sighash");
                let adapted = crate::adaptor::adapt_cet_signature(sig, &s).expect("adapts");
                crate::adaptor::verify_cet_signature(&tweaked_pk, &adapted, &sighash)
                    .expect("adapted witness verifies");
            }
        }
        let cet = &presigned[120];
        let wrong_s = attestation_secret(&terms, &presigned[121].payout);
        let sighash =
            cet_sighash_input(&cet.tx, &[&user_funding, &hp_funding], 0).expect("sighash");
        let wrong = crate::adaptor::adapt_cet_signature(&cet.adaptor_sigs[0], &wrong_s)
            .expect("adapt returns a signature");
        assert!(crate::adaptor::verify_cet_signature(&tweaked_pk, &wrong, &sighash).is_err());
    }

    #[test]
    fn verify_presigned_cets_rejects_incomplete_or_tampered_sets() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let presigned = presign_canonical_grid(212);
        let verify = |set: &[PresignedCet]| {
            verify_presigned_cets(
                set,
                &announcement,
                &pinned_oracle_xonly(),
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                212,
            )
        };
        // One CET missing: that outcome could not settle.
        assert!(verify(&presigned[..CET_COUNT - 1]).is_err());
        // Two steps swapped.
        let mut swapped = presigned.clone();
        swapped.swap(10, 11);
        assert!(verify(&swapped).is_err());
        // A satoshi moved from user to HP in one CET.
        let mut moved = presigned.clone();
        moved[120].tx.output[0].value =
            Amount::from_sat(moved[120].tx.output[0].value.to_sat() - 1);
        moved[120].tx.output[1].value =
            Amount::from_sat(moved[120].tx.output[1].value.to_sat() + 1);
        assert!(verify(&moved).is_err());
        // Fee understated in the record.
        let mut fee = presigned.clone();
        fee[120].fee_sats = 0;
        assert!(verify(&fee).is_err());
        // Adaptor point from a different announcement (fresh nonce).
        let other = crate::oracle::announce(&secret(3), &secret(6));
        assert!(verify_presigned_cets(
            &presigned,
            &other,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
        )
        .is_err());
        // A set pre-signed over foreign funding outpoints: the
        // agreed outpoints are an input to the check, not read
        // back from the received transactions, so verifying this
        // (internally consistent) set against different agreed
        // funding UTXOs fails — before this binding it passed,
        // funding would be broadcast, and no CET could spend the
        // actual lock.
        let foreign_user = OutPoint::new(
            Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x11; 32])),
            7,
        );
        let foreign_hp = OutPoint::new(
            Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x22; 32])),
            9,
        );
        assert!(verify_presigned_cets(
            &presigned,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            foreign_user,
            foreign_hp,
            [&user_funding, &hp_funding],
            212,
        )
        .is_err());
        // The agreed outpoints swapped: input order is part of
        // the sighash, so [HP, user] is a different CET set.
        assert!(verify_presigned_cets(
            &presigned,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            hp_funding_outpoint(),
            funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
        )
        .is_err());
        // One side foreign, the other agreed.
        assert!(verify_presigned_cets(
            &presigned,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            foreign_hp,
            [&user_funding, &hp_funding],
            212,
        )
        .is_err());
    }

    #[test]
    fn presign_all_cets_rejects_bad_seeds_announcement_and_funding() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let attempt = |ann: &OracleAnnouncement,
                       funding: [&TxOut; 2],
                       user_seed: [u8; 32],
                       hp_seed: [u8; 32]| {
            presign_all_cets_two_inputs(
                &secret(1),
                &secret(2),
                ann,
                &pinned_oracle_xonly(),
                &terms,
                funding_outpoint(),
                hp_funding_outpoint(),
                funding,
                212,
                user_seed,
                hp_seed,
            )
        };
        // Zero or equal master seeds: predictable/repeated nonces.
        assert!(attempt(
            &announcement,
            [&user_funding, &hp_funding],
            [0u8; 32],
            [0x52; 32]
        )
        .is_err());
        assert!(attempt(
            &announcement,
            [&user_funding, &hp_funding],
            [0x51; 32],
            [0x51; 32]
        )
        .is_err());
        // Announcement nonce equal to the oracle key.
        let degenerate = OracleAnnouncement {
            oracle_xonly: announcement.oracle_xonly,
            nonce_xonly: announcement.oracle_xonly,
        };
        assert!(attempt(
            &degenerate,
            [&user_funding, &hp_funding],
            [0x51; 32],
            [0x52; 32]
        )
        .is_err());
        // Funding paying some other script: the aggregate cannot spend it.
        let mut wrong_script = user_funding.clone();
        wrong_script.script_pubkey = payout_script_pubkey(&terms.user_pubkey).expect("script");
        assert!(attempt(
            &announcement,
            [&wrong_script, &hp_funding],
            [0x51; 32],
            [0x52; 32]
        )
        .is_err());
    }

    #[test]
    fn announcement_must_be_under_the_pinned_oracle_key() {
        // Premise check 2026-12-14: no Rust gate received the
        // oracle key pinned at propose, so an announcement whose
        // oracle key is the HP's own key pre-signed, verified and
        // completed the cap CET under an attestation only the HP
        // could make. Every gate now refuses an announcement
        // under any key but the pinned one.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let pinned = pinned_oracle_xonly();
        let hp_as_oracle = crate::oracle::announce(&secret(2), &secret(5));
        let foreign = crate::oracle::announce(&secret(4), &secret(5));
        for announcement in [&hp_as_oracle, &foreign] {
            assert!(presign_all_cets_two_inputs(
                &secret(1),
                &secret(2),
                announcement,
                &pinned,
                &terms,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                212,
                [0x51; 32],
                [0x52; 32],
            )
            .is_err());
        }
        // A pinned key that is a party's own x refuses even with
        // that party's announcement: the party could attest its
        // own settlement price.
        assert!(presign_all_cets_two_inputs(
            &secret(1),
            &secret(2),
            &hp_as_oracle,
            &hp_as_oracle.oracle_xonly,
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
            [0x51; 32],
            [0x52; 32],
        )
        .is_err());

        // The receiving and completion gates judge the same pin:
        // the canonical grid refuses under a foreign expected key
        // and under the HP-as-oracle announcement.
        let presigned = presign_canonical_grid(212);
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        assert!(verify_presigned_cets(
            &presigned,
            &announcement,
            &foreign.oracle_xonly,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            212,
        )
        .is_err());
        let cet = &presigned[300];
        assert!(complete_presigned_cet(
            cet,
            &hp_as_oracle,
            &pinned,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &attestation_secret(&terms, &cet.payout),
        )
        .is_err());

        // The setup session refuses before any nonce exists, both
        // for a counterparty announcement and for a party pin.
        let mut params = setup_params();
        params.announcement = hp_as_oracle;
        assert!(begin_vault_signing(VaultSide::User, &secret(1), params, [0x71; 32]).is_err());
        let mut params = setup_params();
        params.announcement = hp_as_oracle;
        params.expected_oracle_xonly = hp_as_oracle.oracle_xonly;
        assert!(begin_vault_signing(VaultSide::User, &secret(1), params, [0x71; 32]).is_err());
    }

    #[test]
    fn complete_presigned_cet_produces_broadcast_ready_tx() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let presigned = presign_canonical_grid(212);
        // +10% step: user 10,101,010 / HP 12,121,212 minus the
        // 212-sat fee from the HP share.
        let cet = &presigned[120];
        let s = attestation_secret(&terms, &cet.payout);
        let tx = complete_presigned_cet(
            cet,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &s,
        )
        .expect("attested CET completes");
        assert_eq!(tx.output[0].value.to_sat(), 10_101_010);
        assert_eq!(tx.output[1].value.to_sat(), 12_121_212 - 212);
        assert_eq!(tx.vsize(), 212);
        // Both witnesses are 64-byte key-path signatures verifying
        // against the tweaked aggregate key and their sighashes.
        let tweaked_pk = PublicKey::from_slice(
            &tweaked_aggregate_pubkey(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
                .expect("tweaked key"),
        )
        .expect("valid tweaked key");
        for input_index in 0..2 {
            let witness = &tx.input[input_index].witness;
            assert_eq!(witness.len(), 1);
            assert_eq!(witness[0].len(), 64);
            let sighash = cet_sighash_input(&tx, &[&user_funding, &hp_funding], input_index)
                .expect("sighash");
            let sig_bytes: [u8; 64] = witness[0].try_into().expect("64-byte witness");
            let sig = secp256k1::schnorr::Signature::from_byte_array(sig_bytes);
            Secp256k1::new()
                .verify_schnorr(&sig, &sighash, &tweaked_pk.x_only_public_key().0)
                .expect("witness verifies under the tweaked aggregate key");
        }
    }

    #[test]
    fn complete_presigned_cet_refuses_wrong_outcome_and_tampering() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let presigned = presign_canonical_grid(212);
        let complete = |cet: &PresignedCet, s: &[u8; 32]| {
            complete_presigned_cet(
                cet,
                &announcement,
                &pinned_oracle_xonly(),
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                s,
            )
        };
        let cet = &presigned[120];
        // Neighbouring step's attestation adapts to an invalid
        // signature: refused, never broadcastable.
        let wrong_s = attestation_secret(&terms, &presigned[121].payout);
        assert!(complete(cet, &wrong_s).is_err());
        // The oracle's long-term secret is not an attestation.
        let mut oracle_sk = [0u8; 32];
        oracle_sk[31] = 3;
        assert!(complete(cet, &oracle_sk).is_err());
        // A satoshi moved between outputs.
        let s = attestation_secret(&terms, &cet.payout);
        let mut moved = cet.clone();
        moved.tx.output[0].value = Amount::from_sat(moved.tx.output[0].value.to_sat() + 1);
        moved.tx.output[1].value = Amount::from_sat(moved.tx.output[1].value.to_sat() - 1);
        assert!(complete(&moved, &s).is_err());
        // Already witnessed: not completed twice.
        let mut signed = cet.clone();
        signed.tx.input[0].witness = bitcoin::Witness::from_slice(&[[7u8; 64]]);
        assert!(complete(&signed, &s).is_err());
        // Adaptor point from a different announcement.
        let other = crate::oracle::announce(&secret(3), &secret(6));
        assert!(complete_presigned_cet(
            cet,
            &other,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &s,
        )
        .is_err());
        // A CET spending foreign outpoints is not completed into
        // a spend of the wrong lock, even with the right
        // attestation: the agreed funding outpoints bind here
        // too, in order.
        let foreign = OutPoint::new(
            Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x11; 32])),
            7,
        );
        assert!(complete_presigned_cet(
            cet,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            foreign,
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &s,
        )
        .is_err());
        assert!(complete_presigned_cet(
            cet,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            hp_funding_outpoint(),
            funding_outpoint(),
            [&user_funding, &hp_funding],
            &s,
        )
        .is_err());
        // Floor CET completes under the waterfall: single user
        // output of 2C - 212, relayable, witnesses verify.
        let floor = &presigned[0];
        let floor_s = attestation_secret(&terms, &floor.payout);
        let floor_tx = complete(floor, &floor_s).expect("floor CET completes");
        assert_eq!(floor_tx.output.len(), 1);
        assert_eq!(floor_tx.output[0].value.to_sat(), 22_222_222 - 212);
        assert_eq!(floor_tx.vsize(), 169);
        // A zero-fee CET still refuses at completion: the setup
        // gates and the two-input signer now refuse to sign one,
        // so assemble it from the unsigned builder to prove
        // completion stays fail-closed against a set that somehow
        // exists (its fee gate runs before signature checks). The
        // waterfall cannot invent a fee nobody agreed to.
        let free_point = outcome_point(&terms, &cet.payout);
        let free_tx = cet_tx_two_inputs(
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &cet.payout,
            &terms.user_pubkey,
            &terms.hp_pubkey,
            0,
        )
        .expect("unsigned builder still reproduces the zero-fee CET");
        let free_sigs = cet.adaptor_sigs;
        let free = PresignedCet {
            payout: cet.payout,
            tx: free_tx,
            adaptor_sigs: free_sigs,
            adaptor_point: free_point,
            fee_sats: 0,
        };
        assert!(complete(&free, &s).is_err());
        // Fee eating the HP output down to dust: the dust remainder
        // is omitted and folded into the fee, the user is paid in
        // full, and the CET relays as a single output.
        let dusty = presign_canonical_grid(12_121_212 - 330);
        let dusty_cet = &dusty[120];
        assert_eq!(dusty_cet.tx.output.len(), 1);
        assert_eq!(dusty_cet.fee_sats, 12_121_212);
        let dusty_tx = complete(dusty_cet, &s).expect("dust-folded CET completes");
        assert_eq!(dusty_tx.output[0].value.to_sat(), 10_101_010);
    }

    fn setup_params() -> VaultSetupParams {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        VaultSetupParams {
            announcement: crate::oracle::announce(&secret(3), &secret(5)),
            expected_oracle_xonly: pinned_oracle_xonly(),
            terms,
            user_funding_outpoint: funding_outpoint(),
            hp_funding_outpoint: hp_funding_outpoint(),
            user_funding_txout: user_funding,
            hp_funding_txout: hp_funding,
            cet_fee_sats: 212,
            refund_locktime: 400_000,
            refund_user_fee_sats: 106,
            refund_hp_fee_sats: 106,
            partial_refund_user_fee_sats: 200,
            partial_refund_hp_fee_sats: 200,
            current_height: SETUP_HEIGHT,
            now: SETUP_NOW,
        }
    }

    #[test]
    fn zero_fee_exit_refuses_setup_before_any_nonce() {
        // Every exit of the exchange must relay as signed. The
        // completion gates refused a zero fee, but signing,
        // receiving verification, storage and the two-party session
        // all accepted one — funding could be broadcast against a
        // CET grid / refund / partial refund that can never relay,
        // leaving the timelock (or nothing) as the only exit. A
        // merely nonzero fee is the same dead exit (premise check
        // 2026-12-14: a 1-sat CET fee passed every gate), so each
        // case below also runs one satoshi under the minimum relay
        // fee for the exit's signed size: 212 vB CET grid and
        // joint refund, 111 vB partial refunds, at 1 sat/vB.
        for zero in [
            |p: &mut VaultSetupParams| p.cet_fee_sats = 0,
            |p: &mut VaultSetupParams| p.cet_fee_sats = 211,
            |p: &mut VaultSetupParams| {
                p.refund_user_fee_sats = 0;
                p.refund_hp_fee_sats = 0;
            },
            |p: &mut VaultSetupParams| {
                p.refund_user_fee_sats = 105;
                p.refund_hp_fee_sats = 106;
            },
            |p: &mut VaultSetupParams| p.partial_refund_user_fee_sats = 0,
            |p: &mut VaultSetupParams| p.partial_refund_user_fee_sats = 110,
            |p: &mut VaultSetupParams| p.partial_refund_hp_fee_sats = 0,
            |p: &mut VaultSetupParams| p.partial_refund_hp_fee_sats = 110,
        ] {
            let mut params = setup_params();
            zero(&mut params);
            assert!(begin_vault_signing(VaultSide::User, &secret(1), params, [0x71; 32],).is_err());
        }
        // One side carrying the whole joint-refund fee still relays.
        let mut params = setup_params();
        params.refund_user_fee_sats = 0;
        params.refund_hp_fee_sats = 212;
        assert!(begin_vault_signing(VaultSide::User, &secret(1), params, [0x71; 32]).is_ok());

        // The both-secrets grid helper and its receiving gate refuse
        // a zero fee directly, not only via the setup params.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        assert!(presign_all_cets_two_inputs(
            &secret(1),
            &secret(2),
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            0,
            [0x51; 32],
            [0x52; 32],
        )
        .is_err());
        let presigned = presign_canonical_grid(212);
        assert!(verify_presigned_cets(
            &presigned,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            0,
        )
        .is_err());
    }

    #[test]
    fn two_party_setup_exchange_signs_grid_refund_and_partial_refunds() {
        // Neither session ever holds the other party's secret:
        // each begins with only its own, they exchange public
        // nonces, partial-sign, and a secret-free aggregation
        // returns the whole setup set.
        let params = setup_params();
        let (user_session, user_nonces) =
            begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [0x71; 32])
                .expect("user session begins");
        let (hp_session, hp_nonces) =
            begin_vault_signing(VaultSide::Hp, &secret(2), params.clone(), [0x72; 32])
                .expect("HP session begins");
        assert_eq!(user_nonces.nonces.len(), SETUP_SIGNING_COUNT);
        assert_eq!(SETUP_SIGNING_COUNT, 606);
        assert_eq!(user_session.pubnonces(), user_nonces);
        let user_partials = user_session.sign(&hp_nonces).expect("user partial-signs");
        let hp_partials = hp_session.sign(&user_nonces).expect("HP partial-signs");
        assert_eq!(user_partials.partials.len(), SETUP_SIGNING_COUNT);

        let (presigned, refund, partial_refunds) = aggregate_vault_signatures(
            &params,
            &user_nonces,
            &hp_nonces,
            &user_partials,
            &hp_partials,
        )
        .expect("secret-free aggregation passes the receiving gates");
        assert_eq!(presigned.len(), CET_COUNT);

        // The attested +10% CET completes from the exchanged set.
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let cet = &presigned[120];
        let completed = complete_presigned_cet(
            cet,
            &params.announcement,
            &params.expected_oracle_xonly,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &attestation_secret(&terms, &cet.payout),
        )
        .expect("attested CET completes");
        assert_eq!(completed.vsize(), 212);
        assert_eq!(completed.output[0].value.to_sat(), 10_101_010);
        assert_eq!(completed.output[1].value.to_sat(), 12_121_212 - 212);

        // Joint refund: C - 106 back per side at the locktime.
        let refund_tx = complete_signed_refund(
            &refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
        )
        .expect("joint refund completes");
        assert_eq!(refund_tx.lock_time.to_consensus_u32(), 400_000);
        assert!(refund_tx
            .output
            .iter()
            .all(|o| o.value.to_sat() == terms.collateral_sats - 106));

        // Partial refunds: each side's own C - 200, one input.
        for (partial, side, outpoint, txout) in [
            (
                &partial_refunds[0],
                VaultSide::User,
                funding_outpoint(),
                &user_funding,
            ),
            (
                &partial_refunds[1],
                VaultSide::Hp,
                hp_funding_outpoint(),
                &hp_funding,
            ),
        ] {
            let tx = complete_signed_partial_refund(
                partial,
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                side,
                outpoint,
                txout,
                400_000,
                200,
            )
            .expect("partial refund completes");
            assert_eq!(tx.input.len(), 1);
            assert_eq!(tx.output[0].value.to_sat(), terms.collateral_sats - 200);
        }
    }

    #[test]
    fn setup_session_refuses_wrong_role_zero_seed_and_bad_counterparty_nonces() {
        let params = setup_params();
        // Role-swapped secret: the HP session cannot begin on the
        // user's key.
        assert!(
            begin_vault_signing(VaultSide::Hp, &secret(1), params.clone(), [0x71; 32]).is_err()
        );
        assert!(
            begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [0u8; 32]).is_err()
        );
        // Degenerate announcement refused before nonces exist.
        let mut degenerate = params.clone();
        degenerate.announcement = crate::oracle::announce(&secret(3), &secret(3));
        assert!(begin_vault_signing(VaultSide::User, &secret(1), degenerate, [0x71; 32]).is_err());
        // A refund locktime that does not mean maturity + 7 days
        // is refused at session creation, not after signing.
        let mut early = params.clone();
        early.refund_locktime = SETUP_HEIGHT + 1;
        assert!(begin_vault_signing(VaultSide::User, &secret(1), early, [0x71; 32]).is_err());

        let begin = || {
            begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [0x71; 32])
                .expect("session begins")
        };
        let (_hp, hp_nonces) =
            begin_vault_signing(VaultSide::Hp, &secret(2), params.clone(), [0x72; 32])
                .expect("HP session begins");
        // Copied own nonces, a repeated nonce, a truncated set,
        // and garbage bytes are all refused by sign().
        let (session, own) = begin();
        assert!(session.sign(&own).is_err());
        let mut repeated = hp_nonces.clone();
        repeated.nonces[10] = repeated.nonces[9];
        let (session, _) = begin();
        assert!(session.sign(&repeated).is_err());
        let mut truncated = hp_nonces.clone();
        truncated.nonces.pop();
        let (session, _) = begin();
        assert!(session.sign(&truncated).is_err());
        let mut garbage = hp_nonces.clone();
        garbage.nonces[0] = [0u8; 66];
        let (session, _) = begin();
        assert!(session.sign(&garbage).is_err());
    }

    #[test]
    fn setup_aggregation_refuses_forged_or_misattributed_partials() {
        let params = setup_params();
        let (user_session, user_nonces) =
            begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [0x71; 32])
                .expect("user session begins");
        let (hp_session, hp_nonces) =
            begin_vault_signing(VaultSide::Hp, &secret(2), params.clone(), [0x72; 32])
                .expect("HP session begins");
        let user_partials = user_session.sign(&hp_nonces).expect("user partial-signs");
        let hp_partials = hp_session.sign(&user_nonces).expect("HP partial-signs");
        let aggregate = |un: &VaultPubNonces,
                         hn: &VaultPubNonces,
                         up: &VaultPartialSignatures,
                         hp: &VaultPartialSignatures| {
            aggregate_vault_signatures(&params, un, hn, up, hp)
        };
        // Misattributed: each party's partials presented as the
        // other's.
        assert!(aggregate(&user_nonces, &hp_nonces, &hp_partials, &user_partials).is_err());
        // Forged scalar and truncated partial set.
        let mut forged = user_partials.clone();
        forged.partials[0] = [0xff; 32];
        assert!(aggregate(&user_nonces, &hp_nonces, &forged, &hp_partials).is_err());
        let mut truncated = hp_partials.clone();
        truncated.partials.pop();
        assert!(aggregate(&user_nonces, &hp_nonces, &user_partials, &truncated).is_err());
        // HP nonce set copied from the user's.
        assert!(aggregate(&user_nonces, &user_nonces, &user_partials, &hp_partials).is_err());
        // Parameters moved after signing (a different CET fee)
        // cannot aggregate the partials into a different split.
        let mut moved = params.clone();
        moved.cet_fee_sats = 201;
        assert!(aggregate_vault_signatures(
            &moved,
            &user_nonces,
            &hp_nonces,
            &user_partials,
            &hp_partials
        )
        .is_err());
    }

    #[test]
    fn setup_exchange_and_stored_setup_survive_bytes_only_round_trip() {
        // The whole setup crosses machines as bytes: round-1
        // nonces, round-2 partials, then the aggregated set is
        // stored and reloaded — the restart-after-funding path.
        // Nothing but the encoded bytes and the terms crosses.
        let params = setup_params();
        let terms = canonical_terms();
        let (user_session, user_nonces) =
            begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [0x71; 32])
                .expect("user session begins");
        let (hp_session, hp_nonces) =
            begin_vault_signing(VaultSide::Hp, &secret(2), params.clone(), [0x72; 32])
                .expect("HP session begins");
        let user_nonce_bytes =
            encode_vault_pubnonces(VaultSide::User, &terms, &user_nonces).expect("encode nonces");
        let hp_nonce_bytes =
            encode_vault_pubnonces(VaultSide::Hp, &terms, &hp_nonces).expect("encode nonces");
        assert_eq!(user_nonce_bytes.len(), 38 + 606 * 66);
        let user_nonces =
            decode_vault_pubnonces(&user_nonce_bytes, VaultSide::User, &terms).expect("decode");
        let hp_nonces =
            decode_vault_pubnonces(&hp_nonce_bytes, VaultSide::Hp, &terms).expect("decode");
        let user_partials = user_session.sign(&hp_nonces).expect("user partial-signs");
        let hp_partials = hp_session.sign(&user_nonces).expect("HP partial-signs");
        let user_partial_bytes =
            encode_vault_partial_signatures(VaultSide::User, &terms, &user_partials)
                .expect("encode partials");
        let hp_partial_bytes = encode_vault_partial_signatures(VaultSide::Hp, &terms, &hp_partials)
            .expect("encode partials");
        assert_eq!(user_partial_bytes.len(), 38 + 606 * 32);
        let user_partials =
            decode_vault_partial_signatures(&user_partial_bytes, VaultSide::User, &terms)
                .expect("decode");
        let hp_partials = decode_vault_partial_signatures(&hp_partial_bytes, VaultSide::Hp, &terms)
            .expect("decode");
        let (presigned, refund, partial_refunds) = aggregate_vault_signatures(
            &params,
            &user_nonces,
            &hp_nonces,
            &user_partials,
            &hp_partials,
        )
        .expect("aggregation from decoded bytes passes the receiving gates");

        // Encoding refuses a set the gates refuse: parameters
        // moved after signing, or a reordered grid.
        let mut moved = params.clone();
        moved.cet_fee_sats = 201;
        assert!(encode_presigned_setup(&moved, &presigned, &refund, &partial_refunds).is_err());
        let mut reordered = presigned.clone();
        reordered.swap(0, 1);
        assert!(encode_presigned_setup(&params, &reordered, &refund, &partial_refunds).is_err());

        let stored = encode_presigned_setup(&params, &presigned, &refund, &partial_refunds)
            .expect("encode stored setup");
        assert_eq!(stored.len(), 229 + 602 * 65 + 4 * 64);

        // Tampered stored bytes refuse at load, while funding
        // can still be withheld.
        let other_terms = VaultTerms::new(
            pubkey_of(&secret(1)).serialize(),
            pubkey_of(&secret(2)).serialize(),
            9_000_100,
            1_000_000,
            1_700_000_000,
        )
        .expect("other terms");
        assert!(decode_presigned_setup(&stored, &other_terms, &pinned_oracle_xonly()).is_err());
        assert!(decode_presigned_setup(
            &stored[..stored.len() - 1],
            &terms,
            &pinned_oracle_xonly()
        )
        .is_err());
        let mut over_long = stored.clone();
        over_long.push(0);
        assert!(decode_presigned_setup(&over_long, &terms, &pinned_oracle_xonly()).is_err());
        // Neighbouring steps' first-input adaptor signatures swapped.
        let mut swapped = stored.clone();
        let (first, second) = (229, 229 + 2 * 65);
        for i in 0..65 {
            swapped.swap(first + i, second + i);
        }
        assert!(decode_presigned_setup(&swapped, &terms, &pinned_oracle_xonly()).is_err());
        // One corrupted byte inside the first adaptor signature.
        let mut corrupted = stored.clone();
        corrupted[229 + 10] ^= 1;
        assert!(decode_presigned_setup(&corrupted, &terms, &pinned_oracle_xonly()).is_err());
        // Header tampering: CET fee, refund locktime moved early,
        // funding outpoint, oracle announcement key, kind byte.
        let mut fee_tampered = stored.clone();
        fee_tampered[180] ^= 1;
        assert!(decode_presigned_setup(&fee_tampered, &terms, &pinned_oracle_xonly()).is_err());
        let mut locktime_tampered = stored.clone();
        locktime_tampered[181..185].copy_from_slice(&(SETUP_HEIGHT + 1).to_be_bytes());
        assert!(
            decode_presigned_setup(&locktime_tampered, &terms, &pinned_oracle_xonly()).is_err()
        );
        let mut outpoint_tampered = stored.clone();
        outpoint_tampered[101] ^= 1;
        assert!(
            decode_presigned_setup(&outpoint_tampered, &terms, &pinned_oracle_xonly()).is_err()
        );
        let mut announcement_tampered = stored.clone();
        announcement_tampered[37] ^= 1;
        assert!(
            decode_presigned_setup(&announcement_tampered, &terms, &pinned_oracle_xonly()).is_err()
        );
        let mut kind_tampered = stored.clone();
        kind_tampered[4] = SETUP_KIND_PUBNONCES;
        assert!(decode_presigned_setup(&kind_tampered, &terms, &pinned_oracle_xonly()).is_err());

        // The reloaded set completes exactly like the in-process
        // one: attested +10% CET, joint refund, partial refunds.
        // A stored set under any oracle key but the pinned one
        // refuses on reload, however consistent its header is.
        let foreign_pin = crate::oracle::announce(&secret(4), &secret(5)).oracle_xonly;
        assert!(decode_presigned_setup(&stored, &terms, &foreign_pin).is_err());
        let loaded = decode_presigned_setup(&stored, &terms, &pinned_oracle_xonly())
            .expect("reload stored setup");
        assert_eq!(loaded.params.cet_fee_sats, 212);
        assert_eq!(loaded.params.refund_locktime, 400_000);
        assert_eq!(loaded.presigned.len(), CET_COUNT);
        let (user_funding, hp_funding) = side_fundings();
        let cet = &loaded.presigned[120];
        let completed = complete_presigned_cet(
            cet,
            &loaded.params.announcement,
            &loaded.params.expected_oracle_xonly,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            loaded.params.user_funding_outpoint,
            loaded.params.hp_funding_outpoint,
            [&user_funding, &hp_funding],
            &attestation_secret(&terms, &cet.payout),
        )
        .expect("attested CET completes from the reloaded set");
        assert_eq!(completed.vsize(), 212);
        assert_eq!(completed.output[0].value.to_sat(), 10_101_010);
        assert_eq!(completed.output[1].value.to_sat(), 12_121_212 - 212);
        let refund_tx = complete_signed_refund(
            &loaded.refund,
            &terms,
            &pubkey_of(&secret(1)),
            &pubkey_of(&secret(2)),
            loaded.params.user_funding_outpoint,
            loaded.params.hp_funding_outpoint,
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
        )
        .expect("joint refund completes from the reloaded set");
        assert_eq!(refund_tx.lock_time.to_consensus_u32(), 400_000);
        for (partial, side, outpoint, txout) in [
            (
                &loaded.partial_refunds[0],
                VaultSide::User,
                loaded.params.user_funding_outpoint,
                &user_funding,
            ),
            (
                &loaded.partial_refunds[1],
                VaultSide::Hp,
                loaded.params.hp_funding_outpoint,
                &hp_funding,
            ),
        ] {
            let tx = complete_signed_partial_refund(
                partial,
                &terms,
                &pubkey_of(&secret(1)),
                &pubkey_of(&secret(2)),
                side,
                outpoint,
                txout,
                400_000,
                200,
            )
            .expect("partial refund completes from the reloaded set");
            assert_eq!(tx.output[0].value.to_sat(), terms.collateral_sats - 200);
        }
    }

    #[test]
    fn cross_vault_setup_gate_refuses_shared_nonce_vault_and_funding() {
        // Each setup was gated only in isolation, so a roll
        // successor announced under the predecessor's oracle nonce
        // point passed every receiving gate: settling both vaults
        // publishes two attestation scalars under one nonce with
        // different challenges (the outcome message binds the
        // vault id) and recovers the oracle secret, or the
        // oracle's event-state burn refuses the second attestation
        // and strands the successor on its refund locktime.
        fn build_setup(params: VaultSetupParams, seed: u8) -> PresignedSetup {
            let (user_session, user_nonces) =
                begin_vault_signing(VaultSide::User, &secret(1), params.clone(), [seed; 32])
                    .expect("user session begins");
            let (hp_session, hp_nonces) =
                begin_vault_signing(VaultSide::Hp, &secret(2), params.clone(), [seed + 1; 32])
                    .expect("HP session begins");
            let user_partials = user_session.sign(&hp_nonces).expect("user partial-signs");
            let hp_partials = hp_session.sign(&user_nonces).expect("HP partial-signs");
            let (presigned, refund, partial_refunds) = aggregate_vault_signatures(
                &params,
                &user_nonces,
                &hp_nonces,
                &user_partials,
                &hp_partials,
            )
            .expect("setup passes its isolated receiving gates");
            PresignedSetup {
                params,
                presigned,
                refund,
                partial_refunds,
            }
        }
        fn successor_params(nonce_secret: u8) -> VaultSetupParams {
            // The +10% roll successor: fresh entry price, fresh
            // funding outpoints, same parties and oracle.
            let base = canonical_terms();
            let terms = VaultTerms::new(
                base.user_pubkey,
                base.hp_pubkey,
                9_900_000,
                base.mint_cents,
                base.created_at,
            )
            .expect("successor terms are valid");
            let side = side_funding_txout(&terms).expect("successor side funding works");
            let mut params = setup_params();
            params.announcement = crate::oracle::announce(&secret(3), &secret(nonce_secret));
            params.terms = terms;
            params.user_funding_outpoint = OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([0xef; 32])),
                0,
            );
            params.hp_funding_outpoint = OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x12; 32])),
                1,
            );
            params.user_funding_txout = side.clone();
            params.hp_funding_txout = side;
            params
        }

        let predecessor = build_setup(setup_params(), 0x71);
        // Fresh nonce (secret 6): the successor is admitted.
        let successor = build_setup(successor_params(6), 0x73);
        verify_presigned_setup_against_existing(&successor, std::slice::from_ref(&predecessor))
            .expect("fresh-nonce successor passes against the predecessor");
        verify_presigned_setup_against_existing(&successor, &[])
            .expect("successor passes with nothing held");

        // The predecessor's announcement copied onto the successor
        // (nonce secret 5) passes its isolated gates — aggregation
        // already proved that — and only the cross-vault gate
        // refuses it.
        let copied_nonce = build_setup(successor_params(5), 0x75);
        assert!(verify_presigned_setup_against_existing(
            &copied_nonce,
            std::slice::from_ref(&predecessor)
        )
        .is_err());

        // The same vault set up twice, a funding outpoint shared
        // with the predecessor, a held list that already contains
        // a duplicate, and a setup hand-edited after its gates all
        // refuse.
        assert!(verify_presigned_setup_against_existing(
            &predecessor,
            std::slice::from_ref(&predecessor)
        )
        .is_err());
        let mut shared_funding = successor.clone();
        shared_funding.params.user_funding_outpoint = predecessor.params.user_funding_outpoint;
        assert!(verify_presigned_setup_against_existing(
            &shared_funding,
            std::slice::from_ref(&predecessor)
        )
        .is_err());
        assert!(verify_presigned_setup_against_existing(
            &successor,
            &[predecessor.clone(), predecessor.clone()]
        )
        .is_err());
        let mut hand_edited = successor.clone();
        hand_edited.params.cet_fee_sats = 201;
        assert!(verify_presigned_setup_against_existing(
            &hand_edited,
            std::slice::from_ref(&predecessor)
        )
        .is_err());
    }

    #[test]
    fn setup_message_encoding_refuses_wrong_role_vault_kind_and_garbage() {
        let params = setup_params();
        let terms = canonical_terms();
        let (_session, user_nonces) =
            begin_vault_signing(VaultSide::User, &secret(1), params, [0x71; 32])
                .expect("user session begins");
        let nonce_bytes =
            encode_vault_pubnonces(VaultSide::User, &terms, &user_nonces).expect("encode nonces");
        // Well-formed dummy partials (small scalars) for the
        // encoding checks; aggregation is what proves a partial
        // is really this party's signature.
        let dummy_partials = VaultPartialSignatures {
            partials: (0..SETUP_SIGNING_COUNT)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[28..].copy_from_slice(&((i + 1) as u32).to_be_bytes());
                    b
                })
                .collect(),
        };
        let partial_bytes =
            encode_vault_partial_signatures(VaultSide::User, &terms, &dummy_partials)
                .expect("encode partials");
        assert_eq!(
            decode_vault_partial_signatures(&partial_bytes, VaultSide::User, &terms)
                .expect("decode partials"),
            dummy_partials
        );

        let other_terms = VaultTerms::new(
            pubkey_of(&secret(1)).serialize(),
            pubkey_of(&secret(2)).serialize(),
            9_000_100,
            1_000_000,
            1_700_000_000,
        )
        .expect("other terms");
        // Wrong role, wrong vault, kind confusion.
        assert!(decode_vault_pubnonces(&nonce_bytes, VaultSide::Hp, &terms).is_err());
        assert!(decode_vault_partial_signatures(&partial_bytes, VaultSide::Hp, &terms).is_err());
        assert!(decode_vault_pubnonces(&nonce_bytes, VaultSide::User, &other_terms).is_err());
        assert!(decode_vault_partial_signatures(&nonce_bytes, VaultSide::User, &terms).is_err());
        assert!(decode_vault_pubnonces(&partial_bytes, VaultSide::User, &terms).is_err());
        // Truncated and over-long buffers.
        assert!(decode_vault_pubnonces(
            &nonce_bytes[..nonce_bytes.len() - 1],
            VaultSide::User,
            &terms
        )
        .is_err());
        let mut over_long = nonce_bytes.clone();
        over_long.push(0);
        assert!(decode_vault_pubnonces(&over_long, VaultSide::User, &terms).is_err());
        // Garbage and repeated public nonces inside the encoding.
        let mut garbage = nonce_bytes.clone();
        garbage[38..38 + 66].fill(0);
        assert!(decode_vault_pubnonces(&garbage, VaultSide::User, &terms).is_err());
        let mut repeated = nonce_bytes.clone();
        let first: Vec<u8> = repeated[38..38 + 66].to_vec();
        repeated[38 + 66..38 + 2 * 66].copy_from_slice(&first);
        assert!(decode_vault_pubnonces(&repeated, VaultSide::User, &terms).is_err());
        // Out-of-range and zero partial scalars.
        let mut bad_scalar = partial_bytes.clone();
        bad_scalar[38..38 + 32].fill(0xff);
        assert!(decode_vault_partial_signatures(&bad_scalar, VaultSide::User, &terms).is_err());
        let mut zero_scalar = partial_bytes.clone();
        zero_scalar[38..38 + 32].fill(0);
        assert!(decode_vault_partial_signatures(&zero_scalar, VaultSide::User, &terms).is_err());
        // Encoding refuses what decoding would: truncated sets,
        // bad scalars, and terms whose derived fields were edited.
        let mut truncated_nonces = user_nonces.clone();
        truncated_nonces.nonces.pop();
        assert!(encode_vault_pubnonces(VaultSide::User, &terms, &truncated_nonces).is_err());
        let mut truncated_partials = dummy_partials.clone();
        truncated_partials.partials.pop();
        assert!(
            encode_vault_partial_signatures(VaultSide::User, &terms, &truncated_partials).is_err()
        );
        let mut bad_partials = dummy_partials.clone();
        bad_partials.partials[0] = [0xff; 32];
        assert!(encode_vault_partial_signatures(VaultSide::User, &terms, &bad_partials).is_err());
        let mut edited_terms = terms.clone();
        edited_terms.collateral_sats /= 10;
        assert!(encode_vault_pubnonces(VaultSide::User, &edited_terms, &user_nonces).is_err());
        assert!(decode_vault_pubnonces(&nonce_bytes, VaultSide::User, &edited_terms).is_err());
    }
    /// A P2WPKH wallet input owned by `sk` (the WP1 wallet shape).
    fn owned_p2wpkh_input(sk: &SecretKey, tag: u8, sats: u64) -> FundingInput {
        let pk = pubkey_of(sk).serialize();
        FundingInput {
            outpoint: OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([tag; 32])),
                0,
            ),
            txout: TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    hash160::Hash::hash(&pk).to_byte_array(),
                )),
            },
        }
    }

    /// A P2TR wallet input owned by `sk` at its payout script.
    fn owned_p2tr_input(sk: &SecretKey, tag: u8, sats: u64) -> FundingInput {
        FundingInput {
            outpoint: OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([tag; 32])),
                1,
            ),
            txout: TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: payout_script_pubkey(&pubkey_of(sk).serialize())
                    .expect("payout script works"),
            },
        }
    }

    fn change_script(tag: u8) -> ScriptBuf {
        payout_script_pubkey(&pubkey_of(&secret(tag)).serialize()).expect("change script works")
    }

    /// The tweaked secret spending a party's own payout script.
    fn payout_secret(sk: &SecretKey) -> SecretKey {
        let pk = pubkey_of(sk);
        let base = if pk.serialize()[0] == 0x02 {
            *sk
        } else {
            sk.negate()
        };
        let xonly: [u8; 32] = pk.serialize()[1..].try_into().expect("x-only half");
        let tweak = secp256k1::Scalar::from_be_bytes(tap_tweak(&xonly)).expect("tweak is a scalar");
        base.add_tweak(&tweak).expect("tweak applies")
    }

    /// Sign every input of a side funding tx the way its wallet
    /// would: P2WPKH via BIP 143, P2TR key-path via BIP 341.
    fn sign_side_funding(tx: &mut Transaction, inputs: &[FundingInput], sks: &[&SecretKey]) {
        let secp = Secp256k1::new();
        let prevouts: Vec<TxOut> = inputs.iter().map(|i| i.txout.clone()).collect();
        let mut cache = SighashCache::new(&*tx);
        let mut witnesses = Vec::new();
        for (index, (input, sk)) in inputs.iter().zip(sks.iter()).enumerate() {
            if input.txout.script_pubkey.is_p2wpkh() {
                let sighash = cache
                    .p2wpkh_signature_hash(
                        index,
                        &input.txout.script_pubkey,
                        input.txout.value,
                        EcdsaSighashType::All,
                    )
                    .expect("BIP 143 sighash works");
                let sig = secp.sign_ecdsa(secp256k1::Message::from_digest(*sighash.as_ref()), sk);
                let mut sig_item = sig.serialize_der().to_vec();
                sig_item.push(0x01);
                witnesses.push(bitcoin::Witness::from_slice(&[
                    sig_item,
                    pubkey_of(sk).serialize().to_vec(),
                ]));
            } else {
                let sighash = cache
                    .taproot_key_spend_signature_hash(
                        index,
                        &Prevouts::All(&prevouts),
                        TapSighashType::Default,
                    )
                    .expect("BIP 341 sighash works");
                let keypair = secp256k1::Keypair::from_secret_key(&secp, &payout_secret(sk));
                let sig = secp.sign_schnorr(sighash.as_ref(), &keypair);
                witnesses.push(bitcoin::Witness::from_slice(&[sig.to_byte_array()]));
            }
        }
        for (txin, witness) in tx.input.iter_mut().zip(witnesses) {
            txin.witness = witness;
        }
    }

    #[test]
    fn side_funding_psbt_builds_and_verifies_both_sides() {
        let terms = canonical_terms();
        for (side, sk, tag) in [
            (VaultSide::User, secret(11), 0x51),
            (VaultSide::Hp, secret(12), 0x52),
        ] {
            let input = owned_p2wpkh_input(&sk, tag, terms.collateral_sats + 10_500);
            let psbt = side_funding_psbt(
                &terms,
                side,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
            .expect("side funding PSBT builds");
            // Output 0 is exactly C to the vault script — the
            // outpoint the exit set is co-signed against.
            assert_eq!(psbt.unsigned_tx.output.len(), 2);
            assert_eq!(
                psbt.unsigned_tx.output[0],
                side_funding_txout(&terms).expect("side funding output")
            );
            assert_eq!(psbt.unsigned_tx.output[0].value.to_sat(), 11_111_111);
            assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 10_000);
            assert_eq!(psbt.unsigned_tx.input[0].sequence, Sequence::MAX);
            assert_eq!(psbt.fee().expect("fee").to_sat(), 500);
            // The bytes handed to the counterparty verify secret-free.
            let received = Psbt::deserialize(&psbt.serialize()).expect("PSBT round-trips");
            verify_side_funding_psbt(
                &received,
                &terms,
                side,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
            .expect("received side funding PSBT verifies");
        }
        // Exact-cover input: no change output at all.
        let exact = owned_p2wpkh_input(&secret(11), 0x53, terms.collateral_sats + 500);
        let psbt = side_funding_psbt(
            &terms,
            VaultSide::User,
            std::slice::from_ref(&exact),
            &change_script(0x33),
            500,
        )
        .expect("exact-cover PSBT builds");
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
    }

    #[test]
    fn side_funding_psbt_builder_refusals() {
        let terms = canonical_terms();
        let input = owned_p2wpkh_input(&secret(11), 0x51, terms.collateral_sats + 10_500);
        let build = |inputs: &[FundingInput], change: &ScriptBuf, fee: u64| {
            side_funding_psbt(&terms, VaultSide::User, inputs, change, fee)
        };
        assert!(build(std::slice::from_ref(&input), &change_script(0x33), 500).is_ok());
        // Zero fee would not relay — and neither would a merely
        // nonzero one: this shape (one P2WPKH input, P2TR funding
        // output + P2TR change) measures 165 vB signed, so the
        // 1 sat/vB floor is 165 sats and 164 refuses.
        assert!(build(std::slice::from_ref(&input), &change_script(0x33), 0).is_err());
        assert!(build(std::slice::from_ref(&input), &change_script(0x33), 164).is_err());
        assert!(build(std::slice::from_ref(&input), &change_script(0x33), 165).is_ok());
        // Short side, duplicate UTXO, no inputs.
        let short = owned_p2wpkh_input(&secret(11), 0x54, terms.collateral_sats);
        assert!(build(std::slice::from_ref(&short), &change_script(0x33), 500).is_err());
        assert!(build(&[input.clone(), input.clone()], &change_script(0x33), 500).is_err());
        assert!(build(&[], &change_script(0x33), 500).is_err());
        // Dust change and change into the vault script.
        let dusty = owned_p2wpkh_input(&secret(11), 0x55, terms.collateral_sats + 600);
        assert!(build(std::slice::from_ref(&dusty), &change_script(0x33), 500).is_err());
        let vault_script = vault_funding_script(&terms).expect("vault script");
        assert!(build(std::slice::from_ref(&input), &vault_script, 500).is_err());
        // An input already locked in the vault is not a wallet coin.
        let locked = FundingInput {
            outpoint: funding_outpoint(),
            txout: side_funding_txout(&terms).expect("side funding output"),
        };
        assert!(build(&[locked, input.clone()], &change_script(0x33), 500).is_err());
        // Edited terms do not re-derive.
        let mut edited = terms.clone();
        edited.collateral_sats /= 10;
        assert!(side_funding_psbt(
            &edited,
            VaultSide::User,
            std::slice::from_ref(&input),
            &change_script(0x33),
            500,
        )
        .is_err());
    }

    #[test]
    fn verify_side_funding_psbt_refuses_tampered_psbts() {
        let terms = canonical_terms();
        let input = owned_p2wpkh_input(&secret(11), 0x51, terms.collateral_sats + 10_500);
        let agreed = side_funding_psbt(
            &terms,
            VaultSide::User,
            std::slice::from_ref(&input),
            &change_script(0x33),
            500,
        )
        .expect("side funding PSBT builds");
        let verify = |psbt: &Psbt| {
            verify_side_funding_psbt(
                psbt,
                &terms,
                VaultSide::User,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
        };
        assert!(verify(&agreed).is_ok());
        // Change redirected, 1 sat shaved into the fee, extra output.
        let mut tampered = agreed.clone();
        tampered.unsigned_tx.output[1].script_pubkey = change_script(0x55);
        assert!(verify(&tampered).is_err());
        let mut tampered = agreed.clone();
        tampered.unsigned_tx.output[1].value = Amount::from_sat(9_999);
        assert!(verify(&tampered).is_err());
        let mut tampered = agreed.clone();
        tampered.unsigned_tx.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: change_script(0x55),
        });
        tampered.outputs.push(Default::default());
        assert!(verify(&tampered).is_err());
        // Funding output itself moved off C / off the vault script.
        let mut tampered = agreed.clone();
        tampered.unsigned_tx.output[0].value = Amount::from_sat(terms.collateral_sats - 1);
        assert!(verify(&tampered).is_err());
        // RBF signalling.
        let mut tampered = agreed.clone();
        tampered.unsigned_tx.input[0].sequence = Sequence(0xFFFFFFFD);
        assert!(verify(&tampered).is_err());
        // Witness UTXO amount inflated.
        let mut tampered = agreed.clone();
        tampered.inputs[0]
            .witness_utxo
            .as_mut()
            .expect("witness UTXO")
            .value = Amount::from_sat(terms.collateral_sats + 110_500);
        assert!(verify(&tampered).is_err());
        // Sighash type weaker than the whole transaction.
        let mut tampered = agreed.clone();
        tampered.inputs[0].sighash_type =
            Some(bitcoin::sighash::EcdsaSighashType::SinglePlusAnyoneCanPay.into());
        assert!(verify(&tampered).is_err());
        // Unknown global key-value.
        let mut tampered = agreed.clone();
        tampered.unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0x99,
                key: vec![0x01],
            },
            vec![0x02],
        );
        assert!(verify(&tampered).is_err());
        // The transaction itself is side-agnostic (both sides lock
        // the same C to the same script); the side is bound by the
        // agreed inputs, and the ledger refuses one txid booked as
        // both sides. A wrong agreed fee still refuses.
        assert!(verify_side_funding_psbt(
            &agreed,
            &terms,
            VaultSide::User,
            std::slice::from_ref(&input),
            &change_script(0x33),
            501,
        )
        .is_err());
    }

    #[test]
    fn completed_exits_verify_with_no_secrets_and_tampering_fails() {
        let terms = canonical_terms();
        let (user_funding, hp_funding) = side_fundings();
        let user_pk = pubkey_of(&secret(1));
        let hp_pk = pubkey_of(&secret(2));

        // CET: the +10% step completed from the attestation verifies
        // as the expected step at the agreed fee, and only there.
        let announcement = crate::oracle::announce(&secret(3), &secret(5));
        let presigned = presign_canonical_grid(212);
        let cet = &presigned[120];
        let s = attestation_secret(&terms, &cet.payout);
        let completed_cet = complete_presigned_cet(
            cet,
            &announcement,
            &pinned_oracle_xonly(),
            &terms,
            &user_pk,
            &hp_pk,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            &s,
        )
        .expect("attested CET completes");
        let verify_cet = |tx: &Transaction, payout: &CetPayout, fee: u64| {
            verify_completed_cet(
                tx,
                &terms,
                &user_pk,
                &hp_pk,
                payout,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                fee,
            )
        };
        verify_cet(&completed_cet, &cet.payout, 212).expect("completed CET verifies");
        // Neighbouring step, wrong fee, and zero fee all refuse.
        assert!(verify_cet(&completed_cet, &presigned[121].payout, 212).is_err());
        assert!(verify_cet(&completed_cet, &cet.payout, 201).is_err());
        assert!(verify_cet(&completed_cet, &cet.payout, 0).is_err());
        // One satoshi moved between outputs.
        let mut moved = completed_cet.clone();
        moved.output[0].value = Amount::from_sat(moved.output[0].value.to_sat() + 1);
        moved.output[1].value = Amount::from_sat(moved.output[1].value.to_sat() - 1);
        assert!(verify_cet(&moved, &cet.payout, 212).is_err());
        // Unsigned, half-signed, corrupted, swapped and 65-byte
        // (weaker-sighash) witnesses all refuse.
        let mut unsigned = completed_cet.clone();
        unsigned.input[0].witness = bitcoin::Witness::new();
        unsigned.input[1].witness = bitcoin::Witness::new();
        assert!(verify_cet(&unsigned, &cet.payout, 212).is_err());
        let mut half = completed_cet.clone();
        half.input[1].witness = bitcoin::Witness::new();
        assert!(verify_cet(&half, &cet.payout, 212).is_err());
        let mut corrupted = completed_cet.clone();
        let mut bad = corrupted.input[0].witness[0].to_vec();
        bad[40] ^= 1;
        corrupted.input[0].witness = bitcoin::Witness::from_slice(&[bad]);
        assert!(verify_cet(&corrupted, &cet.payout, 212).is_err());
        let mut swapped = completed_cet.clone();
        swapped.input.swap(0, 1);
        assert!(verify_cet(&swapped, &cet.payout, 212).is_err());
        let mut sighash_byte = completed_cet.clone();
        let mut long = sighash_byte.input[0].witness[0].to_vec();
        long.push(0x03); // SIGHASH_SINGLE
        sighash_byte.input[0].witness = bitcoin::Witness::from_slice(&[long]);
        assert!(verify_cet(&sighash_byte, &cet.payout, 212).is_err());

        // Joint refund: verifies at the agreed locktime and fees.
        let refund = signed_canonical_refund(400_000, 106);
        let completed_refund = complete_signed_refund(
            &refund,
            &terms,
            &user_pk,
            &hp_pk,
            funding_outpoint(),
            hp_funding_outpoint(),
            [&user_funding, &hp_funding],
            400_000,
            106,
            106,
        )
        .expect("refund completes");
        let verify_refund = |tx: &Transaction, locktime: u32, u_fee: u64, h_fee: u64| {
            verify_completed_refund(
                tx,
                &terms,
                &user_pk,
                &hp_pk,
                funding_outpoint(),
                hp_funding_outpoint(),
                [&user_funding, &hp_funding],
                locktime,
                u_fee,
                h_fee,
            )
        };
        verify_refund(&completed_refund, 400_000, 106, 106).expect("completed refund verifies");
        assert!(verify_refund(&completed_refund, 399_999, 106, 106).is_err());
        assert!(verify_refund(&completed_refund, 400_000, 105, 106).is_err());
        assert!(verify_refund(&completed_refund, 400_000, 0, 0).is_err());
        // Earlier locktime and a final sequence disabling it.
        let mut early = completed_refund.clone();
        early.lock_time = LockTime::from_height(399_999).unwrap();
        assert!(verify_refund(&early, 400_000, 106, 106).is_err());
        let mut final_seq = completed_refund.clone();
        final_seq.input[0].sequence = Sequence::MAX;
        assert!(verify_refund(&final_seq, 400_000, 106, 106).is_err());
        let mut shaved = completed_refund.clone();
        shaved.output[0].value = Amount::from_sat(shaved.output[0].value.to_sat() - 1);
        assert!(verify_refund(&shaved, 400_000, 106, 106).is_err());
        let mut unsigned_refund = completed_refund.clone();
        unsigned_refund.input[1].witness = bitcoin::Witness::new();
        assert!(verify_refund(&unsigned_refund, 400_000, 106, 106).is_err());

        // Partial refund: the user side verifies only as the user
        // side, at the agreed locktime and fee.
        let partial = sign_partial_refund_tx(
            &secret(1),
            &secret(2),
            &terms,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            111,
            SETUP_HEIGHT,
            SETUP_NOW,
            [0x61; 32],
            [0x71; 32],
        )
        .expect("partial refund signs");
        let completed_partial = complete_signed_partial_refund(
            &partial,
            &terms,
            &user_pk,
            &hp_pk,
            VaultSide::User,
            funding_outpoint(),
            &user_funding,
            400_000,
            111,
        )
        .expect("partial refund completes");
        let verify_partial = |tx: &Transaction, side: VaultSide, locktime: u32, fee: u64| {
            verify_completed_partial_refund(
                tx,
                &terms,
                &user_pk,
                &hp_pk,
                side,
                funding_outpoint(),
                &user_funding,
                locktime,
                fee,
            )
        };
        verify_partial(&completed_partial, VaultSide::User, 400_000, 111)
            .expect("completed partial refund verifies");
        assert!(verify_partial(&completed_partial, VaultSide::Hp, 400_000, 111).is_err());
        assert!(verify_partial(&completed_partial, VaultSide::User, 399_999, 106).is_err());
        assert!(verify_partial(&completed_partial, VaultSide::User, 400_000, 0).is_err());
        let mut redirected = completed_partial.clone();
        redirected.output[0].script_pubkey =
            payout_script_pubkey(&terms.hp_pubkey).expect("payout script");
        assert!(verify_partial(&redirected, VaultSide::User, 400_000, 111).is_err());
        let mut corrupted_partial = completed_partial.clone();
        let mut bad = corrupted_partial.input[0].witness[0].to_vec();
        bad[40] ^= 1;
        corrupted_partial.input[0].witness = bitcoin::Witness::from_slice(&[bad]);
        assert!(verify_partial(&corrupted_partial, VaultSide::User, 400_000, 111).is_err());
    }

    #[test]
    fn verify_final_side_funding_tx_accepts_wallet_signed_both_sides() {
        let terms = canonical_terms();
        // User funds from a P2WPKH wallet UTXO, HP from P2TR: both
        // wallet shapes, each in its own transaction (spec §3).
        let (user_sk, hp_sk) = (secret(11), secret(12));
        let cases = [
            (
                VaultSide::User,
                owned_p2wpkh_input(&user_sk, 0x51, terms.collateral_sats + 10_500),
                &user_sk,
            ),
            (
                VaultSide::Hp,
                owned_p2tr_input(&hp_sk, 0x52, terms.collateral_sats + 20_500),
                &hp_sk,
            ),
        ];
        for (side, input, sk) in cases {
            let mut tx = side_funding_psbt(
                &terms,
                side,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
            .expect("side funding PSBT builds")
            .unsigned_tx;
            let agreed_txid = tx.compute_txid();
            sign_side_funding(&mut tx, std::slice::from_ref(&input), &[sk]);
            assert_eq!(
                tx.compute_txid(),
                agreed_txid,
                "witnesses do not move the txid"
            );
            let outpoint = verify_final_side_funding_tx(
                &tx,
                &terms,
                side,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
            .expect("wallet-signed final funding tx verifies");
            assert_eq!(outpoint, OutPoint::new(agreed_txid, 0));
        }
    }

    #[test]
    fn verify_final_side_funding_tx_refuses_tampered_or_unsigned() {
        let terms = canonical_terms();
        let user_sk = secret(11);
        let input = owned_p2wpkh_input(&user_sk, 0x51, terms.collateral_sats + 10_500);
        let unsigned = side_funding_psbt(
            &terms,
            VaultSide::User,
            std::slice::from_ref(&input),
            &change_script(0x33),
            500,
        )
        .expect("side funding PSBT builds")
        .unsigned_tx;
        let check = |tx: &Transaction| {
            verify_final_side_funding_tx(
                tx,
                &terms,
                VaultSide::User,
                std::slice::from_ref(&input),
                &change_script(0x33),
                500,
            )
        };
        let mut signed = unsigned.clone();
        sign_side_funding(&mut signed, std::slice::from_ref(&input), &[&user_sk]);
        assert!(check(&signed).is_ok());
        // Unsigned, redirected change, 1-sat shave, RBF.
        assert!(check(&unsigned).is_err());
        let mut redirected = signed.clone();
        redirected.output[1].script_pubkey = change_script(0x99);
        assert!(check(&redirected).is_err());
        let mut shaved = signed.clone();
        shaved.output[1].value -= Amount::from_sat(1);
        assert!(check(&shaved).is_err());
        let mut rbf = signed.clone();
        rbf.input[0].sequence = Sequence(0xFFFFFFFD);
        assert!(check(&rbf).is_err());
        // Foreign pubkey and a weaker sighash byte.
        let mut foreign = signed.clone();
        foreign.input[0].witness = bitcoin::Witness::from_slice(&[
            signed.input[0].witness[0].to_vec(),
            pubkey_of(&secret(13)).serialize().to_vec(),
        ]);
        assert!(check(&foreign).is_err());
        let mut weak = signed.clone();
        let mut weak_sig = signed.input[0].witness[0].to_vec();
        *weak_sig.last_mut().expect("sig item nonempty") = 0x83;
        weak.input[0].witness =
            bitcoin::Witness::from_slice(&[weak_sig, signed.input[0].witness[1].to_vec()]);
        assert!(check(&weak).is_err());
        // A P2WSH input is refused as unsupported, never waved through.
        let p2wsh = FundingInput {
            outpoint: OutPoint::new(
                Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x56; 32])),
                0,
            ),
            txout: TxOut {
                value: Amount::from_sat(terms.collateral_sats + 10_500),
                script_pubkey: ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array(
                    [0x77; 32],
                )),
            },
        };
        let mut tx = side_funding_psbt(
            &terms,
            VaultSide::User,
            std::slice::from_ref(&p2wsh),
            &change_script(0x33),
            500,
        )
        .expect("P2WSH-input PSBT builds")
        .unsigned_tx;
        tx.input[0].witness = bitcoin::Witness::from_slice(&[vec![0x30; 71], vec![0x51]]);
        assert!(verify_final_side_funding_tx(
            &tx,
            &terms,
            VaultSide::User,
            std::slice::from_ref(&p2wsh),
            &change_script(0x33),
            500,
        )
        .is_err());
    }
    #[test]
    fn funding_pair_gates_refuse_a_shared_wallet_utxo() {
        let terms = canonical_terms();
        let (user_sk, hp_sk) = (secret(11), secret(12));
        let user_input = owned_p2wpkh_input(&user_sk, 0x51, terms.collateral_sats + 10_500);
        let hp_input = owned_p2tr_input(&hp_sk, 0x52, terms.collateral_sats + 20_500);
        let (user_change, hp_change) = (change_script(0x33), change_script(0x34));
        let user_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&user_input),
            change_script: &user_change,
            fee_sats: 500,
        };
        let hp_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&hp_input),
            change_script: &hp_change,
            fee_sats: 500,
        };
        let user_psbt = side_funding_psbt(
            &terms,
            VaultSide::User,
            user_plan.inputs,
            user_plan.change_script,
            user_plan.fee_sats,
        )
        .expect("user funding PSBT builds");
        let hp_psbt = side_funding_psbt(
            &terms,
            VaultSide::Hp,
            hp_plan.inputs,
            hp_plan.change_script,
            hp_plan.fee_sats,
        )
        .expect("HP funding PSBT builds");
        // Disjoint plans pass and return the two funding outpoints.
        let (user_outpoint, hp_outpoint) =
            verify_funding_psbt_pair(&user_psbt, &hp_psbt, &terms, &user_plan, &hp_plan)
                .expect("disjoint funding pair verifies");
        assert_eq!(
            user_outpoint,
            OutPoint::new(user_psbt.unsigned_tx.compute_txid(), 0)
        );
        assert_eq!(
            hp_outpoint,
            OutPoint::new(hp_psbt.unsigned_tx.compute_txid(), 0)
        );
        assert_ne!(user_outpoint, hp_outpoint);

        // The premise gap: both sides spend the SAME wallet UTXO
        // with different change, so the txids (and funding
        // outpoints) differ and each PSBT verifies in isolation —
        // yet only one funding transaction could ever confirm.
        let shared_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&user_input),
            change_script: &hp_change,
            fee_sats: 600,
        };
        let shared_psbt = side_funding_psbt(
            &terms,
            VaultSide::Hp,
            shared_plan.inputs,
            shared_plan.change_script,
            shared_plan.fee_sats,
        )
        .expect("shared-input HP funding PSBT builds");
        assert_ne!(
            shared_psbt.unsigned_tx.compute_txid(),
            user_psbt.unsigned_tx.compute_txid()
        );
        verify_side_funding_psbt(
            &shared_psbt,
            &terms,
            VaultSide::Hp,
            shared_plan.inputs,
            shared_plan.change_script,
            shared_plan.fee_sats,
        )
        .expect("shared-input PSBT verifies in isolation");
        assert!(verify_funding_psbt_pair(
            &user_psbt,
            &shared_psbt,
            &terms,
            &user_plan,
            &shared_plan,
        )
        .is_err());

        // Partial overlap across several inputs is refused too.
        let extra = owned_p2wpkh_input(&hp_sk, 0x53, 5_000);
        let overlap_inputs = [extra, user_input.clone()];
        let overlap_plan = SideFundingPlan {
            inputs: &overlap_inputs,
            change_script: &hp_change,
            fee_sats: 500,
        };
        assert!(ensure_disjoint_funding_inputs(&user_plan, &overlap_plan).is_err());
        assert!(ensure_disjoint_funding_inputs(&user_plan, &hp_plan).is_ok());
    }

    #[test]
    fn final_funding_pair_gate_refuses_a_shared_wallet_utxo() {
        let terms = canonical_terms();
        let (user_sk, hp_sk) = (secret(11), secret(12));
        let user_input = owned_p2wpkh_input(&user_sk, 0x51, terms.collateral_sats + 10_500);
        let hp_input = owned_p2tr_input(&hp_sk, 0x52, terms.collateral_sats + 20_500);
        let (user_change, hp_change) = (change_script(0x33), change_script(0x34));
        let user_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&user_input),
            change_script: &user_change,
            fee_sats: 500,
        };
        let hp_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&hp_input),
            change_script: &hp_change,
            fee_sats: 500,
        };
        let sign_plan = |side: VaultSide, plan: &SideFundingPlan<'_>, sk: &SecretKey| {
            let mut tx =
                side_funding_psbt(&terms, side, plan.inputs, plan.change_script, plan.fee_sats)
                    .expect("funding PSBT builds")
                    .unsigned_tx;
            sign_side_funding(&mut tx, plan.inputs, &[sk]);
            tx
        };
        let user_tx = sign_plan(VaultSide::User, &user_plan, &user_sk);
        let hp_tx = sign_plan(VaultSide::Hp, &hp_plan, &hp_sk);
        let (user_outpoint, hp_outpoint) =
            verify_final_funding_tx_pair(&user_tx, &hp_tx, &terms, &user_plan, &hp_plan)
                .expect("disjoint final funding pair verifies");
        assert_eq!(user_outpoint, OutPoint::new(user_tx.compute_txid(), 0));
        assert_eq!(hp_outpoint, OutPoint::new(hp_tx.compute_txid(), 0));

        // Same wallet UTXO on both sides, validly signed in both
        // transactions: each final transaction verifies alone,
        // the pair must not reach broadcast.
        let shared_plan = SideFundingPlan {
            inputs: std::slice::from_ref(&user_input),
            change_script: &hp_change,
            fee_sats: 600,
        };
        let shared_tx = sign_plan(VaultSide::Hp, &shared_plan, &user_sk);
        verify_final_side_funding_tx(
            &shared_tx,
            &terms,
            VaultSide::Hp,
            shared_plan.inputs,
            shared_plan.change_script,
            shared_plan.fee_sats,
        )
        .expect("shared-input final tx verifies in isolation");
        assert!(verify_final_funding_tx_pair(
            &user_tx,
            &shared_tx,
            &terms,
            &user_plan,
            &shared_plan,
        )
        .is_err());
    }
}

//! Guarded vault v2: the anti-collusion redesign (audit 2026-12-17,
//! finding B-01) plus the tailed CET grid (F-01/F-02), authenticated
//! `P0` (B-03), decrementing-timelock refunds (AUD-04.2), per-roll
//! child keys (AUD-20) and the single-transaction roll (AUD-09).
//! Full design, trust model and rejected alternatives:
//! `prototype/remediation/GUARDED_VAULT.md`.
//!
//! The v1 vault is a MuSig2 2-of-2 key-path output. That is a sound
//! bilateral DLC and an unsound backing for a token held by third
//! parties: the two people who owe the money hold both keys, so after
//! minting and selling they can sign any spend at all. Pre-signed
//! adaptor CETs do not restrain the signers themselves.
//!
//! V2 removes the key path and adds a signer the colluders do not
//! control, using only primitives active on Bitcoin today:
//!
//! * Taproot with a NUMS internal key (hash-to-curve, unknown discrete
//!   log): the key path is unspendable by anyone.
//! * ONE tapscript leaf:
//!   `<G1> CHECKSIG <G2> CHECKSIGADD ... <G7> CHECKSIGADD
//!    <5> GREATERTHANOREQUAL VERIFY <U> CHECKSIGVERIFY <HP> CHECKSIG`
//!   where `G1..G7` are the seven oracle operators' individual keys.
//!   Every spend needs the user, the HP, AND at least five guards.
//! * At setup, before funding, the user and HP plain-sign every CET
//!   and the refund, and each guard adaptor-signs every CET under
//!   that outcome's oracle adaptor point (plain-signing only the
//!   refund). The whole bundle is verified and published. A Schnorr
//!   signature binds outputs, amounts and locktime, so the colluding
//!   pair holds no guard signature over anything except the committed
//!   CETs -- and those only complete under the attested outcome --
//!   and the timelocked refund. Signing the CETs in clear would be
//!   the fatal variant (colluders would pick the favourable CET);
//!   the adaptor encryption is what makes publication safe.
//! * No live guard signature is needed to settle or refund, so guard
//!   refusal after setup cannot strand funds. Live guard signing is
//!   reserved for two declared policy acts: refund updates and the
//!   cooperative roll, each checked against attested price / burn
//!   evidence before signing.
//!
//! Marginal trust, stated exactly: five guards plus user plus HP can
//! spend arbitrarily. But five oracle operators could already attest
//! the floor outcome and direct the whole vault to the user leg, so
//! reusing the same set as guards adds timing and destination
//! freedom to a coalition that already had the money, not a new
//! coalition. Five guards alone cannot spend a vault (they lack both
//! party signatures); the pair alone cannot either. The settlement
//! escrow for secondary holders is the one place five guards act
//! alone, and it is labelled custodial-threshold where it is defined.
//!
//! Regtest/signet only. No mainnet, no real BTC, no token.

use bitcoin::blockdata::opcodes::all::*;
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::Hash;
use bitcoin::key::UntweakedPublicKey;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
use bitcoin::{absolute::LockTime, transaction::Version};
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use musig2::secp::{Point, Scalar};
use musig2::{AdaptorSignature, LiftedSignature};
use secp256k1::{PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::cet::{core_grid_bps, nearest_step, settle_sats};
use crate::terms::{VaultTerms, P2TR_DUST_SATS, RANGE_MIN_BPS};
use crate::tx::TxError;

/// Guard operators in the leaf; at least [`GUARD_THRESHOLD`] must sign.
pub const GUARD_COUNT: usize = 7;
pub const GUARD_THRESHOLD: i64 = 5;
/// P2A anchor value. Anyone can spend it, so any keeper or holder can
/// CPFP a CET whose pre-signed fee went stale (audit B-13) without
/// any signer's cooperation.
pub const ANCHOR_SATS: u64 = 240;
/// Upper grid end: 80,000 bps = 8.0x `P0` (F-02). Above 2.0x the
/// step is 200 bps, whose half-step at 2.0x is 0.50% of price --
/// the same worst relative quantization the core grid has at its
/// floor -- and strictly less above that.
pub const RANGE_V2_MAX_BPS: u32 = 80_000;
pub const UPPER_STEP_BPS: u32 = 200;
/// 1 tail-low + 301 core + 300 upper + 1 tail-high.
pub const OUTCOME_V2_COUNT: usize = 603;
/// Smallest per-side collateral whose 8.0x user share clears dust:
/// `floor(C.x / 8) >= 331` exactly when `C >= 2648`.
pub const MIN_COLLATERAL_V2_SATS: u64 = 8 * (P2TR_DUST_SATS + 1);
/// A `P0` attestation window must end at most this many seconds
/// before the vault's creation time (B-03).
pub const P0_MAX_AGE_SECONDS: u64 = 600;

pub(crate) fn err(s: impl Into<String>) -> TxError {
    TxError::InvalidTransaction(s.into())
}
pub(crate) fn kerr(s: impl Into<String>) -> TxError {
    TxError::InvalidKeys(s.into())
}

/// NUMS internal key: try-and-increment hash-to-curve over a public
/// string. Nobody knows its discrete log (finding one is the ECDLP),
/// and anyone can re-derive it, so there is no trusted constant and
/// no key-path spend. This is the BIP-341 recommended construction
/// with a SATD-specific string.
pub fn nums_internal_key() -> XOnlyPublicKey {
    for counter in 0u32.. {
        let mut h = Sha256::new();
        h.update(b"SATD-NUMS-INTERNAL-KEY-v2");
        h.update(counter.to_be_bytes());
        let x: [u8; 32] = h.finalize().into();
        if let Ok(k) = XOnlyPublicKey::from_byte_array(x) {
            return k;
        }
    }
    unreachable!("hash-to-curve terminates")
}

/// The canonical guard/oracle set a vault is bound to (B-03): the
/// seven operators' individual x-only guard keys and the FROST group
/// x-only key that attests prices and `P0`. A contract or verifier
/// pins accepted `set_id`s; a vault naming any other set is not SATD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardSet {
    pub guard_xonly: [[u8; 32]; GUARD_COUNT],
    pub oracle_xonly: [u8; 32],
}

impl GuardSet {
    pub fn validate(&self) -> Result<(), TxError> {
        let mut seen = Vec::new();
        for k in self.guard_xonly.iter().chain([&self.oracle_xonly]) {
            XOnlyPublicKey::from_byte_array(*k)
                .map_err(|_| kerr("guard/oracle key is not a curve point"))?;
            if seen.contains(k) {
                return Err(kerr("guard set repeats a key; 5-of-7 needs seven keys"));
            }
            seen.push(*k);
        }
        Ok(())
    }
    /// `SHA256(domain || oracle || G1..G7)`, order-significant.
    pub fn set_id(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"SATD-GUARD-SET-v2");
        h.update(self.oracle_xonly);
        for k in &self.guard_xonly {
            h.update(k);
        }
        h.finalize().into()
    }
}

// ---------------------------------------------------------------- B-03

/// Signed `P0`: the oracle group's BIP-340 signature over the vault's
/// identity fields, the exact entry price and the TWAP window end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P0Attestation {
    pub p0_cents: u64,
    pub window_end: u64,
    pub signature: [u8; 64],
}

/// The 32-byte message a `P0` attestation signs. It binds the set,
/// both parties, notional, price, window and creation time, so an
/// attestation cannot be replayed onto another vault, set or price.
pub fn p0_message(set: &GuardSet, terms: &VaultTerms, window_end: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SATD-P0-ATTESTATION-v2");
    h.update(set.set_id());
    h.update(terms.user_pubkey);
    h.update(terms.hp_pubkey);
    h.update(terms.mint_cents.to_be_bytes());
    h.update(terms.p0_cents.to_be_bytes());
    h.update(window_end.to_be_bytes());
    h.update(terms.created_at.to_be_bytes());
    h.finalize().into()
}

/// B-03 gate: terms activate only if `P0` is exactly the price the
/// pinned oracle group signed for THIS vault, from a window ending
/// at most [`P0_MAX_AGE_SECONDS`] before creation. An inflated `P0`
/// (collateral 1/10, full mint) and a self-made oracle set both fail
/// here: the first has no signature, the second has the wrong
/// `set_id` for the verifier's pinned set.
pub fn verify_p0(set: &GuardSet, terms: &VaultTerms, att: &P0Attestation) -> Result<(), TxError> {
    set.validate()?;
    terms.validate().map_err(kerr)?;
    if att.p0_cents != terms.p0_cents {
        return Err(err("attested P0 is not the terms P0"));
    }
    if att.window_end > terms.created_at
        || terms.created_at - att.window_end > P0_MAX_AGE_SECONDS
    {
        return Err(err("P0 window is stale or in the future"));
    }
    let msg = p0_message(set, terms, att.window_end);
    let sig = secp256k1::schnorr::Signature::from_byte_array(att.signature);
    let key = XOnlyPublicKey::from_byte_array(set.oracle_xonly)
        .map_err(|_| kerr("oracle key is not a point"))?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &key)
        .map_err(|_| err("P0 signature does not verify under the pinned oracle group"))
}

// ------------------------------------------------------------ F-01/F-02

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeKind {
    /// Attested price strictly below 0.5x: pays the floor split
    /// (user leg everything, HP zero). The insurance shortfall is
    /// computed against THIS confirmed payout, never a hypothetical.
    TailLow,
    Grid,
    /// Attested price strictly above 8.0x: pays the 8.0x split.
    /// Clamp, not peg -- declared, bounded, and never a 50/50 refund.
    TailHigh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V2Outcome {
    pub index: usize,
    pub kind: OutcomeKind,
    /// Grid price this outcome pays at, bps of `P0`.
    pub price_bps: u32,
    pub price_cents: u64,
    pub user_sats: u64,
    pub hp_sats: u64,
}

/// The 601 grid prices: core 5000..=20000 by 50, then 20200..=80000
/// by 200. Asymmetric on purpose: below 0.5x the HP share would go
/// negative (mathematics stops), above 2.0x nothing breaks, so the
/// old 2.0x cap was a choice the tails now undo.
pub fn grid_v2_bps() -> Vec<u32> {
    let mut g = core_grid_bps();
    let mut bps = 20_000 + UPPER_STEP_BPS;
    while bps <= RANGE_V2_MAX_BPS {
        g.push(bps);
        bps += UPPER_STEP_BPS;
    }
    g
}

fn outcome_at(terms: &VaultTerms, index: usize, kind: OutcomeKind, bps: u32) -> Option<V2Outcome> {
    let price_cents = u64::try_from((terms.p0_cents as u128 * bps as u128 + 5_000) / 10_000).ok()?;
    let (user_sats, hp_sats) = settle_sats(terms, price_cents)?;
    Some(V2Outcome { index, kind, price_bps: bps, price_cents, user_sats, hp_sats })
}

/// Outcome `index` of 603: 0 = tail-low, 1..=601 = grid, 602 =
/// tail-high. `None` outside, or when `P0` is so large the 8.0x grid
/// price overflows u64 cents (v2 terms must be refused then, whole).
pub fn outcome_v2(terms: &VaultTerms, index: usize) -> Option<V2Outcome> {
    let grid = grid_v2_bps();
    match index {
        0 => outcome_at(terms, 0, OutcomeKind::TailLow, RANGE_MIN_BPS),
        i if i <= grid.len() => outcome_at(terms, i, OutcomeKind::Grid, grid[i - 1]),
        i if i == grid.len() + 1 => {
            outcome_at(terms, i, OutcomeKind::TailHigh, RANGE_V2_MAX_BPS)
        }
        _ => None,
    }
}

/// F-01/F-02 invariant: EVERY attested price `p > 0` maps to exactly
/// one pre-signed outcome. Below 0.5x tail-low, above 8.0x tail-high,
/// otherwise the nearest grid step by the AUD-12 exact rule. There
/// is no price whose only exit is the refund.
pub fn outcome_for_price_v2(terms: &VaultTerms, p1_cents: u64) -> Option<V2Outcome> {
    if p1_cents == 0 || terms.p0_cents == 0 {
        return None;
    }
    let scaled = p1_cents as u128 * 10_000;
    if scaled < terms.p0_cents as u128 * RANGE_MIN_BPS as u128 {
        return outcome_v2(terms, 0);
    }
    if scaled > terms.p0_cents as u128 * RANGE_V2_MAX_BPS as u128 {
        return outcome_v2(terms, OUTCOME_V2_COUNT - 1);
    }
    let grid = grid_v2_bps();
    let k = nearest_step(terms.p0_cents, p1_cents, &grid)?;
    outcome_v2(terms, k + 1)
}

/// Outcome message v2: binds vault, guard set, index, kind and bps,
/// so an attestation adapts one outcome of one vault under one set.
pub fn outcome_message_v2(terms: &VaultTerms, set: &GuardSet, o: &V2Outcome) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SATD-DLC-OUTCOME-v2");
    h.update(terms.vault_id);
    h.update(set.set_id());
    h.update((o.index as u32).to_be_bytes());
    h.update([match o.kind {
        OutcomeKind::TailLow => 0u8,
        OutcomeKind::Grid => 1,
        OutcomeKind::TailHigh => 2,
    }]);
    h.update(o.price_bps.to_be_bytes());
    h.finalize().into()
}

// ------------------------------------------------------------- the leaf

fn xonly(k: &[u8; 32]) -> Result<XOnlyPublicKey, TxError> {
    XOnlyPublicKey::from_byte_array(*k).map_err(|_| kerr("key is not a curve point"))
}
fn party_xonly(pk: &[u8; 33]) -> Result<bitcoin::XOnlyPublicKey, TxError> {
    let p = PublicKey::from_slice(pk).map_err(|_| kerr("party key is not a point"))?;
    bxonly(&p.serialize()[1..].try_into().expect("32 bytes"))
}

/// The `bitcoin` crate carries its own secp256k1 version; script
/// keys cross the boundary as bytes, as in `crate::tx`.
fn bxonly(k: &[u8; 32]) -> Result<bitcoin::XOnlyPublicKey, TxError> {
    bitcoin::XOnlyPublicKey::from_slice(k).map_err(|_| kerr("key is not a curve point"))
}

/// `5-of-7 guards` fragment, leaving nothing on the stack.
fn guard_fragment(mut b: Builder, set: &GuardSet) -> Result<Builder, TxError> {
    for (i, k) in set.guard_xonly.iter().enumerate() {
        b = b.push_x_only_key(&bxonly(k)?);
        b = b.push_opcode(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
    }
    Ok(b.push_int(GUARD_THRESHOLD)
        .push_opcode(OP_GREATERTHANOREQUAL)
        .push_opcode(OP_VERIFY))
}

/// The single vault leaf. One leaf, deliberately: a separate refund
/// leaf with a CLTV would restrain nobody -- the colluding pair lacks
/// guard signatures on either leaf, and a full coalition could use
/// the settlement leaf anyway. Restrictions live in the pre-signed
/// transactions (outputs, locktime), where Schnorr enforces them.
pub fn guarded_leaf(terms: &VaultTerms, set: &GuardSet) -> Result<ScriptBuf, TxError> {
    set.validate()?;
    let b = guard_fragment(Builder::new(), set)?;
    Ok(b.push_x_only_key(&party_xonly(&terms.user_pubkey)?)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_x_only_key(&party_xonly(&terms.hp_pubkey)?)
        .push_opcode(OP_CHECKSIG)
        .into_script())
}

/// A built Taproot output: scriptPubKey plus what a spender needs.
#[derive(Debug, Clone)]
pub struct GuardedOutput {
    pub script_pubkey: ScriptBuf,
    pub leaf: ScriptBuf,
    pub control_block: ControlBlock,
}

impl GuardedOutput {
    pub fn address(&self, network: Network) -> Result<Address, TxError> {
        Address::from_script(&self.script_pubkey, network)
            .map_err(|e| err(format!("address: {e}")))
    }
    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.leaf, LeafVersion::TapScript)
    }
}

fn build_output(leaves: Vec<(u8, ScriptBuf)>, spend_leaf: usize) -> Result<GuardedOutput, TxError> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut b = TaprootBuilder::new();
    for (depth, leaf) in &leaves {
        b = b.add_leaf(*depth, leaf.clone()).map_err(|e| err(format!("taproot: {e:?}")))?;
    }
    let info = b
        .finalize(&secp, UntweakedPublicKey::from_slice(&nums_internal_key().serialize()).map_err(|_| kerr("NUMS key"))?)
        .map_err(|_| err("taproot tree does not finalize"))?;
    let leaf = leaves[spend_leaf].1.clone();
    let control_block = info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .ok_or_else(|| err("no control block for leaf"))?;
    Ok(GuardedOutput {
        script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
        leaf,
        control_block,
    })
}

/// The guarded vault output (NUMS + the one leaf). One joint `2C`
/// UTXO in v2, not two `C` UTXOs: the guard signatures are the
/// expensive witness, and paying them twice per CET buys nothing.
/// Funding is one cooperative transaction with both sides' inputs
/// (AUD-09); a side that will not co-fund simply has no vault.
pub fn guarded_vault(terms: &VaultTerms, set: &GuardSet) -> Result<GuardedOutput, TxError> {
    terms.validate().map_err(kerr)?;
    if terms.collateral_sats < MIN_COLLATERAL_V2_SATS {
        return Err(err(
            "collateral too small for the v2 grid: the 8.0x user share would be dust",
        ));
    }
    build_output(vec![(0, guarded_leaf(terms, set)?)], 0)
}

/// Settlement escrow for the user leg (audit A-02/B-04). A CET is
/// pre-signed, so it cannot pay whoever holds SATD at settlement;
/// it pays this escrow, and holders are paid from it against burn
/// evidence. Honest label: leaf 1 is five guards ALONE -- threshold
/// custody of settlement proceeds, because Bitcoin script cannot
/// see rollup burns without covenants or a ZK bridge. Leaf 2 is the
/// liveness fallback: after `fallback_locktime` (unix, long) the
/// original user can recover, so dead guards cannot burn the money
/// forever; live guards must distribute well before it. Returns
/// (guard-leaf output, fallback-leaf output) sharing one scriptPubKey.
pub fn escrow_output(
    terms: &VaultTerms,
    set: &GuardSet,
    fallback_locktime: u32,
) -> Result<(GuardedOutput, GuardedOutput), TxError> {
    escrow_with_fallback(set, &terms.user_pubkey, fallback_locktime)
}

/// Settlement escrow for the HP leg (item 1 wiring, 2026-12-17):
/// BULL2 is a single-cycle claim, so a pre-signed CET cannot pay the
/// hedge provider of record personally -- the leg belongs to the
/// BULL2 holders of record at settlement, who are paid from this
/// escrow by five guards against burn evidence. Same shape and same
/// honest label as the holder escrow (threshold custody of proceeds);
/// the CLTV fallback is the hedge provider of record, so dead guards
/// cannot burn the leg forever, and live guards must distribute well
/// before the fallback. The stability-fee entitlement is NOT in this
/// escrow: the engine keeps it with the hedge provider of record even
/// when BULL2 trades, so the wired CET pays it as its own output
/// (`crate::buffered`).
pub fn hp_leg_escrow_output(
    terms: &VaultTerms,
    set: &GuardSet,
    fallback_locktime: u32,
) -> Result<(GuardedOutput, GuardedOutput), TxError> {
    escrow_with_fallback(set, &terms.hp_pubkey, fallback_locktime)
}

fn escrow_with_fallback(
    set: &GuardSet,
    fallback_pubkey: &[u8; 33],
    fallback_locktime: u32,
) -> Result<(GuardedOutput, GuardedOutput), TxError> {
    set.validate()?;
    let guard_leaf = guard_fragment(Builder::new(), set)?
        .push_opcode(OP_PUSHNUM_1)
        .into_script();
    let fallback = Builder::new()
        .push_int(fallback_locktime as i64)
        .push_opcode(OP_CLTV)
        .push_opcode(OP_DROP)
        .push_x_only_key(&party_xonly(fallback_pubkey)?)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let leaves = vec![(1, guard_leaf), (1, fallback)];
    Ok((build_output(leaves.clone(), 0)?, build_output(leaves, 1)?))
}

// ------------------------------------------------------------ spends

/// P2A anchor scriptPubKey: `OP_1 <0x4e73>`.
pub fn anchor_script() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73])
}

fn split_outputs(
    user_sats: u64,
    hp_sats: u64,
    user_script: &ScriptBuf,
    hp_script: &ScriptBuf,
    fee_sats: u64,
    anchor: bool,
) -> Result<Vec<TxOut>, TxError> {
    // Same waterfall as v1 (HP first, dust HP folded, rest from the
    // user leg), with fee + anchor as the total cost, so conservation
    // reads user_out + hp_out + anchor + effective_fee == 2C exactly.
    let cost = fee_sats + if anchor { ANCHOR_SATS } else { 0 };
    let from_hp = cost.min(hp_sats);
    let mut hp_after = hp_sats - from_hp;
    let from_user = cost.saturating_sub(hp_sats);
    if hp_after <= P2TR_DUST_SATS {
        hp_after = 0;
    }
    if from_user >= user_sats || user_sats - from_user <= P2TR_DUST_SATS {
        return Err(err("fee+anchor leaves the user leg at or below dust"));
    }
    let mut out = vec![TxOut {
        value: Amount::from_sat(user_sats - from_user),
        script_pubkey: user_script.clone(),
    }];
    if hp_after > 0 {
        out.push(TxOut { value: Amount::from_sat(hp_after), script_pubkey: hp_script.clone() });
    }
    if anchor {
        out.push(TxOut { value: Amount::from_sat(ANCHOR_SATS), script_pubkey: anchor_script() });
    }
    Ok(out)
}

pub(crate) fn spend_tx(
    outpoint: OutPoint,
    prevout: &TxOut,
    expected: &ScriptBuf,
    outputs: Vec<TxOut>,
    locktime: u32,
) -> Result<Transaction, TxError> {
    if &prevout.script_pubkey != expected {
        return Err(err("prevout does not pay the guarded vault script"));
    }
    Ok(Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(locktime),
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            // Non-final, so nLockTime is enforced; no RBF, no CSV.
            sequence: Sequence(0xFFFF_FFFE),
            witness: Default::default(),
        }],
        output: outputs,
    })
}

/// One v2 CET: guarded vault -> escrow (user leg) + HP + anchor.
#[allow(clippy::too_many_arguments)]
pub fn cet_tx_v2(
    vault: &GuardedOutput,
    outpoint: OutPoint,
    prevout: &TxOut,
    outcome: &V2Outcome,
    escrow_script: &ScriptBuf,
    hp_script: &ScriptBuf,
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    if outcome.user_sats + outcome.hp_sats != prevout.value.to_sat() {
        return Err(err("outcome does not conserve against the vault value"));
    }
    let outputs = split_outputs(
        outcome.user_sats, outcome.hp_sats, escrow_script, hp_script, fee_sats, true,
    )?;
    spend_tx(outpoint, prevout, &vault.script_pubkey, outputs, 0)
}

/// BIP-342 tapscript sighash for input 0 of a guarded spend.
pub fn sighash_v2(tx: &Transaction, prevout: &TxOut, leaf: &ScriptBuf) -> Result<[u8; 32], TxError> {
    let mut cache = SighashCache::new(tx);
    let h = cache
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .map_err(|e| err(format!("sighash: {e}")))?;
    Ok(*h.as_byte_array())
}

/// Plain BIP-340 solo signature (parties at setup; guards only for
/// the refund and declared live policy acts).
pub fn sign_plain(sk: &SecretKey, sighash: &[u8; 32], seed: [u8; 32]) -> [u8; 64] {
    let scalar: Scalar = (*sk).into();
    let sig: LiftedSignature = musig2::sign_solo(scalar, sighash, seed);
    secp256k1::schnorr::Signature::from(sig.compact()).to_byte_array()
}

/// One guard's adaptor signature under an outcome point. Individual
/// keys, not a threshold protocol: any five of the seven published
/// adaptor signatures settle, no DKG, no designated subset (B-08
/// does not recur here), and each guard is individually accountable.
pub fn sign_guard_adaptor(
    sk: &SecretKey,
    sighash: &[u8; 32],
    seed: [u8; 32],
    adaptor_point: &[u8; 33],
) -> Result<AdaptorSignature, TxError> {
    let scalar: Scalar = (*sk).into();
    let point = Point::from_slice(adaptor_point).map_err(|_| kerr("adaptor point invalid"))?;
    Ok(musig2::adaptor::sign_solo(scalar, sighash, seed, point))
}

/// Verify a guard adaptor signature before funding. A bundle that
/// does not verify whole must never be funded.
pub fn verify_guard_adaptor(
    guard_xonly: &[u8; 32],
    sig: &AdaptorSignature,
    sighash: &[u8; 32],
    adaptor_point: &[u8; 33],
) -> Result<(), TxError> {
    let point = Point::lift_x(*guard_xonly).map_err(|_| kerr("guard key invalid"))?;
    let adaptor = Point::from_slice(adaptor_point).map_err(|_| kerr("adaptor point invalid"))?;
    musig2::adaptor::verify_single(point, sig, sighash, adaptor)
        .map_err(|_| err("guard adaptor signature does not verify"))
}

/// Adapt one guard signature with the attestation scalar.
pub fn adapt_guard(sig: &AdaptorSignature, secret: &[u8; 32]) -> Option<[u8; 64]> {
    let adapted = crate::adaptor::adapt_cet_signature(sig, secret)?;
    Some(secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array())
}

/// Assemble the leaf witness: `[HP, U, G7..G1, script, control]`
/// (stack top is consumed first, and the leaf checks G1 first).
/// Missing guards are empty items, which CHECKSIGADD counts as zero.
/// Refuses fewer than five guard signatures: that transaction is
/// exactly the B-01 collusion spend, and it must not even assemble.
pub fn assemble_witness(
    tx: &mut Transaction,
    vault: &GuardedOutput,
    user_sig: [u8; 64],
    hp_sig: [u8; 64],
    guard_sigs: &[Option<[u8; 64]>; GUARD_COUNT],
) -> Result<(), TxError> {
    if guard_sigs.iter().filter(|s| s.is_some()).count() < GUARD_THRESHOLD as usize {
        return Err(err("fewer than five guard signatures: not a valid guarded spend"));
    }
    let mut items: Vec<Vec<u8>> = vec![hp_sig.to_vec(), user_sig.to_vec()];
    for s in guard_sigs.iter().rev() {
        items.push(s.map(|x| x.to_vec()).unwrap_or_default());
    }
    items.push(vault.leaf.to_bytes());
    items.push(vault.control_block.serialize());
    tx.input[0].witness = bitcoin::Witness::from_slice(&items);
    Ok(())
}

/// Assemble an escrow guard-leaf witness (five guards paying
/// holders against burn evidence). Same stack order, no parties.
pub fn assemble_escrow_witness(
    tx: &mut Transaction,
    escrow: &GuardedOutput,
    guard_sigs: &[Option<[u8; 64]>; GUARD_COUNT],
) -> Result<(), TxError> {
    if guard_sigs.iter().filter(|s| s.is_some()).count() < GUARD_THRESHOLD as usize {
        return Err(err("fewer than five guard signatures for the escrow"));
    }
    let mut items: Vec<Vec<u8>> =
        guard_sigs.iter().rev().map(|s| s.map(|x| x.to_vec()).unwrap_or_default()).collect();
    items.push(escrow.leaf.to_bytes());
    items.push(escrow.control_block.serialize());
    tx.input[0].witness = bitcoin::Witness::from_slice(&items);
    Ok(())
}

// ------------------------------------------------- refunds (AUD-04.2)

/// Decrementing-timelock refund schedule. A pre-signed refund is
/// static and an old one can never be revoked, so "update the refund
/// to the last price" only works if each update unlocks EARLIER
/// than every previous refund: an honest holder or keeper broadcasts
/// the newest first, and stale refunds are dead by the time they
/// unlock. Initial refund (at `P0`, which is the 50/50 split by
/// construction) unlocks last; `updates` daily updates step one day
/// earlier each, the earliest still `maturity + 7 days`, leaving a
/// full week to broadcast an attested CET before any refund exists.
/// Limits, declared: finite updates, guard liveness for each update
/// (a dead guard set leaves the last update standing), and somebody
/// must actually broadcast in the window -- the Lightning watchtower
/// assumption, named rather than hidden.
pub fn refund_schedule(maturity: u64, updates: usize) -> Vec<u32> {
    let day = 86_400u64;
    (0..=updates)
        .map(|i| (maturity + 7 * day + (updates - i) as u64 * day) as u32)
        .collect()
}

/// A refund at an attested price: the settlement split at that price
/// (clamped by `settle_sats`), timelocked, anchor included so a
/// keeper can CPFP it ahead of a stale refund.
#[allow(clippy::too_many_arguments)]
pub fn refund_tx_v2(
    terms: &VaultTerms,
    vault: &GuardedOutput,
    outpoint: OutPoint,
    prevout: &TxOut,
    price_cents: u64,
    escrow_script: &ScriptBuf,
    hp_script: &ScriptBuf,
    fee_sats: u64,
    locktime: u32,
) -> Result<Transaction, TxError> {
    let (user, hp) = settle_sats(terms, price_cents).ok_or_else(|| err("zero refund price"))?;
    if user + hp != prevout.value.to_sat() {
        return Err(err("refund does not conserve against the vault value"));
    }
    let outputs = split_outputs(user, hp, escrow_script, hp_script, fee_sats, true)?;
    spend_tx(outpoint, prevout, &vault.script_pubkey, outputs, locktime)
}

// ------------------------------------------------------ AUD-09 / AUD-20

/// Cooperative single-transaction roll: old guarded vault directly
/// into the new guarded vault, with at most one change output per
/// side. This needs LIVE guard signatures, and the guard policy is
/// the security: sign only if the new vault's full pre-signed bundle
/// verifies, its `P0` is attested, and the amounts are the attested
/// split rolled forward. A top-up adds one P2TR input (~58 vB) and
/// its own witness; this builder is the no-top-up core whose weight
/// the tests measure on the real signed transaction -- no estimated
/// vsize is claimed anywhere.
pub fn roll_tx_v2(
    vault: &GuardedOutput,
    outpoint: OutPoint,
    prevout: &TxOut,
    new_vault_script: &ScriptBuf,
    new_total_sats: u64,
    change: &[(u64, ScriptBuf)],
) -> Result<Transaction, TxError> {
    let spent: u64 = new_total_sats + change.iter().map(|(v, _)| v).sum::<u64>();
    if spent >= prevout.value.to_sat() {
        return Err(err("roll outputs leave no fee (or exceed the vault)"));
    }
    if change.iter().any(|(v, _)| *v <= P2TR_DUST_SATS) {
        return Err(err("dust change output"));
    }
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(new_total_sats),
        script_pubkey: new_vault_script.clone(),
    }];
    outputs.extend(change.iter().map(|(v, s)| TxOut {
        value: Amount::from_sat(*v),
        script_pubkey: s.clone(),
    }));
    spend_tx(outpoint, prevout, &vault.script_pubkey, outputs, 0)
}

/// Per-roll child key, BIP-32 path `m/86'/0'/vault'/roll` (AUD-20):
/// fresh party keys every roll, so vault addresses do not link a
/// lineage on-chain. The seed never leaves the party; guards and the
/// oracle set are public and stay fixed by design.
pub fn roll_child_secret(seed: &[u8], vault_idx: u32, roll_idx: u32) -> Result<SecretKey, TxError> {
    use std::str::FromStr;
    let master = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, seed)
        .map_err(|e| kerr(format!("bip32 master: {e}")))?;
    let path = bitcoin::bip32::DerivationPath::from_str(&format!(
        "m/86'/0'/{vault_idx}'/{roll_idx}"
    ))
    .map_err(|e| kerr(format!("bip32 path: {e}")))?;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let derived = master
        .derive_priv(&secp, &path)
        .map_err(|e| kerr(format!("bip32 derive: {e}")))?;
    SecretKey::from_slice(&derived.private_key.secret_bytes())
        .map_err(|_| kerr("derived key invalid"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::oracle::{adaptation_secret, announce, attest};
    use bitcoin::hashes::sha256d;

    pub(crate) fn secret(b: u8) -> SecretKey {
        let mut k = [0u8; 32];
        k[31] = b;
        k[0] = 0x11;
        SecretKey::from_slice(&k).unwrap()
    }
    pub(crate) fn xonly_of(sk: &SecretKey) -> [u8; 32] {
        PublicKey::from_secret_key(&Secp256k1::new(), sk).serialize()[1..]
            .try_into()
            .unwrap()
    }
    /// user=1, hp=2, guards=10..16, oracle=20, nonce=21.
    pub(crate) fn fixture() -> (VaultTerms, GuardSet) {
        let secp = Secp256k1::new();
        let u = PublicKey::from_secret_key(&secp, &secret(1)).serialize();
        let h = PublicKey::from_secret_key(&secp, &secret(2)).serialize();
        let terms = VaultTerms::new(u, h, 9_000_000, 1_000_000, 1_700_000_000).unwrap();
        let set = GuardSet {
            guard_xonly: std::array::from_fn(|i| xonly_of(&secret(10 + i as u8))),
            oracle_xonly: xonly_of(&secret(20)),
        };
        (terms, set)
    }
    pub(crate) fn outpoint() -> OutPoint {
        OutPoint {
            txid: bitcoin::Txid::from_raw_hash(sha256d::Hash::from_byte_array([7u8; 32])),
            vout: 0,
        }
    }
    pub(crate) fn prevout(terms: &VaultTerms, v: &GuardedOutput) -> TxOut {
        TxOut { value: Amount::from_sat(terms.total_sats()), script_pubkey: v.script_pubkey.clone() }
    }

    #[test]
    fn every_price_has_exactly_one_outcome() {
        let (t, _) = fixture();
        assert_eq!(grid_v2_bps().len(), 601);
        assert_eq!((0..OUTCOME_V2_COUNT).filter_map(|i| outcome_v2(&t, i)).count(), 603);
        // Tails pay the clamp splits, never 50/50.
        let low = outcome_for_price_v2(&t, 3_600_000).unwrap(); // 0.40x, F-01 case
        assert_eq!(low.kind, OutcomeKind::TailLow);
        assert_eq!((low.user_sats, low.hp_sats), (t.total_sats(), 0));
        assert_eq!(outcome_for_price_v2(&t, 1).unwrap().kind, OutcomeKind::TailLow);
        // 2.5x settles on the grid at the peg (F-02), 10x clamps at 8x.
        let mid = outcome_for_price_v2(&t, 22_500_000).unwrap();
        assert_eq!((mid.kind, mid.price_bps), (OutcomeKind::Grid, 25_000));
        assert_eq!(mid.user_sats, 1_000_000u64 * 100_000_000 / 22_500_000);
        let high = outcome_for_price_v2(&t, 90_000_000).unwrap();
        assert_eq!((high.kind, high.price_bps), (OutcomeKind::TailHigh, 80_000));
        assert!(outcome_for_price_v2(&t, 0).is_none());
        // Sweep: monotone, conserving, no gap.
        let mut prev = u64::MAX;
        let mut p = 100_000u64;
        while p < 200_000_000 {
            let o = outcome_for_price_v2(&t, p).unwrap();
            assert_eq!(o.user_sats + o.hp_sats, t.total_sats());
            assert!(o.user_sats <= prev);
            prev = o.user_sats;
            p += 733_000;
        }
    }

    #[test]
    fn aud12_boundary_and_tie_are_exact() {
        let (t, _) = fixture();
        // Old double rounding fired step 101 at $90,220.50; the true
        // midpoint of steps 100/101 is $90,225.00, tie to even (100).
        for (p, step) in [(9_022_050, 100), (9_022_499, 100), (9_022_500, 100), (9_022_501, 101)] {
            assert_eq!(crate::cet::cet_for_price(&t, p).unwrap().step, step, "p={p}");
        }
    }

    #[test]
    fn p0_gate_refuses_inflated_self_and_stale() {
        let (t, set) = fixture();
        let sign = |set: &GuardSet, terms: &VaultTerms, end: u64, sk: &SecretKey| P0Attestation {
            p0_cents: terms.p0_cents,
            window_end: end,
            signature: sign_plain(sk, &p0_message(set, terms, end), [9u8; 32]),
        };
        let good = sign(&set, &t, t.created_at - 60, &secret(20));
        assert!(verify_p0(&set, &t, &good).is_ok());
        // Inflated P0 terms carrying the honest attestation.
        let secp = Secp256k1::new();
        let inflated = VaultTerms::new(
            PublicKey::from_secret_key(&secp, &secret(1)).serialize(),
            PublicKey::from_secret_key(&secp, &secret(2)).serialize(),
            90_000_000, 1_000_000, t.created_at,
        )
        .unwrap();
        assert!(verify_p0(&set, &inflated, &good).is_err());
        // Self-made oracle signing its own price: wrong pinned key.
        let self_signed = sign(&set, &t, t.created_at - 60, &secret(99));
        assert!(verify_p0(&set, &t, &self_signed).is_err());
        // Stale window, honestly signed.
        let stale = sign(&set, &t, t.created_at - 601, &secret(20));
        assert!(verify_p0(&set, &t, &stale).is_err());
    }

    /// Pre-sign one CET the setup way; return everything a broadcaster
    /// (or attacker) would hold.
    pub(crate) fn presign(
        t: &VaultTerms, set: &GuardSet, o: &V2Outcome,
    ) -> (GuardedOutput, TxOut, Transaction, [u8; 32], Vec<AdaptorSignature>, [u8; 33]) {
        let v = guarded_vault(t, set).unwrap();
        let (escrow, _) = escrow_output(t, set, (t.maturity + 180 * 86_400) as u32).unwrap();
        let hp_script = crate::tx::payout_script_pubkey(&t.hp_pubkey).unwrap();
        let prev = prevout(t, &v);
        let tx = cet_tx_v2(&v, outpoint(), &prev, o, &escrow.script_pubkey, &hp_script, 1_000).unwrap();
        let sighash = sighash_v2(&tx, &prev, &v.leaf).unwrap();
        let ann = announce(&secret(20), &secret(21));
        let point = ann.adaptor_point(&outcome_message_v2(t, set, o)).unwrap();
        let guards = (0..7)
            .map(|i| sign_guard_adaptor(&secret(10 + i), &sighash, [30 + i; 32], &point).unwrap())
            .collect::<Vec<_>>();
        for (i, g) in guards.iter().enumerate() {
            verify_guard_adaptor(&set.guard_xonly[i], g, &sighash, &point).unwrap();
        }
        (v, prev, tx, sighash, guards, point)
    }

    #[test]
    fn colluding_pair_holds_no_spendable_signature() {
        let (t, set) = fixture();
        let o = outcome_for_price_v2(&t, 9_900_000).unwrap();
        let (v, prev, mut tx, sighash, guards, _point) = presign(&t, &set, &o);
        // The pair can sign anything themselves -- including a theft
        // transaction paying themselves everything.
        let mut theft = tx.clone();
        theft.output = vec![TxOut {
            value: Amount::from_sat(t.total_sats() - 1_000),
            script_pubkey: crate::tx::payout_script_pubkey(&t.user_pubkey).unwrap(),
        }];
        let theft_hash = sighash_v2(&theft, &prev, &v.leaf).unwrap();
        assert_ne!(theft_hash, sighash);
        // No guard signature exists over the theft sighash: the
        // published adaptor signatures verify only over the CET, and
        // even adapted they are signatures over the CET sighash.
        let ann = announce(&secret(20), &secret(21));
        let point = ann.adaptor_point(&outcome_message_v2(&t, &set, &o)).unwrap();
        for (i, g) in guards.iter().enumerate() {
            assert!(verify_guard_adaptor(&set.guard_xonly[i], g, &theft_hash, &point).is_err());
        }
        // And assembly itself refuses a pair-only spend.
        let u = sign_plain(&secret(1), &theft_hash, [1u8; 32]);
        let h = sign_plain(&secret(2), &theft_hash, [2u8; 32]);
        assert!(assemble_witness(&mut theft, &v, u, h, &[None; 7]).is_err());
        // Four guards are not enough either.
        let att = attest(&secret(20), &secret(21), &outcome_message_v2(&t, &set, &o)).unwrap();
        let s = adaptation_secret(&att);
        let mut four: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..4 {
            four[i] = adapt_guard(&guards[i], &s);
        }
        let (u, h) = (sign_plain(&secret(1), &sighash, [1u8; 32]), sign_plain(&secret(2), &sighash, [2u8; 32]));
        assert!(assemble_witness(&mut tx.clone(), &v, u, h, &four).is_err());
        // Any five settle, with no party online at broadcast: these
        // party signatures were made at setup.
        let mut five: [Option<[u8; 64]>; 7] = [None; 7];
        for i in [1, 2, 4, 5, 6] {
            five[i] = adapt_guard(&guards[i], &s);
        }
        assemble_witness(&mut tx, &v, u, h, &five).unwrap();
        // Every assembled signature verifies as plain BIP-340 over
        // the BIP-342 sighash under its leaf key.
        let secp = Secp256k1::verification_only();
        for (i, g) in five.iter().enumerate() {
            if let Some(sig) = g {
                secp.verify_schnorr(
                    &secp256k1::schnorr::Signature::from_byte_array(*sig),
                    &sighash,
                    &xonly(&set.guard_xonly[i]).unwrap(),
                )
                .unwrap();
            }
        }
        assert_eq!((tx.vsize(), tx.weight().to_wu()), (352, 1406)); // measured, 5 guards + anchor
        // Conservation with anchor: outputs + fee == 2C.
        let outs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(outs + 1_000, t.total_sats());
    }

    #[test]
    fn wrong_outcome_attestation_adapts_nothing_valid() {
        let (t, set) = fixture();
        let o = outcome_for_price_v2(&t, 9_900_000).unwrap();
        let other = outcome_for_price_v2(&t, 4_500_000).unwrap();
        let (_v, _p, _tx, sighash, guards, _pt) = presign(&t, &set, &o);
        // Colluders would love the floor attestation to complete a
        // different CET, or any attestation to complete the floor.
        let att = attest(&secret(20), &secret(21), &outcome_message_v2(&t, &set, &other)).unwrap();
        let s = adaptation_secret(&att);
        let secp = Secp256k1::verification_only();
        for (i, g) in guards.iter().enumerate() {
            if let Some(sig) = adapt_guard(g, &s) {
                assert!(secp
                    .verify_schnorr(
                        &secp256k1::schnorr::Signature::from_byte_array(sig),
                        &sighash,
                        &xonly(&set.guard_xonly[i]).unwrap(),
                    )
                    .is_err());
            }
        }
    }

    #[test]
    fn refund_chain_unlocks_newest_first_and_roll_keys_differ() {
        let (t, set) = fixture();
        let sched = refund_schedule(t.maturity, 7);
        assert_eq!(sched.len(), 8);
        assert!(sched.windows(2).all(|w| w[0] > w[1]), "strictly decreasing");
        assert_eq!(*sched.last().unwrap() as u64, t.maturity + 7 * 86_400);
        // Crash refund at the last attested price pays the user leg,
        // not 50/50: at 0.40x the HP output does not exist.
        let v = guarded_vault(&t, &set).unwrap();
        let (escrow, _) = escrow_output(&t, &set, (t.maturity + 180 * 86_400) as u32).unwrap();
        let hp_script = crate::tx::payout_script_pubkey(&t.hp_pubkey).unwrap();
        let prev = prevout(&t, &v);
        let r = refund_tx_v2(&t, &v, outpoint(), &prev, 3_600_000, &escrow.script_pubkey,
                             &hp_script, 1_000, *sched.last().unwrap()).unwrap();
        assert_eq!(r.output.len(), 2, "escrow + anchor, no HP output");
        assert_eq!(r.lock_time.to_consensus_u32(), *sched.last().unwrap());
        // AUD-20: fresh keys per roll, deterministic for the party.
        let seed = [42u8; 32];
        let a = roll_child_secret(&seed, 0, 0).unwrap();
        let b = roll_child_secret(&seed, 0, 1).unwrap();
        assert_ne!(xonly_of(&a), xonly_of(&b));
        assert_eq!(xonly_of(&a), xonly_of(&roll_child_secret(&seed, 0, 0).unwrap()));
    }

    #[test]
    fn nums_key_is_rederivable_and_escrow_leaves_share_one_output() {
        assert_eq!(nums_internal_key(), nums_internal_key());
        let (t, set) = fixture();
        let (g, f) = escrow_output(&t, &set, (t.maturity + 180 * 86_400) as u32).unwrap();
        assert_eq!(g.script_pubkey, f.script_pubkey);
        assert_ne!(g.leaf, f.leaf);
        // Repeated guard key refused.
        let mut bad = set.clone();
        bad.guard_xonly[6] = bad.guard_xonly[0];
        assert!(guarded_vault(&t, &bad).is_err());
    }

    #[test]
    fn cooperative_roll_weight_is_measured_not_estimated() {
        // AUD-09: old guarded vault straight into the new one, one
        // change output, five live guard signatures. The vsize
        // asserted here is the real signed transaction's.
        let (t, set) = fixture();
        let v = guarded_vault(&t, &set).unwrap();
        let prev = prevout(&t, &v);
        let hp_script = crate::tx::payout_script_pubkey(&t.hp_pubkey).unwrap();
        let mut tx = roll_tx_v2(&v, outpoint(), &prev, &v.script_pubkey,
                                20_000_000, &[(2_221_222, hp_script)]).unwrap();
        let sighash = sighash_v2(&tx, &prev, &v.leaf).unwrap();
        let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 {
            guards[i] = Some(sign_plain(&secret(10 + i as u8), &sighash, [60 + i as u8; 32]));
        }
        assemble_witness(&mut tx, &v, sign_plain(&secret(1), &sighash, [1u8; 32]),
                         sign_plain(&secret(2), &sighash, [2u8; 32]), &guards).unwrap();
        assert_eq!((tx.vsize(), tx.weight().to_wu()), (339, 1354));
        // Outputs + fee conserve.
        let outs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(t.total_sats() - outs, 1_000);
    }
}
